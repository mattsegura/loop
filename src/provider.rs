//! Provider receipts for bound actions. Stored incrementally in `provider_receipts.d/`
//! so execution reservation and completion never rewrite `state.json` or bump the policy epoch.
use crate::{
    daemon::{spawn_outbound_acceptor, SharedDaemon},
    identity::{atomic_write_private, now_unix_secs},
    operations::{digest, Outcome},
    protocol::{read_json_line, write_json_line, PeerRequest, PeerResponse, RunServerMsg},
    state::{NodeState, PeerRecord, PeerStatus},
    sys::ensure_private_dir,
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::BufReader,
    sync::{watch, Mutex, RwLock},
};

const WEEK: u64 = 7 * 86400;
const DIR: &str = "provider_receipts.d";
const MARKER: &str = "provider_receipts.json";
const FORMAT: &[u8] = b"{\"version\":1,\"layout\":\"directory\"}\n";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallReceipt {
    pub target: String,
    pub binding_revision: u64,
    pub created_at: u64,
    pub status: Outcome,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub truncated: bool,
    pub pre_exec: bool,
    // The channel lives only for the active process and is never persisted.
    #[serde(skip)]
    cancel: Option<watch::Sender<bool>>,
}

// Do not send a user-chosen ID, project name or folder to the provider.
pub(crate) fn token(caller: &str, provider: &str, operation: &str) -> Result<String> {
    digest(&("loop/call/v1", caller, provider, operation))
}

fn key(caller: &str, token: &str) -> Result<String> {
    ensure!(
        token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid receipt token"
    );
    digest(&(caller, token))
}

pub(crate) fn recover(st: &mut NodeState) {
    let now = now_unix_secs();
    st.provider_receipts.retain(|_, r| {
        if r.status == Outcome::Dispatching {
            r.status = Outcome::Unknown;
        }
        now < r.created_at.saturating_add(WEEK)
    });
}

#[derive(Clone)]
pub(crate) struct ProviderStore {
    data_dir: PathBuf,
    receipts: Arc<RwLock<BTreeMap<String, CallReceipt>>>,
    write_tx: Arc<Mutex<()>>,
}

impl ProviderStore {
    #[cfg(test)]
    pub(crate) fn new_in_memory(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            receipts: Arc::new(RwLock::new(BTreeMap::new())),
            write_tx: Arc::new(Mutex::new(())),
        }
    }

    fn record_path(data_dir: &Path, key: &str) -> PathBuf {
        data_dir.join(DIR).join(format!("{key}.json"))
    }

    fn save(data_dir: &Path, key: &str, record: Option<&CallReceipt>) -> Result<()> {
        let dir = data_dir.join(DIR);
        let path = Self::record_path(data_dir, key);
        match record {
            Some(r) => {
                ensure_private_dir(&dir)?;
                atomic_write_private(&path, &serde_json::to_vec(r)?)
            }
            None => match std::fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e).with_context(|| format!("Failed to remove {}", path.display())),
            },
        }
    }

    pub(crate) fn load_or_create(
        data_dir: &Path,
        legacy: &mut BTreeMap<String, CallReceipt>,
    ) -> Result<Self> {
        let marker = data_dir.join(MARKER);
        let dir = data_dir.join(DIR);
        let incremental = marker.try_exists()?;
        if incremental {
            ensure!(
                std::fs::read(&marker)? == FORMAT,
                "Unknown provider receipt format. Check the complete backup."
            );
        }
        let mut map = BTreeMap::new();
        if dir.try_exists()? {
            ensure_private_dir(&dir)?;
            for entry in std::fs::read_dir(&dir)? {
                let path = entry?.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                if stem.len() != 64 || !stem.bytes().all(|b| b.is_ascii_hexdigit()) {
                    continue;
                }
                let receipt: CallReceipt = serde_json::from_slice(&std::fs::read(&path)?)
                    .with_context(|| format!("Invalid provider receipt {}", path.display()))?;
                map.insert(stem.to_owned(), receipt);
            }
        }
        let legacy_migrated = std::mem::take(legacy);
        for (k, v) in &legacy_migrated {
            map.entry(k.clone()).or_insert_with(|| v.clone());
        }
        let now = now_unix_secs();
        let dirty: Vec<String> = map
            .iter()
            .filter(|(k, r)| {
                !incremental
                    || legacy_migrated.contains_key(*k)
                    || r.status == Outcome::Dispatching
                    || now >= r.created_at.saturating_add(WEEK)
            })
            .map(|(k, _)| k.clone())
            .collect();
        map.retain(|_, r| {
            if r.status == Outcome::Dispatching {
                r.status = Outcome::Unknown;
            }
            now < r.created_at.saturating_add(WEEK)
        });
        for k in dirty {
            if map.contains_key(&k) || Self::record_path(data_dir, &k).try_exists()? {
                Self::save(data_dir, &k, map.get(&k))?;
            }
        }
        if !incremental {
            atomic_write_private(&marker, FORMAT)?;
        }
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            receipts: Arc::new(RwLock::new(map)),
            write_tx: Arc::new(Mutex::new(())),
        })
    }

    async fn update_one<T>(
        &self,
        key: &str,
        f: impl FnOnce(&mut Option<CallReceipt>) -> Result<T>,
    ) -> Result<T> {
        let tx = self.write_tx.clone().lock_owned().await;
        let mut staged = self.receipts.read().await.get(key).cloned();
        let out = f(&mut staged)?;
        let store = self.clone();
        let key = key.to_owned();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let _tx = tx;
            Self::save(&store.data_dir, &key, staged.as_ref())?;
            let mut map = store.receipts.blocking_write();
            if let Some(r) = staged {
                map.insert(key, r);
            } else {
                map.remove(&key);
            }
            Ok(())
        })
        .await
        .context("Provider receipt writer panicked")??;
        Ok(out)
    }

    pub(crate) async fn reserve(
        &self,
        caller: &str,
        token: &str,
        name: &str,
        revision: u64,
    ) -> Result<Commit> {
        let key = key(caller, token)?;
        let now = now_unix_secs();
        let (cancel, cancelled) = watch::channel(false);
        let target = name.to_owned();
        self.update_one(&key, |slot| {
            if let Some(existing) = slot.as_ref() {
                if now < existing.created_at.saturating_add(WEEK) {
                    anyhow::bail!("Operation already reserved at provider. Inspect its receipt.");
                }
            }
            *slot = Some(CallReceipt {
                target,
                binding_revision: revision,
                created_at: now,
                status: Outcome::Dispatching,
                exit_code: None,
                timed_out: false,
                truncated: false,
                pre_exec: false,
                cancel: Some(cancel),
            });
            Ok(())
        })
        .await?;
        Ok(Commit {
            store: self.clone(),
            key,
            cancelled,
        })
    }

    pub(crate) async fn lookup(
        &self,
        peer: Option<&PeerRecord>,
        caller: &str,
        token: &str,
    ) -> Option<CallReceipt> {
        let peer = peer?;
        // Delegated Pending peers still need receipt/cancel access for their own
        // live or just-finished call after their final use debits remaining to 0.
        let allowed = peer.status != PeerStatus::Revoked
            && (peer.allows_inbound() || peer.grants.values().any(|g| g.parent.is_some()));
        if !allowed {
            return None;
        }
        let k = key(caller, token).ok()?;
        let map = self.receipts.read().await;
        map.get(&k)
            .filter(|r| now_unix_secs() < r.created_at.saturating_add(WEEK))
            .cloned()
    }

    pub(crate) async fn request_cancel(
        &self,
        peer: Option<&PeerRecord>,
        caller: &str,
        token: &str,
    ) -> Option<CallReceipt> {
        let record = self.lookup(peer, caller, token).await?;
        if record.status != Outcome::Dispatching {
            return None;
        }
        record.cancel.as_ref()?.send(true).ok()?;
        Some(record)
    }
}

pub(crate) struct Commit {
    store: ProviderStore,
    key: String,
    pub(crate) cancelled: watch::Receiver<bool>,
}

impl Commit {
    pub(crate) async fn abort(self) -> Result<()> {
        self.store
            .update_one(&self.key, |slot| {
                if slot
                    .as_ref()
                    .is_some_and(|r| r.status == Outcome::Dispatching)
                {
                    *slot = None;
                }
                Ok(())
            })
            .await
    }

    pub(crate) async fn finish(&self, msg: &RunServerMsg) -> Result<()> {
        let RunServerMsg::Exit {
            code,
            timed_out,
            truncated,
            pre_exec,
            error,
        } = msg
        else {
            anyhow::bail!("Expected an exit frame");
        };
        self.store
            .update_one(&self.key, |slot| {
                let r = slot.as_mut().context("Receipt missing")?;
                ensure!(r.status == Outcome::Dispatching, "Already finalized");
                r.status = if *pre_exec {
                    Outcome::Failed
                } else if *timed_out || *truncated || error.is_some() {
                    Outcome::Unknown
                } else if *code == 0 {
                    Outcome::Succeeded
                } else {
                    Outcome::Failed
                };
                r.cancel = None;
                r.exit_code = Some(*code);
                r.truncated = *truncated;
                r.timed_out = *timed_out;
                r.pre_exec = *pre_exec;
                Ok(())
            })
            .await
    }
}

pub(crate) async fn query(
    s: &SharedDaemon,
    provider: &str,
    id: &str,
    cancel: bool,
) -> Result<CallReceipt> {
    let peer = s
        .store
        .read(|st| {
            st.peers
                .get(provider)
                .filter(|p| p.can_dial_outbound())
                .cloned()
        })
        .await
        .context("Original provider no longer paired")?;
    let token = token(&s.transport.endpoint_id(), provider, id)?;
    tokio::time::timeout(Duration::from_secs(12), async {
        let (conn, mut send, recv, new) = s
            .transport
            .open_peer_stream(provider, &peer.addrs, peer.relay_url.as_deref())
            .await?;
        if new {
            spawn_outbound_acceptor(s, conn);
        }
        let request = if cancel {
            PeerRequest::CancelBound { token }
        } else {
            PeerRequest::Receipt { token }
        };
        write_json_line(&mut send, &request).await?;
        send.finish()?;
        match read_json_line(&mut BufReader::new(recv)).await? {
            Some(PeerResponse::Receipt {
                record: Some(record),
            }) => Ok(record),
            _ if cancel => {
                anyhow::bail!("No active bound command to stop. Inspect the provider receipt.")
            }
            _ => anyhow::bail!("No provider receipt available. This does not authorize a retry."),
        }
    })
    .await
    .context("Provider receipt lookup timed out")?
}
