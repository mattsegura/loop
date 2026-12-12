//! The local controller owns the operation ledger. Reserve on disk before dispatch.
//! A missing reply never grants permission to repeat a dispatched operation.
use crate::{
    binding::Pin,
    capability::{access, Manifest},
    client::rpc_call,
    daemon::SharedDaemon,
    identity::{
        atomic_write_private, hex_encode, now_unix_secs, random_bytes, sha256_hex, short_device_id,
    },
    protocol::{DaemonData, DaemonReply, DaemonRequest, MapReplyData},
    router::{provider_id, split_target},
    state::{validate_target_name, NodeState},
};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{Mutex, RwLock};

const WEEK: u64 = 7 * 86400;
const DAY: u64 = 86400;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Waiting,
    Dispatching,
    Succeeded,
    Failed,
    Unknown,
    Cancelled,
    Expired,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Job {
    pub target: String,
    pub args: Vec<String>,
    pub cwd: String,
    // A nonempty list means resolve a logical capability in explicit preference order.
    pub providers: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Candidate {
    id: String,
    name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pin: Option<Pin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dispatch_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    args_digest: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    dispatched: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    auto_finalized: bool,
    digest: String,
    state: Outcome,
    created: u64,
    target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    job: Option<Job>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    candidates: Vec<Candidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(default)]
    scope: String,
}
impl Receipt {
    fn needs_cleanup(&self, now: u64) -> bool {
        now.saturating_sub(self.created) >= WEEK
            || (self.payload_expired(now)
                && (self.state == Outcome::Waiting
                    || self.job.is_some()
                    || self.result.is_some()
                    || !self.candidates.is_empty()))
    }

    fn payload_expired(&self, now: u64) -> bool {
        now.saturating_sub(self.created) >= DAY
    }

    fn status_at(&self, now: u64) -> &Outcome {
        if self.state == Outcome::Waiting && self.payload_expired(now) {
            &Outcome::Expired
        } else {
            &self.state
        }
    }

    fn report(&self, id: &str) -> Value {
        let now = now_unix_secs();
        let status = self.status_at(now);
        let result = self.result.as_ref().filter(|_| !self.payload_expired(now));
        let mut report = json!({"operationId":id,"status":status,"target":self.target,"created":self.created,
            "result":result,"nextStep":match status{
                Outcome::Unknown|Outcome::Dispatching=>"Check the provider before attempting another operation. This ID cannot be dispatched again.",
                Outcome::Waiting=>"Keep this controller running. Check the provider with loop doctor or cancel the job.",
                _=>"No further dispatch for this operation ID."}});
        if let Some(class) = &self.class {
            report["class"] = json!(class);
        }
        if let Some(pin) = &self.pin {
            report["provider"] = json!(pin.provider);
            report["bindingRevision"] = json!(pin.revision);
            report["capabilityId"] = json!(pin.name);
        }
        report
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    TaskAccess {
        target: String,
    },
    TaskLease {
        class: String,
        target: String,
        deadline: u64,
        operation_id: String,
        input_digest: String,
    },
    Add {
        manifest: Box<Manifest>,
        check: bool,
    },
    Access,
    Targets {
        name: Option<String>,
    },
    SetEnabled {
        name: String,
        enabled: bool,
        reviewed_epoch: Option<u64>,
    },
    SetShareMode {
        name: String,
        share_mode: crate::capability::ShareMode,
        reviewed_epoch: Option<u64>,
    },
    Describe {
        name: String,
        capability: crate::capability::Metadata,
    },
    Begin {
        id: String,
        digest: String,
        target: String,
        scope: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        args_digest: Option<String>,
    },
    Finish {
        id: String,
        state: Outcome,
    },
    InspectProvider {
        id: String,
        scope: Option<String>,
    },
    Inspect {
        id: String,
        scope: Option<String>,
    },
    Submit {
        id: String,
        job: Job,
        scope: String,
    },
    Cancel {
        id: String,
    },
    List,
    ListAfter {
        after: String,
    },
    ScopedList {
        scope: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<String>,
    },
    ScopedCancel {
        id: String,
        scope: String,
    },
}
pub fn new_id() -> Result<String> {
    Ok(format!("op_{}", hex_encode(&random_bytes::<16>()?)))
}
pub fn digest(data: &impl Serialize) -> Result<String> {
    Ok(sha256_hex(&serde_json::to_vec(data)?))
}
pub async fn control(dir: &Path, action: Action) -> Result<Value> {
    match rpc_call(dir, &DaemonRequest::Control { action }).await? {
        DaemonData::Report { report } => Ok(report),
        _ => bail!("Update and restart the local Loop daemon"),
    }
}
pub(crate) fn valid_id(id: &str) -> Result<()> {
    ensure!(
        (1..=128).contains(&id.len())
            && id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".:_-".contains(&c)),
        "Use a 1–128 character operation ID with letters, digits, dot, colon, dash or underscore"
    );
    Ok(())
}
#[derive(Clone)]
pub(crate) struct OperationStore {
    data_dir: PathBuf,
    ops: Arc<RwLock<BTreeMap<String, Receipt>>>,
    write_tx: Arc<Mutex<()>>,
}

pub(crate) const FORMAT: &[u8] = br#"{"format":"loop-receipts/1"}"#;
impl OperationStore {
    pub(crate) fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("operations.json")
    }

    #[allow(dead_code)]
    pub(crate) fn new_in_memory(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            ops: Arc::new(RwLock::new(BTreeMap::new())),
            write_tx: Arc::new(Mutex::new(())),
        }
    }

    fn record_path(dir: &Path, id: &str) -> PathBuf {
        dir.join("operations.d")
            .join(format!("{}.json", sha256_hex(id.as_bytes())))
    }

    fn save(dir: &Path, id: &str, value: Option<&Receipt>) -> Result<()> {
        let path = Self::record_path(dir, id);
        if let Some(r) = value {
            atomic_write_private(&path, &serde_json::to_vec(&(id, r))?)
        } else {
            std::fs::remove_file(&path).context("Cannot expire receipt")
        }
    }

    pub(crate) fn load_or_create(
        data_dir: &Path,
        migrated: &mut BTreeMap<String, Receipt>,
    ) -> Result<Self> {
        // Publish the format marker last. Until it exists, recovery can repeat
        // migration from the original snapshot. Older readers reject the marker.

        let path = Self::path(data_dir);
        let dir = data_dir.join("operations.d");
        let snapshot = if path.try_exists()? {
            std::fs::read(&path)?
        } else {
            b"{}".to_vec()
        };
        let incremental = snapshot == FORMAT;
        ensure!(!incremental || dir.is_dir(), "Missing operations.d ledger");
        crate::sys::ensure_private_dir(&dir)?;
        let mut map: BTreeMap<String, Receipt> = if incremental {
            BTreeMap::new()
        } else {
            serde_json::from_slice(&snapshot).context("Invalid operations ledger")?
        };
        let legacy = std::mem::take(migrated);
        for (id, r) in &legacy {
            map.entry(id.clone()).or_insert_with(|| r.clone());
        }
        for item in std::fs::read_dir(&dir)? {
            let item = item?;
            if item.file_name().to_string_lossy().starts_with('.') {
                continue; // Interrupted atomic write
            }
            ensure!(item.file_type()?.is_file(), "Invalid ledger entry");
            let (id, r): (String, Receipt) = serde_json::from_slice(&std::fs::read(item.path())?)?;
            valid_id(&id)?;
            ensure!(
                Self::record_path(data_dir, &id) == item.path(),
                "Misplaced receipt"
            );
            if incremental {
                map.insert(id, r);
            } else {
                // Incomplete migration must only contain IDs still in the source.
                ensure!(
                    map.contains_key(&id),
                    "Missing receipt format marker or incomplete backup"
                );
            }
        }
        let now = now_unix_secs();
        let dirty: Vec<_> = map
            .iter()
            .filter(|(id, r)| {
                !incremental
                    || legacy.contains_key(*id)
                    || r.state == Outcome::Dispatching
                    || r.needs_cleanup(now)
            })
            .map(|(id, _)| id.clone())
            .collect();
        recover(&mut map);
        for id in dirty {
            valid_id(&id)?;
            if map.contains_key(&id) || Self::record_path(data_dir, &id).try_exists()? {
                Self::save(data_dir, &id, map.get(&id))?;
            }
        }
        if !incremental {
            atomic_write_private(&path, FORMAT)?;
        }
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            ops: Arc::new(RwLock::new(map)),
            write_tx: Arc::new(Mutex::new(())),
        })
    }

    pub(crate) async fn read<T>(&self, f: impl FnOnce(&BTreeMap<String, Receipt>) -> T) -> T {
        let guard = self.ops.read().await;
        f(&guard)
    }

    pub(crate) async fn claim_dispatch(
        &self,
        id: &str,
        target: &str,
        args_digest: &str,
        class: Option<&str>,
    ) -> Result<Option<Pin>> {
        self.update_one(id, |ops| {
            let r = ops.get_mut(id).context("Operation was not reserved")?;
            ensure!(
                r.state == Outcome::Dispatching,
                "Operation is not dispatching"
            );
            ensure!(
                !r.dispatched,
                "Operation {id} was already dispatched. No repeat dispatch."
            );
            let expected_target = r.dispatch_target.as_deref().unwrap_or(&r.target);
            ensure!(
                expected_target == target,
                "Operation target does not match reservation"
            );
            ensure!(
                r.class.as_deref() == class,
                "Operation class does not match reservation"
            );
            if let Some(expected_args) = r.args_digest.as_deref() {
                ensure!(
                    expected_args == args_digest,
                    "Operation arguments do not match reservation"
                );
            }
            r.dispatched = true;
            Ok(r.pin.clone())
        })
        .await
    }

    pub(crate) async fn finish_claimed(&self, id: &str, state: Outcome) -> Result<()> {
        if !matches!(
            state,
            Outcome::Succeeded | Outcome::Failed | Outcome::Unknown
        ) {
            return Ok(());
        }
        self.update_one(id, |ops| {
            let Some(r) = ops.get_mut(id) else {
                return Ok(());
            };
            if r.state == Outcome::Dispatching {
                r.state = state;
                r.auto_finalized = true;
            }
            Ok(())
        })
        .await
    }

    // Stage only the selected operation. Once submitted, the disk worker owns
    // the writer lock through publication, even when the caller disconnects.
    async fn update_one<T>(
        &self,
        id: &str,
        f: impl FnOnce(&mut BTreeMap<String, Receipt>) -> Result<T>,
    ) -> Result<T> {
        valid_id(id)?;
        let tx = self.write_tx.clone().lock_owned().await;
        let mut staged = BTreeMap::new();
        if let Some(r) = self.ops.read().await.get(id) {
            staged.insert(id.to_owned(), r.clone());
        }
        let out = f(&mut staged)?;
        let value = staged.remove(id);
        ensure!(staged.is_empty(), "Unexpected receipt key");
        let store = self.clone();
        let id = id.to_owned();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let _tx = tx;
            Self::save(&store.data_dir, &id, value.as_ref())?;
            let mut map = store.ops.blocking_write();
            if let Some(r) = value {
                map.insert(id, r);
            } else {
                map.remove(&id);
            }
            Ok(())
        })
        .await
        .context("Receipt writer panicked")??;
        Ok(out)
    }
}

fn reserve(ops: &mut BTreeMap<String, Receipt>, id: String, r: Receipt) -> Result<Value> {
    valid_id(&id)?;
    ensure!(
        r.target.len() <= 256 && r.scope.len() <= 128 && r.digest.len() == 64,
        "Invalid operation"
    );
    prune(ops);
    if let Some(prev) = ops.get(&id) {
        ensure!(
            r.digest == prev.digest && r.scope == prev.scope,
            "Operation ID already used for a different request"
        );
        bail!(
            "Operation {id} already reserved ({:?}). No repeat dispatch. Check loop receipt {id}",
            prev.state
        );
    }
    // Never evict an unexpired receipt to make room. A caller can still
    // replay its operation ID, so keep the full deduplication window.
    let report = r.report(&id);
    ops.insert(id, r);
    Ok(report)
}
fn prune(ops: &mut BTreeMap<String, Receipt>) -> bool {
    let now = now_unix_secs();
    let mut changed = false;
    ops.retain(|_, r| {
        let age = now.saturating_sub(r.created);
        if age >= DAY {
            if r.state == Outcome::Waiting {
                r.state = Outcome::Expired;
                changed = true;
            }
            if r.job.take().is_some() {
                changed = true;
            }
            if !r.candidates.is_empty() {
                r.candidates.clear();
                changed = true;
            }
            if r.result.take().is_some() {
                changed = true;
            }
        }
        let keep = age < WEEK;
        if !keep {
            changed = true;
        }
        keep
    });
    changed
}
pub(crate) fn recover(ops: &mut BTreeMap<String, Receipt>) -> bool {
    let mut changed = prune(ops);
    for r in ops.values_mut() {
        if r.state == Outcome::Dispatching {
            r.state = Outcome::Unknown;
            changed = true;
        }
    }
    changed
}

fn receipt_page(
    ops: &BTreeMap<String, Receipt>,
    scope: Option<&str>,
    after: Option<&str>,
) -> Result<Value> {
    const PAGE: usize = 100;
    let mut rows = ops
        .iter()
        .filter(|(_, r)| scope.is_none_or(|s| s == r.scope))
        .collect::<Vec<_>>();
    // Keep the BTreeMap's ID order when timestamps tie, including after a restart.
    rows.sort_by_key(|(_, r)| std::cmp::Reverse(r.created));
    let start = match after {
        None => 0,
        Some(id) => {
            rows.iter()
                .position(|(key, _)| *key == id)
                .context("Unknown or expired operation in this scope. Restart the list.")?
                + 1
        }
    };
    let remaining = &rows[start..];
    let now = now_unix_secs();
    let recent = remaining
        .iter()
        .take(PAGE)
        .map(|(id, r)| json!({"id":id,"target":r.target,"created":r.created,"status":r.status_at(now)}))
        .collect::<Vec<_>>();
    let mut report = json!({"recent":recent});
    if remaining.len() > PAGE {
        report["nextAfter"] = json!(remaining[PAGE - 1].0);
    }
    Ok(report)
}

pub(crate) async fn begin(
    s: &SharedDaemon,
    id: String,
    digest: String,
    target: String,
    scope: String,
    class: Option<String>,
    args_digest: Option<String>,
) -> Result<Value> {
    let me = s.transport.endpoint_id();
    // Never redirect an old receipt query through a recycled display name.
    let (provider, pin) = s
        .store
        .read(|st| -> Result<_> {
            let (peer, name) = split_target(&target);
            let pin = st.action_pin(&name)?;
            let provider = if let Some(pin) = &pin {
                if let Some(peer) = peer {
                    ensure!(
                        provider_id(st, &me, peer)? == pin.provider,
                        "Selected provider does not match the resource binding"
                    );
                }
                Some(pin.provider.clone())
            } else {
                peer.and_then(|p| provider_id(st, &me, p).ok())
            }
            .filter(|p| p != &me);
            Ok((provider, pin))
        })
        .await?;
    s.ops
        .update_one(&id, |ops| {
            let r = Receipt {
                class,
                pin,
                provider,
                dispatch_target: Some(target.clone()),
                args_digest,
                dispatched: false,
                auto_finalized: false,
                digest,
                target,
                scope,
                created: now_unix_secs(),
                state: Outcome::Dispatching,
                job: None,
                candidates: vec![],
                result: None,
            };
            reserve(ops, id.clone(), r)
        })
        .await
}

pub(crate) async fn handle(s: &SharedDaemon, action: Action) -> Result<Value> {
    let me = s.transport.endpoint_id();
    let filter = match &action {
        Action::ScopedCancel { scope, .. } => Some(scope.clone()),
        _ => None,
    };
    match action {
        Action::TaskAccess { target } => {
            crate::extensions::approval_access(s, &[validate_target_name(&target)?]).await
        }
        Action::TaskLease {
            target,
            class,
            deadline,
            operation_id,
            input_digest,
        } => crate::task::quote(s, target, class, deadline, operation_id, input_digest).await,
        Action::Targets { name } => {
            let name = name.as_deref().map(validate_target_name).transpose()?;
            s.store
                .read(|st| {
                    let mut entries = BTreeMap::new();
                    for (enabled, table) in [(true, &st.targets), (false, &st.disabled_targets)] {
                        for (key, cap) in table {
                            if name.as_ref().is_some_and(|n| n != key) {
                                continue;
                            }
                            let package = st
                                .extensions
                                .iter()
                                .find(|(_, ext)| ext.targets.contains(key))
                                .map(|(n, _)| n);
                            let mut row = json!({
                                "enabled":enabled,
                                "kind":cap.execution.kind_str(),
                                "shareMode":cap.effective_share_mode(),
                                "extension":package
                            });
                            if name.is_some() {
                                row["target"] = json!(crate::router::target_to_summary(cap));
                                row["visibleTo"] = json!(st
                                    .peers
                                    .values()
                                    .filter(|peer| enabled
                                        && crate::whitelist::peer_may_access_target(
                                            peer,
                                            &cap.execution
                                        ))
                                    .map(|peer| &peer.name)
                                    .collect::<Vec<_>>());
                            }
                            entries.insert(key, row);
                        }
                    }
                    ensure!(name.is_none() || !entries.is_empty(), "Unknown target");
                    Ok(json!({"connections":entries}))
                })
                .await
        }
        Action::SetEnabled {
            name,
            enabled,
            reviewed_epoch,
        } => {
            let name = validate_target_name(&name)?;
            let (ids, visible_to) = s
                .store
                .update(|st| {
                    ensure!(
                        reviewed_epoch.is_none_or(|r| r == s.store.epoch()),
                        "State changed after review"
                    );
                    ensure!(
                        !st.extensions
                            .values()
                            .any(|ext| ext.targets.contains(&name)),
                        "Managed target. Use loop extension update or remove."
                    );
                    let (from, to) = if enabled {
                        (&mut st.disabled_targets, &mut st.targets)
                    } else {
                        (&mut st.targets, &mut st.disabled_targets)
                    };
                    ensure!(!to.contains_key(&name), "Target already in requested state");
                    let cap = from.remove(&name).context("Unknown target")?;
                    to.insert(name.clone(), cap);
                    let ids = crate::network::forget_target(st, &name);
                    crate::network::refresh_personal(st);
                    let visible_to: Vec<_> = st
                        .peers
                        .values()
                        .filter(|p| p.grants.contains_key(&name))
                        .map(|p| p.name.clone())
                        .collect();
                    Ok((ids, visible_to))
                })
                .await?;
            for id in ids {
                s.transport.disconnect_peer_immediately(&id).await;
            }
            Ok(
                json!({"name":name,"enabled":enabled,"grantsCleared":visible_to.is_empty(),"visibleTo":visible_to}),
            )
        }
        Action::SetShareMode {
            name,
            share_mode,
            reviewed_epoch,
        } => {
            let name = validate_target_name(&name)?;
            let (ids, effective, visible_to) = s
                .store
                .update(|st| {
                    ensure!(
                        reviewed_epoch.is_none_or(|epoch| epoch == s.store.epoch()),
                        "State changed after review"
                    );
                    let requires_review = st
                        .extensions
                        .values()
                        .any(|ext| ext.require_review && ext.targets.contains(&name));
                    ensure!(
                        !(requires_review && share_mode == crate::capability::ShareMode::Personal),
                        "Reviewed extensions must stay manual"
                    );
                    let (enabled, cap) = if let Some(cap) = st.targets.get_mut(&name) {
                        (true, cap)
                    } else if let Some(cap) = st.disabled_targets.get_mut(&name) {
                        (false, cap)
                    } else {
                        bail!("Unknown target");
                    };
                    if share_mode == crate::capability::ShareMode::Personal {
                        ensure!(
                            cap.can_share_personally(),
                            "Shells and versioned actions must stay manual"
                        );
                    }
                    cap.share_mode = Some(share_mode);
                    let effective = cap.effective_share_mode();
                    let ids = if effective == crate::capability::ShareMode::Manual {
                        crate::network::forget_managed_target(st, &name)
                    } else {
                        crate::network::refresh_personal(st);
                        vec![]
                    };
                    let visible_to: Vec<_> = if enabled {
                        st.peers
                            .values()
                            .filter(|p| p.grants.contains_key(&name))
                            .map(|p| p.name.clone())
                            .collect()
                    } else {
                        vec![]
                    };
                    Ok((ids, effective, visible_to))
                })
                .await?;
            for id in ids {
                s.transport.disconnect_peer_immediately(&id).await;
            }
            Ok(json!({"name":name,"shareMode":effective,"visibleTo":visible_to}))
        }
        Action::Access => {
            let local_agents = crate::identity::local_agent_endpoints(s.store.data_dir());
            Ok(s.store
                .read(|st| {
                    json!({
                        "device":st.name,
                        "stateRevision":s.store.epoch(),
                        "access":access(st, &local_agents)
                    })
                })
                .await)
        }
        Action::Describe {
            name,
            mut capability,
        } => {
            capability.validate(&name)?;
            s.store
                .update(|st| {
                    let target = st
                        .targets
                        .get_mut(&name)
                        .context("Expose the target first")?;
                    ensure!(
                        target.metadata.class.is_none() && capability.class.is_none(),
                        "Replace the provider to change a versioned contract and renew its grants"
                    );
                    target.metadata = capability.clone();
                    st.check_capability(&me, &name)?;
                    Ok(json!({"target":name,"capability":capability}))
                })
                .await
        }
        Action::Add {
            mut manifest,
            check,
        } => {
            let target = manifest.validate()?;
            let capability = crate::capability::Capability {
                execution: target,
                metadata: manifest.capability.clone(),
                share_mode: None,
            }
            .with_share_mode(manifest.share_mode)?;
            let preview = |st: &NodeState| -> Result<Value> {
                ensure!(
                    !st.targets.contains_key(&manifest.name)
                        && !st.disabled_targets.contains_key(&manifest.name),
                    "Name already in use. Choose another name."
                );
                if st.binding(&me, &manifest.name)?.is_some() {
                    ensure!(
                        manifest.capability.id == manifest.name
                            && manifest.allowed_subcommands.is_empty(),
                        "Bound capabilities require a matching ID and a fixed command"
                    );
                }
                let visible = st
                    .peers
                    .values()
                    .filter(|p| {
                        st.network.as_ref().is_some_and(|net| {
                            net.managed.contains(&p.endpoint_id)
                                && p.status == crate::state::PeerStatus::Allowed
                                && net.shares_automatically(&capability)
                        })
                    })
                    .map(|p| p.name.clone())
                    .collect::<Vec<_>>();
                Ok(json!({
                    "name":manifest.name, "checked":true, "installed":!check,
                    "shareMode":capability.effective_share_mode(),
                    "visibleTo":visible, "capability":manifest.capability,
                    "callerActions":[manifest.name], "sourceAccess":crate::extensions::source_access("cmd"),
                    "callerInput":"Caller controls stdin. Review the executable and its argument restrictions.",
                    "description":manifest.description
                }))
            };
            if check {
                return s.store.read(preview).await;
            }
            s.store
                .update(|st| {
                    let report = preview(st)?;
                    st.targets.insert(manifest.name.clone(), capability.clone());
                    crate::network::refresh_personal(st);
                    Ok(report)
                })
                .await
        }
        Action::InspectProvider { id, scope } => {
            let r = s
                .ops
                .read(|ops| {
                    ops.get(&id)
                        .filter(|r| scope.as_ref().is_none_or(|x| x == &r.scope))
                        .cloned()
                })
                .await
                .context("Unknown operation in this scope")?;
            let provider = r
                .provider
                .context("No pinned remote provider for this operation")?;
            let record = crate::provider::query(s, &provider, &id, false).await?;
            ensure!(
                split_target(&r.target).1 == record.target
                    && r.pin
                        .as_ref()
                        .is_none_or(|pin| pin.revision == record.binding_revision),
                "Provider receipt target mismatch"
            );
            Ok(
                json!({"operationId":id,"provider":provider,"target":r.target,"status":record.status,
                "controllerStatus":r.state,"receipt":record}),
            )
        }
        Action::Inspect { id, scope } => {
            s.ops
                .read(|ops| {
                    let r = ops
                        .get(&id)
                        .filter(|r| scope.as_ref().is_none_or(|x| x == &r.scope))
                        .context("Unknown operation in this scope")?;
                    Ok(r.report(&id))
                })
                .await
        }
        Action::List => s.ops.read(|ops| receipt_page(ops, None, None)).await,
        Action::ListAfter { after } => {
            s.ops
                .read(|ops| receipt_page(ops, None, Some(&after)))
                .await
        }
        Action::ScopedList { scope, after } => {
            s.ops
                .read(|ops| receipt_page(ops, Some(&scope), after.as_deref()))
                .await
        }
        Action::Begin {
            id,
            digest,
            target,
            scope,
            args_digest,
        } => begin(s, id, digest, target, scope, None, args_digest).await,
        Action::Submit { id, job, scope } => {
            ensure!(
                serde_json::to_vec(&job)?.len() <= 16384 && Path::new(&job.cwd).is_absolute(),
                "Job exceeds 16 KiB or has an invalid working directory"
            );
            let mut providers = job.providers.clone();
            let mut name = job.target.as_str();
            if providers.is_empty() {
                if let Some((p, n)) = job.target.split_once('/') {
                    providers.push(p.to_owned());
                    name = n;
                }
            }
            ensure!(
                validate_target_name(name)? == name,
                "Use a lowercase target or capability ID"
            );
            let digest = digest(&job)?;
            let (candidates, pin) = s
                .store
                .read(|st| -> Result<_> {
                    let pin = st.action_pin(name)?;
                    if providers.is_empty() {
                        providers.push(pin.as_ref().context(
                            "Use a bound resource.action, provider/target or --providers for a capability ID"
                        )?.provider.clone());
                    }
                    let mut candidates = Vec::new();
                    for provider in providers {
                        let id = provider_id(st, &me, &provider)?;
                        if pin.as_ref().is_some_and(|p| p.provider != id) {
                            continue;
                        }
                        if id == me {
                            candidates.push(Candidate {
                                id: me.clone(),
                                name: st.name.clone(),
                            });
                        } else {
                            let peer = &st.peers[&id];
                            ensure!(
                                peer.can_dial_outbound(),
                                "Provider is not available to this controller"
                            );
                            candidates.push(Candidate {
                                id,
                                name: peer.name.clone(),
                            });
                        }
                    }
                    ensure!(!candidates.is_empty(), "No selected provider matches the resource binding");
                    Ok((candidates, pin))
                })
                .await?;
            let args_digest = Some(crate::operations::digest(&job.args)?);
            s.ops
                .update_one(&id, |ops| {
                    let r = Receipt {
                        class: None,
                        pin,
                        provider: None,
                        dispatch_target: None,
                        args_digest,
                        dispatched: false,
                        auto_finalized: false,
                        digest,
                        target: job.target.clone(),
                        scope,
                        created: now_unix_secs(),
                        state: Outcome::Waiting,
                        job: Some(job),
                        candidates,
                        result: None,
                    };
                    reserve(ops, id.clone(), r)
                })
                .await
        }
        Action::Cancel { id } | Action::ScopedCancel { id, .. } => {
            let active_provider = s
                .ops
                .read(|ops| {
                    ops.get(&id)
                        .filter(|r| filter.as_ref().is_none_or(|f| f == &r.scope))
                        .filter(|r| matches!(r.state, Outcome::Dispatching | Outcome::Unknown))
                        .and_then(|r| r.provider.clone())
                })
                .await;
            if let Some(provider) = active_provider {
                // Acknowledging a signal does not prove that work was rolled back.
                // Keep the controller's terminal outcome owned by the original call.
                let record = crate::provider::query(s, &provider, &id, true).await?;
                return Ok(
                    json!({"operationId":id, "cancelRequested":true, "status":record.status}),
                );
            }
            s.ops
                .update_one(&id, |ops| {
                    let r = ops
                        .get_mut(&id)
                        .filter(|r| filter.as_ref().is_none_or(|f| f == &r.scope))
                        .context("Unknown job")?;
                    ensure!(
                        *r.status_at(now_unix_secs()) == Outcome::Waiting,
                        "Only waiting jobs or active bound commands can be cancelled"
                    );
                    r.state = Outcome::Cancelled;
                    r.job = None;
                    r.candidates.clear();
                    Ok(r.report(&id))
                })
                .await
        }
        Action::Finish { id, state } => finish(s, &id, state, None).await,
    }
}

pub(crate) async fn finish(
    s: &SharedDaemon,
    id: &str,
    state: Outcome,
    result: Option<Value>,
) -> Result<Value> {
    ensure!(
        matches!(
            state,
            Outcome::Succeeded | Outcome::Failed | Outcome::Unknown
        ),
        "Invalid final state"
    );
    s.ops
        .update_one(id, |ops| {
            let r = ops.get_mut(id).context("Unknown operation")?;
            if r.state == Outcome::Dispatching {
                r.state = state;
                r.result = result.filter(|_| !r.payload_expired(now_unix_secs()));
                return Ok(r.report(id));
            }
            if r.auto_finalized
                && result.is_none()
                && matches!(
                    r.state,
                    Outcome::Succeeded | Outcome::Failed | Outcome::Unknown
                )
            {
                return Ok(r.report(id));
            }
            bail!("Operation is no longer running");
        })
        .await
}
pub async fn map(dir: &Path, cwd: Option<String>, peer: Option<String>) -> Result<MapReplyData> {
    match rpc_call(
        dir,
        &DaemonRequest::Map {
            query: None,
            peer,
            cwd,
            no_scope: false,
        },
    )
    .await?
    {
        DaemonData::Map(map) => Ok(map),
        _ => bail!("Unexpected discovery reply"),
    }
}
async fn dispatch(s: &SharedDaemon, id: &str, r: &Receipt) -> Result<()> {
    let job = r.job.as_ref().context("Missing queued job")?;
    let failure = if !Path::new(&job.cwd).is_dir() {
        Some("Working directory no longer exists")
    } else if !s
        .store
        .read(|st| {
            st.action_pin(&split_target(&job.target).1)
                .is_ok_and(|pin| pin == r.pin)
        })
        .await
    {
        Some("Resource binding expired or changed before dispatch")
    } else {
        None
    };
    if let Some(error) = failure {
        s.ops
            .update_one(id, |ops| {
                let current = ops.get_mut(id).context("Job expired")?;
                ensure!(
                    *current.status_at(now_unix_secs()) == Outcome::Waiting
                        && current.digest == r.digest
                        && current.created == r.created,
                    "Job no longer pending"
                );
                current.state = Outcome::Failed;
                current.job = None;
                current.candidates.clear();
                current.result = Some(json!({"error": error}));
                Ok(())
            })
            .await?;
        return Ok(());
    }
    for p in &r.candidates {
        let Ok(DaemonReply {
            ok: true,
            data: Some(DaemonData::Map(m)),
            ..
        }) = tokio::time::timeout(
            Duration::from_secs(4),
            crate::router::handle_local_map(
                &s.store,
                &s.transport,
                None,
                Some(p.id.clone()),
                Some(job.cwd.clone()),
                false,
                {
                    let s2 = s.clone();
                    move |conn| crate::daemon::spawn_outbound_acceptor(&s2, conn)
                },
            ),
        )
        .await
        else {
            continue;
        };
        if !m
            .machines
            .iter()
            .any(|h| h.device_id == short_device_id(&p.id) && h.online && h.name == p.name)
        {
            continue;
        }
        let matching: Vec<_> = m
            .targets
            .iter()
            .filter(|t| {
                t.kind == "cmd"
                    && t.capability.class.is_none()
                    && t.machine == p.name
                    && if job.providers.is_empty() {
                        job.target
                            .split_once('/')
                            .map_or(job.target.as_str(), |(_, n)| n)
                            == t.name
                    } else {
                        t.capability.id == job.target
                    }
            })
            .collect();
        let [t] = matching.as_slice() else { continue };
        if validate_target_name(&t.name).as_deref().ok() != Some(t.name.as_str()) {
            continue;
        }
        let target = format!("{}/{}", p.id, t.name);
        s.ops
            .update_one(id, |ops| {
                let current = ops.get_mut(id).context("Job expired")?;
                ensure!(
                    *current.status_at(now_unix_secs()) == Outcome::Waiting
                        && current.digest == r.digest
                        && current.created == r.created,
                    "Job no longer pending"
                );
                current.state = Outcome::Dispatching;
                current.target = t.target.clone();
                current.dispatch_target = Some(target.clone());
                current.provider = (p.id != s.transport.endpoint_id()).then(|| p.id.clone());
                current.job = None;
                current.candidates.clear();
                Ok(())
            })
            .await?;
        // Never switch providers after this point, including on timeout or a dropped stream.
        let (state, result) = match crate::daemon::run_capture_internal(
            s,
            id.to_owned(),
            target,
            job.args.clone(),
            Some(job.cwd.clone()),
            None,
        )
        .await
        {
            Ok(c) => {
                let outcome = if c.pre_exec {
                    Outcome::Failed
                } else if c.timed_out || c.error.is_some() {
                    Outcome::Unknown
                } else if c.exit_code == 0 {
                    Outcome::Succeeded
                } else {
                    Outcome::Failed
                };
                let preview =
                    |b: &[u8]| String::from_utf8_lossy(&b[..b.len().min(8192)]).into_owned();
                (
                    outcome,
                    json!({"exitCode":c.exit_code,"stdout":preview(&c.stdout),"stderr":preview(&c.stderr),"error":c.error.as_deref().map(|e|preview(e.as_bytes())),"timedOut":c.timed_out,"truncated":c.truncated||c.stdout.len()>8192||c.stderr.len()>8192}),
                )
            }
            Err(_) => (
                Outcome::Unknown,
                json!({"error":"Missing command reply. Check the provider."}),
            ),
        };
        finish(s, id, state, Some(result)).await?;
        break;
    }
    Ok(())
}
pub(crate) async fn worker(s: SharedDaemon) {
    const SLOTS: usize = 4;
    let mut tasks = tokio::task::JoinSet::new();
    let mut active = HashMap::new();
    let mut pending = VecDeque::new();
    let mut maintenance = tokio::time::interval(Duration::from_secs(2));
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = maintenance.tick() => {
                let now = now_unix_secs();
                let cleanup = s.ops.read(|ops| {
                    // Keep only IDs in the backlog. A retry scan must skip jobs
                    // still resolving a provider, which are also marked waiting.
                    if pending.is_empty() {
                        for (id, r) in ops {
                            if *r.status_at(now) == Outcome::Waiting
                                && !active.values().any(|running| running == id)
                            {
                                pending.push_back(id.clone());
                            }
                        }
                    }
                    ops.iter().filter(|(_,r)| r.needs_cleanup(now))
                        .map(|(id,_)| id.clone()).collect::<Vec<_>>()
                }).await;
                for id in cleanup {
                    if let Err(e) = s.ops.update_one(&id, |ops| {
                        prune(ops);
                        Ok(())
                    }).await {
                        eprintln!("[loop] queue cleanup: {e}");
                    }
                }
            }
            Some(done) = tasks.join_next_with_id(), if !tasks.is_empty() => {
                let task_id = match done {
                    Ok((id, ())) => id,
                    Err(e) => {
                        eprintln!("[loop] queue worker: {e}");
                        e.id()
                    }
                };
                active.remove(&task_id);
            }
        }
        while tasks.len() < SLOTS {
            let Some(id) = pending.pop_front() else { break };
            let shared = s.clone();
            let job_id = id.clone();
            let task = tasks.spawn(async move {
                let waiting = shared
                    .ops
                    .read(|ops| {
                        ops.get(&job_id)
                            .filter(|r| *r.status_at(now_unix_secs()) == Outcome::Waiting)
                            .cloned()
                    })
                    .await;
                if let Some(r) = waiting {
                    if let Err(e) = dispatch(&shared, &job_id, &r).await {
                        eprintln!("[loop] queue: {e}");
                    }
                }
            });
            active.insert(task.id(), id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn receipt(state: Outcome) -> Receipt {
        Receipt {
            class: None,
            pin: None,
            provider: None,
            dispatch_target: None,
            args_digest: None,
            dispatched: false,
            auto_finalized: false,
            state,
            digest: "a".repeat(64),
            target: "device/state".into(),
            created: now_unix_secs(),
            scope: String::new(),
            result: None,
            candidates: vec![],
            job: None,
        }
    }

    #[tokio::test]
    async fn cancelled_writer_still_publishes_receipt() {
        let dir = std::env::temp_dir().join(new_id().unwrap());
        std::fs::create_dir(&dir).unwrap();
        let store = OperationStore::new_in_memory(dir.clone());
        let reader = store.ops.read().await;
        let writer = store.clone();
        let task = tokio::spawn(async move {
            writer
                .update_one("once", |ops| {
                    reserve(ops, "once".into(), receipt(Outcome::Dispatching))
                })
                .await
        });
        crate::store::tests::wait_for_save(&OperationStore::record_path(&dir, "once")).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        drop(reader);
        let duplicate = store
            .update_one("once", |ops| {
                reserve(ops, "once".into(), receipt(Outcome::Dispatching))
            })
            .await;
        std::fs::remove_dir_all(dir).unwrap();
        assert!(duplicate.is_err(), "a persisted ID must remain reserved");
        assert!(store.read(|ops| ops.contains_key("once")).await);
    }

    #[tokio::test]
    async fn incremental_ledger_migrates_restarts_and_leaves_other_files_alone() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(new_id().unwrap());
        let mut snapshot = BTreeMap::new();
        snapshot.insert("old", receipt(Outcome::Dispatching));
        atomic_write_private(
            &OperationStore::path(&dir),
            &serde_json::to_vec(&snapshot).unwrap(),
        )
        .unwrap();
        let mut legacy = BTreeMap::from([("previous".to_owned(), receipt(Outcome::Failed))]);
        let store = OperationStore::load_or_create(&dir, &mut legacy).unwrap();
        let old = OperationStore::record_path(&dir, "old");
        let unchanged = std::fs::File::open(&old).unwrap();
        assert_eq!(
            store.read(|m| m["old"].state.clone()).await,
            Outcome::Unknown
        );
        store
            .update_one("new", |ops| {
                reserve(ops, "new".into(), receipt(Outcome::Dispatching))
            })
            .await
            .unwrap();
        assert_eq!(
            std::fs::metadata(&old).unwrap().ino(),
            unchanged.metadata().unwrap().ino()
        );
        drop(store);
        let reopened = OperationStore::load_or_create(&dir, &mut legacy).unwrap();
        assert_eq!(reopened.read(|m| m.len()).await, 3);
        assert!(reopened
            .update_one("new", |ops| reserve(
                ops,
                "new".into(),
                receipt(Outcome::Dispatching)
            ))
            .await
            .is_err());
        assert_eq!(
            reopened.read(|m| m["new"].state.clone()).await,
            Outcome::Unknown
        );
        std::fs::write(old, b"corrupt").unwrap();
        assert!(OperationStore::load_or_create(&dir, &mut legacy).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn failed_disk_save_does_not_reserve_receipt() {
        let file = std::env::temp_dir().join(new_id().unwrap());
        std::fs::write(&file, b"not-a-directory").unwrap();
        let store = OperationStore::new_in_memory(file.clone());
        let result = store
            .update_one("once", |ops| {
                reserve(ops, "once".into(), receipt(Outcome::Dispatching))
            })
            .await;
        std::fs::remove_file(file).unwrap();
        assert!(result.is_err());
        assert!(store.read(BTreeMap::is_empty).await);
    }

    #[test]
    fn local_bridge_receipt_protocol() {
        for action in [
            json!({"begin":{"id":"cloud_demo","target":"host/status","scope":"local","digest":"a".repeat(64)}}),
            json!({"finish":{"id":"cloud_demo","state":"succeeded"}}),
            json!({"inspect":{"id":"cloud_demo","scope":"local"}}),
        ] {
            let frame = json!({"cmd":"control","action":action});
            let request: DaemonRequest = serde_json::from_value(frame.clone()).unwrap();
            assert_eq!(serde_json::to_value(request).unwrap(), frame);
        }
    }

    #[test]
    fn retained_receipts_and_queued_work_do_not_block_new_calls() {
        let mut ops = BTreeMap::<String, Receipt>::new();
        for i in 0..4096 {
            let mut r = receipt(Outcome::Succeeded);
            if i < 64 {
                r.result = Some(json!({"stdout":"ok"}));
            }
            ops.insert(format!("prior-{i}"), r);
        }
        let mut pending = receipt(Outcome::Waiting);
        pending.job = Some(Job {
            target: "local/check".into(),
            args: vec![],
            cwd: "/tmp".into(),
            providers: vec![],
        });
        for i in 0..70 {
            reserve(&mut ops, format!("queued-{i}"), pending.clone()).unwrap();
        }
        reserve(&mut ops, "next".into(), receipt(Outcome::Dispatching)).unwrap();
        assert_eq!(ops.len(), 4167);
        assert_eq!(ops["prior-0"].result.as_ref().unwrap()["stdout"], "ok");
        assert!(reserve(&mut ops, "prior-0".into(), receipt(Outcome::Dispatching)).is_err());
        assert!(reserve(&mut ops, "queued-69".into(), pending).is_err());
    }

    #[test]
    fn interrupted_dispatch_is_never_queued_again() {
        let mut ops = BTreeMap::<String, Receipt>::new();
        let r = receipt(Outcome::Dispatching);
        reserve(&mut ops, "once".into(), r.clone()).unwrap();
        recover(&mut ops);
        assert_eq!(ops["once"].state, Outcome::Unknown);
        assert!(reserve(&mut ops, "once".into(), r).is_err());
    }
    #[test]
    fn expiry_is_visible_before_maintenance() {
        let mut r = receipt(Outcome::Succeeded);
        r.result = Some(json!({"stdout":"synthetic"}));
        r.created -= DAY;
        assert!(r.report("old")["result"].is_null());
        r.state = Outcome::Waiting;
        assert_eq!(r.report("old")["status"], "expired");
        let ops = BTreeMap::from([("old".to_owned(), r)]);
        assert_eq!(
            receipt_page(&ops, None, None).unwrap()["recent"][0]["status"],
            "expired"
        );
    }

    #[test]
    fn expiry_erases_results_before_the_dispatch_fence() {
        let mut ops = BTreeMap::<String, Receipt>::new();
        let mut r = receipt(Outcome::Succeeded);
        r.result = Some(json!({"stdout":"synthetic"}));
        r.created -= DAY + 1;
        ops.insert("old".into(), r);
        prune(&mut ops);
        assert!(ops["old"].result.is_none());
        assert!(reserve(&mut ops, "old".into(), receipt(Outcome::Dispatching)).is_err());
        ops.get_mut("old").unwrap().created -= WEEK;
        prune(&mut ops);
        assert!(ops.is_empty());
    }
}
