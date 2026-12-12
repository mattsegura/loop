//! The local controller owns the operation ledger. Reserve on disk before dispatch.
//! A missing reply never grants permission to repeat a dispatched operation.
use crate::{
    capability::{access, Manifest},
    client::rpc_call,
    daemon::SharedDaemon,
    identity::{
        atomic_write_private, hex_encode, now_unix_secs, random_bytes, sha256_hex, short_device_id,
    },
    protocol::{DaemonData, DaemonReply, DaemonRequest, MapReplyData},
    state::{validate_target_name, NodeState},
};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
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
    fn report(&self, id: &str) -> Value {
        json!({"operationId":id,"status":self.state,"target":self.target,"created":self.created,
            "result":self.result,"nextStep":match self.state{
                Outcome::Unknown|Outcome::Dispatching=>"Check the provider before attempting another operation. This ID cannot be dispatched again.",
                Outcome::Waiting=>"Keep this controller running. Check the provider with loop doctor or cancel the job.",
                _=>"No further dispatch for this operation ID."}})
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Add {
        manifest: Box<Manifest>,
        check: bool,
    },
    Access,
    Describe {
        name: String,
        capability: crate::capability::Capability,
    },
    Begin {
        id: String,
        digest: String,
        target: String,
        scope: String,
    },
    Finish {
        id: String,
        state: Outcome,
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
fn valid_id(id: &str) -> Result<()> {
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

    pub(crate) fn load_or_create(
        data_dir: &Path,
        migrated: &mut BTreeMap<String, Receipt>,
    ) -> Result<Self> {
        let path = Self::path(data_dir);
        let mut map: BTreeMap<String, Receipt> = if path.exists() {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("Failed to read {}", path.display()))?;
            serde_json::from_str(&raw)
                .with_context(|| format!("Failed to parse {}", path.display()))?
        } else {
            BTreeMap::new()
        };
        let legacy = std::mem::take(migrated);
        let mut dirty = !legacy.is_empty();
        for (id, r) in legacy {
            map.entry(id).or_insert(r);
        }
        if recover(&mut map) {
            dirty = true;
        }
        if dirty {
            let bytes = serde_json::to_vec(&map)?;
            atomic_write_private(&path, &bytes)?;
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

    pub(crate) async fn update<T>(
        &self,
        f: impl FnOnce(&mut BTreeMap<String, Receipt>) -> Result<T>,
    ) -> Result<T> {
        let _tx = self.write_tx.lock().await;
        let mut staged = {
            let guard = self.ops.read().await;
            guard.clone()
        };
        let out = f(&mut staged)?;

        let path = Self::path(&self.data_dir);
        let staged = tokio::task::spawn_blocking(move || -> Result<BTreeMap<String, Receipt>> {
            let bytes = serde_json::to_vec(&staged)?;
            atomic_write_private(&path, &bytes)?;
            Ok(staged)
        })
        .await
        .context("Operations save worker panicked")??;

        let mut guard = self.ops.write().await;
        *guard = staged;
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
    let recent = remaining
        .iter()
        .take(PAGE)
        .map(|(id, r)| json!({"id":id,"target":r.target,"created":r.created,"status":r.state}))
        .collect::<Vec<_>>();
    let mut report = json!({"recent":recent});
    if remaining.len() > PAGE {
        report["nextAfter"] = json!(remaining[PAGE - 1].0);
    }
    Ok(report)
}

pub(crate) async fn handle(s: &SharedDaemon, action: Action) -> Result<Value> {
    let me = s.transport.endpoint_id();
    let filter = match &action {
        Action::ScopedCancel { scope, .. } => Some(scope.clone()),
        _ => None,
    };
    match action {
        Action::Access => Ok(s
            .store
            .read(|st| json!({"device":st.name,"access":access(st)}))
            .await),
        Action::Describe {
            name,
            mut capability,
        } => {
            capability.validate(&name)?;
            s.store
                .update(|st| {
                    ensure!(st.targets.contains_key(&name), "Expose the target first");
                    st.capabilities.insert(name.clone(), capability.clone());
                    Ok(json!({"target":name,"capability":capability}))
                })
                .await
        }
        Action::Add {
            mut manifest,
            check,
        } => {
            let target = manifest.validate()?;
            let preview = |st: &NodeState| -> Result<Value> {
                ensure!(
                    !st.targets.contains_key(&manifest.name),
                    "Name already in use. Choose another name."
                );
                let visible = st
                    .peers
                    .values()
                    .filter(|p| crate::whitelist::peer_may_access_target(p, &target))
                    .map(|p| p.name.clone())
                    .collect::<Vec<_>>();
                Ok(json!({
                    "name":manifest.name, "checked":true, "installed":!check,
                    "visibleTo":visible, "capability":manifest.capability,
                    "description":manifest.description
                }))
            };
            if check {
                return s.store.read(preview).await;
            }
            s.store
                .update(|st| {
                    let report = preview(st)?;
                    st.capabilities
                        .insert(manifest.name.clone(), manifest.capability.clone());
                    st.targets.insert(manifest.name.clone(), target.clone());
                    Ok(report)
                })
                .await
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
        } => {
            s.ops
                .update(|ops| {
                    let r = Receipt {
                        digest,
                        target,
                        scope,
                        created: now_unix_secs(),
                        state: Outcome::Dispatching,
                        job: None,
                        candidates: vec![],
                        result: None,
                    };
                    reserve(ops, id, r)
                })
                .await
        }
        Action::Submit { id, job, scope } => {
            ensure!(
                serde_json::to_vec(&job)?.len() <= 16384 && Path::new(&job.cwd).is_absolute(),
                "Job exceeds 16 KiB or has an invalid working directory"
            );
            let (providers, name) = if job.providers.is_empty() {
                let (p, n) = job
                    .target
                    .split_once('/')
                    .context("Use provider/target or specify --providers for a capability ID")?;
                (vec![p.to_owned()], n)
            } else {
                (job.providers.clone(), job.target.as_str())
            };
            ensure!(
                validate_target_name(name)? == name,
                "Use a lowercase target or capability ID"
            );
            let digest = digest(&job)?;
            let candidates = s
                .store
                .read(|st| -> Result<Vec<Candidate>> {
                    let mut candidates = Vec::new();
                    for provider in providers {
                        if provider == "local" || provider == st.name {
                            candidates.push(Candidate {
                                id: me.clone(),
                                name: st.name.clone(),
                            });
                        } else {
                            let id = st.find_peer_id(&provider)?;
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
                    Ok(candidates)
                })
                .await?;
            s.ops
                .update(|ops| {
                    let r = Receipt {
                        digest,
                        target: job.target.clone(),
                        scope,
                        created: now_unix_secs(),
                        state: Outcome::Waiting,
                        job: Some(job),
                        candidates,
                        result: None,
                    };
                    reserve(ops, id, r)
                })
                .await
        }
        Action::Cancel { id } | Action::ScopedCancel { id, .. } => {
            s.ops
                .update(|ops| {
                    let r = ops
                        .get_mut(&id)
                        .filter(|r| filter.as_ref().is_none_or(|f| f == &r.scope))
                        .context("Unknown job")?;
                    ensure!(
                        r.state == Outcome::Waiting,
                        "Only waiting jobs can be cancelled"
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

async fn finish(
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
        .update(|ops| {
            let r = ops.get_mut(id).context("Unknown operation")?;
            ensure!(
                r.state == Outcome::Dispatching,
                "Operation is no longer running"
            );
            r.state = state;
            r.result = result;
            Ok(r.report(id))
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
    if !Path::new(&job.cwd).is_dir() {
        s.ops
            .update(|ops| {
                let current = ops.get_mut(id).context("Job expired")?;
                ensure!(
                    current.state == Outcome::Waiting
                        && current.digest == r.digest
                        && current.created == r.created,
                    "Job no longer pending"
                );
                current.state = Outcome::Failed;
                current.job = None;
                current.candidates.clear();
                current.result = Some(json!({"error": "Working directory no longer exists"}));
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
                    && t.machine == p.name
                    && if job.providers.is_empty() {
                        job.target.split_once('/').is_some_and(|(_, n)| n == t.name)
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
            .update(|ops| {
                let current = ops.get_mut(id).context("Job expired")?;
                ensure!(
                    current.state == Outcome::Waiting
                        && current.digest == r.digest
                        && current.created == r.created
                        && now_unix_secs() < current.created + DAY,
                    "Job no longer pending"
                );
                current.state = Outcome::Dispatching;
                current.target = t.target.clone();
                current.job = None;
                current.candidates.clear();
                Ok(())
            })
            .await?;
        // Never switch providers after this point, including on timeout or a dropped stream.
        let (state, result) = match crate::daemon::run_capture_internal(
            s,
            target,
            job.args.clone(),
            Some(job.cwd.clone()),
            false,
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
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let now = now_unix_secs();
        let cleanup = s
            .ops
            .read(|ops| {
                ops.values().any(|r| {
                    now >= r.created + WEEK
                        || ((r.job.is_some() || r.result.is_some()) && now >= r.created + DAY)
                })
            })
            .await;
        if cleanup {
            let _ = s
                .ops
                .update(|ops| {
                    prune(ops);
                    Ok(())
                })
                .await;
        }
        let waiting = s
            .ops
            .read(|ops| {
                ops.iter()
                    .filter(|(_, r)| r.state == Outcome::Waiting)
                    .map(|(id, r)| (id.clone(), r.clone()))
                    .collect::<Vec<_>>()
            })
            .await;
        // Limit concurrency without letting one sleeping peer stall unrelated work.
        let mut tasks = tokio::task::JoinSet::new();
        for (id, r) in waiting {
            if tasks.len() >= 4 {
                let _ = tasks.join_next().await;
            }
            let shared = s.clone();
            tasks.spawn(async move {
                if let Err(e) = dispatch(&shared, &id, &r).await {
                    eprintln!("[loop] queue: {e}");
                }
            });
        }
        while tasks.join_next().await.is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn receipt(state: Outcome) -> Receipt {
        Receipt {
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
