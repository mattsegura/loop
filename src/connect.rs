// SPDX-License-Identifier: AGPL-3.0-only
//! Outbound Loop Connect transport. Only an approved computer credential can
//! participate. Account OAuth tokens are never accepted for enrollment or relay.
use crate::{
    auth,
    mcp::{
        self,
        actions::HostedApp,
        shell::{self, CONNECTION},
    },
    profiles::Profile,
};
use anyhow::{bail, ensure, Context, Result};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as URL},
    Engine,
};
use loop_pipe::{
    client::rpc_call,
    identity::{self, now_unix_secs},
    network::Action,
    probe,
    protocol::{DaemonData as Data, DaemonRequest as Req},
    state::sanitize_peer_name,
};
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    sync::{watch, Mutex, Notify, RwLock, Semaphore},
    time::sleep,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Device {
    id: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Pair {
    #[serde(default, rename = "networkOwner")]
    pub network_owner: Option<String>,
    device: Device,
    token: String,
    #[serde(rename = "callEnvelopeKey")]
    key: String,
}
// Do not register a second device while the companion owns a Cloud link.
// Read only the public pairing marker. The relay keeps its own keys and tokens.
fn check_pairing_owner(root: &Path) -> Result<()> {
    if auth::load_session(root).is_some_and(|s| s.paired_computer.is_some()) {
        bail!("Loop Core is already paired. No new computer was added.");
    }
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let relay = std::env::var_os("LOOP_RELAY_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("LOOP_HOME")
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|h| h.join(".loop")))
                .map(|dir| dir.join("relay"))
        });
    let hub = std::env::var_os("LOOP_HUB_DATA")
        .map(PathBuf::from)
        .or_else(|| {
            if cfg!(target_os = "macos") {
                home.as_ref()
                    .map(|h| h.join("Library/Application Support/Loop Hub"))
            } else {
                std::env::var_os("XDG_DATA_HOME")
                    .map(PathBuf::from)
                    .or_else(|| home.as_ref().map(|h| h.join(".local/share")))
                    .map(|dir| dir.join("loop-hub"))
            }
        });
    // A dashboard may set LOOP_HUB_DATA to its own private settings directory.
    // Always check the installed Hub too, even when that override is set.
    let installed = home.map(|h| if cfg!(target_os = "macos") {
        h.join("Library/Application Support/Loop Hub")
    } else {
        h.join(".local/share/loop-hub")
    });
    for dir in [relay, hub, installed].into_iter().flatten() {
        let bytes = match std::fs::read(dir.join("loop-connect.json")) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        let state: Value = serde_json::from_slice(&bytes)?;
        if state["deviceId"].is_string() {
            bail!("A Loop relay or local Hub is already paired. No new computer was added.");
        }
    }
    Ok(())
}

pub async fn pair_request(root: &Path) -> Result<Value> {
    check_pairing_owner(root)?;
    let key = identity::load_or_create_secret_key(root)?;
    let mut der = vec![0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0];
    der.extend_from_slice(key.public().as_bytes());
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
        STANDARD.encode(der)
    );
    let Data::Status(status) = rpc_call(root, &Req::Status).await? else {
        bail!("Start Loop Core before signing in")
    };
    ensure!(status.endpoint_id == key.public().to_string(), "Unexpected Core identity");
    let name = status.name;
    let owner = match rpc_call(root, &Req::Network { action: Action::Status }).await {
        Ok(Data::Network(n)) if n.solo_default => String::new(),
        Ok(Data::Network(n)) => {
            loop_pipe::transport::parse_endpoint_id(&n.owner_endpoint)?;
            n.owner_endpoint
        }
        Err(e) if e.to_string().contains("loop network create") => String::new(),
        _ => bail!("Cannot verify the existing Loop network"),
    };
    Ok(json!({
        "client_name":format!("Loop Core ({name})"), "loop_core":true, "pair_computer":true,
        "device_name":name, "device_platform":std::env::consts::OS, "device_public_key":pem,
        "network_owner":owner,
    }))
}

pub fn login_proof(root: &Path, code: &str, owner: &str) -> Result<String> {
    let key = identity::load_or_create_secret_key(root)?;
    let message = format!("loop-core-login-v1\n{code}\n{owner}");
    Ok(URL.encode(key.sign(message.as_bytes()).to_bytes()))
}

pub async fn logout(root: &Path, origin: &str, pair: Pair) -> Result<()> {
    let link = Link::new(
        root.to_owned(),
        origin.to_owned(),
        pair,
        identity::load_or_create_secret_key(root)?,
        Arc::new(Notify::new()),
    );
    link.request("/api/connect/core/logout", Some(json!({}))).await?;
    Ok(())
}

const MAX_CONCURRENT_RELAY_CALLS: usize = 8;
const MAX_QUEUED_RELAY_CALLS: usize = 32;
const MAX_RELAY_RESULT_BYTES: usize = 768 * 1024;
const CATALOG_REFRESH_INTERVAL: Duration = Duration::from_secs(300);
const CATALOG_RETRY_INTERVAL: Duration = Duration::from_secs(15);
const DISPATCH_CATALOG_COOLDOWN: Duration = Duration::from_secs(10);

struct CatalogState {
    last_catalog: Option<Instant>,
    last_fp: Option<String>,
    all_ready: bool,
}

impl Default for CatalogState {
    fn default() -> Self {
        Self {
            last_catalog: None,
            last_fp: None,
            all_ready: true,
        }
    }
}

#[derive(Clone)]
struct Link {
    root: PathBuf,
    origin: String,
    pair: Pair,
    key: Arc<iroh::SecretKey>,
    published: Arc<RwLock<HashMap<String, HostedApp>>>,
    exec_slots: Arc<Semaphore>,
    queue_slots: Arc<Semaphore>,
    target_changes: Arc<Notify>,
    catalog_lock: Arc<Mutex<()>>,
    last_dispatch_catalog_refresh: Arc<Mutex<Option<Instant>>>,
}

impl Link {
    fn new(
        root: PathBuf,
        origin: String,
        pair: Pair,
        key: iroh::SecretKey,
        target_changes: Arc<Notify>,
    ) -> Self {
        Self {
            root,
            origin,
            pair,
            key: Arc::new(key),
            published: Arc::new(RwLock::new(HashMap::new())),
            exec_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_RELAY_CALLS)),
            queue_slots: Arc::new(Semaphore::new(MAX_QUEUED_RELAY_CALLS)),
            target_changes,
            catalog_lock: Arc::new(Mutex::new(())),
            last_dispatch_catalog_refresh: Arc::new(Mutex::new(None)),
        }
    }
}
const NETWORK: &str = "/api/connect/core/network";
fn millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
impl Link {
    fn active(&self) -> bool {
        auth::load_session(&self.root).is_some_and(|s| {
            s.origin == self.origin
                && s.paired_computer
                    .is_some_and(|p| p.token == self.pair.token)
        })
    }
    async fn send_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<auth::HttpResponse> {
        ensure!(self.active(), "Session changed");
        let ts = millis().to_string();
        let sig = URL.encode(
            self.key
                .sign(format!("{method}\n{path}\n{ts}").as_bytes())
                .to_bytes(),
        );
        let res = auth::http_request(
            method,
            &format!("{}{path}", self.origin),
            &[
                ("Authorization", &format!("Bearer {}", self.pair.token)),
                ("X-Loop-Device-Ts", &ts),
                ("X-Loop-Device-Sig", &sig),
                ("Content-Type", "application/json"),
            ],
            body,
        )
        .await?;
        ensure!(self.active(), "Session changed");
        Ok(res)
    }
    async fn request(&self, path: &str, data: Option<Value>) -> Result<Value> {
        let method = if data.is_some() { "POST" } else { "GET" };
        let body = data.map(|v| v.to_string());
        let res = self.send_request(method, path, body.as_deref()).await?;
        ensure!(
            (200..300).contains(&res.status),
            "Loop Connect HTTP {}",
            res.status
        );
        Ok(serde_json::from_str(&res.body)?)
    }
    async fn respond_relay(&self, call_id: &str, payload: Value) {
        let body = payload.to_string();
        for attempt in 0..2 {
            if !self.active() {
                eprintln!("[loop] relay respond skipped for call {call_id}: session changed");
                return;
            }
            let retryable_err = match self
                .send_request("POST", "/api/connect/relay/respond", Some(&body))
                .await
            {
                Ok(res) if (200..300).contains(&res.status) => return,
                Ok(res) if res.status >= 500 => format!("HTTP {}", res.status),
                Ok(res) => {
                    eprintln!(
                        "[loop] relay respond failed for call {call_id}: HTTP {}",
                        res.status
                    );
                    return;
                }
                Err(err) => {
                    let msg = format!("{err:#}");
                    if msg == "Session changed" {
                        eprintln!("[loop] relay respond aborted for call {call_id}: {msg}");
                        return;
                    }
                    msg
                }
            };
            if attempt == 0 {
                eprintln!(
                    "[loop] relay respond transient failure for call {call_id} ({retryable_err}); retrying once"
                );
                sleep(Duration::from_millis(250)).await;
            } else {
                eprintln!(
                    "[loop] relay respond failed after retry for call {call_id}: {retryable_err}"
                );
            }
        }
    }
    async fn net(&self, action: Action) -> Result<Data> {
        ensure!(self.active(), "Session changed");
        rpc_call(&self.root, &Req::Network { action }).await
    }
    async fn sync(&self) -> Result<bool> {
        let me = self.key.public().to_string();
        let state = self.request(NETWORK, Some(json!({}))).await?;
        let owner = state["owner"].as_str().context("Missing owner")?;
        loop_pipe::transport::parse_endpoint_id(owner)?;
        ensure!(
            self.pair.network_owner.as_deref().is_none_or(|expected| expected == owner),
            "Network owner changed"
        );
        let mut network = self.net(Action::Status).await;
        let needs_enroll = match &network {
            Err(e) => {
                ensure!(
                    e.to_string().contains("loop network create"),
                    "Network status unavailable"
                );
                true
            }
            Ok(Data::Network(n)) => n.solo_default && n.owner_endpoint != owner,
            Ok(_) => false,
        };
        if needs_enroll {
            // A departed, removed or revoked endpoint never automatically rejoins.
            if state["joined"] == true || state["unavailable"] == true {
                return Ok(false);
            }
            if owner == me {
                network = self.net(Action::Create).await;
            } else if let Some(ticket) = state["ticket"].as_str() {
                let parsed = identity::decode_ticket(&ticket.replacen(
                    "loopnet1_",
                    identity::TICKET_PREFIX,
                    1,
                ))?;
                ensure!(
                    parsed.endpoint_id == owner && parsed.expires_at > now_unix_secs(),
                    "Unexpected invitation"
                );
                network = self
                    .net(Action::Join {
                        ticket: ticket.into(),
                    })
                    .await;
            } else {
                return Ok(false);
            }
        }
        let Data::Network(n) = network? else {
            bail!("Unexpected network reply")
        };
        ensure!(
            n.owner_endpoint == owner,
            "Existing My Loop belongs to a different owner"
        );
        if state["joined"] != true {
            self.request(NETWORK, Some(json!({"joined":true}))).await?;
        }
        if me == owner {
            for peer in state["waiting"].as_array().into_iter().flatten().take(32) {
                let id = peer["endpoint"].as_str().context("Missing endpoint")?;
                loop_pipe::transport::parse_endpoint_id(id)?;
                let short = identity::short_device_id(id);
                if n.members.contains_key(&short) {
                    continue;
                }
                let mut name =
                    sanitize_peer_name(peer["name"].as_str().unwrap_or_default(), &short);
                if n.members.values().any(|v| v == &name) {
                    name = short;
                }
                if let Ok(Data::Invite(i)) = self
                    .net(Action::InviteBound {
                        name,
                        endpoint: id.into(),
                    })
                    .await
                {
                    self.request(NETWORK, Some(json!({"to":id,"ticket":i.ticket})))
                        .await?;
                }
            }
        }
        Ok(true)
    }
    async fn target_fingerprint(&self) -> Result<String> {
        let targets = match rpc_call(&self.root, &Req::Targets).await? {
            Data::Targets(t) => serde_json::to_string(&t.targets).unwrap_or_default(),
            _ => String::new(),
        };
        let profile_sig = match Profile::active(&self.root, "hosted") {
            Ok(p) => {
                let grants_json = serde_json::to_vec(&p.scope.grants).unwrap_or_default();
                let grants_hash = identity::sha256_hex(&grants_json);
                format!(
                    "{}:{:?}:{:?}:{grants_hash}",
                    p.generation, p.scope.mode, p.scope.expires
                )
            }
            Err(_) => "revoked".to_string(),
        };
        Ok(format!("{profile_sig}|{targets}"))
    }
    async fn catalog(&self) -> Result<bool> {
        let _guard = self.catalog_lock.lock().await;
        let (all_ready, _) = self.catalog_inner().await?;
        Ok(all_ready)
    }
    async fn catalog_inner(&self) -> Result<(bool, Option<String>)> {
        // Capture fingerprint before reading entries so changes during probing trigger a follow-up push.
        let fp = self.target_fingerprint().await.ok();
        let Data::Status(st) = rpc_call(&self.root, &Req::Status).await? else {
            bail!("Loop is not running")
        };
        ensure!(
            st.endpoint_id == self.key.public().to_string(),
            "Unexpected daemon"
        );
        let entries = mcp::actions::hosted_catalog_entries(&self.root).await?;
        let all_ready = entries
            .iter()
            .all(|app| app.ready || app.kind != "mcp");
        let payload_tools: Vec<Value> = entries
            .iter()
            .map(|app| {
                let mut row = json!({
                    "id": app.conn_id,
                    "name": app.name,
                    "description": app.description,
                    "kind": app.cloud_kind,
                    "enabled": true,
                    "ready": app.ready,
                    "remoteAccess": "remote_auto",
                    "tools": app.tools,
                });
                if !app.instructions.is_empty() {
                    row["serverInstructions"] = json!(app.instructions);
                }
                if let Some(ref reason) = app.reason {
                    row["reason"] = json!(reason);
                }
                row
            })
            .collect();
        let has_shell = Profile::active(&self.root, "hosted").is_ok_and(|p| shell::allowed(&p));
        let capabilities =
            tokio::task::spawn_blocking(move || probe::probe_cached(has_shell)).await?;
        self.request(
            "/api/connect/device-catalog",
            Some(json!({
                "catalogComplete": true,
                "hostCapabilities": capabilities,
                "tools": payload_tools
            })),
        )
        .await?;
        let map: HashMap<String, HostedApp> = entries
            .into_iter()
            .map(|app| (app.conn_id.clone(), app))
            .collect();
        *self.published.write().await = map;
        Ok((all_ready, fp))
    }
    async fn refresh_catalog(&self, state: &Mutex<CatalogState>) -> Result<()> {
        let _guard = self.catalog_lock.lock().await;
        let fp = self.target_fingerprint().await.ok();
        let should_push = {
            let st = state.lock().await;
            let fp_changed = fp.is_some() && fp != st.last_fp;
            let retry_after = if st.all_ready {
                CATALOG_REFRESH_INTERVAL
            } else {
                CATALOG_RETRY_INTERVAL
            };
            fp_changed || st.last_catalog.is_none_or(|t| t.elapsed() >= retry_after)
        };
        if !should_push {
            return Ok(());
        }
        match self.catalog_inner().await {
            Ok((all_ready, pushed_fp)) => {
                let mut st = state.lock().await;
                st.last_catalog = Some(Instant::now());
                st.last_fp = pushed_fp.or(fp);
                st.all_ready = all_ready;
                Ok(())
            }
            Err(err) => {
                let mut st = state.lock().await;
                st.last_catalog = Some(Instant::now());
                st.all_ready = false;
                Err(err)
            }
        }
    }
    async fn live_catalog_snapshot(&self) -> Value {
        let published = self.published.read().await;
        let mut out = serde_json::Map::with_capacity(published.len());
        for (conn_id, app) in published.iter() {
            let tools: Vec<Value> = app
                .tools
                .iter()
                .filter_map(|t| t["name"].as_str().map(|s| json!(s)))
                .collect();
            out.insert(
                conn_id.clone(),
                json!({
                    "profiles": ["all"],
                    "remoteAccess": "remote_auto",
                    "tools": tools,
                }),
            );
        }
        Value::Object(out)
    }
    async fn refresh_catalog_for_dispatch(&self, reason: &str) {
        {
            let mut last = self.last_dispatch_catalog_refresh.lock().await;
            if last.is_some_and(|t| t.elapsed() < DISPATCH_CATALOG_COOLDOWN) {
                return;
            }
            *last = Some(Instant::now());
        }
        if let Err(err) = self.catalog().await {
            eprintln!("[loop] catalog refresh on dispatch ({reason}) failed: {err:#}");
        }
    }
    async fn dispatch(&self, c: &Value) -> std::result::Result<Value, DispatchError> {
        let call_id = c["callId"]
            .as_str()
            .ok_or_else(|| DispatchError::Ambiguous("missing callId in relay request".into()))?;
        let (conn_id, tool_name) = check_envelope(c, &self.pair)
            .map_err(|e| DispatchError::Ambiguous(format!("invalid call envelope: {e}")))?;
        let args = &c["arguments"];

        if conn_id == CONNECTION {
            let profile = Profile::active(&self.root, "hosted").map_err(|_| {
                DispatchError::BeforeStart("Cloud access is disabled on this computer.".into())
            })?;
            let shared = is_work_action(tool_name);
            if shared {
                if !shell::allowed(&profile) || !args.is_object() {
                    return Err(DispatchError::BeforeStart("Full owner access and object inputs required.".into()));
                }
            } else {
                shell::validate(&profile, tool_name, args)
                    .map_err(|e| DispatchError::BeforeStart(e.to_string()))?;
            }
            let start = self
                .request("/api/connect/relay/start", Some(json!({"callId":call_id})))
                .await
                .map_err(|e| DispatchError::Ambiguous(format!("could not confirm start with cloud: {e}")))?;
            if start["ok"] != true || !self.active() {
                return Err(DispatchError::Ambiguous(if !self.active() {
                    "device disconnected before start confirmation".into()
                } else {
                    start["error"]
                        .as_str()
                        .map(|s| format!("cloud rejected start confirmation: {s}"))
                        .unwrap_or_else(|| "cloud rejected start confirmation".into())
                }));
            }
            let result = if shared {
                run_work_action(&self.root, tool_name, args).await
            } else {
                let params = json!({"name":tool_name,"arguments":args});
                mcp::call(&self.root, "hosted", &params).await
            }.map_err(|e| DispatchError::PostRun(e.to_string()))?;
            if !self.active() {
                return Err(DispatchError::Ambiguous(
                    "device disconnected after running the computer action".into(),
                ));
            }
            return format_computer_tool_result(tool_name, result)
                .map_err(|e| DispatchError::PostRun(e.to_string()));
        }

        let mut app = self.published.read().await.get(conn_id).cloned();
        let needs_refresh = match &app {
            None => true,
            Some(a) => {
                a.kind == "mcp"
                    && !a
                        .tools
                        .iter()
                        .any(|t| t["name"].as_str() == Some(tool_name))
            }
        };
        if needs_refresh {
            let reason = if app.is_none() {
                "missing app"
            } else {
                "missing mcp tool"
            };
            self.refresh_catalog_for_dispatch(reason).await;
            app = self.published.read().await.get(conn_id).cloned();
        }
        let app = app.ok_or_else(|| {
            DispatchError::BeforeStart(format!("App \"{conn_id}\" is not available on this computer."))
        })?;

        let run_args = build_hosted_run_args(&app, tool_name, args)
            .map_err(|e| DispatchError::BeforeStart(e.to_string()))?;
        mcp::actions::validate_args("run", &run_args)
            .map_err(|e| DispatchError::BeforeStart(e.to_string()))?;
        // Cloud atomically changes 'delivered' to 'started' once. Never execute
        // on a retry, timeout or an unconfirmed start.
        let start = self
            .request("/api/connect/relay/start", Some(json!({"callId":call_id})))
            .await
            .map_err(|e| DispatchError::Ambiguous(format!("could not confirm start with cloud: {e}")))?;
        if start["ok"] != true || !self.active() {
            return Err(DispatchError::Ambiguous(if !self.active() {
                "device disconnected before start confirmation".into()
            } else {
                start["error"]
                    .as_str()
                    .map(|s| format!("cloud rejected start confirmation: {s}"))
                    .unwrap_or_else(|| "cloud rejected start confirmation".into())
            }));
        }
        let params = json!({"name":"run","arguments":run_args});
        let result = mcp::call(&self.root, "hosted", &params)
            .await
            .map_err(|e| DispatchError::Ambiguous(format!("local dispatch failed: {e}")))?;
        if !self.active() {
            return Err(DispatchError::Ambiguous(
                "device disconnected after running the action".into(),
            ));
        }
        format_hosted_tool_result(&app, result).map_err(|e| DispatchError::PostRun(e.to_string()))
    }
    async fn relay(&self) -> Result<bool> {
        let body = tokio::time::timeout(
            Duration::from_secs(12),
            self.request("/api/connect/relay/poll/v2?waitMs=4000", None),
        ).await.context("Loop poll timed out")??;
        let calls = body["calls"].as_array().context("Missing calls")?;
        let had_calls = !calls.is_empty();
        for c in calls.iter().take(8).cloned() {
            let Some(call_id) = c["callId"].as_str().map(str::to_owned) else {
                continue;
            };
            match c["kind"].as_str() {
                Some("catalog") => {
                    let result = self.live_catalog_snapshot().await;
                    self.respond_relay(&call_id, json!({"callId": call_id, "result": result}))
                        .await;
                    continue;
                }
                Some("publish_catalog") => {
                    let link = self.clone();
                    tokio::spawn(async move {
                        let answer = match link.catalog().await {
                            Ok(_) => json!({"callId": call_id, "result": {"ok": true}}),
                            Err(err) => {
                                eprintln!("[loop] publish_catalog failed: {err:#}");
                                json!({"callId": call_id, "error": format!("Could not refresh catalog: {err}")})
                            }
                        };
                        link.respond_relay(&call_id, answer).await;
                    });
                    continue;
                }
                Some("agent_catalog") => {
                    self.respond_relay(
                        &call_id,
                        json!({
                            "callId": call_id,
                            "result": {
                                "runners": [],
                                "deviceId": self.pair.device.id,
                                "platform": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
                            }
                        }),
                    )
                    .await;
                    continue;
                }
                Some(_) => {
                    self.respond_relay(
                        &call_id,
                        json!({
                            "callId": call_id,
                            "error": "Update Loop on this computer to do this."
                        }),
                    )
                    .await;
                    continue;
                }
                None => {}
            }
            let Ok(queue_permit) = self.queue_slots.clone().try_acquire_owned() else {
                self.respond_relay(
                    &call_id,
                    json!({
                        "callId": call_id,
                        "error": "This computer is busy running too many actions at once. Try again in a moment."
                    }),
                )
                .await;
                continue;
            };
            let link = self.clone();
            tokio::spawn(async move {
                let _queue_permit = queue_permit;
                let Ok(_exec_permit) = link.exec_slots.clone().acquire_owned().await else {
                    return;
                };
                let answer = match link.dispatch(&c).await {
                    Ok(result) => json!({"callId": call_id, "result": result}),
                    Err(DispatchError::BeforeStart(msg)) | Err(DispatchError::PostRun(msg)) => {
                        json!({"callId": call_id, "error": msg})
                    }
                    Err(DispatchError::Ambiguous(reason)) => json!({
                        "callId": call_id,
                        "error": format!("Loop Core could not confirm this action ({reason}). Check access, availability and the outcome before retrying.")
                    }),
                };
                link.respond_relay(&call_id, answer).await;
            });
        }
        Ok(had_calls)
    }
    async fn watch_target_changes(
        &self,
        synced: &watch::Receiver<bool>,
        catalog_state: &Mutex<CatalogState>,
    ) {
        loop {
            self.target_changes.notified().await;
            if !*synced.borrow() {
                continue;
            }
            if let Err(err) = self.refresh_catalog(catalog_state).await {
                eprintln!("[loop] catalog refresh after target change failed: {err:#}");
            }
        }
    }
    async fn run_loop(
        &self,
        synced_tx: &watch::Sender<bool>,
        catalog_state: &Mutex<CatalogState>,
        failures: &mut u32,
    ) -> Result<()> {
        let mut last_sync: Option<Instant> = None;
        let mut synced = false;
        loop {
            // A credential alone does not authorize exposing an unrelated solo
            // workspace while we wait for the owner's signed invitation.
            if !synced || last_sync.is_none_or(|t| t.elapsed() >= Duration::from_secs(15)) {
                synced = self.sync().await?;
                synced_tx.send_replace(synced);
                last_sync = Some(Instant::now());
                if !synced {
                    sleep(Duration::from_secs(5)).await;
                    continue;
                }
            }
            self.refresh_catalog(catalog_state).await?;
            let had_calls = self.relay().await?;
            *failures = 0;
            if !had_calls {
                sleep(Duration::from_millis(150)).await;
            }
        }
    }
    async fn run(&self, failures: &mut u32) -> Result<()> {
        let (synced_tx, synced_rx) = watch::channel(false);
        let catalog_state = Mutex::new(CatalogState::default());
        // Drive target-change refreshes alongside relay polling so changes push immediately
        // without cancelling an in-flight long poll or dropping its claimed calls.
        tokio::select! {
            res = self.run_loop(&synced_tx, &catalog_state, failures) => res,
            _ = self.watch_target_changes(&synced_rx, &catalog_state) => Ok(()),
        }
    }
}

enum DispatchError {
    BeforeStart(String),
    PostRun(String),
    Ambiguous(String),
}

fn build_hosted_run_args(app: &HostedApp, tool_name: &str, args: &Value) -> Result<Value> {
    let obj = args.as_object();
    if app.kind == "mcp" {
        if !app.tools.iter().any(|t| t["name"].as_str() == Some(tool_name)) {
            let names: Vec<&str> = app
                .tools
                .iter()
                .filter_map(|t| t["name"].as_str())
                .take(20)
                .collect();
            if names.is_empty() {
                bail!("Unknown action \"{tool_name}\" on \"{}\".", app.name);
            }
            bail!(
                "Unknown action \"{tool_name}\" on \"{}\". Available actions: {}.",
                app.name,
                names.join(", ")
            );
        }
        let input = if args.is_object() {
            args.clone()
        } else {
            json!({})
        };
        return Ok(json!({
            "app": app.app_id,
            "action": tool_name,
            "input": input,
        }));
    }
    if matches!(app.kind.as_str(), "tcp" | "unix") {
        ensure!(
            tool_name == "request",
            "Unknown action \"{tool_name}\" on \"{}\". Use \"request\".",
            app.name
        );
        let mut out = serde_json::Map::new();
        out.insert("app".into(), json!(app.app_id));
        if let Some(map) = obj {
            for k in ["method", "path", "headers", "body"] {
                if let Some(v) = map.get(k) {
                    if !v.is_null() {
                        out.insert(k.into(), v.clone());
                    }
                }
            }
        }
        return Ok(Value::Object(out));
    }
    let raw_args: Vec<String> = match obj.and_then(|m| m.get("args")) {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("Invalid \"args\": every entry must be a string."))?;
                out.push(s.to_owned());
            }
            out
        }
        Some(_) => bail!("Invalid \"args\": expected an array of strings."),
    };
    let argv = if !app.subcommands.is_empty() {
        ensure!(
            app.subcommands.iter().any(|s| s == tool_name),
            "Unknown action \"{tool_name}\" on \"{}\". Allowed actions: {}.",
            app.name,
            app.subcommands.join(", ")
        );
        let mut v = Vec::with_capacity(1 + raw_args.len());
        v.push(tool_name.to_string());
        v.extend(raw_args);
        v
    } else {
        ensure!(
            tool_name == "run",
            "Unknown action \"{tool_name}\" on \"{}\". Use \"run\".",
            app.name
        );
        ensure!(
            app.allow_args || raw_args.is_empty(),
            "This command takes no arguments."
        );
        raw_args
    };
    Ok(json!({
        "app": app.app_id,
        "args": argv,
    }))
}

// These actions share the same signed owner-only computer boundary as file
// access. They cannot be invoked via an app name or a guest profile.
fn is_work_action(name: &str) -> bool {
    matches!(name, "work" | "next_check")
}

async fn run_work_action(root: &std::path::Path, name: &str, args: &Value) -> Result<Value> {
    let profile = Profile::active(root, "hosted")?;
    ensure!(shell::allowed(&profile), "Full owner access required");
    match name {
        "work" => mcp::trusted_work(root, "hosted", args.clone()).await,
        "next_check" => crate::reason::analyze(args),
        _ => bail!("Unknown work action"),
    }
}

fn relay_outcome(result: &Value) -> Value {
    json!({
        "status": result["status"],
        "code": result["code"],
        "nextStep": result["nextStep"],
    })
}

fn format_computer_tool_result(tool_name: &str, result: Value) -> Result<Value> {
    let is_error = result["ok"] == false;
    let mut outcome = relay_outcome(&result);
    if tool_name == "write_file" && result["verification"].is_object() {
        outcome["verification"] = result["verification"].clone();
    }
    let mut formatted = match tool_name {
        _ if is_error && result["error"].is_string() => json!({
            "content": [{"type":"text","text":result["error"]}], "isError": true
        }),
        // A background job has no stdout/stderr to print: its state is the answer.
        _ if matches!(tool_name, "job" | "stop_job") || result["background"] == true => json!({
            "content":[{"type":"text","text":result.to_string()}], "isError":is_error
        }),
        "work" | "next_check" => json!({
            "content":[{"type":"text","text":result.to_string()}],
            "structuredContent":result, "isError":is_error
        }),
        "read_file" => {
            let content = result["content"].as_str().unwrap_or("");
            let text = if result["truncated"] == true {
                format!("{content}\n[output truncated at 256 KiB]")
            } else {
                content.to_string()
            };
            json!({ "content": [{ "type": "text", "text": text }], "isError": is_error })
        }
        "write_file" => {
            let path = result["path"].as_str().unwrap_or("");
            let bytes = result["bytesWritten"].as_u64().unwrap_or(0);
            let verb = if result["append"] == true { "Appended" } else { "Wrote" };
            json!({
                "content": [{ "type": "text", "text": format!("{verb} {bytes} bytes to {path}.") }],
                "isError": is_error,
            })
        }
        _ => format_cli_result(result, is_error),
    };
    if formatted.get("structuredContent").is_none() {
        formatted["structuredContent"] = outcome;
    } else if !is_work_action(tool_name) {
        formatted["_meta"] = json!({"loop/outcome":outcome});
    }
    let size = formatted.to_string().len();
    ensure!(
        size <= MAX_RELAY_RESULT_BYTES,
        "Action completed, but the response exceeded the 768 KiB relay limit. Narrow the query or request less output."
    );
    Ok(formatted)
}

fn format_cli_result(result: Value, is_error: bool) -> Value {
    let stdout = result["stdout"].as_str().unwrap_or("").trim_end();
    let stderr = result["stderr"].as_str().unwrap_or("").trim_end();
    let err = result["error"].as_str().unwrap_or("").trim();
    let mut parts: Vec<String> = Vec::new();
    if !err.is_empty() {
        parts.push(err.to_string());
    }
    if !stdout.is_empty() {
        parts.push(stdout.to_string());
    }
    if !stderr.is_empty() {
        parts.push(if parts.is_empty() {
            stderr.to_string()
        } else {
            format!("[stderr]\n{stderr}")
        });
    }
    let mut notes: Vec<String> = Vec::new();
    if result["timedOut"] == true {
        notes.push("[timed out]".into());
    }
    if result["truncated"] == true {
        notes.push("[output truncated at 256 KiB]".into());
    }
    if is_error && !parts.is_empty() {
        if let Some(code) = result["exitCode"].as_i64() {
            if code != 0 {
                notes.push(format!("[exit code {code}]"));
            }
        }
    }
    let suffix = if notes.is_empty() {
        String::new()
    } else {
        format!("\n{}", notes.join(" "))
    };
    let text = if parts.is_empty() {
        if is_error {
            let tail = if notes.is_empty() {
                String::new()
            } else {
                format!(" {}", notes.join(" "))
            };
            format!(
                "Command exited with code {}.{}",
                result["exitCode"].as_i64().unwrap_or(1),
                tail
            )
        } else {
            format!("(completed with no output){suffix}")
        }
    } else {
        format!("{}{suffix}", parts.join("\n"))
    };
    json!({
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    })
}

fn format_hosted_tool_result(app: &HostedApp, result: Value) -> Result<Value> {
    let is_error = result["ok"] == false;
    let outcome = relay_outcome(&result);
    let mut formatted = if is_error && result["error"].is_string() {
        json!({"content":[{"type":"text","text":result["error"]}],"isError":true})
    } else if app.kind == "mcp" {
        let content = if result["content"].is_array() {
            result["content"].clone()
        } else {
            json!([{"type": "text", "text": result.to_string()}])
        };
        let mut out = json!({ "content": content, "isError": is_error });
        if !result["structuredContent"].is_null() {
            out["structuredContent"] = result["structuredContent"].clone();
        }
        out
    } else if matches!(app.kind.as_str(), "tcp" | "unix") {
        let status = result["httpStatus"].as_u64().unwrap_or(200);
        let body = result["body"].as_str().unwrap_or("");
        let truncated = if result["truncated"] == true { " (truncated)" } else { "" };
        json!({
            "content": [{"type": "text", "text": format!("HTTP {status}{truncated}\n\n{body}")}],
            "isError": is_error,
        })
    } else {
        format_cli_result(result, is_error)
    };
    if formatted.get("structuredContent").is_none() {
        formatted["structuredContent"] = outcome;
    } else {
        formatted["_meta"] = json!({"loop/outcome":outcome});
    }
    let size = formatted.to_string().len();
    ensure!(
        size <= MAX_RELAY_RESULT_BYTES,
        "Action completed, but the response exceeded the 768 KiB relay limit. Narrow the query or request less output."
    );
    Ok(formatted)
}

fn is_valid_core_conn_id(id: &str) -> bool {
    id.starts_with("core_")
        && id.len() > 5
        && id.len() <= 100
        && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn check_envelope<'a>(c: &'a Value, p: &Pair) -> Result<(&'a str, &'a str)> {
    let conn_id = c["connId"].as_str().context("Missing connection")?;
    let name = c["toolName"].as_str().context("Missing action")?;
    let (encoded, sig) = c["envelope"]
        .as_str()
        .and_then(|e| e.split_once('.'))
        .context("Missing signed envelope")?;
    ensure!(
        !p.key.is_empty() && !p.token.is_empty(),
        "Missing pairing credentials"
    );
    hmac::verify(
        &hmac::Key::new(hmac::HMAC_SHA256, p.key.as_bytes()),
        encoded.as_bytes(),
        &URL.decode(sig)?,
    )
    .map_err(|_| anyhow::anyhow!("Invalid relay signature"))?;
    let v: Value = serde_json::from_slice(&URL.decode(encoded)?)?;
    let conn_ok = if conn_id == CONNECTION {
        v["profile"] == "all" && v["caller"]["ownerFullAccess"] == true
            && (shell::is_tool(name) || is_work_action(name))
    } else if is_valid_core_conn_id(conn_id) {
        v["profile"].as_str().is_some_and(|s| !s.trim().is_empty())
    } else {
        false
    };
    let access_ok = v["effectiveAccess"] == "remote_auto"
        || (v["effectiveAccess"] == "ask_approval" && v["ownerApproved"] == true);
    ensure!(
        v["v"] == 2
            && v["kind"] == "tool_call"
            && c.get("kind").is_none()
            && v["deviceId"] == p.device.id
            && (v.get("callId").is_none() || v["callId"] == c["callId"])
            && v["connId"] == conn_id
            && v["toolName"] == name
            && conn_ok
            && matches!(
                v["caller"]["kind"].as_str(),
                Some("owners_agent" | "owner_session" | "owner_click")
            )
            && v["caller"]["lowTrust"] != true
            && access_ok
            && v["exp"].as_u64().is_some_and(|t| t > millis())
            && v["iat"].as_u64().is_some_and(|t| t <= millis() + 30000),
        "Relay outside signed grant"
    );
    Ok((conn_id, name))
}
async fn watch_session(root: PathBuf, origin: String, token: String) {
    while auth::load_session(&root).is_some_and(|s| {
        s.origin == origin
            && s.paired_computer
                .is_some_and(|p| p.token == token)
    }) {
        sleep(Duration::from_millis(300)).await;
    }
}

// macOS can suspend monotonic timers during sleep. Check wall time separately
// so a stale curl poll (kill_on_drop) or reconnect delay cannot hold up wake.
async fn woke_from_sleep() {
    let mut previous = millis();
    loop {
        sleep(Duration::from_millis(750)).await;
        let now = millis();
        if now.saturating_sub(previous) > 10_000 {
            return;
        }
        previous = now;
    }
}

async fn maintain_link(link: &Link) {
    let mut failures = 0;
    loop {
        // Each restart checks network ownership and republishes the catalog
        // before taking new work. Keep concurrency limits across reconnects.
        tokio::select! {
            result = link.run(&mut failures) => {
                if let Err(e) = result {
                    eprintln!("Loop could not reach the cloud: {e}");
                }
            }
            _ = woke_from_sleep() => {
                failures = 0;
                continue;
            }
        }
        let delay = (500_u64 << failures.min(6)).min(30_000);
        failures = failures.saturating_add(1);
        tokio::select! {
            _ = sleep(Duration::from_millis(delay + millis() % 251)) => {}
            _ = woke_from_sleep() => failures = 0,
        }
    }
}

pub async fn serve(root: PathBuf, target_changes: Arc<Notify>) {
    loop {
        if let Some(session) = auth::load_session(&root) {
            if let Some(pair) = session.paired_computer {
                if let Ok(key) = identity::load_or_create_secret_key(&root) {
                    let link = Link::new(
                        root.clone(),
                        session.origin,
                        pair,
                        key,
                        target_changes.clone(),
                    );
                    tokio::select! {
                        _ = maintain_link(&link) => {}
                        _ = watch_session(root.clone(), link.origin.clone(), link.pair.token.clone()) => {}
                    }
                    continue;
                }
            }
        }
        sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn paired_owner_work_uses_same_store_and_revocation_blocks_access() {
        let root = std::env::temp_dir().join(format!("loop-work-relay-{}", loop_pipe::identity::hex_encode(&loop_pipe::identity::random_bytes::<10>().unwrap())));
        loop_pipe::sys::ensure_private_dir(&root).unwrap();
        let request = json!({"action":"remember","revision":0,"project":"case","key":"units","text":"meters","source":"fixture"});
        let saved = run_work_action(&root,"work",&request).await.unwrap();
        assert_eq!(saved["revision"],1);
        let query = json!({"action":"recall","project":"case"});
        let r = crate::work::execute(&root,"local",query.clone()).unwrap();
        assert_eq!(r["facts"]["units"]["text"],"meters");
        let reply=format_computer_tool_result("work",r).unwrap();
        assert_eq!(reply["structuredContent"]["revision"],1);
        let verified = format_computer_tool_result("write_file",json!({"ok":true,"verification":{"verified":true}})).unwrap();
        assert_eq!(verified["structuredContent"]["verification"]["verified"],true);
        crate::profiles::revoke_agent(&root,"hosted").unwrap();
        assert!(run_work_action(&root,"work",&query).await.is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn relay_authority_is_bound_to_device_action_and_current_grant() {
        let pair = Pair {
            network_owner: None,
            device: Device {
                id: "device1".into(),
            },
            token: "example".into(),
            key: "synthetic-fixture".into(),
        };
        let claims = json!({"v":2,"kind":"tool_call","deviceId":"device1","connId":"loop_core","toolName":"exec","caller":{"kind":"owners_agent","ownerFullAccess":true},"profile":"all","effectiveAccess":"remote_auto","iat":millis(),"exp":millis()+10000});
        let make = |claim: &Value| {
            let payload = URL.encode(claim.to_string());
            let tag = hmac::sign(
                &hmac::Key::new(hmac::HMAC_SHA256, pair.key.as_bytes()),
                payload.as_bytes(),
            );
            json!({"toolName":claim["toolName"],"connId":claim["connId"],"envelope":format!("{}.{}",payload,URL.encode(tag.as_ref()))})
        };
        let mut good = make(&claims);
        assert_eq!(check_envelope(&good, &pair).unwrap(), ("loop_core", "exec"));
        for name in ["work", "next_check"] {
            let mut work = claims.clone();
            work["toolName"] = json!(name);
            assert_eq!(check_envelope(&make(&work), &pair).unwrap(), ("loop_core", name));
            work["caller"]["ownerFullAccess"] = json!(false);
            assert!(check_envelope(&make(&work), &pair).is_err());
            work["caller"] = json!({"kind":"guests_agent","ownerFullAccess":true});
            assert!(check_envelope(&make(&work), &pair).is_err());
        }
        good["toolName"] = json!("run");
        assert!(check_envelope(&good, &pair).is_err());
        for (field, value) in [
            ("profile", json!("restricted")),
            ("caller", json!({"kind":"owners_agent"})),
            ("caller", json!({"kind":"guests_agent","ownerFullAccess":true})),
            ("toolName", json!("run")),
            ("exp", json!(0)),
            ("deviceId", json!("elsewhere")),
            ("effectiveAccess", json!("local_only")),
            ("caller", json!({"kind":"guests_agent"})),
            ("caller", json!({"kind":"owners_agent","lowTrust":true})),
        ] {
            let mut altered = claims.clone();
            altered[field] = value;
            assert!(check_envelope(&make(&altered), &pair).is_err());
        }

        // Per-app Core connections allow custom Profiles and owner-approved ask_approval.
        let app_claims = json!({"v":2,"kind":"tool_call","deviceId":"device1","connId":"core_composio","toolName":"run","caller":{"kind":"owners_agent"},"profile":"work","effectiveAccess":"ask_approval","ownerApproved":true,"iat":millis(),"exp":millis()+10000});
        assert_eq!(check_envelope(&make(&app_claims), &pair).unwrap(), ("core_composio", "run"));
        let mut unapproved = app_claims.clone();
        unapproved["ownerApproved"] = json!(false);
        assert!(check_envelope(&make(&unapproved), &pair).is_err());
    }
}
