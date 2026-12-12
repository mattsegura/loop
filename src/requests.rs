//! Universal request lifecycle: one wire protocol and owner decision model for
//! both open requests and targeted capability requests (fixed or schema-typed).
//! The peer can only discover, submit, check, and cancel its own requests.
//! Owner fulfillment decisions are strictly local and never appear on the peer wire.
use crate::{
    capability::Capability,
    client::{read_run_capture, rpc_call},
    contract::MAX_INPUT,
    daemon::{extension_snapshot_for_target, spawn_outbound_acceptor, SharedDaemon},
    hooks::HookContext,
    identity::{now_unix_secs, short_device_id},
    operations::{digest, new_id, valid_id},
    protocol::{
        b64_encode, read_json_line, write_json_line, DaemonData, DaemonRequest, PeerRequest,
        PeerResponse, RunClientMsg,
    },
    router::{load_scope_for_cwd, resolve_command, ResolvedRoute},
    state::{Execution, Grant, NodeState, PeerStatus},
};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::BufReader,
    sync::{watch, Mutex},
};

const MAX_TEXT_INPUT: usize = 4096;
const MAX_RESULT_BYTES: usize = 16384;
const MAX_CONTRACT_OUTPUT: usize = 65536;

/// Unified peer-to-peer request protocol (4 verbs).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Query {
    /// Discover requestable capabilities (with schemas & trust tiers) and open-request opt-in.
    List,
    /// Submit an open request (`target: None`) or a targeted capability request (`target: Some`).
    Submit {
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input: Option<Value>,
    },
    /// Check status and retained result for a previously submitted operation ID.
    Status {
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
    },
    /// Cancel a waiting request before commitment.
    Cancel {
        id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
    },
}

/// Owner fulfillment options for a waiting request.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Fulfillment {
    /// Deliver a manual text answer or the output of an owner-run external integration (e.g. Cloud).
    /// Grants no standing access and never auto-executes from requester text.
    Text {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<String>,
    },
    /// Execute a local ScopedAction capability with owner-reviewed input to fulfill an open request.
    /// Optionally publishes an offer or grants bounded future access in the same decision.
    RunCapability {
        target: String,
        input: Value,
        #[serde(default)]
        also_offer: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<Limit>,
    },
    /// Directly fulfill an open request by offering or granting a local ScopedAction capability
    /// without requiring a text reply first.
    ShareCapability {
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<Limit>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    /// Approve a targeted capability request: run once (`limit: None`), or run/grant with a budget.
    ApproveTarget {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<Limit>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Remote {
        peer: String,
        cwd: String,
        query: Query,
    },
    AllowOpen {
        peer: String,
        enabled: bool,
    },
    Fulfill {
        ticket: String,
        fulfillment: Fulfillment,
    },
    Decline {
        ticket: String,
    },
    Publish {
        peer: String,
        target: String,
    },
    Hide {
        peer: String,
        target: String,
    },
    Inbox,
    Review {
        ticket: String,
    },
    Manage {
        peer: String,
        target: String,
        change: Change,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Pause,
    Resume,
    Revoke,
    Reduce(u32),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limit {
    pub uses: u32,
    pub seconds: u64,
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Inbox {
    #[serde(
        default,
        alias = "receiving",
        skip_serializing_if = "BTreeSet::is_empty"
    )]
    accept_open: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sent: Vec<Sent>,
    offers: BTreeMap<String, Offer>,
    entries: BTreeMap<String, Entry>,
}

impl Inbox {
    pub(crate) fn empty(&self) -> bool {
        self.sent.is_empty()
            && self.accept_open.is_empty()
            && self.offers.is_empty()
            && self.entries.is_empty()
    }
}

/// Owner-only recovery index for all outgoing requests (open and targeted).
/// Stores destination, target name, ID, and last observed state—never private payloads or replies.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Sent {
    peer: String,
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    created: u64,
    status: Status,
}

async fn remember(
    s: &SharedDaemon,
    peer: &str,
    id: &str,
    target: Option<&str>,
    status: Option<Status>,
) -> Result<()> {
    s.store
        .update_runtime_if(|st| {
            let sent = &mut st.inbox.sent;
            if let Some(row) = sent
                .iter_mut()
                .find(|r| r.peer == peer && r.id == id && r.target.as_deref() == target)
            {
                if let Some(new) = status {
                    if row.status != new
                        && matches!(
                            row.status,
                            Status::Waiting | Status::Dispatching | Status::Unknown
                        )
                    {
                        row.status = new;
                        return Ok((true, ()));
                    }
                }
                return Ok((false, ()));
            }
            if status.is_some() {
                return Ok((false, ()));
            }
            sent.insert(
                0,
                Sent {
                    peer: peer.into(),
                    id: id.into(),
                    target: target.map(str::to_owned),
                    created: now_unix_secs(),
                    status: Status::Unknown,
                },
            );
            sent.truncate(256);
            Ok((true, ()))
        })
        .await
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Offer {
    peer: String,
    target: String,
    pin: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Waiting,
    Fulfilled,
    Declined,
    Expired,
    Cancelled,
    Changed,
    Granted,
    Dispatching,
    Succeeded,
    Failed,
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Entry {
    peer: String,
    #[serde(default, alias = "person")]
    open: bool,
    target: String,
    offer: String,
    operation: String,
    intent: String,
    created: u64,
    execute: bool,
    input: Option<Value>,
    status: Status,
    result: Option<Value>,
    limit: Option<Limit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fulfillment_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fulfillment_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fulfillment_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shared_offer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shared_target: Option<String>,
}

impl Entry {
    fn deadline(&self) -> u64 {
        self.created + if self.open { 86_400 } else { 900 }
    }
    fn result_deadline(&self) -> u64 {
        self.created + if self.open { 604_800 } else { 3_600 }
    }
    fn report(&self, ticket: &str) -> Value {
        json!({
            "ticket": ticket,
            "open": self.open,
            "target": (!self.target.is_empty()).then_some(&self.target),
            "status": self.status,
            "execute": self.execute,
            "created": self.created,
            "decisionDeadline": self.deadline(),
            "limit": self.limit,
            "result": self.result,
            "fulfillmentMode": self.fulfillment_mode,
            "fulfillmentSource": self.fulfillment_source,
            "fulfillmentTarget": self.fulfillment_target,
        })
    }
    fn finish(&mut self, status: Status) {
        self.input = None;
        self.status = status;
    }
}

fn paired(st: &NodeState, peer: &str) -> bool {
    st.peers
        .get(peer)
        .is_some_and(|p| matches!(p.status, PeerStatus::Pending | PeerStatus::Allowed))
}

// A full endpoint is a pin, even if another peer has chosen it as a name.
fn check_endpoint(peer: &str, endpoint: &str) -> Result<()> {
    let key = peer.trim();
    ensure!(
        key.len() != 64
            || !key.bytes().all(|b| b.is_ascii_hexdigit())
            || key.eq_ignore_ascii_case(endpoint),
        "Unknown pinned endpoint"
    );
    Ok(())
}

fn resolve_peer(st: &NodeState, peer: &str) -> Result<String> {
    let id = st.find_peer_id(peer)?;
    check_endpoint(peer, &id)?;
    Ok(id)
}

pub(crate) fn validate_text(text: &str, max: usize) -> Result<()> {
    ensure!(
        text.len() <= max
            && !text.trim().is_empty()
            && !text
                .chars()
                .any(|ch| ch.is_control() && !matches!(ch, '\t' | '\r' | '\n')),
        "Use nonempty plain text up to {max} UTF-8 bytes"
    );
    Ok(())
}

fn validate_source_label(label: &str) -> Result<()> {
    ensure!(
        !label.trim().is_empty() && label.len() <= 128 && !label.chars().any(char::is_control),
        "Invalid fulfillment source label"
    );
    Ok(())
}

fn encode_capability_stdin(cap: &Capability, input: &Value) -> Result<Vec<u8>> {
    if let Some(class) = &cap.metadata.class {
        ensure!(
            input.is_object(),
            "Structured capability requires a JSON object input"
        );
        let bytes = serde_json::to_vec(&json!({"class": class, "input": input}))?;
        ensure!(
            bytes.len() <= MAX_INPUT,
            "Structured input exceeds {MAX_INPUT} bytes"
        );
        Ok(bytes)
    } else {
        match input {
            Value::String(text) => {
                ensure!(
                    text.len() <= MAX_TEXT_INPUT,
                    "Input exceeds {MAX_TEXT_INPUT} UTF-8 bytes"
                );
                Ok(text.as_bytes().to_vec())
            }
            Value::Object(_) => {
                let bytes = serde_json::to_vec(input)?;
                ensure!(
                    bytes.len() <= MAX_TEXT_INPUT,
                    "Input exceeds {MAX_TEXT_INPUT} UTF-8 bytes"
                );
                Ok(bytes)
            }
            _ => bail!("Expected string or JSON object input"),
        }
    }
}

fn pin(st: &NodeState, peer: &str, name: &str) -> Result<String> {
    ensure!(paired(st, peer), "Pair the requesting device first");
    ensure!(
        crate::state::validate_target_name(name)? == name,
        "Invalid capability name"
    );
    let cap = st.targets.get(name).context("Unknown capability")?;
    ensure!(
        cap.supports_bounded_requests(),
        "Bounded requests support scoped actions only ({}). Use explicit access controls for broader access.",
        cap.trust_tier().label()
    );
    ensure!(
        st.hooks.is_empty(),
        "Use a dedicated provider without rewriting hooks"
    );
    let ext = st
        .extensions
        .values()
        .find(|e| e.targets.iter().any(|n| n == name));
    ensure!(
        !ext.is_some_and(|e| e.require_review),
        "Use the task review flow for this extension"
    );
    digest(&(cap, ext, st.action_pin(name)?))
}

fn offer_view(st: &NodeState, key: &str, o: &Offer) -> Value {
    let cap = st.targets.get(&o.target);
    json!({
        "offer": key,
        "target": o.target,
        "summary": cap.map(|c| c.execution.summary()).unwrap_or_default(),
        "trustTier": cap.map(|c| c.trust_tier()),
        "class": cap.and_then(|c| c.metadata.class.as_ref()),
        "inputs": cap.map(|c| &c.metadata.inputs).filter(|v| !v.is_null()),
        "effect": cap.map(|c| &c.metadata.effect),
    })
}

pub(crate) fn maintain(st: &mut NodeState, restarting: bool) {
    if st.inbox.empty() {
        return;
    }
    let now = now_unix_secs();
    let mut inbox = std::mem::take(&mut st.inbox);
    inbox
        .sent
        .retain(|r| now < r.created.saturating_add(604_800));
    inbox.accept_open.retain(|peer| paired(st, peer));
    inbox
        .offers
        .retain(|_, o| pin(st, &o.peer, &o.target).is_ok_and(|p| p == o.pin));
    inbox.entries.retain(|_, r| {
        if r.status == Status::Waiting {
            if now >= r.deadline() {
                r.finish(Status::Expired);
            } else if r.open {
                if !inbox.accept_open.contains(&r.peer) {
                    r.finish(Status::Changed);
                }
            } else if !inbox.offers.contains_key(&r.offer)
                || st
                    .peers
                    .get(&r.peer)
                    .and_then(|p| p.grants.get(&r.target))
                    .is_some_and(|g| g.live() || g.paused_remaining.is_some())
            {
                r.finish(Status::Changed);
            }
        }
        if restarting && r.status == Status::Dispatching {
            r.finish(Status::Unknown);
        }
        if now >= r.result_deadline() {
            r.result = None;
        }
        now < r.created + 604_800
    });
    st.inbox = inbox;
}

fn available(st: &NodeState, me: &str, o: &Offer) -> bool {
    pin(st, &o.peer, &o.target).is_ok_and(|p| p == o.pin)
        && st.check_capability(me, &o.target).is_ok()
}

fn attach_shared_capability(st: &NodeState, me: &str, r: &Entry, report: &mut Value) {
    if let Some(key) = &r.shared_offer {
        if let Some(o) = st
            .inbox
            .offers
            .get(key)
            .filter(|o| o.peer == r.peer && available(st, me, o))
        {
            report["sharedOffer"] = offer_view(st, key, o);
        }
    }
    if let Some(target) = &r.shared_target {
        if r.shared_offer.is_none() {
            if let Some(grant) = st
                .peers
                .get(&r.peer)
                .and_then(|p| p.grants.get(target))
                .filter(|g| g.live())
            {
                let cap = st.targets.get(target);
                report["sharedGrant"] = json!({
                    "target": target,
                    "remaining": grant.remaining,
                    "expiresAt": grant.expires_at,
                    "class": cap.and_then(|c| c.metadata.class.as_ref()),
                    "inputs": cap.map(|c| &c.metadata.inputs).filter(|v| !v.is_null()),
                });
            }
        }
    }
}

fn publish(st: &mut NodeState, me: &str, id: &str, target: &str, reuse: bool) -> Result<String> {
    let pin = pin(st, id, target)?;
    st.check_capability(me, target)?;
    if let Some((key, o)) = st
        .inbox
        .offers
        .iter()
        .find(|(_, o)| o.peer == id && o.target == target)
    {
        ensure!(reuse && o.pin == pin, "Already requestable");
        return Ok(key.clone());
    }
    ensure!(st.inbox.offers.len() < 512, "Too many offers");
    let key = format!("{me}.{}", new_id()?);
    st.inbox.offers.insert(
        key.clone(),
        Offer {
            peer: id.to_string(),
            target: target.to_string(),
            pin,
        },
    );
    Ok(key)
}

fn withdraw(st: &mut NodeState, id: &str, target: &str) {
    st.inbox
        .offers
        .retain(|_, o| o.peer != id || o.target != target);
}

fn apply_bounded_grant(
    st: &mut NodeState,
    me: &str,
    peer_id: &str,
    target: &str,
    limit: &Limit,
    charge_first: bool,
) -> Result<u64> {
    let now = now_unix_secs();
    let end = st
        .check_capability(me, target)?
        .map_or(u64::MAX, |b| b.expires_at);
    ensure!(
        (1..=100).contains(&limit.uses)
            && (1..=86_400).contains(&limit.seconds)
            && now + limit.seconds <= end,
        "Choose 1–100 uses and up to 24 hours within the binding"
    );
    let peer = st.peers.get_mut(peer_id).context("Unknown peer")?;
    ensure!(
        !peer
            .grants
            .get(target)
            .is_some_and(|g| g.live() || g.paused_remaining.is_some()),
        "An active or paused share already exists for this capability"
    );
    let deadline = now + limit.seconds;
    if let Some(net) = &mut st.network {
        ensure!(
            !net.managed.contains(peer_id) || peer.grants.is_empty(),
            "Cannot replace a managed network share"
        );
        net.managed.remove(peer_id);
    }
    peer.status = PeerStatus::Allowed;
    peer.updated_at = now;
    peer.grants.insert(
        target.to_string(),
        Grant {
            issuance: Some(new_id()?),
            expires_at: Some(deadline),
            remaining: Some(limit.uses - u32::from(charge_first)),
            ..Default::default()
        },
    );
    Ok(deadline)
}

pub(crate) async fn receive(s: &SharedDaemon, id: &str, q: Query) -> Result<Value> {
    let me = s.transport.endpoint_id();
    if matches!(q, Query::List) {
        return s
            .store
            .read(|st| {
                ensure!(paired(st, id), "Unavailable");
                let offers = st
                    .inbox
                    .offers
                    .iter()
                    .filter(|(_, o)| o.peer == id && available(st, &me, o))
                    .map(|(key, o)| offer_view(st, key, o))
                    .collect::<Vec<_>>();
                Ok(json!({
                    "offers": offers,
                    "acceptsOpenRequests": st.inbox.accept_open.contains(id),
                }))
            })
            .await;
    }
    let (op, target_opt) = match &q {
        Query::Submit { id, target, .. }
        | Query::Status { id, target }
        | Query::Cancel { id, target } => (id, target.as_deref()),
        Query::List => unreachable!(),
    };
    valid_id(op)?;
    let operation = digest(&(id, op))?;
    s.store
        .update_runtime_if(|st| {
            ensure!(paired(st, id), "Unavailable");
            let now = now_unix_secs();
            let current = st
                .inbox
                .entries
                .iter_mut()
                .find(|(_, r)| r.operation == operation);
            if let Some((key, r)) = current {
                let expected_target = (!r.open).then_some(r.target.as_str());
                ensure!(
                    r.peer == id && target_opt == expected_target,
                    "Request conflict"
                );
                if matches!(q, Query::Submit { .. }) {
                    ensure!(
                        r.intent == digest(&q)?,
                        "Operation ID already used with different intent"
                    );
                }
                let mut changed = false;
                if r.status == Status::Waiting && now >= r.deadline() {
                    r.finish(Status::Expired);
                    changed = true;
                }
                if r.status == Status::Waiting && matches!(q, Query::Cancel { .. }) {
                    r.finish(Status::Cancelled);
                    changed = true;
                }
                if now >= r.result_deadline() && r.result.take().is_some() {
                    changed = true;
                }
                let mut report = r.report(key);
                let ticket = key.clone();
                attach_shared_capability(st, &me, &st.inbox.entries[&ticket], &mut report);
                return Ok((changed, report));
            }
            let Query::Submit {
                target,
                offer,
                input,
                ..
            } = &q
            else {
                bail!("Request unavailable");
            };
            let (open, target_name, offer_key, validated_input) = match target {
                None => {
                    ensure!(offer.is_none(), "Open requests do not take an offer");
                    ensure!(st.inbox.accept_open.contains(id), "Unavailable");
                    let text = input
                        .as_ref()
                        .and_then(Value::as_str)
                        .context("Open requests require nonempty plain text")?;
                    validate_text(text, MAX_TEXT_INPUT)?;
                    (
                        true,
                        String::new(),
                        String::new(),
                        Some(Value::String(text.to_owned())),
                    )
                }
                Some(t_name) => {
                    let o_key = offer
                        .as_deref()
                        .context("Capability request requires an offer")?;
                    let o = st
                        .inbox
                        .offers
                        .get(o_key)
                        .filter(|o| o.peer == id && &o.target == t_name && available(st, &me, o))
                        .context("Offer unavailable")?;
                    if let Some(val) = input {
                        let cap = st.targets.get(&o.target).context("Unknown capability")?;
                        encode_capability_stdin(cap, val)?;
                    }
                    ensure!(
                        !st.peers[id]
                            .grants
                            .get(&o.target)
                            .is_some_and(|g| g.live() || g.paused_remaining.is_some()),
                        "An active or paused share exists"
                    );
                    (false, t_name.clone(), o_key.to_owned(), input.clone())
                }
            };
            let entries = &mut st.inbox.entries;
            let (mut waiting, mut peer_waiting, mut recent) = (0, 0, 0);
            for r in entries.values() {
                let is_open = r.status == Status::Waiting && now < r.deadline();
                waiting += usize::from(is_open);
                if r.peer == id {
                    peer_waiting += usize::from(is_open);
                    recent += usize::from(now < r.created.saturating_add(60));
                }
            }
            ensure!(
                entries.len() < 1024 && waiting < 64 && peer_waiting < 8 && recent < 8,
                "Inbox busy"
            );
            let ticket = new_id()?;
            let r = Entry {
                peer: id.into(),
                open,
                target: target_name,
                offer: offer_key,
                operation,
                intent: digest(&q)?,
                created: now,
                execute: !open && validated_input.is_some(),
                input: validated_input,
                status: Status::Waiting,
                result: None,
                limit: None,
                fulfillment_mode: None,
                fulfillment_source: None,
                fulfillment_target: None,
                shared_offer: None,
                shared_target: None,
            };
            let result = r.report(&ticket);
            entries.insert(ticket, r);
            Ok((true, result))
        })
        .await
}

pub async fn call(dir: &Path, action: Action) -> Result<Value> {
    let DaemonData::Report { report } = rpc_call(dir, &DaemonRequest::Requests { action }).await?
    else {
        bail!("Update the local daemon")
    };
    Ok(report)
}

async fn remote(s: &SharedDaemon, peer: &str, cwd: &str, q: Query) -> Result<Value> {
    ensure!(Path::new(cwd).is_absolute(), "Expected absolute workspace");
    let scope = load_scope_for_cwd(Some(cwd), false).await?;
    let me = s.transport.endpoint_id();
    let target_opt = match &q {
        Query::List => None,
        Query::Submit { target, .. }
        | Query::Status { target, .. }
        | Query::Cancel { target, .. } => target.as_deref(),
    };
    let selected = match target_opt {
        None => {
            s.store
                .read(|st| Ok::<_, anyhow::Error>(st.peers[&resolve_peer(st, peer)?].clone()))
                .await?
        }
        Some(target) => {
            ensure!(
                !peer.contains('/') && crate::state::validate_target_name(target)? == target,
                "Invalid address"
            );
            let (ResolvedRoute::Remote { peer, .. }, _) = resolve_command(
                &s.store,
                &me,
                &format!("{peer}/{target}"),
                scope.as_ref(),
                None,
            )
            .await?
            else {
                bail!("Select a remote capability")
            };
            peer
        }
    };
    ensure!(selected.can_dial_outbound(), "Provider not paired");
    let endpoint = &selected.endpoint_id;
    check_endpoint(peer, endpoint)?;
    // `@open` cannot appear in an executable name, so an allowlist for a fixed
    // capability never implicitly grants permission to send open requests.
    let open_allowed = scope.as_ref().is_none_or(|sc| {
        crate::whitelist::scope_allows_device(sc, &selected.name, endpoint, false, "@open")
    });
    match &q {
        Query::Submit {
            id,
            target,
            offer,
            input,
        } => {
            valid_id(id)?;
            if target.is_none() {
                ensure!(
                    open_allowed,
                    "Open requests are outside the workspace scope"
                );
                ensure!(offer.is_none(), "Open requests do not take an offer");
                let text = input
                    .as_ref()
                    .and_then(Value::as_str)
                    .context("Open requests require nonempty plain text")?;
                validate_text(text, MAX_TEXT_INPUT)?;
            } else {
                let offer_key = offer
                    .as_deref()
                    .context("Capability request requires an offer")?;
                ensure!(
                    offer_key
                        .split_once('.')
                        .is_some_and(|(key, _)| key == endpoint),
                    "Offer belongs to another provider"
                );
                if let Some(val) = input {
                    let size = match val {
                        Value::String(s) => s.len(),
                        Value::Object(_) => serde_json::to_vec(val)?.len(),
                        _ => bail!("Expected text or JSON object input"),
                    };
                    ensure!(size <= MAX_INPUT, "Input exceeds maximum size");
                }
            }
            // Record before network dispatch so reconnect recovery always has the ID.
            remember(s, endpoint, id, target.as_deref(), None).await?;
        }
        Query::Status { id, target } | Query::Cancel { id, target } => {
            valid_id(id)?;
            if target.is_none() {
                ensure!(
                    open_allowed,
                    "Open requests are outside the workspace scope"
                );
            }
        }
        Query::List => {}
    }
    let list = matches!(q, Query::List);
    let mut result = tokio::time::timeout(Duration::from_secs(12), async {
        let route = &selected;
        let (conn, send, recv, new) = s
            .transport
            .open_peer_stream(endpoint, &route.addrs, route.relay_url.as_deref())
            .await?;
        if new {
            spawn_outbound_acceptor(s, conn);
        }
        let request = PeerRequest::Requests { query: q.clone() };
        let exchange = |mut send: iroh::endpoint::SendStream, recv: iroh::endpoint::RecvStream| {
            let message = &request;
            async move {
                write_json_line(&mut send, message).await?;
                send.finish()?;
                read_json_line::<_, PeerResponse>(&mut BufReader::new(recv)).await
            }
        };
        let response = if !new && matches!(q, Query::Status { .. } | Query::List) {
            match tokio::time::timeout(Duration::from_secs(2), exchange(send, recv)).await {
                Ok(Ok(Some(reply))) => Some(reply),
                _ => {
                    let still_paired = s
                        .store
                        .read(|st| {
                            st.peers
                                .get(endpoint)
                                .is_some_and(|p| p.can_dial_outbound())
                        })
                        .await;
                    ensure!(still_paired, "Provider no longer paired");
                    let fresh = s
                        .transport
                        .dial_peer(endpoint, &route.addrs, route.relay_url.as_deref())
                        .await?;
                    let (send, recv) = fresh.open_bi().await?;
                    spawn_outbound_acceptor(s, fresh);
                    exchange(send, recv).await?
                }
            }
        } else {
            exchange(send, recv).await?
        };
        match response {
            Some(PeerResponse::Requests { result }) => result.map_err(anyhow::Error::msg),
            _ => bail!("No request response. Inspect status before retrying."),
        }
    })
    .await
    .context("Request timed out. Inspect status before retrying.")??;
    ensure!(result.is_object(), "Invalid response");
    let visible_target = |v: &Value| {
        v["target"].as_str().is_some_and(|t| {
            crate::state::validate_target_name(t).is_ok_and(|name| name == t)
                && scope.as_ref().is_none_or(|sc| {
                    crate::whitelist::scope_allows_device(sc, &selected.name, endpoint, false, t)
                })
        })
    };
    if result
        .get("sharedOffer")
        .is_some_and(|v| !visible_target(v))
    {
        result.as_object_mut().unwrap().remove("sharedOffer");
    }
    if result
        .get("sharedGrant")
        .is_some_and(|v| !visible_target(v))
    {
        result.as_object_mut().unwrap().remove("sharedGrant");
    }
    if list {
        result["acceptsOpenRequests"] =
            json!(open_allowed && result["acceptsOpenRequests"] == true);
        let offers = result["offers"]
            .as_array_mut()
            .context("Invalid offer list")?;
        offers.retain(visible_target);
    }
    if let Query::Submit { id, target, .. }
    | Query::Status { id, target }
    | Query::Cancel { id, target } = &q
    {
        if let Ok(status) = serde_json::from_value::<Status>(result["status"].clone()) {
            remember(s, endpoint, id, target.as_deref(), Some(status)).await?;
        }
    }
    result["provider"] = json!(endpoint);
    Ok(result)
}

fn manage(
    st: &mut NodeState,
    peer: &str,
    target: &str,
    change: Change,
) -> Result<(Value, Vec<String>)> {
    let id = resolve_peer(st, peer)?;
    ensure!(
        !st.network
            .as_ref()
            .is_some_and(|net| net.managed.contains(&id)),
        "Manage network-wide grants through network share"
    );
    let rec = st.peers.get_mut(&id).unwrap();
    let g = rec.grants.get_mut(target).context("No such grant")?;
    let disconnect = matches!(change, Change::Revoke | Change::Pause);
    match change {
        Change::Revoke => {
            rec.grants.remove(target);
            withdraw(st, &id, target);
        }
        Change::Pause => {
            ensure!(
                g.live() && !g.delegatable && g.parent.is_none(),
                "Pause requires a live, direct, nondelegatable grant"
            );
            g.paused_remaining = Some(g.remaining.context("Pause requires a finite share")?);
            g.remaining = Some(0);
        }
        Change::Resume => {
            ensure!(g.expires_at.is_none_or(|t| t > now_unix_secs()), "Expired");
            g.remaining = Some(g.paused_remaining.take().context("Not paused")?);
        }
        Change::Reduce(n) => {
            let left = if let Some(v) = g.paused_remaining.as_mut() {
                v
            } else {
                g.remaining.as_mut().context("Expected a finite grant")?
            };
            ensure!(
                n > 0 && n < *left,
                "Choose a positive smaller remaining balance"
            );
            *left = n;
        }
    }
    let mut affected = st.prune_delegations();
    if disconnect {
        affected.push(id.clone());
    }
    let rec = &st.peers[&id];
    Ok((
        json!({"peer":id,"target":target,"grant":rec.grants.get(target),"active":rec.active_names()}),
        affected,
    ))
}

fn inbox_report(st: &NodeState, me: &str) -> Value {
    let mut items = st
        .inbox
        .entries
        .iter()
        .map(|(key, r)| {
            let mut report = r.report(key);
            report["peer"] = json!(r.peer);
            report["offer"] = json!(r.offer);
            attach_shared_capability(st, me, r, &mut report);
            report
        })
        .collect::<Vec<_>>();
    items.sort_by_key(|v| (v["status"] != "waiting", v["created"].as_u64()));
    let offers = st
        .inbox
        .offers
        .iter()
        .map(|(key, o)| {
            let mut v = offer_view(st, key, o);
            v["peer"] = json!(o.peer);
            v
        })
        .collect::<Vec<_>>();
    let sent: Vec<_> = st
        .inbox
        .sent
        .iter()
        .map(|row| {
            json!({
                "open": row.target.is_none(),
                "target": row.target,
                "peer": row.peer,
                "id": row.id,
                "created": row.created,
                "status": row.status,
            })
        })
        .collect();
    json!({
        "requests": items,
        "offers": offers,
        "acceptOpen": st.inbox.accept_open,
        "sent": sent,
    })
}

pub(crate) async fn local(s: &SharedDaemon, action: Action) -> Result<Value> {
    let me = s.transport.endpoint_id();
    match action {
        Action::Remote { peer, cwd, query } => remote(s, &peer, &cwd, query).await,
        Action::AllowOpen { peer, enabled } => {
            s.store
                .update(|st| {
                    let id = resolve_peer(st, &peer)?;
                    if enabled {
                        ensure!(paired(st, &id), "Pair the requesting device first");
                        if let Some(cert) = &s.transport.owner {
                            cert.admit(&id)?;
                        }
                        ensure!(
                            st.inbox.accept_open.len() < 512 || st.inbox.accept_open.contains(&id),
                            "Too many senders"
                        );
                        st.inbox.accept_open.insert(id.clone());
                    } else {
                        st.inbox.accept_open.remove(&id);
                    }
                    Ok(json!({"peer": id, "enabled": enabled}))
                })
                .await
        }
        Action::Fulfill {
            ticket,
            fulfillment,
        } => fulfill(s, ticket, fulfillment).await,
        Action::Decline { ticket } => {
            s.store
                .update(|st| {
                    let r = st
                        .inbox
                        .entries
                        .get_mut(&ticket)
                        .context("Unknown request")?;
                    ensure!(
                        r.status == Status::Waiting && now_unix_secs() < r.deadline(),
                        "Already decided or expired"
                    );
                    r.finish(Status::Declined);
                    Ok(r.report(&ticket))
                })
                .await
        }
        Action::Publish { peer, target } => {
            s.store
                .update(|st| {
                    let id = resolve_peer(st, &peer)?;
                    if let Some(cert) = &s.transport.owner {
                        cert.admit(&id)?;
                    }
                    let key = publish(st, &me, &id, &target, false)?;
                    Ok(json!({"peer": id, "target": target, "offer": key}))
                })
                .await
        }
        Action::Hide { peer, target } => {
            s.store
                .update(|st| {
                    let id = resolve_peer(st, &peer)?;
                    withdraw(st, &id, &target);
                    let grant = st.peers[&id].grants.get(&target);
                    Ok(json!({"hidden": target, "peer": id, "existingGrant": grant}))
                })
                .await
        }
        Action::Inbox => Ok(s.store.read(|st| inbox_report(st, &me)).await),
        Action::Review { ticket } => {
            s.store
                .read(|st| {
                    let r = st.inbox.entries.get(&ticket).context("Unknown request")?;
                    let mut v = r.report(&ticket);
                    v["peer"] = json!(r.peer);
                    v["input"] = json!(r.input);
                    attach_shared_capability(st, &me, r, &mut v);
                    if r.open {
                        v["approvalEffect"] = json!(
                            "Choose how to fulfill: reply with text, run a connected capability once, or share a capability directly. Untrusted request text never runs automatically."
                        );
                        return Ok(v);
                    }
                    let cap = st.targets.get(&r.target);
                    v["action"] = json!(cap);
                    v["trustTier"] = json!(cap.map(Capability::trust_tier));
                    let effect = if r.execute {
                        "Run the exact reviewed input. Any extra uses permit new validated input."
                    } else {
                        "Grant future calls within the selected budget. Nothing runs on approval."
                    };
                    v["approvalEffect"] = json!(effect);
                    let grant = st.peers.get(&r.peer).and_then(|p| p.grants.get(&r.target));
                    v["existingGrant"] = json!(grant);
                    Ok(v)
                })
                .await
        }
        Action::Manage {
            peer,
            target,
            change,
        } => {
            let (report, disconnect) = s
                .store
                .update(|st| manage(st, &peer, &target, change))
                .await?;
            for key in disconnect {
                s.transport.cancel_action(&key, &target).await;
            }
            Ok(report)
        }
    }
}

struct Work {
    execution: Execution,
    class: Option<String>,
    context: HookContext,
    stdin_bytes: Vec<u8>,
    snapshot: Option<(PathBuf, String)>,
    end: u64,
}

async fn fulfill(s: &SharedDaemon, ticket: String, fulfillment: Fulfillment) -> Result<Value> {
    let me = s.transport.endpoint_id();
    match fulfillment {
        Fulfillment::Text { text, source } => {
            validate_text(&text, MAX_RESULT_BYTES)?;
            if let Some(ref src) = source {
                validate_source_label(src)?;
            }
            s.store
                .update(|st| {
                    let r = st.inbox.entries.get(&ticket).context("Unknown request")?;
                    ensure!(r.open, "Text fulfillment applies to open requests only");
                    ensure!(
                        r.status == Status::Waiting && now_unix_secs() < r.deadline(),
                        "Request expired or already decided"
                    );
                    ensure!(
                        paired(st, &r.peer) && st.inbox.accept_open.contains(&r.peer),
                        "Unavailable"
                    );
                    if let Some(cert) = &s.transport.owner {
                        cert.admit(&r.peer)?;
                    }
                    let r = st.inbox.entries.get_mut(&ticket).unwrap();
                    r.result = Some(Value::String(text));
                    r.fulfillment_mode = Some("text".into());
                    r.fulfillment_source = source;
                    r.finish(Status::Fulfilled);
                    Ok(r.report(&ticket))
                })
                .await
        }
        Fulfillment::ShareCapability {
            target,
            limit,
            note,
        } => {
            if let Some(ref text) = note {
                validate_text(text, MAX_TEXT_INPUT)?;
            }
            s.store
                .update(|st| {
                    let r = st
                        .inbox
                        .entries
                        .get(&ticket)
                        .context("Unknown request")?
                        .clone();
                    ensure!(r.open, "Direct capability sharing applies to open requests");
                    ensure!(
                        r.status == Status::Waiting && now_unix_secs() < r.deadline(),
                        "Request expired or already decided"
                    );
                    ensure!(
                        paired(st, &r.peer) && st.inbox.accept_open.contains(&r.peer),
                        "Unavailable"
                    );
                    if let Some(cert) = &s.transport.owner {
                        cert.admit(&r.peer)?;
                    }
                    pin(st, &r.peer, &target)?;
                    st.check_capability(&me, &target)?;
                    let (offer_key, mode) = if let Some(ref l) = limit {
                        apply_bounded_grant(st, &me, &r.peer, &target, l, false)?;
                        (None, "shared")
                    } else {
                        let key = publish(st, &me, &r.peer, &target, true)?;
                        (Some(key), "offered")
                    };
                    let entry = st.inbox.entries.get_mut(&ticket).unwrap();
                    entry.shared_offer = offer_key;
                    entry.shared_target = Some(target);
                    entry.limit = limit;
                    entry.fulfillment_mode = Some(mode.into());
                    entry.result = note.map(Value::String);
                    entry.finish(Status::Fulfilled);
                    let mut report = entry.report(&ticket);
                    attach_shared_capability(st, &me, &st.inbox.entries[&ticket], &mut report);
                    Ok(report)
                })
                .await
        }
        Fulfillment::RunCapability {
            target,
            input,
            also_offer,
            limit,
        } => {
            let peer = s
                .store
                .read(|st| {
                    st.inbox
                        .entries
                        .get(&ticket)
                        .filter(|r| r.open && r.status == Status::Waiting)
                        .map(|r| r.peer.clone())
                })
                .await
                .context("Request unavailable")?;
            let cancelled = s.transport.subscribe_action(peer.parse()?, &target).await;
            let (report, work) = s
                .store
                .update(|st| {
                    let r = st
                        .inbox
                        .entries
                        .get(&ticket)
                        .context("Unknown request")?
                        .clone();
                    let now = now_unix_secs();
                    ensure!(
                        r.open && r.status == Status::Waiting && now < r.deadline(),
                        "Request expired or already decided"
                    );
                    ensure!(
                        paired(st, &r.peer) && st.inbox.accept_open.contains(&r.peer),
                        "Unavailable"
                    );
                    if let Some(cert) = &s.transport.owner {
                        cert.admit(&r.peer)?;
                    }
                    pin(st, &r.peer, &target)?;
                    let cap = st
                        .targets
                        .get(&target)
                        .context("Unknown capability")?
                        .clone();
                    let stdin_bytes = encode_capability_stdin(&cap, &input)?;
                    let end = st
                        .check_capability(&me, &target)?
                        .map_or(u64::MAX, |b| b.expires_at);
                    let mut deadline = end;
                    let mut offer_key = None;
                    let mut shared_target = None;
                    if let Some(ref l) = limit {
                        deadline = apply_bounded_grant(st, &me, &r.peer, &target, l, true)?;
                        shared_target = Some(target.clone());
                    } else if also_offer {
                        offer_key = Some(publish(st, &me, &r.peer, &target, true)?);
                        shared_target = Some(target.clone());
                    }
                    let peer_name = st.peers[&r.peer].name.clone();
                    let work = Work {
                        execution: cap.execution,
                        class: cap.metadata.class,
                        context: HookContext {
                            peer_name,
                            peer_id: short_device_id(&r.peer),
                            remote: true,
                            target: target.clone(),
                        },
                        stdin_bytes,
                        snapshot: extension_snapshot_for_target(st, s.store.data_dir(), &target),
                        end: deadline.min(now + 60),
                    };
                    let entry = st.inbox.entries.get_mut(&ticket).unwrap();
                    entry.limit = limit;
                    entry.shared_offer = offer_key;
                    entry.shared_target = shared_target;
                    entry.fulfillment_mode = Some("capability".into());
                    entry.fulfillment_target = Some(target);
                    entry.finish(Status::Dispatching);
                    let mut report = entry.report(&ticket);
                    attach_shared_capability(st, &me, &st.inbox.entries[&ticket], &mut report);
                    Ok((report, work))
                })
                .await?;
            spawn_execution(s.clone(), ticket, work, cancelled);
            Ok(report)
        }
        Fulfillment::ApproveTarget { limit } => {
            let (peer, target) = s
                .store
                .read(|st| {
                    st.inbox
                        .entries
                        .get(&ticket)
                        .filter(|r| !r.open && r.status == Status::Waiting)
                        .map(|r| (r.peer.clone(), r.target.clone()))
                })
                .await
                .context("Request unavailable")?;
            let cancelled = s.transport.subscribe_action(peer.parse()?, &target).await;
            let (report, work) = s
                .store
                .update(|st| {
                    let r = st
                        .inbox
                        .entries
                        .get(&ticket)
                        .context("Unknown request")?
                        .clone();
                    let now = now_unix_secs();
                    ensure!(
                        !r.open && r.status == Status::Waiting && now < r.deadline(),
                        "Request expired or already decided"
                    );
                    let o = st.inbox.offers.get(&r.offer).context("Request withdrawn")?;
                    ensure!(
                        o.peer == r.peer && o.target == r.target && available(st, &me, o),
                        "Capability changed"
                    );
                    if let Some(cert) = &s.transport.owner {
                        cert.admit(&r.peer)?;
                    }
                    let end = st
                        .check_capability(&me, &r.target)?
                        .map_or(u64::MAX, |b| b.expires_at);
                    let mut deadline = end;
                    if let Some(ref l) = limit {
                        deadline = apply_bounded_grant(st, &me, &r.peer, &r.target, l, r.execute)?;
                    } else {
                        ensure!(
                            !st.peers[&r.peer]
                                .grants
                                .get(&r.target)
                                .is_some_and(|g| g.live() || g.paused_remaining.is_some()),
                            "Existing share. Decline and use the current permission."
                        );
                    }
                    ensure!(
                        r.execute || limit.is_some(),
                        "An access request needs a finite grant"
                    );
                    let cap = st.targets[&r.target].clone();
                    let peer_name = st.peers[&r.peer].name.clone();
                    let work = match r.input {
                        Some(val) => Some(Work {
                            stdin_bytes: encode_capability_stdin(&cap, &val)?,
                            execution: cap.execution,
                            class: cap.metadata.class,
                            context: HookContext {
                                peer_name,
                                peer_id: short_device_id(&r.peer),
                                remote: true,
                                target: r.target.clone(),
                            },
                            snapshot: extension_snapshot_for_target(
                                st,
                                s.store.data_dir(),
                                &r.target,
                            ),
                            end: deadline.min(now + 60),
                        }),
                        None => None,
                    };
                    let entry = st.inbox.entries.get_mut(&ticket).unwrap();
                    entry.limit = limit;
                    entry.fulfillment_mode = Some(if work.is_some() {
                        "capability".into()
                    } else {
                        "shared".into()
                    });
                    entry.fulfillment_target = Some(r.target);
                    entry.finish(if work.is_some() {
                        Status::Dispatching
                    } else {
                        Status::Granted
                    });
                    Ok((entry.report(&ticket), work))
                })
                .await?;
            if let Some(work) = work {
                spawn_execution(s.clone(), ticket, work, cancelled);
            }
            Ok(report)
        }
    }
}

fn spawn_execution(s: SharedDaemon, ticket: String, work: Work, cancelled: watch::Receiver<bool>) {
    tokio::spawn(async move {
        let outcome = execute(s.store.data_dir(), work, cancelled).await;
        let saved = s
            .store
            .update_runtime_if(|st| {
                let r = st
                    .inbox
                    .entries
                    .get_mut(&ticket)
                    .context("Receipt missing")?;
                r.status = match outcome {
                    Ok(Some(output)) => {
                        r.result = Some(output);
                        Status::Succeeded
                    }
                    Ok(None) => Status::Failed,
                    Err(_) => Status::Unknown,
                };
                Ok((true, ()))
            })
            .await;
        if saved.is_err() {
            eprintln!("Failed to save request outcome. Reconcile before retrying.");
        }
    });
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractReply {
    class: String,
    output: Option<Value>,
    error: Option<Value>,
}

async fn execute(
    dir: &Path,
    work: Work,
    mut revoked: watch::Receiver<bool>,
) -> Result<Option<Value>> {
    let mut bytes = Vec::new();
    write_json_line(
        &mut bytes,
        &RunClientMsg::Stdin {
            data: b64_encode(&work.stdin_bytes),
        },
    )
    .await?;
    write_json_line(&mut bytes, &RunClientMsg::Eof).await?;
    let mut reader = BufReader::new(bytes.as_slice());
    let (write, read) = tokio::io::duplex(65536);
    let mut output = BufReader::new(read);
    ensure!(work.end > now_unix_secs(), "Request deadline passed");
    let (cancel, rx) = watch::channel(*revoked.borrow());
    let timer = async {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(work.end.saturating_sub(now_unix_secs()))) => {},
            _ = revoked.wait_for(|v| *v) => {},
        }
        let _ = cancel.send(true);
        std::future::pending::<()>().await
    };
    let run = crate::exec::run_recorded_cmd(
        &work.execution,
        &[],
        &work.context,
        &[],
        &[],
        &mut reader,
        Arc::new(Mutex::new(write)),
        rx,
        false,
        None,
        true,
        None,
        work.snapshot
            .as_ref()
            .map(|(d, digest)| (dir, d.as_path(), digest.as_str())),
    );
    let (_, capture) = tokio::select! {
        res = async { tokio::try_join!(run, read_run_capture(&mut output)) } => res?,
        _ = timer => unreachable!(),
    };
    if capture.pre_exec {
        return Ok(None);
    }
    if let Some(expected_class) = &work.class {
        ensure!(
            !capture.timed_out && !capture.truncated && capture.stdout.len() <= MAX_CONTRACT_OUTPUT,
            "Unconfirmed structured result"
        );
        let reply: ContractReply = serde_json::from_slice(&capture.stdout)?;
        ensure!(reply.class == *expected_class, "Mismatched contract class");
        return match (capture.exit_code, reply.output, reply.error) {
            (0, Some(out), None) if out.is_object() => Ok(Some(out)),
            (2, None, Some(_)) => Ok(None),
            _ => bail!("Unconfirmed structured result"),
        };
    }
    ensure!(
        capture.exit_code == 0
            && !capture.timed_out
            && !capture.truncated
            && capture.stdout.len() <= MAX_RESULT_BYTES,
        "Unconfirmed result"
    );
    Ok(Some(Value::String(String::from_utf8(capture.stdout)?)))
}

fn parse_stdin_value(raw: String, json_input: bool) -> Result<Value> {
    if json_input {
        let parsed: Value = serde_json::from_str(&raw).context("Expected valid JSON input")?;
        ensure!(
            parsed.is_object(),
            "Expected a JSON object for --json-stdin"
        );
        Ok(parsed)
    } else {
        Ok(Value::String(raw))
    }
}

/// CLI grammar for the unified request system. Owner mutations never appear on
/// the peer wire or agent MCP tool surface.
pub fn parse(args: &[String], cwd: String, input: Option<String>) -> Result<Action> {
    let words = args.iter().map(String::as_str).collect::<Vec<_>>();
    let address = |s: &str| s.split_once('/').map(|(p, t)| (p.to_owned(), t.to_owned()));
    let manage = |peer: &str, target: &str, change| Action::Manage {
        peer: peer.into(),
        target: target.into(),
        change,
    };
    Ok(match words.as_slice() {
        [] | ["inbox"] => Action::Inbox,
        ["open", peer, enabled @ ("on" | "off")] => Action::AllowOpen {
            peer: peer.to_string(),
            enabled: *enabled == "on",
        },
        ["list", peer] => Action::Remote {
            peer: peer.to_string(),
            cwd,
            query: Query::List,
        },
        ["submit", peer, id, "--stdin"] => Action::Remote {
            peer: peer.to_string(),
            cwd,
            query: Query::Submit {
                id: id.to_string(),
                target: None,
                offer: None,
                input: Some(Value::String(
                    input.context("Expected request text on stdin")?,
                )),
            },
        },
        ["submit", dest, offer, id] => {
            let (peer, target) = address(dest).context("Use PEER/TARGET")?;
            Action::Remote {
                peer,
                cwd,
                query: Query::Submit {
                    id: id.to_string(),
                    target: Some(target),
                    offer: Some(offer.to_string()),
                    input: None,
                },
            }
        }
        ["submit", dest, offer, id, flag @ ("--stdin" | "--json-stdin")] => {
            let (peer, target) = address(dest).context("Use PEER/TARGET")?;
            let raw = input.context("Expected input on stdin")?;
            Action::Remote {
                peer,
                cwd,
                query: Query::Submit {
                    id: id.to_string(),
                    target: Some(target),
                    offer: Some(offer.to_string()),
                    input: Some(parse_stdin_value(raw, *flag == "--json-stdin")?),
                },
            }
        }
        [verb @ ("status" | "cancel"), dest, id] => {
            let (peer, target) = match address(dest) {
                Some((p, t)) => (p, Some(t)),
                None => (dest.to_string(), None),
            };
            let id = id.to_string();
            Action::Remote {
                peer,
                cwd,
                query: if *verb == "status" {
                    Query::Status { id, target }
                } else {
                    Query::Cancel { id, target }
                },
            }
        }
        ["review", ticket] => Action::Review {
            ticket: ticket.to_string(),
        },
        ["decline", ticket] => Action::Decline {
            ticket: ticket.to_string(),
        },
        ["reply", ticket, "--stdin"] => Action::Fulfill {
            ticket: ticket.to_string(),
            fulfillment: Fulfillment::Text {
                text: input.context("Expected reply text on stdin")?,
                source: None,
            },
        },
        ["share", ticket, target] => Action::Fulfill {
            ticket: ticket.to_string(),
            fulfillment: Fulfillment::ShareCapability {
                target: target.to_string(),
                limit: None,
                note: None,
            },
        },
        ["share", ticket, target, uses, seconds] => Action::Fulfill {
            ticket: ticket.to_string(),
            fulfillment: Fulfillment::ShareCapability {
                target: target.to_string(),
                limit: Some(Limit {
                    uses: uses.parse()?,
                    seconds: seconds.parse()?,
                }),
                note: None,
            },
        },
        ["fulfill", ticket, target, flag @ ("--stdin" | "--json-stdin")] => Action::Fulfill {
            ticket: ticket.to_string(),
            fulfillment: Fulfillment::RunCapability {
                target: target.to_string(),
                input: parse_stdin_value(
                    input.context("Expected input on stdin")?,
                    *flag == "--json-stdin",
                )?,
                also_offer: false,
                limit: None,
            },
        },
        ["fulfill", ticket, target, "--offer", flag @ ("--stdin" | "--json-stdin")] => {
            Action::Fulfill {
                ticket: ticket.to_string(),
                fulfillment: Fulfillment::RunCapability {
                    target: target.to_string(),
                    input: parse_stdin_value(
                        input.context("Expected input on stdin")?,
                        *flag == "--json-stdin",
                    )?,
                    also_offer: true,
                    limit: None,
                },
            }
        }
        ["once", ticket] => Action::Fulfill {
            ticket: ticket.to_string(),
            fulfillment: Fulfillment::ApproveTarget { limit: None },
        },
        ["approve", ticket, uses, seconds] => Action::Fulfill {
            ticket: ticket.to_string(),
            fulfillment: Fulfillment::ApproveTarget {
                limit: Some(Limit {
                    uses: uses.parse()?,
                    seconds: seconds.parse()?,
                }),
            },
        },
        ["publish", peer, target] => Action::Publish {
            peer: peer.to_string(),
            target: target.to_string(),
        },
        ["hide", peer, target] => Action::Hide {
            peer: peer.to_string(),
            target: target.to_string(),
        },
        ["pause", p, t] => manage(p, t, Change::Pause),
        ["resume", p, t] => manage(p, t, Change::Resume),
        ["revoke", p, t] => manage(p, t, Change::Revoke),
        ["reduce", p, t, n] => manage(p, t, Change::Reduce(n.parse()?)),
        _ => bail!("Use loop requests --help"),
    })
}

pub(crate) async fn cleanup(s: SharedDaemon) {
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let now = now_unix_secs();
        let due = s
            .store
            .read(|st| {
                st.inbox
                    .sent
                    .iter()
                    .any(|r| now >= r.created.saturating_add(604_800))
                    || st.inbox.entries.values().any(|r| {
                        now >= r.created + 604_800
                            || (r.status == Status::Waiting && now >= r.deadline())
                            || (r.result.is_some() && now >= r.result_deadline())
                    })
            })
            .await;
        if due
            && s.store
                .update_runtime_if(|st| {
                    maintain(st, false);
                    Ok((true, ()))
                })
                .await
                .is_err()
        {
            eprintln!("Unable to expire saved requests");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_revocation_forgets_open_opt_in_and_clears_pending_request() {
        let mut st = NodeState::new(Some("owner".into()));
        let id = "a".repeat(64);
        let alias = "b".repeat(64);
        let peer = serde_json::from_value(json!({
            "name": alias, "endpointId": id, "inbound": "pending", "updatedAt": 1
        }))
        .unwrap();
        st.peers.insert(id.clone(), peer);
        assert!(resolve_peer(&st, &alias).is_err());
        assert_eq!(resolve_peer(&st, &id.to_uppercase()).unwrap(), id);
        st.inbox = serde_json::from_value(json!({
            "offers": {},
            "accept_open": [id],
            "entries": {
                "ticket": {
                    "peer": id,
                    "open": true,
                    "target": "",
                    "offer": "",
                    "operation": "op",
                    "intent": "hash",
                    "created": now_unix_secs() - 3601,
                    "execute": false,
                    "input": "Need the build status",
                    "status": "waiting"
                }
            }
        }))
        .unwrap();
        maintain(&mut st, true);
        assert_eq!(st.inbox.entries["ticket"].status, Status::Waiting);
        st.peers.get_mut(&id).unwrap().status = PeerStatus::Revoked;
        maintain(&mut st, false);
        st.peers.get_mut(&id).unwrap().status = PeerStatus::Allowed;
        maintain(&mut st, false);
        assert!(st.inbox.accept_open.is_empty());
        assert_eq!(st.inbox.entries["ticket"].status, Status::Changed);
        assert!(st.inbox.entries["ticket"].input.is_none());
    }

    #[test]
    fn targeted_entries_never_default_to_open_requests() {
        let inbox: Inbox = serde_json::from_value(json!({
            "offers": {},
            "entries": {
                "ticket": {
                    "peer": "sender",
                    "target": "echo",
                    "offer": "o",
                    "operation": "op",
                    "intent": "hash",
                    "created": 10,
                    "execute": true,
                    "input": "Action",
                    "status": "waiting"
                }
            }
        }))
        .unwrap();
        assert!(inbox.accept_open.is_empty());
        let entry = &inbox.entries["ticket"];
        assert!(!entry.open);
        assert_eq!(entry.deadline(), 910);
        assert_eq!(entry.result_deadline(), 3610);
    }
}
