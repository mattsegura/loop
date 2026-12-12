//! The peer can only discover, submit and follow its own requests. A decision
//! is a local operation. Commit it together with any remaining direct grant.
use crate::{
    client::{read_run_capture, rpc_call},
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

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Query {
    List,
    AskPerson {
        id: String,
        text: String,
    },
    PersonStatus {
        id: String,
    },
    CancelPerson {
        id: String,
    },
    Ask {
        target: String,
        offer: String,
        id: String,
        input: Option<String>,
    },
    Status {
        target: String,
        id: String,
    },
    Cancel {
        target: String,
        id: String,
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
    Receive {
        peer: String,
        enabled: bool,
    },
    Reply {
        ticket: String,
        text: String,
    },
    FollowUp {
        ticket: String,
        target: String,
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
    Decline {
        ticket: String,
    },
    Decide {
        ticket: String,
        limit: Option<Limit>,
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
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    receiving: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sent: Vec<Sent>,
    offers: BTreeMap<String, Offer>,
    entries: BTreeMap<String, Entry>,
}
impl Inbox {
    pub(crate) fn empty(&self) -> bool {
        self.sent.is_empty()
            && self.receiving.is_empty()
            && self.offers.is_empty()
            && self.entries.is_empty()
    }
}
// Owner-only recovery index. Store the original address and ID, never the
// message or reply. The provider remains authoritative for the current status.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Sent {
    peer: String,
    id: String,
    created: u64,
    status: Status,
}

async fn remember(s: &SharedDaemon, peer: &str, id: &str, status: Option<Status>) -> Result<()> {
    s.store
        .update_runtime_if(|st| {
            let sent = &mut st.inbox.sent;
            if let Some(row) = sent.iter_mut().find(|r| r.peer == peer && r.id == id) {
                if let Some(new) = status {
                    if row.status != new && matches!(row.status, Status::Waiting | Status::Unknown)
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
    Replied,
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
    #[serde(default)]
    person: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    follow_up: Option<String>,
    target: String,
    offer: String,
    operation: String,
    intent: String,
    created: u64,
    execute: bool,
    input: Option<String>,
    status: Status,
    result: Option<String>,
    limit: Option<Limit>,
}
impl Entry {
    fn deadline(&self) -> u64 {
        self.created + if self.person { 86_400 } else { 900 }
    }
    fn result_deadline(&self) -> u64 {
        self.created + if self.person { 604_800 } else { 3_600 }
    }
    fn report(&self, ticket: &str) -> Value {
        json!({"ticket":ticket,"target":self.target,"person":self.person,"status":self.status,"execute":self.execute,
          "created":self.created,"decisionDeadline":self.deadline(),"limit":self.limit,"result":self.result})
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

fn pin(st: &NodeState, peer: &str, name: &str) -> Result<String> {
    ensure!(paired(st, peer), "Pair the requesting device first");
    ensure!(
        crate::state::validate_target_name(name)? == name,
        "Invalid action name"
    );
    let cap = st.targets.get(name).context("Unknown action")?;
    ensure!(
        matches!(
            &cap.execution,
            Execution::Cmd {
                allow_args: false,
                ..
            }
        ) && cap.metadata.class.is_none()
            && !cap.metadata.require_task,
        "Requests require a fixed, unversioned command without a task requirement"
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

pub(crate) fn maintain(st: &mut NodeState, restarting: bool) {
    if st.inbox.empty() {
        return;
    }
    let now = now_unix_secs();
    let mut inbox = std::mem::take(&mut st.inbox);
    inbox
        .sent
        .retain(|r| now < r.created.saturating_add(604800));
    inbox.receiving.retain(|peer| paired(st, peer));
    inbox
        .offers
        .retain(|_, o| pin(st, &o.peer, &o.target).is_ok_and(|p| p == o.pin));
    inbox.entries.retain(|_, r| {
        if r.status == Status::Waiting {
            if now >= r.deadline() {
                r.finish(Status::Expired);
            } else if r.person {
                if !inbox.receiving.contains(&r.peer) {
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
        now < r.created + 604800
    });
    st.inbox = inbox;
}

fn available(st: &NodeState, me: &str, o: &Offer) -> bool {
    pin(st, &o.peer, &o.target).is_ok_and(|p| p == o.pin)
        && st.check_capability(me, &o.target).is_ok()
}

// Remember only the original offer ID. Withdrawal, reconfiguration or a
// later publication with the same name must not revive a receipt link.
fn add_follow_up(st: &NodeState, me: &str, r: &Entry, report: &mut Value) {
    if let Some(key) = &r.follow_up {
        if let Some(o) = st
            .inbox
            .offers
            .get(key)
            .filter(|o| o.peer == r.peer && available(st, me, o))
        {
            report["followUp"] = json!({"offer":key,"target":o.target});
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
                    .map(|(key, o)| json!({"offer":key,"target":o.target}))
                    .collect::<Vec<_>>();
                Ok(json!({"offers":offers,"acceptsRequests":st.inbox.receiving.contains(id)}))
            })
            .await;
    }
    let (name, op) = match &q {
        Query::AskPerson { id, .. } | Query::PersonStatus { id } | Query::CancelPerson { id } => {
            (None, id)
        }
        Query::Ask { target, id, .. }
        | Query::Status { target, id }
        | Query::Cancel { target, id } => (Some(target), id),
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
                ensure!(
                    r.peer == id && name == (!r.person).then_some(&r.target),
                    "Request conflict"
                );
                if matches!(q, Query::Ask { .. } | Query::AskPerson { .. }) {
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
                if r.status == Status::Waiting
                    && matches!(q, Query::Cancel { .. } | Query::CancelPerson { .. })
                {
                    r.finish(Status::Cancelled);
                    changed = true;
                }
                if now >= r.result_deadline() && r.result.take().is_some() {
                    changed = true;
                }
                let mut report = r.report(key);
                if r.follow_up.is_some() {
                    let ticket = key.clone();
                    add_follow_up(st, &me, &st.inbox.entries[&ticket], &mut report);
                }
                return Ok((changed, report));
            }
            let (target, offer, input) = match &q {
                Query::AskPerson { text, .. } => {
                    ensure!(st.inbox.receiving.contains(id), "Unavailable");
                    validate_text(text, 4096)?;
                    (String::new(), String::new(), Some(text.clone()))
                }
                Query::Ask {
                    target,
                    offer,
                    input,
                    ..
                } => {
                    let o = st
                        .inbox
                        .offers
                        .get(offer)
                        .filter(|o| o.peer == id && &o.target == target && available(st, &me, o))
                        .context("Offer unavailable")?;
                    ensure!(
                        input.as_ref().is_none_or(|text| text.len() <= 4096),
                        "Maximum input is 4096 UTF-8 bytes"
                    );
                    ensure!(
                        !st.peers[id]
                            .grants
                            .get(&o.target)
                            .is_some_and(|g| g.live() || g.paused_remaining.is_some()),
                        "An active or paused share exists"
                    );
                    (target.clone(), offer.clone(), input.clone())
                }
                _ => bail!("Request unavailable"),
            };
            let entries = &mut st.inbox.entries;
            // An old unanswered request occupies a waiting slot, not a
            // submission this minute. A recent answer does the opposite.
            let (mut waiting, mut peer_waiting, mut recent) = (0, 0, 0);
            for r in entries.values() {
                let open = r.status == Status::Waiting && now < r.deadline();
                waiting += usize::from(open);
                if r.peer == id {
                    peer_waiting += usize::from(open);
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
                person: name.is_none(),
                follow_up: None,
                target,
                offer,
                operation,
                intent: digest(&q)?,
                created: now,
                execute: name.is_some() && input.is_some(),
                input,
                status: Status::Waiting,
                result: None,
                limit: None,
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
    let selected = match &q {
        Query::List
        | Query::AskPerson { .. }
        | Query::PersonStatus { .. }
        | Query::CancelPerson { .. } => {
            s.store
                .read(|st| Ok::<_, anyhow::Error>(st.peers[&resolve_peer(st, peer)?].clone()))
                .await?
        }
        Query::Ask { target, .. } | Query::Status { target, .. } | Query::Cancel { target, .. } => {
            ensure!(
                !peer.contains('/') && crate::state::validate_target_name(target)? == *target,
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
                bail!("Select a remote action")
            };
            peer
        }
    };
    ensure!(selected.can_dial_outbound(), "Provider not paired");
    let endpoint = &selected.endpoint_id;
    check_endpoint(peer, endpoint)?;
    // @ cannot appear in an executable name. An allowlist for a fixed
    // command must never grant permission to send text to a person's inbox.
    let person_allowed = scope.as_ref().is_none_or(|sc| {
        crate::whitelist::scope_allows_device(sc, &selected.name, endpoint, false, "@person")
    });
    if let Query::AskPerson { id, .. } | Query::PersonStatus { id } | Query::CancelPerson { id } =
        &q
    {
        ensure!(
            person_allowed,
            "Person requests are outside the workspace scope"
        );
        valid_id(id)?;
        if let Query::AskPerson { text, .. } = &q {
            validate_text(text, 4096)?;
        }
    }
    if let Query::Ask {
        offer, id, input, ..
    } = &q
    {
        valid_id(id)?;
        ensure!(
            offer
                .split_once('.')
                .is_some_and(|(key, _)| key == endpoint),
            "Offer belongs to another provider"
        );
        ensure!(
            input.as_ref().is_none_or(|s| s.len() <= 4096),
            "Input exceeds 4096 bytes"
        );
    }
    // A timeout can occur after the recipient has persisted a question.
    // Save enough information to inspect that same operation on reconnect.
    if let Query::AskPerson { id, .. } = &q {
        remember(s, endpoint, id, None).await?;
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
        let response = if !new
            && matches!(
                q,
                Query::Status { .. } | Query::PersonStatus { .. } | Query::List
            ) {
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
    let visible_offer = |o: &Value| {
        o["target"].as_str().is_some_and(|t| {
            crate::state::validate_target_name(t).is_ok_and(|name| name == t)
                && scope.as_ref().is_none_or(|sc| {
                    crate::whitelist::scope_allows_device(sc, &selected.name, endpoint, false, t)
                })
        })
    };
    if result.get("followUp").is_some_and(|v| !visible_offer(v)) {
        result.as_object_mut().unwrap().remove("followUp");
    }
    if list {
        result["acceptsRequests"] = json!(person_allowed && result["acceptsRequests"] == true);
        let offers = result["offers"]
            .as_array_mut()
            .context("Invalid offer list")?;
        offers.retain(visible_offer);
    }
    if let Query::AskPerson { id, .. } | Query::PersonStatus { id } | Query::CancelPerson { id } =
        &q
    {
        let status: Status = serde_json::from_value(result["status"].clone())?;
        ensure!(
            result["person"] == true
                && matches!(
                    status,
                    Status::Waiting
                        | Status::Replied
                        | Status::Declined
                        | Status::Cancelled
                        | Status::Expired
                        | Status::Changed
                ),
            "Unexpected question response"
        );
        remember(s, endpoint, id, Some(status)).await?;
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
            let mut report = json!({"ticket":key,"peer":r.peer,"offer":r.offer,"target":r.target,"person":r.person,"execute":r.execute,
            "status":r.status,"created":r.created,"decisionDeadline":r.deadline()});
            add_follow_up(st, me, r, &mut report);
            report
        })
        .collect::<Vec<_>>();
    items.sort_by_key(|v| (v["status"] != "waiting", v["created"].as_u64()));
    let offers = st
        .inbox
        .offers
        .iter()
        .map(|(key, o)| json!({"offer":key,"peer":o.peer,"target":o.target}))
        .collect::<Vec<_>>();
    let sent: Vec<_> = st
        .inbox
        .sent
        .iter()
        .map(|row| {
            json!({
                "person":true,"peer":row.peer,"id":row.id,"created":row.created,"status":row.status
            })
        })
        .collect();
    json!({"requests":items,"offers":offers,"receiving":st.inbox.receiving,"sent":sent})
}

pub(crate) async fn local(s: &SharedDaemon, action: Action) -> Result<Value> {
    let me = s.transport.endpoint_id();
    match action {
        Action::Remote { peer, cwd, query } => remote(s, &peer, &cwd, query).await,
        Action::Receive { peer, enabled } => {
            s.store
                .update(|st| {
                    let id = resolve_peer(st, &peer)?;
                    if enabled {
                        ensure!(paired(st, &id), "Pair the requesting device first");
                        if let Some(cert) = &s.transport.owner {
                            cert.admit(&id)?;
                        }
                        ensure!(st.inbox.receiving.len() < 512 || st.inbox.receiving.contains(&id), "Too many senders");
                        st.inbox.receiving.insert(id.clone());
                    } else {
                        st.inbox.receiving.remove(&id);
                    }
                    Ok(json!({"peer":id,"enabled":enabled}))
                })
                .await
        }
        Action::Reply { ticket, text } => {
            validate_text(&text, 16384)?;
            s.store
                .update(|st| {
                    let r = st.inbox.entries.get(&ticket).context("Unknown request")?;
                    ensure!(r.person, "Only person requests can receive a reply");
                    ensure!(r.status == Status::Waiting && now_unix_secs() < r.deadline(),
                        "Request expired or already decided");
                    ensure!(paired(st, &r.peer) && st.inbox.receiving.contains(&r.peer), "Unavailable");
                    if let Some(cert) = &s.transport.owner {
                        cert.admit(&r.peer)?;
                    }
                    let r = st.inbox.entries.get_mut(&ticket).unwrap();
                    r.result = Some(text);
                    r.finish(Status::Replied);
                    Ok(r.report(&ticket))
                })
                .await
        }
        Action::FollowUp { ticket, target } => {
            s.store
                .update_if(|st| {
                    let r = st.inbox.entries.get(&ticket).context("Unknown request")?;
                    ensure!(
                        r.person && r.status == Status::Replied && now_unix_secs() < r.result_deadline(),
                        "Reply to the question before offering a reusable action"
                    );
                    if let Some(cert) = &s.transport.owner {
                        cert.admit(&r.peer)?;
                    }
                    let mut report = r.report(&ticket);
                    report["peer"] = json!(r.peer);
                    if r.follow_up.is_some() {
                        add_follow_up(st, &me, r, &mut report);
                        ensure!(report["followUp"]["target"] == target, "Follow-up already used or withdrawn");
                        return Ok((false, report));
                    }
                    let peer = r.peer.clone();
                    let key = publish(st, &me, &peer, &target, true)?;
                    report["followUp"] = json!({"offer":key,"target":target});
                    st.inbox.entries.get_mut(&ticket).unwrap().follow_up = Some(key);
                    Ok((true, report))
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
                    Ok(json!({"peer":id,"target":target,"offer":key}))
                })
                .await
        }
        Action::Hide { peer, target } => {
            s.store
                .update(|st| {
                    let id = resolve_peer(st, &peer)?;
                    withdraw(st, &id, &target);
                    let grant = st.peers[&id].grants.get(&target);
                    Ok(json!({"hidden":target,"peer":id,"existingGrant":grant}))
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
                    if r.person {
                        add_follow_up(st, &me, r, &mut v);
                        v["approvalEffect"] = json!("Reply with plain text or decline. No commands run and no access is granted.");
                        return Ok(v);
                    }
                    v["action"] = json!(st.targets.get(&r.target));
                    let effect = if r.execute {
                        "Run the exact reviewed input. Any extra uses permit new stdin."
                    } else {
                        "Grant future calls with new stdin. No automatic execution."
                    };
                    v["approvalEffect"] = json!(effect);
                    let grant = st.peers.get(&r.peer).and_then(|p| p.grants.get(&r.target));
                    v["existingGrant"] = json!(grant);
                    Ok(v)
                })
                .await
        }
        Action::Decline { ticket } => {
            s.store
                .update(|st| {
                    let r = st
                        .inbox
                        .entries
                        .get_mut(&ticket)
                        .context("Unknown request")?;
                    ensure!(r.status == Status::Waiting && now_unix_secs() < r.deadline(), "Already decided or expired");
                    r.finish(Status::Declined);
                    Ok(r.report(&ticket))
                })
                .await
        }
        Action::Decide { ticket, limit } => decide(s, ticket, limit).await,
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
    context: HookContext,
    input: String,
    snapshot: Option<(PathBuf, String)>,
    end: u64,
}
async fn decide(s: &SharedDaemon, ticket: String, limit: Option<Limit>) -> Result<Value> {
    let me = s.transport.endpoint_id();
    // Subscribe before committing. A racing revocation either invalidates
    // admission under the writer lock or signals this exact receiver.
    let (peer, target) = s
        .store
        .read(|st| {
            st.inbox
                .entries
                .get(&ticket)
                .filter(|r| !r.person && r.status == Status::Waiting)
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
                !r.person && r.status == Status::Waiting && now < r.deadline(),
                "Request expired or already decided"
            );
            let o = st.inbox.offers.get(&r.offer).context("Request withdrawn")?;
            ensure!(
                o.peer == r.peer && o.target == r.target && available(st, &me, o),
                "Action changed"
            );
            if let Some(cert) = &s.transport.owner {
                cert.admit(&r.peer)?;
            }
            let end = st
                .check_capability(&me, &r.target)?
                .map_or(u64::MAX, |b| b.expires_at);
            let peer = st.peers.get_mut(&r.peer).unwrap();
            ensure!(
                !peer
                    .grants
                    .get(&r.target)
                    .is_some_and(|g| g.live() || g.paused_remaining.is_some()),
                "Existing share. Decline and use the current permission."
            );
            let mut deadline = end;
            if let Some(l) = &limit {
                ensure!(
                    (1..=100).contains(&l.uses)
                        && (1..=86400).contains(&l.seconds)
                        && now + l.seconds <= end,
                    "Choose 1–100 uses and up to 24 hours within the binding"
                );
                deadline = now + l.seconds;
                if let Some(net) = &mut st.network {
                    ensure!(
                        !net.managed.contains(&r.peer) || peer.grants.is_empty(),
                        "Cannot replace a managed share"
                    );
                    net.managed.remove(&r.peer);
                }
                peer.status = PeerStatus::Allowed;
                peer.updated_at = now;
                peer.grants.insert(
                    r.target.clone(),
                    Grant {
                        issuance: Some(new_id()?),
                        expires_at: Some(deadline),
                        remaining: Some(l.uses - u32::from(r.execute)),
                        ..Default::default()
                    },
                );
            }
            ensure!(
                r.execute || limit.is_some(),
                "An access request needs a finite grant"
            );
            let context = HookContext {
                peer_name: peer.name.clone(),
                peer_id: short_device_id(&r.peer),
                remote: true,
                target: r.target.clone(),
            };
            let work = r.input.map(|input| Work {
                execution: st.targets[&r.target].execution.clone(),
                context,
                input,
                snapshot: extension_snapshot_for_target(st, s.store.data_dir(), &r.target),
                end: deadline.min(now + 60),
            });
            let entry = st.inbox.entries.get_mut(&ticket).unwrap();
            entry.limit = limit;
            entry.finish(if work.is_some() {
                Status::Dispatching
            } else {
                Status::Granted
            });
            Ok((entry.report(&ticket), work))
        })
        .await?;
    if let Some(work) = work {
        let s = s.clone();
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
    Ok(report)
}

async fn execute(
    dir: &Path,
    work: Work,
    mut revoked: watch::Receiver<bool>,
) -> Result<Option<String>> {
    let mut bytes = Vec::new();
    write_json_line(
        &mut bytes,
        &RunClientMsg::Stdin {
            data: b64_encode(work.input.as_bytes()),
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
            _=tokio::time::sleep(Duration::from_secs(work.end.saturating_sub(now_unix_secs())))=>{},
            _=revoked.wait_for(|v|*v)=>{},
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
        res=async{tokio::try_join!(run,read_run_capture(&mut output))}=>res?,
        _=timer=>unreachable!(),
    };
    if capture.pre_exec {
        return Ok(None);
    }
    ensure!(
        capture.exit_code == 0
            && !capture.timed_out
            && !capture.truncated
            && capture.stdout.len() <= 16384,
        "Unconfirmed result"
    );
    Ok(Some(String::from_utf8(capture.stdout)?))
}

/// CLI grammar is also used by the terminal dashboard. Owner mutations never
/// appear on the peer wire or on the agent tool surface.
pub fn parse(args: &[String], cwd: String, input: Option<String>) -> Result<Action> {
    let words = args.iter().map(String::as_str).collect::<Vec<_>>();
    let address = |s: &str| {
        s.split_once('/')
            .map(|(p, t)| (p.to_owned(), t.to_owned()))
            .context("Use PEER/TARGET")
    };
    let manage = |peer: &str, target: &str, change| Action::Manage {
        peer: peer.into(),
        target: target.into(),
        change,
    };
    Ok(match words.as_slice() {
        [] | ["inbox"] => Action::Inbox,
        ["follow-up", ticket, target] => Action::FollowUp {
            ticket: ticket.to_string(),
            target: target.to_string(),
        },
        ["receive", peer, enabled @ ("on" | "off")] => Action::Receive {
            peer: peer.to_string(),
            enabled: *enabled == "on",
        },
        ["ask-person", peer, id, "--stdin"] => Action::Remote {
            peer: peer.to_string(),
            cwd,
            query: Query::AskPerson {
                id: id.to_string(),
                text: input.context("Expected a question on stdin")?,
            },
        },
        [verb @ ("person-status" | "cancel-person"), peer, id] => {
            let id = id.to_string();
            Action::Remote {
                peer: peer.to_string(),
                cwd,
                query: if *verb == "person-status" {
                    Query::PersonStatus { id }
                } else {
                    Query::CancelPerson { id }
                },
            }
        }
        ["reply", ticket, "--stdin"] => Action::Reply {
            ticket: ticket.to_string(),
            text: input.context("Expected a reply on stdin")?,
        },
        ["publish", peer, target] => Action::Publish {
            peer: peer.to_string(),
            target: target.to_string(),
        },
        ["hide", peer, target] => Action::Hide {
            peer: peer.to_string(),
            target: target.to_string(),
        },
        ["list", peer] => Action::Remote {
            peer: peer.to_string(),
            cwd,
            query: Query::List,
        },
        ["ask", dest, offer, id] | ["ask", dest, offer, id, "--stdin"] => {
            ensure!(
                input.is_some() == (words.len() == 5),
                "Use --stdin for an execution request"
            );
            let (peer, target) = address(dest)?;
            Action::Remote {
                peer,
                cwd,
                query: Query::Ask {
                    target,
                    offer: offer.to_string(),
                    id: id.to_string(),
                    input,
                },
            }
        }
        [verb @ ("status" | "cancel"), dest, id] => {
            let (peer, target) = address(dest)?;
            let id = id.to_string();
            Action::Remote {
                peer,
                cwd,
                query: if *verb == "status" {
                    Query::Status { target, id }
                } else {
                    Query::Cancel { target, id }
                },
            }
        }
        ["review", ticket] => Action::Review {
            ticket: ticket.to_string(),
        },
        ["decline", ticket] => Action::Decline {
            ticket: ticket.to_string(),
        },
        ["once", ticket] => Action::Decide {
            ticket: ticket.to_string(),
            limit: None,
        },
        ["approve", ticket, uses, seconds] => Action::Decide {
            ticket: ticket.to_string(),
            limit: Some(Limit {
                uses: uses.parse()?,
                seconds: seconds.parse()?,
            }),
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
                    .any(|r| now >= r.created.saturating_add(604800))
                    || st.inbox.entries.values().any(|r| {
                        now >= r.created + 604800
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
    fn peer_revocation_forgets_opt_in_and_clears_the_pending_question() {
        let mut st = NodeState::new(Some("owner".into()));
        let id = "a".repeat(64);
        let alias = "b".repeat(64);
        let peer = serde_json::from_value(json!({
            "name":alias,"endpointId":id,"inbound":"pending","updatedAt":1
        }))
        .unwrap();
        st.peers.insert(id.clone(), peer);
        assert!(resolve_peer(&st, &alias).is_err());
        assert_eq!(resolve_peer(&st, &id.to_uppercase()).unwrap(), id);
        st.inbox = serde_json::from_value(json!({
            "offers": {}, "receiving":[id],
            "entries": {"ticket":{
                "peer":id,"person":true,"target":"","offer":"","operation":"op","intent":"hash",
                "created":now_unix_secs()-3601,"execute":false,"input":"Question","status":"waiting"
            }}
        }))
        .unwrap();
        maintain(&mut st, true);
        assert_eq!(st.inbox.entries["ticket"].status, Status::Waiting);
        st.peers.get_mut(&id).unwrap().status = PeerStatus::Revoked;
        maintain(&mut st, false);
        st.peers.get_mut(&id).unwrap().status = PeerStatus::Allowed;
        maintain(&mut st, false);
        assert!(st.inbox.receiving.is_empty());
        assert_eq!(st.inbox.entries["ticket"].status, Status::Changed);
        assert!(st.inbox.entries["ticket"].input.is_none());
    }

    #[test]
    fn old_inboxes_never_opt_in_or_convert_action_requests_to_questions() {
        let inbox: Inbox = serde_json::from_value(json!({
            "offers": {}, "entries": {"ticket":{
                "peer":"sender","target":"echo","offer":"o","operation":"op","intent":"hash",
                "created":10,"execute":true,"input":"Action","status":"waiting"
            }}
        }))
        .unwrap();
        assert!(inbox.receiving.is_empty());
        let entry = &inbox.entries["ticket"];
        assert!(!entry.person);
        assert_eq!(entry.deadline(), 910);
        assert_eq!(entry.result_deadline(), 3610);
    }
}
