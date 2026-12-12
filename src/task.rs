//! A task is one bounded step. Only the trusted local operator can bridge
//! a private result to a new, single-use Loop/1 operation.
use crate::{
    contract::{self, Invocation},
    identity::atomic_write_private,
    operations::{self, Action},
    sys::DaemonLock,
};
use anyhow::bail;
use std::{collections::BTreeMap, path::Path};

use crate::{binding::Pin, daemon::SharedDaemon, identity::now_unix_secs, owner::Certificate};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    owner: String,
    capability: String,
    class: String,
    controller: String,
    pin: Pin,
    deadline: u64,
    token: String,
    input_commitment: String,
    signature: iroh::Signature,
}

fn valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn input_commitment_from_digest(token: &str, input_digest: &str) -> Result<String> {
    ensure!(
        valid_hex64(token) && valid_hex64(input_digest),
        "Invalid task commitment input"
    );
    operations::digest(&("loop/task-input/1", token, input_digest))
}

pub(crate) fn input_commitment(token: &str, stdin_bytes: &[u8]) -> Result<String> {
    input_commitment_from_digest(token, &crate::identity::sha256_hex(stdin_bytes))
}

#[allow(clippy::too_many_arguments)]
fn lease_message(
    owner: &str,
    capability: &str,
    class: &str,
    controller: &str,
    pin: &Pin,
    deadline: u64,
    token: &str,
    input_commitment: &str,
) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(
        "loop/task-lease/1",
        owner,
        capability,
        class,
        controller,
        pin,
        deadline,
        token,
        input_commitment,
    ))?)
}

impl Lease {
    pub(crate) fn check(
        &self,
        owner: Option<&Certificate>,
        controller: &str,
        provider: &str,
    ) -> Result<()> {
        let cert = owner.context("Offline enrollment required")?;
        cert.admit(controller)?;
        cert.admit(provider)?;
        let now = now_unix_secs();
        ensure!(
            self.controller == controller
                && self.pin.provider == provider
                && self.owner == cert.digest()?
                && self.deadline > now
                && self.deadline <= cert.expiry().min(now + 900)
                && valid_hex64(&self.token)
                && valid_hex64(&self.input_commitment),
            "Expired task or changed owner, controller or provider"
        );
        let msg = lease_message(
            &self.owner,
            &self.capability,
            &self.class,
            &self.controller,
            &self.pin,
            self.deadline,
            &self.token,
            &self.input_commitment,
        )?;
        crate::transport::parse_endpoint_id(provider)?
            .verify(&msg, &self.signature)
            .map_err(|_| anyhow::anyhow!("Invalid provider task lease signature"))?;
        Ok(())
    }
    pub(crate) fn verify_provider(
        &self,
        st: &crate::state::NodeState,
        caller: &str,
        target: &str,
        token: &str,
    ) -> Result<()> {
        ensure!(
            self.token == token,
            "Task lease does not match this operation"
        );
        ensure!(
            self.capability == fingerprint(st, caller, target, &self.class, self.deadline)?,
            "Capability, hooks or grant changed after review"
        );
        Ok(())
    }
    pub(crate) fn deadline(&self) -> u64 {
        self.deadline
    }
    pub(crate) fn input_commitment(&self) -> &str {
        &self.input_commitment
    }
    pub(crate) fn matches(&self, pin: Option<&Pin>) -> bool {
        Some(&self.pin) == pin
    }
}

// An authenticated preview contains no private input. Hash the configured
// adapter, matching hooks, and issuance, excluding the mutable remaining-use counter.
fn fingerprint(
    st: &crate::state::NodeState,
    caller: &str,
    target: &str,
    class: &str,
    deadline: u64,
) -> Result<String> {
    let peer = st.peers.get(caller).context("Unknown caller")?;
    let cap = st.targets.get(target).context("Unknown capability")?;
    ensure!(
        crate::whitelist::peer_may_access_target(peer, &cap.execution)
            && cap.metadata.class.as_deref() == Some(class),
        "Unavailable capability"
    );
    let grant = peer.grants.get(target).context("No grant")?;
    ensure!(
        grant.live()
            && grant.remaining.is_some()
            && grant.expires_at.is_some_and(|t| deadline <= t),
        "Grant cannot cover the task"
    );
    let before =
        crate::hooks::matching_hooks(&st.hooks, crate::state::HookStage::BeforeCall, target);
    let after = crate::hooks::matching_hooks(&st.hooks, crate::state::HookStage::AfterCall, target);
    operations::digest(&(
        "loop/task-quote/2",
        cap,
        before,
        after,
        grant.issuance.as_ref().context("Missing issuance")?,
        grant.expires_at,
        grant.approval_required,
        &grant.parent,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn offer(
    s: &SharedDaemon,
    st: &crate::state::NodeState,
    caller: &str,
    target: &str,
    class: String,
    deadline: u64,
    token: String,
    input_commitment: String,
) -> Result<Lease> {
    let cert = s
        .transport
        .owner
        .as_ref()
        .context("Expected offline owner")?;
    ensure!(
        valid_hex64(&token) && valid_hex64(&input_commitment),
        "Invalid task quote commitment"
    );
    let pin = st.action_pin(target)?.context("Unbound target")?;
    let provider = s.transport.endpoint_id();
    ensure!(
        st.check_capability(&provider, target)?
            .is_some_and(|b| b.expires_at >= deadline),
        "Assignment expires before the task"
    );
    let owner = cert.digest()?;
    let capability = fingerprint(st, caller, target, &class, deadline)?;
    let msg = lease_message(
        &owner,
        &capability,
        &class,
        caller,
        &pin,
        deadline,
        &token,
        &input_commitment,
    )?;
    let signature = s.transport.sign(&msg)?;
    let lease = Lease {
        owner,
        capability,
        class,
        controller: caller.into(),
        pin,
        deadline,
        token,
        input_commitment,
        signature,
    };
    lease.check(Some(cert), caller, &provider)?;
    Ok(lease)
}

pub(crate) async fn quote(
    s: &SharedDaemon,
    target: String,
    class: String,
    deadline: u64,
    operation_id: String,
    input_digest: String,
) -> Result<Value> {
    use crate::protocol::{read_json_line, write_json_line, PeerRequest, PeerResponse};
    operations::valid_id(&operation_id)?;
    ensure!(valid_hex64(&input_digest), "Invalid task input digest");
    let cert = s
        .transport
        .owner
        .as_ref()
        .context("Install an offline owner lease first")?;
    let (pin, peer) = s
        .store
        .read(|st| -> Result<_> {
            let pin = st
                .action_pin(&target)?
                .context("Expected a signed resource assignment")?;
            let peer = st
                .peers
                .get(&pin.provider)
                .filter(|p| p.can_dial_outbound())
                .context("Unavailable provider")?
                .clone();
            Ok((pin, peer))
        })
        .await?;
    let controller = s.transport.endpoint_id();
    ensure!(
        pin.provider != controller,
        "Choose a distinct enrolled provider"
    );
    let token = crate::provider::token(&controller, &pin.provider, &operation_id)?;
    let commitment = input_commitment_from_digest(&token, &input_digest)?;
    tokio::time::timeout(std::time::Duration::from_secs(12), async {
        let (conn, mut send, recv, new) = s
            .transport
            .open_peer_stream(&pin.provider, &peer.addrs, peer.relay_url.as_deref())
            .await?;
        if new {
            crate::daemon::spawn_outbound_acceptor(s, conn);
        }
        write_json_line(
            &mut send,
            &PeerRequest::TaskQuote {
                target,
                class: class.clone(),
                deadline,
                token: token.clone(),
                input_commitment: commitment.clone(),
            },
        )
        .await?;
        send.finish()?;
        let Some(PeerResponse::TaskQuote { lease: Some(lease) }) =
            read_json_line(&mut tokio::io::BufReader::new(recv)).await?
        else {
            bail!("Provider cannot cover this task. Check the class, grant and lease duration")
        };
        lease.check(Some(cert), &controller, &pin.provider)?;
        ensure!(
            lease.pin == pin
                && lease.class == class
                && lease.deadline == deadline
                && lease.token == token
                && lease.input_commitment == commitment,
            "Unexpected task offer"
        );
        Ok(json!(lease))
    })
    .await?
}

#[derive(Default, Serialize, Deserialize)]
struct Ledger {
    steps: BTreeMap<String, Step>,
    events: Vec<Event>,
    subscriptions: BTreeMap<String, Subscription>,
}
#[derive(Serialize, Deserialize)]
struct Step {
    deadline: u64,
    state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    draft: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request: Option<Invocation>,
}
#[derive(Serialize, Deserialize)]
struct Event {
    sequence: usize,
    id: String,
    state: String,
    at: u64,
}
#[derive(Serialize, Deserialize)]
struct Subscription {
    cursor: usize,
    #[serde(default)]
    delivered: usize,
    deadline: u64,
}
impl Ledger {
    fn save(&self, file: &Path) -> Result<()> {
        atomic_write_private(file, &serde_json::to_vec(self)?)
    }
    fn event(&mut self, id: &str, state: &str) {
        self.steps.get_mut(id).unwrap().state = state.into();
        self.events.push(Event {
            sequence: self.events.len() + 1,
            id: id.into(),
            state: state.into(),
            at: now_unix_secs(),
        });
    }
    fn reserve(&mut self, id: &str) -> Result<()> {
        operations::valid_id(id)?;
        ensure!(
            !self.steps.contains_key(id),
            "Task already reserved. Inspect its status"
        );
        if self.steps.len() >= 4096 {
            let cutoff = now_unix_secs().saturating_sub(7 * 86400);
            self.steps.retain(|_, s| {
                s.deadline > cutoff
                    || s.draft.is_some()
                    || s.request.is_some()
                    || matches!(s.state.as_str(), "dispatching" | "unknown")
            });
        }
        ensure!(self.steps.len() < 4096, "Task ledger full");
        Ok(())
    }
}
fn ttl(raw: &str) -> Result<u64> {
    let ttl = raw.parse()?;
    ensure!(
        (1..=900).contains(&ttl),
        "Expected a lifetime of 1 to 900 seconds"
    );
    Ok(ttl)
}

pub async fn cli(dir: &Path, args: &[String]) -> Result<Value> {
    if let [op, target] = args {
        if op == "inspect" {
            return operations::control(
                dir,
                Action::TaskAccess {
                    target: target.clone(),
                },
            )
            .await;
        }
    }
    let root = dir.join("tasks");
    crate::sys::ensure_private_dir(dir)?;
    ensure!(
        !dir.join("owner.key").try_exists()?,
        "Offline roots cannot run tasks"
    );
    let file = root.join("ledger.json");
    if let [op, name, seconds] = args {
        if op == "wait" {
            let until = tokio::time::Instant::now() + std::time::Duration::from_secs(ttl(seconds)?);
            // Read only atomic snapshots while waiting. Never hold the
            // writer lock across a sleep or block production of events.
            loop {
                let ledger: Ledger = serde_json::from_slice(&std::fs::read(&file)?)?;
                let sub = ledger
                    .subscriptions
                    .get(name)
                    .filter(|s| s.deadline > now_unix_secs())
                    .context("No live subscription")?;
                if ledger.events.len() > sub.cursor || tokio::time::Instant::now() >= until {
                    return Ok(json!({"ready":ledger.events.len()>sub.cursor,"cursor":sub.cursor}));
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
    let _guard = DaemonLock::acquire(&root)?;
    let mut book: Ledger = if file.try_exists()? {
        serde_json::from_slice(&std::fs::read(&file)?)?
    } else {
        Ledger::default()
    };
    let now = now_unix_secs();
    // The previous holder cannot still be dispatching under this lock.
    let interrupted: Vec<_> = book
        .steps
        .iter()
        .filter(|(_, s)| s.state == "dispatching")
        .map(|(id, _)| id.clone())
        .collect();
    if !interrupted.is_empty() {
        for id in interrupted {
            book.event(&id, "unknown");
        }
        book.save(&file)?;
    }
    let expired: Vec<_> = book
        .steps
        .iter()
        .filter(|(_, s)| s.deadline <= now && (s.draft.is_some() || s.request.is_some()))
        .map(|(id, _)| id.clone())
        .collect();
    if !expired.is_empty() {
        for id in expired {
            let s = book.steps.get_mut(&id).unwrap();
            s.draft = None;
            s.request = None;
            book.event(&id, "expired");
        }
        book.save(&file)?;
    }
    let result = match args {
        [op, id, seconds, mode] if op == "draft" => {
            book.reserve(id)?;
            let seconds = ttl(seconds)?;
            let deadline = now + seconds;
            let draft = crate::task_runner::draft(mode, seconds).await?;
            ensure!(now_unix_secs() < deadline, "Draft expired");
            book.steps.insert(
                id.clone(),
                Step {
                    deadline,
                    state: String::new(),
                    draft: Some(draft),
                    request: None,
                },
            );
            book.event(id, "draft");
            json!({"id":id,"deadline":deadline,"state":"draft"})
        }
        [op, source, id, seconds, target, class, account, to] if op == "review" => {
            book.reserve(id)?;
            contract::validate_class(class)?;
            ensure!(
                [account, to]
                    .iter()
                    .all(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)),
                "Expected an account and destination"
            );
            let step = book.steps.get(source).context("Unknown draft")?;
            let deadline = step.deadline.min(now + ttl(seconds)?);
            let body = step
                .draft
                .as_ref()
                .context("Expected a live private draft")?;
            let input = json!({"account":account,"to":to,"body":body});
            prepare(&mut book, dir, id, target, class, input, deadline).await?
        }
        [op, id, seconds, target, class] if op == "prepare" => {
            book.reserve(id)?;
            contract::validate_class(class)?;
            let seconds = ttl(seconds)?;
            let bytes = crate::task_runner::read_input(contract::MAX_INPUT, seconds)?;
            let input: Value = serde_json::from_slice(&bytes)?;
            ensure!(input.is_object(), "Expected a JSON object");
            prepare(&mut book, dir, id, target, class, input, now + seconds).await?
        }
        [op, id, expected] if op == "release" => {
            let step = book.steps.get_mut(id).context("Unknown task")?;
            let req = step.request.take().context("No pending release")?;
            ensure!(
                operations::digest(&req)? == *expected,
                "Approval does not match reviewed request"
            );
            // A crash at any point after this durable debit forbids replay.
            book.event(id, "dispatching");
            book.save(&file)?;
            let report = contract::call(dir, req).await?;
            let status = report["receipt"]["status"].as_str().unwrap_or("unknown");
            if matches!(status, "succeeded" | "failed") {
                book.event(id, status);
            } else {
                book.event(id, "unknown");
            }
            json!({"id":id,"state":book.steps[id].state,"receipt":report["receipt"],
                "preflightDenied":report["error"]["code"]=="task_preflight"})
        }
        [op, id] if op == "status" => {
            let step = book.steps.get(id).context("Unknown task")?;
            return Ok(json!({"id":id,"deadline":step.deadline,"state":step.state}));
        }
        [op, id] if op == "cancel" => {
            let step = book.steps.get_mut(id).context("Unknown task")?;
            ensure!(
                step.request.take().is_some() || step.draft.take().is_some(),
                "Cannot cancel a spent task"
            );
            book.event(id, "cancelled");
            json!({"id":id,"state":"cancelled"})
        }
        [op, id] if op == "reconcile" => {
            ensure!(
                book.steps.get(id).is_some_and(|s| s.state == "unknown"),
                "Expected an uncertain send"
            );
            let scope = Some(format!("task/{id}"));
            let controller = operations::control(
                dir,
                Action::Inspect {
                    id: id.clone(),
                    scope: scope.clone(),
                },
            )
            .await?;
            let provider = operations::control(
                dir,
                Action::InspectProvider {
                    id: id.clone(),
                    scope,
                },
            )
            .await;
            if let Some(status @ ("succeeded" | "failed")) = controller["status"].as_str() {
                book.event(id, status);
            }
            // Process exit alone cannot establish delivery at the external service.
            json!({"state":book.steps[id].state,"controller":controller,"provider":provider.ok(),"next":"Check the sending service before considering another send."})
        }
        [op, name, seconds] if op == "subscribe" => {
            operations::valid_id(name)?;
            ensure!(
                book.subscriptions.len() < 128 || book.subscriptions.contains_key(name),
                "Too many subscriptions"
            );
            let deadline = now + ttl(seconds)?;
            let sub = book
                .subscriptions
                .entry(name.clone())
                .or_insert(Subscription {
                    deadline,
                    cursor: 0,
                    delivered: 0,
                });
            sub.deadline = deadline;
            json!(sub)
        }
        [op, name] if op == "events" => {
            let sub = book
                .subscriptions
                .get_mut(name)
                .filter(|s| s.deadline > now)
                .context("No live subscription")?;
            sub.delivered = book.events.len().min(sub.cursor + 64);
            json!({"cursor":sub.cursor,"events":&book.events[sub.cursor..sub.delivered]})
        }
        [op, name, seq] if op == "ack" => {
            let sub = book
                .subscriptions
                .get_mut(name)
                .filter(|s| s.deadline > now)
                .context("No live subscription")?;
            let seq = seq.parse::<usize>()?;
            ensure!(
                seq >= sub.cursor && seq <= sub.delivered,
                "Invalid event cursor"
            );
            sub.cursor = seq;
            json!(sub)
        }
        [op, name] if op == "unsubscribe" => {
            book.subscriptions
                .remove(name)
                .context("Unknown subscription")?;
            json!({"removed":name})
        }
        _ => bail!("See loop --help for task commands"),
    };
    book.save(&file)?;
    Ok(result)
}

async fn prepare(
    book: &mut Ledger,
    dir: &Path,
    id: &str,
    target: &str,
    class: &str,
    input: Value,
    deadline: u64,
) -> Result<Value> {
    let target = target.to_owned();
    let class = class.to_owned();
    let id = id.to_owned();
    let stdin_bytes = serde_json::to_vec(&json!({"class":class,"input":input}))?;
    ensure!(
        stdin_bytes.len() <= contract::MAX_INPUT,
        "Reviewed message exceeds Loop/1 input limit"
    );
    let input_digest = crate::identity::sha256_hex(&stdin_bytes);
    let lease: Lease = serde_json::from_value(
        operations::control(
            dir,
            Action::TaskLease {
                target: target.clone(),
                class: class.clone(),
                deadline,
                operation_id: id.clone(),
                input_digest,
            },
        )
        .await?,
    )?;
    let req = Invocation {
        profile: contract::PROFILE.into(),
        operation_id: id.clone(),
        target: target.clone(),
        class: class.clone(),
        input,
        cwd: std::env::current_dir()?
            .to_str()
            .context("Expected UTF-8 workspace")?
            .into(),
        scope: format!("task/{id}"),
        task: Some(lease),
    };
    let preview = json!({"review":req,"digest":operations::digest(&req)?});
    book.steps.insert(
        id.clone(),
        Step {
            deadline,
            state: String::new(),
            draft: None,
            request: Some(req),
        },
    );
    book.event(&id, "review");
    Ok(preview)
}
