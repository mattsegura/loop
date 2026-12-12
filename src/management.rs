// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
//! Local operations available through the fixed MCP tools. Owner decisions exist only on
//! the private control socket. Never derive an arbitrary daemon request from a tool call.
mod agents;
use crate::{
    daemon::SharedDaemon,
    identity::{decode_ticket, hex_encode, now_unix_secs, random_bytes},
    network::Action as Net,
    protocol::{DaemonData as Data, DaemonRequest as Req},
    router::load_scope_for_cwd,
    whitelist::{glob_match, scope_allows_device, scope_allows_target_aliases, ResolvedScope},
};
pub use agents::Agent;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::Mutex,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextInfo {
    pub session: String,
    pub cwd: Option<String>,
    pub no_scope: bool,
    // Set only by the locally launched MCP process on the owner socket.
    // Neither tool arguments nor MCP client metadata supply this value.
    #[serde(default)]
    pub trusted: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    // Private control socket only. There are no corresponding MCP operations.
    Session {
        context: ContextInfo,
        label: String,
        pid: u32,
    },
    Agents,
    Trust {
        id: String,
        trusted: bool,
        approval: Option<String>,
    },
    Call {
        context: ContextInfo,
        target: String,
        arguments: Value,
    },
    Check {
        context: ContextInfo,
        id: String,
        consume: bool,
    },
    Pending,
    Decide {
        id: String,
        allow: bool,
    },
}

struct Operation {
    target: &'static str,
    summary: &'static str,
    approval: bool,
    schema: Value,
}

// Keep validation and the agent-visible parameter descriptions in sync.
fn object(fields: &str) -> Value {
    let mut properties = json!({});
    let mut required = Vec::new();
    for field in fields.split_whitespace() {
        let (field, kind) = field.split_once(':').unwrap_or((field, "string"));
        let name = field.trim_end_matches('?');
        if name == field {
            required.push(name);
        }
        properties[name] = match kind {
            "list" => json!({"type":"array","items":{"type":"string"}}),
            "number" => json!({"type":"integer","minimum":1,"maximum":86400}),
            "bool" => json!({"type":"boolean"}),
            "object" => json!({"type":"object"}),
            "stage" => json!({"type":"string","enum":["before_call","after_call"]}),
            "mode" => json!({"type":"string","enum":["personal","manual"]}),
            "string" => json!({"type":"string","minLength":1}),
            other => json!({"type":"string","const":other}),
        };
    }
    json!({"type":"object","properties":properties,"required":required,"additionalProperties":false})
}
fn registry() -> &'static [Operation] {
    static OPS: std::sync::LazyLock<Vec<Operation>> = std::sync::LazyLock::new(build_registry);
    &OPS
}

fn build_registry() -> Vec<Operation> {
    let mut ops = Vec::new();
    for (target,summary,approval,fields) in [
        ("loop/daemon.status","Check the local device and connection counts",false,""),
        ("loop/daemon.stop","Stop this device's Loop daemon",true,""),
        ("loop/device.list","List paired devices and inbound grants",false,""),
        ("loop/device.invite","Connect to Other Loop with a one-hour, single-use invite. No tools are shared automatically.",true,""),
        ("loop/device.join","Pair this device with an invite",true,"ticket name?"),
        ("loop/device.allow","Replace a device's access with a nonempty list of target names",true,"peer targets:list ttlSecs?:number maxUses?:number approvalRequired?:bool keep?:bool delegatable?:bool"),
        ("loop/device.revoke","Revoke a device's access",true,"peer"),
        ("loop/job.list","List operations and queued jobs in this workspace. Pass nextAfter as after for the next page.",false,"after?"),
        ("loop/job.cancel","Cancel a waiting job or request a stop for a running bound command in this workspace",true,"id"),
        ("loop/permission.delegate","Transfer uses from a delegatable provider/name grant to a paired recipient",true,"from recipient maxUses:number ttlSecs?:number"),
        ("loop/permission.list","Show effective per-device access and where grants came from",false,""),
        ("loop/extension.list","List installed packages whose targets are visible in this workspace",false,""),
        ("loop/extension.install","Request installation from a reviewed absolute directory. Provide the digest from loop extension inspect.",true,"source digest"),
        ("loop/extension.update","Replace a reviewed package by directory and digest. Clears grants for its targets.",true,"source digest"),
        ("loop/extension.remove","Remove an installed package and its grants",true,"name"),
        ("loop/target.describe","Set public capability metadata on an existing target",true,"name capability:object"),
        ("loop/target.add","Install a named command and capability metadata from an inline manifest",true,"name description program fixedArgs?:list allowedSubcommands?:list capability?:object shareMode?:mode"),
        ("loop/network.transfer","Transfer network ownership to an existing personal member",true,"peer"),
        ("loop/network.leave","Leave locally and notify the network owner to remove this device",true,""),
        ("loop/network.recover","Disconnect from the current owner and create a new network",true,""),
        ("loop/network.status","Inspect Your Loop and its shared targets",false,""),
        ("loop/network.create","Create a personal network that shares personal tools automatically. Use manual for explicit sharing.",true,"manual?:bool"),
        ("loop/network.personal","Automatically share personal tools on this device with trusted Your Loop devices",true,""),
        ("loop/network.invite","Add a trusted device to Your Loop, or set directory=true for an Other Loop Bind-only member.",true,"name directory?:bool"),
        ("loop/network.join","Join a network. Personal invites share personal tools automatically with trusted devices.",true,"ticket"),
        ("loop/network.share","Replace the targets shared with the network",true,"targets:list"),
        ("loop/network.unshare","Stop sharing targets with the network",true,""),
        ("loop/network.remove","Remove a network member",true,"peer"),
        ("loop/target.list","List this device's exposed capabilities",false,""),
        ("loop/target.expose","Register a local target. Commands, pipes and tunnels default to personal. Set shareMode to manual for explicit grants.",true,""),
        ("loop/target.mode","Set a local target share mode to personal or manual",true,"name shareMode:mode"),
        ("loop/target.inventory","List active and disabled local targets in this workspace",false,""),
        ("loop/target.disable","Disable a direct target and withdraw its grants",true,"name"),
        ("loop/target.enable","Enable a direct target. Personal sharing applies to personal tools without restoring individual grants.",true,"name"),
        ("loop/target.remove","Stop exposing a local target",true,"name"),
        ("loop/hook.list","List configured process hooks without their commands",false,""),
        ("loop/hook.create","Run a local program before or after a call",true,"name stage:stage program fixedArgs?:list targetPattern? timeoutSecs?:number"),
        ("loop/hook.enable","Enable a process hook",true,"name"),
        ("loop/hook.disable","Disable a process hook",true,"name"),
        ("loop/hook.remove","Remove a process hook",true,"name"),
        ("loop/permission.request","Request owner approval for a specific Loop change",true,"target arguments:object"),
        ("loop/permission.resume","Apply an approved request once in this MCP session",false,"id"),
    ] {
        let schema=if target=="loop/target.expose" {
            json!({"oneOf":[
                object("kind:cmd name program fixedArgs?:list allowArgs?:bool allowedSubcommands?:list cwd? envAllow?:list timeoutSecs?:number description? shareMode?:mode"),
                object("kind:pipe name program fixedArgs?:list cwd? envAllow?:list description? shareMode?:mode"),
                object("kind:tcp name addr allowNonLoopback?:bool description? shareMode?:mode"),
                object("kind:unix name path description? shareMode?:mode"),
                object("kind:shell name cwd? timeoutSecs?:number description?")
            ]})
        } else {object(fields)};
        ops.push(Operation{target,summary,approval,schema});
    }
    ops
}
fn validate(schema: &Value, input: &Value) -> Result<()> {
    let args = input.as_object().context("Expected an arguments object")?;
    if let Some(options) = schema["oneOf"].as_array() {
        let s = options
            .iter()
            .find(|s| s["properties"]["kind"]["const"] == input["kind"])
            .context("Use kind cmd, pipe, tcp, unix or shell")?;
        return validate(s, input);
    }
    for key in schema["required"].as_array().unwrap() {
        ensure!(args.contains_key(key.as_str().unwrap()), "Missing {key}");
    }
    for (key, value) in args {
        let rule = &schema["properties"][key];
        ensure!(!rule.is_null(), "Unknown argument {key:?}");
        let valid = match rule["type"].as_str() {
            Some("string") => value
                .as_str()
                .is_some_and(|s| !s.trim().is_empty() && !s.contains('\0')),
            Some("array") => value.as_array().is_some_and(|v| {
                v.iter()
                    .all(|e| e.as_str().is_some_and(|s| !s.contains('\0')))
            }),
            Some("integer") => value.as_u64().is_some_and(|n| (1..=86400).contains(&n)),
            Some("boolean") => value.is_boolean(),
            Some("object") => value.is_object(),
            _ => false,
        };
        ensure!(
            valid
                && (rule["const"].is_null() || rule["const"] == *value)
                && rule["enum"].as_array().is_none_or(|v| v.contains(value)),
            "Invalid {key:?}"
        );
    }
    Ok(())
}
fn allowed(scope: Option<&ResolvedScope>, target: &str) -> bool {
    scope.is_none_or(|s| {
        scope_allows_target_aliases(s, &["loop"], target.trim_start_matches("loop/"))
    })
}
pub async fn discover(
    cwd: Option<&str>,
    no_scope: bool,
    trusted: bool,
    query: Option<&str>,
    inspect: Option<&str>,
) -> Result<Value> {
    let scope = load_scope_for_cwd(cwd, no_scope).await?;
    let mut out = Vec::new();
    for op in registry() {
        if !allowed(scope.as_ref(), op.target) {
            continue;
        }
        let requires_approval = op.approval && (!trusted || op.target == "loop/permission.request");
        let mut row =
            json!({"target":op.target,"summary":op.summary,"requiresApproval":requires_approval});
        if Some(op.target) == inspect {
            row["inputSchema"] = op.schema.clone();
            return Ok(row);
        }
        if query.is_none_or(|q| {
            let q = q.to_lowercase();
            glob_match(&q, op.target)
                || op.target.contains(&q)
                || op.summary.to_lowercase().contains(&q)
        }) {
            out.push(row);
        }
    }
    ensure!(inspect.is_none(), "Unknown or out-of-scope Loop operation");
    Ok(Value::Array(out))
}

fn compile(target: &str, a: &Value, context: &ContextInfo) -> Result<Req> {
    let opt = |k: &str| a[k].as_str().map(str::to_owned);
    let s = |k: &str| opt(k).unwrap_or_default();
    let list = |k: &str| -> Vec<String> {
        a[k].as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect()
    };
    let name = s("name");
    let peer = s("peer");
    let ticket = s("ticket");
    let program = s("program");
    let description = s("description");
    let fixed_args = list("fixedArgs");
    let env_allow = list("envAllow");
    let cwd = opt("cwd");
    let timeout_secs = a["timeoutSecs"]
        .as_u64()
        .unwrap_or(crate::state::DEFAULT_CMD_TIMEOUT_SECS);
    let targets = list("targets");
    if a.get("targets").is_some() {
        ensure!(!targets.is_empty(), "Specify at least one target name");
        for t in &targets {
            ensure!(
                crate::state::validate_target_name(t)? == *t,
                "Use exact lowercase target names"
            );
        }
    }
    let receipt_scope =
        || crate::operations::digest(&(&context.cwd, Option::<String>::None, context.no_scope));
    Ok(match target {
        "loop/extension.list" => Req::Extension {
            action: crate::extensions::Action::List,
        },
        "loop/extension.install" | "loop/extension.update" => {
            let source = std::path::PathBuf::from(s("source"));
            let digest = s("digest");
            ensure!(source.is_absolute(), "Use an absolute package directory");
            ensure!(
                digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
                "Use the SHA-256 digest from loop extension inspect"
            );
            Req::Extension {
                action: crate::extensions::Action::Publish {
                    source,
                    digest,
                    update: target == "loop/extension.update",
                    reviewed_epoch: None,
                },
            }
        }
        "loop/extension.remove" => Req::Extension {
            action: crate::extensions::Action::Remove {
                name: crate::state::validate_target_name(&name)?,
                reviewed_epoch: None,
            },
        },
        "loop/job.list" => Req::Control {
            action: crate::operations::Action::ScopedList {
                scope: receipt_scope()?,
                after: opt("after"),
            },
        },
        "loop/job.cancel" => Req::Control {
            action: crate::operations::Action::ScopedCancel {
                id: s("id"),
                scope: receipt_scope()?,
            },
        },
        "loop/daemon.status" => Req::Status,
        "loop/daemon.stop" => Req::Shutdown,
        "loop/device.list" => Req::Peers { metrics: false },
        "loop/device.invite" => Req::Invite {
            ttl_hours: 1,
            max_uses: 1,
            auto_allow: false,
        },
        "loop/device.join" => Req::Join {
            ticket,
            name: opt("name"),
        },
        "loop/device.allow" => Req::Allow {
            reviewed_epoch: None,
            delegatable: a["delegatable"].as_bool().unwrap_or(false),
            keep: a["keep"].as_bool().unwrap_or(false),
            ttl_secs: a["ttlSecs"].as_u64(),
            max_uses: a["maxUses"].as_u64().map(|n| n as u32),
            approval_required: a["approvalRequired"].as_bool().unwrap_or(false),
            peer,
            only: Some(targets),
            all: false,
        },
        "loop/device.revoke" => Req::Revoke { peer },
        "loop/permission.delegate" => Req::Delegate {
            from: s("from"),
            recipient: s("recipient"),
            uses: a["maxUses"].as_u64().context("Missing maxUses")? as u32,
            ttl_secs: a["ttlSecs"].as_u64(),
            cwd: context.cwd.clone(),
        },
        "loop/permission.list" => Req::Control {
            action: crate::operations::Action::Access,
        },
        "loop/target.describe" => Req::Control {
            action: crate::operations::Action::Describe {
                name,
                capability: serde_json::from_value(a["capability"].clone())?,
            },
        },
        "loop/target.add" => Req::Control {
            action: crate::operations::Action::Add {
                manifest: serde_json::from_value(a.clone())?,
                check: false,
            },
        },
        "loop/network.transfer" => Req::Network {
            action: Net::Transfer { peer },
        },
        "loop/network.leave" => Req::Network { action: Net::Leave },
        "loop/network.recover" => Req::Network {
            action: Net::Recover,
        },
        "loop/network.status" => Req::Network {
            action: Net::Status,
        },
        "loop/network.create" => Req::Network {
            action: if a["manual"] == true {
                Net::CreateManual
            } else {
                Net::Create
            },
        },
        "loop/network.personal" => Req::Network {
            action: Net::Personal,
        },
        "loop/network.invite" => Req::Network {
            action: Net::Invite {
                name,
                directory: a["directory"] == true,
            },
        },
        "loop/network.join" => Req::Network {
            action: Net::Join {
                ticket: crate::network::invite_ticket(&ticket).to_owned(),
            },
        },
        "loop/network.share" => Req::Network {
            action: Net::Share { targets },
        },
        "loop/network.unshare" => Req::Network {
            action: Net::Share { targets: vec![] },
        },
        "loop/network.remove" => Req::Network {
            action: Net::Remove { peer },
        },
        "loop/target.list" => Req::Targets,
        "loop/target.expose" => {
            let share_mode = opt("shareMode")
                .as_deref()
                .map(crate::capability::ShareMode::parse)
                .transpose()?;
            match s("kind").as_str() {
                "cmd" => Req::ExposeCmd {
                    name,
                    program,
                    fixed_args,
                    allow_args: a["allowArgs"]
                        .as_bool()
                        .unwrap_or_else(|| !list("allowedSubcommands").is_empty()),
                    allowed_subcommands: list("allowedSubcommands"),
                    cwd,
                    env_allow,
                    timeout_secs,
                    description,
                    share_mode,
                },
                "pipe" => Req::ExposePipe {
                    name,
                    program,
                    fixed_args,
                    cwd,
                    env_allow,
                    description,
                    share_mode,
                },
                "tcp" => Req::ExposeTcp {
                    name,
                    addr: s("addr"),
                    allow_non_loopback: a["allowNonLoopback"].as_bool().unwrap_or(false),
                    description,
                    share_mode,
                },
                "unix" => Req::ExposeUnix {
                    name,
                    path: s("path"),
                    description,
                    share_mode,
                },
                "shell" => Req::ExposeShell {
                    name,
                    cwd,
                    timeout_secs,
                    description,
                },
                _ => bail!("Unknown target kind"),
            }
        }
        "loop/target.mode" => Req::Control {
            action: crate::operations::Action::SetShareMode {
                name,
                share_mode: crate::capability::ShareMode::parse(&s("shareMode"))?,
                reviewed_epoch: None,
            },
        },
        "loop/target.inventory" => Req::Control {
            action: crate::operations::Action::Targets { name: None },
        },
        "loop/target.disable" | "loop/target.enable" => Req::Control {
            action: crate::operations::Action::SetEnabled {
                name,
                enabled: target == "loop/target.enable",
                reviewed_epoch: None,
            },
        },
        "loop/target.remove" => Req::Unexpose { name },
        "loop/hook.list" => Req::HookList,
        "loop/hook.create" => Req::HookAdd {
            name,
            stage: s("stage"),
            program,
            fixed_args,
            target_pattern: opt("targetPattern"),
            timeout_secs: a["timeoutSecs"]
                .as_u64()
                .unwrap_or(crate::hooks::DEFAULT_HOOK_TIMEOUT_SECS),
        },
        "loop/hook.remove" => Req::HookRemove { name },
        "loop/hook.enable" | "loop/hook.disable" => Req::HookSetEnabled {
            name,
            enabled: target == "loop/hook.enable",
        },
        _ => bail!("Unknown Loop operation"),
    })
}

const TTL: Duration = Duration::from_secs(300);
#[derive(Default)]
pub(crate) struct Inbox {
    queue: Mutex<BTreeMap<String, Entry>>,
    agents: agents::Sessions,
}
struct Entry {
    context: ContextInfo,
    target: String,
    request: Option<Req>,
    remote: Option<tokio::sync::oneshot::Sender<bool>>,
    preview: Value,
    deadline: Instant,
    expires: u64,
    decision: Option<bool>,
    bytes: usize,
}
impl Entry {
    fn report(&self, id: &str, owner: bool) -> Value {
        let mut v = json!({"approvalId":id,"target":self.target,"expiresAt":self.expires,
            "status":match self.decision{None=>"approval_required",Some(true)=>"approved",Some(false)=>"denied"}});
        if owner {
            v["arguments"] = self.preview.clone();
            v["cwd"] = json!(self.context.cwd);
            v["ignoresFolderScope"] = json!(self.context.no_scope);
            if self.remote.is_none() && !self.context.no_scope {
                v["agentId"] = json!(agents::id(&self.context));
            }
        } else if self.remote.is_none() && self.decision != Some(false) {
            v["nextStep"]=json!("The local owner can review in Loop (P) or loop approvals. Check with loop_inspect type approval, then call loop_run with the resume arguments in this same session.");
            v["resume"] = json!({"target":"loop/permission.resume","arguments":{"id":id}});
        }
        v
    }
}
impl Inbox {
    /// The waiting stream owns the decision. No reusable approval token crosses the network.
    pub(crate) async fn approve_call(
        &self,
        peer: &str,
        id: &str,
        target: &str,
        args: Option<&[String]>,
    ) -> Result<()> {
        let ticket = hex_encode(&random_bytes::<16>()?);
        let (sender, rx) = tokio::sync::oneshot::channel();
        let wait = Duration::from_secs(60);
        let mut entry = Entry {
            context: ContextInfo {
                session: String::new(),
                cwd: None,
                no_scope: false,
                trusted: false,
            },
            target: target.into(),
            request: None,
            remote: Some(sender),
            preview: json!({"peer":peer,"endpointId":id,"args":args,"access":if args.is_some(){"one command including stdin"}else{"one entire tunnel"}}),
            deadline: Instant::now() + wait,
            expires: now_unix_secs() + wait.as_secs(),
            decision: None,
            bytes: 0,
        };
        entry.bytes = serde_json::to_vec(&entry.report(&ticket, true))?.len() + 1;
        {
            let mut queue = self.live()?;
            ensure!(
                entry.bytes + queue.values().map(|e| e.bytes).sum::<usize>()
                    < crate::protocol::MAX_FRAME_BYTES / 2,
                "Approval queue full"
            );
            queue.insert(ticket, entry);
        }
        let approved = tokio::time::timeout(wait, rx)
            .await
            .context("Approval timed out")??;
        ensure!(approved, "Owner denied this call");
        Ok(())
    }

    fn live(&self) -> Result<std::sync::MutexGuard<'_, BTreeMap<String, Entry>>> {
        let mut queue = self
            .queue
            .lock()
            .map_err(|_| anyhow::anyhow!("Approval inbox unavailable"))?;
        queue.retain(|_, entry| {
            Instant::now() < entry.deadline
                && entry.remote.as_ref().is_none_or(|tx| !tx.is_closed())
        });
        Ok(queue)
    }
}

async fn dispatch(
    shared: &SharedDaemon,
    request: Req,
    scope: Option<&ResolvedScope>,
) -> Result<Value> {
    // Only compile() produces these requests, and it cannot produce another management action.
    let reply = Box::pin(crate::rpc::handle_local_rpc(shared.clone(), request)).await;
    let data = reply.data.ok_or_else(|| {
        anyhow::anyhow!(
            "{}",
            reply.error.unwrap_or_else(|| "Missing Loop reply".into())
        )
    })?;
    match data {
        Data::Report { mut report } => {
            if let Some(entries) = report.get_mut("connections").and_then(Value::as_object_mut) {
                let name = shared.store.read(|st| st.name.clone()).await;
                let id = shared.transport.endpoint_id();
                entries.retain(|target, _| {
                    scope.is_none_or(|s| scope_allows_device(s, &name, &id, true, target))
                });
            }
            if let Some(packages) = report.get_mut("extensions").and_then(Value::as_object_mut) {
                let name = shared.store.read(|st| st.name.clone()).await;
                let id = shared.transport.endpoint_id();
                packages.retain(|_, package| {
                    package["targets"].as_array().is_some_and(|targets| {
                        targets.iter().all(|t| {
                            t.as_str().is_some_and(|target| {
                                scope.is_none_or(|s| {
                                    scope_allows_device(s, &name, &id, true, target)
                                })
                            })
                        })
                    })
                });
            }
            Ok(report)
        }
        Data::Status(s) => Ok(
            json!({"ok":s.ok,"name":s.name,"deviceId":s.device_id,"peerCount":s.peer_count,"allowedPeers":s.allowed_peers,"targetCount":s.target_count,"hookCount":s.hook_count}),
        ),
        Data::Hooks(h) => Ok(
            json!({"hooks":h.hooks.into_iter().map(|r|json!({"name":r.name,"enabled":r.enabled,"stage":r.stage,"targetPattern":r.target_pattern,"timeoutSecs":r.timeout_secs})).collect::<Vec<_>>()}),
        ),
        Data::Hook(h) => Ok(json!({"ok":h.ok,"name":h.hook.name,"enabled":h.hook.enabled})),
        Data::Targets(mut t) => {
            let name = shared.store.read(|s| s.name.clone()).await;
            let endpoint = shared.transport.endpoint_id();
            t.targets.retain(|t| {
                scope.is_none_or(|s| scope_allows_device(s, &name, &endpoint, true, &t.name))
            });
            Ok(serde_json::to_value(t)?)
        }
        other => Ok(serde_json::to_value(other)?),
    }
}

pub(crate) async fn handle(shared: &SharedDaemon, action: Action) -> Result<Value> {
    let inbox = &shared.approvals;
    match action {
        Action::Session {
            context,
            label,
            pid,
        } => inbox.agents.register(&context, &label, pid),
        Action::Agents => inbox.agents.list(),
        Action::Trust {
            id,
            trusted,
            approval,
        } => {
            // A trust decision from review is valid only for that live request.
            // Other requests, including explicit review requests, stay pending.
            let mut queue = inbox.live()?;
            let entry = if let Some(key) = approval {
                let entry = queue.get_mut(&key).context("Request expired")?;
                ensure!(
                    trusted
                        && entry.decision.is_none()
                        && entry.remote.is_none()
                        && !entry.context.no_scope
                        && agents::id(&entry.context) == id,
                    "This request cannot grant agent trust"
                );
                Some(entry)
            } else {
                None
            };
            inbox.agents.set(&id, trusted)?;
            if let Some(entry) = entry {
                entry.decision = Some(true);
            }
            Ok(
                json!({"trusted": trusted, "status": if trusted { "trusted" } else { "review_required" }}),
            )
        }
        Action::Pending => {
            let queue = inbox.live()?;
            Ok(
                json!({"pending":queue.iter().filter(|(_,e)|e.decision.is_none()).map(|(id,e)|e.report(id,true)).collect::<Vec<_>>()}),
            )
        }
        Action::Decide { id, allow } => {
            let mut queue = inbox.live()?;
            let e = queue.get_mut(&id).context("Unknown or expired approval")?;
            ensure!(e.decision.is_none(), "Already decided");
            e.decision = Some(allow);
            let report = e.report(&id, false);
            if let Some(sender) = e.remote.take() {
                queue.remove(&id);
                sender
                    .send(allow)
                    .map_err(|_| anyhow::anyhow!("Caller disconnected"))?;
            }
            Ok(report)
        }
        Action::Check {
            context,
            id,
            consume,
        } => {
            let scope = load_scope_for_cwd(context.cwd.as_deref(), context.no_scope).await?;
            let req = {
                let mut queue = inbox.live()?;
                let e = queue
                    .get(&id)
                    .filter(|e| {
                        e.remote.is_none()
                            && e.context.session == context.session
                            && e.context.cwd == context.cwd
                            && e.context.no_scope == context.no_scope
                    })
                    .context("Unknown, expired or already used approval in this session")?;
                ensure!(
                    allowed(scope.as_ref(), &e.target),
                    "Operation blocked by current folder scope"
                );
                if !consume || e.decision != Some(true) {
                    return Ok(e.report(&id, false));
                }
                // Consume under the lock before dispatch. A lost reply cannot be replayed.
                queue
                    .remove(&id)
                    .unwrap()
                    .request
                    .context("Not a local approval")?
            };
            dispatch(shared, req, scope.as_ref()).await
        }
        Action::Call {
            context,
            mut target,
            mut arguments,
        } => {
            ensure!(
                serde_json::to_vec(&arguments)?.len() <= 16384,
                "Arguments exceed 16 KiB"
            );
            let scope = load_scope_for_cwd(context.cwd.as_deref(), context.no_scope).await?;
            let lookup = |name: &str| -> Result<&Operation> {
                ensure!(
                    allowed(scope.as_ref(), name),
                    "Operation blocked by folder scope"
                );
                registry()
                    .iter()
                    .find(|o| o.target == name)
                    .context("Unknown Loop operation")
            };
            let mut op = lookup(&target)?;
            validate(&op.schema, &arguments)?;
            let explicit_review = target == "loop/permission.request";
            if explicit_review {
                target = arguments["target"].as_str().unwrap().to_owned();
                op = lookup(&target)?;
                ensure!(
                    op.approval && target != "loop/permission.request",
                    "Request a specific change"
                );
                arguments = arguments["arguments"].take();
                validate(&op.schema, &arguments)?;
            }
            let mut req = compile(&target, &arguments, &context)?;
            if !op.approval {
                return dispatch(shared, req, scope.as_ref()).await;
            }
            let mut preview = arguments;
            if let Req::Extension { action } = &mut req {
                use crate::extensions::Action as Ext;
                let revision = shared.store.epoch();
                match action {
                    Ext::Publish {
                        source,
                        reviewed_epoch,
                        ..
                    } => {
                        *reviewed_epoch = Some(revision);
                        preview["review"] = json!("Review the local package code and compare the digest with loop extension inspect before approving. Updates clear existing grants.");
                        if let Ok(inspected) = crate::extensions::inspect(source) {
                            preview["access"] = json!({
                                "authority": inspected["authority"],
                                "declaredAuthority": inspected["declaredAuthority"],
                                "authorityNotice": inspected["authorityNotice"],
                            });
                        }
                    }
                    Ext::Remove { reviewed_epoch, .. } => *reviewed_epoch = Some(revision),
                    Ext::List => unreachable!(),
                }
                preview["stateRevision"] = json!(revision);
            }
            if let Req::Control {
                action:
                    crate::operations::Action::SetEnabled { reviewed_epoch, .. }
                    | crate::operations::Action::SetShareMode { reviewed_epoch, .. },
            } = &mut req
            {
                *reviewed_epoch = Some(shared.store.epoch());
                preview["stateRevision"] = json!(*reviewed_epoch);
            }
            if let Req::Allow {
                only,
                all,
                reviewed_epoch,
                ..
            } = &mut req
            {
                *reviewed_epoch = Some(shared.store.epoch());
                preview["stateRevision"] = json!(*reviewed_epoch);
                let names: Vec<String> = if let Some(list) = only {
                    list.clone()
                } else if *all {
                    shared
                        .store
                        .read(|st| st.targets.keys().cloned().collect())
                        .await
                } else {
                    vec![]
                };
                if !names.is_empty() {
                    if let Ok(access) = crate::extensions::approval_access(shared, &names).await {
                        preview["access"] = access;
                    }
                }
            }
            if let Req::Network {
                action: Net::Share { targets },
            } = &req
            {
                if !targets.is_empty() {
                    if let Ok(access) = crate::extensions::approval_access(shared, targets).await {
                        preview["access"] = access;
                    }
                }
            }
            match &mut req {
                Req::Delegate {
                    recipient,
                    from,
                    cwd,
                    ..
                } => {
                    let (provider, name, id) =
                        crate::rpc::delegation_route(shared, recipient, from, cwd.as_deref())
                            .await?;
                    preview["providerEndpoint"] = json!(provider.endpoint_id);
                    preview["recipientEndpoint"] = json!(id);
                    *from = format!("{}/{name}", provider.endpoint_id);
                    *recipient = id;
                }
                Req::Join { ticket, .. }
                | Req::Network {
                    action: Net::Join { ticket },
                } => {
                    let t = if ticket.starts_with("loopnet1_") {
                        crate::network::decode_network_invite(ticket)?
                    } else {
                        decode_ticket(ticket)?
                    };
                    preview.as_object_mut().unwrap().remove("ticket");
                    preview["host"] = json!(t.host_name);
                    preview["endpointId"] = json!(t.endpoint_id);
                    preview["expiresAt"] = json!(t.expires_at);
                    if ticket.starts_with("loopnet1_") && t.auto_allow {
                        preview["sharing"] = json!("Automatically share current and future tools with all network devices, except shells, bound resources and versioned actions.");
                    }
                }
                Req::Allow { peer, .. }
                | Req::Revoke { peer }
                | Req::Network {
                    action: Net::Remove { peer } | Net::Transfer { peer },
                } => {
                    *peer = shared.store.read(|st| st.find_peer_id(peer)).await?;
                    preview["endpointId"] = json!(peer);
                }
                Req::Network {
                    action: Net::Personal,
                } => {
                    preview["sharing"] = json!("Share current and future tools with all network devices, except shells, bound resources and versioned actions. Pending network invitations expire.");
                }
                _ => {}
            }
            if !explicit_review && inbox.agents.trusted(&context)? {
                return dispatch(shared, req, scope.as_ref()).await;
            }
            let mut queue = inbox.live()?;
            // Retrying an unanswered request must not flood the owner with copies.
            if let Some((id, entry)) = queue.iter().find(|(_, entry)| {
                entry.decision.is_none()
                    && entry.remote.is_none()
                    && entry.context.session == context.session
                    && entry.target == target
                    && entry.preview == preview
                    && serde_json::to_value(&entry.request).ok() == serde_json::to_value(&req).ok()
            }) {
                return Ok(entry.report(id, false));
            }
            let id = hex_encode(&random_bytes::<16>()?);
            let mut e = Entry {
                context,
                target,
                request: Some(req),
                remote: None,
                preview,
                deadline: Instant::now() + TTL,
                expires: now_unix_secs() + TTL.as_secs(),
                decision: None,
                bytes: 0,
            };
            // The owner must always be able to retrieve the entire pending list.
            // Also charge redacted ticket payloads even though previews hide them.
            e.bytes = serde_json::to_vec(&e.report(&id, true))?
                .len()
                .max(serde_json::to_vec(&e.request)?.len())
                + 1;
            let envelope = crate::protocol::DaemonReply::ok(Data::Report {
                report: json!({"pending":[]}),
            });
            let session_used = queue
                .values()
                .filter(|entry| entry.context.session == e.context.session)
                .map(|entry| entry.bytes)
                .sum::<usize>();
            ensure!(
                session_used + e.bytes <= 256 * 1024,
                "This session has too many pending approvals"
            );
            let used = queue.values().map(|entry| entry.bytes).sum::<usize>();
            ensure!(used+e.bytes+serde_json::to_vec(&envelope)?.len()<=crate::protocol::MAX_FRAME_BYTES,
                "Approval inbox exceeds the 1 MiB local message size. Finish pending requests or wait for expiry.");
            let report = e.report(&id, false);
            queue.insert(id, e);
            Ok(report)
        }
    }
}

/// Terminal-safe owner preview. Escape control characters, invisible text and direction changes.
pub fn preview(item: &Value) -> String {
    let text = format!(
        "{}  {}  cwd={}  ignoreScope={}",
        item["target"].as_str().unwrap_or("?"),
        item["arguments"],
        item["cwd"],
        item["ignoresFolderScope"]
    );
    let mut safe = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii_graphic() || c == ' ' {
            safe.push(c)
        } else {
            safe.extend(c.escape_unicode())
        }
    }
    safe
}
