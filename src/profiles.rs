// SPDX-License-Identifier: AGPL-3.0-only
//! Owner-side local agent access policies.
//! By default, local agents dynamically see all added commands, services, and MCP servers in Loop
//! (excluding raw `shell`). Use `loop agents add <name> --only ...` to narrow an agent,
//! `loop agents revoke <name>` to block one, or `loop agents allow <name>` to restore default access.
//! No MCP request can choose an agent name or change permissions.
use anyhow::{bail, ensure, Context, Result};
use loop_pipe::envelope::{
    capability_pattern_matches, normalize_http_path, parse_http_url, AutonomousEnvelope,
};
use loop_pipe::{
    client::{effective_access as rpc_effective_access, rpc_call},
    identity::{atomic_write_private, hex_encode, now_unix_secs, random_bytes, short_device_id},
    protocol::{
        DaemonData as Data, DaemonRequest as Req, EffectiveAccessReply, EffectiveTargetAccess,
        MapReplyData,
    },
    state::{parse_duration_secs, validate_target_name},
    sys::ensure_private_dir,
    whitelist::{split_target_action_pattern, ActionPolicy},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    /// Dynamic access to all supported tools (`cmd`, `tcp`, `unix`, `mcp`) across your Loop.
    MyLoop,
    /// Pinned subset of tools (`loop agents add <name> --only ...`).
    Selected,
    /// Explicitly blocked (`loop agents revoke <name>`).
    Revoked,
}

fn default_selected() -> AccessMode {
    AccessMode::Selected
}

fn deserialize_scope<'de, D>(deserializer: D) -> std::result::Result<Scope, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(
        Option::<Scope>::deserialize(deserializer)?.unwrap_or(Scope {
            mode: AccessMode::Revoked,
            grants: Vec::new(),
            expires: None,
        }),
    )
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub generation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(deserialize_with = "deserialize_scope")]
    pub scope: Scope,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Scope {
    #[serde(default = "default_selected")]
    pub mode: AccessMode,
    #[serde(default)]
    pub grants: Vec<Grant>,
    pub expires: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Grant {
    pub endpoint: String,
    pub computer: String,
    pub tool: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<String>,
}

impl Grant {
    pub fn action_policy(&self, target_allow: Option<Vec<String>>) -> ActionPolicy {
        let caller_allow = if self.actions.is_empty() {
            None
        } else {
            Some(self.actions.clone())
        };
        ActionPolicy {
            target_allow,
            caller_allow,
        }
    }
}

fn valid_generation(id: &str) -> bool {
    id.len() == 24 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn validate(name: &str) -> Result<()> {
    ensure!(
        validate_target_name(name)? == name && name.len() <= 36,
        "Use a short lowercase agent name"
    );
    Ok(())
}

/// Applies a signed capability envelope to an MCP tool call before any daemon/network work.
pub fn enforce_capability_call(
    envelope: &AutonomousEnvelope,
    name: &str,
    args: &Value,
) -> Result<()> {
    if matches!(
        name,
        "loop__search"
            | "loop_search"
            | "status"
            | "find_apps"
            | "loop__inspect"
            | "loop_inspect"
            | "get_app"
    ) {
        return Ok(());
    }
    let nested = args.get("arguments").unwrap_or(args);
    let tool = args
        .get("tool")
        .or_else(|| args.get("app"))
        .or_else(|| args.get("target"))
        .and_then(Value::as_str)
        .unwrap_or(name);
    let app = tool.split_once("__").map_or(tool, |(app, _)| app);
    let short_app = app.rsplit('/').next().unwrap_or(app);

    let mut destination_host = nested
        .get("host")
        .and_then(Value::as_str)
        .map(str::to_string);
    if destination_host.is_none() {
        for key in ["url", "path"] {
            if let Some(raw) = nested.get(key).and_then(Value::as_str) {
                if raw.starts_with("http://") || raw.starts_with("https://") {
                    destination_host = Some(parse_http_url(raw)?.host);
                    break;
                }
            }
        }
    }
    let permitted = envelope.network.allowed_hosts.iter().any(|pattern| {
        capability_pattern_matches(tool, pattern)
            || capability_pattern_matches(app, pattern)
            || capability_pattern_matches(short_app, pattern)
            || destination_host
                .as_deref()
                .is_some_and(|host| capability_pattern_matches(host, pattern))
    });
    ensure!(
        permitted,
        "Signed capability token does not allow tool or host \"{tool}\""
    );

    if let Some(method) = nested.get("method").and_then(Value::as_str) {
        ensure!(
            envelope
                .network
                .allowed_methods
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(method)),
            "Signed capability token does not allow HTTP method {method}"
        );
    }
    if let Some(path) = nested.get("path").and_then(Value::as_str) {
        let normalized = normalize_http_path(path);
        ensure!(
            !envelope
                .network
                .denied_path_prefixes
                .iter()
                .any(|denied| normalized == *denied
                    || normalized.starts_with(&format!("{}/", denied.trim_end_matches('/')))),
            "Signed capability token denies request path"
        );
    }
    Ok(())
}

fn file(root: &Path, name: &str) -> PathBuf {
    root.join("agents").join(format!("{name}.json"))
}

impl Profile {
    pub fn default_my_loop(name: &str) -> Self {
        Self {
            generation: format!("my-loop:{name}"),
            owner: None,
            scope: Scope {
                mode: AccessMode::MyLoop,
                grants: Vec::new(),
                expires: None,
            },
        }
    }

    pub fn expired(&self) -> bool {
        self.scope.expires.is_some_and(|t| t <= now_unix_secs())
    }

    pub fn mode(&self) -> &'static str {
        match self.scope.mode {
            AccessMode::Revoked => "Revoked",
            _ if self.expired() => "Expired",
            AccessMode::MyLoop => "My Loop",
            AccessMode::Selected => "Selected tools",
        }
    }

    pub fn load_file(root: &Path, name: &str) -> Result<Option<Self>> {
        validate(name)?;
        let path = file(root, name);
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(err).with_context(|| format!("Cannot read the access of agent {name}"))
            }
        };
        let p: Self = serde_json::from_slice(&bytes)
            .with_context(|| format!("Invalid access for agent {name}"))?;
        ensure!(valid_generation(&p.generation), "Invalid agent record");
        if p.scope.mode != AccessMode::Revoked {
            ensure!(
                p.owner.as_deref().is_some_and(|o| !o.is_empty()),
                "Invalid agent record: the owner is missing"
            );
        }
        Ok(Some(p))
    }

    pub fn active(root: &Path, name: &str) -> Result<Self> {
        let Some(p) = Self::load_file(root, name)? else {
            return Ok(Self::default_my_loop(name));
        };
        ensure!(
            p.scope.mode != AccessMode::Revoked,
            "Access was removed for {name}. Run `loop agents allow {name}` to give it back."
        );
        ensure!(
            !p.expired(),
            "Access ended for {name}. Renew it with `loop agents allow {name}` or `loop agents add {name} ... --replace`."
        );
        if p.scope.mode == AccessMode::Selected {
            ensure!(
                !p.scope.grants.is_empty(),
                "No actions chosen for {name}. Update its access with `loop agents add {name} --only ... --replace`."
            );
        }
        Ok(p)
    }

    pub async fn connect(&self, root: &Path) -> Result<()> {
        let Data::Status(host) = rpc_call(root, &Req::Status)
            .await
            .context("Loop is not running on this computer. Start it with loop up.")?
        else {
            bail!("Loop did not answer")
        };
        ensure!(
            host.plugin_ready,
            "Restart Loop with the latest version first."
        );
        if let Some(ref owner) = self.owner {
            ensure!(
                host.endpoint_id == *owner,
                "This computer changed. Connect the agent again."
            );
        }
        Ok(())
    }
}

pub fn supported(kind: &str, allow_args: bool) -> bool {
    kind == "cmd" || kind == "tcp" || kind == "unix" || (kind == "mcp" && !allow_args)
}

/// Evaluates an agent's effective access across every target in `map`,
/// matching the exact access and action-allowlist rules enforced by `mcp/`.
pub fn evaluate_effective_access(
    root: &Path,
    endpoint_id: &str,
    agent: &str,
    mut map: MapReplyData,
) -> Result<EffectiveAccessReply> {
    validate(agent)?;
    map.targets.sort_by(|a, b| a.target.cmp(&b.target));

    enum ProfileState {
        Active(Profile),
        Blocked {
            mode: &'static str,
            expires: Option<u64>,
            reason: String,
        },
    }

    let state = match Profile::load_file(root, agent) {
        Ok(None) => ProfileState::Active(Profile::default_my_loop(agent)),
        Ok(Some(p)) => {
            if p.scope.mode == AccessMode::Revoked {
                ProfileState::Blocked {
                    mode: "revoked",
                    expires: p.scope.expires,
                    reason: format!("Agent \"{agent}\" is revoked."),
                }
            } else if p.expired() {
                ProfileState::Blocked {
                    mode: "expired",
                    expires: p.scope.expires,
                    reason: format!("Access for agent \"{agent}\" has expired."),
                }
            } else if p.owner.as_deref().is_some_and(|owner| owner != endpoint_id) {
                ProfileState::Blocked {
                    mode: "owner_mismatch",
                    expires: p.scope.expires,
                    reason: "Agent profile belongs to a different Loop host.".into(),
                }
            } else if p.scope.mode == AccessMode::Selected && p.scope.grants.is_empty() {
                ProfileState::Blocked {
                    mode: "selected",
                    expires: p.scope.expires,
                    reason: format!("No apps or actions are granted to agent \"{agent}\"."),
                }
            } else {
                ProfileState::Active(p)
            }
        }
        Err(err) => ProfileState::Blocked {
            mode: "invalid",
            expires: None,
            reason: err.to_string(),
        },
    };

    let (mode, expires, computer_tools) = match &state {
        ProfileState::Active(p) => (
            match p.scope.mode {
                AccessMode::MyLoop => "my_loop",
                AccessMode::Selected => "selected",
                AccessMode::Revoked => "revoked",
            },
            p.scope.expires,
            p.scope.mode == AccessMode::MyLoop && !p.expired(),
        ),
        ProfileState::Blocked { mode, expires, .. } => (*mode, *expires, false),
    };

    let targets = map
        .targets
        .into_iter()
        .map(|t| {
            let machine = map.machines.iter().find(|m| m.endpoint_id == t.endpoint_id);
            let is_online = t.online
                && machine.is_some_and(|m| m.online && m.availability == "online");
            let id = format!("{}/{}", t.machine, t.name);
            let target_allow = if !t.allowed_tools.is_empty() {
                Some(t.allowed_tools.clone())
            } else if !t.allowed_subcommands.is_empty() {
                Some(t.allowed_subcommands.clone())
            } else {
                None
            };

            let (effect, allowed_actions, reason) = match &state {
                ProfileState::Blocked { reason, .. } => {
                    ("deny".to_string(), Vec::new(), Some(reason.clone()))
                }
                ProfileState::Active(p) => {
                    if agent == "hosted" && t.location != "local" {
                        (
                            "deny".to_string(),
                            Vec::new(),
                            Some("Hosted agent only accesses targets on this computer.".into()),
                        )
                    } else if !supported(&t.kind, t.allow_args) {
                        let why = match t.kind.as_str() {
                            "shell" => "Raw shell targets are not exposed to agents.".to_string(),
                            "pipe" => "Pipe targets are not exposed to agents.".to_string(),
                            "mcp" if t.allow_args => {
                                "MCP targets with dynamic arguments are not exposed to agents."
                                    .to_string()
                            }
                            other => format!("Target kind \"{other}\" is not supported for agents."),
                        };
                        ("deny".to_string(), Vec::new(), Some(why))
                    } else {
                        match p.scope.mode {
                            AccessMode::MyLoop => {
                                let policy = ActionPolicy {
                                    target_allow,
                                    caller_allow: None,
                                };
                                let actions = policy.visible_allowed_actions();
                                let why = if !is_online {
                                    Some("Target or computer is currently offline.".into())
                                } else {
                                    None
                                };
                                ("allow".to_string(), actions, why)
                            }
                            AccessMode::Selected => {
                                let is_your_loop = machine
                                    .is_some_and(|m| m.loop_side.as_deref() == Some("yourLoop"));
                                if !is_your_loop {
                                    (
                                        "deny".to_string(),
                                        Vec::new(),
                                        Some(
                                            "Selected agents can only access targets on Your Loop."
                                                .into(),
                                        ),
                                    )
                                } else if let Some(grant) = p.scope.grants.iter().find(|g| {
                                    g.endpoint == t.endpoint_id
                                        && g.kind == t.kind
                                        && g.tool == t.name
                                }) {
                                    let policy = grant.action_policy(target_allow);
                                    let actions = policy.visible_allowed_actions();
                                    if policy.target_allow.is_some()
                                        && policy.caller_allow.is_some()
                                        && actions.is_empty()
                                    {
                                        (
                                            "deny".to_string(),
                                            Vec::new(),
                                            Some(
                                                "No permitted actions remain after intersecting target and agent allowlists."
                                                    .into(),
                                            ),
                                        )
                                    } else {
                                        let why = if !is_online {
                                            Some("Target or computer is currently offline.".into())
                                        } else {
                                            None
                                        };
                                        ("allow".to_string(), actions, why)
                                    }
                                } else {
                                    (
                                        "deny".to_string(),
                                        Vec::new(),
                                        Some(
                                            "Not included in this agent's selected grants.".into(),
                                        ),
                                    )
                                }
                            }
                            AccessMode::Revoked => (
                                "deny".to_string(),
                                Vec::new(),
                                Some(format!("Agent \"{agent}\" is revoked.")),
                            ),
                        }
                    }
                }
            };

            EffectiveTargetAccess {
                id,
                name: t.name,
                computer: t.machine,
                kind: t.kind,
                online: is_online,
                effect,
                allowed_actions,
                reason,
            }
        })
        .collect();

    Ok(EffectiveAccessReply {
        ok: true,
        agent: agent.to_owned(),
        mode: mode.to_owned(),
        expires,
        computer_tools,
        targets,
    })
}

pub async fn available(root: &Path) -> Result<Vec<Grant>> {
    let Data::Map(data) = rpc_call(
        root,
        &Req::Map {
            query: None,
            peer: None,
        },
    )
    .await?
    else {
        bail!("Could not load your computers")
    };
    Ok(data
        .targets
        .into_iter()
        .filter(|t| {
            t.online
                && supported(&t.kind, t.allow_args)
                && !t.endpoint_id.is_empty()
                && data.machines.iter().any(|m| {
                    m.endpoint_id == t.endpoint_id
                        && m.online
                        && m.availability == "online"
                        && m.loop_side.as_deref() == Some("yourLoop")
                })
        })
        .map(|t| Grant {
            endpoint: t.endpoint_id,
            computer: t.machine,
            tool: t.name,
            kind: t.kind,
            actions: Vec::new(),
        })
        .collect())
}

fn resolve_grants(available: &[Grant], names: &str, owner: &str) -> Result<Vec<Grant>> {
    let mut grants: Vec<Grant> = Vec::new();
    for raw in names.split(',') {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let (machine, app_spec) = raw
            .split_once('/')
            .map_or((None, raw), |(m, t)| (Some(m), t));
        let (app_name, action_opt) = split_target_action_pattern(app_spec)?;
        let name = validate_target_name(app_name)?;
        let mut matches = available.iter().filter(|g| {
            g.tool == name
                && match machine {
                    None => g.endpoint == owner,
                    Some(m)
                        if m.eq_ignore_ascii_case("local") || m.eq_ignore_ascii_case("self") =>
                    {
                        g.endpoint == owner
                    }
                    Some(m) => {
                        g.computer.eq_ignore_ascii_case(m)
                            || short_device_id(&g.endpoint).eq_ignore_ascii_case(m)
                    }
                }
        });
        let g = matches.next().ok_or_else(|| {
            anyhow::anyhow!("Choose an app that is on now. {raw} cannot be shared.")
        })?;
        ensure!(
            matches.next().is_none(),
            "More than one computer has this name. Rename a computer before you give access."
        );
        if let Some(act) = action_opt {
            ensure!(
                matches!(g.kind.as_str(), "mcp" | "cmd"),
                "Action-level sharing ({raw}) is only supported for MCP apps and commands."
            );
            if let Some(existing) = grants
                .iter_mut()
                .find(|x| x.endpoint == g.endpoint && x.tool == g.tool && x.kind == g.kind)
            {
                if !existing.actions.is_empty() && !existing.actions.iter().any(|a| a == act) {
                    existing.actions.push(act.to_string());
                }
            } else {
                let mut next = g.clone();
                next.actions = vec![act.to_string()];
                grants.push(next);
            }
        } else if let Some(existing) = grants
            .iter_mut()
            .find(|x| x.endpoint == g.endpoint && x.tool == g.tool && x.kind == g.kind)
        {
            existing.actions.clear();
        } else {
            let mut next = g.clone();
            next.actions.clear();
            grants.push(next);
        }
    }
    ensure!(!grants.is_empty(), "Choose at least one app.");
    Ok(grants)
}

pub async fn selected(root: &Path, names: &str) -> Result<Vec<String>> {
    let Data::Targets(list) = rpc_call(root, &Req::Targets).await? else {
        bail!("Cannot read the available apps")
    };
    let mut result = Vec::new();
    for raw in names.split(',') {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let (app_name, action_opt) = split_target_action_pattern(raw)?;
        let name = validate_target_name(app_name)?;
        let target = list
            .targets
            .iter()
            .find(|t| t.name == name && supported(&t.kind, t.allow_args))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Choose a program, a service on a computer, or an MCP app. {raw} cannot be shared here."
                )
            })?;
        let entry = if let Some(act) = action_opt {
            ensure!(
                matches!(target.kind.as_str(), "mcp" | "cmd"),
                "Action-level sharing ({raw}) is only supported for MCP apps and commands."
            );
            format!("{name}:{act}")
        } else {
            name
        };
        if !result.contains(&entry) {
            result.push(entry);
        }
    }
    ensure!(!result.is_empty(), "Choose at least one app.");
    Ok(result)
}

pub async fn enroll_grants(
    root: &Path,
    name: &str,
    grants: Vec<Grant>,
    ttl: Option<u64>,
    replace: bool,
) -> Result<()> {
    validate(name)?;
    ensure!(!grants.is_empty(), "Choose at least one action.");
    let Data::Status(host) = rpc_call(root, &Req::Status).await? else {
        bail!("Start Loop first")
    };
    ensure!(
        host.plugin_ready,
        "Restart Loop with the latest version before you set up agents."
    );
    ensure_private_dir(&root.join("agents"))?;
    let _lock = loop_pipe::sys::DaemonLock::acquire(&root.join("agents"))?;
    let dest = file(root, name);
    if !replace {
        ensure!(
            !dest.try_exists()?,
            "This agent already has its own access. Add --replace to change it, or run `loop agents allow {name}`."
        );
    }
    let profile = Profile {
        owner: Some(host.endpoint_id),
        generation: hex_encode(&random_bytes::<12>()?),
        scope: Scope {
            mode: AccessMode::Selected,
            grants,
            expires: ttl.map(|v| now_unix_secs().saturating_add(v)),
        },
    };
    atomic_write_private(&dest, &serde_json::to_vec(&profile)?)
}

pub async fn enroll_my_loop(
    root: &Path,
    name: &str,
    ttl: Option<u64>,
    replace: bool,
) -> Result<()> {
    validate(name)?;
    let Data::Status(host) = rpc_call(root, &Req::Status).await? else {
        bail!("Start Loop first")
    };
    ensure!(
        host.plugin_ready,
        "Restart Loop with the latest version before you set up agents."
    );
    ensure_private_dir(&root.join("agents"))?;
    let _lock = loop_pipe::sys::DaemonLock::acquire(&root.join("agents"))?;
    let dest = file(root, name);
    if !replace {
        ensure!(
            !dest.try_exists()?,
            "This agent already has its own access. Add --replace to change it, or run `loop agents allow {name}`."
        );
    }
    let profile = Profile {
        owner: Some(host.endpoint_id),
        generation: hex_encode(&random_bytes::<12>()?),
        scope: Scope {
            mode: AccessMode::MyLoop,
            grants: Vec::new(),
            expires: ttl.map(|v| now_unix_secs().saturating_add(v)),
        },
    };
    atomic_write_private(&dest, &serde_json::to_vec(&profile)?)
}

pub async fn allow_agent(root: &Path, name: &str, ttl: Option<u64>) -> Result<Option<u64>> {
    validate(name)?;
    if let Some(secs) = ttl {
        enroll_my_loop(root, name, Some(secs), true).await?;
        let expires = Profile::load_file(root, name)?.and_then(|p| p.scope.expires);
        return Ok(expires);
    }
    let path = file(root, name);
    if path.try_exists()? {
        ensure_private_dir(&root.join("agents"))?;
        let _lock = loop_pipe::sys::DaemonLock::acquire(&root.join("agents"))?;
        let _ = fs::remove_file(path);
    }
    Ok(None)
}

pub fn revoke_agent(root: &Path, name: &str) -> Result<()> {
    validate(name)?;
    ensure_private_dir(&root.join("agents"))?;
    let _lock = loop_pipe::sys::DaemonLock::acquire(&root.join("agents"))?;
    let dest = file(root, name);
    let profile = Profile {
        owner: None,
        generation: hex_encode(&random_bytes::<12>()?),
        scope: Scope {
            mode: AccessMode::Revoked,
            grants: Vec::new(),
            expires: None,
        },
    };
    atomic_write_private(&dest, &serde_json::to_vec(&profile)?)
}

pub async fn resolve_selected(root: &Path, names: &str) -> Result<Vec<Grant>> {
    let Data::Status(host) = rpc_call(root, &Req::Status).await? else {
        bail!("Start Loop first")
    };
    resolve_grants(&available(root).await?, names, &host.endpoint_id)
}

async fn enroll(
    root: &Path,
    name: &str,
    names: &str,
    ttl: Option<u64>,
    replace: bool,
) -> Result<()> {
    let grants = resolve_selected(root, names).await?;
    enroll_grants(root, name, grants, ttl, replace).await
}

async fn update_grants_delta(
    root: &Path,
    name: &str,
    add_names: Option<&str>,
    remove_names: Option<&str>,
    ttl: Option<u64>,
) -> Result<Vec<Grant>> {
    validate(name)?;
    let Data::Status(host) = rpc_call(root, &Req::Status).await? else {
        bail!("Start Loop first")
    };
    ensure!(
        host.plugin_ready,
        "Restart Loop with the latest build before configuring agents."
    );
    let existing = Profile::load_file(root, name)?;
    let mut grants: Vec<Grant> = match existing.as_ref() {
        None => {
            ensure!(
                add_names.is_some(),
                "{name} currently has default My Loop access. Use --only <apps> to limit it first."
            );
            Vec::new()
        }
        Some(p) if p.scope.mode == AccessMode::MyLoop => {
            bail!("{name} currently has My Loop access. Use --only <apps> --replace to switch to selected apps first.");
        }
        Some(p) if p.scope.mode == AccessMode::Revoked => {
            ensure!(
                add_names.is_some(),
                "{name} is currently blocked. Pass --add <apps> or run `loop agents allow {name}`."
            );
            Vec::new()
        }
        Some(p) => p.scope.grants.clone(),
    };

    if let Some(to_add) = add_names {
        let added = resolve_selected(root, to_add).await?;
        for g in added {
            if let Some(cur) = grants
                .iter_mut()
                .find(|x| x.endpoint == g.endpoint && x.tool == g.tool && x.kind == g.kind)
            {
                if g.actions.is_empty() {
                    cur.actions.clear();
                } else if !cur.actions.is_empty() {
                    for act in g.actions {
                        if !cur.actions.iter().any(|a| a == &act) {
                            cur.actions.push(act);
                        }
                    }
                }
            } else {
                grants.push(g);
            }
        }
    }

    if let Some(to_remove) = remove_names {
        for raw in to_remove.split(',') {
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            let (machine, app_spec) = raw
                .split_once('/')
                .map_or((None, raw), |(m, t)| (Some(m), t));
            let (app_name, action_opt) = split_target_action_pattern(app_spec)?;
            let clean_app = validate_target_name(app_name)?;
            grants.retain_mut(|g| {
                let machine_matches = match machine {
                    None => g.endpoint == host.endpoint_id,
                    Some(m)
                        if m.eq_ignore_ascii_case("local") || m.eq_ignore_ascii_case("self") =>
                    {
                        g.endpoint == host.endpoint_id
                    }
                    Some(m) => {
                        g.computer.eq_ignore_ascii_case(m)
                            || short_device_id(&g.endpoint).eq_ignore_ascii_case(m)
                    }
                };
                if !machine_matches || g.tool != clean_app {
                    return true;
                }
                match action_opt {
                    None => false,
                    Some(act) => {
                        if g.actions.is_empty() {
                            return true;
                        }
                        g.actions.retain(|a| a != act);
                        !g.actions.is_empty()
                    }
                }
            });
        }
    }

    ensure!(
        !grants.is_empty(),
        "No apps would remain for {name}. Run `loop agents revoke {name}` to block access."
    );
    let expires = ttl
        .map(|v| now_unix_secs().saturating_add(v))
        .or_else(|| existing.and_then(|p| p.scope.expires));
    ensure_private_dir(&root.join("agents"))?;
    let _lock = loop_pipe::sys::DaemonLock::acquire(&root.join("agents"))?;
    let dest = file(root, name);
    let profile = Profile {
        owner: Some(host.endpoint_id),
        generation: hex_encode(&random_bytes::<12>()?),
        scope: Scope {
            mode: AccessMode::Selected,
            grants: grants.clone(),
            expires,
        },
    };
    atomic_write_private(&dest, &serde_json::to_vec(&profile)?)?;
    Ok(grants)
}

pub fn list(root: &Path) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    let agents = root.join("agents");
    if agents.try_exists()? {
        for entry in fs::read_dir(agents)? {
            let path = entry?.path();
            if path.extension().is_some_and(|x| x == "json") {
                let name = path.file_stem().unwrap_or_default().to_string_lossy();
                let Some(p) = Profile::load_file(root, &name)? else {
                    continue;
                };
                let tools: Vec<String> = p
                    .scope
                    .grants
                    .iter()
                    .map(|g| {
                        if g.actions.is_empty() {
                            format!("{}/{}", g.computer, g.tool)
                        } else {
                            format!("{}/{}:{}", g.computer, g.tool, g.actions.join(","))
                        }
                    })
                    .collect();
                out.push(json!({"name":name,"access":p.mode(),"tools":tools,"expiresAt":p.scope.expires}));
            }
        }
    }
    out.sort_by_key(|v| v["name"].to_string());
    Ok(out)
}

pub async fn command(root: &Path, args: &[String], machine: bool) -> Result<i32> {
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    let result = match words.as_slice() {
        [] | ["list"] => {
            let agents = list(root)?;
            if !machine {
                println!("My agents");
                println!("  Default  ·  My Loop (everything you added)");
                if agents.is_empty() {
                    println!("  No limits yet. Limit an agent with `loop agents add <name> --only <action>` or block one with `loop agents revoke <name>`.");
                }
                for item in &agents {
                    let exp = item["expiresAt"]
                        .as_u64()
                        .map(|ts| format!(" (expires in {})", crate::format_remaining(ts)))
                        .unwrap_or_default();
                    let tools = item["tools"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_default();
                    if tools.is_empty() {
                        println!(
                            "  {}  ·  {}{}",
                            item["name"].as_str().unwrap(),
                            item["access"].as_str().unwrap(),
                            exp
                        );
                    } else {
                        println!(
                            "  {}  ·  {}  {}{}",
                            item["name"].as_str().unwrap(),
                            item["access"].as_str().unwrap(),
                            tools,
                            exp
                        );
                    }
                }
            }
            json!({"defaultAccess":"My Loop","agents":agents})
        }
        ["config"] | ["config", _] => {
            let explicit_name = words.get(1).copied();
            let check_name = explicit_name.unwrap_or("assistant");
            Profile::active(root, check_name)?;
            let cmd = std::env::current_exe()?.canonicalize()?;
            let dir = root.canonicalize().or_else(|_| std::path::absolute(root))?;
            let args = match explicit_name {
                Some(name) => json!(["--dir", dir, "mcp", "--agent", name]),
                None => json!(["--dir", dir, "mcp"]),
            };
            let local_config = json!({"mcpServers":{"loop":{"command":cmd,"args":args}}});
            let session = crate::auth::load_session(root);
            let paired_origin = session
                .as_ref()
                .filter(|s| s.paired_computer.is_some())
                .map(|s| s.origin.trim_end_matches('/').to_owned());
            let mut output = local_config.clone();
            if let Some(ref origin) = paired_origin {
                let mcp_url = format!("{origin}/mcp");
                let connect_cmd = format!("curl -fsSL {origin}/connect.mjs | node -");
                output["unified"] = json!({
                    "mcpUrl": mcp_url,
                    "command": connect_cmd,
                });
                if !machine {
                    println!(
                        "Unified Cloud + local apps (recommended)\n  {connect_cmd}\n  MCP URL: {mcp_url}\n"
                    );
                    println!("Local-only fallback (omits Cloud-hosted apps)");
                }
            }
            if !machine {
                println!(
                    "Claude Desktop / Cursor (JSON)\n{}",
                    serde_json::to_string_pretty(&local_config)?
                );
                println!(
                    "Codex (config.toml)\n[mcp_servers.loop]\ncommand = {}\nargs = {}",
                    json!(cmd),
                    args
                );
                println!(
                    "Antigravity (~/.gemini/config/mcp_config.json)\n{}",
                    serde_json::to_string_pretty(&local_config)?
                );
                if let Some(origin) = session
                    .as_ref()
                    .filter(|_| paired_origin.is_none())
                    .map(|s| s.origin.trim_end_matches('/'))
                {
                    println!(
                        "\nNote: You are signed in to {origin}. These snippets run local `loop mcp`, which omits Cloud-hosted apps.\nFor unified Cloud + local apps, connect to {origin}/mcp via `curl -fsSL {origin}/connect.mjs | node -`."
                    );
                }
            }
            output
        }
        ["inspect"] | ["inspect", _] => {
            let name = words.get(1).copied().unwrap_or("assistant");
            validate(name)?;
            let reply = rpc_effective_access(root, Some(name)).await?;
            if machine {
                crate::print_json(&reply);
            } else {
                let exp = reply
                    .expires
                    .map(|t| format!(" (expires unix:{t})"))
                    .unwrap_or_default();
                println!("Agent: {}", reply.agent);
                println!("Mode:  {}{}", reply.mode, exp);
                println!(
                    "Computer tools (exec/read_file/write_file/job): {}",
                    if reply.computer_tools {
                        "allow"
                    } else {
                        "deny"
                    }
                );
                if reply.targets.is_empty() {
                    println!("Targets: none");
                } else {
                    println!("Targets:");
                    for target in &reply.targets {
                        let status = if target.online { "online" } else { "offline" };
                        let actions = if target.allowed_actions.is_empty() {
                            String::new()
                        } else {
                            format!(" [actions: {}]", target.allowed_actions.join(", "))
                        };
                        let why = target
                            .reason
                            .as_deref()
                            .map(|r| format!(" — {r}"))
                            .unwrap_or_default();
                        println!(
                            "  {:5}  {} ({}, {}){}{}",
                            target.effect.to_uppercase(),
                            target.id,
                            target.kind,
                            status,
                            actions,
                            why
                        );
                    }
                }
            }
            return Ok(0);
        }
        ["add", rest @ ..] => {
            let mut name: Option<&str> = None;
            let mut only: Option<&str> = None;
            let mut add_apps: Option<&str> = None;
            let mut remove_apps: Option<&str> = None;
            let mut ttl: Option<u64> = None;
            let mut replace = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i] {
                    "--only" => {
                        let val = rest
                            .get(i + 1)
                            .ok_or_else(|| anyhow::anyhow!("--only needs comma-separated apps"))?;
                        only = Some(*val);
                        i += 2;
                    }
                    "--add" => {
                        let val = rest
                            .get(i + 1)
                            .ok_or_else(|| anyhow::anyhow!("--add needs comma-separated apps"))?;
                        add_apps = Some(*val);
                        i += 2;
                    }
                    "--remove" => {
                        let val = rest.get(i + 1).ok_or_else(|| {
                            anyhow::anyhow!("--remove needs comma-separated apps")
                        })?;
                        remove_apps = Some(*val);
                        i += 2;
                    }
                    "--ttl" => {
                        let val = rest.get(i + 1).ok_or_else(|| {
                            anyhow::anyhow!("--ttl requires a duration (e.g. 1h)")
                        })?;
                        ttl = Some(parse_duration_secs(val)?);
                        i += 2;
                    }
                    "--replace" => {
                        replace = true;
                        i += 1;
                    }
                    other if other.starts_with('-') => {
                        bail!("Unknown option for `loop agents add`: {other}")
                    }
                    pos => {
                        if name.is_none() {
                            name = Some(pos);
                            i += 1;
                        } else {
                            bail!("Unexpected extra argument for `loop agents add`: {pos}");
                        }
                    }
                }
            }
            if only.is_some() && (add_apps.is_some() || remove_apps.is_some()) {
                bail!("Cannot combine --only with --add or --remove on `loop agents add`.");
            }
            let name = name.ok_or_else(|| {
                anyhow::anyhow!(
                    "Usage: loop agents add <name> [--only <app[:action],...> | --add <...> | --remove <...>] [--ttl <dur>] [--replace]"
                )
            })?;
            if add_apps.is_some() || remove_apps.is_some() {
                let updated = update_grants_delta(root, name, add_apps, remove_apps, ttl).await?;
                let summary: Vec<String> = updated
                    .iter()
                    .map(|g| {
                        if g.actions.is_empty() {
                            format!("{}/{}", g.computer, g.tool)
                        } else {
                            format!("{}/{}:{}", g.computer, g.tool, g.actions.join(","))
                        }
                    })
                    .collect();
                json!({"agent":name,"access":"Selected apps","apps":summary})
            } else if let Some(names) = only {
                enroll(root, name, names, ttl, replace).await?;
                json!({"agent":name,"access":"Selected apps"})
            } else {
                enroll_my_loop(root, name, ttl, replace).await?;
                json!({"agent":name,"access":"My Loop"})
            }
        }
        ["allow", rest @ ..] => {
            let mut name: Option<&str> = None;
            let mut ttl: Option<u64> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i] {
                    "--ttl" => {
                        let val = rest.get(i + 1).ok_or_else(|| {
                            anyhow::anyhow!("--ttl requires a duration (e.g. 1h)")
                        })?;
                        ttl = Some(parse_duration_secs(val)?);
                        i += 2;
                    }
                    other if other.starts_with('-') => {
                        bail!("Unknown option for `loop agents allow`: {other}")
                    }
                    pos => {
                        if name.is_none() {
                            name = Some(pos);
                            i += 1;
                        } else {
                            bail!("Unexpected extra argument for `loop agents allow`: {pos}");
                        }
                    }
                }
            }
            let name = name
                .ok_or_else(|| anyhow::anyhow!("Usage: loop agents allow <name> [--ttl <dur>]"))?;
            let expires_at = allow_agent(root, name, ttl).await?;
            json!({"agent":name,"access":"My Loop","expiresAt":expires_at})
        }
        ["revoke", name] => {
            revoke_agent(root, name)?;
            json!({"agent":name,"access":"Revoked"})
        }
        _ => bail!("See `loop help agents`"),
    };
    if machine {
        crate::print_json(&result)
    } else if let Some(name) = result["agent"].as_str() {
        println!("{name} · {}", result["access"].as_str().unwrap());
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profiles_default_dynamic_and_fail_closed_when_restricted_or_revoked() {
        let root = std::env::temp_dir().join(hex_encode(&random_bytes::<12>().unwrap()));
        ensure_private_dir(&root).unwrap();
        for invalid in ["", "../owner", "./reader", "UPPER", "a/b", "*"] {
            assert!(validate(invalid).is_err());
        }
        // Unenrolled local agents default to dynamic My Loop access.
        let default_p = Profile::active(&root, "reader").unwrap();
        assert_eq!(default_p.scope.mode, AccessMode::MyLoop);
        assert_eq!(default_p.mode(), "My Loop");

        // Corrupt policy file fails closed (never falls back to MyLoop).
        let dest = file(&root, "reader");
        let mut profile = json!({"generation":"a".repeat(24),"owner":"b".repeat(64)});
        atomic_write_private(&dest, &serde_json::to_vec(&profile).unwrap()).unwrap();
        assert!(Profile::active(&root, "reader").is_err());

        // Expired restricted profile fails closed.
        profile["scope"] = json!({
            "grants": [{"endpoint":"b".repeat(64),"computer":"laptop","tool":"storage","kind":"cmd"}],
            "expires": 1
        });
        atomic_write_private(&dest, &serde_json::to_vec(&profile).unwrap()).unwrap();
        assert!(Profile::active(&root, "reader").is_err());
        assert_eq!(list(&root).unwrap()[0]["access"], "Expired");

        // Active restricted profile enforces Selected mode.
        profile["scope"]["expires"] = Value::Null;
        atomic_write_private(&dest, &serde_json::to_vec(&profile).unwrap()).unwrap();
        let active_p = Profile::active(&root, "reader").unwrap();
        assert_eq!(active_p.scope.mode, AccessMode::Selected);

        // Explicit revoke writes Revoked mode and fails closed (never escalates back to MyLoop).
        revoke_agent(&root, "reader").unwrap();
        assert!(Profile::active(&root, "reader").is_err());
        assert_eq!(list(&root).unwrap()[0]["access"], "Revoked");

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn selection_resolves_exact_computers() {
        let grants = vec![
            Grant {
                endpoint: "a".repeat(64),
                computer: "laptop".into(),
                tool: "storage".into(),
                kind: "cmd".into(),
                actions: vec![],
            },
            Grant {
                endpoint: "b".repeat(64),
                computer: "studio".into(),
                tool: "storage".into(),
                kind: "cmd".into(),
                actions: vec![],
            },
        ];
        let owner = "a".repeat(64);
        let selected = resolve_grants(&grants, "storage,Studio/storage", &owner).unwrap();
        assert_eq!(selected, grants);
        assert!(resolve_grants(&grants, "studio/*", &owner).is_err());
        assert!(resolve_grants(&grants, "missing/storage", &owner).is_err());
        assert!(resolve_grants(&grants, "studio/shell", &owner).is_err());
    }

    #[test]
    fn evaluate_effective_access_enforces_modes_and_action_intersections() {
        use loop_pipe::protocol::{MapMachine, MapTargetEntry};

        let root = std::env::temp_dir().join(hex_encode(&random_bytes::<12>().unwrap()));
        ensure_private_dir(&root).unwrap();
        let owner = "a".repeat(64);
        let peer = "b".repeat(64);

        let sample_map = || MapReplyData {
            ok: true,
            machines: vec![
                MapMachine {
                    endpoint_id: owner.clone(),
                    name: "mac".into(),
                    device_id: "mac-id".into(),
                    location: "local".into(),
                    loop_side: Some("yourLoop".into()),
                    online: true,
                    availability: "online".into(),
                    error: None,
                },
                MapMachine {
                    endpoint_id: peer.clone(),
                    name: "studio".into(),
                    device_id: "studio-id".into(),
                    location: "remote".into(),
                    loop_side: Some("yourLoop".into()),
                    online: false,
                    availability: "offline".into(),
                    error: None,
                },
            ],
            targets: vec![
                MapTargetEntry {
                    endpoint_id: owner.clone(),
                    share_mode: None,
                    target: "local/notion".into(),
                    machine: "mac".into(),
                    location: "local".into(),
                    online: true,
                    name: "notion".into(),
                    kind: "mcp".into(),
                    summary: "Notion".into(),
                    instructions: String::new(),
                    allow_args: false,
                    allowed_subcommands: vec![],
                    allowed_tools: vec!["search".into(), "create_page".into()],
                    expires_at: None,
                    ephemeral: false,
                },
                MapTargetEntry {
                    endpoint_id: owner.clone(),
                    share_mode: None,
                    target: "local/shell".into(),
                    machine: "mac".into(),
                    location: "local".into(),
                    online: true,
                    name: "shell".into(),
                    kind: "shell".into(),
                    summary: "Shell".into(),
                    instructions: String::new(),
                    allow_args: false,
                    allowed_subcommands: vec![],
                    allowed_tools: vec![],
                    expires_at: None,
                    ephemeral: false,
                },
                MapTargetEntry {
                    endpoint_id: peer.clone(),
                    share_mode: None,
                    target: "studio/greet".into(),
                    machine: "studio".into(),
                    location: "remote".into(),
                    online: false,
                    name: "greet".into(),
                    kind: "cmd".into(),
                    summary: "Greet".into(),
                    instructions: String::new(),
                    allow_args: false,
                    allowed_subcommands: vec!["hello".into()],
                    allowed_tools: vec![],
                    expires_at: None,
                    ephemeral: false,
                },
            ],
        };

        // Default My Loop agent
        let my_loop = evaluate_effective_access(&root, &owner, "assistant", sample_map()).unwrap();
        assert_eq!(my_loop.mode, "my_loop");
        assert!(my_loop.computer_tools);
        let notion = my_loop.targets.iter().find(|t| t.name == "notion").unwrap();
        assert_eq!(notion.effect, "allow");
        assert_eq!(notion.allowed_actions, vec!["search", "create_page"]);
        assert!(notion.reason.is_none());
        let shell = my_loop.targets.iter().find(|t| t.name == "shell").unwrap();
        assert_eq!(shell.effect, "deny");
        assert!(shell.reason.as_deref().unwrap().contains("Raw shell"));
        let greet = my_loop.targets.iter().find(|t| t.name == "greet").unwrap();
        assert_eq!(greet.effect, "allow");
        assert!(!greet.online);
        assert!(greet.reason.as_deref().unwrap().contains("offline"));

        // Hosted agent never accesses remote targets
        let hosted = evaluate_effective_access(&root, &owner, "hosted", sample_map()).unwrap();
        let hosted_greet = hosted.targets.iter().find(|t| t.name == "greet").unwrap();
        assert_eq!(hosted_greet.effect, "deny");
        assert!(hosted_greet
            .reason
            .as_deref()
            .unwrap()
            .contains("this computer"));

        // Selected agent with action intersection
        let selected_profile = json!({
            "generation": "a".repeat(24),
            "owner": owner,
            "scope": {
                "mode": "selected",
                "grants": [{
                    "endpoint": owner,
                    "computer": "mac",
                    "tool": "notion",
                    "kind": "mcp",
                    "actions": ["search", "delete_page"]
                }],
                "expires": null
            }
        });
        atomic_write_private(
            &file(&root, "reader"),
            &serde_json::to_vec(&selected_profile).unwrap(),
        )
        .unwrap();
        let selected = evaluate_effective_access(&root, &owner, "reader", sample_map()).unwrap();
        assert_eq!(selected.mode, "selected");
        assert!(!selected.computer_tools);
        let sel_notion = selected
            .targets
            .iter()
            .find(|t| t.name == "notion")
            .unwrap();
        assert_eq!(sel_notion.effect, "allow");
        assert_eq!(sel_notion.allowed_actions, vec!["search"]);
        let sel_greet = selected.targets.iter().find(|t| t.name == "greet").unwrap();
        assert_eq!(sel_greet.effect, "deny");

        // Revoked agent denies everything
        revoke_agent(&root, "reader").unwrap();
        let revoked = evaluate_effective_access(&root, &owner, "reader", sample_map()).unwrap();
        assert_eq!(revoked.mode, "revoked");
        assert!(!revoked.computer_tools);
        assert!(revoked.targets.iter().all(|t| t.effect == "deny"));

        fs::remove_dir_all(root).unwrap();
    }
}
