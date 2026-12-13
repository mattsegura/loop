// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Atomic persisted node state (`state.json`): directional peer trust, hashed invites,
// whitelisted targets, and process hooks.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::identity::{
    atomic_write_private, default_machine_name, now_unix_secs, sanitize_label, sha256_hex,
};

pub const STATE_VERSION: u8 = 2;
pub const DEFAULT_CMD_TIMEOUT_SECS: u64 = 60;
pub const MAX_CMD_TIMEOUT_SECS: u64 = 3600;
pub const MAX_TTL_SECS: u64 = 365 * 24 * 3600;
const MIN_ENDPOINT_PREFIX_LEN: usize = 4;

fn is_false(b: &bool) -> bool {
    !*b
}

/// Parses a positive duration string (`30s`, `15m`, `1h`, `2d`, `1h30m`, or integer seconds).
pub fn parse_duration_secs(raw: &str) -> Result<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(anyhow!("Duration cannot be empty"));
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        let secs: u64 = s
            .parse()
            .with_context(|| format!("Invalid duration \"{raw}\""))?;
        if secs == 0 || secs > MAX_TTL_SECS {
            return Err(anyhow!("Duration must be between 1s and 365d"));
        }
        return Ok(secs);
    }

    let mut total: u64 = 0;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start || i >= bytes.len() {
            return Err(anyhow!(
                "Invalid duration \"{raw}\" (expected e.g. 30s, 15m, 1h, 1h30m, 7d)"
            ));
        }
        let val: u64 = s[start..i]
            .parse()
            .with_context(|| format!("Invalid duration \"{raw}\""))?;
        let unit = bytes[i] as char;
        i += 1;
        let mult: u64 = match unit {
            's' | 'S' => 1,
            'm' | 'M' => 60,
            'h' | 'H' => 3600,
            'd' | 'D' => 86400,
            _ => {
                return Err(anyhow!(
                    "Invalid duration unit '{unit}' in \"{raw}\" (use s, m, h, or d)"
                ));
            }
        };
        let part = val
            .checked_mul(mult)
            .ok_or_else(|| anyhow!("Duration \"{raw}\" is too large"))?;
        total = total
            .checked_add(part)
            .ok_or_else(|| anyhow!("Duration \"{raw}\" is too large"))?;
    }
    if total == 0 || total > MAX_TTL_SECS {
        return Err(anyhow!("Duration must be between 1s and 365d"));
    }
    Ok(total)
}

/// Inbound authorization status: controls whether a remote peer may call OUR exposed targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerStatus {
    /// Known outbound peer that is NOT authorized to call our exposed targets.
    Denied,
    /// Enrolled via invite ticket, awaiting explicit owner approval (`loop allow`).
    Pending,
    /// Explicitly authorized by host owner (`loop allow` or `--auto-allow` invite).
    Allowed,
    /// Explicitly revoked (`loop revoke`); blocked in both directions and cannot re-enroll.
    Revoked,
}

impl PeerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            PeerStatus::Denied => "denied",
            PeerStatus::Pending => "pending",
            PeerStatus::Allowed => "allowed",
            PeerStatus::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerRecord {
    pub endpoint_id: String,
    pub name: String,
    /// Inbound authorization: whether this peer may access our exposed targets.
    pub status: PeerStatus,
    /// Outbound authorization: whether we explicitly paired to call targets on this peer.
    #[serde(default)]
    pub outbound: bool,
    /// Optional per-peer inbound target allowlist (glob patterns). `None` allows all normal targets.
    #[serde(default)]
    pub allow_targets: Option<Vec<String>>,
    /// Explicit trusted-machine flag (`loop allow <peer> --all`): required for `shell` targets.
    #[serde(default)]
    pub full_access: bool,
    /// Optional Unix timestamp when temporary inbound access expires (fail-closed once reached).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub addrs: Vec<String>,
    #[serde(default)]
    pub relay_url: Option<String>,
    pub updated_at: u64,
}

impl PeerRecord {
    /// Returns true if a temporary inbound grant has passed its expiration timestamp.
    pub fn is_inbound_expired(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|exp| exp <= now)
    }

    /// Returns effective inbound status accounting for temporary grant expiration.
    pub fn effective_status(&self, now: u64) -> PeerStatus {
        if self.status == PeerStatus::Allowed && self.is_inbound_expired(now) {
            PeerStatus::Denied
        } else {
            self.status
        }
    }

    /// Returns true if we may dial this peer for outbound `run`/`tunnel` calls.
    /// Completely decoupled from inbound `status`: `loop revoke` clears `outbound = false` and
    /// sets `status = Revoked`, while a later explicit `loop join` re-enables `outbound = true`
    /// without ever re-enabling revoked inbound access.
    pub fn can_dial_outbound(&self) -> bool {
        self.outbound || self.allows_inbound()
    }

    /// Returns true if this peer may invoke our exposed targets right now.
    pub fn allows_inbound(&self) -> bool {
        self.status == PeerStatus::Allowed && !self.is_inbound_expired(now_unix_secs())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteRecord {
    pub code_hash: String,
    pub created_at: u64,
    pub expires_at: u64,
    pub max_uses: u32,
    pub uses: u32,
    pub auto_allow: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_targets: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_ttl_secs: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ConsumedInvite {
    pub auto_allow: bool,
    pub allow_targets: Option<Vec<String>>,
    pub grant_ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ExposedTarget {
    Cmd {
        name: String,
        program: String,
        #[serde(default)]
        fixed_args: Vec<String>,
        #[serde(default = "default_true")]
        allow_args: bool,
        #[serde(default)]
        allowed_subcommands: Vec<String>,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        env_allow: Vec<String>,
        #[serde(default = "default_timeout")]
        timeout_secs: u64,
        #[serde(default)]
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<u64>,
        #[serde(default, skip_serializing_if = "is_false")]
        ephemeral: bool,
    },
    Tcp {
        name: String,
        addr: String,
        #[serde(default)]
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<u64>,
        #[serde(default, skip_serializing_if = "is_false")]
        ephemeral: bool,
    },
    Unix {
        name: String,
        path: String,
        #[serde(default)]
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<u64>,
        #[serde(default, skip_serializing_if = "is_false")]
        ephemeral: bool,
    },
    /// Long-lived bidirectional stdio stream target (no 4 MiB output cap, no 60s exec timeout).
    /// Spawns `<program> [fixed_args...] [caller_args...]` directly via OS exec and bridges raw
    /// stdin/stdout over QUIC. Caller args are disabled by default unless explicitly opted in.
    Pipe {
        #[serde(default, skip_serializing_if = "is_false")]
        mcp: bool,
        name: String,
        program: String,
        #[serde(default)]
        fixed_args: Vec<String>,
        #[serde(default)]
        allow_args: bool,
        #[serde(default)]
        allowed_subcommands: Vec<String>,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        env_allow: Vec<String>,
        #[serde(default)]
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<u64>,
        #[serde(default, skip_serializing_if = "is_false")]
        ephemeral: bool,
    },
    /// Open command runner for trusted peers (`loop allow <peer> --all`) and local callers.
    /// Executes caller-provided `<program> [args...]` directly via OS exec (no implicit shell).
    Shell {
        name: String,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default = "default_shell_timeout")]
        timeout_secs: u64,
        #[serde(default)]
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<u64>,
        #[serde(default, skip_serializing_if = "is_false")]
        ephemeral: bool,
    },
}

fn default_shell_timeout() -> u64 {
    300
}

fn default_true() -> bool {
    true
}

fn default_timeout() -> u64 {
    DEFAULT_CMD_TIMEOUT_SECS
}

impl ExposedTarget {
    pub fn name(&self) -> &str {
        match self {
            ExposedTarget::Cmd { name, .. }
            | ExposedTarget::Tcp { name, .. }
            | ExposedTarget::Unix { name, .. }
            | ExposedTarget::Pipe { name, .. }
            | ExposedTarget::Shell { name, .. } => name,
        }
    }

    pub fn kind_str(&self) -> &'static str {
        match self {
            ExposedTarget::Cmd { .. } => "cmd",
            ExposedTarget::Tcp { .. } => "tcp",
            ExposedTarget::Unix { .. } => "unix",
            ExposedTarget::Pipe { .. } => "pipe",
            ExposedTarget::Shell { .. } => "shell",
        }
    }

    pub fn requires_full_access(&self) -> bool {
        matches!(self, ExposedTarget::Shell { .. })
    }

    pub fn expires_at(&self) -> Option<u64> {
        match self {
            ExposedTarget::Cmd { expires_at, .. }
            | ExposedTarget::Tcp { expires_at, .. }
            | ExposedTarget::Unix { expires_at, .. }
            | ExposedTarget::Pipe { expires_at, .. }
            | ExposedTarget::Shell { expires_at, .. } => *expires_at,
        }
    }

    pub fn is_ephemeral(&self) -> bool {
        match self {
            ExposedTarget::Cmd { ephemeral, .. }
            | ExposedTarget::Tcp { ephemeral, .. }
            | ExposedTarget::Unix { ephemeral, .. }
            | ExposedTarget::Pipe { ephemeral, .. }
            | ExposedTarget::Shell { ephemeral, .. } => *ephemeral,
        }
    }

    pub fn is_expired(&self, now: u64) -> bool {
        self.expires_at().is_some_and(|exp| exp <= now)
    }

    pub fn summary(&self) -> String {
        match self {
            ExposedTarget::Cmd {
                program,
                fixed_args,
                allowed_subcommands,
                description,
                ..
            } => {
                if !description.is_empty() {
                    return description.clone();
                }
                let mut base = program.clone();
                if !fixed_args.is_empty() {
                    base.push(' ');
                    base.push_str(&fixed_args.join(" "));
                }
                if !allowed_subcommands.is_empty() {
                    base.push_str(&format!(" [subcmds: {}]", allowed_subcommands.join(",")));
                }
                base
            }
            ExposedTarget::Tcp {
                addr, description, ..
            } => {
                if !description.is_empty() {
                    description.clone()
                } else {
                    format!("tcp://{addr}")
                }
            }
            ExposedTarget::Unix {
                path, description, ..
            } => {
                if !description.is_empty() {
                    description.clone()
                } else {
                    format!("unix://{path}")
                }
            }
            ExposedTarget::Pipe {
                program,
                fixed_args,
                allowed_subcommands,
                description,
                ..
            } => {
                if !description.is_empty() {
                    description.clone()
                } else {
                    let mut base = if fixed_args.is_empty() {
                        format!("pipe://{program}")
                    } else {
                        format!("pipe://{program} {}", fixed_args.join(" "))
                    };
                    if !allowed_subcommands.is_empty() {
                        base.push_str(&format!(" [subcmds: {}]", allowed_subcommands.join(",")));
                    }
                    base
                }
            }
            ExposedTarget::Shell {
                cwd, description, ..
            } => {
                if !description.is_empty() {
                    description.clone()
                } else if let Some(dir) = cwd {
                    format!("open command runner (trusted peers only, cwd={dir})")
                } else {
                    "open command runner (trusted peers only; pass `-- <program> [args...]`)".into()
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeState {
    pub version: u8,
    pub name: String,
    #[serde(default)]
    pub peers: BTreeMap<String, PeerRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<crate::network::Network>,
    #[serde(default)]
    pub invites: BTreeMap<String, InviteRecord>,
    #[serde(default)]
    pub targets: BTreeMap<String, ExposedTarget>,
}

impl NodeState {
    pub fn new(name: Option<String>) -> Self {
        let label = name
            .as_deref()
            .map(sanitize_label)
            .filter(|s| !s.is_empty() && !is_reserved_peer_name(s))
            .unwrap_or_else(default_machine_name);
        Self {
            version: STATE_VERSION,
            name: label,
            peers: BTreeMap::new(),
            network: None,
            invites: BTreeMap::new(),
            targets: BTreeMap::new(),
        }
    }

    pub fn state_path(data_dir: &Path) -> PathBuf {
        data_dir.join("state.json")
    }

    /// Decode without writing. The earlier v3 capability branch deliberately used
    /// "inbound" to keep v2 readers from treating an empty grant map as all tools.
    fn decode(raw: &str) -> Result<(Self, bool)> {
        #[derive(Deserialize)]
        struct Header {
            version: u8,
        }
        let version = serde_json::from_str::<Header>(raw)?.version;
        if version == 3 {
            return Self::import_pairings(raw).map(|s| (s, true));
        }
        ensure!(
            (1..=STATE_VERSION).contains(&version),
            "Unsupported Loop state version {version}. No changes made."
        );
        let mut parsed: Self = serde_json::from_str(raw)?;
        if version == 1 {
            for peer in parsed.peers.values_mut() {
                if peer.status == PeerStatus::Allowed {
                    peer.outbound = true;
                }
            }
            parsed.version = STATE_VERSION;
        }
        Ok((parsed, false))
    }

    fn import_pairings(raw: &str) -> Result<Self> {
        use serde_json::{json, Value};
        let mut doc: Value = serde_json::from_str(raw)?;
        let node = doc
            .as_object_mut()
            .context("Expected a saved Loop configuration")?;
        ensure!(
            node.keys().all(|k| matches!(
                k.as_str(),
                "version"
                    | "name"
                    | "peers"
                    | "network"
                    | "sockets"
                    | "invites"
                    | "targets"
                    | "hooks"
            )),
            "Unsupported v3 features. Use a separate LOOP_DIR. No changes made."
        );
        for key in ["hooks", "targets", "invites"] {
            ensure!(
                node.get(key)
                    .is_none_or(|v| v.as_object().is_some_and(|o| o.is_empty())),
                "Cannot safely import v3 {key}. Use a separate LOOP_DIR. No changes made."
            );
        }
        let peers = node
            .get_mut("peers")
            .and_then(Value::as_object_mut)
            .context("Missing v3 peer map")?;
        for (id, peer) in peers.iter_mut() {
            let p = peer.as_object_mut().context("Invalid saved peer")?;
            ensure!(
                p.get("endpointId").and_then(Value::as_str) == Some(id.as_str())
                    && p.keys().all(|k| matches!(
                        k.as_str(),
                        "endpointId"
                            | "name"
                            | "inbound"
                            | "outbound"
                            | "grants"
                            | "addrs"
                            | "relayUrl"
                            | "updatedAt"
                    )),
                "Unsupported v3 peer configuration. No changes made."
            );
            ensure!(p.remove("grants").is_some_and(|v|v.as_object().is_some_and(|o|o.is_empty())),
                "Cannot safely convert per-tool v3 permissions. Use a separate LOOP_DIR. No changes made.");
            let inbound = p.remove("inbound").context("Missing v3 inbound policy")?;
            p.insert("status".into(), inbound);
            p.insert("allowTargets".into(), json!([]));
            p.insert("fullAccess".into(), json!(false));
        }
        if let Some(net) = node.get_mut("network").filter(|n| !n.is_null()) {
            let n = net.as_object_mut().context("Invalid v3 network")?;
            ensure!(
                n.keys().all(|k| matches!(
                    k.as_str(),
                    "signed"
                        | "sockets"
                        | "managed"
                        | "shared"
                        | "personal"
                        | "invites"
                        | "confirmed"
                        | "removals"
                )) && n
                    .get("shared")
                    .and_then(Value::as_array)
                    .is_some_and(|a| a.is_empty()),
                "Cannot safely convert v3 network shares. No changes made."
            );
            // Never turn personal sharing into unrestricted access to a future shell.
            n.remove("personal");
            n.insert("restricted".into(), json!(true));
        }
        node.insert("version".into(), json!(STATE_VERSION));
        let parsed: Self = serde_json::from_value(doc.clone())?;
        if let Some(network) = &parsed.network {
            ensure!(
                serde_json::to_value(network)?["signed"] == doc["network"]["signed"],
                "Unsupported signed network membership. No changes made."
            );
            network.validate_import()?;
        }
        Ok(parsed)
    }

    pub fn check_saved_state(dir: &Path) -> Result<bool> {
        let path = Self::state_path(dir);
        if !path.try_exists()? {
            return Ok(false);
        }
        Ok(Self::decode(&std::fs::read_to_string(path)?)?.1)
    }

    pub fn load_or_create(data_dir: &Path, override_name: Option<String>) -> Result<Self> {
        let path = Self::state_path(data_dir);
        let mut state = if path.try_exists()? {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("Failed to read {}", path.display()))?;
            let (parsed, backup) = Self::decode(&raw)
                .with_context(|| format!("Failed to parse {}", path.display()))?;
            if backup {
                let suffix = crate::identity::hex_encode(&crate::identity::random_bytes::<8>()?);
                let file = data_dir.join(format!("state.v3-{suffix}.backup"));
                atomic_write_private(&file, raw.as_bytes())
                    .context("Could not back up v3 state. No changes made.")?;
                eprintln!("Saved previous configuration to {}. Pairings retained. Select tools with `loop network share` or `loop allow` to share.",file.display());
            }
            parsed
        } else {
            Self::new(override_name.clone())
        };
        if let Some(n) = override_name {
            let clean = sanitize_label(&n);
            if !clean.is_empty() && !is_reserved_peer_name(&clean) {
                state.name = clean;
            }
        }
        state.prune_expired();
        state.save(data_dir)?;
        Ok(state)
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        let path = Self::state_path(data_dir);
        let mut persisted = self.clone();
        persisted.prune_expired();
        persisted.targets.retain(|_, t| !t.is_ephemeral());
        let bytes = serde_json::to_vec_pretty(&persisted)?;
        atomic_write_private(&path, &bytes)
    }

    pub fn prune_expired_invites(&mut self) {
        let now = now_unix_secs();
        self.invites
            .retain(|_, inv| inv.expires_at > now && inv.uses < inv.max_uses);
    }

    /// Prunes expired invites, removes expired exposed targets, and revokes expired temporary
    /// inbound peer grants back to `Denied` (returning affected peer IDs and whether state changed).
    pub fn prune_expired(&mut self) -> (bool, Vec<String>) {
        let now = now_unix_secs();
        let inv_before = self.invites.len();
        self.invites
            .retain(|_, inv| inv.expires_at > now && inv.uses < inv.max_uses);
        let mut changed = self.invites.len() != inv_before;

        let expired_targets: Vec<String> = self
            .targets
            .iter()
            .filter(|(_, t)| t.is_expired(now))
            .map(|(k, _)| k.clone())
            .collect();
        for name in expired_targets {
            crate::network::forget_target(self, &name);
            self.targets.remove(&name);
            changed = true;
        }

        let mut expired_peers = Vec::new();
        for (id, peer) in &mut self.peers {
            if peer.status == PeerStatus::Allowed && peer.is_inbound_expired(now) {
                peer.status = PeerStatus::Denied;
                peer.allow_targets = None;
                peer.full_access = false;
                peer.expires_at = None;
                peer.updated_at = now;
                expired_peers.push(id.clone());
                changed = true;
            }
        }
        (changed, expired_peers)
    }

    pub fn add_invite(
        &mut self,
        code: &str,
        ttl_secs: u64,
        max_uses: u32,
        auto_allow: bool,
        allow_targets: Option<Vec<String>>,
        grant_ttl_secs: Option<u64>,
    ) -> InviteRecord {
        self.prune_expired_invites();
        let now = now_unix_secs();
        let hash = sha256_hex(code.as_bytes());
        let rec = InviteRecord {
            code_hash: hash.clone(),
            created_at: now,
            expires_at: now.saturating_add(ttl_secs.max(60)),
            max_uses: max_uses.max(1),
            uses: 0,
            auto_allow,
            allow_targets,
            grant_ttl_secs,
        };
        self.invites.insert(hash, rec.clone());
        rec
    }

    /// Validates and consumes one use of an invite code. Returns its grant policy if valid.
    pub fn consume_invite(&mut self, code: &str) -> Result<ConsumedInvite> {
        self.prune_expired_invites();
        let hash = sha256_hex(code.trim().as_bytes());
        let inv = self
            .invites
            .get_mut(&hash)
            .ok_or_else(|| anyhow!("Invalid, expired, or exhausted invite code"))?;
        let now = now_unix_secs();
        if inv.expires_at <= now || inv.uses >= inv.max_uses {
            self.invites.remove(&hash);
            return Err(anyhow!("Invite code expired or already used"));
        }
        inv.uses += 1;
        let consumed = ConsumedInvite {
            auto_allow: inv.auto_allow,
            allow_targets: inv.allow_targets.clone(),
            grant_ttl_secs: inv.grant_ttl_secs,
        };
        if inv.uses >= inv.max_uses {
            self.invites.remove(&hash);
        }
        Ok(consumed)
    }

    /// Resolves a peer with deterministic precedence:
    /// 1. Exact endpoint ID (case-insensitive)
    /// 2. Exact peer name (case-insensitive)
    /// 3. Hex endpoint ID prefix (at least 4 hex chars, optional `dev_` prefix)
    pub fn find_peer_id(&self, query: &str) -> Result<String> {
        let q = query.trim();
        if q.is_empty() {
            return Err(anyhow!("Peer identifier cannot be empty"));
        }
        if self.peers.contains_key(q) {
            return Ok(q.to_string());
        }
        let q_lower = q.to_lowercase();

        // 1. Exact endpoint ID match.
        if let Some(p) = self
            .peers
            .values()
            .find(|p| p.endpoint_id.to_lowercase() == q_lower)
        {
            return Ok(p.endpoint_id.clone());
        }

        // 2. Exact peer name match (takes priority over accidental hex prefix collisions).
        let name_matches: Vec<&PeerRecord> = self
            .peers
            .values()
            .filter(|p| p.name.to_lowercase() == q_lower)
            .collect();
        if name_matches.len() == 1 {
            return Ok(name_matches[0].endpoint_id.clone());
        }
        if name_matches.len() > 1 {
            return Err(anyhow!(
                "Peer name \"{q}\" is ambiguous; specify the deviceId or full endpoint ID"
            ));
        }

        // 3. Endpoint ID prefix match (requires >= 4 hex chars so single-letter queries fail safe).
        let stripped = q_lower.strip_prefix("dev_").unwrap_or(&q_lower);
        if stripped.len() >= MIN_ENDPOINT_PREFIX_LEN
            && stripped.chars().all(|c| c.is_ascii_hexdigit())
        {
            let mut prefix_matches: Vec<&PeerRecord> = self
                .peers
                .values()
                .filter(|p| p.endpoint_id.to_lowercase().starts_with(stripped))
                .collect();
            prefix_matches.sort_by(|a, b| a.endpoint_id.cmp(&b.endpoint_id));
            return match prefix_matches.len() {
                0 => Err(anyhow!("Peer \"{q}\" not found")),
                1 => Ok(prefix_matches[0].endpoint_id.clone()),
                _ => Err(anyhow!(
                    "Peer prefix \"{q}\" is ambiguous; specify the full endpoint ID"
                )),
            };
        }

        Err(anyhow!("Peer \"{q}\" not found"))
    }
}

pub fn is_reserved_peer_name(name: &str) -> bool {
    matches!(
        name.trim().to_lowercase().as_str(),
        "local" | "self" | "all" | "loop" | "__proto__" | "constructor"
    )
}

/// Sanitizes a remote-supplied peer label, rejecting reserved names like `local` or `self`.
pub fn sanitize_peer_name(raw: &str, fallback_id: &str) -> String {
    let clean = sanitize_label(raw);
    if clean.is_empty() || is_reserved_peer_name(&clean) {
        fallback_id.to_string()
    } else {
        clean
    }
}

pub fn validate_target_name(raw: &str) -> Result<String> {
    let name = raw.trim().to_lowercase();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!(
            "Target name must be 1..64 lowercase letters, digits, '.', '_', or '-'"
        ));
    }
    if is_reserved_peer_name(&name) {
        return Err(anyhow!("Target name \"{name}\" is reserved"));
    }
    let valid = name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric());
    if !valid {
        return Err(anyhow!(
            "Invalid target name \"{raw}\": use lowercase letters, digits, '.', '_', or '-'"
        ));
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(ep: &str, name: &str, status: PeerStatus, outbound: bool) -> PeerRecord {
        PeerRecord {
            endpoint_id: ep.into(),
            name: name.into(),
            status,
            outbound,
            allow_targets: None,
            full_access: false,
            expires_at: None,
            addrs: vec![],
            relay_url: None,
            updated_at: 1,
        }
    }

    #[test]
    fn v3_import_retains_pairings_without_widening_and_backs_up_once() {
        let data = serde_json::json!({"version":3,"name":"fixture","hooks":{},"targets":{},"invites":{},"sockets":[],
            "peers":{"demo":{"endpointId":"demo","name":"test","inbound":"allowed","outbound":true,"grants":{},"updatedAt":1}}});
        let root = std::env::temp_dir().join(crate::identity::hex_encode(
            &crate::identity::random_bytes::<12>().unwrap(),
        ));
        let path = NodeState::state_path(&root);
        let raw = data.to_string();
        atomic_write_private(&path, raw.as_bytes()).unwrap();
        assert!(NodeState::check_saved_state(&root).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), raw);
        let state = NodeState::load_or_create(&root, None).unwrap();
        assert!(state.peers["demo"].outbound);
        assert!(!state.peers["demo"].full_access);
        assert_eq!(state.peers["demo"].allow_targets, Some(vec![]));
        assert!(!NodeState::check_saved_state(&root).unwrap());
        NodeState::load_or_create(&root, None).unwrap();
        let backups: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "backup"))
            .collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(std::fs::read_to_string(backups[0].path()).unwrap(), raw);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn v3_import_rejects_lossy_permissions_and_future_formats() {
        let mut data = serde_json::json!({"version":3,"name":"fixture","peers":{"test":{"endpointId":"test","name":"test","inbound":"allowed","grants":{"files":{"remaining":1}},"updatedAt":1}}});
        assert!(NodeState::decode(&data.to_string()).is_err());
        data["peers"] = serde_json::json!({});
        data["targets"] = serde_json::json!({"files":{}});
        assert!(NodeState::decode(&data.to_string()).is_err());
        data["targets"] = serde_json::json!({});
        data["version"] = serde_json::json!(4);
        assert!(NodeState::decode(&data.to_string()).is_err());
    }

    #[test]
    fn directional_trust_flags() {
        let joined_host = peer("aaaa1111", "workstation", PeerStatus::Denied, true);
        assert!(joined_host.can_dial_outbound());
        assert!(!joined_host.allows_inbound());

        let pending_client = peer("bbbb2222", "laptop", PeerStatus::Pending, false);
        assert!(!pending_client.can_dial_outbound());
        assert!(!pending_client.allows_inbound());

        let allowed_client = peer("cccc3333", "laptop", PeerStatus::Allowed, false);
        assert!(allowed_client.allows_inbound());
        assert!(allowed_client.can_dial_outbound());

        let revoked = peer("dddd4444", "old", PeerStatus::Revoked, false);
        assert!(!revoked.allows_inbound());
        assert!(!revoked.can_dial_outbound());

        // Revoked inbound + explicit later `loop join` (outbound=true) stays revoked inbound
        // while permitting explicit outbound calls.
        let rejoined = peer("eeee5555", "rejoined", PeerStatus::Revoked, true);
        assert!(!rejoined.allows_inbound());
        assert!(rejoined.can_dial_outbound());
    }

    #[test]
    fn find_peer_id_precedence_and_min_prefix() {
        let mut st = NodeState::new(Some("host".into()));
        st.peers.insert(
            "cafe000011112222".into(),
            peer("cafe000011112222", "gpu", PeerStatus::Allowed, true),
        );
        st.peers.insert(
            "dead000011112222".into(),
            peer("dead000011112222", "cafe", PeerStatus::Allowed, true),
        );

        // Exact name beats hex prefix of another peer's endpoint ID.
        assert_eq!(st.find_peer_id("cafe").unwrap(), "dead000011112222");
        // Single-char or short prefixes are rejected.
        assert!(st.find_peer_id("c").is_err());
        assert!(st.find_peer_id("caf").is_err());
        // >= 4 hex chars with dev_ prefix resolves cleanly.
        assert_eq!(st.find_peer_id("dev_cafe00").unwrap(), "cafe000011112222");
    }

    #[test]
    fn invite_single_use_and_expiry() {
        let mut st = NodeState::new(Some("host".into()));
        st.add_invite("LOOP-TEST-1111-2222", 3600, 1, false, None, None);
        assert!(!st.consume_invite("LOOP-TEST-1111-2222").unwrap().auto_allow);
        assert!(st.consume_invite("LOOP-TEST-1111-2222").is_err());
    }

    #[test]
    fn sanitize_peer_name_rejects_reserved() {
        assert_eq!(sanitize_peer_name("local", "dev_1234"), "dev_1234");
        assert_eq!(sanitize_peer_name("SELF", "dev_1234"), "dev_1234");
        assert_eq!(sanitize_peer_name("Workstation", "dev_1234"), "workstation");
    }
}
