// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Atomic persisted node state (`state.json`): directional peer trust, hashed invites,
// whitelisted targets, and process hooks.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};

use crate::identity::{
    atomic_write_private, default_machine_name, now_unix_secs, sanitize_label, sha256_hex,
};

pub const STATE_VERSION: u8 = 2;
pub const DEFAULT_CMD_TIMEOUT_SECS: u64 = 60;
pub const MAX_CMD_TIMEOUT_SECS: u64 = 3600;
const MIN_ENDPOINT_PREFIX_LEN: usize = 4;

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
    #[serde(default)]
    pub addrs: Vec<String>,
    #[serde(default)]
    pub relay_url: Option<String>,
    pub updated_at: u64,
}

impl PeerRecord {
    /// Returns true if we may dial this peer for outbound `run`/`tunnel` calls.
    /// Completely decoupled from inbound `status`: `loop revoke` clears `outbound = false` and
    /// sets `status = Revoked`, while a later explicit `loop join` re-enables `outbound = true`
    /// without ever re-enabling revoked inbound access.
    pub fn can_dial_outbound(&self) -> bool {
        self.outbound || self.status == PeerStatus::Allowed
    }

    /// Returns true if this peer may invoke our exposed targets.
    pub fn allows_inbound(&self) -> bool {
        self.status == PeerStatus::Allowed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookStage {
    BeforeCall,
    AfterCall,
}

impl HookStage {
    pub fn as_str(self) -> &'static str {
        match self {
            HookStage::BeforeCall => "before_call",
            HookStage::AfterCall => "after_call",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HookRecord {
    pub name: String,
    pub stage: HookStage,
    pub program: String,
    #[serde(default)]
    pub fixed_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_pattern: Option<String>,
    #[serde(default = "default_hook_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_hook_timeout() -> u64 {
    15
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
    },
    Tcp {
        name: String,
        addr: String,
        #[serde(default)]
        description: String,
    },
    Unix {
        name: String,
        path: String,
        #[serde(default)]
        description: String,
    },
    /// Long-lived bidirectional stdio stream target (no 4 MiB output cap, no 60s exec timeout).
    /// Spawns `<program> [fixed_args...]` directly via OS exec and bridges raw stdin/stdout over QUIC.
    Pipe {
        name: String,
        program: String,
        #[serde(default)]
        fixed_args: Vec<String>,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        env_allow: Vec<String>,
        #[serde(default)]
        description: String,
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
                description,
                ..
            } => {
                if !description.is_empty() {
                    description.clone()
                } else if fixed_args.is_empty() {
                    format!("pipe://{program}")
                } else {
                    format!("pipe://{program} {}", fixed_args.join(" "))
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub capabilities: BTreeMap<String, crate::capability::Capability>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub operations: BTreeMap<String, crate::operations::Receipt>,
    #[serde(default)]
    pub hooks: BTreeMap<String, HookRecord>,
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
            capabilities: BTreeMap::new(),
            operations: BTreeMap::new(),
            hooks: BTreeMap::new(),
        }
    }

    pub fn state_path(data_dir: &Path) -> PathBuf {
        data_dir.join("state.json")
    }

    pub fn load_or_create(data_dir: &Path, override_name: Option<String>) -> Result<Self> {
        let path = Self::state_path(data_dir);
        let mut state = if path.exists() {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("Failed to read {}", path.display()))?;
            let mut parsed = serde_json::from_str::<NodeState>(&raw)
                .with_context(|| format!("Failed to parse {}", path.display()))?;
            // Migrate v1 state (which conflated outbound with status == Allowed) cleanly to v2.
            if parsed.version < STATE_VERSION {
                for peer in parsed.peers.values_mut() {
                    if peer.status == PeerStatus::Allowed {
                        peer.outbound = true;
                    }
                }
                parsed.version = STATE_VERSION;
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
        state.prune_expired_invites();
        state.save(data_dir)?;
        Ok(state)
    }

    pub fn save(&self, data_dir: &Path) -> Result<()> {
        let path = Self::state_path(data_dir);
        let bytes = serde_json::to_vec_pretty(self)?;
        atomic_write_private(&path, &bytes)
    }

    pub fn prune_expired_invites(&mut self) {
        let now = now_unix_secs();
        self.invites
            .retain(|_, inv| inv.expires_at > now && inv.uses < inv.max_uses);
    }

    pub fn add_invite(
        &mut self,
        code: &str,
        ttl_secs: u64,
        max_uses: u32,
        auto_allow: bool,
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
        };
        self.invites.insert(hash, rec.clone());
        rec
    }

    /// Validates and consumes one use of an invite code. Returns `auto_allow` if valid.
    pub fn consume_invite(&mut self, code: &str) -> Result<bool> {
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
        let auto_allow = inv.auto_allow;
        if inv.uses >= inv.max_uses {
            self.invites.remove(&hash);
        }
        Ok(auto_allow)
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
            addrs: vec![],
            relay_url: None,
            updated_at: 1,
        }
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
        st.add_invite("LOOP-TEST-1111-2222", 3600, 1, false);
        assert!(!st.consume_invite("LOOP-TEST-1111-2222").unwrap());
        assert!(st.consume_invite("LOOP-TEST-1111-2222").is_err());
    }

    #[test]
    fn sanitize_peer_name_rejects_reserved() {
        assert_eq!(sanitize_peer_name("local", "dev_1234"), "dev_1234");
        assert_eq!(sanitize_peer_name("SELF", "dev_1234"), "dev_1234");
        assert_eq!(sanitize_peer_name("Workstation", "dev_1234"), "workstation");
    }
}
