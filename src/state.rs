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

pub const STATE_VERSION: u8 = 3;
pub(crate) const BOUND_STATE_VERSION: u8 = 4;
pub(crate) const OWNER_STATE_VERSION: u8 = 5;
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
    /// Explicitly authorized by host owner (`loop allow`).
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
    // Old daemons would treat a missing allowTargets as unrestricted. They
    // must reject this record instead of silently broadening access.
    #[serde(rename = "inbound", alias = "status")]
    pub status: PeerStatus,
    /// Outbound authorization: whether we explicitly paired to call targets on this peer.
    #[serde(default)]
    pub outbound: bool,
    #[serde(default)]
    pub grants: BTreeMap<String, Grant>,
    #[serde(default)]
    pub addrs: Vec<String>,
    #[serde(default)]
    pub relay_url: Option<String>,
    pub updated_at: u64,
}

/// One entry per authenticated endpoint and exact capability name.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Grant {
    // Keep remaining at zero while paused so older builds also deny access.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_remaining: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delegatable: bool,
    /// Only the provider writes this link. A delegated grant cannot itself delegate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<ParentGrant>,
    // Fresh for each limited issuance. Never transfer a pending call to a replacement grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuance: Option<String>,
    pub expires_at: Option<u64>,
    pub remaining: Option<u32>,
    pub approval_required: bool,
    pub shell: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParentGrant {
    pub endpoint: String,
    pub issuance: String,
}

impl Grant {
    pub fn live(&self) -> bool {
        self.remaining != Some(0) && self.expires_at.is_none_or(|t| now_unix_secs() < t)
    }
}

impl PeerRecord {
    pub(crate) fn needs_hint(&self, observed: &iroh::TransportAddr) -> bool {
        if !self.outbound || self.status == PeerStatus::Revoked {
            return false;
        }
        match observed {
            iroh::TransportAddr::Ip(ip) => !self.addrs.contains(&ip.to_string()),
            iroh::TransportAddr::Relay(url) => self.relay_url.as_deref() != Some(url.as_str()),
            _ => false,
        }
    }

    pub(crate) fn remember_hint(&mut self, observed: &iroh::TransportAddr) -> bool {
        if !self.needs_hint(observed) {
            return false;
        }
        match observed {
            iroh::TransportAddr::Ip(ip) => {
                self.addrs.insert(0, ip.to_string());
                self.addrs.truncate(32);
            }
            iroh::TransportAddr::Relay(url) => self.relay_url = Some(url.to_string()),
            _ => return false,
        }
        true
    }

    pub fn active_names(&self) -> Vec<String> {
        if !self.allows_inbound() {
            return Vec::new();
        }
        self.grants
            .iter()
            .filter(|(_, g)| g.live())
            .map(|(n, _)| n.clone())
            .collect()
    }
    pub fn full_access(&self) -> bool {
        self.allows_inbound() && self.grants.values().any(|g| g.live() && g.shell)
    }

    /// Returns true if we may dial this peer for outbound `run`/`tunnel` calls.
    /// Completely decoupled from inbound `status`: `loop revoke` clears `outbound = false` and
    /// sets `status = Revoked`, while a later explicit `loop join` re-enables `outbound = true`
    /// without ever re-enabling revoked inbound access.
    pub fn can_dial_outbound(&self) -> bool {
        self.outbound || self.status == PeerStatus::Allowed
    }

    // A delegated capability can be used without promoting a pending pairing
    // to a trusted outbound destination.
    pub fn inbound_status(&self) -> PeerStatus {
        if self.allows_inbound() {
            PeerStatus::Allowed
        } else {
            self.status
        }
    }

    pub fn grant_source(&self, managed: bool) -> &'static str {
        let ordinary = if managed { "network" } else { "individual" };
        if self.grants.values().any(|g| g.parent.is_some() && g.live()) {
            if self.grants.values().any(|g| g.parent.is_none() && g.live()) {
                "mixed"
            } else {
                "delegated"
            }
        } else {
            ordinary
        }
    }

    /// Returns true if this peer may invoke our exposed targets.
    pub fn allows_inbound(&self) -> bool {
        self.status == PeerStatus::Allowed
            || (self.status == PeerStatus::Pending
                && self.grants.values().any(|g| g.parent.is_some() && g.live()))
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
pub enum Execution {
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

impl Execution {
    pub fn name(&self) -> &str {
        match self {
            Execution::Cmd { name, .. }
            | Execution::Tcp { name, .. }
            | Execution::Unix { name, .. }
            | Execution::Pipe { name, .. }
            | Execution::Shell { name, .. } => name,
        }
    }

    pub fn kind_str(&self) -> &'static str {
        match self {
            Execution::Cmd { .. } => "cmd",
            Execution::Tcp { .. } => "tcp",
            Execution::Unix { .. } => "unix",
            Execution::Pipe { .. } => "pipe",
            Execution::Shell { .. } => "shell",
        }
    }

    pub fn requires_full_access(&self) -> bool {
        matches!(self, Execution::Shell { .. })
    }

    pub fn summary(&self) -> String {
        match self {
            Execution::Cmd {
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
            Execution::Tcp {
                addr, description, ..
            } => {
                if !description.is_empty() {
                    description.clone()
                } else {
                    format!("tcp://{addr}")
                }
            }
            Execution::Unix {
                path, description, ..
            } => {
                if !description.is_empty() {
                    description.clone()
                } else {
                    format!("unix://{path}")
                }
            }
            Execution::Pipe {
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
            Execution::Shell {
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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) outbox: BTreeMap<String, crate::outbox::Item>,
    #[serde(default, skip_serializing_if = "crate::requests::Inbox::empty")]
    pub(crate) inbox: crate::requests::Inbox,
    /// Preferred local listeners also survive standalone pairing and network leave.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) sockets: Vec<std::net::SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) owner_pin: Option<crate::owner::OwnerPin>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, crate::extensions::Installed>,
    pub version: u8,
    pub name: String,
    #[serde(default)]
    pub peers: BTreeMap<String, PeerRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<crate::network::Network>,
    #[serde(default)]
    pub invites: BTreeMap<String, InviteRecord>,
    #[serde(default)]
    pub targets: BTreeMap<String, crate::capability::Capability>,
    // Kept outside the routing table so every dispatch path fails closed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub disabled_targets: BTreeMap<String, crate::capability::Capability>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub operations: BTreeMap<String, crate::operations::Receipt>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) provider_receipts: BTreeMap<String, crate::provider::CallReceipt>,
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
            outbox: Default::default(),
            inbox: Default::default(),
            sockets: Vec::new(),
            extensions: BTreeMap::new(),
            version: STATE_VERSION,
            owner_pin: None,
            name: label,
            peers: BTreeMap::new(),
            network: None,
            invites: BTreeMap::new(),
            targets: BTreeMap::new(),
            disabled_targets: BTreeMap::new(),
            operations: BTreeMap::new(),
            provider_receipts: BTreeMap::new(),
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
            let document: serde_json::Value = serde_json::from_str(&raw)?;
            anyhow::ensure!(document.get("actions").is_none(), "Experimental actions state detected. Use a separate directory or restore a pre-actions backup.");
            anyhow::ensure!(
                document.get("modelBudget").is_none()
                    && !document["targets"].as_object().is_some_and(|targets|
                        targets.values().any(|t| t["kind"] == "model")),
                "Experimental model provider state. Keep this directory private and use a fresh directory for the model extension."
            );
            let mut parsed: NodeState = serde_json::from_str(&raw)
                .with_context(|| format!("Failed to parse {}", path.display()))?;
            anyhow::ensure!(
                parsed.version <= OWNER_STATE_VERSION
                    && (parsed.version == OWNER_STATE_VERSION) == parsed.owner_pin.is_some(),
                "Unsupported state version"
            );
            for (name, cap) in &parsed.disabled_targets {
                anyhow::ensure!(
                    cap.execution.name() == name && !parsed.targets.contains_key(name),
                    "Inconsistent disabled target {name}"
                );
            }
            if parsed.version < 3 {
                for (name, target) in &mut parsed.targets {
                    if let Some(metadata) = document["capabilities"].get(name) {
                        target.metadata = serde_json::from_value(metadata.clone())?;
                    }
                }
            }
            for (id, peer) in &mut parsed.peers {
                if parsed.version < 2 && peer.allows_inbound() {
                    peer.outbound = true;
                }
                if parsed.version < 3 {
                    peer.grants.clear();
                    let legacy = &document["peers"][id];
                    // Never snapshot implicit access, globs or a future capability.
                    for name in legacy["allowTargets"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|n| n.as_str())
                    {
                        if let Some(t) = parsed.targets.get(name) {
                            let shell = t.execution.requires_full_access();
                            if !shell || legacy["fullAccess"] == true {
                                peer.grants.insert(
                                    name.into(),
                                    Grant {
                                        shell,
                                        ..Default::default()
                                    },
                                );
                            }
                        }
                    }
                }
                if !peer.allows_inbound() {
                    peer.grants.clear();
                }
                peer.grants.retain(|n, g| {
                    parsed.targets.get(n).is_some_and(|t| {
                        t.execution.name() == n && t.execution.requires_full_access() == g.shell
                    })
                });
            }
            parsed.version = parsed.version.max(STATE_VERSION);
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
        crate::provider::recover(&mut state);
        state.prune_delegations();
        state.invites.retain(|_, i| !i.auto_allow);
        state.prune_expired_invites();
        crate::requests::maintain(&mut state, true);
        crate::outbox::maintain(&mut state);
        state.save(data_dir)?;
        Ok(state)
    }

    /// Transfer a finite slice of one grant inside the same transaction that
    /// installs the recipient's grant. No second budget or redemption protocol.
    pub(crate) fn delegate(
        &mut self,
        sender: &str,
        recipient: &str,
        name: &str,
        uses: u32,
        ttl: Option<u64>,
    ) -> Result<Grant> {
        use anyhow::ensure;
        ensure!(
            sender != recipient && uses > 0 && ttl != Some(0),
            "Choose another peer and positive limits"
        );
        let source = self
            .peers
            .get(sender)
            .filter(|p| p.status == PeerStatus::Allowed)
            .and_then(|p| p.grants.get(name))
            .filter(|g| g.delegatable && g.parent.is_none() && !g.shell && g.live())
            .context("No delegatable grant for this capability")?;
        let now = now_unix_secs();
        let expires_at = match ttl {
            Some(seconds) => {
                let end = now.checked_add(seconds).context("Expiry overflow")?;
                ensure!(
                    source.expires_at.is_none_or(|t| end <= t),
                    "Requested lifetime exceeds grant"
                );
                Some(end)
            }
            None => source.expires_at,
        };
        let child = Grant {
            parent: Some(ParentGrant {
                endpoint: sender.into(),
                issuance: source.issuance.clone().context("Missing parent issuance")?,
            }),
            issuance: Some(crate::identity::hex_encode(
                &crate::identity::random_bytes::<16>()?,
            )),
            remaining: Some(uses),
            expires_at,
            approval_required: source.approval_required,
            ..Default::default()
        };
        let recipient_peer = self
            .peers
            .get(recipient)
            .filter(|p| matches!(p.status, PeerStatus::Pending | PeerStatus::Allowed))
            .context("Recipient must already be paired with the provider")?;
        ensure!(
            recipient_peer.grants.get(name).is_none_or(|g| {
                !g.live()
                    && g.parent
                        .as_ref()
                        .is_some_and(|link| link.endpoint == sender)
            }),
            "Recipient already has a grant. Only your own spent or expired transfer can be renewed"
        );
        let grant = self
            .peers
            .get_mut(sender)
            .and_then(|p| p.grants.get_mut(name))
            .context("Missing grant")?;
        if let Some(left) = &mut grant.remaining {
            *left = left
                .checked_sub(uses)
                .context("Not enough uses remaining")?;
        }
        self.peers
            .get_mut(recipient)
            .context("Missing recipient")?
            .grants
            .insert(name.into(), child.clone());
        Ok(child)
    }

    /// Exhaustion means the parent spent or transferred its uses. Only a
    /// replacement, expiry or revocation invalidates uses already transferred.
    pub(crate) fn prune_delegations(&mut self) -> Vec<String> {
        let mut invalid = Vec::new();
        for (id, p) in &self.peers {
            for (name, g) in &p.grants {
                let Some(link) = &g.parent else { continue };
                let valid = self
                    .peers
                    .get(&link.endpoint)
                    .filter(|peer| peer.status == PeerStatus::Allowed)
                    .and_then(|peer| peer.grants.get(name))
                    .is_some_and(|parent| {
                        parent.delegatable
                            && parent.parent.is_none()
                            && parent.issuance.as_ref() == Some(&link.issuance)
                            && !parent.shell
                            && (!parent.approval_required || g.approval_required)
                            && parent
                                .expires_at
                                .is_none_or(|end| g.expires_at.is_some_and(|t| t <= end))
                    });
                if !valid || g.shell || g.delegatable || g.remaining.is_none() {
                    invalid.push((id.clone(), name.clone()));
                }
            }
        }
        invalid
            .into_iter()
            .map(|(id, name)| {
                self.peers.get_mut(&id).unwrap().grants.remove(&name);
                id
            })
            .collect()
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
            grants: Default::default(),
            addrs: vec![],
            relay_url: None,
            updated_at: 1,
        }
    }

    #[test]
    fn observed_paths_keep_direct_and_relay_hints_separate() {
        use iroh::TransportAddr::{Ip, Relay};
        let mut device = peer("example", "fixture", PeerStatus::Denied, true);
        let first = Relay("https://a.example.invalid/".parse().unwrap());
        let direct = Ip("192.0.2.1:4400".parse().unwrap());
        let moved = Relay("https://b.example.invalid/".parse().unwrap());
        assert!(device.remember_hint(&first));
        assert!(device.remember_hint(&direct));
        assert!(!device.remember_hint(&direct));
        assert!(device.remember_hint(&moved));
        assert!(!device.remember_hint(&moved));
        assert_eq!(device.addrs, ["192.0.2.1:4400"]);
        assert_eq!(
            device.relay_url.as_deref(),
            Some("https://b.example.invalid/")
        );
        assert!(!device.allows_inbound());
        device.outbound = false;
        assert!(!device.remember_hint(&first));
        device.outbound = true;
        device.status = PeerStatus::Revoked;
        assert!(!device.remember_hint(&first));
    }

    #[test]
    fn legacy_provider_directories_are_never_rewritten() {
        let dir = std::env::temp_dir().join(format!(
            "loop-legacy-{}",
            crate::identity::hex_encode(&crate::identity::random_bytes::<12>().unwrap())
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = NodeState::state_path(&dir);
        for legacy in [
            r#"{"version":3,"name":"offline","modelBudget":{"day":1,"used":4}}"#,
            r#"{"version":3,"name":"offline","targets":{"demo":{"kind":"model"}}}"#,
        ] {
            std::fs::write(&path, legacy).unwrap();
            let error = NodeState::load_or_create(&dir, None).unwrap_err();
            assert!(error.to_string().contains("model provider state"));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), legacy);
        }
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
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
