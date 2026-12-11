// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Atomic persisted node state (`state.json`): peers, hashed invites, and whitelisted targets.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};

use crate::identity::{atomic_write_private, default_machine_name, now_unix_secs, sanitize_label, sha256_hex};

pub const DEFAULT_CMD_TIMEOUT_SECS: u64 = 60;
pub const MAX_CMD_TIMEOUT_SECS: u64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerStatus {
    Pending,
    Allowed,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerRecord {
    pub endpoint_id: String,
    pub name: String,
    pub status: PeerStatus,
    /// Optional per-peer target allowlist (glob patterns). `None` allows all normal exposed targets.
    #[serde(default)]
    pub allow_targets: Option<Vec<String>>,
    /// Explicit trusted-machine flag (`loop allow <peer> --all`): required to access `shell` targets.
    #[serde(default)]
    pub full_access: bool,
    #[serde(default)]
    pub addrs: Vec<String>,
    #[serde(default)]
    pub relay_url: Option<String>,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookStage {
    BeforeCall,
    AfterCall,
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
            | ExposedTarget::Shell { name, .. } => name,
        }
    }

    pub fn kind_str(&self) -> &'static str {
        match self {
            ExposedTarget::Cmd { .. } => "cmd",
            ExposedTarget::Tcp { .. } => "tcp",
            ExposedTarget::Unix { .. } => "unix",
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
    #[serde(default)]
    pub invites: BTreeMap<String, InviteRecord>,
    #[serde(default)]
    pub targets: BTreeMap<String, ExposedTarget>,
    #[serde(default)]
    pub hooks: BTreeMap<String, HookRecord>,
}

impl NodeState {
    pub fn new(name: Option<String>) -> Self {
        let label = name
            .as_deref()
            .map(sanitize_label)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(default_machine_name);
        Self {
            version: 1,
            name: label,
            peers: BTreeMap::new(),
            invites: BTreeMap::new(),
            targets: BTreeMap::new(),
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
            serde_json::from_str::<NodeState>(&raw)
                .with_context(|| format!("Failed to parse {}", path.display()))?
        } else {
            Self::new(override_name.clone())
        };
        if let Some(n) = override_name {
            let clean = sanitize_label(&n);
            if !clean.is_empty() {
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

    pub fn add_invite(&mut self, code: &str, ttl_secs: u64, max_uses: u32, auto_allow: bool) -> InviteRecord {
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

    /// Resolves a peer by exact endpoint ID, short `dev_<prefix>`, prefix, or machine name.
    pub fn find_peer_id(&self, query: &str) -> Result<String> {
        let q = query.trim();
        if q.is_empty() {
            return Err(anyhow!("Peer identifier cannot be empty"));
        }
        if self.peers.contains_key(q) {
            return Ok(q.to_string());
        }
        let q_lower = q.to_lowercase();
        let stripped = q_lower.strip_prefix("dev_").unwrap_or(&q_lower);
        let mut matches: Vec<&PeerRecord> = self
            .peers
            .values()
            .filter(|p| {
                p.name.to_lowercase() == q_lower
                    || p.endpoint_id.to_lowercase() == q_lower
                    || (!stripped.is_empty() && p.endpoint_id.to_lowercase().starts_with(stripped))
            })
            .collect();
        matches.sort_by(|a, b| a.endpoint_id.cmp(&b.endpoint_id));
        match matches.len() {
            0 => Err(anyhow!("Peer \"{q}\" not found")),
            1 => Ok(matches[0].endpoint_id.clone()),
            _ => Err(anyhow!(
                "Peer \"{q}\" is ambiguous; specify the full endpoint ID"
            )),
        }
    }
}

pub fn validate_target_name(raw: &str) -> Result<String> {
    let name = raw.trim().to_lowercase();
    if name.is_empty() || name.len() > 64 {
        return Err(anyhow!(
            "Target name must be 1..64 lowercase letters, digits, '.', '_', or '-'"
        ));
    }
    if matches!(
        name.as_str(),
        "local" | "self" | "all" | "loop" | "__proto__" | "constructor"
    ) {
        return Err(anyhow!("Target name \"{name}\" is reserved"));
    }
    let valid = name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        && name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric());
    if !valid {
        return Err(anyhow!(
            "Invalid target name \"{raw}\": use lowercase letters, digits, '.', '_', or '-'"
        ));
    }
    Ok(name)
}
