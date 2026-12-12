//! Public metadata is descriptive. Only the host's target and grant checks authorize a call.
use crate::state::{validate_target_name, Execution, NodeState};
use crate::whitelist::visible_targets;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;

/// Controls whether a tool shares automatically with trusted personal devices in Your Loop
/// or stays manual until the owner grants it explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ShareMode {
    Personal,
    Manual,
}

impl ShareMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Manual => "manual",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "personal" => Ok(Self::Personal),
            "manual" => Ok(Self::Manual),
            _ => anyhow::bail!("Use share mode personal or manual"),
        }
    }
}

/// Explicit trust boundary tier for a capability.
/// Core uses this tier to decide which sharing and request flows are safe
/// without hardcoding knowledge of any specific integration or extension.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    /// Fixed command or structured contract capability with bounded inputs.
    ScopedAction,
    /// Bidirectional stream or tunnel exposing an underlying protocol (pipe/tcp/unix).
    ProtocolStream,
    /// Open-argument command or shell granting broad host execution.
    #[default]
    MachineAccess,
}

impl TrustTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ScopedAction => "scoped_action",
            Self::ProtocolStream => "protocol_stream",
            Self::MachineAccess => "machine_access",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ScopedAction => "Scoped action",
            Self::ProtocolStream => "Protocol stream",
            Self::MachineAccess => "Machine access",
        }
    }
}

pub fn trust_tier_for(kind: &str, allow_args: bool) -> TrustTier {
    match kind {
        "cmd" if !allow_args => TrustTier::ScopedAction,
        "pipe" | "tcp" | "unix" => TrustTier::ProtocolStream,
        _ => TrustTier::MachineAccess,
    }
}

/// All exposed commands and streams use one definition. Only execution
/// settings and the endpoint's grant authorize a call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Capability {
    #[serde(flatten)]
    pub execution: Execution,
    #[serde(default)]
    pub metadata: Metadata,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "shareMode")]
    pub share_mode: Option<ShareMode>,
}

impl Capability {
    pub fn trust_tier(&self) -> TrustTier {
        match &self.execution {
            Execution::Cmd {
                allow_args: false, ..
            } => TrustTier::ScopedAction,
            Execution::Pipe { .. } | Execution::Tcp { .. } | Execution::Unix { .. } => {
                TrustTier::ProtocolStream
            }
            Execution::Cmd {
                allow_args: true, ..
            }
            | Execution::Shell { .. } => TrustTier::MachineAccess,
        }
    }

    /// Eligible for the unified request, direct fulfillment, and bounded share flows.
    /// Includes both plain fixed actions and structured contract capabilities (`class`),
    /// while excluding open commands, shells, raw protocol tunnels, and task-lease-only actions.
    pub fn supports_bounded_requests(&self) -> bool {
        self.trust_tier() == TrustTier::ScopedAction && !self.metadata.require_task
    }

    /// Shells and versioned contract actions always stay manual.
    pub fn can_share_personally(&self) -> bool {
        self.metadata.class.is_none() && !self.execution.requires_full_access()
    }

    /// New eligible targets join the personal Loop unless explicitly limited.
    pub fn default_share_mode(execution: &Execution, metadata: &Metadata) -> ShareMode {
        if metadata.class.is_none() && !execution.requires_full_access() {
            ShareMode::Personal
        } else {
            ShareMode::Manual
        }
    }

    // Missing modes in older stores predate the personal default.
    fn legacy_share_mode(execution: &Execution, metadata: &Metadata) -> ShareMode {
        if metadata.class.is_none()
            && matches!(
                execution,
                Execution::Cmd {
                    allow_args: false,
                    ..
                }
            )
        {
            ShareMode::Personal
        } else {
            ShareMode::Manual
        }
    }

    pub fn effective_share_mode(&self) -> ShareMode {
        if !self.can_share_personally() {
            return ShareMode::Manual;
        }
        self.share_mode
            .unwrap_or_else(|| Self::legacy_share_mode(&self.execution, &self.metadata))
    }

    pub fn with_share_mode(mut self, mode: Option<ShareMode>) -> Result<Self> {
        let resolved =
            mode.unwrap_or_else(|| Self::default_share_mode(&self.execution, &self.metadata));
        if resolved == ShareMode::Personal {
            ensure!(
                self.can_share_personally(),
                "Shells and versioned actions must stay manual"
            );
        }
        self.share_mode = Some(resolved);
        Ok(self)
    }
}

impl From<Execution> for Capability {
    fn from(execution: Execution) -> Self {
        let metadata = Metadata {
            id: execution.name().into(),
            ..Default::default()
        };
        let share_mode = Some(Self::default_share_mode(&execution, &metadata));
        Self {
            execution,
            metadata,
            share_mode,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Metadata {
    pub id: String,
    /// A versioned class opts a fixed action into the structured invocation profile.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    pub inputs: Value,
    pub outputs: Value,
    pub effect: Effect,
    pub safe_to_retry: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_task: bool,
    pub verification: Option<String>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum Effect {
    #[default]
    Unknown,
    ReadOnly,
    Reversible,
    Irreversible,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Manifest {
    pub name: String,
    pub description: String,
    pub program: String,
    #[serde(default)]
    pub fixed_args: Vec<String>,
    #[serde(default)]
    pub allowed_subcommands: Vec<String>,
    #[serde(default)]
    pub capability: Metadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_mode: Option<ShareMode>,
}

/// Describe the actual invocation boundary. Even a fixed program must validate stdin.
pub fn boundary(kind: &str, allow_args: bool) -> &'static str {
    match kind {
        "cmd" if !allow_args => "Fixed action",
        "cmd" => "Open command",
        "pipe" => "Pipe stream",
        "tcp" | "unix" => "Service tunnel",
        "shell" => "Open shell",
        _ => "Unknown access",
    }
}

impl Metadata {
    pub fn validate(&mut self, name: &str) -> Result<()> {
        if self.id.is_empty() {
            self.id = name.to_owned();
        }
        ensure!(
            validate_target_name(&self.id)? == self.id,
            "Invalid capability id"
        );
        if let Some(v) = &self.verification {
            ensure!(
                validate_target_name(v)? == *v,
                "Use a local verification target name"
            );
        }
        if let Some(class) = &self.class {
            crate::contract::validate_class(class)?;
            ensure!(self.id == name && self.inputs["type"] == "object"
                && self.outputs["type"] == "object" && self.effect != Effect::Unknown,
                "A class needs a matching target ID, object input/output schemas and an explicit effect");
        }
        ensure!(
            serde_json::to_vec(self)?.len() <= 4096,
            "Public metadata too large"
        );
        ensure!(
            (self.inputs.is_null() || self.inputs.is_object())
                && (self.outputs.is_null() || self.outputs.is_object()),
            "Inputs and outputs must be JSON objects"
        );
        Ok(())
    }
}

impl Manifest {
    pub fn validate(&mut self) -> Result<Execution> {
        ensure!(
            validate_target_name(&self.name)? == self.name,
            "Use a lowercase target name"
        );
        ensure!(
            !self.description.trim().is_empty()
                && self.description.len() <= 512
                && !self.description.chars().any(char::is_control),
            "Provide a short, single-line description"
        );
        self.capability.validate(&self.name)?;
        ensure!(
            self.capability.class.is_none() || self.allowed_subcommands.is_empty(),
            "Versioned capabilities require fixed commands"
        );
        ensure!(
            serde_json::to_vec(self)?.len() <= 16384,
            "Manifest or public metadata too large"
        );
        ensure!(
            self.fixed_args
                .iter()
                .chain(&self.allowed_subcommands)
                .all(|s| !s.contains('\0'))
                && self
                    .allowed_subcommands
                    .iter()
                    .all(|s| !s.trim().is_empty()),
            "Invalid arguments"
        );
        let path = Path::new(&self.program);
        ensure!(path.is_absolute(), "Use an absolute program path");
        let meta = path.metadata().context("Cannot find program")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                meta.is_file() && meta.permissions().mode() & 0o111 != 0,
                "Program is not executable"
            );
        }
        #[cfg(not(unix))]
        {
            ensure!(meta.is_file(), "Program is not executable");
        }
        Ok(Execution::Cmd {
            name: self.name.clone(),
            program: self.program.clone(),
            fixed_args: self.fixed_args.clone(),
            allow_args: !self.allowed_subcommands.is_empty(),
            allowed_subcommands: self.allowed_subcommands.clone(),
            cwd: None,
            env_allow: vec![],
            timeout_secs: crate::state::DEFAULT_CMD_TIMEOUT_SECS,
            description: self.description.clone(),
        })
    }
}
pub fn access(st: &NodeState, local_agents: &BTreeSet<String>) -> Vec<Value> {
    st.peers
        .values()
        .map(|p| {
            let managed = st
                .network
                .as_ref()
                .is_some_and(|n| n.managed.contains(&p.endpoint_id));
            let visible = visible_targets(p);
            let targets = st
                .targets
                .values()
                .filter(|t| visible(&t.execution))
                .map(|t| t.execution.name())
                .collect::<Vec<_>>();
            let source = p.grant_source(managed);
            json!({
                "peer":p.name,
                "loopSide":crate::network::LoopSide::for_peer(st.network.as_ref(), &p.endpoint_id, local_agents),
                "deviceId":crate::identity::short_device_id(&p.endpoint_id),
                "source":source, "inbound":p.inbound_status(), "outbound":p.outbound,
                "grants":p.grants,
                "patterns":p.active_names(), "fullAccess":p.full_access(), "targets":targets
            })
        })
        .collect()
}
