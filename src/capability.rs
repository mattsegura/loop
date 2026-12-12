//! Public metadata is descriptive. Only the host's target and grant checks authorize a call.
use crate::protocol::TargetSummary;
use crate::state::{validate_target_name, ExposedTarget, NodeState};
use crate::whitelist::peer_may_access_target;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Capability {
    pub id: String,
    pub inputs: Value,
    pub outputs: Value,
    pub effect: Effect,
    pub safe_to_retry: bool,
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
    pub capability: Capability,
}

impl Capability {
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
    pub fn validate(&mut self) -> Result<ExposedTarget> {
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
        Ok(ExposedTarget::Cmd {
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
pub fn summary(st: &NodeState, t: &ExposedTarget) -> TargetSummary {
    let mut s = crate::router::target_to_summary(t);
    s.capability = st
        .capabilities
        .get(t.name())
        .cloned()
        .unwrap_or_else(|| Capability {
            id: t.name().into(),
            ..Default::default()
        });
    s
}
pub fn access(st: &NodeState) -> Vec<Value> {
    st.peers
        .values()
        .map(|p| {
            let managed = st
                .network
                .as_ref()
                .is_some_and(|n| n.managed.contains(&p.endpoint_id));
            let targets = st
                .targets
                .values()
                .filter(|t| peer_may_access_target(p, t))
                .map(|t| t.name())
                .collect::<Vec<_>>();
            let source = if managed { "network" } else { "individual" };
            json!({
                "peer":p.name,
                "deviceId":crate::identity::short_device_id(&p.endpoint_id),
                "source":source, "inbound":p.status, "outbound":p.outbound,
            "duration":p.allows_inbound().then_some("until_changed_or_revoked"),
                "patterns":p.allow_targets, "fullAccess":p.full_access, "targets":targets
            })
        })
        .collect()
}
