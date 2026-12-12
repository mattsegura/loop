//! A network owner assigns a resource namespace to one endpoint. A provider
//! separately authorizes each caller and capability. Neither implies the other.
use crate::{
    identity::now_unix_secs,
    state::{validate_target_name, Execution, NodeState},
};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Binding {
    // None is a withdrawal. The namespace cannot fall back to legacy routing.
    pub provider: Option<String>,
    pub expires_at: u64,
    pub revision: u64,
}

pub(crate) type Bindings = BTreeMap<String, Binding>;

/// The exact signed decision selected for one invocation. Revisions can
/// repeat after leaving a network and creating another one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Pin {
    pub name: String,
    pub provider: String,
    pub generation: String,
    pub revision: u64,
}

pub(crate) fn validate_resource(resource: &str) -> Result<()> {
    ensure!(
        !resource.contains('.')
            && resource.len() <= 62
            && validate_target_name(resource)? == resource,
        "Use one lowercase resource name without dots"
    );
    Ok(())
}

pub(crate) fn namespace(name: &str) -> &str {
    name.split_once('.').map_or(name, |(resource, _)| resource)
}

/// Resolve an action from a verified directory. An absent namespace leaves
/// legacy addressing intact. An inactive one is still reserved.
pub fn resolve<'a>(
    rules: &'a BTreeMap<String, Binding>,
    name: &str,
) -> Result<Option<(&'a str, &'a Binding)>> {
    let Some(rule) = rules.get(namespace(name)) else {
        return Ok(None);
    };
    let provider = rule
        .provider
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("Resource binding withdrawn. Check loop network status."))?;
    ensure!(
        now_unix_secs() < rule.expires_at,
        "Resource binding expired. Check loop network status."
    );
    ensure!(
        validate_target_name(name)? == name
            && name
                .split_once('.')
                .is_some_and(|(_, action)| validate_target_name(action).is_ok_and(|v| v == action)),
        "Use resource.capability"
    );
    Ok(Some((provider, rule)))
}

pub(crate) fn check<'a>(
    rules: &'a Bindings,
    provider: &str,
    name: &str,
) -> Result<Option<&'a Binding>> {
    let Some((assigned, rule)) = resolve(rules, name)? else {
        return Ok(None);
    };
    ensure!(
        assigned == provider,
        "No active Bind for this provider and resource"
    );
    Ok(Some(rule))
}

// Treat peer-supplied names and metadata as untrusted. A legacy target may
// not advertise a protected capability ID as a logical routing alias.
pub(crate) fn visible(
    rules: &Bindings,
    provider: &str,
    name: &str,
    id: &str,
    kind: &str,
    allow_args: bool,
) -> bool {
    if validate_target_name(name).is_err() || name != name.trim().to_lowercase() {
        return false;
    }
    match check(rules, provider, name) {
        Err(_) => false,
        Ok(None) => !rules.contains_key(namespace(id)),
        Ok(Some(_)) => name == id && kind == "cmd" && !allow_args,
    }
}

impl NodeState {
    pub(crate) fn action_pin(&self, name: &str) -> Result<Option<Pin>> {
        let Some(net) = &self.network else {
            return Ok(None);
        };
        let Some((provider, rule)) = resolve(net.bindings(), name)? else {
            return Ok(None);
        };
        Ok(Some(Pin {
            name: name.into(),
            provider: provider.into(),
            generation: net.generation().into(),
            revision: rule.revision,
        }))
    }

    pub(crate) fn binding(&self, provider: &str, name: &str) -> Result<Option<&Binding>> {
        let Some(net) = self.network.as_ref() else {
            return Ok(None);
        };
        check(net.bindings(), provider, name)
    }

    pub(crate) fn check_capability(&self, provider: &str, name: &str) -> Result<Option<&Binding>> {
        let binding = self.binding(provider, name)?;
        if let Some(cap) = self.targets.get(name) {
            if binding.is_some() {
                ensure!(
                    cap.metadata.id == name
                        && matches!(
                            &cap.execution,
                            Execution::Cmd {
                                allow_args: false,
                                ..
                            }
                        ),
                    "Bound capabilities require a fixed command and a matching capability ID"
                );
            } else if let Some(net) = &self.network {
                ensure!(
                    !net.bindings().contains_key(namespace(&cap.metadata.id)),
                    "Reserved capability ID"
                );
            }
        }
        Ok(binding)
    }

    // Drop every grant in the changed namespace, including delegations and
    // prior broad grants. A new binding must never inherit a prior Dial.
    pub(crate) fn withdraw_namespace(&mut self, resource: &str) -> Vec<String> {
        if let Some(net) = self.network.as_mut() {
            net.forget_namespace(resource);
        }
        self.peers
            .iter_mut()
            .filter_map(|(id, peer)| {
                let count = peer.grants.len();
                peer.grants.retain(|name, _| namespace(name) != resource);
                (count != peer.grants.len()).then(|| id.clone())
            })
            .collect()
    }
}
