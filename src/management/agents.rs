//! Local dashboard trust is attached to one random, workspace-scoped MCP
//! session. A client's reported name and its PID are display hints only.
use super::ContextInfo;
use crate::identity::{sanitize_label, sha256_hex};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Agent {
    pub id: String,
    pub label: String,
    pub pid: u32,
    pub cwd: String,
    pub trusted_at_launch: bool,
    pub trusted: bool,
}

#[derive(Default)]
pub(super) struct Sessions(Mutex<BTreeMap<String, Agent>>);

// Never display the session secret or use a client-provided name as authority.
pub(super) fn id(context: &ContextInfo) -> String {
    sha256_hex(
        format!(
            "{}\0{}",
            context.session,
            context.cwd.as_deref().unwrap_or_default()
        )
        .as_bytes(),
    )
}

impl Sessions {
    fn live(&self) -> Result<MutexGuard<'_, BTreeMap<String, Agent>>> {
        let mut sessions = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("Agent list unavailable"))?;
        sessions.retain(|_, agent| crate::sys::process_exists(agent.pid));
        Ok(sessions)
    }

    pub(super) fn register(&self, context: &ContextInfo, label: &str, pid: u32) -> Result<Value> {
        let cwd = context.cwd.as_deref().context("Missing agent workspace")?;
        ensure!(
            !context.no_scope
                && context.session.len() == 64
                && cwd.len() <= 4096
                && crate::sys::process_exists(pid),
            "Invalid agent session"
        );
        let key = id(context);
        let mut sessions = self.live()?;
        // Bound the private dashboard reply even when clients never exit.
        ensure!(
            sessions.contains_key(&key) || sessions.len() < 128,
            "Agent list full"
        );
        let agent = sessions.entry(key.clone()).or_insert_with(|| {
            let label = sanitize_label(label);
            Agent {
                id: key,
                label: if label.is_empty() {
                    "mcp-client".into()
                } else {
                    label
                },
                pid,
                cwd: cwd
                    .chars()
                    .take(1024)
                    .map(|c| {
                        if c.is_ascii_graphic() || c == ' ' {
                            c
                        } else {
                            '?'
                        }
                    })
                    .collect(),
                trusted_at_launch: context.trusted,
                trusted: context.trusted,
            }
        });
        ensure!(agent.pid == pid, "Agent session changed");
        Ok(json!({"trusted": agent.trusted, "agentId": agent.id}))
    }

    pub(super) fn list(&self) -> Result<Value> {
        Ok(json!({"agents": self.live()?.values().collect::<Vec<_>>()}))
    }

    pub(super) fn set(&self, id: &str, trusted: bool) -> Result<()> {
        let mut sessions = self.live()?;
        let agent = sessions
            .get_mut(id)
            .context("Agent disconnected. Reopen the agent list.")?;
        agent.trusted = trusted;
        Ok(())
    }

    pub(super) fn trusted(&self, context: &ContextInfo) -> Result<bool> {
        Ok(!context.no_scope
            && self
                .live()?
                .get(&id(context))
                .map_or(context.trusted, |agent| agent.trusted))
    }
}
