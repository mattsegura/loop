// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Generic language-agnostic process hooks (`before_call` / `after_call`) over stdin/stdout JSON.
// Lets Vault, approvals, redaction, audit logs, or custom Pi add-ons plug into Layer 0 in any language.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::state::{HookRecord, HookStage};
use crate::whitelist::glob_match;

pub const DEFAULT_HOOK_TIMEOUT_SECS: u64 = 15;
pub const MAX_HOOK_TIMEOUT_SECS: u64 = 120;
const MAX_HOOK_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const HOOK_SAFE_ENV: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TMPDIR", "TMP", "TEMP",
];

#[derive(Debug, Clone)]
pub struct HookContext {
    pub peer_name: String,
    pub peer_id: String,
    pub remote: bool,
    pub target: String,
}

#[derive(Debug, Clone)]
pub struct BeforeCallOutcome {
    pub args: Vec<String>,
    pub extra_env: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BeforeCallReply {
    allow: bool,
    #[serde(default)]
    args: Option<Vec<String>>,
    #[serde(default)]
    env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BeforeCallInput<'a> {
    stage: &'static str,
    peer: &'a str,
    peer_id: &'a str,
    remote: bool,
    target: &'a str,
    args: &'a [String],
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AfterCallInput<'a> {
    stage: &'static str,
    peer: &'a str,
    peer_id: &'a str,
    remote: bool,
    target: &'a str,
    args: &'a [String],
    exit_code: i32,
    timed_out: bool,
    stdout: &'a str,
    stderr: &'a str,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AfterCallReply {
    #[serde(default)]
    stdout: Option<String>,
    #[serde(default)]
    stderr: Option<String>,
    #[serde(default)]
    exit_code: Option<i32>,
}

#[derive(Debug, Clone)]
pub struct AfterCallResult {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
}

pub fn matching_hooks(
    all_hooks: &BTreeMap<String, HookRecord>,
    stage: HookStage,
    target: &str,
) -> Vec<HookRecord> {
    all_hooks
        .values()
        .filter(|h| h.enabled && h.stage == stage)
        .filter(|h| match &h.target_pattern {
            None => true,
            Some(pat) => pat.trim() == "*" || glob_match(pat, target),
        })
        .cloned()
        .collect()
}

fn is_safe_hook_env_key(key: &str) -> bool {
    if key.is_empty()
        || key.len() > 128
        || key.contains('=')
        || key.contains('\0')
        || key.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let upper = key.to_ascii_uppercase();
    if upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || matches!(
            upper.as_str(),
            "PATH" | "BASH_ENV" | "ENV" | "IFS" | "GCONV_PATH" | "HOSTALIASES"
        )
    {
        return false;
    }
    true
}

/// Runs all matching `before_call` hooks in deterministic name order. Fail-closed on any error.
pub async fn run_before_call_hooks(
    hooks: &[HookRecord],
    ctx: &HookContext,
    initial_args: &[String],
) -> Result<BeforeCallOutcome> {
    let mut args = initial_args.to_vec();
    let mut extra_env: BTreeMap<String, String> = BTreeMap::new();

    for hook in hooks {
        let input = BeforeCallInput {
            stage: "before_call",
            peer: &ctx.peer_name,
            peer_id: &ctx.peer_id,
            remote: ctx.remote,
            target: &ctx.target,
            args: &args,
        };
        let raw_out = invoke_hook_process(hook, &serde_json::to_vec(&input)?)
            .await
            .with_context(|| format!("before_call hook \"{}\" failed (fail-closed)", hook.name))?;

        let reply: BeforeCallReply = serde_json::from_slice(&raw_out).with_context(|| {
            format!(
                "before_call hook \"{}\" returned invalid JSON (fail-closed)",
                hook.name
            )
        })?;

        if !reply.allow {
            let reason = reply
                .reason
                .filter(|r| !r.trim().is_empty())
                .unwrap_or_else(|| format!("Blocked by before_call hook \"{}\"", hook.name));
            return Err(anyhow!("{reason}"));
        }

        if let Some(new_args) = reply.args {
            args = new_args;
        }
        if let Some(env_map) = reply.env {
            for (k, v) in env_map {
                if !is_safe_hook_env_key(&k) {
                    return Err(anyhow!(
                        "before_call hook \"{}\" returned forbidden environment variable name \"{k}\"",
                        hook.name
                    ));
                }
                if v.contains('\0') {
                    return Err(anyhow!(
                        "before_call hook \"{}\" returned a NUL byte in env \"{k}\"",
                        hook.name
                    ));
                }
                extra_env.insert(k, v);
            }
        }
    }

    Ok(BeforeCallOutcome { args, extra_env })
}

/// Runs all matching `after_call` hooks in deterministic name order. Fail-closed on any error
/// so unredacted output cannot leak if a redaction hook fails.
pub async fn run_after_call_hooks(
    hooks: &[HookRecord],
    ctx: &HookContext,
    args: &[String],
    initial: AfterCallResult,
    timed_out: bool,
) -> Result<AfterCallResult> {
    let mut stdout = initial.stdout;
    let mut stderr = initial.stderr;
    let mut exit_code = initial.exit_code;

    for hook in hooks {
        let out_str = String::from_utf8_lossy(&stdout).into_owned();
        let err_str = String::from_utf8_lossy(&stderr).into_owned();
        let input = AfterCallInput {
            stage: "after_call",
            peer: &ctx.peer_name,
            peer_id: &ctx.peer_id,
            remote: ctx.remote,
            target: &ctx.target,
            args,
            exit_code,
            timed_out,
            stdout: &out_str,
            stderr: &err_str,
        };
        let raw_out = invoke_hook_process(hook, &serde_json::to_vec(&input)?)
            .await
            .with_context(|| format!("after_call hook \"{}\" failed (fail-closed)", hook.name))?;

        let trimmed = raw_out
            .iter()
            .copied()
            .skip_while(|b| b.is_ascii_whitespace())
            .collect::<Vec<_>>();
        if trimmed.is_empty() {
            continue;
        }
        let reply: AfterCallReply = serde_json::from_slice(&trimmed).with_context(|| {
            format!(
                "after_call hook \"{}\" returned invalid JSON (fail-closed)",
                hook.name
            )
        })?;
        if let Some(new_out) = reply.stdout {
            stdout = new_out.into_bytes();
        }
        if let Some(new_err) = reply.stderr {
            stderr = new_err.into_bytes();
        }
        if let Some(code) = reply.exit_code {
            exit_code = code;
        }
    }

    Ok(AfterCallResult {
        stdout,
        stderr,
        exit_code,
    })
}

async fn invoke_hook_process(hook: &HookRecord, stdin_json: &[u8]) -> Result<Vec<u8>> {
    let mut cmd = Command::new(&hook.program);
    cmd.args(&hook.fixed_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear();

    for key in HOOK_SAFE_ENV {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("Failed to spawn hook program \"{}\"", hook.program))?;

    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(stdin_json).await;
        let _ = sin.write_all(b"\n").await;
        let _ = sin.shutdown().await;
    }

    let timeout = Duration::from_secs(hook.timeout_secs.clamp(1, MAX_HOOK_TIMEOUT_SECS));
    let output = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .with_context(|| format!("Hook timed out after {}s", timeout.as_secs()))??;

    if !output.status.success() {
        let err_text = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(anyhow!(
            "Hook exited with status {}{}",
            output.status,
            if err_text.is_empty() {
                String::new()
            } else {
                format!(": {err_text}")
            }
        ));
    }
    if output.stdout.len() > MAX_HOOK_OUTPUT_BYTES {
        return Err(anyhow!(
            "Hook output exceeded {MAX_HOOK_OUTPUT_BYTES} byte limit"
        ));
    }
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matching_hooks_respects_stage_enabled_and_glob() {
        let mut map = BTreeMap::new();
        map.insert(
            "a-vault".into(),
            HookRecord {
                name: "a-vault".into(),
                stage: HookStage::BeforeCall,
                program: "/bin/true".into(),
                fixed_args: vec![],
                target_pattern: Some("git*".into()),
                timeout_secs: 15,
                enabled: true,
            },
        );
        map.insert(
            "b-disabled".into(),
            HookRecord {
                name: "b-disabled".into(),
                stage: HookStage::BeforeCall,
                program: "/bin/true".into(),
                fixed_args: vec![],
                target_pattern: None,
                timeout_secs: 15,
                enabled: false,
            },
        );
        map.insert(
            "c-redact".into(),
            HookRecord {
                name: "c-redact".into(),
                stage: HookStage::AfterCall,
                program: "/bin/true".into(),
                fixed_args: vec![],
                target_pattern: None,
                timeout_secs: 15,
                enabled: true,
            },
        );

        assert_eq!(matching_hooks(&map, HookStage::BeforeCall, "git").len(), 1);
        assert_eq!(matching_hooks(&map, HookStage::BeforeCall, "docker").len(), 0);
        assert_eq!(matching_hooks(&map, HookStage::AfterCall, "docker").len(), 1);
    }
}
