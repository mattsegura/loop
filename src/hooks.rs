// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Generic language-agnostic process hooks (`before_call` / `after_call`) over stdin/stdout JSON.
// Concurrent bounded I/O inside strict timeouts + process-group cleanup + fail-closed semantics.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::state::{HookRecord, HookStage};
use crate::sys::kill_process_group;
use crate::whitelist::glob_match;

pub const DEFAULT_HOOK_TIMEOUT_SECS: u64 = 15;
pub const MAX_HOOK_TIMEOUT_SECS: u64 = 120;
/// 12 MiB cap (3x MAX_OUTPUT_BYTES) gives JSON-escaped redaction replies headroom for full 4 MiB outputs.
pub const MAX_HOOK_OUTPUT_BYTES: usize = 12 * 1024 * 1024;
const MAX_HOOK_STDERR_BYTES: usize = 64 * 1024;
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

/// Defense-in-depth check preventing a `before_call` hook from injecting dangerous OS loader,
/// shell startup, runtime code-injection, git exec, or base-path override variables.
pub fn is_safe_hook_env_key(key: &str) -> bool {
    if key.is_empty()
        || key.len() > 128
        || key.contains('=')
        || key.contains('\0')
        || key.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let upper = key.to_ascii_uppercase();
    !(upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || upper.starts_with("BASH_FUNC_")
        || upper.starts_with("GIT_CONFIG_KEY_")
        || upper.starts_with("GIT_CONFIG_VALUE_")
        || upper.starts_with("MALLOC_")
        || (upper.starts_with("CARGO_TARGET_") && upper.ends_with("_RUNNER"))
        || matches!(
            upper.as_str(),
            "PATH"
                | "HOME"
                | "TMPDIR"
                | "TMP"
                | "TEMP"
                | "SHELL"
                | "BASH_ENV"
                | "ENV"
                | "IFS"
                | "ZDOTDIR"
                | "PROMPT_COMMAND"
                | "SHELLOPTS"
                | "PS4"
                | "GCONV_PATH"
                | "HOSTALIASES"
                | "LOCALDOMAIN"
                | "RES_OPTIONS"
                | "PYTHONPATH"
                | "PYTHONSTARTUP"
                | "PYTHONHOME"
                | "PYTHONUSERBASE"
                | "PYTHONINSPECT"
                | "PYTHONBREAKPOINT"
                | "NODE_OPTIONS"
                | "NODE_PATH"
                | "RUBYOPT"
                | "RUBYLIB"
                | "PERL5OPT"
                | "PERL5LIB"
                | "PERL5DB"
                | "JAVA_TOOL_OPTIONS"
                | "CLASSPATH"
                | "GIT_SSH"
                | "GIT_SSH_COMMAND"
                | "GIT_EXEC_PATH"
                | "GIT_EXTERNAL_DIFF"
                | "GIT_CONFIG_PARAMETERS"
                | "GIT_CONFIG_GLOBAL"
                | "GIT_CONFIG_SYSTEM"
                | "GIT_CONFIG_COUNT"
                | "GIT_PAGER"
                | "GIT_EDITOR"
                | "GIT_SEQUENCE_EDITOR"
                | "GIT_ASKPASS"
                | "GIT_TEMPLATE_DIR"
                | "GIT_DIR"
                | "GIT_WORK_TREE"
                | "SSH_ASKPASS"
                | "EDITOR"
                | "VISUAL"
                | "PAGER"
                | "MANPAGER"
                | "BROWSER"
                | "LESSOPEN"
                | "LESSCLOSE"
                | "FCEDIT"
                | "CDPATH"
                | "SSL_CERT_FILE"
                | "SSL_CERT_DIR"
                | "OPENSSL_CONF"
                | "OPENSSL_ENGINES"
                | "SSLKEYLOGFILE"
                | "HTTP_PROXY"
                | "HTTPS_PROXY"
                | "ALL_PROXY"
                | "NO_PROXY"
                | "XDG_CONFIG_HOME"
                | "XDG_DATA_HOME"
                | "RUSTC_WRAPPER"
                | "RUSTC_WORKSPACE_WRAPPER"
                | "CURL_HOME"
                | "NETRC"
                | "AWS_CONFIG_FILE"
                | "KUBECONFIG"
                | "GLIBC_TUNABLES"
                | "LOCPATH"
                | "NLSPATH"
        ))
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

/// Runs all matching `after_call` hooks in deterministic name order. Fail-closed on any error,
/// including empty stdout (a no-op hook must emit `{}`), so unredacted output cannot leak.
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

        let reply: AfterCallReply = serde_json::from_slice(&raw_out).with_context(|| {
            format!(
                "after_call hook \"{}\" returned invalid or empty JSON (fail-closed; emit {{}} for no-op)",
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

/// Reads up to `max_bytes` from an async reader; returns an error immediately if exceeded
/// without buffering unbounded memory.
async fn read_strict_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(anyhow!("Hook output exceeded {max_bytes} byte limit"));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

/// Captures up to `max_bytes` from stderr and drains any remaining bytes so a verbose hook
/// cannot deadlock on a full stderr pipe while keeping daemon memory bounded.
async fn read_capped_and_drain<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if out.len() < max_bytes {
            let take = n.min(max_bytes - out.len());
            out.extend_from_slice(&chunk[..take]);
        }
    }
    Ok(out)
}

struct ProcessGroupGuard(Option<u32>);

impl ProcessGroupGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        kill_process_group(self.0);
    }
}

async fn invoke_hook_process(hook: &HookRecord, stdin_json: &[u8]) -> Result<Vec<u8>> {
    let mut cmd = Command::new(&hook.program);
    crate::sys::seal_descriptors(&mut cmd)?;
    cmd.args(&hook.fixed_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear();

    #[cfg(unix)]
    cmd.process_group(0);

    for key in HOOK_SAFE_ENV {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("Failed to spawn hook program \"{}\"", hook.program))?;
    let child_pid = child.id();
    let mut pg_guard = ProcessGroupGuard(child_pid);

    let mut child_stdin = child.stdin.take();
    let mut child_stdout = child.stdout.take().context("Missing hook stdout")?;
    let mut child_stderr = child.stderr.take().context("Missing hook stderr")?;

    let timeout = Duration::from_secs(hook.timeout_secs.clamp(1, MAX_HOOK_TIMEOUT_SECS));

    let run_io = async {
        // Concurrent stdin write + bounded stdout/stderr reads prevent OS pipe deadlocks
        // on large `after_call` payloads and enforce memory caps in real time.
        let stdin_fut = async {
            if let Some(mut sin) = child_stdin.take() {
                let _ = sin.write_all(stdin_json).await;
                let _ = sin.write_all(b"\n").await;
                let _ = sin.shutdown().await;
            }
            Ok::<(), anyhow::Error>(())
        };
        let stdout_fut = read_strict_bounded(&mut child_stdout, MAX_HOOK_OUTPUT_BYTES);
        let stderr_fut = read_capped_and_drain(&mut child_stderr, MAX_HOOK_STDERR_BYTES);

        let (_, stdout_bytes, stderr_bytes) = tokio::try_join!(stdin_fut, stdout_fut, stderr_fut)?;
        let status = child.wait().await?;
        Ok::<_, anyhow::Error>((status, stdout_bytes, stderr_bytes))
    };

    let (status, stdout_bytes, stderr_bytes) = match tokio::time::timeout(timeout, run_io).await {
        Ok(Ok(res)) => {
            pg_guard.disarm();
            res
        }
        Ok(Err(err)) => {
            kill_process_group(child_pid);
            let _ = child.kill().await;
            let _ = child.wait().await;
            pg_guard.disarm();
            return Err(err);
        }
        Err(_) => {
            kill_process_group(child_pid);
            let _ = child.kill().await;
            let _ = child.wait().await;
            pg_guard.disarm();
            return Err(anyhow!("Hook timed out after {}s", timeout.as_secs()));
        }
    };

    if !status.success() {
        let err_text = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        return Err(anyhow!(
            "Hook exited with status {}{}",
            status,
            if err_text.is_empty() {
                String::new()
            } else {
                format!(": {err_text}")
            }
        ));
    }

    Ok(stdout_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> HookContext {
        HookContext {
            peer_name: "laptop".into(),
            peer_id: "dev_1234".into(),
            remote: true,
            target: "git".into(),
        }
    }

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
        assert_eq!(
            matching_hooks(&map, HookStage::BeforeCall, "docker").len(),
            0
        );
        assert_eq!(
            matching_hooks(&map, HookStage::AfterCall, "docker").len(),
            1
        );
    }

    #[test]
    fn safe_hook_env_blocks_dangerous_vars() {
        assert!(is_safe_hook_env_key("API_KEY"));
        assert!(is_safe_hook_env_key("OPENAI_API_KEY"));
        assert!(!is_safe_hook_env_key("LD_PRELOAD"));
        assert!(!is_safe_hook_env_key("DYLD_INSERT_LIBRARIES"));
        assert!(!is_safe_hook_env_key("PATH"));
        assert!(!is_safe_hook_env_key("HOME"));
        assert!(!is_safe_hook_env_key("GIT_SSH_COMMAND"));
        assert!(!is_safe_hook_env_key("NODE_OPTIONS"));
        assert!(!is_safe_hook_env_key("PYTHONPATH"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn after_call_fails_closed_on_empty_stdout() {
        let hook = HookRecord {
            name: "empty".into(),
            stage: HookStage::AfterCall,
            program: "/bin/sh".into(),
            fixed_args: vec!["-c".into(), "cat >/dev/null".into()],
            target_pattern: None,
            timeout_secs: 5,
            enabled: true,
        };
        let res = run_after_call_hooks(
            &[hook],
            &ctx(),
            &[],
            AfterCallResult {
                stdout: b"SECRET_VALUE".to_vec(),
                stderr: vec![],
                exit_code: 0,
            },
            false,
        )
        .await;
        assert!(res.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn after_call_large_stdin_does_not_deadlock() {
        let hook = HookRecord {
            name: "noop".into(),
            stage: HookStage::AfterCall,
            program: "/bin/sh".into(),
            fixed_args: vec!["-c".into(), "cat >/dev/null; printf '{}'".into()],
            target_pattern: None,
            timeout_secs: 5,
            enabled: true,
        };
        // 512 KiB exceeds typical OS pipe buffers (~16-64 KiB).
        let big = vec![b'A'; 512 * 1024];
        let res = run_after_call_hooks(
            &[hook],
            &ctx(),
            &[],
            AfterCallResult {
                stdout: big.clone(),
                stderr: vec![],
                exit_code: 0,
            },
            false,
        )
        .await
        .unwrap();
        assert_eq!(res.stdout.len(), big.len());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hook_timeout_breaks_stdin_stall() {
        let hook = HookRecord {
            name: "stall".into(),
            stage: HookStage::AfterCall,
            program: "/bin/sh".into(),
            fixed_args: vec!["-c".into(), "sleep 30".into()],
            target_pattern: None,
            timeout_secs: 1,
            enabled: true,
        };
        // Large payload that cannot fit in the pipe buffer if the hook never reads stdin.
        let big = vec![b'B'; 256 * 1024];
        let start = tokio::time::Instant::now();
        let res = run_after_call_hooks(
            &[hook],
            &ctx(),
            &[],
            AfterCallResult {
                stdout: big,
                stderr: vec![],
                exit_code: 0,
            },
            false,
        )
        .await;
        assert!(res.is_err());
        assert!(start.elapsed() < Duration::from_secs(4));
    }
}
