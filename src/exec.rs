// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Fail-closed command execution (no implicit shell, minimal env allowlist, timeout, output cap,
// live streaming fast-path, and non-bypassable before_call / after_call process hooks).

use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::io::{AsyncBufRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::Mutex;

use crate::hooks::{
    run_after_call_hooks, run_before_call_hooks, AfterCallResult, HookContext,
};
use crate::protocol::{
    b64_decode, b64_encode, read_json_line, write_json_line, RunClientMsg, RunServerMsg,
};
use crate::state::{ExposedTarget, HookRecord, MAX_CMD_TIMEOUT_SECS};
use crate::whitelist::validate_cmd_invocation;

pub const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024; // 4 MiB total stdout+stderr cap
const OUTPUT_CHUNK_BYTES: usize = 64 * 1024; // 64 KiB raw -> ~87 KiB base64 JSON frame (<< 1 MiB cap)
const SAFE_BASE_ENV: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TMPDIR", "TMP", "TEMP",
];

/// Executes a whitelisted `Cmd` or trusted `Shell` target with optional `before_call`/`after_call` hooks.
pub async fn run_whitelisted_cmd<R, W>(
    target: &ExposedTarget,
    caller_args: &[String],
    hook_ctx: &HookContext,
    before_hooks: &[HookRecord],
    after_hooks: &[HookRecord],
    client_reader: &mut R,
    client_writer: Arc<Mutex<W>>,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    // 1. Validate raw caller arguments first (fail-closed before invoking hooks).
    if let Err(err) = validate_cmd_invocation(target, caller_args) {
        return send_exit_error(&client_writer, 126, err.to_string()).await;
    }

    // 2. Run matching before_call hooks (can inspect, rewrite args, inject env, or block).
    let (effective_args, hook_env) = if before_hooks.is_empty() {
        (caller_args.to_vec(), std::collections::BTreeMap::new())
    } else {
        match run_before_call_hooks(before_hooks, hook_ctx, caller_args).await {
            Ok(outcome) => (outcome.args, outcome.extra_env),
            Err(err) => return send_exit_error(&client_writer, 126, format!("{err:#}")).await,
        }
    };

    // Re-validate args after before_call rewrites so a hook cannot bypass bounds or subcommand rules.
    if !before_hooks.is_empty() {
        if let Err(err) = validate_cmd_invocation(target, &effective_args) {
            return send_exit_error(&client_writer, 126, err.to_string()).await;
        }
    }

    // 3. Build OS Command directly (zero implicit shell).
    let (program, fixed_args, run_args, cwd, env_allow, timeout_secs) = match target {
        ExposedTarget::Cmd {
            program,
            fixed_args,
            cwd,
            env_allow,
            timeout_secs,
            ..
        } => (
            program.as_str(),
            fixed_args.as_slice(),
            effective_args.as_slice(),
            cwd.as_deref(),
            env_allow.as_slice(),
            *timeout_secs,
        ),
        ExposedTarget::Shell {
            cwd, timeout_secs, ..
        } => {
            let Some((prog, rest)) = effective_args.split_first() else {
                return send_exit_error(
                    &client_writer,
                    126,
                    "Open target requires a program after `--`".into(),
                )
                .await;
            };
            (
                prog.as_str(),
                &[][..],
                rest,
                cwd.as_deref(),
                &[][..],
                *timeout_secs,
            )
        }
        _ => return Err(anyhow!("Not an executable command target")),
    };

    let mut cmd = Command::new(program);
    cmd.args(fixed_args)
        .args(run_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear();

    for key in SAFE_BASE_ENV {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    for key in env_allow {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    for (k, v) in &hook_env {
        cmd.env(k, v);
    }
    if let Some(dir) = cwd {
        let p = Path::new(dir);
        if !p.is_dir() {
            return send_exit_error(
                &client_writer,
                126,
                format!("Configured directory does not exist: {dir}"),
            )
            .await;
        }
        cmd.current_dir(p);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return send_exit_error(
                &client_writer,
                127,
                format!("Failed to spawn \"{program}\": {err}"),
            )
            .await;
        }
    };

    let mut child_stdin = child.stdin.take();
    let mut child_stdout = child.stdout.take().context("Missing child stdout")?;
    let mut child_stderr = child.stderr.take().context("Missing child stderr")?;

    let total_bytes = Arc::new(AtomicUsize::new(0));
    let truncated = Arc::new(AtomicBool::new(false));
    let buffer_for_after = !after_hooks.is_empty();

    let captured_stdout = Arc::new(Mutex::new(Vec::<u8>::new()));
    let captured_stderr = Arc::new(Mutex::new(Vec::<u8>::new()));

    let out_writer = client_writer.clone();
    let out_bytes = total_bytes.clone();
    let out_trunc = truncated.clone();
    let out_cap = captured_stdout.clone();
    let stdout_task = tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        loop {
            match child_stdout.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let prev = out_bytes.fetch_add(n, Ordering::Relaxed);
                    if prev >= MAX_OUTPUT_BYTES {
                        out_trunc.store(true, Ordering::Relaxed);
                        continue;
                    }
                    let take = n.min(MAX_OUTPUT_BYTES - prev);
                    if take < n {
                        out_trunc.store(true, Ordering::Relaxed);
                    }
                    if buffer_for_after {
                        out_cap.lock().await.extend_from_slice(&buf[..take]);
                    } else {
                        let frame = RunServerMsg::Stdout {
                            data: b64_encode(&buf[..take]),
                        };
                        let mut w = out_writer.lock().await;
                        if write_json_line(&mut *w, &frame).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    let err_writer = client_writer.clone();
    let err_bytes = total_bytes.clone();
    let err_trunc = truncated.clone();
    let err_cap = captured_stderr.clone();
    let stderr_task = tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        loop {
            match child_stderr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let prev = err_bytes.fetch_add(n, Ordering::Relaxed);
                    if prev >= MAX_OUTPUT_BYTES {
                        err_trunc.store(true, Ordering::Relaxed);
                        continue;
                    }
                    let take = n.min(MAX_OUTPUT_BYTES - prev);
                    if take < n {
                        err_trunc.store(true, Ordering::Relaxed);
                    }
                    if buffer_for_after {
                        err_cap.lock().await.extend_from_slice(&buf[..take]);
                    } else {
                        let frame = RunServerMsg::Stderr {
                            data: b64_encode(&buf[..take]),
                        };
                        let mut w = err_writer.lock().await;
                        if write_json_line(&mut *w, &frame).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    let timeout = Duration::from_secs(timeout_secs.clamp(1, MAX_CMD_TIMEOUT_SECS));
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    let mut timed_out = false;
    let exit_code: i32;
    let mut run_error: Option<String> = None;

    loop {
        tokio::select! {
            status = child.wait() => {
                match status {
                    Ok(st) => {
                        exit_code = st.code().unwrap_or(1);
                    }
                    Err(e) => {
                        exit_code = 1;
                        run_error = Some(format!("Process wait error: {e}"));
                    }
                }
                break;
            }
            _ = &mut deadline => {
                timed_out = true;
                exit_code = 124;
                run_error = Some(format!("Command timed out after {}s", timeout.as_secs()));
                let _ = child.kill().await;
                let _ = child.wait().await;
                break;
            }
            msg = read_json_line::<R, RunClientMsg>(client_reader), if child_stdin.is_some() => {
                match msg {
                    Ok(Some(RunClientMsg::Stdin { data })) => {
                        if let (Some(ref mut sin), Ok(raw)) = (&mut child_stdin, b64_decode(&data)) {
                            if sin.write_all(&raw).await.is_err() {
                                child_stdin = None;
                            }
                        }
                    }
                    Ok(Some(RunClientMsg::Eof)) | Ok(None) | Err(_) => {
                        if let Some(mut sin) = child_stdin.take() {
                            let _ = sin.shutdown().await;
                        }
                    }
                }
            }
        }
    }

    drop(child_stdin);
    let _ = tokio::join!(stdout_task, stderr_task);

    // 4. If after_call hooks exist, pass captured stdout/stderr through them before emitting.
    if buffer_for_after {
        let initial = AfterCallResult {
            stdout: captured_stdout.lock().await.clone(),
            stderr: captured_stderr.lock().await.clone(),
            exit_code,
        };
        match run_after_call_hooks(after_hooks, hook_ctx, &effective_args, initial, timed_out).await {
            Ok(processed) => {
                let mut w = client_writer.lock().await;
                write_chunked_output(&mut *w, &processed.stdout, false).await?;
                write_chunked_output(&mut *w, &processed.stderr, true).await?;
                write_json_line(
                    &mut *w,
                    &RunServerMsg::Exit {
                        code: processed.exit_code,
                        timed_out,
                        truncated: truncated.load(Ordering::Relaxed),
                        error: run_error,
                    },
                )
                .await?;
            }
            Err(err) => {
                // Fail closed: never emit unredacted output if an after_call hook failed.
                return send_exit_error(&client_writer, 126, format!("{err:#}")).await;
            }
        }
        return Ok(());
    }

    let mut w = client_writer.lock().await;
    write_json_line(
        &mut *w,
        &RunServerMsg::Exit {
            code: exit_code,
            timed_out,
            truncated: truncated.load(Ordering::Relaxed),
            error: run_error,
        },
    )
    .await?;
    Ok(())
}

async fn write_chunked_output<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    is_stderr: bool,
) -> Result<()> {
    for chunk in bytes.chunks(OUTPUT_CHUNK_BYTES) {
        let msg = if is_stderr {
            RunServerMsg::Stderr {
                data: b64_encode(chunk),
            }
        } else {
            RunServerMsg::Stdout {
                data: b64_encode(chunk),
            }
        };
        write_json_line(writer, &msg).await?;
    }
    Ok(())
}

async fn send_exit_error<W: AsyncWrite + Unpin>(
    writer: &Arc<Mutex<W>>,
    code: i32,
    error: String,
) -> Result<()> {
    let mut w = writer.lock().await;
    write_json_line(
        &mut *w,
        &RunServerMsg::Exit {
            code,
            timed_out: false,
            truncated: false,
            error: Some(error),
        },
    )
    .await
}
