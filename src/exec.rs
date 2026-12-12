// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Fail-closed command execution (no implicit shell, minimal env allowlist, process-group
// isolation, timeout, peer-revocation/cancellation propagation, output cap, streaming fast-path,
// and non-bypassable before_call / after_call process hooks).

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{watch, Mutex};

use crate::hooks::{
    run_after_call_hooks, run_before_call_hooks, AfterCallResult, HookContext,
};
use crate::protocol::{
    b64_decode, b64_encode, read_json_line, write_json_line, RunClientMsg, RunServerMsg,
};
use crate::state::{ExposedTarget, HookRecord, MAX_CMD_TIMEOUT_SECS};
use crate::sys::kill_process_group;
use crate::whitelist::validate_cmd_invocation;

pub const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024; // 4 MiB total stdout+stderr cap
const OUTPUT_CHUNK_BYTES: usize = 64 * 1024; // 64 KiB raw -> ~87 KiB base64 JSON frame (<< 1 MiB cap)
const STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const SAFE_BASE_ENV: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TMPDIR", "TMP", "TEMP",
];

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

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() {
            // Sender dropped without cancelling; wait indefinitely so normal commands aren't killed.
            std::future::pending::<()>().await;
        }
        if *rx.borrow() {
            return;
        }
    }
}

/// Executes a whitelisted `Cmd` or trusted `Shell` target with optional `before_call`/`after_call`
/// hooks, process-group cleanup, and immediate cancellation on peer revocation or disconnect.
#[allow(clippy::too_many_arguments)]
pub async fn run_whitelisted_cmd<R, W>(
    target: &ExposedTarget,
    caller_args: &[String],
    hook_ctx: &HookContext,
    before_hooks: &[HookRecord],
    after_hooks: &[HookRecord],
    client_reader: &mut R,
    client_writer: Arc<Mutex<W>>,
    mut cancel_rx: watch::Receiver<bool>,
    cancel_on_eof: bool,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    if *cancel_rx.borrow() {
        return send_exit_error(&client_writer, 130, "Command cancelled".into(), true).await;
    }

    // 1. Validate raw caller arguments first (fail-closed before invoking hooks).
    if let Err(err) = validate_cmd_invocation(target, caller_args) {
        return send_exit_error(&client_writer, 126, err.to_string(), true).await;
    }

    // 2. Run matching before_call hooks (cancel-safe: revoking/disconnecting kills pending hooks).
    let (effective_args, hook_env) = if before_hooks.is_empty() {
        (caller_args.to_vec(), std::collections::BTreeMap::new())
    } else {
        let hook_res = tokio::select! {
            res = run_before_call_hooks(before_hooks, hook_ctx, caller_args) => Some(res),
            _ = wait_cancelled(&mut cancel_rx) => None,
        };
        match hook_res {
            Some(Ok(outcome)) => (outcome.args, outcome.extra_env),
            Some(Err(err)) => {
                return send_exit_error(&client_writer, 126, format!("{err:#}"), true).await;
            }
            None => {
                return send_exit_error(
                    &client_writer,
                    130,
                    "Command cancelled during before_call hook".into(),
                    true,
                )
                .await;
            }
        }
    };

    // Re-check cancellation right before spawning so a peer revoked during a slow hook can never exec.
    if *cancel_rx.borrow() {
        return send_exit_error(&client_writer, 130, "Command cancelled".into(), true).await;
    }

    // Re-validate args after before_call rewrites so a hook cannot bypass bounds or subcommand rules.
    if !before_hooks.is_empty() {
        if let Err(err) = validate_cmd_invocation(target, &effective_args) {
            return send_exit_error(&client_writer, 126, err.to_string(), true).await;
        }
    }

    // 3. Build OS Command directly (zero implicit shell, isolated process group on Unix).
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
                    true,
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

    #[cfg(unix)]
    cmd.process_group(0);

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
                true,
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
                true,
            )
            .await;
        }
    };
    let child_pid = child.id();
    let mut pg_guard = ProcessGroupGuard(child_pid);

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
                        match tokio::time::timeout(
                            STREAM_WRITE_TIMEOUT,
                            write_json_line(&mut *w, &frame),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) | Err(_) => break,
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
                        match tokio::time::timeout(
                            STREAM_WRITE_TIMEOUT,
                            write_json_line(&mut *w, &frame),
                        )
                        .await
                        {
                            Ok(Ok(())) => {}
                            Ok(Err(_)) | Err(_) => break,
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
    let mut cancelled = false;
    let mut exit_code: i32;
    let mut run_error: Option<String> = None;
    let mut reader_open = true;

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
                kill_process_group(child_pid);
                let _ = child.kill().await;
                let _ = child.wait().await;
                break;
            }
            _ = wait_cancelled(&mut cancel_rx) => {
                cancelled = true;
                exit_code = 130;
                run_error = Some("Command cancelled (peer disconnected or revoked)".into());
                kill_process_group(child_pid);
                let _ = child.kill().await;
                let _ = child.wait().await;
                break;
            }
            msg = read_json_line::<R, RunClientMsg>(client_reader), if reader_open => {
                match msg {
                    Ok(Some(RunClientMsg::Stdin { data })) => {
                        if let (Some(ref mut sin), Ok(raw)) = (&mut child_stdin, b64_decode(&data)) {
                            let write_err = tokio::select! {
                                res = sin.write_all(&raw) => res.is_err(),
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
                                    kill_process_group(child_pid);
                                    let _ = child.kill().await;
                                    let _ = child.wait().await;
                                    break;
                                }
                                _ = wait_cancelled(&mut cancel_rx) => {
                                    cancelled = true;
                                    exit_code = 130;
                                    run_error = Some("Command cancelled (peer disconnected or revoked)".into());
                                    kill_process_group(child_pid);
                                    let _ = child.kill().await;
                                    let _ = child.wait().await;
                                    break;
                                }
                            };
                            if write_err {
                                child_stdin = None;
                            }
                        }
                    }
                    Ok(Some(RunClientMsg::Eof)) => {
                        if let Some(mut sin) = child_stdin.take() {
                            let _ = tokio::time::timeout(
                                Duration::from_millis(200),
                                sin.shutdown(),
                            )
                            .await;
                        }
                    }
                    Ok(Some(RunClientMsg::Cancel)) => {
                        cancelled = true;
                        exit_code = 130;
                        run_error = Some("Command cancelled by caller".into());
                        kill_process_group(child_pid);
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        break;
                    }
                    Ok(None) => {
                        reader_open = false;
                        if let Some(mut sin) = child_stdin.take() {
                            let _ = tokio::time::timeout(
                                Duration::from_millis(200),
                                sin.shutdown(),
                            )
                            .await;
                        }
                        if cancel_on_eof {
                            cancelled = true;
                            exit_code = 130;
                            run_error = Some("Client disconnected".into());
                            kill_process_group(child_pid);
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                            break;
                        }
                    }
                    Err(_) => {
                        cancelled = true;
                        exit_code = 130;
                        run_error = Some("Client stream reset".into());
                        kill_process_group(child_pid);
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        break;
                    }
                }
            }
        }
    }

    drop(child_stdin);

    // Drain stdout/stderr bounded by the remaining command deadline so a background grandchild
    // inheriting stdio FDs cannot hang the command past `--timeout`.
    if timed_out || cancelled {
        let mut out_handle = stdout_task;
        let mut err_handle = stderr_task;
        let drain = async {
            let _ = tokio::join!(&mut out_handle, &mut err_handle);
        };
        if tokio::time::timeout(Duration::from_millis(200), drain)
            .await
            .is_err()
        {
            out_handle.abort();
            err_handle.abort();
        }
    } else {
        let mut out_handle = stdout_task;
        let mut err_handle = stderr_task;
        let drain_finished = tokio::select! {
            _ = async { let _ = tokio::join!(&mut out_handle, &mut err_handle); } => true,
            _ = &mut deadline => false,
            _ = wait_cancelled(&mut cancel_rx) => {
                cancelled = true;
                false
            }
        };
        if !drain_finished {
            kill_process_group(child_pid);
            out_handle.abort();
            err_handle.abort();
            if cancelled {
                exit_code = 130;
                run_error = Some("Command cancelled (peer disconnected or revoked)".into());
            } else {
                timed_out = true;
                exit_code = 124;
                run_error = Some(format!("Command timed out after {}s", timeout.as_secs()));
            }
        }
    }

    // Disarm guard: on clean exit + clean stdio EOF we do NOT signal an already-reaped PID.
    pg_guard.disarm();

    if cancelled {
        let _ = send_exit_error(
            &client_writer,
            exit_code,
            run_error.unwrap_or_else(|| "Command cancelled".into()),
            false,
        )
        .await;
        return Ok(());
    }

    // 4. If after_call hooks exist, pass captured stdout/stderr through them (cancel-safe, fail-closed).
    if buffer_for_after {
        let initial = AfterCallResult {
            stdout: std::mem::take(&mut *captured_stdout.lock().await),
            stderr: std::mem::take(&mut *captured_stderr.lock().await),
            exit_code,
        };
        let hook_res = tokio::select! {
            res = run_after_call_hooks(after_hooks, hook_ctx, &effective_args, initial, timed_out) => Some(res),
            _ = wait_cancelled(&mut cancel_rx) => None,
        };
        match hook_res {
            Some(Ok(processed)) => {
                let exit_msg = RunServerMsg::Exit {
                    code: processed.exit_code,
                    timed_out,
                    truncated: truncated.load(Ordering::Relaxed),
                    pre_exec: false,
                    error: run_error,
                };
                let write_fut = async {
                    let mut w = client_writer.lock().await;
                    write_chunked_output(&mut *w, &processed.stdout, false).await?;
                    write_chunked_output(&mut *w, &processed.stderr, true).await?;
                    write_server_msg(&mut *w, &exit_msg).await
                };
                tokio::select! {
                    res = write_fut => res?,
                    _ = wait_cancelled(&mut cancel_rx) => return Ok(()),
                }
            }
            Some(Err(err)) => {
                // Fail closed: never emit unredacted output if an after_call hook failed.
                return send_exit_error(&client_writer, 126, format!("{err:#}"), false).await;
            }
            None => {
                return send_exit_error(
                    &client_writer,
                    130,
                    "Command cancelled during after_call hook".into(),
                    false,
                )
                .await;
            }
        }
        return Ok(());
    }

    let exit_msg = RunServerMsg::Exit {
        code: exit_code,
        timed_out,
        truncated: truncated.load(Ordering::Relaxed),
        pre_exec: false,
        error: run_error,
    };
    let write_fut = async {
        let mut w = client_writer.lock().await;
        write_server_msg(&mut *w, &exit_msg).await
    };
    tokio::select! {
        res = write_fut => res?,
        _ = wait_cancelled(&mut cancel_rx) => return Ok(()),
    }
    Ok(())
}

async fn write_server_msg<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &RunServerMsg,
) -> Result<()> {
    tokio::time::timeout(STREAM_WRITE_TIMEOUT, write_json_line(writer, msg))
        .await
        .map_err(|_| anyhow!("Timed out writing stream frame"))?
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
        write_server_msg(writer, &msg).await?;
    }
    Ok(())
}

async fn send_exit_error<W: AsyncWrite + Unpin>(
    writer: &Arc<Mutex<W>>,
    code: i32,
    error: String,
    pre_exec: bool,
) -> Result<()> {
    let mut w = tokio::time::timeout(STREAM_WRITE_TIMEOUT, writer.lock())
        .await
        .map_err(|_| anyhow!("Timed out acquiring stream writer"))?;
    write_server_msg(
        &mut *w,
        &RunServerMsg::Exit {
            code,
            timed_out: false,
            truncated: false,
            pre_exec,
            error: Some(error),
        },
    )
    .await
}

/// Live child process spawned for an `ExposedTarget::Pipe` stream.
pub struct SpawnedPipe {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    pg_guard: ProcessGroupGuard,
}

/// Spawns a whitelisted long-lived stdio pipe target directly via OS exec (no implicit shell,
/// isolated process group, minimal env allowlist + `before_call` hook env, stderr muted).
pub fn spawn_pipe_target(
    program: &str,
    fixed_args: &[String],
    cwd: Option<&str>,
    env_allow: &[String],
    hook_env: &BTreeMap<String, String>,
) -> Result<SpawnedPipe> {
    let mut cmd = Command::new(program);
    cmd.args(fixed_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .env_clear();

    #[cfg(unix)]
    cmd.process_group(0);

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
    for (k, v) in hook_env {
        cmd.env(k, v);
    }
    if let Some(dir) = cwd {
        let p = Path::new(dir);
        if !p.is_dir() {
            return Err(anyhow!("Configured directory does not exist: {dir}"));
        }
        cmd.current_dir(p);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("Failed to spawn pipe target \"{program}\""))?;
    let pg_guard = ProcessGroupGuard(child.id());
    let stdin = child.stdin.take().context("Missing pipe child stdin")?;
    let stdout = child.stdout.take().context("Missing pipe child stdout")?;

    Ok(SpawnedPipe {
        child,
        stdin,
        stdout,
        pg_guard,
    })
}

/// Bridges raw bidirectional bytes between a peer/local stream and a spawned `Pipe` child with
/// no byte cap and no execution timeout. Kills the child process group immediately on peer
/// revocation, disconnect, or daemon shutdown.
pub async fn bridge_pipe_child<R, W>(
    a_reader: BufReader<R>,
    mut a_write: W,
    spawned: SpawnedPipe,
    mut cancel_rx: watch::Receiver<bool>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let SpawnedPipe {
        mut child,
        mut stdin,
        mut stdout,
        mut pg_guard,
    } = spawned;

    if *cancel_rx.borrow() {
        return;
    }

    let leftover = a_reader.buffer().to_vec();
    let mut a_read = a_reader.into_inner();

    let mut a2b = tokio::spawn(async move {
        if !leftover.is_empty() && stdin.write_all(&leftover).await.is_err() {
            return;
        }
        let _ = tokio::io::copy(&mut a_read, &mut stdin).await;
        let _ = stdin.shutdown().await;
    });
    let mut b2a = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut stdout, &mut a_write).await;
        let _ = a_write.shutdown().await;
    });

    tokio::select! {
        _ = async { let _ = tokio::join!(&mut a2b, &mut b2a); } => {
            if tokio::time::timeout(Duration::from_millis(200), child.wait())
                .await
                .is_ok()
            {
                pg_guard.disarm();
            }
        }
        _ = child.wait() => {
            a2b.abort();
            if tokio::time::timeout(Duration::from_millis(200), &mut b2a)
                .await
                .is_err()
            {
                b2a.abort();
            }
            pg_guard.disarm();
        }
        _ = wait_cancelled(&mut cancel_rx) => {
            a2b.abort();
            b2a.abort();
            kill_process_group(child.id());
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_millis(200), child.wait()).await;
            pg_guard.disarm();
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    fn test_ctx() -> HookContext {
        HookContext {
            peer_name: "laptop".into(),
            peer_id: "dev_1234".into(),
            remote: true,
            target: "test".into(),
        }
    }

    fn sh_target(script: &str, timeout_secs: u64) -> ExposedTarget {
        ExposedTarget::Cmd {
            name: "test".into(),
            program: "/bin/sh".into(),
            fixed_args: vec!["-c".into(), script.into()],
            allow_args: false,
            allowed_subcommands: vec![],
            cwd: None,
            env_allow: vec![],
            timeout_secs,
            description: String::new(),
        }
    }

    #[tokio::test]
    async fn timeout_kills_grandchild_holding_stdout_fd() {
        // Parent spawns a background grandchild that inherits stdout and sleeps 30s, then parent exits.
        let target = sh_target("sleep 30 & echo started", 1);
        let input = b"{\"type\":\"eof\"}\n";
        let mut reader = BufReader::new(&input[..]);
        let writer = Arc::new(Mutex::new(Vec::<u8>::new()));
        let (_tx, rx) = watch::channel(false);

        let start = tokio::time::Instant::now();
        run_whitelisted_cmd(
            &target,
            &[],
            &test_ctx(),
            &[],
            &[],
            &mut reader,
            writer.clone(),
            rx,
            false,
        )
        .await
        .unwrap();
        assert!(start.elapsed() < Duration::from_secs(4));

        let out = String::from_utf8(writer.lock().await.clone()).unwrap();
        assert!(out.contains("\"timed_out\":true"));
    }

    #[tokio::test]
    async fn cancellation_kills_running_command_immediately() {
        let target = sh_target("sleep 30", 30);
        // Simulate interactive CLI: EOF sent right away, but stream still open / cancelled via watch.
        let input = b"{\"type\":\"eof\"}\n";
        let mut reader = BufReader::new(&input[..]);
        let writer = Arc::new(Mutex::new(Vec::<u8>::new()));
        let (tx, rx) = watch::channel(false);

        let cancel_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let _ = tx.send(true);
        });

        let start = tokio::time::Instant::now();
        run_whitelisted_cmd(
            &target,
            &[],
            &test_ctx(),
            &[],
            &[],
            &mut reader,
            writer.clone(),
            rx,
            false,
        )
        .await
        .unwrap();
        cancel_task.await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(3));

        let out = String::from_utf8(writer.lock().await.clone()).unwrap();
        assert!(out.contains("Command cancelled"));
    }

    #[tokio::test]
    async fn cancellation_during_before_call_hook_prevents_spawn() {
        let marker = std::env::temp_dir().join(format!(
            "loop-exec-cancel-hook-marker-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&marker);

        let target = sh_target(&format!("touch {}", marker.display()), 10);
        let slow_hook = HookRecord {
            name: "slow-approval".into(),
            stage: crate::state::HookStage::BeforeCall,
            program: "/bin/sh".into(),
            fixed_args: vec![
                "-c".into(),
                "cat >/dev/null; sleep 10; printf '{\"allow\":true}'".into(),
            ],
            target_pattern: None,
            timeout_secs: 15,
            enabled: true,
        };

        let input = b"{\"type\":\"eof\"}\n";
        let mut reader = BufReader::new(&input[..]);
        let writer = Arc::new(Mutex::new(Vec::<u8>::new()));
        let (tx, rx) = watch::channel(false);

        let cancel_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let _ = tx.send(true);
        });

        let start = tokio::time::Instant::now();
        run_whitelisted_cmd(
            &target,
            &[],
            &test_ctx(),
            &[slow_hook],
            &[],
            &mut reader,
            writer.clone(),
            rx,
            false,
        )
        .await
        .unwrap();
        cancel_task.await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(3));
        assert!(
            !marker.exists(),
            "target must never execute if peer was cancelled/revoked during before_call hook"
        );
    }
}
