// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Fail-closed command execution (no implicit shell, minimal env allowlist, process-group
// isolation, timeout, peer-revocation/cancellation propagation, output cap, and streaming).

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::{watch, Mutex};

use crate::audit::AuditContext;
use crate::protocol::{
    b64_decode, b64_encode, read_json_line, read_json_line_capped, write_json_line,
    write_json_line_capped, RunClientMsg, RunServerMsg, MAX_MCP_FRAME_BYTES,
};
use crate::state::{ExposedTarget, MAX_CMD_TIMEOUT_SECS};
use crate::sys::kill_process_group;
use crate::whitelist::{validate_cmd_invocation, ActionPolicy};

pub const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024; // 4 MiB total stdout+stderr cap
const MAX_PIPE_STDERR_TAIL_BYTES: usize = 4 * 1024;
pub(crate) const STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const SAFE_BASE_ENV: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TERM", "TMPDIR", "TMP", "TEMP",
];

// Daemons launched by launchd/systemd often inherit a minimal PATH without Homebrew or user bins.
fn enriched_exec_path() -> OsString {
    let existing = std::env::var_os("PATH")
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| OsString::from("/usr/bin:/bin:/usr/sbin:/sbin"));
    let mut dirs: Vec<PathBuf> = std::env::split_paths(&existing)
        .filter(|d| !d.as_os_str().is_empty())
        .collect();
    let mut extras = vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/opt/homebrew/sbin"),
        PathBuf::from("/usr/local/bin"),
    ];
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        extras.push(home.join(".local/bin"));
        extras.push(home.join(".cargo/bin"));
    }
    for dir in extras {
        if dir.is_dir() && !dirs.iter().any(|d| d == &dir) {
            dirs.push(dir);
        }
    }
    std::env::join_paths(dirs).unwrap_or(existing)
}

fn apply_exec_env(cmd: &mut Command, env_allow: &[String]) {
    let exec_path = enriched_exec_path();
    for key in SAFE_BASE_ENV {
        if *key == "PATH" {
            cmd.env("PATH", &exec_path);
        } else if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    for key in env_allow {
        if key != "PATH" {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }
    }
}

pub(crate) struct ProcessGroupGuard(pub(crate) Option<u32>);

impl ProcessGroupGuard {
    pub(crate) fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        kill_process_group(self.0);
    }
}

pub(crate) async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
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

/// Executes a whitelisted `Cmd` or trusted `Shell` target with process-group cleanup and
/// immediate cancellation on peer revocation or disconnect.
pub async fn run_whitelisted_cmd<R, W>(
    target: &ExposedTarget,
    caller_args: &[String],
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
        return send_exit_error(&client_writer, 130, "Command cancelled".into()).await;
    }

    // 1. Validate caller arguments (fail-closed).
    if let Err(err) = validate_cmd_invocation(target, caller_args) {
        return send_exit_error(&client_writer, 126, err.to_string()).await;
    }

    // 2. Build OS Command directly (zero implicit shell, isolated process group on Unix).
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
            caller_args,
            cwd.as_deref(),
            env_allow.as_slice(),
            *timeout_secs,
        ),
        ExposedTarget::Shell {
            cwd, timeout_secs, ..
        } => {
            let Some((prog, rest)) = caller_args.split_first() else {
                return send_exit_error(
                    &client_writer,
                    126,
                    "This app needs a program after `--`".into(),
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
        _ => return Err(anyhow!("This app cannot run programs")),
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

    apply_exec_env(&mut cmd, env_allow);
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
    let child_pid = child.id();
    let mut pg_guard = ProcessGroupGuard(child_pid);

    let mut child_stdin = child.stdin.take();
    let mut child_stdout = child.stdout.take().context("Missing child stdout")?;
    let mut child_stderr = child.stderr.take().context("Missing child stderr")?;

    let total_bytes = Arc::new(AtomicUsize::new(0));
    let truncated = Arc::new(AtomicBool::new(false));

    let out_writer = client_writer.clone();
    let out_bytes = total_bytes.clone();
    let out_trunc = truncated.clone();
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
    });

    let err_writer = client_writer.clone();
    let err_bytes = total_bytes.clone();
    let err_trunc = truncated.clone();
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
                run_error = Some("Command cancelled (the other computer disconnected or lost access)".into());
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
                                    run_error = Some("Command cancelled (the other computer disconnected or lost access)".into());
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
                    Ok(Some(RunClientMsg::Resize { .. })) => {
                        // Non-PTY commands ignore terminal resize frames.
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
                            run_error = Some("The other computer disconnected".into());
                            kill_process_group(child_pid);
                            let _ = child.kill().await;
                            let _ = child.wait().await;
                            break;
                        }
                    }
                    Err(_) => {
                        cancelled = true;
                        exit_code = 130;
                        run_error = Some("The connection was reset".into());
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
                run_error = Some("Command cancelled (the other computer disconnected or lost access)".into());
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
        )
        .await;
        return Ok(());
    }

    let exit_msg = RunServerMsg::Exit {
        code: exit_code,
        timed_out,
        truncated: truncated.load(Ordering::Relaxed),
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

pub(crate) async fn write_server_msg<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &RunServerMsg,
) -> Result<()> {
    tokio::time::timeout(STREAM_WRITE_TIMEOUT, write_json_line(writer, msg))
        .await
        .map_err(|_| anyhow!("Timed out writing stream frame"))?
}

pub(crate) async fn send_exit_error<W: AsyncWrite + Unpin>(
    writer: &Arc<Mutex<W>>,
    code: i32,
    error: String,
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
    stderr: ChildStderr,
    program: String,
    pg_guard: ProcessGroupGuard,
}

struct StderrTail {
    bytes: VecDeque<u8>,
    truncated: bool,
}

struct PipeExitInfo {
    cancelled: bool,
    exited_early: bool,
    status: Option<std::process::ExitStatus>,
    stderr_tail: String,
}

fn spawn_pipe_stderr_drain(
    mut stderr: ChildStderr,
) -> (Arc<std::sync::Mutex<StderrTail>>, tokio::task::JoinHandle<()>) {
    let tail = Arc::new(std::sync::Mutex::new(StderrTail {
        bytes: VecDeque::new(),
        truncated: false,
    }));
    let tail_writer = tail.clone();
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            match stderr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut guard = tail_writer.lock().unwrap_or_else(|e| e.into_inner());
                    let slice = if n >= MAX_PIPE_STDERR_TAIL_BYTES {
                        guard.bytes.clear();
                        guard.truncated = true;
                        &buf[n - MAX_PIPE_STDERR_TAIL_BYTES..n]
                    } else {
                        let overflow =
                            (guard.bytes.len() + n).saturating_sub(MAX_PIPE_STDERR_TAIL_BYTES);
                        if overflow > 0 {
                            guard.truncated = true;
                            guard.bytes.drain(..overflow);
                        }
                        &buf[..n]
                    };
                    guard.bytes.extend(slice.iter().copied());
                }
            }
        }
    });
    (tail, handle)
}

fn read_stderr_tail(tail: &std::sync::Mutex<StderrTail>) -> String {
    let guard = tail.lock().unwrap_or_else(|e| e.into_inner());
    if guard.bytes.is_empty() {
        return String::new();
    }
    let mut raw: Vec<u8> = guard.bytes.iter().copied().collect();
    if guard.truncated {
        // Drop leading UTF-8 continuation bytes if the ring buffer cut mid-character.
        let skip = raw.iter().take_while(|b| (*b & 0xC0) == 0x80).count();
        if skip > 0 {
            raw.drain(..skip);
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        String::new()
    } else if guard.truncated {
        format!("...[truncated] {trimmed}")
    } else {
        trimmed.to_string()
    }
}

/// Spawns a whitelisted long-lived stdio pipe target directly via OS exec (no implicit shell,
/// isolated process group, enriched PATH + minimal env allowlist, bounded stderr tail capture).
pub fn spawn_pipe_target(
    program: &str,
    fixed_args: &[String],
    caller_args: &[String],
    cwd: Option<&str>,
    env_allow: &[String],
) -> Result<SpawnedPipe> {
    let mut cmd = Command::new(program);
    cmd.args(fixed_args)
        .args(caller_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear();

    #[cfg(unix)]
    cmd.process_group(0);

    apply_exec_env(&mut cmd, env_allow);
    if let Some(dir) = cwd {
        let p = Path::new(dir);
        if !p.is_dir() {
            return Err(anyhow!("Configured directory does not exist: {dir}"));
        }
        cmd.current_dir(p);
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("Could not start the data stream program \"{program}\""))?;
    let pg_guard = ProcessGroupGuard(child.id());
    let stdin = child.stdin.take().context("Missing pipe child stdin")?;
    let stdout = child.stdout.take().context("Missing pipe child stdout")?;
    let stderr = child.stderr.take().context("Missing pipe child stderr")?;

    Ok(SpawnedPipe {
        child,
        stdin,
        stdout,
        stderr,
        program: program.to_string(),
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
        stderr,
        program,
        mut pg_guard,
    } = spawned;

    if *cancel_rx.borrow() {
        return;
    }

    let (stderr_tail, stderr_task) = spawn_pipe_stderr_drain(stderr);
    let leftover = a_reader.buffer().to_vec();
    let mut a_read = a_reader.into_inner();

    let a2b = tokio::spawn(async move {
        if !leftover.is_empty() && stdin.write_all(&leftover).await.is_err() {
            return;
        }
        let _ = tokio::io::copy(&mut a_read, &mut stdin).await;
        let _ = stdin.shutdown().await;
    });
    let b2a = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut stdout, &mut a_write).await;
        let _ = a_write.shutdown().await;
    });

    let _ = supervise_pipe_bridge(
        a2b,
        b2a,
        &mut child,
        &program,
        stderr_tail,
        stderr_task,
        &mut cancel_rx,
        &mut pg_guard,
    )
    .await;
}

/// Supervises bidirectional pipe tasks alongside child exit and peer cancellation.
/// Tracks completion flags explicitly so a finished `JoinHandle` is never polled twice.
#[allow(clippy::too_many_arguments)]
async fn supervise_pipe_bridge(
    mut a2b: tokio::task::JoinHandle<()>,
    mut b2a: tokio::task::JoinHandle<()>,
    child: &mut tokio::process::Child,
    program: &str,
    stderr_tail: Arc<std::sync::Mutex<StderrTail>>,
    mut stderr_task: tokio::task::JoinHandle<()>,
    cancel_rx: &mut watch::Receiver<bool>,
    pg_guard: &mut ProcessGroupGuard,
) -> PipeExitInfo {
    let mut a2b_done = false;
    let mut b2a_done = false;
    let mut waited = false;
    let mut cancelled = false;
    let mut exit_status: Option<std::process::ExitStatus> = None;

    while !(a2b_done && b2a_done) {
        tokio::select! {
            _ = &mut a2b, if !a2b_done => {
                a2b_done = true;
            }
            _ = &mut b2a, if !b2a_done => {
                b2a_done = true;
            }
            res = child.wait() => {
                waited = true;
                exit_status = res.ok();
                if !a2b_done {
                    a2b.abort();
                }
                if !b2a_done
                    && tokio::time::timeout(Duration::from_millis(200), &mut b2a)
                        .await
                        .is_err()
                {
                    b2a.abort();
                }
                pg_guard.disarm();
                break;
            }
            _ = wait_cancelled(cancel_rx) => {
                waited = true;
                cancelled = true;
                if !a2b_done {
                    a2b.abort();
                }
                if !b2a_done {
                    b2a.abort();
                }
                stderr_task.abort();
                kill_process_group(child.id());
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_millis(200), child.wait()).await;
                pg_guard.disarm();
                break;
            }
        }
    }

    if !waited {
        if let Ok(res) = tokio::time::timeout(Duration::from_millis(200), child.wait()).await {
            exit_status = res.ok();
            pg_guard.disarm();
        }
    }

    let stderr_text = if cancelled {
        String::new()
    } else {
        if tokio::time::timeout(Duration::from_millis(150), &mut stderr_task)
            .await
            .is_err()
        {
            stderr_task.abort();
        }
        read_stderr_tail(&stderr_tail)
    };

    let exited_early = !cancelled && (!a2b_done || exit_status.is_some_and(|s| !s.success()));
    if exited_early && (!stderr_text.is_empty() || exit_status.is_some_and(|s| !s.success())) {
        let status_label = match exit_status {
            Some(s) => s.to_string(),
            None => "unknown status".to_string(),
        };
        if stderr_text.is_empty() {
            eprintln!("[loop] pipe child \"{program}\" exited early ({status_label})");
        } else {
            eprintln!(
                "[loop] pipe child \"{program}\" exited early ({status_label}): {stderr_text}"
            );
        }
    }

    PipeExitInfo {
        cancelled,
        exited_early,
        status: exit_status,
        stderr_tail: stderr_text,
    }
}

/// Host-side fail-closed JSON-RPC bridge for `ExposedTarget::Pipe { mcp: true }` when an
/// action-level allowlist (`ActionPolicy`) is active.
/// Filters `tools/list` responses and enforces `policy.allows(name)` on every `tools/call`
/// before forwarding to the MCP child process; rejects non-tool methods fail-closed.
pub async fn bridge_mcp_pipe_child<R, W>(
    mut a_reader: BufReader<R>,
    a_write: W,
    spawned: SpawnedPipe,
    policy: ActionPolicy,
    audit: Option<AuditContext>,
    mut cancel_rx: watch::Receiver<bool>,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    const MAX_PENDING_LIST_IDS: usize = 128;

    let SpawnedPipe {
        mut child,
        mut stdin,
        stdout,
        stderr,
        program,
        mut pg_guard,
    } = spawned;

    if *cancel_rx.borrow() {
        return;
    }

    let (stderr_tail, stderr_task) = spawn_pipe_stderr_drain(stderr);
    let a_write_shared = Arc::new(Mutex::new(a_write));
    let tools_list_ids = Arc::new(Mutex::new(HashSet::<String>::new()));
    let pending_ids = Arc::new(Mutex::new(HashMap::<String, serde_json::Value>::new()));

    let write_for_a2b = a_write_shared.clone();
    let list_ids_for_a2b = tools_list_ids.clone();
    let pending_for_a2b = pending_ids.clone();
    let policy_for_a2b = policy.clone();
    let audit_for_a2b = audit;

    let a2b = tokio::spawn(async move {
        let send_err = |writer: &Arc<Mutex<W>>, id: &serde_json::Value, code: i32, msg: &str| {
            let writer = writer.clone();
            let reply = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": code, "message": msg }
            });
            async move {
                let mut w = writer.lock().await;
                write_json_line(&mut *w, &reply).await.is_ok()
            }
        };
        let track_pending = |pending: &Arc<Mutex<HashMap<String, serde_json::Value>>>,
                             msg: &serde_json::Value| {
            let pending = pending.clone();
            let id = msg.get("id").cloned();
            async move {
                if let Some(id) = id {
                    let mut map = pending.lock().await;
                    if map.len() < MAX_PENDING_LIST_IDS {
                        map.insert(id.to_string(), id);
                    }
                }
            }
        };

        while let Ok(Some(msg)) = read_json_line::<_, serde_json::Value>(&mut a_reader).await {
            if !msg.is_object() || msg.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
                if let Some(id) = msg.get("id") {
                    if !send_err(&write_for_a2b, id, -32600, "Invalid JSON-RPC request.").await {
                        break;
                    }
                }
                continue;
            }
            if let Some(method) = msg.get("method").and_then(|v| v.as_str()) {
                match method {
                    "initialize"
                    | "notifications/initialized"
                    | "notifications/cancelled"
                    | "ping" => {
                        if matches!(method, "initialize" | "ping") {
                            track_pending(&pending_for_a2b, &msg).await;
                        }
                        if write_json_line(&mut stdin, &msg).await.is_err() {
                            break;
                        }
                    }
                    "tools/list" => {
                        if let Some(id) = msg.get("id") {
                            let mut ids = list_ids_for_a2b.lock().await;
                            if ids.len() >= MAX_PENDING_LIST_IDS {
                                drop(ids);
                                if !send_err(
                                    &write_for_a2b,
                                    id,
                                    -32000,
                                    "Too many pending tools/list requests.",
                                )
                                .await
                                {
                                    break;
                                }
                                continue;
                            }
                            ids.insert(id.to_string());
                        }
                        track_pending(&pending_for_a2b, &msg).await;
                        if write_json_line(&mut stdin, &msg).await.is_err() {
                            break;
                        }
                    }
                    "tools/call" => {
                        let tool_name = msg
                            .get("params")
                            .and_then(|p| p.get("name"))
                            .and_then(|n| n.as_str());
                        if tool_name.is_some_and(|name| policy_for_a2b.allows(name)) {
                            if let Some(ref ctx) = audit_for_a2b {
                                ctx.record(tool_name, "allowed", None);
                            }
                            track_pending(&pending_for_a2b, &msg).await;
                            if write_json_line(&mut stdin, &msg).await.is_err() {
                                break;
                            }
                        } else {
                            let label = tool_name.unwrap_or("<missing>");
                            if let Some(ref ctx) = audit_for_a2b {
                                ctx.record(
                                    Some(label),
                                    "denied",
                                    Some("Action is not allowed by this share."),
                                );
                            }
                            if let Some(id) = msg.get("id") {
                                if !send_err(
                                    &write_for_a2b,
                                    id,
                                    -32001,
                                    &format!("Action \"{label}\" is not allowed by this share."),
                                )
                                .await
                                {
                                    break;
                                }
                            }
                        }
                    }
                    _ => {
                        if let Some(id) = msg.get("id") {
                            if !send_err(
                                &write_for_a2b,
                                id,
                                -32601,
                                "Method is not allowed by this share.",
                            )
                            .await
                            {
                                break;
                            }
                        }
                    }
                }
            } else if msg.get("id").is_some()
                && (msg.get("result").is_some() || msg.get("error").is_some())
                && write_json_line(&mut stdin, &msg).await.is_err()
            {
                break;
            }
        }
        let _ = stdin.shutdown().await;
    });

    let write_for_b2a = a_write_shared.clone();
    let list_ids_for_b2a = tools_list_ids.clone();
    let pending_for_b2a = pending_ids.clone();

    let b2a = tokio::spawn(async move {
        let mut child_reader = BufReader::new(stdout);
        while let Ok(Some(mut msg)) =
            read_json_line_capped::<_, serde_json::Value>(&mut child_reader, MAX_MCP_FRAME_BYTES)
                .await
        {
            if msg.get("method").is_none() {
                if let Some(id) = msg.get("id") {
                    let key = id.to_string();
                    pending_for_b2a.lock().await.remove(&key);
                    let is_tools_list = list_ids_for_b2a.lock().await.remove(&key);
                    if is_tools_list {
                        if let Some(tools) = msg
                            .get_mut("result")
                            .and_then(|r| r.get_mut("tools"))
                            .and_then(|t| t.as_array_mut())
                        {
                            tools.retain(|entry| {
                                entry
                                    .get("name")
                                    .and_then(|n| n.as_str())
                                    .is_some_and(|name| policy.allows(name))
                            });
                        }
                    }
                }
            }
            let mut w = write_for_b2a.lock().await;
            if write_json_line_capped(&mut *w, &msg, MAX_MCP_FRAME_BYTES)
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let exit = supervise_pipe_bridge(
        a2b,
        b2a,
        &mut child,
        &program,
        stderr_tail,
        stderr_task,
        &mut cancel_rx,
        &mut pg_guard,
    )
    .await;

    if exit.exited_early && !exit.cancelled {
        let remaining: Vec<serde_json::Value> =
            pending_ids.lock().await.drain().map(|(_, v)| v).collect();
        if !remaining.is_empty()
            && (exit.status.is_some_and(|s| !s.success()) || !exit.stderr_tail.is_empty())
        {
            let status_label = match exit.status {
                Some(s) => s.to_string(),
                None => "unknown status".to_string(),
            };
            let err_msg = if exit.stderr_tail.is_empty() {
                format!("MCP server exited early ({status_label}).")
            } else {
                format!(
                    "MCP server exited early ({status_label}): {}",
                    exit.stderr_tail
                )
            };
            let mut w = a_write_shared.lock().await;
            for id in remaining {
                let reply = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32000, "message": err_msg }
                });
                if tokio::time::timeout(
                    Duration::from_secs(2),
                    write_json_line(&mut *w, &reply),
                )
                .await
                .is_err()
                {
                    break;
                }
            }
            let _ = w.shutdown().await;
            return;
        }
    }
    let mut w = a_write_shared.lock().await;
    let _ = w.shutdown().await;
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use tokio::io::BufReader;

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
            instructions: String::new(),
            expires_at: None,
            ephemeral: false,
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
        run_whitelisted_cmd(&target, &[], &mut reader, writer.clone(), rx, false)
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
        run_whitelisted_cmd(&target, &[], &mut reader, writer.clone(), rx, false)
            .await
            .unwrap();
        cancel_task.await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(3));

        let out = String::from_utf8(writer.lock().await.clone()).unwrap();
        assert!(out.contains("Command cancelled"));
    }
}
