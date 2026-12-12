// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Fail-closed command execution (no implicit shell, minimal env allowlist, process-group
// isolation, timeout, peer-revocation/cancellation propagation, output cap, streaming fast-path,
// and non-bypassable before_call / after_call process hooks).

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{watch, Mutex};

use crate::hooks::{run_after_call_hooks, run_before_call_hooks, AfterCallResult, HookContext};
use crate::protocol::{
    b64_decode, b64_encode, read_json_line, write_json_line, RunClientMsg, RunServerMsg,
};
use crate::state::{Execution, HookRecord, MAX_CMD_TIMEOUT_SECS};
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

async fn read_structured_stdin<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    cancel_rx: &mut watch::Receiver<bool>,
) -> std::result::Result<Vec<u8>, (i32, &'static str)> {
    let mut buf = Vec::new();
    let mut remaining = crate::contract::MAX_INPUT;
    let timeout = tokio::time::sleep(crate::transport::HEADER_READ_TIMEOUT);
    tokio::pin!(timeout);
    loop {
        let msg = tokio::select! {
            biased;
            _ = wait_cancelled(cancel_rx) => return Err((130, "Command cancelled")),
            _ = &mut timeout => return Err((124, "Timed out reading versioned input")),
            res = read_json_line::<_, RunClientMsg>(reader) => res,
        };
        match msg {
            Ok(Some(RunClientMsg::Stdin { data })) => {
                let Ok(raw) = b64_decode(&data) else {
                    return Err((126, "Invalid stdin encoding"));
                };
                let Some(left) = remaining.checked_sub(raw.len()) else {
                    return Err((126, "Versioned input exceeds the envelope limit"));
                };
                remaining = left;
                buf.extend_from_slice(&raw);
            }
            Ok(Some(RunClientMsg::Eof)) => return Ok(buf),
            Ok(Some(RunClientMsg::Cancel)) => return Err((130, "Command cancelled by caller")),
            Ok(None) => return Err((126, "Incomplete versioned input")),
            Err(_) => return Err((126, "Client stream reset")),
        }
    }
}

// Only an explicit cancellation, reset, or disallowed disconnect stops the child.
// Keep reading after a stdin EOF so the caller can still cancel a long-running job.
async fn forward_stdin<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    mut stdin: Option<ChildStdin>,
    cancel_on_eof: bool,
    structured: bool,
    prebuffered: Option<Vec<u8>>,
) -> &'static str {
    if let Some(bytes) = prebuffered {
        if let Some(mut sin) = stdin.take() {
            let _ = sin.write_all(&bytes).await;
            drop(sin);
        }
    }
    let mut remaining = crate::contract::MAX_INPUT;
    loop {
        match read_json_line::<_, RunClientMsg>(reader).await {
            Ok(Some(RunClientMsg::Stdin { data })) => {
                let Ok(raw) = b64_decode(&data) else {
                    if structured {
                        return "Invalid stdin encoding";
                    }
                    continue;
                };
                if structured {
                    let Some(left) = remaining.checked_sub(raw.len()) else {
                        return "Versioned input exceeds the envelope limit";
                    };
                    remaining = left;
                }
                if let Some(sin) = &mut stdin {
                    if sin.write_all(&raw).await.is_err() {
                        stdin = None;
                    }
                }
            }
            Ok(Some(RunClientMsg::Eof)) => stdin = None,
            Ok(Some(RunClientMsg::Cancel)) => return "Command cancelled by caller",
            Ok(None) if cancel_on_eof => return "Client disconnected",
            Ok(None) => {
                drop(stdin);
                return std::future::pending().await;
            }
            Err(_) => return "Client stream reset",
        }
    }
}

async fn forward_output<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut reader: R,
    writer: &Mutex<W>,
    total: &AtomicUsize,
    output_limit: usize,
    mut capture: Option<&mut Vec<u8>>,
    is_stderr: bool,
) {
    let mut buf = vec![0u8; 8192];
    while let Ok(n) = reader.read(&mut buf).await {
        if n == 0 {
            break;
        }
        // Keep draining both pipes after the first overrun, without growing the counter.
        if total.load(Ordering::Relaxed) > output_limit {
            continue;
        }
        let prev = total.fetch_add(n, Ordering::Relaxed);
        let take = n.min(output_limit.saturating_sub(prev));
        if take == 0 {
            continue;
        }
        if let Some(bytes) = &mut capture {
            bytes.extend_from_slice(&buf[..take]);
        } else if write_chunked_output(&mut *writer.lock().await, &buf[..take], is_stderr)
            .await
            .is_err()
        {
            break;
        }
    }
}

/// Executes a whitelisted `Cmd` or trusted `Shell` target with optional `before_call`/`after_call`
/// hooks, process-group cleanup, and immediate cancellation on peer revocation or disconnect.
#[allow(clippy::too_many_arguments)]
pub async fn run_whitelisted_cmd<R, W>(
    target: &Execution,
    caller_args: &[String],
    hook_ctx: &HookContext,
    before_hooks: &[HookRecord],
    after_hooks: &[HookRecord],
    client_reader: &mut R,
    client_writer: Arc<Mutex<W>>,
    cancel_rx: watch::Receiver<bool>,
    cancel_on_eof: bool,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    run_recorded_cmd(
        target,
        caller_args,
        hook_ctx,
        before_hooks,
        after_hooks,
        client_reader,
        client_writer,
        cancel_rx,
        cancel_on_eof,
        None,
        false,
        None,
        None,
    )
    .await
    .map(|_| ())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_recorded_cmd<R, W>(
    target: &Execution,
    caller_args: &[String],
    hook_ctx: &HookContext,
    before_hooks: &[HookRecord],
    after_hooks: &[HookRecord],
    client_reader: &mut R,
    client_writer: Arc<Mutex<W>>,
    mut cancel_rx: watch::Receiver<bool>,
    cancel_on_eof: bool,
    receipt: Option<&crate::provider::Commit>,
    structured: bool,
    expected_input_commitment: Option<(&str, &str)>,
    extension_sandbox: Option<(&Path, &Path, &str)>,
) -> Result<crate::operations::Outcome>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    if *cancel_rx.borrow() {
        return send_exit_error(
            receipt,
            &client_writer,
            130,
            "Command cancelled".into(),
            true,
        )
        .await;
    }

    // 1. Validate raw caller arguments first (fail-closed before invoking hooks).
    if let Err(err) = validate_cmd_invocation(target, caller_args) {
        return send_exit_error(receipt, &client_writer, 126, err.to_string(), true).await;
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
                return send_exit_error(receipt, &client_writer, 126, format!("{err:#}"), true)
                    .await;
            }
            None => {
                return send_exit_error(
                    receipt,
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
        return send_exit_error(
            receipt,
            &client_writer,
            130,
            "Command cancelled".into(),
            true,
        )
        .await;
    }

    // Re-validate args after before_call rewrites so a hook cannot bypass bounds or subcommand rules.
    if !before_hooks.is_empty() {
        if let Err(err) = validate_cmd_invocation(target, &effective_args) {
            return send_exit_error(receipt, &client_writer, 126, err.to_string(), true).await;
        }
    }

    // 3. Build OS Command directly (zero implicit shell, isolated process group on Unix).
    let (program, fixed_args, run_args, cwd, env_allow, timeout_secs) = match target {
        Execution::Cmd {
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
        Execution::Shell {
            cwd, timeout_secs, ..
        } => {
            let Some((prog, rest)) = effective_args.split_first() else {
                return send_exit_error(
                    receipt,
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

    let _worker_lock;
    let mut isolated = false;
    let mut output_limit = MAX_OUTPUT_BYTES;
    let mut cmd = if let Some((data_dir, snapshot_dir, digest)) = extension_sandbox {
        let (spec, rewritten_fixed) = match crate::task_runner::build_extension_sandbox(
            data_dir,
            snapshot_dir,
            digest,
            program,
            fixed_args,
        ) {
            Ok(v) => v,
            Err(err) => {
                return send_exit_error(
                    receipt,
                    &client_writer,
                    126,
                    format!("Extension sandbox rejected target: {err:#}"),
                    true,
                )
                .await;
            }
        };
        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(err) => {
                return send_exit_error(
                    receipt,
                    &client_writer,
                    126,
                    format!("Failed to locate sandbox launcher: {err}"),
                    true,
                )
                .await;
            }
        };
        isolated = spec.strict;
        output_limit = spec.max_output_bytes();
        _worker_lock = match spec.reserve_worker(target.name()) {
            Ok(lock) => lock,
            Err(e) => {
                return send_exit_error(receipt, &client_writer, 126, e.to_string(), true).await
            }
        };
        let spec_json = serde_json::to_string(&spec)?;
        let mut c = Command::new(exe);
        c.arg("__sandbox_exec").arg(spec_json).arg(program);
        if let Some(rewritten) = rewritten_fixed {
            c.args(rewritten);
        } else {
            c.args(fixed_args);
        }
        c.args(run_args);
        c
    } else {
        let mut c = Command::new(program);
        c.args(fixed_args).args(run_args);
        c
    };
    crate::sys::seal_descriptors(&mut cmd)?;
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear();

    #[cfg(unix)]
    cmd.process_group(0);

    if structured || isolated {
        // Structured and isolated adapters receive only their declared executable, fixed
        // arguments and stdin. Never inherit HOME, PATH or hook credentials.
        cmd.current_dir("/");
    } else {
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
    }
    if let Some(dir) = cwd.filter(|_| !structured && !isolated) {
        let p = Path::new(dir);
        if !p.is_dir() {
            return send_exit_error(
                receipt,
                &client_writer,
                126,
                format!("Configured directory does not exist: {dir}"),
                true,
            )
            .await;
        }
        cmd.current_dir(p);
    }

    // For Loop/1 structured calls, buffer and verify the <= 32 KiB stdin envelope
    // (including any signed task input commitment) before spawning the adapter.
    let prebuffered_stdin = if structured {
        match read_structured_stdin(client_reader, &mut cancel_rx).await {
            Ok(bytes) => {
                if let Some((tok, expected)) = expected_input_commitment {
                    let actual = crate::task::input_commitment(tok, &bytes).unwrap_or_default();
                    if actual != expected {
                        return send_exit_error(
                            receipt,
                            &client_writer,
                            126,
                            "Task input does not match signed lease".into(),
                            true,
                        )
                        .await;
                    }
                }
                Some(bytes)
            }
            Err((code, msg)) => {
                return send_exit_error(receipt, &client_writer, code, msg.into(), true).await;
            }
        }
    } else {
        None
    };

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return send_exit_error(
                receipt,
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

    let child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take().context("Missing child stdout")?;
    let child_stderr = child.stderr.take().context("Missing child stderr")?;
    let total_bytes = AtomicUsize::new(0);
    let buffer_for_after = !after_hooks.is_empty();
    let mut captured_stdout = Vec::new();
    let mut captured_stderr = Vec::new();
    let timeout = Duration::from_secs(timeout_secs.clamp(1, MAX_CMD_TIMEOUT_SECS));
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);

    enum Stop {
        Timeout,
        Cancelled(&'static str),
    }
    const CANCELLED: &str = "Command cancelled. Check the provider before retrying.";
    let outcome = {
        // Scoped futures keep all I/O tied to this invocation, including blocked writes.
        let drain = async {
            tokio::join!(
                forward_output(
                    child_stdout,
                    &client_writer,
                    &total_bytes,
                    output_limit,
                    buffer_for_after.then_some(&mut captured_stdout),
                    false
                ),
                forward_output(
                    child_stderr,
                    &client_writer,
                    &total_bytes,
                    output_limit,
                    buffer_for_after.then_some(&mut captured_stderr),
                    true
                ),
            );
        };
        tokio::pin!(drain);
        let mut drained = false;
        let status = {
            let input = forward_stdin(
                client_reader,
                child_stdin,
                cancel_on_eof,
                structured,
                prebuffered_stdin,
            );
            tokio::pin!(input);
            loop {
                tokio::select! {
                    status = child.wait() => break Ok(status),
                    reason = &mut input => break Err(Stop::Cancelled(reason)),
                    _ = &mut deadline => break Err(Stop::Timeout),
                    _ = wait_cancelled(&mut cancel_rx) => break Err(Stop::Cancelled(CANCELLED)),
                    _ = &mut drain, if !drained => drained = true,
                }
            }
        };
        match status {
            Err(stop) => {
                kill_process_group(child_pid);
                let _ = child.kill().await;
                let _ = child.wait().await;
                if !drained {
                    let _ = tokio::time::timeout(Duration::from_millis(200), drain).await;
                }
                Err(stop)
            }
            Ok(status) if drained => Ok(status),
            Ok(status) => {
                // A grandchild may still hold the pipes. Keep the original deadline.
                let result = tokio::select! {
                    _ = &mut drain => Ok(status),
                    _ = &mut deadline => Err(Stop::Timeout),
                    _ = wait_cancelled(&mut cancel_rx) => Err(Stop::Cancelled(CANCELLED)),
                };
                if result.is_err() {
                    kill_process_group(child_pid);
                }
                result
            }
        }
    };
    pg_guard.disarm();
    let truncated = total_bytes.into_inner() > output_limit;
    let (exit_code, timed_out, run_error) = match outcome {
        Ok(Ok(status)) => (status.code().unwrap_or(1), false, None),
        Ok(Err(e)) => (1, false, Some(format!("Process wait error: {e}"))),
        Err(Stop::Timeout) => (
            124,
            true,
            Some(format!("Command timed out after {}s", timeout.as_secs())),
        ),
        Err(Stop::Cancelled(reason)) => {
            let _ = send_exit_error(receipt, &client_writer, 130, reason.into(), false).await;
            return Ok(crate::operations::Outcome::Unknown);
        }
    };

    // 4. If after_call hooks exist, pass captured stdout/stderr through them (cancel-safe, fail-closed).
    if buffer_for_after {
        let initial = AfterCallResult {
            stdout: captured_stdout,
            stderr: captured_stderr,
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
                    truncated,
                    pre_exec: false,
                    error: run_error,
                };
                let exit_outcome = exit_msg_outcome(&exit_msg);
                if let Some(record) = receipt {
                    record.finish(&exit_msg).await?;
                }
                let write_fut = async {
                    let mut w = client_writer.lock().await;
                    write_chunked_output(&mut *w, &processed.stdout, false).await?;
                    write_chunked_output(&mut *w, &processed.stderr, true).await?;
                    write_server_msg(&mut *w, &exit_msg).await
                };
                tokio::select! {
                    res = write_fut => res?,
                    _ = wait_cancelled(&mut cancel_rx) => return Ok(crate::operations::Outcome::Unknown),
                }
                return Ok(exit_outcome);
            }
            Some(Err(err)) => {
                // Fail closed: never emit unredacted output if an after_call hook failed.
                return send_exit_error(receipt, &client_writer, 126, format!("{err:#}"), false)
                    .await;
            }
            None => {
                return send_exit_error(
                    receipt,
                    &client_writer,
                    130,
                    "Command cancelled during after_call hook".into(),
                    false,
                )
                .await;
            }
        }
    }

    let exit_msg = RunServerMsg::Exit {
        code: exit_code,
        timed_out,
        truncated,
        pre_exec: false,
        error: run_error,
    };
    let exit_outcome = exit_msg_outcome(&exit_msg);
    if let Some(record) = receipt {
        record.finish(&exit_msg).await?;
    }
    let write_fut = async {
        let mut w = client_writer.lock().await;
        write_server_msg(&mut *w, &exit_msg).await
    };
    tokio::select! {
        res = write_fut => res?,
        _ = wait_cancelled(&mut cancel_rx) => return Ok(crate::operations::Outcome::Unknown),
    }
    Ok(exit_outcome)
}

fn exit_msg_outcome(msg: &RunServerMsg) -> crate::operations::Outcome {
    match msg {
        RunServerMsg::Exit { pre_exec: true, .. } => crate::operations::Outcome::Failed,
        RunServerMsg::Exit {
            timed_out, error, ..
        } if *timed_out || error.is_some() => crate::operations::Outcome::Unknown,
        RunServerMsg::Exit { code: 0, .. } => crate::operations::Outcome::Succeeded,
        _ => crate::operations::Outcome::Failed,
    }
}

async fn write_server_msg<W: AsyncWrite + Unpin>(writer: &mut W, msg: &RunServerMsg) -> Result<()> {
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
    receipt: Option<&crate::provider::Commit>,
    writer: &Arc<Mutex<W>>,
    code: i32,
    error: String,
    pre_exec: bool,
) -> Result<crate::operations::Outcome> {
    let exit = RunServerMsg::Exit {
        code,
        timed_out: false,
        truncated: false,
        pre_exec,
        error: Some(error),
    };
    let outcome = exit_msg_outcome(&exit);
    if let Some(record) = receipt {
        record.finish(&exit).await?;
    }
    let mut w = tokio::time::timeout(STREAM_WRITE_TIMEOUT, writer.lock())
        .await
        .map_err(|_| anyhow!("Timed out acquiring stream writer"))?;
    write_server_msg(&mut *w, &exit).await?;
    Ok(outcome)
}

/// Live child process spawned for an `Execution::Pipe` stream.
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
    extension_sandbox: Option<(&Path, &Path, &str)>,
) -> Result<SpawnedPipe> {
    let mut isolated = false;
    let mut cmd = if let Some((data_dir, snapshot_dir, digest)) = extension_sandbox {
        let (spec, rewritten_fixed) = crate::task_runner::build_extension_sandbox(
            data_dir,
            snapshot_dir,
            digest,
            program,
            fixed_args,
        )?;
        isolated = spec.strict;
        anyhow::ensure!(
            !spec.requires_reservation(),
            "Metered workers require fixed commands"
        );
        let exe = std::env::current_exe().context("Failed to locate sandbox launcher")?;
        let spec_json = serde_json::to_string(&spec)?;
        let mut c = Command::new(exe);
        c.arg("__sandbox_exec").arg(spec_json).arg(program);
        if let Some(rewritten) = rewritten_fixed {
            c.args(rewritten);
        } else {
            c.args(fixed_args);
        }
        c
    } else {
        let mut c = Command::new(program);
        c.args(fixed_args);
        c
    };
    crate::sys::seal_descriptors(&mut cmd)?;
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .env_clear();

    #[cfg(unix)]
    cmd.process_group(0);

    if isolated {
        cmd.current_dir("/");
    } else {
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
    }
    if let Some(dir) = cwd.filter(|_| !isolated) {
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

    fn sh_target(script: &str, timeout_secs: u64) -> Execution {
        Execution::Cmd {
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
    async fn stdin_eof_keeps_listening_for_cancellation() {
        let mut input = Vec::new();
        write_json_line(&mut input, &RunClientMsg::Eof)
            .await
            .unwrap();
        assert_eq!(
            forward_stdin(&mut &input[..], None, true, false, None).await,
            "Client disconnected"
        );
        write_json_line(&mut input, &RunClientMsg::Cancel)
            .await
            .unwrap();
        for cancel_on_eof in [false, true] {
            assert_eq!(
                forward_stdin(&mut &input[..], None, cancel_on_eof, false, None).await,
                "Command cancelled by caller"
            );
        }
    }

    #[tokio::test]
    async fn blocked_stdin_does_not_delay_timeout_or_revocation() {
        // The child never reads stdin. One frame is larger than the OS pipe.
        let mut input = Vec::new();
        write_json_line(
            &mut input,
            &RunClientMsg::Stdin {
                data: b64_encode(&vec![b'x'; 512 * 1024]),
            },
        )
        .await
        .unwrap();
        for revoke in [false, true] {
            let target = sh_target("sleep 30", if revoke { 30 } else { 1 });
            let mut reader = &input[..];
            let writer = Arc::new(Mutex::new(Vec::new()));
            let (tx, rx) = watch::channel(false);
            let ctx = test_ctx();
            let run = run_whitelisted_cmd(
                &target,
                &[],
                &ctx,
                &[],
                &[],
                &mut reader,
                writer.clone(),
                rx,
                false,
            );
            let cancel = async {
                if revoke {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    tx.send(true).unwrap();
                }
            };
            let (result, ()) =
                tokio::join!(tokio::time::timeout(Duration::from_secs(4), run), cancel);
            result.unwrap().unwrap();
            assert!(reader.is_empty());
            let bytes = writer.lock().await;
            let frame = read_json_line::<_, RunServerMsg>(&mut &bytes[..])
                .await
                .unwrap();
            assert!(
                matches!(frame, Some(RunServerMsg::Exit { code, timed_out, pre_exec: false, .. })
                if (code, timed_out) == if revoke { (130, false) } else { (124, true) })
            );
        }
    }

    #[tokio::test]
    async fn both_output_streams_share_one_limit() {
        let target = sh_target(
            "head -c 3000000 /dev/zero; head -c 3000000 /dev/zero >&2",
            15,
        );
        let writer = Arc::new(Mutex::new(Vec::new()));
        let (_tx, rx) = watch::channel(false);
        run_whitelisted_cmd(
            &target,
            &[],
            &test_ctx(),
            &[],
            &[],
            &mut tokio::io::empty(),
            writer.clone(),
            rx,
            false,
        )
        .await
        .unwrap();
        let bytes = writer.lock().await;
        let mut reader = &bytes[..];
        let (mut out, mut err) = (0, 0);
        loop {
            match read_json_line::<_, RunServerMsg>(&mut reader)
                .await
                .unwrap()
                .unwrap()
            {
                RunServerMsg::Stdout { data } => out += b64_decode(&data).unwrap().len(),
                RunServerMsg::Stderr { data } => err += b64_decode(&data).unwrap().len(),
                RunServerMsg::Exit {
                    code, truncated, ..
                } => {
                    assert_eq!(code, 0);
                    assert!(truncated);
                    break;
                }
            }
        }
        assert!(out > 0 && err > 0);
        assert_eq!(out + err, MAX_OUTPUT_BYTES);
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
