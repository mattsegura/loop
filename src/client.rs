// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Local `0600` Unix control socket client, hardened fallback socket dir, background daemon
// lifecycle helper, streaming command runner with Ctrl+C cancellation, and TCP tunnel listener.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::Mutex;

use crate::identity::sha256_hex;
use crate::protocol::{
    b64_decode, b64_encode, read_json_line, write_json_line, DaemonData, DaemonReply,
    DaemonRequest, RunClientMsg, RunServerMsg, StatusReply,
};
use crate::sys::{ensure_private_dir, open_private_append};
use crate::whitelist::validate_listen_addr;

/// Computes the control Unix socket path, falling back to an owner-verified `0700` runtime
/// directory when `data_dir` would exceed the 104-byte Unix domain socket limit on macOS/Linux.
pub fn control_socket_path(data_dir: &Path) -> Result<PathBuf> {
    let direct = data_dir.join("loop.sock");
    if direct.to_string_lossy().len() <= 92 {
        return Ok(direct);
    }
    let abs = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let hash = &sha256_hex(abs.to_string_lossy().as_bytes())[..16];
    let runtime_dir = private_socket_fallback_dir()?;
    Ok(runtime_dir.join(format!("lp-{hash}.sock")))
}

fn private_socket_fallback_dir() -> Result<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed).join("loop-pipe");
            if candidate.to_string_lossy().len() <= 68 {
                ensure_private_dir(&candidate)?;
                return Ok(candidate);
            }
        }
    }
    #[cfg(unix)]
    let dir = PathBuf::from("/tmp").join(format!("loop-pipe-{}", crate::sys::geteuid()));
    #[cfg(not(unix))]
    let dir = std::env::temp_dir().join("loop-pipe");
    ensure_private_dir(&dir)?;
    Ok(dir)
}

pub async fn connect_daemon(data_dir: &Path) -> Result<UnixStream> {
    let sock = control_socket_path(data_dir)?;
    UnixStream::connect(&sock).await.with_context(|| {
        format!(
            "Loop daemon is not running (socket {} unavailable). Start it with `loop up`.",
            sock.display()
        )
    })
}

/// Sends one typed request/reply RPC to the local daemon and unwraps `DaemonReply`.
pub async fn rpc_call(data_dir: &Path, req: &DaemonRequest) -> Result<DaemonData> {
    if matches!(req, DaemonRequest::Allow { .. }) {
        let DaemonData::Status(status) = rpc_once(data_dir, &DaemonRequest::Status).await? else {
            return Err(anyhow!("Cannot verify grant support"));
        };
        anyhow::ensure!(
            status
                .build
                .is_some_and(|build| build.supports("bounded-grants")),
            "This daemon cannot confirm grant limits. Update it before granting access."
        );
    }
    rpc_once(data_dir, req).await
}

async fn rpc_once(data_dir: &Path, req: &DaemonRequest) -> Result<DaemonData> {
    let stream = connect_daemon(data_dir).await?;
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    write_json_line(&mut w, req).await?;
    let reply: DaemonReply = if matches!(req, DaemonRequest::Map { .. }) {
        crate::protocol::read_map(&mut reader).await?
    } else {
        read_json_line(&mut reader).await?
    }
    .ok_or_else(|| anyhow!("Daemon closed connection without replying"))?;
    if !reply.ok {
        return Err(anyhow!(
            "{}",
            reply
                .error
                .unwrap_or_else(|| "Daemon request failed".into())
        ));
    }
    let data = reply
        .data
        .ok_or_else(|| anyhow!("Daemon returned empty success payload"))?;
    // Shutdown is acknowledged before QUIC has drained. Synchronize a subsequent
    // start with the daemon lock, including shutdown initiated by an MCP approval.
    if matches!(&data, DaemonData::Shutdown(_))
        || matches!(&data,DaemonData::Report{report} if report["replyType"]=="shutdown")
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while crate::sys::DaemonLock::acquire(data_dir).is_err() {
            if tokio::time::Instant::now() >= deadline {
                return Err(anyhow!(
                    "Shutdown accepted but the daemon lock is still held. Check loop status."
                ));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    Ok(data)
}

/// Spawns `loop up --foreground` as a detached background process and waits until `loop.sock` answers.
pub async fn start_daemon_background(
    data_dir: &Path,
    name: Option<&str>,
    relay_url: Option<&str>,
    no_relay: bool,
) -> Result<StatusReply> {
    // If already running, return live status immediately.
    if let Ok(DaemonData::Status(mut status)) = rpc_call(data_dir, &DaemonRequest::Status).await {
        status.already_running = true;
        return Ok(status);
    }

    ensure_private_dir(data_dir)?;
    // macOS may return a loop-ui or loop-mcp symlink. Start the daemon under the Core
    // executable's name so its "up" command is not interpreted as an adapter option.
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .context("Cannot locate current loop executable")?;
    let log_path = data_dir.join("daemon.log");
    let _ = crate::sys::rotate_private_log_if_large(&log_path, 10 * 1024 * 1024);
    let log_file = open_private_append(&log_path)?;
    let err_file = log_file.try_clone()?;

    let mut cmd = std::process::Command::new(exe);
    cmd.arg("up")
        .arg("--foreground")
        .arg("--dir")
        .arg(data_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(err_file));

    if let Some(n) = name {
        cmd.arg("--name").arg(n);
    }
    if let Some(url) = relay_url {
        cmd.arg("--relay-url").arg(url);
    }
    if no_relay {
        cmd.arg("--no-relay");
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Put the daemon in its own session so it survives terminal close cleanly.
        unsafe {
            cmd.pre_exec(|| {
                crate::sys::setsid();
                Ok(())
            });
        }
    }

    let mut child = cmd
        .spawn()
        .context("Failed to spawn background loop daemon")?;

    // Wait up to 8s for loop.sock to answer Status; clean up child on timeout.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            // Other clients can start Core concurrently. Give the lock holder
            // time to finish binding the control socket.
            for _ in 0..20 {
                if let Ok(DaemonData::Status(mut live)) =
                    rpc_call(data_dir, &DaemonRequest::Status).await
                {
                    live.already_running = true;
                    return Ok(live);
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
            return Err(anyhow!(
                "Loop daemon exited prematurely ({status}). Log ({}):\n{}",
                log_path.display(),
                tail.lines()
                    .rev()
                    .take(10)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join("\n")
            ));
        }
        if let Ok(DaemonData::Status(status)) = rpc_call(data_dir, &DaemonRequest::Status).await {
            return Ok(status);
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(anyhow!(
                "Timed out waiting for Loop daemon to start (check {})",
                log_path.display()
            ));
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

/// Runs a streaming command through the local daemon and pipes live stdin/stdout/stderr.
/// Forwards Ctrl+C as `RunClientMsg::Cancel` so remote/local process groups terminate immediately.
pub async fn run_streaming(
    data_dir: &Path,
    req: &DaemonRequest,
    pipe_stdin: bool,
    json_mode: bool,
) -> Result<(i32, Option<serde_json::Value>)> {
    let stream = connect_daemon(data_dir).await?;
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    write_json_line(&mut w, req).await?;
    // The caller retains the write half after stdin EOF. Dropping the set aborts
    // a blocked input task on every return path, including cancellation.
    let writer = Arc::new(Mutex::new(w));
    let stdin_writer = writer.clone();
    let mut input = tokio::task::JoinSet::new();
    input.spawn(async move {
        if pipe_stdin {
            let mut stdin = tokio::io::stdin();
            let mut buf = [0u8; 8192];
            loop {
                match stdin.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let msg = RunClientMsg::Stdin {
                            data: b64_encode(&buf[..n]),
                        };
                        let mut guard = stdin_writer.lock().await;
                        if write_json_line(&mut *guard, &msg).await.is_err() {
                            return;
                        }
                    }
                }
            }
        }
        let mut guard = stdin_writer.lock().await;
        let _ = write_json_line(&mut *guard, &RunClientMsg::Eof).await;
    });

    let mut stdout_buf = Vec::<u8>::new();
    let mut stderr_buf = Vec::<u8>::new();
    let mut out = tokio::io::stdout();
    let mut err = tokio::io::stderr();

    let mut final_code = 1i32;
    let mut final_timed_out = false;
    let mut final_truncated = false;
    let final_error: Option<String>;

    loop {
        tokio::select! {
            res = read_json_line::<_, RunServerMsg>(&mut reader) => {
                match res? {
                    Some(RunServerMsg::Stdout { data }) => {
                        if let Ok(bytes) = b64_decode(&data) {
                            if json_mode {
                                stdout_buf.extend_from_slice(&bytes);
                            } else {
                                let _ = out.write_all(&bytes).await;
                                let _ = out.flush().await;
                            }
                        }
                    }
                    Some(RunServerMsg::Stderr { data }) => {
                        if let Ok(bytes) = b64_decode(&data) {
                            if json_mode {
                                stderr_buf.extend_from_slice(&bytes);
                            } else {
                                let _ = err.write_all(&bytes).await;
                                let _ = err.flush().await;
                            }
                        }
                    }
                    Some(RunServerMsg::Exit {
                        code,
                        timed_out,
                        truncated,
                        error,
                        ..
                    }) => {
                        final_code = code;
                        final_timed_out = timed_out;
                        final_truncated = truncated;
                        final_error = error;
                        break;
                    }
                    None => {
                        final_error =
                            Some("Daemon closed the command stream unexpectedly.".into());
                        break;
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => {
                let mut guard = writer.lock().await;
                let _ = write_json_line(&mut *guard, &RunClientMsg::Cancel).await;
                final_code = 130;
                final_error = Some("Interrupted".into());
                break;
            }
        }
    }

    drop(input);

    if json_mode {
        let payload = serde_json::json!({
            "ok": final_code == 0 && final_error.is_none(),
            "exitCode": final_code,
            "timedOut": final_timed_out,
            "truncated": final_truncated,
            "stdout": String::from_utf8_lossy(&stdout_buf),
            "stderr": String::from_utf8_lossy(&stderr_buf),
            "error": final_error,
        });
        return Ok((final_code, Some(payload)));
    }

    if let Some(ref e) = final_error {
        let _ = err.write_all(format!("Error: {e}\n").as_bytes()).await;
    }
    Ok((final_code, None))
}

/// Validates `--listen` (loopback-only by default), preflights target route/scope, and starts
/// a local TCP listener forwarding every accepted socket through the daemon's QUIC tunnel.
pub async fn run_local_tunnel_listener(
    data_dir: &Path,
    listen_addr: &str,
    allow_non_loopback: bool,
    target: &str,
    cwd: Option<String>,
    no_scope: bool,
) -> Result<()> {
    let valid_listen = validate_listen_addr(listen_addr, allow_non_loopback)?;

    // Preflight target resolution & folder scope before binding the local port.
    let _ = rpc_call(
        data_dir,
        &DaemonRequest::CheckTunnel {
            target: target.to_string(),
            cwd: cwd.clone(),
            no_scope,
        },
    )
    .await?;

    let listener = TcpListener::bind(&valid_listen)
        .await
        .with_context(|| format!("Failed to bind local tunnel listener on {valid_listen}"))?;
    let bound = listener.local_addr()?;
    eprintln!("Tunnel listening on {bound} -> {target} (press Ctrl+C to stop)");

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (mut tcp, _) = accepted?;
                let dir = data_dir.to_path_buf();
                let tgt = target.to_string();
                let cwd_c = cwd.clone();
                tokio::spawn(async move {
                    if let Err(err) = forward_one_tunnel(&dir, &tgt, cwd_c, no_scope, &mut tcp).await {
                        eprintln!("[loop tunnel] stream error: {err:#}");
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => {
                break;
            }
        }
    }
    Ok(())
}

async fn forward_one_tunnel(
    data_dir: &Path,
    target: &str,
    cwd: Option<String>,
    no_scope: bool,
    tcp: &mut tokio::net::TcpStream,
) -> Result<()> {
    let stream = connect_daemon(data_dir).await?;
    let mut reader = BufReader::new(stream);
    let req = DaemonRequest::Tunnel {
        target: target.to_string(),
        cwd,
        no_scope,
    };
    write_json_line(reader.get_mut(), &req).await?;
    let reply: DaemonReply = read_json_line(&mut reader)
        .await?
        .ok_or_else(|| anyhow!("Daemon closed tunnel setup"))?;
    if !reply.ok {
        return Err(anyhow!(
            "{}",
            reply.error.unwrap_or_else(|| "Tunnel refused".into())
        ));
    }

    // Flush any already-buffered bytes after the JSON reply line, then copy raw bytes bidirectionally.
    let leftover = reader.buffer().to_vec();
    let mut daemon_stream = reader.into_inner();
    if !leftover.is_empty() {
        tcp.write_all(&leftover).await?;
    }
    let _ = tokio::io::copy_bidirectional(tcp, &mut daemon_stream).await;
    Ok(())
}

/// Captured result of a single `DaemonRequest::Run` invocation (reusable by thin adapters like `loop-mcp`).
#[derive(Debug, Clone)]
pub struct RunCapture {
    pub exit_code: i32,
    pub timed_out: bool,
    pub truncated: bool,
    pub pre_exec: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub error: Option<String>,
}

/// Runs a `DaemonRequest::Run` through the local daemon and captures stdout/stderr/exit status.
pub async fn run_capture(
    data_dir: &Path,
    req: &DaemonRequest,
    stdin_bytes: Option<&[u8]>,
) -> Result<RunCapture> {
    let stream = connect_daemon(data_dir).await?;
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    write_json_line(&mut w, req).await?;

    let send_input = async {
        for chunk in stdin_bytes.unwrap_or_default().chunks(8192) {
            let msg = RunClientMsg::Stdin {
                data: b64_encode(chunk),
            };
            if write_json_line(&mut w, &msg).await.is_err() {
                return;
            }
        }
        let _ = write_json_line(&mut w, &RunClientMsg::Eof).await;
    };
    // Borrow the writer until Exit, even after stdin EOF. If the command ends
    // during a blocked write, dropping this future also drops the socket.
    let response = read_run_capture(&mut reader);
    tokio::pin!(response);
    tokio::select! {
        result = &mut response => result,
        _ = send_input => response.await,
    }
}

/// No Exit frame arrived. The caller cannot infer whether execution completed.
#[derive(Debug)]
pub struct CommandStreamClosed;

impl std::fmt::Display for CommandStreamClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Command stream closed before exit. Outcome unknown. Verify before retrying.")
    }
}

impl std::error::Error for CommandStreamClosed {}

pub(crate) async fn read_run_capture(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
) -> Result<RunCapture> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    loop {
        match read_json_line::<_, RunServerMsg>(reader).await? {
            Some(RunServerMsg::Stdout { data }) => {
                if let Ok(bytes) = b64_decode(&data) {
                    stdout.extend_from_slice(&bytes);
                }
            }
            Some(RunServerMsg::Stderr { data }) => {
                if let Ok(bytes) = b64_decode(&data) {
                    stderr.extend_from_slice(&bytes);
                }
            }
            Some(RunServerMsg::Exit {
                code,
                timed_out,
                truncated,
                pre_exec,
                error,
            }) => {
                return Ok(RunCapture {
                    exit_code: code,
                    timed_out,
                    truncated,
                    pre_exec,
                    stdout,
                    stderr,
                    error,
                });
            }
            None => return Err(CommandStreamClosed.into()),
        }
    }
}

/// Live bidirectional raw tunnel stream opened through `loop.sock` (`pipe`, `tcp`, or `unix`).
pub struct RawTunnel {
    pub reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    pub writer: tokio::net::unix::OwnedWriteHalf,
}

/// Opens a raw bidirectional stream to a local or remote `pipe`, `tcp`, or `unix` target
/// through `loop.sock`, preserving any already-buffered bytes inside `RawTunnel.reader`.
pub async fn open_raw_tunnel(
    data_dir: &Path,
    target: &str,
    cwd: Option<String>,
    no_scope: bool,
) -> Result<RawTunnel> {
    let stream = connect_daemon(data_dir).await?;
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let req = DaemonRequest::Tunnel {
        target: target.to_string(),
        cwd,
        no_scope,
    };
    write_json_line(&mut w, &req).await?;
    let reply: DaemonReply = read_json_line(&mut reader)
        .await?
        .ok_or_else(|| anyhow!("Daemon closed pipe setup"))?;
    if !reply.ok {
        return Err(anyhow!(
            "{}",
            reply.error.unwrap_or_else(|| "Pipe refused".into())
        ));
    }
    Ok(RawTunnel { reader, writer: w })
}

/// Bridges local stdin/stdout directly to a remote or local `pipe`, `tcp`, or `unix` target
/// through the daemon's raw QUIC tunnel (no byte cap, no execution timeout).
pub async fn run_stdio_pipe(
    data_dir: &Path,
    target: &str,
    cwd: Option<String>,
    no_scope: bool,
) -> Result<()> {
    let RawTunnel {
        mut reader,
        mut writer,
    } = open_raw_tunnel(data_dir, target, cwd, no_scope).await?;

    let in2d = tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let _ = tokio::io::copy(&mut stdin, &mut writer).await;
        let _ = writer.shutdown().await;
    });
    let mut d2out = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        let _ = tokio::io::copy(&mut reader, &mut stdout).await;
        let _ = stdout.flush().await;
    });

    tokio::select! {
        _ = &mut d2out => {
            in2d.abort();
        }
        _ = tokio::signal::ctrl_c() => {
            in2d.abort();
            d2out.abort();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{net::UnixListener, time::timeout};

    #[tokio::test]
    async fn capture_preserves_output_and_requires_exit() {
        let mut frames = Vec::new();
        for frame in [
            RunServerMsg::Stdout {
                data: b64_encode(b"out"),
            },
            RunServerMsg::Stderr {
                data: b64_encode(b"err"),
            },
        ] {
            write_json_line(&mut frames, &frame).await.unwrap();
        }
        let error = read_run_capture(&mut frames.as_slice()).await.unwrap_err();
        assert!(error.is::<CommandStreamClosed>());
        assert!(error.to_string().contains("Outcome unknown"));
        write_json_line(
            &mut frames,
            &RunServerMsg::Exit {
                code: 124,
                timed_out: true,
                truncated: true,
                pre_exec: true,
                error: Some("timeout".into()),
            },
        )
        .await
        .unwrap();
        let result = read_run_capture(&mut frames.as_slice()).await.unwrap();
        assert_eq!(result.stdout, b"out");
        assert_eq!(result.stderr, b"err");
        assert_eq!(result.exit_code, 124);
        assert!(result.timed_out && result.truncated && result.pre_exec);
        assert_eq!(result.error.as_deref(), Some("timeout"));
    }

    async fn command_socket(
        streaming: bool,
    ) -> (BufReader<UnixStream>, tokio::task::JoinHandle<Result<()>>) {
        let dir = PathBuf::from("/tmp").join(crate::operations::new_id().unwrap());
        ensure_private_dir(&dir).unwrap();
        let path = control_socket_path(&dir).unwrap();
        let listener = UnixListener::bind(&path).unwrap();
        let client_dir = dir.clone();
        let task = tokio::spawn(async move {
            let req = DaemonRequest::Run {
                operation_id: None,
                target: "local/test".into(),
                args: vec![],
                cwd: None,
                no_scope: false,
            };
            if streaming {
                run_streaming(&client_dir, &req, false, true).await?;
            } else {
                run_capture(&client_dir, &req, None).await?;
            }
            Ok(())
        });
        let mut reader = BufReader::new(listener.accept().await.unwrap().0);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
        assert!(matches!(
            read_json_line(&mut reader).await.unwrap(),
            Some(DaemonRequest::Run { .. })
        ));
        assert!(matches!(
            read_json_line(&mut reader).await.unwrap(),
            Some(RunClientMsg::Eof)
        ));
        (reader, task)
    }

    #[tokio::test]
    async fn cancelling_capture_closes_socket_after_stdin_eof() {
        let (mut reader, task) = command_socket(false).await;
        assert!(timeout(Duration::from_millis(40), reader.read_u8())
            .await
            .is_err());
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(
            timeout(Duration::from_secs(1), reader.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn malformed_streaming_reply_closes_socket() {
        let (mut reader, task) = command_socket(true).await;
        reader.get_mut().write_all(b"invalid\n").await.unwrap();
        assert!(task.await.unwrap().is_err());
        assert_eq!(
            timeout(Duration::from_secs(1), reader.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }
}
