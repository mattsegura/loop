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
    let stream = connect_daemon(data_dir).await?;
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    write_json_line(&mut w, req).await?;
    let reply: DaemonReply = read_json_line(&mut reader)
        .await?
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
    let (r, w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let writer = Arc::new(Mutex::new(w));
    {
        let mut guard = writer.lock().await;
        write_json_line(&mut *guard, req).await?;
    }

    let stdin_writer = writer.clone();
    let stdin_task = tokio::spawn(async move {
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
        {
            let mut guard = stdin_writer.lock().await;
            let _ = write_json_line(&mut *guard, &RunClientMsg::Eof).await;
        }
        // Keep the Unix socket write half alive until Exit or Ctrl+C so early client exit
        // is distinguishable from normal stdin EOF.
        std::future::pending::<()>().await;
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

    stdin_task.abort();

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

    let stdin_owned = stdin_bytes.map(|b| b.to_vec());
    let stdin_task = tokio::spawn(async move {
        if let Some(bytes) = stdin_owned {
            for chunk in bytes.chunks(8192) {
                if write_json_line(
                    &mut w,
                    &RunClientMsg::Stdin {
                        data: b64_encode(chunk),
                    },
                )
                .await
                .is_err()
                {
                    return;
                }
            }
        }
        let _ = write_json_line(&mut w, &RunClientMsg::Eof).await;
        // Keep the Unix socket write half alive until Exit so early client exit
        // is distinguishable from normal stdin EOF.
        std::future::pending::<()>().await;
    });

    let mut out = RunCapture {
        exit_code: 1,
        timed_out: false,
        truncated: false,
        pre_exec: false,
        stdout: Vec::new(),
        stderr: Vec::new(),
        error: None,
    };

    let res = loop {
        match read_json_line::<_, RunServerMsg>(&mut reader).await {
            Ok(Some(RunServerMsg::Stdout { data })) => {
                if let Ok(bytes) = b64_decode(&data) {
                    out.stdout.extend_from_slice(&bytes);
                }
            }
            Ok(Some(RunServerMsg::Stderr { data })) => {
                if let Ok(bytes) = b64_decode(&data) {
                    out.stderr.extend_from_slice(&bytes);
                }
            }
            Ok(Some(RunServerMsg::Exit {
                code,
                timed_out,
                truncated,
                pre_exec,
                error,
            })) => {
                out.exit_code = code;
                out.timed_out = timed_out;
                out.truncated = truncated;
                out.pre_exec = pre_exec;
                out.error = error;
                break Ok(out);
            }
            Ok(None) => {
                break Err(anyhow!(
                    "Command stream closed before exit. Outcome unknown. Verify before retrying."
                ));
            }
            Err(err) => break Err(err),
        }
    };

    stdin_task.abort();
    res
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
