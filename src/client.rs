// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Local `0600` Unix control socket client and background daemon lifecycle helper.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixStream};

use crate::identity::{set_private_dir_mode, sha256_hex};
use crate::protocol::{
    b64_decode, b64_encode, read_json_line, write_json_line, DaemonReply, DaemonRequest,
    RunClientMsg, RunServerMsg,
};

/// Computes the control Unix socket path, falling back to a private per-user runtime directory
/// when `data_dir` would exceed the 104-byte Unix domain socket path limit on macOS/Linux.
pub fn control_socket_path(data_dir: &Path) -> PathBuf {
    let direct = data_dir.join("loop.sock");
    if direct.to_string_lossy().len() <= 92 {
        return direct;
    }
    let abs = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let hash = &sha256_hex(abs.to_string_lossy().as_bytes())[..16];
    let runtime_dir = private_socket_fallback_dir();
    runtime_dir.join(format!("lp-{hash}.sock"))
}

fn private_socket_fallback_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed).join("loop-pipe");
            if candidate.to_string_lossy().len() <= 68 {
                let _ = std::fs::create_dir_all(&candidate);
                set_private_dir_mode(&candidate);
                return candidate;
            }
        }
    }
    #[cfg(unix)]
    let dir = PathBuf::from("/tmp").join(format!("loop-pipe-{}", libc_geteuid()));
    #[cfg(not(unix))]
    let dir = std::env::temp_dir().join("loop-pipe");
    let _ = std::fs::create_dir_all(&dir);
    set_private_dir_mode(&dir);
    dir
}

pub async fn connect_daemon(data_dir: &Path) -> Result<UnixStream> {
    let sock = control_socket_path(data_dir);
    UnixStream::connect(&sock).await.with_context(|| {
        format!(
            "Loop daemon is not running (socket {} unavailable). Start it with `loop up`.",
            sock.display()
        )
    })
}

/// Sends one request/reply RPC to the local daemon.
pub async fn rpc_call(data_dir: &Path, req: &DaemonRequest) -> Result<DaemonReply> {
    let stream = connect_daemon(data_dir).await?;
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    write_json_line(&mut w, req).await?;
    let reply: DaemonReply = read_json_line(&mut reader)
        .await?
        .ok_or_else(|| anyhow!("Daemon closed connection without replying"))?;
    Ok(reply)
}

/// Spawns `loop up --foreground` as a detached background process and waits until `loop.sock` answers.
pub async fn start_daemon_background(
    data_dir: &Path,
    name: Option<&str>,
    relay_url: Option<&str>,
    no_relay: bool,
) -> Result<serde_json::Value> {
    // If already running, return live status immediately.
    if let Ok(reply) = rpc_call(data_dir, &DaemonRequest::Status).await {
        if reply.ok {
            if let Some(mut data) = reply.data {
                if let Some(obj) = data.as_object_mut() {
                    obj.insert("alreadyRunning".into(), serde_json::Value::Bool(true));
                }
                return Ok(data);
            }
        }
    }

    std::fs::create_dir_all(data_dir)?;
    let exe = std::env::current_exe().context("Cannot locate current loop executable")?;
    let log_path = data_dir.join("daemon.log");
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("Failed to open {}", log_path.display()))?;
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
                libc_setsid();
                Ok(())
            });
        }
    }

    let mut child = cmd.spawn().context("Failed to spawn background loop daemon")?;

    // Wait up to 8s for loop.sock to answer Status.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            let tail = std::fs::read_to_string(&log_path).unwrap_or_default();
            return Err(anyhow!(
                "Loop daemon exited prematurely ({status}). Log ({}):\n{}",
                log_path.display(),
                tail.lines().rev().take(10).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n")
            ));
        }
        if let Ok(reply) = rpc_call(data_dir, &DaemonRequest::Status).await {
            if reply.ok {
                return Ok(reply.data.unwrap_or_else(|| serde_json::json!({ "ok": true })));
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(anyhow!(
                "Timed out waiting for Loop daemon to start (check {})",
                log_path.display()
            ));
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

#[cfg(unix)]
fn libc_setsid() {
    extern "C" {
        fn setsid() -> i32;
    }
    unsafe {
        let _ = setsid();
    }
}

#[cfg(unix)]
fn libc_geteuid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

/// Runs a streaming command through the local daemon and pipes live stdin/stdout/stderr.
/// Returns the remote process exit code and optional JSON summary when `json_mode` is true.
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
                        if write_json_line(&mut w, &msg).await.is_err() {
                            return;
                        }
                    }
                }
            }
        }
        let _ = write_json_line(&mut w, &RunClientMsg::Eof).await;
    });

    let mut stdout_buf = Vec::<u8>::new();
    let mut stderr_buf = Vec::<u8>::new();
    let mut out = tokio::io::stdout();
    let mut err = tokio::io::stderr();

    let mut final_code = 1i32;
    let mut final_timed_out = false;
    let mut final_truncated = false;
    let mut final_error: Option<String> = None;

    while let Some(msg) = read_json_line::<_, RunServerMsg>(&mut reader).await? {
        match msg {
            RunServerMsg::Stdout { data } => {
                if let Ok(bytes) = b64_decode(&data) {
                    if json_mode {
                        stdout_buf.extend_from_slice(&bytes);
                    } else {
                        let _ = out.write_all(&bytes).await;
                        let _ = out.flush().await;
                    }
                }
            }
            RunServerMsg::Stderr { data } => {
                if let Ok(bytes) = b64_decode(&data) {
                    if json_mode {
                        stderr_buf.extend_from_slice(&bytes);
                    } else {
                        let _ = err.write_all(&bytes).await;
                        let _ = err.flush().await;
                    }
                }
            }
            RunServerMsg::Exit {
                code,
                timed_out,
                truncated,
                error,
            } => {
                final_code = code;
                final_timed_out = timed_out;
                final_truncated = truncated;
                final_error = error;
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

/// Starts a local TCP listener that forwards every accepted socket through the daemon's QUIC tunnel.
pub async fn run_local_tunnel_listener(
    data_dir: &Path,
    listen_addr: &str,
    target: &str,
    cwd: Option<String>,
    no_scope: bool,
) -> Result<()> {
    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("Failed to bind local tunnel listener on {listen_addr}"))?;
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
