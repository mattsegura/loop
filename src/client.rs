// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Local `0600` Unix control socket client, hardened fallback socket dir, background daemon
// lifecycle helper, streaming command runner with Ctrl+C cancellation, and TCP tunnel listener.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::{mpsc, Mutex};

use crate::identity::sha256_hex;
use crate::protocol::{
    b64_decode, b64_encode, read_json_line, write_json_line, DaemonData, DaemonReply,
    DaemonRequest, EffectiveAccessReply, McpCallReply, RunClientMsg, RunServerMsg, StatusReply,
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
            "Loop is not running (control file {} not found). Start it with `loop up`.",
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
        .ok_or_else(|| anyhow!("Loop closed the connection without an answer"))?;
    if !reply.ok {
        return Err(anyhow!(
            "{}",
            reply
                .error
                .unwrap_or_else(|| "Loop could not do that".into())
        ));
    }
    let data = reply
        .data
        .ok_or_else(|| anyhow!("Loop did not send back what was expected"))?;
    // Shutdown is acknowledged before QUIC has drained. Synchronize a subsequent
    // start with the daemon lock.
    if matches!(&data, DaemonData::Shutdown(_)) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while crate::sys::DaemonLock::acquire(data_dir).is_err() {
            if tokio::time::Instant::now() >= deadline {
                return Err(anyhow!(
                    "Loop is stopping but has not finished yet. Check `loop status`."
                ));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
    Ok(data)
}

/// Evaluates effective access for a local agent profile across reachable local and peer targets.
pub async fn effective_access(
    data_dir: &Path,
    agent: Option<&str>,
) -> Result<EffectiveAccessReply> {
    let DaemonData::EffectiveAccess(reply) = rpc_call(
        data_dir,
        &DaemonRequest::EffectiveAccess {
            agent: agent.map(str::to_owned),
        },
    )
    .await?
    else {
        return Err(anyhow!(
            "Loop gave an unexpected answer (effective_access)"
        ));
    };
    Ok(reply)
}

/// Dispatches a canonical or legacy Loop MCP tool call directly over `loop.sock` without spawning a subprocess.
pub async fn mcp_call(
    data_dir: &Path,
    agent: Option<&str>,
    tool: &str,
    arguments: serde_json::Value,
    operation_id: Option<&str>,
) -> Result<McpCallReply> {
    let DaemonData::McpCall(reply) = rpc_call(
        data_dir,
        &DaemonRequest::McpCall {
            agent: agent.map(str::to_owned),
            tool: tool.to_owned(),
            arguments,
            operation_id: operation_id.map(str::to_owned),
            peer: None,
            cwd: None,
            capability_token: None,
        },
    )
    .await?
    else {
        return Err(anyhow!("Loop gave an unexpected answer (mcp_call)"));
    };
    // A rejected call is an error for the typed client. A tool that ran and
    // failed still returns its structured result, including any output.
    if !reply.ok
        && matches!(
            reply.result["code"].as_str(),
            Some("AGENT_ACCESS_DENIED" | "OPERATION_ALREADY_USED")
        )
    {
        return Err(anyhow!(
            "{}",
            reply.result["error"].as_str().unwrap_or("Loop rejected the call.")
        ));
    }
    Ok(reply)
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
        .context("Could not start Loop in the background")?;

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
                "Loop stopped right after it started ({status}). Log ({}):\n{}",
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
                "Loop did not start in time (see the log at {})",
                log_path.display()
            ));
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

/// Cancellable stdin reader that never strands a blocking `tokio::io::stdin()` thread
/// across Tokio runtime shutdown (preventing `loop use --pty`, `loop use`, and stdio pipes
/// from hanging after the remote side exits while local stdin is still open).
#[cfg(unix)]
struct StdinReaderHandle {
    wake_write: Option<std::os::unix::io::OwnedFd>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl StdinReaderHandle {
    fn spawn() -> Result<(Self, mpsc::Receiver<Vec<u8>>)> {
        use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

        let mut fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(anyhow!(
                "Failed to create stdin wakeup pipe: {}",
                std::io::Error::last_os_error()
            ));
        }
        let wake_read = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let wake_write = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        for fd in [wake_read.as_raw_fd(), wake_write.as_raw_fd()] {
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                }
            }
        }

        let (tx, rx) = mpsc::channel::<Vec<u8>>(16);
        let thread = std::thread::Builder::new()
            .name("loop-stdin".into())
            .spawn(move || {
                let wake_fd = wake_read.as_raw_fd();
                let mut buf = [0u8; 8192];
                loop {
                    let mut pfds = [
                        libc::pollfd {
                            fd: libc::STDIN_FILENO,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: wake_fd,
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    let prc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
                    if prc < 0 {
                        if std::io::Error::last_os_error().kind()
                            == std::io::ErrorKind::Interrupted
                        {
                            continue;
                        }
                        break;
                    }
                    if (pfds[1].revents
                        & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL))
                        != 0
                    {
                        break;
                    }
                    if (pfds[0].revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
                        let n = unsafe {
                            libc::read(
                                libc::STDIN_FILENO,
                                buf.as_mut_ptr() as *mut libc::c_void,
                                buf.len(),
                            )
                        };
                        if n > 0 {
                            if tx.blocking_send(buf[..n as usize].to_vec()).is_err() {
                                break;
                            }
                        } else if n == 0 {
                            break;
                        } else if std::io::Error::last_os_error().kind()
                            == std::io::ErrorKind::Interrupted
                        {
                            continue;
                        } else {
                            break;
                        }
                    } else if (pfds[0].revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                        break;
                    }
                }
            })
            .context("Failed to spawn stdin reader thread")?;

        Ok((
            Self {
                wake_write: Some(wake_write),
                thread: Some(thread),
            },
            rx,
        ))
    }

    fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        use std::os::unix::io::AsRawFd;
        if let Some(fd) = self.wake_write.take() {
            let b = [1u8];
            unsafe {
                let _ = libc::write(fd.as_raw_fd(), b.as_ptr() as *const libc::c_void, 1);
            }
            drop(fd);
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(unix)]
impl Drop for StdinReaderHandle {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

#[cfg(not(unix))]
struct StdinReaderHandle;

#[cfg(not(unix))]
impl StdinReaderHandle {
    fn spawn() -> Result<(Self, mpsc::Receiver<Vec<u8>>)> {
        use std::io::Read;
        let (tx, rx) = mpsc::channel::<Vec<u8>>(16);
        std::thread::spawn(move || {
            let mut stdin = std::io::stdin();
            let mut buf = [0u8; 8192];
            while let Ok(n) = stdin.read(&mut buf) {
                if n == 0 || tx.blocking_send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        Ok((Self, rx))
    }

    fn stop(self) {}
}

/// Runs a streaming command through the local daemon and pipes live stdin/stdout/stderr.
/// Forwards Ctrl+C as `RunClientMsg::Cancel` in non-PTY mode, or enters raw terminal mode and
/// forwards `SIGWINCH` resizes when `DaemonRequest::Run { pty: Some(_), .. }` is used.
pub async fn run_streaming(
    data_dir: &Path,
    req: &DaemonRequest,
    pipe_stdin: bool,
    json_mode: bool,
    timeout_secs: Option<u32>,
) -> Result<(i32, Option<serde_json::Value>)> {
    let pty_mode = matches!(req, DaemonRequest::Run { pty: Some(_), .. });
    let raw_guard = if pty_mode {
        crate::pty::RawTerminalGuard::enter()?
    } else {
        None
    };
    let in_raw_mode = raw_guard.is_some();

    let stream = connect_daemon(data_dir).await?;
    let (r, w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let writer = Arc::new(Mutex::new(w));
    {
        let mut guard = writer.lock().await;
        write_json_line(&mut *guard, req).await?;
    }

    let resize_task = if in_raw_mode {
        #[cfg(unix)]
        {
            let resize_writer = writer.clone();
            Some(tokio::spawn(async move {
                use tokio::signal::unix::{signal, SignalKind};
                let Ok(mut sigwinch) = signal(SignalKind::window_change()) else {
                    return;
                };
                while sigwinch.recv().await.is_some() {
                    let size = crate::pty::terminal_size();
                    let msg = RunClientMsg::Resize {
                        cols: size.cols,
                        rows: size.rows,
                    };
                    let mut guard = resize_writer.lock().await;
                    if write_json_line(&mut *guard, &msg).await.is_err() {
                        break;
                    }
                }
            }))
        }
        #[cfg(not(unix))]
        {
            None
        }
    } else {
        None
    };

    let (stdin_handle, stdin_rx) = if pipe_stdin {
        let (h, rx) = StdinReaderHandle::spawn()?;
        (Some(h), Some(rx))
    } else {
        (None, None)
    };

    let stdin_writer = writer.clone();
    let stdin_task = tokio::spawn(async move {
        if let Some(mut rx) = stdin_rx {
            while let Some(chunk) = rx.recv().await {
                let msg = RunClientMsg::Stdin {
                    data: b64_encode(&chunk),
                };
                let mut guard = stdin_writer.lock().await;
                if write_json_line(&mut *guard, &msg).await.is_err() {
                    return;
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
    let deadline = async {
        match timeout_secs {
            Some(s) => tokio::time::sleep(std::time::Duration::from_secs(s.into())).await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(deadline);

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
                            Some("Loop closed the connection unexpectedly.".into());
                        break;
                    }
                }
            }
            _ = &mut deadline => {
                final_code = 124;
                final_timed_out = true;
                final_error = Some("Timed out while waiting. It is not known whether the action ran.".into());
                break;
            }
            _ = wait_client_cancel(in_raw_mode) => {
                let mut guard = writer.lock().await;
                let _ = write_json_line(&mut *guard, &RunClientMsg::Cancel).await;
                final_code = 130;
                final_error = Some("Interrupted".into());
                break;
            }
        }
    }

    stdin_task.abort();
    let _ = stdin_task.await;
    if let Some(handle) = stdin_handle {
        handle.stop();
    }
    if let Some(handle) = resize_task {
        handle.abort();
    }
    drop(raw_guard);

    if json_mode {
        let mut payload = serde_json::json!({
            "ok": final_code == 0 && final_error.is_none(),
            "exitCode": final_code,
            "timedOut": final_timed_out,
            "truncated": final_truncated,
            "stdout": String::from_utf8_lossy(&stdout_buf),
            "stderr": String::from_utf8_lossy(&stderr_buf),
            "error": final_error,
        });
        if final_code != 0 || final_error.is_some() || final_timed_out {
            payload["ok"] = false.into();
            payload["retryable"] = false.into();
            payload["code"] = if final_timed_out {
                "timeout"
            } else {
                "run_failed"
            }
            .into();
            payload["hint"] = "Verify the command outcome before retrying.".into();
        }
        return Ok((final_code, Some(payload)));
    }

    if let Some(ref e) = final_error {
        let _ = err.write_all(format!("Error: {e}\n").as_bytes()).await;
    }
    Ok((final_code, None))
}

async fn wait_client_cancel(in_raw_mode: bool) {
    if !in_raw_mode {
        let _ = tokio::signal::ctrl_c().await;
        return;
    }
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let (Ok(mut sigterm), Ok(mut sighup)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::hangup()),
        ) {
            tokio::select! {
                _ = sigterm.recv() => {}
                _ = sighup.recv() => {}
            }
            return;
        }
    }
    std::future::pending::<()>().await;
}

/// Validates `--listen` (loopback-only by default), preflights target routing, and starts
/// a local TCP listener forwarding every accepted socket through the daemon's QUIC tunnel.
pub async fn run_local_tunnel_listener(
    data_dir: &Path,
    listen_addr: &str,
    allow_non_loopback: bool,
    target: &str,
) -> Result<()> {
    let valid_listen = validate_listen_addr(listen_addr, allow_non_loopback)?;

    // Preflight target resolution before binding the local port.
    let remote_unverified = matches!(
        rpc_call(
            data_dir,
            &DaemonRequest::CheckTunnel {
                target: target.to_string(),
            },
        )
        .await?,
        DaemonData::TunnelReady(r) if r.remote_unverified
    );

    let listener = TcpListener::bind(&valid_listen)
        .await
        .with_context(|| format!("Could not open a local address at {valid_listen}"))?;
    let bound = listener.local_addr()?;
    if remote_unverified {
        eprintln!(
            "Opened {bound} for {target} (it is checked on the first use; press Ctrl+C to stop)"
        );
    } else {
        eprintln!("Opened {bound} for {target} (press Ctrl+C to stop)");
    }

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (mut tcp, _) = accepted?;
                let dir = data_dir.to_path_buf();
                let tgt = target.to_string();
                tokio::spawn(async move {
                    if let Err(err) = forward_one_tunnel(&dir, &tgt, &mut tcp).await {
                        eprintln!("[loop] connection error: {err:#}");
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
    tcp: &mut tokio::net::TcpStream,
) -> Result<()> {
    let stream = connect_daemon(data_dir).await?;
    let mut reader = BufReader::new(stream);
    let req = DaemonRequest::Tunnel {
        target: target.to_string(),
        args: vec![],
    };
    write_json_line(reader.get_mut(), &req).await?;
    let reply: DaemonReply = read_json_line(&mut reader)
        .await?
        .ok_or_else(|| anyhow!("Loop closed the connection while opening the service"))?;
    if !reply.ok {
        return Err(anyhow!(
            "{}",
            reply.error.unwrap_or_else(|| "Loop could not open this service".into())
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

/// Live bidirectional raw tunnel stream opened through `loop.sock` (`pipe`, `tcp`, or `unix`).
pub struct RawTunnel {
    pub reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    pub writer: tokio::net::unix::OwnedWriteHalf,
}

/// Opens a raw bidirectional stream to a local or remote `pipe`, `tcp`, or `unix` target
/// through `loop.sock`, preserving any already-buffered bytes inside `RawTunnel.reader`.
pub async fn open_raw_tunnel(data_dir: &Path, target: &str) -> Result<RawTunnel> {
    open_raw_tunnel_with_args(data_dir, target, &[]).await
}

/// Opens a raw bidirectional stream with optional validated caller arguments for `pipe` targets.
pub async fn open_raw_tunnel_with_args(
    data_dir: &Path,
    target: &str,
    args: &[String],
) -> Result<RawTunnel> {
    open_tunnel_request(
        data_dir,
        DaemonRequest::Tunnel {
            target: target.to_string(),
            args: args.to_vec(),
        },
    )
    .await
}

pub async fn open_mcp_tunnel(data_dir: &Path, target: &str) -> Result<RawTunnel> {
    open_tunnel_request(
        data_dir,
        DaemonRequest::OpenMcp {
            target: target.into(),
            capability_token: None,
        },
    )
    .await
}

pub async fn open_service_tunnel(data_dir: &Path, target: &str) -> Result<RawTunnel> {
    open_tunnel_request(
        data_dir,
        DaemonRequest::OpenService {
            target: target.into(),
            capability_token: None,
        },
    )
    .await
}

async fn open_tunnel_request(data_dir:&Path,req:DaemonRequest)->Result<RawTunnel>{
    let stream = connect_daemon(data_dir).await?;
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    write_json_line(&mut w, &req).await?;
    let reply: DaemonReply = read_json_line(&mut reader)
        .await?
        .ok_or_else(|| anyhow!("Loop closed the connection while opening the data stream"))?;
    if !reply.ok {
        return Err(anyhow!(
            "{}",
            reply.error.unwrap_or_else(|| "Loop could not open this data stream".into())
        ));
    }
    Ok(RawTunnel { reader, writer: w })
}

/// Bridges local stdin/stdout directly to a remote or local `pipe`, `tcp`, or `unix` target
/// through the daemon's raw QUIC tunnel (no byte cap, no execution timeout).
pub async fn run_stdio_pipe(data_dir: &Path, target: &str, args: &[String]) -> Result<()> {
    let RawTunnel {
        mut reader,
        mut writer,
    } = open_raw_tunnel_with_args(data_dir, target, args).await?;

    let (stdin_handle, mut stdin_rx) = StdinReaderHandle::spawn()?;
    let in2d = tokio::spawn(async move {
        while let Some(chunk) = stdin_rx.recv().await {
            if writer.write_all(&chunk).await.is_err() {
                return;
            }
        }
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
            let _ = in2d.await;
        }
        _ = tokio::signal::ctrl_c() => {
            in2d.abort();
            d2out.abort();
            let _ = in2d.await;
        }
    }
    stdin_handle.stop();
    Ok(())
}
