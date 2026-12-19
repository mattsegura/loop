// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Minimal cross-platform Unix PTY primitives (open/resize/raw-mode guard) and interactive
// PTY command execution with process-group cleanup and peer-revocation cancellation.

use crate::protocol::PtySize;

pub const DEFAULT_PTY_COLS: u16 = 80;
pub const DEFAULT_PTY_ROWS: u16 = 24;
pub const MAX_PTY_DIM: u16 = 500;

pub fn clamp_pty_size(size: PtySize) -> PtySize {
    let cols = if size.cols == 0 {
        DEFAULT_PTY_COLS
    } else {
        size.cols.min(MAX_PTY_DIM)
    };
    let rows = if size.rows == 0 {
        DEFAULT_PTY_ROWS
    } else {
        size.rows.min(MAX_PTY_DIM)
    };
    PtySize { cols, rows }
}

#[cfg(unix)]
mod unix_impl {
    use std::ffi::{CStr, CString};
    use std::io::IsTerminal;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::path::Path;
    use std::process::Stdio;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex as StdMutex};
    use std::time::Duration;

    use anyhow::{anyhow, Context, Result};
    use tokio::io::{AsyncBufRead, AsyncWrite};
    use tokio::process::Command;
    use tokio::sync::{mpsc, watch, Mutex};

    use super::{clamp_pty_size, DEFAULT_PTY_COLS, DEFAULT_PTY_ROWS};
    use crate::exec::{
        send_exit_error, wait_cancelled, write_server_msg, ProcessGroupGuard, SAFE_BASE_ENV,
        STREAM_WRITE_TIMEOUT,
    };
    use crate::protocol::{
        b64_decode, b64_encode, read_json_line, write_json_line, PtySize, RunClientMsg,
        RunServerMsg,
    };
    use crate::state::ExposedTarget;
    use crate::sys::kill_process_group;
    use crate::whitelist::validate_cmd_invocation;

    static PTSNAME_LOCK: StdMutex<()> = StdMutex::new(());

    /// Queries the current local terminal dimensions, falling back to 80x24 if unavailable.
    pub fn terminal_size() -> PtySize {
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::ioctl(libc::STDIN_FILENO, libc::TIOCGWINSZ as _, &mut ws) };
        if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
            clamp_pty_size(PtySize {
                cols: ws.ws_col,
                rows: ws.ws_row,
            })
        } else {
            PtySize {
                cols: DEFAULT_PTY_COLS,
                rows: DEFAULT_PTY_ROWS,
            }
        }
    }

    /// RAII guard that puts local stdin into raw mode for interactive PTY sessions and
    /// unconditionally restores the original terminal settings on drop.
    pub struct RawTerminalGuard {
        fd: RawFd,
        orig: libc::termios,
    }

    impl RawTerminalGuard {
        pub fn enter() -> Result<Option<Self>> {
            if !std::io::stdin().is_terminal() {
                return Ok(None);
            }
            let fd = libc::STDIN_FILENO;
            let mut orig: libc::termios = unsafe { std::mem::zeroed() };
            if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
                return Err(anyhow!(
                    "Failed to read terminal attributes: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut raw = orig;
            unsafe { libc::cfmakeraw(&mut raw) };
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
                return Err(anyhow!(
                    "Failed to enable raw terminal mode: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Some(Self { fd, orig }))
        }
    }

    impl Drop for RawTerminalGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
            }
        }
    }

    fn set_cloexec(fd: RawFd) -> Result<()> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(anyhow!(
                "fcntl(F_GETFD) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(anyhow!(
                "fcntl(F_SETFD) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn set_nonblock(fd: RawFd) -> Result<()> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(anyhow!(
                "fcntl(F_GETFL) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(anyhow!(
                "fcntl(F_SETFL) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn set_pty_winsize(master: &OwnedFd, size: PtySize) {
        let clamped = clamp_pty_size(size);
        let ws = libc::winsize {
            ws_row: clamped.rows,
            ws_col: clamped.cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        unsafe {
            let _ = libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ as _, &ws);
        }
    }

    fn open_pty(size: PtySize) -> Result<(OwnedFd, OwnedFd)> {
        let master_raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
        if master_raw < 0 {
            return Err(anyhow!(
                "posix_openpt failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
        set_cloexec(master.as_raw_fd())?;

        if unsafe { libc::grantpt(master.as_raw_fd()) } != 0 {
            return Err(anyhow!(
                "grantpt failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        if unsafe { libc::unlockpt(master.as_raw_fd()) } != 0 {
            return Err(anyhow!(
                "unlockpt failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let slave_path: CString = {
            let _guard = PTSNAME_LOCK
                .lock()
                .map_err(|_| anyhow!("PTY allocator lock poisoned"))?;
            let ptr = unsafe { libc::ptsname(master.as_raw_fd()) };
            if ptr.is_null() {
                return Err(anyhow!(
                    "ptsname failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            unsafe { CStr::from_ptr(ptr) }.to_owned()
        };

        let slave_raw = unsafe { libc::open(slave_path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY) };
        if slave_raw < 0 {
            return Err(anyhow!(
                "open(slave pty) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };
        set_cloexec(slave.as_raw_fd())?;
        set_pty_winsize(&master, size);

        Ok((master, slave))
    }

    /// Executes a whitelisted `Cmd` or trusted `Shell` target attached to a freshly allocated
    /// Unix PTY with live resize support, zero output cap, no idle timeout, and immediate
    /// session/process-group termination on disconnect, revocation, TTL expiry, or shutdown.
    pub async fn run_whitelisted_pty<R, W>(
        target: &ExposedTarget,
        caller_args: &[String],
        initial_size: PtySize,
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

        if let Err(err) = validate_cmd_invocation(target, caller_args) {
            return send_exit_error(&client_writer, 126, err.to_string()).await;
        }

        let (program, fixed_args, run_args, cwd, env_allow) = match target {
            ExposedTarget::Cmd {
                program,
                fixed_args,
                cwd,
                env_allow,
                ..
            } => (
                program.as_str(),
                fixed_args.as_slice(),
                caller_args,
                cwd.as_deref(),
                env_allow.as_slice(),
            ),
            ExposedTarget::Shell { cwd, .. } => {
                let Some((prog, rest)) = caller_args.split_first() else {
                    return send_exit_error(
                        &client_writer,
                        126,
                        "This app needs a program after `--`".into(),
                    )
                    .await;
                };
                (prog.as_str(), &[][..], rest, cwd.as_deref(), &[][..])
            }
            _ => return Err(anyhow!("This app cannot run programs")),
        };

        if let Some(dir) = cwd {
            if !Path::new(dir).is_dir() {
                return send_exit_error(
                    &client_writer,
                    126,
                    format!("Configured directory does not exist: {dir}"),
                )
                .await;
            }
        }

        let (master, slave) = match open_pty(initial_size) {
            Ok(pair) => pair,
            Err(err) => {
                return send_exit_error(
                    &client_writer,
                    126,
                    format!("Failed to allocate PTY: {err}"),
                )
                .await;
            }
        };

        let slave_in = std::fs::File::from(slave);
        let slave_out = slave_in.try_clone().context("Failed to dup PTY slave")?;
        let slave_err = slave_in.try_clone().context("Failed to dup PTY slave")?;

        let mut cmd = Command::new(program);
        cmd.args(fixed_args)
            .args(run_args)
            .stdin(Stdio::from(slave_in))
            .stdout(Stdio::from(slave_out))
            .stderr(Stdio::from(slave_err))
            .kill_on_drop(true)
            .env_clear();

        let mut has_term = false;
        for key in SAFE_BASE_ENV {
            if let Ok(val) = std::env::var(key) {
                if *key == "TERM" && !val.trim().is_empty() {
                    has_term = true;
                }
                cmd.env(key, val);
            }
        }
        if !has_term {
            cmd.env("TERM", "xterm-256color");
        }
        for key in env_allow {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }
        if let Some(dir) = cwd {
            cmd.current_dir(Path::new(dir));
        }

        // Start a new session (pgid == pid == sid) and attach the slave PTY as controlling TTY.
        // Do not call `process_group(0)` beforehand because `setsid()` fails with EPERM if
        // already a process group leader.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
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
        // Drop parent's slave Stdio handles immediately so master sees EOF when child exits.
        drop(cmd);

        let child_pid = child.id();
        let mut pg_guard = ProcessGroupGuard(child_pid);

        if let Err(err) = set_nonblock(master.as_raw_fd()) {
            kill_process_group(child_pid);
            let _ = child.kill().await;
            let _ = child.wait().await;
            pg_guard.disarm();
            return send_exit_error(&client_writer, 126, format!("PTY setup failed: {err}")).await;
        }

        let master = Arc::new(master);
        let stop = Arc::new(AtomicBool::new(false));
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(64);

        let read_master = master.clone();
        let read_stop = stop.clone();
        let reader_handle = tokio::task::spawn_blocking(move || {
            let fd = read_master.as_raw_fd();
            let mut buf = [0u8; 8192];
            loop {
                if read_stop.load(Ordering::Relaxed) {
                    break;
                }
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let prc = unsafe { libc::poll(&mut pfd, 1, 50) };
                if prc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if prc == 0 {
                    continue;
                }
                let mut saw_eof = false;
                if (pfd.revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
                    loop {
                        let n = unsafe {
                            libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                        };
                        if n > 0 {
                            if out_tx.blocking_send(buf[..n as usize].to_vec()).is_err() {
                                return;
                            }
                        } else if n == 0 {
                            saw_eof = true;
                            break;
                        } else {
                            let err = std::io::Error::last_os_error();
                            match err.raw_os_error() {
                                Some(code)
                                    if code == libc::EAGAIN || code == libc::EWOULDBLOCK =>
                                {
                                    break;
                                }
                                Some(code) if code == libc::EINTR => continue,
                                _ => {
                                    saw_eof = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                if saw_eof || (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
                {
                    break;
                }
            }
        });

        let write_master = master.clone();
        let write_stop = stop.clone();
        let writer_handle = tokio::task::spawn_blocking(move || {
            let fd = write_master.as_raw_fd();
            while let Some(chunk) = in_rx.blocking_recv() {
                let mut offset = 0usize;
                while offset < chunk.len() {
                    if write_stop.load(Ordering::Relaxed) {
                        return;
                    }
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let prc = unsafe { libc::poll(&mut pfd, 1, 50) };
                    if prc < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::Interrupted {
                            continue;
                        }
                        return;
                    }
                    if prc == 0 {
                        continue;
                    }
                    if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                        return;
                    }
                    let n = unsafe {
                        libc::write(
                            fd,
                            chunk[offset..].as_ptr() as *const libc::c_void,
                            chunk.len() - offset,
                        )
                    };
                    if n > 0 {
                        offset += n as usize;
                    } else if n < 0 {
                        let err = std::io::Error::last_os_error();
                        match err.raw_os_error() {
                            Some(code)
                                if code == libc::EAGAIN
                                    || code == libc::EWOULDBLOCK
                                    || code == libc::EINTR =>
                            {
                                continue;
                            }
                            _ => return,
                        }
                    } else {
                        return;
                    }
                }
            }
        });

        let out_writer = client_writer.clone();
        let mut forward_task = tokio::spawn(async move {
            while let Some(chunk) = out_rx.recv().await {
                let frame = RunServerMsg::Stdout {
                    data: b64_encode(&chunk),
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
        });

        let mut cancelled = false;
        let exit_code: i32;
        let mut run_error: Option<String> = None;
        let mut reader_open = true;
        let mut stdin_tx = Some(in_tx);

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
                _ = wait_cancelled(&mut cancel_rx) => {
                    cancelled = true;
                    exit_code = 130;
                    run_error = Some("Command cancelled (the other computer disconnected, or its access ended)".into());
                    kill_process_group(child_pid);
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    break;
                }
                msg = read_json_line::<R, RunClientMsg>(client_reader), if reader_open => {
                    match msg {
                        Ok(Some(RunClientMsg::Stdin { data })) => {
                            if let (Some(tx), Ok(raw)) = (&stdin_tx, b64_decode(&data)) {
                                let send_res = tokio::select! {
                                    res = tx.send(raw) => Some(res),
                                    status = child.wait() => {
                                        match status {
                                            Ok(st) => exit_code = st.code().unwrap_or(1),
                                            Err(e) => {
                                                exit_code = 1;
                                                run_error = Some(format!("Process wait error: {e}"));
                                            }
                                        }
                                        break;
                                    }
                                    _ = wait_cancelled(&mut cancel_rx) => {
                                        cancelled = true;
                                        exit_code = 130;
                                        run_error = Some("Command cancelled (the other computer disconnected, or its access ended)".into());
                                        kill_process_group(child_pid);
                                        let _ = child.kill().await;
                                        let _ = child.wait().await;
                                        break;
                                    }
                                };
                                if matches!(send_res, Some(Err(_))) {
                                    stdin_tx = None;
                                }
                            }
                        }
                        Ok(Some(RunClientMsg::Resize { cols, rows })) => {
                            set_pty_winsize(&master, PtySize { cols, rows });
                        }
                        Ok(Some(RunClientMsg::Eof)) => {
                            // Keep interactive PTY open until the process exits or caller cancels.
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

        drop(stdin_tx);

        if cancelled {
            stop.store(true, Ordering::Relaxed);
            if tokio::time::timeout(Duration::from_millis(200), &mut forward_task)
                .await
                .is_err()
            {
                forward_task.abort();
            }
        } else {
            // Allow final PTY output buffered by the kernel to flush cleanly after child exit.
            if tokio::time::timeout(Duration::from_millis(250), &mut forward_task)
                .await
                .is_err()
            {
                stop.store(true, Ordering::Relaxed);
                forward_task.abort();
            } else {
                stop.store(true, Ordering::Relaxed);
            }
        }

        let _ = tokio::time::timeout(Duration::from_millis(200), reader_handle).await;
        let _ = tokio::time::timeout(Duration::from_millis(200), writer_handle).await;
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
            timed_out: false,
            truncated: false,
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
}

#[cfg(unix)]
pub use unix_impl::{run_whitelisted_pty, terminal_size, RawTerminalGuard};

#[cfg(not(unix))]
pub fn terminal_size() -> PtySize {
    PtySize {
        cols: DEFAULT_PTY_COLS,
        rows: DEFAULT_PTY_ROWS,
    }
}

#[cfg(not(unix))]
pub struct RawTerminalGuard;

#[cfg(not(unix))]
impl RawTerminalGuard {
    pub fn enter() -> anyhow::Result<Option<Self>> {
        Err(anyhow::anyhow!("Interactive PTY is only supported on Unix"))
    }
}

#[cfg(not(unix))]
pub async fn run_whitelisted_pty<R, W>(
    _target: &crate::state::ExposedTarget,
    _caller_args: &[String],
    _initial_size: PtySize,
    _client_reader: &mut R,
    client_writer: std::sync::Arc<tokio::sync::Mutex<W>>,
    _cancel_rx: tokio::sync::watch::Receiver<bool>,
    _cancel_on_eof: bool,
) -> anyhow::Result<()>
where
    R: tokio::io::AsyncBufRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    crate::exec::send_exit_error(
        &client_writer,
        126,
        "Interactive PTY is only supported on Unix".into(),
    )
    .await
}
