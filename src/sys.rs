// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Minimal OS-level security and process primitives (private permissions, atomic writes,
// exclusive daemon lockfile, and process-group termination).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

use anyhow::{anyhow, Context, Result};

pub(crate) fn process_exists(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    // Signal zero only checks process existence. No signal is sent.
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

/// Returns the current effective UID on Unix.
#[cfg(unix)]
pub fn geteuid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

/// Starts a new session for a detached background daemon.
#[cfg(unix)]
pub fn setsid() {
    extern "C" {
        fn setsid() -> i32;
    }
    unsafe {
        let _ = setsid();
    }
}

/// Sends `SIGKILL` to an entire process group (`-pgid`) so timed-out or cancelled
/// commands/hooks cannot leave orphaned grandchildren alive.
pub fn kill_process_group(pid: Option<u32>) {
    let Some(raw_pid) = pid else {
        return;
    };
    #[cfg(unix)]
    {
        if raw_pid == 0 || raw_pid > i32::MAX as u32 {
            return;
        }
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        const SIGKILL: i32 = 9;
        unsafe {
            let _ = kill(-(raw_pid as i32), SIGKILL);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = raw_pid;
    }
}

/// Ensures `path` exists as a non-symlink directory owned by the current user with `0700` mode.
/// Refuses symlinks, directories owned by another user, or directories whose permissions cannot
/// be restricted (prevents `/tmp` pre-creation squatting).
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::fs::DirBuilder;
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

        if !path.exists() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .with_context(|| {
                    format!("Failed to create private directory {}", path.display())
                })?;
        }

        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("Failed to inspect directory {}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(anyhow!(
                "Refusing to use symlink as private directory: {}",
                path.display()
            ));
        }
        if !meta.is_dir() {
            return Err(anyhow!(
                "Expected directory at {}, found non-directory",
                path.display()
            ));
        }
        let my_uid = geteuid();
        if meta.uid() != my_uid {
            return Err(anyhow!(
                "Refusing to use directory {} owned by uid {} (expected {})",
                path.display(),
                meta.uid(),
                my_uid
            ));
        }
        if (meta.mode() & 0o077) != 0 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("Failed to restrict permissions on {}", path.display()))?;
            let verify = std::fs::symlink_metadata(path)?;
            if (verify.mode() & 0o077) != 0 {
                return Err(anyhow!(
                    "Directory {} remains accessible to other users",
                    path.display()
                ));
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(path)
            .with_context(|| format!("Failed to create directory {}", path.display()))?;
        Ok(())
    }
}

/// Sets `0600` file permissions on Unix and returns an error if hardening fails.
pub fn set_private_file_mode(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("Failed to set 0600 permissions on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Opens a file for append with `0600` creation mode on Unix (used for `daemon.log`).
/// Ensures the parent directory is private, refuses symlinks/non-regular files, and verifies ownership.
pub fn open_private_append(path: &Path) -> Result<File> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_dir(parent)?;
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(anyhow!(
                    "Refusing to open symlink as private file: {}",
                    path.display()
                ));
            }
            if !meta.is_file() {
                return Err(anyhow!(
                    "Expected regular file at {}, found non-file",
                    path.display()
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("Failed to inspect {}", path.display()));
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("Failed to open {}", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("Failed to inspect opened file {}", path.display()))?;
    if !meta.is_file() {
        return Err(anyhow!(
            "Refusing to use non-regular file {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let my_uid = geteuid();
        if meta.uid() != my_uid {
            return Err(anyhow!(
                "Refusing to use file {} owned by uid {} (expected {})",
                path.display(),
                meta.uid(),
                my_uid
            ));
        }
    }
    set_private_file_mode(path)?;
    Ok(file)
}

/// Rotates a private log file to `<filename>.1` in the same private directory when it exceeds
/// `max_bytes`. Refuses symlinks and non-regular files, and enforces `0600` mode on the rotated file.
pub fn rotate_private_log_if_large(path: &Path, max_bytes: u64) -> Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).with_context(|| format!("Failed to inspect {}", path.display()));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(anyhow!(
            "Refusing to rotate symlinked log file: {}",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(anyhow!(
            "Refusing to rotate non-regular log file: {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let my_uid = geteuid();
        if meta.uid() != my_uid {
            return Err(anyhow!(
                "Refusing to rotate log file {} owned by uid {} (expected {})",
                path.display(),
                meta.uid(),
                my_uid
            ));
        }
    }
    if meta.len() <= max_bytes {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_dir(parent)?;
        }
    }
    let file_name = path.file_name().ok_or_else(|| {
        anyhow!(
            "Cannot rotate log path without filename: {}",
            path.display()
        )
    })?;
    let mut rotated_name = file_name.to_os_string();
    rotated_name.push(".1");
    let rotated = path.with_file_name(rotated_name);
    if let Ok(rmeta) = std::fs::symlink_metadata(&rotated) {
        if rmeta.file_type().is_symlink() {
            return Err(anyhow!(
                "Refusing to rotate log onto symlink: {}",
                rotated.display()
            ));
        }
    }
    std::fs::rename(path, &rotated).with_context(|| {
        format!(
            "Failed to rotate log {} to {}",
            path.display(),
            rotated.display()
        )
    })?;
    set_private_file_mode(&rotated)?;
    Ok(())
}

/// Atomically writes `data` to `path`.
/// On Unix, temp files are created with `0600` (when `private`) from `open(2)` — zero race window —
/// unlinked on any error, and followed by a parent directory `fsync` for durability.
pub fn atomic_write_file(path: &Path, data: &[u8], private: bool, rand_suffix: &str) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if private {
        ensure_private_dir(parent)?;
    } else {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create directory {}", parent.display()))?;
    }

    let tmp = parent.join(format!(
        ".{}.tmp.{}.{rand_suffix}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id()
    ));

    let write_res: Result<()> = (|| {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(if private { 0o600 } else { 0o644 });
        }
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("Failed to create temp file {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }

    if let Err(err) =
        std::fs::rename(&tmp, path).with_context(|| format!("Failed to replace {}", path.display()))
    {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }

    if private {
        set_private_file_mode(path)?;
    }

    // Fsync parent directory so the rename is durable across sudden power loss.
    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

/// Exclusive advisory OS lock (`flock`) preventing concurrent daemons from racing on `data_dir`.
pub struct DaemonLock {
    _file: File,
}

// A concurrent fork can temporarily inherit a copy of the open file
// description until exec. Release the lock explicitly during shutdown so
// the next daemon need not wait for that unrelated descriptor to close.
#[cfg(unix)]
impl Drop for DaemonLock {
    fn drop(&mut self) {
        let _ = self._file.unlock();
    }
}

impl DaemonLock {
    pub fn acquire(data_dir: &Path) -> Result<Self> {
        ensure_private_dir(data_dir)?;
        let lock_path = data_dir.join("daemon.lock");
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts
            .open(&lock_path)
            .with_context(|| format!("Failed to open lockfile {}", lock_path.display()))?;
        set_private_file_mode(&lock_path)?;

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            extern "C" {
                fn flock(fd: i32, operation: i32) -> i32;
            }
            const LOCK_EX: i32 = 2;
            const LOCK_NB: i32 = 4;
            let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
            if rc != 0 {
                return Err(anyhow!(
                    "Another Loop daemon is already running for {}",
                    data_dir.display()
                ));
            }
        }

        Ok(Self { _file: file })
    }
}

use tokio::process::Command;
// Preserve Rust's spawn error pipe until exec. Only stdin/stdout/stderr may survive.
#[cfg(target_os = "macos")]
pub(crate) fn seal_descriptors(cmd: &mut Command) -> Result<()> {
    let mut limit: libc::c_int = 0;
    let mut size = std::mem::size_of_val(&limit);
    // SAFETY: the sysctl writes at most the size of the supplied integer.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            std::ptr::addr_of_mut!(limit).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    anyhow::ensure!(
        rc == 0 && size == std::mem::size_of_val(&limit) && limit > 3,
        "Cannot determine file descriptor limit"
    );
    // SAFETY: after fork only use async-signal-safe fcntl and inspect errno.
    unsafe {
        cmd.pre_exec(move || {
            for fd in 3..limit {
                if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) == -1 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::EBADF) {
                        return Err(err);
                    }
                }
            }
            Ok(())
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn seal_descriptors(cmd: &mut Command) -> Result<()> {
    // SAFETY: only an integer-only close_range syscall runs between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn seal_descriptors(_: &mut Command) -> Result<()> {
    anyhow::bail!("No supported descriptor isolation")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_lock_blocks_second_holder() {
        let dir = std::env::temp_dir().join(format!(
            "loop-sys-lock-test-{}-{}",
            std::process::id(),
            crate::identity::now_unix_secs()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let lock1 = DaemonLock::acquire(&dir).unwrap();
        assert!(DaemonLock::acquire(&dir).is_err());
        // Simulate the descriptor lifetime of a concurrently starting child.
        let inherited = lock1._file.try_clone().unwrap();
        drop(lock1);
        let _lock2 = DaemonLock::acquire(&dir).unwrap();
        drop(inherited);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_dir_refuses_symlink() {
        let base = std::env::temp_dir().join(format!("loop-sys-sym-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let real = base.join("real");
        let link = base.join("link");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(ensure_private_dir(&link).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}
