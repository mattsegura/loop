//! Host side of the private task profile and daemon-enforced extension sandbox.
//! Fixed, memory-only workers and sandboxed extension launchers apply OS confinement
//! after exec in a fresh single-threaded process before running adapter code.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::{io::AsyncWriteExt, process::Command};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ActionLimits {
    pub(crate) max_output_bytes: usize,
    concurrent_calls: u8,
}

pub(crate) fn action_limits(policy: &serde_json::Value) -> Result<Option<ActionLimits>> {
    let Some(raw) = policy.get("limits") else {
        return Ok(None);
    };
    let limits: ActionLimits = serde_json::from_value(raw.clone())?;
    ensure!(
        policy["isolation"] == "sandbox"
            && (1..=crate::exec::MAX_OUTPUT_BYTES).contains(&limits.max_output_bytes)
            && (1..=32).contains(&limits.concurrent_calls)
            && policy.get("worker").is_none(),
        "Expected sandboxed commands with 1–32 simultaneous calls and 1–4194304 output bytes"
    );
    Ok(Some(limits))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SandboxSpec {
    pub data_dir: PathBuf,
    pub sock_path: PathBuf,
    pub snapshot_dir: PathBuf,
    pub strict: bool,
    #[serde(default)]
    limits: Option<ActionLimits>,
    #[serde(default)]
    child: Option<PathBuf>,
    #[serde(default)]
    daily_attempts: Option<u32>,
    #[serde(default)]
    libraries: Vec<PathBuf>,
    pub read_files: Vec<PathBuf>,
    pub writable_data: Option<PathBuf>,
    pub runtime_dir: Option<PathBuf>,
}

impl SandboxSpec {
    /// The daemon holds the lock through child exit. Neither ledger nor lock is
    /// visible inside the worker. Removal/reinstallation must not reset usage.
    pub(crate) fn reserve_worker(&self, target: &str) -> Result<Option<std::fs::File>> {
        if let Some(limits) = &self.limits {
            use std::os::unix::fs::OpenOptionsExt;
            let id = crate::operations::digest(&("action-slot-v1", target))?;
            for n in 0..limits.concurrent_calls {
                let file = std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(self.data_dir.join(format!("action-{id}-{n}.lock")))?;
                match file.try_lock() {
                    Ok(()) => return Ok(Some(file)),
                    Err(std::fs::TryLockError::WouldBlock) => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            anyhow::bail!("Action at concurrency limit");
        }
        let Some(limit) = self.daily_attempts else {
            return Ok(None);
        };
        reserve_daily(
            &self.data_dir,
            limit,
            crate::identity::now_unix_secs() / 86400,
        )
        .map(Some)
    }
    pub(crate) fn requires_reservation(&self) -> bool {
        self.daily_attempts.is_some() || self.limits.is_some()
    }
    pub(crate) fn max_output_bytes(&self) -> usize {
        self.limits
            .as_ref()
            .map_or(crate::exec::MAX_OUTPUT_BYTES, |v| v.max_output_bytes)
    }
}

fn reserve_daily(dir: &Path, limit: u32, day: u64) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join("worker.lock"))?;
    lock.try_lock().context("Worker busy")?;
    let path = dir.join("worker-budget.json");
    let (previous, mut used): (u64, u32) = match std::fs::read(&path) {
        Ok(raw) => serde_json::from_slice(&raw)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (day, 0),
        Err(e) => return Err(e.into()),
    };
    ensure!(day >= previous, "Clock moved backwards");
    if day > previous {
        used = 0;
    }
    ensure!(used < limit, "Daily worker budget exhausted");
    crate::identity::atomic_write_private(&path, &serde_json::to_vec(&(day, used + 1))?)?;
    Ok(lock)
}

#[cfg(test)]
#[test]
fn worker_budget_is_exclusive_and_persistent() {
    let d = std::env::temp_dir().join(crate::operations::new_id().unwrap());
    std::fs::create_dir(&d).unwrap();
    let first = reserve_daily(&d, 2, 42).unwrap();
    assert!(reserve_daily(&d, 2, 42).is_err());
    drop(first);
    drop(reserve_daily(&d, 2, 42).unwrap());
    assert!(reserve_daily(&d, 2, 42).is_err());
    assert!(reserve_daily(&d, 2, 41).is_err());
    drop(reserve_daily(&d, 2, 43).unwrap());
    std::fs::write(d.join("worker-budget.json"), b"bad").unwrap();
    assert!(reserve_daily(&d, 2, 43).is_err());
    std::fs::remove_dir_all(d).unwrap();
}

fn canonical_with_leaf(path: &Path) -> PathBuf {
    if let Ok(real) = std::fs::canonicalize(path) {
        return real;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(real_parent) = std::fs::canonicalize(parent) {
            return real_parent.join(name);
        }
    }
    path.to_path_buf()
}

fn derive_runtime_dir(program: &str, data_dir: &Path) -> Option<PathBuf> {
    let resolved = std::fs::canonicalize(program).ok()?;
    let prefix = resolved.parent()?.parent()?.to_path_buf();
    let banned = [
        Path::new("/"),
        Path::new("/usr"),
        Path::new("/Library"),
        Path::new("/opt"),
    ];
    if banned.contains(&prefix.as_path()) || prefix.starts_with(data_dir) {
        return None;
    }
    prefix.is_dir().then_some(prefix)
}

#[cfg(unix)]
fn validate_private_data_dir(raw: &str, data_dir: &Path, sock_path: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let path = PathBuf::from(raw);
    ensure!(path.is_absolute(), "Sandbox data path must be absolute");
    let meta = std::fs::symlink_metadata(&path)
        .with_context(|| format!("Invalid sandbox data directory {}", path.display()))?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_dir(),
        "Sandbox data directory must be a real directory"
    );
    let real = std::fs::canonicalize(&path)?;
    ensure!(
        real == path,
        "Sandbox data directory must not traverse symlinks"
    );
    ensure!(
        real != Path::new("/")
            && !real.starts_with(data_dir)
            && !data_dir.starts_with(&real)
            && !sock_path.starts_with(&real),
        "Sandbox data directory overlaps daemon private state"
    );
    ensure!(
        meta.uid() == crate::sys::geteuid() && (meta.mode() & 0o077) == 0,
        "Sandbox data directory must be owner-private (0700)"
    );
    Ok(real)
}

#[cfg(not(unix))]
fn validate_private_data_dir(raw: &str, data_dir: &Path, sock_path: &Path) -> Result<PathBuf> {
    let path = PathBuf::from(raw);
    ensure!(path.is_absolute(), "Sandbox data path must be absolute");
    let real = std::fs::canonicalize(&path)?;
    ensure!(
        real.is_dir()
            && real != Path::new("/")
            && !real.starts_with(data_dir)
            && !data_dir.starts_with(&real)
            && !sock_path.starts_with(&real),
        "Invalid sandbox data directory"
    );
    Ok(real)
}

/// Builds a daemon-enforced OS sandbox specification for an installed extension snapshot.
/// Returns the spec and optionally rewritten `fixed_args` (e.g. launching an SDK provider
/// directly into `worker` mode under the daemon's verified OS sandbox).
pub(crate) fn build_extension_sandbox(
    data_dir: &Path,
    snapshot_dir: &Path,
    digest: &str,
    program: &str,
    fixed_args: &[String],
) -> Result<(SandboxSpec, Option<Vec<String>>)> {
    let real_data = canonical_with_leaf(data_dir);
    let real_snap = canonical_with_leaf(snapshot_dir);
    let raw_sock = crate::client::control_socket_path(data_dir)?;
    let real_sock = canonical_with_leaf(&raw_sock);

    ensure!(
        real_snap.parent() == Some(real_data.join("extensions").as_path()),
        "Invalid snapshot location"
    );
    let authority = crate::extensions::verified_policy(&real_snap, digest)?;
    let strict = authority
        .as_ref()
        .and_then(|v| v.get("isolation"))
        .and_then(serde_json::Value::as_str)
        == Some("sandbox");

    if !strict {
        return Ok((
            SandboxSpec {
                data_dir: real_data,
                sock_path: real_sock,
                snapshot_dir: real_snap,
                strict: false,
                limits: None,
                child: None,
                daily_attempts: None,
                libraries: vec![],
                read_files: vec![],
                writable_data: None,
                runtime_dir: None,
            },
            None,
        ));
    }

    let policy = authority.context("Missing authority.json for sandboxed package")?;
    let mut libraries = vec![];
    let mut child = None;
    let mut daily_attempts = None;
    if let Some(worker) = policy.get("worker") {
        ensure!(
            cfg!(target_os = "macos"),
            "Native worker requires a supported macOS sandbox"
        );
        let approved = |value: &serde_json::Value, file: bool| -> Result<PathBuf> {
            let raw = PathBuf::from(value.as_str().context("Expected native runtime path")?);
            let path = std::fs::canonicalize(&raw)?;
            ensure!(
                raw == path
                    && (path.starts_with("/opt/homebrew/Cellar")
                        || path.starts_with("/usr/local/Cellar"))
                    && !path.starts_with(&real_data)
                    && !real_data.starts_with(&path)
                    && if file {
                        path.is_file()
                    } else {
                        path.is_dir()
                            && matches!(
                                path.file_name().and_then(|s| s.to_str()),
                                Some("lib" | "libexec")
                            )
                    },
                "Invalid native runtime path"
            );
            Ok(path)
        };
        let daily = worker["dailyAttempts"]
            .as_u64()
            .context("Native worker requires a daily budget")?;
        ensure!(
            (1..=1000000).contains(&daily) && policy.get("data").is_none(),
            "Native workers require a bounded budget and read-only sandbox"
        );
        daily_attempts = Some(daily as u32);
        child = Some(approved(&worker["binary"], true)?);
        for lib in worker["libraries"]
            .as_array()
            .context("Expected runtime libraries")?
        {
            libraries.push(approved(lib, false)?);
        }
        ensure!(libraries.len() <= 16, "Too many library roots");
    }
    let mut read_files = Vec::new();
    if let Some(sources) = policy.get("sources").and_then(serde_json::Value::as_object) {
        for raw in sources.values() {
            let s = raw.as_str().context("Expected string source path")?;
            let path = PathBuf::from(s);
            let real = std::fs::canonicalize(&path)
                .with_context(|| format!("Selected source unavailable: {s}"))?;
            ensure!(
                real == path && real.is_file(),
                "Selected source changed type or location"
            );
            ensure!(
                !real.starts_with(&real_data) && real != real_sock,
                "Selected source cannot reference daemon private state"
            );
            read_files.push(real);
        }
    }
    let writable_data = match policy.get("data") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) if s.is_empty() => None,
        Some(serde_json::Value::String(s)) => {
            let dir = validate_private_data_dir(s, &real_data, &real_sock)?;
            ensure!(
                !read_files.iter().any(|f| f.starts_with(&dir)),
                "Read-only source cannot reside inside writable data directory"
            );
            Some(dir)
        }
        _ => anyhow::bail!("Invalid data path in authority.json"),
    };
    let runtime_dir = if policy.get("standalone") == Some(&serde_json::Value::Bool(true)) {
        ensure!(
            policy.get("runtime").is_none() && policy.get("worker").is_none(),
            "Standalone programs cannot request additional runtime roots"
        );
        let binary = std::fs::canonicalize(program)?;
        ensure!(
            binary.is_file() && !binary.starts_with(&real_data) && binary != real_sock,
            "Expected an external executable"
        );
        Some(real_snap.clone())
    } else {
        policy
            .get("runtime")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| std::fs::canonicalize(s).ok())
            .filter(|p| {
                p.is_dir()
                    && p.as_path() != Path::new("/")
                    && p.as_path() != Path::new("/usr")
                    && !p.starts_with(&real_data)
            })
            .or_else(|| derive_runtime_dir(program, &real_data))
    };

    // When the package uses the bundled `loop_provider.py launch <name>` entrypoint,
    // run `worker <name>` directly under the daemon-enforced OS sandbox so package code
    // never controls its own confinement (and macOS does not attempt nested sandbox_init).
    let rewritten = if fixed_args.len() >= 3
        && fixed_args[fixed_args.len() - 3].ends_with("loop_provider.py")
        && fixed_args[fixed_args.len() - 2] == "launch"
    {
        let mut next = fixed_args.to_vec();
        let idx = next.len() - 2;
        next[idx] = "worker".to_owned();
        Some(next)
    } else {
        None
    };

    Ok((
        SandboxSpec {
            data_dir: real_data,
            sock_path: real_sock,
            snapshot_dir: real_snap,
            strict: true,
            limits: action_limits(&policy)?,
            daily_attempts,
            child,
            libraries,
            read_files,
            writable_data,
            runtime_dir,
        },
        rewritten,
    ))
}

#[cfg(target_os = "macos")]
fn apply_macos_sandbox(spec: &SandboxSpec, program: &str) -> bool {
    use std::ffi::CString;

    #[link(name = "sandbox")]
    extern "C" {
        fn sandbox_init_with_parameters(
            profile: *const libc::c_char,
            flags: u64,
            params: *const *const libc::c_char,
            error: *mut *mut libc::c_char,
        ) -> libc::c_int;
    }

    let ext_dir = spec.data_dir.join("extensions");
    let mut kv: Vec<(String, String)> = vec![
        (
            "DATA_DIR".into(),
            spec.data_dir.to_string_lossy().into_owned(),
        ),
        ("EXT_DIR".into(), ext_dir.to_string_lossy().into_owned()),
        (
            "SNAPSHOT_DIR".into(),
            spec.snapshot_dir.to_string_lossy().into_owned(),
        ),
        (
            "SOCK_PATH".into(),
            spec.sock_path.to_string_lossy().into_owned(),
        ),
    ];

    let profile = if spec.strict {
        let resolved_prog = canonical_with_leaf(Path::new(program));
        kv.push((
            "PROGRAM".into(),
            resolved_prog.to_string_lossy().into_owned(),
        ));
        let Some(runtime) = spec
            .runtime_dir
            .clone()
            .or_else(|| derive_runtime_dir(program, &spec.data_dir))
        else {
            return false;
        };
        kv.push(("RUNTIME".into(), runtime.to_string_lossy().into_owned()));

        let mut sb = String::from(
            "(version 1)\n\
             (deny default)\n\
             (allow sysctl-read)\n\
             (allow process-info* (target self))\n\
             (allow process-exec (literal (param \"PROGRAM\")) (subpath (param \"RUNTIME\")))\n\
             (allow file-read-data (literal \"/\"))\n\
             (allow file-read-metadata)\n\
             (allow file-read* file-map-executable\n\
                 (literal (param \"PROGRAM\"))\n\
                 (subpath \"/System/Library\") (subpath \"/usr/lib\")\n\
                 (subpath \"/System/Volumes/Preboot/Cryptexes/OS/usr/lib\")\n\
                 (subpath \"/System/Volumes/Preboot/Cryptexes/OS/System/Library\")\n\
                 (subpath (param \"RUNTIME\"))\n\
                 (subpath (param \"SNAPSHOT_DIR\"))\n\
                 (literal \"/dev/null\") (literal \"/dev/urandom\")\n\
                 (literal \"/dev/stdin\") (literal \"/dev/fd/0\"))\n\
             (allow file-write-data (literal \"/dev/null\"))\n",
        );
        if let Some(child) = &spec.child {
            kv.push(("CHILD".into(), child.to_string_lossy().into_owned()));
            sb.push_str(
                r#"(allow process-fork)
(allow process-exec file-read* file-map-executable (literal (param "CHILD")))
(allow file-read* (literal "/dev/fd/0"))
"#,
            );
            for (i, path) in spec.libraries.iter().enumerate() {
                let key = format!("LIB{i}");
                kv.push((key.clone(), path.to_string_lossy().into_owned()));
                sb.push_str(&format!(
                    r#"(allow file-read* file-map-executable (subpath (param "{key}")))
"#
                ));
            }
        }
        for (i, file) in spec.read_files.iter().enumerate() {
            let key = format!("SRC{i}");
            kv.push((key.clone(), file.to_string_lossy().into_owned()));
            sb.push_str(&format!(
                "(allow file-read-data (literal (param \"{key}\")))\n"
            ));
        }
        if let Some(data) = &spec.writable_data {
            kv.push(("DATA".into(), data.to_string_lossy().into_owned()));
            sb.push_str("(allow file-read* file-write* (subpath (param \"DATA\")))\n");
        }
        sb.push_str(
            "(deny file* network-outbound (subpath (param \"DATA_DIR\")))\n\
             (deny file* network-outbound (literal (param \"SOCK_PATH\")))\n\
             (allow file-read-metadata (literal (param \"DATA_DIR\")) (literal (param \"EXT_DIR\")))\n\
             (allow file-read* file-map-executable (subpath (param \"SNAPSHOT_DIR\")))\n",
        );
        sb
    } else {
        String::from(
            "(version 1)\n\
             (allow default)\n\
             (deny file* network-outbound (subpath (param \"DATA_DIR\")))\n\
             (deny file* network-outbound (literal (param \"SOCK_PATH\")))\n\
             (allow file-read-metadata (literal (param \"DATA_DIR\")) (literal (param \"EXT_DIR\")))\n\
             (allow file-read* file-map-executable (subpath (param \"SNAPSHOT_DIR\")))\n",
        )
    };

    let Ok(profile_c) = CString::new(profile) else {
        return false;
    };
    let mut cstrings = Vec::with_capacity(kv.len() * 2);
    for (k, v) in kv {
        let (Ok(kc), Ok(vc)) = (CString::new(k), CString::new(v)) else {
            return false;
        };
        cstrings.push(kc);
        cstrings.push(vc);
    }
    let mut ptrs: Vec<*const libc::c_char> = cstrings.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());

    // SAFETY: fresh single-threaded post-exec process; all CStrings stay alive across the call.
    let rc = unsafe {
        sandbox_init_with_parameters(profile_c.as_ptr(), 0, ptrs.as_ptr(), std::ptr::null_mut())
    };
    if rc != 0 {
        return false;
    }
    // Verify confinement before exec'ing the adapter.
    if std::fs::File::open(spec.data_dir.join("device.key")).is_ok()
        || std::fs::File::open(spec.data_dir.join("state.json")).is_ok()
        || std::fs::File::open(spec.data_dir.join("worker-budget.json")).is_ok()
        || std::os::unix::net::UnixStream::connect(&spec.sock_path).is_ok()
    {
        return false;
    }
    if spec.strict && std::net::UdpSocket::bind("127.0.0.1:0").is_ok() {
        return false;
    }
    true
}

#[cfg(target_os = "linux")]
fn linux_userns_enabled() -> bool {
    if let Ok(s) = std::fs::read_to_string("/proc/sys/kernel/unprivileged_userns_clone") {
        if s.trim() == "0" {
            return false;
        }
    }
    if let Ok(s) = std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    {
        if s.trim() == "1" {
            return false;
        }
    }
    Path::new("/usr/bin/bwrap").is_file()
}

// A dedicated adapter may require bounded direct grants. Give it only
// aggregate limits and its own action, never peer keys, requests or state.
#[cfg(target_os = "macos")]
fn single_action_limits(spec: &SandboxSpec) -> Option<String> {
    if !spec.strict || spec.child.is_none() {
        return None;
    }
    let bytes = std::fs::read(spec.data_dir.join("state.json")).ok()?;
    let st: crate::state::NodeState = serde_json::from_slice(&bytes).ok()?;
    if st.targets.len() != 1 || !st.hooks.is_empty() {
        return None;
    }
    let (name, cap) = st.targets.first_key_value()?;
    if !matches!(
        &cap.execution,
        crate::state::Execution::Cmd {
            allow_args: false,
            ..
        }
    ) {
        return None;
    }
    let (package, ext) = st
        .extensions
        .iter()
        .find(|(_, ext)| ext.targets.contains(name))?;
    if spec.snapshot_dir != spec.data_dir.join("extensions").join(&ext.snapshot) {
        return None;
    }
    let binding = match (st.version, &st.network) {
        (3, None) => None,
        (4, Some(net)) => Some(net.private_owner_binding(name)?),
        _ => return None,
    };
    let mut max_remaining = 0;
    let mut last_expiry = 0;
    for peer in st.peers.values() {
        for (target, g) in &peer.grants {
            if target != name
                || g.issuance.as_ref()?.is_empty()
                || g.delegatable
                || g.shell
                || g.parent.is_some()
            {
                return None;
            }
            max_remaining = max_remaining.max(g.paused_remaining.unwrap_or(g.remaining?));
            last_expiry = last_expiry.max(g.expires_at?);
        }
    }
    Some(serde_json::json!({"package":package,"action":name,"binding":binding,"maxRemaining":max_remaining,"lastExpiry":last_expiry}).to_string())
}

/// Entry point for `loop __sandbox_exec <spec-json> <program> [args...]`.
/// Runs in a fresh single-threaded process, applies OS confinement, and `exec`s the target.
pub fn sandbox_exec(mut args: impl Iterator<Item = String>) -> ! {
    let exit_err = || -> ! {
        // SAFETY: standalone launcher process with no background threads.
        unsafe { libc::_exit(126) }
    };
    let Some(raw_spec) = args.next() else {
        exit_err();
    };
    let Some(program) = args.next() else {
        exit_err();
    };
    let prog_args: Vec<String> = args.collect();
    let Ok(spec) = serde_json::from_str::<SandboxSpec>(&raw_spec) else {
        exit_err();
    };

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::process::CommandExt;
        let limits = single_action_limits(&spec);
        if !apply_macos_sandbox(&spec, &program) {
            exit_err();
        }
        let mut command = std::process::Command::new(&program);
        command.env_remove("LOOP_SINGLE_ACTION_LIMITS");
        if let Some(value) = limits {
            command.env("LOOP_SINGLE_ACTION_LIMITS", value);
        }
        let _ = command.args(&prog_args).exec();
        // SAFETY: exec only returns on failure.
        unsafe { libc::_exit(127) }
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: single-threaded process hardening before exec.
        unsafe {
            let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        }
        if spec.strict {
            let mut bwrap = std::process::Command::new("/usr/bin/bwrap");
            bwrap.args([
                "--unshare-all",
                "--cap-drop",
                "ALL",
                "--die-with-parent",
                "--new-session",
                "--clearenv",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
            ]);
            let mut ro_mounts: Vec<PathBuf> = vec![
                PathBuf::from("/usr"),
                PathBuf::from("/lib"),
                PathBuf::from("/lib64"),
                spec.snapshot_dir.clone(),
            ];
            if let Some(ref rt) = spec.runtime_dir {
                ro_mounts.push(rt.clone());
            }
            for f in &spec.read_files {
                ro_mounts.push(f.clone());
            }
            let program_path = PathBuf::from(&program);
            if !ro_mounts.iter().any(|m| program_path.starts_with(m)) {
                ro_mounts.push(program_path);
            }
            for m in ro_mounts {
                // A broad runtime mount must never reveal the identity or control socket.
                if (spec.data_dir.starts_with(&m) || spec.sock_path.starts_with(&m))
                    && m != spec.snapshot_dir
                {
                    exit_err();
                }
                if m.exists() {
                    bwrap.arg("--ro-bind").arg(&m).arg(&m);
                }
            }
            if let Some(ref data) = spec.writable_data {
                bwrap.arg("--bind").arg(data).arg(data);
            }
            bwrap.arg("--").arg(&program).args(&prog_args);
            let _ = bwrap.exec();
            // SAFETY: exec only returns on failure.
            unsafe { libc::_exit(127) }
        }
        if linux_userns_enabled() {
            let mut bwrap = std::process::Command::new("/usr/bin/bwrap");
            bwrap
                .args([
                    "--unshare-user",
                    "--unshare-pid",
                    "--cap-drop",
                    "ALL",
                    "--die-with-parent",
                    "--bind",
                    "/",
                    "/",
                    "--dev",
                    "/dev",
                    "--proc",
                    "/proc",
                ])
                .arg("--tmpfs")
                .arg(&spec.data_dir)
                .arg("--ro-bind")
                .arg(&spec.snapshot_dir)
                .arg(&spec.snapshot_dir);
            if !spec.sock_path.starts_with(&spec.data_dir) && spec.sock_path.exists() {
                bwrap.arg("--ro-bind").arg("/dev/null").arg(&spec.sock_path);
            }
            bwrap.arg("--").arg(&program).args(&prog_args);
            let _ = bwrap.exec();
        }
        let _ = std::process::Command::new(&program).args(&prog_args).exec();
        // SAFETY: exec only returns on failure.
        unsafe { libc::_exit(127) }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        if spec.strict {
            exit_err();
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let _ = std::process::Command::new(&program).args(&prog_args).exec();
        }
        // SAFETY: exec only returns on failure.
        unsafe { libc::_exit(127) }
    }
}

#[cfg(target_os = "macos")]
fn confine() -> bool {
    #[link(name = "sandbox")]
    extern "C" {
        fn sandbox_init(
            profile: *const libc::c_char,
            flags: u64,
            error: *mut *mut libc::c_char,
        ) -> libc::c_int;
    }
    // SAFETY: static terminated profile. No error string is requested.
    unsafe {
        sandbox_init(
            c"(version 1)(deny default)".as_ptr(),
            0,
            std::ptr::null_mut(),
        ) == 0
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn confine() -> bool {
    // One native ABI, no filesystem, network, exec, process or IPC syscalls.
    // The worker uses a fixed stack buffer after installing this filter.
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000003e;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc00000b7;
    let ins = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    let mut code = vec![
        ins(0x20, 0, 0, 4),
        ins(0x15, 1, 0, ARCH),
        ins(6, 0, 0, 0),
        ins(0x20, 0, 0, 0),
    ];
    for n in [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_exit,
        libc::SYS_exit_group,
        libc::SYS_rt_sigreturn,
    ] {
        code.push(ins(0x15, 0, 1, n as u32));
        code.push(ins(6, 0, 0, libc::SECCOMP_RET_ALLOW));
    }
    code.push(ins(6, 0, 0, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32));
    let filter = libc::sock_fprog {
        len: code.len() as u16,
        filter: code.as_mut_ptr(),
    };
    // SAFETY: both calls execute in a fresh single-threaded process. The
    // filter array is live until prctl has copied it.
    unsafe {
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
            && libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &filter) == 0
    }
}
#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
fn confine() -> bool {
    false
}

const MAX: usize = 16384;
pub fn worker(mode: &str) -> ! {
    let mut buf = [0u8; MAX + 1];
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    let mut run = || -> Option<()> {
        if !confine() {
            return None;
        }
        // Verify both boundaries before reading a single byte.
        if std::fs::File::open("/").is_ok() || std::net::UdpSocket::bind("127.0.0.1:0").is_ok() {
            return None;
        }
        let mut n = 0;
        while n <= MAX {
            let count = stdin.read(&mut buf[n..]).ok()?;
            if count == 0 {
                break;
            }
            n += count;
        }
        if n > MAX {
            return None;
        }
        let input = std::str::from_utf8(&buf[..n]).ok()?;
        match mode {
            "count" => write!(stdout, "{}", input.lines().count()).ok()?,
            "first-line" => stdout.write_all(input.lines().next()?.as_bytes()).ok()?,
            "copy" => stdout.write_all(input.as_bytes()).ok()?,
            _ => return None,
        }
        stdout.flush().ok()
    };
    // SAFETY: standalone worker with no shared runtime or persistent state.
    unsafe { libc::_exit(if run().is_some() { 0 } else { 1 }) }
}

// A blocking tokio stdin reader may keep the CLI alive after a timeout.
// Poll before each read so even an open pipe with no writer activity expires.
pub(crate) fn read_input(max: usize, seconds: u64) -> Result<Vec<u8>> {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    let mut bytes = Vec::new();
    let mut buf = [0; 4096];
    let mut stdin = std::io::stdin().lock();
    loop {
        let wait = end
            .saturating_duration_since(std::time::Instant::now())
            .as_millis();
        let mut item = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one writable pollfd, bounded timeout in milliseconds.
        let n = unsafe { libc::poll(&mut item, 1, wait as i32) };
        ensure!(n > 0 && wait > 0, "Input timed out or unavailable");
        let read = stdin.read(&mut buf)?;
        if read == 0 {
            return Ok(bytes);
        }
        ensure!(bytes.len() + read <= max, "Task input too large");
        bytes.extend_from_slice(&buf[..read]);
    }
}

pub async fn draft(mode: &str, seconds: u64) -> Result<String> {
    ensure!(
        matches!(mode, "count" | "first-line" | "copy"),
        "Choose count, first-line or copy"
    );
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.args(["__private_worker", mode])
        .current_dir("/")
        .env_clear()
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    crate::sys::seal_descriptors(&mut cmd)?;
    let mut child = cmd.spawn()?;
    let input = child.stdin.take().unwrap();
    let work = async move {
        // Forward stdin without giving the worker the original file descriptor.
        let mut input = input;
        let bytes = read_input(MAX, seconds)?;
        input.write_all(&bytes).await?;
        drop(input);
        let out = child.wait_with_output().await?;
        ensure!(out.status.success(), "Private worker or confinement failed");
        Ok(String::from_utf8(out.stdout)?)
    };
    tokio::time::timeout(std::time::Duration::from_secs(seconds), work).await?
}
