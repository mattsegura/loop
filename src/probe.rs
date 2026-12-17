// SPDX-License-Identifier: AGPL-3.0-only
//! Local inventory from fixed names and metadata only. Never run a discovered tool.
use serde::{Deserialize, Serialize};
use std::{
    env,
    ffi::{OsStr, OsString},
    net::{Ipv4Addr, TcpStream},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

const CLIS: &[&str] = &[
    "git",
    "gh",
    "aws",
    "gcloud",
    "az",
    "fly",
    "flyctl",
    "wrangler",
    "vercel",
    "stripe",
    "docker",
    "kubectl",
    "helm",
    "terraform",
    "psql",
    "sqlite3",
    "mysql",
    "redis-cli",
    "jq",
    "curl",
    "python3",
    "node",
    "npm",
    "pnpm",
    "bun",
    "cargo",
    "go",
    "uv",
    "ffmpeg",
    "whisper",
    "ollama",
    "rclone",
    "restic",
    "playwright",
    "supabase",
    "neonctl",
    "turso",
    "railway",
    "heroku",
    "tailscale",
    "ssh",
    "osascript",
    "open",
    "chromium",
    "google-chrome",
    "chrome",
];
const BROWSER_APPS: &[&str] = &[
    "Google Chrome",
    "Chromium",
    "Brave Browser",
    "Arc",
    "Microsoft Edge",
];
const BROWSER_CLIS: &[&str] = &["chromium", "google-chrome", "chrome", "playwright"];
const TTL: Duration = Duration::from_secs(60);

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct HostCapabilities {
    pub os: String,
    pub arch: String,
    pub clis: Vec<String>,
    pub browser: BrowserCapability,
    pub gpu: Option<String>,
    pub has_shell: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_gb: Option<u32>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct BrowserCapability {
    pub available: bool,
    pub browsers: Vec<String>,
    pub cdp_port: Option<u16>,
}

fn executable(path: &Path) -> bool {
    let Ok(meta) = path.metadata() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    meta.is_file()
}

// Pure OS metadata only (no subprocesses): logical CPU count and total RAM in GiB.
fn host_cpus() -> Option<u32> {
    std::thread::available_parallelism()
        .ok()
        .map(|n| n.get().clamp(1, u32::MAX as usize) as u32)
}

#[cfg(target_os = "macos")]
fn host_memory_gb() -> Option<u32> {
    let mut mem_bytes: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let name = b"hw.memsize\0";
    // SAFETY: `name` is NUL-terminated and `mem_bytes`/`len` are valid writable buffers.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr().cast(),
            (&mut mem_bytes as *mut u64).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && mem_bytes > 0 {
        let gib = (mem_bytes.saturating_add(1 << 29)) / (1 << 30);
        Some(gib.clamp(1, u32::MAX as u64) as u32)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn host_memory_gb() -> Option<u32> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find(|l| l.starts_with("MemTotal:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    if kb == 0 {
        return None;
    }
    let gib = (kb.saturating_add(524_288)) / 1_048_576;
    Some(gib.clamp(1, u32::MAX as u64) as u32)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn host_memory_gb() -> Option<u32> {
    None
}

// A listening socket is only a hint. Do not send a request or read browser data.
fn listening(port: u16) -> bool {
    let addr = (Ipv4Addr::LOCALHOST, port).into();
    TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_ok()
}

fn probe_with_path(
    path: &OsStr,
    applications: Option<&Path>,
    cdp_port: Option<u16>,
) -> HostCapabilities {
    let dirs: Vec<_> = env::split_paths(path)
        .filter(|dir| !dir.as_os_str().is_empty())
        .collect();
    let installed = |name: &str| {
        let file = format!("{name}{}", env::consts::EXE_SUFFIX);
        dirs.iter().any(|dir| executable(&dir.join(&file)))
    };
    let clis: Vec<String> = CLIS
        .iter()
        .filter(|name| installed(name))
        .map(|name| name.to_string())
        .collect();
    let mut browsers = Vec::new();
    if let Some(dir) = applications {
        for name in BROWSER_APPS {
            if dir.join(format!("{name}.app")).is_dir() {
                browsers.push(name.to_string());
            }
        }
    }
    browsers.extend(
        clis.iter()
            .filter(|name| BROWSER_CLIS.contains(&name.as_str()))
            .cloned(),
    );
    let gpu = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some("apple-silicon".into())
    } else if installed("nvidia-smi") {
        Some("nvidia".into())
    } else {
        None
    };
    HostCapabilities {
        os: env::consts::OS.into(),
        arch: env::consts::ARCH.into(),
        clis,
        browser: BrowserCapability {
            available: !browsers.is_empty() || cdp_port.is_some(),
            browsers,
            cdp_port,
        },
        gpu,
        has_shell: false,
        cpus: host_cpus(),
        memory_gb: host_memory_gb(),
    }
}

#[derive(Default)]
struct Cache(Option<(Instant, HostCapabilities)>);

impl Cache {
    fn get(
        &mut self,
        now: Instant,
        has_shell: bool,
        probe: impl FnOnce() -> HostCapabilities,
    ) -> HostCapabilities {
        if self
            .0
            .as_ref()
            .is_none_or(|(at, _)| now.duration_since(*at) >= TTL)
        {
            self.0 = Some((now, probe()));
        }
        // Permissions belong to this caller, never to the cached machine inventory.
        let mut result = self.0.as_ref().unwrap().1.clone();
        result.has_shell = has_shell;
        result
    }
}

// Daemons started by launchd/systemd often inherit a minimal PATH without Homebrew or user bins.
// Append standard user/Homebrew bin directories (metadata-only) so host probing matches `shell.rs`.
fn enriched_probe_path() -> OsString {
    let existing = env::var_os("PATH").unwrap_or_default();
    let mut dirs: Vec<PathBuf> = env::split_paths(&existing)
        .filter(|d| !d.as_os_str().is_empty())
        .collect();
    let mut extras = vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/opt/homebrew/sbin"),
        PathBuf::from("/usr/local/bin"),
    ];
    if let Some(home) = env::var_os("HOME").map(PathBuf::from) {
        extras.push(home.join(".local/bin"));
        extras.push(home.join(".cargo/bin"));
    }
    for dir in extras {
        if dir.is_dir() && !dirs.iter().any(|d| d == &dir) {
            dirs.push(dir);
        }
    }
    env::join_paths(dirs).unwrap_or(existing)
}

/// Run on a blocking worker in async callers, since a cache miss performs filesystem I/O.
pub fn probe_cached(has_shell: bool) -> HostCapabilities {
    static CACHE: Mutex<Cache> = Mutex::new(Cache(None));
    let mut cache = CACHE.lock().unwrap_or_else(|err| err.into_inner());
    cache.get(Instant::now(), has_shell, || {
        let path = enriched_probe_path();
        let apps = cfg!(target_os = "macos").then_some(Path::new("/Applications"));
        let port = [9222, 9223].into_iter().find(|&port| listening(port));
        probe_with_path(&path, apps, port)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn inventory_only_includes_allowlisted_executable_files_and_bundles() {
        use std::fs;
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .join(format!("probe-{}", getrandom::u64().unwrap()));
        fs::create_dir(&dir).unwrap();
        let bin = dir.join("bin");
        fs::create_dir(&bin).unwrap();
        for (name, mode) in [
            ("git", 0o100),
            ("aws", 0o600),
            ("playwright", 0o755),
            ("nvidia-smi", 0o755),
            ("unlisted", 0o755),
        ] {
            let file = bin.join(name);
            fs::write(&file, b"").unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
        }
        fs::create_dir(bin.join("gh")).unwrap();
        fs::create_dir(dir.join("Arc.app")).unwrap();
        fs::create_dir(dir.join("Unlisted.app")).unwrap();
        symlink(bin.join("git"), dir.join("chrome")).unwrap();
        symlink(bin.join("missing"), dir.join("node")).unwrap();
        let path = env::join_paths([&bin, &dir, &bin]).unwrap();
        let caps = probe_with_path(&path, Some(&dir), None);
        fs::remove_dir_all(&dir).unwrap();

        assert_eq!(caps.clis, ["git", "playwright", "chrome"]);
        assert_eq!(caps.browser.browsers, ["Arc", "playwright", "chrome"]);
        assert!(caps.browser.available);
        assert_eq!(caps.browser.cdp_port, None);
        let expected = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
            "apple-silicon"
        } else {
            "nvidia"
        };
        assert_eq!(caps.gpu.as_deref(), Some(expected));
    }

    #[test]
    fn cache_expires_after_sixty_seconds_and_never_grants_shell() {
        let mut cache = Cache::default();
        let start = Instant::now();
        let first = cache.get(start, true, || probe_with_path(OsStr::new(""), None, None));
        assert!(first.has_shell);
        assert!(first.clis.is_empty());
        assert!(!first.browser.available);
        let hit = cache.get(start + Duration::from_secs(59), false, || {
            panic!("cache miss")
        });
        assert!(!hit.has_shell);
        let refreshed = cache.get(start + Duration::from_secs(60), false, || {
            probe_with_path(OsStr::new(""), None, Some(9223))
        });
        assert!(refreshed.browser.available);
        assert_eq!(refreshed.browser.cdp_port, Some(9223));
        assert!(!refreshed.has_shell);
    }

    #[test]
    fn capability_json_round_trips_in_camel_case() {
        let caps = probe_with_path(OsStr::new(""), None, Some(9222));
        let json = serde_json::to_value(&caps).unwrap();
        assert_eq!(json["os"], env::consts::OS);
        assert_eq!(json["arch"], env::consts::ARCH);
        assert_eq!(json["hasShell"], false);
        assert_eq!(json["browser"]["cdpPort"], 9222);
        assert!(json.get("has_shell").is_none());
        assert!(json["browser"].get("cdp_port").is_none());
        assert!(json.get("memory_gb").is_none());
        assert!(json["cpus"].as_u64().is_some_and(|n| n >= 1));
        if cfg!(any(target_os = "macos", target_os = "linux")) {
            assert!(json["memoryGb"].as_u64().is_some_and(|n| n >= 1));
        }
        let decoded: HostCapabilities = serde_json::from_value(json).unwrap();
        assert_eq!(decoded.browser.cdp_port, Some(9222));
        assert_eq!(decoded.cpus, caps.cpus);
        assert_eq!(decoded.memory_gb, caps.memory_gb);
    }

    #[test]
    fn loopback_check_closes_without_sending_data() {
        use std::{io::Read, net::TcpListener};
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert!(listening(listener.local_addr().unwrap().port()));
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
    }
}
