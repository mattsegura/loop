// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// User-level auto-start on login (macOS LaunchAgent / Linux systemd --user).
// Pure std, zero external dependencies.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};
use loop_pipe::identity::{default_data_dir, sha256_hex};
use serde_json::{json, Value};

fn is_default_dir(data_dir: &Path) -> bool {
    let def = default_data_dir();
    let a = data_dir.canonicalize().unwrap_or_else(|_| data_dir.to_path_buf());
    let b = def.canonicalize().unwrap_or(def);
    a == b
}

fn dir_suffix(data_dir: &Path) -> Option<String> {
    if is_default_dir(data_dir) {
        None
    } else {
        let abs = data_dir
            .canonicalize()
            .unwrap_or_else(|_| data_dir.to_path_buf());
        let hex = sha256_hex(abs.to_string_lossy().as_bytes());
        Some(hex[..8].to_string())
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::fs;
    use std::process::Command;

    use anyhow::Context;
    use loop_pipe::identity::atomic_write_private;

    fn xml_escape(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    }

    fn label(data_dir: &Path) -> String {
        match dir_suffix(data_dir) {
            None => "sh.useloop.loop".to_string(),
            Some(s) => format!("sh.useloop.loop.{s}"),
        }
    }

    fn plist_path(data_dir: &Path) -> Result<PathBuf> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| anyhow!("HOME is not set"))?;
        Ok(home
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{}.plist", label(data_dir))))
    }

    fn gui_domain() -> Result<String> {
        let out = Command::new("id")
            .arg("-u")
            .output()
            .context("Could not determine current user ID")?;
        if !out.status.success() {
            return Err(anyhow!("Could not determine current user ID"));
        }
        let uid = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok(format!("gui/{uid}"))
    }

    pub fn status(data_dir: &Path) -> Result<Value> {
        let path = plist_path(data_dir)?;
        let enabled = path.exists();
        Ok(json!({
            "ok": true,
            "platform": "macos",
            "enabled": enabled,
            "label": label(data_dir),
            "path": path.to_string_lossy(),
        }))
    }

    pub fn enable(data_dir: &Path) -> Result<Value> {
        let path = plist_path(data_dir)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create {}", parent.display()))?;
        }
        let exe = std::env::current_exe()?
            .canonicalize()
            .or_else(|_| std::env::current_exe())?;
        let abs_dir = data_dir
            .canonicalize()
            .unwrap_or_else(|_| data_dir.to_path_buf());
        let log_file = abs_dir.join("autostart.log");
        let lbl = label(data_dir);

        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>{}</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{}</string>\n\
    <string>--dir</string>\n\
    <string>{}</string>\n\
    <string>up</string>\n\
    <string>--foreground</string>\n\
  </array>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>KeepAlive</key>\n\
  <dict>\n\
    <key>SuccessfulExit</key>\n\
    <false/>\n\
  </dict>\n\
  <key>StandardOutPath</key>\n\
  <string>{}</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>{}</string>\n\
</dict>\n\
</plist>\n",
            xml_escape(&lbl),
            xml_escape(&exe.to_string_lossy()),
            xml_escape(&abs_dir.to_string_lossy()),
            xml_escape(&log_file.to_string_lossy()),
            xml_escape(&log_file.to_string_lossy()),
        );
        atomic_write_private(&path, plist.as_bytes())?;

        let domain = gui_domain()?;
        let _ = Command::new("launchctl")
            .args(["bootout", &domain, &path.to_string_lossy()])
            .output();
        let out = Command::new("launchctl")
            .args(["bootstrap", &domain, &path.to_string_lossy()])
            .output()
            .context("Failed to run launchctl")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(anyhow!(
                "Saved LaunchAgent at {}, but launchctl bootstrap failed: {}",
                path.display(),
                if stderr.is_empty() { "unknown error" } else { &stderr }
            ));
        }

        Ok(json!({
            "ok": true,
            "platform": "macos",
            "enabled": true,
            "label": lbl,
            "path": path.to_string_lossy(),
        }))
    }

    pub fn disable(data_dir: &Path) -> Result<Value> {
        let path = plist_path(data_dir)?;
        if let Ok(domain) = gui_domain() {
            let _ = Command::new("launchctl")
                .args(["bootout", &domain, &path.to_string_lossy()])
                .output();
        }
        if path.exists() {
            fs::remove_file(&path)
                .with_context(|| format!("Failed to remove {}", path.display()))?;
        }
        Ok(json!({
            "ok": true,
            "platform": "macos",
            "enabled": false,
            "label": label(data_dir),
            "path": path.to_string_lossy(),
        }))
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::fs;
    use std::process::Command;

    use anyhow::Context;
    use loop_pipe::identity::atomic_write_private;

    fn unit_name(data_dir: &Path) -> String {
        match dir_suffix(data_dir) {
            None => "loop.service".to_string(),
            Some(s) => format!("loop-{s}.service"),
        }
    }

    fn unit_path(data_dir: &Path) -> Result<PathBuf> {
        let base = if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            PathBuf::from(xdg)
        } else {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .ok_or_else(|| anyhow!("HOME is not set"))?;
            home.join(".config")
        };
        Ok(base.join("systemd").join("user").join(unit_name(data_dir)))
    }

    fn quote_arg(s: &str) -> String {
        let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    }

    pub fn status(data_dir: &Path) -> Result<Value> {
        let path = unit_path(data_dir)?;
        Ok(json!({
            "ok": true,
            "platform": "linux",
            "enabled": path.exists(),
            "unit": unit_name(data_dir),
            "path": path.to_string_lossy(),
        }))
    }

    pub fn enable(data_dir: &Path) -> Result<Value> {
        let path = unit_path(data_dir)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create {}", parent.display()))?;
        }
        let exe = std::env::current_exe()?
            .canonicalize()
            .or_else(|_| std::env::current_exe())?;
        let abs_dir = data_dir
            .canonicalize()
            .unwrap_or_else(|_| data_dir.to_path_buf());
        let unit = format!(
            "[Unit]\nDescription=Loop personal agent network\nAfter=network-online.target\n\n\
[Service]\nType=simple\nExecStart={} --dir {} up --foreground\nRestart=on-failure\nRestartSec=3\n\n\
[Install]\nWantedBy=default.target\n",
            quote_arg(&exe.to_string_lossy()),
            quote_arg(&abs_dir.to_string_lossy()),
        );
        atomic_write_private(&path, unit.as_bytes())?;

        let name = unit_name(data_dir);
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
        let out = Command::new("systemctl")
            .args(["--user", "enable", "--now", &name])
            .output()
            .context("Failed to run systemctl --user")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(anyhow!(
                "Saved systemd unit at {}, but systemctl failed: {}",
                path.display(),
                if stderr.is_empty() { "unknown error" } else { &stderr }
            ));
        }

        Ok(json!({
            "ok": true,
            "platform": "linux",
            "enabled": true,
            "unit": name,
            "path": path.to_string_lossy(),
        }))
    }

    pub fn disable(data_dir: &Path) -> Result<Value> {
        let path = unit_path(data_dir)?;
        let name = unit_name(data_dir);
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", &name])
            .output();
        if path.exists() {
            fs::remove_file(&path)
                .with_context(|| format!("Failed to remove {}", path.display()))?;
        }
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
        Ok(json!({
            "ok": true,
            "platform": "linux",
            "enabled": false,
            "unit": name,
            "path": path.to_string_lossy(),
        }))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod imp {
    use super::*;
    pub fn status(_data_dir: &Path) -> Result<Value> {
        Err(anyhow!("Autostart is currently supported on macOS and Linux."))
    }
    pub fn enable(_data_dir: &Path) -> Result<Value> {
        Err(anyhow!("Autostart is currently supported on macOS and Linux."))
    }
    pub fn disable(_data_dir: &Path) -> Result<Value> {
        Err(anyhow!("Autostart is currently supported on macOS and Linux."))
    }
}

pub fn enable_quiet(data_dir: &Path) -> Result<Value> {
    imp::enable(data_dir)
}

pub fn command(data_dir: &Path, args: &[String], json_mode: bool) -> Result<i32> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let res = match words.as_slice() {
        [] | ["status"] => imp::status(data_dir)?,
        ["on"] | ["enable"] | ["install"] => imp::enable(data_dir)?,
        ["off"] | ["disable"] | ["uninstall"] => imp::disable(data_dir)?,
        _ => return Err(anyhow!("Usage: loop autostart [on | off | status]")),
    };
    if json_mode {
        crate::print_json(&res);
    } else if res["enabled"] == true {
        println!("Loop will start automatically when you sign in ({}).", res["path"].as_str().unwrap_or(""));
    } else {
        println!("Loop auto-start on login is off.");
    }
    Ok(0)
}
