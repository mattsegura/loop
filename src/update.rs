// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, ensure, Context, Result};
use loop_pipe::identity::{hex_encode, random_bytes, sha256_hex};
use semver::Version;
use serde::Deserialize;
use serde_json::json;

const LATEST: &str = "https://api.github.com/repos/mattsegura/loop/releases/latest";
const SKILL: &[u8] = include_bytes!("../skills/loop/SKILL.md");

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    digest: Option<String>,
}

fn fetch(url: &str, limit: usize) -> Result<Vec<u8>> {
    let output = Command::new("curl")
        .args([
            "-q",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "-fsSL",
            "--connect-timeout",
            "10",
            "--max-time",
            "120",
            "--max-filesize",
        ])
        .arg(limit.to_string())
        .arg(url)
        .stdin(Stdio::null())
        .output()
        .context("curl is required to download Loop releases")?;
    ensure!(
        output.status.success(),
        "GitHub download failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    ensure!(
        !output.stdout.is_empty() && output.stdout.len() <= limit,
        "Unexpected download size"
    );
    Ok(output.stdout)
}

impl Release {
    fn version(&self) -> Result<Version> {
        let version = Version::parse(
            self.tag_name
                .strip_prefix('v')
                .context("Invalid release tag")?,
        )?;
        ensure!(
            !self.draft && !self.prerelease && version.pre.is_empty() && version.build.is_empty(),
            "Expected a stable Loop release"
        );
        Ok(version)
    }

    fn download(&self, name: &str, limit: usize) -> Result<Vec<u8>> {
        let digest = self
            .assets
            .iter()
            .find(|a| a.name == name)
            .and_then(|a| a.digest.as_deref())
            .and_then(|d| d.strip_prefix("sha256:"))
            .with_context(|| format!("Missing GitHub SHA-256 digest for {name}"))?;
        let bytes = fetch(
            &format!(
                "https://github.com/mattsegura/loop/releases/download/{}/{name}",
                self.tag_name
            ),
            limit,
        )?;
        verify(&bytes, digest)?;
        Ok(bytes)
    }
}

fn verify(bytes: &[u8], digest: &str) -> Result<()> {
    ensure!(sha256_hex(bytes) == digest, "Release SHA-256 mismatch");
    Ok(())
}

fn artifact() -> Result<String> {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        "linux" => "linux",
        _ => bail!("Unsupported operating system"),
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x64",
        _ => bail!("Unsupported architecture"),
    };
    Ok(format!("loop-{os}-{arch}"))
}

// Write beside the destination so rename is atomic, even on multi-volume systems.
fn replace(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let temp = path.with_file_name(format!(
        ".loop-update-{}",
        hex_encode(&random_bytes::<16>()?)
    ));
    let mut file = File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn managed_path(home: &Path, exe: &Path) -> Result<PathBuf> {
    if exe.components().any(|c| c.as_os_str() == "Cellar") {
        bail!("Homebrew installation. Run brew upgrade mattsegura/tap/loop");
    }
    let bin = std::env::var_os("LOOP_BIN_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local/bin"));
    let path = bin.join("loop");
    ensure!(path.canonicalize().ok().as_deref()==Some(exe) && !path.is_symlink(),
        "Use the original package manager, or set LOOP_BIN_DIR to the directory of your standalone loop binary");
    Ok(path)
}

fn refresh_skill(home: &Path, release: &Release) -> Result<&'static str> {
    let path = home.join(".agents/skills/loop/SKILL.md");
    if std::env::var("LOOP_NO_SKILL").as_deref() == Ok("1")
        || !path.exists()
        || path.is_symlink()
        || path.parent().unwrap().is_symlink()
        || fs::read(&path)? != SKILL
    {
        return Ok("preserved");
    }
    let bytes = release.download("SKILL.md", 1024 * 1024)?;
    replace(&path, &bytes, 0o644)?;
    Ok("updated")
}

fn update(check: bool, json_mode: bool) -> Result<i32> {
    let exe = std::env::current_exe()?.canonicalize()?;
    let original = fs::metadata(&exe)?;
    let release: Release = serde_json::from_slice(&fetch(LATEST, 2 * 1024 * 1024)?)?;
    let latest = release.version()?;
    let current = Version::parse(super::VERSION)?;
    let available = latest > current;
    let mut skill = "unchanged";
    let status = if !available {
        if latest == current {
            "current"
        } else {
            "ahead"
        }
    } else if check {
        "available"
    } else {
        let home = PathBuf::from(std::env::var_os("HOME").context("HOME is unset")?);
        let path = managed_path(&home, &exe)?;
        let lock = File::open(&path)?;
        lock.try_lock().context("Another update is in progress")?;
        let meta = lock.metadata()?;
        ensure!(
            (meta.dev(), meta.ino()) == (original.dev(), original.ino()),
            "Loop changed during update. Check the installed version"
        );
        let bytes = release.download(&artifact()?, 128 * 1024 * 1024)?;
        replace(&path, &bytes, 0o755)?;
        skill = refresh_skill(&home, &release).unwrap_or("failed");
        "updated"
    };
    let message = match status {
        "current" => format!("Loop {current} is up to date."),
        "ahead" => format!("Loop {current} is newer than the latest release ({latest}). Keeping it."),
        "available" => format!("Loop {latest} is available (installed {current}). Run loop update."),
        _ => format!("Updated Loop {current} → {latest}. Restart any running Loop daemon when convenient with loop down && loop up."),
    };
    if json_mode {
        super::print_json(
            &json!({"ok":true,"status":status,"currentVersion":if status=="updated" {latest.to_string()} else {current.to_string()},"latestVersion":latest.to_string(),"updateAvailable":status=="available","skill":skill,"message":message}),
        );
    } else {
        println!("{message}");
        if skill == "failed" {
            eprintln!("The CLI updated but the bundled skill could not be refreshed.");
        }
    }
    Ok(0)
}

pub fn run(args: &[String], json_mode: bool) -> Result<i32> {
    let check = match args {
        [] => false,
        [flag] if flag == "--check" => true,
        _ => bail!("Usage: loop update [--check]"),
    };
    update(check, json_mode).context("Update failed")
}
