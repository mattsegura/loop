// SPDX-License-Identifier: AGPL-3.0-only
//! Owner-only full computer primitives (`exec`, `read_file`, `write_file`).
//! Available only when the caller's profile has unrestricted `MyLoop` access.
//! Never exposed to peers, invitations, guests, or `Selected`-access agents.
use super::actions::HostedApp;
use crate::profiles::{AccessMode, Profile};
use anyhow::{anyhow, bail, ensure, Context, Result};
use loop_pipe::audit::AuditContext;
use loop_pipe::sys::kill_process_group;
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::io::AsyncReadExt;

pub(crate) const CONNECTION: &str = "loop_core";
const MAX_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_FILE_BYTES: usize = 256 * 1024;
const MAX_WRITE_BYTES: usize = 512 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 60;
const MAX_TIMEOUT_SECS: u64 = 110;

pub(crate) fn allowed(profile: &Profile) -> bool {
    profile.scope.mode == AccessMode::MyLoop && !profile.expired()
}

pub(crate) fn is_tool(name: &str) -> bool {
    matches!(name, "exec" | "read_file" | "write_file")
}

pub(crate) fn catalog() -> Vec<Value> {
    let mut actions = vec![
        json!({
            "name": "exec",
            "title": "Run command",
            "description": "Execute a shell command directly on this computer with your user environment (macOS and Linux). Use for running CLIs, scripts, git, brew, open -a, shortcuts, or loop add.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 32768,
                        "description": "Shell command to execute via /bin/sh -c."
                    },
                    "cwd": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 4096,
                        "description": "Optional working directory (supports ~). Defaults to the home directory."
                    },
                    "timeoutSecs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": MAX_TIMEOUT_SECS,
                        "default": DEFAULT_TIMEOUT_SECS,
                        "description": "Optional timeout in seconds (1-110, default 60)."
                    }
                },
                "required": ["command"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Run command",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            }
        }),
        json!({
            "name": "read_file",
            "title": "Read file",
            "description": "Read a text file on this computer (supports ~ and relative paths from home, optional line range, up to 256 KiB).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 4096,
                        "description": "File path (absolute, ~/..., or relative to home directory)."
                    },
                    "startLine": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional 1-based inclusive start line."
                    },
                    "endLine": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional 1-based inclusive end line."
                    }
                },
                "required": ["path"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Read file",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "write_file",
            "title": "Write file",
            "description": "Create, overwrite, or append to a file on this computer (auto-creates parent directories).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 4096,
                        "description": "File path (absolute, ~/..., or relative to home directory)."
                    },
                    "content": {
                        "type": "string",
                        "maxLength": MAX_WRITE_BYTES,
                        "description": "Text content to write (max 512 KiB)."
                    },
                    "append": {
                        "type": "boolean",
                        "default": false,
                        "description": "If true, append to the end of the file instead of overwriting."
                    }
                },
                "required": ["path", "content"],
                "additionalProperties": false
            },
            "annotations": {
                "title": "Write file",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": false
            }
        }),
    ];
    for action in &mut actions {
        action["outputSchema"] = json!({
            "type":"object",
            "properties":{
                "status":{"type":"string","enum":["completed","stopped","uncertain"]},
                "code":{"type":"string"},
                "nextStep":{"type":["string","null"]}
            },
            "required":["status","code","nextStep"]
        });
    }
    actions
}

pub(crate) fn hosted_app() -> HostedApp {
    HostedApp {
        conn_id: CONNECTION.into(),
        app_id: CONNECTION.into(),
        name: "Computer".into(),
        description: "Full owner access to run commands and read or write files on this computer."
            .into(),
        instructions: "Full owner access on this computer. Use exec to run any shell command (works on macOS and Linux, including open -a, shortcuts, git, brew, python, node, and loop add), read_file to inspect files cleanly, and write_file to create or update files without shell quoting issues.".into(),
        kind: "computer".into(),
        cloud_kind: "program",
        allow_args: false,
        subcommands: vec![],
        ready: true,
        reason: None,
        tools: catalog(),
    }
}

pub(crate) fn validate(profile: &Profile, name: &str, args: &Value) -> Result<()> {
    ensure!(
        allowed(profile),
        super::RunFailure::Access
    );
    let obj = args
        .as_object()
        .ok_or_else(|| anyhow!("Arguments must be a JSON object."))?;
    match name {
        "exec" => {
            for k in obj.keys() {
                ensure!(
                    matches!(k.as_str(), "command" | "cwd" | "timeoutSecs"),
                    "Unexpected argument \"{k}\" for exec."
                );
            }
            let cmd = obj
                .get("command")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("\"command\" must be a non-empty string."))?;
            ensure!(
                !cmd.trim().is_empty() && cmd.len() <= 32768 && !cmd.contains('\0'),
                "\"command\" must be 1..=32768 characters with no NUL bytes."
            );
            if let Some(v) = obj.get("cwd") {
                let cwd = v
                    .as_str()
                    .ok_or_else(|| anyhow!("\"cwd\" must be a string."))?;
                ensure!(
                    !cwd.trim().is_empty() && cwd.len() <= 4096 && !cwd.contains('\0'),
                    "\"cwd\" must be a valid path."
                );
            }
            if let Some(v) = obj.get("timeoutSecs") {
                let secs = v
                    .as_u64()
                    .ok_or_else(|| anyhow!("\"timeoutSecs\" must be a positive integer."))?;
                ensure!(
                    (1..=MAX_TIMEOUT_SECS).contains(&secs),
                    "\"timeoutSecs\" must be between 1 and {MAX_TIMEOUT_SECS}."
                );
            }
        }
        "read_file" => {
            for k in obj.keys() {
                ensure!(
                    matches!(k.as_str(), "path" | "startLine" | "endLine"),
                    "Unexpected argument \"{k}\" for read_file."
                );
            }
            let path = obj
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("\"path\" must be a non-empty string."))?;
            ensure!(
                !path.trim().is_empty() && path.len() <= 4096 && !path.contains('\0'),
                "\"path\" must be a valid file path."
            );
            let start = match obj.get("startLine") {
                None => None,
                Some(v) => {
                    let n = v
                        .as_u64()
                        .ok_or_else(|| anyhow!("\"startLine\" must be a positive integer."))?;
                    ensure!(n >= 1, "\"startLine\" must be >= 1.");
                    Some(n)
                }
            };
            let end = match obj.get("endLine") {
                None => None,
                Some(v) => {
                    let n = v
                        .as_u64()
                        .ok_or_else(|| anyhow!("\"endLine\" must be a positive integer."))?;
                    ensure!(n >= 1, "\"endLine\" must be >= 1.");
                    Some(n)
                }
            };
            if let (Some(s), Some(e)) = (start, end) {
                ensure!(e >= s, "\"endLine\" must be >= \"startLine\".");
            }
        }
        "write_file" => {
            for k in obj.keys() {
                ensure!(
                    matches!(k.as_str(), "path" | "content" | "append"),
                    "Unexpected argument \"{k}\" for write_file."
                );
            }
            let path = obj
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("\"path\" must be a non-empty string."))?;
            ensure!(
                !path.trim().is_empty() && path.len() <= 4096 && !path.contains('\0'),
                "\"path\" must be a valid file path."
            );
            let content = obj
                .get("content")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("\"content\" must be a string."))?;
            ensure!(
                content.len() <= MAX_WRITE_BYTES,
                "\"content\" exceeds the 512 KiB limit."
            );
            if let Some(v) = obj.get("append") {
                ensure!(v.is_boolean(), "\"append\" must be a boolean.");
            }
        }
        _ => bail!(
            "Unknown action \"{name}\" on \"Computer\". Available actions: exec, read_file, write_file."
        ),
    }
    Ok(())
}

fn resolve_path(home: &Path, raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        return home.join(rest);
    }
    let p = PathBuf::from(trimmed);
    if p.is_absolute() {
        p
    } else {
        home.join(p)
    }
}

fn enriched_path(home: &Path) -> String {
    let existing = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin:/usr/sbin:/sbin".into());
    let mut parts: Vec<String> = existing
        .split(':')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let extras = [
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/opt/homebrew/sbin"),
        PathBuf::from("/usr/local/bin"),
        home.join(".local/bin"),
        home.join(".cargo/bin"),
    ];
    for dir in extras {
        if dir.is_dir() {
            if let Some(s) = dir.to_str() {
                if !parts.iter().any(|p| p == s) {
                    parts.push(s.to_owned());
                }
            }
        }
    }
    parts.join(":")
}

async fn read_capped(mut reader: impl tokio::io::AsyncRead + Unpin, cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let rem = cap.saturating_sub(out.len());
                if rem == 0 {
                    truncated = true;
                } else {
                    let take = n.min(rem);
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                }
            }
        }
    }
    (out, truncated)
}

async fn run_exec(home: &Path, args: &Value) -> Result<Value> {
    let command = args["command"].as_str().context("Missing command")?;
    let work_dir = match args["cwd"].as_str() {
        Some(raw) => resolve_path(home, raw),
        None => home.to_path_buf(),
    };
    ensure!(
        work_dir.is_dir(),
        "Working directory does not exist: {}",
        work_dir.display()
    );
    let timeout_secs = args["timeoutSecs"].as_u64().unwrap_or(DEFAULT_TIMEOUT_SECS);

    let mut cmd = tokio::process::Command::new("/bin/sh");
    cmd.args(["-c", command])
        .current_dir(&work_dir)
        .env("PATH", enriched_path(home))
        .env("HOME", home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);

    let mut child = cmd
        .spawn()
        .with_context(|| "Failed to start /bin/sh on this computer")?;
    let child_pid = child.id();
    let stdout = child.stdout.take().context("Missing stdout")?;
    let stderr = child.stderr.take().context("Missing stderr")?;
    let out_task = tokio::spawn(read_capped(stdout, MAX_OUTPUT_BYTES));
    let err_task = tokio::spawn(read_capped(stderr, MAX_OUTPUT_BYTES));

    let (exit_code, timed_out) =
        match tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait()).await {
            Ok(Ok(status)) => (status.code().unwrap_or(1), false),
            Ok(Err(e)) => {
                kill_process_group(child_pid);
                return Err(anyhow!(e).context(super::RunFailure::Unknown));
            }
            Err(_) => {
                kill_process_group(child_pid);
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                (124, true)
            }
        };

    let (out_bytes, out_trunc) = tokio::time::timeout(Duration::from_secs(2), out_task)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();
    let (err_bytes, err_trunc) = tokio::time::timeout(Duration::from_secs(2), err_task)
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();

    Ok(json!({
        "ok": exit_code == 0 && !timed_out,
        "exitCode": exit_code,
        "timedOut": timed_out,
        "truncated": out_trunc || err_trunc,
        "stdout": String::from_utf8_lossy(&out_bytes),
        "stderr": String::from_utf8_lossy(&err_bytes),
    }))
}

async fn run_read_file(home: &Path, args: &Value) -> Result<Value> {
    let raw_path = args["path"].as_str().context("Missing path")?;
    let path = resolve_path(home, raw_path);
    let meta = tokio::fs::metadata(&path)
        .await
        .with_context(|| format!("Cannot access \"{}\"", path.display()))?;
    ensure!(meta.is_file(), "\"{}\" is not a regular file.", path.display());

    let file = tokio::fs::File::open(&path)
        .await
        .with_context(|| format!("Cannot open \"{}\"", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .await?;
    let truncated = bytes.len() > MAX_FILE_BYTES;
    if truncated {
        bytes.truncate(MAX_FILE_BYTES);
    }
    let full = String::from_utf8_lossy(&bytes);
    let start_line = args["startLine"].as_u64().map(|n| n as usize);
    let end_line = args["endLine"].as_u64().map(|n| n as usize);
    let content = if start_line.is_some() || end_line.is_some() {
        let lines: Vec<&str> = full.lines().collect();
        let s = start_line.unwrap_or(1).saturating_sub(1).min(lines.len());
        let e = end_line.unwrap_or(lines.len()).min(lines.len());
        if s >= e {
            String::new()
        } else {
            lines[s..e].join("\n")
        }
    } else {
        full.into_owned()
    };
    Ok(json!({
        "ok": true,
        "path": path.display().to_string(),
        "content": content,
        "truncated": truncated,
    }))
}

// Verify the new bytes, including the final length, without returning file
// contents. For an append only the newly written range is checked.
async fn read_back_write(path: &Path, offset: u64, expected: &[u8]) -> Result<()> {
    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let meta = tokio::fs::symlink_metadata(path).await?;
    ensure!(meta.is_file() && meta.len() == offset.saturating_add(expected.len() as u64),
        "The file length changed");
    let mut options = tokio::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = options.open(path).await?;
    file.seek(std::io::SeekFrom::Start(offset)).await?;
    let mut bytes = Vec::new();
    file.take(expected.len() as u64 + 1).read_to_end(&mut bytes).await?;
    ensure!(bytes == expected, "The written content changed");
    Ok(())
}

async fn run_write_file(home: &Path, args: &Value) -> Result<Value> {
    let raw_path = args["path"].as_str().context("Missing path")?;
    let content = args["content"].as_str().context("Missing content")?;
    let append = args["append"].as_bool().unwrap_or(false);
    let path = resolve_path(home, raw_path);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("Cannot create directory \"{}\"", parent.display()))?;
        }
    }
    let mut offset = 0;
    if append {
        use tokio::io::AsyncWriteExt;
        let mut f = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .await
            .with_context(|| format!("Cannot open \"{}\" for append", path.display()))?;
        offset = f.metadata().await?.len();
        f.write_all(content.as_bytes()).await.context(super::RunFailure::Unknown)?;
        f.flush().await.context(super::RunFailure::Unknown)?;
    } else {
        tokio::fs::write(&path, content.as_bytes())
            .await
            .context(super::RunFailure::Unknown)?;
    }
    read_back_write(&path, offset, content.as_bytes())
        .await
        .context(super::RunFailure::Unknown)?;
    Ok(json!({
        "ok": true,
        "path": path.display().to_string(),
        "bytesWritten": content.len(),
        "append": append,
        "verification": {"verified": true, "method":"read_back", "offset":offset,
            "scope":if append {"appended_bytes"} else {"file"}},
    }))
}

pub(crate) async fn execute(root: &Path, agent: &str, name: &str, args: &Value) -> Result<Value> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .context("No home directory")?;
    let audit = AuditContext {
        data_dir: root.into(),
        caller: format!("agent:{agent}"),
        caller_id: None,
        app: CONNECTION.into(),
        kind: "computer".into(),
    };
    let result = match name {
        "exec" => run_exec(&home, args).await,
        "read_file" => run_read_file(&home, args).await,
        "write_file" => run_write_file(&home, args).await,
        _ => Err(anyhow!("Unknown computer action \"{name}\"")),
    };
    let outcome = super::run_outcome(result);
    audit.record(
        Some(name),
        if outcome["ok"] == true { "allowed" } else { "error" },
        None,
    );
    Ok(outcome)
}
