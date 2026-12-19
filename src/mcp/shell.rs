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
// Background jobs: `exec` with `background: true` starts the command detached; `job` reads its state.
const JOB_DIR: &str = "jobs";
const JOB_ID_HEX: usize = 16;
const JOB_TAIL_DEFAULT: u64 = 16 * 1024;
const JOB_TAIL_MAX: u64 = 256 * 1024;
const JOB_KEEP_SECS: u64 = 7 * 24 * 60 * 60;
const JOB_LOG_MAX: u64 = 64 * 1024 * 1024;
const BACKGROUND_HINT: &str = "A command that needs more than 110 seconds: call exec with \"background\": true, then poll job({ id }).";

pub(crate) fn allowed(profile: &Profile) -> bool {
    profile.scope.mode == AccessMode::MyLoop && !profile.expired()
}

pub(crate) fn is_tool(name: &str) -> bool {
    matches!(name, "exec" | "read_file" | "write_file" | "job" | "stop_job")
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
                        "description": "Optional timeout in seconds (1-110, default 60). For a longer command use background."
                    },
                    "background": {
                        "type": "boolean",
                        "default": false,
                        "description": "Start the command detached and return { jobId } at once. No time limit. Read its state and output with job({ id })."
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
    actions.push(json!({
        "name": "job",
        "title": "Check background job",
        "description": "State of a command started with exec background: true: running or exited, the exit code, and the last bytes of its output.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "minLength": JOB_ID_HEX, "maxLength": JOB_ID_HEX, "description": "The jobId that exec returned."},
                "tailBytes": {"type": "integer", "minimum": 0, "maximum": JOB_TAIL_MAX, "default": JOB_TAIL_DEFAULT, "description": "How much of the end of the output to return (default 16 KiB, max 256 KiB)."}
            },
            "required": ["id"],
            "additionalProperties": false
        },
        "annotations": {"title": "Check background job", "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}
    }));
    actions.push(json!({
        "name": "stop_job",
        "title": "Stop background job",
        "description": "Stop a command started with exec background: true (kills its whole process group).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "minLength": JOB_ID_HEX, "maxLength": JOB_ID_HEX, "description": "The jobId that exec returned."}
            },
            "required": ["id"],
            "additionalProperties": false
        },
        "annotations": {"title": "Stop background job", "readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false}
    }));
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
        instructions: "Full owner access on this computer. Use exec to run any shell command (works on macOS and Linux, including open -a, shortcuts, git, brew, python, node, and loop add; a command over 110 seconds: exec with background true, then job), read_file to inspect files cleanly, and write_file to create or update files without shell quoting issues.".into(),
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
                    matches!(k.as_str(), "command" | "cwd" | "timeoutSecs" | "background"),
                    "Unexpected argument \"{k}\" for exec. It takes command, cwd, timeoutSecs and background."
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
                    "\"timeoutSecs\" must be between 1 and {MAX_TIMEOUT_SECS}. {BACKGROUND_HINT}"
                );
            }
            if let Some(v) = obj.get("background") {
                ensure!(v.is_boolean(), "\"background\" must be a boolean.");
                ensure!(
                    v != &Value::Bool(true) || obj.get("timeoutSecs").is_none(),
                    "A background command has no timeout. Omit \"timeoutSecs\" and stop it with stop_job."
                );
            }
        }
        "job" | "stop_job" => {
            for k in obj.keys() {
                ensure!(
                    k == "id" || (name == "job" && k == "tailBytes"),
                    "Unexpected argument \"{k}\" for {name}."
                );
            }
            let id = obj.get("id").and_then(Value::as_str).unwrap_or("");
            ensure!(
                valid_job_id(id),
                "\"id\" must be the jobId that exec returned with background: true."
            );
            if let Some(v) = obj.get("tailBytes") {
                ensure!(
                    v.as_u64().is_some_and(|n| n <= JOB_TAIL_MAX),
                    "\"tailBytes\" must be between 0 and {JOB_TAIL_MAX}."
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
            "Unknown action \"{name}\" on \"Computer\". Available actions: exec, read_file, write_file, job, stop_job."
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

async fn run_exec(root: &Path, home: &Path, args: &Value) -> Result<Value> {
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
    if args["background"] == true {
        return start_job(root, home, command, &work_dir).await;
    }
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

    let mut result = json!({
        "ok": exit_code == 0 && !timed_out,
        "exitCode": exit_code,
        "timedOut": timed_out,
        "truncated": out_trunc || err_trunc,
        "stdout": String::from_utf8_lossy(&out_bytes),
        "stderr": String::from_utf8_lossy(&err_bytes),
    });
    if timed_out {
        result["hint"] = json!(format!(
            "Loop stopped the command after {timeout_secs} seconds. {BACKGROUND_HINT}"
        ));
    }
    Ok(result)
}

fn valid_job_id(id: &str) -> bool {
    id.len() == JOB_ID_HEX && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn job_file(root: &Path, id: &str, ext: &str) -> PathBuf {
    root.join(JOB_DIR).join(format!("{id}.{ext}"))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn process_alive(pid: u64) -> bool {
    #[cfg(unix)]
    {
        if pid == 0 || pid > i32::MAX as u64 {
            return false;
        }
        // Signal 0 checks that the process exists. EPERM also means that it exists.
        let alive = unsafe { libc::kill(pid as i32, 0) } == 0;
        alive || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Removes the files of jobs that have not written for a week. Best effort.
fn prune_jobs(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age.as_secs() > JOB_KEEP_SECS);
        if old {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// `exec` with `background: true`: the command runs in its own process group with no time limit. Its output
/// goes to a private log, and the wrapper shell writes the exit code when the command ends, so the state is
/// still there after Loop restarts.
async fn start_job(root: &Path, home: &Path, command: &str, work_dir: &Path) -> Result<Value> {
    let dir = root.join(JOB_DIR);
    loop_pipe::sys::ensure_private_dir(&dir)?;
    prune_jobs(&dir);
    let mut raw = [0u8; JOB_ID_HEX / 2];
    getrandom::fill(&mut raw).map_err(|e| anyhow!("OS CSPRNG failed: {e}"))?;
    let id: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let log = job_file(root, &id, "log");
    let exit = job_file(root, &id, "exit");
    drop(loop_pipe::sys::open_private_append(&log)?);

    let mut cmd = tokio::process::Command::new("/bin/sh");
    cmd.args([
        "-c",
        // The log keeps the first JOB_LOG_MAX bytes; the rest is read and dropped, so a command that prints
        // without end never fills the disk and never stops on a closed pipe. The exit code is the command's own.
        "{ /bin/sh -c \"$1\" 2>&1; echo \"$?\" > \"$3.tmp\"; } | { head -c \"$4\" >> \"$2\"; cat > /dev/null; }; mv \"$3.tmp\" \"$3\"",
        "loop-job",
        command,
    ])
    .arg(&log)
    .arg(&exit)
    .arg(JOB_LOG_MAX.to_string())
    .current_dir(work_dir)
    .env("PATH", enriched_path(home))
    .env("HOME", home)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    #[cfg(unix)]
    cmd.process_group(0);
    let mut child = cmd
        .spawn()
        .with_context(|| "Failed to start /bin/sh on this computer")?;
    let pid = child.id().unwrap_or(0);
    // Reap the wrapper when it ends, so it never stays as a zombie.
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
    let meta = json!({
        "id": id,
        "pid": pid,
        "command": command.chars().take(500).collect::<String>(),
        "cwd": work_dir.display().to_string(),
        "startedAt": unix_now(),
    });
    std::fs::write(job_file(root, &id, "json"), serde_json::to_vec(&meta)?)?;
    let _ = loop_pipe::sys::set_private_file_mode(&job_file(root, &id, "json"));
    Ok(json!({
        "ok": true,
        "background": true,
        "jobId": id,
        "pid": pid,
        "state": "running",
        "hint": format!("Started. Read its state and output with job({{ \"id\": \"{id}\" }}); stop it with stop_job."),
    }))
}

fn read_job_meta(root: &Path, id: &str) -> Result<Value> {
    let raw = std::fs::read(job_file(root, id, "json")).map_err(|_| {
        anyhow!("No background job \"{id}\" on this computer. Loop keeps a job for 7 days after its last output.")
    })?;
    Ok(serde_json::from_slice(&raw)?)
}

fn job_exit_code(root: &Path, id: &str) -> Option<i64> {
    std::fs::read_to_string(job_file(root, id, "exit"))
        .ok()
        .and_then(|text| text.trim().parse().ok())
}

async fn run_job(root: &Path, args: &Value) -> Result<Value> {
    let id = args["id"].as_str().context("Missing id")?;
    let meta = read_job_meta(root, id)?;
    let exit_code = job_exit_code(root, id);
    let state = match exit_code {
        Some(_) => "exited",
        None if process_alive(meta["pid"].as_u64().unwrap_or(0)) => "running",
        // Killed from outside, or the computer restarted: there is no exit code.
        None => "lost",
    };
    let want = args["tailBytes"].as_u64().unwrap_or(JOB_TAIL_DEFAULT);
    let log = job_file(root, id, "log");
    let log_bytes = std::fs::metadata(&log).map(|m| m.len()).unwrap_or(0);
    let mut tail = Vec::new();
    if want > 0 && log_bytes > 0 {
        use tokio::io::AsyncSeekExt;
        let mut file = tokio::fs::File::open(&log).await?;
        file.seek(std::io::SeekFrom::Start(log_bytes.saturating_sub(want)))
            .await?;
        file.take(want).read_to_end(&mut tail).await?;
    }
    let started = meta["startedAt"].as_u64().unwrap_or(0);
    let mut out = json!({
        "ok": state != "lost" && exit_code.unwrap_or(0) == 0,
        "jobId": id,
        "state": state,
        "exitCode": exit_code,
        "command": meta["command"],
        "runningSecs": if state == "running" { json!(unix_now().saturating_sub(started)) } else { Value::Null },
        "logBytes": log_bytes,
        "logFull": log_bytes >= JOB_LOG_MAX,
        "truncated": log_bytes > tail.len() as u64,
        "tail": String::from_utf8_lossy(&tail),
    });
    if log_bytes >= JOB_LOG_MAX {
        out["logNote"] = json!("The log holds the first 64 MiB of output; later output was dropped. The command itself goes on.");
    }
    if state == "running" {
        out["hint"] = json!("Still running. Call job again later; do not start the command a second time.");
    } else if state == "lost" {
        out["error"] = json!("The job ended with no exit code (it was killed, or this computer restarted).");
    }
    Ok(out)
}

async fn run_stop_job(root: &Path, args: &Value) -> Result<Value> {
    let id = args["id"].as_str().context("Missing id")?;
    let meta = read_job_meta(root, id)?;
    if let Some(code) = job_exit_code(root, id) {
        return Ok(json!({"ok": true, "jobId": id, "state": "exited", "exitCode": code, "stopped": false}));
    }
    let pid = meta["pid"].as_u64().unwrap_or(0);
    let was_running = process_alive(pid);
    if was_running {
        kill_process_group(u32::try_from(pid).ok());
        // 137 = killed (128 + SIGKILL), so a later job() reads "exited" and not "lost".
        let _ = std::fs::write(job_file(root, id, "exit"), "137\n");
    }
    Ok(json!({"ok": true, "jobId": id, "state": if was_running { "stopped" } else { "lost" }, "exitCode": if was_running { json!(137) } else { Value::Null }, "stopped": was_running}))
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
        "exec" => run_exec(root, &home, args).await,
        "job" => run_job(root, args).await,
        "stop_job" => run_stop_job(root, args).await,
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn background_exec_returns_a_job_that_reports_exit_code_and_output() {
        let root = std::env::temp_dir().join(format!("loop-jobs-{}", getrandom::u64().unwrap()));
        std::fs::create_dir_all(&root).unwrap();
        let home = std::env::temp_dir();
        let started = run_exec(&root, &home, &json!({"command": "echo hello; exit 3", "background": true}))
            .await
            .unwrap();
        let id = started["jobId"].as_str().unwrap().to_owned();
        assert!(valid_job_id(&id));
        let mut state = json!({});
        for _ in 0..100 {
            state = run_job(&root, &json!({"id": id})).await.unwrap();
            if state["state"] == "exited" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(state["state"], "exited");
        assert_eq!(state["exitCode"], 3);
        assert_eq!(state["ok"], false);
        assert_eq!(state["tail"], "hello\n");

        let long = run_exec(&root, &home, &json!({"command": "sleep 30", "background": true}))
            .await
            .unwrap();
        let long_id = long["jobId"].as_str().unwrap();
        assert_eq!(run_job(&root, &json!({"id": long_id})).await.unwrap()["state"], "running");
        assert_eq!(run_stop_job(&root, &json!({"id": long_id})).await.unwrap()["stopped"], true);
        assert_eq!(run_job(&root, &json!({"id": long_id})).await.unwrap()["exitCode"], 137);

        // Output goes through the cap pipe and the exit code is still the command's own.
        let noisy = run_exec(&root, &home, &json!({"command": "head -c 200000 /dev/zero | tr '\\0' 'x'; exit 7", "background": true}))
            .await
            .unwrap();
        let noisy_id = noisy["jobId"].as_str().unwrap().to_owned();
        let mut done = json!({});
        for _ in 0..100 {
            done = run_job(&root, &json!({"id": noisy_id, "tailBytes": 4})).await.unwrap();
            if done["state"] == "exited" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(done["exitCode"], 7);
        assert_eq!(done["logBytes"], 200000);
        assert_eq!(done["tail"], "xxxx");

        assert!(!valid_job_id("../../etc/passwd"));
        assert!(run_job(&root, &json!({"id": "0000000000000000"})).await.is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
