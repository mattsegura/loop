// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Bounded local activity log (`activity.jsonl`, 0600 permissions).
// Records caller, app, action, and outcome without storing raw payloads or secrets.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::identity::{atomic_write_private, now_unix_secs};
use crate::sys::{ensure_private_dir, set_private_file_mode};

const LOG_FILE: &str = "activity.jsonl";
const MAX_ENTRIES: usize = 2_000;
const TRIM_THRESHOLD_BYTES: u64 = 1024 * 1024;
const MAX_DETAIL_CHARS: usize = 200;

static LOG_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivityEntry {
    pub ts: u64,
    pub caller: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_id: Option<String>,
    pub app: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    pub kind: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuditContext {
    pub data_dir: PathBuf,
    pub caller: String,
    pub caller_id: Option<String>,
    pub app: String,
    pub kind: String,
}

impl AuditContext {
    pub fn record(&self, action: Option<&str>, outcome: &str, detail: Option<&str>) {
        record(
            &self.data_dir,
            ActivityEntry {
                ts: now_unix_secs(),
                caller: self.caller.clone(),
                caller_id: self.caller_id.clone(),
                app: self.app.clone(),
                action: action.map(clean_field),
                kind: self.kind.clone(),
                outcome: outcome.to_string(),
                detail: detail.map(clean_detail).filter(|s| !s.is_empty()),
            },
        );
    }
}

fn clean_field(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect::<String>()
        .trim()
        .to_string()
}

fn clean_detail(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_DETAIL_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn log_path(data_dir: &Path) -> PathBuf {
    data_dir.join(LOG_FILE)
}

/// Appends one activity entry to `data_dir/activity.jsonl` (best-effort; never panics or
/// aborts an authorized run if disk space or permissions fail).
pub fn record(data_dir: &Path, mut entry: ActivityEntry) {
    entry.caller = clean_field(&entry.caller);
    entry.app = clean_field(&entry.app);
    entry.action = entry.action.map(|a| clean_field(&a)).filter(|s| !s.is_empty());
    entry.detail = entry.detail.map(|d| clean_detail(&d)).filter(|s| !s.is_empty());

    let Ok(line) = serde_json::to_string(&entry) else {
        return;
    };
    let Ok(_guard) = LOG_LOCK.lock() else {
        return;
    };
    let _ = ensure_private_dir(data_dir);
    let path = log_path(data_dir);
    let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) else {
        return;
    };
    let _ = set_private_file_mode(&path);
    if writeln!(file, "{line}").is_err() {
        return;
    }
    if file
        .metadata()
        .is_ok_and(|m| m.len() > TRIM_THRESHOLD_BYTES)
    {
        drop(file);
        trim_locked(&path);
    }
}

fn trim_locked(path: &Path) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() <= MAX_ENTRIES {
        return;
    }
    let kept = &lines[lines.len() - MAX_ENTRIES..];
    let mut out = kept.join("\n");
    out.push('\n');
    let _ = atomic_write_private(path, out.as_bytes());
}

/// Reads recent activity entries (oldest-to-newest within the returned tail),
/// with optional case-insensitive filters on app and caller.
pub fn read_recent(
    data_dir: &Path,
    limit: usize,
    app_filter: Option<&str>,
    caller_filter: Option<&str>,
) -> Result<Vec<ActivityEntry>> {
    let cap = limit.clamp(1, MAX_ENTRIES);
    let path = log_path(data_dir);
    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err).with_context(|| format!("Cannot read {}", path.display())),
    };
    let app_q = app_filter
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let caller_q = caller_filter
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    let mut entries: Vec<ActivityEntry> = raw
        .lines()
        .filter_map(|line| serde_json::from_str::<ActivityEntry>(line).ok())
        .filter(|e| {
            let app_ok = app_q
                .as_ref()
                .is_none_or(|q| e.app.to_lowercase().contains(q));
            let caller_ok = caller_q.as_ref().is_none_or(|q| {
                e.caller.to_lowercase().contains(q)
                    || e.caller_id
                        .as_deref()
                        .is_some_and(|id| id.to_lowercase().contains(q))
            });
            app_ok && caller_ok
        })
        .collect();
    if entries.len() > cap {
        entries = entries.split_off(entries.len() - cap);
    }
    Ok(entries)
}

pub fn clear(data_dir: &Path) -> Result<()> {
    let Ok(_guard) = LOG_LOCK.lock() else {
        return Ok(());
    };
    let path = log_path(data_dir);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("Cannot clear {}", path.display())),
    }
}
