// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Two-layer default-deny whitelist:
//   1. Host-side target & command argument validation (no shell interpolation, strict bounds).
//   2. Folder-side `.loop.json` cooperative workspace filter (`allow` / `deny` glob matching).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};

use crate::identity::atomic_write_public;
use crate::state::{ExposedTarget, PeerRecord};

pub const MAX_CALLER_ARGS: usize = 64;
pub const MAX_ARG_BYTES: usize = 16 * 1024;
pub const PROJECT_SCOPE_FILE: &str = ".loop.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FolderScopeFile {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_peer: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedScope {
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_peer: Option<String>,
}

/// Simple safe glob matching supporting `*` and `?` (case-insensitive).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.trim().to_lowercase().chars().collect();
    let t: Vec<char> = text.trim().to_lowercase().chars().collect();
    if p.is_empty() {
        return false;
    }
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Checks if a peer may access a target inbound (enforces `status == Allowed`,
/// `--only` allowlists, and `full_access` for `shell`).
pub fn peer_may_access_target(peer: &PeerRecord, target: &ExposedTarget) -> bool {
    if !peer.allows_inbound() {
        return false;
    }
    if target.requires_full_access() && !peer.full_access {
        return false;
    }
    let target_name = target.name();
    match &peer.allow_targets {
        None => true,
        Some(patterns) => {
            if patterns.is_empty() {
                return false;
            }
            patterns.iter().any(|pat| {
                let p = pat.trim();
                p == "*" || glob_match(p, target_name)
            })
        }
    }
}

/// Walks up from `cwd` to locate `.loop.json`, falling back to no folder restriction.
/// Refuses world-writable `.loop.json` files on Unix to prevent tampering in shared dirs.
pub fn resolve_folder_scope(cwd: &Path) -> Result<Option<ResolvedScope>> {
    let mut cur = Some(cwd.to_path_buf());
    while let Some(dir) = cur {
        let candidate = dir.join(PROJECT_SCOPE_FILE);
        if candidate.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let meta = std::fs::metadata(&candidate)
                    .with_context(|| format!("Failed to stat {}", candidate.display()))?;
                if (meta.permissions().mode() & 0o002) != 0 {
                    return Err(anyhow!(
                        "Refusing world-writable scope file {}",
                        candidate.display()
                    ));
                }
            }
            let raw = std::fs::read_to_string(&candidate)
                .with_context(|| format!("Failed to read {}", candidate.display()))?;
            let parsed: FolderScopeFile = serde_json::from_str(&raw)
                .with_context(|| format!("Invalid JSON in {}", candidate.display()))?;
            return Ok(Some(ResolvedScope {
                source: "project".into(),
                file: Some(candidate.to_string_lossy().to_string()),
                allow: parsed.allow,
                deny: parsed.deny,
                default_peer: parsed.default_peer,
            }));
        }
        cur = dir.parent().map(PathBuf::from);
    }
    Ok(None)
}

fn pattern_matches_target(pat: &str, peer_alias: &str, target_name: &str) -> bool {
    let trimmed = pat.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((pat_peer, pat_target)) = trimmed.split_once('/') {
        glob_match(pat_peer, peer_alias) && glob_match(pat_target, target_name)
    } else {
        glob_match(trimmed, target_name)
    }
}

/// Checks whether a target passes the active scope across all valid peer aliases
/// (e.g. `["workstation", "local"]`). Deny ALWAYS wins if ANY alias matches ANY deny pattern.
pub fn scope_allows_target_aliases(
    scope: &ResolvedScope,
    peer_aliases: &[&str],
    target_name: &str,
) -> bool {
    // 1. Deny ALWAYS wins across all aliases.
    for alias in peer_aliases {
        if scope
            .deny
            .iter()
            .any(|pat| pattern_matches_target(pat, alias, target_name))
        {
            return false;
        }
    }
    // 2. Empty allow list permits everything not denied.
    if scope.allow.is_empty() {
        return true;
    }
    // 3. Otherwise at least one alias must match an allow pattern.
    for alias in peer_aliases {
        if scope
            .allow
            .iter()
            .any(|pat| pattern_matches_target(pat, alias, target_name))
        {
            return true;
        }
    }
    false
}

pub fn update_project_scope(
    cwd: &Path,
    add_allow: &[String],
    add_deny: &[String],
    default_peer: Option<String>,
    replace: bool,
    clear: bool,
) -> Result<(PathBuf, Option<FolderScopeFile>)> {
    let path = cwd.join(PROJECT_SCOPE_FILE);
    if clear {
        if path.exists() {
            std::fs::remove_file(&path)?;
        }
        return Ok((path, None));
    }

    let mut scope = if !replace && path.is_file() {
        let raw = std::fs::read_to_string(&path)?;
        serde_json::from_str::<FolderScopeFile>(&raw)
            .with_context(|| format!("Invalid JSON in {}", path.display()))?
    } else {
        FolderScopeFile::default()
    };

    for pat in add_allow {
        let p = pat.trim().to_string();
        if !p.is_empty() && !scope.allow.contains(&p) {
            scope.allow.push(p);
        }
    }
    for pat in add_deny {
        let p = pat.trim().to_string();
        if !p.is_empty() && !scope.deny.contains(&p) {
            scope.deny.push(p);
        }
    }
    if let Some(dp) = default_peer {
        scope.default_peer = if dp.trim().is_empty() {
            None
        } else {
            Some(dp.trim().to_string())
        };
    }

    let bytes = serde_json::to_vec_pretty(&scope)?;
    atomic_write_public(&path, &bytes)?;
    Ok((path, Some(scope)))
}

/// Validates caller arguments against a whitelisted `Cmd` or trusted `Shell` target (fail-closed).
pub fn validate_cmd_invocation(target: &ExposedTarget, caller_args: &[String]) -> Result<()> {
    match target {
        ExposedTarget::Cmd {
            name,
            allow_args,
            allowed_subcommands,
            ..
        } => {
            if caller_args.len() > MAX_CALLER_ARGS {
                return Err(anyhow!(
                    "Too many arguments for \"{name}\" (max {MAX_CALLER_ARGS})"
                ));
            }
            if !allow_args && !caller_args.is_empty() {
                return Err(anyhow!(
                    "Target \"{name}\" does not allow caller arguments (locked to fixed args)"
                ));
            }
            for (idx, arg) in caller_args.iter().enumerate() {
                if arg.contains('\0') {
                    return Err(anyhow!("Argument {idx} contains a NUL byte"));
                }
                if arg.len() > MAX_ARG_BYTES {
                    return Err(anyhow!(
                        "Argument {idx} exceeds maximum length ({MAX_ARG_BYTES} bytes)"
                    ));
                }
            }
            if !allowed_subcommands.is_empty() {
                let first = caller_args.first().map(|s| s.as_str()).ok_or_else(|| {
                    anyhow!(
                        "Target \"{name}\" requires one of these subcommands: {}",
                        allowed_subcommands.join(", ")
                    )
                })?;
                if !allowed_subcommands.iter().any(|s| s == first) {
                    return Err(anyhow!(
                        "Subcommand \"{first}\" is not whitelisted for \"{name}\" (allowed: {})",
                        allowed_subcommands.join(", ")
                    ));
                }
            }
            Ok(())
        }
        ExposedTarget::Shell { name, .. } => {
            if caller_args.is_empty() {
                return Err(anyhow!(
                    "Open target \"{name}\" requires a program: loop run <peer>/{name} -- <program> [args...]"
                ));
            }
            if caller_args.len() > MAX_CALLER_ARGS {
                return Err(anyhow!(
                    "Too many arguments for \"{name}\" (max {MAX_CALLER_ARGS})"
                ));
            }
            if caller_args[0].trim().is_empty() {
                return Err(anyhow!("Program name cannot be empty"));
            }
            for (idx, arg) in caller_args.iter().enumerate() {
                if arg.contains('\0') {
                    return Err(anyhow!("Argument {idx} contains a NUL byte"));
                }
                if arg.len() > MAX_ARG_BYTES {
                    return Err(anyhow!(
                        "Argument {idx} exceeds maximum length ({MAX_ARG_BYTES} bytes)"
                    ));
                }
            }
            Ok(())
        }
        ExposedTarget::Pipe { name, .. } => Err(anyhow!(
            "Target \"{name}\" is a pipe target, not a command (use `loop pipe` or `loop tunnel`)"
        )),
        _ => Err(anyhow!(
            "Target \"{}\" is a {} tunnel target, not a command (use `loop tunnel` or `loop pipe`)",
            target.name(),
            target.kind_str()
        )),
    }
}

/// Validates a TCP expose address; requires loopback by default unless explicitly opted in.
pub fn validate_tcp_addr(addr: &str, allow_non_loopback: bool) -> Result<String> {
    let normalized = if let Some(port_only) = addr.trim().strip_prefix(':') {
        format!("127.0.0.1:{port_only}")
    } else {
        addr.trim().to_string()
    };
    let parsed: SocketAddr = normalized
        .parse()
        .with_context(|| format!("Invalid TCP address \"{addr}\" (expected host:port or :port)"))?;
    if parsed.port() == 0 {
        return Err(anyhow!("TCP port must be 1..65535"));
    }
    if !allow_non_loopback && !parsed.ip().is_loopback() {
        return Err(anyhow!(
            "Refused non-loopback TCP target \"{parsed}\" (pass --allow-non-loopback to allow)"
        ));
    }
    Ok(parsed.to_string())
}

/// Validates a local tunnel `--listen` address; enforces loopback by default unless opted in
/// (allows port 0 for OS-assigned ephemeral port).
pub fn validate_listen_addr(addr: &str, allow_non_loopback: bool) -> Result<String> {
    let normalized = if let Some(port_only) = addr.trim().strip_prefix(':') {
        format!("127.0.0.1:{port_only}")
    } else {
        addr.trim().to_string()
    };
    let parsed: SocketAddr = normalized.parse().with_context(|| {
        format!("Invalid --listen address \"{addr}\" (expected 127.0.0.1:port or :port)")
    })?;
    if !allow_non_loopback && !parsed.ip().is_loopback() {
        return Err(anyhow!(
            "Refused non-loopback --listen address \"{parsed}\" (pass --allow-non-loopback to allow)"
        ));
    }
    Ok(parsed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::PeerStatus;

    #[test]
    fn glob_and_scope_rules() {
        assert!(glob_match("workstation/*", "workstation/git"));
        assert!(glob_match("*/git", "workstation/git"));
        assert!(!glob_match("workstation/gh", "workstation/git"));

        let scope = ResolvedScope {
            source: "project".into(),
            file: None,
            allow: vec!["workstation/*".into()],
            deny: vec!["*/danger*".into()],
            default_peer: None,
        };
        assert!(scope_allows_target_aliases(&scope, &["workstation"], "git"));
        assert!(!scope_allows_target_aliases(&scope, &["workstation"], "danger-rm"));
        assert!(!scope_allows_target_aliases(&scope, &["otherbox"], "git"));
    }

    #[test]
    fn deny_wins_across_all_aliases() {
        let scope = ResolvedScope {
            source: "project".into(),
            file: None,
            allow: vec![],
            deny: vec!["local/shell".into()],
            default_peer: None,
        };
        // Previously bypassed when checking macbook vs local separately with `&&`.
        assert!(!scope_allows_target_aliases(
            &scope,
            &["macbook", "local"],
            "shell"
        ));
        assert!(scope_allows_target_aliases(
            &scope,
            &["macbook", "local"],
            "git"
        ));

        let scope2 = ResolvedScope {
            source: "project".into(),
            file: None,
            allow: vec!["macbook/*".into()],
            deny: vec!["local/shell".into()],
            default_peer: None,
        };
        assert!(!scope_allows_target_aliases(
            &scope2,
            &["macbook", "local"],
            "shell"
        ));
        assert!(scope_allows_target_aliases(
            &scope2,
            &["macbook", "local"],
            "git"
        ));

        // Bare pattern without `/` matches only the target name, never accidentally the peer name.
        let scope3 = ResolvedScope {
            source: "project".into(),
            file: None,
            allow: vec![],
            deny: vec!["work*".into()],
            default_peer: None,
        };
        assert!(scope_allows_target_aliases(
            &scope3,
            &["workstation"],
            "git"
        ));
        assert!(!scope_allows_target_aliases(
            &scope3,
            &["workstation"],
            "work-deploy"
        ));
    }

    #[test]
    fn denied_peer_cannot_access_targets_inbound() {
        let peer = PeerRecord {
            endpoint_id: "aaaa".into(),
            name: "workstation".into(),
            status: PeerStatus::Denied,
            outbound: true,
            allow_targets: None,
            full_access: false,
            addrs: vec![],
            relay_url: None,
            updated_at: 1,
        };
        let target = ExposedTarget::Cmd {
            name: "git".into(),
            program: "/usr/bin/git".into(),
            fixed_args: vec![],
            allow_args: true,
            allowed_subcommands: vec![],
            cwd: None,
            env_allow: vec![],
            timeout_secs: 30,
            description: String::new(),
        };
        assert!(!peer_may_access_target(&peer, &target));
    }

    #[test]
    fn cmd_subcommand_and_no_args_enforced() {
        let target = ExposedTarget::Cmd {
            name: "git".into(),
            program: "/usr/bin/git".into(),
            fixed_args: vec![],
            allow_args: true,
            allowed_subcommands: vec!["status".into(), "log".into()],
            cwd: None,
            env_allow: vec![],
            timeout_secs: 30,
            description: String::new(),
        };
        assert!(validate_cmd_invocation(&target, &["status".into()]).is_ok());
        assert!(validate_cmd_invocation(&target, &["push".into()]).is_err());
        assert!(validate_cmd_invocation(&target, &[]).is_err());

        let locked = ExposedTarget::Cmd {
            name: "uname".into(),
            program: "/usr/bin/uname".into(),
            fixed_args: vec!["-a".into()],
            allow_args: false,
            allowed_subcommands: vec![],
            cwd: None,
            env_allow: vec![],
            timeout_secs: 10,
            description: String::new(),
        };
        assert!(validate_cmd_invocation(&locked, &[]).is_ok());
        assert!(validate_cmd_invocation(&locked, &["-r".into()]).is_err());
    }

    #[test]
    fn tcp_and_listen_loopback_enforced_by_default() {
        assert_eq!(validate_tcp_addr(":11434", false).unwrap(), "127.0.0.1:11434");
        assert!(validate_tcp_addr("10.0.0.5:8080", false).is_err());
        assert_eq!(
            validate_tcp_addr("10.0.0.5:8080", true).unwrap(),
            "10.0.0.5:8080"
        );

        assert_eq!(validate_listen_addr(":0", false).unwrap(), "127.0.0.1:0");
        assert!(validate_listen_addr("0.0.0.0:11434", false).is_err());
        assert_eq!(
            validate_listen_addr("0.0.0.0:11434", true).unwrap(),
            "0.0.0.0:11434"
        );
    }
}
