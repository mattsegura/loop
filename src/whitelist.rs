// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Host-side default-deny target & command argument validation (no shell interpolation, strict bounds).

use std::net::SocketAddr;

use anyhow::{anyhow, Context, Result};

use crate::state::{ExposedTarget, PeerRecord};

pub const MAX_CALLER_ARGS: usize = 64;
pub const MAX_ARG_BYTES: usize = 16 * 1024;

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

/// Case-sensitive glob matching (`*` and `?`) for exact MCP action / subcommand names.
pub fn action_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.trim().chars().collect();
    let t: Vec<char> = name.trim().chars().collect();
    if p.is_empty() || t.is_empty() {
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

/// Validates a single MCP action / subcommand pattern (no whitespace, NUL, or control chars).
pub fn validate_action_pattern(raw: &str) -> Result<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 160 {
        return Err(anyhow!("Action name must be 1..160 characters"));
    }
    if s.bytes()
        .any(|b| b.is_ascii_whitespace() || b < 0x20 || b == 0x7f)
    {
        return Err(anyhow!(
            "Action \"{s}\" contains invalid whitespace or control characters"
        ));
    }
    Ok(s.to_string())
}

/// Splits an `app` or `app:action` allow-pattern into `(target_pattern, Option<action_pattern>)`.
/// Fails closed on empty target or action parts.
pub fn split_target_action_pattern(raw: &str) -> Result<(&str, Option<&str>)> {
    let s = raw.trim();
    if s.is_empty() || s.contains('\0') {
        return Err(anyhow!("Share pattern cannot be empty"));
    }
    if let Some((target_pat, action_pat)) = s.split_once(':') {
        let target_pat = target_pat.trim();
        let action_pat = action_pat.trim();
        if target_pat.is_empty() {
            return Err(anyhow!("Share pattern \"{s}\" is missing an app name before ':'"));
        }
        validate_action_pattern(action_pat)?;
        Ok((target_pat, Some(action_pat)))
    } else {
        Ok((s, None))
    }
}

/// Effective action-level allowlist enforced on the host side.
/// Both layers (the exposed target's own allowlist and the caller's share grant) must allow an action.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionPolicy {
    pub target_allow: Option<Vec<String>>,
    pub caller_allow: Option<Vec<String>>,
}

impl ActionPolicy {
    pub fn for_target(target: &ExposedTarget) -> Self {
        let target_allow = match target {
            ExposedTarget::Pipe {
                mcp: true,
                allowed_tools,
                ..
            } if !allowed_tools.is_empty() => Some(allowed_tools.clone()),
            ExposedTarget::Cmd {
                allowed_subcommands,
                ..
            } if !allowed_subcommands.is_empty() => Some(allowed_subcommands.clone()),
            _ => None,
        };
        Self {
            target_allow,
            caller_allow: None,
        }
    }

    pub fn with_caller_allow(mut self, caller_allow: Option<Vec<String>>) -> Self {
        self.caller_allow = caller_allow;
        self
    }

    pub fn is_unrestricted(&self) -> bool {
        self.target_allow.is_none() && self.caller_allow.is_none()
    }

    pub fn allows(&self, action_name: &str) -> bool {
        let target_ok = match &self.target_allow {
            None => true,
            Some(list) => list.iter().any(|p| action_match(p, action_name)),
        };
        let caller_ok = match &self.caller_allow {
            None => true,
            Some(list) => list.iter().any(|p| action_match(p, action_name)),
        };
        target_ok && caller_ok
    }

    pub fn visible_allowed_actions(&self) -> Vec<String> {
        match (&self.target_allow, &self.caller_allow) {
            (None, None) => vec![],
            (Some(t), None) => t.clone(),
            (None, Some(c)) => c.clone(),
            (Some(t), Some(c)) => t
                .iter()
                .filter(|name| c.iter().any(|pat| action_match(pat, name)))
                .cloned()
                .collect(),
        }
    }
}

/// Computes the host-side `ActionPolicy` for a peer accessing a target, or `None` if denied.
/// Enforces `status == Allowed`, unexpired peer grant and target TTL, full-access checks,
/// and supports both whole-app (`gmail`) and per-action (`gmail:read_email`) patterns.
pub fn peer_action_policy(peer: &PeerRecord, target: &ExposedTarget) -> Option<ActionPolicy> {
    if !peer.allows_inbound() {
        return None;
    }
    if target.is_expired(crate::identity::now_unix_secs()) {
        return None;
    }
    if target.requires_full_access() && !peer.full_access {
        return None;
    }
    let base = ActionPolicy::for_target(target);
    let target_name = target.name();
    let supports_actions = matches!(
        target,
        ExposedTarget::Cmd { .. } | ExposedTarget::Pipe { mcp: true, .. }
    );
    match &peer.allow_targets {
        None => peer.full_access.then_some(base),
        Some(patterns) => {
            if patterns.is_empty() {
                return None;
            }
            let mut matched_whole = false;
            let mut matched_actions: Vec<String> = Vec::new();
            for pat in patterns {
                let Ok((t_pat, a_pat)) = split_target_action_pattern(pat) else {
                    continue;
                };
                if !(t_pat == "*" || glob_match(t_pat, target_name)) {
                    continue;
                }
                match a_pat {
                    None => matched_whole = true,
                    Some(act) if supports_actions => {
                        if !matched_actions.iter().any(|existing| existing == act) {
                            matched_actions.push(act.to_string());
                        }
                    }
                    Some(_) => {}
                }
            }
            if matched_whole {
                Some(base)
            } else if !matched_actions.is_empty() {
                Some(base.with_caller_allow(Some(matched_actions)))
            } else {
                None
            }
        }
    }
}

/// Checks if a peer may access a target inbound (enforces `status == Allowed`,
/// unexpired peer grant and target TTL, and two-mode access: full "In the loop"
/// access via `full_access`, or explicit `--only` allowlist failing closed to nothing).
pub fn peer_may_access_target(peer: &PeerRecord, target: &ExposedTarget) -> bool {
    peer_action_policy(peer, target).is_some()
}

fn validate_caller_args(
    name: &str,
    allow_args: bool,
    allowed_subcommands: &[String],
    caller_args: &[String],
) -> Result<()> {
    if caller_args.len() > MAX_CALLER_ARGS {
        return Err(anyhow!(
            "Too many arguments for \"{name}\" (max {MAX_CALLER_ARGS})"
        ));
    }
    if !allow_args && !caller_args.is_empty() {
        return Err(anyhow!(
            "\"{name}\" does not take arguments (they are fixed)"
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
                "\"{name}\" needs one of these first arguments: {}",
                allowed_subcommands.join(", ")
            )
        })?;
        if !allowed_subcommands.iter().any(|s| s == first) {
            return Err(anyhow!(
                "\"{first}\" is not allowed for \"{name}\" (allowed: {})",
                allowed_subcommands.join(", ")
            ));
        }
    }
    Ok(())
}

/// Validates caller arguments against a whitelisted `Cmd` or trusted `Shell` target (fail-closed).
pub fn validate_cmd_invocation(target: &ExposedTarget, caller_args: &[String]) -> Result<()> {
    match target {
        ExposedTarget::Cmd {
            name,
            allow_args,
            allowed_subcommands,
            ..
        } => validate_caller_args(name, *allow_args, allowed_subcommands, caller_args),
        ExposedTarget::Shell { name, .. } => {
            if caller_args.is_empty() {
                return Err(anyhow!(
                    "\"{name}\" needs a program: loop use <computer>/{name} -- <program> [args...]"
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
            "\"{name}\" is a data stream, not a program (use `loop use`)"
        )),
        _ => Err(anyhow!(
            "\"{}\" is a {} service, not a program (use `loop use`)",
            target.name(),
            target.kind_str()
        )),
    }
}

/// Validates caller arguments against a `Pipe`, `Tcp`, or `Unix` tunnel target (fail-closed).
pub fn validate_pipe_invocation(target: &ExposedTarget, caller_args: &[String]) -> Result<()> {
    match target {
        ExposedTarget::Pipe {
            name,
            allow_args,
            allowed_subcommands,
            ..
        } => validate_caller_args(name, *allow_args, allowed_subcommands, caller_args),
        ExposedTarget::Tcp { name, .. } | ExposedTarget::Unix { name, .. } => {
            if !caller_args.is_empty() {
                return Err(anyhow!(
                    "\"{name}\" is a {} service and does not take arguments",
                    target.kind_str()
                ));
            }
            Ok(())
        }
        ExposedTarget::Cmd { name, .. } | ExposedTarget::Shell { name, .. } => Err(anyhow!(
            "\"{name}\" is a program; run `loop use` without `--listen`."
        )),
    }
}

fn normalize_loopback_shorthand(addr: &str) -> String {
    let trimmed = addr.trim();
    if let Some(port_only) = trimmed.strip_prefix(':') {
        return format!("127.0.0.1:{port_only}");
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if host.eq_ignore_ascii_case("localhost") {
            return format!("127.0.0.1:{port}");
        }
    }
    trimmed.to_string()
}

/// Validates a TCP expose address; requires loopback by default unless explicitly opted in.
pub fn validate_tcp_addr(addr: &str, allow_non_loopback: bool) -> Result<String> {
    let normalized = normalize_loopback_shorthand(addr);
    let parsed: SocketAddr = normalized
        .parse()
        .with_context(|| format!("Invalid address \"{addr}\" (use host:port or :port)"))?;
    if parsed.port() == 0 {
        return Err(anyhow!("The port number must be from 1 to 65535"));
    }
    if !allow_non_loopback && !parsed.ip().is_loopback() {
        return Err(anyhow!(
            "\"{parsed}\" is not an address on this computer (add --allow-non-loopback to allow it)"
        ));
    }
    Ok(parsed.to_string())
}

/// Validates a local tunnel `--listen` address; enforces loopback by default unless opted in
/// (allows port 0 for OS-assigned ephemeral port).
pub fn validate_listen_addr(addr: &str, allow_non_loopback: bool) -> Result<String> {
    let normalized = normalize_loopback_shorthand(addr);
    let parsed: SocketAddr = normalized.parse().with_context(|| {
        format!("Invalid --listen address \"{addr}\" (use 127.0.0.1:port, localhost:port, or :port)")
    })?;
    if !allow_non_loopback && !parsed.ip().is_loopback() {
        return Err(anyhow!(
            "\"{parsed}\" is not an address on this computer (add --allow-non-loopback to allow it)"
        ));
    }
    Ok(parsed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::PeerStatus;

    #[test]
    fn glob_matching_rules() {
        assert!(glob_match("workstation/*", "workstation/git"));
        assert!(glob_match("*/git", "workstation/git"));
        assert!(!glob_match("workstation/gh", "workstation/git"));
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
            expires_at: None,
            pending_grant_ttl_secs: None,
            addrs: vec![],
            relay_url: None,
            cached_targets: vec![],
            cached_targets_at: None,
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
            instructions: String::new(),
            expires_at: None,
            ephemeral: false,
        };
        assert!(!peer_may_access_target(&peer, &target));

        // Allowed peer without full_access and without explicit allow_targets fails closed.
        let mut selected_empty = peer.clone();
        selected_empty.status = PeerStatus::Allowed;
        assert!(!peer_may_access_target(&selected_empty, &target));
        selected_empty.allow_targets = Some(vec![]);
        assert!(!peer_may_access_target(&selected_empty, &target));
        selected_empty.allow_targets = Some(vec!["git".into()]);
        assert!(peer_may_access_target(&selected_empty, &target));
        selected_empty.allow_targets = None;
        selected_empty.full_access = true;
        assert!(peer_may_access_target(&selected_empty, &target));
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
            instructions: String::new(),
            expires_at: None,
            ephemeral: false,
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
            instructions: String::new(),
            expires_at: None,
            ephemeral: false,
        };
        assert!(validate_cmd_invocation(&locked, &[]).is_ok());
        assert!(validate_cmd_invocation(&locked, &["-r".into()]).is_err());
    }

    #[test]
    fn tcp_and_listen_loopback_enforced_by_default() {
        assert_eq!(validate_tcp_addr(":11434", false).unwrap(), "127.0.0.1:11434");
        assert_eq!(
            validate_tcp_addr("localhost:11434", false).unwrap(),
            "127.0.0.1:11434"
        );
        assert!(validate_tcp_addr("10.0.0.5:8080", false).is_err());
        assert_eq!(
            validate_tcp_addr("10.0.0.5:8080", true).unwrap(),
            "10.0.0.5:8080"
        );

        assert_eq!(validate_listen_addr(":0", false).unwrap(), "127.0.0.1:0");
        assert_eq!(
            validate_listen_addr("LOCALHOST:8080", false).unwrap(),
            "127.0.0.1:8080"
        );
        assert!(validate_listen_addr("0.0.0.0:11434", false).is_err());
        assert_eq!(
            validate_listen_addr("0.0.0.0:11434", true).unwrap(),
            "0.0.0.0:11434"
        );
    }
}
