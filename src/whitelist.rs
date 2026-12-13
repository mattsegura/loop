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

/// Checks if a peer may access a target inbound (enforces `status == Allowed`,
/// unexpired peer grant and target TTL, `--only` allowlists, and `full_access` for `shell`).
pub fn peer_may_access_target(peer: &PeerRecord, target: &ExposedTarget) -> bool {
    if !peer.allows_inbound() {
        return false;
    }
    if target.is_expired(crate::identity::now_unix_secs()) {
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
                    "Target \"{name}\" is a {} tunnel target and does not accept arguments",
                    target.kind_str()
                ));
            }
            Ok(())
        }
        ExposedTarget::Cmd { name, .. } | ExposedTarget::Shell { name, .. } => Err(anyhow!(
            "Target \"{name}\" is a command target; use `loop run` instead."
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
            expires_at: None,
            ephemeral: false,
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
            expires_at: None,
            ephemeral: false,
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
