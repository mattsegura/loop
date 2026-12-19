// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// `loop`: Standalone pure-Rust encrypted P2P capability pipe + default-deny command/port/stdio whitelist.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{anyhow, Context, Result};
use serde::Serialize;

use std::sync::Arc;

use loop_pipe::client::{
    rpc_call, run_local_tunnel_listener, run_stdio_pipe, run_streaming, start_daemon_background,
};
use loop_pipe::daemon::{
    run_daemon_with_bridge, BoxFuture, DaemonBridge, DaemonOptions, McpCallContext,
};
use loop_pipe::identity::{default_data_dir, now_unix_secs, sanitize_label};
use loop_pipe::protocol::{DaemonData, DaemonRequest, EffectiveAccessReply, MapReplyData};
use loop_pipe::state::{is_reserved_peer_name, parse_duration_secs, DEFAULT_CMD_TIMEOUT_SECS};

mod agent;
mod auth;
mod autostart;
mod connect;
mod mcp;
mod owner;
mod profiles;
mod reason;
mod setup;
mod update;
mod work;

const VERSION: &str = env!("CARGO_PKG_VERSION");

struct CliDaemonBridge {
    target_changes: Arc<tokio::sync::Notify>,
}

impl DaemonBridge for CliDaemonBridge {
    fn cloud_paired(&self, data_dir: &Path) -> Option<bool> {
        Some(auth::load_session(data_dir).is_some_and(|s| s.paired_computer.is_some()))
    }

    fn notify_target_change(&self) {
        self.target_changes.notify_one();
    }

    fn effective_access(
        &self,
        data_dir: &Path,
        endpoint_id: &str,
        agent: &str,
        map: MapReplyData,
    ) -> Result<EffectiveAccessReply> {
        profiles::evaluate_effective_access(data_dir, endpoint_id, agent, map)
    }

    fn mcp_call<'a>(
        &'a self,
        data_dir: &'a Path,
        agent: &'a str,
        tool: &'a str,
        arguments: serde_json::Value,
        operation_id: Option<String>,
        context: McpCallContext,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async move {
            mcp::call_direct(data_dir, agent, tool, arguments, operation_id, context).await
        })
    }
}

fn help_text() -> &'static str {
    "\
loop — Connect your computers and apps for your agents. You choose what each one can use.

Usage:
  loop [--dir <dir>] [--json] <command> [options]

  loop help [command] [subcommand]
  loop schema [command] [subcommand]
  loop version
  loop update [--check]
  loop login [--origin <url>] [--device] [--no-open] [--no-relay] [--agents <names>] [--only <tools>] [--ttl <dur>]
  loop logout
  loop account status|login|logout
  loop owner [login [--no-open] [--hub-url <url>] | status | logout]
  loop digest [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop approvals [list | allow <id> | deny <id> | allow-all | deny-all] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop alerts [list | dismiss <id> | clear] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop policy [show | auto [--include-payments] | ask] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop connections [list] [--broken] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop connections prune-broken [--dry-run] [--include-disabled] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop connections sync-all [--broken] [--dry-run] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop connections delete <id> [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop connections approve <id> [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop connections set <id> [--url <https url>] [--name <n>] [--enable|--disable] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop connections sync <id> [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop computers [list] [--online|--offline] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop computers default <id|none> [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop settings [show] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop settings set [--tool-mode code_first|gateway] [--auto-provision on|off] [--shared-api-keys on|off] [--draft-first on|off] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop setup [--check | --no-relay]
  loop mcp [--agent <name>] [--capability-token <b64>] [--trusted-issuer-key <hex>]
  loop agents list [--hub] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop agents dedupe [--dry-run] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop agents delete <id> [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop agents set <id> [--tool-mode code_first|gateway|direct|hybrid] [--auto-provision on|off] [--can-manage on|off] [--profile <p>] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]
  loop agents config [name]
  loop agents inspect [name]
  loop agents add <name> [--only <app[:action],...> | --add <...> | --remove <...>] [--ttl <dur>] [--replace]
  loop agents allow <name> [--ttl <dur>]
  loop agents revoke <name>

  loop up [--name <label>] [--foreground] [--relay-url <url>] [--no-relay]
  loop down
  loop autostart [on | off | status]
  loop status
  loop log [--tail <n>] [--app <name>] [--caller <name>] [--clear]
  loop doctor [peer[/target]]

  loop network create
  loop network status
  loop network invite <name>
  loop network join <loopnet1_ticket> [--name <label>] [--relay-url <url>] [--no-relay]
  loop network share --all|<target1,target2>
  loop network unshare
  loop network remove <peer>
  loop network transfer <peer>
  loop network leave
  loop network recover

  loop invite [--auto-allow] [--only pat1,pat2 | --all] [--grant-ttl <dur>] [--ttl <dur>] [--max-uses 1]
  loop join <loop1_ticket> [--name <label>] [--relay-url <url>] [--no-relay]
  loop peers
  loop allow <peer> [--only pat1,pat2 | --add pat1,pat2 | --remove pat1,pat2 | --none | --all] [--ttl <dur> | --permanent]
  loop revoke <peer>
  loop forget <peer>

  loop discover [--add] [--only <a,b,...>] [--all]
  loop add <name> [<target>...] [--mcp | --pipe | --shell] [--allow-actions a,b] [--allow-subcmds a,b] [--no-args] [--cwd <dir>] [--env K1,K2] [--timeout 60] [--allow-non-loopback] [--ttl <dur>] [--ephemeral] [--desc <text>] [--instructions <text|@file>] [-- <program> [args...]]
  loop list [query] [--local | --peer <name-or-id>]
  loop reason [--example]
  loop work [--example]
  loop inspect <app>
  loop remove <name>
  loop use [--pty|-t] [--dry-run] [--no-input] [--timeout <seconds>] [--operation-id <id>] [--listen <addr>] [--allow-non-loopback] <target> [-- <args...>]
  loop run [--envelope <path>] [--allow-widen] [--budget-cents <n>] [--allow-host <host>] [--read-only] [--allow-destructive] [--allow-loopback] [--dlp-pattern <pat>] [--fs-write-path <dir>] [--from-vault [svc1,svc2]] [--from-hub] [--hub-url <url>] [--hub-token <tok>] [--approval-timeout <sec>] [--vault-key <KEY_NAME>] [--vault-dir <path>] [--service <preset>] [--secret-env <SVC:ENV_VAR@UPSTREAM_URL>] [--secret <SVC:ENV_VAR=VALUE@UPSTREAM_URL>] [--clean-env] [--sandbox] [--receipt-out <path>] [--receipt-post <url>] -- <cmd> [args...]
  loop wrap [--max-spend <usd>] [--budget-cents <n>] [--allow-host <host>] [--from-vault [svc1,svc2]] [--from-hub] [--hub-url <url>] [--hub-token <tok>] [--approval-timeout <sec>] [--vault-key <KEY_NAME>] [--vault-dir <path>] [--service <preset>] [--secret-env <SVC:ENV_VAR@UPSTREAM_URL>] [--no-auto] [--read-only] [--allow-destructive] [--allow-loopback] [--dlp-pattern <pat>] [--trusted-dlp-host <host>] [--fs-write-path <dir>] [--clean-env] [--sandbox] [--timeout <sec>] [--receipt-out <path>] [--receipt-post <url>] [--] <cmd> [args...]

Agents: use loop schema for JSON help. Try loop --json list, then inspect and use.
Use loop COMMAND --help for details. Put program arguments after --.

Notes:
  - Add anything with `loop add <name> <thing>`. Loop works out what it is: a program (`git`), a service on this computer (`:11434`, `localhost:3000`), or a service file (`/var/run/docker.sock`). Add `--mcp` for an MCP app that runs as a program, `--pipe` for a data stream, or `--shell` for full access to this computer.
  - Two ways to give access: `In the loop` (`loop network` / `--all`) gives a computer full access to everything you add. `Selected` (`loop invite` / `loop allow`) starts with nothing, and you choose what to share with `--only <items>`.
  - `loop list` shows everything across your Loop, including items on computers that are off now. `loop use <name>` finds an item on any of your computers, so you do not need a `<computer>/` prefix.
"
}

/// Parses optional leading global flags (`--dir`, `--json`) before the subcommand.
fn split_leading_flags(raw: &[String]) -> Result<(PathBuf, bool, &[String])> {
    let mut data_dir = default_data_dir();
    let mut json = false;
    let mut i = 0;
    while i < raw.len() {
        match raw[i].as_str() {
            "--dir" => {
                let val = raw
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("--dir requires a path"))?;
                data_dir = PathBuf::from(val);
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            other if other.starts_with("--dir=") => {
                data_dir = PathBuf::from(&other["--dir=".len()..]);
                i += 1;
            }
            _ => break,
        }
    }
    Ok((data_dir, json, &raw[i..]))
}

/// Extracts trailing/interspersed `--dir` and `--json` flags for non-`run` subcommands,
/// stopping at `--`.
fn split_subcommand_global_flags(
    initial_dir: PathBuf,
    initial_json: bool,
    raw: &[String],
) -> Result<(PathBuf, bool, Vec<String>)> {
    let mut data_dir = initial_dir;
    let mut json = initial_json;
    let mut rest = Vec::new();
    let mut passthrough = false;

    let mut i = 0;
    while i < raw.len() {
        let a = &raw[i];
        if passthrough {
            rest.push(a.clone());
            i += 1;
            continue;
        }
        if a == "--" {
            passthrough = true;
            rest.push(a.clone());
            i += 1;
            continue;
        }
        if a == "--dir" {
            let val = raw
                .get(i + 1)
                .ok_or_else(|| anyhow!("--dir requires a path"))?;
            data_dir = PathBuf::from(val);
            i += 2;
            continue;
        }
        if let Some(val) = a.strip_prefix("--dir=") {
            data_dir = PathBuf::from(val);
            i += 1;
            continue;
        }
        if a == "--json" {
            json = true;
            i += 1;
            continue;
        }
        rest.push(a.clone());
        i += 1;
    }
    Ok((data_dir, json, rest))
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedRunArgs {
    data_dir: PathBuf,
    json: bool,
    target: String,
    cmd_args: Vec<String>,
    options: agent::RunOptions,
}

/// Parses `loop use` arguments accurately without stealing target command flags:
/// - If `--` is present, everything before `--` is Loop options (`--dir`, `--json`,
///   `<target>`), and everything after `--` is forwarded verbatim.
/// - Without `--`, Loop flags are accepted before `<target>` and immediately after `<target>`
///   until the first command argument begins; all remaining args are forwarded verbatim.
fn parse_run_args(
    initial_dir: PathBuf,
    initial_json: bool,
    raw: &[String],
) -> Result<ParsedRunArgs> {
    let mut data_dir = initial_dir;
    let mut json = initial_json;
    let mut target: Option<String> = None;
    let mut options = agent::RunOptions::default();
    let mut cmd_args: Vec<String> = Vec::new();

    if let Some(sep_idx) = raw.iter().position(|a| a == "--") {
        let loop_part = &raw[..sep_idx];
        cmd_args = raw[sep_idx + 1..].to_vec();
        let mut i = 0;
        while i < loop_part.len() {
            if options.parse(loop_part, &mut i)? {
                continue;
            }
            match loop_part[i].as_str() {
                "--dir" => {
                    data_dir = PathBuf::from(next_val(loop_part, &mut i, "--dir")?);
                }
                s if s.starts_with("--dir=") => {
                    data_dir = PathBuf::from(&s["--dir=".len()..]);
                    i += 1;
                }
                "--json" => {
                    json = true;
                    i += 1;
                }
                other if other.starts_with('-') => {
                    return Err(anyhow!("Unknown option for `loop use`: {other}"));
                }
                pos => {
                    if target.is_none() {
                        target = Some(pos.to_string());
                        i += 1;
                    } else {
                        return Err(anyhow!(
                            "Unexpected argument \"{pos}\" before `--` (pass command args after `--`)"
                        ));
                    }
                }
            }
        }
    } else {
        let mut i = 0;
        let mut in_cmd_args = false;
        while i < raw.len() {
            let a = &raw[i];
            if in_cmd_args {
                cmd_args.push(a.clone());
                i += 1;
                continue;
            }
            if options.parse(raw, &mut i)? {
                continue;
            }
            match a.as_str() {
                "--dir" => {
                    data_dir = PathBuf::from(next_val(raw, &mut i, "--dir")?);
                }
                s if s.starts_with("--dir=") => {
                    data_dir = PathBuf::from(&s["--dir=".len()..]);
                    i += 1;
                }
                "--json" => {
                    json = true;
                    i += 1;
                }
                other if target.is_none() && other.starts_with('-') => {
                    return Err(anyhow!("Unknown option for `loop use`: {other}"));
                }
                pos => {
                    if target.is_none() {
                        target = Some(pos.to_string());
                    } else {
                        in_cmd_args = true;
                        cmd_args.push(pos.to_string());
                    }
                    i += 1;
                }
            }
        }
    }

    let target = target.ok_or_else(|| anyhow!("Usage: loop use <target> [-- <args...>]"))?;
    Ok(ParsedRunArgs {
        data_dir,
        json,
        target,
        cmd_args,
        options,
    })
}

fn next_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str> {
    let v = args
        .get(*i + 1)
        .ok_or_else(|| anyhow!("{flag} requires a value"))?;
    *i += 2;
    Ok(v.as_str())
}

fn reject_extra_args(args: &[String], cmd: &str) -> Result<()> {
    if let Some(first) = args.first() {
        return Err(anyhow!("Unexpected argument for `{cmd}`: {first}"));
    }
    Ok(())
}

fn print_json<T: Serialize>(val: &T) {
    println!(
        "{}",
        serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".into())
    );
}

fn format_duration_brief(secs: u64) -> String {
    if secs >= 86400 {
        format!("{}d{}h", secs / 86400, (secs % 86400) / 3600)
    } else if secs >= 3600 {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

fn format_remaining(expires_at: u64) -> String {
    let rem = expires_at.saturating_sub(now_unix_secs());
    if rem == 0 {
        return "expired".into();
    }
    format_duration_brief(rem)
}

fn sanitize_terminal_text(s: &str) -> String {
    loop_pipe::proxy::sanitize_terminal_text(s)
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

fn file_looks_like_script_without_shebang(path: &Path) -> bool {
    use std::io::Read;
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 64];
    let Ok(n) = file.read(&mut buf) else {
        return false;
    };
    if n == 0 {
        return false;
    }
    let head = &buf[..n];
    if head.starts_with(b"#!") {
        return false;
    }
    head.iter()
        .all(|&b| b == b'\t' || b == b'\n' || b == b'\r' || (0x20..0x7f).contains(&b))
}

fn resolve_program_on_path(program: &str) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    let mut first_file = None;
    for dir in std::env::split_paths(&path_env) {
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        if first_file.is_none() && candidate.is_file() {
            first_file = Some(candidate);
        }
    }
    first_file
}

fn program_expose_warning(program: &str) -> Option<String> {
    let resolved = if program.contains(std::path::is_separator) {
        let path = Path::new(program);
        if !path.exists() {
            return Some(format!(
                "Program path \"{program}\" does not exist; running it will fail until it exists."
            ));
        }
        if !path.is_file() {
            return Some(format!(
                "Program path \"{program}\" is not a file; running it will fail."
            ));
        }
        path.to_path_buf()
    } else {
        match resolve_program_on_path(program) {
            Some(path) => path,
            None => {
                return Some(format!(
                    "Program \"{program}\" was not found on PATH; running it will fail unless it is on Loop's PATH."
                ));
            }
        }
    };
    if !is_executable_file(&resolved) {
        return Some(format!(
            "Program \"{}\" is not executable; run `chmod +x \"{}\"`.",
            resolved.display(),
            resolved.display()
        ));
    }
    if file_looks_like_script_without_shebang(&resolved) {
        return Some(format!(
            "Program \"{}\" looks like a script without a `#!` shebang line; direct exec may fail.",
            resolved.display()
        ));
    }
    None
}

fn print_expose_warnings(reply: &loop_pipe::protocol::TargetReply, program: Option<&str>) {
    if reply.target.kind == "pipe" {
        eprintln!(
            "Warning: \"{}\" uses --pipe, which is `loop use`-only and invisible to AI agents and useloop.sh. Use --mcp for agent-visible MCP servers.",
            reply.target.name
        );
    }
    if let Some(warning) = program.and_then(program_expose_warning) {
        eprintln!("Warning: {warning}");
    }
    if reply.unshared_from_network {
        eprintln!(
            "Note: adding \"{}\" again removed it from the items you shared with your network. Run `loop network share ...` to share it again.",
            reply.target.name
        );
    }
    if !reply.missing_env.is_empty() {
        eprintln!(
            "Note: --env variable(s) not set where Loop is running: {} (--env takes them from where you ran `loop up`).",
            reply.missing_env.join(", ")
        );
    }
}

fn target_lifetime_suffix(expires_at: Option<u64>, ephemeral: bool) -> String {
    let mut parts = Vec::new();
    if ephemeral {
        parts.push("ephemeral".to_string());
    }
    if let Some(exp) = expires_at {
        parts.push(format!("ttl={}", format_remaining(exp)));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

fn env_relay_url() -> Option<String> {
    std::env::var("LOOP_IROH_RELAY_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn wants_json_from_args(raw: &[String]) -> bool {
    let mut i = 0;
    let mut subcommand: Option<&str> = None;
    let mut saw_run_target = false;
    while i < raw.len() {
        let a = raw[i].as_str();
        if a == "--" {
            break;
        }
        if a == "--json" {
            return true;
        }
        if a.starts_with("--dir=") {
            i += 1;
            continue;
        }
        if matches!(
            a,
            "--dir"
                | "--timeout"
                | "--operation-id"
                | "--name"
                | "--relay-url"
                | "--peer"
                | "--agent"
                | "--capability-token"
                | "--trusted-issuer-key"
                | "--origin"
                | "--agents"
                | "--only"
                | "--add"
                | "--remove"
                | "--tail"
                | "--app"
                | "--caller"
                | "--ttl"
                | "--grant-ttl"
                | "--max-uses"
                | "--listen"
                | "-L"
                | "--cwd"
                | "--env"
                | "--allow-subcmds"
                | "--allow-actions"
                | "--allow-tools"
                | "--desc"
                | "--description"
                | "--instructions"
                | "--envelope"
                | "--max-spend"
                | "--budget-cents"
                | "--allow-host"
                | "--dlp-pattern"
                | "--trusted-dlp-host"
                | "--fs-write-path"
                | "--service"
                | "--secret-env"
                | "--vault-key"
                | "--vault-dir"
                | "--secret"
                | "--receipt-out"
                | "--receipt-post"
                | "--hub-url"
                | "--hub-token"
                | "--owner-token"
                | "--owner-cookie"
                | "--approval-timeout"
                | "--tool-mode"
                | "--auto-provision"
                | "--can-manage"
                | "--profile"
                | "--shared-api-keys"
                | "--draft-first"
        ) {
            i += 2;
            continue;
        }
        if a == "--from-vault" && has_vault_selector(raw, i) {
            i += 2;
            continue;
        }
        if subcommand.is_none() && !a.starts_with('-') {
            subcommand = Some(a);
            if a.eq_ignore_ascii_case("schema") {
                return true;
            }
            i += 1;
            continue;
        }
        if subcommand.is_some_and(|s| s.eq_ignore_ascii_case("wrap")) && !a.starts_with('-') {
            // Positional command and everything after it belongs to the wrapped program, not Loop.
            break;
        }
        if subcommand.is_some_and(|s| s.eq_ignore_ascii_case("use")) && !a.starts_with('-') {
            if !saw_run_target {
                saw_run_target = true;
                i += 1;
                continue;
            }
            // Positional command arguments after `<target>` belong to the target program, not Loop.
            break;
        }
        i += 1;
    }
    false
}

fn wants_json_from_env_args() -> bool {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    wants_json_from_args(&raw)
}

#[tokio::main]
async fn main() -> ExitCode {
    match run_cli().await {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(err) => {
            if wants_json_from_env_args() {
                print_json(&agent::error(&err));
            } else {
                eprintln!("Error: {err:#}");
            }
            ExitCode::from(1)
        }
    }
}

async fn run_cli() -> Result<i32> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let (lead_dir, lead_json, after_lead) = split_leading_flags(&raw)?;
    // Stop at the `use` target or `wrap` program so forwarded program arguments remain untouched.
    let help_args = if after_lead
        .first()
        .is_some_and(|s| s.eq_ignore_ascii_case("use"))
    {
        let (_, _, tail) = split_leading_flags(&after_lead[1..])?;
        if matches!(tail.first().map(String::as_str), Some("--help" | "-h")) {
            after_lead
        } else {
            &after_lead[..1]
        }
    } else if after_lead
        .first()
        .is_some_and(|s| s.eq_ignore_ascii_case("wrap"))
    {
        let mut idx = 1usize;
        let mut saw_help = false;
        while idx < after_lead.len() {
            let tok = after_lead[idx].as_str();
            if tok == "--" {
                break;
            }
            if matches!(tok, "--help" | "-h") {
                saw_help = true;
                break;
            }
            if matches!(
                tok,
                "--dir"
                    | "--max-spend"
                    | "--budget-cents"
                    | "--allow-host"
                    | "--service"
                    | "--secret-env"
                    | "--vault-key"
                    | "--vault-dir"
                    | "--secret"
                    | "--dlp-pattern"
                    | "--trusted-dlp-host"
                    | "--fs-write-path"
                    | "--timeout"
                    | "--receipt-out"
                    | "--receipt-post"
                    | "--hub-url"
                    | "--hub-token"
                    | "--approval-timeout"
            ) || (tok == "--from-vault" && has_vault_selector(after_lead, idx))
            {
                idx += 2;
                continue;
            }
            if !tok.starts_with('-') {
                break;
            }
            idx += 1;
        }
        if saw_help {
            &after_lead[..=idx]
        } else {
            &after_lead[..1]
        }
    } else {
        after_lead
    };
    let (_, help_json, words) =
        split_subcommand_global_flags(lead_dir.clone(), lead_json, help_args)?;
    if agent::help(&words, help_json)? {
        return Ok(0);
    }
    if matches!(
        words.first().map(String::as_str),
        Some("-v" | "-V" | "--version" | "version")
    ) {
        if help_json {
            print_json(&serde_json::json!({"version":VERSION}));
        } else {
            println!("loop {VERSION}");
        }
        return Ok(0);
    }

    let sub = after_lead[0].to_lowercase();
    let sub_raw = &after_lead[1..];

    if sub == "use" {
        return handle_use(lead_dir, lead_json, sub_raw).await;
    }
    if sub == "wrap" {
        return handle_wrap(&lead_dir, lead_json, sub_raw).await;
    }

    let (data_dir, json, args) = split_subcommand_global_flags(lead_dir, lead_json, sub_raw)?;

    match sub.as_str() {
        "reason" => reason::command(&args, json),
        "work" => work::command(&data_dir, &args),
        "discover" => handle_discover(&data_dir, json, &args).await,
        "run" => handle_run(&data_dir, &args, json).await,
        "update" => update::run(&args, json),
        "doctor" => handle_doctor(&data_dir, &args, json).await,
        "account" => auth::account_command(&data_dir, &args, json).await,
        "login" => auth::cmd_login(&data_dir, &args, json).await,
        "logout" => auth::cmd_logout(&data_dir, &args, json).await,
        "owner" => owner::cmd_owner(&data_dir, &args, json).await,
        "digest" => owner::cmd_digest(&data_dir, &args, json).await,
        "approvals" => owner::cmd_approvals(&data_dir, &args, json).await,
        "alerts" => owner::cmd_alerts(&data_dir, &args, json).await,
        "policy" => owner::cmd_policy(&data_dir, &args, json).await,
        "connections" | "apps" => owner::cmd_connections(&data_dir, &args, json).await,
        "computers" | "devices" => owner::cmd_computers(&data_dir, &args, json).await,
        "settings" => owner::cmd_settings(&data_dir, &args, json).await,
        "agents" => {
            if owner::is_cloud_agents_args(&args) {
                owner::cmd_agents(&data_dir, &args, json).await
            } else {
                profiles::command(&data_dir, &args, json).await
            }
        }
        "setup" => setup::wizard(&data_dir, &args, json).await,
        "mcp" => mcp::serve(&data_dir, &args, json).await,
        "up" => {
            let mut name: Option<String> = None;
            let mut foreground = false;
            let mut relay_url: Option<String> = env_relay_url();
            let mut saw_relay_flag = false;
            let mut no_relay = false;

            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--name" => name = Some(next_val(&args, &mut i, "--name")?.to_string()),
                    "--foreground" => {
                        foreground = true;
                        i += 1;
                    }
                    "--relay-url" => {
                        relay_url = Some(next_val(&args, &mut i, "--relay-url")?.to_string());
                        saw_relay_flag = true;
                    }
                    "--no-relay" => {
                        no_relay = true;
                        saw_relay_flag = true;
                        i += 1;
                    }
                    other => return Err(anyhow!("Unknown option for `loop up`: {other}")),
                }
            }

            if let Some(ref raw_name) = name {
                let clean = sanitize_label(raw_name);
                if clean.is_empty() || is_reserved_peer_name(&clean) {
                    return Err(anyhow!(
                        "Invalid or reserved computer name \"{raw_name}\" (do not use an empty name or a reserved name like `local`, `self`, `all`, or `none`)."
                    ));
                }
            }

            if foreground {
                let target_changes = Arc::new(tokio::sync::Notify::new());
                let cloud = connect::serve(data_dir.clone(), target_changes.clone());
                run_daemon_with_bridge(
                    DaemonOptions {
                        data_dir,
                        name,
                        relay_url,
                        no_relay,
                    },
                    cloud,
                    Arc::new(CliDaemonBridge { target_changes }),
                )
                .await?;
                return Ok(0);
            }

            let status =
                start_daemon_background(&data_dir, name.as_deref(), relay_url.as_deref(), no_relay)
                    .await?;

            if json {
                print_json(&status);
            } else {
                if status.already_running {
                    println!(
                        "Loop is already running on this computer: {} ({})",
                        status.name, status.device_id
                    );
                    if name.is_some() || saw_relay_flag {
                        eprintln!(
                            "Note: Loop was already running, so the flags you passed (--name/--no-relay/--relay-url) were not used. Run `loop down && loop up ...` to use them."
                        );
                    }
                } else {
                    println!(
                        "Loop is running on this computer: {} ({})",
                        status.name, status.device_id
                    );
                }
                println!("Loop ID: {}", status.endpoint_id);
                println!("Local control file: {}", status.socket);
            }
            Ok(0)
        }

        "down" => {
            reject_extra_args(&args, "loop down")?;
            let DaemonData::Shutdown(reply) = rpc_call(&data_dir, &DaemonRequest::Shutdown).await?
            else {
                return Err(anyhow!("Loop gave an unexpected answer (shutdown)"));
            };
            if json {
                print_json(&reply);
            } else {
                println!("Loop stopped.");
            }
            Ok(0)
        }

        "status" => {
            reject_extra_args(&args, "loop status")?;
            let DaemonData::Status(status) = rpc_call(&data_dir, &DaemonRequest::Status).await?
            else {
                return Err(anyhow!("Loop gave an unexpected answer (status)"));
            };
            if json {
                print_json(&status);
            } else {
                println!("Computer: {} ({})", status.name, status.device_id);
                println!("Loop ID: {}", status.endpoint_id);
                println!(
                    "Secure link server: {}",
                    status
                        .relay_url
                        .as_deref()
                        .unwrap_or("disabled (--no-relay)")
                );
                println!(
                    "Other computers: {} may use this computer, {} in total",
                    status.allowed_peers, status.peer_count
                );
                println!("Apps on this computer: {}", status.target_count);
                if let Some(session) = auth::load_session(&data_dir) {
                    let origin = session.origin.trim_end_matches('/');
                    println!(
                        "Account: signed in ({}, {})",
                        origin,
                        if session.paired_computer.is_some() {
                            "computer added"
                        } else {
                            "account only"
                        }
                    );
                    println!(
                        "Note: Local `loop mcp` omits Cloud-hosted apps; use {origin}/mcp (via `curl -fsSL {origin}/connect.mjs | node -`) for unified apps."
                    );
                } else {
                    println!("Account: not signed in (run `loop login` to add this computer to your Loop account)");
                }
                println!("Local control file: {}", status.socket);
            }
            Ok(0)
        }

        "network" => {
            use loop_pipe::network::Action;
            let words: Vec<_> = args.iter().map(String::as_str).collect();
            let action = match words.as_slice() {
                ["create"] => Action::Create,
                ["status"] | [] => Action::Status,
                ["invite", name] => Action::Invite { name: name.to_string() },
                ["join", rest @ ..] => {
                    let mut ticket: Option<String> = None;
                    let mut name: Option<String> = None;
                    let mut relay_url: Option<String> = env_relay_url();
                    let mut no_relay = false;
                    let join_args = &args[1..];
                    let mut i = 0;
                    while i < join_args.len() {
                        match join_args[i].as_str() {
                            "--name" => {
                                name = Some(next_val(join_args, &mut i, "--name")?.to_string())
                            }
                            "--relay-url" => {
                                relay_url =
                                    Some(next_val(join_args, &mut i, "--relay-url")?.to_string())
                            }
                            "--no-relay" => {
                                no_relay = true;
                                i += 1;
                            }
                            other if other.starts_with('-') => {
                                return Err(anyhow!(
                                    "Unknown option for `loop network join`: {other}"
                                ))
                            }
                            pos => {
                                if ticket.is_none() {
                                    ticket = Some(pos.to_string());
                                    i += 1;
                                } else {
                                    return Err(anyhow!(
                                        "Unexpected extra argument for `loop network join`: {pos}"
                                    ));
                                }
                            }
                        }
                    }
                    let _ = rest;
                    let ticket = ticket.ok_or_else(|| {
                        anyhow!(
                            "Usage: loop network join <loopnet1_ticket> [--name <label>] [--relay-url <url>] [--no-relay]"
                        )
                    })?;
                    if let Some(ref raw_name) = name {
                        let clean = sanitize_label(raw_name);
                        if clean.is_empty() || is_reserved_peer_name(&clean) {
                            return Err(anyhow!(
                                "Invalid or reserved computer name \"{raw_name}\" (do not use an empty name or a reserved name like `local`, `self`, `all`, or `none`)."
                            ));
                        }
                    }
                    start_daemon_background(
                        &data_dir,
                        name.as_deref(),
                        relay_url.as_deref(),
                        no_relay,
                    )
                    .await?;
                    Action::Join { ticket }
                }
                ["share", "--all"] => Action::ShareAll,
                ["share", rest @ ..] if !rest.is_empty() && !rest.iter().any(|w| w.starts_with('-')) => {
                    let targets: Vec<String> = rest
                        .iter()
                        .flat_map(|part| part.split(','))
                        .map(|t| t.trim().to_owned())
                        .filter(|t| !t.is_empty())
                        .collect();
                    if targets.is_empty() {
                        return Err(anyhow!("Usage: loop network share --all|<target1,target2>"));
                    }
                    Action::Share { targets }
                }
                ["unshare"] => Action::Share { targets: vec![] },
                ["transfer",peer]=>Action::Transfer{peer:peer.to_string()},
                ["leave"]=>Action::Leave,
                ["recover"]=>Action::Recover,
                ["remove", peer] => Action::Remove { peer: peer.to_string() },
                _ => return Err(anyhow!("Usage: loop network create | status | invite <name> | join <ticket> [--name <label>] [--relay-url <url>] [--no-relay] | share --all|<targets> | unshare | remove <peer> | transfer <peer> | leave | recover")),
            };
            match rpc_call(&data_dir, &DaemonRequest::Network { action }).await? {
                DaemonData::Report { report } if json => print_json(&report),
                DaemonData::Report { report } => {
                    println!("{}", report["message"].as_str().unwrap_or_default())
                }
                DaemonData::Network(n) if json => print_json(&n),
                DaemonData::Network(n) => {
                    if n.full_access {
                        println!(
                            "Network version {}. Access for everyone on your network: all (full access)",
                            n.revision
                        );
                    } else {
                        println!(
                            "Network version {}. Sharing: {}. Computers added later start with full access; run `loop network share` again to narrow them.",
                            n.revision,
                            if n.shared.is_empty() {
                                "nothing".to_string()
                            } else {
                                n.shared.join(", ")
                            }
                        );
                    }
                    if !n.individual.is_empty() {
                        println!(
                            "Separate access for {}. Run `loop peers` to see it.",
                            n.individual.join(", ")
                        );
                    }
                    if !n.pending.is_empty() {
                        println!(
                            "Waiting for these computers to confirm the change: {}",
                            n.pending.join(", ")
                        );
                    }
                    if !n.pending_removals.is_empty() {
                        println!(
                            "Waiting to tell these computers that they were removed: {}",
                            n.pending_removals.join(", ")
                        );
                    }
                    for (id, name) in n.members {
                        println!(
                            "  {name} ({id}){}",
                            if id == n.owner { " [network owner]" } else { "" }
                        );
                    }
                }
                DaemonData::Invite(i) if json => print_json(&i),
                DaemonData::Invite(i) => println!(
                    "Private invite for one use, valid for 1 hour. Run this on the computer that joins:\n  {}",
                    i.join_command
                ),
                _ => return Err(anyhow!("Unexpected network response")),
            }
            Ok(0)
        }

        "invite" => {
            let mut ttl_secs: Option<u64> = None;
            let mut max_uses: u32 = 1;
            let mut auto_allow = false;
            let mut only: Option<Vec<String>> = None;
            let mut all = false;
            let mut grant_ttl_secs: Option<u64> = None;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--auto-allow" => {
                        auto_allow = true;
                        i += 1;
                    }
                    "--ttl" => {
                        let raw = next_val(&args, &mut i, "--ttl")?;
                        ttl_secs = Some(parse_duration_secs(raw).context("Invalid --ttl")?);
                    }
                    "--only" => {
                        let raw_list = next_val(&args, &mut i, "--only")?;
                        only = Some(raw_list.split(',').map(|s| s.to_string()).collect());
                    }
                    "--all" => {
                        all = true;
                        i += 1;
                    }
                    "--grant-ttl" => {
                        let raw = next_val(&args, &mut i, "--grant-ttl")?;
                        grant_ttl_secs =
                            Some(parse_duration_secs(raw).context("Invalid --grant-ttl")?);
                    }
                    "--max-uses" => {
                        max_uses = next_val(&args, &mut i, "--max-uses")?
                            .parse()
                            .context("--max-uses must be a positive integer")?;
                    }
                    other => return Err(anyhow!("Unknown option for `loop invite`: {other}")),
                }
            }
            if all && only.is_some() {
                return Err(anyhow!("Cannot combine --all and --only on `loop invite`"));
            }
            let DaemonData::Invite(inv) = rpc_call(
                &data_dir,
                &DaemonRequest::Invite {
                    ttl_secs,
                    max_uses,
                    auto_allow,
                    only,
                    all,
                    grant_ttl_secs,
                },
            )
            .await?
            else {
                return Err(anyhow!("Loop gave an unexpected answer (invite)"));
            };
            if json {
                print_json(&inv);
            } else {
                println!("Run this on the other computer:");
                println!("  {}", inv.join_command);
                if inv.full_access {
                    println!("Access: In the loop (full access to everything you add)");
                } else if let Some(ref targets) = inv.allow_targets {
                    if targets.is_empty() {
                        println!(
                            "Access: Selected (nothing shared yet. Give access with `loop allow <name> --only <items>`)"
                        );
                    } else {
                        println!("Access: Selected ({})", targets.join(", "));
                    }
                }
                if let Some(grant_ttl) = inv.grant_ttl_secs {
                    println!(
                        "Access ends {} after the computer joins.",
                        format_remaining(now_unix_secs().saturating_add(grant_ttl))
                    );
                }
                if !auto_allow {
                    println!(
                        "\nThen allow it here: find it with `loop peers`, then run `loop allow <id> --only <items>` (or `--all`)."
                    );
                }
            }
            Ok(0)
        }

        "join" => {
            let mut ticket: Option<String> = None;
            let mut name: Option<String> = None;
            let mut relay_url: Option<String> = env_relay_url();
            let mut no_relay = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--name" => name = Some(next_val(&args, &mut i, "--name")?.to_string()),
                    "--relay-url" => {
                        relay_url = Some(next_val(&args, &mut i, "--relay-url")?.to_string())
                    }
                    "--no-relay" => {
                        no_relay = true;
                        i += 1;
                    }
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop join`: {other}"))
                    }
                    pos => {
                        if ticket.is_none() {
                            ticket = Some(pos.to_string());
                        } else {
                            return Err(anyhow!("Unexpected extra argument: {pos}"));
                        }
                        i += 1;
                    }
                }
            }
            let ticket = ticket.ok_or_else(|| anyhow!("Usage: loop join <loop1_ticket>"))?;

            // Auto-start daemon if not running yet, honoring relay configuration.
            let _ =
                start_daemon_background(&data_dir, name.as_deref(), relay_url.as_deref(), no_relay)
                    .await?;

            let DaemonData::Join(joined) =
                rpc_call(&data_dir, &DaemonRequest::Join { ticket, name }).await?
            else {
                return Err(anyhow!("Loop gave an unexpected answer (join)"));
            };
            if json {
                print_json(&joined);
            } else {
                println!(
                    "Joined {} ({}). Approval on that computer: {}",
                    joined.host_name, joined.host_device_id, joined.host_approval_status
                );
                if joined.host_approval_status == "pending" {
                    println!(
                        "Ask the person who owns that computer to run: loop allow {} --only <items>",
                        joined.my_device_id
                    );
                }
            }
            Ok(0)
        }

        "peers" => {
            reject_extra_args(&args, "loop peers")?;
            let DaemonData::Peers(reply) = rpc_call(&data_dir, &DaemonRequest::Peers).await? else {
                return Err(anyhow!("Loop gave an unexpected answer (peers)"));
            };
            if json {
                print_json(&reply);
            } else if reply.peers.is_empty() {
                println!("No other computers yet. Make an invite code with `loop invite`.");
            } else {
                for p in &reply.peers {
                    let is_pending = p.status == loop_pipe::state::PeerStatus::Pending;
                    let is_allowed = p.status == loop_pipe::state::PeerStatus::Allowed;
                    let scope = if p.full_access {
                        " [in-the-loop]".to_string()
                    } else if let Some(ref arr) = p.allow_targets {
                        let items = if arr.is_empty() {
                            "nothing".to_string()
                        } else {
                            arr.join(",")
                        };
                        if is_pending {
                            format!(" pending-only=[{items}]")
                        } else {
                            format!(" only=[{items}]")
                        }
                    } else if is_allowed {
                        " only=[nothing]".to_string()
                    } else {
                        String::new()
                    };
                    let out = if p.outbound { " | outbound" } else { "" };
                    let exp = if let Some(ts) = p.expires_at {
                        format!(" expires={}", format_remaining(ts))
                    } else if let Some(ttl) = p.pending_grant_ttl_secs {
                        format!(" pending-ttl={}", format_duration_brief(ttl))
                    } else {
                        String::new()
                    };
                    println!(
                        "  {}  {}  [inbound:{}{}]{}{}",
                        p.device_id,
                        p.name,
                        p.status.as_str(),
                        out,
                        scope,
                        exp
                    );
                }
            }
            Ok(0)
        }

        "allow" => {
            let mut peer: Option<String> = None;
            let mut only: Option<Vec<String>> = None;
            let mut add: Option<Vec<String>> = None;
            let mut remove: Option<Vec<String>> = None;
            let mut all = false;
            let mut none = false;
            let mut ttl_secs: Option<u64> = None;
            let mut permanent = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--only" => {
                        let raw_list = next_val(&args, &mut i, "--only")?;
                        only = Some(raw_list.split(',').map(|s| s.to_string()).collect());
                    }
                    "--add" => {
                        let raw_list = next_val(&args, &mut i, "--add")?;
                        add = Some(raw_list.split(',').map(|s| s.to_string()).collect());
                    }
                    "--remove" => {
                        let raw_list = next_val(&args, &mut i, "--remove")?;
                        remove = Some(raw_list.split(',').map(|s| s.to_string()).collect());
                    }
                    "--all" => {
                        all = true;
                        i += 1;
                    }
                    "--none" => {
                        none = true;
                        i += 1;
                    }
                    "--ttl" => {
                        let raw = next_val(&args, &mut i, "--ttl")?;
                        ttl_secs = Some(parse_duration_secs(raw).context("Invalid --ttl")?);
                    }
                    "--permanent" => {
                        permanent = true;
                        i += 1;
                    }
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop allow`: {other}"))
                    }
                    pos => {
                        if peer.is_none() {
                            peer = Some(pos.to_string());
                        } else {
                            return Err(anyhow!(
                                "Unexpected extra argument for `loop allow`: {pos}"
                            ));
                        }
                        i += 1;
                    }
                }
            }
            let has_delta = add.is_some() || remove.is_some();
            if usize::from(all)
                + usize::from(none)
                + usize::from(only.is_some())
                + usize::from(has_delta)
                > 1
            {
                return Err(anyhow!(
                    "Cannot combine --all, --only, --none, and --add/--remove on `loop allow`"
                ));
            }
            if permanent && ttl_secs.is_some() {
                return Err(anyhow!(
                    "Cannot combine --permanent and --ttl on `loop allow`"
                ));
            }
            let peer = peer.ok_or_else(|| {
                anyhow!(
                    "Usage: loop allow <peer> [--only pat1,pat2 | --add pat1,pat2 | --remove pat1,pat2 | --none | --all] [--ttl <dur> | --permanent]"
                )
            })?;
            let DaemonData::Allow(reply) = rpc_call(
                &data_dir,
                &DaemonRequest::Allow {
                    peer,
                    only,
                    add,
                    remove,
                    all,
                    none,
                    ttl_secs,
                    permanent,
                },
            )
            .await?
            else {
                return Err(anyhow!("Loop gave an unexpected answer (allow)"));
            };
            if json {
                print_json(&reply);
            } else {
                let scope = if reply.peer.full_access {
                    " (In the loop — full access)".to_string()
                } else {
                    match reply.peer.allow_targets.as_deref() {
                        Some(targets) if !targets.is_empty() => {
                            format!(" (Selected: {})", targets.join(", "))
                        }
                        _ => " (Selected: nothing shared yet — pass --only <items> to share)"
                            .to_string(),
                    }
                };
                let exp = reply
                    .peer
                    .expires_at
                    .map(|ts| format!(" (expires in {})", format_remaining(ts)))
                    .unwrap_or_default();
                println!(
                    "{} ({}) can now use this computer{}{}.",
                    reply.peer.name, reply.peer.device_id, scope, exp
                );
            }
            Ok(0)
        }

        "revoke" => {
            if args.len() != 1 || args[0].starts_with('-') {
                return Err(anyhow!("Usage: loop revoke <peer>"));
            }
            let DaemonData::Revoke(reply) = rpc_call(
                &data_dir,
                &DaemonRequest::Revoke {
                    peer: args[0].clone(),
                },
            )
            .await?
            else {
                return Err(anyhow!("Loop gave an unexpected answer (revoke)"));
            };
            if json {
                print_json(&reply);
            } else {
                println!(
                    "Stopped access for {} and closed its open links.",
                    reply.device_id
                );
            }
            Ok(0)
        }

        "forget" => {
            if args.len() != 1 || args[0].starts_with('-') {
                return Err(anyhow!("Usage: loop forget <peer>"));
            }
            let DaemonData::Removed(reply) = rpc_call(
                &data_dir,
                &DaemonRequest::Forget {
                    peer: args[0].clone(),
                },
            )
            .await?
            else {
                return Err(anyhow!("Loop gave an unexpected answer (forget)"));
            };
            if json {
                print_json(&reply);
            } else {
                println!("Removed {} from your list of computers.", reply.removed);
            }
            Ok(0)
        }

        "autostart" | "service" => autostart::command(&data_dir, &args, json),

        "log" | "activity" => handle_log(&data_dir, json, &args),

        "add" => handle_add(&data_dir, json, &args).await,

        "list" | "ls" => handle_list(&data_dir, json, &args).await,

        "remove" | "rm" => {
            if args.len() != 1 || args[0].starts_with('-') {
                return Err(anyhow!("Usage: loop remove <name>"));
            }
            let DaemonData::Removed(reply) = rpc_call(
                &data_dir,
                &DaemonRequest::Unexpose {
                    name: args[0].clone(),
                },
            )
            .await?
            else {
                return Err(anyhow!("Loop gave an unexpected answer (remove)"));
            };
            if json {
                print_json(&reply);
            } else {
                println!("Removed \"{}\" from Loop.", reply.removed);
            }
            Ok(0)
        }

        "map" | "search" | "inventory" | "inspect" => {
            let exact = if sub == "inspect" {
                if args.len() != 1 || args[0].starts_with('-') {
                    return Err(anyhow!("Usage: loop inspect <target>"));
                }
                let raw = args[0].trim();
                let valid = if let Some((m, t)) = raw.split_once('/') {
                    !m.is_empty() && !t.is_empty() && !t.contains('/')
                } else {
                    !raw.is_empty()
                };
                if !valid {
                    return Err(anyhow!("Usage: loop inspect <target>"));
                }
                Some(raw)
            } else {
                None
            };
            let mut query: Option<String> = None;
            let mut peer: Option<String> = None;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--peer" => peer = Some(next_val(&args, &mut i, "--peer")?.to_string()),
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop {sub}`: {other}"))
                    }
                    pos => {
                        if sub == "inventory" {
                            return Err(anyhow!("Usage: loop inventory [--peer <name-or-id>]"));
                        }
                        if query.is_none() {
                            query = Some(pos.to_string());
                        } else {
                            return Err(anyhow!(
                                "Unexpected extra argument for `loop {sub}`: {pos}"
                            ));
                        }
                        i += 1;
                    }
                }
            }

            if let Some(target) = exact {
                let entry = resolve_inspect_target(&data_dir, target).await?;
                let mut mcp_actions: Option<serde_json::Value> = None;
                let mut mcp_actions_error: Option<String> = None;
                if entry.kind == "mcp" && entry.online && !entry.endpoint_id.is_empty() {
                    let route = format!("{}/{}", entry.endpoint_id, entry.name);
                    let policy = loop_pipe::whitelist::ActionPolicy {
                        target_allow: if entry.allowed_tools.is_empty() {
                            None
                        } else {
                            Some(entry.allowed_tools.clone())
                        },
                        caller_allow: None,
                    };
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        mcp::bridge::use_server(&data_dir, "cli-inspect", &route, &policy, None),
                    )
                    .await
                    {
                        Ok(Ok(val)) => mcp_actions = Some(val),
                        Ok(Err(err)) => mcp_actions_error = Some(err.to_string()),
                        Err(_) => {
                            mcp_actions_error =
                                Some("Timed out reading actions from this app.".into())
                        }
                    }
                }
                if json {
                    let mut out = serde_json::json!({"ok": true, "target": entry});
                    if let Some(actions) = mcp_actions {
                        out["actions"] = actions;
                    }
                    if let Some(err) = mcp_actions_error {
                        out["actionsError"] = serde_json::json!(err);
                    }
                    print_json(&out);
                } else {
                    println!("App: {}", entry.target);
                    println!("Kind: {}", entry.kind);
                    println!("Location: {} ({})", entry.machine, entry.location);
                    println!(
                        "Status: {}",
                        if entry.online {
                            "online"
                        } else {
                            "offline (cached)"
                        }
                    );
                    println!("Summary: {}", entry.summary);
                    if entry.kind != "mcp" {
                        println!("Takes arguments: {}", entry.allow_args);
                    }
                    if !entry.allowed_subcommands.is_empty() {
                        println!(
                            "Allowed first arguments: {}",
                            entry.allowed_subcommands.join(", ")
                        );
                    }
                    if !entry.allowed_tools.is_empty() {
                        println!("Allowed actions: {}", entry.allowed_tools.join(", "));
                    }
                    let life = target_lifetime_suffix(entry.expires_at, entry.ephemeral);
                    if !life.is_empty() {
                        println!("Lifetime:{}", life);
                    }
                    if let Some(actions) = mcp_actions.and_then(|v| v.as_array().cloned()) {
                        println!("\nActions ({}):", actions.len());
                        for a in &actions {
                            let name = a["name"].as_str().unwrap_or("");
                            let desc = a["description"]
                                .as_str()
                                .unwrap_or("")
                                .lines()
                                .next()
                                .unwrap_or("")
                                .trim();
                            let tag = if a["annotations"]["readOnlyHint"] == true {
                                " [read-only]"
                            } else if a["annotations"]["destructiveHint"] == true {
                                " [destructive]"
                            } else {
                                ""
                            };
                            if desc.is_empty() {
                                println!("  {name}{tag}");
                            } else {
                                println!("  {name}{tag}  —  {}", sanitize_terminal_text(desc));
                            }
                        }
                    } else if let Some(err) = mcp_actions_error {
                        println!("\nActions unavailable: {}", sanitize_terminal_text(&err));
                    }
                }
                return Ok(0);
            }
            let DaemonData::Map(map) =
                rpc_call(&data_dir, &DaemonRequest::Map { query, peer }).await?
            else {
                return Err(anyhow!("Loop gave an unexpected answer (map)"));
            };
            if json {
                print_json(&map);
            } else {
                println!("Computers ({}):", map.machines.len());
                for m in &map.machines {
                    let state = if m.availability.is_empty() {
                        if m.online {
                            "online"
                        } else {
                            "offline"
                        }
                    } else if m.availability == "unreachable" {
                        "offline"
                    } else {
                        &m.availability
                    };
                    println!("  {} [{}] ({})", m.name, state, m.device_id);
                    if m.availability == "pending" {
                        println!("    Waiting for approval on that computer. There, run `loop peers`, then `loop allow <id> --only <items>`.");
                    } else if let Some(error) = &m.error {
                        println!("    {}", sanitize_terminal_text(error));
                    }
                }
                if map.targets.is_empty() {
                    println!("\nNo apps you can use yet. Run `loop doctor` for next steps.");
                } else {
                    println!("\nApps ({}):", map.targets.len());
                    for t in &map.targets {
                        let status_tag = if t.online { "" } else { "  [offline]" };
                        println!(
                            "  {}  [{}]  {}{}{}",
                            t.target,
                            t.kind,
                            t.summary,
                            target_lifetime_suffix(t.expires_at, t.ephemeral),
                            status_tag
                        );
                    }
                }
            }
            Ok(0)
        }

        other => Err(anyhow!(
            "Unknown command \"{other}\". Run `loop help` for usage."
        )),
    }
}

async fn execute_run(parsed: ParsedRunArgs) -> Result<i32> {
    let opts = parsed.options;
    if opts.pty && parsed.json && !opts.dry_run {
        return Err(anyhow!("Cannot combine --pty with --json"));
    }
    if opts.pty && opts.no_input {
        return Err(anyhow!("Cannot combine --pty with --no-input"));
    }
    if opts.dry_run {
        let preview = serde_json::json!({"ok":true,"dryRun":true,"target":parsed.target,"args":parsed.cmd_args,"pty":opts.pty,"noInput":opts.no_input,"timeoutSeconds":opts.timeout,"operationId":opts.operation_id});
        if parsed.json {
            print_json(&preview);
        } else {
            println!("Dry run (offline argument preview):");
            println!("  App: {}", parsed.target);
            println!(
                "  Args: {}",
                if parsed.cmd_args.is_empty() {
                    "(none)".to_string()
                } else {
                    parsed.cmd_args.join(" ")
                }
            );
            if opts.pty {
                println!("  PTY: true");
            }
            if opts.no_input {
                println!("  No-input: true");
            }
            if let Some(t) = opts.timeout {
                println!("  Timeout: {t}s");
            }
            if let Some(ref op) = opts.operation_id {
                println!("  Operation ID: {op}");
            }
        }
        return Ok(0);
    }
    if let Some(id) = &opts.operation_id {
        agent::reserve(&parsed.data_dir, id)?;
    }
    let pipe_stdin = opts.pty || (!opts.no_input && !std::io::stdin().is_terminal());
    let pty = opts.pty.then(loop_pipe::pty::terminal_size);
    let (code, maybe_json) = run_streaming(
        &parsed.data_dir,
        &DaemonRequest::Run {
            target: parsed.target,
            args: parsed.cmd_args,
            pty,
            envelope_json: None,
            capability_token: None,
        },
        pipe_stdin,
        parsed.json,
        opts.timeout,
    )
    .await?;

    if let Some(payload) = maybe_json {
        print_json(&payload);
    }
    Ok(code)
}

async fn resolve_inspect_target(
    data_dir: &Path,
    target: &str,
) -> Result<loop_pipe::protocol::MapTargetEntry> {
    if let Some((m, n)) = target.split_once('/') {
        let DaemonData::Map(map) = rpc_call(
            data_dir,
            &DaemonRequest::Map {
                query: None,
                peer: Some(m.to_owned()),
            },
        )
        .await?
        else {
            return Err(anyhow!("Loop gave an unexpected answer (inspect)"));
        };
        let single_machine = map.machines.len() == 1;
        let mut matches = map.targets.into_iter().filter(|t| {
            t.target.eq_ignore_ascii_case(target)
                || (single_machine && t.name.eq_ignore_ascii_case(n))
                || ((m.eq_ignore_ascii_case("local") || m.eq_ignore_ascii_case("self"))
                    && t.location == "local"
                    && t.name.eq_ignore_ascii_case(n))
        });
        let entry = matches
            .next()
            .ok_or_else(|| anyhow!("App not found: {target}"))?;
        if matches.next().is_some() {
            return Err(anyhow!("More than one app matches: {target}"));
        }
        return Ok(entry);
    }

    // Bare name: prefer local first (0ms), then resolve uniquely across the whole Loop.
    let DaemonData::Map(local_map) = rpc_call(
        data_dir,
        &DaemonRequest::Map {
            query: None,
            peer: Some("local".into()),
        },
    )
    .await?
    else {
        return Err(anyhow!("Loop gave an unexpected answer (inspect)"));
    };
    if let Some(local) = local_map
        .targets
        .into_iter()
        .find(|t| t.location == "local" && t.name.eq_ignore_ascii_case(target))
    {
        return Ok(local);
    }

    let DaemonData::Map(map) = rpc_call(
        data_dir,
        &DaemonRequest::Map {
            query: None,
            peer: None,
        },
    )
    .await?
    else {
        return Err(anyhow!("Loop gave an unexpected answer (inspect)"));
    };
    let mut matches: Vec<_> = map
        .targets
        .into_iter()
        .filter(|t| t.location == "remote" && t.name.eq_ignore_ascii_case(target))
        .collect();
    matches.sort_by(|a, b| a.target.cmp(&b.target));
    match matches.len() {
        0 => Err(anyhow!("App not found: {target}")),
        1 => Ok(matches.into_iter().next().unwrap()),
        _ => {
            let choices: Vec<String> = matches
                .iter()
                .map(|t| {
                    if t.online {
                        t.target.clone()
                    } else {
                        format!("{} (offline)", t.target)
                    }
                })
                .collect();
            Err(anyhow!(
                "\"{target}\" is on more than one computer: {}. Use <computer>/{target}.",
                choices.join(", ")
            ))
        }
    }
}

async fn handle_use(lead_dir: PathBuf, lead_json: bool, sub_raw: &[String]) -> Result<i32> {
    let sep_idx = sub_raw.iter().position(|a| a == "--");
    let before_sep = sep_idx.map_or(sub_raw, |idx| &sub_raw[..idx]);
    let mut listen: Option<String> = None;
    let mut allow_non_loopback = false;
    let mut filtered_loop_part: Vec<String> = Vec::new();
    let mut i = 0;
    while i < before_sep.len() {
        match before_sep[i].as_str() {
            "--listen" | "-L" => {
                listen = Some(next_val(before_sep, &mut i, "--listen")?.to_string());
            }
            "--allow-non-loopback" => {
                allow_non_loopback = true;
                i += 1;
            }
            _ => {
                filtered_loop_part.push(before_sep[i].clone());
                i += 1;
            }
        }
    }
    if let Some(idx) = sep_idx {
        filtered_loop_part.extend(sub_raw[idx..].iter().cloned());
    }

    let mut parsed = parse_run_args(lead_dir, lead_json, &filtered_loop_part)?;

    if parsed.options.dry_run {
        return execute_run(parsed).await;
    }

    let explicit_tunnel = listen.is_some() || allow_non_loopback;
    let mut resolved_kind: Option<String> = None;

    if let Some((m, n)) = parsed.target.split_once('/') {
        if !explicit_tunnel {
            if let Ok(DaemonData::Map(map)) = rpc_call(
                &parsed.data_dir,
                &DaemonRequest::Map {
                    query: None,
                    peer: Some(m.to_owned()),
                },
            )
            .await
            {
                let single_machine = map.machines.len() == 1;
                resolved_kind = map
                    .targets
                    .into_iter()
                    .find(|t| {
                        t.target.eq_ignore_ascii_case(&parsed.target)
                            || (single_machine && t.name.eq_ignore_ascii_case(n))
                            || ((m.eq_ignore_ascii_case("local") || m.eq_ignore_ascii_case("self"))
                                && t.location == "local"
                                && t.name.eq_ignore_ascii_case(n))
                    })
                    .map(|t| t.kind);
            }
        }
    } else {
        // Bare name: prefer local (0ms), otherwise resolve uniquely across the whole Loop.
        let local_entry = match rpc_call(
            &parsed.data_dir,
            &DaemonRequest::Map {
                query: None,
                peer: Some("local".into()),
            },
        )
        .await
        {
            Ok(DaemonData::Map(map)) => map
                .targets
                .into_iter()
                .find(|t| t.location == "local" && t.name.eq_ignore_ascii_case(&parsed.target)),
            Err(e) => return Err(e),
            _ => None,
        };
        if let Some(entry) = local_entry {
            resolved_kind = Some(entry.kind);
        } else {
            let DaemonData::Map(map) = rpc_call(
                &parsed.data_dir,
                &DaemonRequest::Map {
                    query: None,
                    peer: None,
                },
            )
            .await?
            else {
                return Err(anyhow!(
                    "Loop gave an unexpected answer while looking up the app"
                ));
            };
            let mut matches: Vec<_> = map
                .targets
                .into_iter()
                .filter(|t| t.location == "remote" && t.name.eq_ignore_ascii_case(&parsed.target))
                .collect();
            matches.sort_by(|a, b| a.target.cmp(&b.target));
            match matches.as_slice() {
                [] => {
                    let mut offline: Vec<String> = map
                        .machines
                        .into_iter()
                        .filter(|m| m.location == "remote" && !m.online)
                        .map(|m| m.name)
                        .collect();
                    offline.sort();
                    if offline.is_empty() {
                        return Err(anyhow!(
                            "\"{}\" was not found in your Loop. Run `loop list` to see what you can use.",
                            parsed.target
                        ));
                    }
                    return Err(anyhow!(
                        "\"{}\" was not found in your Loop (computers that are off: {}). Run `loop list` to see what you can use.",
                        parsed.target,
                        offline.join(", ")
                    ));
                }
                [entry] => {
                    if !entry.online {
                        return Err(anyhow!(
                            "\"{}\" is on \"{}\", which is currently offline.",
                            entry.name,
                            entry.machine
                        ));
                    }
                    parsed.target = entry.target.clone();
                    resolved_kind = Some(entry.kind.clone());
                }
                many => {
                    let choices: Vec<String> = many
                        .iter()
                        .map(|t| {
                            if t.online {
                                t.target.clone()
                            } else {
                                format!("{} (offline)", t.target)
                            }
                        })
                        .collect();
                    return Err(anyhow!(
                        "\"{}\" is on more than one computer: {}. Use <computer>/{}.",
                        parsed.target,
                        choices.join(", "),
                        parsed.target
                    ));
                }
            }
        }
    }

    if explicit_tunnel {
        if !parsed.cmd_args.is_empty() {
            return Err(anyhow!(
                "This app does not take command arguments (leave out the arguments after `{}`).",
                parsed.target
            ));
        }
        let bind_addr = listen.unwrap_or_else(|| "127.0.0.1:0".to_string());
        run_local_tunnel_listener(
            &parsed.data_dir,
            &bind_addr,
            allow_non_loopback,
            &parsed.target,
        )
        .await?;
        return Ok(0);
    }

    match resolved_kind.as_deref() {
        Some("tcp" | "unix") => {
            if !parsed.cmd_args.is_empty() {
                return Err(anyhow!(
                    "\"{}\" is a service on a computer and does not take command arguments. Run `loop use {} [--listen 127.0.0.1:port]`.",
                    parsed.target,
                    parsed.target
                ));
            }
            if parsed.options.pty
                || parsed.options.no_input
                || parsed.options.timeout.is_some()
                || parsed.options.operation_id.is_some()
            {
                return Err(anyhow!(
                    "Command flags (--pty, --no-input, --timeout, --operation-id) cannot be used with a service on a computer."
                ));
            }
            run_local_tunnel_listener(&parsed.data_dir, "127.0.0.1:0", false, &parsed.target)
                .await?;
            Ok(0)
        }
        Some("pipe" | "mcp") => {
            if parsed.options.pty
                || parsed.options.no_input
                || parsed.options.timeout.is_some()
                || parsed.options.operation_id.is_some()
            {
                return Err(anyhow!(
                    "Command flags (--pty, --no-input, --timeout, --operation-id) cannot be used with a data stream or an MCP app."
                ));
            }
            run_stdio_pipe(&parsed.data_dir, &parsed.target, &parsed.cmd_args).await?;
            Ok(0)
        }
        _ => execute_run(parsed).await,
    }
}

fn parse_tcp_candidate(raw: &str) -> Result<Option<String>> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(None);
    }
    if s.starts_with("https://") {
        return Err(anyhow!(
            "Give the address as host:port, without https:// (for example `:443` or `127.0.0.1:8443`)."
        ));
    }
    let stripped = if let Some(rest) = s.strip_prefix("tcp://") {
        rest
    } else if let Some(rest) = s.strip_prefix("http://") {
        let trimmed = rest.trim_end_matches('/');
        if trimmed.contains('/') {
            return Err(anyhow!(
                "Give the address as host:port, with no path after it (you gave \"{raw}\")."
            ));
        }
        trimmed
    } else {
        s
    };
    if let Some(port) = stripped.strip_prefix(':') {
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(Some(stripped.to_string()));
        }
        return Ok(None);
    }
    if let Some((host, port)) = stripped.rsplit_once(':') {
        if !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
            && (host.eq_ignore_ascii_case("localhost")
                || stripped.parse::<std::net::SocketAddr>().is_ok())
        {
            return Ok(Some(stripped.to_string()));
        }
    }
    if s.starts_with("tcp://") || s.starts_with("http://") {
        return Err(anyhow!(
            "Invalid address \"{raw}\" (use :port, localhost:port, or host:port)."
        ));
    }
    Ok(None)
}

fn parse_unix_socket_candidate(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Some(path) = s.strip_prefix("unix://") {
        return Some(path.to_string());
    }
    let p = Path::new(s);
    if !p.is_absolute() {
        return None;
    }
    if let Ok(meta) = std::fs::metadata(p) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            if meta.file_type().is_socket() {
                return Some(s.to_string());
            }
        }
        // Existing regular files/binaries (e.g. /bin/echo) are executables, not Unix sockets.
        return None;
    }
    if s.ends_with(".sock") || s.ends_with(".socket") {
        return Some(s.to_string());
    }
    None
}

fn handle_log(data_dir: &Path, json: bool, args: &[String]) -> Result<i32> {
    let mut tail: usize = 30;
    let mut app: Option<String> = None;
    let mut caller: Option<String> = None;
    let mut clear = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tail" | "-n" => {
                tail = next_val(args, &mut i, "--tail")?
                    .parse()
                    .context("--tail must be a positive integer")?;
            }
            "--app" => app = Some(next_val(args, &mut i, "--app")?.to_string()),
            "--caller" => caller = Some(next_val(args, &mut i, "--caller")?.to_string()),
            "--clear" => {
                clear = true;
                i += 1;
            }
            other => return Err(anyhow!("Unknown option for `loop log`: {other}")),
        }
    }
    if clear {
        loop_pipe::audit::clear(data_dir)?;
        if json {
            print_json(&serde_json::json!({"ok": true, "cleared": true}));
        } else {
            println!("Cleared activity log.");
        }
        return Ok(0);
    }
    let entries = loop_pipe::audit::read_recent(data_dir, tail, app.as_deref(), caller.as_deref())?;
    if json {
        print_json(&serde_json::json!({"ok": true, "entries": entries}));
        return Ok(0);
    }
    if entries.is_empty() {
        println!("No activity recorded yet.");
        return Ok(0);
    }
    let now = now_unix_secs();
    for e in &entries {
        let age = format_duration_brief(now.saturating_sub(e.ts));
        let target = match &e.action {
            Some(act) => format!("{}:{}", e.app, act),
            None => e.app.clone(),
        };
        let detail = e
            .detail
            .as_deref()
            .map(|d| format!("  —  {}", sanitize_terminal_text(d)))
            .unwrap_or_default();
        println!(
            "  {:>6} ago  [{}]  {}  {}{}",
            age, e.outcome, e.caller, target, detail
        );
    }
    Ok(0)
}

async fn handle_list(data_dir: &Path, json: bool, args: &[String]) -> Result<i32> {
    let mut local_only = false;
    let mut peer: Option<String> = None;
    let mut query: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--local" => {
                local_only = true;
                i += 1;
            }
            "--peer" => {
                peer = Some(next_val(args, &mut i, "--peer")?.to_string());
            }
            other if other.starts_with('-') => {
                return Err(anyhow!("Unknown option for `loop list`: {other}"));
            }
            pos => {
                if query.is_none() {
                    query = Some(pos.to_string());
                    i += 1;
                } else {
                    return Err(anyhow!("Unexpected argument for `loop list`: {pos}"));
                }
            }
        }
    }
    if local_only && peer.is_some() {
        return Err(anyhow!("Cannot combine --local and --peer on `loop list`"));
    }

    if local_only {
        let DaemonData::Targets(mut reply) = rpc_call(data_dir, &DaemonRequest::Targets).await?
        else {
            return Err(anyhow!("Loop gave an unexpected answer (list)"));
        };
        if let Some(ref q) = query {
            let search = loop_pipe::discovery_search::Search::new(q);
            let mut ranked: Vec<_> = reply
                .targets
                .into_iter()
                .filter_map(|t| {
                    let actions = if t.kind == "mcp" {
                        &t.allowed_tools
                    } else {
                        &t.allowed_subcommands
                    };
                    let score = search.score(&t.name, &t.summary, actions)?;
                    Some((score, t))
                })
                .collect();
            ranked.sort_by_key(|(score, _)| std::cmp::Reverse(*score));
            reply.targets = ranked.into_iter().map(|(_, t)| t).collect();
        }
        if json {
            print_json(&reply);
        } else if reply.targets.is_empty() {
            println!(
                "Nothing added on this computer yet. Add a program, an MCP app, or a service on this computer with `loop add <name> <thing>`."
            );
        } else {
            for t in &reply.targets {
                println!(
                    "  {}  [{}]  {}{}",
                    t.name,
                    t.kind,
                    t.summary,
                    target_lifetime_suffix(t.expires_at, t.ephemeral)
                );
            }
        }
        return Ok(0);
    }

    let ranked = query.as_deref().is_some_and(|q| !q.trim().is_empty());
    let DaemonData::Map(mut map) = rpc_call(data_dir, &DaemonRequest::Map { query, peer }).await?
    else {
        return Err(anyhow!("Loop gave an unexpected answer (list)"));
    };
    if !ranked {
        map.targets
            .sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.machine.cmp(&b.machine)));
    }

    if json {
        print_json(&map);
        return Ok(0);
    }

    let mut name_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for t in &map.targets {
        *name_counts.entry(t.name.clone()).or_default() += 1;
    }

    if map.targets.is_empty() {
        let offline: Vec<&str> = map
            .machines
            .iter()
            .filter(|m| m.location == "remote" && !m.online)
            .map(|m| m.name.as_str())
            .collect();
        let pending: Vec<&str> = map
            .machines
            .iter()
            .filter(|m| m.availability == "pending")
            .map(|m| m.name.as_str())
            .collect();
        if offline.is_empty() && pending.is_empty() {
            println!(
                "Nothing in your Loop yet. Add a program, an MCP app, or a service on this computer with `loop add <name> <thing>`."
            );
        } else {
            println!("No available items in your Loop right now.");
            if !offline.is_empty() {
                println!("Offline computers: {}", offline.join(", "));
            }
            if !pending.is_empty() {
                println!("Waiting for approval on: {}", pending.join(", "));
            }
        }
        return Ok(0);
    }

    for t in &map.targets {
        let label = if name_counts.get(&t.name).copied().unwrap_or(0) > 1 {
            t.target.as_str()
        } else {
            t.name.as_str()
        };
        let state = if t.location == "local" {
            "local"
        } else if t.online {
            "online"
        } else {
            "offline"
        };
        println!(
            "  {}  [{}]  {}{}  ({} · {})",
            label,
            t.kind,
            t.summary,
            target_lifetime_suffix(t.expires_at, t.ephemeral),
            t.machine,
            state
        );
    }

    let uncached_offline: Vec<&str> = map
        .machines
        .iter()
        .filter(|m| {
            m.location == "remote"
                && !m.online
                && !map.targets.iter().any(|t| t.endpoint_id == m.endpoint_id)
        })
        .map(|m| m.name.as_str())
        .collect();
    if !uncached_offline.is_empty() {
        println!(
            "\nOff now (nothing saved from them yet): {}",
            uncached_offline.join(", ")
        );
    }
    let pending: Vec<&str> = map
        .machines
        .iter()
        .filter(|m| m.availability == "pending")
        .map(|m| m.name.as_str())
        .collect();
    if !pending.is_empty() {
        println!("Waiting for approval on: {}", pending.join(", "));
    }
    Ok(0)
}

async fn handle_add(data_dir: &Path, json: bool, args: &[String]) -> Result<i32> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum AddMode {
        Auto,
        Mcp,
        Pipe,
        Shell,
    }

    let mut mode = AddMode::Auto;
    let mut allow_args_flag = false;
    let mut no_args = false;
    let mut allowed_subcommands: Vec<String> = Vec::new();
    let mut allowed_actions: Vec<String> = Vec::new();
    let mut cwd: Option<String> = None;
    let mut env_allow: Vec<String> = Vec::new();
    let mut timeout_secs: Option<u64> = None;
    let mut allow_non_loopback = false;
    let mut ttl_secs: Option<u64> = None;
    let mut ephemeral = false;
    let mut description = String::new();
    let mut instructions = String::new();
    let mut positionals: Vec<String> = Vec::new();
    let mut explicit_cmd: Vec<String> = Vec::new();
    let mut saw_sep = false;

    let set_mode = |cur: &mut AddMode, next: AddMode| -> Result<()> {
        if *cur != AddMode::Auto && *cur != next {
            return Err(anyhow!(
                "Cannot combine --mcp, --pipe, and --shell on `loop add`."
            ));
        }
        *cur = next;
        Ok(())
    };

    let mut i = 0;
    while i < args.len() {
        if saw_sep {
            explicit_cmd.push(args[i].clone());
            i += 1;
            continue;
        }
        match args[i].as_str() {
            "--" => {
                saw_sep = true;
                i += 1;
            }
            "--mcp" => {
                set_mode(&mut mode, AddMode::Mcp)?;
                i += 1;
            }
            "--pipe" => {
                set_mode(&mut mode, AddMode::Pipe)?;
                i += 1;
            }
            "--shell" => {
                set_mode(&mut mode, AddMode::Shell)?;
                i += 1;
            }
            "--allow-args" => {
                allow_args_flag = true;
                i += 1;
            }
            "--no-args" => {
                no_args = true;
                i += 1;
            }
            "--allow-subcmds" => {
                let list = next_val(args, &mut i, "--allow-subcmds")?;
                allowed_subcommands = list
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            "--allow-actions" | "--allow-tools" => {
                let list = next_val(args, &mut i, "--allow-actions")?;
                allowed_actions = list
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            "--cwd" => cwd = Some(next_val(args, &mut i, "--cwd")?.to_string()),
            "--env" => {
                let list = next_val(args, &mut i, "--env")?;
                env_allow = list
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            "--timeout" => {
                timeout_secs = Some(
                    next_val(args, &mut i, "--timeout")?
                        .parse()
                        .context("--timeout must be seconds")?,
                );
            }
            "--allow-non-loopback" => {
                allow_non_loopback = true;
                i += 1;
            }
            "--ttl" => {
                let raw = next_val(args, &mut i, "--ttl")?;
                ttl_secs = Some(parse_duration_secs(raw).context("Invalid --ttl")?);
            }
            "--ephemeral" => {
                ephemeral = true;
                i += 1;
            }
            "--desc" | "--description" => {
                description = next_val(args, &mut i, "--desc")?.to_string();
            }
            "--instructions" => {
                let raw = next_val(args, &mut i, "--instructions")?;
                instructions = if let Some(path) = raw.strip_prefix('@') {
                    if path.is_empty() {
                        return Err(anyhow!("--instructions @<file> requires a file path."));
                    }
                    let meta = std::fs::metadata(path)
                        .with_context(|| format!("Cannot read instructions file \"{path}\""))?;
                    if meta.len() > 64 * 1024 {
                        return Err(anyhow!(
                            "Instructions file \"{path}\" is too large (max 64 KiB)."
                        ));
                    }
                    std::fs::read_to_string(path)
                        .with_context(|| format!("Cannot read instructions file \"{path}\""))?
                } else {
                    raw.to_string()
                };
            }
            other if other.starts_with('-') => {
                return Err(anyhow!("Unknown option for `loop add`: {other}"));
            }
            pos => {
                positionals.push(pos.to_string());
                i += 1;
            }
        }
    }

    let req = match mode {
        AddMode::Shell => {
            if allow_args_flag
                || no_args
                || !allowed_subcommands.is_empty()
                || !allowed_actions.is_empty()
                || !env_allow.is_empty()
                || allow_non_loopback
                || saw_sep
            {
                return Err(anyhow!(
                    "`loop add --shell` only accepts [name], --cwd, --timeout, --ttl, --ephemeral, and --desc."
                ));
            }
            if positionals.len() > 1 {
                return Err(anyhow!(
                    "Unexpected extra argument for `loop add --shell`: {}",
                    positionals[1]
                ));
            }
            let name = positionals
                .into_iter()
                .next()
                .unwrap_or_else(|| "shell".into());
            DaemonRequest::ExposeShell {
                name,
                cwd,
                timeout_secs: timeout_secs.unwrap_or(300),
                description,
                instructions,
                ttl_secs,
                ephemeral,
            }
        }
        AddMode::Mcp | AddMode::Pipe => {
            if no_args || timeout_secs.is_some() || allow_non_loopback {
                return Err(anyhow!(
                    "--no-args, --timeout, and --allow-non-loopback do not apply to --mcp or --pipe."
                ));
            }
            if mode == AddMode::Pipe && !allowed_actions.is_empty() {
                return Err(anyhow!(
                    "--allow-actions only applies to --mcp apps or commands (use --allow-subcmds for --pipe)."
                ));
            }
            if mode == AddMode::Mcp && (allow_args_flag || !allowed_subcommands.is_empty()) {
                return Err(anyhow!(
                    "MCP apps cannot be combined with --allow-args or --allow-subcmds (use --allow-actions to limit MCP actions)."
                ));
            }
            let Some((name, rest_pos)) = positionals.split_first() else {
                return Err(anyhow!(
                    "Usage: loop add <name> {} -- <program> [args...]",
                    if mode == AddMode::Mcp {
                        "--mcp"
                    } else {
                        "--pipe"
                    }
                ));
            };
            let mut cmd_vec: Vec<String> = rest_pos.to_vec();
            cmd_vec.extend(explicit_cmd);
            let (program, fixed_args) =
                cmd_vec.split_first().ok_or_else(|| {
                    anyhow!(
                    "Provide the program after `--`, e.g.: loop add {} {} -- <program> [args...]",
                    name,
                    if mode == AddMode::Mcp { "--mcp" } else { "--pipe" }
                )
                })?;
            DaemonRequest::ExposePipe {
                mcp: mode == AddMode::Mcp,
                name: name.clone(),
                program: program.clone(),
                fixed_args: fixed_args.to_vec(),
                allow_args: allow_args_flag || !allowed_subcommands.is_empty(),
                allowed_subcommands,
                allowed_tools: allowed_actions,
                cwd,
                env_allow,
                description,
                instructions,
                ttl_secs,
                ephemeral,
            }
        }
        AddMode::Auto => {
            if !allowed_actions.is_empty() && !allowed_subcommands.is_empty() {
                return Err(anyhow!(
                    "Use either --allow-actions or --allow-subcmds, not both."
                ));
            }
            let cmd_subcommands = if !allowed_actions.is_empty() {
                allowed_actions
            } else {
                allowed_subcommands
            };
            let Some((name, rest_pos)) = positionals.split_first() else {
                return Err(anyhow!(
                    "Usage: loop add <name> [<:port|localhost:port|/path.sock>] [-- <program> [args...]]"
                ));
            };
            if saw_sep {
                if allow_non_loopback {
                    return Err(anyhow!(
                        "--allow-non-loopback only applies to a service on a computer, given as host:port."
                    ));
                }
                let mut cmd_vec: Vec<String> = rest_pos.to_vec();
                cmd_vec.extend(explicit_cmd);
                let (program, fixed_args) = cmd_vec.split_first().ok_or_else(|| {
                    anyhow!("Provide the program after `--`, e.g.: loop add {name} -- {name}")
                })?;
                DaemonRequest::ExposeCmd {
                    name: name.clone(),
                    program: program.clone(),
                    fixed_args: fixed_args.to_vec(),
                    allow_args: !no_args,
                    allowed_subcommands: cmd_subcommands,
                    cwd,
                    env_allow,
                    timeout_secs: timeout_secs.unwrap_or(DEFAULT_CMD_TIMEOUT_SECS),
                    description,
                    instructions,
                    ttl_secs,
                    ephemeral,
                }
            } else if rest_pos.is_empty() {
                if name.eq_ignore_ascii_case("shell") {
                    return Err(anyhow!(
                        "To give full access to this computer, run `loop add --shell [name]` yourself (or `loop add shell -- <program>` for one program)."
                    ));
                }
                if parse_tcp_candidate(name)?.is_some()
                    || parse_unix_socket_candidate(name).is_some()
                {
                    return Err(anyhow!(
                        "Give this app a name first, for example: loop add myservice {name}"
                    ));
                }
                if allow_non_loopback {
                    return Err(anyhow!(
                        "--allow-non-loopback only applies to a service on a computer, given as host:port."
                    ));
                }
                DaemonRequest::ExposeCmd {
                    name: name.clone(),
                    program: name.clone(),
                    fixed_args: vec![],
                    allow_args: !no_args,
                    allowed_subcommands: cmd_subcommands,
                    cwd,
                    env_allow,
                    timeout_secs: timeout_secs.unwrap_or(DEFAULT_CMD_TIMEOUT_SECS),
                    description,
                    instructions,
                    ttl_secs,
                    ephemeral,
                }
            } else if rest_pos.len() == 1 {
                if let Some(addr) = parse_tcp_candidate(&rest_pos[0])? {
                    if allow_args_flag
                        || no_args
                        || !cmd_subcommands.is_empty()
                        || cwd.is_some()
                        || !env_allow.is_empty()
                        || timeout_secs.is_some()
                    {
                        return Err(anyhow!(
                            "Command flags (--no-args, --allow-actions, --allow-subcmds, --cwd, --env, --timeout) do not apply to a service on a computer."
                        ));
                    }
                    DaemonRequest::ExposeTcp {
                        name: name.clone(),
                        addr,
                        allow_non_loopback,
                        description,
                        instructions,
                        ttl_secs,
                        ephemeral,
                    }
                } else if let Some(path) = parse_unix_socket_candidate(&rest_pos[0]) {
                    if allow_args_flag
                        || no_args
                        || !cmd_subcommands.is_empty()
                        || cwd.is_some()
                        || !env_allow.is_empty()
                        || timeout_secs.is_some()
                        || allow_non_loopback
                    {
                        return Err(anyhow!(
                            "Program and address flags do not apply to a service file."
                        ));
                    }
                    DaemonRequest::ExposeUnix {
                        name: name.clone(),
                        path,
                        description,
                        instructions,
                        ttl_secs,
                        ephemeral,
                    }
                } else {
                    if allow_non_loopback {
                        return Err(anyhow!(
                            "--allow-non-loopback only applies to a service on a computer, given as host:port."
                        ));
                    }
                    DaemonRequest::ExposeCmd {
                        name: name.clone(),
                        program: rest_pos[0].clone(),
                        fixed_args: vec![],
                        allow_args: !no_args,
                        allowed_subcommands: cmd_subcommands,
                        cwd,
                        env_allow,
                        timeout_secs: timeout_secs.unwrap_or(DEFAULT_CMD_TIMEOUT_SECS),
                        description,
                        instructions,
                        ttl_secs,
                        ephemeral,
                    }
                }
            } else {
                if allow_non_loopback {
                    return Err(anyhow!(
                        "--allow-non-loopback only applies to a service on a computer, given as host:port."
                    ));
                }
                let (program, fixed_args) = rest_pos.split_first().unwrap();
                DaemonRequest::ExposeCmd {
                    name: name.clone(),
                    program: program.clone(),
                    fixed_args: fixed_args.to_vec(),
                    allow_args: !no_args,
                    allowed_subcommands: cmd_subcommands,
                    cwd,
                    env_allow,
                    timeout_secs: timeout_secs.unwrap_or(DEFAULT_CMD_TIMEOUT_SECS),
                    description,
                    instructions,
                    ttl_secs,
                    ephemeral,
                }
            }
        }
    };

    let DaemonData::Target(reply) = rpc_call(data_dir, &req).await? else {
        return Err(anyhow!("Loop gave an unexpected answer (add)"));
    };
    if json {
        print_json(&reply);
    } else if reply.target.kind == "shell" {
        println!(
            "Added full access to this computer as \"{}\"{} (only you here, and computers you allow with `--all`, can use it).",
            reply.target.name,
            target_lifetime_suffix(reply.target.expires_at, reply.target.ephemeral)
        );
        print_expose_warnings(&reply, None);
    } else {
        println!(
            "Added \"{}\" [{}] -> {}{}",
            reply.target.name,
            reply.target.kind,
            reply.target.summary,
            target_lifetime_suffix(reply.target.expires_at, reply.target.ephemeral)
        );
        let program = match &req {
            DaemonRequest::ExposeCmd { program, .. }
            | DaemonRequest::ExposePipe { program, .. } => Some(program.as_str()),
            _ => None,
        };
        print_expose_warnings(&reply, program);
    }
    Ok(0)
}

fn is_loop_mcp_command(command: &str, args: &[String]) -> bool {
    Path::new(command.trim()).file_name() == Some(std::ffi::OsStr::new("loop"))
        && args.iter().any(|a| a == "mcp")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoopMcpConfigState {
    Unified,
    LocalStdio,
    Other,
    Missing,
}

fn normalized_auth_origin(auth_status: &serde_json::Value) -> &str {
    auth_status["origin"]
        .as_str()
        .map(|s| s.trim().trim_end_matches('/'))
        .filter(|s| !s.is_empty())
        .unwrap_or(auth::DEFAULT_ORIGIN)
        .trim_end_matches('/')
}

fn url_matches_unified_mcp(raw_url: &str, origin: &str) -> bool {
    let base_origin = origin.trim().trim_end_matches('/');
    if base_origin.is_empty() {
        return false;
    }
    let trimmed = raw_url.trim();
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    without_query.trim_end_matches('/') == format!("{base_origin}/mcp")
}

fn json_entry_url(entry: &serde_json::Value) -> Option<&str> {
    ["url", "serverUrl", "httpUrl"].iter().find_map(|k| {
        entry
            .get(*k)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    })
}

fn classify_json_loop_mcp(contents: &str, origin: &str) -> LoopMcpConfigState {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(contents) else {
        return LoopMcpConfigState::Other;
    };
    let Some(entry) = val.get("mcpServers").and_then(|s| s.get("loop")) else {
        return LoopMcpConfigState::Missing;
    };
    if let Some(url) = json_entry_url(entry) {
        return if url_matches_unified_mcp(url, origin) {
            LoopMcpConfigState::Unified
        } else {
            LoopMcpConfigState::Other
        };
    }
    let Some(command) = entry.get("command").and_then(|v| v.as_str()) else {
        return LoopMcpConfigState::Other;
    };
    let args: Vec<String> = entry
        .get("args")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if is_loop_mcp_command(command, &args) {
        LoopMcpConfigState::LocalStdio
    } else {
        LoopMcpConfigState::Other
    }
}

#[cfg(test)]
fn json_config_uses_unified_loop_mcp(contents: &str, origin: &str) -> bool {
    classify_json_loop_mcp(contents, origin) == LoopMcpConfigState::Unified
}

fn unquote_toml_string(raw: &str) -> Option<String> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut escaped = false;
        for ch in rest.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                return Some(out);
            } else {
                out.push(ch);
            }
        }
        None
    } else if let Some(rest) = s.strip_prefix('\'') {
        let end = rest.find('\'')?;
        Some(rest[..end].to_string())
    } else {
        None
    }
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                let mut item = String::new();
                let mut escaped = false;
                for c in chars.by_ref() {
                    if escaped {
                        item.push(c);
                        escaped = false;
                    } else if c == '\\' {
                        escaped = true;
                    } else if c == '"' {
                        break;
                    } else {
                        item.push(c);
                    }
                }
                out.push(item);
            }
            '\'' => {
                let mut item = String::new();
                for c in chars.by_ref() {
                    if c == '\'' {
                        break;
                    }
                    item.push(c);
                }
                out.push(item);
            }
            ']' => break,
            '#' => break,
            _ => {}
        }
    }
    out
}

#[derive(Default)]
struct TomlLoopMcp {
    url: Option<String>,
    server_url: Option<String>,
    http_url: Option<String>,
    command: Option<String>,
    args: Vec<String>,
}

impl TomlLoopMcp {
    fn effective_url(&self) -> Option<&str> {
        self.url
            .as_deref()
            .or(self.server_url.as_deref())
            .or(self.http_url.as_deref())
    }
}

fn parse_toml_loop_mcp(contents: &str) -> Option<TomlLoopMcp> {
    let mut found_section = false;
    let mut in_loop = false;
    let mut entry = TomlLoopMcp::default();
    let mut pending_args: Option<String> = None;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if let Some(mut buf) = pending_args.take() {
            buf.push(' ');
            buf.push_str(line);
            if buf.contains(']') {
                entry.args = parse_toml_string_array(&buf);
            } else {
                pending_args = Some(buf);
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("[[") && line.ends_with("]]") {
            in_loop = false;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_loop = section == "mcp_servers.loop";
            if in_loop {
                found_section = true;
            }
            continue;
        }
        if !in_loop {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "url" => {
                if let Some(u) = unquote_toml_string(val).filter(|u| !u.trim().is_empty()) {
                    entry.url = Some(u);
                }
            }
            "serverUrl" => {
                if let Some(u) = unquote_toml_string(val).filter(|u| !u.trim().is_empty()) {
                    entry.server_url = Some(u);
                }
            }
            "httpUrl" => {
                if let Some(u) = unquote_toml_string(val).filter(|u| !u.trim().is_empty()) {
                    entry.http_url = Some(u);
                }
            }
            "command" => {
                entry.command = unquote_toml_string(val);
            }
            "args" => {
                let trimmed = val.trim();
                if let Some(rest) = trimmed.strip_prefix('[') {
                    if rest.contains(']') {
                        entry.args = parse_toml_string_array(rest);
                    } else {
                        pending_args = Some(rest.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    found_section.then_some(entry)
}

fn classify_toml_loop_mcp(contents: &str, origin: &str) -> LoopMcpConfigState {
    let Some(entry) = parse_toml_loop_mcp(contents) else {
        return LoopMcpConfigState::Missing;
    };
    if let Some(url) = entry.effective_url() {
        return if url_matches_unified_mcp(url, origin) {
            LoopMcpConfigState::Unified
        } else {
            LoopMcpConfigState::Other
        };
    }
    if entry
        .command
        .as_deref()
        .is_some_and(|c| is_loop_mcp_command(c, &entry.args))
    {
        LoopMcpConfigState::LocalStdio
    } else {
        LoopMcpConfigState::Other
    }
}

#[cfg(test)]
fn toml_config_uses_unified_loop_mcp(contents: &str, origin: &str) -> bool {
    classify_toml_loop_mcp(contents, origin) == LoopMcpConfigState::Unified
}

#[derive(Default)]
struct McpClientAudit {
    unified_agents: Vec<String>,
    warnings: Vec<String>,
}

fn audit_local_mcp_clients(auth_status: &serde_json::Value) -> McpClientAudit {
    let mut audit = McpClientAudit::default();
    if auth_status["signedIn"] != true {
        return audit;
    }
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return audit;
    };
    let origin = normalized_auth_origin(auth_status);
    let checks: [(&str, PathBuf, bool); 3] = [
        ("Claude", home.join(".claude.json"), true),
        ("Codex", home.join(".codex").join("config.toml"), false),
        (
            "Antigravity",
            home.join(".gemini").join("config").join("mcp_config.json"),
            true,
        ),
    ];
    for (client, path, is_json) in checks {
        let Ok(contents) = std::fs::read_to_string(&path) else {
            continue;
        };
        let state = if is_json {
            classify_json_loop_mcp(&contents, origin)
        } else {
            classify_toml_loop_mcp(&contents, origin)
        };
        match state {
            LoopMcpConfigState::Unified => audit.unified_agents.push(client.to_owned()),
            LoopMcpConfigState::LocalStdio => audit.warnings.push(format!(
                "{client} config ({}) points `loop` to local stdio `loop mcp`, which omits Cloud-hosted apps while signed in to {origin}. Switch to {origin}/mcp via `curl -fsSL {origin}/connect.mjs | node -` for unified apps.",
                path.display()
            )),
            LoopMcpConfigState::Other | LoopMcpConfigState::Missing => {}
        }
    }
    audit
}

struct DoctorMapSummary {
    local_machine_name: Option<String>,
    has_peers: bool,
    local_target_count: usize,
    total_target_count: usize,
}

#[cfg(target_os = "macos")]
fn macos_launch_agent_loaded(uid: Option<&str>, label: &str) -> bool {
    uid.is_some_and(|u| {
        std::process::Command::new("launchctl")
            .args(["print", &format!("gui/{u}/{label}")])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

#[cfg(target_os = "macos")]
fn doctor_autostart_status(data_dir: &Path) -> Option<(serde_json::Value, Option<String>)> {
    let def = default_data_dir();
    let a = data_dir
        .canonicalize()
        .unwrap_or_else(|_| data_dir.to_path_buf());
    let b = def.canonicalize().unwrap_or(def);
    let label = if a == b {
        "sh.useloop.loop".to_string()
    } else {
        let hex = loop_pipe::identity::sha256_hex(a.to_string_lossy().as_bytes());
        format!("sh.useloop.loop.{}", &hex[..8])
    };
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let launch_agents_dir = home.join("Library").join("LaunchAgents");
    let path = launch_agents_dir.join(format!("{label}.plist"));
    let installed = path.exists();
    let uid = std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());
    let loaded = macos_launch_agent_loaded(uid.as_deref(), &label);
    let legacy_label = "sh.useloop.relay";
    let legacy_path = launch_agents_dir.join(format!("{legacy_label}.plist"));
    let legacy_installed = legacy_path.exists();
    let legacy_loaded = macos_launch_agent_loaded(uid.as_deref(), legacy_label);
    let legacy_warning = if legacy_loaded || legacy_installed {
        let uid_arg = uid.as_deref().unwrap_or("$(id -u)");
        let bootout = format!("launchctl bootout gui/{uid_arg}/{legacy_label}");
        if legacy_loaded && legacy_installed {
            Some(format!(
                "Legacy LaunchAgent {legacy_label} is loaded and may compete with {label}. Run `{bootout} && rm -f \"{}\"`.",
                legacy_path.display()
            ))
        } else if legacy_loaded {
            Some(format!(
                "Legacy LaunchAgent {legacy_label} is loaded and may compete with {label}. Run `{bootout}`."
            ))
        } else {
            Some(format!(
                "Legacy LaunchAgent plist {} exists for {legacy_label} and may start a competing daemon. Remove it with `{bootout} 2>/dev/null || true; rm -f \"{}\"`.",
                legacy_path.display(),
                legacy_path.display()
            ))
        }
    } else {
        None
    };
    Some((
        serde_json::json!({
            "platform": "macos",
            "label": label,
            "installed": installed,
            "loaded": loaded,
            "path": path.to_string_lossy(),
        }),
        legacy_warning,
    ))
}

#[cfg(not(target_os = "macos"))]
fn doctor_autostart_status(_data_dir: &Path) -> Option<(serde_json::Value, Option<String>)> {
    None
}

fn check_target_cwd_warning(name: &str, cwd: Option<&str>) -> Option<String> {
    let dir = cwd?;
    let cwd_path = Path::new(dir);
    if !cwd_path.is_absolute() {
        Some(format!(
            "Local target \"{name}\" working folder (--cwd) is not an absolute path: {dir}"
        ))
    } else if !cwd_path.exists() {
        Some(format!(
            "Local target \"{name}\" working folder (--cwd) does not exist: {dir}"
        ))
    } else if !cwd_path.is_dir() {
        Some(format!(
            "Local target \"{name}\" working folder (--cwd) is not a directory: {dir}"
        ))
    } else {
        None
    }
}

fn check_local_target_health(
    targets: &[loop_pipe::protocol::TargetSummary],
    data_dir: &Path,
) -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string(loop_pipe::state::NodeState::state_path(data_dir)) else {
        return Vec::new();
    };
    let Ok(state) = serde_json::from_str::<loop_pipe::state::NodeState>(&raw) else {
        return Vec::new();
    };
    if state.version != loop_pipe::state::STATE_VERSION {
        return Vec::new();
    }
    let mut warnings = Vec::new();
    for summary in targets {
        let Some(target) = state.targets.get(&summary.name) else {
            continue;
        };
        match target {
            loop_pipe::state::ExposedTarget::Cmd {
                name, program, cwd, ..
            }
            | loop_pipe::state::ExposedTarget::Pipe {
                name, program, cwd, ..
            } => {
                let prog_path = Path::new(program);
                if prog_path.is_absolute() && !prog_path.exists() {
                    warnings.push(format!(
                        "Local target \"{name}\" program path does not exist: {program}"
                    ));
                }
                if let Some(w) = check_target_cwd_warning(name, cwd.as_deref()) {
                    warnings.push(w);
                }
            }
            loop_pipe::state::ExposedTarget::Shell { name, cwd, .. } => {
                if let Some(w) = check_target_cwd_warning(name, cwd.as_deref()) {
                    warnings.push(w);
                }
            }
            loop_pipe::state::ExposedTarget::Unix { name, path, .. } => {
                if !Path::new(path).exists() {
                    warnings.push(format!(
                        "Local target \"{name}\" Unix socket path does not exist: {path}"
                    ));
                }
            }
            loop_pipe::state::ExposedTarget::Tcp { .. } => {}
        }
    }
    warnings
}

async fn handle_doctor(data_dir: &Path, args: &[String], json: bool) -> Result<i32> {
    if args.len() > 1 {
        return Err(anyhow!("Usage: loop doctor [peer[/target]]"));
    }
    if let Some(arg) = args.first() {
        if arg.starts_with('-') {
            return Err(anyhow!("Unknown option for `loop doctor`: {arg}"));
        }
    }
    let peer = args
        .first()
        .map(|s| s.split('/').next().unwrap().to_owned());
    let has_filter = peer.is_some();
    let auth_status = auth::status_json(data_dir);
    let (autostart_status, legacy_relay_warning) =
        doctor_autostart_status(data_dir).map_or((None, None), |(s, w)| (Some(s), w));
    let mcp_audit = audit_local_mcp_clients(&auth_status);
    let has_split_brain_warnings = !mcp_audit.warnings.is_empty();
    let mut warnings = mcp_audit.warnings;
    if let Some(warn) = legacy_relay_warning {
        warnings.push(warn);
    }
    let mut map_summary: Option<DoctorMapSummary> = None;
    let mut report = if let Err(e) = rpc_call(data_dir, &DaemonRequest::Status).await {
        serde_json::json!({
            "ok": false,
            "daemon": "unreachable",
            "error": e.to_string(),
            "nextStep": "Run `loop up` with the same --dir, then run `loop doctor` again.",
        })
    } else {
        let DaemonData::Map(m) =
            rpc_call(data_dir, &DaemonRequest::Map { query: None, peer }).await?
        else {
            return Err(anyhow!("Loop gave an unexpected answer (map)"));
        };
        if let Ok(DaemonData::Targets(t)) = rpc_call(data_dir, &DaemonRequest::Targets).await {
            warnings.extend(check_local_target_health(&t.targets, data_dir));
        }
        let mut issues = Vec::new();
        if m.machines.is_empty() {
            issues.push(
                "No computer with that name. Run `loop peers` and `loop network status` on this computer."
                    .to_owned(),
            );
        }
        for h in &m.machines {
            if h.availability == "pending" {
                issues.push(format!(
                    "{} can be reached and is waiting for approval. On that computer, run `loop peers`, then `loop allow <id> --only <items>`.",
                    h.name
                ));
            } else if !h.online {
                issues.push(format!(
                    "{} cannot be reached. Run `loop status` there, then `loop map --peer {}`.",
                    h.name, h.name
                ));
            } else if h.error.is_some() {
                issues.push(format!(
                    "{} did not show its apps. Run `loop peers` on that computer.",
                    h.name
                ));
            }
        }
        let requested = args.first().and_then(|t| t.split_once('/')).map(|(_, n)| n);
        if issues.is_empty()
            && !m
                .targets
                .iter()
                .any(|t| requested.is_none_or(|n| n == t.name))
        {
            if !has_filter && m.machines.len() == 1 && m.machines[0].location == "local" {
                issues.push(
                    "Nothing added yet. Add an app with `loop add ...`, or connect another computer with `loop network` / `loop join`."
                        .to_owned(),
                );
            } else {
                issues.push(
                    "No matching app you can use. Run `loop list` and `loop peers` on that computer."
                        .to_owned(),
                );
            }
        }
        map_summary = Some(DoctorMapSummary {
            local_machine_name: m
                .machines
                .iter()
                .find(|h| h.location == "local" && !h.name.trim().is_empty())
                .map(|h| h.name.clone()),
            has_peers: m.machines.iter().any(|h| h.location != "local"),
            local_target_count: m.targets.iter().filter(|t| t.location == "local").count(),
            total_target_count: m.targets.len(),
        });
        serde_json::json!({
            "ok": issues.is_empty(),
            "daemon": "online",
            "machines": m.machines,
            "targets": m.targets.iter().map(|t| &t.target).collect::<Vec<_>>(),
            "issues": issues,
        })
    };
    if let Some(obj) = report.as_object_mut() {
        obj.insert("auth".into(), auth_status.clone());
        if let Some(ref auto) = autostart_status {
            obj.insert("autostart".into(), auto.clone());
        }
        obj.insert(
            "unifiedAgents".into(),
            serde_json::json!(mcp_audit.unified_agents),
        );
        if !warnings.is_empty() {
            obj.insert("warnings".into(), serde_json::json!(warnings));
        }
    }

    if json {
        print_json(&report);
    } else {
        if report["daemon"] == "unreachable" {
            if let Some(err) = report["error"].as_str() {
                println!("Loop cannot be reached: {err}");
            }
        }
        let signed_in = auth_status["signedIn"] == true;
        let paired = auth_status["computerPaired"] == true;
        let expired = auth_status["expired"] == true;
        let origin = normalized_auth_origin(&auth_status);
        if signed_in {
            if expired {
                let pairing = if paired {
                    "computer paired"
                } else {
                    "account only"
                };
                println!("Account: signed in ({origin}, {pairing}, token expired)");
            } else if paired {
                if let Some(ref summary) = map_summary {
                    if let Some(ref name) = summary.local_machine_name {
                        println!("ok    Connected to {origin} as {name}");
                    } else {
                        println!("ok    Connected to {origin} (computer paired)");
                    }
                } else {
                    println!("Account: signed in ({origin}, computer paired)");
                }
            } else {
                println!("ok    Signed in to {origin} (account only)");
            }
        } else {
            println!("Account: not signed in");
        }
        if let Some(ref auto) = autostart_status {
            let label = auto["label"].as_str().unwrap_or("sh.useloop.loop");
            match (auto["installed"].as_bool(), auto["loaded"].as_bool()) {
                (Some(true), Some(true)) => println!("ok    {label} running"),
                (Some(true), _) => println!("Autostart ({label}): installed (not loaded)"),
                (_, Some(true)) => println!("Autostart ({label}): loaded (plist missing)"),
                _ => println!("Autostart ({label}): not installed"),
            }
        }
        if report["ok"] == true {
            if let Some(ref summary) = map_summary {
                if !summary.has_peers && signed_in && paired && !expired {
                    let os_label = if cfg!(target_os = "macos") {
                        "Mac"
                    } else {
                        "local"
                    };
                    let noun = if summary.local_target_count == 1 {
                        "app"
                    } else {
                        "apps"
                    };
                    println!("ok    {} {os_label} {noun} synced", summary.local_target_count);
                } else {
                    let noun = if summary.total_target_count == 1 {
                        "app"
                    } else {
                        "apps"
                    };
                    println!("ok    {} {noun} ready", summary.total_target_count);
                }
            }
        }
        if signed_in && !mcp_audit.unified_agents.is_empty() {
            println!(
                "ok    {} -> {origin}/mcp",
                mcp_audit.unified_agents.join(", ")
            );
        }
        if signed_in && !has_split_brain_warnings {
            println!("ok    0 split-brain warnings");
        }
        if let Some(step) = report["nextStep"].as_str() {
            println!("{step}");
        }
        for issue in report["issues"].as_array().into_iter().flatten() {
            println!("{}", issue.as_str().unwrap_or_default());
        }
        for warning in &warnings {
            println!("Warning: {warning}");
        }
    }
    Ok(if report["ok"] == false { 1 } else { 0 })
}

async fn handle_discover(data_dir: &Path, json: bool, args: &[String]) -> Result<i32> {
    use loop_pipe::discover::discover_local;

    let mut do_add = false;
    let mut include_unauth = false;
    let mut only_filter: Option<std::collections::HashSet<String>> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--add" => {
                do_add = true;
                i += 1;
            }
            "--all" => {
                include_unauth = true;
                i += 1;
            }
            "--only" => {
                let raw = next_val(args, &mut i, "--only")?;
                let set = only_filter.get_or_insert_with(Default::default);
                for part in raw.split(',').map(|s| s.trim().to_ascii_lowercase()) {
                    if !part.is_empty() {
                        set.insert(part);
                    }
                }
            }
            other => return Err(anyhow!("Unknown option for `loop discover`: {other}")),
        }
    }

    let existing_targets: Vec<String> = match rpc_call(data_dir, &DaemonRequest::Targets).await {
        Ok(DaemonData::Targets(t)) => t.targets.into_iter().map(|e| e.name).collect(),
        _ => Vec::new(),
    };

    let report = discover_local(&existing_targets);

    if do_add {
        let mut added_names = Vec::new();
        let mut skipped_names = Vec::new();
        let mut errors = Vec::new();

        for item in &report.items {
            if let Some(ref only) = only_filter {
                if !only.contains(&item.name.to_ascii_lowercase()) {
                    continue;
                }
            } else if !include_unauth && !item.authenticated {
                continue;
            }

            if item.added {
                skipped_names.push(item.name.clone());
                continue;
            }

            match handle_add(data_dir, true, &item.add_args).await {
                Ok(0) => added_names.push(item.name.clone()),
                Ok(code) => errors.push(serde_json::json!({
                    "name": item.name,
                    "error": format!("exit code {code}"),
                })),
                Err(err) => errors.push(serde_json::json!({
                    "name": item.name,
                    "error": err.to_string(),
                })),
            }
        }

        if json {
            print_json(&serde_json::json!({
                "ok": errors.is_empty(),
                "added": added_names,
                "skipped": skipped_names,
                "errors": errors,
                "discovered": report,
            }));
        } else {
            if added_names.is_empty() && errors.is_empty() {
                println!("No new capabilities to add (all selected items are already in Loop).");
            } else if !added_names.is_empty() {
                println!(
                    "Added {} capability(ies) to Loop: {}",
                    added_names.len(),
                    added_names.join(", ")
                );
            }
            for err in &errors {
                eprintln!("Could not add {}: {}", err["name"], err["error"]);
            }
        }
        return Ok(if errors.is_empty() { 0 } else { 1 });
    }

    if json {
        print_json(&report);
    } else if report.items.is_empty() {
        println!("No local CLIs, sockets, or services detected on this machine.");
    } else {
        println!(
            "Discovered {} local capabilities ({} already configured/listening):\n",
            report.total_count, report.authenticated_count
        );
        for item in &report.items {
            let status = if item.added {
                "in-loop"
            } else if item.authenticated {
                "ready"
            } else {
                "found"
            };
            println!(
                "  {:<12} {:<8} {:<8} {} ({})",
                item.name, item.kind, status, item.label, item.signal
            );
        }
        println!("\nShare all ready items in one step: loop discover --add");
        println!("Or select specific ones:          loop discover --add --only gh,stripe,git");
    }

    Ok(0)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct VaultOptions {
    enabled: bool,
    dir: Option<PathBuf>,
    selectors: Vec<String>,
    keys: Vec<String>,
}

// A bare --from-vault can immediately precede the program. With no "--",
// prefer the positional command unless the argument looks like a service list.
fn has_vault_selector(args: &[String], i: usize) -> bool {
    args.get(i + 1).is_some_and(|s| {
        !s.starts_with('-')
            && (s.contains(',')
                || loop_pipe::wrap::service_preset(s).is_some()
                || (args[i + 2..].iter().any(|arg| arg == "--") && !s.contains('/')))
    })
}

impl VaultOptions {
    fn parse(&mut self, args: &[String], i: &mut usize, run: bool) -> Result<()> {
        match args[*i].as_str() {
            "--vault-dir" => self.dir = Some(next_val(args, i, "--vault-dir")?.into()),
            "--vault-key" => {
                self.enabled = true;
                self.keys
                    .push(next_val(args, i, "--vault-key")?.to_string());
            }
            "--from-vault" => {
                self.enabled = true;
                if has_vault_selector(args, *i)
                    || (run && args.get(*i + 1).is_some_and(|s| !s.starts_with('-')))
                {
                    let list = next_val(args, i, "--from-vault")?;
                    for name in list.split(',').map(str::trim) {
                        if name.is_empty() {
                            return Err(anyhow!("Empty --from-vault selector"));
                        }
                        self.selectors.push(name.to_owned());
                    }
                } else {
                    *i += 1;
                }
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    async fn load(&self, from_hub: bool) -> Result<(Option<PathBuf>, Vec<loop_pipe::vault::VaultBinding>)> {
        if !self.enabled {
            if self.dir.is_some() && !from_hub {
                return Err(anyhow!(
                    "--vault-dir requires --from-vault, --vault-key, or --from-hub"
                ));
            }
            return Ok((None, Vec::new()));
        }
        let dir = match &self.dir {
            Some(dir) => dir.clone(),
            None => loop_pipe::vault::default_dir()?,
        };
        let items = loop_pipe::vault::load_bindings(&dir, &self.selectors, &self.keys).await?;
        Ok((Some(dir), items))
    }
}

async fn wrap_daemon_metadata(data_dir: &Path) -> Option<loop_pipe::envelope::DaemonMetadata> {
    use tokio::time::{timeout, Duration};
    let status = timeout(
        Duration::from_millis(200),
        rpc_call(data_dir, &DaemonRequest::Status),
    )
    .await
    .ok()?
    .ok()?;
    let DaemonData::Status(status) = status else {
        return None;
    };
    if !status.ok || status.name.contains('\0') {
        return None;
    }
    let req = DaemonRequest::Map {
        query: None,
        peer: None,
    };
    let targets = match timeout(Duration::from_millis(500), rpc_call(data_dir, &req)).await {
        Ok(Ok(DaemonData::Map(map))) if map.ok => map
            .targets
            .into_iter()
            .filter(|t| t.online)
            .map(|t| t.target)
            .collect(),
        _ => Vec::new(),
    };
    Some(loop_pipe::envelope::DaemonMetadata {
        device_name: status.name,
        targets,
    })
}

async fn resolve_wire_approval_config(
    data_dir: &Path,
    requested: bool,
    hub_url: Option<String>,
    hub_token: Option<String>,
    timeout_secs: u64,
) -> Result<Option<loop_pipe::proxy::WireApprovalConfig>> {
    if !requested {
        if hub_token.is_some() {
            return Err(anyhow!("--hub-token requires --hub-url or --from-hub"));
        }
        return Ok(None);
    }
    let broker_url = hub_url
        .or_else(|| std::env::var("LOOP_HUB_URL").ok())
        .map(|value| value.trim().trim_end_matches('/').to_string())
        .filter(|value| !value.is_empty())
        .or_else(|| {
            auth::load_session(data_dir)
                .map(|s| s.origin.trim().trim_end_matches('/').to_string())
                .filter(|value| !value.is_empty())
        })
        .ok_or_else(|| {
            anyhow!("--from-hub requires signing in (`loop login`), --hub-url, or LOOP_HUB_URL")
        })?;
    let explicit_token = hub_token
        .or_else(|| std::env::var("LOOP_HUB_TOKEN").ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let auth_token = match explicit_token {
        Some(token) => Some(token),
        None => auth::current_session_for_origin(data_dir, &broker_url)
            .await
            .map(|s| s.access_token.trim().to_string())
            .filter(|value| !value.is_empty()),
    };
    Ok(Some(loop_pipe::proxy::WireApprovalConfig {
        broker_url,
        auth_token,
        timeout_secs: timeout_secs.max(1),
    }))
}

/// Discovers `--from-hub` bindings; when the hub answers 401 to the saved `loop login` access
/// token, renews it once with the saved refresh token, updates `config`, and retries.
async fn fetch_hub_bindings_renewing_login(
    data_dir: &Path,
    config: &mut loop_pipe::proxy::WireApprovalConfig,
    vault_dir: Option<&Path>,
) -> Result<(
    Vec<loop_pipe::envelope::PhantomTokenBinding>,
    Vec<String>,
    Option<PathBuf>,
)> {
    use loop_pipe::wrap::{fetch_hub_bindings_with_vault, HubUnauthorized};
    let first = fetch_hub_bindings_with_vault(
        &config.broker_url,
        config.auth_token.as_deref(),
        vault_dir,
    )
    .await;
    let Err(err) = first else {
        return first;
    };
    let Some(stale) = config.auth_token.clone() else {
        return Err(err);
    };
    let uses_saved_login = err.downcast_ref::<HubUnauthorized>().is_some()
        && auth::load_session(data_dir).is_some_and(|s| {
            s.access_token.trim() == stale
                && s.origin.trim().trim_end_matches('/') == config.broker_url
                && s.refresh_token.is_some()
        });
    if !uses_saved_login {
        return Err(err);
    }
    let renewed = auth::refresh_session(data_dir, &stale)
        .await
        .map_err(|refresh_err| err.context(format!("{refresh_err:#}")))?;
    config.auth_token = Some(renewed.access_token.trim().to_string());
    fetch_hub_bindings_with_vault(&config.broker_url, config.auth_token.as_deref(), vault_dir).await
}

async fn handle_run(data_dir: &Path, args: &[String], json: bool) -> Result<i32> {
    use loop_pipe::envelope::{AutonomousEnvelope, PhantomTokenBinding};
    use loop_pipe::wrap::{
        parse_secret_spec, post_receipt_to_hub, resolve_bindings,
        run_wrapped_with_context, sign_receipt_with_device_key, write_receipt_file, WrapConfig,
    };
    use std::time::Duration;

    let Some(sep_idx) = args.iter().position(|a| a == "--") else {
        return Err(anyhow!(
            "Usage: loop run [--envelope <path>] [--allow-widen] [--budget-cents <n>] [--allow-host <host>]... [--read-only] [--allow-destructive] [--allow-loopback] [--from-hub] [--hub-url <url>] [--hub-token <tok>] [--approval-timeout <sec>] [--from-vault [svc1,svc2]] [--service <preset>]... -- <cmd> [args...]"
        ));
    };

    let opt_args = &args[..sep_idx];
    let cmd_part = &args[sep_idx + 1..];
    let Some((program, cmd_args)) = cmd_part.split_first() else {
        return Err(anyhow!("Usage: loop run [options] -- <cmd> [args...]"));
    };

    let mut envelope_path: Option<PathBuf> = None;
    let mut allow_widen = false;
    let mut budget_cents: Option<u64> = None;
    let mut allow_hosts: Vec<String> = Vec::new();
    let mut services = Vec::new();
    let mut secret_envs = Vec::new();
    let mut vault = VaultOptions::default();
    let mut read_only = false;
    let mut allow_destructive = false;
    let mut allow_loopback = false;
    let mut dlp_patterns: Vec<String> = Vec::new();
    let mut trusted_dlp_hosts: Vec<String> = Vec::new();
    let mut fs_write_paths: Vec<String> = Vec::new();
    let mut bindings: Vec<PhantomTokenBinding> = Vec::new();
    let mut clean_env = false;
    let mut sandbox = false;
    let mut timeout_secs: Option<u64> = None;
    let mut receipt_out: Option<PathBuf> = None;
    let mut receipt_post: Option<String> = None;
    let mut from_hub = false;
    let mut hub_url = None;
    let mut hub_token = None;
    let mut approval_timeout_secs = 300u64;

    let mut i = 0;
    while i < opt_args.len() {
        match opt_args[i].as_str() {
            "--envelope" => {
                envelope_path = Some(PathBuf::from(next_val(opt_args, &mut i, "--envelope")?));
            }
            "--allow-widen" => {
                allow_widen = true;
                i += 1;
            }
            "--budget-cents" => {
                let raw = next_val(opt_args, &mut i, "--budget-cents")?;
                budget_cents = Some(
                    raw.parse::<u64>()
                        .map_err(|_| anyhow!("--budget-cents requires a non-negative integer"))?,
                );
            }
            "--allow-host" => {
                allow_hosts.push(next_val(opt_args, &mut i, "--allow-host")?.to_string());
            }
            "--read-only" => {
                read_only = true;
                i += 1;
            }
            "--allow-destructive" => {
                allow_destructive = true;
                i += 1;
            }
            "--allow-loopback" => {
                allow_loopback = true;
                i += 1;
            }
            "--dlp-pattern" => {
                dlp_patterns.push(next_val(opt_args, &mut i, "--dlp-pattern")?.to_string());
            }
            "--trusted-dlp-host" => {
                trusted_dlp_hosts
                    .push(next_val(opt_args, &mut i, "--trusted-dlp-host")?.to_string());
            }
            "--fs-write-path" => {
                fs_write_paths.push(next_val(opt_args, &mut i, "--fs-write-path")?.to_string());
            }
            "--from-vault" | "--vault-key" | "--vault-dir" => {
                vault.parse(opt_args, &mut i, true)?
            }
            "--from-hub" => {
                from_hub = true;
                i += 1;
            }
            "--hub-url" => {
                hub_url = Some(next_val(opt_args, &mut i, "--hub-url")?.to_string());
            }
            "--hub-token" => {
                hub_token = Some(next_val(opt_args, &mut i, "--hub-token")?.to_string());
            }
            "--approval-timeout" => {
                let raw = next_val(opt_args, &mut i, "--approval-timeout")?;
                approval_timeout_secs = raw
                    .parse::<u64>()
                    .ok()
                    .filter(|value| *value > 0)
                    .ok_or_else(|| {
                        anyhow!("--approval-timeout requires positive integer seconds")
                    })?;
            }
            "--service" => services.push(next_val(opt_args, &mut i, "--service")?.to_owned()),
            "--secret-env" => {
                secret_envs.push(next_val(opt_args, &mut i, "--secret-env")?.to_owned())
            }
            "--secret" => {
                let spec = next_val(opt_args, &mut i, "--secret")?;
                bindings.push(parse_secret_spec(spec)?);
            }
            "--clean-env" => {
                clean_env = true;
                i += 1;
            }
            "--sandbox" => {
                sandbox = true;
                i += 1;
            }
            "--timeout" => {
                let raw = next_val(opt_args, &mut i, "--timeout")?;
                let secs = raw
                    .parse::<u64>()
                    .ok()
                    .filter(|s| *s > 0)
                    .ok_or_else(|| anyhow!("--timeout requires positive integer seconds"))?;
                timeout_secs = Some(secs);
            }
            "--receipt-out" => {
                receipt_out = Some(PathBuf::from(next_val(opt_args, &mut i, "--receipt-out")?));
            }
            "--receipt-post" => {
                receipt_post = Some(next_val(opt_args, &mut i, "--receipt-post")?.to_string());
            }
            other => {
                return Err(anyhow!("Unknown option for `loop run`: {other}"));
            }
        }
    }

    if read_only && allow_destructive {
        return Err(anyhow!(
            "Cannot combine --read-only with --allow-destructive"
        ));
    }

    let loaded_envelope = if let Some(ref path) = envelope_path {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read envelope file {}", path.display()))?;
        let parsed = AutonomousEnvelope::from_json_strict(&raw)
            .with_context(|| format!("Failed to parse envelope JSON {}", path.display()))?;
        if parsed.signature.is_some() || parsed.signer_public_key.is_some() {
            parsed.verify_envelope_signature().with_context(|| {
                format!(
                    "Envelope signature verification failed for {}",
                    path.display()
                )
            })?;
        }
        Some(parsed)
    } else {
        None
    };

    let mut wire_approval = resolve_wire_approval_config(
        data_dir,
        from_hub || hub_url.is_some(),
        hub_url,
        hub_token,
        approval_timeout_secs,
    )
    .await?;
    let auto_approval = wire_approval.is_some() && !allow_destructive && !read_only;

    let (mut vault_dir, items) = vault.load(from_hub).await?;
    let (mut bindings, mut service_hosts) =
        resolve_bindings(&services, &secret_envs, items, false, bindings)?;
    if from_hub {
        let config = wire_approval
            .as_mut()
            .ok_or_else(|| anyhow!("--from-hub requires a Loop Hub URL"))?;
        let (hub_bindings, hub_hosts, hub_vault_dir) = fetch_hub_bindings_renewing_login(
            data_dir,
            config,
            vault_dir.as_deref().or(vault.dir.as_deref()),
        )
        .await?;
        if vault_dir.is_none() {
            vault_dir = hub_vault_dir;
        }
        for binding in hub_bindings {
            bindings.retain(|existing| !existing.service.eq_ignore_ascii_case(&binding.service));
            bindings.push(binding);
        }
        service_hosts.extend(hub_hosts);
    }

    let has_policy_overrides = budget_cents.is_some()
        || !allow_hosts.is_empty()
        || !service_hosts.is_empty()
        || read_only
        || allow_destructive
        || allow_loopback
        || !dlp_patterns.is_empty()
        || !trusted_dlp_hosts.is_empty()
        || !fs_write_paths.is_empty()
        || auto_approval;

    let envelope = if let Some(base) = loaded_envelope {
        if !has_policy_overrides {
            base
        } else if allow_widen {
            let mut env = base;
            env.signature = None;
            if let Some(cents) = budget_cents {
                env.capital.max_budget_cents = cents;
                if env.capital.max_single_tx_cents == 0 || env.capital.max_single_tx_cents > cents {
                    env.capital.max_single_tx_cents = cents;
                }
            }
            for host in allow_hosts.into_iter().chain(service_hosts) {
                if !host.trim().is_empty() {
                    env.network.allowed_hosts.push(host);
                }
            }
            if read_only {
                env.network.allowed_methods = vec!["GET".into(), "HEAD".into()];
                env.reputation_risk.allow_destructive_writes = false;
            }
            if allow_destructive {
                env.reputation_risk.allow_destructive_writes = true;
                if !env
                    .network
                    .allowed_methods
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case("DELETE"))
                {
                    env.network.allowed_methods.push("DELETE".into());
                }
            }
            if auto_approval {
                env.reputation_risk.require_approval_for_destructive = true;
            }
            if allow_loopback {
                env.network.allow_loopback = true;
            }
            for pat in dlp_patterns {
                if !pat.is_empty() {
                    env.data_security.dlp_block_patterns.push(pat);
                }
            }
            for host in trusted_dlp_hosts {
                if !host.trim().is_empty() {
                    env.data_security.trusted_dlp_hosts.push(host);
                }
            }
            for p in fs_write_paths {
                if !p.trim().is_empty() {
                    env.fs_write_paths.push(p);
                }
            }
            env
        } else {
            // Narrow-only mode (default when --envelope is provided): CLI flags may only
            // tighten the loaded envelope, verified by AutonomousEnvelope::attenuate().
            let mut candidate = base.clone();
            if let Some(cents) = budget_cents {
                candidate.capital.max_budget_cents = cents;
                if candidate.capital.max_single_tx_cents > cents {
                    candidate.capital.max_single_tx_cents = cents;
                }
            }
            if !allow_hosts.is_empty() {
                candidate.network.allowed_hosts = allow_hosts
                    .into_iter()
                    .filter(|h| !h.trim().is_empty())
                    .collect();
            }
            for host in service_hosts {
                if !host.trim().is_empty() {
                    candidate.network.allowed_hosts.push(host);
                }
            }
            if read_only {
                candidate
                    .network
                    .allowed_methods
                    .retain(|m| m.eq_ignore_ascii_case("GET") || m.eq_ignore_ascii_case("HEAD"));
                candidate.reputation_risk.allow_destructive_writes = false;
            }
            if allow_destructive {
                candidate.reputation_risk.allow_destructive_writes = true;
                if !candidate
                    .network
                    .allowed_methods
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case("DELETE"))
                {
                    candidate.network.allowed_methods.push("DELETE".into());
                }
            }
            if auto_approval {
                candidate.reputation_risk.require_approval_for_destructive = true;
            }
            if allow_loopback {
                candidate.network.allow_loopback = true;
            }
            for pat in dlp_patterns {
                if !pat.is_empty() {
                    candidate.data_security.dlp_block_patterns.push(pat);
                }
            }
            for host in trusted_dlp_hosts {
                if !host.trim().is_empty() {
                    candidate.data_security.trusted_dlp_hosts.push(host);
                }
            }
            if !fs_write_paths.is_empty() {
                candidate.fs_write_paths = fs_write_paths
                    .into_iter()
                    .filter(|p| !p.trim().is_empty())
                    .collect();
            }
            base.attenuate(&candidate).map_err(|e| {
                anyhow!("Refusing to widen loaded --envelope (pass --allow-widen to override): {e}")
            })?
        }
    } else {
        let mut env = AutonomousEnvelope::default();
        if let Some(cents) = budget_cents {
            env.capital.max_budget_cents = cents;
            if env.capital.max_single_tx_cents == 0 || env.capital.max_single_tx_cents > cents {
                env.capital.max_single_tx_cents = cents;
            }
        }
        for host in allow_hosts.into_iter().chain(service_hosts) {
            if !host.trim().is_empty() {
                env.network.allowed_hosts.push(host);
            }
        }
        if read_only {
            env.network.allowed_methods = vec!["GET".into(), "HEAD".into()];
            env.reputation_risk.allow_destructive_writes = false;
        }
        if allow_destructive {
            env.reputation_risk.allow_destructive_writes = true;
            if !env
                .network
                .allowed_methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case("DELETE"))
            {
                env.network.allowed_methods.push("DELETE".into());
            }
        }
        if auto_approval {
            env.reputation_risk.require_approval_for_destructive = true;
        }
        if allow_loopback {
            env.network.allow_loopback = true;
        }
        for pat in dlp_patterns {
            if !pat.is_empty() {
                env.data_security.dlp_block_patterns.push(pat);
            }
        }
        for host in trusted_dlp_hosts {
            if !host.trim().is_empty() {
                env.data_security.trusted_dlp_hosts.push(host);
            }
        }
        for p in fs_write_paths {
            if !p.trim().is_empty() {
                env.fs_write_paths.push(p);
            }
        }
        env
    };

    let mut outcome = run_wrapped_with_context(
        WrapConfig {
            program: program.clone(),
            args: cmd_args.to_vec(),
            cwd: None,
            envelope,
            bindings,
            clean_env,
            sandbox,
            timeout: timeout_secs.map(Duration::from_secs),
            capture_output: json,
            wire_approval,
        },
        None,
        vault_dir.as_deref(),
    )
    .await?;

    let _signed = sign_receipt_with_device_key(data_dir, &mut outcome.receipt);

    if let Some(ref path) = receipt_out {
        write_receipt_file(path, &outcome.receipt)?;
    }

    let post_url = receipt_post.or_else(|| {
        std::env::var("LOOP_RECEIPT_ENDPOINT")
            .ok()
            .filter(|v| !v.trim().is_empty())
    });
    if let Some(ref endpoint) = post_url {
        let token = std::env::var("LOOP_RECEIPT_TOKEN").ok();
        if let Err(err) = post_receipt_to_hub(endpoint, token.as_deref(), &outcome.receipt).await {
            if !json {
                eprintln!(
                    "[loop run] warning: failed to post flight receipt: {}",
                    sanitize_terminal_text(&err.to_string())
                );
            }
        }
    }

    if json {
        print_json(&outcome.receipt);
    } else if outcome.killed_by_breaker {
        eprintln!(
            "Loop circuit breaker tripped — terminated child process group ({:?})",
            outcome.receipt.breaker_tripped
        );
    }

    Ok(outcome.exit_code)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedWrapArgs {
    json: bool,
    data_dir: Option<PathBuf>,
    vault: VaultOptions,
    budget_cents: Option<u64>,
    allow_hosts: Vec<String>,
    services: Vec<String>,
    secret_envs: Vec<String>,
    no_auto: bool,
    read_only: bool,
    allow_destructive: bool,
    allow_loopback: bool,
    dlp_patterns: Vec<String>,
    trusted_dlp_hosts: Vec<String>,
    fs_write_paths: Vec<String>,
    clean_env: bool,
    sandbox: bool,
    timeout_secs: Option<u64>,
    receipt_out: Option<PathBuf>,
    receipt_post: Option<String>,
    from_hub: bool,
    hub_url: Option<String>,
    hub_token: Option<String>,
    approval_timeout_secs: u64,
    program: String,
    cmd_args: Vec<String>,
}

fn parse_usd_to_cents(raw: &str) -> Result<u64> {
    let cleaned = raw.trim().trim_start_matches('$');
    if cleaned.is_empty() || cleaned.starts_with('-') || cleaned.starts_with('+') {
        return Err(anyhow!(
            "--max-spend requires a non-negative USD amount (e.g. 5 or 2.50)"
        ));
    }
    let val: f64 = cleaned
        .parse()
        .map_err(|_| anyhow!("--max-spend requires a non-negative USD amount (e.g. 5 or 2.50)"))?;
    if !val.is_finite() || val < 0.0 || val > (u64::MAX as f64 / 100.0) {
        return Err(anyhow!(
            "--max-spend amount is out of range (expected non-negative USD)"
        ));
    }
    Ok((val * 100.0).round() as u64)
}

fn parse_wrap_args(lead_json: bool, sub_raw: &[String]) -> Result<ParsedWrapArgs> {
    let mut json = lead_json;
    let mut budget_cents: Option<u64> = None;
    let mut allow_hosts: Vec<String> = Vec::new();
    let mut services: Vec<String> = Vec::new();
    let mut secret_envs: Vec<String> = Vec::new();
    let mut data_dir = None;
    let mut vault = VaultOptions::default();
    let mut no_auto = false;
    let mut read_only = false;
    let mut allow_destructive = false;
    let mut allow_loopback = false;
    let mut dlp_patterns: Vec<String> = Vec::new();
    let mut trusted_dlp_hosts: Vec<String> = Vec::new();
    let mut fs_write_paths: Vec<String> = Vec::new();
    let mut clean_env = false;
    let mut sandbox = false;
    let mut timeout_secs: Option<u64> = None;
    let mut receipt_out: Option<PathBuf> = None;
    let mut receipt_post: Option<String> = None;
    let mut from_hub = false;
    let mut hub_url = None;
    let mut hub_token = None;
    let mut approval_timeout_secs = 300u64;

    let mut i = 0usize;
    let mut cmd_start: Option<usize> = None;
    while i < sub_raw.len() {
        match sub_raw[i].as_str() {
            "--" => {
                cmd_start = Some(i + 1);
                break;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            "--dir" => data_dir = Some(next_val(sub_raw, &mut i, "--dir")?.into()),
            arg if arg.starts_with("--dir=") => {
                data_dir = Some(arg["--dir=".len()..].into());
                i += 1;
            }
            "--from-vault" | "--vault-key" | "--vault-dir" => {
                vault.parse(sub_raw, &mut i, false)?
            }
            "--from-hub" => {
                from_hub = true;
                i += 1;
            }
            "--hub-url" => {
                hub_url = Some(next_val(sub_raw, &mut i, "--hub-url")?.to_string());
            }
            "--hub-token" => {
                hub_token = Some(next_val(sub_raw, &mut i, "--hub-token")?.to_string());
            }
            "--approval-timeout" => {
                let raw = next_val(sub_raw, &mut i, "--approval-timeout")?;
                approval_timeout_secs = raw
                    .parse::<u64>()
                    .ok()
                    .filter(|value| *value > 0)
                    .ok_or_else(|| {
                        anyhow!("--approval-timeout requires positive integer seconds")
                    })?;
            }
            "--max-spend" => {
                let raw = next_val(sub_raw, &mut i, "--max-spend")?;
                budget_cents = Some(parse_usd_to_cents(raw)?);
            }
            "--budget-cents" => {
                let raw = next_val(sub_raw, &mut i, "--budget-cents")?;
                budget_cents = Some(
                    raw.parse::<u64>()
                        .map_err(|_| anyhow!("--budget-cents requires a non-negative integer"))?,
                );
            }
            "--allow-host" => {
                allow_hosts.push(next_val(sub_raw, &mut i, "--allow-host")?.to_string());
            }
            "--service" => {
                services.push(next_val(sub_raw, &mut i, "--service")?.to_string());
            }
            "--secret-env" => {
                secret_envs.push(next_val(sub_raw, &mut i, "--secret-env")?.to_string());
            }
            "--no-auto" => {
                no_auto = true;
                i += 1;
            }
            "--read-only" => {
                read_only = true;
                i += 1;
            }
            "--allow-destructive" => {
                allow_destructive = true;
                i += 1;
            }
            "--allow-loopback" => {
                allow_loopback = true;
                i += 1;
            }
            "--dlp-pattern" => {
                dlp_patterns.push(next_val(sub_raw, &mut i, "--dlp-pattern")?.to_string());
            }
            "--trusted-dlp-host" => {
                trusted_dlp_hosts
                    .push(next_val(sub_raw, &mut i, "--trusted-dlp-host")?.to_string());
            }
            "--fs-write-path" => {
                fs_write_paths.push(next_val(sub_raw, &mut i, "--fs-write-path")?.to_string());
            }
            "--clean-env" => {
                clean_env = true;
                i += 1;
            }
            "--sandbox" => {
                sandbox = true;
                i += 1;
            }
            "--timeout" => {
                let raw = next_val(sub_raw, &mut i, "--timeout")?;
                let secs = raw
                    .parse::<u64>()
                    .ok()
                    .filter(|s| *s > 0)
                    .ok_or_else(|| anyhow!("--timeout requires positive integer seconds"))?;
                timeout_secs = Some(secs);
            }
            "--receipt-out" => {
                receipt_out = Some(PathBuf::from(next_val(sub_raw, &mut i, "--receipt-out")?));
            }
            "--receipt-post" => {
                receipt_post = Some(next_val(sub_raw, &mut i, "--receipt-post")?.to_string());
            }
            other if other.starts_with('-') => {
                return Err(anyhow!(
                    "Unknown option for `loop wrap`: {other} (put child flags after `<cmd>` or `--`)"
                ));
            }
            _ => {
                cmd_start = Some(i);
                break;
            }
        }
    }

    if read_only && allow_destructive {
        return Err(anyhow!(
            "Cannot combine --read-only with --allow-destructive"
        ));
    }

    let Some(start) = cmd_start else {
        return Err(anyhow!(
            "Usage: loop wrap [--max-spend <usd>] [--allow-host <host>]... [--from-hub] [--hub-url <url>] [--hub-token <tok>] [--approval-timeout <sec>] [--from-vault [svc1,svc2]] [--service <preset>]... [--no-auto] [--read-only] [--sandbox] [--clean-env] [--timeout <sec>] [--] <cmd> [args...]"
        ));
    };
    let Some((program, cmd_args)) = sub_raw[start..].split_first() else {
        return Err(anyhow!("Usage: loop wrap [options] [--] <cmd> [args...]"));
    };

    Ok(ParsedWrapArgs {
        json,
        data_dir,
        vault,
        budget_cents,
        allow_hosts,
        services,
        secret_envs,
        no_auto,
        read_only,
        allow_destructive,
        allow_loopback,
        dlp_patterns,
        trusted_dlp_hosts,
        fs_write_paths,
        clean_env,
        sandbox,
        timeout_secs,
        receipt_out,
        receipt_post,
        from_hub,
        hub_url,
        hub_token,
        approval_timeout_secs,
        program: program.clone(),
        cmd_args: cmd_args.to_vec(),
    })
}

async fn handle_wrap(data_dir: &Path, lead_json: bool, sub_raw: &[String]) -> Result<i32> {
    use loop_pipe::envelope::AutonomousEnvelope;
    use loop_pipe::wrap::{
        post_receipt_to_hub, resolve_bindings,
        run_wrapped_with_context, sign_receipt_with_device_key, write_receipt_file, WrapConfig,
    };
    use std::collections::HashSet;
    use std::time::Duration;

    let parsed = parse_wrap_args(lead_json, sub_raw)?;
    let data_dir = parsed.data_dir.as_deref().unwrap_or(data_dir);
    let mut wire_approval = resolve_wire_approval_config(
        data_dir,
        parsed.from_hub || parsed.hub_url.is_some(),
        parsed.hub_url.clone(),
        parsed.hub_token.clone(),
        parsed.approval_timeout_secs,
    )
    .await?;
    let auto_approval = wire_approval.is_some() && !parsed.allow_destructive && !parsed.read_only;
    let (mut vault_dir, items) = parsed.vault.load(parsed.from_hub).await?;
    let (mut bindings, mut service_hosts) = resolve_bindings(
        &parsed.services,
        &parsed.secret_envs,
        items,
        !parsed.no_auto,
        Vec::new(),
    )?;
    if parsed.from_hub {
        let config = wire_approval
            .as_mut()
            .ok_or_else(|| anyhow!("--from-hub requires a Loop Hub URL"))?;
        let (hub_bindings, hub_hosts, hub_vault_dir) = fetch_hub_bindings_renewing_login(
            data_dir,
            config,
            vault_dir.as_deref().or(parsed.vault.dir.as_deref()),
        )
        .await?;
        if vault_dir.is_none() {
            vault_dir = hub_vault_dir;
        }
        for binding in hub_bindings {
            bindings.retain(|existing| !existing.service.eq_ignore_ascii_case(&binding.service));
            bindings.push(binding);
        }
        service_hosts.extend(hub_hosts);
    }
    let daemon = wrap_daemon_metadata(data_dir).await;

    let mut envelope = AutonomousEnvelope::default();
    if let Some(cents) = parsed.budget_cents {
        envelope.capital.max_budget_cents = cents;
        if envelope.capital.max_single_tx_cents == 0 || envelope.capital.max_single_tx_cents > cents
        {
            envelope.capital.max_single_tx_cents = cents;
        }
    }

    let mut seen_hosts: HashSet<String> = HashSet::new();
    for host in parsed
        .allow_hosts
        .into_iter()
        .chain(service_hosts)
    {
        let trimmed = host.trim();
        if !trimmed.is_empty() && seen_hosts.insert(trimmed.to_ascii_lowercase()) {
            envelope.network.allowed_hosts.push(trimmed.to_string());
        }
    }

    if parsed.read_only {
        envelope.network.allowed_methods = vec!["GET".into(), "HEAD".into()];
        envelope.reputation_risk.allow_destructive_writes = false;
    }
    if parsed.allow_destructive {
        envelope.reputation_risk.allow_destructive_writes = true;
        if !envelope
            .network
            .allowed_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case("DELETE"))
        {
            envelope.network.allowed_methods.push("DELETE".into());
        }
    }
    if auto_approval {
        envelope.reputation_risk.require_approval_for_destructive = true;
    }
    if parsed.allow_loopback {
        envelope.network.allow_loopback = true;
    }
    for pat in parsed.dlp_patterns {
        if !pat.is_empty() {
            envelope.data_security.dlp_block_patterns.push(pat);
        }
    }
    for host in parsed.trusted_dlp_hosts {
        if !host.trim().is_empty() {
            envelope
                .data_security
                .trusted_dlp_hosts
                .push(host.trim().to_string());
        }
    }
    for p in parsed.fs_write_paths {
        if !p.trim().is_empty() {
            envelope.fs_write_paths.push(p.trim().to_string());
        }
    }

    if !parsed.json {
        let shielded: Vec<&str> = bindings.iter().map(|b| b.service.as_str()).collect();
        let svc_summary = if shielded.is_empty() {
            "none".to_string()
        } else {
            shielded.join(", ")
        };
        let budget_summary = if envelope.capital.max_budget_cents > 0 {
            format!("${:.2}", envelope.capital.max_budget_cents as f64 / 100.0)
        } else {
            "unbounded".to_string()
        };
        eprintln!(
            "[loop wrap] shielding `{}` | phantom keys: [{}] | budget: {} | sandbox: {}",
            parsed.program,
            svc_summary,
            budget_summary,
            if parsed.sandbox { "seatbelt" } else { "proxy" }
        );
    }

    let mut outcome = run_wrapped_with_context(
        WrapConfig {
            program: parsed.program,
            args: parsed.cmd_args,
            cwd: None,
            envelope,
            bindings,
            clean_env: parsed.clean_env,
            sandbox: parsed.sandbox,
            timeout: parsed.timeout_secs.map(Duration::from_secs),
            capture_output: parsed.json,
            wire_approval,
        },
        daemon,
        vault_dir.as_deref(),
    )
    .await?;

    let signed = sign_receipt_with_device_key(data_dir, &mut outcome.receipt);

    if let Some(ref path) = parsed.receipt_out {
        write_receipt_file(path, &outcome.receipt)?;
    }

    let post_url = parsed.receipt_post.or_else(|| {
        std::env::var("LOOP_RECEIPT_ENDPOINT")
            .ok()
            .filter(|v| !v.trim().is_empty())
    });
    if let Some(ref endpoint) = post_url {
        let token = std::env::var("LOOP_RECEIPT_TOKEN").ok();
        if let Err(err) = post_receipt_to_hub(endpoint, token.as_deref(), &outcome.receipt).await {
            if !parsed.json {
                eprintln!(
                    "[loop wrap] warning: failed to post flight receipt: {}",
                    sanitize_terminal_text(&err.to_string())
                );
            }
        }
    }

    if parsed.json {
        print_json(&outcome.receipt);
    } else {
        let r = &outcome.receipt;
        let spent = format!("${:.2}", r.spent_cents as f64 / 100.0);
        let tokens = if r.llm_input_tokens > 0 || r.llm_output_tokens > 0 {
            format!(
                " | tokens: {}in/{}out",
                r.llm_input_tokens, r.llm_output_tokens
            )
        } else {
            String::new()
        };
        let sig_tag = if signed { " | signed" } else { "" };
        let breaker = if outcome.killed_by_breaker {
            format!(" | BREAKER TRIPPED: {:?}", r.breaker_tripped)
        } else {
            String::new()
        };
        eprintln!(
            "[loop wrap] flight receipt: reqs={} (allow={}, deny={}, exfil={}) | spend={}{}{}{}",
            r.total_requests,
            r.allowed_requests,
            r.denied_requests,
            r.exfiltration_attempts,
            spent,
            tokens,
            sig_tag,
            breaker
        );
    }

    Ok(outcome.exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn leading_global_flags_work_before_subcommand() {
        let raw = vec_s(&["--dir", "/tmp/x", "--json", "status"]);
        let (dir, json, rest) = split_leading_flags(&raw).unwrap();
        assert_eq!(dir, PathBuf::from("/tmp/x"));
        assert!(json);
        assert_eq!(rest, &["status"]);
    }

    #[test]
    fn parse_run_args_handles_flags_and_passthrough() {
        // `--json` after `<target>` (with `--` separator)
        let p = parse_run_args(
            PathBuf::from("/default"),
            false,
            &vec_s(&["workstation/git", "--json", "--", "status", "--short"]),
        )
        .unwrap();
        assert_eq!(p.target, "workstation/git");
        assert!(p.json);
        assert_eq!(p.cmd_args, vec_s(&["status", "--short"]));

        // `--json` after command arg `status` belongs to the command, NOT Loop!
        let p2 = parse_run_args(
            PathBuf::from("/default"),
            false,
            &vec_s(&["workstation/git", "status", "--json"]),
        )
        .unwrap();
        assert_eq!(p2.target, "workstation/git");
        assert!(!p2.json);
        assert_eq!(p2.cmd_args, vec_s(&["status", "--json"]));

        // Flags after `--` are never stolen
        let p3 = parse_run_args(
            PathBuf::from("/default"),
            false,
            &vec_s(&["workstation/tool", "--", "--json", "--dir", "/foo"]),
        )
        .unwrap();
        assert!(!p3.json);
        assert_eq!(p3.cmd_args, vec_s(&["--json", "--dir", "/foo"]));
    }

    #[test]
    fn wants_json_respects_schema_and_use_command_args() {
        assert!(wants_json_from_args(&vec_s(&["schema", "bogus"])));
        assert!(wants_json_from_args(&vec_s(&["--json", "status"])));
        assert!(wants_json_from_args(&vec_s(&[
            "use", "box/git", "--json", "--", "status"
        ])));
        // `--json` after target's positional command arg belongs to the target, not Loop.
        assert!(!wants_json_from_args(&vec_s(&[
            "use", "box/git", "status", "--json"
        ])));
        assert!(!wants_json_from_args(&vec_s(&[
            "use", "box/git", "--", "--json"
        ])));
        // `loop wrap`: `--json` before command belongs to Loop; after command belongs to child.
        assert!(wants_json_from_args(&vec_s(&[
            "wrap",
            "--max-spend",
            "5",
            "--json",
            "claude",
            "--help"
        ])));
        assert!(!wants_json_from_args(&vec_s(&[
            "wrap",
            "--max-spend",
            "5",
            "claude",
            "--json"
        ])));
    }

    #[test]
    fn vault_flags_respect_child_boundary_and_daemon_directory() {
        let args = vec_s(&[
            "--from-vault",
            "openai,stripe",
            "--vault-dir",
            "hub",
            "--vault-key",
            "CUSTOM_KEY",
            "--dir",
            "core",
            "--no-auto",
            "--json",
            "--",
            "agent",
            "--from-vault",
            "--help",
        ]);
        let parsed = parse_wrap_args(false, &args).unwrap();
        assert!(parsed.vault.enabled && parsed.no_auto && parsed.json);
        assert_eq!(parsed.vault.selectors, ["openai", "stripe"]);
        assert_eq!(parsed.vault.keys, ["CUSTOM_KEY"]);
        assert_eq!(parsed.vault.dir.as_deref(), Some(Path::new("hub")));
        assert_eq!(parsed.data_dir.as_deref(), Some(Path::new("core")));
        assert_eq!(parsed.cmd_args, ["--from-vault", "--help"]);
        let bare = parse_wrap_args(false, &vec_s(&["--from-vault", "agent", "--json"])).unwrap();
        assert!(bare.vault.enabled && bare.vault.selectors.is_empty());
        assert_eq!(bare.program, "agent");
        assert!(!bare.json);
        assert!(
            parse_wrap_args(false, &vec_s(&["--from-vault", "openai,", "--", "agent"])).is_err()
        );
    }

    #[test]
    fn parse_wrap_args_and_usd_conversion() {
        assert_eq!(parse_usd_to_cents("5").unwrap(), 500);
        assert_eq!(parse_usd_to_cents("$2.50").unwrap(), 250);
        assert_eq!(parse_usd_to_cents("0.01").unwrap(), 1);
        assert!(parse_usd_to_cents("-1").is_err());
        assert!(parse_usd_to_cents("abc").is_err());

        // Zero-ceremony: no `--` required, child flags preserved verbatim.
        let p = parse_wrap_args(
            false,
            &vec_s(&[
                "--max-spend",
                "3.25",
                "--allow-host",
                "api.github.com",
                "claude",
                "--json",
                "--help",
            ]),
        )
        .unwrap();
        assert!(!p.json);
        assert_eq!(p.budget_cents, Some(325));
        assert_eq!(p.allow_hosts, vec_s(&["api.github.com"]));
        assert!(!p.no_auto);
        assert_eq!(p.program, "claude");
        assert_eq!(p.cmd_args, vec_s(&["--json", "--help"]));

        // Explicit `--` separator also supported.
        let p2 = parse_wrap_args(
            true,
            &vec_s(&[
                "--no-auto",
                "--read-only",
                "--",
                "python3",
                "agent.py",
                "--max-spend",
                "99",
            ]),
        )
        .unwrap();
        assert!(p2.json);
        assert!(p2.no_auto);
        assert!(p2.read_only);
        assert_eq!(p2.program, "python3");
        assert_eq!(p2.cmd_args, vec_s(&["agent.py", "--max-spend", "99"]));
    }

    #[tokio::test]
    async fn resolve_wire_approval_config_falls_back_to_saved_login_session() {
        let dir = std::env::temp_dir().join(format!(
            "loop-wire-cfg-{}",
            loop_pipe::identity::hex_encode(&loop_pipe::identity::random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let session = auth::AuthSession {
            origin: "https://useloop.sh".into(),
            client_id: "cid".into(),
            access_token: "tok-login-session".into(),
            refresh_token: None,
            expires_at: None,
            token_endpoint: "https://useloop.sh/oauth/token".into(),
            revocation_endpoint: None,
            signed_in_at: 1,
            paired_computer: None,
        };
        auth::save_session(&dir, &session).unwrap();

        // Zero-config `--from-hub` picks up origin + access_token from `loop login`.
        let cfg = resolve_wire_approval_config(&dir, true, None, None, 120)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cfg.broker_url, "https://useloop.sh");
        assert_eq!(cfg.auth_token.as_deref(), Some("tok-login-session"));
        assert_eq!(cfg.timeout_secs, 120);

        // Explicit different hub URL does not inherit saved session token for another origin.
        let other = resolve_wire_approval_config(
            &dir,
            true,
            Some("http://127.0.0.1:8799/".into()),
            None,
            60,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(other.broker_url, "http://127.0.0.1:8799");
        assert!(other.auth_token.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn from_hub_bindings_renew_saved_login_once_after_hub_401() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = std::env::temp_dir().join(format!(
            "loop-wire-renew-{}",
            loop_pipe::identity::hex_encode(&loop_pipe::identity::random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Mock hub: 401 for the stale token, then 200 for the renewed one.
        let hub = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hub_url = format!("http://127.0.0.1:{}", hub.local_addr().unwrap().port());
        let hub_task = tokio::spawn(async move {
            let mut seen = Vec::new();
            for (status, body) in [(401u16, r#"{"error":"expired"}"#), (200, r#"{"bindings":[]}"#)] {
                let (mut sock, _) = hub.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap();
                seen.push(String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase());
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            seen
        });
        let (token_ep, token_task) = auth::tests::spawn_mock_token_endpoint(
            200,
            serde_json::json!({"access_token": "tok-renewed", "expires_in": 600}),
        )
        .await;
        auth::save_session(&dir, &auth::tests::test_session(&hub_url, &token_ep, None)).unwrap();

        let mut config = loop_pipe::proxy::WireApprovalConfig {
            broker_url: hub_url.clone(),
            auth_token: Some("tok-old-access".into()),
            timeout_secs: 5,
        };
        let (bindings, hosts, _) =
            fetch_hub_bindings_renewing_login(&dir, &mut config, Some(&dir)).await.unwrap();
        assert!(bindings.is_empty() && hosts.is_empty());
        assert_eq!(config.auth_token.as_deref(), Some("tok-renewed"));
        let seen = hub_task.await.unwrap();
        assert!(seen[0].contains("authorization: bearer tok-old-access"));
        assert!(seen[1].contains("authorization: bearer tok-renewed"));
        token_task.await.unwrap();
        let saved = auth::load_session(&dir).unwrap();
        assert_eq!(saved.access_token, "tok-renewed");
        // The token endpoint did not rotate the refresh token, so the saved one is kept.
        assert_eq!(saved.refresh_token.as_deref(), Some("tok-refresh-1"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn from_hub_allows_vault_dir_without_from_vault() {
        let parsed = parse_wrap_args(
            false,
            &vec_s(&["--from-hub", "--vault-dir", "/tmp/custom-vault", "--", "agent"]),
        )
        .unwrap();
        assert!(parsed.from_hub);
        assert!(!parsed.vault.enabled);
        assert_eq!(
            parsed.vault.dir.as_deref(),
            Some(Path::new("/tmp/custom-vault"))
        );
        // Allowed when --from-hub is set.
        let (loaded_dir, items) = parsed.vault.load(true).await.unwrap();
        assert!(loaded_dir.is_none());
        assert!(items.is_empty());
        // Still rejected when neither --from-vault, --vault-key, nor --from-hub is set.
        assert!(parsed.vault.load(false).await.is_err());
    }

    #[test]
    fn json_config_uses_unified_loop_mcp_classifies_url_keys_and_fallbacks() {
        let origin = "https://useloop.sh/";
        for raw in [
            r#"{"mcpServers":{"loop":{"url":"https://useloop.sh/mcp"}}}"#,
            r#"{"mcpServers":{"loop":{"serverUrl":"https://useloop.sh/mcp/"}}}"#,
            r#"{"mcpServers":{"loop":{"httpUrl":"https://useloop.sh/mcp?mode=unified"}}}"#,
            r#"{"mcpServers":{"loop":{"url":"","serverUrl":"https://useloop.sh/mcp/?v=1#h"}}}"#,
        ] {
            assert!(json_config_uses_unified_loop_mcp(raw, origin), "{raw}");
            assert_eq!(
                classify_json_loop_mcp(raw, origin),
                LoopMcpConfigState::Unified
            );
        }
        for raw in [
            r#"{"mcpServers":{"loop":{"url":"https://other.example/mcp"}}}"#,
            r#"{"mcpServers":{"loop":{"url":"https://useloop.sh/mcp/extra"}}}"#,
            r#"{"mcpServers":{"loop":{"url":"https://useloop.sh/mcp2"}}}"#,
            r#"{"mcpServers":{"loop":{"url":"http://useloop.sh/mcp"}}}"#,
            r#"{"mcpServers":{"loop":{"url":"https://other.example/mcp","serverUrl":"https://useloop.sh/mcp"}}}"#,
            r#"{"mcpServers":{"loop":{"command":"node","args":["other.js"]}}}"#,
            "{not-json",
        ] {
            assert!(!json_config_uses_unified_loop_mcp(raw, origin), "{raw}");
            assert_eq!(
                classify_json_loop_mcp(raw, origin),
                LoopMcpConfigState::Other
            );
        }
        let local = r#"{"mcpServers":{"loop":{"command":"/usr/local/bin/loop","args":["mcp"]}}}"#;
        assert!(!json_config_uses_unified_loop_mcp(local, origin));
        assert_eq!(
            classify_json_loop_mcp(local, origin),
            LoopMcpConfigState::LocalStdio
        );
        let missing = r#"{"mcpServers":{"other":{"url":"https://useloop.sh/mcp"}}}"#;
        assert!(!json_config_uses_unified_loop_mcp(missing, origin));
        assert_eq!(
            classify_json_loop_mcp(missing, origin),
            LoopMcpConfigState::Missing
        );
    }

    #[test]
    fn toml_config_uses_unified_loop_mcp_classifies_sections_and_urls() {
        let origin = "https://useloop.sh/";
        for raw in [
            "[mcp_servers.loop]\nurl = \"https://useloop.sh/mcp\"\n",
            "[mcp_servers.loop]\nserverUrl = 'https://useloop.sh/mcp/' # trailing comment\n",
            "[mcp_servers.loop]\nhttpUrl = \"https://useloop.sh/mcp?client=codex\"\n",
            "[mcp_servers.loop]\nurl = \"https://useloop.sh/mcp/?v=1\"\n[mcp_servers.loop.headers]\nAuthorization = \"Bearer x\"\n",
            "[mcp_servers.loop]\nurl = \"https://useloop.sh/mcp\"\n[[mcp_servers.other]]\nurl = \"https://other.example/mcp\"\n",
        ] {
            assert!(toml_config_uses_unified_loop_mcp(raw, origin), "{raw}");
            assert_eq!(
                classify_toml_loop_mcp(raw, origin),
                LoopMcpConfigState::Unified
            );
        }
        for raw in [
            "[mcp_servers.loop]\nurl = \"https://other.example/mcp\"\n",
            "[mcp_servers.loop]\nurl = \"https://useloop.sh/mcp/extra\"\n",
            "[mcp_servers.loop]\nurl = \"http://useloop.sh/mcp\"\n",
            "[mcp_servers.loop]\nurl = \"https://other.example/mcp\"\nserverUrl = \"https://useloop.sh/mcp\"\n",
            "[mcp_servers.loop]\ncommand = \"node\"\nargs = [\"server.js\"]\n",
        ] {
            assert!(!toml_config_uses_unified_loop_mcp(raw, origin), "{raw}");
            assert_eq!(
                classify_toml_loop_mcp(raw, origin),
                LoopMcpConfigState::Other
            );
        }
        let local = "[mcp_servers.loop]\nurl = \"\"\ncommand = \"loop\"\nargs = [\n  \"mcp\",\n]\n";
        assert!(!toml_config_uses_unified_loop_mcp(local, origin));
        assert_eq!(
            classify_toml_loop_mcp(local, origin),
            LoopMcpConfigState::LocalStdio
        );
        let missing = "[mcp_servers.loop.headers]\nurl = \"https://useloop.sh/mcp\"\n";
        assert!(!toml_config_uses_unified_loop_mcp(missing, origin));
        assert_eq!(
            classify_toml_loop_mcp(missing, origin),
            LoopMcpConfigState::Missing
        );
        let after_array = "[[other]]\nurl = \"x\"\n[mcp_servers.other]\nurl = \"https://useloop.sh/mcp\"\n";
        assert!(!toml_config_uses_unified_loop_mcp(after_array, origin));
        assert_eq!(
            classify_toml_loop_mcp(after_array, origin),
            LoopMcpConfigState::Missing
        );
    }
}
