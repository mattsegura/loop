// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// `loop`: Standalone pure-Rust encrypted P2P capability pipe + default-deny command/port/stdio whitelist.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{anyhow, Context, Result};
use serde::Serialize;

use loop_pipe::client::{
    rpc_call, run_local_tunnel_listener, run_stdio_pipe, run_streaming, start_daemon_background,
};
use loop_pipe::daemon::{run_daemon, DaemonOptions};
use loop_pipe::hooks::DEFAULT_HOOK_TIMEOUT_SECS;
use loop_pipe::identity::default_data_dir;
use loop_pipe::protocol::{DaemonData, DaemonRequest};
use loop_pipe::state::DEFAULT_CMD_TIMEOUT_SECS;
use loop_pipe::whitelist::{resolve_folder_scope, update_project_scope};

mod dashboard;
mod mcp;
mod workflows;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn help_text() -> &'static str {
    "\
loop — Encrypted peer-to-peer capability pipe and default-deny command/port/stdio whitelist (Rust + iroh QUIC)

Usage:
  loop [--dir <dir>]                  Open dashboard in a terminal
  loop ui [--dir <dir>] [--no-relay]  Open dashboard explicitly
  loop ui --help                      Show dashboard options
  loop mcp [--no-auto-start] [--no-relay] [--cwd <dir>] [--peer <peer>]
  loop login [--agents muse,codex] [--no-open]
  loop login --disconnect
  loop approvals [list | approve <id> | deny <id>]
  loop ui --demo                      Preview using sample devices
  loop [--dir <dir>] [--json] <command> [options]

  loop up [--name <label>] [--foreground] [--relay-url <url>] [--no-relay]
  loop down
  loop status
  loop doctor [peer[/target]]
  loop access
  loop add --discover <program or capability>
  loop describe <target> <capability.json>
  loop verify <provider>/<target>
  loop add [--check] <manifest.json>
  loop add [--check] <name> --desc <text> -- <program> [fixed arguments...]
  loop run --operation-id <id> <target> [-- args...]  (captured, no stdin)
  loop submit [--operation-id <id>] [--providers peer1,peer2] <peer/target or capability> [-- args...]
  loop jobs [--after <id>] | job <id> | receipt <id> | cancel <id>

  loop network create | status | invite <name> | join <loopnet1_ticket> [--no-relay]
  loop network share <target1,target2> | unshare | remove <peer> | transfer <peer> | leave | recover

  loop invite [--auto-allow] [--ttl-hours 24] [--max-uses 1]
  loop join <loop1_ticket> [--name <label>] [--relay-url <url>] [--no-relay]
  loop peers
  loop allow <peer> [--only pat1,pat2 | --all]
  loop revoke <peer>

  loop expose cmd <name> [--allow-subcmds a,b] [--no-args] [--cwd <dir>] [--env KEY1,KEY2] [--timeout 60] [--desc <text>] -- <program> [fixed-args...]
  loop expose pipe <name> [--cwd <dir>] [--env KEY1,KEY2] [--desc <text>] -- <program> [fixed-args...]
  loop expose tcp <name> <:port|host:port> [--allow-non-loopback] [--desc <text>]
  loop expose unix <name> </abs/path.sock> [--desc <text>]
  loop expose shell [name] [--cwd <dir>] [--timeout 300] [--desc <text>]
  loop expose list
  loop unexpose <name>
  loop use [pattern...] [--deny <pat>] [--default-peer <peer>] [--replace] [--clear]

  loop hook add <name> --on before_call|after_call [--target <glob>] [--timeout 15] -- <program> [fixed-args...]
  loop hook list | remove <name> | enable <name> | disable <name>

  loop map [query] [--peer <name-or-id>] [--no-scope]
  loop run [--no-scope] <target> [--no-scope] [-- <args...>]
  loop pipe <target> [--no-scope]
  loop tunnel <target> --listen <127.0.0.1:port> [--allow-non-loopback] [--no-scope]

Notes:
  - Directional trust: `loop join` enables outbound calls to the host without exposing your local targets back. Run `loop allow <peer>` to grant inbound access.
  - Default-deny: peers access ONLY exposed targets. Use `loop expose shell` + `loop allow <peer> --all` for trusted full access.
  - Long-lived stdio streams: `loop expose pipe` + `loop pipe` bridges raw stdin/stdout across NAT with no byte cap or timeout (ideal for stdio MCP, LSP, or stream tools).
  - Agents use loop mcp. Review pending changes with P in the dashboard or loop approvals.
  - Portable folder scopes: `.loop.json` filters which peers/targets callers in a folder see and call.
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
    no_scope: bool,
    target: String,
    cmd_args: Vec<String>,
    operation_id: Option<String>,
}

/// Parses `loop run` arguments accurately without stealing target command flags:
/// - If `--` is present, everything before `--` is Loop options (`--dir`, `--json`, `--no-scope`,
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
    let mut no_scope = false;
    let mut target: Option<String> = None;
    let mut cmd_args: Vec<String> = Vec::new();
    let mut operation_id = None;

    if let Some(sep_idx) = raw.iter().position(|a| a == "--") {
        let loop_part = &raw[..sep_idx];
        cmd_args = raw[sep_idx + 1..].to_vec();
        let mut i = 0;
        while i < loop_part.len() {
            match loop_part[i].as_str() {
                "--operation-id" if target.is_none() => {
                    if operation_id.is_some() {
                        return Err(anyhow!("Use only one operation ID"));
                    }
                    operation_id = Some(next_val(loop_part, &mut i, "--operation-id")?.to_string());
                }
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
                "--no-scope" => {
                    no_scope = true;
                    i += 1;
                }
                other if other.starts_with('-') => {
                    return Err(anyhow!("Unknown option for `loop run`: {other}"));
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
            match a.as_str() {
                "--operation-id" if target.is_none() => {
                    if operation_id.is_some() {
                        return Err(anyhow!("Use only one operation ID"));
                    }
                    operation_id = Some(next_val(raw, &mut i, "--operation-id")?.to_string());
                }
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
                "--no-scope" => {
                    no_scope = true;
                    i += 1;
                }
                other if target.is_none() && other.starts_with('-') => {
                    return Err(anyhow!("Unknown option for `loop run`: {other}"));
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

    let target = target.ok_or_else(|| anyhow!("Usage: loop run <target> [-- <args...>]"))?;
    Ok(ParsedRunArgs {
        data_dir,
        json,
        no_scope,
        target,
        cmd_args,
        operation_id,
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

fn current_cwd_string() -> Option<String> {
    std::env::current_dir()
        .ok()
        .map(|p| p.to_string_lossy().to_string())
}

fn env_relay_url() -> Option<String> {
    std::env::var("LOOP_IROH_RELAY_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn wants_json_from_env_args() -> bool {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < raw.len() {
        let a = &raw[i];
        if a == "--" {
            break;
        }
        if a == "--dir" {
            i += 2;
            continue;
        }
        if a == "--json" {
            return true;
        }
        i += 1;
    }
    false
}

#[tokio::main]
async fn main() -> ExitCode {
    match run_cli().await {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(err) => {
            if wants_json_from_env_args() {
                print_json(&serde_json::json!({
                    "ok": false,
                    "error": format!("{err:#}"),
                }));
            } else {
                eprintln!("Error: {err:#}");
            }
            ExitCode::from(1)
        }
    }
}

async fn run_cli() -> Result<i32> {
    let mut argv = std::env::args();
    let program = argv.next().unwrap_or_default();
    let mut raw: Vec<String> = argv.collect();
    match Path::new(&program).file_name().and_then(|n| n.to_str()) {
        Some("loop-ui") => raw.insert(0, "ui".into()),
        Some("loop-mcp") => raw.insert(0, "mcp".into()),
        _ => {}
    }
    let (lead_dir, lead_json, after_lead) = split_leading_flags(&raw)?;
    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if after_lead.is_empty() && interactive && !lead_json {
        return dashboard::run(lead_dir, &[], interactive).await;
    }
    if after_lead.is_empty() || matches!(after_lead[0].as_str(), "help" | "-h" | "--help") {
        println!("{}", help_text());
        return Ok(0);
    }
    if matches!(after_lead[0].as_str(), "-v" | "--version" | "version") {
        println!("loop {VERSION}");
        return Ok(0);
    }

    let sub = after_lead[0].to_lowercase();
    let sub_raw = &after_lead[1..];

    if matches!(sub.as_str(), "run" | "call") {
        let parsed = parse_run_args(lead_dir, lead_json, sub_raw)?;
        if let Some(id) = parsed.operation_id {
            return workflows::tracked(
                &parsed.data_dir,
                DaemonRequest::Run {
                    target: parsed.target,
                    args: parsed.cmd_args,
                    cwd: current_cwd_string(),
                    no_scope: parsed.no_scope,
                },
                id,
                parsed.json,
            )
            .await;
        }
        let pipe_stdin = !std::io::stdin().is_terminal();
        let (code, maybe_json) = run_streaming(
            &parsed.data_dir,
            &DaemonRequest::Run {
                target: parsed.target,
                args: parsed.cmd_args,
                cwd: current_cwd_string(),
                no_scope: parsed.no_scope,
            },
            pipe_stdin,
            parsed.json,
        )
        .await?;

        if let Some(payload) = maybe_json {
            print_json(&payload);
        }
        return Ok(code);
    }

    let (data_dir, json, args) = split_subcommand_global_flags(lead_dir, lead_json, sub_raw)?;

    match sub.as_str() {
        "add" | "describe" | "verify" | "doctor" | "access" | "submit" | "receipt" | "job"
        | "jobs" | "cancel" => workflows::run(&data_dir, &sub, &args, json).await,
        "login" => {
            if args
                .first()
                .is_some_and(|s| matches!(s.as_str(), "--help" | "-h"))
            {
                println!(
                    "Usage:\n  loop login [--agents muse,codex] [--no-open]\n  loop login --disconnect\n\nUse --dir DIR to select a device."
                );
                return Ok(0);
            }
            if json {
                return Err(anyhow!(
                    "Sign-in requires interactive output. Run loop login without --json."
                ));
            }
            let disconnect = args.len() == 1 && args[0] == "--disconnect";
            if !disconnect {
                let relay = env_relay_url();
                start_daemon_background(&data_dir, None, relay.as_deref(), false).await?;
            }
            let exe = std::env::current_exe()
                .and_then(std::fs::canonicalize)
                .context("Cannot locate current loop executable")?;
            let dir = std::path::absolute(&data_dir)?;
            let companion = std::env::var_os("LOOP_ACCOUNT_CLI")
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "loop-cloud".into());
            let run = |bin: &std::ffi::OsStr| {
                std::process::Command::new(bin)
                    .arg("login")
                    .args(&args)
                    .env("LOOP_LOGIN_BINARY", &exe)
                    .env("LOOP_LOGIN_DIR", &dir)
                    .status()
            };
            let hint = "Install the Loop sign-in companion with: curl -fsSL https://useloop.sh/install.sh | LOOP_COMPANION_ONLY=1 sh (local pairing still works with loop join).";
            let status = match run(&companion) {
                Ok(status) => status,
                Err(err)
                    if err.kind() == std::io::ErrorKind::NotFound
                        && std::env::var_os("LOOP_ACCOUNT_CLI").is_none() =>
                {
                    let fallback = std::env::var_os("HOME")
                        .map(|h| {
                            PathBuf::from(h)
                                .join(".local")
                                .join("bin")
                                .join("loop-cloud")
                        })
                        .filter(|p| p.is_file());
                    if let Some(path) = fallback {
                        run(path.as_os_str()).context(hint)?
                    } else {
                        return Err(err).context(hint);
                    }
                }
                Err(err) => return Err(err).context(hint),
            };
            Ok(status.code().unwrap_or(1))
        }
        "mcp" if json => Err(anyhow!("MCP uses JSON-RPC over stdio. Omit --json.")),
        "mcp" => mcp::run(data_dir, &args).await,
        "approvals" => {
            use loop_pipe::management::{preview, Action};
            let action = match args.as_slice() {
                [] => Action::Pending,
                [v] if v == "list" => Action::Pending,
                [v, id] if v == "approve" || v == "deny" => Action::Decide {
                    id: id.clone(),
                    allow: v == "approve",
                },
                _ => {
                    return Err(anyhow!(
                        "Use loop approvals [list | approve <id> | deny <id>]"
                    ))
                }
            };
            let DaemonData::Report { report } =
                rpc_call(&data_dir, &DaemonRequest::Management { action }).await?
            else {
                return Err(anyhow!("Incompatible daemon. Restart Loop."));
            };
            if json {
                print_json(&report);
            } else if let Some(items) = report["pending"].as_array() {
                if items.is_empty() {
                    println!("No pending MCP requests.");
                }
                for item in items {
                    println!(
                        "{}  {}",
                        item["approvalId"].as_str().unwrap_or("?"),
                        preview(item)
                    );
                }
            } else {
                println!(
                    "{}",
                    report["status"].as_str().unwrap_or("Decision recorded")
                );
            }
            Ok(0)
        }
        "ui" if json => Err(anyhow!(
            "Use loop --json status for machine-readable output."
        )),
        "ui" => dashboard::run(data_dir, &args, interactive).await,
        "up" => {
            let mut name: Option<String> = None;
            let mut foreground = false;
            let mut relay_url: Option<String> = env_relay_url();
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
                        relay_url = Some(next_val(&args, &mut i, "--relay-url")?.to_string())
                    }
                    "--no-relay" => {
                        no_relay = true;
                        i += 1;
                    }
                    other => return Err(anyhow!("Unknown option for `loop up`: {other}")),
                }
            }

            if foreground {
                run_daemon(DaemonOptions {
                    data_dir,
                    name,
                    relay_url,
                    no_relay,
                })
                .await?;
                return Ok(0);
            }

            let status =
                start_daemon_background(&data_dir, name.as_deref(), relay_url.as_deref(), no_relay)
                    .await?;

            if json {
                print_json(&status);
            } else {
                println!("Loop pipe online: {} ({})", status.name, status.device_id);
                println!("Endpoint ID: {}", status.endpoint_id);
                println!("Control socket: {}", status.socket);
            }
            Ok(0)
        }

        "down" => {
            reject_extra_args(&args, "loop down")?;
            let DaemonData::Shutdown(reply) = rpc_call(&data_dir, &DaemonRequest::Shutdown).await?
            else {
                return Err(anyhow!("Unexpected daemon reply for shutdown"));
            };
            if json {
                print_json(&reply);
            } else {
                println!("Loop daemon stopped.");
            }
            Ok(0)
        }

        "status" => {
            reject_extra_args(&args, "loop status")?;
            let DaemonData::Status(status) = rpc_call(&data_dir, &DaemonRequest::Status).await?
            else {
                return Err(anyhow!("Unexpected daemon reply for status"));
            };
            if json {
                print_json(&status);
            } else {
                println!("Machine: {} ({})", status.name, status.device_id);
                println!("Endpoint: {}", status.endpoint_id);
                println!(
                    "Peers: {} inbound-allowed / {} total",
                    status.allowed_peers, status.peer_count
                );
                println!("Exposed targets: {}", status.target_count);
                println!("Hooks: {}", status.hook_count);
                println!("Socket: {}", status.socket);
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
                ["join", ticket] | ["join", ticket, "--no-relay"] => {
                    start_daemon_background(&data_dir, None, env_relay_url().as_deref(), words.len() == 3).await?;
                    Action::Join { ticket: ticket.to_string() }
                }
                ["share", targets] => Action::Share {
                    targets: targets.split(',').map(|t| t.trim().to_owned()).collect(),
                },
                ["unshare"] => Action::Share { targets: vec![] },
                ["transfer",peer]=>Action::Transfer{peer:peer.to_string()},
                ["leave"]=>Action::Leave,
                ["recover"]=>Action::Recover,
                ["remove", peer] => Action::Remove { peer: peer.to_string() },
                _ => return Err(anyhow!("Usage: loop network create | status | invite <name> | join <ticket> [--no-relay] | share <targets> | unshare | remove <peer> | transfer <peer> | leave | recover")),
            };
            match rpc_call(&data_dir, &DaemonRequest::Network { action }).await? {
                DaemonData::Report { report } if json => print_json(&report),
                DaemonData::Report { report } => {
                    println!("{}", report["message"].as_str().unwrap_or_default())
                }
                DaemonData::Network(n) if json => print_json(&n),
                DaemonData::Network(n) => {
                    println!(
                        "Network revision {}. Network-wide targets: {}",
                        n.revision,
                        if n.shared.is_empty() {
                            "nothing".to_string()
                        } else {
                            n.shared.join(", ")
                        }
                    );
                    if !n.individual.is_empty() {
                        println!("Separate individual grants for {}. Run loop access for effective targets.",n.individual.join(", "));
                    }
                    if !n.pending.is_empty() {
                        println!(
                            "Awaiting confirmation of this revision from {}",
                            n.pending.join(", ")
                        );
                    }
                    if !n.pending_removals.is_empty() {
                        println!(
                            "Removal notification pending for {}",
                            n.pending_removals.join(", ")
                        );
                    }
                    for (id, name) in n.members {
                        println!(
                            "  {name} ({id}){}",
                            if id == n.owner { " [owner]" } else { "" }
                        );
                    }
                }
                DaemonData::Invite(i) if json => print_json(&i),
                DaemonData::Invite(i) => println!(
                    "Private one-use invite, valid for 1 hour. Run on the joining device:\n  {}",
                    i.join_command
                ),
                _ => return Err(anyhow!("Unexpected network response")),
            }
            Ok(0)
        }

        "invite" => {
            let mut ttl_hours: u64 = 24;
            let mut max_uses: u32 = 1;
            let mut auto_allow = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--auto-allow" => {
                        auto_allow = true;
                        i += 1;
                    }
                    "--ttl-hours" => {
                        ttl_hours = next_val(&args, &mut i, "--ttl-hours")?
                            .parse()
                            .context("--ttl-hours must be a positive integer")?;
                    }
                    "--max-uses" => {
                        max_uses = next_val(&args, &mut i, "--max-uses")?
                            .parse()
                            .context("--max-uses must be a positive integer")?;
                    }
                    other => return Err(anyhow!("Unknown option for `loop invite`: {other}")),
                }
            }
            let DaemonData::Invite(inv) = rpc_call(
                &data_dir,
                &DaemonRequest::Invite {
                    ttl_hours,
                    max_uses,
                    auto_allow,
                },
            )
            .await?
            else {
                return Err(anyhow!("Unexpected daemon reply for invite"));
            };
            if json {
                print_json(&inv);
            } else {
                println!("Run this on the other computer:");
                println!("  {}", inv.join_command);
                if !auto_allow {
                    println!(
                        "\nThen approve it here with `loop peers` and `loop allow <deviceId>`."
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
                return Err(anyhow!("Unexpected daemon reply for join"));
            };
            if json {
                print_json(&joined);
            } else {
                println!(
                    "Joined {} ({}). Host approval status: {}",
                    joined.host_name, joined.host_device_id, joined.host_approval_status
                );
                if joined.host_approval_status == "pending" {
                    println!(
                        "Ask the host owner to run: loop allow {}",
                        joined.my_device_id
                    );
                }
            }
            Ok(0)
        }

        "peers" => {
            reject_extra_args(&args, "loop peers")?;
            let DaemonData::Peers(reply) =
                rpc_call(&data_dir, &DaemonRequest::Peers { metrics: false }).await?
            else {
                return Err(anyhow!("Unexpected daemon reply for peers"));
            };
            if json {
                print_json(&reply);
            } else if reply.peers.is_empty() {
                println!("No peers paired yet. Mint a ticket with `loop invite`.");
            } else {
                for p in &reply.peers {
                    let only = p
                        .allow_targets
                        .as_ref()
                        .map(|arr| format!(" only=[{}]", arr.join(",")))
                        .unwrap_or_default();
                    let full = if p.full_access { " [full-access]" } else { "" };
                    let out = if p.outbound { " | outbound" } else { "" };
                    println!(
                        "  {}  {}  [inbound:{}{}]{}{}",
                        p.device_id,
                        p.name,
                        p.status.as_str(),
                        out,
                        full,
                        only
                    );
                }
            }
            Ok(0)
        }

        "allow" => {
            let mut peer: Option<String> = None;
            let mut only: Option<Vec<String>> = None;
            let mut all = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--only" => {
                        let raw_list = next_val(&args, &mut i, "--only")?;
                        only = Some(raw_list.split(',').map(|s| s.to_string()).collect());
                    }
                    "--all" => {
                        all = true;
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
            if all && only.is_some() {
                return Err(anyhow!("Cannot combine --all and --only on `loop allow`"));
            }
            let peer =
                peer.ok_or_else(|| anyhow!("Usage: loop allow <peer> [--only pat1,pat2 | --all]"))?;
            let DaemonData::Allow(reply) =
                rpc_call(&data_dir, &DaemonRequest::Allow { peer, only, all }).await?
            else {
                return Err(anyhow!("Unexpected daemon reply for allow"));
            };
            if json {
                print_json(&reply);
            } else {
                let mode = if reply.peer.full_access {
                    " (full-access trusted peer)"
                } else {
                    ""
                };
                println!(
                    "Allowed inbound access for {} ({}){}.",
                    reply.peer.name, reply.peer.device_id, mode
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
                return Err(anyhow!("Unexpected daemon reply for revoke"));
            };
            if json {
                print_json(&reply);
            } else {
                println!(
                    "Revoked peer {} and closed active connections.",
                    reply.device_id
                );
            }
            Ok(0)
        }

        "expose" => handle_expose(&data_dir, json, &args).await,

        "hook" | "hooks" => handle_hook(&data_dir, json, &args).await,

        "unexpose" => {
            if args.len() != 1 || args[0].starts_with('-') {
                return Err(anyhow!("Usage: loop unexpose <name>"));
            }
            let DaemonData::Removed(reply) = rpc_call(
                &data_dir,
                &DaemonRequest::Unexpose {
                    name: args[0].clone(),
                },
            )
            .await?
            else {
                return Err(anyhow!("Unexpected daemon reply for unexpose"));
            };
            if json {
                print_json(&reply);
            } else {
                println!("Removed target \"{}\".", reply.removed);
            }
            Ok(0)
        }

        "use" => {
            let cwd = std::env::current_dir()?;
            let mut allow_pats = Vec::new();
            let mut deny_pats = Vec::new();
            let mut default_peer: Option<String> = None;
            let mut replace = false;
            let mut clear = false;

            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--deny" => deny_pats.push(next_val(&args, &mut i, "--deny")?.to_string()),
                    "--default-peer" => {
                        default_peer = Some(next_val(&args, &mut i, "--default-peer")?.to_string())
                    }
                    "--replace" => {
                        replace = true;
                        i += 1;
                    }
                    "--clear" => {
                        clear = true;
                        i += 1;
                    }
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop use`: {other}"))
                    }
                    pat => {
                        allow_pats.push(pat.to_string());
                        i += 1;
                    }
                }
            }

            if !clear && allow_pats.is_empty() && deny_pats.is_empty() && default_peer.is_none() {
                let scope = resolve_folder_scope(&cwd)?;
                if json {
                    print_json(&serde_json::json!({ "ok": true, "scope": scope }));
                } else if let Some(sc) = scope {
                    println!(
                        "Active scope ({}):",
                        sc.file.as_deref().unwrap_or(".loop.json")
                    );
                    println!("  allow: {:?}", sc.allow);
                    if !sc.deny.is_empty() {
                        println!("  deny:  {:?}", sc.deny);
                    }
                    if let Some(dp) = sc.default_peer {
                        println!("  defaultPeer: {dp}");
                    }
                } else {
                    println!("No .loop.json filter in this folder (all outbound targets visible).");
                }
                return Ok(0);
            }

            let (path, scope) =
                update_project_scope(&cwd, &allow_pats, &deny_pats, default_peer, replace, clear)?;
            if json {
                print_json(&serde_json::json!({
                    "ok": true,
                    "file": path.to_string_lossy(),
                    "cleared": clear,
                    "scope": scope,
                }));
            } else if clear {
                println!("Cleared {}", path.display());
            } else {
                println!("Updated {}", path.display());
            }
            Ok(0)
        }

        "map" => {
            let mut query: Option<String> = None;
            let mut peer: Option<String> = None;
            let mut no_scope = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--peer" | "--device" => {
                        peer = Some(next_val(&args, &mut i, "--peer")?.to_string())
                    }
                    "--no-scope" => {
                        no_scope = true;
                        i += 1;
                    }
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop map`: {other}"))
                    }
                    pos => {
                        if query.is_none() {
                            query = Some(pos.to_string());
                        } else {
                            return Err(anyhow!("Unexpected extra argument for `loop map`: {pos}"));
                        }
                        i += 1;
                    }
                }
            }

            let DaemonData::Map(map) = rpc_call(
                &data_dir,
                &DaemonRequest::Map {
                    query,
                    peer,
                    cwd: current_cwd_string(),
                    no_scope,
                },
            )
            .await?
            else {
                return Err(anyhow!("Unexpected daemon reply for map"));
            };
            if json {
                print_json(&map);
            } else {
                println!("Machines ({}):", map.machines.len());
                for m in &map.machines {
                    let state = if m.availability.is_empty() {
                        if m.online {
                            "online"
                        } else {
                            "unreachable"
                        }
                    } else {
                        &m.availability
                    };
                    println!("  {} [{}] ({})", m.name, state, m.device_id);
                    if m.availability == "pending" {
                        println!("    Waiting for host approval. Review loop peers and loop allow <device> --only <target> there.");
                    } else if let Some(error) = &m.error {
                        println!("    {}", error.escape_default());
                    }
                }
                if map.targets.is_empty() {
                    println!("\nNo visible targets. Run `loop doctor` for next steps.");
                } else {
                    println!("\nTargets ({}):", map.targets.len());
                    for t in &map.targets {
                        println!("  {}  [{}]  {}", t.target, t.kind, t.summary);
                    }
                }
            }
            Ok(0)
        }

        "pipe" => {
            let mut target: Option<String> = None;
            let mut no_scope = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--no-scope" => {
                        no_scope = true;
                        i += 1;
                    }
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop pipe`: {other}"))
                    }
                    pos => {
                        if target.is_none() {
                            target = Some(pos.to_string());
                        } else {
                            return Err(anyhow!(
                                "Unexpected extra argument for `loop pipe`: {pos}"
                            ));
                        }
                        i += 1;
                    }
                }
            }
            let target =
                target.ok_or_else(|| anyhow!("Usage: loop pipe <peer>/<target> [--no-scope]"))?;
            run_stdio_pipe(&data_dir, &target, current_cwd_string(), no_scope).await?;
            Ok(0)
        }

        "tunnel" => {
            let mut target: Option<String> = None;
            let mut listen: Option<String> = None;
            let mut allow_non_loopback = false;
            let mut no_scope = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--listen" | "-L" => {
                        listen = Some(next_val(&args, &mut i, "--listen")?.to_string())
                    }
                    "--allow-non-loopback" => {
                        allow_non_loopback = true;
                        i += 1;
                    }
                    "--no-scope" => {
                        no_scope = true;
                        i += 1;
                    }
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop tunnel`: {other}"))
                    }
                    pos => {
                        if target.is_none() {
                            target = Some(pos.to_string());
                        } else {
                            return Err(anyhow!(
                                "Unexpected extra argument for `loop tunnel`: {pos}"
                            ));
                        }
                        i += 1;
                    }
                }
            }
            let target = target.ok_or_else(|| {
                anyhow!("Usage: loop tunnel <peer>/<target> --listen <127.0.0.1:port>")
            })?;
            let listen = listen.ok_or_else(|| anyhow!("--listen <127.0.0.1:port> is required"))?;
            run_local_tunnel_listener(
                &data_dir,
                &listen,
                allow_non_loopback,
                &target,
                current_cwd_string(),
                no_scope,
            )
            .await?;
            Ok(0)
        }

        other => Err(anyhow!(
            "Unknown command \"{other}\". Run `loop help` for usage."
        )),
    }
}

async fn handle_expose(data_dir: &Path, json: bool, args: &[String]) -> Result<i32> {
    let kind = args
        .first()
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| "list".into());
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };

    match kind.as_str() {
        "list" | "ls" => {
            reject_extra_args(rest, "loop expose list")?;
            let DaemonData::Targets(reply) = rpc_call(data_dir, &DaemonRequest::Targets).await?
            else {
                return Err(anyhow!("Unexpected daemon reply for targets"));
            };
            if json {
                print_json(&reply);
            } else if reply.targets.is_empty() {
                println!("No targets exposed. Expose one with `loop expose cmd|pipe|tcp|unix|shell`.");
            } else {
                for t in &reply.targets {
                    println!("  {}  [{}]  {}", t.name, t.kind, t.summary);
                }
            }
            Ok(0)
        }
        "cmd" => {
            let mut name: Option<String> = None;
            let mut allow_args = true;
            let mut allowed_subcommands: Vec<String> = Vec::new();
            let mut cwd: Option<String> = None;
            let mut env_allow: Vec<String> = Vec::new();
            let mut timeout_secs: u64 = DEFAULT_CMD_TIMEOUT_SECS;
            let mut description = String::new();
            let mut command_vec: Vec<String> = Vec::new();
            let mut after_sep = false;

            let mut i = 0;
            while i < rest.len() {
                if after_sep {
                    command_vec.push(rest[i].clone());
                    i += 1;
                    continue;
                }
                match rest[i].as_str() {
                    "--" => {
                        after_sep = true;
                        i += 1;
                    }
                    "--no-args" => {
                        allow_args = false;
                        i += 1;
                    }
                    "--allow-subcmds" => {
                        let list = next_val(rest, &mut i, "--allow-subcmds")?;
                        allowed_subcommands = list
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                    }
                    "--cwd" => cwd = Some(next_val(rest, &mut i, "--cwd")?.to_string()),
                    "--env" => {
                        let list = next_val(rest, &mut i, "--env")?;
                        env_allow = list
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                    }
                    "--timeout" => {
                        timeout_secs = next_val(rest, &mut i, "--timeout")?
                            .parse()
                            .context("--timeout must be seconds")?;
                    }
                    "--desc" | "--description" => {
                        description = next_val(rest, &mut i, "--desc")?.to_string();
                    }
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop expose cmd`: {other}"))
                    }
                    pos => {
                        if name.is_none() {
                            name = Some(pos.to_string());
                        } else {
                            command_vec.push(pos.to_string());
                        }
                        i += 1;
                    }
                }
            }

            let name = name.ok_or_else(|| {
                anyhow!("Usage: loop expose cmd <name> [options] -- <program> [fixed-args...]")
            })?;
            let (program, fixed_args) = command_vec.split_first().ok_or_else(|| {
                anyhow!(
                    "Provide the whitelisted program after `--`, e.g.: loop expose cmd git -- git"
                )
            })?;

            let DaemonData::Target(reply) = rpc_call(
                data_dir,
                &DaemonRequest::ExposeCmd {
                    name,
                    program: program.clone(),
                    fixed_args: fixed_args.to_vec(),
                    allow_args,
                    allowed_subcommands,
                    cwd,
                    env_allow,
                    timeout_secs,
                    description,
                },
            )
            .await?
            else {
                return Err(anyhow!("Unexpected daemon reply for expose cmd"));
            };
            if json {
                print_json(&reply);
            } else {
                println!("Exposed cmd \"{}\" -> {}", reply.target.name, reply.target.summary);
            }
            Ok(0)
        }

        "pipe" => {
            let mut name: Option<String> = None;
            let mut cwd: Option<String> = None;
            let mut env_allow: Vec<String> = Vec::new();
            let mut description = String::new();
            let mut command_vec: Vec<String> = Vec::new();
            let mut after_sep = false;

            let mut i = 0;
            while i < rest.len() {
                if after_sep {
                    command_vec.push(rest[i].clone());
                    i += 1;
                    continue;
                }
                match rest[i].as_str() {
                    "--" => {
                        after_sep = true;
                        i += 1;
                    }
                    "--cwd" => cwd = Some(next_val(rest, &mut i, "--cwd")?.to_string()),
                    "--env" => {
                        let list = next_val(rest, &mut i, "--env")?;
                        env_allow = list
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                    }
                    "--desc" | "--description" => {
                        description = next_val(rest, &mut i, "--desc")?.to_string();
                    }
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop expose pipe`: {other}"))
                    }
                    pos => {
                        if name.is_none() {
                            name = Some(pos.to_string());
                        } else {
                            command_vec.push(pos.to_string());
                        }
                        i += 1;
                    }
                }
            }

            let name = name.ok_or_else(|| {
                anyhow!("Usage: loop expose pipe <name> [options] -- <program> [fixed-args...]")
            })?;
            let (program, fixed_args) = command_vec.split_first().ok_or_else(|| {
                anyhow!(
                    "Provide the whitelisted program after `--`, e.g.: loop expose pipe fs-mcp -- npx -y @modelcontextprotocol/server-filesystem /data"
                )
            })?;

            let DaemonData::Target(reply) = rpc_call(
                data_dir,
                &DaemonRequest::ExposePipe {
                    name,
                    program: program.clone(),
                    fixed_args: fixed_args.to_vec(),
                    cwd,
                    env_allow,
                    description,
                },
            )
            .await?
            else {
                return Err(anyhow!("Unexpected daemon reply for expose pipe"));
            };
            if json {
                print_json(&reply);
            } else {
                println!(
                    "Exposed pipe \"{}\" -> {}",
                    reply.target.name, reply.target.summary
                );
            }
            Ok(0)
        }

        "tcp" => {
            let mut name: Option<String> = None;
            let mut addr: Option<String> = None;
            let mut allow_non_loopback = false;
            let mut description = String::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--allow-non-loopback" => {
                        allow_non_loopback = true;
                        i += 1;
                    }
                    "--desc" | "--description" => {
                        description = next_val(rest, &mut i, "--desc")?.to_string();
                    }
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop expose tcp`: {other}"))
                    }
                    pos => {
                        if name.is_none() {
                            name = Some(pos.to_string());
                        } else if addr.is_none() {
                            addr = Some(pos.to_string());
                        } else {
                            return Err(anyhow!(
                                "Unexpected extra argument for `loop expose tcp`: {pos}"
                            ));
                        }
                        i += 1;
                    }
                }
            }
            let name =
                name.ok_or_else(|| anyhow!("Usage: loop expose tcp <name> <:port|host:port>"))?;
            let addr =
                addr.ok_or_else(|| anyhow!("Usage: loop expose tcp <name> <:port|host:port>"))?;
            let DaemonData::Target(reply) = rpc_call(
                data_dir,
                &DaemonRequest::ExposeTcp {
                    name,
                    addr,
                    allow_non_loopback,
                    description,
                },
            )
            .await?
            else {
                return Err(anyhow!("Unexpected daemon reply for expose tcp"));
            };
            if json {
                print_json(&reply);
            } else {
                println!("Exposed tcp \"{}\" -> {}", reply.target.name, reply.target.summary);
            }
            Ok(0)
        }

        "unix" => {
            let mut name: Option<String> = None;
            let mut path: Option<String> = None;
            let mut description = String::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--desc" | "--description" => {
                        description = next_val(rest, &mut i, "--desc")?.to_string();
                    }
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop expose unix`: {other}"))
                    }
                    pos => {
                        if name.is_none() {
                            name = Some(pos.to_string());
                        } else if path.is_none() {
                            path = Some(pos.to_string());
                        } else {
                            return Err(anyhow!(
                                "Unexpected extra argument for `loop expose unix`: {pos}"
                            ));
                        }
                        i += 1;
                    }
                }
            }
            let name =
                name.ok_or_else(|| anyhow!("Usage: loop expose unix <name> </abs/path.sock>"))?;
            let path =
                path.ok_or_else(|| anyhow!("Usage: loop expose unix <name> </abs/path.sock>"))?;
            let DaemonData::Target(reply) = rpc_call(
                data_dir,
                &DaemonRequest::ExposeUnix {
                    name,
                    path,
                    description,
                },
            )
            .await?
            else {
                return Err(anyhow!("Unexpected daemon reply for expose unix"));
            };
            if json {
                print_json(&reply);
            } else {
                println!(
                    "Exposed unix \"{}\" -> {}",
                    reply.target.name, reply.target.summary
                );
            }
            Ok(0)
        }

        "shell" => {
            let mut name: Option<String> = None;
            let mut cwd: Option<String> = None;
            let mut timeout_secs: u64 = 300;
            let mut description = String::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--cwd" => cwd = Some(next_val(rest, &mut i, "--cwd")?.to_string()),
                    "--timeout" => {
                        timeout_secs = next_val(rest, &mut i, "--timeout")?
                            .parse()
                            .context("--timeout must be seconds")?;
                    }
                    "--desc" | "--description" => {
                        description = next_val(rest, &mut i, "--desc")?.to_string();
                    }
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop expose shell`: {other}"))
                    }
                    pos => {
                        if name.is_none() {
                            name = Some(pos.to_string());
                        } else {
                            return Err(anyhow!(
                                "Unexpected extra argument for `loop expose shell`: {pos}"
                            ));
                        }
                        i += 1;
                    }
                }
            }
            let name = name.unwrap_or_else(|| "shell".into());
            let DaemonData::Target(reply) = rpc_call(
                data_dir,
                &DaemonRequest::ExposeShell {
                    name,
                    cwd,
                    timeout_secs,
                    description,
                },
            )
            .await?
            else {
                return Err(anyhow!("Unexpected daemon reply for expose shell"));
            };
            if json {
                print_json(&reply);
            } else {
                println!(
                    "Exposed open target \"{}\" (accessible only locally and to peers allowed with `--all`).",
                    reply.target.name
                );
            }
            Ok(0)
        }

        other => Err(anyhow!(
            "Unknown expose action \"{other}\". Use `cmd`, `pipe`, `tcp`, `unix`, `shell`, or `list`."
        )),
    }
}

async fn handle_hook(data_dir: &Path, json: bool, args: &[String]) -> Result<i32> {
    let action = args
        .first()
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| "list".into());
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };

    match action.as_str() {
        "add" => {
            let mut name: Option<String> = None;
            let mut stage: Option<String> = None;
            let mut target_pattern: Option<String> = None;
            let mut timeout_secs: u64 = DEFAULT_HOOK_TIMEOUT_SECS;
            let mut cmd_vec: Vec<String> = Vec::new();
            let mut after_sep = false;

            let mut i = 0;
            while i < rest.len() {
                if after_sep {
                    cmd_vec.push(rest[i].clone());
                    i += 1;
                    continue;
                }
                match rest[i].as_str() {
                    "--" => {
                        after_sep = true;
                        i += 1;
                    }
                    "--on" | "--stage" => {
                        stage = Some(next_val(rest, &mut i, "--on")?.to_string());
                    }
                    "--target" => {
                        target_pattern = Some(next_val(rest, &mut i, "--target")?.to_string());
                    }
                    "--timeout" => {
                        timeout_secs = next_val(rest, &mut i, "--timeout")?
                            .parse()
                            .context("--timeout must be seconds")?;
                    }
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop hook add`: {other}"))
                    }
                    pos => {
                        if name.is_none() {
                            name = Some(pos.to_string());
                        } else {
                            cmd_vec.push(pos.to_string());
                        }
                        i += 1;
                    }
                }
            }

            let name = name.ok_or_else(|| {
                anyhow!("Usage: loop hook add <name> --on before_call|after_call [--target <glob>] -- <program> [args...]")
            })?;
            let stage = stage.ok_or_else(|| anyhow!("--on before_call|after_call is required"))?;
            let (program, fixed_args) = cmd_vec
                .split_first()
                .ok_or_else(|| anyhow!("Provide the hook executable after `--`"))?;

            let DaemonData::Hook(reply) = rpc_call(
                data_dir,
                &DaemonRequest::HookAdd {
                    name,
                    stage,
                    program: program.clone(),
                    fixed_args: fixed_args.to_vec(),
                    target_pattern,
                    timeout_secs,
                },
            )
            .await?
            else {
                return Err(anyhow!("Unexpected daemon reply for hook add"));
            };
            if json {
                print_json(&reply);
            } else {
                println!(
                    "Added {} hook \"{}\" -> {}",
                    reply.hook.stage.as_str(),
                    reply.hook.name,
                    reply.hook.program
                );
            }
            Ok(0)
        }

        "list" | "ls" => {
            reject_extra_args(rest, "loop hook list")?;
            let DaemonData::Hooks(reply) = rpc_call(data_dir, &DaemonRequest::HookList).await?
            else {
                return Err(anyhow!("Unexpected daemon reply for hook list"));
            };
            if json {
                print_json(&reply);
            } else if reply.hooks.is_empty() {
                println!("No hooks registered. Add one with `loop hook add <name> --on before_call|after_call -- <program>`.");
            } else {
                for h in &reply.hooks {
                    let enabled = if h.enabled { "on" } else { "off" };
                    let tgt = h.target_pattern.as_deref().unwrap_or("*");
                    println!(
                        "  {}  [{} | {} | target={}]  {}",
                        h.name,
                        h.stage.as_str(),
                        enabled,
                        tgt,
                        h.program
                    );
                }
            }
            Ok(0)
        }

        "remove" | "rm" => {
            if rest.len() != 1 || rest[0].starts_with('-') {
                return Err(anyhow!("Usage: loop hook remove <name>"));
            }
            let DaemonData::Removed(reply) = rpc_call(
                data_dir,
                &DaemonRequest::HookRemove {
                    name: rest[0].clone(),
                },
            )
            .await?
            else {
                return Err(anyhow!("Unexpected daemon reply for hook remove"));
            };
            if json {
                print_json(&reply);
            } else {
                println!("Removed hook \"{}\".", reply.removed);
            }
            Ok(0)
        }

        "enable" | "disable" => {
            if rest.len() != 1 || rest[0].starts_with('-') {
                return Err(anyhow!("Usage: loop hook {action} <name>"));
            }
            let enabled = action == "enable";
            let DaemonData::Hook(reply) = rpc_call(
                data_dir,
                &DaemonRequest::HookSetEnabled {
                    name: rest[0].clone(),
                    enabled,
                },
            )
            .await?
            else {
                return Err(anyhow!("Unexpected daemon reply for hook update"));
            };
            if json {
                print_json(&reply);
            } else {
                println!(
                    "Hook \"{}\" is now {}.",
                    reply.hook.name,
                    if enabled { "enabled" } else { "disabled" }
                );
            }
            Ok(0)
        }

        other => Err(anyhow!(
            "Unknown hook action \"{other}\". Use `add`, `list`, `remove`, `enable`, or `disable`."
        )),
    }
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
    fn parse_run_args_handles_no_scope_and_passthrough() {
        // `--no-scope` after `<target>` (with `--` separator)
        let p = parse_run_args(
            PathBuf::from("/default"),
            false,
            &vec_s(&[
                "workstation/git",
                "--no-scope",
                "--json",
                "--",
                "status",
                "--short",
            ]),
        )
        .unwrap();
        assert_eq!(p.target, "workstation/git");
        assert!(p.no_scope);
        assert!(p.json);
        assert_eq!(p.cmd_args, vec_s(&["status", "--short"]));

        // `--no-scope` after `<target>` without `--` separator
        let p2 = parse_run_args(
            PathBuf::from("/default"),
            false,
            &vec_s(&["workstation/git", "--no-scope", "status", "--json"]),
        )
        .unwrap();
        assert_eq!(p2.target, "workstation/git");
        assert!(p2.no_scope);
        // `--json` after command arg `status` belongs to the command, NOT Loop!
        assert!(!p2.json);
        assert_eq!(p2.cmd_args, vec_s(&["status", "--json"]));

        // Flags after `--` are never stolen
        let p3 = parse_run_args(
            PathBuf::from("/default"),
            false,
            &vec_s(&[
                "workstation/tool",
                "--",
                "--no-scope",
                "--json",
                "--dir",
                "/foo",
            ]),
        )
        .unwrap();
        assert!(!p3.no_scope);
        assert!(!p3.json);
        assert_eq!(
            p3.cmd_args,
            vec_s(&["--no-scope", "--json", "--dir", "/foo"])
        );
    }
}
