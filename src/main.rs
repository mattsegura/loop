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
use loop_pipe::identity::{default_data_dir, now_unix_secs};
use loop_pipe::protocol::{DaemonData, DaemonRequest};
use loop_pipe::state::{parse_duration_secs, DEFAULT_CMD_TIMEOUT_SECS};

mod agent;
mod update;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn help_text() -> &'static str {
    "\
loop — Encrypted peer-to-peer capability pipe and default-deny command/port/stdio whitelist (Rust + iroh QUIC)

Usage:
  loop [--dir <dir>] [--json] <command> [options]

  loop help [command] [subcommand]
  loop schema [command] [subcommand]
  loop version
  loop update [--check]
  loop login [--agents muse,codex] [--no-open]
  loop login --disconnect

  loop up [--name <label>] [--foreground] [--relay-url <url>] [--no-relay]
  loop down
  loop status
  loop doctor [peer[/target]]

  loop network create
  loop network status
  loop network invite <name>
  loop network join <loopnet1_ticket> [--no-relay]
  loop network share --all|<target1,target2>
  loop network unshare
  loop network remove <peer>
  loop network transfer <peer>
  loop network leave
  loop network recover

  loop invite [--auto-allow] [--only pat1,pat2] [--grant-ttl <dur>] [--ttl <dur> | --ttl-hours 24] [--max-uses 1]
  loop join <loop1_ticket> [--name <label>] [--relay-url <url>] [--no-relay]
  loop peers
  loop allow <peer> [--only pat1,pat2 | --all] [--ttl <dur>]
  loop revoke <peer>

  loop expose cmd <name> [--allow-subcmds a,b] [--no-args] [--cwd <dir>] [--env KEY1,KEY2] [--timeout 60] [--ttl <dur>] [--ephemeral] [--desc <text>] -- <program> [fixed-args...]
  loop expose pipe <name> [--mcp] [--allow-args] [--allow-subcmds a,b] [--cwd <dir>] [--env KEY1,KEY2] [--ttl <dur>] [--ephemeral] [--desc <text>] -- <program> [fixed-args...]
  loop expose tcp <name> <:port|host:port> [--allow-non-loopback] [--ttl <dur>] [--ephemeral] [--desc <text>]
  loop expose unix <name> </abs/path.sock> [--ttl <dur>] [--ephemeral] [--desc <text>]
  loop expose shell [name] [--cwd <dir>] [--timeout 300] [--ttl <dur>] [--ephemeral] [--desc <text>]
  loop expose list
  loop unexpose <name>

  loop map [query] [--peer <name-or-id>]
  loop inventory [--peer <name-or-id>]
  loop search [query] [--peer <name-or-id>]
  loop inspect <machine/name>
  loop run [--pty|-t] [--dry-run] [--no-input] [--timeout <seconds>] [--operation-id <id>] <target> [-- <args...>]
  loop pipe <target> [-- <args...>]
  loop tunnel <target> --listen <127.0.0.1:port> [--allow-non-loopback]

Agents: use loop schema for JSON help. Try loop --json inventory, then search, inspect and run.
Use loop COMMAND --help for details. Put program arguments after --.

Notes:
  - Directional trust: `loop join` enables outbound calls to the host without exposing your local targets back. Run `loop allow <peer>` to grant inbound access.
  - Default-deny: peers access ONLY exposed targets. Use `loop expose shell` + `loop allow <peer> --all` for trusted full access.
  - Long-lived stdio streams: `loop expose pipe` + `loop pipe` bridges raw stdin/stdout across NAT with no byte cap or timeout (ideal for stdio MCP, LSP, or stream tools).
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

/// Parses `loop run` arguments accurately without stealing target command flags:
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

fn format_remaining(expires_at: u64) -> String {
    let rem = expires_at.saturating_sub(now_unix_secs());
    if rem == 0 {
        return "expired".into();
    }
    if rem >= 86400 {
        format!("{}d{}h", rem / 86400, (rem % 86400) / 3600)
    } else if rem >= 3600 {
        format!("{}h{}m", rem / 3600, (rem % 3600) / 60)
    } else if rem >= 60 {
        format!("{}m{}s", rem / 60, rem % 60)
    } else {
        format!("{rem}s")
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
    // Stop at the run target so legacy program arguments remain untouched.
    let help_args = if after_lead
        .first()
        .is_some_and(|s| s.eq_ignore_ascii_case("run"))
    {
        let (_, _, tail) = split_leading_flags(&after_lead[1..])?;
        if matches!(tail.first().map(String::as_str), Some("--help" | "-h")) {
            after_lead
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
        Some("-v" | "--version" | "version")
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

    if sub == "run" {
        let parsed = parse_run_args(lead_dir, lead_json, sub_raw)?;
        let opts = parsed.options;
        if opts.pty && parsed.json && !opts.dry_run {
            return Err(anyhow!("Cannot combine --pty with --json"));
        }
        if opts.pty && opts.no_input {
            return Err(anyhow!("Cannot combine --pty with --no-input"));
        }
        if opts.dry_run {
            let preview = serde_json::json!({"ok":true,"dryRun":true,"target":parsed.target,"args":parsed.cmd_args,"pty":opts.pty,"noInput":opts.no_input,"timeoutSeconds":opts.timeout,"operationId":opts.operation_id});
            print_json(&preview);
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
            },
            pipe_stdin,
            parsed.json,
            opts.timeout,
        )
        .await?;

        if let Some(payload) = maybe_json {
            print_json(&payload);
        }
        return Ok(code);
    }

    let (data_dir, json, args) = split_subcommand_global_flags(lead_dir, lead_json, sub_raw)?;

    match sub.as_str() {
        "update" => update::run(&args, json),
        "doctor" => handle_doctor(&data_dir, &args, json).await,
        "login" => handle_login(&data_dir, &args, json).await,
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
                ["share", "--all"] => Action::ShareAll,
                ["share", targets] => Action::Share {
                    targets: targets.split(',').map(|t| t.trim().to_owned()).collect(),
                },
                ["unshare"] => Action::Share { targets: vec![] },
                ["transfer",peer]=>Action::Transfer{peer:peer.to_string()},
                ["leave"]=>Action::Leave,
                ["recover"]=>Action::Recover,
                ["remove", peer] => Action::Remove { peer: peer.to_string() },
                _ => return Err(anyhow!("Usage: loop network create | status | invite <name> | join <ticket> [--no-relay] | share --all|<targets> | unshare | remove <peer> | transfer <peer> | leave | recover")),
            };
            match rpc_call(&data_dir, &DaemonRequest::Network { action }).await? {
                DaemonData::Report { report } if json => print_json(&report),
                DaemonData::Report { report } => {
                    println!("{}", report["message"].as_str().unwrap_or_default())
                }
                DaemonData::Network(n) if json => print_json(&n),
                DaemonData::Network(n) => {
                    println!(
                        "Network revision {}. Network-wide access: {}",
                        n.revision,
                        if n.full_access {
                            "all (full access)".to_string()
                        } else if n.shared.is_empty() {
                            "nothing".to_string()
                        } else {
                            n.shared.join(", ")
                        }
                    );
                    if !n.individual.is_empty() {
                        println!(
                            "Separate individual grants for {}. Run loop peers to inspect grants.",
                            n.individual.join(", ")
                        );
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
            let mut saw_ttl_hours = false;
            let mut ttl_secs: Option<u64> = None;
            let mut max_uses: u32 = 1;
            let mut auto_allow = false;
            let mut only: Option<Vec<String>> = None;
            let mut grant_ttl_secs: Option<u64> = None;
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
                        saw_ttl_hours = true;
                    }
                    "--ttl" => {
                        let raw = next_val(&args, &mut i, "--ttl")?;
                        ttl_secs = Some(parse_duration_secs(raw).context("Invalid --ttl")?);
                    }
                    "--only" => {
                        let raw_list = next_val(&args, &mut i, "--only")?;
                        only = Some(raw_list.split(',').map(|s| s.to_string()).collect());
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
            if saw_ttl_hours && ttl_secs.is_some() {
                return Err(anyhow!("Cannot combine --ttl and --ttl-hours on `loop invite`"));
            }
            let DaemonData::Invite(inv) = rpc_call(
                &data_dir,
                &DaemonRequest::Invite {
                    ttl_hours,
                    ttl_secs,
                    max_uses,
                    auto_allow,
                    only,
                    grant_ttl_secs,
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
                if let Some(ref targets) = inv.allow_targets {
                    println!("Scoped targets: {}", targets.join(", "));
                }
                if let Some(grant_ttl) = inv.grant_ttl_secs {
                    println!(
                        "Grant expires {} after join.",
                        format_remaining(now_unix_secs().saturating_add(grant_ttl))
                    );
                }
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
            let DaemonData::Peers(reply) = rpc_call(&data_dir, &DaemonRequest::Peers).await? else {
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
                    let exp = p
                        .expires_at
                        .map(|ts| format!(" expires={}", format_remaining(ts)))
                        .unwrap_or_default();
                    println!(
                        "  {}  {}  [inbound:{}{}]{}{}{}",
                        p.device_id,
                        p.name,
                        p.status.as_str(),
                        out,
                        full,
                        only,
                        exp
                    );
                }
            }
            Ok(0)
        }

        "allow" => {
            let mut peer: Option<String> = None;
            let mut only: Option<Vec<String>> = None;
            let mut all = false;
            let mut ttl_secs: Option<u64> = None;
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
                    "--ttl" => {
                        let raw = next_val(&args, &mut i, "--ttl")?;
                        ttl_secs = Some(parse_duration_secs(raw).context("Invalid --ttl")?);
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
            let peer = peer.ok_or_else(|| {
                anyhow!("Usage: loop allow <peer> [--only pat1,pat2 | --all] [--ttl <dur>]")
            })?;
            let DaemonData::Allow(reply) = rpc_call(
                &data_dir,
                &DaemonRequest::Allow {
                    peer,
                    only,
                    all,
                    ttl_secs,
                },
            )
            .await?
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
                let exp = reply
                    .peer
                    .expires_at
                    .map(|ts| format!(" (expires in {})", format_remaining(ts)))
                    .unwrap_or_default();
                println!(
                    "Allowed inbound access for {} ({}){}{}.",
                    reply.peer.name, reply.peer.device_id, mode, exp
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

        "map" | "search" | "inventory" | "inspect" => {
            let exact = if sub == "inspect" {
                if args.len() != 1
                    || !args[0]
                        .split_once('/')
                        .is_some_and(|(m, t)| !m.is_empty() && !t.is_empty() && !t.contains('/'))
                {
                    return Err(anyhow!("Usage: loop inspect <machine/name>"));
                }
                Some(args[0].as_str())
            } else {
                None
            };
            let mut query: Option<String> = None;
            let mut peer: Option<String> = None;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--peer" | "--device" => {
                        peer = Some(next_val(&args, &mut i, "--peer")?.to_string())
                    }
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop map`: {other}"))
                    }
                    pos => {
                        if sub == "inventory" {
                            return Err(anyhow!("Usage: loop inventory [--peer <name-or-id>]"));
                        }
                        if query.is_none() {
                            query = Some(pos.to_string());
                        } else {
                            return Err(anyhow!("Unexpected extra argument for `loop map`: {pos}"));
                        }
                        i += 1;
                    }
                }
            }

            if let Some(target) = exact {
                peer = Some(target.split_once('/').unwrap().0.to_owned());
                query = None;
            }
            let DaemonData::Map(map) =
                rpc_call(&data_dir, &DaemonRequest::Map { query, peer }).await?
            else {
                return Err(anyhow!("Unexpected daemon reply for map"));
            };
            if let Some(target) = exact {
                let mut matches = map.targets.iter().filter(|t| t.target == target);
                let entry = matches
                    .next()
                    .ok_or_else(|| anyhow!("Target not visible: {target}"))?;
                if matches.next().is_some() {
                    return Err(anyhow!("Ambiguous target: {target}"));
                }
                print_json(&serde_json::json!({"ok":true,"target":entry}));
            } else if json {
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
                        println!(
                            "  {}  [{}]  {}{}",
                            t.target,
                            t.kind,
                            t.summary,
                            target_lifetime_suffix(t.expires_at, t.ephemeral)
                        );
                    }
                }
            }
            Ok(0)
        }

        "pipe" => {
            let (before_sep, pipe_args) = if let Some(sep_idx) = args.iter().position(|a| a == "--")
            {
                (&args[..sep_idx], args[sep_idx + 1..].to_vec())
            } else {
                (args.as_slice(), Vec::new())
            };
            if before_sep.len() != 1 || before_sep[0].starts_with('-') {
                return Err(anyhow!("Usage: loop pipe <peer>/<target> [-- <args...>]"));
            }
            run_stdio_pipe(&data_dir, &before_sep[0], &pipe_args).await?;
            Ok(0)
        }

        "tunnel" => {
            let mut target: Option<String> = None;
            let mut listen: Option<String> = None;
            let mut allow_non_loopback = false;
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
            run_local_tunnel_listener(&data_dir, &listen, allow_non_loopback, &target).await?;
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
                    println!(
                        "  {}  [{}]  {}{}",
                        t.name,
                        t.kind,
                        t.summary,
                        target_lifetime_suffix(t.expires_at, t.ephemeral)
                    );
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
            let mut ttl_secs: Option<u64> = None;
            let mut ephemeral = false;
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
                    "--ttl" => {
                        let raw = next_val(rest, &mut i, "--ttl")?;
                        ttl_secs = Some(parse_duration_secs(raw).context("Invalid --ttl")?);
                    }
                    "--ephemeral" => {
                        ephemeral = true;
                        i += 1;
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
                    ttl_secs,
                    ephemeral,
                },
            )
            .await?
            else {
                return Err(anyhow!("Unexpected daemon reply for expose cmd"));
            };
            if json {
                print_json(&reply);
            } else {
                println!(
                    "Exposed cmd \"{}\" -> {}{}",
                    reply.target.name,
                    reply.target.summary,
                    target_lifetime_suffix(reply.target.expires_at, reply.target.ephemeral)
                );
            }
            Ok(0)
        }

        "pipe" => {
            let mut name: Option<String> = None;
            let mut mcp=false;
            let mut allow_args = false;
            let mut allowed_subcommands: Vec<String> = Vec::new();
            let mut cwd: Option<String> = None;
            let mut env_allow: Vec<String> = Vec::new();
            let mut ttl_secs: Option<u64> = None;
            let mut ephemeral = false;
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
                    "--mcp" => {mcp=true;i+=1;}
                    "--allow-args" => {
                        allow_args = true;
                        i += 1;
                    }
                    "--allow-subcmds" => {
                        let list = next_val(rest, &mut i, "--allow-subcmds")?;
                        allowed_subcommands = list
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        if !allowed_subcommands.is_empty() {
                            allow_args = true;
                        }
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
                    "--ttl" => {
                        let raw = next_val(rest, &mut i, "--ttl")?;
                        ttl_secs = Some(parse_duration_secs(raw).context("Invalid --ttl")?);
                    }
                    "--ephemeral" => {
                        ephemeral = true;
                        i += 1;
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
                    "Provide the whitelisted program after `--`, e.g.: loop expose pipe fs-mcp --mcp -- npx -y @modelcontextprotocol/server-filesystem /data"
                )
            })?;

            let DaemonData::Target(reply) = rpc_call(
                data_dir,
                &DaemonRequest::ExposePipe {
                    mcp,
                    name,
                    program: program.clone(),
                    fixed_args: fixed_args.to_vec(),
                    allow_args,
                    allowed_subcommands,
                    cwd,
                    env_allow,
                    description,
                    ttl_secs,
                    ephemeral,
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
                    "Exposed pipe \"{}\" -> {}{}",
                    reply.target.name,
                    reply.target.summary,
                    target_lifetime_suffix(reply.target.expires_at, reply.target.ephemeral)
                );
            }
            Ok(0)
        }

        "tcp" => {
            let mut name: Option<String> = None;
            let mut addr: Option<String> = None;
            let mut allow_non_loopback = false;
            let mut ttl_secs: Option<u64> = None;
            let mut ephemeral = false;
            let mut description = String::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--allow-non-loopback" => {
                        allow_non_loopback = true;
                        i += 1;
                    }
                    "--ttl" => {
                        let raw = next_val(rest, &mut i, "--ttl")?;
                        ttl_secs = Some(parse_duration_secs(raw).context("Invalid --ttl")?);
                    }
                    "--ephemeral" => {
                        ephemeral = true;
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
                    ttl_secs,
                    ephemeral,
                },
            )
            .await?
            else {
                return Err(anyhow!("Unexpected daemon reply for expose tcp"));
            };
            if json {
                print_json(&reply);
            } else {
                println!(
                    "Exposed tcp \"{}\" -> {}{}",
                    reply.target.name,
                    reply.target.summary,
                    target_lifetime_suffix(reply.target.expires_at, reply.target.ephemeral)
                );
            }
            Ok(0)
        }

        "unix" => {
            let mut name: Option<String> = None;
            let mut path: Option<String> = None;
            let mut ttl_secs: Option<u64> = None;
            let mut ephemeral = false;
            let mut description = String::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--ttl" => {
                        let raw = next_val(rest, &mut i, "--ttl")?;
                        ttl_secs = Some(parse_duration_secs(raw).context("Invalid --ttl")?);
                    }
                    "--ephemeral" => {
                        ephemeral = true;
                        i += 1;
                    }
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
                    ttl_secs,
                    ephemeral,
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
                    "Exposed unix \"{}\" -> {}{}",
                    reply.target.name,
                    reply.target.summary,
                    target_lifetime_suffix(reply.target.expires_at, reply.target.ephemeral)
                );
            }
            Ok(0)
        }

        "shell" => {
            let mut name: Option<String> = None;
            let mut cwd: Option<String> = None;
            let mut timeout_secs: u64 = 300;
            let mut ttl_secs: Option<u64> = None;
            let mut ephemeral = false;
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
                    "--ttl" => {
                        let raw = next_val(rest, &mut i, "--ttl")?;
                        ttl_secs = Some(parse_duration_secs(raw).context("Invalid --ttl")?);
                    }
                    "--ephemeral" => {
                        ephemeral = true;
                        i += 1;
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
                    ttl_secs,
                    ephemeral,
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
                    "Exposed open target \"{}\"{} (accessible only locally and to peers allowed with `--all`).",
                    reply.target.name,
                    target_lifetime_suffix(reply.target.expires_at, reply.target.ephemeral)
                );
            }
            Ok(0)
        }

        other => Err(anyhow!(
            "Unknown expose action \"{other}\". Use `cmd`, `pipe`, `tcp`, `unix`, `shell`, or `list`."
        )),
    }
}

async fn handle_login(data_dir: &Path, args: &[String], json: bool) -> Result<i32> {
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
        start_daemon_background(data_dir, None, relay.as_deref(), false).await?;
    }
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .context("Cannot locate current loop executable")?;
    let dir = std::path::absolute(data_dir)?;

    if let Some(custom_cli) = std::env::var_os("LOOP_ACCOUNT_CLI").filter(|v| !v.is_empty()) {
        let status = std::process::Command::new(custom_cli)
            .arg("login")
            .args(args)
            .env("LOOP_LOGIN_BINARY", &exe)
            .env("LOOP_LOGIN_DIR", &dir)
            .status()
            .context("Failed to launch LOOP_ACCOUNT_CLI")?;
        return Ok(status.code().unwrap_or(1));
    }

    let helper = match private_login_helper_path() {
        Some(path) => path,
        None if disconnect => {
            println!("Not signed in on this computer.");
            return Ok(0);
        }
        None => bootstrap_private_login_helper()?,
    };

    let status = std::process::Command::new("node")
        .arg(&helper)
        .arg("login")
        .args(args)
        .env("LOOP_LOGIN_BINARY", &exe)
        .env("LOOP_LOGIN_DIR", &dir)
        .status()
        .context(
            "loop login requires Node.js 22.13+ (local P2P pairing works without Node.js via loop network or loop join).",
        )?;
    Ok(status.code().unwrap_or(1))
}

fn private_login_helper_path() -> Option<PathBuf> {
    let base = std::env::var_os("LOOP_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".loop")))?;
    let scripts = base.join("app").join("current").join("scripts");
    for name in ["loop.mjs", "loop-cli.mjs"] {
        let candidate = scripts.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn bootstrap_private_login_helper() -> Result<PathBuf> {
    let node_ok = std::process::Command::new("node")
        .args([
            "-e",
            "const [a,b]=process.versions.node.split('.').map(Number);process.exit(a>22||(a===22&&b>=13)?0:1);",
        ])
        .status()
        .is_ok_and(|s| s.success());
    if !node_ok {
        return Err(anyhow!(
            "loop login requires Node.js 22.13+ (local P2P pairing works without Node.js via loop network or loop join)."
        ));
    }

    let origin = std::env::var("LOOP_ORIGIN")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "https://useloop.sh".to_string());
    let is_https = origin.starts_with("https://");
    let is_loopback_http =
        origin.starts_with("http://127.0.0.1") || origin.starts_with("http://localhost");
    if (!is_https && !is_loopback_http)
        || origin.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(anyhow!(
            "Invalid LOOP_ORIGIN \"{origin}\" (expected https:// or loopback http://)."
        ));
    }

    let mut rand_bytes = [0u8; 8];
    getrandom::fill(&mut rand_bytes).context("Failed to generate temp dir name")?;
    let suffix: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_dir = std::env::temp_dir().join(format!("loop-login-setup-{suffix}"));
    loop_pipe::sys::ensure_private_dir(&tmp_dir)
        .context("Failed to create temporary setup directory")?;
    let _guard = TempDirGuard(tmp_dir.clone());
    let script_path = tmp_dir.join("install.sh");
    // Direct any legacy shim into the temp dir so `loop-cloud` is never placed on PATH.
    let scratch_bin = tmp_dir.join("bin");
    loop_pipe::sys::ensure_private_dir(&scratch_bin)?;

    eprintln!("Setting up Loop sign-in helper (one-time)...");
    let mut curl = std::process::Command::new("curl");
    if is_https {
        curl.args(["--proto", "=https", "--tlsv1.2"]);
    }
    let dl = curl
        .args(["-fsSL", &format!("{origin}/install.sh"), "-o"])
        .arg(&script_path)
        .status()
        .context("Failed to run curl to download sign-in helper")?;
    if !dl.success() {
        return Err(anyhow!(
            "Failed to download sign-in helper from {origin}/install.sh."
        ));
    }

    let setup = std::process::Command::new("sh")
        .arg(&script_path)
        .env("LOOP_ORIGIN", &origin)
        .env("LOOP_BIN_DIR", &scratch_bin)
        .env("LOOP_COMPANION_ONLY", "1")
        .status()
        .context("Failed to install sign-in helper")?;
    if !setup.success() {
        return Err(anyhow!(
            "Failed to set up Loop sign-in helper. Local P2P pairing still works via loop network or loop join."
        ));
    }

    private_login_helper_path().ok_or_else(|| {
        anyhow!("Sign-in helper finished installing, but ~/.loop/app/current/scripts/loop.mjs was not found.")
    })
}

async fn handle_doctor(data_dir: &Path, args: &[String], json: bool) -> Result<i32> {
    if args.len() > 1 {
        return Err(anyhow!("Usage: loop doctor [peer[/target]]"));
    }
    let peer = args
        .first()
        .map(|s| s.split('/').next().unwrap().to_owned());
    let report = if let Err(e) = rpc_call(data_dir, &DaemonRequest::Status).await {
        serde_json::json!({
            "ok": false,
            "daemon": "unreachable",
            "error": e.to_string(),
            "nextStep": "Run loop up with the same --dir, then run loop doctor again.",
        })
    } else {
        let DaemonData::Map(m) =
            rpc_call(data_dir, &DaemonRequest::Map { query: None, peer }).await?
        else {
            return Err(anyhow!("Unexpected daemon reply for map"));
        };
        let mut issues = Vec::new();
        if m.machines.is_empty() {
            issues.push(
                "Unknown provider. Check loop peers and loop network status on this controller."
                    .to_owned(),
            );
        }
        for h in &m.machines {
            if h.availability == "pending" {
                issues.push(format!(
                    "{} is reachable and awaiting approval. On that host review loop peers, then use loop allow <device> --only <target>.",
                    h.name
                ));
            } else if !h.online {
                issues.push(format!(
                    "{} is unreachable. Check loop status there, then run loop map --peer {}.",
                    h.name, h.name
                ));
            } else if h.error.is_some() {
                issues.push(format!(
                    "{} denied discovery. Check loop peers on that host.",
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
            issues.push(
                "No matching visible target. Check loop expose list and loop peers on the provider."
                    .to_owned(),
            );
        }
        serde_json::json!({
            "ok": issues.is_empty(),
            "daemon": "online",
            "machines": m.machines,
            "targets": m.targets.iter().map(|t| &t.target).collect::<Vec<_>>(),
            "issues": issues,
        })
    };

    if json {
        print_json(&report);
    } else {
        if report["ok"] == true {
            println!("Loop is online. Visible targets {}", report["targets"]);
        }
        if let Some(step) = report["nextStep"].as_str() {
            println!("{step}");
        }
        for issue in report["issues"].as_array().into_iter().flatten() {
            println!("{}", issue.as_str().unwrap_or_default());
        }
    }
    Ok(if report["ok"] == false { 1 } else { 0 })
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
}
