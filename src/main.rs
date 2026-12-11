// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// `loop`: Standalone pure-Rust encrypted P2P agent pipe + default-deny command/port whitelist.

mod client;
mod daemon;
mod exec;
mod hooks;
mod identity;
mod protocol;
mod state;
mod whitelist;

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{anyhow, Context, Result};

use crate::client::{
    rpc_call, run_local_tunnel_listener, run_streaming, start_daemon_background,
};
use crate::daemon::{run_daemon, DaemonOptions};
use crate::hooks::DEFAULT_HOOK_TIMEOUT_SECS;
use crate::identity::default_data_dir;
use crate::protocol::DaemonRequest;
use crate::state::DEFAULT_CMD_TIMEOUT_SECS;
use crate::whitelist::{resolve_folder_scope, update_project_scope};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn help_text() -> &'static str {
    "\
loop — Encrypted peer-to-peer agent pipe and default-deny command/port whitelist (Rust + iroh QUIC)

Usage:
  loop help [command [action]]
  loop version [--json]

  loop up [--name <label>] [--foreground] [--relay-url <url>] [--no-relay] [--dir <dir>] [--json]
  loop down [--dir <dir>] [--json]
  loop status [--dir <dir>] [--json]

  loop invite [--auto-allow] [--ttl-hours 24] [--max-uses 1] [--dir <dir>] [--json]
  loop join <loop1_ticket> [--name <label>] [--no-relay] [--dir <dir>] [--json]
  loop peers [--dir <dir>] [--json]
  loop allow <peer> [--only pat1,pat2 | --all] [--dir <dir>] [--json]
  loop revoke <peer> [--dir <dir>] [--json]

  loop expose cmd <name> [--allow-subcmds a,b] [--no-args] [--cwd <dir>] [--env KEY1,KEY2] [--timeout 60] [--desc <text>] -- <program> [fixed-args...]
  loop expose tcp <name> <:port|host:port> [--allow-non-loopback] [--desc <text>] [--dir <dir>] [--json]
  loop expose unix <name> </abs/path.sock> [--desc <text>] [--dir <dir>] [--json]
  loop expose shell [name] [--cwd <dir>] [--timeout 300] [--desc <text>] [--dir <dir>] [--json]
  loop expose list [--dir <dir>] [--json]
  loop unexpose <name> [--dir <dir>] [--json]
  loop use [pattern...] [--deny <pat>] [--default-peer <peer>] [--replace] [--clear] [--json]

  loop hook add <name> --on before_call|after_call [--target <glob>] [--timeout 15] -- <program> [fixed-args...]
  loop hook list [--dir <dir>] [--json]
  loop hook remove <name> [--dir <dir>] [--json]
  loop hook enable <name> [--dir <dir>] [--json]
  loop hook disable <name> [--dir <dir>] [--json]

  loop map [query] [--peer <name-or-id>] [--no-scope] [--dir <dir>] [--json]
  loop run [--no-scope] <target> [--dir <dir>] [--json] [-- <args...>]
  loop tunnel <target> --listen <127.0.0.1:port> [--no-scope] [--dir <dir>]

Notes:
  - Use `loop <command> --help` for usage. Version aliases: -v, -V, --version.
  - Global flags --json and --dir <dir> may go before or after the command, but not after `--`.
  - The host controls remote access through exposed targets and peer grants. Shell targets require a peer granted --all.
  - Process hooks run before or after command calls, not TCP or Unix tunnels. Hooks exchange JSON over stdin/stdout.
  - `.loop.json` is a caller-side filter on discovery and target selection. It does not grant or enforce remote access.
"
}

fn command_help(command: &str, action: Option<&str>) -> Result<()> {
    let command = match command {
        "hooks" => "hook",
        "call" => "run",
        "-v" | "--version" => "version",
        other => other,
    };
    let action = match (command, action) {
        ("hook" | "expose", Some("ls")) => Some("list"),
        ("hook", Some("rm")) => Some("remove"),
        (_, other) => other,
    };
    let mut lines = help_text()
        .lines()
        .filter_map(|line| line.strip_prefix("  loop "))
        .filter(|usage| {
            let mut words = usage.split_whitespace();
            words.next() == Some(command)
                && (action.is_none()
                    || (matches!(command, "hook" | "expose") && words.next() == action))
        })
        .peekable();
    if lines.peek().is_none() {
        if let Some(action) = action {
            return Err(anyhow!("No help for `loop {command} {action}`. Run `loop help` for usage."));
        }
        return Err(anyhow!("Unknown command \"{command}\". Run `loop help` for usage."));
    }
    println!("Usage:");
    for usage in lines {
        println!("  loop {usage}");
    }
    Ok(())
}

fn no_extra_args(args: &[String], command: &str) -> Result<()> {
    if let Some(extra) = args.first() {
        return Err(anyhow!("Unexpected argument for `loop {command}`: {extra}"));
    }
    Ok(())
}

fn single_arg(args: &[String], command: &str, label: &str) -> Result<String> {
    let (value, rest) = args
        .split_first()
        .ok_or_else(|| anyhow!("Usage: loop {command} <{label}>"))?;
    no_extra_args(rest, command)?;
    Ok(value.clone())
}

fn split_global_flags(raw: &[String]) -> Result<(PathBuf, bool, Vec<String>)> {
    let mut data_dir = default_data_dir();
    let mut json = false;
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
                .filter(|value| !value.is_empty() && !value.starts_with("--"))
                .ok_or_else(|| anyhow!("--dir requires a path"))?;
            data_dir = PathBuf::from(val);
            i += 2;
            continue;
        }
        if let Some(val) = a.strip_prefix("--dir=") {
            if val.is_empty() {
                return Err(anyhow!("--dir requires a path"));
            }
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

fn next_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str> {
    let v = args
        .get(*i + 1)
        .ok_or_else(|| anyhow!("{flag} requires a value"))?;
    *i += 2;
    Ok(v.as_str())
}

fn print_json(val: &serde_json::Value) {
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

#[tokio::main]
async fn main() -> ExitCode {
    match run_cli().await {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(err) => {
            let wants_json = std::env::args()
                .skip(1)
                .take_while(|a| a != "--")
                .any(|a| a == "--json");
            if wants_json {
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
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.is_empty() {
        print!("{}", help_text());
        return Ok(0);
    }
    let (data_dir, json, words) = split_global_flags(&raw)?;
    let (command, args) = words
        .split_first()
        .ok_or_else(|| anyhow!("Missing command. Run `loop help` for usage."))?;
    let sub = command.to_lowercase();
    if matches!(sub.as_str(), "help" | "-h" | "--help") {
        match args {
            [] => print!("{}", help_text()),
            [topic] => command_help(&topic.to_lowercase(), None)?,
            [topic, action] => command_help(&topic.to_lowercase(), Some(&action.to_lowercase()))?,
            _ => return Err(anyhow!("Usage: loop help [command [action]]")),
        }
        return Ok(0);
    }
    if matches!(args, [flag] if matches!(flag.as_str(), "-h" | "--help")) {
        command_help(&sub, None)?;
        return Ok(0);
    }
    if matches!(sub.as_str(), "hook" | "hooks" | "expose") {
        if let [action, flag] = args {
            if action != "--" && matches!(flag.as_str(), "-h" | "--help") {
                command_help(&sub, Some(&action.to_lowercase()))?;
                return Ok(0);
            }
        }
    }
    if matches!(sub.as_str(), "-v" | "--version" | "version") {
        no_extra_args(args, "version")?;
        if json {
            print_json(&serde_json::json!({ "version": VERSION }));
        } else {
            println!("loop {VERSION}");
        }
        return Ok(0);
    }

    match sub.as_str() {
        "up" => {
            let mut name: Option<String> = None;
            let mut foreground = false;
            let mut relay_url: Option<String> = std::env::var("LOOP_IROH_RELAY_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let mut no_relay = false;

            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--name" => name = Some(next_val(args, &mut i, "--name")?.to_string()),
                    "--foreground" => {
                        foreground = true;
                        i += 1;
                    }
                    "--relay-url" => {
                        relay_url = Some(next_val(args, &mut i, "--relay-url")?.to_string())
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

            let status = start_daemon_background(
                &data_dir,
                name.as_deref(),
                relay_url.as_deref(),
                no_relay,
            )
            .await?;

            if json {
                print_json(&status);
            } else {
                println!(
                    "Loop pipe online: {} ({})",
                    status["name"].as_str().unwrap_or("loop"),
                    status["deviceId"].as_str().unwrap_or("?")
                );
                println!(
                    "Endpoint ID: {}",
                    status["endpointId"].as_str().unwrap_or("?")
                );
                println!("Control socket: {}", status["socket"].as_str().unwrap_or("?"));
            }
            Ok(0)
        }

        "down" => {
            no_extra_args(args, "down")?;
            let reply = rpc_call(&data_dir, &DaemonRequest::Shutdown).await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Failed to stop daemon".into())
                ));
            }
            if json {
                print_json(&reply.data.unwrap_or_else(|| serde_json::json!({ "ok": true })));
            } else {
                println!("Loop daemon stopped.");
            }
            Ok(0)
        }

        "status" => {
            no_extra_args(args, "status")?;
            let reply = rpc_call(&data_dir, &DaemonRequest::Status).await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Status failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                println!(
                    "Machine: {} ({})",
                    data["name"].as_str().unwrap_or("?"),
                    data["deviceId"].as_str().unwrap_or("?")
                );
                println!("Endpoint: {}", data["endpointId"].as_str().unwrap_or("?"));
                println!(
                    "Peers: {} allowed / {} total",
                    data["allowedPeers"].as_u64().unwrap_or(0),
                    data["peerCount"].as_u64().unwrap_or(0)
                );
                println!("Exposed targets: {}", data["targetCount"].as_u64().unwrap_or(0));
                println!("Hooks: {}", data["hookCount"].as_u64().unwrap_or(0));
                println!("Socket: {}", data["socket"].as_str().unwrap_or("?"));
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
                        ttl_hours = next_val(args, &mut i, "--ttl-hours")?
                            .parse()
                            .context("--ttl-hours must be a positive integer")?;
                    }
                    "--max-uses" => {
                        max_uses = next_val(args, &mut i, "--max-uses")?
                            .parse()
                            .context("--max-uses must be a positive integer")?;
                    }
                    other => return Err(anyhow!("Unknown option for `loop invite`: {other}")),
                }
            }
            let reply = rpc_call(
                &data_dir,
                &DaemonRequest::Invite {
                    ttl_hours,
                    max_uses,
                    auto_allow,
                },
            )
            .await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Invite failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                println!("Run this on the other computer:");
                println!("  {}", data["joinCommand"].as_str().unwrap_or(""));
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
            let mut no_relay = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--name" => name = Some(next_val(args, &mut i, "--name")?.to_string()),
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

            // Auto-start daemon if not running yet.
            let _ = start_daemon_background(&data_dir, name.as_deref(), None, no_relay).await?;

            let reply = rpc_call(&data_dir, &DaemonRequest::Join { ticket, name }).await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Join failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                let host = data["hostName"].as_str().unwrap_or("host");
                let status = data["hostApprovalStatus"].as_str().unwrap_or("pending");
                println!("Joined {host} ({}). Status: {status}", data["hostDeviceId"].as_str().unwrap_or("?"));
                if status == "pending" {
                    println!(
                        "Ask the host owner to run: loop allow {}",
                        data["myDeviceId"].as_str().unwrap_or("<deviceId>")
                    );
                }
            }
            Ok(0)
        }

        "peers" => {
            no_extra_args(args, "peers")?;
            let reply = rpc_call(&data_dir, &DaemonRequest::Peers).await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Peers failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                let peers = data["peers"].as_array().cloned().unwrap_or_default();
                if peers.is_empty() {
                    println!("No peers paired yet. Mint a ticket with `loop invite`.");
                } else {
                    for p in peers {
                        let only = p["allowTargets"]
                            .as_array()
                            .map(|arr| {
                                format!(
                                    " only=[{}]",
                                    arr.iter()
                                        .filter_map(|v| v.as_str())
                                        .collect::<Vec<_>>()
                                        .join(",")
                                )
                            })
                            .unwrap_or_default();
                        let full = if p["fullAccess"].as_bool().unwrap_or(false) {
                            " [full-access]"
                        } else {
                            ""
                        };
                        println!(
                            "  {}  {}  [{}]{}{}",
                            p["deviceId"].as_str().unwrap_or("?"),
                            p["name"].as_str().unwrap_or("?"),
                            p["status"].as_str().unwrap_or("?"),
                            full,
                            only
                        );
                    }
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
                        let raw_list = next_val(args, &mut i, "--only")?;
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
                        if peer.is_some() {
                            return Err(anyhow!("Unexpected argument for `loop allow`: {pos}"));
                        }
                        peer = Some(pos.to_string());
                        i += 1;
                    }
                }
            }
            if all && only.is_some() {
                return Err(anyhow!("Cannot combine --all and --only on `loop allow`"));
            }
            let peer =
                peer.ok_or_else(|| anyhow!("Usage: loop allow <peer> [--only pat1,pat2 | --all]"))?;
            let reply = rpc_call(&data_dir, &DaemonRequest::Allow { peer, only, all }).await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Allow failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                let mode = if data["peer"]["fullAccess"].as_bool().unwrap_or(false) {
                    " (full-access trusted peer)"
                } else {
                    ""
                };
                println!(
                    "Allowed peer {} ({}){}.",
                    data["peer"]["name"].as_str().unwrap_or("?"),
                    data["peer"]["deviceId"].as_str().unwrap_or("?"),
                    mode
                );
            }
            Ok(0)
        }

        "revoke" => {
            let peer = single_arg(args, "revoke", "peer")?;
            let reply = rpc_call(&data_dir, &DaemonRequest::Revoke { peer }).await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Revoke failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                println!(
                    "Revoked peer {} and closed active connections.",
                    data["deviceId"].as_str().unwrap_or("?")
                );
            }
            Ok(0)
        }

        "expose" => handle_expose(&data_dir, json, args).await,

        "hook" | "hooks" => handle_hook(&data_dir, json, args).await,

        "unexpose" => {
            let name = single_arg(args, "unexpose", "name")?;
            let reply = rpc_call(&data_dir, &DaemonRequest::Unexpose { name }).await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Unexpose failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                println!("Removed target \"{}\".", data["removed"].as_str().unwrap_or("?"));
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
                    "--deny" => deny_pats.push(next_val(args, &mut i, "--deny")?.to_string()),
                    "--default-peer" => {
                        default_peer = Some(next_val(args, &mut i, "--default-peer")?.to_string())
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
                    println!("Active scope ({}):", sc.file.as_deref().unwrap_or(".loop.json"));
                    println!("  allow: {:?}", sc.allow);
                    if !sc.deny.is_empty() {
                        println!("  deny:  {:?}", sc.deny);
                    }
                    if let Some(dp) = sc.default_peer {
                        println!("  defaultPeer: {dp}");
                    }
                } else {
                    println!("No .loop.json whitelist in this folder (all paired targets visible).");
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
                        peer = Some(next_val(args, &mut i, "--peer")?.to_string())
                    }
                    "--no-scope" => {
                        no_scope = true;
                        i += 1;
                    }
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop map`: {other}"))
                    }
                    pos => {
                        if query.is_some() {
                            return Err(anyhow!("Unexpected argument for `loop map`: {pos}"));
                        }
                        query = Some(pos.to_string());
                        i += 1;
                    }
                }
            }

            let reply = rpc_call(
                &data_dir,
                &DaemonRequest::Map {
                    query,
                    peer,
                    cwd: current_cwd_string(),
                    no_scope,
                },
            )
            .await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Map failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                let machines = data["machines"].as_array().cloned().unwrap_or_default();
                let targets = data["targets"].as_array().cloned().unwrap_or_default();
                println!("Machines ({}):", machines.len());
                for m in machines {
                    let state = if m["online"].as_bool().unwrap_or(false) {
                        "online"
                    } else {
                        "offline"
                    };
                    println!(
                        "  {} [{}] ({})",
                        m["name"].as_str().unwrap_or("?"),
                        state,
                        m["deviceId"].as_str().unwrap_or("?")
                    );
                }
                if targets.is_empty() {
                    println!("\nNo whitelisted targets visible. Expose one with `loop expose cmd ...`.");
                } else {
                    println!("\nTargets ({}):", targets.len());
                    for t in targets {
                        println!(
                            "  {}  [{}]  {}",
                            t["target"].as_str().unwrap_or("?"),
                            t["kind"].as_str().unwrap_or("?"),
                            t["summary"].as_str().unwrap_or("")
                        );
                    }
                }
            }
            Ok(0)
        }

        "run" | "call" => {
            let mut target: Option<String> = None;
            let mut no_scope = false;
            let mut cmd_args: Vec<String> = Vec::new();
            let mut passthrough = false;

            let mut i = 0;
            while i < args.len() {
                let a = &args[i];
                if passthrough {
                    cmd_args.push(a.clone());
                    i += 1;
                    continue;
                }
                if a == "--" {
                    passthrough = true;
                    i += 1;
                    continue;
                }
                if a == "--no-scope" && target.is_none() {
                    no_scope = true;
                    i += 1;
                    continue;
                }
                if target.is_none() {
                    if a.starts_with('-') {
                        return Err(anyhow!("Unknown option for `loop run`: {a}"));
                    }
                    target = Some(a.clone());
                    i += 1;
                    continue;
                }
                // After `<target>`, any remaining args go directly to the whitelisted command.
                cmd_args.push(a.clone());
                i += 1;
            }

            let target =
                target.ok_or_else(|| anyhow!("Usage: loop run <target> [-- <args...>]"))?;
            let pipe_stdin = !std::io::stdin().is_terminal();

            let (code, maybe_json) = run_streaming(
                &data_dir,
                &DaemonRequest::Run {
                    target,
                    args: cmd_args,
                    cwd: current_cwd_string(),
                    no_scope,
                },
                pipe_stdin,
                json,
            )
            .await?;

            if let Some(payload) = maybe_json {
                print_json(&payload);
            }
            Ok(code)
        }

        "tunnel" => {
            let mut target: Option<String> = None;
            let mut listen: Option<String> = None;
            let mut no_scope = false;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--listen" | "-L" => {
                        listen = Some(next_val(args, &mut i, "--listen")?.to_string())
                    }
                    "--no-scope" => {
                        no_scope = true;
                        i += 1;
                    }
                    other if other.starts_with('-') => {
                        return Err(anyhow!("Unknown option for `loop tunnel`: {other}"))
                    }
                    pos => {
                        if target.is_some() {
                            return Err(anyhow!("Unexpected argument for `loop tunnel`: {pos}"));
                        }
                        target = Some(pos.to_string());
                        i += 1;
                    }
                }
            }
            let target = target.ok_or_else(|| {
                anyhow!("Usage: loop tunnel <peer>/<target> --listen <127.0.0.1:port>")
            })?;
            let listen = listen.ok_or_else(|| anyhow!("--listen <127.0.0.1:port> is required"))?;
            let normalized_listen = if let Some(port_only) = listen.strip_prefix(':') {
                format!("127.0.0.1:{port_only}")
            } else {
                listen
            };
            run_local_tunnel_listener(
                &data_dir,
                &normalized_listen,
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
            no_extra_args(rest, "expose list")?;
            let reply = rpc_call(data_dir, &DaemonRequest::Targets).await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "List targets failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                let targets = data["targets"].as_array().cloned().unwrap_or_default();
                if targets.is_empty() {
                    println!("No targets exposed. Expose one with `loop expose cmd|tcp|unix|shell`.");
                } else {
                    for t in targets {
                        println!(
                            "  {}  [{}]  {}",
                            t["name"].as_str().unwrap_or("?"),
                            t["kind"].as_str().unwrap_or("?"),
                            t["summary"].as_str().unwrap_or("")
                        );
                    }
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
                anyhow!("Provide the whitelisted program after `--`, e.g.: loop expose cmd git -- git")
            })?;

            let reply = rpc_call(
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
            .await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Expose cmd failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                println!(
                    "Exposed cmd \"{}\" -> {}",
                    data["target"]["name"].as_str().unwrap_or("?"),
                    data["target"]["summary"].as_str().unwrap_or("")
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
                            return Err(anyhow!("Unexpected argument for `loop expose tcp`: {pos}"));
                        }
                        i += 1;
                    }
                }
            }
            let name = name.ok_or_else(|| anyhow!("Usage: loop expose tcp <name> <:port|host:port>"))?;
            let addr = addr.ok_or_else(|| anyhow!("Usage: loop expose tcp <name> <:port|host:port>"))?;
            let reply = rpc_call(
                data_dir,
                &DaemonRequest::ExposeTcp {
                    name,
                    addr,
                    allow_non_loopback,
                    description,
                },
            )
            .await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Expose tcp failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                println!(
                    "Exposed tcp \"{}\" -> {}",
                    data["target"]["name"].as_str().unwrap_or("?"),
                    data["target"]["summary"].as_str().unwrap_or("")
                );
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
                            return Err(anyhow!("Unexpected argument for `loop expose unix`: {pos}"));
                        }
                        i += 1;
                    }
                }
            }
            let name = name.ok_or_else(|| anyhow!("Usage: loop expose unix <name> </abs/path.sock>"))?;
            let path = path.ok_or_else(|| anyhow!("Usage: loop expose unix <name> </abs/path.sock>"))?;
            let reply = rpc_call(
                data_dir,
                &DaemonRequest::ExposeUnix {
                    name,
                    path,
                    description,
                },
            )
            .await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Expose unix failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                println!(
                    "Exposed unix \"{}\" -> {}",
                    data["target"]["name"].as_str().unwrap_or("?"),
                    data["target"]["summary"].as_str().unwrap_or("")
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
                        if name.is_some() {
                            return Err(anyhow!("Unexpected argument for `loop expose shell`: {pos}"));
                        }
                        name = Some(pos.to_string());
                        i += 1;
                    }
                }
            }
            let name = name.unwrap_or_else(|| "shell".into());
            let reply = rpc_call(
                data_dir,
                &DaemonRequest::ExposeShell {
                    name,
                    cwd,
                    timeout_secs,
                    description,
                },
            )
            .await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Expose shell failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                println!(
                    "Exposed open target \"{}\" (accessible only locally and to peers allowed with `--all`).",
                    data["target"]["name"].as_str().unwrap_or("shell")
                );
            }
            Ok(0)
        }

        other => Err(anyhow!(
            "Unknown expose action \"{other}\". Use `cmd`, `tcp`, `unix`, `shell`, or `list`."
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

            let reply = rpc_call(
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
            .await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Hook add failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                println!(
                    "Added {} hook \"{}\" -> {}",
                    data["hook"]["stage"].as_str().unwrap_or("?"),
                    data["hook"]["name"].as_str().unwrap_or("?"),
                    data["hook"]["program"].as_str().unwrap_or("?")
                );
            }
            Ok(0)
        }

        "list" | "ls" => {
            no_extra_args(rest, "hook list")?;
            let reply = rpc_call(data_dir, &DaemonRequest::HookList).await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Hook list failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                let hooks = data["hooks"].as_array().cloned().unwrap_or_default();
                if hooks.is_empty() {
                    println!("No hooks registered. Add one with `loop hook add <name> --on before_call|after_call -- <program>`.");
                } else {
                    for h in hooks {
                        let enabled = if h["enabled"].as_bool().unwrap_or(true) {
                            "on"
                        } else {
                            "off"
                        };
                        let tgt = h["targetPattern"].as_str().unwrap_or("*");
                        println!(
                            "  {}  [{} | {} | target={}]  {}",
                            h["name"].as_str().unwrap_or("?"),
                            h["stage"].as_str().unwrap_or("?"),
                            enabled,
                            tgt,
                            h["program"].as_str().unwrap_or("?")
                        );
                    }
                }
            }
            Ok(0)
        }

        "remove" | "rm" => {
            let name = single_arg(rest, "hook remove", "name")?;
            let reply = rpc_call(data_dir, &DaemonRequest::HookRemove { name }).await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Hook remove failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                println!("Removed hook \"{}\".", data["removed"].as_str().unwrap_or("?"));
            }
            Ok(0)
        }

        "enable" | "disable" => {
            let enabled = action == "enable";
            let name = single_arg(rest, &format!("hook {action}"), "name")?;
            let reply = rpc_call(data_dir, &DaemonRequest::HookSetEnabled { name, enabled }).await?;
            if !reply.ok {
                return Err(anyhow!(
                    "{}",
                    reply.error.unwrap_or_else(|| "Hook update failed".into())
                ));
            }
            let data = reply.data.unwrap_or_else(|| serde_json::json!({}));
            if json {
                print_json(&data);
            } else {
                println!(
                    "Hook \"{}\" is now {}.",
                    data["hook"]["name"].as_str().unwrap_or("?"),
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
