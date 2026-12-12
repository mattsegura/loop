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
mod guided;
mod mcp;
mod sharing;
mod workflows;

use loop_pipe::VERSION;

fn show_help(topic: Option<&str>) -> Result<()> {
    match topic {
        None => println!(
            "Loop · Connect devices and share tools
Usage: loop [--dir DIR] [--json] COMMAND
  loop                  Open the dashboard
  loop ui --demo        Explore sample devices
  loop web              Open a private browser dashboard
  loop up | down        Start or stop this device
  loop home             See your Loop, people and shared resources
  loop status           Show identity and version
  loop network          Connect your own devices
  loop invite | join    Pair with someone else
  loop peers            Review paired devices
  loop contacts         Bind a name to a verified device
  loop add              Connect a tool
  loop map              Discover available tools
  loop run              Call a tool
  loop share            Preview or apply a limited grant
  loop requests         Submit, fulfill, and manage capability or open requests
  loop outbox           Queue one offline request for delivery when a peer wakes up
  loop access           Review permissions and limits
  loop revoke           Withdraw a device's access
  loop doctor           Diagnose a connection
  loop login            Sign in and connect this computer and your agents
  loop mcp              Connect an agent

Run loop COMMAND --help for usage or loop help advanced for all commands."
        ),
        Some("advanced" | "all") => println!("{}", help_text()),
        Some(name) => {
            let name = match name {
                "call" => "run",
                "hooks" => "hook",
                other => other,
            };
            let lines = help_text()
                .lines()
                .filter(|l| l.starts_with("  loop ") && l.split_whitespace().nth(1) == Some(name))
                .collect::<Vec<_>>();
            if lines.is_empty() {
                return Err(anyhow!(
                    "Unknown command {name}. Run loop help advanced for a full list."
                ));
            }
            println!("Usage:\n{}", lines.join("\n"));
            let note=match name {
                "share"=>"Preview first. Add --apply to grant access. --replace resets an existing budget.",
                "requests"=>"Submit either an open request to an opted-in peer or a targeted request for an offered capability. Owners can fulfill with text, run a local capability once, or share/offer a capability directly without a text reply first.",
                "contacts"=>"Use the full verified endpoint ID from loop --json peers. Removing a name leaves access unchanged.",
                "run"=>"Example: loop run studio/ready. Use the same operation ID to check an uncertain outcome with loop receipt.",
                "join"=>"Use loop join - to read a private ticket from stdin. The provider still controls access.",
                "add"=>"Example: loop add --check ready --desc 'Check readiness' -- /bin/echo ready. Named integrations and GitHub imports require Python.",
                "revoke"=>"Revokes the entire device. Review loop access first.",
                "map"=>"Example: loop map --peer studio",
                "doctor"=>"Example: loop doctor studio/ready. --fix restricts an existing device key to its owner.",
                "mcp"=>"Use loop mcp --peer NAME for a client restricted to one peer.",
                _=>"Use --dir DIR to select a device and --json for structured results."
            };
            println!("\n{note}");
        }
    }
    Ok(())
}

fn help_text() -> &'static str {
    "\
loop — Encrypted peer-to-peer capability pipe and default-deny command/port/stdio whitelist (Rust + iroh QUIC)

Usage:
  loop [--dir <dir>]                  Open dashboard in a terminal
  loop ui [--dir <dir>] [--no-relay]  Open dashboard explicitly
  loop ui --help                      Show dashboard options
  loop mcp [--agent <name> | --owner | --trusted | --review] [--no-auto-start] [--no-relay] [--cwd <dir>] [--peer <peer>]
  loop approvals [list | approve <id> | deny <id>]
  loop ui --demo                      Preview using sample devices
  loop [--dir <dir>] [--json] <command> [options]

  loop up [--name <label>] [--foreground] [--relay-url <url>] [--no-relay]
  loop down
  loop status
  loop home [--name NAME | --export | --import PATH]
  loop outbox queue ENDPOINT ID --stdin
  loop outbox queue ENDPOINT/TARGET OFFER ID [--stdin | --json-stdin]
  loop outbox list
  loop outbox stop ID
  loop doctor [--fix] [resource.action|peer[/target]]
  loop profile
  loop owner recover SECONDS LOST_KEY SURVIVING_KEY
  loop task draft ID SECONDS count|first-line|copy    (private UTF-8 on stdin)
  loop task inspect TARGET    (provider-side adapter review)
  loop task prepare ID SECONDS TARGET CLASS    (outbound JSON object on stdin)
  loop task review DRAFT ID SECONDS TARGET CLASS ACCOUNT TO
  loop task release ID DIGEST | status ID | cancel ID | reconcile ID
  loop task subscribe NAME SECONDS | wait NAME SECONDS | events NAME | ack NAME SEQUENCE | unsubscribe NAME
  loop owner init | device | issue SECONDS DEVICE... | install ROOT
  loop invoke <target> <class@major> --operation-id <id>    (JSON object on stdin)
  loop access
  loop requests [inbox | review TICKET | decline TICKET | once TICKET]
  loop requests approve TICKET USES SECONDS
  loop requests open PEER on|off
  loop requests submit PEER OPERATION_ID --stdin
  loop requests submit PEER/TARGET OFFER OPERATION_ID [--stdin | --json-stdin]
  loop requests status PEER[/TARGET] OPERATION_ID
  loop requests cancel PEER[/TARGET] OPERATION_ID
  loop requests reply TICKET --stdin
  loop requests fulfill TICKET TARGET [--offer] (--stdin | --json-stdin)
  loop requests share TICKET TARGET [USES SECONDS]
  loop requests publish PEER TARGET
  loop requests hide PEER TARGET
  loop requests list PEER
  loop requests pause|resume|revoke PEER TARGET
  loop requests reduce PEER TARGET REMAINING
  loop login [--agents muse,codex] [--no-open]
  loop login --disconnect
  loop web [--cloud] [--minutes N]
  loop web --questions ENDPOINT
  loop web --display | --review ENDPOINT/ACTION | --companion ENDPOINT/ACTION
  loop web --display --listen PRIVATE_IP --cert CERTIFICATE --key PRIVATE_KEY
  loop inventory [--cloud | --cloud-stdin]
  loop contacts [add <name> <endpoint-id> | remove <name>]
  loop share <target> --with <contact> --uses N --for 2h [--apply] [--replace]
  loop share 'Let Alex use my AI model 100 times today' [--apply]
  loop extension find [query] [--root DIR] [--github]
  loop extension create NAME --description TEXT --output DIR -- PROGRAM [fixed args]
  loop add [--guided]   Guided connection and review
  loop add [--plan] <name>... [--memory-dir DIR] [--skills-dir DIR]   Offline plan, no provider launch
  loop add memory --memory-dir DIR | skills --skills-dir DIR  [--review DIR | --digest SHA256]
  loop add <name> --from agent:server [--connection ID] [--only tool1,tool2 | --all-tools] [--allow-writes] [--review DIR | --digest SHA256]   Live probe
  loop add github:OWNER/REPO[@REF] [--path DIR] [--digest SHA256]
  loop extension inspect <dir> | list | remove <name>
  loop extension install <dir> [--digest SHA256] | update <dir> [--digest SHA256]
  loop add [--check] <extension-dir>
  loop add --discover <program|capability|path|URL|:port>
  loop target list
  loop target inspect|disable|enable|remove <name>
  loop target mode <name> personal|manual
  Update an active direct target with loop expose using the same name. Updates and disables clear old grants. Personal sharing applies to tools in personal mode.
  loop describe <target> <capability.json>
  loop verify <resource.action|provider/target>
  loop add [--check] <manifest.json>
  loop add [--check] <name> --desc <text> [--personal|--manual] -- <program> [fixed arguments...]
  loop run --operation-id <id> [--stdin] <target> [-- args...]  (captured, optional input up to 1 MiB)
  loop submit [--operation-id <id>] [--providers peer1,peer2] <peer/target or capability> [-- args...]
  loop jobs [--after <id>]
  loop job <id>
  loop receipt <id> [--provider]
  loop cancel <id>

  loop network create [--manual] | status | personal | invite <name> [--directory] | join <loopnet1_ticket> [--no-relay]
  loop network bind <resource> <local|peer> --ttl-secs N | unbind <resource>
  loop network share <target1,target2> | unshare | remove <peer> | transfer <peer> | leave | recover

  loop invite [--link] [--ttl-hours 24] [--max-uses 1]
  loop join <loop1_ticket|-> [--name <label>] [--relay-url <url>] [--no-relay]
  loop peers
  loop allow <peer> (--only name1,name2 | --all) [--ttl-secs N] [--max-uses N] [--approval-required] [--keep] [--delegatable]
  loop allow <recipient> --from <provider/name> --max-uses N [--ttl-secs N]
  loop revoke <peer>

  loop expose cmd <name> [--allow-subcmds a,b] [--no-args] [--personal|--manual] [--cwd <dir>] [--env KEY1,KEY2] [--timeout 60] [--desc <text>] -- <program> [fixed-args...]
  loop expose pipe <name> [--personal|--manual] [--cwd <dir>] [--env KEY1,KEY2] [--desc <text>] -- <program> [fixed-args...]
  loop expose tcp <name> <:port|host:port> [--personal|--manual] [--allow-non-loopback] [--desc <text>]
  loop expose unix <name> </abs/path.sock> [--personal|--manual] [--desc <text>]
  loop expose shell [name] [--cwd <dir>] [--timeout 300] [--desc <text>]
  loop expose list
  loop unexpose <name>
  loop use [pattern...] [--deny <pat>] [--default-peer <peer>] [--replace] [--clear]

  loop hook add <name> --on before_call|after_call [--target <glob>] [--timeout 15] -- <program> [fixed-args...]
  loop hook list | remove <name> | enable <name> | disable <name>

  loop map [query] [--peer <name-or-id>] [--no-scope]
  loop run [--no-scope] <resource.action|peer/target|local-target> [--no-scope] [-- <args...>]
  loop pipe <target> [--no-scope]
  loop tunnel <target> --listen <127.0.0.1:port> [--allow-non-loopback] [--no-scope]

Notes:
  - A bound resource.action uses the provider assigned by the network owner. Check loop map for available actions.
  - Directional trust: `loop join` enables outbound calls to the host without exposing your local targets back. Use `loop allow <peer> --only <name>` to give an exact target.
  - Default-deny: peers access ONLY exposed targets. Use `loop expose shell` + `loop allow <peer> --all` for trusted full access.
  - Long-lived stdio streams: `loop expose pipe` + `loop pipe` bridges raw stdin/stdout across NAT with no byte cap or timeout (ideal for stdio MCP, LSP, or stream tools).
  - Use loop mcp --agent <name> to run with a separate Loop identity.
  - Owner MCP clients can run programs and grant access by default. Use loop mcp --review to require approval.
  - Your Loop shares personal tools with your trusted devices. Use loop network invite <name> for your own devices.
  - Your Agents act through a device or use a separate identity (loop mcp --agent <name>) with manual grants.
  - Other Loop gets only the tools you choose. Use loop invite (or loop network invite <name> --directory for Bind routes), then loop allow <peer> --only <name>.
  - Portable folder scopes: `.loop.json` filters which peers/targets callers in a folder see and call.
"
}

/// Parses optional leading global flags (`--dir`, `--json`) before the subcommand.
fn split_leading_flags<'a>(raw: &'a [String], json: &mut bool) -> Result<(PathBuf, &'a [String])> {
    let mut data_dir = default_data_dir();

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
                *json = true;
                i += 1;
            }
            other if other.starts_with("--dir=") => {
                data_dir = PathBuf::from(&other["--dir=".len()..]);
                i += 1;
            }
            _ => break,
        }
    }
    Ok((data_dir, &raw[i..]))
}

/// Extracts trailing/interspersed `--dir` and `--json` flags for non-`run` subcommands,
/// stopping at `--`.
fn split_subcommand_global_flags(
    initial_dir: PathBuf,
    json: &mut bool,
    raw: &[String],
) -> Result<(PathBuf, Vec<String>)> {
    let mut data_dir = initial_dir;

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
            *json = true;
            i += 1;
            continue;
        }
        rest.push(a.clone());
        i += 1;
    }
    Ok((data_dir, rest))
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedRunArgs {
    data_dir: PathBuf,
    json: bool,
    no_scope: bool,
    target: String,
    cmd_args: Vec<String>,
    operation_id: Option<String>,
    capture_stdin: bool,
}

/// Parses `loop run` arguments accurately without stealing target command flags:
/// - If `--` is present, everything before `--` is Loop options (`--dir`, `--json`, `--no-scope`,
///   `<target>`), and everything after `--` is forwarded verbatim.
/// - Without `--`, Loop flags are accepted before `<target>` and immediately after `<target>`
///   until the first command argument begins; all remaining args are forwarded verbatim.
fn parse_run_args(initial_dir: PathBuf, json: &mut bool, raw: &[String]) -> Result<ParsedRunArgs> {
    let mut data_dir = initial_dir;
    let mut no_scope = false;
    let mut target = None;
    let mut operation_id = None;
    let mut capture_stdin = false;
    let separator = raw.iter().position(|a| a == "--");
    let options = &raw[..separator.unwrap_or(raw.len())];
    let mut forwarded = separator.map_or(&[][..], |i| &raw[i + 1..]);
    // Keep scanning Loop options after a malformed flag so errors honor --json.
    let mut error = None;
    let mut i = 0;
    while i < options.len() {
        match options[i].as_str() {
            "--stdin" if target.is_none() => capture_stdin = true,
            "--operation-id" if target.is_none() => {
                if operation_id.is_some() {
                    error.get_or_insert_with(|| anyhow!("Use only one operation ID"));
                }
                operation_id = Some(next_val(options, &mut i, "--operation-id")?.to_owned());
                continue;
            }
            "--dir" => {
                data_dir = PathBuf::from(next_val(options, &mut i, "--dir")?);
                continue;
            }
            s if s.starts_with("--dir=") => data_dir = PathBuf::from(&s["--dir=".len()..]),
            "--json" => *json = true,
            "--no-scope" => no_scope = true,
            _ if separator.is_none() && target.is_some() => {
                forwarded = &raw[i..];
                break;
            }
            flag if flag.starts_with('-') => {
                error.get_or_insert_with(|| anyhow!("Unknown option for `loop run`: {flag}"));
            }
            pos if target.is_none() => target = Some(pos.to_owned()),
            pos => {
                error.get_or_insert_with(|| {
                    anyhow!(
                        "Unexpected argument \"{pos}\" before `--` (pass command args after `--`)"
                    )
                });
            }
        }
        i += 1;
    }
    if let Some(err) = error {
        return Err(err);
    }
    let target = target.ok_or_else(|| anyhow!("Usage: loop run <target> [-- <args...>]"))?;
    anyhow::ensure!(
        !capture_stdin || operation_id.is_some(),
        "Use --stdin with --operation-id. Ordinary runs already forward piped input."
    );
    Ok(ParsedRunArgs {
        data_dir,
        json: *json,
        no_scope,
        target,
        cmd_args: forwarded.to_vec(),
        operation_id,
        capture_stdin,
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

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("__private_worker") => {
            loop_pipe::task_runner::worker(&args.next().unwrap_or_default());
        }
        Some("__sandbox_exec") => {
            loop_pipe::task_runner::sandbox_exec(args);
        }
        _ => {}
    }
    runtime_main()
}

#[tokio::main]
async fn runtime_main() -> ExitCode {
    let mut json_errors = false;
    match run_cli(&mut json_errors).await {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(err) => {
            if json_errors {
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

// Keep manifest, directory, --discover, and fixed-command forms on the native path.
fn named_integration(args: &[String]) -> bool {
    let Some(name) = args.first() else {
        return false;
    };
    if name == "--plan" {
        return true;
    }
    if name.starts_with('-') || name.contains('/') || name.starts_with("github:") {
        return false;
    }
    match args.get(1) {
        Some(flag) => {
            !flag.starts_with('-')
                || matches!(
                    flag.as_str(),
                    "--from"
                        | "--connection"
                        | "--only"
                        | "--all-tools"
                        | "--review"
                        | "--digest"
                        | "--allow-writes"
                        | "--memory-dir"
                        | "--skills-dir"
                        | "--plan"
                )
        }
        None => !name.ends_with(".json") && !Path::new(name).exists(),
    }
}

async fn run_cli(json_errors: &mut bool) -> Result<i32> {
    let mut argv = std::env::args();
    let program = argv.next().unwrap_or_default();
    let mut raw: Vec<String> = argv.collect();
    match Path::new(&program).file_name().and_then(|n| n.to_str()) {
        Some("loop-ui") => raw.insert(0, "ui".into()),
        Some("loop-mcp") => raw.insert(0, "mcp".into()),
        _ => {}
    }
    let (lead_dir, after_lead) = split_leading_flags(&raw, json_errors)?;
    let lead_json = *json_errors;
    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if after_lead.is_empty() && interactive && !lead_json {
        return dashboard::run(lead_dir, &[], interactive).await;
    }
    if after_lead.is_empty() || matches!(after_lead[0].as_str(), "help" | "-h" | "--help") {
        show_help(after_lead.get(1).map(String::as_str))?;
        return Ok(0);
    }
    if matches!(after_lead[0].as_str(), "-v" | "--version" | "version") {
        println!("loop {VERSION}");
        return Ok(0);
    }

    let sub = after_lead[0].to_lowercase();
    let sub_raw = &after_lead[1..];

    if !matches!(sub.as_str(), "ui" | "mcp")
        && sub_raw
            .first()
            .is_some_and(|s| matches!(s.as_str(), "--help" | "-h"))
    {
        show_help(Some(&sub))?;
        return Ok(0);
    }
    if matches!(sub.as_str(), "run" | "call") {
        let parsed = parse_run_args(lead_dir, json_errors, sub_raw)?;
        if let Some(id) = parsed.operation_id {
            return workflows::tracked(
                &parsed.data_dir,
                DaemonRequest::Run {
                    operation_id: None,
                    target: parsed.target,
                    args: parsed.cmd_args,
                    cwd: current_cwd_string(),
                    no_scope: parsed.no_scope,
                },
                id,
                parsed.json,
                parsed.capture_stdin,
            )
            .await;
        }
        let pipe_stdin = !std::io::stdin().is_terminal();
        let (code, maybe_json) = run_streaming(
            &parsed.data_dir,
            &DaemonRequest::Run {
                operation_id: None,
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

    let mut json = lead_json;
    let flags = split_subcommand_global_flags(lead_dir, &mut json, sub_raw);
    *json_errors = json && !matches!(sub.as_str(), "mcp" | "ui");
    let (data_dir, args) = flags?;

    if sub == "login" {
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
                    run(path.as_os_str()).context(
                        "Install the Loop account companion (loop-cloud) to sign in. Local pairing still works with loop join.",
                    )?
                } else {
                    return Err(err).context(
                        "Install the Loop account companion (loop-cloud) to sign in. Local pairing still works with loop join.",
                    );
                }
            }
            Err(err) => {
                return Err(err).context(
                    "Install the Loop account companion (loop-cloud) to sign in. Local pairing still works with loop join.",
                );
            }
        };
        return Ok(status.code().unwrap_or(1));
    }

    if sub == "add" && (args.is_empty() || args == ["--guided"]) && !json {
        anyhow::ensure!(
            interactive || !args.is_empty(),
            "Use loop add --guided for scripted input, or loop add --help"
        );
        return guided::run(&data_dir).await;
    }
    if sub == "web" {
        let source = include_str!("../apps/console/server.py")
            .replace(
                "from loop_client import Owner",
                include_str!("../sdk/python/loop_client.py"),
            )
            .replace(
                "from loop_cloud import Cloud",
                include_str!("../sdk/python/loop_cloud.py"),
            );
        let mut command = std::process::Command::new("python3");
        command
            .args(["-I", "-S", "-B", "-c", &source])
            .args(&args)
            .env(
                "LOOP_SOCKET",
                loop_pipe::client::control_socket_path(&data_dir)?,
            )
            .env("LOOP_WORKFLOW_BIN", std::env::current_exe()?)
            .env("LOOP_DIR", std::path::absolute(&data_dir)?)
            .env(
                "LOOP_CONSOLE_INDEX",
                include_str!("../apps/console/index.html"),
            )
            .env(
                "LOOP_CONSOLE_CSS",
                include_str!("../apps/console/style.css"),
            )
            .env("LOOP_CONSOLE_JS", include_str!("../apps/console/app.js"));
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            return Err(command.exec()).context("This dashboard requires Python 3.10+");
        }
        #[cfg(not(unix))]
        return Ok(command.status()?.code().unwrap_or(1));
    }
    if sub == "outbox" {
        let cwd = current_cwd_string().context("Workspace unavailable")?;
        let action = loop_pipe::outbox::parse(&args, cwd)?;
        let DaemonData::Report { report } =
            rpc_call(&data_dir, &DaemonRequest::Outbox { action }).await?
        else {
            anyhow::bail!("Update and restart the local daemon")
        };
        print_json(&report);
        return Ok(0);
    }
    if sub == "home" {
        use loop_pipe::home;
        let cwd = current_cwd_string().context("Workspace unavailable")?;
        let report = match args.as_slice() {
            [] => home::report(&data_dir, Some(cwd), None, None).await?,
            [flag, name] if flag == "--name" => {
                home::report(&data_dir, Some(cwd), None, Some(name)).await?
            }
            [flag] if flag == "--export" => {
                print_json(&home::export(&data_dir, &cwd).await?);
                return Ok(0);
            }
            [flag, path] if flag == "--import" => {
                home::import(&data_dir, &cwd, Path::new(path)).await?
            }
            _ => anyhow::bail!("Use loop home --help"),
        };
        if json {
            print_json(&report);
        } else {
            println!("{}", loop_pipe::home::render(&report));
        }
        return Ok(0);
    }
    if sub == "requests" {
        use std::io::Read;
        let last = args.last().map(String::as_str);
        let limit = match (args.first().map(String::as_str), last) {
            (Some("reply"), Some("--stdin")) => 16_384,
            (Some("submit" | "fulfill"), Some("--json-stdin")) => loop_pipe::contract::MAX_INPUT,
            (Some("submit" | "fulfill"), Some("--stdin")) => 4_096,
            _ => 0,
        };
        let input = if limit > 0 {
            let mut text = String::new();
            std::io::stdin()
                .take(limit as u64 + 1)
                .read_to_string(&mut text)?;
            anyhow::ensure!(text.len() <= limit, "Input exceeds {limit} bytes");
            Some(text)
        } else {
            None
        };
        let action = loop_pipe::requests::parse(
            &args,
            current_cwd_string().context("Workspace unavailable")?,
            input,
        )?;
        let report = loop_pipe::requests::call(&data_dir, action).await?;
        if json {
            print_json(&report);
        } else {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        return Ok(0);
    }
    if matches!(sub.as_str(), "contacts" | "share") {
        let report = sharing::run(&data_dir, &sub, &args).await?;
        if json || sub == "contacts" {
            print_json(&report);
        } else {
            sharing::print_plan(&report);
        }
        return Ok(0);
    }
    // Optional integration helpers run outside the daemon.
    let adoption = sub == "add" && named_integration(&args);
    let helper = match sub.as_str() {
        "inventory" => Some(include_str!("../skills/loop/scripts/inventory.py")),
        "add" if adoption => Some(include_str!("../skills/loop/scripts/adopt.py")),
        "add" if args.first().is_some_and(|s| s.starts_with("github:")) => {
            Some(include_str!("../skills/loop/scripts/packages.py"))
        }
        "extension"
            if args
                .first()
                .is_some_and(|s| matches!(s.as_str(), "find" | "create")) =>
        {
            Some(include_str!("../skills/loop/scripts/packages.py"))
        }
        _ => None,
    };
    if let Some(script) = helper {
        let mut cmd = std::process::Command::new("python3");
        cmd.args(["-I", "-S", "-B", "-c", script])
            .env("LOOP_WORKFLOW_BIN", std::env::current_exe()?)
            .env("LOOP_DIR", std::path::absolute(&data_dir)?);
        if adoption {
            cmd.env(
                "LOOP_MCP_BRIDGE",
                include_str!("../skills/loop/scripts/mcp_bridge.py"),
            );
            if args.iter().any(|a| {
                matches!(a.as_str(), "--memory-dir" | "--skills-dir")
                    || a.starts_with("--memory-dir=")
                    || a.starts_with("--skills-dir=")
            }) {
                // Use the same reviewed sources in a standalone binary and checkout.
                cmd.env(
                    "LOOP_PROVIDER_ASSETS",
                    serde_json::json!({
                        "loop_provider.py": include_str!("../sdk/python/loop_provider.py"),
                        "memory.py": include_str!("../examples/providers/memory_folder.py"),
                        "skills.py": include_str!("../examples/providers/skills.py"),
                        "classes.json": include_str!("../protocol/classes.json"),
                    })
                    .to_string(),
                );
            } else {
                cmd.env_remove("LOOP_PROVIDER_ASSETS");
            }
        }
        if sub != "inventory" {
            cmd.arg(&sub);
        }
        let code = cmd
            .args(&args)
            .status()
            .context("This optional workflow requires Python 3.10+")?;
        return Ok(code.code().unwrap_or(1));
    }
    match sub.as_str() {
        "task" => {
            let report = loop_pipe::task::cli(&data_dir, &args).await?;
            print_json(&report);
            Ok(i32::from(
                args.first().is_some_and(|op| op == "release") && report["state"] != "succeeded",
            ))
        }
        "owner" => {
            print_json(&loop_pipe::owner::cli(&data_dir, &args)?);
            Ok(0)
        }
        "extension" => {
            loop_pipe::extensions::run(&data_dir, &args, json).await?;
            Ok(0)
        }
        "target" if args.first().is_none_or(|a| a != "remove") => {
            workflows::run(&data_dir, &sub, &args, json).await
        }
        "profile" | "invoke" | "add" | "describe" | "verify" | "doctor" | "access" | "submit"
        | "receipt" | "job" | "jobs" | "cancel" => {
            workflows::run(&data_dir, &sub, &args, json).await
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
                    println!("No pending requests.");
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
                    "CLI {VERSION} · daemon {}",
                    status
                        .build
                        .as_ref()
                        .map_or("unknown", |b| b.version.as_str())
                );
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
                ["create", "--manual"] => Action::CreateManual,
                ["personal"] => Action::Personal,
                ["bind", resource, peer, "--ttl-secs", ttl] => Action::Bind {
                    resource: resource.to_string(), peer: peer.to_string(), ttl_secs: ttl.parse().context("Invalid Bind lifetime")?
                },
                ["unbind", resource] => Action::Unbind { resource: resource.to_string() },
                ["status"] | [] => Action::Status,
                ["invite", name] => Action::Invite {
                    name: name.to_string(),
                    directory: false,
                },
                ["invite", name, "--directory"] | ["invite", "--directory", name]
                    if *name != "--directory" =>
                {
                    Action::Invite {
                        name: name.to_string(),
                        directory: true,
                    }
                }
                ["join", ticket]
                | ["join", ticket, "--no-relay"]
                | ["join", "--no-relay", ticket]
                    if *ticket != "--no-relay" =>
                {
                    start_daemon_background(
                        &data_dir,
                        None,
                        env_relay_url().as_deref(),
                        words.len() == 3,
                    )
                    .await?;
                    Action::Join {
                        ticket: loop_pipe::network::invite_ticket(ticket).to_owned(),
                    }
                }
                ["share", targets] => Action::Share {
                    targets: targets.split(',').map(|t| t.trim().to_owned()).collect(),
                },
                ["unshare"] => Action::Share { targets: vec![] },
                ["transfer",peer]=>Action::Transfer{peer:peer.to_string()},
                ["leave"]=>Action::Leave,
                ["recover"]=>Action::Recover,
                ["remove", peer] => Action::Remove { peer: peer.to_string() },
                _ => return Err(anyhow!("Usage: loop network create [--manual] | status | personal | bind <resource> <local|peer> --ttl-secs N | unbind <resource> | invite <name> [--directory] | join <ticket> [--no-relay] | share <targets> | unshare | remove <peer> | transfer <peer> | leave | recover")),
            };
            match rpc_call(&data_dir, &DaemonRequest::Network { action }).await? {
                DaemonData::Report { report } if json => print_json(&report),
                DaemonData::Report { report } => {
                    println!("{}", report["message"].as_str().unwrap_or_default())
                }
                DaemonData::Network(n) if json => print_json(&n),
                DaemonData::Network(n) => {
                    println!(
                        "Network revision {}. {}: {}",
                        n.revision,
                        if n.personal {
                            "Your Loop · automatically shared tools"
                        } else {
                            "Your Loop · manual sharing"
                        },
                        if n.shared.is_empty() {
                            "nothing".to_string()
                        } else {
                            n.shared.join(", ")
                        }
                    );
                    for (resource, rule) in &n.bindings {
                        match &rule.provider {
                            Some(key) if rule.expires_at > loop_pipe::identity::now_unix_secs() => {
                                println!(
                                    "  {resource}.* bound to {key} until {} (Unix time)",
                                    rule.expires_at
                                )
                            }
                            _ => println!("  {resource}.* reserved, no active provider"),
                        }
                    }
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
                        let role = if id == n.owner {
                            " [owner]"
                        } else if n.directory_members.contains(&id) {
                            " [directory · Other Loop]"
                        } else {
                            ""
                        };
                        println!("  {name} ({id}){role}");
                    }
                }
                DaemonData::Invite(mut i) => {
                    if i.join_link.is_none() || std::env::var_os("LOOP_CONNECT_SITE").is_some() {
                        i.join_link = Some(loop_pipe::network::invite_link(&i.ticket));
                    }
                    if json {
                        print_json(&i);
                    } else {
                        let directory = loop_pipe::network::decode_network_invite(&i.ticket)
                            .is_ok_and(|t| loop_pipe::network::is_directory_invite(&t));
                        if directory {
                            println!("Directory and Bind invite (Other Loop). No tools are shared automatically.");
                        } else if i.auto_allow {
                            println!("For your own trusted devices only. Joining shares personal tools automatically; manual tools require explicit grants.");
                        }
                        println!(
                            "Open on the other computer (private, one use, 1 hour):\n  {}\nOr paste the link into Loop Connect → Open invite.",
                            i.join_link.as_deref().unwrap_or(&i.ticket)
                        );
                    }
                }
                _ => return Err(anyhow!("Unexpected network response")),
            }
            Ok(0)
        }

        "invite" => {
            let mut link = false;
            let mut ttl_hours: u64 = 24;
            let mut max_uses: u32 = 1;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--link" => {
                        link = true;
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
                    auto_allow: false,
                },
            )
            .await?
            else {
                return Err(anyhow!("Unexpected daemon reply for invite"));
            };
            if json {
                print_json(&inv);
            } else if link {
                println!(
                    "{}",
                    inv.join_link
                        .context("Update the daemon to enable invitation links")?
                );
            } else {
                println!("Run this on the other computer:");
                println!("  {}", inv.join_command);
                println!("\nThen approve it here with `loop peers` and `loop allow <deviceId> --only <target>`.");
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
                    other if other.starts_with('-') && other != "-" => {
                        return Err(anyhow!("Unknown option for `loop join`: {other}"))
                    }
                    "-" if ticket.is_none() => {
                        let mut value = String::new();
                        std::io::stdin().read_line(&mut value)?;
                        ticket = Some(value.trim().to_owned());
                        i += 1;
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
                        "Ask the host owner to run loop allow {} --only <target>",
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
                println!("Open Loop and press i for Your Loop or g for Other Loop.");
            } else {
                let mut peers = reply.peers;
                peers.sort_by_key(|p| p.loop_side);
                let mut previous = None;
                for p in &peers {
                    if previous != Some(p.loop_side) {
                        println!("{}", p.loop_side.label());
                        previous = Some(p.loop_side);
                    }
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
            let mut reviewed_epoch = None;
            let mut peer: Option<String> = None;
            let mut only: Option<Vec<String>> = None;
            let mut all = false;
            let mut ttl_secs = None;
            let mut max_uses = None;
            let mut approval_required = false;
            let mut keep = false;
            let mut delegatable = false;
            let mut from = None;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--if-revision" => {
                        reviewed_epoch = Some(next_val(&args, &mut i, "--if-revision")?.parse()?);
                    }
                    "--ttl-secs" => {
                        ttl_secs = Some(next_val(&args, &mut i, "--ttl-secs")?.parse()?)
                    }
                    "--max-uses" => {
                        max_uses = Some(next_val(&args, &mut i, "--max-uses")?.parse()?)
                    }
                    "--delegatable" => {
                        delegatable = true;
                        i += 1;
                    }
                    "--from" => {
                        from = Some(next_val(&args, &mut i, "--from")?.to_owned());
                    }
                    "--keep" => {
                        keep = true;
                        i += 1;
                    }
                    "--approval-required" => {
                        approval_required = true;
                        i += 1;
                    }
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
                peer.ok_or_else(|| anyhow!("Usage: loop allow <peer> --only name1,name2 | --all"))?;
            if let Some(from) = from {
                anyhow::ensure!(
                    !all && !keep
                        && !delegatable
                        && !approval_required
                        && reviewed_epoch.is_none()
                        && only.is_none()
                        && from.contains('/'),
                    "Use --from provider/name with --max-uses and optional --ttl-secs"
                );
                let uses = max_uses.context("Specify --max-uses for the recipient")?;
                let DaemonData::Report { report } = rpc_call(
                    &data_dir,
                    &DaemonRequest::Delegate {
                        recipient: peer.clone(),
                        from: from.clone(),
                        uses,
                        ttl_secs,
                        cwd: current_cwd_string(),
                    },
                )
                .await?
                else {
                    return Err(anyhow!("Unexpected delegation response"));
                };
                if json {
                    print_json(&report);
                } else {
                    println!("Transferred {uses} uses of {from} to {peer}.");
                }
                return Ok(0);
            }
            let DaemonData::Allow(reply) = rpc_call(
                &data_dir,
                &DaemonRequest::Allow {
                    peer,
                    only,
                    all,
                    ttl_secs,
                    max_uses,
                    approval_required,
                    reviewed_epoch,
                    delegatable,
                    keep,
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
                    " (trusted device, commands run as your OS account)"
                } else if all {
                    " (all current targets, no shell)"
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

        "unexpose" | "target" => {
            let args = if sub == "target" {
                &args[1..]
            } else {
                &args[..]
            };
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
                let mut body = serde_json::to_value(&map)?;
                body["source"] = "loop-core".into();
                print_json(&body);
            } else {
                println!("Loop Core");
                let mut machines = map.machines;
                machines.sort_by_key(|m| m.loop_side);
                let mut previous = None;
                for m in &machines {
                    if previous != Some(m.loop_side) {
                        println!("{}", m.loop_side.label());
                        previous = Some(m.loop_side);
                    }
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
                        let label = if t.resource.is_some() {
                            format!("{}  via {}", t.capability.id, t.machine)
                        } else {
                            t.target.clone()
                        };
                        let label = match &t.capability.class {
                            Some(class) => format!("{label}  ({class})"),
                            None => label,
                        };
                        println!(
                            "  {}  [{} · {}]  {}",
                            label,
                            t.kind,
                            loop_pipe::capability::boundary(&t.kind, t.allow_args),
                            t.summary
                        );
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
                    let mode = t
                        .share_mode
                        .map_or("manual", loop_pipe::capability::ShareMode::as_str);
                    println!(
                        "  {}  [{} · {} · {}]  {}",
                        t.name,
                        t.kind,
                        mode,
                        loop_pipe::capability::boundary(&t.kind, t.allow_args),
                        t.summary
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
            let mut description = String::new();
            let mut share_mode: Option<loop_pipe::capability::ShareMode> = None;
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
                    "--allow-args" => {
                        allow_args = true;
                        i += 1;
                    }
                    "--no-args" => {
                        allow_args = false;
                        i += 1;
                    }
                    "--personal" => {
                        anyhow::ensure!(
                            share_mode != Some(loop_pipe::capability::ShareMode::Manual),
                            "Cannot combine --personal and --manual"
                        );
                        share_mode = Some(loop_pipe::capability::ShareMode::Personal);
                        i += 1;
                    }
                    "--manual" => {
                        anyhow::ensure!(
                            share_mode != Some(loop_pipe::capability::ShareMode::Personal),
                            "Cannot combine --personal and --manual"
                        );
                        share_mode = Some(loop_pipe::capability::ShareMode::Manual);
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
                    share_mode,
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
            let mut share_mode: Option<loop_pipe::capability::ShareMode> = None;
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
                    "--personal" => {
                        anyhow::ensure!(
                            share_mode != Some(loop_pipe::capability::ShareMode::Manual),
                            "Cannot combine --personal and --manual"
                        );
                        share_mode = Some(loop_pipe::capability::ShareMode::Personal);
                        i += 1;
                    }
                    "--manual" => {
                        anyhow::ensure!(
                            share_mode != Some(loop_pipe::capability::ShareMode::Personal),
                            "Cannot combine --personal and --manual"
                        );
                        share_mode = Some(loop_pipe::capability::ShareMode::Manual);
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
                    share_mode,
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
            let mut share_mode: Option<loop_pipe::capability::ShareMode> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--allow-non-loopback" => {
                        allow_non_loopback = true;
                        i += 1;
                    }
                    "--personal" => {
                        anyhow::ensure!(
                            share_mode != Some(loop_pipe::capability::ShareMode::Manual),
                            "Cannot combine --personal and --manual"
                        );
                        share_mode = Some(loop_pipe::capability::ShareMode::Personal);
                        i += 1;
                    }
                    "--manual" => {
                        anyhow::ensure!(
                            share_mode != Some(loop_pipe::capability::ShareMode::Personal),
                            "Cannot combine --personal and --manual"
                        );
                        share_mode = Some(loop_pipe::capability::ShareMode::Manual);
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
                    share_mode,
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
            let mut share_mode: Option<loop_pipe::capability::ShareMode> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--personal" => {
                        anyhow::ensure!(
                            share_mode != Some(loop_pipe::capability::ShareMode::Manual),
                            "Cannot combine --personal and --manual"
                        );
                        share_mode = Some(loop_pipe::capability::ShareMode::Personal);
                        i += 1;
                    }
                    "--manual" => {
                        anyhow::ensure!(
                            share_mode != Some(loop_pipe::capability::ShareMode::Personal),
                            "Cannot combine --personal and --manual"
                        );
                        share_mode = Some(loop_pipe::capability::ShareMode::Manual);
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
                    share_mode,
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
    fn every_primary_and_receipt_command_has_usage() {
        for name in [
            "up", "down", "status", "network", "invite", "join", "peers", "contacts", "add", "map",
            "run", "share", "access", "revoke", "doctor", "mcp", "job", "jobs", "receipt",
            "cancel", "hooks",
        ] {
            assert!(show_help(Some(name)).is_ok(), "{name}");
        }
    }

    #[test]
    fn integration_names_do_not_intercept_existing_add_forms() {
        for form in [
            &["--discover", "editor"][..],
            &["--check", "example.json"],
            &["github:owner/repo"],
            &["manifest.json"],
            &["./extensions/host"],
            &["src"],
            &["editor", "--desc", "open", "--", "/bin/echo"],
        ] {
            assert!(!named_integration(&vec_s(form)), "{form:?}");
        }
        assert!(named_integration(&vec_s(&["Add Photo to my Loop"])));
        assert!(named_integration(&vec_s(&["notion", "memory", "skills"])));
        assert!(named_integration(&vec_s(&["--plan", "skills"])));
        assert!(named_integration(&vec_s(&[
            "skills",
            "--skills-dir",
            "/tmp/demo"
        ])));
        assert!(named_integration(&vec_s(&["src", "--from", "pi:loop"])));
    }

    #[test]
    fn leading_global_flags_work_before_subcommand() {
        let raw = vec_s(&["--dir", "/tmp/x", "--json", "status"]);
        let mut json = false;
        let (dir, rest) = split_leading_flags(&raw, &mut json).unwrap();
        assert_eq!(dir, PathBuf::from("/tmp/x"));
        assert!(json);
        assert_eq!(rest, &["status"]);
    }

    #[test]
    fn run_errors_keep_loop_json_separate_from_command_args() {
        for (args, expected) in [
            (vec!["--bad", "--json"], true),
            (
                vec!["--operation-id", "a", "--operation-id", "b", "--json"],
                true,
            ),
            (vec!["--bad", "target", "--", "--json"], false),
            (vec!["--bad", "target", "arg", "--json"], false),
            (vec!["--operation-id", "--json"], false),
        ] {
            let mut json = false;
            assert!(parse_run_args(PathBuf::new(), &mut json, &vec_s(&args)).is_err());
            assert_eq!(json, expected, "{args:?}");
        }
    }

    #[test]
    fn parse_run_args_handles_no_scope_and_passthrough() {
        // `--no-scope` after `<target>` (with `--` separator)
        let p = parse_run_args(
            PathBuf::from("/default"),
            &mut false,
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
            &mut false,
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
            &mut false,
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
