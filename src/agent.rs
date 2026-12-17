// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::path::Path;

use super::{help_text, print_json, VERSION};

fn schema(topic: &[&str]) -> Result<Value> {
    let aliased: Vec<&str> = match topic {
        ["ls"] | ["map"] | ["inventory"] | ["search"] => vec!["list"],
        ["rm"] => vec!["remove"],
        ["activity"] => vec!["log"],
        ["service"] => vec!["autostart"],
        ["apps"] => vec!["connections"],
        ["devices"] => vec!["computers"],
        _ => topic.to_vec(),
    };
    let topic = aliased.as_slice();
    let mut commands = std::collections::BTreeMap::<String, Vec<&str>>::new();
    for line in help_text()
        .lines()
        .filter_map(|l| l.strip_prefix("  loop "))
    {
        let mut words = line.split_whitespace();
        let name = words.next().unwrap();
        if name.starts_with('[') {
            continue;
        }
        let key = match name {
            "network" | "agents" => format!("{name} {}", words.next().unwrap()),
            _ => name.to_owned(),
        };
        if topic.is_empty() || key == topic.join(" ") || (topic.len() == 1 && name == topic[0]) {
            commands.entry(key).or_default().push(line);
        }
    }
    if commands.is_empty() {
        bail!("Unknown help topic. Run loop help");
    }
    let entries: Vec<_> = commands.into_iter().map(|(name, usage)| {
        let mut entry = json!({"name":name, "usage":usage});
        match name.as_str() {
            "help" => {
                entry["arguments"] = json!({"command":"optional command name","subcommand":"optional subcommand"});
                entry["example"] = json!("loop help add");
            }
            "schema" => {
                entry["arguments"] = json!({"command":"optional command name","subcommand":"optional subcommand"});
                entry["example"] = json!("loop schema use");
            }
            "version" => {
                entry["example"] = json!("loop --json version");
            }
            "update" => {
                entry["options"] = json!({"--check":"boolean, report availability without installing"});
                entry["example"] = json!("loop --json update --check");
            }
            "login" => {
                entry["options"] = json!({
                    "--origin":"Loop address (https://, or http:// on this computer)",
                    "--device":"sign in with a code that you type in a browser, instead of a browser window on this computer",
                    "--no-open":"show the sign-in link and do not open a browser",
                    "--no-relay":"start Loop without the public secure link servers",
                    "--agents":"optional comma-separated agent names to limit, used with --only or --ttl",
                    "--only":"optional comma-separated actions to allow (or computer/action)",
                    "--ttl":"optional access duration e.g. 30m, 1h, 7d"
                });
                entry["example"] = json!("loop login");
            }
            "account" => {
                entry["example"] = json!("loop --json account status");
                entry["actions"] = json!(["status", "login", "logout"]);
            }
            "logout" => {
                entry["example"] = json!("loop logout");
            }
            "owner" => {
                entry["actions"] = json!(["login", "status", "logout"]);
                entry["options"] = json!({
                    "--no-open":"show the approval link and do not open a browser",
                    "--hub-url":"Loop URL (defaults to LOOP_HUB_URL, saved owner_auth.json, saved `loop login` origin, or https://useloop.sh)"
                });
                entry["example"] = json!("loop owner login");
            }
            "digest" => {
                entry["options"] = json!({
                    "--hub-url":"Loop Hub URL override (defaults to LOOP_HUB_URL, saved owner_auth.json, or saved `loop login` origin)",
                    "--owner-token":"Dedicated owner CLI bearer token (`loop_owner_...`; defaults to LOOP_OWNER_TOKEN or saved owner_auth.json)",
                    "--owner-cookie":"Owner browser session Cookie header (defaults to LOOP_OWNER_COOKIE; for local Loop on 127.0.0.1/localhost you may also set LOOP_OWNER_PASSWORD)"
                });
                entry["example"] = json!("loop --json digest");
            }
            "approvals" => {
                entry["actions"] = json!(["list", "allow <id>", "deny <id>", "allow-all", "deny-all"]);
                entry["options"] = json!({
                    "--hub-url":"Loop Hub URL override (defaults to LOOP_HUB_URL, saved owner_auth.json, or saved `loop login` origin)",
                    "--owner-token":"Dedicated owner CLI bearer token (`loop_owner_...`; defaults to LOOP_OWNER_TOKEN or saved owner_auth.json)",
                    "--owner-cookie":"Owner browser session Cookie header (defaults to LOOP_OWNER_COOKIE; for local Loop on 127.0.0.1/localhost you may also set LOOP_OWNER_PASSWORD)"
                });
                entry["example"] = json!("loop approvals list  |  loop approvals allow apr_123  |  loop approvals allow-all");
            }
            "alerts" => {
                entry["actions"] = json!(["list", "dismiss <id>", "clear"]);
                entry["options"] = json!({
                    "--hub-url":"Loop Hub URL override (defaults to LOOP_HUB_URL, saved owner_auth.json, or saved `loop login` origin)",
                    "--owner-token":"Dedicated owner CLI bearer token (`loop_owner_...`; defaults to LOOP_OWNER_TOKEN or saved owner_auth.json)",
                    "--owner-cookie":"Owner browser session Cookie header (defaults to LOOP_OWNER_COOKIE; for local Loop on 127.0.0.1/localhost you may also set LOOP_OWNER_PASSWORD)"
                });
                entry["example"] = json!("loop alerts list  |  loop alerts dismiss drift_cap1  |  loop alerts clear");
            }
            "policy" => {
                entry["actions"] = json!(["show", "auto", "ask"]);
                entry["options"] = json!({
                    "--include-payments":"with `auto`, also let payments run without asking (set a daily card limit first)",
                    "--hub-url":"Loop Hub URL override (defaults to LOOP_HUB_URL, saved owner_auth.json, or saved `loop login` origin)",
                    "--owner-token":"Dedicated owner CLI bearer token (`loop_owner_...`; defaults to LOOP_OWNER_TOKEN or saved owner_auth.json)",
                    "--owner-cookie":"Owner browser session Cookie header (defaults to LOOP_OWNER_COOKIE; for local Loop on 127.0.0.1/localhost you may also set LOOP_OWNER_PASSWORD)"
                });
                entry["example"] = json!("loop policy show  |  loop policy auto  |  loop policy ask");
            }
            "connections" => {
                entry["aliases"] = json!(["apps"]);
                entry["actions"] = json!(["list", "prune-broken", "sync-all", "delete <id>", "approve <id>", "set <id>", "sync <id>"]);
                entry["options"] = json!({
                    "--broken":"boolean, filter `connections [list]` or `sync-all` to non-ready/broken connections",
                    "--dry-run":"boolean, preview affected connections for `prune-broken` or `sync-all`",
                    "--include-disabled":"boolean, include disabled connections when running `prune-broken`",
                    "--url":"with `set`, repoint the connection to a new https:// URL",
                    "--name":"with `set`, rename the connection",
                    "--enable":"boolean, with `set`, turn the connection on",
                    "--disable":"boolean, with `set`, turn the connection off",
                    "--hub-url":"Loop Hub URL override (defaults to LOOP_HUB_URL, saved owner_auth.json, or saved `loop login` origin)",
                    "--owner-token":"Dedicated owner CLI bearer token (`loop_owner_...`; defaults to LOOP_OWNER_TOKEN or saved owner_auth.json)",
                    "--owner-cookie":"Owner browser session Cookie header (defaults to LOOP_OWNER_COOKIE; for local Loop on 127.0.0.1/localhost you may also set LOOP_OWNER_PASSWORD)"
                });
                entry["example"] = json!("loop connections --broken  |  loop connections sync-all --broken --dry-run  |  loop connections prune-broken --dry-run  |  loop connections sync mcp_123");
            }
            "computers" => {
                entry["aliases"] = json!(["devices"]);
                entry["actions"] = json!(["list", "default <id|none>"]);
                entry["options"] = json!({
                    "--online":"boolean, filter paired computers to online machines",
                    "--offline":"boolean, filter paired computers to offline machines",
                    "--hub-url":"Loop Hub URL override (defaults to LOOP_HUB_URL, saved owner_auth.json, or saved `loop login` origin)",
                    "--owner-token":"Dedicated owner CLI bearer token (`loop_owner_...`; defaults to LOOP_OWNER_TOKEN or saved owner_auth.json)",
                    "--owner-cookie":"Owner browser session Cookie header (defaults to LOOP_OWNER_COOKIE; for local Loop on 127.0.0.1/localhost you may also set LOOP_OWNER_PASSWORD)"
                });
                entry["example"] = json!("loop computers  |  loop computers --online  |  loop computers default dev_123");
            }
            "settings" => {
                entry["actions"] = json!(["show", "set"]);
                entry["options"] = json!({
                    "--tool-mode":"workspace default tool mode for `settings set`: `code_first` or `gateway`",
                    "--auto-provision":"workspace default auto-provision for `settings set`: `on` or `off`",
                    "--shared-api-keys":"workspace shared API keys setting for `settings set`: `on` or `off`",
                    "--draft-first":"workspace draft-first safety setting for `settings set`: `on` or `off`",
                    "--hub-url":"Loop Hub URL override (defaults to LOOP_HUB_URL, saved owner_auth.json, or saved `loop login` origin)",
                    "--owner-token":"Dedicated owner CLI bearer token (`loop_owner_...`; defaults to LOOP_OWNER_TOKEN or saved owner_auth.json)",
                    "--owner-cookie":"Owner browser session Cookie header (defaults to LOOP_OWNER_COOKIE; for local Loop on 127.0.0.1/localhost you may also set LOOP_OWNER_PASSWORD)"
                });
                entry["example"] = json!("loop settings show  |  loop settings set --tool-mode code_first --auto-provision on --shared-api-keys on --draft-first off");
            }
            "setup" => {
                entry["options"] = json!({
                    "--check":"check what is saved and whether you are signed in, without the questions",
                    "--no-relay":"start Loop without the public secure link servers"
                });
                entry["example"] = json!("loop --json setup --check");
            }
            "mcp" => {
                entry["options"] = json!({"--agent":"agent name (default: assistant)"});
                entry["example"] = json!("loop mcp --agent codex");
            }
            "agents list" => {
                entry["options"] = json!({
                    "--hub":"boolean, list cloud agents from Loop Hub (`GET /api/agents`) instead of local profiles",
                    "--hub-url":"Loop Hub URL override (used with `--hub`; defaults to LOOP_HUB_URL, saved owner_auth.json, or saved `loop login` origin)",
                    "--owner-token":"Dedicated owner CLI bearer token (`loop_owner_...`; used with `--hub`)",
                    "--owner-cookie":"Owner browser session Cookie header (used with `--hub`; for local Loop you may also set LOOP_OWNER_PASSWORD)"
                });
                entry["example"] = json!("loop --json agents list  |  loop --json agents list --hub");
            }
            "agents dedupe" => {
                entry["options"] = json!({
                    "--dry-run":"boolean, preview duplicate cloud agents without removing them",
                    "--hub-url":"Loop Hub URL override (defaults to LOOP_HUB_URL, saved owner_auth.json, or saved `loop login` origin)",
                    "--owner-token":"Dedicated owner CLI bearer token (`loop_owner_...`; defaults to LOOP_OWNER_TOKEN or saved owner_auth.json)",
                    "--owner-cookie":"Owner browser session Cookie header (defaults to LOOP_OWNER_COOKIE; for local Loop on 127.0.0.1/localhost you may also set LOOP_OWNER_PASSWORD)"
                });
                entry["example"] = json!("loop agents dedupe --dry-run");
            }
            "agents delete" => {
                entry["arguments"] = json!({"id":"cloud agent ID to delete"});
                entry["options"] = json!({
                    "--hub-url":"Loop Hub URL override (defaults to LOOP_HUB_URL, saved owner_auth.json, or saved `loop login` origin)",
                    "--owner-token":"Dedicated owner CLI bearer token (`loop_owner_...`; defaults to LOOP_OWNER_TOKEN or saved owner_auth.json)",
                    "--owner-cookie":"Owner browser session Cookie header (defaults to LOOP_OWNER_COOKIE; for local Loop on 127.0.0.1/localhost you may also set LOOP_OWNER_PASSWORD)"
                });
                entry["example"] = json!("loop agents delete ag_123");
            }
            "agents set" => {
                entry["arguments"] = json!({"id":"cloud agent ID to update"});
                entry["options"] = json!({
                    "--tool-mode":"agent tool mode: `code_first`, `gateway`, `direct`, or `hybrid`",
                    "--auto-provision":"enable or disable agent auto-provision: `on` or `off`",
                    "--can-manage":"enable or disable agent management capability: `on` or `off`",
                    "--profile":"workspace profile name to assign to the agent",
                    "--hub-url":"Loop Hub URL override (defaults to LOOP_HUB_URL, saved owner_auth.json, or saved `loop login` origin)",
                    "--owner-token":"Dedicated owner CLI bearer token (`loop_owner_...`; defaults to LOOP_OWNER_TOKEN or saved owner_auth.json)",
                    "--owner-cookie":"Owner browser session Cookie header (defaults to LOOP_OWNER_COOKIE; for local Loop on 127.0.0.1/localhost you may also set LOOP_OWNER_PASSWORD)"
                });
                entry["example"] = json!("loop agents set ag_123 --tool-mode code_first --auto-provision on --can-manage on --profile dev");
            }
            "agents config" => {
                entry["arguments"] = json!({"name":"optional agent name (leave out for the default `loop mcp`)"});
                entry["example"] = json!("loop agents config");
            }
            "agents inspect" => {
                entry["arguments"] = json!({"name":"optional agent name (default: assistant)"});
                entry["example"] = json!("loop --json agents inspect codex");
            }
            "agents add" => {
                entry["arguments"] = json!({"name":"lowercase agent name"});
                entry["options"] = json!({
                    "--only":"optional comma-separated app or app:action list to limit this agent to",
                    "--add":"add one or more apps or app:action entries to this agent's current access",
                    "--remove":"remove one or more apps or app:action entries from this agent's current access",
                    "--ttl":"optional expiration duration e.g. 30m, 1h, 7d",
                    "--replace":"replace the access this agent already has"
                });
                entry["example"] = json!("loop agents add claude --only gmail:read_email,studio/git:status --ttl 1h");
            }
            "agents allow" => {
                entry["arguments"] = json!({"name":"lowercase agent name; gives it access to everything in your Loop again"});
                entry["options"] = json!({
                    "--ttl":"optional expiration duration e.g. 30m, 1h, 7d"
                });
                entry["example"] = json!("loop agents allow codex");
            }
            "agents revoke" => {
                entry["arguments"] = json!({"name":"lowercase agent name to block"});
                entry["example"] = json!("loop agents revoke codex");
            }
            "up" => {
                entry["options"] = json!({
                    "--name":"name of this computer (not a reserved name like local or self)",
                    "--foreground":"keep Loop running in this window",
                    "--relay-url":"address of your own secure link server (replaces the public ones)",
                    "--no-relay":"do not use public servers to find other computers (same network only)"
                });
                entry["example"] = json!("loop up --name studio");
            }
            "down" => {
                entry["example"] = json!("loop down");
            }
            "autostart" => {
                entry["arguments"] = json!({"mode":"on | off | status (default: status)"});
                entry["example"] = json!("loop autostart on");
            }
            "log" => {
                entry["options"] = json!({
                    "--tail":"number of recent entries to show (default: 30, max: 2000)",
                    "--app":"filter by app name substring",
                    "--caller":"filter by caller name or device ID substring",
                    "--clear":"boolean, clear the local activity log"
                });
                entry["example"] = json!("loop --json log --tail 20");
            }
            "status" => {
                entry["example"] = json!("loop --json status");
            }
            "doctor" => {
                entry["arguments"] = json!({"peer[/target]":"optional computer, or computer/app, to check"});
                entry["example"] = json!("loop --json doctor studio/git");
            }
            "network create" => {
                entry["example"] = json!("loop network create");
            }
            "network status" => {
                entry["example"] = json!("loop --json network status");
            }
            "network invite" => {
                entry["arguments"] = json!({"name":"name for the computer that joins"});
                entry["example"] = json!("loop network invite studio");
            }
            "network join" => {
                entry["arguments"] = json!({"ticket":"loopnet1_ invite code from the person who owns the network"});
                entry["options"] = json!({
                    "--name":"optional name for this computer (used if Loop has to start)",
                    "--relay-url":"address of your own secure link server",
                    "--no-relay":"do not use public servers (used if Loop has to start)"
                });
                entry["example"] = json!("loop network join loopnet1_...");
            }
            "network share" => {
                entry["arguments"] = json!({"targets":"comma-separated names of apps to share (or --all)"});
                entry["options"] = json!({"--all":"give access to all apps, including full access to this computer"});
                entry["example"] = json!("loop network share git,docker");
            }
            "network unshare" => {
                entry["example"] = json!("loop network unshare");
            }
            "network remove" => {
                entry["arguments"] = json!({"peer":"computer name or ID to remove from the whole network"});
                entry["example"] = json!("loop network remove old-laptop");
            }
            "network transfer" => {
                entry["arguments"] = json!({"peer":"computer name or ID that becomes the new owner"});
                entry["example"] = json!("loop network transfer studio");
            }
            "network leave" => {
                entry["example"] = json!("loop network leave");
            }
            "network recover" => {
                entry["example"] = json!("loop network recover");
            }
            "invite" => {
                entry["options"] = json!({
                    "--auto-allow":"boolean, allow the computer when it joins (it starts with Selected: nothing until you pass --only or --all)",
                    "--only":"comma-separated apps or app:action entries to share (e.g. git,gmail:read_email)",
                    "--all":"boolean, full access (In the loop) to everything you add",
                    "--grant-ttl":"how long access lasts, e.g. 30m, 1h, 7d (kept when you run loop allow)",
                    "--ttl":"how long the invite code works, e.g. 10m, 1h, 7d (1m..365d, default: 24h)",
                    "--max-uses":"positive integer (default: 1)"
                });
                entry["example"] = json!("loop invite --auto-allow --only git --grant-ttl 1h");
            }
            "join" => {
                entry["arguments"] = json!({"ticket":"loop1_ invite code from the other computer"});
                entry["options"] = json!({
                    "--name":"name of this computer",
                    "--relay-url":"address of your own secure link server",
                    "--no-relay":"do not use public servers (used if Loop has to start)"
                });
                entry["example"] = json!("loop join loop1_... --name laptop");
            }
            "peers" => {
                entry["example"] = json!("loop --json peers");
            }
            "allow" => {
                entry["arguments"] = json!({"peer":"computer name, ID, or the start of its Loop ID"});
                entry["options"] = json!({
                    "--only":"comma-separated apps or app:action entries (replaces current share)",
                    "--add":"add comma-separated apps or app:action entries to current share",
                    "--remove":"remove comma-separated apps or app:action entries from current share",
                    "--none":"boolean, stop sharing every app but keep the computer in your list (Selected: nothing)",
                    "--all":"boolean, full access (In the loop) to everything you add, including full access to this computer",
                    "--ttl":"duration e.g. 30m, 1h, 2d",
                    "--permanent":"boolean, remove any end date for this access"
                });
                entry["example"] = json!("loop allow laptop --only gmail:read_email,git:status --ttl 1h");
            }
            "revoke" => {
                entry["arguments"] = json!({"peer":"computer name or ID"});
                entry["example"] = json!("loop revoke laptop");
            }
            "forget" => {
                entry["arguments"] = json!({"peer":"name or ID of a computer outside your network, to remove from your list"});
                entry["example"] = json!("loop forget old-host");
            }
            "add" => {
                entry["arguments"] = json!({
                    "name":"app name (for a program, `loop add git` adds the program `git`)",
                    "target":"optional :port, localhost:port, /path.sock, or a program after --"
                });
                entry["options"] = json!({
                    "--mcp":"add an MCP app that runs as a program, so agents can use its actions",
                    "--pipe":"a data stream that stays open (no size limit or time limit)",
                    "--shell":"full access to this computer (only for computers you trust)",
                    "--allow-actions":"comma-separated actions allowed on an MCP app (or first arguments for a command)",
                    "--allow-subcmds":"comma-separated first arguments that are allowed (programs and data streams)",
                    "--no-args":"do not accept arguments (programs)",
                    "--allow-args":"accept arguments (data streams)",
                    "--cwd":"working folder (programs, data streams, full access)",
                    "--env":"comma-separated environment variables to pass on from where Loop runs",
                    "--timeout":"seconds before a run stops (1..3600, programs and full access)",
                    "--allow-non-loopback":"allow an address outside this computer for a service",
                    "--ttl":"how long the app stays, e.g. 30m, 1h, 7d",
                    "--ephemeral":"forget this app when Loop restarts",
                    "--desc":"short description shown in `loop map` and `loop inspect`",
                    "--instructions":"usage guide for agents (inline text or @path/to/guide.md, up to 4000 chars)"
                });
                entry["example"] = json!("loop add ollama :11434  |  loop add git --allow-subcmds status,diff  |  loop add fs --mcp -- npx -y @modelcontextprotocol/server-filesystem /data");
            }
            "list" => {
                entry["arguments"] = json!({"query":"optional search substring"});
                entry["options"] = json!({
                    "--local":"boolean, list only items added on this computer",
                    "--peer":"only this computer (name, ID, or local)"
                });
                entry["example"] = json!("loop --json list");
            }
            "remove" => {
                entry["arguments"] = json!({"name":"name of the app"});
                entry["example"] = json!("loop remove git");
            }
            "use" => {
                entry["arguments"] = json!({"target":"app name (found on any of your computers) or computer/name","args":"optional string[] after --"});
                entry["options"] = json!({
                    "--pty":"boolean (alias -t), open an interactive terminal (programs and full access)",
                    "--dry-run":"boolean, preview parsed arguments offline",
                    "--no-input":"boolean, send no input (programs and full access)",
                    "--timeout":"positive whole number of seconds to wait (programs and full access)",
                    "--operation-id":"1-128 characters; stops the same request from running twice (programs and full access)",
                    "--listen":"address on this computer where a service opens (default: 127.0.0.1:0)",
                    "--allow-non-loopback":"allow an address that other computers can reach"
                });
                entry["example"] = json!("loop use git -- status  |  loop use studio/ollama");
            }
            "search" | "map" | "inventory" => {
                entry["options"] = json!({"--peer":"only this computer (name, ID, or local)"});
                if name != "inventory" {
                    entry["arguments"] = json!({"query":"optional search substring or glob"});
                }
                entry["example"] = json!(format!("loop --json {name} --peer studio"));
            }
            "work" => {
                entry["options"] = json!({"--example":"print a request to list recent shared projects"});
                entry["example"] = json!("loop work --example | loop work");
                entry["stdin"] = crate::work::spec()["inputSchema"].clone();
            }
            "reason" => {
                entry["options"] = json!({"--example":"print a sample case as JSON and exit"});
                entry["example"] = json!("loop reason --example | loop --json reason");
                entry["stdin"] = crate::reason::schema();
            }
            "inspect" => {
                entry["arguments"] = json!({"target":"app name (found on any of your computers) or computer/name"});
                entry["example"] = json!("loop --json inspect git");
            }
            "run" => {
                entry["arguments"] = json!({"cmd":"program and arguments after --"});
                entry["options"] = json!({
                    "--envelope":"path to a strict JSON Autonomous Envelope file (supports Rust snake_case and Cloud camelCase)",
                    "--allow-widen":"boolean, explicitly permit CLI flags to widen a loaded --envelope (narrow-only by default)",
                    "--budget-cents":"maximum cumulative spend ceiling in integer cents (default: 0)",
                    "--allow-host":"allow destination host or wildcard (repeatable)",
                    "--read-only":"boolean, restrict HTTP methods to GET and HEAD and block destructive writes",
                    "--allow-destructive":"boolean, permit HTTP DELETE destructive writes",
                    "--allow-loopback":"boolean, allow loopback upstream destinations (127.0.0.1, localhost, ::1)",
                    "--dlp-pattern":"protected DLP substring/marker blocked from untrusted hosts (repeatable)",
                    "--trusted-dlp-host":"host permitted to receive DLP-tainted payloads (repeatable)",
                    "--service":"require a preset from the parent environment or selected Vault (repeatable)",
                    "--secret-env":"bind host-pinned phantom token from parent env: SVC:ENV_VAR@UPSTREAM_URL (repeatable)",
                    "--secret":"bind host-pinned phantom token inline: SVC:ENV_VAR=VALUE@UPSTREAM_URL (repeatable)",
                    "--clean-env":"boolean, strip child environment down to minimal safe base allowlist",
                    "--sandbox":"boolean, confine child via hardened macOS Seatbelt profile (network, sockets, sensitive paths)",
                    "--fs-write-path":"jail Seatbelt filesystem writes to specified directory path(s) (repeatable)",
                    "--timeout":"positive whole number of seconds before killing the child process group",
                    "--receipt-out":"write redacted JSON FlightReceipt atomically to this path"
                });
                entry["example"] = json!("loop --json run --service anthropic --budget-cents 500 --clean-env --sandbox -- python3 agent.py");
            }
            "wrap" => {
                entry["arguments"] = json!({"cmd":"agent command and arguments (no -- separator required)"});
                entry["options"] = json!({
                    "--max-spend":"maximum cumulative spend ceiling in USD (e.g. 5 or 2.50)",
                    "--budget-cents":"maximum cumulative spend ceiling in integer cents",
                    "--allow-host":"allow additional destination host or wildcard (repeatable)",
                    "--service":"require a preset from the parent environment or selected Vault (repeatable)",
                    "--secret-env":"bind custom host-pinned phantom token from parent env: SVC:ENV_VAR@UPSTREAM_URL (repeatable)",
                    "--no-auto":"boolean, disable automatic shielding of detected SERVICE_PRESETS keys in parent env",
                    "--read-only":"boolean, restrict HTTP methods to GET and HEAD and block destructive writes",
                    "--allow-destructive":"boolean, permit HTTP DELETE destructive writes",
                    "--allow-loopback":"boolean, allow loopback upstream destinations (127.0.0.1, localhost, ::1)",
                    "--dlp-pattern":"protected DLP substring/marker blocked from untrusted hosts (repeatable)",
                    "--trusted-dlp-host":"host permitted to receive DLP-tainted payloads (repeatable)",
                    "--fs-write-path":"jail Seatbelt filesystem writes to specified directory path(s) (repeatable)",
                    "--clean-env":"boolean, strip child environment down to minimal safe base allowlist",
                    "--sandbox":"boolean, confine child via hardened macOS Seatbelt profile (network, sockets, sensitive paths)",
                    "--timeout":"positive whole number of seconds before killing the child process group",
                    "--receipt-out":"write redacted JSON FlightReceipt atomically to this path"
                });
                entry["example"] = json!("loop wrap --from-vault openai,stripe --max-spend 5 -- claude");
                entry["daemon"] = json!({
                    "LOOP_DAEMON_ONLINE":"1 when Core responds",
                    "LOOP_DEVICE_NAME":"local device name",
                    "LOOP_DAEMON_TARGETS":"JSON array of online computer/target names"
                });
            }
            _ => {}
        }
        if matches!(name.as_str(), "wrap" | "run") {
            entry["options"]["--from-vault"] = json!("bind all eligible Vault keys or a comma-separated list before --. Explicit CLI bindings take precedence over Vault entries, then automatic environment detection");
            entry["options"]["--vault-key"] = json!("select an exact Vault key by name (repeatable)");
            entry["options"]["--vault-dir"] = json!("Vault directory override (defaults to LOOP_HUB_DATA or the platform Loop Hub data directory)");
            entry["options"]["--from-hub"] = json!("discover authorized OAuth and Vault bindings from Loop Hub (automatically uses saved `loop login` session when --hub-url/--hub-token are omitted)");
            entry["options"]["--hub-url"] = json!("Loop Hub URL override (defaults to LOOP_HUB_URL or saved `loop login` session)");
            entry["options"]["--hub-token"] = json!("Loop Hub bearer token override (defaults to LOOP_HUB_TOKEN or saved `loop login` session)");
            entry["options"]["--approval-timeout"] = json!("seconds to wait for wire approval decisions from Loop Hub (default: 300)");
        }
        entry
    }).collect();
    Ok(
        json!({"schemaVersion":1,"version":VERSION,"globalOptions":{"--dir":"path","--json":"boolean"},"commands":entries}),
    )
}

pub fn help(args: &[String], json_mode: bool) -> Result<bool> {
    let words: Vec<_> = args
        .iter()
        .take_while(|s| *s != "--")
        .map(String::as_str)
        .collect();
    let (topic, machine) = match words.as_slice() {
        [] if args.is_empty() => (&[][..], json_mode),
        ["schema" | "help", "-h" | "--help"] => (&words[..1], json_mode),
        ["schema", rest @ ..] => (rest, true),
        ["help" | "--help" | "-h", rest @ ..] => (rest, json_mode),
        _ => {
            let Some(i) = words.iter().position(|w| matches!(*w, "-h" | "--help")) else {
                return Ok(false);
            };
            let n = if matches!(words[0], "network" | "agents") && i > 1 {
                2
            } else {
                1
            };
            (&words[..n], json_mode)
        }
    };
    if machine {
        print_json(&schema(topic)?);
    } else if topic.is_empty() {
        println!("{}", help_text());
    } else {
        let doc = schema(topic)?;
        let entries = doc["commands"].as_array().unwrap();
        let show_details = entries.len() == 1;
        for command in entries {
            for usage in command["usage"].as_array().unwrap() {
                println!("  loop {}", usage.as_str().unwrap());
            }
            if show_details {
                if let Some(opts) = command["options"].as_object() {
                    if !opts.is_empty() {
                        println!("Options:");
                        for (k, v) in opts {
                            println!("  {k:<22} {}", v.as_str().unwrap_or_default());
                        }
                    }
                }
            }
            if let Some(example) = command["example"].as_str() {
                println!("Example: {example}");
            }
        }
        println!("Global options: --dir <path> --json");
        if topic == ["work"] {
            println!("Read one JSON request on stdin. Start with recall and use the returned revision on changes. See loop schema work.");
        }
        if topic == ["reason"] {
            println!("Read one JSON case (up to 64 KiB) on stdin. Choose the next check without running it. See loop schema reason for the fields.");
            println!("Add observations with check, result (yes, no or unknown) and source. Subtract spent cost from budget before resubmitting.");
        }
        if topic == ["update"] {
            println!("Install the latest stable GitHub release for installer-managed copies. --check only reports availability. Homebrew users should run brew upgrade mattsegura/tap/loop.");
        }
        if topic == ["use"] {
            println!("Dry runs only parse arguments. --no-input sends EOF. A timeout stops waiting and the outcome may be unknown. An operation ID stops the same request from running twice in this data folder, even after a failure. It does not show the earlier result again.");
        }
    }
    Ok(true)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RunOptions {
    pub pty: bool,
    pub dry_run: bool,
    pub no_input: bool,
    pub timeout: Option<u32>,
    pub operation_id: Option<String>,
}

impl RunOptions {
    pub fn parse(&mut self, args: &[String], i: &mut usize) -> Result<bool> {
        match args[*i].as_str() {
            "--pty" | "-t" => self.pty = true,
            "--dry-run" => self.dry_run = true,
            "--no-input" => self.no_input = true,
            "--timeout" => {
                let value = super::next_val(args, i, "--timeout")?;
                self.timeout =
                    Some(
                        value.parse().ok().filter(|n| *n > 0).ok_or_else(|| {
                            anyhow!("--timeout requires positive integer seconds")
                        })?,
                    );
                return Ok(true);
            }
            "--operation-id" => {
                let id = super::next_val(args, i, "--operation-id")?;
                if id.is_empty()
                    || id.len() > 128
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
                {
                    bail!("--operation-id requires 1-128 ASCII letters, digits, dots, underscores or hyphens");
                }
                self.operation_id = Some(id.to_owned());
                return Ok(true);
            }
            _ => return Ok(false),
        }
        *i += 1;
        Ok(true)
    }
}

pub fn reserve(dir: &Path, id: &str) -> Result<()> {
    let operations = dir.join("operations");
    if !dir.is_dir() {
        bail!("Loop data directory unavailable. Check loop status");
    }
    loop_pipe::sys::ensure_private_dir(&operations)?;
    let path = operations.join(loop_pipe::identity::sha256_hex(id.as_bytes()));
    match std::fs::File::create_new(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => bail!("Operation ID already used. Check what happened the first time before you send another request"),
        Err(e) => Err(e.into()),
    }
}

pub fn error(err: &anyhow::Error) -> Value {
    let message = format!("{err:#}");
    let (code, hint) = if message.starts_with("Update failed") {
        (
            "update_failed",
            "Check connectivity, install location and release availability.",
        )
    } else if message.starts_with("Operation ID already") {
        (
            "duplicate_operation",
            "Check the prior outcome. Do not retry automatically.",
        )
    } else if message.starts_with("Loop is not running") {
        (
            "daemon_unavailable",
            "Check loop status and the selected --dir.",
        )
    } else if message.starts_with("Not signed in") || message.starts_with("Your Loop sign-in") {
        (
            "auth_required",
            "Run `loop login` to sign in, or pass --hub-url and --hub-token.",
        )
    } else if message.starts_with("Guard requires")
        || message.starts_with("This action is protected by Guard")
    {
        (
            "guard_pin_required",
            "Confirm this Guard-protected action with your Vault PIN on the Loop web page.",
        )
    } else if message.starts_with("App not found") {
        (
            "target_unavailable",
            "Run loop inventory and loop doctor.",
        )
    } else if [
        "Usage:",
        "Unknown ",
        "Unexpected argument",
        "Unexpected extra",
        "--",
    ]
    .iter()
    .any(|s| message.starts_with(s))
    {
        (
            "invalid_arguments",
            "Run loop schema or loop COMMAND --help.",
        )
    } else {
        (
            "command_failed",
            "Check loop doctor and verify the outcome before retrying.",
        )
    };
    json!({"ok":false,"error":message,"code":code,"retryable":false,"hint":hint})
}
