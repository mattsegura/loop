// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// End-to-end tests exercising two real `loop` daemons over loopback iroh QUIC:
// directional trust, default-deny whitelists, loopback-only tunnels, personal device networks,
// and instant revocation + running-command cancellation.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

fn loop_bin() -> &'static str {
    env!("CARGO_BIN_EXE_loop")
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut rand = [0u8; 4];
        getrandom::fill(&mut rand).unwrap();
        let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
        // Keep path short so Unix socket fits comfortably inside 92 chars.
        let dir = std::env::temp_dir().join(format!("lp-{tag}-{hex}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = Command::new(loop_bin())
            .args(["--dir", self.0.to_str().unwrap(), "down"])
            .output();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_loop(dir: &Path, cwd: Option<&Path>, args: &[&str]) -> Output {
    let mut cmd = Command::new(loop_bin());
    cmd.arg("--dir").arg(dir).args(args);
    if let Some(c) = cwd {
        cmd.current_dir(c);
    }
    cmd.output().expect("failed to execute loop binary")
}

fn run_loop_json(dir: &Path, cwd: Option<&Path>, args: &[&str]) -> (bool, Value) {
    let mut full = vec!["--json"];
    full.extend_from_slice(args);
    let out = run_loop(dir, cwd, &full);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "Expected JSON for `loop {:?}`, got err={e}\nstdout={stdout}\nstderr={}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.success(), parsed)
}

#[test]
fn e2e_directional_trust_tunnels_and_revocation() {
    let host_dir = TempDir::new("host");
    let client_dir = TempDir::new("cli");

    // 1. Start two local --no-relay daemons (workstation + laptop).
    let (ok, _) = run_loop_json(host_dir.path(), None, &["up", "--name", "workstation", "--no-relay"]);
    assert!(ok, "host daemon failed to start");
    let (ok, _) = run_loop_json(client_dir.path(), None, &["up", "--name", "laptop", "--no-relay"]);
    assert!(ok, "client daemon failed to start");

    // 2. Add commands on BOTH machines (`echo` and `sleeper` on host; `secret` on client).
    let (ok, _) = run_loop_json(
        host_dir.path(),
        None,
        &["add", "echo", "--", "/bin/echo"],
    );
    assert!(ok);
    let (ok, _) = run_loop_json(
        host_dir.path(),
        None,
        &[
            "add", "sleeper", "--no-args", "--timeout", "30", "--", "/bin/sleep", "30",
        ],
    );
    assert!(ok);
    let (ok, _) = run_loop_json(
        client_dir.path(),
        None,
        &["add", "secret", "--no-args", "--", "/bin/echo", "client-secret"],
    );
    assert!(ok);

    // 3. Host mints invite; client joins.
    let (ok, inv) = run_loop_json(host_dir.path(), None, &["invite"]);
    assert!(ok);
    let ticket = inv["ticket"].as_str().unwrap().to_string();

    let (ok, joined) = run_loop_json(
        client_dir.path(),
        None,
        &["join", &ticket, "--name", "laptop", "--no-relay"],
    );
    assert!(ok, "join failed: {joined}");
    assert_eq!(joined["hostApprovalStatus"].as_str(), Some("pending"));

    // 4. Directional trust check:
    //    (a) Client cannot call host yet (pending).
    let (ok, res) = run_loop_json(client_dir.path(), None, &["use", "workstation/echo", "--", "hi"]);
    assert!(!ok, "pending client should be blocked: {res}");
    //    (b) Host CANNOT call client's `secret` target (client's inbound status is `denied`).
    let (ok, res) = run_loop_json(host_dir.path(), None, &["use", "laptop/secret"]);
    assert!(!ok, "host must NOT gain inbound access when client joins: {res}");

    // 5. Empty `--only ""` must fail closed.
    let (ok, _) = run_loop_json(host_dir.path(), None, &["allow", "laptop", "--only", ""]);
    assert!(!ok, "empty --only must fail closed");

    // 6. Host allows laptop for echo and sleeper; host STILL cannot call client's `secret`.
    let (ok, _) = run_loop_json(
        host_dir.path(),
        None,
        &["allow", "laptop", "--only", "echo,sleeper"],
    );
    assert!(ok);

    let (ok, res) = run_loop_json(client_dir.path(), None, &["use", "workstation/echo", "--", "hello"]);
    assert!(ok, "allowed client should run echo: {res}");
    assert_eq!(res["stdout"].as_str().unwrap().trim(), "hello");

    let (ok, _) = run_loop_json(host_dir.path(), None, &["use", "laptop/secret"]);
    assert!(!ok, "host still must not have inbound access on client");

    // 7. Loopback-only TCP tunnel listener enforcement (`--listen 0.0.0.0` refused by default).
    let upstream_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let (ok, _) = run_loop_json(
        host_dir.path(),
        None,
        &[
            "add",
            "demo-tcp",
            &format!("127.0.0.1:{upstream_port}"),
        ],
    );
    assert!(ok);
    let out = run_loop(
        host_dir.path(),
        None,
        &["use", "local/demo-tcp", "--listen", "0.0.0.0:19998"],
    );
    assert!(
        !out.status.success(),
        "use --listen 0.0.0.0 must be refused by default"
    );

    // 8. Revocation immediately terminates an active long-running remote command.
    let mut running = Command::new(loop_bin())
        .args([
            "--dir",
            client_dir.path().to_str().unwrap(),
            "use",
            "workstation/sleeper",
        ])
        .spawn()
        .unwrap();

    std::thread::sleep(Duration::from_millis(400));
    let start = Instant::now();
    let (ok, _) = run_loop_json(host_dir.path(), None, &["revoke", "laptop"]);
    assert!(ok);

    let status = running.wait().unwrap();
    assert!(!status.success(), "revoked sleeper command should exit non-zero");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "revoke took too long to terminate active command: {:?}",
        start.elapsed()
    );

    // 11. Re-joining a peer that we previously revoked works outbound while keeping inbound revoked.
    //     Plain `invite --auto-allow` without --only/--all fails closed (Selected: nothing shared).
    let (ok, inv2) = run_loop_json(client_dir.path(), None, &["invite", "--auto-allow"]);
    assert!(ok);
    assert_eq!(inv2["allowTargets"], json!([]));
    let ticket2 = inv2["ticket"].as_str().unwrap().to_string();
    let (ok, joined2) = run_loop_json(
        host_dir.path(),
        None,
        &["join", &ticket2, "--no-relay"],
    );
    assert!(ok, "explicit join to previously revoked peer must work outbound: {joined2}");
    // Nothing is shared yet until client explicitly selects `secret`.
    let (ok, res) = run_loop_json(host_dir.path(), None, &["use", "laptop/secret"]);
    assert!(
        !ok,
        "plain invite --auto-allow without --only/--all must fail closed: {res}"
    );
    let (ok, _) = run_loop_json(
        client_dir.path(),
        None,
        &["allow", "workstation", "--only", "secret"],
    );
    assert!(ok);
    // Host can now call client's `secret` outbound, while client STILL remains revoked inbound on host!
    let (ok, res) = run_loop_json(host_dir.path(), None, &["use", "laptop/secret"]);
    assert!(ok, "outbound call after explicit --only share should work: {res}");
    assert_eq!(res["stdout"].as_str().unwrap().trim(), "client-secret");
    // Withdrawing via `--none` immediately removes access without revoking the peer.
    let (ok, _) = run_loop_json(client_dir.path(), None, &["allow", "workstation", "--none"]);
    assert!(ok);
    let (ok, res) = run_loop_json(host_dir.path(), None, &["use", "laptop/secret"]);
    assert!(!ok, "allow --none must withdraw access: {res}");
    let (ok, res) = run_loop_json(client_dir.path(), None, &["use", "workstation/echo", "--", "nope"]);
    assert!(!ok, "revoked peer must stay blocked inbound even after host joins it: {res}");
}

#[test]
fn network_discovery_survives_owner_shutdown_and_respects_local_permissions() {
    let laptop = TempDir::new("owner");
    let tv = TempDir::new("tv");
    let agent = TempDir::new("agent");
    let call = |dir: &TempDir, args: &[&str]| {
        let (ok, data) = run_loop_json(dir.path(), Some(dir.path()), args);
        assert!(ok, "{} failed: {data}", args[0]);
        data
    };
    let denied = |dir: &TempDir, args: &[&str]| {
        let (ok, _) = run_loop_json(dir.path(), Some(dir.path()), args);
        assert!(!ok, "unexpected success: {}", args[0]);
    };
    let wait_member_count = |dir: &TempDir, count: usize| {
        let start = Instant::now();
        loop {
            let status = call(dir, &["network", "status"]);
            if status["members"].as_object().unwrap().len() == count {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(6), "{status}");
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    for (dir, name) in [(&laptop, "laptop"), (&tv, "tv"), (&agent, "agent")] {
        call(dir, &["up", "--name", name, "--no-relay"]);
    }
    call(&laptop, &["network", "create"]);
    let first = call(&laptop, &["network", "invite", "tv"]);
    let ticket = first["ticket"].as_str().unwrap();
    denied(&tv, &["join", ticket]);
    call(&tv, &["network", "join", ticket]);
    denied(&agent, &["network", "join", ticket]);
    denied(&tv, &["network", "invite", "other"]);
    for name in ["mute", "private"] {
        call(&tv, &["add", name, "--no-args", "--", "/bin/echo", name]);
    }
    call(&tv, &["add", "--shell"]);
    // Devices inside Your Loop get full access (commands + shell) automatically without `network share`.
    assert_eq!(call(&laptop, &["use", "tv/mute"])["stdout"], "mute\n");
    assert_eq!(
        call(&laptop, &["use", "tv/shell", "--", "/bin/echo", "full"])["stdout"],
        "full\n"
    );
    // Optional restriction: narrow to specific targets only (blocks `private` and `shell`).
    denied(&tv, &["network", "share", "shell"]);
    denied(&tv, &["network", "share", "*"]);
    call(&tv, &["network", "share", "mute"]);
    denied(&laptop, &["use", "tv/private"]);
    // A computer added after the narrowing (network invite or own-account
    // sign-in) still starts with full access instead of inheriting it.
    let second = call(&laptop, &["network", "invite", "agent"]);
    call(&agent, &["network", "join", second["ticket"].as_str().unwrap()]);
    wait_member_count(&tv, 3);
    assert_eq!(call(&agent, &["use", "tv/private"])["stdout"], "private\n");
    assert_eq!(
        call(&agent, &["use", "tv/shell", "--", "/bin/echo", "new"])["stdout"],
        "new\n"
    );
    // Applying the sharing mode again narrows the new computer too.
    call(&tv, &["network", "share", "mute"]);
    call(&laptop, &["down"]);
    wait_member_count(&tv, 3);
    let map = call(&agent, &["map"]);
    assert!(map["machines"].as_array().unwrap().iter()
        .any(|m| m["name"] == "laptop" && m["online"] == false), "{map}");
    let targets = map["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 1, "{map}");
    assert_eq!(targets[0]["target"], "tv/mute");
    assert_eq!(call(&agent, &["use", "tv/mute"])["stdout"], "mute\n");
    denied(&agent, &["use", "tv/private"]);
    denied(&agent, &["use", "tv/shell", "--", "/bin/echo", "nope"]);
    // Re-adding a target in restricted mode clears its share until re-shared.
    call(&tv, &["add", "mute", "--no-args", "--", "/bin/echo", "mute"]);
    denied(&agent, &["use", "tv/mute"]);
    call(&tv, &["network", "share", "mute"]);
    call(&tv, &["network", "unshare"]);
    denied(&agent, &["use", "tv/mute"]);
    // Restoring full access via `network share --all` re-enables all targets including shell.
    call(&tv, &["network", "share", "--all"]);
    assert_eq!(call(&agent, &["use", "tv/mute"])["stdout"], "mute\n");
    assert_eq!(call(&agent, &["use", "tv/private"])["stdout"], "private\n");
    assert_eq!(
        call(&agent, &["use", "tv/shell", "--", "/bin/echo", "back"])["stdout"],
        "back\n"
    );
    // Restart without the owner. The returning peer
    // announces its address directly to the other member.
    call(&tv, &["down"]);
    call(&tv, &["up", "--no-relay"]);
    assert_eq!(call(&tv, &["network", "status"])["fullAccess"], json!(true));
    std::thread::sleep(Duration::from_millis(450));
    assert_eq!(call(&agent, &["use", "tv/mute"])["stdout"], "mute\n");
    call(&laptop, &["up", "--no-relay"]);
    // Duplicate target names across remote computers require explicit `<computer>/<name>` disambiguation.
    call(&laptop, &["add", "dup", "--no-args", "--", "/bin/echo", "from-laptop"]);
    call(&tv, &["add", "dup", "--no-args", "--", "/bin/echo", "from-tv"]);
    let (ok, ambig) = run_loop_json(agent.path(), Some(agent.path()), &["use", "dup"]);
    assert!(!ok, "duplicate remote name should fail with disambiguation: {ambig}");
    let ambig_err = ambig["error"].as_str().unwrap_or("");
    assert!(
        ambig_err.contains("laptop/dup") && ambig_err.contains("tv/dup"),
        "expected both choices in ambiguity error, got: {ambig}"
    );
    call(&laptop, &["network", "remove", "agent"]);
    wait_member_count(&tv, 2);
    denied(&agent, &["use", "tv/mute"]);
    call(&tv, &["network", "share", "--all"]);
    denied(&agent, &["use", "tv/mute"]);
}

#[test]
fn agent_discovery_and_use() {
    let tmp = TempDir::new("agent");
    let call = |args: &[&str]| run_loop_json(tmp.path(), None, args);
    let (ok, schema) = call(&["schema"]);
    assert!(ok);
    assert_eq!(schema["version"], env!("CARGO_PKG_VERSION"));
    for entry in schema["commands"].as_array().unwrap() {
        let mut args: Vec<_> = entry["name"].as_str().unwrap().split_whitespace().collect();
        args.push("--help");
        assert!(call(&args).0, "{args:?}");
    }
    assert_eq!(call(&["use"]).1["code"], "invalid_arguments");
    assert_eq!(call(&["use", "--timeout", "0", "agent/demo"]).1["code"], "invalid_arguments");
    let (ok, preview) = call(&["use", "--dry-run", "--operation-id", "one", "agent/demo", "--", "--help", "--json"]);
    assert!(ok);
    assert_eq!(preview["args"], json!(["--help", "--json"]));
    assert!(!tmp.path().join("operations").exists());
    assert!(call(&["up", "--name", "agent", "--no-relay"]).0);
    assert!(call(&["add", "demo", "--", "/bin/echo"]).0);
    for name in ["inventory", "search", "map"] {
        let (ok, result) = call(&[name, "--peer", "agent"]);
        assert!(ok);
        assert_eq!(result["targets"][0]["target"], "agent/demo");
    }
    assert_eq!(call(&["inspect", "agent/demo"]).1["target"]["kind"], "cmd");
    assert_eq!(call(&["inspect", "agent/dem"]).1["code"], "target_unavailable");
    let invoke = ["use", "--no-input", "--operation-id", "one", "agent/demo", "--", "hello"];
    assert_eq!(call(&invoke).1["stdout"], "hello\n");
    assert_eq!(call(&invoke).1["code"], "duplicate_operation");
    assert!(call(&["add", "wait", "--", "/bin/sleep", "4"]).0);
    let (ok, result) = call(&["use", "--timeout", "1", "--no-input", "agent/wait"]);
    assert!(!ok);
    assert_eq!(result["code"], "timeout");
    assert_eq!(result["retryable"], false);
}

#[test]
fn e2e_mcp_pipe_grants_ttl_preservation_and_rejected_invite_errors() {
    use std::io::Write;
    use std::process::Stdio;

    let mac = TempDir::new("mcphost");
    let studio = TempDir::new("mcppeer");
    let guest = TempDir::new("mcpguest");

    assert!(run_loop_json(mac.path(), None, &["up", "--name", "mac", "--no-relay"]).0);
    assert!(run_loop_json(studio.path(), None, &["up", "--name", "studio", "--no-relay"]).0);

    // Minimal stdio MCP server running as a shell script (zero external dependencies).
    let mcp_script = studio.path().join("mock_mcp.sh");
    std::fs::write(
        &mcp_script,
        r#"#!/bin/sh
while IFS= read -r line; do
  rid=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  [ -z "$rid" ] && continue
  case "$line" in
    *'"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"mock","version":"1"}}}\n' "$rid"
      ;;
    *'"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"echo_tool","description":"Echo","inputSchema":{"type":"object","properties":{"v":{"type":"string"}}}}]}}\n' "$rid"
      ;;
    *'"tools/call"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"REMOTE_MCP_OK"}]}}\n' "$rid"
      ;;
  esac
done
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&mcp_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    assert!(run_loop_json(mac.path(), None, &["network", "create"]).0);
    let (ok, net_inv) = run_loop_json(mac.path(), None, &["network", "invite", "studio"]);
    assert!(ok);
    let (ok, _) = run_loop_json(
        studio.path(),
        None,
        &[
            "network",
            "join",
            "--no-relay",
            net_inv["ticket"].as_str().unwrap(),
        ],
    );
    assert!(ok);

    assert!(run_loop_json(
        mac.path(),
        None,
        &["add", "greet", "--", "/bin/echo", "hi"]
    )
    .0);
    let (ok, mcp_exp) = run_loop_json(
        studio.path(),
        None,
        &[
            "add",
            "mockmcp",
            "--mcp",
            "--",
            mcp_script.to_str().unwrap(),
        ],
    );
    assert!(ok, "add --mcp failed: {mcp_exp}");
    assert_eq!(mcp_exp["target"]["kind"], "mcp");

    // Wait briefly for network roster sync, then grant local cmd + remote --mcp server.
    std::thread::sleep(Duration::from_millis(400));
    let (ok, added) = run_loop_json(
        mac.path(),
        None,
        &[
            "agents",
            "add",
            "assistant",
            "--ttl",
            "1h",
            "--only",
            "greet,studio/mockmcp",
        ],
    );
    assert!(ok, "agents add with --mcp target failed: {added}");

    // Invoke `loop mcp`: verify remote MCP get_app + run work end-to-end.
    let mut mcp = Command::new(loop_bin())
        .args(["--dir", mac.path().to_str().unwrap(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut sin = mcp.stdin.take().unwrap();
        for msg in [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_app","arguments":{"app":"studio/mockmcp"}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"app":"studio/mockmcp","action":"echo_tool","input":{"v":"1"}}}}"#,
        ] {
            writeln!(sin, "{msg}").unwrap();
        }
    }
    let out = mcp.wait_with_output().unwrap();
    assert!(out.status.success(), "loop mcp failed: {:?}", out.stderr);
    let replies: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let init_res = &replies
        .iter()
        .find(|r| r["id"] == 1)
        .unwrap()["result"];
    assert_eq!(init_res["capabilities"]["tools"], json!({}));
    let get_res = &replies
        .iter()
        .find(|r| r["id"] == 2)
        .unwrap()["result"]["structuredContent"];
    assert_eq!(get_res["actions"][0]["name"], "echo_tool");
    let run_res = &replies
        .iter()
        .find(|r| r["id"] == 3)
        .unwrap()["result"]["structuredContent"];
    assert_eq!(run_res["ok"], true);
    assert_eq!(run_res["content"][0]["text"], "REMOTE_MCP_OK");

    // Take studio offline: local `run` via `loop mcp` must complete fast (< 2s, not 12s).
    assert!(run_loop_json(studio.path(), None, &["down"]).0);
    let t0 = Instant::now();
    let mut mcp2 = Command::new(loop_bin())
        .args(["--dir", mac.path().to_str().unwrap(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut sin = mcp2.stdin.take().unwrap();
        for msg in [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"run","arguments":{"app":"mac/greet","args":["fast"]}}}"#,
        ] {
            writeln!(sin, "{msg}").unwrap();
        }
    }
    let out2 = mcp2.wait_with_output().unwrap();
    assert!(out2.status.success());
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "local MCP call stalled on offline peer: {:?}",
        t0.elapsed()
    );

    // 1-to-1 invite with --only + --grant-ttl: bare `loop allow` preserves TTL, reused ticket gives clear error, `forget` deletes peer.
    let (ok, inv) = run_loop_json(
        mac.path(),
        None,
        &["invite", "--only", "greet", "--grant-ttl", "1h"],
    );
    assert!(ok);
    let tk = inv["ticket"].as_str().unwrap();
    assert!(
        run_loop_json(
            guest.path(),
            None,
            &["join", tk, "--name", "guest", "--no-relay"]
        )
        .0
    );
    // Reusing single-use ticket must return invite rejection message (not "connection lost").
    assert!(run_loop_json(studio.path(), None, &["up", "--name", "studio", "--no-relay"]).0);
    let (ok, dup) = run_loop_json(studio.path(), None, &["join", tk, "--no-relay"]);
    assert!(!ok);
    assert!(
        dup["error"]
            .as_str()
            .unwrap_or("")
            .contains("Invalid, expired, or exhausted invite code"),
        "expected clear invite rejection error, got: {dup}"
    );

    let (ok, allowed) = run_loop_json(mac.path(), None, &["allow", "guest"]);
    assert!(ok);
    assert_eq!(allowed["peer"]["allowTargets"], json!(["greet"]));
    assert!(
        allowed["peer"]["expiresAt"].as_u64().is_some(),
        "bare allow must preserve pending --grant-ttl: {allowed}"
    );
    assert!(run_loop_json(mac.path(), None, &["revoke", "guest"]).0);
    assert!(run_loop_json(mac.path(), None, &["forget", "guest"]).0);
    let (ok, peers_after) = run_loop_json(mac.path(), None, &["peers"]);
    assert!(ok);
    assert!(!peers_after["peers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == "guest"));
}

#[test]
fn e2e_unified_add_use_and_mcp_http_service() {
    use std::io::{Read, Write};
    use std::process::Stdio;

    let mac = TempDir::new("addmac");
    let studio = TempDir::new("addstudio");

    assert!(run_loop_json(mac.path(), None, &["up", "--name", "mac", "--no-relay"]).0);
    assert!(run_loop_json(studio.path(), None, &["up", "--name", "studio", "--no-relay"]).0);
    assert!(run_loop_json(mac.path(), None, &["network", "create"]).0);
    let (ok, inv) = run_loop_json(mac.path(), None, &["network", "invite", "studio"]);
    assert!(ok);
    assert!(
        run_loop_json(
            studio.path(),
            None,
            &["network", "join", "--no-relay", inv["ticket"].as_str().unwrap()]
        )
        .0
    );

    // Start a tiny local HTTP/1.1 chunked server on studio's loopback port.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let mut req_buf = [0u8; 2048];
            let n = conn.read(&mut req_buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&req_buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let body = format!("{{\"ok\":true,\"req\":\"{first}\"}}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                body.len(),
                body
            );
            let _ = conn.write_all(resp.as_bytes());
        }
    });

    // Test unified `loop add` auto-detection and safety guards.
    let (ok, echo_added) = run_loop_json(
        studio.path(),
        None,
        &["add", "echo", "/bin/echo", "hello"],
    );
    assert!(ok, "add cmd failed: {echo_added}");
    assert_eq!(echo_added["target"]["kind"], "cmd");

    let (ok, short_cmd) = run_loop_json(
        studio.path(),
        None,
        &["add", "git", "--allow-subcmds", "status"],
    );
    assert!(ok, "add shorthand cmd failed: {short_cmd}");
    assert_eq!(short_cmd["target"]["kind"], "cmd");

    let (ok, api_added) = run_loop_json(
        studio.path(),
        None,
        &["add", "api", &format!("http://127.0.0.1:{port}")],
    );
    assert!(ok, "add http tcp port failed: {api_added}");
    assert_eq!(api_added["target"]["kind"], "tcp");

    let (ok, sock_added) = run_loop_json(
        studio.path(),
        None,
        &["add", "sock", "/tmp/demo-loop.sock"],
    );
    assert!(ok, "add unix socket failed: {sock_added}");
    assert_eq!(sock_added["target"]["kind"], "unix");

    let (ok, pipe_added) = run_loop_json(
        studio.path(),
        None,
        &["add", "catpipe", "--pipe", "--", "/bin/cat"],
    );
    assert!(ok, "add pipe failed: {pipe_added}");
    assert_eq!(pipe_added["target"]["kind"], "pipe");

    // Bare `loop add shell` must fail closed; `loop add --shell` succeeds.
    assert!(!run_loop_json(studio.path(), None, &["add", "shell"]).0);
    assert!(!run_loop_json(studio.path(), None, &["add", ":11434"]).0);
    let (ok, sh_added) = run_loop_json(studio.path(), None, &["add", "--shell"]);
    assert!(ok);
    assert_eq!(sh_added["target"]["kind"], "shell");

    // `loop list` (unified + `--local`) & `loop remove`
    let (ok, listed_local) = run_loop_json(studio.path(), None, &["list", "--local"]);
    assert!(ok);
    assert!(listed_local["targets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["name"] == "sock"));
    assert!(run_loop_json(studio.path(), None, &["remove", "sock"]).0);

    std::thread::sleep(Duration::from_millis(400));

    // Unified `loop list` on mac sees studio's targets (online) without `--peer`.
    let (ok, unified_list) = run_loop_json(mac.path(), None, &["list"]);
    assert!(ok, "unified list failed: {unified_list}");
    assert!(
        unified_list["targets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["target"] == "studio/echo" && t["online"] == true),
        "expected studio/echo online in unified list: {unified_list}"
    );

    // Wrap discovers local and online remote routes, even with a clean child environment.
    assert!(run_loop_json(mac.path(), None, &["add", "localcheck", "/bin/echo"]).0);
    let (ok, receipt) = run_loop_json(
        mac.path(),
        None,
        &[
            "wrap",
            "--no-auto",
            "--clean-env",
            "--",
            "/bin/sh",
            "-c",
            r#"
            test "$LOOP_DAEMON_ONLINE" = 1 && test "$LOOP_DEVICE_NAME" = mac || exit 1
            case "$LOOP_DAEMON_TARGETS" in *studio/echo*) ;; *) exit 2 ;; esac
            case "$LOOP_DAEMON_TARGETS" in *mac/localcheck*) ;; *) exit 3 ;; esac
        "#,
        ],
    );
    assert!(ok);
    assert_eq!(receipt["daemon"]["device_name"], "mac");
    let targets = receipt["daemon"]["targets"].as_array().unwrap();
    assert!(targets.contains(&json!("studio/echo")) && targets.contains(&json!("mac/localcheck")));
    let signed: loop_pipe::envelope::FlightReceipt = serde_json::from_value(receipt).unwrap();
    signed.verify_receipt_signature().unwrap();

    // Location-free `loop inspect` and `loop use` resolve unique remote targets without `studio/`.
    let (ok, inspected) = run_loop_json(mac.path(), None, &["inspect", "echo"]);
    assert!(ok, "location-free inspect failed: {inspected}");
    assert_eq!(inspected["target"]["target"], "studio/echo");
    assert_eq!(inspected["target"]["online"], true);

    let (ok, used_cmd) = run_loop_json(
        mac.path(),
        None,
        &["use", "--no-input", "echo", "--", "world"],
    );
    assert!(ok, "location-free loop use cmd failed: {used_cmd}");
    assert_eq!(used_cmd["stdout"], "hello world\n");

    let mut used_pipe = Command::new(loop_bin())
        .args(["--dir", mac.path().to_str().unwrap(), "use", "catpipe"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    used_pipe
        .stdin
        .take()
        .unwrap()
        .write_all(b"via-loop-use\n")
        .unwrap();
    let pipe_out = used_pipe.wait_with_output().unwrap();
    assert!(pipe_out.status.success());
    assert_eq!(String::from_utf8_lossy(&pipe_out.stdout), "via-loop-use\n");

    // Call remote TCP service `studio/api` over HTTP via `loop mcp` with zero per-agent setup.
    let mut mcp = Command::new(loop_bin())
        .args(["--dir", mac.path().to_str().unwrap(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut sin = mcp.stdin.take().unwrap();
        for msg in [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"find_apps","arguments":{"query":"api"}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"app":"studio/api","method":"GET","path":"/api/tags"}}}"#,
        ] {
            writeln!(sin, "{msg}").unwrap();
        }
    }
    let out = mcp.wait_with_output().unwrap();
    assert!(out.status.success(), "loop mcp failed: {:?}", out.stderr);
    let replies: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let found = &replies
        .iter()
        .find(|r| r["id"] == 2)
        .unwrap()["result"]["structuredContent"];
    assert_eq!(found["apps"][0]["id"], "studio/api");
    assert_eq!(found["apps"][0]["type"], "Service");

    let http_res = &replies
        .iter()
        .find(|r| r["id"] == 3)
        .unwrap()["result"]["structuredContent"];
    assert_eq!(http_res["ok"], true, "http_res={http_res}");
    assert_eq!(http_res["status"], 200);
    assert!(http_res["body"]
        .as_str()
        .unwrap()
        .contains("GET /api/tags HTTP/1.1"));

    // Take studio offline: cached targets remain visible as `offline` in `loop list`,
    // and `loop use echo` reports a clear offline message; coming back online restores them.
    assert!(run_loop_json(studio.path(), None, &["down"]).0);
    let (ok, offline_list) = run_loop_json(mac.path(), None, &["list"]);
    assert!(ok, "offline list failed: {offline_list}");
    assert!(
        offline_list["targets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["target"] == "studio/echo" && t["online"] == false),
        "expected studio/echo cached offline in list: {offline_list}"
    );
    let (ok, offline_use) = run_loop_json(mac.path(), None, &["use", "echo", "--", "offline"]);
    assert!(!ok, "offline use should fail: {offline_use}");
    assert!(
        offline_use["error"]
            .as_str()
            .unwrap_or("")
            .contains("currently offline"),
        "expected clear offline message, got: {offline_use}"
    );

    assert!(run_loop_json(studio.path(), None, &["up", "--no-relay"]).0);
    std::thread::sleep(Duration::from_millis(400));
    let (ok, back_online) = run_loop_json(
        mac.path(),
        None,
        &["use", "--no-input", "echo", "--", "back"],
    );
    assert!(ok, "reconnected use failed: {back_online}");
    assert_eq!(back_online["stdout"], "hello back\n");
}

#[test]
fn e2e_canonical_mcp_surface_effective_access_and_socket_mcp_call() {
    use std::io::Write;
    use std::process::Stdio;

    let mac = TempDir::new("canon");
    assert!(run_loop_json(mac.path(), None, &["up", "--name", "mac", "--no-relay"]).0);

    // Register a command with free args, a subcommand-restricted command, and a raw shell target.
    assert!(run_loop_json(mac.path(), None, &["add", "echo", "--", "/bin/echo"]).0);
    assert!(
        run_loop_json(
            mac.path(),
            None,
            &["add", "say", "--allow-subcmds", "hi,bye", "--", "/bin/echo"],
        )
        .0
    );
    assert!(run_loop_json(mac.path(), None, &["add", "sh", "--shell"]).0);

    let run_mcp_session = |agent: Option<&str>, requests: &[Value]| -> Vec<Value> {
        let mut args = vec!["--dir", mac.path().to_str().unwrap(), "mcp"];
        if let Some(a) = agent {
            args.push("--agent");
            args.push(a);
        }
        let mut child = Command::new(loop_bin())
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut sin = child.stdin.take().unwrap();
            writeln!(
                sin,
                "{}",
                json!({
                    "jsonrpc": "2.0",
                    "id": 0,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-03-26", "capabilities": {}}
                })
            )
            .unwrap();
            writeln!(
                sin,
                "{}",
                json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
            )
            .unwrap();
            for req in requests {
                writeln!(sin, "{req}").unwrap();
            }
        }
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "loop mcp failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    };

    // 1a. Default MyLoop agent over `loop mcp`: canonical tools + shell primitives.
    let replies = run_mcp_session(
        None,
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"loop__search","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"loop__search","arguments":{"type":"status"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"loop__inspect","arguments":{"id":"mac/echo"}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"loop__inspect","arguments":{"id":"mac/echo__run","type":"tool"}}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"loop__run","arguments":{"tool":"mac/echo__run","arguments":{"args":["canonical-hi"]}}}}),
            json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"loop__run","arguments":{"tool":"say__hi"}}}),
            json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"loop__run","arguments":{"app":"mac/echo","args":["legacy-via-canonical"]}}}),
            json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"loop__run","arguments":{"tool":"loop_core__exec","arguments":{"command":"printf core-ok"}}}}),
        ],
    );
    let by_id = |id: u64| -> &Value { replies.iter().find(|r| r["id"] == id).unwrap() };

    // Initialize instructions reference canonical tools.
    let instructions = by_id(0)["result"]["instructions"].as_str().unwrap();
    assert!(instructions.contains("loop__search"));
    assert!(instructions.contains("loop__inspect"));
    assert!(instructions.contains("loop__run"));

    // tools/list advertises canonical 3 tools + owner-only computer tools.
    let tool_names: Vec<&str> = by_id(1)["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        tool_names,
        vec![
            "loop__search",
            "loop__inspect",
            "loop__run",
            "exec",
            "read_file",
            "write_file",
            "job",
            "stop_job",
            "loop__work"
        ]
    );

    assert_eq!(by_id(2)["result"]["isError"], false);
    assert_eq!(by_id(2)["result"]["structuredContent"]["type"], "all");
    assert_eq!(by_id(3)["result"]["isError"], false);
    assert_eq!(by_id(3)["result"]["structuredContent"]["type"], "status");
    assert_eq!(by_id(3)["result"]["structuredContent"]["daemon"]["online"], true);
    assert_eq!(by_id(4)["result"]["structuredContent"]["id"], "mac/echo");
    assert_eq!(by_id(5)["result"]["structuredContent"]["id"], "mac/echo__run");
    assert_eq!(by_id(5)["result"]["structuredContent"]["type"], "tool");
    assert_eq!(by_id(6)["result"]["structuredContent"]["stdout"], "canonical-hi\n");
    assert_eq!(by_id(7)["result"]["structuredContent"]["stdout"], "hi\n");
    assert_eq!(
        by_id(8)["result"]["structuredContent"]["stdout"],
        "legacy-via-canonical\n"
    );
    assert_eq!(by_id(9)["result"]["structuredContent"]["stdout"], "core-ok");

    // 1b. Legacy aliases all continue to work seamlessly over `loop mcp`.
    let legacy_replies = run_mcp_session(
        None,
        &[
            json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"status","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"find_apps","arguments":{"query":"echo"}}}),
            json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"get_app","arguments":{"app":"mac/echo"}}}),
            json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"run","arguments":{"app":"mac/echo","args":["legacy-run"]}}}),
            json!({"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"loop_search","arguments":{"type":"tools","query":"say"}}}),
            json!({"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"loop_inspect","arguments":{"target":"mac/say"}}}),
            json!({"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"loop_run","arguments":{"target":"mac/echo","args":["legacy-loop-run"]}}}),
        ],
    );
    let legacy_by_id = |id: u64| -> &Value { legacy_replies.iter().find(|r| r["id"] == id).unwrap() };
    assert_eq!(legacy_by_id(10)["result"]["structuredContent"]["ok"], true);
    assert_eq!(
        legacy_by_id(11)["result"]["structuredContent"]["apps"][0]["id"],
        "mac/echo"
    );
    assert_eq!(
        legacy_by_id(12)["result"]["structuredContent"]["id"],
        "mac/echo"
    );
    assert_eq!(
        legacy_by_id(13)["result"]["structuredContent"]["stdout"],
        "legacy-run\n"
    );
    assert_eq!(
        legacy_by_id(14)["result"]["structuredContent"]["type"],
        "tools"
    );
    assert_eq!(
        legacy_by_id(15)["result"]["structuredContent"]["id"],
        "mac/say"
    );
    assert_eq!(
        legacy_by_id(16)["result"]["structuredContent"]["stdout"],
        "legacy-loop-run\n"
    );

    // 2. Enroll a restricted Selected agent (`reader`) with only `say:hi`.
    assert!(run_loop_json(mac.path(), None, &["agents", "add", "reader", "--only", "say:hi"]).0);

    let (ok, case) = run_loop_json(mac.path(), None, &["reason", "--example"]);
    assert!(ok);
    let reader_replies = run_mcp_session(
        Some("reader"),
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"loop__search",
                "arguments":{"type":"next_check","case":case}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"loop__search",
                "arguments":{"type":"next_check","case":case,"query":"echo"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"loop__work",
                "arguments":{"action":"projects"}}}),
        ],
    );
    let reader_result = |id: u64| &reader_replies.iter().find(|r| r["id"] == id).unwrap()["result"];
    let plan = &reader_result(2)["structuredContent"];
    assert_eq!(plan["type"], "next_check");
    assert_eq!(plan["next"]["check"], "export has rows");
    assert!(plan.get("apps").is_none());
    assert_eq!(reader_result(3)["isError"], true);
    assert_eq!(reader_result(4)["isError"], true);
    assert_eq!(reader_result(4)["structuredContent"]["code"], "AGENT_ACCESS_DENIED");
    let reader_tools: Vec<&str> = reader_replies
        .iter()
        .find(|r| r["id"] == 1)
        .unwrap()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        reader_tools,
        vec!["loop__search", "loop__inspect", "loop__run"]
    );

    // 3. `loop --json agents inspect` CLI (default assistant & restricted reader) + human output.
    let (ok, inspect_default) = run_loop_json(mac.path(), None, &["agents", "inspect"]);
    assert!(ok, "agents inspect default failed: {inspect_default}");
    assert_eq!(inspect_default["agent"], "assistant");
    assert_eq!(inspect_default["mode"], "my_loop");
    assert_eq!(inspect_default["computer_tools"], true);
    let def_targets = inspect_default["targets"].as_array().unwrap();
    assert_eq!(
        def_targets.iter().find(|t| t["name"] == "echo").unwrap()["effect"],
        "allow"
    );
    assert_eq!(
        def_targets.iter().find(|t| t["name"] == "sh").unwrap()["effect"],
        "deny"
    );

    let (ok, inspect_reader) = run_loop_json(mac.path(), None, &["agents", "inspect", "reader"]);
    assert!(ok, "agents inspect reader failed: {inspect_reader}");
    assert_eq!(inspect_reader["agent"], "reader");
    assert_eq!(inspect_reader["mode"], "selected");
    assert_eq!(inspect_reader["computer_tools"], false);
    let reader_targets = inspect_reader["targets"].as_array().unwrap();
    let say_entry = reader_targets.iter().find(|t| t["name"] == "say").unwrap();
    assert_eq!(say_entry["effect"], "allow");
    assert_eq!(say_entry["allowed_actions"], json!(["hi"]));
    let echo_entry = reader_targets.iter().find(|t| t["name"] == "echo").unwrap();
    assert_eq!(echo_entry["effect"], "deny");

    let human_inspect = run_loop(mac.path(), None, &["agents", "inspect", "reader"]);
    assert!(human_inspect.status.success());
    let human_stdout = String::from_utf8_lossy(&human_inspect.stdout);
    assert!(human_stdout.contains("ALLOW"));
    assert!(human_stdout.contains("DENY"));

    // 4. Direct `loop.sock` typed RPCs: `effective_access` and `mcp_call` (no subprocess spawn).
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let eff = loop_pipe::client::effective_access(mac.path(), Some("reader"))
            .await
            .unwrap();
        assert!(eff.ok);
        assert_eq!(eff.agent, "reader");
        assert_eq!(eff.mode, "selected");
        assert!(!eff.computer_tools);
        let eff_say = eff.targets.iter().find(|t| t.name == "say").unwrap();
        assert_eq!(eff_say.effect, "allow");
        assert_eq!(eff_say.allowed_actions, vec!["hi"]);

        // Canonical search via loop.sock mcp_call
        let search_res = loop_pipe::client::mcp_call(
            mac.path(),
            Some("assistant"),
            "loop__search",
            json!({"type": "tools"}),
            None,
        )
        .await
        .unwrap();
        assert!(search_res.ok);
        assert_eq!(search_res.result["type"], "tools");

        // Shorthand <computer>/<app>__<action> with operationId replay guard via loop.sock mcp_call
        let run_res = loop_pipe::client::mcp_call(
            mac.path(),
            Some("assistant"),
            "mac/echo__run",
            json!({"args": ["sock-shorthand"]}),
            Some("op-sock-1"),
        )
        .await
        .unwrap();
        assert!(run_res.ok);
        assert_eq!(run_res.result["stdout"], "sock-shorthand\n");

        let dup_err = loop_pipe::client::mcp_call(
            mac.path(),
            Some("assistant"),
            "mac/echo__run",
            json!({"args": ["sock-shorthand"]}),
            Some("op-sock-1"),
        )
        .await
        .unwrap_err();
        assert!(
            dup_err.to_string().contains("already"),
            "expected duplicate operationId rejection, got: {dup_err}"
        );

        // Legacy alias via loop.sock mcp_call
        let legacy_res = loop_pipe::client::mcp_call(
            mac.path(),
            Some("assistant"),
            "find_apps",
            json!({"query": "echo"}),
            None,
        )
        .await
        .unwrap();
        assert!(legacy_res.ok);
        assert_eq!(legacy_res.result["apps"][0]["id"], "mac/echo");

        // Selected agent allowed action succeeds; disallowed action & shell tool fail.
        let allowed_res = loop_pipe::client::mcp_call(
            mac.path(),
            Some("reader"),
            "say__hi",
            json!({}),
            None,
        )
        .await
        .unwrap();
        assert!(allowed_res.ok);
        assert_eq!(allowed_res.result["stdout"], "hi\n");

        assert!(loop_pipe::client::mcp_call(
            mac.path(),
            Some("reader"),
            "say__bye",
            json!({}),
            None,
        )
        .await
        .is_err());

        assert!(loop_pipe::client::mcp_call(
            mac.path(),
            Some("reader"),
            "exec",
            json!({"command": "echo nope"}),
            None,
        )
        .await
        .is_err());
    });

    // 5. Revoke `reader`: effective_access reflects revoked & mcp_call denies everything.
    assert!(run_loop_json(mac.path(), None, &["agents", "revoke", "reader"]).0);
    rt.block_on(async {
        let rev_eff = loop_pipe::client::effective_access(mac.path(), Some("reader"))
            .await
            .unwrap();
        assert_eq!(rev_eff.mode, "revoked");
        assert!(!rev_eff.computer_tools);
        assert!(rev_eff.targets.iter().all(|t| t.effect == "deny"));

        assert!(loop_pipe::client::mcp_call(
            mac.path(),
            Some("reader"),
            "say__hi",
            json!({}),
            None,
        )
        .await
        .is_err());
    });
}

#[test]
fn ranked_discovery_is_consistent_without_relaxing_invocation() {
    let tmp = TempDir::new("words");
    let call = |args: &[&str]| run_loop_json(tmp.path(), None, args);
    assert!(call(&["up", "--name", "docs", "--no-relay"]).0);
    for (id, summary) in [
        ("changes", "Compare release notes"),
        ("gh", "Code hosting, PRs, issues and releases"),
        ("other", "An unrelated gh client"),
    ] {
        assert!(call(&["add", id, "--desc", summary, "--", "/bin/echo"]).0);
    }
    for command in ["search", "map", "list"] {
        let (ok, result) = call(&[command, "review a pull request"]);
        assert!(ok);
        assert_eq!(result["targets"][0]["name"], "gh");
        assert_eq!(call(&[command, "gh"]).1["targets"][0]["name"], "gh");
        assert_eq!(call(&[command, "filter aquarium water"]).1["targets"], json!([]));
    }
    let (ok, local) = call(&["list", "--local", "review a pull request"]);
    assert!(ok);
    assert_eq!(local["targets"][0]["name"], "gh");
    assert!(!call(&["inspect", "docs/prs"]).0);
}

/// Sends one JSON line on `loop.sock` (plus an `eof` frame for run requests) and returns every
/// JSON line the daemon answers with until it closes the stream.
fn socket_exchange(dir: &Path, request: &Value, send_eof: bool) -> Vec<Value> {
    use std::io::{BufRead, BufReader, Write};
    let path = loop_pipe::client::control_socket_path(dir).unwrap();
    let mut sock = std::os::unix::net::UnixStream::connect(path).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    writeln!(sock, "{request}").unwrap();
    if send_eof {
        writeln!(sock, "{}", json!({"type": "eof"})).unwrap();
    }
    let mut lines = Vec::new();
    for line in BufReader::new(sock).lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(&line).unwrap();
        let done = value["type"] == "exit" || value.get("ok").is_some();
        lines.push(value);
        if done {
            break;
        }
    }
    lines
}

#[test]
fn e2e_socket_capability_token_scopes_pipe_bridge_requests() {
    use base64::Engine;
    use loop_pipe::envelope::{generate_ed25519_pkcs8, AutonomousEnvelope, TRUSTED_ISSUER_KEY_ENV};

    let pkcs8 = generate_ed25519_pkcs8().unwrap();
    let mut cap = AutonomousEnvelope::new("cap-sock", "cap-task");
    cap.expires_at_unix = Some(loop_pipe::identity::now_unix_secs() + 600);
    cap.network.allowed_hosts = vec!["echo".into()];
    cap.sign_envelope(&pkcs8).unwrap();
    let issuer_key = cap.signer_public_key.clone().unwrap();
    let token = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&cap).unwrap());

    // Daemon with a trusted issuer key.
    let keyed = TempDir::new("capk");
    let up = Command::new(loop_bin())
        .env(TRUSTED_ISSUER_KEY_ENV, &issuer_key)
        .arg("--dir")
        .arg(keyed.path())
        .args(["--json", "up", "--name", "capbox", "--no-relay"])
        .output()
        .unwrap();
    assert!(up.status.success(), "{}", String::from_utf8_lossy(&up.stderr));
    assert!(run_loop_json(keyed.path(), None, &["add", "echo", "--", "/bin/echo"]).0);
    assert!(run_loop_json(keyed.path(), None, &["add", "other", "--", "/bin/echo"]).0);

    let exit_of = |frames: &[Value]| frames.last().cloned().unwrap_or(Value::Null);
    let stdout_of = |frames: &[Value]| -> String {
        use base64::Engine;
        frames
            .iter()
            .filter(|f| f["type"] == "stdout")
            .map(|f| {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(f["data"].as_str().unwrap())
                    .unwrap();
                String::from_utf8(bytes).unwrap()
            })
            .collect()
    };

    // The token allows its target...
    let allowed = socket_exchange(
        keyed.path(),
        &json!({"cmd": "run_command", "target": "echo", "args": ["hi-cap"], "capability_token": token}),
        true,
    );
    assert_eq!(exit_of(&allowed)["code"], 0, "{allowed:?}");
    assert!(stdout_of(&allowed).contains("hi-cap"), "{allowed:?}");

    // ...and denies every other target, for run and tunnel requests alike.
    let denied = socket_exchange(
        keyed.path(),
        &json!({"cmd": "run", "target": "other", "args": ["x"], "capability_token": token}),
        true,
    );
    let denied_exit = exit_of(&denied);
    assert_eq!(denied_exit["code"], 126, "{denied:?}");
    assert!(denied_exit["error"].as_str().unwrap().contains("does not allow"), "{denied:?}");
    let tunnel = socket_exchange(
        keyed.path(),
        &json!({"cmd": "open_service", "target": "other", "capability_token": token}),
        false,
    );
    assert_eq!(tunnel[0]["ok"], false, "{tunnel:?}");
    assert!(tunnel[0]["error"].as_str().unwrap().contains("does not allow"), "{tunnel:?}");

    // A forged token is rejected; a request without a token behaves as before.
    let forged = socket_exchange(
        keyed.path(),
        &json!({"cmd": "run_command", "target": "echo", "args": ["x"], "capability_token": "e30"}),
        true,
    );
    assert_eq!(exit_of(&forged)["code"], 126, "{forged:?}");
    assert!(exit_of(&forged)["error"].as_str().unwrap().contains("Capability token rejected"));
    let plain = socket_exchange(
        keyed.path(),
        &json!({"cmd": "run_command", "target": "other", "args": ["plain"]}),
        true,
    );
    assert_eq!(exit_of(&plain)["code"], 0, "{plain:?}");
    assert!(stdout_of(&plain).contains("plain"));

    // mcp_call: a bad cwd is rejected before dispatch; the token gates the tool call.
    let bad_cwd = socket_exchange(
        keyed.path(),
        &json!({"cmd": "mcp_call", "tool": "loop__search", "arguments": {"type": "status"}, "cwd": "relative/dir"}),
        false,
    );
    assert_eq!(bad_cwd[0]["ok"], false, "{bad_cwd:?}");
    assert!(bad_cwd[0]["error"].as_str().unwrap().contains("absolute path"), "{bad_cwd:?}");
    let gated = socket_exchange(
        keyed.path(),
        &json!({"cmd": "mcp_call", "tool": "loop__run", "arguments": {"tool": "other__run", "arguments": {}}, "capability_token": token}),
        false,
    );
    assert_eq!(gated[0]["ok"], false, "{gated:?}");
    assert!(gated[0]["error"].as_str().unwrap().contains("does not allow"), "{gated:?}");

    // Daemon without a trusted issuer key: any token fails closed.
    let unkeyed = TempDir::new("capu");
    let up = Command::new(loop_bin())
        .env_remove(TRUSTED_ISSUER_KEY_ENV)
        .arg("--dir")
        .arg(unkeyed.path())
        .args(["--json", "up", "--name", "capnokey", "--no-relay"])
        .output()
        .unwrap();
    assert!(up.status.success());
    assert!(run_loop_json(unkeyed.path(), None, &["add", "echo", "--", "/bin/echo"]).0);
    let no_key = socket_exchange(
        unkeyed.path(),
        &json!({"cmd": "run_command", "target": "echo", "args": ["x"], "capability_token": token}),
        true,
    );
    assert_eq!(exit_of(&no_key)["code"], 126, "{no_key:?}");
    assert!(exit_of(&no_key)["error"].as_str().unwrap().contains("no trusted issuer key"), "{no_key:?}");
}
