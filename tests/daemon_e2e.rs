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
        let dir = PathBuf::from(format!("/tmp/lp-e2e-{tag}-{hex}"));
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

    // 2. Expose commands on BOTH machines (`echo` and `sleeper` on host; `secret` on client).
    let (ok, _) = run_loop_json(
        host_dir.path(),
        None,
        &["expose", "cmd", "echo", "--", "/bin/echo"],
    );
    assert!(ok);
    let (ok, _) = run_loop_json(
        host_dir.path(),
        None,
        &[
            "expose", "cmd", "sleeper", "--no-args", "--timeout", "30", "--", "/bin/sleep", "30",
        ],
    );
    assert!(ok);
    let (ok, _) = run_loop_json(
        client_dir.path(),
        None,
        &["expose", "cmd", "secret", "--no-args", "--", "/bin/echo", "client-secret"],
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
    let (ok, res) = run_loop_json(client_dir.path(), None, &["run", "workstation/echo", "--", "hi"]);
    assert!(!ok, "pending client should be blocked: {res}");
    //    (b) Host CANNOT call client's exposed `secret` target (client's inbound status is `denied`).
    let (ok, res) = run_loop_json(host_dir.path(), None, &["run", "laptop/secret"]);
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

    let (ok, res) = run_loop_json(client_dir.path(), None, &["run", "workstation/echo", "--", "hello"]);
    assert!(ok, "allowed client should run echo: {res}");
    assert_eq!(res["stdout"].as_str().unwrap().trim(), "hello");

    let (ok, _) = run_loop_json(host_dir.path(), None, &["run", "laptop/secret"]);
    assert!(!ok, "host still must not have inbound access on client");

    // 7. Loopback-only TCP tunnel listener enforcement (`--listen 0.0.0.0` refused by default).
    let upstream_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();
    let (ok, _) = run_loop_json(
        host_dir.path(),
        None,
        &[
            "expose",
            "tcp",
            "demo-tcp",
            &format!("127.0.0.1:{upstream_port}"),
        ],
    );
    assert!(ok);
    let out = run_loop(
        host_dir.path(),
        None,
        &["tunnel", "local/demo-tcp", "--listen", "0.0.0.0:19998"],
    );
    assert!(
        !out.status.success(),
        "tunnel --listen 0.0.0.0 must be refused by default"
    );

    // 8. Revocation immediately terminates an active long-running remote command.
    let mut running = Command::new(loop_bin())
        .args([
            "--dir",
            client_dir.path().to_str().unwrap(),
            "run",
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
    let (ok, inv2) = run_loop_json(client_dir.path(), None, &["invite", "--auto-allow"]);
    assert!(ok);
    let ticket2 = inv2["ticket"].as_str().unwrap().to_string();
    let (ok, joined2) = run_loop_json(
        host_dir.path(),
        None,
        &["join", &ticket2, "--no-relay"],
    );
    assert!(ok, "explicit join to previously revoked peer must work outbound: {joined2}");
    // Host can now call client's `secret` outbound, while client STILL remains revoked inbound on host!
    let (ok, res) = run_loop_json(host_dir.path(), None, &["run", "laptop/secret"]);
    assert!(ok, "outbound call after explicit join should work: {res}");
    assert_eq!(res["stdout"].as_str().unwrap().trim(), "client-secret");
    let (ok, res) = run_loop_json(client_dir.path(), None, &["run", "workstation/echo", "--", "nope"]);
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
        call(&tv, &["expose", "cmd", name, "--no-args", "--", "/bin/echo", name]);
    }
    call(&tv, &["expose", "shell"]);
    // Devices inside Your Loop get full access (commands + shell) automatically without `network share`.
    assert_eq!(call(&laptop, &["run", "tv/mute"])["stdout"], "mute\n");
    assert_eq!(
        call(&laptop, &["run", "tv/shell", "--", "/bin/echo", "full"])["stdout"],
        "full\n"
    );
    // Optional restriction: narrow to specific targets only (blocks `private` and `shell`).
    denied(&tv, &["network", "share", "shell"]);
    denied(&tv, &["network", "share", "*"]);
    call(&tv, &["network", "share", "mute"]);
    let second = call(&laptop, &["network", "invite", "agent"]);
    call(&agent, &["network", "join", second["ticket"].as_str().unwrap()]);
    call(&laptop, &["down"]);
    wait_member_count(&tv, 3);
    let map = call(&agent, &["map"]);
    assert!(map["machines"].as_array().unwrap().iter()
        .any(|m| m["name"] == "laptop" && m["online"] == false), "{map}");
    let targets = map["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 1, "{map}");
    assert_eq!(targets[0]["target"], "tv/mute");
    assert_eq!(call(&agent, &["run", "tv/mute"])["stdout"], "mute\n");
    denied(&agent, &["run", "tv/private"]);
    denied(&agent, &["run", "tv/shell", "--", "/bin/echo", "nope"]);
    // Re-exposing a target in restricted mode clears its share until re-shared.
    call(&tv, &["expose", "cmd", "mute", "--no-args", "--", "/bin/echo", "mute"]);
    denied(&agent, &["run", "tv/mute"]);
    call(&tv, &["network", "share", "mute"]);
    call(&tv, &["network", "unshare"]);
    denied(&agent, &["run", "tv/mute"]);
    // Restoring full access via `network share --all` re-enables all targets including shell.
    call(&tv, &["network", "share", "--all"]);
    assert_eq!(call(&agent, &["run", "tv/mute"])["stdout"], "mute\n");
    assert_eq!(call(&agent, &["run", "tv/private"])["stdout"], "private\n");
    assert_eq!(
        call(&agent, &["run", "tv/shell", "--", "/bin/echo", "back"])["stdout"],
        "back\n"
    );
    // Restart without the owner. The returning peer
    // announces its address directly to the other member.
    call(&tv, &["down"]);
    call(&tv, &["up", "--no-relay"]);
    assert_eq!(call(&tv, &["network", "status"])["fullAccess"], json!(true));
    std::thread::sleep(Duration::from_millis(450));
    assert_eq!(call(&agent, &["run", "tv/mute"])["stdout"], "mute\n");
    call(&laptop, &["up", "--no-relay"]);
    call(&laptop, &["network", "remove", "agent"]);
    wait_member_count(&tv, 2);
    denied(&agent, &["run", "tv/mute"]);
    call(&tv, &["network", "share", "--all"]);
    denied(&agent, &["run", "tv/mute"]);
}

#[test]
fn agent_discovery_and_run() {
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
    assert_eq!(call(&["run"]).1["code"], "invalid_arguments");
    assert_eq!(call(&["run", "--timeout", "0", "agent/demo"]).1["code"], "invalid_arguments");
    let (ok, preview) = call(&["run", "--dry-run", "--operation-id", "one", "agent/demo", "--", "--help", "--json"]);
    assert!(ok);
    assert_eq!(preview["args"], json!(["--help", "--json"]));
    assert!(!tmp.path().join("operations").exists());
    assert!(call(&["up", "--name", "agent", "--no-relay"]).0);
    assert!(call(&["expose", "cmd", "demo", "--", "/bin/echo"]).0);
    for name in ["inventory", "search", "map"] {
        let (ok, result) = call(&[name, "--peer", "agent"]);
        assert!(ok);
        assert_eq!(result["targets"][0]["target"], "agent/demo");
    }
    assert_eq!(call(&["inspect", "agent/demo"]).1["target"]["kind"], "cmd");
    assert_eq!(call(&["inspect", "agent/dem"]).1["code"], "target_unavailable");
    let run = ["run", "--no-input", "--operation-id", "one", "agent/demo", "--", "hello"];
    assert_eq!(call(&run).1["stdout"], "hello\n");
    assert_eq!(call(&run).1["code"], "duplicate_operation");
    assert!(call(&["expose", "cmd", "wait", "--", "/bin/sleep", "4"]).0);
    let (ok, result) = call(&["run", "--timeout", "1", "--no-input", "agent/wait"]);
    assert!(!ok);
    assert_eq!(result["code"], "timeout");
    assert_eq!(result["retryable"], false);
}
