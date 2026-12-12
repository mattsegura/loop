// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// End-to-end tests exercising two real `loop` daemons over loopback iroh QUIC:
// directional trust, default-deny whitelists, `.loop.json` deny rules, fail-closed hooks
// (commands + tunnels), and instant revocation + running-command cancellation.

#![cfg(unix)]

use std::io::Read;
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
fn e2e_directional_trust_hooks_scopes_and_revocation() {
    let host_dir = TempDir::new("host");
    let client_dir = TempDir::new("cli");
    let work_dir = TempDir::new("ws");

    // 1. Start two local --no-relay daemons (workstation + laptop).
    let (ok, _) = run_loop_json(
        host_dir.path(),
        None,
        &["up", "--name", "workstation", "--no-relay"],
    );
    assert!(ok, "host daemon failed to start");
    let (ok, _) = run_loop_json(
        client_dir.path(),
        None,
        &["up", "--name", "laptop", "--no-relay"],
    );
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
            "expose",
            "cmd",
            "sleeper",
            "--no-args",
            "--timeout",
            "30",
            "--",
            "/bin/sleep",
            "30",
        ],
    );
    assert!(ok);
    let (ok, _) = run_loop_json(
        client_dir.path(),
        None,
        &[
            "expose",
            "cmd",
            "secret",
            "--no-args",
            "--",
            "/bin/echo",
            "client-secret",
        ],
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
    let (ok, res) = run_loop_json(
        client_dir.path(),
        None,
        &["run", "workstation/echo", "--", "hi"],
    );
    assert!(!ok, "pending client should be blocked: {res}");
    //    (b) Host CANNOT call client's exposed `secret` target (client's inbound status is `denied`).
    let (ok, res) = run_loop_json(host_dir.path(), None, &["run", "laptop/secret"]);
    assert!(
        !ok,
        "host must NOT gain inbound access when client joins: {res}"
    );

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

    let (ok, res) = run_loop_json(
        client_dir.path(),
        None,
        &["run", "workstation/echo", "--", "hello"],
    );
    assert!(ok, "allowed client should run echo: {res}");
    assert_eq!(res["stdout"].as_str().unwrap().trim(), "hello");

    let (ok, _) = run_loop_json(host_dir.path(), None, &["run", "laptop/secret"]);
    assert!(!ok, "host still must not have inbound access on client");

    // 7. `.loop.json` deny rule across aliases (`local/secret` must block on host named `laptop`).
    std::fs::write(
        work_dir.path().join(".loop.json"),
        r#"{ "allow": [], "deny": ["local/secret"] }"#,
    )
    .unwrap();
    let (ok, res) = run_loop_json(
        client_dir.path(),
        Some(work_dir.path()),
        &["run", "local/secret"],
    );
    assert!(!ok, "deny local/secret must block local/secret: {res}");
    let (ok, res) = run_loop_json(
        client_dir.path(),
        Some(work_dir.path()),
        &["run", "laptop/secret"],
    );
    assert!(
        !ok,
        "deny local/secret must also block laptop/secret: {res}"
    );
    // `--no-scope` after `<target>` must now work as documented.
    let (ok, res) = run_loop_json(
        client_dir.path(),
        Some(work_dir.path()),
        &["run", "local/secret", "--no-scope"],
    );
    assert!(ok, "--no-scope after target should work: {res}");
    assert_eq!(res["stdout"].as_str().unwrap().trim(), "client-secret");

    // 8. Fail-closed `after_call` redaction hook + empty-output fail-closed check.
    let (ok, _) = run_loop_json(
        host_dir.path(),
        None,
        &[
            "hook",
            "add",
            "redact",
            "--on",
            "after_call",
            "--target",
            "echo",
            "--",
            "/bin/sh",
            "-c",
            "cat >/dev/null; printf '%s' '{\"stdout\":\"[REDACTED]\\n\"}'",
        ],
    );
    assert!(ok);
    let (ok, res) = run_loop_json(
        client_dir.path(),
        None,
        &["run", "workstation/echo", "--", "secret"],
    );
    assert!(ok, "redacted echo failed: {res}");
    assert_eq!(res["stdout"].as_str(), Some("[REDACTED]\n"));

    // Replace hook with empty stdout -> must fail closed and NOT leak `secret`.
    let (ok, _) = run_loop_json(
        host_dir.path(),
        None,
        &[
            "hook",
            "add",
            "redact",
            "--on",
            "after_call",
            "--target",
            "echo",
            "--",
            "/bin/sh",
            "-c",
            "cat >/dev/null",
        ],
    );
    assert!(ok);
    let (ok, res) = run_loop_json(
        client_dir.path(),
        None,
        &["run", "workstation/echo", "--", "secret"],
    );
    assert!(!ok, "empty after_call stdout must fail closed: {res}");
    assert!(!res["stdout"].as_str().unwrap_or("").contains("secret"));

    // 9. `before_call` hook must ALSO enforce on tunnel targets (TCP).
    //    Start a real loopback TCP listener, expose it, verify `before_call` blocks tunnel streams,
    //    and verify `--listen 0.0.0.0` is refused by default.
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
    let (ok, _) = run_loop_json(
        host_dir.path(),
        None,
        &[
            "hook",
            "add",
            "block-tunnel",
            "--on",
            "before_call",
            "--target",
            "demo-tcp",
            "--",
            "/bin/sh",
            "-c",
            "cat >/dev/null; printf '{\"allow\":false,\"reason\":\"tunnel blocked by hook\"}'",
        ],
    );
    assert!(ok);
    // `loop tunnel` refuses non-loopback `--listen` by default.
    let out = run_loop(
        host_dir.path(),
        None,
        &["tunnel", "local/demo-tcp", "--listen", "0.0.0.0:19998"],
    );
    assert!(
        !out.status.success(),
        "tunnel --listen 0.0.0.0 must be refused by default"
    );

    // Connect through a real local tunnel listener and confirm the before_call hook blocks it
    // before upstream_listener ever receives a connection.
    upstream_listener.set_nonblocking(true).unwrap();
    let mut tunnel_proc = Command::new(loop_bin())
        .args([
            "--dir",
            host_dir.path().to_str().unwrap(),
            "tunnel",
            "local/demo-tcp",
            "--listen",
            "127.0.0.1:19997",
        ])
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(250));
    if let Ok(mut s) = std::net::TcpStream::connect("127.0.0.1:19997") {
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "blocked tunnel must close without forwarding data");
    }
    assert!(
        upstream_listener.accept().is_err(),
        "upstream TCP service must never receive a connection when before_call denies tunnel"
    );
    let _ = tunnel_proc.kill();
    let _ = tunnel_proc.wait();

    // 10. Revocation immediately terminates an active long-running remote command.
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
    assert!(
        !status.success(),
        "revoked sleeper command should exit non-zero"
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "revoke took too long to terminate active command: {:?}",
        start.elapsed()
    );

    // 11. Re-joining a peer that we previously revoked works outbound while keeping inbound revoked.
    let (ok, inv2) = run_loop_json(client_dir.path(), None, &["invite"]);
    assert!(ok);
    let ticket2 = inv2["ticket"].as_str().unwrap().to_string();
    let (ok, joined2) = run_loop_json(host_dir.path(), None, &["join", &ticket2, "--no-relay"]);
    assert!(
        ok,
        "explicit join to previously revoked peer must work outbound: {joined2}"
    );
    assert!(
        run_loop_json(
            client_dir.path(),
            None,
            &["allow", "workstation", "--only", "secret"]
        )
        .0
    );
    // Host can now call client's `secret` outbound, while client STILL remains revoked inbound on host!
    let (ok, res) = run_loop_json(host_dir.path(), None, &["run", "laptop/secret"]);
    assert!(ok, "outbound call after explicit join should work: {res}");
    assert_eq!(res["stdout"].as_str().unwrap().trim(), "client-secret");
    let (ok, res) = run_loop_json(
        client_dir.path(),
        None,
        &["run", "workstation/echo", "--", "nope"],
    );
    assert!(
        !ok,
        "revoked peer must stay blocked inbound even after host joins it: {res}"
    );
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
    // The manual option keeps the original opt-in, current-members-only behavior.
    call(&laptop, &["network", "create", "--manual"]);
    let first = call(&laptop, &["network", "invite", "tv"]);
    let ticket = first["ticket"].as_str().unwrap();
    denied(&tv, &["join", ticket]);
    call(&tv, &["network", "join", ticket]);
    denied(&agent, &["network", "join", ticket]);
    denied(&tv, &["network", "invite", "other"]);
    for name in ["mute", "private"] {
        call(
            &tv,
            &["expose", "cmd", name, "--no-args", "--", "/bin/echo", name],
        );
    }
    denied(&laptop, &["run", "tv/mute"]);
    call(&tv, &["expose", "shell"]);
    denied(&tv, &["network", "share", "shell"]);
    denied(&tv, &["network", "share", "*"]);
    call(&tv, &["network", "share", "mute"]);
    let second = call(&laptop, &["network", "invite", "agent"]);
    call(
        &agent,
        &["network", "join", second["ticket"].as_str().unwrap()],
    );
    call(&laptop, &["down"]);
    wait_member_count(&tv, 3);
    // A newly enrolled device did not receive a share issued before it joined.
    denied(&agent, &["run", "tv/mute"]);
    call(&tv, &["network", "share", "mute"]);
    let map = call(&agent, &["map"]);
    assert!(
        map["machines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == "laptop" && m["online"] == false),
        "{map}"
    );
    let targets = map["targets"].as_array().unwrap();
    assert_eq!(targets.len(), 1, "{map}");
    assert_eq!(targets[0]["target"], "tv/mute");
    assert_eq!(call(&agent, &["run", "tv/mute"])["stdout"], "mute\n");
    denied(&agent, &["run", "tv/private"]);
    call(
        &tv,
        &[
            "expose",
            "cmd",
            "mute",
            "--no-args",
            "--",
            "/bin/echo",
            "mute",
        ],
    );
    denied(&agent, &["run", "tv/mute"]);
    call(&tv, &["network", "share", "mute"]);
    call(&tv, &["network", "unshare"]);
    denied(&agent, &["run", "tv/mute"]);
    call(&tv, &["network", "share", "mute"]);
    // Restart without the owner. The returning peer
    // announces its address directly to the other member.
    call(&tv, &["down"]);
    call(&tv, &["up", "--no-relay"]);
    assert_eq!(call(&tv, &["network", "status"])["shared"], json!(["mute"]));
    std::thread::sleep(Duration::from_millis(450));
    assert_eq!(call(&agent, &["run", "tv/mute"])["stdout"], "mute\n");
    call(&laptop, &["up", "--no-relay"]);
    call(&laptop, &["network", "remove", "agent"]);
    wait_member_count(&tv, 2);
    denied(&agent, &["run", "tv/mute"]);
    call(&tv, &["network", "share", "mute"]);
    denied(&agent, &["run", "tv/mute"]);
}

#[test]
fn standalone_restart_and_finite_sharing_without_python() {
    let desk = TempDir::new("desk");
    let guest = TempDir::new("guest");
    let cli = |dir: &Path, args: &[&str]| {
        let out = Command::new(loop_bin())
            .env("PATH", "/nonexistent")
            .current_dir(dir)
            .arg("--dir")
            .arg(dir)
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{} failed: {}",
            args[0],
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let host = |args: &[&str]| cli(desk.path(), args);
    let caller = |args: &[&str]| cli(guest.path(), args);
    host(&["up", "--name", "desk", "--no-relay"]);
    caller(&["up", "--name", "guest", "--no-relay"]);
    host(&[
        "expose",
        "cmd",
        "ready",
        "--no-args",
        "--",
        "/bin/echo",
        "ready",
    ]);
    let invite = host(&["invite"]);
    caller(&["join", invite["ticket"].as_str().unwrap(), "--no-relay"]);
    let key = caller(&["status"]);
    host(&[
        "contacts",
        "add",
        "Alex",
        key["endpointId"].as_str().unwrap(),
    ]);
    let request = "Let Alex use my ready 6 times for 1 hour";
    assert_eq!(host(&["share", request])["applied"], false);
    assert_eq!(host(&["share", request, "--apply"])["remaining"], 6);
    let call = || run_loop(guest.path(), Some(guest.path()), &["run", "desk/ready"]);
    assert!(call().status.success());
    host(&["down"]);
    host(&["up", "--no-relay"]);
    let discovery = caller(&["map", "--peer", "desk"]);
    assert_eq!(discovery["machines"][0]["build"]["protocol"], 1);
    let allowed = std::thread::scope(|s| {
        let jobs = (0..15).map(|_| s.spawn(call)).collect::<Vec<_>>();
        jobs.into_iter()
            .map(|job| job.join().unwrap())
            .filter(|out| out.status.success())
            .count()
    });
    assert_eq!(allowed, 5);
    let access = run_loop(desk.path(), None, &["access"]);
    assert!(String::from_utf8_lossy(&access.stdout).contains("Exhausted"));
    assert!(!run_loop(desk.path(), None, &["share", request, "--apply"])
        .status
        .success());
    host(&["share", request, "--apply", "--replace"]);
    host(&["revoke", "guest"]);
    assert!(!call().status.success());
}
