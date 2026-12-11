//! Real CLI processes and same-machine QUIC peers, with no persistent user state.
#![cfg(unix)]

use serde_json::{json, Value};
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;
use tokio::time::{sleep, timeout};

const BIN: &str = env!("CARGO_BIN_EXE_loop");
const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/peer-lifecycle.sh"
);
const DEADLINE: Duration = Duration::from_secs(20);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        // A short path keeps the control sockets in this directory even on macOS.
        let dir = PathBuf::from(format!("/tmp/loop-it-{:016x}", getrandom::u64().unwrap()));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cli(home: &Path, verb: &str) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .env("HOME", home)
        .env("TMPDIR", home)
        .env("PATH", "/usr/bin:/bin")
        .env("TOKIO_WORKER_THREADS", "2")
        .current_dir(home)
        .stdin(Stdio::null())
        .arg(verb)
        .arg("--dir")
        .arg(home)
        .arg("--json");
    cmd
}

struct Peer {
    home: PathBuf,
    process: Child,
}

impl Peer {
    async fn start(root: &Scratch, name: &str) -> Self {
        let home = root.0.join(name);
        fs::create_dir(&home).unwrap();
        let log = fs::File::create(home.join("daemon.log")).unwrap();
        let process = cli(&home, "up")
            .args(["--foreground", "--no-relay", "--name", name])
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut peer = Self { home, process };
        timeout(DEADLINE, async {
            loop {
                assert!(
                    peer.process.try_wait().unwrap().is_none(),
                    "{name} exited during startup: {}",
                    fs::read_to_string(peer.home.join("daemon.log")).unwrap()
                );
                let status = peer.output("status", &[]).await;
                if status.status.success() {
                    assert_eq!(parse(&status)["name"], name);
                    break;
                }
                sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .expect("peer startup timed out");
        peer
    }

    async fn output(&self, verb: &str, args: &[&str]) -> Output {
        let mut cmd = tokio::process::Command::from(cli(&self.home, verb));
        cmd.args(args).kill_on_drop(true);
        timeout(DEADLINE, cmd.output())
            .await
            .unwrap_or_else(|_| panic!("loop {verb} timed out"))
            .unwrap()
    }

    async fn ok(&self, verb: &str, args: &[&str]) -> Value {
        let out = self.output(verb, args).await;
        assert!(
            out.status.success(),
            "loop {verb} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        parse(&out)
    }

    async fn denied(&self, target: &str, args: &[&str], reason: &str) {
        let mut run = vec![target, "--"];
        run.extend_from_slice(args);
        let out = self.output("run", &run).await;
        let v = parse(&out);
        assert!(
            !out.status.success() && v["ok"] == false,
            "unexpected success: {v}"
        );
        assert_eq!(v["stdout"], "");
        assert_eq!(v["stderr"], "");
        assert!(!v.to_string().contains("hello from host"));
        assert!(!String::from_utf8_lossy(&out.stderr).contains("hello from host"));
        assert_eq!(v["timedOut"], false);
        assert!(
            v["error"]
                .as_str()
                .is_some_and(|e| e.to_lowercase().contains(reason)),
            "expected {reason:?} in denial: {v}"
        );
    }

    async fn peer_record(&self) -> Value {
        let listing = self.ok("peers", &[]).await;
        let peers = listing["peers"].as_array().unwrap();
        assert_eq!(peers.len(), 1);
        peers[0].clone()
    }

    fn calls(&self) -> usize {
        match fs::read_to_string(self.home.join("calls")) {
            Ok(s) => s.lines().count(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
            Err(e) => panic!("cannot read invocation count: {e}"),
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        // We own this foreground child, including during setup failures and test panics.
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn parse(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).expect("expected a JSON CLI response")
}

async fn pending_pair(root: &Scratch) -> (Peer, Peer) {
    let host = Peer::start(root, "host").await;
    let guest = Peer::start(root, "guest").await;
    let invite = host.ok("invite", &[]).await;
    let joined = guest
        .ok("join", &[invite["ticket"].as_str().unwrap(), "--no-relay"])
        .await;
    assert_eq!(joined["hostApprovalStatus"], "pending");
    let peer = host.peer_record().await;
    assert_eq!(peer["name"], "guest");
    assert_eq!(peer["deviceId"], joined["myDeviceId"]);
    assert_eq!(peer["status"], "pending");
    host.ok(
        "expose",
        &[
            "cmd",
            "hello",
            "--no-args",
            "--timeout",
            "3",
            "--",
            "/bin/sh",
            FIXTURE,
            "command",
            host.home.to_str().unwrap(),
        ],
    )
    .await;
    (host, guest)
}

async fn approve(host: &Peer) {
    host.ok("allow", &["guest", "--only", "hello"]).await;
    let peer = host.peer_record().await;
    assert_eq!(peer["status"], "allowed");
    assert_eq!(peer["allowTargets"], json!(["hello"]));
    assert_eq!(peer["fullAccess"], false);
}

#[tokio::test]
async fn pending_approval_scoped_execution_and_revocation() {
    let root = Scratch::new();
    let (host, guest) = pending_pair(&root).await;
    guest.denied("host/hello", &[], "pending").await;
    assert_eq!(host.calls(), 0);

    // A real exposed target excluded by --only (not merely a misspelled target).
    host.ok(
        "expose",
        &[
            "cmd",
            "other",
            "--no-args",
            "--",
            "/usr/bin/printf",
            "other",
        ],
    )
    .await;
    approve(&host).await;
    assert_eq!(
        guest.ok("run", &["host/hello"]).await["stdout"],
        "hello from host\n"
    );
    guest.denied("host/other", &[], "not allowed").await;
    guest
        .denied("host/hello", &["extra"], "does not allow caller arguments")
        .await;
    assert_eq!(host.calls(), 1);

    host.ok("revoke", &["guest"]).await;
    assert_eq!(host.peer_record().await["status"], "revoked");
    guest.denied("host/hello", &[], "revoked").await;
    assert_eq!(host.calls(), 1);
}

#[tokio::test]
async fn remote_hooks_transform_output_and_fail_closed() {
    let root = Scratch::new();
    let (host, guest) = pending_pair(&root).await;
    approve(&host).await;
    for stage in ["before_call", "after_call"] {
        host.ok(
            "hook",
            &[
                "add",
                stage,
                "--on",
                stage,
                "--target",
                "hello",
                "--timeout",
                "3",
                "--",
                "/bin/sh",
                FIXTURE,
                stage,
                host.home.to_str().unwrap(),
            ],
        )
        .await;
    }
    assert_eq!(
        guest.ok("run", &["host/hello"]).await["stdout"],
        "reviewed output\n"
    );
    let guest_id = guest.ok("status", &[]).await["deviceId"].clone();
    for (file, stage) in [("before.json", "before_call"), ("after.json", "after_call")] {
        let received: Value =
            serde_json::from_slice(&fs::read(host.home.join(file)).unwrap()).unwrap();
        assert_eq!(received["stage"], stage);
        assert_eq!(received["peer"], "guest");
        assert_eq!(received["peerId"], guest_id);
        assert_eq!(received["remote"], true);
        assert_eq!(received["target"], "hello");
        if stage == "after_call" {
            assert_eq!(received["stdout"], "hello from host\n");
            assert_eq!(received["exitCode"], 0);
        }
    }
    fs::remove_file(host.home.join("after.json")).unwrap();
    for (flag, reason) in [
        ("reject", "fixture approval declined"),
        ("before-failed", "fail-closed"),
    ] {
        fs::write(host.home.join(flag), []).unwrap();
        guest.denied("host/hello", &[], reason).await;
        assert_eq!(
            host.calls(),
            1,
            "rejected call must not execute the command"
        );
        assert!(!host.home.join("after.json").exists());
        fs::remove_file(host.home.join(flag)).unwrap();
    }
    for flag in ["after-failed", "after-empty"] {
        let calls = host.calls();
        fs::write(host.home.join(flag), []).unwrap();
        guest.denied("host/hello", &[], "fail-closed").await;
        assert_eq!(
            host.calls(),
            calls + 1,
            "command ran before after-hook failure"
        );
        fs::remove_file(host.home.join(flag)).unwrap();
    }
}
