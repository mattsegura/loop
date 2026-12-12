// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
#![cfg(unix)]
use serde_json::{json, Value};
use std::{
    path::PathBuf,
    process::Command,
    time::{Duration, Instant},
};

struct Device(PathBuf);
impl Device {
    fn new(name: &str) -> Self {
        let path = PathBuf::from(format!(
            "/tmp/loop-delegate-{}",
            loop_pipe::operations::new_id().unwrap()
        ));
        std::fs::create_dir(&path).unwrap();
        let d = Self(path);
        d.ok(&["up", "--name", name, "--no-relay"]);
        d
    }
    fn run(&self, args: &[&str]) -> (bool, Value) {
        let o = Command::new(env!("CARGO_BIN_EXE_loop"))
            .current_dir(&self.0)
            .arg("--dir")
            .arg(&self.0)
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        (
            o.status.success(),
            serde_json::from_slice(&o.stdout)
                .unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&o.stderr))),
        )
    }
    fn ok(&self, args: &[&str]) -> Value {
        let (ok, data) = self.run(args);
        assert!(ok, "Command {} failed: {data}", args[0]);
        data
    }
    fn enroll(&self, other: &Self, name: &str) {
        let invite = self.ok(&["network", "invite", name]);
        other.ok(&[
            "network",
            "join",
            invite["ticket"].as_str().unwrap(),
            "--no-relay",
        ]);
    }
}
impl Drop for Device {
    fn drop(&mut self) {
        let _ = Command::new(env!("CARGO_BIN_EXE_loop"))
            .arg("--dir")
            .arg(&self.0)
            .arg("down")
            .output();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn until(mut predicate: impl FnMut() -> bool) {
    let start = Instant::now();
    while !predicate() {
        assert!(start.elapsed() < Duration::from_secs(12), "Wait exceeded");
        std::thread::sleep(Duration::from_millis(120));
    }
}

#[test]
fn personal_network_shares_current_and_future_tools_only_with_my_devices() {
    let owner = Device::new("home");
    let phone = Device::new("phone");
    let laptop = Device::new("laptop");
    let guest = Device::new("guest");
    let expose = |d: &Device, name: &str| {
        d.ok(&["expose", "cmd", name, "--no-args", "--", "/bin/echo", name]);
    };
    expose(&owner, "early");
    expose(&phone, "camera");
    owner.ok(&["expose", "shell"]);
    let initial = owner.ok(&["network", "create"]);
    assert_eq!(initial["personal"], true);
    assert_eq!(initial["shared"], json!(["early"]));
    owner.enroll(&phone, "phone");
    phone.ok(&["run", "home/early"]);
    owner.ok(&["run", "phone/camera"]);
    assert!(!phone.run(&["run", "home/shell", "--", "/bin/echo"]).0);
    let invite = owner.ok(&["invite"]);
    assert_eq!(invite["autoAllow"], false);
    guest.ok(&["join", invite["ticket"].as_str().unwrap(), "--no-relay"]);
    assert!(!guest.run(&["run", "home/early"]).0);
    owner.ok(&["allow", "guest", "--only", "early"]);
    guest.ok(&["run", "home/early"]);
    // Membership is relative to the caller, even after an individual grant.
    let guest_view = guest.ok(&["map"]);
    let side = |rows: &Value, key: &str, name: &str| {
        rows.as_array()
            .unwrap()
            .iter()
            .find(|r| r[key] == name)
            .unwrap()["loopSide"]
            .clone()
    };
    assert_eq!(side(&guest_view["machines"], "name", "guest"), "yourLoop");
    assert_eq!(side(&guest_view["machines"], "name", "home"), "otherLoop");
    let add = [
        "add",
        "late",
        "--desc",
        "Test later additions",
        "--",
        "/bin/echo",
        "ok",
    ];
    assert_eq!(owner.ok(&add)["visibleTo"], json!(["phone"]));
    phone.ok(&["run", "home/late"]);
    assert!(!guest.run(&["run", "home/late"]).0);
    owner.ok(&["target", "disable", "late"]);
    assert!(!phone.run(&["run", "home/late"]).0);
    let enabled = owner.ok(&["target", "enable", "late"]);
    assert_eq!(enabled["visibleTo"], json!(["phone"]));
    assert_eq!(enabled["grantsCleared"], false);
    phone.ok(&["run", "home/late"]);
    owner.enroll(&laptop, "laptop");
    until(|| laptop.run(&["run", "phone/camera"]).0);
    laptop.ok(&["run", "home/late"]);
    owner.ok(&["allow", "phone", "--only", "early"]);
    owner.ok(&["network", "unshare"]);
    let peers = owner.ok(&["peers"]);
    let access = owner.ok(&["access"]);
    for (name, expected) in [
        ("phone", "yourLoop"),
        ("laptop", "yourLoop"),
        ("guest", "otherLoop"),
    ] {
        assert_eq!(side(&peers["peers"], "name", name), expected);
        assert_eq!(side(&access["access"], "peer", name), expected);
    }
    assert_eq!(
        side(&owner.ok(&["map"])["machines"], "name", "phone"),
        "yourLoop"
    );
    assert!(!laptop.run(&["run", "home/early"]).0);
    let old_invite = owner.ok(&["network", "invite", "spare"]);
    assert_eq!(old_invite["autoAllow"], false);
    expose(&owner, "manual");
    assert!(!laptop.run(&["run", "home/manual"]).0);
    owner.ok(&["network", "personal"]);
    assert!(
        !guest
            .run(&["network", "join", old_invite["ticket"].as_str().unwrap()])
            .0
    );
    laptop.ok(&["run", "home/manual"]);
    assert!(!phone.run(&["run", "home/manual"]).0);
    owner.ok(&["network", "remove", "laptop"]);
    assert!(!laptop.run(&["run", "home/manual"]).0);
    until(|| {
        !phone.ok(&["network", "status"])["members"]
            .as_object()
            .unwrap()
            .values()
            .any(|v| v == "laptop")
    });
    assert!(!laptop.run(&["run", "phone/camera"]).0);
    phone.ok(&["run", "home/early"]);
    guest.ok(&["run", "home/early"]);
}

#[test]
fn capability_approval_access_and_receipts() {
    let host = Device::new("host");
    let client = Device::new("client");
    let manifest = json!({"name":"status","description":"Read TV state","program":"/bin/echo","fixedArgs":["muted"],"capability":{"id":"tv.state","effect":"readOnly","safeToRetry":true,"outputs":{"type":"string"}}});
    std::fs::write(host.0.join("tv.json"), manifest.to_string()).unwrap();
    host.ok(&["add", "--check", "tv.json"]);
    assert_eq!(host.ok(&["map"])["targets"], json!([]));
    host.ok(&["add", "tv.json"]);
    assert_eq!(
        host.ok(&["add", "--discover", "tv.state"])["existing"],
        json!(["host/status"])
    );
    host.ok(&[
        "add",
        "mute",
        "--desc",
        "Simulated action",
        "--",
        "/bin/echo",
        "action-should-not-run",
    ]);
    assert!(!host.run(&["verify", "local/mute"]).0);
    std::fs::write(
        host.0.join("metadata.json"),
        r#"{"id":"tv.mute","effect":"reversible","verification":"status"}"#,
    )
    .unwrap();
    host.ok(&["describe", "mute", "metadata.json"]);
    assert_eq!(host.ok(&["verify", "local/mute"])["stdout"], "muted\n");
    assert!(!host.run(&["add", "tv.json"]).0);
    let ticket = host.ok(&["invite"]);
    client.ok(&[
        "join",
        ticket["ticket"].as_str().unwrap(),
        "--name",
        "client",
        "--no-relay",
    ]);
    let (healthy, report) = client.run(&["doctor", "host/status"]);
    assert!(!healthy);
    assert_eq!(report["machines"][0]["availability"], "pending");
    assert_eq!(report["machines"][0]["online"], true);
    host.ok(&["allow", "client", "--only", "status"]);
    assert_eq!(
        client.ok(&["map", "tv.state"])["targets"][0]["capability"],
        json!({"id":"tv.state","effect":"readOnly","safeToRetry":true,"outputs":{"type":"string"},"inputs":null,"verification":null})
    );
    client.ok(&["doctor", "host/status"]);
    host.ok(&["network", "create"]);
    let ns = host.ok(&["network", "unshare"]);
    assert_eq!(ns["individual"], json!(["client"]));
    let a = host.ok(&["access"]);
    assert_eq!(a["access"][0]["targets"], json!(["status"]));
    assert_eq!(a["access"][0]["source"], "individual");
    let call = ["run", "--operation-id", "read1", "host/status"];
    assert_eq!(client.ok(&call)["stdout"], "muted\n");
    assert!(!client.run(&call).0);
    client.ok(&["down"]);
    client.ok(&["up", "--no-relay"]);
    assert_eq!(client.ok(&["receipt", "read1"])["status"], "succeeded");
    assert!(!client.run(&call).0);
    assert!(
        !client
            .run(&[
                "run",
                "--operation-id",
                "read1",
                "host/status",
                "--",
                "different"
            ])
            .0
    );
    host.ok(&["unexpose", "status"]);
    host.ok(&[
        "expose",
        "cmd",
        "status",
        "--no-args",
        "--",
        "/bin/echo",
        "new",
    ]);
    assert_eq!(
        host.ok(&["map", "host/status"])["targets"][0]["capability"]["id"],
        "status"
    );
}

#[test]
fn owner_transfer_removal_and_recovery() {
    let a = Device::new("a");
    let b = Device::new("b");
    let c = Device::new("c");
    a.ok(&["network", "create"]);
    a.enroll(&b, "b");
    a.enroll(&c, "c");
    until(|| a.ok(&["network", "status"])["pending"] == json!([]));
    assert!(!c.run(&["network", "transfer", "b"]).0);
    assert!(!a.run(&["network", "leave"]).0);
    let new_owner = a.ok(&["network", "transfer", "b"])["owner"].clone();
    until(|| {
        b.ok(&["network", "status"])["owner"] == new_owner
            && c.ok(&["network", "status"])["owner"] == new_owner
    });
    assert!(!a.run(&["network", "invite", "other"]).0);
    b.ok(&["network", "remove", "c"]);
    until(|| !c.run(&["network", "status"]).0);
    until(|| b.ok(&["network", "status"])["pendingRemovals"] == json!([]));
    c.ok(&["network", "create"]);
    c.ok(&["network", "leave"]);
    b.ok(&["down"]);
    let ns = a.ok(&["network", "recover"]);
    assert_eq!(ns["members"].as_object().unwrap().len(), 1);
    assert_eq!(ns["shared"], json!([]));
}

#[test]
fn durable_queue_with_pinned_providers() {
    let a = Device::new("primary");
    let b = Device::new("backup");
    let c = Device::new("controller");
    c.ok(&["network", "create"]);
    c.enroll(&a, "primary");
    c.enroll(&b, "backup");
    for (d, value) in [(&a, "first"), (&b, "second")] {
        d.ok(&[
            "add",
            "state",
            "--desc",
            "Get state",
            "--",
            "/bin/echo",
            value,
        ]);
        d.ok(&["network", "share", "state"]);
    }
    a.ok(&["down"]);
    c.ok(&["submit", "--operation-id", "cancelled", "primary/state"]);
    c.ok(&["cancel", "cancelled"]);
    c.ok(&[
        "submit",
        "--operation-id",
        "job1",
        "--providers",
        "primary,backup",
        "state",
    ]);
    c.ok(&["down"]);
    c.ok(&["up", "--no-relay"]);
    until(|| c.ok(&["job", "job1"])["status"] == "succeeded");
    let result = c.ok(&["job", "job1"]);
    assert_eq!(result["result"]["stdout"], "second\n");
    assert_eq!(result["target"], "backup/state");
    assert_eq!(c.ok(&["job", "cancelled"])["status"], "cancelled");
    assert!(
        !c.run(&["submit", "--operation-id", "job1", "backup/state"])
            .0
    );
}

#[test]
fn delayed_mcp_response_never_replays_a_write() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    let host = Device::new("host");
    let client = Device::new("client");
    // A synthetic MCP tool commits its change, then takes longer than the caller's deadline.
    let script = host.0.join("counter.sh");
    let count = host.0.join("count");
    std::fs::write(&script,r#"while IFS= read -r line; do
      id=$(printf '%s' "$line" | /usr/bin/sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      case "$line" in
       *'"initialize"'*) result='{"capabilities":{"tools":{}}}' ;;
       *'"tools/list"'*) result='{"tools":[{"name":"increment","inputSchema":{"type":"object"}}]}' ;;
       *'"tools/call"'*) echo add >> "$1"; /bin/sleep 3; result='{"content":[]}' ;;
       *) continue ;;
      esac
      printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$id" "$result"
    done"#).unwrap();
    host.ok(&[
        "expose",
        "pipe",
        "counter",
        "--",
        "/bin/sh",
        script.to_str().unwrap(),
        count.to_str().unwrap(),
    ]);
    let ticket = host.ok(&["invite"]);
    client.ok(&[
        "join",
        ticket["ticket"].as_str().unwrap(),
        "--name",
        "client",
        "--no-relay",
    ]);
    host.ok(&["allow", "client", "--only", "counter"]);
    let mut command = if let Some(adapter) = std::env::var_os("LOOP_TEST_STANDALONE_MCP") {
        Command::new(adapter)
    } else {
        let mut c = Command::new(env!("CARGO_BIN_EXE_loop"));
        c.args(["mcp", "--no-relay"]);
        c
    };
    let mut proc = command
        .arg("--dir")
        .arg(&client.0)
        .current_dir(&client.0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = proc.stdin.take().unwrap();
    let mut output = BufReader::new(proc.stdout.take().unwrap());
    let mut send = |id: usize, method: &str, params: Value| {
        writeln!(
            input,
            "{}",
            json!({"jsonrpc":"2.0","method":method,"id":id,"params":params})
        )
        .unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        serde_json::from_str::<Value>(&line).unwrap()
    };
    send(1, "initialize", json!({"protocolVersion":"2024-11-05"}));
    let list = send(
        2,
        "tools/call",
        json!({"name":"loop_search","arguments":{"inspect":"host/counter"}}),
    );
    assert!(list.to_string().contains("increment"), "{list}");
    let call = json!({"name":"loop_run","arguments":{"target":"host/counter","mcpTool":"increment","operationId":"write1","timeoutSecs":1}});
    let answer = send(3, "tools/call", call.clone());
    assert!(
        answer.to_string().to_lowercase().contains("unknown"),
        "{answer}"
    );
    let repeat = send(4, "tools/call", call);
    assert!(repeat.to_string().contains("already reserved"), "{repeat}");
    let receipt = send(
        5,
        "tools/call",
        json!({"name":"loop_inspect","arguments":{"type":"receipt","id":"write1"}}),
    );
    assert!(receipt.to_string().contains("unknown"), "{receipt}");
    assert_eq!(std::fs::read_to_string(count).unwrap(), "add\n");
    drop(input);
    proc.wait().unwrap();
}

#[test]
fn member_departure_updates_owner() {
    let owner = Device::new("owner");
    let guest = Device::new("guest");
    owner.ok(&["network", "create"]);
    owner.enroll(&guest, "guest");
    let left = guest.ok(&["network", "leave"]);
    assert_eq!(left["ownerConfirmed"], true, "{left}");
    assert_eq!(
        owner.ok(&["network", "status"])["members"]
            .as_object()
            .unwrap()
            .len(),
        1
    );
    guest.ok(&["network", "create"]);
}

#[test]
fn pairing_and_grants_never_cover_future_targets_or_new_privileges() {
    let host = Device::new("host");
    let client = Device::new("client");
    assert!(!host.run(&["invite", "--auto-allow"]).0);
    let ticket = host.ok(&["invite"]);
    client.ok(&[
        "join",
        ticket["ticket"].as_str().unwrap(),
        "--name",
        "client",
        "--no-relay",
    ]);
    let fixture = host.0.join("private-fixture");
    std::fs::write(&fixture, "private\n").unwrap();
    let expose = |name: &str| {
        host.ok(&[
            "expose",
            "cmd",
            name,
            "--no-args",
            "--",
            "/bin/bash",
            "-c",
            r#"if read -r value < "$1"; then echo visible; else echo isolated; fi"#,
            "fixture",
            fixture.to_str().unwrap(),
        ])
    };
    expose("probe");
    assert!(!host.run(&["allow", "client"]).0);
    for name in ["*", "future"] {
        assert!(!host.run(&["allow", "client", "--only", name]).0);
    }
    assert!(!client.run(&["run", "host/probe"]).0);
    host.ok(&["allow", "client", "--all"]);
    assert_eq!(client.ok(&["run", "host/probe"])["stdout"], "visible\n");
    expose("future");
    assert!(!client.run(&["run", "host/future"]).0);
    host.ok(&["allow", "client", "--only", "probe"]);
    assert_eq!(client.ok(&["run", "host/probe"])["stdout"], "visible\n");
    host.ok(&["unexpose", "probe"]);
    expose("probe");
    assert!(!client.run(&["run", "host/probe"]).0);
}
#[test]
fn trusted_device_shell_is_explicit_directional_and_revocable() {
    let host = Device::new("desk");
    let client = Device::new("laptop");
    let ticket = host.ok(&["invite"]);
    client.ok(&[
        "join",
        ticket["ticket"].as_str().unwrap(),
        "--name",
        "laptop",
        "--no-relay",
    ]);
    host.ok(&[
        "expose",
        "cmd",
        "check",
        "--no-args",
        "--",
        "/bin/echo",
        "ready",
    ]);
    let id = String::from("laptop");
    assert_eq!(
        host.ok(&["allow", &id, "--all"])["peer"]["fullAccess"],
        false
    );
    host.ok(&["expose", "shell"]);
    client.ok(&["expose", "shell"]);
    let call = ["run", "desk/shell", "--", "/bin/echo", "trusted"];
    assert!(!client.run(&call).0);
    assert!(!host.run(&["allow", &id, "--only", "shell"]).0);
    assert_eq!(
        host.ok(&["allow", &id, "--all"])["peer"]["fullAccess"],
        true
    );
    assert_eq!(client.ok(&call)["stdout"], "trusted\n");
    assert!(
        !host
            .run(&["run", "laptop/shell", "--", "/bin/echo", "reverse"])
            .0
    );
    host.ok(&["allow", &id, "--only", "check"]);
    assert!(!client.run(&call).0);
    assert_eq!(client.ok(&["run", "desk/check"])["stdout"], "ready\n");
    host.ok(&["allow", &id, "--all"]);
    host.ok(&["unexpose", "shell"]);
    assert_eq!(host.ok(&["peers"])["peers"][0]["fullAccess"], false);
    host.ok(&["expose", "shell"]);
    assert!(!client.run(&call).0);
    host.ok(&["allow", &id, "--all"]);
    assert_eq!(client.ok(&call)["stdout"], "trusted\n");
    host.ok(&["revoke", &id]);
    assert!(!client.run(&call).0);
}

fn join_fixture(host: &Device, client: &Device, name: &str) {
    let ticket = host.ok(&["invite"]);
    client.ok(&[
        "join",
        ticket["ticket"].as_str().unwrap(),
        "--name",
        name,
        "--no-relay",
    ]);
}

#[test]
fn finite_grants_serialize_calls_and_use_owner_inbox() {
    let host = Device::new("host");
    let client = Device::new("client");
    join_fixture(&host, &client, "client");
    host.ok(&[
        "expose",
        "cmd",
        "ping",
        "--no-args",
        "--",
        "/bin/echo",
        "pong",
    ]);
    let allow = ["allow", "client", "--only", "ping", "--max-uses", "1"];
    let call = ["run", "host/ping"];
    host.ok(&allow);
    assert!(!client.run(&["run", "host/ping", "--", "bad"]).0);
    std::thread::scope(|scope| {
        let a = scope.spawn(|| client.run(&call).0);
        let b = scope.spawn(|| client.run(&call).0);
        assert_ne!(a.join().unwrap(), b.join().unwrap());
    });
    assert!(!client.run(&call).0);
    host.ok(&[
        "allow",
        "client",
        "--only",
        "ping",
        "--max-uses",
        "1",
        "--approval-required",
    ]);
    for decision in ["deny", "approve"] {
        std::thread::scope(|scope| {
            let run = scope.spawn(|| client.run(&call));
            let start = Instant::now();
            loop {
                let report = host.ok(&["approvals"]);
                if let Some(ticket) = report["pending"][0]["approvalId"].as_str() {
                    assert_eq!(report["pending"][0]["arguments"]["peer"], "client");
                    host.ok(&["approvals", decision, ticket]);
                    break;
                }
                assert!(start.elapsed() < Duration::from_secs(5));
                std::thread::sleep(Duration::from_millis(40));
            }
            let (ok, res) = run.join().unwrap();
            assert_eq!(ok, decision == "approve", "{res}");
        });
    }
    assert!(!client.run(&call).0);
    host.ok(&["allow", "client", "--only", "ping", "--ttl-secs", "1"]);
    std::thread::sleep(Duration::from_millis(1100));
    assert!(!client.run(&call).0);
}

#[test]
fn mixed_grants_survive_restart_and_expire_during_a_call() {
    let host = Device::new("host");
    let client = Device::new("client");
    join_fixture(&host, &client, "client");
    host.ok(&["add", "ping", "--desc", "Reply", "--", "/bin/echo", "pong"]);
    host.ok(&[
        "expose",
        "cmd",
        "other",
        "--no-args",
        "--",
        "/bin/echo",
        "other",
    ]);
    host.ok(&["allow", "client", "--only", "ping"]);
    host.ok(&[
        "allow",
        "client",
        "--only",
        "other",
        "--max-uses",
        "1",
        "--keep",
    ]);
    assert_eq!(client.ok(&["run", "host/other"])["stdout"], "other\n");
    host.ok(&["down"]);
    let state: Value =
        serde_json::from_slice(&std::fs::read(host.0.join("state.json")).unwrap()).unwrap();
    let peer = state["peers"].as_object().unwrap().values().next().unwrap();
    assert_eq!(peer["grants"]["other"]["remaining"], 0);
    assert!(peer.get("allowTargets").is_none());
    assert!(state.get("actions").is_none());
    host.ok(&["up", "--no-relay"]);
    join_fixture(&host, &client, "client");
    assert!(!client.run(&["run", "host/other"]).0);
    assert_eq!(client.ok(&["run", "host/ping"])["stdout"], "pong\n");
    host.ok(&[
        "expose",
        "cmd",
        "slow",
        "--no-args",
        "--",
        "/bin/sleep",
        "10",
    ]);
    host.ok(&["allow", "client", "--only", "slow", "--ttl-secs", "2"]);
    let start = Instant::now();
    assert!(!client.run(&["run", "host/slow"]).0);
    assert!(start.elapsed() < Duration::from_secs(6));
}

#[test]
fn legacy_state_imports_only_exact_live_names() {
    let host = Device::new("migration");
    host.ok(&["down"]);
    let path = host.0.join("state.json");
    let legacy = json!({"version":2,"name":"host","capabilities":{"one":{"id":"demo.one"}},
        "peers":{"a":{"endpointId":"a","name":"old","status":"allowed","updatedAt":1,"allowTargets":["*","g*","one","missing","shell"]},
                 "b":{"endpointId":"b","name":"implicit","status":"allowed","updatedAt":1,"fullAccess":true}},
        "targets":{"one":{"kind":"cmd","name":"one","program":"/bin/echo"},
                   "git":{"kind":"cmd","name":"git","program":"/bin/echo"},
                   "shell":{"kind":"shell","name":"shell"}}});
    std::fs::write(&path, legacy.to_string()).unwrap();
    let state = loop_pipe::state::NodeState::load_or_create(&host.0, None).unwrap();
    assert_eq!(state.peers["a"].active_names(), vec!["one"]);
    assert_eq!(state.targets["one"].metadata.id, "demo.one");
    let reloaded = loop_pipe::state::NodeState::load_or_create(&host.0, None).unwrap();
    assert_eq!(reloaded.targets["one"].metadata.id, "demo.one");
    assert_eq!(reloaded.peers["a"].active_names(), vec!["one"]);
    assert!(!state.peers["a"].outbound);
    assert!(state.peers["b"].grants.is_empty());
    let mut experimental = legacy;
    experimental["actions"] = json!({"grants":[]});
    let original = experimental.to_string();
    std::fs::write(&path, &original).unwrap();
    assert!(loop_pipe::state::NodeState::load_or_create(&host.0, None).is_err());
    assert_eq!(std::fs::read_to_string(path).unwrap(), original);
}

#[test]
fn git_working_directory_and_pipe_use_the_same_grant_rules() {
    let host = Device::new("host");
    let client = Device::new("client");
    join_fixture(&host, &client, "client");
    let repo = host.0.join("fixture");
    assert!(Command::new("git")
        .args(["init", "--quiet"])
        .arg(&repo)
        .status()
        .unwrap()
        .success());
    std::fs::write(repo.join("sample.txt"), "synthetic").unwrap();
    host.ok(&[
        "expose",
        "cmd",
        "git",
        "--cwd",
        repo.to_str().unwrap(),
        "--allow-subcmds",
        "status",
        "--",
        "git",
    ]);
    host.ok(&["expose", "pipe", "stream", "--", "/bin/cat"]);
    host.ok(&["allow", "client", "--only", "git,stream", "--max-uses", "1"]);
    assert!(!client.run(&["run", "host/git", "--", "log"]).0);
    let report = client.ok(&["run", "host/git", "--", "status", "--porcelain"]);
    assert_eq!(report["stdout"], "?? sample.txt\n");
    assert!(!client.run(&["run", "host/git", "--", "status"]).0);
    let stream = || {
        Command::new(env!("CARGO_BIN_EXE_loop"))
            .arg("--dir")
            .arg(&client.0)
            .current_dir(&client.0)
            .args(["pipe", "host/stream"])
            .stdin(std::fs::File::open(repo.join("sample.txt")).unwrap())
            .output()
            .unwrap()
    };
    let first = stream();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(first.stdout, b"synthetic");
    assert!(!stream().status.success());
}

#[test]
fn delegation_splits_uses_and_cannot_restore_revoked_access() {
    let host = Device::new("host");
    let alice = Device::new("alice");
    let bob = Device::new("bob");
    join_fixture(&host, &alice, "alice");
    join_fixture(&host, &bob, "bob");
    join_fixture(&alice, &bob, "bob");
    host.ok(&["add", "ping", "--desc", "Reply", "--", "/bin/echo", "pong"]);
    let grant = [
        "allow",
        "alice",
        "--only",
        "ping",
        "--delegatable",
        "--max-uses",
        "3",
        "--ttl-secs",
        "600",
    ];
    let give = ["allow", "bob", "--from", "host/ping", "--max-uses", "1"];
    let ping = ["run", "host/ping"];
    host.ok(&["allow", "alice", "--only", "ping"]);
    assert!(!alice.run(&give).0);
    host.ok(&grant);
    assert!(
        !alice
            .run(&["allow", "bob", "--from", "host/ping", "--max-uses", "4"])
            .0
    );
    assert!(
        !alice
            .run(&[
                "allow",
                "bob",
                "--from",
                "host/ping",
                "--max-uses",
                "1",
                "--ttl-secs",
                "900"
            ])
            .0
    );
    let first = alice.ok(&give);
    assert_eq!(first["grant"]["remaining"], 1);
    assert!(first["grant"]["expiresAt"].is_number());
    assert!(!alice.run(&give).0);
    assert!(
        !bob.run(&["allow", "alice", "--from", "host/ping", "--max-uses", "1"])
            .0
    );
    assert_eq!(bob.ok(&ping)["stdout"], "pong\n");
    assert!(!bob.run(&ping).0);
    alice.ok(&give);
    alice.ok(&ping);
    assert!(!alice.run(&ping).0);
    bob.ok(&ping);
    assert!(!bob.run(&ping).0);
    host.ok(&grant);
    alice.ok(&give);
    host.ok(&grant);
    assert!(!bob.run(&ping).0);
    alice.ok(&give);
    host.ok(&["revoke", "alice"]);
    assert!(!bob.run(&ping).0);
    host.ok(&grant);
    host.ok(&["revoke", "bob"]);
    assert!(!alice.run(&give).0);
}

#[test]
fn delegated_call_keeps_owner_review_and_survives_restart() {
    let host = Device::new("host");
    let alice = Device::new("alice");
    let bob = Device::new("bob");
    join_fixture(&host, &alice, "alice");
    join_fixture(&host, &bob, "bob");
    let bob_id = bob.ok(&["status"])["endpointId"]
        .as_str()
        .unwrap()
        .to_owned();
    host.ok(&["add", "ping", "--desc", "Reply", "--", "/bin/echo", "pong"]);
    host.ok(&[
        "allow",
        "alice",
        "--only",
        "ping",
        "--delegatable",
        "--max-uses",
        "1",
        "--approval-required",
    ]);
    let result = alice.ok(&["allow", &bob_id, "--from", "host/ping", "--max-uses", "1"]);
    assert_eq!(result["grant"]["approvalRequired"], true);
    host.ok(&["down"]);
    host.ok(&["up", "--no-relay"]);
    join_fixture(&host, &bob, "bob");
    std::thread::scope(|scope| {
        let run = scope.spawn(|| bob.run(&["run", "host/ping"]));
        let start = Instant::now();
        loop {
            let report = host.ok(&["approvals"]);
            if let Some(id) = report["pending"][0]["approvalId"].as_str() {
                assert_eq!(report["pending"][0]["arguments"]["peer"], "bob");
                host.ok(&["approvals", "approve", id]);
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(40));
        }
        let (ok, reply) = run.join().unwrap();
        assert!(ok, "{reply}");
    });
}

#[test]
fn concurrent_transfers_cannot_double_spend_or_replace_owner_access() {
    let host = Device::new("host");
    let alice = Device::new("alice");
    let bob = Device::new("bob");
    let eve = Device::new("eve");
    for (peer, name) in [(&alice, "alice"), (&bob, "bob"), (&eve, "eve")] {
        join_fixture(&host, peer, name);
    }
    let id = |peer: &Device| {
        peer.ok(&["status"])["endpointId"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let bob_id = id(&bob);
    let eve_id = id(&eve);
    host.ok(&["add", "ping", "--desc", "Reply", "--", "/bin/echo", "pong"]);
    let give = |peer: &str| {
        alice
            .run(&["allow", peer, "--from", "host/ping", "--max-uses", "1"])
            .0
    };
    let replenish = [
        "allow",
        "alice",
        "--only",
        "ping",
        "--delegatable",
        "--max-uses",
        "1",
    ];
    host.ok(&replenish);
    std::thread::scope(|s| {
        let b = s.spawn(|| give(&bob_id));
        let e = s.spawn(|| give(&eve_id));
        assert_ne!(b.join().unwrap(), e.join().unwrap());
    });
    let ping = ["run", "host/ping"];
    assert_ne!(bob.run(&ping).0, eve.run(&ping).0);
    assert!(!alice.run(&ping).0);
    host.ok(&replenish);
    host.ok(&["allow", "bob", "--only", "ping", "--max-uses", "1"]);
    assert!(!give(&bob_id));
    bob.ok(&ping);
    assert!(!give(&bob_id));
    std::fs::write(alice.0.join(".loop.json"), r#"{"deny":["host/ping"]}"#).unwrap();
    assert!(!give(&eve_id));
    std::fs::remove_file(alice.0.join(".loop.json")).unwrap();
    alice.ok(&ping);
}

#[test]
fn network_shares_and_transfers_coexist_on_one_peer() {
    let host = Device::new("host");
    let alice = Device::new("alice");
    let bob = Device::new("bob");
    host.ok(&["network", "create", "--manual"]);
    host.enroll(&alice, "alice");
    host.enroll(&bob, "bob");
    host.ok(&["add", "ping", "--desc", "Reply", "--", "/bin/echo", "pong"]);
    host.ok(&["add", "info", "--desc", "State", "--", "/bin/echo", "ready"]);
    host.ok(&[
        "allow",
        "alice",
        "--only",
        "ping",
        "--delegatable",
        "--max-uses",
        "3",
    ]);
    let bob_id = bob.ok(&["status"])["endpointId"]
        .as_str()
        .unwrap()
        .to_owned();
    alice.ok(&["allow", &bob_id, "--from", "host/ping", "--max-uses", "2"]);
    host.ok(&["network", "share", "info"]);
    bob.ok(&["run", "host/info"]);
    bob.ok(&["run", "host/ping"]);
    host.ok(&["network", "unshare"]);
    assert!(!bob.run(&["run", "host/info"]).0);
    bob.ok(&["run", "host/ping"]);
    alice.ok(&["allow", &bob_id, "--from", "host/ping", "--max-uses", "1"]);
    host.ok(&["network", "remove", "alice"]);
    assert!(!bob.run(&["run", "host/ping"]).0);
}

#[test]
fn revoking_the_parent_cancels_an_active_delegated_call() {
    let host = Device::new("host");
    let alice = Device::new("alice");
    let bob = Device::new("bob");
    join_fixture(&host, &alice, "alice");
    join_fixture(&host, &bob, "bob");
    let started = host.0.join("started");
    host.ok(&[
        "expose",
        "cmd",
        "slow",
        "--no-args",
        "--",
        "/bin/sh",
        "-c",
        r#"echo started > "$1"; exec /bin/sleep 15"#,
        "fixture",
        started.to_str().unwrap(),
    ]);
    host.ok(&[
        "allow",
        "alice",
        "--only",
        "slow",
        "--max-uses",
        "1",
        "--delegatable",
    ]);
    let id = bob.ok(&["status"])["endpointId"]
        .as_str()
        .unwrap()
        .to_owned();
    alice.ok(&["allow", &id, "--from", "host/slow", "--max-uses", "1"]);
    std::thread::scope(|s| {
        let run = s.spawn(|| bob.run(&["run", "host/slow"]));
        until(|| started.exists());
        // Refreshing a pending contact must not detach an already-running
        // last use from the parent's revocation.
        join_fixture(&host, &bob, "bob");
        let before = Instant::now();
        host.ok(&["revoke", "alice"]);
        assert!(!run.join().unwrap().0);
        assert!(before.elapsed() < Duration::from_secs(5));
    });
}

#[test]
fn expiry_withdraws_pending_approval_before_owner_timeout() {
    let host = Device::new("host");
    let client = Device::new("client");
    join_fixture(&host, &client, "client");
    host.ok(&["add", "ping", "--desc", "Reply", "--", "/bin/echo", "pong"]);
    host.ok(&[
        "allow",
        "client",
        "--only",
        "ping",
        "--ttl-secs",
        "3",
        "--approval-required",
    ]);
    std::thread::scope(|s| {
        let run = s.spawn(|| client.run(&["run", "host/ping"]));
        until(|| host.ok(&["approvals"])["pending"][0]["approvalId"].is_string());
        let deadline = Instant::now() + Duration::from_secs(6);
        while !run.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        if !run.is_finished() {
            host.ok(&["revoke", "client"]);
            panic!("expired call still awaiting approval");
        }
        assert!(!run.join().unwrap().0);
        assert_eq!(host.ok(&["approvals"])["pending"], json!([]));
    });
}

#[test]
fn folder_scope_hides_alias_denials_from_map_and_run() {
    let host = Device::new("host");
    let client = Device::new("client");
    join_fixture(&host, &client, "client");
    host.ok(&["add", "ping", "--desc", "Reply", "--", "/bin/echo", "pong"]);
    host.ok(&["allow", "client", "--only", "ping"]);
    let status = host.ok(&["status"]);
    let endpoint = status["endpointId"].as_str().unwrap();
    let short = loop_pipe::identity::short_device_id(endpoint);
    let filter = |device: &Device, deny: &str| {
        std::fs::write(
            device.0.join(".loop.json"),
            json!({"allow":["host/*"],"deny":[format!("{deny}/ping")]}).to_string(),
        )
        .unwrap();
        assert_eq!(device.ok(&["map", "host/ping"])["targets"], json!([]));
        assert!(!device.run(&["run", "host/ping"]).0);
    };
    client.ok(&["run", "host/ping"]);
    filter(&client, &short);
    filter(&client, endpoint);
    filter(&host, "self");
}

#[test]
fn signed_bind_and_provider_dial_are_independent() {
    let owner = Device::new("owner");
    let studio = Device::new("studio");
    let alex = Device::new("alex");
    owner.ok(&["network", "create"]);
    owner.enroll(&studio, "studio");
    owner.enroll(&alex, "alex");
    until(|| owner.ok(&["network", "status"])["pending"] == json!([]));

    for device in [&owner, &studio] {
        device.ok(&[
            "add",
            "gpu.generate",
            "--desc",
            "Synthetic generation",
            "--",
            "/bin/echo",
            "fixture",
        ]);
        device.ok(&["allow", "alex", "--only", "gpu.generate"]);
    }
    studio.ok(&[
        "add",
        "gpu.admin",
        "--desc",
        "Private action",
        "--",
        "/bin/echo",
        "private",
    ]);
    studio.ok(&["expose", "tcp", "gpu.service", ":9980"]);
    alex.ok(&[
        "add",
        "gpu.generate",
        "--desc",
        "Collision",
        "--",
        "/bin/echo",
        "wrong",
    ]);
    let bind = ["network", "bind", "gpu", "studio", "--ttl-secs", "600"];
    assert!(!alex.run(&bind).0);
    let catalog = owner.ok(&bind);
    let key = studio.ok(&["status"])["endpointId"].clone();
    assert_eq!(catalog["bindings"]["gpu"]["provider"], key);
    until(|| {
        studio.ok(&["network", "status"])["bindings"] == catalog["bindings"]
            && alex.ok(&["network", "status"])["bindings"] == catalog["bindings"]
    });
    assert!(
        !owner
            .run(&["network", "bind", "gpu", "local", "--ttl-secs", "900"])
            .0
    );
    assert!(
        !owner
            .run(&[
                "allow",
                "alex",
                "--only",
                "gpu.generate",
                "--max-uses",
                "1",
                "--ttl-secs",
                "10"
            ])
            .0
    );
    assert!(!alex.run(&["run", "owner/gpu.generate"]).0);
    assert!(!alex.run(&["run", "studio/gpu.generate"]).0);
    assert!(!alex.run(&["run", "gpu.generate"]).0);
    assert_eq!(studio.ok(&["run", "gpu.generate"])["stdout"], "fixture\n");
    assert!(!studio.run(&["network", "share", "gpu.generate"]).0);
    assert!(!studio.run(&["allow", "alex", "--only", "gpu.generate"]).0);
    assert!(
        !studio
            .run(&[
                "allow",
                "alex",
                "--only",
                "gpu.service",
                "--max-uses",
                "1",
                "--ttl-secs",
                "10"
            ])
            .0
    );
    assert!(
        !studio
            .run(&[
                "allow",
                "alex",
                "--only",
                "gpu.generate",
                "--max-uses",
                "1",
                "--ttl-secs",
                "900"
            ])
            .0
    );
    assert!(
        !studio
            .run(&[
                "allow",
                "alex",
                "--all",
                "--max-uses",
                "1",
                "--ttl-secs",
                "20"
            ])
            .0
    );
    let dial = [
        "allow",
        "alex",
        "--only",
        "gpu.generate",
        "--max-uses",
        "2",
        "--ttl-secs",
        "120",
    ];
    studio.ok(&dial);
    let map = alex.ok(&["map", "gpu"]);
    assert_eq!(map["targets"].as_array().unwrap().len(), 1, "{map}");
    assert_eq!(map["targets"][0]["resource"], "gpu");
    assert_eq!(map["targets"][0]["target"], "studio/gpu.generate");
    let report = alex.ok(&["doctor", "gpu.generate"]);
    assert_eq!(report["machines"].as_array().unwrap().len(), 1);
    assert_eq!(report["targets"], json!(["studio/gpu.generate"]));
    assert!(!alex.run(&["verify", "gpu.generate"]).0);
    assert!(
        !alex
            .run(&["submit", "--providers", "owner", "gpu.generate"])
            .0
    );
    // Neither a local collision nor a folder default can replace a signed route.
    let scope = alex.0.join(".loop.json");
    std::fs::write(
        &scope,
        json!({"defaultPeer":"owner","deny":[format!("{}/gpu.generate",key.as_str().unwrap())]})
            .to_string(),
    )
    .unwrap();
    assert!(!alex.run(&["run", "gpu.generate"]).0);
    std::fs::write(&scope, r#"{"defaultPeer":"owner","allow":["studio/*"]}"#).unwrap();
    assert!(!alex.run(&["run", "studio/gpu.admin"]).0);
    assert!(!alex.run(&["run", "studio/gpu.generate", "--", "extra"]).0);
    let first = ["run", "--operation-id", "gen01", "gpu.generate"];
    assert_eq!(alex.ok(&first)["stdout"], "fixture\n");
    std::fs::remove_file(scope).unwrap();
    let query = ["receipt", "gen01", "--provider"];
    let receipt = alex.ok(&query);
    assert_eq!(receipt["status"], "succeeded");
    assert_eq!(receipt["receipt"]["exitCode"], 0);
    assert_eq!(receipt["provider"], key);
    assert!(!receipt.to_string().contains("fixture"));
    assert!(!owner.run(&query).0);
    assert!(!alex.run(&first).0);
    alex.ok(&["run", "--operation-id", "gen02", "studio/gpu.generate"]);
    assert!(!alex.run(&["run", "studio/gpu.generate"]).0);
    assert!(!alex.run(&["run", "gpu.generate"]).0);
    alex.ok(&["submit", "--operation-id", "stale", "gpu.admin"]);
    assert_eq!(alex.ok(&query), receipt);
    studio.ok(&["down"]);
    studio.ok(&["up", "--no-relay"]);
    until(|| alex.run(&query).0);
    assert_eq!(alex.ok(&query), receipt);
    studio.ok(&dial);
    let withdrawn = owner.ok(&["network", "unbind", "gpu"]);
    until(|| {
        studio.ok(&["network", "status"])["bindings"] == withdrawn["bindings"]
            && alex.ok(&["network", "status"])["bindings"] == withdrawn["bindings"]
    });
    assert!(!studio.run(&dial).0);
    assert!(!alex.run(&["run", "gpu.generate"]).0);
    assert!(!alex.run(&["submit", "gpu.generate"]).0);
    until(|| alex.ok(&["job", "stale"])["status"] == "failed");
    assert!(!alex.run(&["run", "studio/gpu.generate"]).0);
    let reassigned = owner.ok(&["network", "bind", "gpu", "local", "--ttl-secs", "600"]);
    until(|| alex.ok(&["network", "status"])["bindings"] == reassigned["bindings"]);
    assert!(!alex.run(&["run", "owner/gpu.generate"]).0);
    owner.ok(&dial);
    assert_eq!(alex.ok(&["run", "gpu.generate"])["stdout"], "fixture\n");
    alex.ok(&["submit", "--operation-id", "queued", "gpu.generate"]);
    until(|| alex.ok(&["job", "queued"])["status"] == "succeeded");
    assert_eq!(
        alex.ok(&["receipt", "queued", "--provider"])["provider"],
        owner.ok(&["status"])["endpointId"]
    );
    assert!(!alex.run(&["run", "studio/gpu.generate"]).0);
    assert_eq!(alex.ok(&query), receipt);
}

#[test]
fn binding_expiry_blocks_a_local_collision_and_invalidates_waiting_work() {
    let d = Device::new("meter");
    let manifest = json!({
        "name":"sensor.read","description":"Synthetic reading","program":"/bin/echo",
        "fixedArgs":["23"],"capability":{"effect":"readOnly"}
    });
    std::fs::write(d.0.join("sensor.json"), manifest.to_string()).unwrap();
    d.ok(&["add", "sensor.json"]);
    assert_eq!(d.ok(&["run", "sensor.read"])["stdout"], "23\n");
    assert!(!d.run(&["submit", "sensor.read"]).0);
    d.ok(&["network", "create"]);
    d.ok(&["network", "bind", "sensor", "local", "--ttl-secs", "4"]);
    assert_eq!(d.ok(&["verify", "sensor.read"])["stdout"], "23\n");
    d.ok(&["submit", "--operation-id", "waiting", "sensor.unavailable"]);
    d.ok(&["down"]);
    d.ok(&["up", "--no-relay"]);
    until(|| d.ok(&["map", "sensor.read"])["targets"] == json!([]));
    for op in ["run", "doctor", "verify", "submit"] {
        assert!(!d.run(&[op, "sensor.read"]).0, "{op}");
    }
    assert!(!d.run(&["run", "local/sensor.read"]).0);
    d.ok(&["network", "bind", "sensor", "local", "--ttl-secs", "300"]);
    d.ok(&[
        "add",
        "sensor.unavailable",
        "--desc",
        "New action",
        "--",
        "/bin/echo",
        "unexpected",
    ]);
    until(|| d.ok(&["job", "waiting"])["status"] == "failed");
    let old = d.ok(&["job", "waiting"]);
    assert!(old["result"]["error"].as_str().unwrap().contains("binding"));
    let fresh = d.ok(&["run", "--operation-id", "fresh", "sensor.read"]);
    assert_ne!(fresh["receipt"]["bindingRevision"], old["bindingRevision"]);
}

#[test]
fn live_cancel_is_scoped_to_the_caller_and_operation() {
    let owner = Device::new("studio");
    let alex = Device::new("alex");
    let pat = Device::new("pat");
    owner.ok(&["network", "create"]);
    owner.ok(&["network", "bind", "compute", "local", "--ttl-secs", "300"]);
    owner.enroll(&alex, "alex");
    owner.enroll(&pat, "pat");
    let started = owner.0.join("workers");
    owner.ok(&[
        "add",
        "compute.slow",
        "--desc",
        "Synthetic work",
        "--",
        "/bin/sh",
        "-c",
        r#"printf s >> "$1"; exec /bin/sleep 20"#,
        "fixture",
        started.to_str().unwrap(),
    ]);
    for caller in ["alex", "pat"] {
        owner.ok(&[
            "allow",
            caller,
            "--only",
            "compute.slow",
            "--max-uses",
            "1",
            "--ttl-secs",
            "120",
        ]);
    }
    let run = ["run", "--operation-id", "sameid", "compute.slow"];
    let receipt = ["receipt", "sameid", "--provider"];
    let cancel = ["cancel", "sameid"];
    std::thread::scope(|scope| {
        let a = scope.spawn(|| alex.run(&run));
        let b = scope.spawn(|| pat.run(&run));
        until(|| {
            std::fs::read(&started).is_ok_and(|v| v == b"ss")
                && alex.run(&receipt).1["status"] == "dispatching"
                && pat.run(&receipt).1["status"] == "dispatching"
        });
        assert!(!owner.run(&cancel).0);
        let before = Instant::now();
        assert_eq!(alex.ok(&cancel)["cancelRequested"], true);
        assert!(!a.join().unwrap().0);
        assert!(before.elapsed() < Duration::from_secs(5));
        let stopped = alex.ok(&receipt);
        assert_eq!(stopped["status"], "unknown");
        assert_eq!(stopped["receipt"]["exitCode"], 130);
        assert!(!alex.run(&cancel).0);
        assert_eq!(pat.ok(&receipt)["status"], "dispatching");
        assert_eq!(pat.ok(&cancel)["cancelRequested"], true);
        assert!(!b.join().unwrap().0);
    });
    assert!(!alex.run(&["run", "studio/compute.slow"]).0);
    assert_eq!(
        owner.ok(&["network", "status"])["bindings"]["compute"]["provider"],
        owner.ok(&["status"])["endpointId"]
    );
}

#[test]
fn queue_free_slots_accept_later_work() {
    let d = Device::new("controller");
    let gate = d.0.join("release");
    let script = d.0.join("wait.sh");
    std::fs::write(
        &script,
        r#"for i in 1 2 3 4 5 6 7 8; do
  [ -f "$1" ] && exit 0
  sleep 1
done
exit 1
"#,
    )
    .unwrap();
    d.ok(&[
        "add",
        "slow",
        "--desc",
        "Wait for release",
        "--",
        "/bin/sh",
        script.to_str().unwrap(),
        gate.to_str().unwrap(),
    ]);
    d.ok(&["add", "fast", "--desc", "Reply", "--", "/bin/echo", "ok"]);
    d.ok(&["submit", "--operation-id", "first", "local/slow"]);
    until(|| d.ok(&["job", "first"])["status"] == "dispatching");
    d.ok(&["submit", "--operation-id", "second", "local/fast"]);
    until(|| d.ok(&["job", "second"])["status"] == "succeeded");
    let first = d.ok(&["job", "first"]);
    std::fs::write(gate, "").unwrap();
    assert_eq!(first["status"], "dispatching");
    until(|| d.ok(&["job", "first"])["status"] == "succeeded");
}
