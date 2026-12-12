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
