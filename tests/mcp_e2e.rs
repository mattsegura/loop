// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// End-to-end test for the built-in `loop mcp` server over two real `loop` daemons.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

fn loop_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_loop"))
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut rand = [0u8; 4];
        getrandom::fill(&mut rand).unwrap();
        let hex: String = rand.iter().map(|b| format!("{b:02x}")).collect();
        // Keep path short so Unix socket fits comfortably inside 92 chars.
        let dir = PathBuf::from(format!("/tmp/lp-mcp-{tag}-{hex}"));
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

struct McpClientProc {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpClientProc {
    fn spawn(data_dir: &Path, cwd: &Path) -> Self {
        Self::spawn_options(data_dir, cwd, &[])
    }
    fn spawn_options(data_dir: &Path, cwd: &Path, flags: &[&str]) -> Self {
        let mut child = Command::new(loop_bin())
            .args(["mcp", "--no-relay"])
            .args(flags)
            .args([
                "--dir",
                data_dir.to_str().unwrap(),
                "--cwd",
                cwd.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to spawn loop-mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
            next_id: 1,
        }
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        writeln!(self.stdin, "{payload}").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        serde_json::from_str(line.trim()).unwrap_or_else(|e| {
            panic!("Expected JSON-RPC reply for {method}, got err={e}, line={line:?}")
        })
    }

    fn notify(&mut self, method: &str, params: Value) {
        let payload = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        });
        writeln!(self.stdin, "{payload}").unwrap();
        self.stdin.flush().unwrap();
    }
}

impl Drop for McpClientProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_mock_http_mcp() -> (u16, Arc<AtomicUsize>, Arc<AtomicBool>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let calls_bg = calls.clone();
    let stop_bg = stop.clone();

    std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut reader = BufReader::new(stream.try_clone().unwrap());

            let mut req_line = String::new();
            if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                continue;
            }
            let path = req_line.split_whitespace().nth(1).unwrap_or("");
            let mut content_len: usize = 0;
            let mut session_id = String::new();
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    let kl = k.trim().to_ascii_lowercase();
                    if kl == "content-length" {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if kl == "mcp-session-id" {
                        session_id = v.trim().to_string();
                    }
                }
            }
            let mut body_buf = vec![0u8; content_len];
            if content_len > 0 && reader.read_exact(&mut body_buf).is_err() {
                continue;
            }
            if path != "/mcp" {
                let _ = write!(
                    stream,
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found"
                );
                continue;
            }
            let Ok(msg) = serde_json::from_slice::<Value>(&body_buf) else {
                continue;
            };
            let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
            let id = msg.get("id").cloned();

            match method {
                "initialize" => {
                    let resp_body = json!({
                        "jsonrpc": "2.0",
                        "id": id.unwrap_or(json!(1)),
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "mock-http-mcp", "version": "1.0.0" }
                        }
                    })
                    .to_string();
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess_live_1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                }
                "notifications/initialized" => {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 202 Accepted\r\nMcp-Session-Id: sess_live_1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                }
                "tools/list" => {
                    // Return Streamable HTTP SSE format to verify both SSE and Mcp-Session-Id.
                    let event = format!(
                        "event: message\ndata: {}\n\n",
                        json!({
                            "jsonrpc": "2.0",
                            "id": id.unwrap_or(json!(2)),
                            "result": {
                                "tools": [{
                                    "name": "shared_counter",
                                    "description": "Increment shared HTTP MCP counter",
                                    "inputSchema": { "type": "object", "properties": {} }
                                }]
                            }
                        })
                    );
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nMcp-Session-Id: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        session_id,
                        event.len(),
                        event
                    );
                }
                "tools/call" => {
                    let n = calls_bg.fetch_add(1, Ordering::SeqCst) + 1;
                    let text = json!({ "count": n, "session": session_id }).to_string();
                    let resp_body = json!({
                        "jsonrpc": "2.0",
                        "id": id.unwrap_or(json!(3)),
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }
                    })
                    .to_string();
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        session_id,
                        resp_body.len(),
                        resp_body
                    );
                }
                _ => {
                    let resp_body = json!({
                        "jsonrpc": "2.0",
                        "id": id.unwrap_or(Value::Null),
                        "error": { "code": -32601, "message": "Method not found" }
                    })
                    .to_string();
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                }
            }
        }
    });

    (port, calls, stop)
}

#[test]
fn e2e_loop_mcp_pipe_and_http_targets() {
    let host_dir = TempDir::new("mcph");
    let client_dir = TempDir::new("mcpc");
    let work_dir = TempDir::new("mcpw");

    let (http_port, http_calls, http_stop) = spawn_mock_http_mcp();

    // Zero-dependency POSIX shell stdio MCP server tracking PID, call count, and hook env.
    let stdio_script = r#"
count=0
while IFS= read -r line; do
  case "$line" in
    *'"initialize"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"sh-mcp","version":"1.0"}}}\n' "${id:-1}"
      ;;
    *'"tools/list"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"whoami","description":"PID and tag","inputSchema":{"type":"object"}}]}}\n' "${id:-2}"
      ;;
    *'"tools/call"'*)
      id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
      count=$((count + 1))
      printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"{\\"pid\\":%s,\\"count\\":%s,\\"tag\\":\\"%s\\"}"}],"isError":false}}\n' "${id:-3}" "$$" "$count" "${LOOP_E2E_TAG:-}"
      ;;
  esac
done
"#;

    let (ok, _) = run_loop_json(
        host_dir.path(),
        None,
        &["up", "--name", "workstation", "--no-relay"],
    );
    assert!(ok);
    let (ok, _) = run_loop_json(
        client_dir.path(),
        None,
        &["up", "--name", "laptop", "--no-relay"],
    );
    assert!(ok);

    let (ok, _) = run_loop_json(
        host_dir.path(),
        None,
        &[
            "expose",
            "pipe",
            "stdio-mcp",
            "--",
            "/bin/sh",
            "-c",
            stdio_script,
        ],
    );
    assert!(ok);
    let (ok, _) = run_loop_json(
        host_dir.path(),
        None,
        &[
            "expose",
            "tcp",
            "http-mcp",
            &format!("127.0.0.1:{http_port}"),
        ],
    );
    assert!(ok);
    let (ok, _) = run_loop_json(
        host_dir.path(),
        None,
        &[
            "hook",
            "add",
            "tag-pipe",
            "--on",
            "before_call",
            "--target",
            "stdio-mcp",
            "--",
            "/bin/sh",
            "-c",
            "cat >/dev/null; printf '{\"allow\":true,\"env\":{\"LOOP_E2E_TAG\":\"hook-ok\"}}'",
        ],
    );
    assert!(ok);

    let (ok, inv) = run_loop_json(host_dir.path(), None, &["invite", "--auto-allow"]);
    assert!(ok);
    let ticket = inv["ticket"].as_str().unwrap().to_string();
    let (ok, _) = run_loop_json(
        client_dir.path(),
        None,
        &["join", &ticket, "--name", "laptop", "--no-relay"],
    );
    assert!(ok);

    let mut mcp = McpClientProc::spawn(client_dir.path(), work_dir.path());
    let init = mcp.request("initialize", json!({ "protocolVersion": "2024-11-05" }));
    assert_eq!(init["result"]["serverInfo"]["name"], "loop-mcp");
    mcp.notify("notifications/initialized", json!({}));

    // 1. Discover both pipe and tcp targets via loop_search.
    let map_res = mcp.request(
        "tools/call",
        json!({ "name": "loop_search", "arguments": {} }),
    );
    let map_text = map_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        map_text.contains("workstation/stdio-mcp"),
        "missing stdio-mcp: {map_text}"
    );
    assert!(
        map_text.contains("workstation/http-mcp"),
        "missing http-mcp: {map_text}"
    );

    // 2. Inspect and call `pipe` stdio MCP server (pooled PID + hook env injection).
    let pipe_tools = mcp.request(
        "tools/call",
        json!({ "name": "loop_search", "arguments": { "inspect": "workstation/stdio-mcp" } }),
    );
    let pipe_tools_json: Value =
        serde_json::from_str(pipe_tools["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(pipe_tools_json["kind"], "pipe");
    assert_eq!(pipe_tools_json["tools"][0]["name"], "whoami");

    let p1 = mcp.request(
        "tools/call",
        json!({ "name": "loop_run", "arguments": { "target": "workstation/stdio-mcp", "mcpTool": "whoami" } }),
    );
    let p2 = mcp.request(
        "tools/call",
        json!({ "name": "loop_run", "arguments": { "target": "workstation/stdio-mcp", "mcpTool": "whoami" } }),
    );
    let p1_body: Value =
        serde_json::from_str(p1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let p2_body: Value =
        serde_json::from_str(p2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        p1_body["pid"], p2_body["pid"],
        "loop-mcp should reuse pooled pipe session"
    );
    assert_eq!(p1_body["count"], 1);
    assert_eq!(p2_body["count"], 2);
    assert_eq!(p1_body["tag"], "hook-ok");

    // 3. Inspect and call `tcp` Streamable HTTP MCP server directly through loop-mcp (no `loop tunnel`!).
    let http_tools = mcp.request(
        "tools/call",
        json!({ "name": "loop_inspect", "arguments": { "type": "mcp", "target": "workstation/http-mcp" } }),
    );
    let http_tools_json: Value =
        serde_json::from_str(http_tools["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(http_tools_json["kind"], "tcp");
    assert_eq!(http_tools_json["httpPath"], "/mcp");
    assert_eq!(http_tools_json["tools"][0]["name"], "shared_counter");

    let h1 = mcp.request(
        "tools/call",
        json!({ "name": "loop_run", "arguments": { "target": "workstation/http-mcp", "mcpTool": "shared_counter" } }),
    );
    let h2 = mcp.request(
        "tools/call",
        json!({ "name": "loop_run", "arguments": { "target": "workstation/http-mcp", "mcpTool": "shared_counter" } }),
    );
    let h1_body: Value =
        serde_json::from_str(h1["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let h2_body: Value =
        serde_json::from_str(h2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(h1_body["count"], 1);
    assert_eq!(h2_body["count"], 2);
    assert_eq!(h1_body["session"], "sess_live_1");
    assert_eq!(h2_body["session"], "sess_live_1");
    assert_eq!(http_calls.load(Ordering::SeqCst), 2);

    // 4. Live `.loop.json` deny blocks cached HTTP and pipe sessions immediately.
    std::fs::write(
        work_dir.path().join(".loop.json"),
        r#"{ "allow": [], "deny": ["workstation/http-mcp", "workstation/stdio-mcp"] }"#,
    )
    .unwrap();
    let denied_http = mcp.request(
        "tools/call",
        json!({ "name": "loop_run", "arguments": { "target": "workstation/http-mcp", "mcpTool": "shared_counter" } }),
    );
    assert!(
        denied_http.get("error").is_some(),
        "denied http-mcp should error: {denied_http}"
    );
    let denied_pipe = mcp.request(
        "tools/call",
        json!({ "name": "loop_run", "arguments": { "target": "workstation/stdio-mcp", "mcpTool": "whoami" } }),
    );
    assert!(
        denied_pipe.get("error").is_some(),
        "denied stdio-mcp should error: {denied_pipe}"
    );
    std::fs::remove_file(work_dir.path().join(".loop.json")).unwrap();

    // 5. Revoking laptop blocks both MCP targets.
    let (ok, _) = run_loop_json(host_dir.path(), None, &["revoke", "laptop"]);
    assert!(ok);
    let revoked_http = mcp.request(
        "tools/call",
        json!({ "name": "loop_run", "arguments": { "target": "workstation/http-mcp", "mcpTool": "shared_counter" } }),
    );
    assert!(
        revoked_http.get("error").is_some(),
        "revoked http-mcp should fail: {revoked_http}"
    );

    http_stop.store(true, Ordering::Relaxed);
}

impl McpClientProc {
    fn call(&mut self, name: &str, args: Value) -> Value {
        self.request("tools/call", json!({"name":name,"arguments":args}))
    }
    fn body(&mut self, name: &str, args: Value) -> Value {
        let r = self.call(name, args);
        assert!(r["error"].is_null(), "MCP {name}: {}", r["error"]);
        assert_eq!(r["result"]["isError"], false);
        serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    }
    fn op(&mut self, target: &str, args: Value) -> Value {
        self.body("loop_run", json!({"target":target,"arguments":args}))
    }
    fn approved(&mut self, dir: &Path, target: &str, args: Value) -> Value {
        let pending = self.op(target, args);
        assert_eq!(pending["status"], "approval_required");
        let id = pending["approvalId"].as_str().unwrap();
        let (ok, list) = run_loop_json(dir, None, &["approvals"]);
        assert!(ok);
        assert_eq!(list["pending"][0]["target"], target);
        assert!(list["pending"][0]["arguments"].get("ticket").is_none());
        assert!(run_loop_json(dir, None, &["approvals", "approve", id]).0);
        let approved = self.body("loop_inspect", json!({"type":"approval","id":id}));
        assert_eq!(approved["status"], "approved");
        let res = self.body("loop_run", approved["resume"].clone());
        assert!(!self.call("loop_run", approved["resume"].clone())["error"].is_null());
        res
    }
}

#[test]
fn approvals_are_bound_to_the_session_payload_and_live_scope() {
    let dir = TempDir::new("owner");
    let cwd = TempDir::new("project");
    let mut agent = McpClientProc::spawn(dir.path(), cwd.path());
    agent.request("initialize", json!({}));
    let listing = agent.request("tools/list", json!({}));
    assert_eq!(listing["result"]["tools"].as_array().unwrap().len(), 3);
    let schema = agent.body(
        "loop_inspect",
        json!({"type":"operation","target":"loop/target.expose"}),
    );
    assert_eq!(schema["requiresApproval"], true);
    assert_eq!(schema["inputSchema"]["oneOf"].as_array().unwrap().len(), 5);
    assert!(!dir.path().join("loop.sock").exists());
    let map = agent.body("loop_search", json!({"query":"loop/device.*"}));
    assert!(map["operations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["target"] == "loop/device.allow"));
    assert!(dir.path().join("loop.sock").exists());
    for bad in [
        json!({"target":"loop/permission.approve","arguments":{"id":"forged"}}),
        json!({"target":"loop/device.invite","arguments":{"autoAllow":true}}),
        json!({"target":"loop/device.invite","approved":true}),
        json!({"target":"loop/target.expose","arguments":{"kind":"cmd","name":"bad","program":"/bin/echo","cmd":"allow"}}),
        json!({"target":"loop/device.allow","arguments":{"peer":"test","targets":["*"]}}),
    ] {
        assert!(!agent.call("loop_run", bad)["error"].is_null());
    }
    let req = agent.op(
        "loop/permission.request",
        json!({"target":"loop/device.invite","arguments":{}}),
    );
    let id = req["approvalId"].as_str().unwrap();
    assert_eq!(agent.op("loop/device.invite", json!({}))["approvalId"], id);
    let mut other = McpClientProc::spawn(dir.path(), cwd.path());
    assert!(!other.call("loop_run", req["resume"].clone())["error"].is_null());
    assert_eq!(
        agent.body("loop_run", req["resume"].clone())["status"],
        "approval_required"
    );
    let snapshot = run_loop(dir.path(), None, &["ui", "--once"]);
    assert!(String::from_utf8_lossy(&snapshot.stdout).contains("Approvals (1)"));
    assert!(run_loop_json(dir.path(), None, &["approvals", "deny", id]).0);
    assert_eq!(
        agent.body("loop_run", req["resume"].clone())["status"],
        "denied"
    );
    assert!(!run_loop_json(dir.path(), None, &["approvals", "approve", id]).0);
    let req = agent.op(
        "loop/target.expose",
        json!({"name":"test","kind":"cmd","program":"/bin/echo"}),
    );
    assert!(
        run_loop_json(
            dir.path(),
            None,
            &["approvals", "approve", req["approvalId"].as_str().unwrap()]
        )
        .0
    );
    let mut altered = req["resume"].clone();
    altered["arguments"]["program"] = json!("/bin/sh");
    assert!(!agent.call("loop_run", altered)["error"].is_null());
    assert!(!other.call("loop_run", req["resume"].clone())["error"].is_null());
    std::fs::write(
        cwd.path().join(".loop.json"),
        r#"{"allow":["loop/target.list"]}"#,
    )
    .unwrap();
    let map = agent.body("loop_search", json!({"query":"loop/"}));
    assert_eq!(map["operations"].as_array().unwrap().len(), 1);
    assert!(!agent.call("loop_run", req["resume"].clone())["error"].is_null());
    assert_eq!(
        agent.op("loop/target.list", json!({}))["targets"],
        json!([])
    );
    assert!(!agent.call("loop_run", json!({"target":"loop/device.invite"}))["error"].is_null());
    assert!(!agent.call(
        "loop_inspect",
        json!({"type":"operation","target":"loop/device.invite"})
    )["error"]
        .is_null());
}

#[test]
fn mcp_pair_grant_call_and_revoke() {
    let host = TempDir::new("host");
    let guest = TempDir::new("guest");
    let mut a = McpClientProc::spawn(host.path(), host.path());
    let mut b = McpClientProc::spawn(guest.path(), guest.path());
    let invite = a.approved(host.path(), "loop/device.invite", json!({}));
    assert_eq!(invite["autoAllow"], false);
    assert_eq!(invite["maxUses"], 1);
    let join = b.approved(
        guest.path(),
        "loop/device.join",
        json!({"ticket":invite["ticket"],"name":"visitor"}),
    );
    assert_eq!(join["hostApprovalStatus"], "pending");
    let host_name = join["hostName"].as_str().unwrap();
    let peer = a.op("loop/device.list", json!({}))["peers"][0]["deviceId"].clone();
    a.approved(
        host.path(),
        "loop/target.expose",
        json!({"name":"greet","kind":"cmd","program":"/bin/echo","fixedArgs":["hello-loop"]}),
    );
    a.approved(
        host.path(),
        "loop/device.allow",
        json!({"peer":peer,"targets":["greet"]}),
    );
    let target = format!("{host_name}/greet");
    let map = b.body("loop_search", json!({}));
    assert!(map["targets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["target"] == target));
    let reply = b.call(
        "loop_run",
        json!({"target":target,"operationId":"one-greeting"}),
    );
    assert!(reply["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("hello-loop"));
    assert_eq!(
        b.body(
            "loop_inspect",
            json!({"type":"receipt","id":"one-greeting"})
        )["status"],
        "succeeded"
    );
    assert!(!b.call(
        "loop_run",
        json!({"target":target,"operationId":"one-greeting"})
    )["error"]
        .is_null());
    a.approved(host.path(), "loop/device.revoke", json!({"peer":peer}));
    let blocked = b.call("loop_run", json!({"target":target}));
    assert!(!blocked["error"].is_null() || blocked["result"]["isError"] == true);
}

#[test]
fn mcp_network_and_hook_lifecycle() {
    let dir = TempDir::new("net");
    let d = dir.path();
    let mut agent = McpClientProc::spawn(d, d);
    agent.approved(d,"loop/target.add",json!({"name":"greet","description":"Print a greeting","program":"/bin/echo","capability":{"id":"say-hello"}}));
    agent.approved(
        d,
        "loop/target.describe",
        json!({"name":"greet","capability":{"id":"demo.greet","effect":"readOnly"}}),
    );
    assert_eq!(
        agent.op("loop/target.list", json!({}))["targets"][0]["capability"]["id"],
        "demo.greet"
    );
    agent.approved(d, "loop/network.create", json!({}));
    agent.approved(d, "loop/network.share", json!({"targets":["greet"]}));
    assert_eq!(
        agent.op("loop/network.status", json!({}))["shared"],
        json!(["greet"])
    );
    agent.approved(d, "loop/network.unshare", json!({}));
    agent.approved(d,"loop/hook.create",json!({"name":"observe","stage":"before_call","program":"/bin/echo","fixedArgs":["private-test"]}));
    agent.approved(d, "loop/hook.disable", json!({"name":"observe"}));
    let hooks = agent.op("loop/hook.list", json!({}));
    assert_eq!(hooks["hooks"][0]["enabled"], false);
    assert!(!hooks.to_string().contains("private-test"));
    agent.approved(d, "loop/hook.enable", json!({"name":"observe"}));
    agent.approved(d, "loop/hook.remove", json!({"name":"observe"}));
    agent.approved(d, "loop/target.remove", json!({"name":"greet"}));
}

#[test]
fn pinned_peer_and_explicit_start_are_enforced() {
    let dir = TempDir::new("pinned");
    let d = dir.path();
    let mut restricted =
        McpClientProc::spawn_options(d, d, &["--peer", "local", "--no-auto-start"]);
    assert!(!restricted.call("loop_search", json!({}))["error"].is_null());
    assert!(!d.join("loop.sock").exists());
    let mut admin = McpClientProc::spawn(d, d);
    admin.approved(
        d,
        "loop/target.expose",
        json!({"kind":"cmd","name":"ping","program":"/bin/echo","fixedArgs":["pong"]}),
    );
    let map = restricted.body("loop_search", json!({}));
    assert_eq!(map["operations"], json!([]));
    assert_eq!(map["targets"][0]["target"], "local/ping");
    assert!(
        restricted.call("loop_run", json!({"target":"local/ping"}))["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("pong")
    );
    for (tool, args) in [
        ("loop_search", json!({"peer":"other"})),
        ("loop_run", json!({"target":"loop/device.list"})),
        ("loop_run", json!({"target":"other/ping"})),
        (
            "loop_inspect",
            json!({"type":"mcp","target":"outside/mcp","queue":true}),
        ),
        ("loop_search", json!({"inspect":"loop/daemon.status"})),
    ] {
        assert!(!restricted.call(tool, args)["error"].is_null());
    }
}

#[test]
fn cli_and_mcp_page_all_jobs_without_crossing_workspace_scope() {
    let dir = TempDir::new("pages");
    let other = TempDir::new("other");
    let d = dir.path();
    let mut agent = McpClientProc::spawn(d, d);
    let mut outsider = McpClientProc::spawn(d, other.path());
    for i in 0..103 {
        let job = agent.body(
            "loop_run",
            json!({"target":"local/absent","queue":true,"operationId":format!("job-{i}")}),
        );
        assert_eq!(job["status"], "waiting");
    }
    let first = agent.op("loop/job.list", json!({}));
    let after = first["nextAfter"].as_str().unwrap();
    let last = agent.op("loop/job.list", json!({"after":after}));
    assert_eq!(first["recent"].as_array().unwrap().len(), 100);
    assert_eq!(last["recent"].as_array().unwrap().len(), 3);
    assert!(last.get("nextAfter").is_none());
    let ids = [&first, &last].into_iter()
        .flat_map(|page| page["recent"].as_array().unwrap())
        .map(|row| row["id"].as_str().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ids.len(), 103);
    assert_eq!(run_loop_json(d, None, &["jobs", "--after", after]), (true, last));
    let denied = outsider.call("loop_run",
        json!({"target":"loop/job.list","arguments":{"after":after}}));
    assert!(!denied["error"].is_null() || denied["result"]["isError"] == true);
}

#[test]
fn workspace_receipts_survive_restart_but_approvals_do_not() {
    let dir = TempDir::new("jobs");
    let workspace = TempDir::new("work");
    let d = dir.path();
    let mut a = McpClientProc::spawn(d, d);
    let mut b = McpClientProc::spawn(d, workspace.path());
    let queued = a.body(
        "loop_run",
        json!({"target":"local/absent","queue":true,"operationId":"queued-test"}),
    );
    assert_eq!(queued["status"], "waiting");
    assert_eq!(
        a.op("loop/job.list", json!({}))["recent"][0]["id"],
        "queued-test"
    );
    assert_eq!(b.op("loop/job.list", json!({}))["recent"], json!([]));
    a.approved(d, "loop/job.cancel", json!({"id":"queued-test"}));
    let req = a.op("loop/device.invite", json!({}));
    assert!(
        run_loop_json(
            d,
            None,
            &["approvals", "approve", req["approvalId"].as_str().unwrap()]
        )
        .0
    );
    a.approved(d, "loop/daemon.stop", json!({}));
    assert!(!d.join("loop.sock").exists());
    assert_eq!(
        a.body("loop_inspect", json!({"type":"receipt","id":"queued-test"}))["status"],
        "cancelled"
    );
    assert!(!a.call("loop_run", req["resume"].clone())["error"].is_null());
}

#[test]
fn lists_and_independent_owner_requests_are_not_cut_off_by_item_count() {
    let dir = TempDir::new("larger");
    let d = dir.path();
    let mut agent = McpClientProc::spawn(d, d);
    let tools = agent.request("tools/list", json!({}));
    let run = tools["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "loop_run")
        .unwrap();
    assert!(run["inputSchema"]["properties"]["providers"]
        .get("maxItems")
        .is_none());
    let schema = agent.body(
        "loop_inspect",
        json!({"type":"operation","target":"loop/device.allow"}),
    );
    assert!(schema["inputSchema"]["properties"]["targets"]
        .get("maxItems")
        .is_none());
    let mut first = None;
    for i in 0..40 {
        let req = agent.op(
            "loop/target.expose",
            json!({"kind":"cmd","name":format!("test-{i}"),"program":"/bin/echo"}),
        );
        assert_eq!(req["status"], "approval_required");
        if i == 0 {
            first = Some(req);
        }
    }
    let (ok, pending) = run_loop_json(d, None, &["approvals"]);
    assert!(ok);
    assert_eq!(pending["pending"].as_array().unwrap().len(), 40);
    let first = first.unwrap();
    assert!(
        run_loop_json(
            d,
            None,
            &[
                "approvals",
                "approve",
                first["approvalId"].as_str().unwrap()
            ]
        )
        .0
    );
    assert_eq!(agent.body("loop_run", first["resume"].clone())["ok"], true);
    let lists = agent.op("loop/target.list", json!({}));
    assert_eq!(lists["targets"].as_array().unwrap().len(), 1);
    assert_eq!(lists["targets"][0]["name"], "test-0");
}
