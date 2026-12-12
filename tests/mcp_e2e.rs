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
        Self::spawn_options(data_dir, cwd, &["--review"])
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
                    if msg["params"]["name"] == "drop-reply" {
                        continue;
                    }
                    let text = json!({ "count": n, "session": session_id }).to_string();
                    let resp_body = if matches!(msg["params"]["name"].as_str(),Some("rpc-error" | "rpc-error-fresh")) {
                        json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":"invalid arguments"}})
                    } else {json!({
                        "jsonrpc": "2.0",
                        "id": id.unwrap_or(json!(3)),
                        "result": {
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }
                    })}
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
      case "$line" in
        *'"drop-reply"'*) exit 0 ;;
        *'"rpc-error'*)
          printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"invalid arguments"}}\n' "$id"
          continue ;;
      esac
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

    let (ok, inv) = run_loop_json(host_dir.path(), None, &["invite"]);
    assert!(ok);
    let ticket = inv["ticket"].as_str().unwrap().to_string();
    let (ok, _) = run_loop_json(
        client_dir.path(),
        None,
        &["join", &ticket, "--name", "laptop", "--no-relay"],
    );
    assert!(ok);

    assert!(
        run_loop_json(
            host_dir.path(),
            None,
            &["allow", "laptop", "--only", "stdio-mcp,http-mcp"]
        )
        .0
    );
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

    let mut check_error = |kind: &str, tool: &str, expected: &str| {
        let id = format!("{kind}-{tool}");
        let reply = mcp.call(
            "loop_run",
            json!({
                "target":format!("workstation/{kind}-mcp"),"mcpTool":tool,"operationId":id
            }),
        );
        let message = reply["error"]["message"].as_str().unwrap();
        assert_eq!(
            message.matches("Outcome unknown").count(),
            usize::from(expected == "unknown"),
            "{message}"
        );
        assert_eq!(
            mcp.body("loop_inspect", json!({"type":"receipt","id":id}))["status"],
            expected
        );
    };
    for kind in ["http", "stdio"] {
        check_error(kind, "rpc-error", "failed");
        check_error(kind, "drop-reply", "unknown");
    }
    assert_eq!(
        http_calls.load(Ordering::SeqCst),
        4,
        "never retry a tool call"
    );
    // Reopen both sessions before exercising the live scope checks.
    for kind in ["http", "stdio"] {
        check_error(kind, "rpc-error-fresh", "failed");
    }

    // 4. Live scope denial must fail before dispatch, even on cached sessions.
    std::fs::write(
        work_dir.path().join(".loop.json"),
        r#"{ "allow": [], "deny": ["workstation/http-mcp", "workstation/stdio-mcp"] }"#,
    )
    .unwrap();
    check_error("http", "shared_counter", "failed");
    check_error("stdio", "whoami", "failed");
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
fn dashboard_trust_is_isolated_revocable_and_bound_to_the_reviewed_request() {
    use loop_pipe::{
        client::rpc_call,
        management::Action,
        protocol::{DaemonData, DaemonRequest},
    };
    let root = TempDir::new("trust-ui");
    let cwd = TempDir::new("trust-cwd");
    let dir = root.path();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let owner = |action: Action| {
        rt.block_on(rpc_call(dir, &DaemonRequest::Management { action }))
            .map(|result| match result {
                DaemonData::Report { report } => report,
                _ => panic!("expected private owner report"),
            })
    };
    let session = |flags: &[&str]| {
        let mut client = McpClientProc::spawn_options(dir, cwd.path(), flags);
        client.request(
            "initialize",
            json!({"clientInfo":{"name":"same-agent","trusted":true}}),
        );
        let entry = client.body("loop_search", json!({"query":"loop/network.create"}));
        let sessions = owner(Action::Agents).unwrap();
        let agent = sessions["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["pid"] == client.child.id())
            .unwrap();
        let id = agent["id"].as_str().unwrap().to_owned();
        assert_eq!(entry["agentSession"]["id"], &id[..8]);
        assert_eq!(agent["label"], "same-agent");
        (client, id)
    };
    let trust = |id: &str, trusted, approval: Option<&str>| {
        owner(Action::Trust {
            id: id.into(),
            trusted,
            approval: approval.map(str::to_owned),
        })
    };
    let requires_review = |client: &mut McpClientProc| {
        client.body(
            "loop_inspect",
            json!({"type":"operation","target":"loop/network.create"}),
        )["requiresApproval"]
            == true
    };
    let (mut one, id1) = session(&["--review"]);
    let (mut two, id2) = session(&["--review"]);
    assert_ne!(id1, id2);
    assert!(requires_review(&mut one) && requires_review(&mut two));
    for target in [
        "loop/agent.trust",
        "loop/permission.trust",
        "loop/permission.approve",
    ] {
        let forged = one.call(
            "loop_run",
            json!({"target":target,"arguments":{"id":id1,"trusted":true}}),
        );
        assert!(!forged["error"].is_null());
    }
    let req = one.op("loop/network.create", json!({}));
    let other = one.op("loop/device.invite", json!({}));
    let key = req["approvalId"].as_str().unwrap();
    assert!(trust(&id2, true, Some(key)).is_err());
    assert!(requires_review(&mut two));
    trust(&id1, true, Some(key)).unwrap();
    assert!(!requires_review(&mut one) && requires_review(&mut two));
    assert_eq!(
        one.body("loop_run", req["resume"].clone())["personal"],
        true
    );
    assert!(trust(&id1, true, Some(key)).is_err());
    let pending = one.body(
        "loop_inspect",
        json!({"type":"approval","id":other["approvalId"]}),
    );
    assert_eq!(pending["status"], "approval_required");
    assert_eq!(one.op("loop/network.unshare", json!({}))["personal"], false);
    let scope = cwd.path().join(".loop.json");
    std::fs::write(&scope, r#"{"allow":["loop/network.status"]}"#).unwrap();
    assert!(!one.call("loop_run", json!({"target":"loop/network.personal"}))["error"].is_null());
    std::fs::remove_file(scope).unwrap();
    trust(&id1, false, None).unwrap();
    assert!(requires_review(&mut one));
    assert_eq!(
        one.op("loop/network.personal", json!({}))["status"],
        "approval_required"
    );
    trust(&id1, true, None).unwrap();
    drop(one);
    assert!(trust(&id1, true, None).is_err());
    let (mut fresh, new_id) = session(&["--review"]);
    assert_ne!(new_id, id1);
    assert!(requires_review(&mut fresh));
    let (mut launched, flag_id) = session(&["--trusted"]);
    assert!(!requires_review(&mut launched));
    trust(&flag_id, false, None).unwrap();
    assert!(requires_review(&mut launched));
    assert_eq!(
        launched.op("loop/network.personal", json!({}))["status"],
        "approval_required"
    );
    trust(&id2, true, None).unwrap();
    assert!(run_loop_json(dir, None, &["down"]).0);
    assert!(run_loop_json(dir, None, &["up", "--no-relay"]).0);
    assert!(requires_review(&mut two));
    assert!(!requires_review(&mut launched));
}

#[test]
fn trusted_launch_handles_enrollment_and_removal_without_promoting_other_sessions() {
    let owner = TempDir::new("trust");
    let peer = TempDir::new("mine");
    let cwd = TempDir::new("scope");
    let d = owner.path();
    let mut agent = McpClientProc::spawn_options(d, cwd.path(), &[]);
    let exposed = agent.op(
        "loop/target.expose",
        json!({"name":"example","kind":"cmd","program":"/bin/echo"}),
    );
    assert!(exposed.get("approvalId").is_none(), "{exposed}");
    agent.op(
        "loop/target.expose",
        json!({"name":"bridge","kind":"pipe","program":"/bin/cat"}),
    );
    agent.op(
        "loop/target.expose",
        json!({"name":"private","kind":"pipe","program":"/bin/cat","shareMode":"manual"}),
    );
    let map = agent.body("loop_search", json!({}));
    for (name, expected) in [
        ("example", "personal"),
        ("bridge", "personal"),
        ("private", "manual"),
    ] {
        let row = map["targets"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .unwrap();
        assert_eq!(row["shareMode"], expected);
    }
    let mut ordinary = McpClientProc::spawn(d, cwd.path());
    let mut member = McpClientProc::spawn_options(peer.path(), peer.path(), &["--trusted"]);
    for (client, expected) in [(&mut agent, false), (&mut ordinary, true)] {
        let op = client.body(
            "loop_inspect",
            json!({"type":"operation","target":"loop/network.remove"}),
        );
        assert_eq!(op["requiresApproval"], expected);
        let list = client.body("loop_search", json!({"query":"loop/network.remove"}));
        assert_eq!(list["operations"][0]["requiresApproval"], expected);
    }
    assert_eq!(agent.op("loop/network.create", json!({}))["personal"], true);
    let invite = agent.op("loop/network.invite", json!({"name":"my-device"}));
    assert_eq!(invite["autoAllow"], true);
    let joined = member.op("loop/network.join", json!({"ticket":invite["ticket"]}));
    assert_eq!(joined["personal"], true);
    let remove = json!({"target":"loop/network.remove","arguments":{"peer":"my-device"}});
    let mut forged = remove.clone();
    forged["trusted"] = json!(true);
    assert!(!ordinary.call("loop_run", forged)["error"].is_null());
    assert_eq!(
        ordinary.body("loop_run", remove.clone())["status"],
        "approval_required"
    );
    assert_eq!(
        agent.op("loop/permission.request", remove.clone())["status"],
        "approval_required"
    );
    let scope = cwd.path().join(".loop.json");
    std::fs::write(&scope, r#"{"allow":["loop/network.status"]}"#).unwrap();
    assert!(!agent.call("loop_run", remove.clone())["error"].is_null());
    assert_eq!(
        agent.op("loop/network.status", json!({}))["members"]
            .as_object()
            .unwrap()
            .len(),
        2
    );
    std::fs::remove_file(scope).unwrap();
    let removed = agent.body("loop_run", remove);
    assert_eq!(removed["members"].as_object().unwrap().len(), 1);
    assert_eq!(
        run_loop_json(d, None, &["approvals"]).1["pending"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    for flags in [
        vec!["--agent", "user"],
        vec!["--peer", "user"],
        vec!["--no-scope"],
    ] {
        let out = Command::new(loop_bin())
            .args(["mcp", "--trusted"])
            .args(flags)
            .arg("--dir")
            .arg(d)
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("--trusted"));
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
    let stale = a.op(
        "loop/device.allow",
        json!({"peer":peer,"targets":["greet"],"maxUses":1}),
    );
    let id = stale["approvalId"].as_str().unwrap();
    assert!(run_loop_json(host.path(), None, &["approvals", "approve", id]).0);
    a.approved(host.path(), "loop/device.revoke", json!({"peer":peer}));
    let resumed = a.call("loop_run", stale["resume"].clone());
    assert!(!resumed["error"].is_null() || resumed["result"]["isError"] == true);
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
    agent.approved(d, "loop/target.disable", json!({"name":"greet"}));
    assert_eq!(
        agent.op("loop/network.status", json!({}))["shared"],
        json!([])
    );
    assert_eq!(
        agent.op("loop/target.inventory", json!({}))["connections"]["greet"]["enabled"],
        false
    );
    agent.approved(d, "loop/target.enable", json!({"name":"greet"}));
    assert_eq!(
        agent.op("loop/target.list", json!({}))["targets"][0]["capability"]["id"],
        "demo.greet"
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
fn bound_action_works_from_cli_and_mcp_with_one_shared_budget() {
    let host = TempDir::new("model");
    let client = TempDir::new("caller");
    let owner = host.path();
    let caller = client.path();
    let ok = |dir: &Path, args: &[&str]| {
        let (success, body) = run_loop_json(dir, Some(dir), args);
        assert!(success, "{} failed: {body}", args[0]);
        body
    };
    ok(owner, &["up", "--name", "studio", "--no-relay"]);
    ok(owner, &["network", "create"]);
    ok(
        owner,
        &["network", "bind", "model", "local", "--ttl-secs", "600"],
    );
    ok(
        owner,
        &[
            "add",
            "model.generate",
            "--desc",
            "Synthetic echo provider",
            "--",
            "/bin/cat",
        ],
    );
    let invite = ok(owner, &["network", "invite", "alex"]);
    ok(caller, &["up", "--name", "alex", "--no-relay"]);
    ok(
        caller,
        &[
            "network",
            "join",
            invite["ticket"].as_str().unwrap(),
            "--no-relay",
        ],
    );
    let mut agent = McpClientProc::spawn(caller, caller);
    let query = json!({"query":"model.generate"});
    assert_eq!(
        agent.body("loop_search", query.clone())["targets"],
        json!([])
    );
    let grant = [
        "allow",
        "alex",
        "--only",
        "model.generate",
        "--max-uses",
        "4",
        "--ttl-secs",
        "120",
    ];
    ok(owner, &grant);
    let map = agent.body("loop_search", query.clone());
    let entry = &map["targets"][0];
    assert_eq!(entry["resource"], "model");
    assert_eq!(entry["capability"]["id"], "model.generate");
    let action = &entry["capability"]["id"];
    let call = json!({"target":action,"operationId":"generate","stdin":"synthetic prompt"});
    let mut wrong = McpClientProc::spawn_options(caller, caller, &["--peer", "local"]);
    for queued in [false, true] {
        let blocked = wrong.call("loop_run", json!({"target":action,"queue":queued}));
        assert!(!blocked["error"].is_null() || blocked["result"]["isError"] == true);
    }
    let reply = agent.call("loop_run", call.clone());
    assert_eq!(reply["result"]["isError"], false, "{reply}");
    assert!(reply["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("synthetic prompt"));
    assert!(!agent.call("loop_run", call)["error"].is_null());
    let receipt = agent.body(
        "loop_inspect",
        json!({"type":"receipt","id":"generate","provider":true}),
    );
    assert_eq!(receipt["status"], "succeeded");
    assert_eq!(receipt["provider"], ok(owner, &["status"])["endpointId"]);
    assert!(!receipt.to_string().contains("synthetic prompt"));

    let mut queued = agent.body(
        "loop_run",
        json!({"target":action,"queue":true,"operationId":"deferred"}),
    );
    assert_eq!(queued["status"], "waiting");
    let deadline = std::time::Instant::now() + Duration::from_secs(12);
    while matches!(queued["status"].as_str(), Some("waiting" | "dispatching")) {
        assert!(std::time::Instant::now() < deadline, "{queued}");
        std::thread::sleep(Duration::from_millis(100));
        queued = agent.body("loop_inspect", json!({"type":"receipt","id":"deferred"}));
    }
    assert_eq!(queued["status"], "succeeded");
    assert_eq!(queued["provider"], receipt["provider"]);

    let mut scoped = McpClientProc::spawn_options(caller, caller, &["--peer", "studio"]);
    let reply = scoped.call("loop_run", json!({"target":action,"stdin":"pinned"}));
    assert_eq!(reply["result"]["isError"], false, "{reply}");
    let tracked = |input: &[u8]| {
        let mut child = Command::new(loop_bin())
            .current_dir(caller)
            .arg("--dir")
            .arg(caller)
            .args([
                "--json",
                "run",
                "--operation-id",
                "typed",
                "--stdin",
                "model.generate",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    assert!(tracked(&vec![b'a'; 1024 * 1024 + 1])["error"]
        .as_str()
        .unwrap()
        .contains("1 MiB"));
    let reply = tracked(b"one private input");
    assert_eq!(reply["stdout"], "one private input");
    assert_eq!(reply["receipt"]["capabilityId"], "model.generate");
    assert_eq!(reply["receipt"]["provider"], receipt["provider"]);
    assert!(tracked(b"changed")["error"]
        .as_str()
        .unwrap()
        .contains("different request"));
    let receipts = std::fs::read_dir(caller.join("operations.d")).unwrap();
    for file in receipts
        .map(|item| item.unwrap().path())
        .chain([owner.join("state.json")])
    {
        let text = std::fs::read_to_string(file).unwrap();
        assert!(!text.contains("one private input") && !text.contains("synthetic prompt"));
    }
    assert_eq!(agent.body("loop_search", query)["targets"], json!([]));
    assert_eq!(
        agent.call("loop_run", json!({"target":action}))["result"]["isError"],
        true
    );
    ok(owner, &grant);
    ok(owner, &["revoke", "alex"]);
    assert!(!run_loop_json(caller, Some(caller), &["run", "model.generate"]).0);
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
    let ids = [&first, &last]
        .into_iter()
        .flat_map(|page| page["recent"].as_array().unwrap())
        .map(|row| row["id"].as_str().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ids.len(), 103);
    assert_eq!(
        run_loop_json(d, None, &["jobs", "--after", after]),
        (true, last)
    );
    let denied = outsider.call(
        "loop_run",
        json!({"target":"loop/job.list","arguments":{"after":after}}),
    );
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

#[test]
fn named_agent_uses_a_separate_persistent_endpoint() {
    let dir = TempDir::new("profiles");
    let root = dir.path();
    let mut owner = McpClientProc::spawn(root, root);
    let owner_id = owner.op("loop/daemon.status", json!({}))["deviceId"].clone();
    assert!(owner_id.is_string());
    assert!(
        run_loop_json(
            root,
            None,
            &["expose", "cmd", "owner-only", "--", "/bin/echo"]
        )
        .0
    );
    let profile = TempDir(root.join("agents").join("reviewer"));
    let mut agent = McpClientProc::spawn_options(root, root, &["--agent", "reviewer"]);
    let agent_id = agent.op("loop/daemon.status", json!({}))["deviceId"].clone();
    assert!(agent_id.is_string());
    assert_ne!(agent_id, owner_id);
    assert_eq!(
        agent.op("loop/target.list", json!({}))["targets"],
        json!([])
    );
    assert_eq!(
        run_loop_json(profile.path(), None, &["status"]).1["deviceId"],
        agent_id
    );
    drop(agent);
    assert!(run_loop_json(profile.path(), None, &["down"]).0);
    let mut again = McpClientProc::spawn_options(root, root, &["--agent", "reviewer"]);
    assert_eq!(
        again.op("loop/daemon.status", json!({}))["deviceId"],
        agent_id
    );
    assert_eq!(
        owner.op("loop/target.list", json!({}))["targets"][0]["name"],
        "owner-only"
    );
}

#[test]
fn mcp_owner_can_transfer_one_use_to_a_paired_recipient() {
    let host = TempDir::new("provider");
    let alice = TempDir::new("alice");
    let bob = TempDir::new("bob");
    let mut owner = McpClientProc::spawn(host.path(), host.path());
    let mut sender = McpClientProc::spawn(alice.path(), alice.path());
    let mut recipient = McpClientProc::spawn(bob.path(), bob.path());
    let mut provider = String::new();
    for (profile, client, name) in [
        (&alice, &mut sender, "alice"),
        (&bob, &mut recipient, "bob"),
    ] {
        let ticket = owner.approved(host.path(), "loop/device.invite", json!({}));
        let joined = client.approved(
            profile.path(),
            "loop/device.join",
            json!({"ticket":ticket["ticket"],"name":name}),
        );
        provider = joined["hostName"].as_str().unwrap().to_owned();
    }
    let bob_id = run_loop_json(bob.path(), None, &["status"]).1["endpointId"].clone();
    owner.approved(
        host.path(),
        "loop/target.expose",
        json!({"name":"ping","kind":"cmd","program":"/bin/echo","fixedArgs":["pong"]}),
    );
    owner.approved(
        host.path(),
        "loop/device.allow",
        json!({"peer":"alice","targets":["ping"],"maxUses":1,"delegatable":true}),
    );
    let target = format!("{provider}/ping");
    let grant = sender.approved(
        alice.path(),
        "loop/permission.delegate",
        json!({"from":target,"recipient":bob_id,"maxUses":1}),
    );
    assert_eq!(grant["recipient"], bob_id);
    assert_eq!(grant["grant"]["remaining"], 1);
    let reply = recipient.call("loop_run", json!({"target":target}));
    assert!(reply["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("pong"));
    let denied = sender.call("loop_run", json!({"target":target}));
    assert!(!denied["error"].is_null() || denied["result"]["isError"] == true);
}

#[test]
fn extension_approval_is_bound_to_reviewed_bytes_and_scope() {
    let dir = TempDir::new("ext");
    let cwd = TempDir::new("pkg");
    let mut agent = McpClientProc::spawn(dir.path(), cwd.path());
    agent.request("initialize", json!({}));
    let map = agent.body("loop_search", json!({}));
    assert_eq!(map["source"], "loop-core");
    let manifest = json!({
        "schemaVersion":1,"name":"fixture","version":"1.0.0","targets":[
            {"kind":"cmd","name":"answer","description":"Return the fixture",
             "program":"/bin/cat","fixedArgs":["./value"]}
        ]
    });
    std::fs::write(cwd.path().join("loop.json"), manifest.to_string()).unwrap();
    let file = cwd.path().join("value");
    std::fs::write(&file, "one").unwrap();
    let inspect = || {
        let (ok, data) =
            run_loop_json(dir.path(), Some(cwd.path()), &["extension", "inspect", "."]);
        assert!(ok);
        json!({"source":cwd.path(),"digest":data["digest"]})
    };
    let args = inspect();
    let req = agent.op("loop/extension.install", args);
    assert_eq!(req["status"], "approval_required");
    assert!(
        run_loop_json(
            dir.path(),
            None,
            &["approvals", "approve", req["approvalId"].as_str().unwrap()]
        )
        .0
    );
    std::fs::write(&file, "two").unwrap();
    assert!(!agent.call("loop_run", req["resume"].clone())["error"].is_null());
    assert_eq!(
        agent.op("loop/extension.list", json!({}))["extensions"],
        json!({})
    );
    let installed = agent.approved(dir.path(), "loop/extension.install", inspect());
    assert_eq!(installed["installed"], "fixture");
    assert_eq!(installed["grants"], json!([]));
    std::fs::write(&file, "three").unwrap();
    assert_eq!(
        agent.approved(dir.path(), "loop/extension.update", inspect())["updated"],
        true
    );
    assert_eq!(
        agent.op("loop/extension.list", json!({}))["extensions"]["fixture"]["targets"],
        json!(["answer"])
    );
    let scope = cwd.path().join(".loop.json");
    std::fs::write(&scope, r#"{"allow":["loop/extension.list"]}"#).unwrap();
    assert_eq!(
        agent.op("loop/extension.list", json!({}))["extensions"],
        json!({})
    );
    std::fs::remove_file(scope).unwrap();
    assert_eq!(
        agent.approved(
            dir.path(),
            "loop/extension.remove",
            json!({"name":"fixture"})
        )["removed"],
        "fixture"
    );
}
