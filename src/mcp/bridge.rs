// SPDX-License-Identifier: AGPL-3.0-only
//! One serialized session per agent generation and pinned MCP endpoint.
//! Downstream requests never receive local credentials, resources or sampling.
use anyhow::{anyhow, bail, ensure, Result};
use loop_pipe::{
    client::{open_mcp_tunnel, RawTunnel},
    protocol::{read_json_line_capped, write_json_line, MAX_MCP_FRAME_BYTES},
    whitelist::ActionPolicy,
};
use serde_json::{json, Value};
use std::path::Path;

const MAX_MCP_RESULT_BYTES: usize = 256 * 1024;

fn clip_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

async fn request(io: &mut RawTunnel, id: u32, method: &str, params: Value) -> Result<Value> {
    write_json_line(
        &mut io.writer,
        &json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),
    )
    .await?;
    for _ in 0..128 {
        let msg = read_json_line_capped::<_, Value>(&mut io.reader, MAX_MCP_FRAME_BYTES)
            .await?
            .ok_or_else(|| anyhow!("The app closed the connection"))?;
        ensure!(msg["jsonrpc"] == "2.0", "The app sent an answer that cannot be read");
        if msg.get("method").is_some() {
            if let Some(key) = msg.get("id") {
                let reply = if msg["method"] == "ping" {
                    json!({"jsonrpc":"2.0","id":key,"result":{}})
                } else {
                    json!({"jsonrpc":"2.0","id":key,"error":{"code":-32601,"message":"Unsupported method"}})
                };
                write_json_line(&mut io.writer, &reply).await?;
            }
            continue;
        }
        ensure!(msg["id"] == id, "The app sent an answer that does not match the request");
        if let Some(err) = msg.get("error") {
            let detail = err["message"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("request refused");
            bail!("The app refused this request ({method}): {detail}");
        }
        ensure!(
            msg["result"].is_object(),
            "The app sent an answer that cannot be read ({method})"
        );
        return Ok(msg["result"].clone());
    }
    bail!("The app sent too many messages")
}

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::Mutex as SessionLock;

struct Session {
    io: RawTunnel,
    id: u32,
    used: Instant,
}
impl Session {
    async fn send(&mut self, method: &str, params: Value) -> Result<Value> {
        self.id = self
            .id
            .checked_add(1)
            .ok_or_else(|| anyhow!("Session exhausted"))?;
        request(&mut self.io, self.id, method, params).await
    }
}
type Slot = Arc<SessionLock<Option<Session>>>;
type Cache = HashMap<(String, String), Slot>;
type ActionSummary = (String, String);
type ActionIndex = HashMap<(String, String), (Instant, Vec<ActionSummary>)>;
static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Default::default);
static ACTION_INDEX: LazyLock<Mutex<ActionIndex>> = LazyLock::new(Default::default);
const IDLE: Duration = Duration::from_secs(60);
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
fn prune(cache: &mut Cache, active: Option<&str>) {
    cache.retain(|(generation, _), slot| {
        if active != Some(generation.as_str()) {
            return false;
        }
        if Arc::strong_count(slot) > 1 {
            return true;
        }
        let Ok(lock) = slot.try_lock() else {
            return true;
        };
        lock.as_ref().is_some_and(|s| s.used.elapsed() < IDLE)
    });
}
pub fn sweep(root: &Path, agent: &str) {
    let active = crate::profiles::Profile::active(root, agent).ok();
    let gen = active.as_ref().map(|p| p.generation.as_str());
    {
        let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if !c.is_empty() {
            prune(&mut c, gen);
        }
    }
    {
        let mut idx = ACTION_INDEX.lock().unwrap_or_else(|e| e.into_inner());
        idx.retain(|(g, _), (at, _)| gen == Some(g.as_str()) && at.elapsed() < IDLE);
    }
}

pub async fn use_server(
    dir: &Path,
    generation: &str,
    route: &str,
    policy: &ActionPolicy,
    call: Option<(&str, Value)>,
) -> Result<Value> {
    if let Some((action_name, _)) = call {
        ensure!(
            policy.allows(action_name),
            "Action \"{action_name}\" is not allowed on this app."
        );
    }
    let key = (generation.to_owned(), route.to_owned());
    let slot = {
        let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        ensure!(
            c.contains_key(&key) || c.len() < 32,
            "Too many apps are open. Wait a minute and try again."
        );
        c.entry(key.clone()).or_default().clone()
    };
    let mut guard = slot.lock().await;
    // Taking the session drops it if the call fails, times out or is cancelled.
    // Never resend a tool call after a disconnect.
    let mut session = match guard.take() {
        Some(s) if s.used.elapsed() < IDLE => s,
        _ => Session {
            io: handshake(open_mcp_tunnel(dir, route).await?).await?,
            id: 1,
            used: Instant::now(),
        },
    };
    let result = match call {
        None => {
            let tools = read_tools(&mut session, policy).await?;
            if let Some(arr) = tools.as_array() {
                let summaries: Vec<ActionSummary> = arr
                    .iter()
                    .filter_map(|v| {
                        let n = v["name"].as_str()?;
                        let d = v["description"].as_str().unwrap_or("");
                        Some((n.to_string(), d.to_string()))
                    })
                    .collect();
                let mut idx = ACTION_INDEX.lock().unwrap_or_else(|e| e.into_inner());
                if idx.len() < 64 || idx.contains_key(&key) {
                    idx.insert(key, (Instant::now(), summaries));
                }
            }
            tools
        }
        Some((tool, input)) => invoke(&mut session, tool, input).await?,
    };
    session.used = Instant::now();
    *guard = Some(session);
    Ok(result)
}

/// Returns allowed `(action_name, description)` pairs for an MCP app, using the 60s
/// in-memory index or a bounded probe. None means discovery was incomplete.
pub async fn action_summaries(
    dir: &Path,
    generation: &str,
    route: &str,
    policy: &ActionPolicy,
) -> Option<Vec<ActionSummary>> {
    let key = (generation.to_owned(), route.to_owned());
    if let Some((at, list)) = ACTION_INDEX
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .cloned()
    {
        if at.elapsed() < IDLE {
            return Some(list.into_iter().filter(|(n, _)| policy.allows(n)).collect());
        }
    }
    let Ok(Ok(val)) = tokio::time::timeout(
        PROBE_TIMEOUT,
        use_server(dir, generation, route, policy, None),
    )
    .await
    else {
        return None;
    };
    val.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let n = v["name"].as_str()?;
                    let d = v["description"].as_str().unwrap_or("");
                    Some((n.to_string(), d.to_string()))
                })
                .collect()
        })
}

async fn handshake(mut io: RawTunnel) -> Result<RawTunnel> {
    let init=request(&mut io,1,"initialize",json!({"protocolVersion":super::VERSIONS[0],"capabilities":{},"clientInfo":{"name":"loop","version":crate::VERSION}})).await?;
    ensure!(
        init["protocolVersion"]
            .as_str()
            .is_some_and(|v| super::VERSIONS.contains(&v))
            && init["capabilities"]["tools"].is_object(),
        "This app does not work with Loop"
    );
    write_json_line(
        &mut io.writer,
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await?;
    Ok(io)
}

async fn read_tools(session: &mut Session, policy: &ActionPolicy) -> Result<Value> {
    let mut tools = vec![];
    let mut params = json!({});
    for _ in 0..32 {
        let result = session.send("tools/list", params).await?;
        let items = result["tools"]
            .as_array()
            .ok_or_else(|| anyhow!("The app sent a list of actions that cannot be read"))?;
        let filtered: Vec<Value> = items
            .iter()
            .filter(|v| v["name"].as_str().is_some_and(|n| policy.allows(n)))
            .map(|v| {
                let mut entry = json!({
                    "name": v["name"],
                    "description": v["description"],
                    "inputSchema": v["inputSchema"],
                });
                if v["title"].is_string() {
                    entry["title"] = v["title"].clone();
                }
                if v["annotations"].is_object() {
                    entry["annotations"] = v["annotations"].clone();
                }
                entry
            })
            .collect();
        ensure!(
            tools.len() + filtered.len() <= 256,
            "The app has more than 256 actions."
        );
        tools.extend(filtered);
        ensure!(
            serde_json::to_vec(&tools)?.len() <= 256 * 1024,
            "The action descriptions are too large"
        );
        match result["nextCursor"].as_str() {
            Some(c) => params = json!({"cursor":c}),
            None => return Ok(Value::Array(tools)),
        }
    }
    bail!("The list of actions has too many pages")
}

async fn invoke(session: &mut Session, tool: &str, input: Value) -> Result<Value> {
    let res = session
        .send("tools/call", json!({"name":tool,"arguments":input}))
        .await?;
    ensure!(
        res["content"].is_array(),
        "Invalid answer from the app. Check what happened before you try again."
    );
    let ok = res["isError"] != true;
    let payload = json!({
        "ok": ok,
        "content": res["content"],
        "structuredContent": res["structuredContent"],
    });
    let raw_bytes = serde_json::to_vec(&payload).map(|b| b.len()).unwrap_or(0);
    if raw_bytes <= MAX_MCP_RESULT_BYTES {
        return Ok(payload);
    }

    let mut remaining = MAX_MCP_RESULT_BYTES;
    let mut clipped_content: Vec<Value> = Vec::new();
    if let Some(items) = res["content"].as_array() {
        for item in items {
            if remaining == 0 {
                break;
            }
            if item["type"] == "text" {
                if let Some(text) = item["text"].as_str() {
                    let slice = clip_utf8(text, remaining);
                    remaining = remaining.saturating_sub(slice.len());
                    clipped_content.push(json!({"type": "text", "text": slice}));
                    continue;
                }
            }
            let item_bytes = serde_json::to_vec(item).map(|b| b.len()).unwrap_or(usize::MAX);
            if item_bytes <= remaining {
                remaining -= item_bytes;
                clipped_content.push(item.clone());
            } else {
                let kind = item["type"].as_str().unwrap_or("item");
                clipped_content.push(json!({
                    "type": "text",
                    "text": format!("[omitted {kind} item: {item_bytes} bytes]"),
                }));
                remaining = 0;
            }
        }
    }
    Ok(json!({
        "ok": ok,
        "truncated": true,
        "originalBytes": raw_bytes,
        "content": clipped_content,
        "note": "Output was shortened to 64 KiB so it fits cleanly. Narrow your request or filter fields if you need more.",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use loop_pipe::protocol::read_json_line;
    use tokio::{io::BufReader, net::UnixStream};
    #[tokio::test]
    async fn handshake_pagination_and_untrusted_requests() {
        let (client, server) = UnixStream::pair().unwrap();
        let (r, writer) = client.into_split();
        let io = RawTunnel {
            reader: BufReader::new(r),
            writer,
        };
        let peer = tokio::spawn(async move {
            let mut stream = BufReader::new(server);
            let read = |v: Option<Value>| v.unwrap();
            for (method, result) in [
                (
                    "initialize",
                    json!({"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}),
                ),
                ("notifications/initialized", Value::Null),
                (
                    "tools/list",
                    json!({"tools":[{"name":"first"}],"nextCursor":"next"}),
                ),
                ("tools/list", json!({"tools":[{"name":"second"}]})),
            ] {
                let req = read(read_json_line(&mut stream).await.unwrap());
                assert_eq!(req["method"], method);
                if method == "notifications/initialized" {
                    continue;
                }
                if req["id"] == 2 {
                    write_json_line(
                        stream.get_mut(),
                        &json!({"jsonrpc":"2.0","method":"roots/list","id":90}),
                    )
                    .await
                    .unwrap();
                    let refusal = read(read_json_line(&mut stream).await.unwrap());
                    assert_eq!(refusal["error"]["code"], -32601);
                }
                if req["id"] == 3 {
                    assert_eq!(req["params"]["cursor"], "next");
                }
                write_json_line(
                    stream.get_mut(),
                    &json!({"jsonrpc":"2.0","id":req["id"],"result":result}),
                )
                .await
                .unwrap();
            }
        });
        let tools = read_tools(
            &mut Session {
                io: handshake(io).await.unwrap(),
                id: 1,
                used: Instant::now(),
            },
            &ActionPolicy::default(),
        )
        .await
        .unwrap();
        peer.await.unwrap();
        assert_eq!(tools[0]["name"], "first");
        assert_eq!(tools[1]["name"], "second");
    }

    #[tokio::test]
    async fn reuses_session_and_evicts_on_idle_or_revocation() {
        let (client, server) = UnixStream::pair().unwrap();
        let (r, writer) = client.into_split();
        let io = RawTunnel {
            reader: BufReader::new(r),
            writer,
        };
        let slot = Arc::new(SessionLock::new(Some(Session {
            io,
            id: 1,
            used: Instant::now(),
        })));
        let key = ("fixture".to_owned(), "node/fs-mcp".to_owned());
        CACHE.lock().unwrap().insert(key.clone(), slot.clone());
        let peer = tokio::spawn(async move {
            let mut stream = BufReader::new(server);
            for id in [2, 3] {
                let req = read_json_line::<_, Value>(&mut stream)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(req["id"], id);
                assert_eq!(req["method"], "tools/call");
                write_json_line(stream.get_mut(),&json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":"ok"}]}})).await.unwrap();
            }
        });
        for _ in 0..2 {
            assert_eq!(
                use_server(
                    Path::new("."),
                    &key.0,
                    &key.1,
                    &ActionPolicy::default(),
                    Some(("list", json!({}))),
                )
                .await
                .unwrap()["ok"],
                true
            );
        }
        peer.await.unwrap();
        slot.lock().await.as_mut().unwrap().used = Instant::now() - IDLE;
        drop(slot);
        let mut c = CACHE.lock().unwrap();
        prune(&mut c, Some("fixture"));
        assert!(!c.contains_key(&key));
        c.insert(key.clone(), Default::default());
        prune(&mut c, None);
        assert!(!c.contains_key(&key));
    }
}
