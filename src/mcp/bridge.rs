// SPDX-License-Identifier: AGPL-3.0-only
//! One serialized session per agent generation and pinned MCP endpoint.
//! Downstream requests never receive local credentials, resources or sampling.
use anyhow::{anyhow, bail, ensure, Result};
use loop_pipe::{
    client::{open_mcp_tunnel, RawTunnel},
    protocol::{read_json_line, write_json_line},
};
use serde_json::{json, Value};
use std::path::Path;

async fn request(io: &mut RawTunnel, id: u32, method: &str, params: Value) -> Result<Value> {
    write_json_line(
        &mut io.writer,
        &json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}),
    )
    .await?;
    for _ in 0..128 {
        let msg = read_json_line::<_, Value>(&mut io.reader)
            .await?
            .ok_or_else(|| anyhow!("Shared tool server disconnected"))?;
        ensure!(msg["jsonrpc"] == "2.0", "Invalid tool server response");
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
        ensure!(msg["id"] == id, "Tool response ID mismatch");
        ensure!(
            msg["result"].is_object(),
            "Shared tool server rejected {method}"
        );
        return Ok(msg["result"].clone());
    }
    bail!("Too many messages from the shared tool server")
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
static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Default::default);
const IDLE: Duration = Duration::from_secs(60);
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
    let mut c = CACHE.lock().unwrap();
    if c.is_empty() {
        return;
    }
    let active = crate::profiles::Profile::active(root, agent).ok();
    prune(&mut c, active.as_ref().map(|p| p.generation.as_str()));
}

pub async fn use_server(
    dir: &Path,
    generation: &str,
    route: &str,
    call: Option<(&str, Value)>,
) -> Result<Value> {
    let key = (generation.to_owned(), route.to_owned());
    let slot = {
        let mut c = CACHE.lock().unwrap();
        ensure!(
            c.contains_key(&key) || c.len() < 32,
            "Too many active servers. Wait a minute and try again."
        );
        c.entry(key).or_default().clone()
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
        None => read_tools(&mut session).await?,
        Some((tool, input)) => invoke(&mut session, tool, input).await?,
    };
    session.used = Instant::now();
    *guard = Some(session);
    Ok(result)
}

async fn handshake(mut io: RawTunnel) -> Result<RawTunnel> {
    let init=request(&mut io,1,"initialize",json!({"protocolVersion":super::VERSIONS[0],"capabilities":{},"clientInfo":{"name":"loop","version":crate::VERSION}})).await?;
    ensure!(
        init["protocolVersion"]
            .as_str()
            .is_some_and(|v| super::VERSIONS.contains(&v))
            && init["capabilities"]["tools"].is_object(),
        "Incompatible MCP tool server"
    );
    write_json_line(
        &mut io.writer,
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await?;
    Ok(io)
}

async fn read_tools(session: &mut Session) -> Result<Value> {
    let mut tools = vec![];
    let mut params = json!({});
    for _ in 0..32 {
        let result = session.send("tools/list", params).await?;
        let items = result["tools"]
            .as_array()
            .ok_or_else(|| anyhow!("Invalid tool list"))?;
        ensure!(
            tools.len() + items.len() <= 256,
            "Tool list exceeds 256 entries."
        );
        tools.extend(items.iter().map(|v|json!({"name":v["name"],"description":v["description"],"inputSchema":v["inputSchema"]})));
        ensure!(
            serde_json::to_vec(&tools)?.len() <= 256 * 1024,
            "Tool descriptions are too large"
        );
        match result["nextCursor"].as_str() {
            Some(c) => params = json!({"cursor":c}),
            None => return Ok(Value::Array(tools)),
        }
    }
    bail!("Tool list has too many pages")
}

async fn invoke(session: &mut Session, tool: &str, input: Value) -> Result<Value> {
    let res = session
        .send("tools/call", json!({"name":tool,"arguments":input}))
        .await?;
    ensure!(
        res["content"].is_array(),
        "Invalid tool response. Check the outcome before retrying."
    );
    Ok(
        json!({"ok":res["isError"]!=true,"content":res["content"],"structuredContent":res["structuredContent"]}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let tools = read_tools(&mut Session {
            io: handshake(io).await.unwrap(),
            id: 1,
            used: Instant::now(),
        })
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
                use_server(Path::new("."), &key.0, &key.1, Some(("list", json!({}))))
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
