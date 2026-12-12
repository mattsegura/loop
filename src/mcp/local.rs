// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
//! Local management and discovery share the same MCP session as peer calls.
use super::*;
use loop_pipe::{
    client::start_daemon_background,
    management::{discover, Action as Local, ContextInfo},
};
type ToolResult<T> = std::result::Result<T, (i32, String)>;

fn invalid(msg: &str) -> (i32, String) {
    (-32602, msg.to_owned())
}
fn failed(err: anyhow::Error) -> (i32, String) {
    let mut msg = format!("{err:#}");
    if msg.contains("closed connection without replying") || msg.contains("unknown variant") {
        msg.push_str(" If Core predates the built-in MCP server, restart the local daemon with the updated Loop binary.");
    }
    (-32603, msg)
}
fn render(state: &mut ServerState, body: Value) -> Value {
    let text = state.spills.format_or_spill(body.to_string());
    text_tool_result(text, false)
}
fn context(state: &ServerState) -> ContextInfo {
    ContextInfo {
        session: state.session.clone(),
        cwd: state.cfg.cwd.clone(),
        no_scope: state.cfg.no_scope,
        trusted: state.cfg.trusted,
    }
}

// Discovery also works offline. Never start a daemon just to check trust.
// This report is advisory. The daemon independently checks live trust on dispatch.
pub(super) async fn session_status(state: &ServerState) -> Option<Value> {
    if !state.cfg.dashboard_trust || !state.cfg.data_dir.is_dir() {
        return None;
    }
    let request = DaemonRequest::Management {
        action: Local::Session {
            context: context(state),
            label: state.client_label.clone(),
            pid: std::process::id(),
        },
    };
    match tokio::time::timeout(
        std::time::Duration::from_millis(400),
        rpc_call(&state.cfg.data_dir, &request),
    )
    .await
    {
        Ok(Ok(DaemonData::Report { report })) => Some(report),
        _ => None,
    }
}
async fn request(state: &mut ServerState, action: Local) -> ToolResult<Value> {
    let reply = rpc_call(&state.cfg.data_dir, &DaemonRequest::Management { action })
        .await
        .map_err(failed)?;
    let DaemonData::Report { report } = reply else {
        return Err(invalid("Incompatible Loop daemon"));
    };
    Ok(render(state, report))
}
async fn schema(state: &mut ServerState, target: &str) -> ToolResult<Value> {
    if state.cfg.peer.is_some() {
        return Err(invalid("Local operations unavailable with --peer"));
    }
    let trusted = session_status(state)
        .await
        .map_or(state.cfg.trusted, |v| v["trusted"] == true);
    let op = discover(
        state.cfg.cwd.as_deref(),
        state.cfg.no_scope,
        trusted,
        None,
        Some(target),
    )
    .await
    .map_err(failed)?;
    Ok(render(state, op))
}

pub(super) async fn route(
    state: &mut ServerState,
    tool: &str,
    args: &Value,
) -> ToolResult<Option<Value>> {
    let cfg = &state.cfg;
    let kind = opt_str(args, "type").unwrap_or_default();
    let target = opt_str(
        args,
        if tool == "loop_search" {
            "inspect"
        } else {
            "target"
        },
    )
    .unwrap_or_default();
    let local = target.starts_with("loop/");
    match tool {
        "loop_inspect" if kind == "result" => return Ok(None),
        "loop_inspect" if kind == "operation" => return schema(state, &target).await.map(Some),
        "loop_search" if local => return schema(state, &target).await.map(Some),
        "loop_search" | "loop_inspect" | "loop_run" => {}
        _ => return Err(invalid("Unknown Loop tool")),
    }
    if let Some(peer) = &cfg.peer {
        if local || kind == "approval" || opt_str(args, "peer").is_some_and(|p| &p != peer) {
            return Err(invalid("Use the configured peer"));
        }
        if !target.is_empty()
            && !(tool == "loop_run" && args["queue"] == true)
            && !target
                .split_once('/')
                .is_some_and(|(prefix, _)| prefix == peer)
        {
            return Err(invalid("Use a target qualified with the configured peer"));
        }
    }
    let context = context(state);
    let resume = tool == "loop_run" && target == "loop/permission.resume";
    if cfg.auto_start && !(resume || tool == "loop_inspect" && kind == "approval") {
        let relay = super::super::env_relay_url();
        start_daemon_background(&cfg.data_dir,None,relay.as_deref(),cfg.no_relay).await
            .map_err(|_|(-32603,"Unable to start local Loop. The owner can check loop status and the local daemon log.".into()))?;
    }
    if tool != "loop_search" {
        session_status(state).await;
    }
    let action = if tool == "loop_inspect" && kind == "approval" {
        let id = opt_str(args, "id").ok_or_else(|| invalid("Provide an approval id"))?;
        Local::Check {
            context,
            id,
            consume: false,
        }
    } else if tool == "loop_run" && local {
        if args
            .as_object()
            .unwrap()
            .keys()
            .any(|k| !matches!(k.as_str(), "target" | "arguments"))
        {
            return Err(invalid("Loop operations accept target and arguments only"));
        }
        let arguments = args.get("arguments").cloned().unwrap_or_else(|| json!({}));
        if !arguments.is_object() {
            return Err(invalid("Expected an arguments object"));
        }
        if resume {
            let id = opt_str(&arguments, "id")
                .filter(|_| arguments.as_object().unwrap().len() == 1)
                .ok_or_else(|| invalid("Resume with only the approval id"))?;
            Local::Check {
                context,
                id,
                consume: true,
            }
        } else {
            Local::Call {
                context,
                target,
                arguments,
            }
        }
    } else {
        return Ok(None);
    };
    request(state, action).await.map(Some)
}

pub(super) async fn search(
    state: &mut ServerState,
    query: Option<String>,
    peer: Option<String>,
) -> ToolResult<Value> {
    let cfg = &state.cfg;
    let session = session_status(state).await;
    let trusted = session
        .as_ref()
        .map_or(cfg.trusted, |v| v["trusted"] == true);
    let ops = if cfg.peer.is_none() && peer.is_none() {
        discover(
            cfg.cwd.as_deref(),
            cfg.no_scope,
            trusted,
            query.as_deref(),
            None,
        )
        .await
        .map_err(failed)?
    } else {
        json!([])
    };
    // A catalog query need not contact remote devices.
    let mut body = if query.as_deref().is_some_and(|q| q.starts_with("loop/"))
        && cfg.peer.is_none()
        && peer.is_none()
    {
        json!({"ok":true,"machines":[],"targets":[]})
    } else {
        let mut map = fetch_map(cfg, query, peer).await.map_err(failed)?;
        // Return targets in the exact form this pinned client will accept.
        if let Some(peer) = &cfg.peer {
            for entry in &mut map.targets {
                entry.target = format!("{peer}/{}", entry.name);
            }
        }
        state.mcp.record_map(&map);
        serde_json::to_value(map).map_err(|e| failed(e.into()))?
    };
    body["source"] = "loop-core".into();
    if let Some(v) = session {
        if let Some(id) = v["agentId"].as_str().and_then(|id| id.get(..8)) {
            body["agentSession"] = json!({"id":id, "trusted":trusted});
        }
    }
    body["operations"] = ops;
    Ok(render(state, body))
}
