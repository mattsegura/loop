// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Loop P2P daemon: iroh QUIC endpoint, fail-closed peer & whitelist enforcement,
// pooled peer connections, streaming command execution, TCP/Unix tunnels, and `0600` Unix RPC.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{watch, Mutex, RwLock};

use crate::client::control_socket_path;
use crate::exec::run_whitelisted_cmd;
use crate::hooks::{matching_hooks, HookContext, DEFAULT_HOOK_TIMEOUT_SECS, MAX_HOOK_TIMEOUT_SECS};
use crate::identity::{
    decode_ticket, encode_ticket, generate_invite_code, load_or_create_secret_key, now_unix_secs,
    sanitize_label, set_private_dir_mode, set_private_file_mode, short_device_id, InviteTicket,
};
use crate::protocol::{
    read_json_line, write_json_line, DaemonReply, DaemonRequest, PeerRequest, PeerResponse,
    RunClientMsg, RunServerMsg, TargetSummary, LOOP_PIPE_ALPN,
};
use crate::state::{
    ExposedTarget, HookRecord, HookStage, NodeState, PeerRecord, PeerStatus,
    DEFAULT_CMD_TIMEOUT_SECS, MAX_CMD_TIMEOUT_SECS, validate_target_name,
};
use crate::whitelist::{
    glob_match, peer_may_access_target, resolve_folder_scope, scope_allows_target,
    validate_tcp_addr, ResolvedScope,
};

#[derive(Clone)]
struct SharedDaemon {
    data_dir: PathBuf,
    endpoint: Endpoint,
    state: Arc<RwLock<NodeState>>,
    outbound_pool: Arc<Mutex<HashMap<EndpointId, iroh::endpoint::Connection>>>,
    inbound_conns: Arc<Mutex<HashMap<EndpointId, Vec<iroh::endpoint::Connection>>>>,
    shutdown_tx: watch::Sender<bool>,
}

pub struct DaemonOptions {
    pub data_dir: PathBuf,
    pub name: Option<String>,
    pub relay_url: Option<String>,
    pub no_relay: bool,
}

pub async fn run_daemon(opts: DaemonOptions) -> Result<()> {
    let secret_key = load_or_create_secret_key(&opts.data_dir)?;
    let initial_state = NodeState::load_or_create(&opts.data_dir, opts.name.clone())?;

    let mut builder = Endpoint::builder(presets::N0)
        .secret_key(secret_key)
        .alpns(vec![LOOP_PIPE_ALPN.to_vec()]);

    if opts.no_relay {
        builder = builder.relay_mode(RelayMode::Disabled);
    } else if let Some(ref url_str) = opts.relay_url {
        let relay_url = RelayUrl::from_str(url_str).context("Invalid --relay-url")?;
        builder = builder.relay_mode(RelayMode::Custom(RelayMap::from(relay_url)));
    }

    let endpoint = builder
        .bind()
        .await
        .context("Failed to bind iroh QUIC endpoint")?;

    // Wait briefly for relay/address discovery without blocking offline startup.
    if !opts.no_relay {
        let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.online()).await;
    }

    let sock_path = control_socket_path(&opts.data_dir);
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create socket dir {}", parent.display()))?;
        set_private_dir_mode(parent);
    }
    if sock_path.exists() {
        // Refuse to overwrite a live daemon socket.
        if UnixStream::connect(&sock_path).await.is_ok() {
            return Err(anyhow!(
                "Another Loop daemon is already listening on {}",
                sock_path.display()
            ));
        }
        let _ = std::fs::remove_file(&sock_path);
    }
    let ctrl_listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("Failed to bind control socket {}", sock_path.display()))?;
    set_private_file_mode(&sock_path);

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let shared = SharedDaemon {
        data_dir: opts.data_dir.clone(),
        endpoint: endpoint.clone(),
        state: Arc::new(RwLock::new(initial_state)),
        outbound_pool: Arc::new(Mutex::new(HashMap::new())),
        inbound_conns: Arc::new(Mutex::new(HashMap::new())),
        shutdown_tx,
    };

    eprintln!(
        "[loop] daemon ready: name={} endpoint={} sock={}",
        shared.state.read().await.name,
        endpoint.id(),
        sock_path.display()
    );

    // Accept incoming P2P QUIC connections.
    let accept_shared = shared.clone();
    let mut accept_shutdown = shared.shutdown_tx.subscribe();
    let accept_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = accept_shutdown.changed() => break,
                incoming = accept_shared.endpoint.accept() => {
                    let Some(inc) = incoming else { break };
                    let s = accept_shared.clone();
                    tokio::spawn(async move {
                        match inc.await {
                            Ok(conn) => handle_incoming_peer_conn(s, conn).await,
                            Err(err) => eprintln!("[loop] incoming QUIC accept error: {err:#}"),
                        }
                    });
                }
            }
        }
    });

    // Accept local Unix control socket requests (shut down cleanly on SIGINT or SIGTERM).
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = wait_shutdown_signal() => {
                let _ = shared.shutdown_tx.send(true);
                break;
            }
            accepted = ctrl_listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    let s = shared.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle_local_client(s, stream).await {
                            eprintln!("[loop] local client error: {err:#}");
                        }
                    });
                }
            }
        }
    }

    accept_task.abort();
    let _ = std::fs::remove_file(&sock_path);
    endpoint.close().await;
    Ok(())
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn collect_self_addrs(endpoint: &Endpoint) -> (Vec<String>, Option<String>) {
    let ep_addr = endpoint.addr();
    let mut addrs: Vec<String> = Vec::new();
    for ip in ep_addr.ip_addrs() {
        let s = ip.to_string();
        if !addrs.contains(&s) {
            addrs.push(s);
        }
    }
    for sock in endpoint.bound_sockets() {
        let normalized = if sock.ip().is_unspecified() {
            if sock.is_ipv4() {
                format!("127.0.0.1:{}", sock.port())
            } else {
                format!("[::1]:{}", sock.port())
            }
        } else {
            sock.to_string()
        };
        if !addrs.contains(&normalized) {
            addrs.push(normalized);
        }
    }
    let relay_url = ep_addr.relay_urls().next().map(|u| u.to_string());
    (addrs, relay_url)
}

fn build_peer_endpoint_addr(
    endpoint_id: &str,
    addrs: &[String],
    relay_url: Option<&str>,
) -> Result<EndpointAddr> {
    let id = EndpointId::from_str(endpoint_id).context("Invalid peer EndpointId")?;
    let mut ep = EndpointAddr::new(id);
    for a in addrs {
        if let Ok(sock) = a.parse::<SocketAddr>() {
            ep = ep.with_ip_addr(sock);
        }
    }
    if let Some(url) = relay_url {
        if let Ok(parsed) = RelayUrl::from_str(url) {
            ep = ep.with_relay_url(parsed);
        }
    }
    Ok(ep)
}

async fn get_or_connect_peer(
    shared: &SharedDaemon,
    endpoint_id: &str,
    addrs: &[String],
    relay_url: Option<&str>,
) -> Result<iroh::endpoint::Connection> {
    let target_id = EndpointId::from_str(endpoint_id).context("Invalid peer EndpointId")?;
    {
        let mut pool = shared.outbound_pool.lock().await;
        if let Some(existing) = pool.get(&target_id) {
            if existing.close_reason().is_none() {
                return Ok(existing.clone());
            }
            pool.remove(&target_id);
        }
    }
    let addr = build_peer_endpoint_addr(endpoint_id, addrs, relay_url)?;
    let conn = tokio::time::timeout(
        Duration::from_secs(12),
        shared.endpoint.connect(addr, LOOP_PIPE_ALPN),
    )
    .await
    .context("Timed out connecting to peer over QUIC")?
    .context("Failed to connect to peer over QUIC")?;

    shared
        .outbound_pool
        .lock()
        .await
        .insert(target_id, conn.clone());
    Ok(conn)
}

async fn open_peer_stream(
    shared: &SharedDaemon,
    endpoint_id: &str,
    addrs: &[String],
    relay_url: Option<&str>,
) -> Result<(iroh::endpoint::SendStream, iroh::endpoint::RecvStream)> {
    let target_id = EndpointId::from_str(endpoint_id)?;
    let conn = get_or_connect_peer(shared, endpoint_id, addrs, relay_url).await?;
    match conn.open_bi().await {
        Ok(pair) => Ok(pair),
        Err(_) => {
            shared.outbound_pool.lock().await.remove(&target_id);
            let fresh = get_or_connect_peer(shared, endpoint_id, addrs, relay_url).await?;
            fresh.open_bi().await.context("Failed to open QUIC stream")
        }
    }
}

async fn disconnect_peer_immediately(shared: &SharedDaemon, endpoint_id: &str) {
    let Ok(id) = EndpointId::from_str(endpoint_id) else {
        return;
    };
    if let Some(conn) = shared.outbound_pool.lock().await.remove(&id) {
        conn.close(403u32.into(), b"peer revoked");
    }
    if let Some(conns) = shared.inbound_conns.lock().await.remove(&id) {
        for c in conns {
            c.close(403u32.into(), b"peer revoked");
        }
    }
}

/* ---------- Incoming P2P QUIC Handler (Host Side) ---------- */

async fn handle_incoming_peer_conn(shared: SharedDaemon, conn: iroh::endpoint::Connection) {
    let remote_ep = conn.remote_id();
    let remote_id = remote_ep.to_string();
    {
        let mut map = shared.inbound_conns.lock().await;
        let list = map.entry(remote_ep).or_default();
        list.retain(|c| c.close_reason().is_none());
        list.push(conn.clone());
    }

    loop {
        let (send, recv) = match conn.accept_bi().await {
            Ok(pair) => pair,
            Err(_) => break,
        };
        let s = shared.clone();
        let rid = remote_id.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_incoming_peer_stream(s, rid, send, recv).await {
                eprintln!("[loop] incoming stream error: {err:#}");
            }
        });
    }

    // Prune closed connections so long-lived daemons do not accumulate stale handles.
    let mut map = shared.inbound_conns.lock().await;
    if let Some(list) = map.get_mut(&remote_ep) {
        list.retain(|c| c.close_reason().is_none() && c.stable_id() != conn.stable_id());
        if list.is_empty() {
            map.remove(&remote_ep);
        }
    }
}

async fn handle_incoming_peer_stream(
    shared: SharedDaemon,
    remote_id: String,
    mut send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
) -> Result<()> {
    let mut reader = BufReader::new(recv);
    let Some(req) = read_json_line::<_, PeerRequest>(&mut reader).await? else {
        return Ok(());
    };

    match req {
        PeerRequest::Join {
            code,
            name,
            addrs,
            relay_url,
        } => {
            let mut st = shared.state.write().await;
            let host_name = st.name.clone();
            let host_endpoint_id = shared.endpoint.id().to_string();

            // Do not allow an explicitly revoked peer to re-enroll with an invite.
            if let Some(existing) = st.peers.get(&remote_id) {
                if existing.status == PeerStatus::Revoked {
                    write_json_line(
                        &mut send,
                        &PeerResponse::JoinReply {
                            ok: false,
                            status: "revoked".into(),
                            host_name,
                            host_endpoint_id,
                            error: Some("This peer was revoked on the host.".into()),
                        },
                    )
                    .await?;
                    let _ = send.finish();
                    return Ok(());
                }
            }

            let auto_allow = match st.consume_invite(&code) {
                Ok(a) => a,
                Err(err) => {
                    write_json_line(
                        &mut send,
                        &PeerResponse::JoinReply {
                            ok: false,
                            status: "rejected".into(),
                            host_name,
                            host_endpoint_id,
                            error: Some(err.to_string()),
                        },
                    )
                    .await?;
                    let _ = send.finish();
                    return Ok(());
                }
            };

            let existing_allowed = st
                .peers
                .get(&remote_id)
                .filter(|p| p.status == PeerStatus::Allowed)
                .cloned();
            let status = if existing_allowed.is_some() || auto_allow {
                PeerStatus::Allowed
            } else {
                PeerStatus::Pending
            };
            let clean_name = {
                let c = sanitize_label(&name);
                if c.is_empty() {
                    short_device_id(&remote_id)
                } else {
                    c
                }
            };
            st.peers.insert(
                remote_id.clone(),
                PeerRecord {
                    endpoint_id: remote_id.clone(),
                    name: clean_name,
                    status,
                    allow_targets: existing_allowed.as_ref().and_then(|p| p.allow_targets.clone()),
                    full_access: existing_allowed.as_ref().is_some_and(|p| p.full_access),
                    addrs,
                    relay_url,
                    updated_at: now_unix_secs(),
                },
            );
            st.save(&shared.data_dir)?;

            let status_str = match status {
                PeerStatus::Allowed => "allowed",
                PeerStatus::Pending => "pending",
                PeerStatus::Revoked => "revoked",
            };
            write_json_line(
                &mut send,
                &PeerResponse::JoinReply {
                    ok: true,
                    status: status_str.into(),
                    host_name,
                    host_endpoint_id,
                    error: None,
                },
            )
            .await?;
            let _ = send.finish();
        }

        PeerRequest::Map => {
            let st = shared.state.read().await;
            let Some(peer) = st.peers.get(&remote_id) else {
                write_json_line(
                    &mut send,
                    &PeerResponse::MapReply {
                        ok: false,
                        machine: st.name.clone(),
                        endpoint_id: shared.endpoint.id().to_string(),
                        targets: vec![],
                        error: Some("Peer is not enrolled on this host.".into()),
                    },
                )
                .await?;
                let _ = send.finish();
                return Ok(());
            };
            if peer.status != PeerStatus::Allowed {
                write_json_line(
                    &mut send,
                    &PeerResponse::MapReply {
                        ok: false,
                        machine: st.name.clone(),
                        endpoint_id: shared.endpoint.id().to_string(),
                        targets: vec![],
                        error: Some(format!(
                            "Peer status is {:?}; host must run `loop allow {}`.",
                            peer.status,
                            short_device_id(&remote_id)
                        )),
                    },
                )
                .await?;
                let _ = send.finish();
                return Ok(());
            }

            let targets: Vec<TargetSummary> = st
                .targets
                .values()
                .filter(|t| peer_may_access_target(peer, t))
                .map(target_to_summary)
                .collect();

            write_json_line(
                &mut send,
                &PeerResponse::MapReply {
                    ok: true,
                    machine: st.name.clone(),
                    endpoint_id: shared.endpoint.id().to_string(),
                    targets,
                    error: None,
                },
            )
            .await?;
            let _ = send.finish();
        }

        PeerRequest::Run { target, args } => {
            let resolved = {
                let st = shared.state.read().await;
                let Some(peer) = st.peers.get(&remote_id) else {
                    write_json_line(
                        &mut send,
                        &RunServerMsg::Exit {
                            code: 126,
                            timed_out: false,
                            truncated: false,
                            error: Some("Peer is not enrolled on this host.".into()),
                        },
                    )
                    .await?;
                    let _ = send.finish();
                    return Ok(());
                };
                if peer.status != PeerStatus::Allowed {
                    write_json_line(
                        &mut send,
                        &RunServerMsg::Exit {
                            code: 126,
                            timed_out: false,
                            truncated: false,
                            error: Some(format!("Peer is {:?}, not allowed.", peer.status)),
                        },
                    )
                    .await?;
                    let _ = send.finish();
                    return Ok(());
                }
                let Some(exposed) = st.targets.get(&target).cloned() else {
                    write_json_line(
                        &mut send,
                        &RunServerMsg::Exit {
                            code: 127,
                            timed_out: false,
                            truncated: false,
                            error: Some(format!("Target \"{target}\" is not exposed on this host.")),
                        },
                    )
                    .await?;
                    let _ = send.finish();
                    return Ok(());
                };
                if !peer_may_access_target(peer, &exposed) {
                    let msg = if exposed.requires_full_access() && !peer.full_access {
                        format!(
                            "Target \"{target}\" requires trusted full access (host must run `loop allow {} --all`).",
                            peer.name
                        )
                    } else {
                        format!("Peer is not allowed to access target \"{target}\".")
                    };
                    write_json_line(
                        &mut send,
                        &RunServerMsg::Exit {
                            code: 126,
                            timed_out: false,
                            truncated: false,
                            error: Some(msg),
                        },
                    )
                    .await?;
                    let _ = send.finish();
                    return Ok(());
                }
                let before_hooks = matching_hooks(&st.hooks, HookStage::BeforeCall, &target);
                let after_hooks = matching_hooks(&st.hooks, HookStage::AfterCall, &target);
                let hook_ctx = HookContext {
                    peer_name: peer.name.clone(),
                    peer_id: short_device_id(&remote_id),
                    remote: true,
                    target: target.clone(),
                };
                (exposed, hook_ctx, before_hooks, after_hooks)
            };

            let (exposed, hook_ctx, before_hooks, after_hooks) = resolved;
            let writer = Arc::new(Mutex::new(send));
            run_whitelisted_cmd(
                &exposed,
                &args,
                &hook_ctx,
                &before_hooks,
                &after_hooks,
                &mut reader,
                writer.clone(),
            )
            .await?;
            let mut guard = writer.lock().await;
            let _ = guard.finish();
        }

        PeerRequest::Tunnel { target } => {
            let target_opt = {
                let st = shared.state.read().await;
                let Some(peer) = st.peers.get(&remote_id) else {
                    write_json_line(
                        &mut send,
                        &PeerResponse::TunnelReply {
                            ok: false,
                            error: Some("Peer is not enrolled on this host.".into()),
                        },
                    )
                    .await?;
                    let _ = send.finish();
                    return Ok(());
                };
                let Some(exposed) = st.targets.get(&target).cloned() else {
                    write_json_line(
                        &mut send,
                        &PeerResponse::TunnelReply {
                            ok: false,
                            error: Some(format!("Target \"{target}\" is not exposed on this host.")),
                        },
                    )
                    .await?;
                    let _ = send.finish();
                    return Ok(());
                };
                if peer.status != PeerStatus::Allowed || !peer_may_access_target(peer, &exposed) {
                    write_json_line(
                        &mut send,
                        &PeerResponse::TunnelReply {
                            ok: false,
                            error: Some(format!("Access denied for tunnel target \"{target}\".")),
                        },
                    )
                    .await?;
                    let _ = send.finish();
                    return Ok(());
                }
                Some(exposed)
            };

            let Some(exposed) = target_opt else {
                return Ok(());
            };

            match exposed {
                ExposedTarget::Tcp { addr, .. } => match TcpStream::connect(&addr).await {
                    Ok(tcp) => {
                        write_json_line(&mut send, &PeerResponse::TunnelReply { ok: true, error: None })
                            .await?;
                        let (t_read, t_write) = tcp.into_split();
                        bridge_buffered(reader, send, t_read, t_write).await;
                    }
                    Err(err) => {
                        write_json_line(
                            &mut send,
                            &PeerResponse::TunnelReply {
                                ok: false,
                                error: Some(format!("Failed to connect to {addr}: {err}")),
                            },
                        )
                        .await?;
                        let _ = send.finish();
                    }
                },
                ExposedTarget::Unix { path, .. } => match UnixStream::connect(&path).await {
                    Ok(unix) => {
                        write_json_line(&mut send, &PeerResponse::TunnelReply { ok: true, error: None })
                            .await?;
                        let (u_read, u_write) = unix.into_split();
                        bridge_buffered(reader, send, u_read, u_write).await;
                    }
                    Err(err) => {
                        write_json_line(
                            &mut send,
                            &PeerResponse::TunnelReply {
                                ok: false,
                                error: Some(format!("Failed to connect to {path}: {err}")),
                            },
                        )
                        .await?;
                        let _ = send.finish();
                    }
                },
                ExposedTarget::Cmd { .. } | ExposedTarget::Shell { .. } => {
                    write_json_line(
                        &mut send,
                        &PeerResponse::TunnelReply {
                            ok: false,
                            error: Some(format!(
                                "Target \"{target}\" is a command target; use `loop run` instead."
                            )),
                        },
                    )
                    .await?;
                    let _ = send.finish();
                }
            }
        }
    }

    Ok(())
}

/// Copies bytes bidirectionally between a buffered reader/writer pair and a raw peer reader/writer pair.
async fn bridge_buffered<R1, W1, R2, W2>(
    a_reader: BufReader<R1>,
    mut a_write: W1,
    mut b_read: R2,
    mut b_write: W2,
) where
    R1: AsyncRead + Unpin + Send + 'static,
    W1: AsyncWrite + Unpin + Send + 'static,
    R2: AsyncRead + Unpin + Send + 'static,
    W2: AsyncWrite + Unpin + Send + 'static,
{
    let leftover = a_reader.buffer().to_vec();
    let mut a_read = a_reader.into_inner();
    let a2b = tokio::spawn(async move {
        if !leftover.is_empty() && b_write.write_all(&leftover).await.is_err() {
            return;
        }
        let _ = tokio::io::copy(&mut a_read, &mut b_write).await;
        let _ = b_write.shutdown().await;
    });
    let b2a = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut b_read, &mut a_write).await;
        let _ = a_write.shutdown().await;
    });
    let _ = tokio::join!(a2b, b2a);
}

/* ---------- Local Unix Control Socket Handler ---------- */

async fn handle_local_client(shared: SharedDaemon, stream: UnixStream) -> Result<()> {
    let (r, w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let Some(req) = read_json_line::<_, DaemonRequest>(&mut reader).await? else {
        return Ok(());
    };

    match req {
        DaemonRequest::Run {
            target,
            args,
            cwd,
            no_scope,
        } => {
            handle_local_run(shared, target, args, cwd, no_scope, reader, w).await?;
            return Ok(());
        }
        DaemonRequest::Tunnel {
            target,
            cwd,
            no_scope,
        } => {
            handle_local_tunnel(shared, target, cwd, no_scope, reader, w).await?;
            return Ok(());
        }
        other => {
            let mut w = w;
            let reply = handle_local_rpc(shared, other).await;
            write_json_line(&mut w, &reply).await?;
        }
    }
    Ok(())
}

async fn handle_local_rpc(shared: SharedDaemon, req: DaemonRequest) -> DaemonReply {
    match req {
        DaemonRequest::Status => {
            let st = shared.state.read().await;
            let ep_id = shared.endpoint.id().to_string();
            let (addrs, relay_url) = collect_self_addrs(&shared.endpoint);
            DaemonReply::ok(serde_json::json!({
                "ok": true,
                "name": st.name,
                "deviceId": short_device_id(&ep_id),
                "endpointId": ep_id,
                "addrs": addrs,
                "relayUrl": relay_url,
                "dataDir": shared.data_dir.to_string_lossy(),
                "socket": control_socket_path(&shared.data_dir).to_string_lossy(),
                "peerCount": st.peers.len(),
                "allowedPeers": st.peers.values().filter(|p| p.status == PeerStatus::Allowed).count(),
                "targetCount": st.targets.len(),
                "hookCount": st.hooks.len(),
            }))
        }

        DaemonRequest::Shutdown => {
            let _ = shared.shutdown_tx.send(true);
            DaemonReply::ok(serde_json::json!({ "ok": true, "stopped": true }))
        }

        DaemonRequest::Invite {
            ttl_hours,
            max_uses,
            auto_allow,
        } => {
            let code = match generate_invite_code() {
                Ok(c) => c,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let ttl_secs = ttl_hours.clamp(1, 24 * 30) * 3600;
            let (addrs, relay_url) = collect_self_addrs(&shared.endpoint);
            let ep_id = shared.endpoint.id().to_string();

            let mut st = shared.state.write().await;
            let rec = st.add_invite(&code, ttl_secs, max_uses, auto_allow);
            if let Err(e) = st.save(&shared.data_dir) {
                return DaemonReply::err(format!("Failed to save state: {e}"));
            }
            let ticket = InviteTicket {
                v: 1,
                endpoint_id: ep_id,
                host_name: st.name.clone(),
                addrs,
                relay_url,
                code,
                expires_at: rec.expires_at,
                auto_allow,
            };
            match encode_ticket(&ticket) {
                Ok(encoded) => DaemonReply::ok(serde_json::json!({
                    "ok": true,
                    "ticket": encoded,
                    "expiresAt": rec.expires_at,
                    "maxUses": rec.max_uses,
                    "autoAllow": rec.auto_allow,
                    "joinCommand": format!("loop join {encoded}"),
                })),
                Err(e) => DaemonReply::err(e.to_string()),
            }
        }

        DaemonRequest::Join { ticket, name } => {
            let parsed = match decode_ticket(&ticket) {
                Ok(t) => t,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            if parsed.expires_at <= now_unix_secs() {
                return DaemonReply::err("Invite ticket has expired.");
            }
            if parsed.endpoint_id == shared.endpoint.id().to_string() {
                return DaemonReply::err("Cannot join this machine to itself.");
            }

            let my_name = {
                let mut st = shared.state.write().await;
                if let Some(n) = name {
                    let clean = sanitize_label(&n);
                    if !clean.is_empty() {
                        st.name = clean;
                        let _ = st.save(&shared.data_dir);
                    }
                }
                st.name.clone()
            };

            let (my_addrs, my_relay) = collect_self_addrs(&shared.endpoint);
            let (mut send, recv) = match open_peer_stream(
                &shared,
                &parsed.endpoint_id,
                &parsed.addrs,
                parsed.relay_url.as_deref(),
            )
            .await
            {
                Ok(pair) => pair,
                Err(e) => return DaemonReply::err(format!("Failed to dial host: {e:#}")),
            };

            if let Err(e) = write_json_line(
                &mut send,
                &PeerRequest::Join {
                    code: parsed.code.clone(),
                    name: my_name,
                    addrs: my_addrs,
                    relay_url: my_relay,
                },
            )
            .await
            {
                return DaemonReply::err(format!("Failed to send join request: {e}"));
            }
            let _ = send.finish();

            let mut reader = BufReader::new(recv);
            let reply = match read_json_line::<_, PeerResponse>(&mut reader).await {
                Ok(Some(r)) => r,
                Ok(None) => return DaemonReply::err("Host closed connection during join."),
                Err(e) => return DaemonReply::err(format!("Invalid join reply from host: {e}")),
            };

            match reply {
                PeerResponse::JoinReply {
                    ok,
                    status,
                    host_name,
                    error,
                    ..
                } => {
                    if !ok {
                        return DaemonReply::err(
                            error.unwrap_or_else(|| "Host rejected join request.".into()),
                        );
                    }
                    let mut st = shared.state.write().await;
                    // Always pin the peer record to the cryptographically verified QUIC EndpointId from the ticket.
                    let peer_ep = parsed.endpoint_id.clone();
                    let peer_label = {
                        let c = sanitize_label(&host_name);
                        if c.is_empty() {
                            sanitize_label(&parsed.host_name)
                        } else {
                            c
                        }
                    };
                    st.peers.insert(
                        peer_ep.clone(),
                        PeerRecord {
                            endpoint_id: peer_ep.clone(),
                            name: if peer_label.is_empty() {
                                short_device_id(&peer_ep)
                            } else {
                                peer_label.clone()
                            },
                            // From our side, we explicitly chose to join this host.
                            status: PeerStatus::Allowed,
                            allow_targets: None,
                            full_access: false,
                            addrs: parsed.addrs,
                            relay_url: parsed.relay_url,
                            updated_at: now_unix_secs(),
                        },
                    );
                    if let Err(e) = st.save(&shared.data_dir) {
                        return DaemonReply::err(format!("Joined, but failed to save state: {e}"));
                    }
                    DaemonReply::ok(serde_json::json!({
                        "ok": true,
                        "hostName": peer_label,
                        "hostEndpointId": peer_ep,
                        "hostDeviceId": short_device_id(&peer_ep),
                        "hostApprovalStatus": status,
                        "myDeviceId": short_device_id(&shared.endpoint.id().to_string()),
                    }))
                }
                _ => DaemonReply::err("Unexpected response type during join."),
            }
        }

        DaemonRequest::Peers => {
            let st = shared.state.read().await;
            let list: Vec<serde_json::Value> = st
                .peers
                .values()
                .map(|p| {
                    serde_json::json!({
                        "name": p.name,
                        "deviceId": short_device_id(&p.endpoint_id),
                        "endpointId": p.endpoint_id,
                        "status": p.status,
                        "allowTargets": p.allow_targets,
                        "fullAccess": p.full_access,
                        "updatedAt": p.updated_at,
                    })
                })
                .collect();
            DaemonReply::ok(serde_json::json!({ "ok": true, "peers": list }))
        }

        DaemonRequest::Allow { peer, only, all } => {
            let mut st = shared.state.write().await;
            let ep_id = match st.find_peer_id(&peer) {
                Ok(id) => id,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let rec = st.peers.get_mut(&ep_id).unwrap();
            rec.status = PeerStatus::Allowed;
            if all {
                rec.allow_targets = None;
                rec.full_access = true;
            } else if let Some(patterns) = only {
                let clean: Vec<String> = patterns
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                rec.allow_targets = if clean.is_empty() { None } else { Some(clean) };
                rec.full_access = false;
            }
            rec.updated_at = now_unix_secs();
            let snapshot = rec.clone();
            if let Err(e) = st.save(&shared.data_dir) {
                return DaemonReply::err(format!("Failed to save state: {e}"));
            }
            DaemonReply::ok(serde_json::json!({
                "ok": true,
                "peer": {
                    "name": snapshot.name,
                    "deviceId": short_device_id(&snapshot.endpoint_id),
                    "endpointId": snapshot.endpoint_id,
                    "status": snapshot.status,
                    "allowTargets": snapshot.allow_targets,
                    "fullAccess": snapshot.full_access,
                }
            }))
        }

        DaemonRequest::Revoke { peer } => {
            let ep_id = {
                let mut st = shared.state.write().await;
                let id = match st.find_peer_id(&peer) {
                    Ok(id) => id,
                    Err(e) => return DaemonReply::err(e.to_string()),
                };
                let rec = st.peers.get_mut(&id).unwrap();
                rec.status = PeerStatus::Revoked;
                rec.full_access = false;
                rec.updated_at = now_unix_secs();
                if let Err(e) = st.save(&shared.data_dir) {
                    return DaemonReply::err(format!("Failed to save state: {e}"));
                }
                id
            };
            disconnect_peer_immediately(&shared, &ep_id).await;
            DaemonReply::ok(serde_json::json!({
                "ok": true,
                "revoked": true,
                "deviceId": short_device_id(&ep_id),
                "endpointId": ep_id,
            }))
        }

        DaemonRequest::ExposeCmd {
            name,
            program,
            fixed_args,
            allow_args,
            allowed_subcommands,
            cwd,
            env_allow,
            timeout_secs,
            description,
        } => {
            let clean_name = match validate_target_name(&name) {
                Ok(n) => n,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let prog = program.trim().to_string();
            if prog.is_empty() || prog.contains('\0') {
                return DaemonReply::err("Command program cannot be empty.");
            }
            let target = ExposedTarget::Cmd {
                name: clean_name.clone(),
                program: prog,
                fixed_args,
                allow_args,
                allowed_subcommands,
                cwd,
                env_allow,
                timeout_secs: if timeout_secs == 0 {
                    DEFAULT_CMD_TIMEOUT_SECS
                } else {
                    timeout_secs.min(MAX_CMD_TIMEOUT_SECS)
                },
                description,
            };
            let summary = target_to_summary(&target);
            let mut st = shared.state.write().await;
            st.targets.insert(clean_name, target);
            if let Err(e) = st.save(&shared.data_dir) {
                return DaemonReply::err(format!("Failed to save state: {e}"));
            }
            DaemonReply::ok(serde_json::json!({ "ok": true, "target": summary }))
        }

        DaemonRequest::ExposeTcp {
            name,
            addr,
            allow_non_loopback,
            description,
        } => {
            let clean_name = match validate_target_name(&name) {
                Ok(n) => n,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let valid_addr = match validate_tcp_addr(&addr, allow_non_loopback) {
                Ok(a) => a,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let target = ExposedTarget::Tcp {
                name: clean_name.clone(),
                addr: valid_addr,
                description,
            };
            let summary = target_to_summary(&target);
            let mut st = shared.state.write().await;
            st.targets.insert(clean_name, target);
            if let Err(e) = st.save(&shared.data_dir) {
                return DaemonReply::err(format!("Failed to save state: {e}"));
            }
            DaemonReply::ok(serde_json::json!({ "ok": true, "target": summary }))
        }

        DaemonRequest::ExposeUnix {
            name,
            path,
            description,
        } => {
            let clean_name = match validate_target_name(&name) {
                Ok(n) => n,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let p = path.trim().to_string();
            if p.is_empty() || !Path::new(&p).is_absolute() {
                return DaemonReply::err("Unix socket path must be an absolute path.");
            }
            let target = ExposedTarget::Unix {
                name: clean_name.clone(),
                path: p,
                description,
            };
            let summary = target_to_summary(&target);
            let mut st = shared.state.write().await;
            st.targets.insert(clean_name, target);
            if let Err(e) = st.save(&shared.data_dir) {
                return DaemonReply::err(format!("Failed to save state: {e}"));
            }
            DaemonReply::ok(serde_json::json!({ "ok": true, "target": summary }))
        }

        DaemonRequest::ExposeShell {
            name,
            cwd,
            timeout_secs,
            description,
        } => {
            let clean_name = match validate_target_name(&name) {
                Ok(n) => n,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let target = ExposedTarget::Shell {
                name: clean_name.clone(),
                cwd,
                timeout_secs: if timeout_secs == 0 {
                    300
                } else {
                    timeout_secs.min(MAX_CMD_TIMEOUT_SECS)
                },
                description,
            };
            let summary = target_to_summary(&target);
            let mut st = shared.state.write().await;
            st.targets.insert(clean_name, target);
            if let Err(e) = st.save(&shared.data_dir) {
                return DaemonReply::err(format!("Failed to save state: {e}"));
            }
            DaemonReply::ok(serde_json::json!({ "ok": true, "target": summary }))
        }

        DaemonRequest::Unexpose { name } => {
            let key = name.trim().to_lowercase();
            let mut st = shared.state.write().await;
            let removed = st.targets.remove(&key).is_some();
            if !removed {
                return DaemonReply::err(format!("Target \"{key}\" is not exposed."));
            }
            if let Err(e) = st.save(&shared.data_dir) {
                return DaemonReply::err(format!("Failed to save state: {e}"));
            }
            DaemonReply::ok(serde_json::json!({ "ok": true, "removed": key }))
        }

        DaemonRequest::Targets => {
            let st = shared.state.read().await;
            let list: Vec<TargetSummary> = st.targets.values().map(target_to_summary).collect();
            DaemonReply::ok(serde_json::json!({ "ok": true, "targets": list }))
        }

        DaemonRequest::HookAdd {
            name,
            stage,
            program,
            fixed_args,
            target_pattern,
            timeout_secs,
        } => {
            let clean_name = match validate_target_name(&name) {
                Ok(n) => n,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let parsed_stage = match stage.trim().to_lowercase().as_str() {
                "before_call" | "before" | "before-call" => HookStage::BeforeCall,
                "after_call" | "after" | "after-call" => HookStage::AfterCall,
                other => {
                    return DaemonReply::err(format!(
                        "Invalid hook stage \"{other}\" (expected before_call or after_call)"
                    ))
                }
            };
            let prog = program.trim().to_string();
            if prog.is_empty() || prog.contains('\0') {
                return DaemonReply::err("Hook program cannot be empty.");
            }
            let rec = HookRecord {
                name: clean_name.clone(),
                stage: parsed_stage,
                program: prog,
                fixed_args,
                target_pattern: target_pattern.filter(|s| !s.trim().is_empty()),
                timeout_secs: if timeout_secs == 0 {
                    DEFAULT_HOOK_TIMEOUT_SECS
                } else {
                    timeout_secs.min(MAX_HOOK_TIMEOUT_SECS)
                },
                enabled: true,
            };
            let mut st = shared.state.write().await;
            st.hooks.insert(clean_name, rec.clone());
            if let Err(e) = st.save(&shared.data_dir) {
                return DaemonReply::err(format!("Failed to save state: {e}"));
            }
            DaemonReply::ok(serde_json::json!({ "ok": true, "hook": rec }))
        }

        DaemonRequest::HookList => {
            let st = shared.state.read().await;
            let list: Vec<&HookRecord> = st.hooks.values().collect();
            DaemonReply::ok(serde_json::json!({ "ok": true, "hooks": list }))
        }

        DaemonRequest::HookRemove { name } => {
            let key = name.trim().to_lowercase();
            let mut st = shared.state.write().await;
            if st.hooks.remove(&key).is_none() {
                return DaemonReply::err(format!("Hook \"{key}\" not found."));
            }
            if let Err(e) = st.save(&shared.data_dir) {
                return DaemonReply::err(format!("Failed to save state: {e}"));
            }
            DaemonReply::ok(serde_json::json!({ "ok": true, "removed": key }))
        }

        DaemonRequest::HookSetEnabled { name, enabled } => {
            let key = name.trim().to_lowercase();
            let mut st = shared.state.write().await;
            let Some(rec) = st.hooks.get_mut(&key) else {
                return DaemonReply::err(format!("Hook \"{key}\" not found."));
            };
            rec.enabled = enabled;
            let snap = rec.clone();
            if let Err(e) = st.save(&shared.data_dir) {
                return DaemonReply::err(format!("Failed to save state: {e}"));
            }
            DaemonReply::ok(serde_json::json!({ "ok": true, "hook": snap }))
        }

        DaemonRequest::Map {
            query,
            peer,
            cwd,
            no_scope,
        } => handle_local_map(shared, query, peer, cwd, no_scope).await,

        DaemonRequest::Run { .. } | DaemonRequest::Tunnel { .. } => {
            DaemonReply::err("Internal routing error")
        }
    }
}

async fn handle_local_map(
    shared: SharedDaemon,
    query: Option<String>,
    peer_filter: Option<String>,
    cwd: Option<String>,
    no_scope: bool,
) -> DaemonReply {
    let scope = match load_scope_for_cwd(cwd.as_deref(), no_scope) {
        Ok(s) => s,
        Err(e) => return DaemonReply::err(e.to_string()),
    };

    let (my_name, my_ep, local_targets, peers) = {
        let st = shared.state.read().await;
        let my_ep = shared.endpoint.id().to_string();
        let local_targets: Vec<TargetSummary> = st.targets.values().map(target_to_summary).collect();
        let peers: Vec<PeerRecord> = st
            .peers
            .values()
            .filter(|p| p.status == PeerStatus::Allowed)
            .cloned()
            .collect();
        (st.name.clone(), my_ep, local_targets, peers)
    };

    let peer_filter_lower = peer_filter.as_deref().map(|s| s.trim().to_lowercase());
    let query_lower = query
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    let mut entries: Vec<serde_json::Value> = Vec::new();
    let mut machines: Vec<serde_json::Value> = Vec::new();

    let include_local = peer_filter_lower.as_deref().is_none_or(|pf| {
        pf == "local" || pf == "self" || pf == my_name.to_lowercase() || my_ep.starts_with(pf)
    });

    if include_local {
        machines.push(serde_json::json!({
            "name": my_name,
            "deviceId": short_device_id(&my_ep),
            "location": "local",
            "online": true,
        }));
        for t in local_targets {
            if let Some(ref sc) = scope {
                if !scope_allows_target(sc, &my_name, &t.name)
                    && !scope_allows_target(sc, "local", &t.name)
                {
                    continue;
                }
            }
            if !matches_query(&query_lower, &my_name, &t) {
                continue;
            }
            entries.push(serde_json::json!({
                "target": format!("{}/{}", my_name, t.name),
                "machine": my_name,
                "location": "local",
                "name": t.name,
                "kind": t.kind,
                "summary": t.summary,
                "allowArgs": t.allow_args,
                "allowedSubcommands": t.allowed_subcommands,
            }));
        }
    }

    // Query allowed remote peers in parallel.
    let mut tasks = Vec::new();
    for p in peers {
        if let Some(ref pf) = peer_filter_lower {
            let stripped = pf.strip_prefix("dev_").unwrap_or(pf);
            if p.name.to_lowercase() != *pf
                && !p.endpoint_id.to_lowercase().starts_with(stripped)
            {
                continue;
            }
        }
        let s = shared.clone();
        tasks.push(tokio::spawn(async move {
            let res = fetch_remote_map(&s, &p).await;
            (p, res)
        }));
    }

    for task in tasks {
        if let Ok((peer, res)) = task.await {
            match res {
                Ok((machine_name, remote_targets)) => {
                    machines.push(serde_json::json!({
                        "name": machine_name,
                        "deviceId": short_device_id(&peer.endpoint_id),
                        "location": "remote",
                        "online": true,
                    }));
                    for t in remote_targets {
                        if let Some(ref sc) = scope {
                            if !scope_allows_target(sc, &machine_name, &t.name)
                                && !scope_allows_target(sc, &peer.name, &t.name)
                            {
                                continue;
                            }
                        }
                        if !matches_query(&query_lower, &machine_name, &t) {
                            continue;
                        }
                        entries.push(serde_json::json!({
                            "target": format!("{}/{}", machine_name, t.name),
                            "machine": machine_name,
                            "location": "remote",
                            "name": t.name,
                            "kind": t.kind,
                            "summary": t.summary,
                            "allowArgs": t.allow_args,
                            "allowedSubcommands": t.allowed_subcommands,
                        }));
                    }
                }
                Err(err) => {
                    machines.push(serde_json::json!({
                        "name": peer.name,
                        "deviceId": short_device_id(&peer.endpoint_id),
                        "location": "remote",
                        "online": false,
                        "error": err.to_string(),
                    }));
                }
            }
        }
    }

    DaemonReply::ok(serde_json::json!({
        "ok": true,
        "machines": machines,
        "targets": entries,
        "scope": scope,
    }))
}

async fn fetch_remote_map(
    shared: &SharedDaemon,
    peer: &PeerRecord,
) -> Result<(String, Vec<TargetSummary>)> {
    let (mut send, recv) = open_peer_stream(
        shared,
        &peer.endpoint_id,
        &peer.addrs,
        peer.relay_url.as_deref(),
    )
    .await?;
    write_json_line(&mut send, &PeerRequest::Map).await?;
    let _ = send.finish();
    let mut reader = BufReader::new(recv);
    let reply = tokio::time::timeout(
        Duration::from_secs(6),
        read_json_line::<_, PeerResponse>(&mut reader),
    )
    .await
    .context("Timed out waiting for peer map")??
    .ok_or_else(|| anyhow!("Peer closed map stream"))?;
    match reply {
        PeerResponse::MapReply {
            ok,
            machine,
            targets,
            error,
            ..
        } => {
            if !ok {
                return Err(anyhow!(
                    "{}",
                    error.unwrap_or_else(|| "Peer refused map request".into())
                ));
            }
            let label = if machine.is_empty() {
                peer.name.clone()
            } else {
                machine
            };
            Ok((label, targets))
        }
        _ => Err(anyhow!("Unexpected response to map request")),
    }
}

enum ResolvedRoute {
    Local {
        target: ExposedTarget,
    },
    Remote {
        peer: PeerRecord,
        target_name: String,
    },
}

async fn resolve_route(
    shared: &SharedDaemon,
    raw_target: &str,
    scope: Option<&ResolvedScope>,
) -> Result<ResolvedRoute> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Target cannot be empty"));
    }

    let (peer_part, target_name) = if let Some((p, t)) = trimmed.split_once('/') {
        (Some(p.trim().to_string()), t.trim().to_lowercase())
    } else if let Some(dp) = scope.and_then(|s| s.default_peer.clone()) {
        (Some(dp), trimmed.to_lowercase())
    } else {
        (None, trimmed.to_lowercase())
    };

    let st = shared.state.read().await;
    let my_name = st.name.clone();
    let my_ep = shared.endpoint.id().to_string();

    if let Some(ref p) = peer_part {
        let pl = p.to_lowercase();
        let is_self = pl == "local"
            || pl == "self"
            || pl == my_name.to_lowercase()
            || pl == short_device_id(&my_ep).to_lowercase()
            || pl == my_ep.to_lowercase();
        if is_self {
            if let Some(sc) = scope {
                if !scope_allows_target(sc, &my_name, &target_name)
                    && !scope_allows_target(sc, "local", &target_name)
                {
                    return Err(anyhow!(
                        "Target \"{my_name}/{target_name}\" is blocked by .loop.json ({})",
                        sc.file.as_deref().unwrap_or(".loop.json")
                    ));
                }
            }
            let target = st
                .targets
                .get(&target_name)
                .cloned()
                .ok_or_else(|| anyhow!("Local target \"{target_name}\" is not exposed."))?;
            return Ok(ResolvedRoute::Local { target });
        }

        let ep_id = st.find_peer_id(p)?;
        let peer = st.peers.get(&ep_id).unwrap().clone();
        if peer.status != PeerStatus::Allowed {
            return Err(anyhow!("Peer \"{}\" is {:?}, not allowed.", peer.name, peer.status));
        }
        if let Some(sc) = scope {
            if !scope_allows_target(sc, &peer.name, &target_name) {
                return Err(anyhow!(
                    "Target \"{}/{target_name}\" is blocked by .loop.json ({})",
                    peer.name,
                    sc.file.as_deref().unwrap_or(".loop.json")
                ));
            }
        }
        return Ok(ResolvedRoute::Remote { peer, target_name });
    }

    // Bare target name without peer prefix: prefer local if exposed.
    if let Some(target) = st.targets.get(&target_name).cloned() {
        if let Some(sc) = scope {
            if !scope_allows_target(sc, &my_name, &target_name)
                && !scope_allows_target(sc, "local", &target_name)
            {
                return Err(anyhow!(
                    "Target \"{my_name}/{target_name}\" is blocked by .loop.json ({})",
                    sc.file.as_deref().unwrap_or(".loop.json")
                ));
            }
        }
        return Ok(ResolvedRoute::Local { target });
    }

    Err(anyhow!(
        "Target \"{target_name}\" not found locally. Prefix with a peer name like `<peer>/{target_name}`."
    ))
}

async fn handle_local_run(
    shared: SharedDaemon,
    raw_target: String,
    args: Vec<String>,
    cwd: Option<String>,
    no_scope: bool,
    mut client_reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    mut client_writer: tokio::net::unix::OwnedWriteHalf,
) -> Result<()> {
    let scope = match load_scope_for_cwd(cwd.as_deref(), no_scope) {
        Ok(s) => s,
        Err(e) => {
            write_json_line(
                &mut client_writer,
                &RunServerMsg::Exit {
                    code: 126,
                    timed_out: false,
                    truncated: false,
                    error: Some(e.to_string()),
                },
            )
            .await?;
            return Ok(());
        }
    };

    let route = match resolve_route(&shared, &raw_target, scope.as_ref()).await {
        Ok(r) => r,
        Err(e) => {
            write_json_line(
                &mut client_writer,
                &RunServerMsg::Exit {
                    code: 126,
                    timed_out: false,
                    truncated: false,
                    error: Some(e.to_string()),
                },
            )
            .await?;
            return Ok(());
        }
    };

    match route {
        ResolvedRoute::Local { target } => {
            let (hook_ctx, before_hooks, after_hooks) = {
                let st = shared.state.read().await;
                let tname = target.name().to_string();
                let before_hooks = matching_hooks(&st.hooks, HookStage::BeforeCall, &tname);
                let after_hooks = matching_hooks(&st.hooks, HookStage::AfterCall, &tname);
                let ctx = HookContext {
                    peer_name: st.name.clone(),
                    peer_id: short_device_id(&shared.endpoint.id().to_string()),
                    remote: false,
                    target: tname,
                };
                (ctx, before_hooks, after_hooks)
            };
            let writer = Arc::new(Mutex::new(client_writer));
            run_whitelisted_cmd(
                &target,
                &args,
                &hook_ctx,
                &before_hooks,
                &after_hooks,
                &mut client_reader,
                writer,
            )
            .await?;
        }
        ResolvedRoute::Remote { peer, target_name } => {
            let (mut quic_send, quic_recv) = match open_peer_stream(
                &shared,
                &peer.endpoint_id,
                &peer.addrs,
                peer.relay_url.as_deref(),
            )
            .await
            {
                Ok(pair) => pair,
                Err(e) => {
                    write_json_line(
                        &mut client_writer,
                        &RunServerMsg::Exit {
                            code: 1,
                            timed_out: false,
                            truncated: false,
                            error: Some(format!("Failed to reach peer \"{}\": {e:#}", peer.name)),
                        },
                    )
                    .await?;
                    return Ok(());
                }
            };

            write_json_line(
                &mut quic_send,
                &PeerRequest::Run {
                    target: target_name,
                    args,
                },
            )
            .await?;

            // Bridge RunClientMsg (local -> remote) and RunServerMsg (remote -> local).
            let c2r = tokio::spawn(async move {
                while let Ok(Some(msg)) = read_json_line::<_, RunClientMsg>(&mut client_reader).await
                {
                    let is_eof = matches!(msg, RunClientMsg::Eof);
                    if write_json_line(&mut quic_send, &msg).await.is_err() {
                        break;
                    }
                    if is_eof {
                        break;
                    }
                }
                let _ = quic_send.finish();
            });

            let mut quic_reader = BufReader::new(quic_recv);
            while let Ok(Some(msg)) = read_json_line::<_, RunServerMsg>(&mut quic_reader).await {
                let is_exit = matches!(msg, RunServerMsg::Exit { .. });
                if write_json_line(&mut client_writer, &msg).await.is_err() {
                    break;
                }
                if is_exit {
                    break;
                }
            }
            c2r.abort();
        }
    }

    Ok(())
}

async fn handle_local_tunnel(
    shared: SharedDaemon,
    raw_target: String,
    cwd: Option<String>,
    no_scope: bool,
    client_reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    mut client_writer: tokio::net::unix::OwnedWriteHalf,
) -> Result<()> {
    let scope = match load_scope_for_cwd(cwd.as_deref(), no_scope) {
        Ok(s) => s,
        Err(e) => {
            write_json_line(&mut client_writer, &DaemonReply::err(e.to_string())).await?;
            return Ok(());
        }
    };

    let route = match resolve_route(&shared, &raw_target, scope.as_ref()).await {
        Ok(r) => r,
        Err(e) => {
            write_json_line(&mut client_writer, &DaemonReply::err(e.to_string())).await?;
            return Ok(());
        }
    };

    match route {
        ResolvedRoute::Local { target, .. } => match target {
            ExposedTarget::Tcp { addr, .. } => match TcpStream::connect(&addr).await {
                Ok(tcp) => {
                    write_json_line(&mut client_writer, &DaemonReply::ok(serde_json::json!({}))).await?;
                    let (t_read, t_write) = tcp.into_split();
                    bridge_buffered(client_reader, client_writer, t_read, t_write).await;
                }
                Err(e) => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::err(format!("Failed to connect to {addr}: {e}")),
                    )
                    .await?;
                }
            },
            ExposedTarget::Unix { path, .. } => match UnixStream::connect(&path).await {
                Ok(unix) => {
                    write_json_line(&mut client_writer, &DaemonReply::ok(serde_json::json!({}))).await?;
                    let (u_read, u_write) = unix.into_split();
                    bridge_buffered(client_reader, client_writer, u_read, u_write).await;
                }
                Err(e) => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::err(format!("Failed to connect to {path}: {e}")),
                    )
                    .await?;
                }
            },
            ExposedTarget::Cmd { name, .. } | ExposedTarget::Shell { name, .. } => {
                write_json_line(
                    &mut client_writer,
                    &DaemonReply::err(format!(
                        "Target \"{name}\" is a command target; use `loop run` instead."
                    )),
                )
                .await?;
            }
        },

        ResolvedRoute::Remote { peer, target_name } => {
            let (mut quic_send, quic_recv) = match open_peer_stream(
                &shared,
                &peer.endpoint_id,
                &peer.addrs,
                peer.relay_url.as_deref(),
            )
            .await
            {
                Ok(pair) => pair,
                Err(e) => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::err(format!("Failed to connect to peer: {e:#}")),
                    )
                    .await?;
                    return Ok(());
                }
            };

            write_json_line(
                &mut quic_send,
                &PeerRequest::Tunnel {
                    target: target_name,
                },
            )
            .await?;

            let mut quic_reader = BufReader::new(quic_recv);
            let reply = match read_json_line::<_, PeerResponse>(&mut quic_reader).await? {
                Some(r) => r,
                None => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::err("Peer closed tunnel before reply."),
                    )
                    .await?;
                    return Ok(());
                }
            };

            match reply {
                PeerResponse::TunnelReply { ok: true, .. } => {
                    write_json_line(&mut client_writer, &DaemonReply::ok(serde_json::json!({}))).await?;
                    let client_leftover = client_reader.buffer().to_vec();
                    let mut c_read = client_reader.into_inner();
                    let quic_leftover = quic_reader.buffer().to_vec();
                    let mut q_recv = quic_reader.into_inner();

                    let c2q = tokio::spawn(async move {
                        if !client_leftover.is_empty()
                            && quic_send.write_all(&client_leftover).await.is_err()
                        {
                            return;
                        }
                        let _ = tokio::io::copy(&mut c_read, &mut quic_send).await;
                        let _ = quic_send.finish();
                    });
                    let q2c = tokio::spawn(async move {
                        if !quic_leftover.is_empty()
                            && client_writer.write_all(&quic_leftover).await.is_err()
                        {
                            return;
                        }
                        let _ = tokio::io::copy(&mut q_recv, &mut client_writer).await;
                        let _ = client_writer.shutdown().await;
                    });
                    let _ = tokio::join!(c2q, q2c);
                }
                PeerResponse::TunnelReply { ok: false, error } => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::err(
                            error.unwrap_or_else(|| "Peer refused tunnel.".into()),
                        ),
                    )
                    .await?;
                }
                _ => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::err("Unexpected peer response to tunnel."),
                    )
                    .await?;
                }
            }
        }
    }

    Ok(())
}

fn target_to_summary(t: &ExposedTarget) -> TargetSummary {
    match t {
        ExposedTarget::Cmd {
            name,
            allow_args,
            allowed_subcommands,
            ..
        } => TargetSummary {
            name: name.clone(),
            kind: "cmd".into(),
            summary: t.summary(),
            allowed_subcommands: allowed_subcommands.clone(),
            allow_args: *allow_args,
        },
        ExposedTarget::Tcp { name, .. } => TargetSummary {
            name: name.clone(),
            kind: "tcp".into(),
            summary: t.summary(),
            allowed_subcommands: vec![],
            allow_args: false,
        },
        ExposedTarget::Unix { name, .. } => TargetSummary {
            name: name.clone(),
            kind: "unix".into(),
            summary: t.summary(),
            allowed_subcommands: vec![],
            allow_args: false,
        },
        ExposedTarget::Shell { name, .. } => TargetSummary {
            name: name.clone(),
            kind: "shell".into(),
            summary: t.summary(),
            allowed_subcommands: vec![],
            allow_args: true,
        },
    }
}

fn load_scope_for_cwd(cwd: Option<&str>, no_scope: bool) -> Result<Option<ResolvedScope>> {
    if no_scope {
        return Ok(None);
    }
    let Some(dir) = cwd else {
        return Ok(None);
    };
    resolve_folder_scope(Path::new(dir))
}

fn matches_query(query: &Option<String>, machine: &str, t: &TargetSummary) -> bool {
    let Some(ref q) = query else {
        return true;
    };
    let full = format!("{machine}/{}", t.name).to_lowercase();
    full.contains(q)
        || t.name.to_lowercase().contains(q)
        || t.summary.to_lowercase().contains(q)
        || glob_match(q, &full)
}
