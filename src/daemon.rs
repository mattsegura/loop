// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Loop P2P daemon: exclusive lockfile, iroh QUIC acceptor, lock-free inbound P2P dispatch,
// and strongly typed local Unix RPC.

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointId, RelayMap, RelayMode, RelayUrl};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::{watch, Mutex};

use crate::client::control_socket_path;
use crate::exec::{bridge_pipe_child, run_whitelisted_cmd, spawn_pipe_target};
use crate::identity::{load_or_create_secret_key, now_unix_secs, sha256_hex, short_device_id};
use crate::protocol::{
    read_json_line, write_json_line, DaemonData, DaemonReply, DaemonRequest, PeerRequest,
    PeerResponse, PtySize, RunClientMsg, RunServerMsg, ShutdownReply, TargetSummary,
    TunnelReadyReply, LOOP_PIPE_ALPN,
};
use crate::pty::run_whitelisted_pty;
use crate::router::{resolve_route, target_to_summary, ResolvedRoute};
use crate::rpc::handle_local_rpc;
use crate::state::{sanitize_peer_name, ExposedTarget, NodeState, PeerRecord, PeerStatus};
use crate::store::StateStore;
use crate::sys::{ensure_private_dir, set_private_file_mode, DaemonLock};
use crate::transport::{
    bridge_buffered, PeerTransport, HANDSHAKE_TIMEOUT, HEADER_READ_TIMEOUT, TUNNEL_SETUP_TIMEOUT,
    UNKNOWN_PEER_IDLE_TIMEOUT,
};
use crate::whitelist::{peer_may_access_target, validate_pipe_invocation};

const TUNNEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub(crate) struct SharedDaemon {
    pub(crate) network_changes: watch::Sender<Option<String>>,
    pub(crate) store: StateStore,
    pub(crate) transport: Arc<PeerTransport>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
}

pub struct DaemonOptions {
    pub data_dir: PathBuf,
    pub name: Option<String>,
    pub relay_url: Option<String>,
    pub no_relay: bool,
}

pub async fn run_daemon(opts: DaemonOptions) -> Result<()> {
    // Acquire an exclusive OS lock on data_dir before loading state or binding sockets.
    let _daemon_lock = DaemonLock::acquire(&opts.data_dir)?;

    let secret_key = load_or_create_secret_key(&opts.data_dir)?;
    let mut initial_state = NodeState::load_or_create(&opts.data_dir, opts.name.clone())?;

    // Use `presets::Minimal` (zero third-party n0 DNS/Pkarr/relay traffic) when `--no-relay` or a
    // custom `--relay-url` is explicitly requested; default mode uses `presets::N0` for zero-config NAT traversal.
    let make_builder = || -> Result<iroh::endpoint::Builder> {
        let mut builder = if opts.no_relay || opts.relay_url.is_some() {
            Endpoint::builder(presets::Minimal)
        } else {
            Endpoint::builder(presets::N0)
        }
        .secret_key(secret_key.clone())
        .alpns(vec![LOOP_PIPE_ALPN.to_vec()]);

        if opts.no_relay {
            builder = builder.relay_mode(RelayMode::Disabled);
        } else if let Some(ref url_str) = opts.relay_url {
            let relay_url = RelayUrl::from_str(url_str).context("Invalid --relay-url")?;
            builder = builder.relay_mode(RelayMode::Custom(RelayMap::from(relay_url)));
        }

        Ok(builder)
    };

    // In direct-only networks two devices may restart while the others are
    // offline. Prefer their last local UDP ports, falling back if now in use.
    let mut builder = make_builder()?;
    if let Some(net) = &initial_state.network {
        for addr in &net.sockets {
            if addr.ip().is_unspecified() {
                builder = builder.bind_addr(*addr)?;
            }
        }
    }
    let endpoint = match builder.bind().await {
        Ok(endpoint) => endpoint,
        Err(_) if initial_state.network.is_some() => make_builder()?.bind().await?,
        Err(err) => return Err(err).context("Failed to bind iroh QUIC endpoint"),
    };
    if let Some(net) = &mut initial_state.network {
        net.sockets = endpoint.bound_sockets();
        initial_state.save(&opts.data_dir)?;
    }

    // Wait briefly for relay/address discovery without blocking offline startup.
    if !opts.no_relay {
        let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.online()).await;
    }

    let sock_path = control_socket_path(&opts.data_dir)?;
    if let Some(parent) = sock_path.parent() {
        ensure_private_dir(parent)?;
    }
    if sock_path.exists() {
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
    set_private_file_mode(&sock_path)?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let shared = SharedDaemon {
        network_changes: watch::channel(None).0,
        store: StateStore::new(opts.data_dir.clone(), initial_state),
        transport: Arc::new(PeerTransport::new(endpoint.clone())),
        shutdown_tx,
    };

    let node_name = shared.store.read(|st| st.name.clone()).await;
    eprintln!(
        "[loop] daemon ready: name={} endpoint={} sock={}",
        node_name,
        endpoint.id(),
        sock_path.display()
    );

    // Accept incoming P2P QUIC connections with bounded concurrency.
    let accept_shared = shared.clone();
    let mut accept_shutdown = shared.shutdown_tx.subscribe();
    let accept_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = accept_shutdown.changed() => break,
                incoming = accept_shared.transport.endpoint().accept() => {
                    let Some(inc) = incoming else { break };
                    let Some(handshake_permit) = accept_shared.transport.try_acquire_handshake() else {
                        eprintln!("[loop] rejecting inbound QUIC connection (handshake cap reached)");
                        continue;
                    };
                    let s = accept_shared.clone();
                    tokio::spawn(async move {
                        let accepted = tokio::time::timeout(HANDSHAKE_TIMEOUT, inc).await;
                        drop(handshake_permit);
                        match accepted {
                            Ok(Ok(conn)) => handle_peer_conn(s, conn, false).await,
                            Ok(Err(err)) => eprintln!("[loop] incoming QUIC accept error: {err:#}"),
                            Err(_) => eprintln!("[loop] incoming QUIC handshake timed out"),
                        }
                    });
                }
            }
        }
    });

    let network_task = tokio::spawn(crate::network::maintain(shared.clone()));
    let reaper_task = tokio::spawn(run_expiry_reaper(shared.clone()));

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

    reaper_task.abort();
    network_task.abort();
    accept_task.abort();
    let _ = std::fs::remove_file(&sock_path);
    shared.transport.close().await;
    Ok(())
}

async fn run_expiry_reaper(shared: SharedDaemon) {
    let mut shutdown_rx = shared.shutdown_tx.subscribe();
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = wait_true(&mut shutdown_rx) => break,
            _ = interval.tick() => {
                let now = now_unix_secs();
                let has_expired = shared
                    .store
                    .read(|st| {
                        st.targets.values().any(|t| t.is_expired(now))
                            || st
                                .peers
                                .values()
                                .any(|p| p.status == PeerStatus::Allowed && p.is_inbound_expired(now))
                    })
                    .await;
                if !has_expired {
                    continue;
                }
                if let Ok(expired_peers) = shared
                    .store
                    .update_if(|st| Ok(st.prune_expired()))
                    .await
                {
                    for id in expired_peers {
                        let outbound = shared
                            .store
                            .read(|st| st.peers.get(&id).is_some_and(|p| p.outbound))
                            .await;
                        if !outbound {
                            shared.transport.disconnect_peer_immediately(&id).await;
                        }
                    }
                }
            }
        }
    }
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

/// Spawns the bidirectional stream acceptor loop for a newly dialed outbound connection,
/// allowing the remote peer to reuse the same NAT-traversed QUIC connection if authorized.
pub(crate) fn spawn_outbound_acceptor(shared: &SharedDaemon, conn: iroh::endpoint::Connection) {
    let s = shared.clone();
    tokio::spawn(async move {
        handle_peer_conn(s, conn, true).await;
    });
}

/* ---------- Incoming P2P QUIC Handler (Host Side) ---------- */

async fn handle_peer_conn(
    shared: SharedDaemon,
    conn: iroh::endpoint::Connection,
    already_registered: bool,
) {
    let remote_ep = conn.remote_id();
    let remote_id = remote_ep.to_string();

    // Capture revocation epoch before reading peer state to prevent a TOCTOU race with `revoke`.
    let epoch_before = shared.transport.peer_revoke_epoch(remote_ep).await;

    // Reject fully revoked peers at accept time; if a peer is revoked inbound but explicitly
    // re-joined outbound (`outbound == true`), keep the connection open for our outbound calls
    // while every inbound stream from that peer is still rejected.
    let (is_known, reject_conn) = shared
        .store
        .read(|st| match st.peers.get(&remote_id) {
            Some(p) => (true, p.status == PeerStatus::Revoked && !p.outbound),
            None => (false, false),
        })
        .await;

    if !already_registered && reject_conn {
        conn.close(403u32.into(), b"peer revoked");
        return;
    }

    // Isolate unknown inbound peers into their own semaphore pool so strangers cannot starve
    // known paired peers out of connection slots.
    let mut conn_permit = if !already_registered {
        if is_known {
            let Some(permit) = shared.transport.try_acquire_inbound_conn() else {
                eprintln!("[loop] rejecting inbound QUIC connection (connection cap reached)");
                conn.close(429u32.into(), b"connection cap reached");
                return;
            };
            Some(permit)
        } else {
            let Some(permit) = shared.transport.try_acquire_unknown_conn() else {
                eprintln!(
                    "[loop] rejecting inbound QUIC connection (unknown connection cap reached)"
                );
                conn.close(429u32.into(), b"unknown connection cap reached");
                return;
            };
            Some(permit)
        }
    } else {
        None
    };

    // Track known peers in the unified transport table; unknown peers only get a single
    // short-lived handshake stream so strangers cannot flood the connection table.
    let mut tracked = already_registered;
    if is_known && !tracked {
        shared.transport.register_conn(&conn).await;
        let revoked_during_accept = shared.transport.peer_revoke_epoch(remote_ep).await
            != epoch_before
            || shared
                .store
                .read(|st| {
                    st.peers
                        .get(&remote_id)
                        .is_some_and(|p| p.status == PeerStatus::Revoked && !p.outbound)
                })
                .await;
        if revoked_during_accept {
            shared
                .transport
                .unregister_conn(remote_ep, conn.stable_id())
                .await;
            conn.close(403u32.into(), b"peer revoked");
            return;
        }
        tracked = true;
    }

    let mut shutdown_rx = shared.shutdown_tx.subscribe();
    let mut unknown_streams_handled = 0u32;

    loop {
        let accept_fut = conn.accept_bi();
        let next_stream = if !tracked {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                res = tokio::time::timeout(UNKNOWN_PEER_IDLE_TIMEOUT, accept_fut) => {
                    match res {
                        Ok(Ok(pair)) => pair,
                        _ => break,
                    }
                }
            }
        } else {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                res = accept_fut => match res {
                    Ok(pair) => pair,
                    Err(_) => break,
                }
            }
        };

        let Some(stream_permit) = shared.transport.try_acquire_inbound_stream() else {
            let (mut send, _recv) = next_stream;
            let _ = send.reset(429u32.into());
            continue;
        };

        let (send, recv) = next_stream;
        if !tracked {
            unknown_streams_handled += 1;
            let res = handle_incoming_peer_stream(
                shared.clone(),
                conn.clone(),
                remote_ep,
                remote_id.clone(),
                send,
                recv,
            )
            .await;
            drop(stream_permit);
            if let Err(err) = res {
                eprintln!("[loop] incoming stream error: {err:#}");
            }
            // If this peer just enrolled via Join/NetworkJoin, promote it into the tracked table.
            let promo_epoch_before = shared.transport.peer_revoke_epoch(remote_ep).await;
            let now_known = shared
                .store
                .read(|st| {
                    st.peers
                        .get(&remote_id)
                        .is_some_and(|p| p.status != PeerStatus::Revoked)
                })
                .await;
            if now_known {
                let Some(known_permit) = shared.transport.try_acquire_inbound_conn() else {
                    eprintln!("[loop] rejecting promoted peer connection (connection cap reached)");
                    conn.close(429u32.into(), b"connection cap reached");
                    break;
                };
                // Upgrade to a known-peer permit before releasing the unknown-peer permit.
                conn_permit = Some(known_permit);
                shared.transport.register_conn(&conn).await;
                let revoked_during_promo = shared.transport.peer_revoke_epoch(remote_ep).await
                    != promo_epoch_before
                    || shared
                        .store
                        .read(|st| {
                            st.peers
                                .get(&remote_id)
                                .is_some_and(|p| p.status == PeerStatus::Revoked && !p.outbound)
                        })
                        .await;
                if revoked_during_promo {
                    shared
                        .transport
                        .unregister_conn(remote_ep, conn.stable_id())
                        .await;
                    conn.close(403u32.into(), b"peer revoked");
                    return;
                }
                tracked = true;
            } else if unknown_streams_handled >= 1 {
                conn.close(401u32.into(), b"peer not enrolled");
                break;
            }
        } else {
            let s = shared.clone();
            let c = conn.clone();
            let rid = remote_id.clone();
            tokio::spawn(async move {
                let _permit = stream_permit;
                if let Err(err) =
                    handle_incoming_peer_stream(s, c, remote_ep, rid, send, recv).await
                {
                    eprintln!("[loop] incoming stream error: {err:#}");
                }
            });
        }
    }

    if tracked {
        shared
            .transport
            .unregister_conn(remote_ep, conn.stable_id())
            .await;
    }
    drop(conn_permit);
}

async fn handle_incoming_peer_stream(
    shared: SharedDaemon,
    conn: iroh::endpoint::Connection,
    remote_ep: EndpointId,
    remote_id: String,
    mut send: iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
) -> Result<()> {
    let mut reader = BufReader::new(recv);
    let req = tokio::time::timeout(
        HEADER_READ_TIMEOUT,
        read_json_line::<_, PeerRequest>(&mut reader),
    )
    .await
    .context("Timed out waiting for peer request header")??;
    let Some(req) = req else {
        return Ok(());
    };

    let checked = matches!(
        &req,
        PeerRequest::RunCommand { .. } | PeerRequest::OpenMcp { .. }
    );
    let req = match req {
        PeerRequest::RunCommand { target, args } => PeerRequest::Run {
            target,
            args,
            pty: None,
        },
        PeerRequest::OpenMcp { target } => PeerRequest::Tunnel {
            target,
            args: vec![],
        },
        other => other,
    };
    match req {
        PeerRequest::RunCommand { .. } | PeerRequest::OpenMcp { .. } => unreachable!(),
        notice @ (PeerRequest::NetworkRemoved { .. } | PeerRequest::NetworkDeparture { .. }) => {
            let ids = match notice {
                PeerRequest::NetworkRemoved {
                    generation,
                    revision,
                    roster,
                } => {
                    crate::network::removed(&shared, &remote_id, generation, revision, roster)
                        .await?
                }
                PeerRequest::NetworkDeparture { generation } => {
                    crate::network::remove_member(&shared, &remote_id, Some(&generation)).await?
                }
                _ => unreachable!(),
            };
            // Always disconnect the peer, even if the acknowledgement is lost.
            let _ = tokio::time::timeout(Duration::from_secs(1), async {
                write_json_line(&mut send, &PeerResponse::RemovalAck).await?;
                send.finish()?;
                let _ = send.stopped().await;
                Ok::<(), anyhow::Error>(())
            })
            .await;
            for id in ids {
                shared.transport.disconnect_peer_immediately(&id).await;
            }
        }
        PeerRequest::NetworkJoin { code, contact } => {
            let result = crate::network::enroll(&shared, &remote_id, code, contact)
                .await
                .map_err(|err| err.to_string());
            write_json_line(&mut send, &PeerResponse::NetworkReply { result }).await?;
            let _ = send.finish();
        }
        PeerRequest::NetworkSync { roster, contact } => {
            let result = crate::network::receive(&shared, &remote_id, roster, Some(contact))
                .await
                .map_err(|err| err.to_string());
            write_json_line(&mut send, &PeerResponse::NetworkReply { result }).await?;
            let _ = send.finish();
        }
        PeerRequest::Join {
            code,
            name,
            addrs,
            relay_url,
        } => {
            // Mutate & persist transactionally; NEVER hold any lock while writing to QUIC.
            let fallback_id = short_device_id(&remote_id);
            let clean_name = sanitize_peer_name(&name, &fallback_id);
            let code_hash = sha256_hex(code.trim().as_bytes());

            // Fast read-only pre-check: reject revoked peers and invalid/expired/exhausted codes
            // without taking `write_tx` or fsyncing `state.json`.
            let precheck_reject = shared
                .store
                .read(|st| {
                    let host_name = st.name.clone();
                    if let Some(existing) = st.peers.get(&remote_id) {
                        if existing.status == PeerStatus::Revoked {
                            return Some(PeerResponse::JoinReply {
                                ok: false,
                                status: "revoked".into(),
                                host_name,
                                error: Some("This peer was revoked on the host.".into()),
                            });
                        }
                    }
                    let now = now_unix_secs();
                    let valid_invite = st
                        .invites
                        .get(&code_hash)
                        .is_some_and(|inv| inv.expires_at > now && inv.uses < inv.max_uses);
                    if !valid_invite {
                        return Some(PeerResponse::JoinReply {
                            ok: false,
                            status: "rejected".into(),
                            host_name,
                            error: Some("Invalid, expired, or exhausted invite code".into()),
                        });
                    }
                    None
                })
                .await;

            if let Some(reply) = precheck_reject {
                write_json_line(&mut send, &reply).await?;
                let _ = send.finish();
                return Ok(());
            }

            let outcome = shared
                .store
                .update_if(|st| {
                    let host_name = st.name.clone();
                    if let Some(existing) = st.peers.get(&remote_id) {
                        if existing.status == PeerStatus::Revoked {
                            return Ok((
                                false,
                                PeerResponse::JoinReply {
                                    ok: false,
                                    status: "revoked".into(),
                                    host_name,
                                    error: Some("This peer was revoked on the host.".into()),
                                },
                            ));
                        }
                    }

                    // A device has one grant. Combining two clocks can silently extend
                    // a temporary share to the lifetime of an existing grant.
                    if st.peers.get(&remote_id).is_some_and(|p|p.allows_inbound())
                        && st.invites.get(&code_hash).is_some_and(|i|i.grant_ttl_secs.is_some() || i.allow_targets.is_some()) {
                        return Ok((false,PeerResponse::JoinReply{
                            ok:false,status:"rejected".into(),host_name,
                            error:Some("Already connected. Ask the owner to update the existing grant.".into())
                        }));
                    }
                    let consumed = match st.consume_invite(&code) {
                        Ok(c) => c,
                        Err(err) => {
                            return Ok((
                                false,
                                PeerResponse::JoinReply {
                                    ok: false,
                                    status: "rejected".into(),
                                    host_name,
                                    error: Some(err.to_string()),
                                },
                            ));
                        }
                    };

                    let now = now_unix_secs();
                    let existing = st.peers.get(&remote_id).cloned();
                    let was_allowed = existing.as_ref().is_some_and(|p| p.allows_inbound());
                    let status = if was_allowed || consumed.auto_allow {
                        PeerStatus::Allowed
                    } else {
                        PeerStatus::Pending
                    };
                    let invite_expires = consumed
                        .grant_ttl_secs
                        .map(|ttl| now.saturating_add(ttl));

                    let (allow_targets, full_access, expires_at) = if was_allowed {
                        let prev = existing.as_ref().unwrap();
                        (prev.allow_targets.clone(), prev.full_access, prev.expires_at)
                    } else {
                        (consumed.allow_targets, false, invite_expires)
                    };

                    // Keep our existing locally pinned label if already enrolled so a remote peer
                    // cannot rename itself to collide with another peer.
                    let final_name = existing
                        .as_ref()
                        .map(|p| p.name.clone())
                        .unwrap_or(clean_name);

                    st.peers.insert(
                        remote_id.clone(),
                        PeerRecord {
                            endpoint_id: remote_id.clone(),
                            name: final_name,
                            status,
                            outbound: existing.as_ref().is_some_and(|p| p.outbound),
                            allow_targets,
                            full_access,
                            expires_at,
                            addrs,
                            relay_url,
                            updated_at: now,
                        },
                    );

                    Ok((
                        true,
                        PeerResponse::JoinReply {
                            ok: true,
                            status: status.as_str().into(),
                            host_name,
                            error: None,
                        },
                    ))
                })
                .await;

            let reply = match outcome {
                Ok(r) => r,
                Err(err) => PeerResponse::JoinReply {
                    ok: false,
                    status: "error".into(),
                    host_name: String::new(),
                    error: Some(format!("Failed to persist join: {err}")),
                },
            };
            write_json_line(&mut send, &reply).await?;
            let _ = send.finish();
        }

        PeerRequest::Map => {
            // Snapshot decision without holding RwLock across network writes.
            let reply = shared
                .store
                .read(|st| {
                    let machine = st.name.clone();
                    let Some(peer) = st.peers.get(&remote_id) else {
                        return PeerResponse::MapReply {
                            ok: false,
                            machine,
                            targets: vec![],
                            access: Some(PeerStatus::Denied),
                            error: Some("Peer is not enrolled on this host.".into()),
                        };
                    };
                    if !peer.allows_inbound() {
                        let eff = peer.effective_status(now_unix_secs());
                        return PeerResponse::MapReply {
                            ok: false,
                            machine,
                            targets: vec![],
                            access: Some(eff),
                            error: Some(format!(
                                "Peer inbound status is \"{}\"; host must run `loop allow {}`.",
                                eff.as_str(),
                                short_device_id(&remote_id)
                            )),
                        };
                    }
                    let targets: Vec<TargetSummary> = st
                        .targets
                        .values()
                        .filter(|t| peer_may_access_target(peer, t))
                        .map(target_to_summary)
                        .collect();
                    PeerResponse::MapReply {
                        access: None,
                        ok: true,
                        machine,
                        targets,
                        error: None,
                    }
                })
                .await;

            write_json_line(&mut send, &reply).await?;
            let _ = send.finish();
        }

        PeerRequest::Run { target, args, pty } => {
            let Some(_run_permit) = shared.transport.try_acquire_run() else {
                write_json_line(
                    &mut send,
                    &RunServerMsg::Exit {
                        code: 126,
                        timed_out: false,
                        truncated: false,
                        error: Some(
                            "Host command concurrency limit reached; retry shortly.".into(),
                        ),
                    },
                )
                .await?;
                let _ = send.finish();
                return Ok(());
            };

            let auth_res = shared
                .store
                .read(|st| {
                    let now = now_unix_secs();
                    let Some(peer) = st.peers.get(&remote_id) else {
                        return Err((126, "Peer is not enrolled on this host.".to_string()));
                    };
                    if !peer.allows_inbound() {
                        return Err((
                            126,
                            format!(
                                "Peer inbound status is \"{}\", not allowed.",
                                peer.effective_status(now).as_str()
                            ),
                        ));
                    }
                    let Some(exposed) = st
                        .targets
                        .get(&target)
                        .filter(|t| !t.is_expired(now))
                        .cloned()
                    else {
                        return Err((
                            127,
                            format!("Target \"{target}\" is not exposed on this host."),
                        ));
                    };
                    if checked && exposed.kind_str()!="cmd" {return Err((126,"Command has changed. Refresh tools.".into()));}
                    if !peer_may_access_target(peer, &exposed) {
                        let msg = if exposed.requires_full_access() && !peer.full_access {
                            format!(
                                "Target \"{target}\" requires trusted full access (host must run `loop allow {} --all`).",
                                peer.name
                            )
                        } else {
                            format!("Peer is not allowed to access target \"{target}\".")
                        };
                        return Err((126, msg));
                    }
                    let deadline = min_expiry(peer.expires_at, exposed.expires_at());
                    Ok((exposed, deadline))
                })
                .await;

            let (exposed, deadline) = match auth_res {
                Ok(v) => v,
                Err((code, msg)) => {
                    write_json_line(
                        &mut send,
                        &RunServerMsg::Exit {
                            code,
                            timed_out: false,
                            truncated: false,
                            error: Some(msg),
                        },
                    )
                    .await?;
                    let _ = send.finish();
                    return Ok(());
                }
            };

            let (cancel_rx, _cancel_guard) =
                spawn_peer_cancel_monitor(&shared, &conn, remote_ep, deadline).await;

            let writer = Arc::new(Mutex::new(send));
            let exec_res = if let Some(size) = pty {
                run_whitelisted_pty(
                    &exposed,
                    &args,
                    size,
                    &mut reader,
                    writer.clone(),
                    cancel_rx,
                    false,
                )
                .await
            } else {
                run_whitelisted_cmd(
                    &exposed,
                    &args,
                    &mut reader,
                    writer.clone(),
                    cancel_rx,
                    false,
                )
                .await
            };
            exec_res?;
            let mut guard = writer.lock().await;
            let _ = guard.finish();
        }

        PeerRequest::Tunnel { target, args } => {
            let auth_res = shared
                .store
                .read(|st| {
                    let now = now_unix_secs();
                    let Some(peer) = st.peers.get(&remote_id) else {
                        return Err("Peer is not enrolled on this host.".to_string());
                    };
                    if !peer.allows_inbound() {
                        return Err(format!(
                            "Access denied for tunnel target \"{target}\" (peer status: {}).",
                            peer.effective_status(now).as_str()
                        ));
                    }
                    let Some(exposed) = st
                        .targets
                        .get(&target)
                        .filter(|t| !t.is_expired(now))
                        .cloned()
                    else {
                        return Err(format!("Target \"{target}\" is not exposed on this host."));
                    };
                    if !peer_may_access_target(peer, &exposed) {
                        return Err(format!("Access denied for tunnel target \"{target}\"."));
                    }
                    if checked && exposed.kind_str() != "mcp" {
                        return Err("This is not a shared MCP server.".into());
                    }
                    validate_pipe_invocation(&exposed, &args).map_err(|e| e.to_string())?;
                    let deadline = min_expiry(peer.expires_at, exposed.expires_at());
                    Ok((exposed, deadline))
                })
                .await;

            let (exposed, deadline) = match auth_res {
                Ok(v) => v,
                Err(msg) => {
                    write_json_line(
                        &mut send,
                        &PeerResponse::TunnelReply {
                            ok: false,
                            error: Some(msg),
                        },
                    )
                    .await?;
                    let _ = send.finish();
                    return Ok(());
                }
            };

            let (mut cancel_rx, _cancel_guard) =
                spawn_peer_cancel_monitor(&shared, &conn, remote_ep, deadline).await;

            if *cancel_rx.borrow() {
                let _ = send.finish();
                return Ok(());
            }

            match exposed {
                ExposedTarget::Tcp { addr, .. } => {
                    let conn_res = tokio::select! {
                        res = tokio::time::timeout(TUNNEL_CONNECT_TIMEOUT, TcpStream::connect(&addr)) => Some(res),
                        _ = wait_true(&mut cancel_rx) => None,
                    };
                    match conn_res {
                        Some(Ok(Ok(tcp))) => {
                            if *cancel_rx.borrow() {
                                let _ = send.finish();
                                return Ok(());
                            }
                            write_json_line(
                                &mut send,
                                &PeerResponse::TunnelReply {
                                    ok: true,
                                    error: None,
                                },
                            )
                            .await?;
                            let (t_read, t_write) = tcp.into_split();
                            bridge_buffered(reader, send, t_read, t_write, cancel_rx).await;
                        }
                        Some(Ok(Err(err))) => {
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
                        Some(Err(_)) => {
                            write_json_line(
                                &mut send,
                                &PeerResponse::TunnelReply {
                                    ok: false,
                                    error: Some(format!("Timed out connecting to {addr}")),
                                },
                            )
                            .await?;
                            let _ = send.finish();
                        }
                        None => {
                            let _ = send.finish();
                            return Ok(());
                        }
                    }
                }
                ExposedTarget::Unix { path, .. } => {
                    let conn_res = tokio::select! {
                        res = tokio::time::timeout(TUNNEL_CONNECT_TIMEOUT, UnixStream::connect(&path)) => Some(res),
                        _ = wait_true(&mut cancel_rx) => None,
                    };
                    match conn_res {
                        Some(Ok(Ok(unix))) => {
                            if *cancel_rx.borrow() {
                                let _ = send.finish();
                                return Ok(());
                            }
                            write_json_line(
                                &mut send,
                                &PeerResponse::TunnelReply {
                                    ok: true,
                                    error: None,
                                },
                            )
                            .await?;
                            let (u_read, u_write) = unix.into_split();
                            bridge_buffered(reader, send, u_read, u_write, cancel_rx).await;
                        }
                        Some(Ok(Err(err))) => {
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
                        Some(Err(_)) => {
                            write_json_line(
                                &mut send,
                                &PeerResponse::TunnelReply {
                                    ok: false,
                                    error: Some(format!("Timed out connecting to {path}")),
                                },
                            )
                            .await?;
                            let _ = send.finish();
                        }
                        None => {
                            let _ = send.finish();
                            return Ok(());
                        }
                    }
                }
                ExposedTarget::Pipe {
                    program,
                    fixed_args,
                    cwd,
                    env_allow,
                    ..
                } => {
                    let Some(_run_permit) = shared.transport.try_acquire_run() else {
                        write_json_line(
                            &mut send,
                            &PeerResponse::TunnelReply {
                                ok: false,
                                error: Some("Host process concurrency limit reached.".into()),
                            },
                        )
                        .await?;
                        let _ = send.finish();
                        return Ok(());
                    };
                    match spawn_pipe_target(
                        &program,
                        &fixed_args,
                        &args,
                        cwd.as_deref(),
                        &env_allow,
                    ) {
                        Ok(spawned) => {
                            write_json_line(
                                &mut send,
                                &PeerResponse::TunnelReply {
                                    ok: true,
                                    error: None,
                                },
                            )
                            .await?;
                            bridge_pipe_child(reader, send, spawned, cancel_rx).await;
                        }
                        Err(err) => {
                            write_json_line(
                                &mut send,
                                &PeerResponse::TunnelReply {
                                    ok: false,
                                    error: Some(format!("{err:#}")),
                                },
                            )
                            .await?;
                            let _ = send.finish();
                        }
                    }
                }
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

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn min_expiry(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

async fn wait_expiry(expires_at: Option<u64>) {
    let Some(exp) = expires_at else {
        std::future::pending::<()>().await;
        return;
    };
    let now = now_unix_secs();
    if exp <= now {
        return;
    }
    tokio::time::sleep(Duration::from_secs(exp - now)).await;
}

async fn spawn_peer_cancel_monitor(
    shared: &SharedDaemon,
    conn: &iroh::endpoint::Connection,
    remote_ep: EndpointId,
    expires_at: Option<u64>,
) -> (watch::Receiver<bool>, AbortOnDrop) {
    let already_expired = expires_at.is_some_and(|exp| exp <= now_unix_secs());
    let already_closed = conn.close_reason().is_some() || already_expired;
    let (cancel_tx, cancel_rx) = watch::channel(already_closed);
    let mut peer_cancel = shared.transport.subscribe_peer_cancel(remote_ep).await;
    let mut shutdown_rx = shared.shutdown_tx.subscribe();
    let conn_watch = conn.clone();
    let handle = tokio::spawn(async move {
        if already_closed {
            return;
        }
        tokio::select! {
            _ = conn_watch.closed() => {}
            _ = wait_true(&mut peer_cancel) => {}
            _ = wait_true(&mut shutdown_rx) => {}
            _ = wait_expiry(expires_at) => {}
        }
        let _ = cancel_tx.send(true);
    });
    (cancel_rx, AbortOnDrop(handle))
}

fn spawn_local_cancel_monitor(
    shared: &SharedDaemon,
    expires_at: Option<u64>,
) -> (watch::Receiver<bool>, AbortOnDrop) {
    let mut shutdown_rx = shared.shutdown_tx.subscribe();
    let already_done = *shutdown_rx.borrow() || expires_at.is_some_and(|exp| exp <= now_unix_secs());
    let (cancel_tx, cancel_rx) = watch::channel(already_done);
    let handle = tokio::spawn(async move {
        if already_done {
            return;
        }
        tokio::select! {
            _ = wait_true(&mut shutdown_rx) => {}
            _ = wait_expiry(expires_at) => {}
        }
        let _ = cancel_tx.send(true);
    });
    (cancel_rx, AbortOnDrop(handle))
}

async fn wait_true(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

/* ---------- Local Unix Control Socket Handler ---------- */

async fn handle_local_client(shared: SharedDaemon, stream: UnixStream) -> Result<()> {
    let (r, w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let req = tokio::time::timeout(
        HEADER_READ_TIMEOUT,
        read_json_line::<_, DaemonRequest>(&mut reader),
    )
    .await
    .context("Timed out reading local control request")??;
    let Some(req) = req else {
        return Ok(());
    };

    match req {
        DaemonRequest::RunCommand { target, args } => {
            return handle_local_run(shared, target, args, None, reader, w, true).await;
        }
        DaemonRequest::OpenMcp { target } => {
            return handle_local_tunnel(shared, target, vec![], reader, w, true).await;
        }
        DaemonRequest::Run { target, args, pty } => {
            handle_local_run(shared, target, args, pty, reader, w,false).await?;
            return Ok(());
        }
        DaemonRequest::Tunnel { target, args } => {
            handle_local_tunnel(shared, target, args, reader, w,false).await?;
            return Ok(());
        }
        DaemonRequest::Shutdown => {
            let mut w = w;
            let reply = DaemonReply::ok(DaemonData::Shutdown(ShutdownReply {
                ok: true,
                stopped: true,
            }));
            let write_res = write_json_line(&mut w, &reply).await;
            let _ = w.flush().await;
            let _ = shared.shutdown_tx.send(true);
            write_res?;
        }
        other => {
            let mut w = w;
            let reply = handle_local_rpc(shared, other).await;
            write_json_line(&mut w, &reply).await?;
        }
    }
    Ok(())
}

async fn handle_local_run<R, W>(
    shared: SharedDaemon,
    raw_target: String,
    args: Vec<String>,
    pty: Option<PtySize>,
    mut client_reader: BufReader<R>,
    mut client_writer: W,
    checked: bool,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let ep_id = shared.transport.endpoint_id();
    let route = match resolve_route(&shared.store, &ep_id, &raw_target).await {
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
            if checked && target.kind_str() != "cmd" {
                return write_json_line(
                    &mut client_writer,
                    &RunServerMsg::Exit {
                        code: 126,
                        timed_out: false,
                        truncated: false,
                        error: Some("Command has changed. Refresh tools.".into()),
                    },
                )
                .await;
            }
            let Some(_run_permit) = shared.transport.try_acquire_run() else {
                write_json_line(
                    &mut client_writer,
                    &RunServerMsg::Exit {
                        code: 126,
                        timed_out: false,
                        truncated: false,
                        error: Some("Host command concurrency limit reached.".into()),
                    },
                )
                .await?;
                return Ok(());
            };
            let writer = Arc::new(Mutex::new(client_writer));
            let (cancel_rx, _cancel_guard) =
                spawn_local_cancel_monitor(&shared, target.expires_at());
            if let Some(size) = pty {
                run_whitelisted_pty(
                    &target,
                    &args,
                    size,
                    &mut client_reader,
                    writer,
                    cancel_rx,
                    true,
                )
                .await?;
            } else {
                run_whitelisted_cmd(&target, &args, &mut client_reader, writer, cancel_rx, true)
                    .await?;
            }
        }
        ResolvedRoute::Remote { peer, target_name } => {
            let (conn, mut quic_send, quic_recv, is_new) = match shared
                .transport
                .open_peer_stream(&peer.endpoint_id, &peer.addrs, peer.relay_url.as_deref())
                .await
            {
                Ok(tuple) => tuple,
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
            if is_new {
                spawn_outbound_acceptor(&shared, conn);
            }

            write_json_line(
                &mut quic_send,
                &if checked {
                    PeerRequest::RunCommand {
                        target: target_name,
                        args,
                    }
                } else {
                    PeerRequest::Run {
                        target: target_name,
                        args,
                        pty,
                    }
                },
            )
            .await?;

            // Bridge RunClientMsg (local -> remote) and RunServerMsg (remote -> local).
            let c2r = tokio::spawn(async move {
                loop {
                    match read_json_line::<_, RunClientMsg>(&mut client_reader).await {
                        Ok(Some(msg)) => {
                            let is_cancel = matches!(msg, RunClientMsg::Cancel);
                            if write_json_line(&mut quic_send, &msg).await.is_err() {
                                break;
                            }
                            if is_cancel {
                                let _ = quic_send.finish();
                                return;
                            }
                        }
                        Ok(None) => {
                            // Local CLI closed socket before Exit -> cancel remote command.
                            let _ = write_json_line(&mut quic_send, &RunClientMsg::Cancel).await;
                            let _ = quic_send.finish();
                            return;
                        }
                        Err(_) => {
                            let _ = quic_send.reset(1u32.into());
                            return;
                        }
                    }
                }
            });

            let mut quic_reader = BufReader::new(quic_recv);
            let mut saw_exit = false;
            let mut stream_err: Option<String> = None;
            loop {
                match read_json_line::<_, RunServerMsg>(&mut quic_reader).await {
                    Ok(Some(msg)) => {
                        let is_exit = matches!(msg, RunServerMsg::Exit { .. });
                        if is_exit {
                            saw_exit = true;
                        }
                        if write_json_line(&mut client_writer, &msg).await.is_err() {
                            saw_exit = true;
                            break;
                        }
                        if is_exit {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        stream_err = Some(format!("{err:#}"));
                        break;
                    }
                }
            }
            if !saw_exit {
                let err_msg = match stream_err {
                    Some(ref e) if e.to_lowercase().contains("peer revoked") => {
                        "Peer access was revoked by the remote host.".to_string()
                    }
                    Some(e) => format!("Remote connection closed: {e}"),
                    None => "Remote peer closed the command stream unexpectedly.".to_string(),
                };
                let _ = write_json_line(
                    &mut client_writer,
                    &RunServerMsg::Exit {
                        code: 1,
                        timed_out: false,
                        truncated: false,
                        error: Some(err_msg),
                    },
                )
                .await;
            }
            c2r.abort();
        }
    }

    Ok(())
}

async fn handle_local_tunnel(
    shared: SharedDaemon,
    raw_target: String,
    args: Vec<String>,
    client_reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    mut client_writer: tokio::net::unix::OwnedWriteHalf,
    checked: bool,
) -> Result<()> {
    let ep_id = shared.transport.endpoint_id();
    let route = match resolve_route(&shared.store, &ep_id, &raw_target).await {
        Ok(r) => r,
        Err(e) => {
            write_json_line(&mut client_writer, &DaemonReply::err(e.to_string())).await?;
            return Ok(());
        }
    };

    match route {
        ResolvedRoute::Local { target } => {
            if checked && target.kind_str() != "mcp" {
                return write_json_line(
                    &mut client_writer,
                    &DaemonReply::err("This is not a shared MCP server."),
                )
                .await;
            }
            if let Err(err) = validate_pipe_invocation(&target, &args) {
                write_json_line(&mut client_writer, &DaemonReply::err(err.to_string())).await?;
                return Ok(());
            }
            let (mut shutdown_rx, _cancel_guard) =
                spawn_local_cancel_monitor(&shared, target.expires_at());
            if *shutdown_rx.borrow() {
                let _ = write_json_line(
                    &mut client_writer,
                    &DaemonReply::err("Daemon is shutting down or target expired."),
                )
                .await;
                return Ok(());
            }

            match target {
                ExposedTarget::Tcp { addr, .. } => {
                    let conn_res = tokio::select! {
                        res = tokio::time::timeout(TUNNEL_CONNECT_TIMEOUT, TcpStream::connect(&addr)) => Some(res),
                        _ = wait_true(&mut shutdown_rx) => None,
                    };
                    match conn_res {
                        Some(Ok(Ok(tcp))) => {
                            if *shutdown_rx.borrow() {
                                let _ = write_json_line(
                                    &mut client_writer,
                                    &DaemonReply::err("Daemon is shutting down."),
                                )
                                .await;
                                return Ok(());
                            }
                            write_json_line(
                                &mut client_writer,
                                &DaemonReply::ok(DaemonData::TunnelReady(TunnelReadyReply {
                                    ok: true,
                                })),
                            )
                            .await?;
                            let (t_read, t_write) = tcp.into_split();
                            bridge_buffered(
                                client_reader,
                                client_writer,
                                t_read,
                                t_write,
                                shutdown_rx,
                            )
                            .await;
                        }
                        Some(Ok(Err(e))) => {
                            write_json_line(
                                &mut client_writer,
                                &DaemonReply::err(format!("Failed to connect to {addr}: {e}")),
                            )
                            .await?;
                        }
                        Some(Err(_)) => {
                            write_json_line(
                                &mut client_writer,
                                &DaemonReply::err(format!("Timed out connecting to {addr}")),
                            )
                            .await?;
                        }
                        None => {
                            let _ = write_json_line(
                                &mut client_writer,
                                &DaemonReply::err("Daemon is shutting down."),
                            )
                            .await;
                            return Ok(());
                        }
                    }
                }
                ExposedTarget::Unix { path, .. } => {
                    let conn_res = tokio::select! {
                        res = tokio::time::timeout(TUNNEL_CONNECT_TIMEOUT, UnixStream::connect(&path)) => Some(res),
                        _ = wait_true(&mut shutdown_rx) => None,
                    };
                    match conn_res {
                        Some(Ok(Ok(unix))) => {
                            if *shutdown_rx.borrow() {
                                let _ = write_json_line(
                                    &mut client_writer,
                                    &DaemonReply::err("Daemon is shutting down."),
                                )
                                .await;
                                return Ok(());
                            }
                            write_json_line(
                                &mut client_writer,
                                &DaemonReply::ok(DaemonData::TunnelReady(TunnelReadyReply {
                                    ok: true,
                                })),
                            )
                            .await?;
                            let (u_read, u_write) = unix.into_split();
                            bridge_buffered(
                                client_reader,
                                client_writer,
                                u_read,
                                u_write,
                                shutdown_rx,
                            )
                            .await;
                        }
                        Some(Ok(Err(e))) => {
                            write_json_line(
                                &mut client_writer,
                                &DaemonReply::err(format!("Failed to connect to {path}: {e}")),
                            )
                            .await?;
                        }
                        Some(Err(_)) => {
                            write_json_line(
                                &mut client_writer,
                                &DaemonReply::err(format!("Timed out connecting to {path}")),
                            )
                            .await?;
                        }
                        None => {
                            let _ = write_json_line(
                                &mut client_writer,
                                &DaemonReply::err("Daemon is shutting down."),
                            )
                            .await;
                            return Ok(());
                        }
                    }
                }
                ExposedTarget::Pipe {
                    program,
                    fixed_args,
                    cwd,
                    env_allow,
                    ..
                } => {
                    let Some(_run_permit) = shared.transport.try_acquire_run() else {
                        write_json_line(
                            &mut client_writer,
                            &DaemonReply::err("Host process concurrency limit reached."),
                        )
                        .await?;
                        return Ok(());
                    };
                    match spawn_pipe_target(
                        &program,
                        &fixed_args,
                        &args,
                        cwd.as_deref(),
                        &env_allow,
                    ) {
                        Ok(spawned) => {
                            write_json_line(
                                &mut client_writer,
                                &DaemonReply::ok(DaemonData::TunnelReady(TunnelReadyReply {
                                    ok: true,
                                })),
                            )
                            .await?;
                            bridge_pipe_child(client_reader, client_writer, spawned, shutdown_rx)
                                .await;
                        }
                        Err(err) => {
                            write_json_line(
                                &mut client_writer,
                                &DaemonReply::err(format!("{err:#}")),
                            )
                            .await?;
                        }
                    }
                }
                ExposedTarget::Cmd { name, .. } | ExposedTarget::Shell { name, .. } => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::err(format!(
                            "Target \"{name}\" is a command target; use `loop run` instead."
                        )),
                    )
                    .await?;
                }
            }
        }

        ResolvedRoute::Remote { peer, target_name } => {
            let (conn, mut quic_send, quic_recv, is_new) = match shared
                .transport
                .open_peer_stream(&peer.endpoint_id, &peer.addrs, peer.relay_url.as_deref())
                .await
            {
                Ok(tuple) => tuple,
                Err(e) => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::err(format!("Failed to connect to peer: {e:#}")),
                    )
                    .await?;
                    return Ok(());
                }
            };
            if is_new {
                spawn_outbound_acceptor(&shared, conn.clone());
            }

            write_json_line(
                &mut quic_send,
                &if checked {
                    PeerRequest::OpenMcp {
                        target: target_name,
                    }
                } else {
                    PeerRequest::Tunnel {
                        target: target_name,
                        args,
                    }
                },
            )
            .await?;

            let mut quic_reader = BufReader::new(quic_recv);
            let reply = match tokio::time::timeout(
                TUNNEL_SETUP_TIMEOUT,
                read_json_line::<_, PeerResponse>(&mut quic_reader),
            )
            .await
            {
                Ok(Ok(Some(r))) => r,
                Ok(Ok(None)) => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::err("Peer closed tunnel before reply."),
                    )
                    .await?;
                    return Ok(());
                }
                Ok(Err(e)) => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::err(format!("Invalid tunnel reply from peer: {e}")),
                    )
                    .await?;
                    return Ok(());
                }
                Err(_) => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::err("Timed out waiting for peer tunnel reply."),
                    )
                    .await?;
                    return Ok(());
                }
            };

            match reply {
                PeerResponse::TunnelReply { ok: true, .. } => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::ok(DaemonData::TunnelReady(TunnelReadyReply { ok: true })),
                    )
                    .await?;
                    let client_leftover = client_reader.buffer().to_vec();
                    let mut c_read = client_reader.into_inner();
                    let quic_leftover = quic_reader.buffer().to_vec();
                    let mut q_recv = quic_reader.into_inner();

                    let mut c2q = tokio::spawn(async move {
                        if !client_leftover.is_empty()
                            && quic_send.write_all(&client_leftover).await.is_err()
                        {
                            return;
                        }
                        let _ = tokio::io::copy(&mut c_read, &mut quic_send).await;
                        let _ = quic_send.finish();
                    });
                    let mut q2c = tokio::spawn(async move {
                        if !quic_leftover.is_empty()
                            && client_writer.write_all(&quic_leftover).await.is_err()
                        {
                            return;
                        }
                        let _ = tokio::io::copy(&mut q_recv, &mut client_writer).await;
                        let _ = client_writer.shutdown().await;
                    });
                    let mut shutdown_rx = shared.shutdown_tx.subscribe();
                    let conn_close = conn.clone();
                    tokio::select! {
                        _ = async { let _ = tokio::join!(&mut c2q, &mut q2c); } => {}
                        _ = conn_close.closed() => {
                            c2q.abort();
                            q2c.abort();
                        }
                        _ = wait_true(&mut shutdown_rx) => {
                            c2q.abort();
                            q2c.abort();
                        }
                    }
                }
                PeerResponse::TunnelReply { ok: false, error } => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::err(error.unwrap_or_else(|| "Peer refused tunnel.".into())),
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
