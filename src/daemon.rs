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

use crate::audit::{self, ActivityEntry, AuditContext};
use crate::client::control_socket_path;
use crate::exec::{bridge_mcp_pipe_child, bridge_pipe_child, run_whitelisted_cmd, spawn_pipe_target};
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
    bridge_buffered, relay_only_enabled, PeerTransport, HANDSHAKE_TIMEOUT, HEADER_READ_TIMEOUT,
    TUNNEL_SETUP_TIMEOUT, UNKNOWN_PEER_IDLE_TIMEOUT,
};
use crate::whitelist::{action_match, peer_action_policy, validate_pipe_invocation, ActionPolicy};

const TUNNEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const LOG_SUPPRESS_WINDOW: Duration = Duration::from_secs(60);
const MAX_LOG_LIMITER_KEYS: usize = 256;

#[derive(Default)]
struct LogRateLimiter {
    entries: std::collections::HashMap<String, (std::time::Instant, u64)>,
}

fn log_rate_limited(limiter: &std::sync::Mutex<LogRateLimiter>, key: &str, message: &str) {
    let now = std::time::Instant::now();
    let mut guard = limiter.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((last_logged, suppressed)) = guard.entries.get_mut(key) {
        if now.duration_since(*last_logged) < LOG_SUPPRESS_WINDOW {
            *suppressed = suppressed.saturating_add(1);
            return;
        }
        let count = *suppressed;
        *last_logged = now;
        *suppressed = 0;
        drop(guard);
        if count > 0 {
            eprintln!("[loop] {message} (suppressed {count} repeats in last 60s)");
        } else {
            eprintln!("[loop] {message}");
        }
        return;
    }
    if guard.entries.len() >= MAX_LOG_LIMITER_KEYS {
        guard
            .entries
            .retain(|_, (last, _)| now.duration_since(*last) < LOG_SUPPRESS_WINDOW);
        if guard.entries.len() >= MAX_LOG_LIMITER_KEYS {
            if let Some(oldest) = guard
                .entries
                .iter()
                .min_by_key(|(_, (last, _))| *last)
                .map(|(k, _)| k.clone())
            {
                guard.entries.remove(&oldest);
            }
        }
    }
    guard.entries.insert(key.to_string(), (now, 0));
    drop(guard);
    eprintln!("[loop] {message}");
}

fn is_benign_disconnect(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::NotConnected
            )
        })
    })
}

pub type BoxFuture<'a, T> =
    std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

/// Caller context the daemon validated for a direct `mcp_call` over `loop.sock`.
#[derive(Debug, Default)]
pub struct McpCallContext {
    /// Canonical existing directory used only as the default `exec` working directory when the
    /// call gives no `cwd` of its own.
    pub default_exec_cwd: Option<PathBuf>,
    /// Verified signed capability limiting this call (enforced like `loop mcp --capability-token`).
    pub capability: Option<crate::envelope::AutonomousEnvelope>,
}

/// Hooks provided by the CLI binary so the library daemon can answer
/// `effective_access` and `mcp_call` directly over `loop.sock` without spawning a subprocess.
pub trait DaemonBridge: Send + Sync + 'static {
    fn cloud_paired(&self, _data_dir: &std::path::Path) -> Option<bool> {
        None
    }

    /// Called after local target state changes (add, replace, remove, or expire)
    /// so the Cloud relay can push the updated catalog immediately.
    fn notify_target_change(&self) {}

    fn effective_access(
        &self,
        _data_dir: &std::path::Path,
        _endpoint_id: &str,
        _agent: &str,
        _map: crate::protocol::MapReplyData,
    ) -> Result<crate::protocol::EffectiveAccessReply> {
        Err(anyhow!(
            "Effective access inspection is not enabled in this daemon build."
        ))
    }

    fn mcp_call<'a>(
        &'a self,
        _data_dir: &'a std::path::Path,
        _agent: &'a str,
        _tool: &'a str,
        _arguments: serde_json::Value,
        _operation_id: Option<String>,
        _context: McpCallContext,
    ) -> BoxFuture<'a, Result<serde_json::Value>> {
        Box::pin(async {
            Err(anyhow!(
                "Direct MCP dispatch is not enabled in this daemon build."
            ))
        })
    }
}

struct CloudFnBridge(fn(&std::path::Path) -> Option<bool>);

impl DaemonBridge for CloudFnBridge {
    fn cloud_paired(&self, data_dir: &std::path::Path) -> Option<bool> {
        (self.0)(data_dir)
    }
}

#[cfg(test)]
pub(crate) fn noop_bridge() -> Arc<dyn DaemonBridge> {
    Arc::new(CloudFnBridge(|_| None))
}

#[derive(Clone)]
pub(crate) struct SharedDaemon {
    pub(crate) bridge: Arc<dyn DaemonBridge>,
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
    run_daemon_with_cloud(opts, std::future::pending(), |_| None).await
}

/// The CLI supplies its cloud transport and a public pairing flag. Only the
/// process holding the daemon lock may start the transport.
pub async fn run_daemon_with_cloud(
    opts: DaemonOptions,
    cloud: impl std::future::Future<Output = ()> + Send + 'static,
    cloud_paired: fn(&std::path::Path) -> Option<bool>,
) -> Result<()> {
    run_daemon_with_bridge(opts, cloud, Arc::new(CloudFnBridge(cloud_paired))).await
}

/// Starts the daemon with full CLI bridge hooks (`cloud_paired`, `effective_access`, `mcp_call`).
pub async fn run_daemon_with_bridge(
    opts: DaemonOptions,
    cloud: impl std::future::Future<Output = ()> + Send + 'static,
    bridge: Arc<dyn DaemonBridge>,
) -> Result<()> {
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

    // Optional relay-only mode (`LOOP_RELAY_ONLY=1`) disables direct IP transports so personal
    // devices never bind inbound wildcard UDP sockets or persist `net.sockets`.
    // Keep direct IP transports when `--no-relay` is explicitly requested (e.g., loopback tests).
    let relay_only = !opts.no_relay && relay_only_enabled();

    // In direct-only networks two devices may restart while the others are
    // offline. Prefer their last local UDP ports, falling back if now in use.
    let mut builder = make_builder()?;
    if relay_only {
        builder = builder.clear_ip_transports();
    } else if let Some(net) = &initial_state.network {
        for addr in &net.sockets {
            if addr.ip().is_unspecified() {
                builder = builder.bind_addr(*addr)?;
            }
        }
    }
    let endpoint = match builder.bind().await {
        Ok(endpoint) => endpoint,
        Err(_) if !relay_only && initial_state.network.is_some() => make_builder()?.bind().await?,
        Err(err) => return Err(err).context("Could not open Loop’s secure link on this computer"),
    };
    if let Some(net) = &mut initial_state.network {
        let next_sockets = if relay_only {
            Vec::new()
        } else {
            endpoint.bound_sockets()
        };
        if net.sockets != next_sockets {
            net.sockets = next_sockets;
            initial_state.save(&opts.data_dir)?;
        }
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
                "Loop is already running here ({})",
                sock_path.display()
            ));
        }
        let _ = std::fs::remove_file(&sock_path);
    }
    let ctrl_listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("Could not open the Loop control file {}", sock_path.display()))?;
    set_private_file_mode(&sock_path)?;

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let shared = SharedDaemon {
        bridge,
        network_changes: watch::channel(None).0,
        store: StateStore::new(opts.data_dir.clone(), initial_state),
        transport: Arc::new(PeerTransport::new(endpoint.clone())),
        shutdown_tx,
    };

    // Start with a ready-to-use solo My Loop on first startup unless explicitly left/removed.
    if let Err(err) = crate::network::ensure_default(&shared).await {
        eprintln!("[loop] failed to initialize default My Loop: {err:#}");
    }

    let node_name = shared.store.read(|st| st.name.clone()).await;
    eprintln!(
        "[loop] Loop is ready: name={} loop-id={} control-file={}",
        node_name,
        endpoint.id(),
        sock_path.display()
    );
    if relay_only {
        eprintln!("[loop] relay-only mode enabled (LOOP_RELAY_ONLY); direct IP transports disabled");
    }

    // Accept incoming P2P QUIC connections with bounded concurrency.
    let accept_shared = shared.clone();
    let mut accept_shutdown = shared.shutdown_tx.subscribe();
    let accept_log_limiter = Arc::new(std::sync::Mutex::new(LogRateLimiter::default()));
    let accept_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = accept_shutdown.changed() => break,
                incoming = accept_shared.transport.endpoint().accept() => {
                    let Some(inc) = incoming else { break };
                    let remote_addr = format!("{:?}", inc.remote_addr());
                    let Some(handshake_permit) = accept_shared.transport.try_acquire_handshake() else {
                        log_rate_limited(
                            &accept_log_limiter,
                            "handshake_cap",
                            &format!("rejecting inbound QUIC connection from={remote_addr} (handshake cap reached)"),
                        );
                        continue;
                    };
                    let s = accept_shared.clone();
                    let limiter = accept_log_limiter.clone();
                    tokio::spawn(async move {
                        let accepted = tokio::time::timeout(HANDSHAKE_TIMEOUT, inc).await;
                        drop(handshake_permit);
                        match accepted {
                            Ok(Ok(conn)) => handle_peer_conn(s, conn, false).await,
                            Ok(Err(err)) => {
                                let msg = format!("{err:#}");
                                log_rate_limited(
                                    &limiter,
                                    &format!("accept:{msg}"),
                                    &format!("incoming QUIC accept error from={remote_addr}: {msg}"),
                                );
                            }
                            Err(_) => {
                                log_rate_limited(
                                    &limiter,
                                    "timeout",
                                    &format!("incoming QUIC handshake timed out from={remote_addr}"),
                                );
                            }
                        }
                    });
                }
            }
        }
    });

    // JoinSet also aborts the worker if the daemon future is cancelled.
    let mut workers = tokio::task::JoinSet::new();
    workers.spawn(cloud);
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
                            if !is_benign_disconnect(&err) {
                                eprintln!("[loop] local client error: {err:#}");
                            }
                        }
                    });
                }
            }
        }
    }

    workers.shutdown().await;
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
                let (has_expired_targets, has_expired_peers) = shared
                    .store
                    .read(|st| {
                        (
                            st.targets.values().any(|t| t.is_expired(now)),
                            st.peers.values().any(|p| {
                                p.status == PeerStatus::Allowed && p.is_inbound_expired(now)
                            }),
                        )
                    })
                    .await;
                if !has_expired_targets && !has_expired_peers {
                    continue;
                }
                if let Ok(expired_peers) = shared
                    .store
                    .update_if(|st| Ok(st.prune_expired()))
                    .await
                {
                    if has_expired_targets {
                        shared.bridge.notify_target_change();
                    }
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum TunnelKindFilter {
    Any,
    McpOnly,
    ServiceOnly,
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
    .context("Timed out waiting for the other computer")??;
    let Some(req) = req else {
        return Ok(());
    };

    let checked_cmd = matches!(&req, PeerRequest::RunCommand { .. });
    let tunnel_filter = match &req {
        PeerRequest::OpenMcp { .. } => TunnelKindFilter::McpOnly,
        PeerRequest::OpenService { .. } => TunnelKindFilter::ServiceOnly,
        _ => TunnelKindFilter::Any,
    };
    let req = match req {
        PeerRequest::RunCommand {
            target,
            args,
            envelope_json,
        } => PeerRequest::Run {
            target,
            args,
            pty: None,
            envelope_json,
        },
        PeerRequest::OpenMcp { target } | PeerRequest::OpenService { target } => {
            PeerRequest::Tunnel {
                target,
                args: vec![],
            }
        }
        other => other,
    };
    match req {
        PeerRequest::RunCommand { .. }
        | PeerRequest::OpenMcp { .. }
        | PeerRequest::OpenService { .. } => unreachable!(),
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
            let failed = result.is_err();
            write_json_line(&mut send, &PeerResponse::NetworkReply { result }).await?;
            let _ = send.finish();
            if failed {
                // Ensure the remote peer receives the rejection reason before closing an unknown conn.
                let _ = tokio::time::timeout(Duration::from_secs(1), send.stopped()).await;
            }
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
                                error: Some("This computer lost its access on the host.".into()),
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
                let _ = tokio::time::timeout(Duration::from_secs(1), send.stopped()).await;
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
                                    error: Some("This computer lost its access on the host.".into()),
                                },
                            ));
                        }
                    }

                    // A device has one grant. Combining two clocks can silently extend
                    // a temporary share to the lifetime of an existing grant.
                    if st.peers.get(&remote_id).is_some_and(|p|p.allows_inbound())
                        && st.invites.get(&code_hash).is_some_and(|i|i.grant_ttl_secs.is_some() || i.allow_targets.is_some() || i.full_access) {
                        return Ok((false,PeerResponse::JoinReply{
                            ok:false,status:"rejected".into(),host_name,
                            error:Some("Already connected. Ask the person who owns that computer to change the existing access.".into())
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

                    let invite_allow_targets = if consumed.full_access {
                        None
                    } else {
                        Some(consumed.allow_targets.unwrap_or_default())
                    };
                    let (allow_targets, full_access, expires_at, pending_grant_ttl_secs) =
                        if was_allowed {
                            let prev = existing.as_ref().unwrap();
                            (
                                prev.allow_targets.clone(),
                                prev.full_access,
                                prev.expires_at,
                                None,
                            )
                        } else if status == PeerStatus::Allowed {
                            (
                                invite_allow_targets,
                                consumed.full_access,
                                invite_expires,
                                None,
                            )
                        } else {
                            // Carry invite grant TTL until the owner runs `loop allow` so the
                            // TTL clock starts at approval and is never silently discarded.
                            (
                                invite_allow_targets,
                                consumed.full_access,
                                None,
                                consumed.grant_ttl_secs,
                            )
                        };

                    // Keep our existing locally pinned label if already enrolled so a remote peer
                    // cannot rename itself to collide with another peer.
                    let final_name = existing
                        .as_ref()
                        .map(|p| p.name.clone())
                        .unwrap_or(clean_name);
                    let (cached_targets, cached_targets_at) = existing
                        .as_ref()
                        .map(|p| (p.cached_targets.clone(), p.cached_targets_at))
                        .unwrap_or_else(|| (vec![], None));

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
                            pending_grant_ttl_secs,
                            addrs,
                            relay_url,
                            cached_targets,
                            cached_targets_at,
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
            let failed = matches!(&reply, PeerResponse::JoinReply { ok: false, .. });
            write_json_line(&mut send, &reply).await?;
            let _ = send.finish();
            if failed {
                let _ = tokio::time::timeout(Duration::from_secs(1), send.stopped()).await;
            }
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
                            error: Some("This computer is not known on the host.".into()),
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
                                "Access on the host is \"{}\". There, run `loop allow {} --only <items>` (or `--all`).",
                                eff.as_str(),
                                short_device_id(&remote_id)
                            )),
                        };
                    }
                    let targets: Vec<TargetSummary> = st
                        .targets
                        .values()
                        .filter_map(|t| {
                            let policy = peer_action_policy(peer, t)?;
                            let mut summary = target_to_summary(t);
                            if let Some(caller_list) = policy.caller_allow {
                                if summary.kind == "mcp" {
                                    if summary.allowed_tools.is_empty() {
                                        summary.allowed_tools = caller_list;
                                    } else {
                                        summary.allowed_tools.retain(|existing| {
                                            caller_list.iter().any(|p| action_match(p, existing))
                                        });
                                    }
                                } else if summary.kind == "cmd" {
                                    if summary.allowed_subcommands.is_empty() {
                                        summary.allowed_subcommands = caller_list;
                                    } else {
                                        summary.allowed_subcommands.retain(|existing| {
                                            caller_list.iter().any(|p| action_match(p, existing))
                                        });
                                    }
                                }
                            }
                            Some(summary)
                        })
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

            let failed = matches!(&reply, PeerResponse::MapReply { ok: false, .. });
            write_json_line(&mut send, &reply).await?;
            let _ = send.finish();
            if failed {
                let _ = tokio::time::timeout(Duration::from_secs(1), send.stopped()).await;
            }
        }

        PeerRequest::Run {
            target,
            args,
            pty,
            envelope_json,
        } => {
            if let Some(ref raw_env) = envelope_json {
                let validation_err = match crate::envelope::AutonomousEnvelope::from_json_strict(raw_env) {
                    Ok(env) => {
                        if env.signature.is_some() || env.signer_public_key.is_some() {
                            if let Err(e) = env.verify_envelope_signature() {
                                Some(format!("Envelope signature verification failed: {e}"))
                            } else if env.expires_at_unix.is_some_and(|exp| now_unix_secs() >= exp) {
                                Some("Autonomous envelope has expired".into())
                            } else {
                                None
                            }
                        } else if env.expires_at_unix.is_some_and(|exp| now_unix_secs() >= exp) {
                            Some("Autonomous envelope has expired".into())
                        } else {
                            None
                        }
                    }
                    Err(e) => Some(format!("Invalid envelope_json: {e}")),
                };
                if let Some(err_msg) = validation_err {
                    write_json_line(
                        &mut send,
                        &RunServerMsg::Exit {
                            code: 126,
                            timed_out: false,
                            truncated: false,
                            error: Some(err_msg),
                        },
                    )
                    .await?;
                    let _ = send.finish();
                    return Ok(());
                }
            }
            let Some(_run_permit) = shared.transport.try_acquire_run() else {
                write_json_line(
                    &mut send,
                    &RunServerMsg::Exit {
                        code: 126,
                        timed_out: false,
                        truncated: false,
                        error: Some(
                            "The host is busy running other commands. Try again in a moment.".into(),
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
                        return Err((126, "This computer is not known on the host.".to_string()));
                    };
                    if !peer.allows_inbound() {
                        return Err((
                            126,
                            format!(
                                "Access on the host is \"{}\", which is not allowed.",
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
                            format!("\"{target}\" is not shared on this computer."),
                        ));
                    };
                    if checked_cmd && exposed.kind_str() != "cmd" {
                        return Err((126, "This command has changed. Look up the actions again.".into()));
                    }
                    let Some(action_policy) = peer_action_policy(peer, &exposed) else {
                        let msg = if exposed.requires_full_access() && !peer.full_access {
                            let network_managed = st
                                .network
                                .as_ref()
                                .is_some_and(|n| n.managed.contains(&remote_id));
                            if network_managed {
                                format!(
                                    "\"{target}\" needs full access (on the host, run `loop network share --all` or `loop allow {} --all`).",
                                    peer.name
                                )
                            } else {
                                format!(
                                    "\"{target}\" needs full access (on the host, run `loop allow {} --all`).",
                                    peer.name
                                )
                            }
                        } else {
                            format!("This computer is not allowed to use \"{target}\".")
                        };
                        return Err((126, msg));
                    };
                    if exposed.kind_str() == "cmd" && action_policy.caller_allow.is_some() {
                        let allowed = args
                            .first()
                            .is_some_and(|sub| action_policy.allows(sub));
                        if !allowed {
                            let label = args.first().map(String::as_str).unwrap_or("<none>");
                            return Err((
                                126,
                                format!(
                                    "Action \"{label}\" is not allowed for \"{target}\" by this share."
                                ),
                            ));
                        }
                    }
                    let deadline = min_expiry(peer.expires_at, exposed.expires_at());
                    Ok((peer.name.clone(), exposed, deadline))
                })
                .await;

            let (peer_label, exposed, deadline) = match auth_res {
                Ok(v) => v,
                Err((code, msg)) => {
                    audit::record(
                        shared.store.data_dir(),
                        ActivityEntry {
                            ts: now_unix_secs(),
                            caller: format!("peer:{}", short_device_id(&remote_id)),
                            caller_id: Some(short_device_id(&remote_id)),
                            app: target.clone(),
                            action: args.first().cloned(),
                            kind: "cmd".into(),
                            outcome: "denied".into(),
                            detail: Some(msg.clone()),
                        },
                    );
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
            audit::record(
                shared.store.data_dir(),
                ActivityEntry {
                    ts: now_unix_secs(),
                    caller: format!("peer:{peer_label}"),
                    caller_id: Some(short_device_id(&remote_id)),
                    app: exposed.name().to_string(),
                    action: args.first().cloned(),
                    kind: exposed.kind_str().into(),
                    outcome: "allowed".into(),
                    detail: None,
                },
            );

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
                        return Err("This computer is not known on the host.".to_string());
                    };
                    if !peer.allows_inbound() {
                        return Err(format!(
                            "Access to \"{target}\" was refused (status: {}).",
                            peer.effective_status(now).as_str()
                        ));
                    }
                    let Some(exposed) = st
                        .targets
                        .get(&target)
                        .filter(|t| !t.is_expired(now))
                        .cloned()
                    else {
                        return Err(format!("\"{target}\" is not shared on this computer."));
                    };
                    let Some(action_policy) = peer_action_policy(peer, &exposed) else {
                        return Err(format!("Access to \"{target}\" was refused."));
                    };
                    match tunnel_filter {
                        TunnelKindFilter::McpOnly if exposed.kind_str() != "mcp" => {
                            return Err("This is not a shared MCP app.".into());
                        }
                        TunnelKindFilter::ServiceOnly
                            if !matches!(exposed.kind_str(), "tcp" | "unix") =>
                        {
                            return Err("This is not a shared service on a computer.".into());
                        }
                        _ => {}
                    }
                    validate_pipe_invocation(&exposed, &args).map_err(|e| e.to_string())?;
                    let deadline = min_expiry(peer.expires_at, exposed.expires_at());
                    Ok((peer.name.clone(), exposed, action_policy, deadline))
                })
                .await;

            let (peer_label, exposed, action_policy, deadline) = match auth_res {
                Ok(v) => v,
                Err(msg) => {
                    audit::record(
                        shared.store.data_dir(),
                        ActivityEntry {
                            ts: now_unix_secs(),
                            caller: format!("peer:{}", short_device_id(&remote_id)),
                            caller_id: Some(short_device_id(&remote_id)),
                            app: target.clone(),
                            action: None,
                            kind: "tunnel".into(),
                            outcome: "denied".into(),
                            detail: Some(msg.clone()),
                        },
                    );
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
            let peer_audit = AuditContext {
                data_dir: shared.store.data_dir().to_path_buf(),
                caller: format!("peer:{peer_label}"),
                caller_id: Some(short_device_id(&remote_id)),
                app: exposed.name().to_string(),
                kind: exposed.kind_str().into(),
            };
            if !matches!(exposed, ExposedTarget::Pipe { mcp: true, .. })
                || action_policy.is_unrestricted()
            {
                peer_audit.record(None, "allowed", None);
            }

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
                    mcp,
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
                                error: Some("The host is busy running other programs. Try again in a moment.".into()),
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
                            if mcp && !action_policy.is_unrestricted() {
                                bridge_mcp_pipe_child(
                                    reader,
                                    send,
                                    spawned,
                                    action_policy,
                                    Some(peer_audit),
                                    cancel_rx,
                                )
                                .await;
                            } else {
                                bridge_pipe_child(reader, send, spawned, cancel_rx).await;
                            }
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
                                "\"{target}\" is a program; run `loop use` without `--listen`."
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

// The CLI's agent::reserve lives in the binary. Share its operations/<sha256(id)>
// namespace and exclusive-create rule here in the library. Never remove a claim,
// even if the process dies before writing its binding or receiving an exit frame.
pub(crate) fn control_receipt(
    root: PathBuf,
    req: crate::protocol::ReceiptRequest,
) -> Result<DaemonData> {
    use crate::protocol::{ReceiptAction, ReceiptOutcome};
    use std::fs::File;
    use std::io::Write;

    let hash_valid = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    anyhow::ensure!(
        hash_valid(&req.caller_scope)
            && hash_valid(&req.digest)
            && !req.operation_id.trim().is_empty()
            && req.operation_id.len() <= 512
            && !req.target.trim().is_empty()
            && req.target.len() <= 1024
            && matches!(req.action, ReceiptAction::Complete) == req.outcome.is_some(),
        "Invalid operation receipt request."
    );
    let key = serde_json::to_vec(&(&req.caller_scope, &req.operation_id))?;
    let receipt_id = format!("cloud_{}", sha256_hex(&key));
    let binding = sha256_hex(&serde_json::to_vec(&(&req.target, &req.digest))?);
    anyhow::ensure!(root.is_dir(), "Loop data directory unavailable.");
    let dir = root.join("operations");
    ensure_private_dir(&dir)?;
    let claim = dir.join(sha256_hex(receipt_id.as_bytes()));
    let completion = claim.with_extension("outcome");
    let persist = |path: &std::path::Path, bytes: &[u8]| -> Result<()> {
        let mut file = File::create_new(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        File::open(&dir)?.sync_all()?;
        Ok(())
    };
    let reply = |status: &str| DaemonData::Control {
        receipt_id: receipt_id.clone(),
        status: status.to_owned(),
    };
    if matches!(req.action, ReceiptAction::Reserve) {
        persist(&claim, binding.as_bytes()).context("Cannot reserve this operation ID")?;
        return Ok(reply("reserved"));
    }
    if !claim.try_exists()? && matches!(req.action, ReceiptAction::Status) {
        return Ok(reply("missing"));
    }
    anyhow::ensure!(
        std::fs::read_to_string(&claim)? == binding,
        "Operation ID already reserved for a different command or computer."
    );
    if let Some(outcome) = req.outcome {
        let encoded = serde_json::to_vec(&outcome)?;
        if let Err(err) = persist(&completion, &encoded) {
            // A repeated completion is safe only for an identical terminal state.
            if !err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists)
                || std::fs::read(&completion)? != encoded
            {
                return Err(err);
            }
        }
    }
    if !completion.try_exists()? {
        return Ok(reply("reserved"));
    }
    Ok(reply(
        match serde_json::from_slice(&std::fs::read(completion)?)? {
            ReceiptOutcome::Succeeded => "succeeded",
            ReceiptOutcome::Failed => "failed",
            ReceiptOutcome::Unknown => "unknown",
        },
    ))
}

/// Verifies an optional `capability_token` from a control-socket request with the daemon's
/// trusted issuer key (`LOOP_TRUSTED_ISSUER_KEY`). Returns `None` when no token was sent, so
/// requests without one behave exactly as before.
pub(crate) fn verify_socket_capability(
    capability_token: Option<&str>,
) -> Result<Option<crate::envelope::AutonomousEnvelope>> {
    let Some(token) = capability_token else {
        return Ok(None);
    };
    let trusted_key = std::env::var(crate::envelope::TRUSTED_ISSUER_KEY_ENV).ok();
    crate::envelope::verify_socket_capability_token(token, trusted_key.as_deref(), now_unix_secs())
        .map(Some)
}

/// Requires an optional socket capability token to allow `target` (and `action`, if any).
fn authorize_socket_capability(
    capability_token: Option<&str>,
    target: &str,
    action: Option<&str>,
) -> Result<()> {
    match verify_socket_capability(capability_token)? {
        Some(capability) => crate::envelope::enforce_capability_target(&capability, target, action),
        None => Ok(()),
    }
}

async fn write_run_rejection(
    mut w: tokio::net::unix::OwnedWriteHalf,
    err: anyhow::Error,
) -> Result<()> {
    write_json_line(
        &mut w,
        &RunServerMsg::Exit {
            code: 126,
            timed_out: false,
            truncated: false,
            error: Some(format!("{err:#}")),
        },
    )
    .await
}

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
        DaemonRequest::RunCommand {
            target,
            args,
            envelope_json,
            capability_token,
        } => {
            let action = args.first().map(String::as_str);
            if let Err(err) = authorize_socket_capability(capability_token.as_deref(), &target, action)
            {
                return write_run_rejection(w, err).await;
            }
            return handle_local_run(shared, target, args, None, envelope_json, reader, w, true)
                .await;
        }
        DaemonRequest::OpenMcp {
            target,
            capability_token,
        } => {
            if let Err(err) =
                authorize_socket_capability(capability_token.as_deref(), &target, None)
            {
                let mut w = w;
                return write_json_line(&mut w, &DaemonReply::err(format!("{err:#}"))).await;
            }
            return handle_local_tunnel(
                shared,
                target,
                vec![],
                reader,
                w,
                TunnelKindFilter::McpOnly,
            )
            .await;
        }
        DaemonRequest::OpenService {
            target,
            capability_token,
        } => {
            if let Err(err) =
                authorize_socket_capability(capability_token.as_deref(), &target, None)
            {
                let mut w = w;
                return write_json_line(&mut w, &DaemonReply::err(format!("{err:#}"))).await;
            }
            return handle_local_tunnel(
                shared,
                target,
                vec![],
                reader,
                w,
                TunnelKindFilter::ServiceOnly,
            )
            .await;
        }
        DaemonRequest::Run {
            target,
            args,
            pty,
            envelope_json,
            capability_token,
        } => {
            if let Err(err) =
                authorize_socket_capability(capability_token.as_deref(), &target, None)
            {
                return write_run_rejection(w, err).await;
            }
            handle_local_run(shared, target, args, pty, envelope_json, reader, w, false).await?;
            return Ok(());
        }
        DaemonRequest::Tunnel { target, args } => {
            handle_local_tunnel(shared, target, args, reader, w, TunnelKindFilter::Any).await?;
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

#[allow(clippy::too_many_arguments)]
async fn handle_local_run<R, W>(
    shared: SharedDaemon,
    raw_target: String,
    args: Vec<String>,
    pty: Option<PtySize>,
    envelope_json: Option<String>,
    mut client_reader: BufReader<R>,
    mut client_writer: W,
    checked: bool,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    if let Some(ref raw_env) = envelope_json {
        let validation_err = match crate::envelope::AutonomousEnvelope::from_json_strict(raw_env) {
            Ok(env) => {
                if (env.signature.is_some() || env.signer_public_key.is_some())
                    && env.verify_envelope_signature().is_err()
                {
                    Some("Envelope signature verification failed".into())
                } else if env.expires_at_unix.is_some_and(|exp| now_unix_secs() >= exp) {
                    Some("Autonomous envelope has expired".into())
                } else {
                    None
                }
            }
            Err(e) => Some(format!("Invalid envelope_json: {e}")),
        };
        if let Some(err_msg) = validation_err {
            write_json_line(
                &mut client_writer,
                &RunServerMsg::Exit {
                    code: 126,
                    timed_out: false,
                    truncated: false,
                    error: Some(err_msg),
                },
            )
            .await?;
            return Ok(());
        }
    }

    let s_for_cb = shared.clone();
    let route = match resolve_route(&shared.store, &shared.transport, &raw_target, move |conn| {
        spawn_outbound_acceptor(&s_for_cb, conn)
    })
    .await
    {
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
                        error: Some("This command has changed. Look up the actions again.".into()),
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
                        error: Some("The host is busy running other commands. Try again in a moment.".into()),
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
                            error: Some(format!("Could not reach \"{}\": {e:#}", peer.name)),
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
                        envelope_json,
                    }
                } else {
                    PeerRequest::Run {
                        target: target_name,
                        args,
                        pty,
                        envelope_json,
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
                        "The other computer ended this computer’s access.".to_string()
                    }
                    Some(e) => format!("The connection to the other computer closed: {e}"),
                    None => "The other computer closed the connection unexpectedly.".to_string(),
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
    filter: TunnelKindFilter,
) -> Result<()> {
    let s_for_cb = shared.clone();
    let route = match resolve_route(&shared.store, &shared.transport, &raw_target, move |conn| {
        spawn_outbound_acceptor(&s_for_cb, conn)
    })
    .await
    {
        Ok(r) => r,
        Err(e) => {
            write_json_line(&mut client_writer, &DaemonReply::err(e.to_string())).await?;
            return Ok(());
        }
    };

    match route {
        ResolvedRoute::Local { target } => {
            match filter {
                TunnelKindFilter::McpOnly if target.kind_str() != "mcp" => {
                    return write_json_line(
                        &mut client_writer,
                        &DaemonReply::err("This is not a shared MCP app."),
                    )
                    .await;
                }
                TunnelKindFilter::ServiceOnly if !matches!(target.kind_str(), "tcp" | "unix") => {
                    return write_json_line(
                        &mut client_writer,
                        &DaemonReply::err("This is not a shared service on a computer."),
                    )
                    .await;
                }
                _ => {}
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
                    &DaemonReply::err("Loop is shutting down, or this app has expired."),
                )
                .await;
                return Ok(());
            }

            let local_action_policy = ActionPolicy::for_target(&target);
            let local_audit = AuditContext {
                data_dir: shared.store.data_dir().to_path_buf(),
                caller: "local".into(),
                caller_id: None,
                app: target.name().to_string(),
                kind: target.kind_str().into(),
            };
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
                                    &DaemonReply::err("Loop is shutting down."),
                                )
                                .await;
                                return Ok(());
                            }
                            write_json_line(
                                &mut client_writer,
                                &DaemonReply::ok(DaemonData::TunnelReady(TunnelReadyReply {
                                    ok: true,
                                    remote_unverified: false,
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
                                &DaemonReply::err("Loop is shutting down."),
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
                                    &DaemonReply::err("Loop is shutting down."),
                                )
                                .await;
                                return Ok(());
                            }
                            write_json_line(
                                &mut client_writer,
                                &DaemonReply::ok(DaemonData::TunnelReady(TunnelReadyReply {
                                    ok: true,
                                    remote_unverified: false,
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
                                &DaemonReply::err("Loop is shutting down."),
                            )
                            .await;
                            return Ok(());
                        }
                    }
                }
                ExposedTarget::Pipe {
                    mcp,
                    program,
                    fixed_args,
                    cwd,
                    env_allow,
                    ..
                } => {
                    let Some(_run_permit) = shared.transport.try_acquire_run() else {
                        write_json_line(
                            &mut client_writer,
                            &DaemonReply::err("The host is busy running other programs. Try again in a moment."),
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
                                    remote_unverified: false,
                                })),
                            )
                            .await?;
                            if mcp && !local_action_policy.is_unrestricted() {
                                bridge_mcp_pipe_child(
                                    client_reader,
                                    client_writer,
                                    spawned,
                                    local_action_policy,
                                    Some(local_audit),
                                    shutdown_rx,
                                )
                                .await;
                            } else {
                                bridge_pipe_child(
                                    client_reader,
                                    client_writer,
                                    spawned,
                                    shutdown_rx,
                                )
                                .await;
                            }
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
                            "\"{name}\" is a program; run `loop use` without `--listen`."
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
                        &DaemonReply::err(format!("Could not connect to the other computer: {e:#}")),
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
                &match filter {
                    TunnelKindFilter::McpOnly => PeerRequest::OpenMcp {
                        target: target_name,
                    },
                    TunnelKindFilter::ServiceOnly => PeerRequest::OpenService {
                        target: target_name,
                    },
                    TunnelKindFilter::Any => PeerRequest::Tunnel {
                        target: target_name,
                        args,
                    },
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
                        &DaemonReply::err("The other computer closed the connection before it answered."),
                    )
                    .await?;
                    return Ok(());
                }
                Ok(Err(e)) => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::err(format!("Invalid answer from the other computer: {e}")),
                    )
                    .await?;
                    return Ok(());
                }
                Err(_) => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::err("Timed out waiting for the other computer."),
                    )
                    .await?;
                    return Ok(());
                }
            };

            match reply {
                PeerResponse::TunnelReply { ok: true, .. } => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::ok(DaemonData::TunnelReady(TunnelReadyReply {
                            ok: true,
                            remote_unverified: false,
                        })),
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
                        &DaemonReply::err(error.unwrap_or_else(|| "The other computer refused.".into())),
                    )
                    .await?;
                }
                _ => {
                    write_json_line(
                        &mut client_writer,
                        &DaemonReply::err("The other computer sent an unexpected answer."),
                    )
                    .await?;
                }
            }
        }
    }

    Ok(())
}
