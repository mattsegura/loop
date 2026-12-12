// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Loop P2P daemon: exclusive lockfile, iroh QUIC acceptor, lock-free inbound P2P dispatch,
// fail-closed `before_call` hooks for commands & tunnels, and strongly typed local Unix RPC.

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
use crate::exec::{bridge_pipe_child, run_recorded_cmd, spawn_pipe_target};
use crate::hooks::{matching_hooks, run_before_call_hooks, HookContext};
use crate::identity::{load_or_create_secret_key, now_unix_secs, sha256_hex, short_device_id};
use crate::protocol::{
    read_json_line, write_json_line, DaemonData, DaemonReply, DaemonRequest, PeerRequest,
    PeerResponse, RunClientMsg, RunServerMsg, ShutdownReply, TargetSummary, TunnelReadyReply,
    LOOP_PIPE_ALPN,
};
use crate::router::{load_scope_for_cwd, resolve_route, ResolvedRoute};
use crate::rpc::handle_local_rpc;
use crate::state::{sanitize_peer_name, Execution, HookStage, NodeState, PeerRecord, PeerStatus};
use crate::store::StateStore;
use crate::sys::{ensure_private_dir, set_private_file_mode, DaemonLock};
use crate::transport::{
    bridge_buffered, PeerTransport, HANDSHAKE_TIMEOUT, HEADER_READ_TIMEOUT, TUNNEL_SETUP_TIMEOUT,
    UNKNOWN_PEER_IDLE_TIMEOUT,
};
use crate::whitelist::peer_may_access_target;

const TUNNEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub(crate) struct SharedDaemon {
    pub(crate) approvals: Arc<crate::management::Inbox>,
    pub(crate) network_changes: watch::Sender<Option<String>>,
    pub(crate) store: StateStore,
    pub(crate) ops: crate::operations::OperationStore,
    pub(crate) provider_receipts: crate::provider::ProviderStore,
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

    anyhow::ensure!(
        !opts.data_dir.join("owner.key").try_exists()?,
        "Offline root directory cannot run a daemon"
    );
    crate::upgrade::preserve_legacy(&opts.data_dir)?;
    let owner = crate::owner::load(&opts.data_dir)?;
    let secret_key = load_or_create_secret_key(&opts.data_dir)?;
    if let Some(cert) = &owner {
        cert.admit(&secret_key.public().to_string())?;
    }
    let mut initial_state = NodeState::load_or_create(&opts.data_dir, opts.name.clone())?;

    let pin_changed = crate::owner::pin(&mut initial_state, owner.as_ref())?;
    let owner_changed = match &owner {
        Some(cert) => crate::network::apply_owner(&mut initial_state, &secret_key, cert)?,
        None => false,
    };
    let had_legacy_ops = !initial_state.operations.is_empty();
    let ops = crate::operations::OperationStore::load_or_create(
        &opts.data_dir,
        &mut initial_state.operations,
    )?;
    let had_legacy_provider_receipts = !initial_state.provider_receipts.is_empty();
    let provider_receipts = crate::provider::ProviderStore::load_or_create(
        &opts.data_dir,
        &mut initial_state.provider_receipts,
    )?;
    if had_legacy_ops || had_legacy_provider_receipts || owner_changed || pin_changed {
        initial_state.save(&opts.data_dir)?;
    }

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

    // A peer may only have the socket hints from its original invitation.
    // Older builds stored listeners exclusively in the personal network.
    let preferred = if initial_state.sockets.is_empty() {
        initial_state
            .network
            .as_ref()
            .map_or(&[][..], |net| net.sockets.as_slice())
    } else {
        &initial_state.sockets
    };
    let mut builder = make_builder()?;
    for addr in preferred
        .iter()
        .filter(|a| a.ip().is_unspecified() && a.port() != 0)
    {
        builder = builder.bind_addr(*addr)?;
    }
    let endpoint = match builder.bind().await {
        Ok(endpoint) => endpoint,
        Err(_) if !preferred.is_empty() => make_builder()?.bind().await?,
        Err(err) => return Err(err).context("Failed to bind iroh QUIC endpoint"),
    };
    initial_state.sockets = endpoint.bound_sockets();
    if let Some(net) = &mut initial_state.network {
        net.sockets.clone_from(&initial_state.sockets);
    }
    initial_state.save(&opts.data_dir)?;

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
    let mut transport = PeerTransport::new(endpoint.clone());
    let lease_end = owner.as_ref().map(crate::owner::Certificate::expiry);
    transport.owner = owner;
    transport.signer = Some(secret_key);
    let shared = SharedDaemon {
        approvals: Arc::default(),
        network_changes: watch::channel(None).0,
        store: StateStore::new(opts.data_dir.clone(), initial_state),
        ops,
        provider_receipts,
        transport: Arc::new(transport),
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

    let cleanup = tokio::spawn(crate::requests::cleanup(shared.clone()));
    let outbox_task = tokio::spawn(crate::outbox::worker(shared.clone()));
    let jobs_task = tokio::spawn(crate::operations::worker(shared.clone()));
    let network_task = tokio::spawn(crate::network::maintain(shared.clone()));

    // Accept local Unix control socket requests (shut down cleanly on SIGINT or SIGTERM).
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = wait_expiry(lease_end) => {
                let _ = shared.shutdown_tx.send(true);
                break;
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

    cleanup.abort();
    outbox_task.abort();
    jobs_task.abort();
    network_task.abort();
    accept_task.abort();
    let _ = std::fs::remove_file(&sock_path);
    shared.transport.close().await;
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
    if shared
        .transport
        .owner
        .as_ref()
        .is_some_and(|cert| cert.admit(&remote_id).is_err())
    {
        conn.close(0u32.into(), b"Not enrolled");
        return;
    }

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
    // A relay can upgrade to a direct connection well after the handshake.
    // Poll alongside stream acceptance, only after enrollment. Dropping this
    // handler also drops the watcher and never schedules a background dial.
    let watch_paths = async {
        let mut paths = conn.paths_stream();
        let mut previous = None;
        while let Some(path) = paths
            .wait_any(|p| p.is_selected() && previous.as_ref() != Some(p.remote_addr()))
            .await
        {
            let observed = path.remote_addr().clone();
            let needs_update = shared
                .store
                .read(|st| {
                    !st.network
                        .as_ref()
                        .is_some_and(|net| net.member(&remote_id))
                        && st
                            .peers
                            .get(&remote_id)
                            .is_some_and(|p| p.needs_hint(&observed))
                })
                .await;
            if needs_update {
                // Recheck policy under the write lock, including roster changes.
                let result = shared
                    .store
                    .update_runtime_if(|st| {
                        if st
                            .network
                            .as_ref()
                            .is_some_and(|net| net.member(&remote_id))
                        {
                            return Ok((false, ()));
                        }
                        let changed = st
                            .peers
                            .get_mut(&remote_id)
                            .is_some_and(|p| p.remember_hint(&observed));
                        Ok((changed, ()))
                    })
                    .await;
                if result.is_err() {
                    eprintln!("[loop] failed to persist updated peer address");
                }
            }
            previous = Some(observed);
        }
    };
    tokio::pin!(watch_paths);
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
                _ = &mut watch_paths => break,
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

/// Map, command and tunnel access share the same live grant check. An approval
/// is bound to this stream and the exact configuration reviewed by the owner.
struct AuthorizedCall {
    capability: Execution,
    context: HookContext,
    before: Vec<crate::state::HookRecord>,
    after: Vec<crate::state::HookRecord>,
    expires_at: Option<u64>,
    revoked: watch::Receiver<bool>,
    receipt: Option<crate::provider::Commit>,
    extension_snapshot: Option<(PathBuf, String)>,
}

pub(crate) fn extension_snapshot_for_target(
    st: &NodeState,
    data_dir: &std::path::Path,
    target: &str,
) -> Option<(PathBuf, String)> {
    st.extensions
        .values()
        .find(|ext| ext.targets.iter().any(|t| t == target))
        .map(|ext| {
            (
                data_dir.join("extensions").join(&ext.snapshot),
                ext.digest.clone(),
            )
        })
}

#[allow(clippy::too_many_arguments)]
async fn authorize_call(
    shared: &SharedDaemon,
    id: &str,
    name: &str,
    args: Option<&[String]>,
    remote_ep: EndpointId,
    token: Option<&str>,
    revision: Option<u64>,
    contract: Option<(&str, &str)>,
    lease: Option<&crate::task::Lease>,
) -> Result<AuthorizedCall> {
    let revocation = shared.transport.peer_revoke_epoch(remote_ep).await;
    let (epoch, grant, capability, context, before, after, extension_snapshot) = shared
        .store
        .read(|st| -> Result<_> {
            if let Some(lease) = lease {
                lease.check(
                    shared.transport.owner.as_ref(),
                    id,
                    &shared.transport.endpoint_id(),
                )?;
                anyhow::ensure!(
                    lease.matches(st.action_pin(name)?.as_ref()),
                    "Task binding changed"
                );
            }
            let bind = st.check_capability(&shared.transport.endpoint_id(), name)?;
            let peer = st
                .peers
                .get(id)
                .context("Peer is not enrolled on this host")?;
            let capability = st
                .targets
                .get(name)
                .context("Target is not exposed on this host")?;
            if let (Some(cert), Some(parent)) = (
                &shared.transport.owner,
                peer.grants.get(name).and_then(|g| g.parent.as_ref()),
            ) {
                cert.admit(&parent.endpoint)?;
            }
            let target = &capability.execution;
            anyhow::ensure!(
                peer_may_access_target(peer, target),
                "Access denied for target {name}"
            );
            anyhow::ensure!(
                capability.metadata.class.as_deref() == contract.map(|(class, _)| class),
                "Capability class mismatch. Use invoke with the exact advertised class."
            );
            if capability.metadata.require_task
                || (shared.transport.owner.is_some()
                    && capability.metadata.class.is_some()
                    && capability.metadata.effect == crate::capability::Effect::Irreversible)
            {
                anyhow::ensure!(
                    lease.is_some(),
                    "Capability requires a signed task lease (use loop task review and release)"
                );
            }
            if let Some((_, generation)) = contract {
                anyhow::ensure!(
                    bind.is_some()
                        && st
                            .network
                            .as_ref()
                            .is_some_and(|n| n.generation() == generation),
                    "Versioned call requires the same signed network assignment"
                );
            }
            if revision.is_some()
                || (bind.is_some() && st.network.as_ref().is_some_and(|n| n.member(id)))
            {
                anyhow::ensure!(
                    revision.is_some() && bind.map(|b| b.revision) == revision,
                    "Bind changed. Refresh network status."
                );
            }
            if let Some(binding) = bind {
                let dial = &peer.grants[name];
                anyhow::ensure!(
                    dial.remaining.is_some()
                        && dial.expires_at.is_some_and(|t| t <= binding.expires_at),
                    "Missing bounded Dial"
                );
            }
            if let Some(args) = args {
                crate::whitelist::validate_cmd_invocation(target, args)?;
            } else {
                anyhow::ensure!(
                    !matches!(target, Execution::Cmd { .. } | Execution::Shell { .. }),
                    "Expected a tunnel target"
                );
            }
            let ctx = HookContext {
                peer_name: peer.name.clone(),
                peer_id: short_device_id(id),
                remote: true,
                target: name.into(),
            };
            let extension_snapshot =
                extension_snapshot_for_target(st, shared.store.data_dir(), name);
            Ok((
                shared.store.epoch(),
                peer.grants[name].clone(),
                target.clone(),
                ctx,
                matching_hooks(&st.hooks, HookStage::BeforeCall, name),
                matching_hooks(&st.hooks, HookStage::AfterCall, name),
                extension_snapshot,
            ))
        })
        .await?;
    // Allocate a watcher only for an admitted peer. Check the epoch to
    // cover revocations during the read, then carry this receiver through
    // approval, the durable debit, and execution without resubscribing.
    let mut revoked = shared.transport.subscribe_action(remote_ep, name).await;
    anyhow::ensure!(
        shared.transport.peer_revoke_epoch(remote_ep).await == revocation
            && shared.store.epoch() == epoch,
        "Grant revoked"
    );
    let expires_at = grant
        .expires_at
        .into_iter()
        .chain(lease.map(crate::task::Lease::deadline))
        .min();
    if grant.approval_required {
        tokio::select! {
            biased;
            _ = wait_true(&mut revoked) => anyhow::bail!("Grant revoked"),
            _ = wait_expiry(expires_at) => anyhow::bail!("Grant expired while waiting for approval"),
            result = shared.approvals.approve_call(&context.peer_name, id, name, args) => result?,
        }
    }
    let receipt = if grant.remaining.is_some() || grant.approval_required {
        let expected_binding = shared
            .store
            .read(|st| {
                st.check_capability(&shared.transport.endpoint_id(), name)
                    .map(|b| b.map(|x| x.revision))
            })
            .await?;
        let reserved = if grant.remaining.is_some() {
            if let Some(rev) = expected_binding {
                let tok = token.context("Update Loop to call a bound capability")?;
                Some(shared.provider_receipts.reserve(id, tok, name, rev).await?)
            } else {
                None
            }
        } else {
            None
        };
        let debit = shared
            .store
            .update_runtime_if(|st| {
                anyhow::ensure!(
                    (!grant.approval_required || shared.store.epoch() == epoch)
                        && grant.live()
                        && expires_at.is_none_or(|end| now_unix_secs() < end),
                    "Permissions changed or expired. Retry the call"
                );
                if let Some(lease) = lease {
                    let tok = token.context("Missing operation token for task lease")?;
                    lease.verify_provider(st, id, name, tok)?;
                    anyhow::ensure!(
                        lease.matches(st.action_pin(name)?.as_ref()),
                        "Task binding changed during admission"
                    );
                }
                let binding = st
                    .check_capability(&shared.transport.endpoint_id(), name)?
                    .map(|b| b.revision);
                anyhow::ensure!(
                    binding == expected_binding,
                    "Bind changed during admission. Retry the call"
                );
                let g = st
                    .peers
                    .get_mut(id)
                    .and_then(|p| p.grants.get_mut(name))
                    .context("Grant revoked")?;
                anyhow::ensure!(
                    g.issuance == grant.issuance && g.live(),
                    "Grant replaced or exhausted"
                );
                if let Some(remaining) = &mut g.remaining {
                    *remaining = remaining.checked_sub(1).context("Grant exhausted")?;
                    return Ok((true, ()));
                }
                Ok((false, ()))
            })
            .await;
        if let Err(err) = debit {
            if let Some(commit) = reserved {
                let _ = commit.abort().await;
            }
            return Err(err);
        }
        reserved
    } else {
        None
    };
    Ok(AuthorizedCall {
        capability,
        context,
        before,
        after,
        expires_at,
        revoked,
        receipt,
        extension_snapshot,
    })
}

async fn check_dispatch_support(conn: &iroh::endpoint::Connection, feature: &str) -> Result<()> {
    let probe = async {
        let (mut send, recv) = conn.open_bi().await?;
        write_json_line(&mut send, &PeerRequest::Capabilities).await?;
        send.finish()?;
        let mut reader = BufReader::new(recv);
        let response = read_json_line::<_, PeerResponse>(&mut reader).await?;
        anyhow::ensure!(
            matches!(response,Some(PeerResponse::Capabilities{build}) if build.supports(feature) && build.supports("receipts")),
            "Unsupported peer feature"
        );
        Ok::<(), anyhow::Error>(())
    };
    tokio::time::timeout(HEADER_READ_TIMEOUT, probe)
        .await
        .context("Peer capability check timed out")??;
    Ok(())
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

    if let Some(cert) = &shared.transport.owner {
        cert.admit(&remote_id)?;
    }
    match req {
        PeerRequest::Requests { query } => {
            let result = crate::requests::receive(&shared, &remote_id, query)
                .await
                .map_err(|e| e.to_string());
            write_json_line(&mut send, &PeerResponse::Requests { result }).await?;
            let _ = send.finish();
        }
        PeerRequest::Capabilities => {
            let allowed = shared
                .store
                .read(|st| {
                    st.peers
                        .get(&remote_id)
                        .is_some_and(PeerRecord::allows_inbound)
                })
                .await;
            if allowed {
                write_json_line(
                    &mut send,
                    &PeerResponse::Capabilities {
                        build: crate::protocol::BuildInfo::current(),
                    },
                )
                .await?;
                let _ = send.finish();
            }
        }
        PeerRequest::Delegate {
            recipient,
            target,
            uses,
            ttl_secs,
        } => {
            let result = shared
                .store
                .update(|st| st.delegate(&remote_id, &recipient, &target, uses, ttl_secs))
                .await
                .map_err(|e| e.to_string());
            write_json_line(&mut send, &PeerResponse::Delegated { result }).await?;
            let _ = send.finish();
        }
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

                    let auto_allow = match st.consume_invite(&code) {
                        Ok(a) => a,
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

                    let existing = st.peers.get(&remote_id).cloned();
                    let was_allowed = existing
                        .as_ref()
                        .is_some_and(|p| p.status == PeerStatus::Allowed);
                    if auto_allow {
                        return Err(anyhow!("Auto-allow invitations are no longer supported"));
                    }
                    let status = if was_allowed {
                        PeerStatus::Allowed
                    } else {
                        PeerStatus::Pending
                    };
                    // Keep our existing locally pinned label if already enrolled so a remote peer
                    // cannot rename itself to collide with another peer or a `.loop.json` allowlist.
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
                            // A pending contact can have a spent delegation with
                            // its final call still running. Retain its parent link
                            // so re-pairing cannot defeat cancellation on revoke.
                            grants: match existing {
                                Some(p) if was_allowed => p.grants,
                                Some(mut p) if p.status == PeerStatus::Pending => {
                                    p.grants.retain(|_, grant| grant.parent.is_some());
                                    p.grants
                                }
                                _ => Default::default(),
                            },
                            addrs,
                            relay_url,
                            updated_at: now_unix_secs(),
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
                            build: None,
                            ok: false,
                            machine,
                            targets: vec![],
                            access: Some(PeerStatus::Denied),
                            error: Some("Peer is not enrolled on this host.".into()),
                        };
                    };
                    if !peer.allows_inbound() {
                        return PeerResponse::MapReply {
                            build: None,
                            ok: false,
                            machine,
                            targets: vec![],
                            access: Some(peer.status),
                            error: Some(format!(
                                "Peer inbound status is \"{}\"; host must run `loop allow {}`.",
                                peer.status.as_str(),
                                short_device_id(&remote_id)
                            )),
                        };
                    }
                    let targets: Vec<TargetSummary> = st
                        .targets
                        .values()
                        .filter(|t| {
                            peer_may_access_target(peer, &t.execution)
                                && st
                                    .check_capability(
                                        &shared.transport.endpoint_id(),
                                        t.execution.name(),
                                    )
                                    .is_ok()
                        })
                        .map(crate::router::target_to_summary)
                        .collect();
                    PeerResponse::MapReply {
                        build: Some(crate::protocol::BuildInfo::current()),
                        access: None,
                        ok: true,
                        machine,
                        targets,
                        error: None,
                    }
                })
                .await;

            crate::protocol::write_map(&mut send, &reply).await?;
            let _ = send.finish();
        }

        PeerRequest::TaskQuote {
            target,
            class,
            deadline,
            token,
            input_commitment,
        } => {
            let lease = shared
                .store
                .read(|st| {
                    crate::task::offer(
                        &shared,
                        st,
                        &remote_id,
                        &target,
                        class,
                        deadline,
                        token,
                        input_commitment,
                    )
                    .ok()
                })
                .await;
            write_json_line(&mut send, &PeerResponse::TaskQuote { lease }).await?;
            let _ = send.finish();
        }
        PeerRequest::CancelBound { token } => {
            let peer = shared
                .store
                .read(|st| st.peers.get(&remote_id).cloned())
                .await;
            let record = shared
                .provider_receipts
                .request_cancel(peer.as_ref(), &remote_id, &token)
                .await;
            write_json_line(&mut send, &PeerResponse::Receipt { record }).await?;
            let _ = send.finish();
        }
        PeerRequest::Receipt { token } => {
            let peer = shared
                .store
                .read(|st| st.peers.get(&remote_id).cloned())
                .await;
            let record = shared
                .provider_receipts
                .lookup(peer.as_ref(), &remote_id, &token)
                .await;
            write_json_line(&mut send, &PeerResponse::Receipt { record }).await?;
            let _ = send.finish();
        }
        request @ (PeerRequest::Run { .. }
        | PeerRequest::RunBound { .. }
        | PeerRequest::InvokeTask { .. }
        | PeerRequest::Invoke { .. }) => {
            let lease = match &request {
                PeerRequest::InvokeTask { lease, .. } => Some(lease.clone()),
                _ => None,
            };
            let (target, args, token, revision, contract) = match request {
                PeerRequest::Run {
                    target,
                    args,
                    token,
                } => (target, args, token, None, None),
                PeerRequest::RunBound {
                    target,
                    args,
                    token,
                    revision,
                } => (target, args, Some(token), Some(revision), None),
                PeerRequest::InvokeTask {
                    target,
                    class,
                    token,
                    revision,
                    generation,
                    ..
                }
                | PeerRequest::Invoke {
                    target,
                    class,
                    token,
                    revision,
                    generation,
                } => (
                    target,
                    vec![],
                    Some(token),
                    Some(revision),
                    Some((class, generation)),
                ),
                _ => unreachable!(),
            };
            let Some(_run_permit) = shared.transport.try_acquire_run() else {
                write_json_line(
                    &mut send,
                    &RunServerMsg::Exit {
                        code: 126,
                        timed_out: false,
                        truncated: false,
                        pre_exec: true,
                        error: Some(
                            "Host command concurrency limit reached; retry shortly.".into(),
                        ),
                    },
                )
                .await?;
                let _ = send.finish();
                return Ok(());
            };

            let auth_res = authorize_call(
                &shared,
                &remote_id,
                &target,
                Some(&args),
                remote_ep,
                token.as_deref(),
                revision,
                contract
                    .as_ref()
                    .map(|(class, generation)| (class.as_str(), generation.as_str())),
                lease.as_ref(),
            )
            .await;
            let AuthorizedCall {
                capability: exposed,
                context: hook_ctx,
                before: before_hooks,
                after: after_hooks,
                expires_at,
                revoked,
                receipt,
                extension_snapshot,
            } = match auth_res {
                Ok(v) => v,
                Err(err) => {
                    let code = 126;
                    let msg = err.to_string();
                    write_json_line(
                        &mut send,
                        &RunServerMsg::Exit {
                            code,
                            timed_out: false,
                            truncated: false,
                            pre_exec: true,
                            error: Some(msg),
                        },
                    )
                    .await?;
                    let _ = send.finish();
                    return Ok(());
                }
            };

            let (cancel_rx, cancel_monitor) = spawn_peer_cancel_monitor(
                &shared,
                &conn,
                revoked,
                expires_at,
                receipt.as_ref().map(|r| r.cancelled.clone()),
            );

            let expected_input_commitment = match (token.as_deref(), lease.as_ref()) {
                (Some(tok), Some(l)) => Some((tok, l.input_commitment())),
                _ => None,
            };
            let ext_sandbox = extension_snapshot
                .as_ref()
                .map(|(snap, digest)| (shared.store.data_dir(), snap.as_path(), digest.as_str()));
            let writer = Arc::new(Mutex::new(send));
            let exec_res = crate::exec::run_recorded_cmd(
                &exposed,
                &args,
                &hook_ctx,
                &before_hooks,
                &after_hooks,
                &mut reader,
                writer.clone(),
                cancel_rx,
                false,
                receipt.as_ref(),
                contract.is_some(),
                expected_input_commitment,
                ext_sandbox,
            )
            .await;
            cancel_monitor.abort();
            let _ = exec_res?;
            let mut guard = writer.lock().await;
            let _ = guard.finish();
        }

        PeerRequest::Tunnel { target } => {
            let auth_res = authorize_call(
                &shared, &remote_id, &target, None, remote_ep, None, None, None, None,
            )
            .await;
            let AuthorizedCall {
                capability: exposed,
                context: hook_ctx,
                before: before_hooks,
                expires_at,
                revoked,
                extension_snapshot,
                ..
            } = match auth_res {
                Ok(v) => v,
                Err(err) => {
                    let msg = err.to_string();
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

            let (mut cancel_rx, cancel_monitor) =
                spawn_peer_cancel_monitor(&shared, &conn, revoked, expires_at, None);

            // Enforce matching before_call hooks on tunnels (cancel-safe & fail-closed).
            let hook_env = if before_hooks.is_empty() {
                std::collections::BTreeMap::new()
            } else {
                let hook_res = tokio::select! {
                    res = run_before_call_hooks(&before_hooks, &hook_ctx, &[]) => Some(res),
                    _ = wait_true(&mut cancel_rx) => None,
                };
                match hook_res {
                    Some(Ok(outcome)) => outcome.extra_env,
                    Some(Err(err)) => {
                        cancel_monitor.abort();
                        write_json_line(
                            &mut send,
                            &PeerResponse::TunnelReply {
                                ok: false,
                                error: Some(format!("{err:#}")),
                            },
                        )
                        .await?;
                        let _ = send.finish();
                        return Ok(());
                    }
                    None => {
                        cancel_monitor.abort();
                        let _ = send.finish();
                        return Ok(());
                    }
                }
            };

            if *cancel_rx.borrow() {
                cancel_monitor.abort();
                let _ = send.finish();
                return Ok(());
            }

            match exposed {
                Execution::Tcp { .. } | Execution::Unix { .. } => {
                    match TunnelSocket::connect(&exposed, &mut cancel_rx).await {
                        Ok(Some(socket)) => {
                            write_json_line(
                                &mut send,
                                &PeerResponse::TunnelReply {
                                    ok: true,
                                    error: None,
                                },
                            )
                            .await?;
                            socket.bridge(reader, send, cancel_rx).await;
                        }
                        Err(error) => {
                            write_json_line(
                                &mut send,
                                &PeerResponse::TunnelReply {
                                    ok: false,
                                    error: Some(error),
                                },
                            )
                            .await?;
                            let _ = send.finish();
                        }
                        Ok(None) => {
                            let _ = send.finish();
                        }
                    }
                }
                Execution::Pipe {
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
                        cancel_monitor.abort();
                        return Ok(());
                    };
                    let ext_sandbox = extension_snapshot.as_ref().map(|(snap, digest)| {
                        (shared.store.data_dir(), snap.as_path(), digest.as_str())
                    });
                    match spawn_pipe_target(
                        &program,
                        &fixed_args,
                        cwd.as_deref(),
                        &env_allow,
                        &hook_env,
                        ext_sandbox,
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
                Execution::Cmd { .. } | Execution::Shell { .. } => {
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
            cancel_monitor.abort();
        }
    }

    Ok(())
}

enum TunnelSocket {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl TunnelSocket {
    // Cancellation is distinct from a connection error. The peer stream closes
    // silently on revocation, while a local caller receives a shutdown reply.
    async fn connect(
        target: &Execution,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<Option<Self>, String> {
        match target {
            Execution::Tcp { addr, .. } => connect_socket(addr, TcpStream::connect(addr), cancel)
                .await
                .map(|socket| socket.map(Self::Tcp)),
            Execution::Unix { path, .. } => connect_socket(path, UnixStream::connect(path), cancel)
                .await
                .map(|socket| socket.map(Self::Unix)),
            _ => Err("Expected a TCP or Unix socket target".into()),
        }
    }

    async fn bridge(
        self,
        reader: BufReader<impl tokio::io::AsyncRead + Unpin + Send + 'static>,
        writer: impl tokio::io::AsyncWrite + Unpin + Send + 'static,
        cancel: watch::Receiver<bool>,
    ) {
        match self {
            Self::Tcp(socket) => {
                let (r, w) = socket.into_split();
                bridge_buffered(reader, writer, r, w, cancel).await;
            }
            Self::Unix(socket) => {
                let (r, w) = socket.into_split();
                bridge_buffered(reader, writer, r, w, cancel).await;
            }
        }
    }
}

async fn connect_socket<T>(
    address: &str,
    connect: impl std::future::Future<Output = std::io::Result<T>>,
    cancel: &mut watch::Receiver<bool>,
) -> Result<Option<T>, String> {
    tokio::select! {
        result = tokio::time::timeout(TUNNEL_CONNECT_TIMEOUT, connect) => match result {
            Ok(Ok(_)) if *cancel.borrow() => Ok(None),
            Ok(Ok(socket)) => Ok(Some(socket)),
            Ok(Err(err)) => Err(format!("Failed to connect to {address}: {err}")),
            Err(_) => Err(format!("Timed out connecting to {address}")),
        },
        _ = wait_true(cancel) => Ok(None),
    }
}

async fn wait_expiry(expires_at: Option<u64>) {
    let Some(deadline) = expires_at else {
        return std::future::pending::<()>().await;
    };
    let duration = std::time::UNIX_EPOCH
        .checked_add(Duration::from_secs(deadline))
        .and_then(|end| end.duration_since(std::time::SystemTime::now()).ok())
        .unwrap_or_default();
    tokio::time::sleep(duration).await;
}

fn spawn_peer_cancel_monitor(
    shared: &SharedDaemon,
    conn: &iroh::endpoint::Connection,
    mut peer_cancel: watch::Receiver<bool>,
    expires_at: Option<u64>,
    mut operation: Option<watch::Receiver<bool>>,
) -> (watch::Receiver<bool>, tokio::task::JoinHandle<()>) {
    let already_closed = *peer_cancel.borrow()
        || operation.as_ref().is_some_and(|rx| *rx.borrow())
        || conn.close_reason().is_some()
        || expires_at.is_some_and(|t| t <= now_unix_secs());
    let (cancel_tx, cancel_rx) = watch::channel(already_closed);
    let mut shutdown_rx = shared.shutdown_tx.subscribe();
    let conn_watch = conn.clone();
    let handle = tokio::spawn(async move {
        if already_closed {
            return;
        }
        tokio::select! {
            _ = wait_expiry(expires_at) => {}
            _ = cancel_tx.closed() => return,
            _ = conn_watch.closed() => {}
            _ = wait_true(&mut peer_cancel) => {}
            _ = async {
                match operation.as_mut() {
                    Some(rx) => wait_true(rx).await,
                    None => std::future::pending().await,
                }
            } => {}
            _ = wait_true(&mut shutdown_rx) => {}
        }
        let _ = cancel_tx.send(true);
    });
    (cancel_rx, handle)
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
        DaemonRequest::Run {
            operation_id,
            target,
            args,
            cwd,
            no_scope,
        } => {
            handle_local_run(
                shared,
                target,
                args,
                cwd,
                no_scope,
                operation_id,
                None,
                true,
                reader,
                w,
            )
            .await?;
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
            let is_map = matches!(other, DaemonRequest::Map { .. });
            let reply = handle_local_rpc(shared, other).await;
            if is_map {
                crate::protocol::write_map(&mut w, &reply).await?;
            } else {
                write_json_line(&mut w, &reply).await?;
            }
        }
    }
    Ok(())
}

type InvocationClass = (String, Option<crate::task::Lease>);

pub(crate) async fn run_capture_internal(
    shared: &SharedDaemon,
    operation_id: String,
    target: String,
    args: Vec<String>,
    cwd: Option<String>,
    contract: Option<(InvocationClass, Vec<u8>)>,
) -> Result<crate::client::RunCapture> {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (client_r, mut client_w) = tokio::io::split(client_io);
    let (server_r, server_w) = tokio::io::split(server_io);

    let server_shared = shared.clone();
    let (class, input) = contract.unzip();
    let server_task = tokio::spawn(async move {
        if let Err(err) = handle_local_run(
            server_shared,
            target,
            args,
            cwd,
            false,
            Some(operation_id),
            class,
            false,
            BufReader::new(server_r),
            server_w,
        )
        .await
        {
            eprintln!("[loop] internal run error: {err:#}");
        }
    });

    // Send stdin EOF and keep `client_w` alive until `Exit` so `handle_local_run` does not
    // interpret an early writer drop as client cancellation.
    // One 32 KiB envelope, including base64 framing, fits the duplex buffer.
    if let Some(input) = input {
        let _ = write_json_line(
            &mut client_w,
            &RunClientMsg::Stdin {
                data: crate::protocol::b64_encode(&input),
            },
        )
        .await;
    }
    let _ = write_json_line(&mut client_w, &RunClientMsg::Eof).await;

    let mut reader = BufReader::new(client_r);
    let res = crate::client::read_run_capture(&mut reader).await;

    drop(client_w);
    drop(reader);
    let _ = server_task.await;
    res
}

async fn reject_run(
    writer: &mut (impl tokio::io::AsyncWrite + Unpin),
    error: anyhow::Error,
) -> Result<()> {
    write_json_line(
        writer,
        &RunServerMsg::Exit {
            code: 126,
            timed_out: false,
            truncated: false,
            pre_exec: true,
            error: Some(error.to_string()),
        },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_local_run<R, W>(
    shared: SharedDaemon,
    raw_target: String,
    args: Vec<String>,
    cwd: Option<String>,
    no_scope: bool,
    operation_id: Option<String>,
    class: Option<InvocationClass>,
    daemon_finalize: bool,
    mut client_reader: BufReader<R>,
    mut client_writer: W,
) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let ep_id = shared.transport.endpoint_id();
    let class_name = class.as_ref().map(|(name, _)| name.as_str());
    let mut claimed_id: Option<String> = None;
    let resolve = async {
        let args_digest = crate::operations::digest(&args)?;
        let reserved = match &operation_id {
            Some(id) => {
                let pin = shared
                    .ops
                    .claim_dispatch(id, &raw_target, &args_digest, class_name)
                    .await?;
                claimed_id = Some(id.clone());
                pin
            }
            None => None,
        };
        let scope = load_scope_for_cwd(cwd.as_deref(), no_scope).await?;
        let (route, pin) = crate::router::resolve_command(
            &shared.store,
            &ep_id,
            &raw_target,
            scope.as_ref(),
            class_name,
        )
        .await?;
        anyhow::ensure!(
            operation_id.is_none() || reserved == pin,
            "Resource binding changed before dispatch"
        );
        if let Some((_, Some(lease))) = &class {
            anyhow::ensure!(
                lease.matches(pin.as_ref()) && matches!(&route, ResolvedRoute::Remote { .. }),
                "Changed task route"
            );
        }
        Ok::<_, anyhow::Error>((route, pin))
    };
    let (route, pin) = match resolve.await {
        Ok(resolved) => resolved,
        Err(e) => {
            let reject_res = reject_run(&mut client_writer, e).await;
            if daemon_finalize {
                if let Some(ref id) = claimed_id {
                    let _ = shared
                        .ops
                        .finish_claimed(id, crate::operations::Outcome::Failed)
                        .await;
                }
            }
            return reject_res;
        }
    };

    let run_result: Result<crate::operations::Outcome> = async {
        match route {
            ResolvedRoute::Local { target } => {
                let Some(_run_permit) = shared.transport.try_acquire_run() else {
                    reject_run(
                        &mut client_writer,
                        anyhow!("Host command concurrency limit reached."),
                    )
                    .await?;
                    return Ok(crate::operations::Outcome::Failed);
                };
                let (hook_ctx, before_hooks, after_hooks, extension_snapshot) = shared
                    .store
                    .read(|st| {
                        let tname = target.name().to_string();
                        let before_hooks = matching_hooks(&st.hooks, HookStage::BeforeCall, &tname);
                        let after_hooks = matching_hooks(&st.hooks, HookStage::AfterCall, &tname);
                        let extension_snapshot =
                            extension_snapshot_for_target(st, shared.store.data_dir(), &tname);
                        let ctx = HookContext {
                            peer_name: st.name.clone(),
                            peer_id: short_device_id(&ep_id),
                            remote: false,
                            target: tname,
                        };
                        (ctx, before_hooks, after_hooks, extension_snapshot)
                    })
                    .await;
                let ext_sandbox = extension_snapshot.as_ref().map(|(snap,digest)| (shared.store.data_dir(), snap.as_path(),digest.as_str()));
                let writer = Arc::new(Mutex::new(client_writer));
                let cancel_rx = shared.shutdown_tx.subscribe();
                run_recorded_cmd(
                    &target,
                    &args,
                    &hook_ctx,
                    &before_hooks,
                    &after_hooks,
                    &mut client_reader,
                    writer,
                    cancel_rx,
                    true,
                    None,
                    class.is_some(),
                    None,
                    ext_sandbox,
                )
                .await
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
                                pre_exec: true,
                                error: Some(format!(
                                    "Failed to reach peer \"{}\": {e:#}",
                                    peer.name
                                )),
                            },
                        )
                        .await?;
                        return Ok(crate::operations::Outcome::Failed);
                    }
                };
                if is_new {
                    spawn_outbound_acceptor(&shared, conn.clone());
                }
                // Legacy unbound Run stays interoperable. Never downgrade a bound
                // request to Run or send its input to an unconfirmed provider.
                if pin.is_some() {
                    let feature=match &class {
                        Some((_,Some(_)))=>"task-lease",
                        Some(_)=>"loop/1",
                        None=>"bound-run",
                    };
                    if check_dispatch_support(&conn,feature).await.is_err(){
                        reject_run(&mut client_writer,anyhow!("Provider did not confirm {feature} support. Check access and update both devices. No action was sent.")).await?;
                        return Ok(crate::operations::Outcome::Failed);
                    }
                }

                // The directory or peer policy may have changed while dialing.
                // Never drop a revision and send a legacy Run on the same stream.
                let current = shared
                    .store
                    .read(|st| {
                        st.peers
                            .get(&peer.endpoint_id)
                            .is_some_and(PeerRecord::can_dial_outbound)
                            && st.action_pin(&target_name).is_ok_and(|now| now == pin)
                    })
                    .await;
                if !current {
                    reject_run(
                        &mut client_writer,
                        anyhow!("Provider or resource binding changed before dispatch"),
                    )
                    .await?;
                    return Ok(crate::operations::Outcome::Failed);
                }
                let build_req = (|| -> Result<PeerRequest> {
                    let operation = match operation_id {
                        Some(id) => id,
                        None => crate::operations::new_id()?,
                    };
                    let token = crate::provider::token(&ep_id, &peer.endpoint_id, &operation)?;
                    if let Some((class, lease)) = class {
                        let p = pin.context("Missing signed assignment")?;
                        if let Some(lease) = lease {
                            lease.check(
                                shared.transport.owner.as_ref(),
                                &ep_id,
                                &peer.endpoint_id,
                            )?;
                            Ok(PeerRequest::InvokeTask {
                                lease,
                                class,
                                target: target_name,
                                revision: p.revision,
                                generation: p.generation,
                                token,
                            })
                        } else {
                            Ok(PeerRequest::Invoke {
                                class,
                                target: target_name,
                                revision: p.revision,
                                generation: p.generation,
                                token,
                            })
                        }
                    } else if let Some(p) = pin {
                        Ok(PeerRequest::RunBound {
                            target: target_name,
                            args,
                            revision: p.revision,
                            token,
                        })
                    } else {
                        Ok(PeerRequest::Run {
                            target: target_name,
                            args,
                            token: Some(token),
                        })
                    }
                })();
                let request = match build_req {
                    Ok(req) => req,
                    Err(e) => {
                        reject_run(&mut client_writer, e).await?;
                        return Ok(crate::operations::Outcome::Failed);
                    }
                };
                write_json_line(&mut quic_send, &request).await?;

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
                                let _ =
                                    write_json_line(&mut quic_send, &RunClientMsg::Cancel).await;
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
                let mut observed = crate::operations::Outcome::Unknown;
                let mut stream_err: Option<String> = None;
                loop {
                    match read_json_line::<_, RunServerMsg>(&mut quic_reader).await {
                        Ok(Some(msg)) => {
                            if let RunServerMsg::Exit {
                                code,
                                timed_out,
                                pre_exec,
                                ref error,
                                ..
                            } = msg
                            {
                                saw_exit = true;
                                observed = if pre_exec {
                                    crate::operations::Outcome::Failed
                                } else if timed_out || error.is_some() {
                                    crate::operations::Outcome::Unknown
                                } else if code == 0 {
                                    crate::operations::Outcome::Succeeded
                                } else {
                                    crate::operations::Outcome::Failed
                                };
                            }
                            if write_json_line(&mut client_writer, &msg).await.is_err() {
                                if !saw_exit {
                                    observed = crate::operations::Outcome::Unknown;
                                }
                                saw_exit = true;
                                break;
                            }
                            if saw_exit {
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
                            pre_exec: false,
                            error: Some(err_msg),
                        },
                    )
                    .await;
                }
                c2r.abort();
                Ok(observed)
            }
        }
    }
    .await;

    if daemon_finalize {
        if let Some(ref id) = claimed_id {
            let final_state = match &run_result {
                Ok(outcome) => outcome.clone(),
                Err(_) => crate::operations::Outcome::Unknown,
            };
            let _ = shared.ops.finish_claimed(id, final_state).await;
        }
    }
    run_result.map(|_| ())
}

async fn handle_local_tunnel(
    shared: SharedDaemon,
    raw_target: String,
    cwd: Option<String>,
    no_scope: bool,
    client_reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    mut client_writer: tokio::net::unix::OwnedWriteHalf,
) -> Result<()> {
    let scope = match load_scope_for_cwd(cwd.as_deref(), no_scope).await {
        Ok(s) => s,
        Err(e) => {
            write_json_line(&mut client_writer, &DaemonReply::err(e.to_string())).await?;
            return Ok(());
        }
    };

    let ep_id = shared.transport.endpoint_id();
    let route = match resolve_route(&shared.store, &ep_id, &raw_target, scope.as_ref()).await {
        Ok(r) => r,
        Err(e) => {
            write_json_line(&mut client_writer, &DaemonReply::err(e.to_string())).await?;
            return Ok(());
        }
    };

    match route {
        ResolvedRoute::Local { target } => {
            let (hook_ctx, before_hooks, extension_snapshot) = shared
                .store
                .read(|st| {
                    let tname = target.name().to_string();
                    let before_hooks = matching_hooks(&st.hooks, HookStage::BeforeCall, &tname);
                    let extension_snapshot =
                        extension_snapshot_for_target(st, shared.store.data_dir(), &tname);
                    let ctx = HookContext {
                        peer_name: st.name.clone(),
                        peer_id: short_device_id(&ep_id),
                        remote: false,
                        target: tname,
                    };
                    (ctx, before_hooks, extension_snapshot)
                })
                .await;
            let mut shutdown_rx = shared.shutdown_tx.subscribe();
            let hook_env = if before_hooks.is_empty() {
                std::collections::BTreeMap::new()
            } else {
                let hook_res = tokio::select! {
                    res = run_before_call_hooks(&before_hooks, &hook_ctx, &[]) => Some(res),
                    _ = wait_true(&mut shutdown_rx) => None,
                };
                match hook_res {
                    Some(Ok(outcome)) => outcome.extra_env,
                    Some(Err(err)) => {
                        write_json_line(&mut client_writer, &DaemonReply::err(format!("{err:#}")))
                            .await?;
                        return Ok(());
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
            };

            if *shutdown_rx.borrow() {
                let _ = write_json_line(
                    &mut client_writer,
                    &DaemonReply::err("Daemon is shutting down."),
                )
                .await;
                return Ok(());
            }

            match target {
                Execution::Tcp { .. } | Execution::Unix { .. } => {
                    match TunnelSocket::connect(&target, &mut shutdown_rx).await {
                        Ok(Some(socket)) => {
                            write_json_line(
                                &mut client_writer,
                                &DaemonReply::ok(DaemonData::TunnelReady(TunnelReadyReply {
                                    ok: true,
                                })),
                            )
                            .await?;
                            socket
                                .bridge(client_reader, client_writer, shutdown_rx)
                                .await;
                        }
                        Err(error) => {
                            write_json_line(&mut client_writer, &DaemonReply::err(error)).await?;
                        }
                        Ok(None) => {
                            let _ = write_json_line(
                                &mut client_writer,
                                &DaemonReply::err("Daemon is shutting down."),
                            )
                            .await;
                        }
                    }
                }
                Execution::Pipe {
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
                    let ext_sandbox = extension_snapshot.as_ref().map(|(snap, digest)| {
                        (shared.store.data_dir(), snap.as_path(), digest.as_str())
                    });
                    match spawn_pipe_target(
                        &program,
                        &fixed_args,
                        cwd.as_deref(),
                        &env_allow,
                        &hook_env,
                        ext_sandbox,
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
                Execution::Cmd { name, .. } | Execution::Shell { name, .. } => {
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
                &PeerRequest::Tunnel {
                    target: target_name,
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

#[cfg(test)]
mod tunnel_tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};

    #[tokio::test]
    async fn cancellation_during_connect_discards_the_socket() {
        let (tx, mut rx) = watch::channel(false);
        let connecting = async {
            tx.send(true).unwrap();
            Ok(())
        };
        assert_eq!(connect_socket("test", connecting, &mut rx).await, Ok(None));

        let (tx, mut rx) = watch::channel(false);
        let stalled = async {
            tx.send(true).unwrap();
            std::future::pending::<std::io::Result<()>>().await
        };
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            connect_socket("test", stalled, &mut rx),
        )
        .await
        .unwrap();
        assert_eq!(result, Ok(None));
    }

    #[tokio::test]
    async fn socket_tunnels_forward_buffered_bytes_and_replies() {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let path = std::env::temp_dir().join(crate::operations::new_id().unwrap());
        let unix = UnixListener::bind(&path).unwrap();
        let targets = [
            Execution::Tcp {
                name: "tcp".into(),
                addr: tcp.local_addr().unwrap().to_string(),
                description: String::new(),
            },
            Execution::Unix {
                name: "unix".into(),
                path: path.to_str().unwrap().to_string(),
                description: String::new(),
            },
        ];
        for target in targets {
            let (_tx, mut rx) = watch::channel(false);
            let socket = TunnelSocket::connect(&target, &mut rx)
                .await
                .unwrap()
                .unwrap();
            let (mut caller, stream) = tokio::io::duplex(64);
            let (r, w) = tokio::io::split(stream);
            let mut reader = BufReader::new(r);
            caller.write_all(b"ping").await.unwrap();
            assert_eq!(reader.fill_buf().await.unwrap(), b"ping");
            let bridge = tokio::spawn(socket.bridge(reader, w, rx));
            tokio::time::timeout(Duration::from_secs(2), async {
                match target {
                    Execution::Tcp { .. } => reply(tcp.accept().await.unwrap().0).await,
                    Execution::Unix { .. } => reply(unix.accept().await.unwrap().0).await,
                    _ => unreachable!(),
                }
                let mut response = Vec::new();
                caller.read_to_end(&mut response).await.unwrap();
                assert_eq!(response, b"pong");
                caller.shutdown().await.unwrap();
                bridge.await.unwrap();
            })
            .await
            .unwrap();
        }
        std::fs::remove_file(path).unwrap();
    }

    async fn reply(mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin) {
        let mut request = [0; 4];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        stream.write_all(b"pong").await.unwrap();
    }
}
