// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Unified iroh QUIC peer transport: single-flight dialing, bidirectional connection reuse
// across NATs, bounded concurrency semaphores, and instant revocation/cancellation fan-out.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayUrl};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{watch, Mutex, OwnedSemaphorePermit, Semaphore};

use crate::protocol::LOOP_PIPE_ALPN;

pub const MAX_INBOUND_CONNS: usize = 128;
pub const MAX_UNKNOWN_INBOUND_CONNS: usize = 24;
pub const MAX_PENDING_HANDSHAKES: usize = 32;
pub const MAX_INBOUND_STREAMS: usize = 256;
pub const MAX_CONCURRENT_RUNS: usize = 32;
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(12);
pub const UNKNOWN_PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
pub const TUNNEL_SETUP_TIMEOUT: Duration = Duration::from_secs(125);

type CancellationMap = HashMap<EndpointId, HashMap<String, watch::Sender<bool>>>;

pub struct PeerTransport {
    pub(crate) owner: Option<crate::owner::Certificate>,
    pub(crate) signer: Option<iroh::SecretKey>,
    endpoint: Endpoint,
    /// Unified live connection table (both inbound and outbound) per peer EndpointId.
    /// Reusing live connections works across asymmetric NATs and ensures `revoke` closes 100% of them.
    conns: Mutex<HashMap<EndpointId, Vec<iroh::endpoint::Connection>>>,
    /// Per-peer single-flight dial lock preventing parallel cold-dial connection leaks.
    dial_locks: Mutex<HashMap<EndpointId, Arc<Mutex<()>>>>,
    /// A grant can end while other work continues over the same connection.
    peer_cancels: Mutex<CancellationMap>,
    /// Monotonic per-peer revocation counter preventing an in-flight dial from registering
    /// a socket if `loop revoke` ran while `endpoint.connect` was awaiting.
    revoke_epochs: Mutex<HashMap<EndpointId, u64>>,
    inbound_conn_sem: Arc<Semaphore>,
    unknown_conn_sem: Arc<Semaphore>,
    handshake_sem: Arc<Semaphore>,
    pub(crate) map_slots: Semaphore,
    inbound_stream_sem: Arc<Semaphore>,
    run_sem: Arc<Semaphore>,
}

impl PeerTransport {
    pub fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            owner: None,
            signer: None,
            conns: Mutex::new(HashMap::new()),
            dial_locks: Mutex::new(HashMap::new()),
            peer_cancels: Mutex::new(HashMap::new()),
            revoke_epochs: Mutex::new(HashMap::new()),
            inbound_conn_sem: Arc::new(Semaphore::new(MAX_INBOUND_CONNS)),
            unknown_conn_sem: Arc::new(Semaphore::new(MAX_UNKNOWN_INBOUND_CONNS)),
            handshake_sem: Arc::new(Semaphore::new(MAX_PENDING_HANDSHAKES)),
            map_slots: Semaphore::new(MAX_INBOUND_CONNS),
            inbound_stream_sem: Arc::new(Semaphore::new(MAX_INBOUND_STREAMS)),
            run_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_RUNS)),
        }
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn endpoint_id(&self) -> String {
        self.endpoint.id().to_string()
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Result<iroh::Signature> {
        let key = self
            .signer
            .as_ref()
            .context("Daemon signing key unavailable")?;
        Ok(key.sign(message))
    }

    pub fn try_acquire_inbound_conn(&self) -> Option<OwnedSemaphorePermit> {
        self.inbound_conn_sem.clone().try_acquire_owned().ok()
    }

    pub fn try_acquire_unknown_conn(&self) -> Option<OwnedSemaphorePermit> {
        self.unknown_conn_sem.clone().try_acquire_owned().ok()
    }

    pub fn try_acquire_handshake(&self) -> Option<OwnedSemaphorePermit> {
        self.handshake_sem.clone().try_acquire_owned().ok()
    }

    pub fn try_acquire_inbound_stream(&self) -> Option<OwnedSemaphorePermit> {
        self.inbound_stream_sem.clone().try_acquire_owned().ok()
    }

    pub fn try_acquire_run(&self) -> Option<OwnedSemaphorePermit> {
        self.run_sem.clone().try_acquire_owned().ok()
    }

    pub async fn peer_revoke_epoch(&self, remote_ep: EndpointId) -> u64 {
        self.revoke_epochs
            .lock()
            .await
            .get(&remote_ep)
            .copied()
            .unwrap_or(0)
    }

    pub fn collect_self_addrs(&self) -> (Vec<String>, Option<String>) {
        let ep_addr = self.endpoint.addr();
        let mut addrs: Vec<String> = Vec::new();
        for ip in ep_addr.ip_addrs() {
            let s = ip.to_string();
            if !addrs.contains(&s) {
                addrs.push(s);
            }
        }
        for sock in self.endpoint.bound_sockets() {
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

    /// Snapshot known peers only. Never dial a peer just to refresh the dashboard.
    pub(crate) async fn link_samples(
        &self,
        peers: &[crate::protocol::PeerSummary],
    ) -> Vec<crate::protocol::LinkSample> {
        let connections: Vec<_> = {
            let map = self.conns.lock().await;
            peers
                .iter()
                .filter_map(|p| p.endpoint_id.parse::<EndpointId>().ok())
                .filter_map(|id| map.get(&id))
                .flatten()
                .cloned()
                .collect()
        };
        connections
            .into_iter()
            .filter(|c| c.close_reason().is_none())
            .map(|c| {
                let stats = c.stats();
                let paths = c.paths();
                let path = paths.iter().find(|p| p.is_selected());
                crate::protocol::LinkSample {
                    endpoint_id: c.remote_id().to_string(),
                    connection: c.stable_id(),
                    received: stats.udp_rx.bytes,
                    sent: stats.udp_tx.bytes,
                    rtt_us: path.as_ref().map(|p| p.rtt().as_micros() as u64),
                    relay: path.map(|p| p.is_relay()),
                }
            })
            .collect()
    }

    /// Registers a live connection (inbound or outbound) for reuse and revocation tracking.
    pub async fn register_conn(&self, conn: &iroh::endpoint::Connection) {
        let remote_ep = conn.remote_id();
        let mut map = self.conns.lock().await;
        let list = map.entry(remote_ep).or_default();
        list.retain(|c| c.close_reason().is_none() && c.stable_id() != conn.stable_id());
        list.push(conn.clone());
    }

    /// Removes a closed connection from the tracking table.
    pub async fn unregister_conn(&self, remote_ep: EndpointId, stable_id: usize) {
        let mut map = self.conns.lock().await;
        if let Some(list) = map.get_mut(&remote_ep) {
            list.retain(|c| c.close_reason().is_none() && c.stable_id() != stable_id);
            if list.is_empty() {
                map.remove(&remote_ep);
            }
        }
    }

    /// Returns a live connection to `endpoint_id`, reusing any open inbound or outbound QUIC
    /// connection first and deduplicating parallel cold dials with a per-peer lock.
    /// Returns `(connection, is_newly_dialed)`.
    pub async fn get_or_connect_peer(
        &self,
        endpoint_id: &str,
        addrs: &[String],
        relay_url: Option<&str>,
    ) -> Result<(iroh::endpoint::Connection, bool)> {
        if let Some(cert) = &self.owner {
            cert.admit(endpoint_id)?;
        }
        let target_id = EndpointId::from_str(endpoint_id).context("Invalid peer EndpointId")?;
        if let Some(existing) = self.find_live_conn(target_id).await {
            return Ok((existing, false));
        }

        let dial_lock = {
            let mut locks = self.dial_locks.lock().await;
            locks
                .entry(target_id)
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _dial_guard = dial_lock.lock().await;

        // Re-check after acquiring the per-peer dial lock.
        if let Some(existing) = self.find_live_conn(target_id).await {
            return Ok((existing, false));
        }

        Ok((self.dial_peer(endpoint_id, addrs, relay_url).await?, true))
    }

    // A cached QUIC connection can still accept streams after its remote
    // process crashed. Redial for read-only status without closing other work.
    pub(crate) async fn dial_peer(
        &self,
        endpoint_id: &str,
        addrs: &[String],
        relay_url: Option<&str>,
    ) -> Result<iroh::endpoint::Connection> {
        if let Some(cert) = &self.owner {
            cert.admit(endpoint_id)?;
        }
        let target_id = EndpointId::from_str(endpoint_id)?;
        let epoch_before = self.peer_revoke_epoch(target_id).await;

        let addr = build_peer_endpoint_addr(endpoint_id, addrs, relay_url)?;
        let conn = tokio::time::timeout(DIAL_TIMEOUT, self.endpoint.connect(addr, LOOP_PIPE_ALPN))
            .await
            .context("Timed out connecting to peer over QUIC")?
            .context("Failed to connect to peer over QUIC")?;

        let epoch_after = self.peer_revoke_epoch(target_id).await;
        if epoch_after != epoch_before {
            conn.close(403u32.into(), b"peer revoked");
            return Err(anyhow!("Peer was revoked while dialing"));
        }

        self.register_conn(&conn).await;
        Ok(conn)
    }

    async fn find_live_conn(&self, target_id: EndpointId) -> Option<iroh::endpoint::Connection> {
        let mut map = self.conns.lock().await;
        let list = map.get_mut(&target_id)?;
        list.retain(|c| c.close_reason().is_none());
        let found = list.last().cloned();
        if list.is_empty() {
            map.remove(&target_id);
        }
        found
    }

    /// Opens a bidirectional QUIC stream to `endpoint_id`, retrying once on a stale connection.
    /// Returns `(connection, send, recv, is_newly_dialed)`.
    pub async fn open_peer_stream(
        &self,
        endpoint_id: &str,
        addrs: &[String],
        relay_url: Option<&str>,
    ) -> Result<(
        iroh::endpoint::Connection,
        iroh::endpoint::SendStream,
        iroh::endpoint::RecvStream,
        bool,
    )> {
        let target_id = EndpointId::from_str(endpoint_id).context("Invalid peer EndpointId")?;
        let (conn, is_new) = self
            .get_or_connect_peer(endpoint_id, addrs, relay_url)
            .await?;
        match conn.open_bi().await {
            Ok((send, recv)) => Ok((conn, send, recv, is_new)),
            Err(_) => {
                self.unregister_conn(target_id, conn.stable_id()).await;
                let (fresh, fresh_is_new) = self
                    .get_or_connect_peer(endpoint_id, addrs, relay_url)
                    .await?;
                let (send, recv) = fresh
                    .open_bi()
                    .await
                    .context("Failed to open QUIC stream")?;
                Ok((fresh, send, recv, fresh_is_new))
            }
        }
    }

    /// Returns a watch receiver that fires `true` immediately if `remote_ep` is revoked.
    pub async fn subscribe_peer_cancel(&self, remote_ep: EndpointId) -> watch::Receiver<bool> {
        self.subscribe_action(remote_ep, "").await
    }

    pub(crate) async fn subscribe_action(
        &self,
        peer: EndpointId,
        target: &str,
    ) -> watch::Receiver<bool> {
        let mut map = self.peer_cancels.lock().await;
        let calls = map.entry(peer).or_default();
        calls.retain(|_, tx| tx.receiver_count() != 0);
        calls
            .entry(target.to_owned())
            .or_insert_with(|| watch::channel(false).0)
            .subscribe()
    }

    pub(crate) async fn cancel_action(&self, endpoint: &str, target: &str) {
        let Ok(peer) = EndpointId::from_str(endpoint) else {
            return;
        };
        let mut map = self.peer_cancels.lock().await;
        if let Some(calls) = map.get_mut(&peer) {
            if let Some(tx) = calls.remove(target) {
                let _ = tx.send(true);
            }
            if calls.is_empty() {
                map.remove(&peer);
            }
        }
    }

    /// Closes all inbound and outbound QUIC connections for `endpoint_id` AND signals all
    /// in-flight commands from that peer to terminate their process groups immediately.
    pub async fn disconnect_peer_immediately(&self, endpoint_id: &str) {
        let Ok(id) = EndpointId::from_str(endpoint_id) else {
            return;
        };
        {
            let mut epochs = self.revoke_epochs.lock().await;
            let entry = epochs.entry(id).or_insert(0);
            *entry = entry.wrapping_add(1);
        }
        if let Some(calls) = self.peer_cancels.lock().await.remove(&id) {
            for tx in calls.into_values() {
                let _ = tx.send(true);
            }
        }
        if let Some(conns) = self.conns.lock().await.remove(&id) {
            for c in conns {
                c.close(403u32.into(), b"peer revoked");
            }
        }
        self.dial_locks.lock().await.remove(&id);
    }

    pub async fn close(&self) {
        let all_cancels: Vec<watch::Sender<bool>> = self
            .peer_cancels
            .lock()
            .await
            .drain()
            .flat_map(|(_, calls)| calls.into_values())
            .collect();
        for tx in all_cancels {
            let _ = tx.send(true);
        }
        self.endpoint.close().await;
    }
}

pub fn build_peer_endpoint_addr(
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

/// Validates a peer EndpointId string early.
pub fn parse_endpoint_id(raw: &str) -> Result<EndpointId> {
    EndpointId::from_str(raw.trim()).map_err(|e| anyhow!("Invalid EndpointId \"{raw}\": {e}"))
}

/// Copies bytes bidirectionally between a buffered reader/writer pair and a raw peer reader/writer pair.
/// Aborts both directions immediately if `cancel_rx` fires (revocation, QUIC close, or shutdown)
/// so half-open local TCP/Unix sockets cannot leak.
pub async fn bridge_buffered<R1, W1, R2, W2>(
    a_reader: BufReader<R1>,
    mut a_write: W1,
    mut b_read: R2,
    mut b_write: W2,
    mut cancel_rx: watch::Receiver<bool>,
) where
    R1: AsyncRead + Unpin + Send + 'static,
    W1: AsyncWrite + Unpin + Send + 'static,
    R2: AsyncRead + Unpin + Send + 'static,
    W2: AsyncWrite + Unpin + Send + 'static,
{
    if *cancel_rx.borrow() {
        return;
    }
    let leftover = a_reader.buffer().to_vec();
    let mut a_read = a_reader.into_inner();
    let mut a2b = tokio::spawn(async move {
        if !leftover.is_empty() && b_write.write_all(&leftover).await.is_err() {
            return;
        }
        let _ = tokio::io::copy(&mut a_read, &mut b_write).await;
        let _ = b_write.shutdown().await;
    });
    let mut b2a = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut b_read, &mut a_write).await;
        let _ = a_write.shutdown().await;
    });
    tokio::select! {
        _ = async { let _ = tokio::join!(&mut a2b, &mut b2a); } => {}
        _ = wait_bridge_cancel(&mut cancel_rx) => {
            a2b.abort();
            b2a.abort();
        }
    }
}

async fn wait_bridge_cancel(rx: &mut watch::Receiver<bool>) {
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
