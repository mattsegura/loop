// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Bounded JSON-line wire protocol for both peer-to-peer QUIC streams (`loop-pipe/1`)
// and the local `0600` Unix control socket (`loop.sock`).

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::state::{HookRecord, PeerStatus};
use crate::whitelist::ResolvedScope;

pub const LOOP_PIPE_ALPN: &[u8] = b"loop-pipe/1";
pub const MAX_FRAME_BYTES: usize = 1024 * 1024; // 1 MiB per JSON control line

pub fn b64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(s)
        .context("Invalid base64 payload in stream frame")
}

/// Reads a single newline-delimited JSON frame with a hard byte cap (prevents OOM DoS).
/// Skips blank lines cleanly and returns `Ok(None)` only on genuine EOF.
pub async fn read_json_line<R, T>(reader: &mut R) -> Result<Option<T>>
where
    R: AsyncBufRead + Unpin,
    T: DeserializeOwned,
{
    const MAX_CONSECUTIVE_BLANK_LINES: usize = 64;
    let mut blank_lines = 0usize;
    loop {
        let mut buf = Vec::with_capacity(256);
        let mut saw_newline = false;
        loop {
            let available = reader.fill_buf().await?;
            if available.is_empty() {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            if let Some(nl) = available.iter().position(|&b| b == b'\n') {
                if buf.len() + nl > MAX_FRAME_BYTES {
                    return Err(anyhow!("Frame exceeds {MAX_FRAME_BYTES} byte limit"));
                }
                buf.extend_from_slice(&available[..nl]);
                reader.consume(nl + 1);
                saw_newline = true;
                break;
            }
            if buf.len() + available.len() > MAX_FRAME_BYTES {
                return Err(anyhow!("Frame exceeds {MAX_FRAME_BYTES} byte limit"));
            }
            buf.extend_from_slice(available);
            let len = available.len();
            reader.consume(len);
        }
        let line = std::str::from_utf8(&buf).context("Frame is not valid UTF-8")?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if saw_newline {
                blank_lines += 1;
                if blank_lines > MAX_CONSECUTIVE_BLANK_LINES {
                    return Err(anyhow!("Too many consecutive blank lines in frame stream"));
                }
                continue;
            }
            return Ok(None);
        }
        let value = serde_json::from_str(trimmed).context("Invalid JSON frame")?;
        return Ok(Some(value));
    }
}

pub async fn write_json_line<W, T>(writer: &mut W, value: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(anyhow!(
            "Outbound frame exceeds {MAX_FRAME_BYTES} byte limit"
        ));
    }
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

// Pages carry the exact bytes of one visibility-filtered snapshot. An old
// reader sees an incompatible frame, never a plausible partial directory.
pub const MAP_PAGE_BYTES: usize = 512 * 1024;
pub const MAX_MAP_BYTES: usize = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct MapPage {
    map_revision: String,
    index: usize,
    last: bool,
    bytes: String,
}

pub(crate) async fn write_map<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    reply: &T,
) -> Result<()> {
    let mut raw = serde_json::to_vec(reply)?;
    if raw.len() <= MAX_FRAME_BYTES {
        raw.push(b'\n');
        writer.write_all(&raw).await?;
        writer.flush().await?;
        return Ok(());
    }
    anyhow::ensure!(raw.len() <= MAX_MAP_BYTES, "Map exceeds 64 MiB");
    let revision = crate::identity::sha256_hex(&raw);
    let chunks = raw.chunks(MAP_PAGE_BYTES);
    let count = chunks.len();
    for (index, chunk) in chunks.enumerate() {
        write_json_line(
            writer,
            &MapPage {
                map_revision: revision.clone(),
                index,
                last: index + 1 == count,
                bytes: b64_encode(chunk),
            },
        )
        .await?;
    }
    Ok(())
}

pub(crate) async fn read_map<R: AsyncBufRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<Option<T>> {
    let Some(first) = read_json_line::<_, serde_json::Value>(reader).await? else {
        return Ok(None);
    };
    if first.get("mapRevision").is_none() {
        return Ok(Some(serde_json::from_value(first)?));
    }
    let mut page: MapPage = serde_json::from_value(first)?;
    let revision = page.map_revision.clone();
    anyhow::ensure!(revision.len() == 64, "Invalid map revision");
    let mut raw = Vec::new();
    loop {
        anyhow::ensure!(
            page.index == raw.len() / MAP_PAGE_BYTES && page.map_revision == revision,
            "Inconsistent map pages"
        );
        let bytes = b64_decode(&page.bytes)?;
        anyhow::ensure!(
            (1..=MAP_PAGE_BYTES).contains(&bytes.len())
                && (page.last || bytes.len() == MAP_PAGE_BYTES)
                && raw.len() + bytes.len() <= MAX_MAP_BYTES,
            "Invalid map page size"
        );
        raw.extend_from_slice(&bytes);
        if page.last {
            anyhow::ensure!(
                crate::identity::sha256_hex(&raw) == revision,
                "Map digest mismatch"
            );
            return Ok(Some(serde_json::from_slice(&raw)?));
        }
        anyhow::ensure!(raw.len() < MAX_MAP_BYTES, "Map exceeds 64 MiB");
        page = read_json_line(reader)
            .await?
            .context("Incomplete map snapshot")?;
    }
}

/* ---------- Peer-to-Peer Wire Messages (over iroh QUIC) ---------- */

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetSummary {
    #[serde(default)]
    pub capability: crate::capability::Metadata,
    pub name: String,
    pub kind: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_subcommands: Vec<String>,
    #[serde(default)]
    pub allow_args: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_mode: Option<crate::capability::ShareMode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PeerRequest {
    Requests {
        query: crate::requests::Query,
    },
    /// Read-only preflight on the same authenticated connection as dispatch.
    Capabilities,
    TaskQuote {
        target: String,
        class: String,
        deadline: u64,
        token: String,
        input_commitment: String,
    },
    InvokeTask {
        lease: crate::task::Lease,
        class: String,
        target: String,
        revision: u64,
        generation: String,
        token: String,
    },
    // A distinct operation prevents older providers ignoring a class constraint.
    Invoke {
        class: String,
        target: String,
        revision: u64,
        generation: String,
        token: String,
    },
    CancelBound {
        token: String,
    },
    Receipt {
        token: String,
    },
    // A legacy host must reject a bound invocation, never silently ignore the revision.
    RunBound {
        target: String,
        args: Vec<String>,
        revision: u64,
        token: String,
    },
    Delegate {
        recipient: String,
        target: String,
        uses: u32,
        ttl_secs: Option<u64>,
    },
    NetworkDeparture {
        generation: String,
    },
    NetworkRemoved {
        generation: String,
        revision: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        roster: Option<crate::network::SignedRoster>,
    },
    NetworkJoin {
        code: String,
        contact: crate::network::Contact,
    },
    NetworkSync {
        roster: crate::network::SignedRoster,
        contact: crate::network::Contact,
    },
    Join {
        code: String,
        name: String,
        #[serde(default)]
        addrs: Vec<String>,
        #[serde(default)]
        relay_url: Option<String>,
    },
    Map,
    Run {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
        target: String,
        #[serde(default)]
        args: Vec<String>,
    },
    Tunnel {
        target: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[allow(clippy::enum_variant_names)]
pub enum PeerResponse {
    Requests {
        result: Result<serde_json::Value, String>,
    },
    Capabilities {
        build: BuildInfo,
    },
    TaskQuote {
        lease: Option<crate::task::Lease>,
    },
    Receipt {
        record: Option<crate::provider::CallReceipt>,
    },
    Delegated {
        result: Result<crate::state::Grant, String>,
    },
    RemovalAck,
    NetworkReply {
        result: Result<crate::network::SignedRoster, String>,
    },
    JoinReply {
        ok: bool,
        #[serde(default)]
        status: String,
        #[serde(default)]
        host_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    MapReply {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        build: Option<BuildInfo>,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access: Option<PeerStatus>,
        #[serde(default)]
        machine: String,
        #[serde(default)]
        targets: Vec<TargetSummary>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    TunnelReply {
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunClientMsg {
    Stdin { data: String },
    Eof,
    Cancel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunServerMsg {
    Stdout {
        data: String,
    },
    Stderr {
        data: String,
    },
    Exit {
        code: i32,
        #[serde(default)]
        timed_out: bool,
        #[serde(default)]
        truncated: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        pre_exec: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

/* ---------- Local Unix Control Socket RPC (`loop.sock`) ---------- */

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum DaemonRequest {
    Outbox {
        action: crate::outbox::Action,
    },
    // A distinct command keeps older daemons from silently ignoring the pin.
    PinnedRequests {
        expected_endpoint: String,
        action: crate::requests::Action,
    },
    Requests {
        action: crate::requests::Action,
    },
    Profile,
    Invoke {
        request: Box<crate::contract::Invocation>,
    },
    Extension {
        action: crate::extensions::Action,
    },
    Delegate {
        recipient: String,
        from: String,
        uses: u32,
        ttl_secs: Option<u64>,
        cwd: Option<String>,
    },
    Management {
        action: crate::management::Action,
    },
    Control {
        action: crate::operations::Action,
    },
    Network {
        action: crate::network::Action,
    },
    Status,
    Shutdown,
    Invite {
        ttl_hours: u64,
        max_uses: u32,
        auto_allow: bool,
    },
    Join {
        ticket: String,
        #[serde(default)]
        name: Option<String>,
    },
    Peers {
        #[serde(default, skip_serializing_if = "is_false")]
        metrics: bool,
    },
    // An old daemon must reject the request instead of ignoring new limits.
    #[serde(rename = "grant", alias = "allow")]
    Allow {
        // Optional precondition from the local owner CLI. MCP sets this inside
        // the daemon when it builds the owner's approval preview.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reviewed_epoch: Option<u64>,
        #[serde(default)]
        delegatable: bool,
        #[serde(default)]
        keep: bool,
        #[serde(default)]
        ttl_secs: Option<u64>,
        #[serde(default)]
        max_uses: Option<u32>,
        #[serde(default)]
        approval_required: bool,
        peer: String,
        #[serde(default)]
        only: Option<Vec<String>>,
        #[serde(default)]
        all: bool,
    },
    Revoke {
        peer: String,
    },
    ExposeCmd {
        name: String,
        program: String,
        fixed_args: Vec<String>,
        allow_args: bool,
        allowed_subcommands: Vec<String>,
        cwd: Option<String>,
        env_allow: Vec<String>,
        timeout_secs: u64,
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        share_mode: Option<crate::capability::ShareMode>,
    },
    ExposeTcp {
        name: String,
        addr: String,
        allow_non_loopback: bool,
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        share_mode: Option<crate::capability::ShareMode>,
    },
    ExposeUnix {
        name: String,
        path: String,
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        share_mode: Option<crate::capability::ShareMode>,
    },
    ExposePipe {
        name: String,
        program: String,
        fixed_args: Vec<String>,
        cwd: Option<String>,
        env_allow: Vec<String>,
        description: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        share_mode: Option<crate::capability::ShareMode>,
    },
    ExposeShell {
        name: String,
        cwd: Option<String>,
        timeout_secs: u64,
        description: String,
    },
    Unexpose {
        name: String,
    },
    Targets,
    HookAdd {
        name: String,
        stage: String,
        program: String,
        fixed_args: Vec<String>,
        target_pattern: Option<String>,
        timeout_secs: u64,
    },
    HookList,
    HookRemove {
        name: String,
    },
    HookSetEnabled {
        name: String,
        enabled: bool,
    },
    Map {
        #[serde(default)]
        query: Option<String>,
        #[serde(default)]
        peer: Option<String>,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        no_scope: bool,
    },
    Run {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
        target: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        no_scope: bool,
    },
    CheckTunnel {
        target: String,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        no_scope: bool,
    },
    Tunnel {
        target: String,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        no_scope: bool,
    },
}

/// Optional on the wire so an old peer can still serve basic discovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildInfo {
    pub version: String,
    pub protocol: u16,
    pub features: Vec<String>,
}
impl BuildInfo {
    pub fn supports(&self, feature: &str) -> bool {
        self.protocol == 1 && self.features.iter().any(|f| f == feature)
    }
    pub fn current() -> Self {
        Self {
            version: crate::VERSION.into(),
            protocol: 1,
            features: [
                "bounded-grants",
                "requests-v1",
                "receipts",
                "bound-run",
                "loop/1",
                "task-lease",
            ]
            .map(String::from)
            .to_vec(),
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantInfo {
    pub remaining: Option<u32>,
    pub expires_at: Option<u64>,
    pub approval_required: bool,
}
impl GrantInfo {
    pub fn label(&self) -> String {
        let mut text = if self
            .expires_at
            .is_some_and(|t| t <= crate::identity::now_unix_secs())
        {
            "Expired".into()
        } else {
            match self.remaining {
                Some(0) => "Exhausted".into(),
                Some(1) => "1 use left".into(),
                Some(n) => format!("{n} uses left"),
                None => "Unlimited uses".into(),
            }
        };
        if let Some(at) = self
            .expires_at
            .and_then(|t| i64::try_from(t).ok())
            .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
        {
            text.push_str(&format!(
                " · until {}",
                at.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M %Z")
            ));
        }
        if self.approval_required {
            text.push_str(" · approval required");
        }
        text
    }
}
/* ---------- Strongly Typed Local RPC Replies ---------- */

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusReply {
    #[serde(default)]
    pub build: Option<BuildInfo>,
    pub ok: bool,
    pub name: String,
    pub device_id: String,
    pub endpoint_id: String,
    pub addrs: Vec<String>,
    pub relay_url: Option<String>,
    pub data_dir: String,
    pub socket: String,
    pub peer_count: usize,
    pub allowed_peers: usize,
    pub target_count: usize,
    pub hook_count: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub already_running: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShutdownReply {
    pub ok: bool,
    pub stopped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteReply {
    pub ok: bool,
    pub ticket: String,
    pub expires_at: u64,
    pub max_uses: u32,
    pub auto_allow: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_link: Option<String>,
    pub join_command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JoinReplyData {
    pub ok: bool,
    pub host_name: String,
    pub host_endpoint_id: String,
    pub host_device_id: String,
    pub host_approval_status: String,
    pub my_device_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerSummary {
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub grant_details: std::collections::BTreeMap<String, GrantInfo>,
    #[serde(default)]
    pub loop_side: crate::network::LoopSide,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_source: Option<String>,
    pub name: String,
    pub device_id: String,
    pub endpoint_id: String,
    pub status: PeerStatus,
    pub outbound: bool,
    pub allow_targets: Option<Vec<String>>,
    pub full_access: bool,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeersReply {
    pub ok: bool,
    pub peers: Vec<PeerSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Vec<LinkSample>>,
}

/// Local-only transport counters. Each connection has its own counter lifetime.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkSample {
    pub endpoint_id: String,
    pub connection: usize,
    pub received: u64,
    pub sent: u64,
    pub rtt_us: Option<u64>,
    pub relay: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AllowReply {
    pub ok: bool,
    pub peer: PeerSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeReply {
    pub ok: bool,
    pub revoked: bool,
    pub device_id: String,
    pub endpoint_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetReply {
    pub ok: bool,
    pub target: TargetSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetsReply {
    #[serde(default)]
    pub state_revision: Option<u64>,
    pub ok: bool,
    pub targets: Vec<TargetSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemovedReply {
    pub ok: bool,
    pub removed: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HookReply {
    pub ok: bool,
    pub hook: HookRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HooksReply {
    pub ok: bool,
    pub hooks: Vec<HookRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MapMachine {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<BuildInfo>,
    #[serde(default)]
    pub loop_side: crate::network::LoopSide,
    pub name: String,
    pub device_id: String,
    pub location: String,
    pub online: bool,
    #[serde(default)]
    pub availability: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MapTargetEntry {
    /// Missing on legacy providers. Never infer personal sharing from the kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_mode: Option<crate::capability::ShareMode>,
    /// Provided by our verified directory, never by a remote target description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default)]
    pub capability: crate::capability::Metadata,
    #[serde(default)]
    pub trust_tier: crate::capability::TrustTier,
    pub target: String,
    pub machine: String,
    pub location: String,
    pub name: String,
    pub kind: String,
    pub summary: String,
    pub allow_args: bool,
    pub allowed_subcommands: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MapReplyData {
    pub ok: bool,
    pub machines: Vec<MapMachine>,
    pub targets: Vec<MapTargetEntry>,
    pub scope: Option<ResolvedScope>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelReadyReply {
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "replyType", rename_all = "snake_case")]
pub enum DaemonData {
    Report { report: serde_json::Value },
    Network(crate::network::Status),
    Status(StatusReply),
    Shutdown(ShutdownReply),
    Invite(InviteReply),
    Join(JoinReplyData),
    Peers(PeersReply),
    Allow(AllowReply),
    Revoke(RevokeReply),
    Target(TargetReply),
    Targets(TargetsReply),
    Removed(RemovedReply),
    Hook(HookReply),
    Hooks(HooksReply),
    Map(MapReplyData),
    TunnelReady(TunnelReadyReply),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonReply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<DaemonData>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl DaemonReply {
    pub fn ok(data: DaemonData) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(msg.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    #[tokio::test]
    async fn read_json_line_skips_blank_lines_and_enforces_cap() {
        let input = b"\n  \n{\"op\":\"map\"}\n";
        let mut reader = BufReader::new(&input[..]);
        let req: Option<PeerRequest> = read_json_line(&mut reader).await.unwrap();
        assert!(matches!(req, Some(PeerRequest::Map)));
        let eof: Option<PeerRequest> = read_json_line(&mut reader).await.unwrap();
        assert!(eof.is_none());

        let huge = vec![b'a'; MAX_FRAME_BYTES + 16];
        let mut huge_reader = BufReader::new(&huge[..]);
        let err = read_json_line::<_, PeerRequest>(&mut huge_reader).await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn map_pages_preserve_snapshot_and_reject_corruption() {
        let expected = serde_json::json!({"targets": ["🐙".repeat(MAX_FRAME_BYTES / 4)]});
        let mut wire = Vec::new();
        write_map(&mut wire, &expected).await.unwrap();
        let pages: Vec<_> = wire.split_inclusive(|&b| b == b'\n').collect();
        assert_eq!(pages.len(), 3);
        assert!(pages.iter().all(|p| p.len() <= MAX_FRAME_BYTES + 1));
        let got = read_map::<_, serde_json::Value>(&mut &wire[..])
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, expected);
        let mut corrupt: MapPage = serde_json::from_slice(pages[2]).unwrap();
        corrupt.bytes = b64_encode(b"corrupt");
        let mut wrong = [pages[0], pages[1]].concat();
        write_json_line(&mut wrong, &corrupt).await.unwrap();
        for incomplete in [
            wrong,
            pages[0].to_vec(),
            [pages[0], pages[0]].concat(),
            [pages[1], pages[0]].concat(),
        ] {
            assert!(read_map::<_, serde_json::Value>(&mut &incomplete[..])
                .await
                .is_err());
        }
        let mut small = Vec::new();
        write_map(&mut small, &serde_json::json!({"ok":true}))
            .await
            .unwrap();
        assert_eq!(small, b"{\"ok\":true}\n");
    }

    #[tokio::test]
    async fn typed_daemon_reply_round_trip() {
        let reply = DaemonReply::ok(DaemonData::Shutdown(ShutdownReply {
            ok: true,
            stopped: true,
        }));
        let mut buf = Vec::new();
        write_json_line(&mut buf, &reply).await.unwrap();
        let mut reader = BufReader::new(&buf[..]);
        let decoded: DaemonReply = read_json_line(&mut reader).await.unwrap().unwrap();
        assert!(decoded.ok);
        assert!(matches!(
            decoded.data,
            Some(DaemonData::Shutdown(ShutdownReply { stopped: true, .. }))
        ));
    }
}
