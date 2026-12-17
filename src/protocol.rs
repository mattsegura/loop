// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Bounded JSON-line wire protocol for both peer-to-peer QUIC streams (`loop-pipe/1`)
// and the local `0600` Unix control socket (`loop.sock`).

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::state::PeerStatus;

pub const LOOP_PIPE_ALPN: &[u8] = b"loop-pipe/1";
pub const MAX_FRAME_BYTES: usize = 1024 * 1024; // 1 MiB per JSON control line
pub const MAX_MCP_FRAME_BYTES: usize = 8 * 1024 * 1024; // 8 MiB per MCP tool response line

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
    read_json_line_capped(reader, MAX_FRAME_BYTES).await
}

/// Reads a single newline-delimited JSON frame up to `max_bytes`.
pub async fn read_json_line_capped<R, T>(reader: &mut R, max_bytes: usize) -> Result<Option<T>>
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
                if buf.len() + nl > max_bytes {
                    return Err(anyhow!("Frame exceeds {max_bytes} byte limit"));
                }
                buf.extend_from_slice(&available[..nl]);
                reader.consume(nl + 1);
                saw_newline = true;
                break;
            }
            if buf.len() + available.len() > max_bytes {
                return Err(anyhow!("Frame exceeds {max_bytes} byte limit"));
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
    write_json_line_capped(writer, value, MAX_FRAME_BYTES).await
}

pub async fn write_json_line_capped<W, T>(writer: &mut W, value: &T, max_bytes: usize) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut bytes = serde_json::to_vec(value)?;
    if bytes.len() > max_bytes {
        return Err(anyhow!(
            "Outbound frame exceeds {max_bytes} byte limit"
        ));
    }
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/* ---------- Peer-to-Peer Wire Messages (over iroh QUIC) ---------- */

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySize {
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetSummary {
    pub name: String,
    pub kind: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub instructions: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_subcommands: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_tools: Vec<String>,
    #[serde(default)]
    pub allow_args: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ephemeral: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PeerRequest {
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
    // Distinct wire operations fail closed if an older host does not enforce kind.
    RunCommand {
        target: String,
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        envelope_json: Option<String>,
    },
    OpenMcp {
        target: String,
    },
    OpenService {
        target: String,
    },
    Run {
        target: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pty: Option<PtySize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        envelope_json: Option<String>,
    },
    Tunnel {
        target: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[allow(clippy::enum_variant_names)]
pub enum PeerResponse {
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
    Resize { cols: u16, rows: u16 },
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
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

/* ---------- Local Unix Control Socket RPC (`loop.sock`) ---------- */

pub const RECEIPT_CAPABILITY: &str = "operation_receipts_v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptAction {
    Status,
    Reserve,
    Complete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptOutcome {
    Succeeded,
    Failed,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptRequest {
    pub action: ReceiptAction,
    pub caller_scope: String,
    pub operation_id: String,
    pub target: String,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ReceiptOutcome>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum DaemonRequest {
    Control(ReceiptRequest),
    Network {
        action: crate::network::Action,
    },
    Status,
    Shutdown,
    Invite {
        #[serde(default)]
        ttl_secs: Option<u64>,
        max_uses: u32,
        auto_allow: bool,
        #[serde(default)]
        only: Option<Vec<String>>,
        #[serde(default)]
        all: bool,
        #[serde(default)]
        grant_ttl_secs: Option<u64>,
    },
    Join {
        ticket: String,
        #[serde(default)]
        name: Option<String>,
    },
    Peers,
    Allow {
        peer: String,
        #[serde(default)]
        only: Option<Vec<String>>,
        #[serde(default)]
        add: Option<Vec<String>>,
        #[serde(default)]
        remove: Option<Vec<String>>,
        #[serde(default)]
        all: bool,
        #[serde(default)]
        none: bool,
        #[serde(default)]
        ttl_secs: Option<u64>,
        #[serde(default)]
        permanent: bool,
    },
    Revoke {
        peer: String,
    },
    Forget {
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
        #[serde(default)]
        instructions: String,
        #[serde(default)]
        ttl_secs: Option<u64>,
        #[serde(default)]
        ephemeral: bool,
    },
    ExposeTcp {
        name: String,
        addr: String,
        allow_non_loopback: bool,
        description: String,
        #[serde(default)]
        instructions: String,
        #[serde(default)]
        ttl_secs: Option<u64>,
        #[serde(default)]
        ephemeral: bool,
    },
    ExposeUnix {
        name: String,
        path: String,
        description: String,
        #[serde(default)]
        instructions: String,
        #[serde(default)]
        ttl_secs: Option<u64>,
        #[serde(default)]
        ephemeral: bool,
    },
    ExposePipe {
        #[serde(default)]
        mcp: bool,
        name: String,
        program: String,
        fixed_args: Vec<String>,
        #[serde(default)]
        allow_args: bool,
        #[serde(default)]
        allowed_subcommands: Vec<String>,
        #[serde(default)]
        allowed_tools: Vec<String>,
        cwd: Option<String>,
        env_allow: Vec<String>,
        description: String,
        #[serde(default)]
        instructions: String,
        #[serde(default)]
        ttl_secs: Option<u64>,
        #[serde(default)]
        ephemeral: bool,
    },
    ExposeShell {
        name: String,
        cwd: Option<String>,
        timeout_secs: u64,
        description: String,
        #[serde(default)]
        instructions: String,
        #[serde(default)]
        ttl_secs: Option<u64>,
        #[serde(default)]
        ephemeral: bool,
    },
    Unexpose {
        name: String,
    },
    Targets,
    Map {
        #[serde(default)]
        query: Option<String>,
        #[serde(default)]
        peer: Option<String>,
    },
    // Distinct wire operations fail closed if an older host does not enforce kind.
    RunCommand {
        target: String,
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        envelope_json: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability_token: Option<String>,
    },
    OpenMcp {
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability_token: Option<String>,
    },
    OpenService {
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability_token: Option<String>,
    },
    Run {
        target: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pty: Option<PtySize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        envelope_json: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability_token: Option<String>,
    },
    EnvelopeStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        envelope_id: Option<String>,
    },
    CheckTunnel {
        target: String,
    },
    Tunnel {
        target: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
    },
    EffectiveAccess {
        #[serde(default)]
        agent: Option<String>,
    },
    McpCall {
        #[serde(default)]
        agent: Option<String>,
        tool: String,
        #[serde(default = "default_json_object")]
        arguments: serde_json::Value,
        #[serde(default, alias = "operationId", skip_serializing_if = "Option::is_none")]
        operation_id: Option<String>,
        /// Computer the caller expects the call to run against; validated, never used to route.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        peer: Option<String>,
        /// Absolute existing directory used only as the default `exec` working directory.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        capability_token: Option<String>,
    },
}

/* ---------- Strongly Typed Local RPC Replies ---------- */

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusReply {
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_paired: Option<bool>,
    #[serde(default)]
    pub plugin_ready: bool,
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
    #[serde(default, skip_serializing_if = "is_false")]
    pub already_running: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn default_true() -> bool {
    true
}

fn default_json_object() -> serde_json::Value {
    serde_json::json!({})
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
    pub allow_targets: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub full_access: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_ttl_secs: Option<u64>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_source: Option<String>,
    pub name: String,
    pub device_id: String,
    pub endpoint_id: String,
    pub status: PeerStatus,
    pub outbound: bool,
    pub allow_targets: Option<Vec<String>>,
    pub full_access: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_grant_ttl_secs: Option<u64>,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeersReply {
    pub ok: bool,
    pub peers: Vec<PeerSummary>,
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
    #[serde(default, skip_serializing_if = "is_false")]
    pub unshared_from_network: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_env: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetsReply {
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
pub struct MapMachine {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint_id: String,
    pub name: String,
    pub device_id: String,
    pub location: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loop_side: Option<String>,
    pub online: bool,
    #[serde(default)]
    pub availability: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MapTargetEntry {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub endpoint_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_mode: Option<String>,
    pub target: String,
    pub machine: String,
    pub location: String,
    #[serde(default = "default_true")]
    pub online: bool,
    pub name: String,
    pub kind: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub instructions: String,
    pub allow_args: bool,
    pub allowed_subcommands: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ephemeral: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MapReplyData {
    pub ok: bool,
    pub machines: Vec<MapMachine>,
    pub targets: Vec<MapTargetEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelReadyReply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub remote_unverified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveTargetAccess {
    pub id: String,
    pub name: String,
    pub computer: String,
    pub kind: String,
    pub online: bool,
    pub effect: String,
    pub allowed_actions: Vec<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveAccessReply {
    pub ok: bool,
    pub agent: String,
    pub mode: String,
    pub expires: Option<u64>,
    pub computer_tools: bool,
    pub targets: Vec<EffectiveTargetAccess>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct McpCallReply {
    pub ok: bool,
    pub result: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "replyType", rename_all = "snake_case")]
pub enum DaemonData {
    Control {
        receipt_id: String,
        status: String,
    },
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
    Map(MapReplyData),
    TunnelReady(TunnelReadyReply),
    EffectiveAccess(EffectiveAccessReply),
    McpCall(McpCallReply),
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

    #[test]
    fn pipe_bridge_capability_token_peer_and_cwd_fields_parse_and_stay_optional() {
        let run: DaemonRequest = serde_json::from_str(
            r#"{"cmd":"run_command","target":"git","args":["status"],"cwd":"/tmp","capability_token":"tok","no_scope":false}"#,
        )
        .unwrap();
        assert!(matches!(
            run,
            DaemonRequest::RunCommand { capability_token: Some(ref t), .. } if t == "tok"
        ));
        for cmd in ["open_mcp", "open_service"] {
            let req: DaemonRequest =
                serde_json::from_str(&format!(r#"{{"cmd":"{cmd}","target":"x","capability_token":"tok"}}"#))
                    .unwrap();
            assert!(matches!(
                req,
                DaemonRequest::OpenMcp { capability_token: Some(_), .. }
                    | DaemonRequest::OpenService { capability_token: Some(_), .. }
            ));
        }
        let mcp: DaemonRequest = serde_json::from_str(
            r#"{"cmd":"mcp_call","tool":"loop_run","arguments":{},"peer":"laptop","cwd":"/tmp","capability_token":"tok"}"#,
        )
        .unwrap();
        assert!(matches!(
            mcp,
            DaemonRequest::McpCall { peer: Some(ref p), cwd: Some(ref c), capability_token: Some(_), .. }
                if p == "laptop" && c == "/tmp"
        ));

        // Old clients: fields absent parse as None and are not serialized.
        let old: DaemonRequest =
            serde_json::from_str(r#"{"cmd":"run","target":"git","args":[]}"#).unwrap();
        assert!(matches!(old, DaemonRequest::Run { capability_token: None, .. }));
        let wire = serde_json::to_string(&old).unwrap();
        assert!(!wire.contains("capability_token"), "{wire}");
        let old_mcp: DaemonRequest =
            serde_json::from_str(r#"{"cmd":"mcp_call","tool":"status"}"#).unwrap();
        let wire = serde_json::to_string(&old_mcp).unwrap();
        assert!(!wire.contains("peer") && !wire.contains("cwd") && !wire.contains("capability_token"), "{wire}");
    }

    #[test]
    fn effective_access_and_mcp_call_wire_format() {
        let req: DaemonRequest =
            serde_json::from_str(r#"{"cmd":"effective_access","agent":"hosted"}"#).unwrap();
        assert!(matches!(
            req,
            DaemonRequest::EffectiveAccess { agent: Some(ref a) } if a == "hosted"
        ));

        let req_default: DaemonRequest =
            serde_json::from_str(r#"{"cmd":"effective_access"}"#).unwrap();
        assert!(matches!(
            req_default,
            DaemonRequest::EffectiveAccess { agent: None }
        ));

        let mcp_req: DaemonRequest = serde_json::from_str(
            r#"{"cmd":"mcp_call","tool":"loop__search","arguments":{"type":"status"},"operationId":"op-1"}"#,
        )
        .unwrap();
        assert!(matches!(
            mcp_req,
            DaemonRequest::McpCall {
                agent: None,
                ref tool,
                operation_id: Some(ref op),
                ..
            } if tool == "loop__search" && op == "op-1"
        ));

        let reply = EffectiveAccessReply {
            ok: true,
            agent: "assistant".into(),
            mode: "my_loop".into(),
            expires: None,
            computer_tools: true,
            targets: vec![EffectiveTargetAccess {
                id: "mac/git".into(),
                name: "git".into(),
                computer: "mac".into(),
                kind: "cmd".into(),
                online: true,
                effect: "allow".into(),
                allowed_actions: vec!["status".into()],
                reason: Some("Allowed by My Loop access.".into()),
            }],
        };
        let v = serde_json::to_value(&reply).unwrap();
        assert_eq!(v["computer_tools"], true);
        assert_eq!(v["targets"][0]["allowed_actions"][0], "status");
        assert!(v.get("expires").is_some());
    }
}
