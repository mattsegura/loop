// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Bounded JSON-line wire protocol for both peer-to-peer QUIC streams (`loop-pipe/1`)
// and the local `0600` Unix control socket (`loop.sock`).

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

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
pub async fn read_json_line<R, T>(reader: &mut R) -> Result<Option<T>>
where
    R: AsyncBufRead + Unpin,
    T: DeserializeOwned,
{
    let mut buf = Vec::with_capacity(256);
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
        return Ok(None);
    }
    let value = serde_json::from_str(trimmed).context("Invalid JSON frame")?;
    Ok(Some(value))
}

pub async fn write_json_line<W, T>(writer: &mut W, value: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(anyhow!("Outbound frame exceeds {MAX_FRAME_BYTES} byte limit"));
    }
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/* ---------- Peer-to-Peer Wire Messages (over iroh QUIC) ---------- */

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetSummary {
    pub name: String,
    pub kind: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_subcommands: Vec<String>,
    #[serde(default)]
    pub allow_args: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PeerRequest {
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
pub enum PeerResponse {
    JoinReply {
        ok: bool,
        #[serde(default)]
        status: String,
        #[serde(default)]
        host_name: String,
        #[serde(default)]
        host_endpoint_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    MapReply {
        ok: bool,
        #[serde(default)]
        machine: String,
        #[serde(default)]
        endpoint_id: String,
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
    Error {
        error: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunClientMsg {
    Stdin { data: String },
    Eof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RunServerMsg {
    Stdout { data: String },
    Stderr { data: String },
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum DaemonRequest {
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
    Peers,
    Allow {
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
    },
    ExposeTcp {
        name: String,
        addr: String,
        allow_non_loopback: bool,
        description: String,
    },
    ExposeUnix {
        name: String,
        path: String,
        description: String,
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
        target: String,
        #[serde(default)]
        args: Vec<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonReply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl DaemonReply {
    pub fn ok(data: serde_json::Value) -> Self {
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
