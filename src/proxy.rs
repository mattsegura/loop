// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Hardened Pure-Rust 3-Mode Wire Proxy:
//   - Mode A: Base-URL Reverse Proxy (`/s/<service>/<path>` or `/p/<auth>/s/<service>/<path>`)
//   - Mode B: HTTP/HTTPS Forward Proxy (`http://...` / `https://...`)
//   - Mode C: HTTP CONNECT Gate with TLS ClientHello SNI verification & instant teardown
// Backed by `EnvelopeRuntime`, rustls TLS 1.3/1.2 upstreams (`ring` + `webpki-roots`),
// Post-DNS Anti-SSRF Resolved-IP Connector, Sliding-Window Aho-Corasick SSE Streaming Redaction,
// Optional Per-Run Proxy Authentication, and Semaphore Connection Limiting.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rustls_pki_types::ServerName;
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use zeroize::{Zeroize, Zeroizing};

use crate::envelope::{
    extract_llm_model, extract_llm_token_usage, is_loopback_host, normalize_host,
    normalize_request_target, normalize_unix_timestamp_secs, parse_authority_host_port,
    parse_http_url, parse_nonstandard_ipv4, Decision, EnvelopeRuntime, ParsedHttpUrl,
};

/// Strips ANSI terminal escape sequences (CSI, OSC, 2-byte ESC, 8-bit C1) and all remaining
/// control characters so untrusted Loop Hub error/warning fields can never manipulate a terminal.
pub fn sanitize_terminal_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => match chars.peek().copied() {
                // CSI: ESC [ ... final_byte (0x40..=0x7E)
                Some('[') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                // OSC: ESC ] ... (BEL or ST = ESC \)
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                // Other 2-byte ESC sequences
                Some(next) if (' '..='~').contains(&next) => {
                    chars.next();
                }
                _ => {}
            },
            // 8-bit C1 CSI
            '\u{009B}' => {
                while let Some(c) = chars.next() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            // 8-bit C1 OSC
            '\u{009D}' => {
                while let Some(c) = chars.next() {
                    if c == '\x07' || c == '\u{009C}' {
                        break;
                    }
                }
            }
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out.trim().to_string()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

pub const MAX_HEADER_BYTES: usize = 64 * 1024; // 64 KiB
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
pub const MAX_CHUNK_TRAILER_LINES: usize = 32;
pub const MAX_TLS_RECORD_BYTES: usize = 16 * 1024 + 5;
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
pub const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Loop Hub wire-approval broker configuration. The bearer credential is never logged.
#[derive(Clone)]
pub struct WireApprovalConfig {
    pub broker_url: String,
    pub auth_token: Option<String>,
    pub timeout_secs: u64,
}

impl std::fmt::Debug for WireApprovalConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireApprovalConfig")
            .field("broker_url", &self.broker_url)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

/// Configuration options for `RunningProxy::start_with_options`.
#[derive(Clone)]
pub struct ProxyOptions {
    /// Optional per-run proxy authentication secret (`X-Loop-Proxy-Auth`, `Proxy-Authorization`,
    /// or opaque `/p/<token>/s/<service>/...` Mode A path prefix).
    pub auth_token: Option<String>,
    /// Optional custom `rustls::ClientConfig` (defaults to `ring` + `webpki-roots`).
    pub tls_config: Option<Arc<rustls::ClientConfig>>,
    /// Maximum concurrent client connections (defaults to `DEFAULT_MAX_CONNECTIONS = 256`).
    pub max_connections: usize,
    /// Optional Loop Hub broker used for destructive wire-action approval pauses.
    pub wire_approval: Option<WireApprovalConfig>,
}

impl Default for ProxyOptions {
    fn default() -> Self {
        Self {
            auth_token: None,
            tls_config: None,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            wire_approval: None,
        }
    }
}

/// Returns the shared process-wide `rustls::ClientConfig` backed by `ring` and `webpki-roots`.
pub fn default_tls_client_config() -> Arc<rustls::ClientConfig> {
    static TLS_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    TLS_CONFIG
        .get_or_init(|| {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("valid default rustls protocol versions")
                .with_root_certificates(root_store)
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(cfg)
        })
        .clone()
}

/// Handle to a running loopback wire proxy listening on `127.0.0.1:0`.
pub struct RunningProxy {
    pub addr: SocketAddr,
    pub base_url: String,
    pub proxy_auth_token: Option<String>,
    pub shutdown_tx: watch::Sender<bool>,
    pub runtime: Arc<EnvelopeRuntime>,
    pub breaker_notify: Arc<Notify>,
    pub wire_approval: Option<WireApprovalConfig>,
    task: Option<JoinHandle<()>>,
}

#[derive(Clone)]
struct ProxyState {
    proxy_addr: SocketAddr,
    runtime: Arc<EnvelopeRuntime>,
    tls_config: Arc<rustls::ClientConfig>,
    auth_token: Option<Arc<String>>,
    wire_approval: Option<WireApprovalConfig>,
}

impl RunningProxy {
    /// Starts the 3-mode proxy on an ephemeral loopback port (`127.0.0.1:0`) with default options.
    pub async fn start(runtime: Arc<EnvelopeRuntime>) -> Result<Self> {
        Self::start_with_options(runtime, ProxyOptions::default()).await
    }

    /// Starts the 3-mode proxy with explicit options (auth token, custom TLS roots, connection cap).
    pub async fn start_with_options(
        runtime: Arc<EnvelopeRuntime>,
        options: ProxyOptions,
    ) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("Failed to bind loopback proxy listener")?;
        let addr = listener.local_addr()?;
        let base_url = format!("http://{addr}");
        let breaker_notify = runtime.breaker_notify();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let tls_config = options.tls_config.unwrap_or_else(default_tls_client_config);
        let auth_token = options.auth_token.filter(|s| !s.is_empty());
        let max_conns = options.max_connections.max(1);
        let wire_approval = options.wire_approval;
        let conn_sem = Arc::new(Semaphore::new(max_conns));

        let shared = ProxyState {
            proxy_addr: addr,
            runtime: runtime.clone(),
            tls_config,
            auth_token: auth_token.clone().map(Arc::new),
            wire_approval: wire_approval.clone(),
        };

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    res = listener.accept() => {
                        match res {
                            Ok((mut stream, _peer)) => {
                                match conn_sem.clone().try_acquire_owned() {
                                    Ok(permit) => {
                                        let st = shared.clone();
                                        let sd = shutdown_rx.clone();
                                        tokio::spawn(async move {
                                            let _permit = permit;
                                            let _ = handle_client_connection(stream, st, sd).await;
                                        });
                                    }
                                    Err(_) => {
                                        let _ = write_json_error(
                                            &mut stream,
                                            503,
                                            "PROXY_OVERLOADED",
                                            "Loop proxy concurrent connection limit reached",
                                        ).await;
                                    }
                                }
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        Ok(Self {
            addr,
            base_url,
            proxy_auth_token: auth_token,
            shutdown_tx,
            runtime,
            breaker_notify,
            wire_approval,
            task: Some(task),
        })
    }

    /// Returns the Mode A Base-URL for a bound service (`http://127.0.0.1:<port>/s/<service>`
    /// or `http://127.0.0.1:<port>/p/<auth_token>/s/<service>` when proxy auth is enabled).
    pub fn service_base_url(&self, service: &str) -> String {
        match self.proxy_auth_token {
            Some(ref tok) => format!("{}/p/{tok}/s/{service}", self.base_url),
            None => format!("{}/s/{service}", self.base_url),
        }
    }

    /// Gracefully stops the listener task.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
    }
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

/// Unified upstream transport supporting both plain TCP (`http://`) and rustls TLS (`https://`).
enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            UpstreamStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            UpstreamStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_flush(cx),
            UpstreamStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpstreamStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            UpstreamStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Parsed HTTP response from a Loop Hub control-plane request, including response headers
/// (e.g. `Set-Cookie` on local owner login).
#[derive(Debug, Clone)]
pub struct HubJsonResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: serde_json::Value,
}

/// Small dependency-free JSON HTTP client used only for authenticated Loop Hub control-plane
/// calls. Plain HTTP is restricted to loopback; remote brokers must use TLS.
/// Supports both `Authorization: Bearer` and `Cookie` headers and honors per-request `timeout`
/// for response headers (allowing >30s long-poll calls such as Cloud's 50s approval wait).
pub async fn request_hub_json_with_headers(
    method: &str,
    url: &str,
    bearer_token: Option<&str>,
    cookie: Option<&str>,
    body: Option<&serde_json::Value>,
    timeout: Duration,
) -> Result<HubJsonResponse> {
    request_hub_json_capped(method, url, bearer_token, cookie, body, timeout, MAX_BODY_BYTES).await
}

async fn request_hub_json_capped(
    method: &str,
    url: &str,
    bearer_token: Option<&str>,
    cookie: Option<&str>,
    body: Option<&serde_json::Value>,
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<HubJsonResponse> {
    let parsed = parse_http_url(url).context("Invalid Loop Hub URL")?;
    if parsed.scheme != "https" && !(parsed.scheme == "http" && is_loopback_host(&parsed.host)) {
        bail!("Loop Hub URLs must use https:// (http:// is allowed only on loopback)");
    }
    if parsed
        .path_and_query
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        bail!("Invalid Loop Hub URL path");
    }
    let method = method.trim().to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST" | "PATCH" | "DELETE") {
        bail!("Unsupported Loop Hub HTTP method");
    }
    let payload = match body {
        Some(value) => serde_json::to_vec(value).context("Failed to serialize Loop Hub request")?,
        None => Vec::new(),
    };
    let effective_timeout = timeout.max(Duration::from_millis(1));
    let operation = async {
        let tcp = connect_validated_tcp(
            &parsed.host,
            parsed.port,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            true,
        )
        .await
        .map_err(|err| match err {
            ConnectError::ProxyLoop(msg)
            | ConnectError::SsrfBlocked(msg)
            | ConnectError::Timeout(msg)
            | ConnectError::Failed(msg) => anyhow!(msg),
        })?;
        let mut stream = if parsed.scheme == "https" {
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|_| anyhow!("Invalid Loop Hub TLS server name"))?;
            let connector = TlsConnector::from(default_tls_client_config());
            let tls = connector
                .connect(server_name, tcp)
                .await
                .context("Loop Hub TLS handshake failed")?;
            UpstreamStream::Tls(Box::new(tls))
        } else {
            UpstreamStream::Plain(tcp)
        };

        let request_target = normalize_request_target(&parsed.path_and_query);
        let mut wire = Zeroizing::new(Vec::with_capacity(512 + payload.len()));
        wire.extend_from_slice(method.as_bytes());
        wire.extend_from_slice(b" ");
        wire.extend_from_slice(request_target.as_bytes());
        wire.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        wire.extend_from_slice(parsed.host_header().as_bytes());
        wire.extend_from_slice(b"\r\nAccept: application/json\r\nAccept-Encoding: identity\r\n");
        if let Some(token) = bearer_token
            .map(str::trim)
            .filter(|token| !token.is_empty())
        {
            let token = sanitize_header_value(token);
            wire.extend_from_slice(b"Authorization: Bearer ");
            wire.extend_from_slice(token.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        if let Some(cookie_val) = cookie.map(str::trim).filter(|c| !c.is_empty()) {
            let cookie_val = sanitize_header_value(cookie_val);
            wire.extend_from_slice(b"Cookie: ");
            wire.extend_from_slice(cookie_val.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        if body.is_some() {
            wire.extend_from_slice(b"Content-Type: application/json\r\nContent-Length: ");
            wire.extend_from_slice(payload.len().to_string().as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"Connection: close\r\n\r\n");
        wire.extend_from_slice(&payload);
        stream.write_all(&wire).await?;
        stream.flush().await?;
        drop(wire);

        let mut head = read_http_response_head_with_timeout(&mut stream, effective_timeout).await?;
        let bytes = if head.is_chunked {
            read_chunked_body_capped(&mut stream, &mut head.leftover, max_response_bytes).await?
        } else if let Some(len) = head.content_length {
            if len > max_response_bytes {
                bail!("Loop Hub response exceeds size limit");
            }
            read_exact_body(&mut stream, &mut head.leftover, len).await?
        } else {
            read_eof_body_capped(&mut stream, &mut head.leftover, max_response_bytes).await?
        };
        let value = if bytes.is_empty() {
            serde_json::Value::Null
        } else {
            match serde_json::from_slice(&bytes) {
                Ok(parsed) => parsed,
                Err(_) if !(200..300).contains(&head.status) => {
                    let raw_text = String::from_utf8_lossy(&bytes);
                    let safe = sanitize_terminal_text(&raw_text)
                        .chars()
                        .take(500)
                        .collect::<String>();
                    serde_json::json!({ "error": safe })
                }
                Err(err) => return Err(err).context("Loop Hub returned invalid JSON"),
            }
        };
        Ok::<_, anyhow::Error>(HubJsonResponse {
            status: head.status,
            headers: head.headers,
            body: value,
        })
    };
    tokio::time::timeout(effective_timeout, operation)
        .await
        .map_err(|_| anyhow!("Loop Hub request timed out"))?
}

/// Small dependency-free JSON HTTP client used only for authenticated Loop Hub control-plane
/// calls. Plain HTTP is restricted to loopback; remote brokers must use TLS.
pub async fn request_hub_json(
    method: &str,
    url: &str,
    bearer_token: Option<&str>,
    cookie: Option<&str>,
    body: Option<&serde_json::Value>,
    timeout: Duration,
) -> Result<(u16, serde_json::Value)> {
    let resp =
        request_hub_json_with_headers(method, url, bearer_token, cookie, body, timeout).await?;
    Ok((resp.status, resp.body))
}

#[derive(Debug)]
enum ConnectError {
    ProxyLoop(String),
    SsrfBlocked(String),
    Timeout(String),
    Failed(String),
}

/// Returns true if `ip` belongs to a private, unspecified, link-local, CGNAT, multicast,
/// ULA, reserved, or (unless `allow_loopback`) loopback range.
pub fn is_ssrf_blocked_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_ssrf_blocked_ipv4(v4, allow_loopback),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_ssrf_blocked_ipv4(v4, allow_loopback);
            }
            if v6.is_unspecified() {
                return true;
            }
            if v6.is_loopback() {
                return !allow_loopback;
            }
            if v6.is_multicast() {
                return true;
            }
            let seg = v6.segments();
            // Link-local fe80::/10
            if (seg[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // Unique local fc00::/7
            if (seg[0] & 0xfe00) == 0xfc00 {
                return true;
            }
            // Deprecated site-local fec0::/10
            if (seg[0] & 0xffc0) == 0xfec0 {
                return true;
            }
            // NAT64 well-known prefix 64:ff9b::/96 -> inspect embedded IPv4
            if seg[0] == 0x0064
                && seg[1] == 0xff9b
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                let v4 = Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    (seg[6] & 0xff) as u8,
                    (seg[7] >> 8) as u8,
                    (seg[7] & 0xff) as u8,
                );
                return is_ssrf_blocked_ipv4(v4, allow_loopback);
            }
            // IPv4-compatible IPv6 ::w.x.y.z (non-:: and non-::1)
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                let v4 = Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    (seg[6] & 0xff) as u8,
                    (seg[7] >> 8) as u8,
                    (seg[7] & 0xff) as u8,
                );
                return is_ssrf_blocked_ipv4(v4, allow_loopback);
            }
            false
        }
    }
}

fn is_ssrf_blocked_ipv4(v4: Ipv4Addr, allow_loopback: bool) -> bool {
    let oct = v4.octets();
    // 0.0.0.0/8 (unspecified / "this network")
    if oct[0] == 0 {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if v4.is_loopback() {
        return !allow_loopback;
    }
    // RFC1918: 10/8, 172.16/12, 192.168/16
    if v4.is_private() {
        return true;
    }
    // Link-local / Cloud IMDS: 169.254.0.0/16
    if v4.is_link_local() {
        return true;
    }
    // CGNAT / Shared Address Space: 100.64.0.0/10
    if oct[0] == 100 && (oct[1] & 0xc0) == 64 {
        return true;
    }
    // Multicast 224.0.0.0/4, Reserved 240.0.0.0/4, Broadcast 255.255.255.255
    if v4.is_multicast() || v4.is_broadcast() || oct[0] >= 240 {
        return true;
    }
    false
}

fn is_local_self_loop_addr(addr: SocketAddr, proxy_addr: SocketAddr) -> bool {
    if addr.port() != proxy_addr.port() {
        return false;
    }
    if addr.ip() == proxy_addr.ip() {
        return true;
    }
    match addr.ip() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.octets()[0] == 0,
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.to_ipv4_mapped().is_some_and(|v4| {
                    v4.is_loopback() || v4.is_unspecified() || v4.octets()[0] == 0
                })
        }
    }
}

fn validate_resolved_addr(
    addr: SocketAddr,
    proxy_addr: SocketAddr,
    allow_loopback: bool,
) -> std::result::Result<(), ConnectError> {
    if is_local_self_loop_addr(addr, proxy_addr) {
        return Err(ConnectError::ProxyLoop(format!(
            "Refusing to dial Loop proxy listener address {addr}"
        )));
    }
    if is_ssrf_blocked_ip(addr.ip(), allow_loopback) {
        return Err(ConnectError::SsrfBlocked(format!(
            "Blocked connection to restricted resolved IP {addr}"
        )));
    }
    Ok(())
}

/// Post-DNS Anti-SSRF Connector:
/// Resolves `host:port`, checks EVERY resolved `SocketAddr` against self-loop and SSRF IP rules,
/// and dials the validated `SocketAddr` directly (eliminating DNS rebinding TOCTOU).
async fn connect_validated_tcp(
    host: &str,
    port: u16,
    proxy_addr: SocketAddr,
    allow_loopback: bool,
) -> std::result::Result<TcpStream, ConnectError> {
    let norm = normalize_host(host);
    if norm.is_empty() {
        return Err(ConnectError::Failed("Empty upstream host".into()));
    }

    let addrs: Vec<SocketAddr> = if let Ok(ip) = norm.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else if let Some(v4) = parse_nonstandard_ipv4(&norm) {
        vec![SocketAddr::new(IpAddr::V4(v4), port)]
    } else {
        match tokio::time::timeout(IO_TIMEOUT, tokio::net::lookup_host((norm.as_str(), port))).await
        {
            Ok(Ok(iter)) => iter.collect(),
            Ok(Err(err)) => {
                return Err(ConnectError::Failed(format!(
                    "DNS resolution failed for {norm}:{port}: {err}"
                )));
            }
            Err(_) => {
                return Err(ConnectError::Timeout(format!(
                    "Timed out resolving {norm}:{port}"
                )));
            }
        }
    };

    if addrs.is_empty() {
        return Err(ConnectError::Failed(format!(
            "DNS resolution returned no addresses for {norm}:{port}"
        )));
    }

    // Fail closed if ANY resolved address violates self-loop or SSRF policy.
    for &addr in &addrs {
        validate_resolved_addr(addr, proxy_addr, allow_loopback)?;
    }

    // Dial the validated SocketAddr(s) directly (never re-resolving hostname!).
    let mut last_err: Option<String> = None;
    for addr in addrs {
        match tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => {
                last_err = Some(format!("{addr}: {err}"));
            }
            Err(_) => {
                return Err(ConnectError::Timeout(format!(
                    "Timed out connecting to {addr}"
                )));
            }
        }
    }

    Err(ConnectError::Failed(format!(
        "Failed to connect to {norm}:{port} ({})",
        last_err.unwrap_or_else(|| "no reachable address".into())
    )))
}

async fn connect_validated_upstream(
    parsed: &ParsedHttpUrl,
    state: &ProxyState,
) -> std::result::Result<UpstreamStream, ConnectError> {
    let tcp = connect_validated_tcp(
        &parsed.host,
        parsed.port,
        state.proxy_addr,
        state.runtime.envelope().network.allow_loopback,
    )
    .await?;

    if parsed.scheme.eq_ignore_ascii_case("https") {
        let server_name = ServerName::try_from(parsed.host.clone()).map_err(|_| {
            ConnectError::Failed(format!("Invalid TLS server name \"{}\"", parsed.host))
        })?;
        let connector = TlsConnector::from(state.tls_config.clone());
        match tokio::time::timeout(IO_TIMEOUT, connector.connect(server_name, tcp)).await {
            Ok(Ok(tls_stream)) => Ok(UpstreamStream::Tls(Box::new(tls_stream))),
            Ok(Err(err)) => Err(ConnectError::Failed(format!(
                "TLS handshake failed with {}:{}: {err}",
                parsed.host, parsed.port
            ))),
            Err(_) => Err(ConnectError::Timeout(format!(
                "Timed out during TLS handshake with {}:{}",
                parsed.host, parsed.port
            ))),
        }
    } else {
        Ok(UpstreamStream::Plain(tcp))
    }
}

/// Parses a TLS record containing a ClientHello handshake message and extracts the SNI hostname
/// (`server_name` extension 0x0000), if present.
pub fn extract_tls_client_hello_sni(record: &[u8]) -> Result<Option<String>> {
    if record.len() < 5 {
        bail!("Truncated TLS record header");
    }
    if record[0] != 0x16 {
        bail!("Not a TLS Handshake record");
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() < 5 + rec_len {
        bail!("Truncated TLS record body");
    }
    let body = &record[5..5 + rec_len];
    if body.len() < 4 {
        bail!("Truncated TLS handshake header");
    }
    if body[0] != 0x01 {
        bail!("Expected TLS ClientHello (0x01), got 0x{:02x}", body[0]);
    }
    let hs_len = ((body[1] as usize) << 16) | ((body[2] as usize) << 8) | (body[3] as usize);
    if body.len() < 4 + hs_len {
        bail!("Truncated TLS ClientHello payload");
    }
    let ch = &body[4..4 + hs_len];

    // client_version (2) + random (32) = 34 bytes
    let mut pos = 34;
    if ch.len() < pos + 1 {
        bail!("Truncated ClientHello session_id length");
    }
    let session_id_len = ch[pos] as usize;
    pos += 1 + session_id_len;

    if ch.len() < pos + 2 {
        bail!("Truncated ClientHello cipher_suites length");
    }
    let cipher_suites_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;

    if ch.len() < pos + 1 {
        bail!("Truncated ClientHello compression_methods length");
    }
    let comp_len = ch[pos] as usize;
    pos += 1 + comp_len;

    if pos == ch.len() {
        return Ok(None);
    }
    if ch.len() < pos + 2 {
        bail!("Truncated ClientHello extensions length");
    }
    let ext_total_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2;
    if ch.len() < pos + ext_total_len {
        bail!("Truncated ClientHello extensions block");
    }
    let ext_end = pos + ext_total_len;

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([ch[pos], ch[pos + 1]]);
        let ext_len = u16::from_be_bytes([ch[pos + 2], ch[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            bail!("Truncated TLS extension payload");
        }
        if ext_type == 0x0000 {
            let ext = &ch[pos..pos + ext_len];
            if ext.len() < 2 {
                bail!("Truncated SNI extension");
            }
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            if ext.len() < 2 + list_len {
                bail!("Truncated SNI server_name_list");
            }
            let mut s_pos = 2;
            let list_end = 2 + list_len;
            while s_pos + 3 <= list_end {
                let name_type = ext[s_pos];
                let name_len = u16::from_be_bytes([ext[s_pos + 1], ext[s_pos + 2]]) as usize;
                s_pos += 3;
                if s_pos + name_len > list_end {
                    bail!("Truncated SNI host_name");
                }
                if name_type == 0x00 {
                    let sni = std::str::from_utf8(&ext[s_pos..s_pos + name_len])
                        .context("Non-UTF8 SNI hostname")?;
                    return Ok(Some(sni.to_string()));
                }
                s_pos += name_len;
            }
            return Ok(None);
        }
        pos += ext_len;
    }

    Ok(None)
}

#[derive(Debug)]
struct HttpRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    leftover: Vec<u8>,
}

#[derive(Debug)]
struct HttpResponseHead {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    content_length: Option<usize>,
    is_chunked: bool,
    leftover: Vec<u8>,
}

fn check_proxy_auth(req: &mut HttpRequest, expected: &str) -> bool {
    let expected_bytes = expected.as_bytes();
    let eq = |cand: &str| constant_time_eq(cand.as_bytes(), expected_bytes);

    // 1. Mode A opaque per-run secret path prefix: `/p/<token>/s/<service>/...`
    if let Some(rest) = req.target.strip_prefix("/p/") {
        if let Some((tok_seg, tail)) = rest.split_once('/') {
            if eq(tok_seg) && (tail.starts_with("s/") || tail == "s") {
                req.target = format!("/{tail}");
                return true;
            }
        }
    }

    // 2. `X-Loop-Proxy-Auth: <token>` header
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("x-loop-proxy-auth") && eq(v.trim()) {
            return true;
        }
        if k.eq_ignore_ascii_case("proxy-authorization") {
            let trimmed = v.trim();
            if let Some(bearer) = trimmed
                .strip_prefix("Bearer ")
                .or_else(|| trimmed.strip_prefix("bearer "))
            {
                if eq(bearer.trim()) {
                    return true;
                }
            } else if let Some(b64) = trimmed
                .strip_prefix("Basic ")
                .or_else(|| trimmed.strip_prefix("basic "))
            {
                if let Ok(decoded) = STANDARD.decode(b64.trim()) {
                    if let Ok(creds) = std::str::from_utf8(&decoded) {
                        if let Some((_user, pass)) = creds.split_once(':') {
                            if eq(pass) {
                                return true;
                            }
                        } else if eq(creds) {
                            return true;
                        }
                    }
                }
            }
        }
    }

    false
}

async fn handle_client_connection(
    mut client: TcpStream,
    state: ProxyState,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let mut req = match read_http_request(&mut client).await {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(()),
        Err(err) => {
            let status = if err.to_string().contains("Payload too large") {
                413
            } else {
                400
            };
            let _ = write_json_error(&mut client, status, "BAD_REQUEST", &err.to_string()).await;
            return Ok(());
        }
    };

    // Optional per-run proxy authentication check (also rewrites `/p/<token>/s/...` -> `/s/...`).
    if let Some(ref expected_token) = state.auth_token {
        if !check_proxy_auth(&mut req, expected_token) {
            write_json_error(
                &mut client,
                407,
                "PROXY_AUTH_REQUIRED",
                "Missing or invalid Loop proxy authentication token",
            )
            .await?;
            return Ok(());
        }
    }

    // Mode C: HTTP CONNECT host:port tunnel gate.
    if req.method.eq_ignore_ascii_case("CONNECT") {
        return handle_connect(client, req, state, &mut shutdown_rx).await;
    }

    // Mode A: Local Base-URL Reverse Proxy (`/s/<service>/<rest>`).
    if req.target.starts_with("/s/") || req.target == "/s" {
        return handle_reverse_proxy(client, req, state, &mut shutdown_rx).await;
    }

    // Mode B: HTTP/HTTPS Forward Proxy (`http://...` or `https://...`).
    if req.target.starts_with("http://") || req.target.starts_with("https://") {
        let parsed = match parse_http_url(&req.target) {
            Ok(p) => p,
            Err(err) => {
                write_json_error(&mut client, 400, "INVALID_PROXY_URL", &err.to_string()).await?;
                return Ok(());
            }
        };

        // If a child has HTTP_PROXY pointing to this proxy and calls its own
        // `LOOP_SERVICE_<SVC>_URL` (`http://127.0.0.1:<proxy_port>/s/<svc>/...`),
        // transparently route into Mode A instead of looping back to ourselves.
        if parsed.port == state.proxy_addr.port() && is_loopback_host(&parsed.host) {
            let mut rewritten_target = parsed.path_and_query.clone();
            if let Some(ref expected) = state.auth_token {
                if let Some(rest) = rewritten_target.strip_prefix("/p/") {
                    if let Some((tok, tail)) = rest.split_once('/') {
                        if constant_time_eq(tok.as_bytes(), expected.as_bytes())
                            && (tail.starts_with("s/") || tail == "s")
                        {
                            rewritten_target = format!("/{tail}");
                        }
                    }
                }
            }
            if rewritten_target.starts_with("/s/") || rewritten_target == "/s" {
                let mut rewritten = req;
                rewritten.target = rewritten_target;
                return handle_reverse_proxy(client, rewritten, state, &mut shutdown_rx).await;
            }
            write_json_error(
                &mut client,
                400,
                "PROXY_LOOP_BLOCKED",
                "Refusing to proxy request back to Loop proxy listener",
            )
            .await?;
            return Ok(());
        }

        return handle_forward_proxy(client, req, parsed, state, &mut shutdown_rx).await;
    }

    write_json_error(
        &mut client,
        404,
        "ROUTE_NOT_FOUND",
        "Unknown proxy target; use /s/<service>/<path>, absolute http(s):// URI, or CONNECT",
    )
    .await?;
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApprovalReply {
    decision: String,
    #[serde(default)]
    approval_id: Option<String>,
    #[serde(default)]
    approval_url: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

async fn authorize_decision(
    client: &mut TcpStream,
    decision: Decision,
    service: Option<&str>,
    state: &ProxyState,
) -> Result<Option<u64>> {
    let Decision::RequireApproval {
        event_id,
        reason,
        method,
        host,
        path,
        risk_class,
    } = decision
    else {
        return match decision {
            Decision::Allow { event_id, .. } => Ok(Some(event_id)),
            Decision::Deny {
                status,
                code,
                reason,
            } => {
                write_json_error(client, status, &code, &reason).await?;
                Ok(None)
            }
            Decision::RequireApproval { .. } => unreachable!(),
        };
    };

    let Some(config) = state.wire_approval.as_ref() else {
        state.runtime.record_approval_denied(
            event_id,
            "APPROVAL_REQUIRED",
            "Destructive request requires wire approval, but no approval broker is configured",
        );
        write_approval_error(
            client,
            "APPROVAL_REQUIRED",
            "Destructive request requires wire approval",
            None,
            None,
        )
        .await?;
        return Ok(None);
    };

    const APPROVAL_BROKER_MAX_WAIT_SECS: u64 = 50;
    const APPROVAL_HEADER_TIMEOUT_CAP_SECS: u64 = 60;
    const APPROVAL_RETRY_BACKOFF: Duration = Duration::from_millis(250);

    let connection_id = service
        .and_then(|svc| state.runtime.find_binding(svc))
        .and_then(|binding| {
            binding
                .hub_connection_id
                .as_deref()
                .or(binding.oauth_connection_id.as_deref())
        });
    let endpoint = format!(
        "{}/api/wrap/approval",
        config.broker_url.trim_end_matches('/')
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(config.timeout_secs.max(1));
    let mut approval_id: Option<String> = None;
    let mut last_reply: Option<ApprovalReply> = None;
    let mut last_err: Option<anyhow::Error> = None;

    let final_reply: Option<ApprovalReply> = loop {
        let now = tokio::time::Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            break None;
        }
        let chunk_wait = remaining.min(Duration::from_secs(APPROVAL_BROKER_MAX_WAIT_SECS));
        let headroom = chunk_wait.min(Duration::from_secs(10));
        let req_timeout = (chunk_wait + headroom)
            .min(Duration::from_secs(APPROVAL_HEADER_TIMEOUT_CAP_SECS))
            .max(Duration::from_millis(1));
        let mut payload = json!({
            "method": method,
            "host": host,
            "path": path,
            "service": service,
            "riskClass": risk_class,
            "envelopeId": state.runtime.envelope().id,
            "waitMs": chunk_wait.as_millis() as u64,
        });
        if let Some(conn_id) = connection_id {
            payload["connectionId"] = json!(conn_id);
        }
        if let Some(ref existing_id) = approval_id {
            payload["approvalId"] = json!(existing_id);
        }

        match request_hub_json(
            "POST",
            &endpoint,
            config.auth_token.as_deref(),
            None,
            Some(&payload),
            req_timeout,
        )
        .await
        {
            Ok((status, value)) if (200..300).contains(&status) => {
                match serde_json::from_value::<ApprovalReply>(value)
                    .context("Approval broker returned an invalid response")
                {
                    Ok(reply)
                        if reply.decision.eq_ignore_ascii_case("allow")
                            || reply.decision.eq_ignore_ascii_case("deny") =>
                    {
                        break Some(reply);
                    }
                    Ok(reply) => {
                        if reply.approval_id.is_some() {
                            approval_id.clone_from(&reply.approval_id);
                        }
                        last_reply = Some(reply);
                        last_err = None;
                    }
                    Err(err) => {
                        last_err = Some(err);
                    }
                }
            }
            Ok((status, value)) => {
                let server_msg = value
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .map(sanitize_terminal_text)
                    .filter(|s| !s.is_empty());
                let detail = server_msg
                    .map(|m| format!(": {m}"))
                    .unwrap_or_default();
                let err = anyhow!("Approval broker returned HTTP {status}{detail}");
                last_err = Some(err);
                // Do not spin-retry permanent 4xx rejections (except 408 / 429).
                if (400..500).contains(&status) && status != 408 && status != 429 {
                    break None;
                }
            }
            Err(err) => {
                last_err = Some(err);
            }
        }

        let after_remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if after_remaining <= APPROVAL_RETRY_BACKOFF {
            break None;
        }
        tokio::time::sleep(APPROVAL_RETRY_BACKOFF).await;
    };

    match final_reply {
        Some(reply) if reply.decision.eq_ignore_ascii_case("allow") => {
            if let Err(err) = state.runtime.record_approval_allowed(event_id) {
                let message = sanitize_terminal_text(&state.runtime.redact_text(&err.to_string()));
                state
                    .runtime
                    .record_approval_denied(event_id, "APPROVAL_DENIED", &message);
                write_approval_error(
                    client,
                    "APPROVAL_DENIED",
                    &message,
                    reply.approval_id.as_deref(),
                    reply.approval_url.as_deref(),
                )
                .await?;
                return Ok(None);
            }
            Ok(Some(event_id))
        }
        Some(reply) => {
            let message = reply
                .reason
                .as_deref()
                .map(sanitize_terminal_text)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| sanitize_terminal_text(&reason));
            state
                .runtime
                .record_approval_denied(event_id, "APPROVAL_DENIED", &message);
            write_approval_error(
                client,
                "APPROVAL_DENIED",
                &message,
                reply.approval_id.as_deref(),
                reply.approval_url.as_deref(),
            )
            .await?;
            Ok(None)
        }
        None => {
            if let Some(reply) = last_reply {
                let message = reply
                    .reason
                    .as_deref()
                    .map(sanitize_terminal_text)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "Approval request timed out".to_string());
                state
                    .runtime
                    .record_approval_denied(event_id, "APPROVAL_TIMEOUT", &message);
                write_approval_error(
                    client,
                    "APPROVAL_TIMEOUT",
                    &message,
                    reply.approval_id.as_deref(),
                    reply.approval_url.as_deref(),
                )
                .await?;
            } else {
                let detail = last_err
                    .map(|err| sanitize_terminal_text(&err.to_string()))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "Approval request timed out".to_string());
                let message = format!("Approval broker unavailable or timed out: {detail}");
                state
                    .runtime
                    .record_approval_denied(event_id, "APPROVAL_TIMEOUT", &message);
                write_approval_error(client, "APPROVAL_TIMEOUT", &message, None, None).await?;
            }
            Ok(None)
        }
    }
}

/// Mode C: HTTP `CONNECT host:port` gate with Post-DNS Anti-SSRF, TLS ClientHello SNI verification
/// (blocking domain fronting), and instant tunnel teardown on circuit breaker trip.
async fn handle_connect(
    mut client: TcpStream,
    req: HttpRequest,
    state: ProxyState,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    let (host, port) = match parse_authority_host_port(&req.target, None) {
        Ok(hp) => hp,
        Err(err) => {
            write_json_error(&mut client, 400, "INVALID_CONNECT_TARGET", &err.to_string()).await?;
            return Ok(());
        }
    };

    if port == state.proxy_addr.port() && is_loopback_host(&host) {
        write_json_error(
            &mut client,
            400,
            "PROXY_LOOP_BLOCKED",
            "Refusing to open CONNECT tunnel back to Loop proxy listener",
        )
        .await?;
        return Ok(());
    }

    let scan_buf = serialize_headers_and_body_for_scan(&req.headers, &req.body);
    let host_with_port = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let decision = state
        .runtime
        .check_request(&host_with_port, "CONNECT", "", &scan_buf, 0, None);
    let Some(event_id) = authorize_decision(&mut client, decision, None, &state).await? else {
        return Ok(());
    };

    let mut upstream = match connect_validated_tcp(
        &host,
        port,
        state.proxy_addr,
        state.runtime.envelope().network.allow_loopback,
    )
    .await
    {
        Ok(s) => s,
        Err(ConnectError::ProxyLoop(msg)) => {
            state.runtime.record_upstream_status_for(event_id, 400);
            write_json_error(&mut client, 400, "PROXY_LOOP_BLOCKED", &msg).await?;
            return Ok(());
        }
        Err(ConnectError::SsrfBlocked(msg)) => {
            state.runtime.record_upstream_status_for(event_id, 403);
            write_json_error(&mut client, 403, "SSRF_IP_BLOCKED", &msg).await?;
            return Ok(());
        }
        Err(ConnectError::Timeout(msg)) => {
            state.runtime.record_upstream_status_for(event_id, 0);
            write_json_error(&mut client, 504, "UPSTREAM_CONNECT_TIMEOUT", &msg).await?;
            return Ok(());
        }
        Err(ConnectError::Failed(msg)) => {
            state.runtime.record_upstream_status_for(event_id, 0);
            write_json_error(&mut client, 502, "UPSTREAM_CONNECT_FAILED", &msg).await?;
            return Ok(());
        }
    };

    state.runtime.record_upstream_status_for(event_id, 200);

    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    client.flush().await?;

    // Inspect initial client bytes for TLS ClientHello SNI verification BEFORE forwarding
    // any bytes to upstream (blocks TLS domain fronting while preserving plain TCP tunnels
    // and immediate breaker teardown).
    let mut initial_buf = req.leftover;
    if initial_buf.is_empty() {
        let mut first = [0u8; 4096];
        let read_res = tokio::select! {
            biased;
            _trip = state.runtime.wait_tripped() => {
                let _ = client.shutdown().await;
                let _ = upstream.shutdown().await;
                return Ok(());
            }
            _ = wait_shutdown(shutdown_rx) => {
                let _ = client.shutdown().await;
                let _ = upstream.shutdown().await;
                return Ok(());
            }
            res = client.read(&mut first) => res,
        };
        match read_res {
            Ok(0) | Err(_) => {
                let _ = upstream.shutdown().await;
                return Ok(());
            }
            Ok(n) => {
                initial_buf.extend_from_slice(&first[..n]);
            }
        }
    }

    // Strict TLS ClientHello SNI check whenever byte 0 == 0x16 (TLS Handshake record).
    if initial_buf.first().copied() == Some(0x16) {
        // Ensure we have the 5-byte TLS record header.
        if read_exact_min_with_cancel(
            &mut client,
            &mut initial_buf,
            5,
            &state.runtime,
            shutdown_rx,
        )
        .await
        .is_err()
        {
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
            return Ok(());
        }
        let rec_len = u16::from_be_bytes([initial_buf[3], initial_buf[4]]) as usize;
        let total_needed = 5usize.saturating_add(rec_len);
        if total_needed > MAX_TLS_RECORD_BYTES {
            state.runtime.record_sni_mismatch(&host, None);
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
            return Ok(());
        }
        if read_exact_min_with_cancel(
            &mut client,
            &mut initial_buf,
            total_needed,
            &state.runtime,
            shutdown_rx,
        )
        .await
        .is_err()
        {
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
            return Ok(());
        }

        let sni_ok = match extract_tls_client_hello_sni(&initial_buf[..total_needed]) {
            Ok(Some(sni_host)) => {
                let norm_sni = normalize_host(&sni_host);
                let norm_connect = normalize_host(&host);
                let matches_connect = norm_sni == norm_connect;
                let sni_with_port = if norm_sni.contains(':') {
                    format!("[{norm_sni}]:{port}")
                } else {
                    format!("{norm_sni}:{port}")
                };
                let allowed = state.runtime.is_host_allowed(&sni_with_port)
                    || state.runtime.is_host_allowed(&norm_sni);
                if !matches_connect || !allowed {
                    state.runtime.record_sni_mismatch(&host, Some(&sni_host));
                    false
                } else {
                    true
                }
            }
            Ok(None) => {
                // RFC 6066 prohibits literal IP addresses in SNI; allow missing SNI ONLY for IP literals.
                let is_ip_literal =
                    host.parse::<IpAddr>().is_ok() || parse_nonstandard_ipv4(&host).is_some();
                if !is_ip_literal {
                    state.runtime.record_sni_mismatch(&host, None);
                    false
                } else {
                    true
                }
            }
            Err(_) => {
                state.runtime.record_sni_mismatch(&host, None);
                false
            }
        };

        if !sni_ok {
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
            return Ok(());
        }
    }

    if !initial_buf.is_empty() {
        if upstream.write_all(&initial_buf).await.is_err() {
            let _ = client.shutdown().await;
            return Ok(());
        }
    }

    tokio::select! {
        biased;
        _trip = state.runtime.wait_tripped() => {
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
        }
        _ = wait_shutdown(shutdown_rx) => {
            let _ = client.shutdown().await;
            let _ = upstream.shutdown().await;
        }
        _res = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
    }

    Ok(())
}

async fn read_exact_min_with_cancel(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    needed: usize,
    runtime: &EnvelopeRuntime,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    let mut tmp = [0u8; 4096];
    while buf.len() < needed {
        let to_read = (needed - buf.len()).min(tmp.len());
        let res = tokio::select! {
            biased;
            _trip = runtime.wait_tripped() => bail!("Circuit breaker tripped during TLS peek"),
            _ = wait_shutdown(shutdown_rx) => bail!("Proxy shutdown during TLS peek"),
            r = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut tmp[..to_read])) => r,
        };
        let n = res
            .map_err(|_| anyhow!("Timed out reading TLS ClientHello"))?
            .context("I/O error reading TLS ClientHello")?;
        if n == 0 {
            bail!("Unexpected EOF reading TLS ClientHello");
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(())
}

/// Mode A: Local Base-URL Reverse Proxy (`/s/<service>/<rest>`).
async fn handle_reverse_proxy(
    mut client: TcpStream,
    req: HttpRequest,
    state: ProxyState,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    let Some(after_prefix) = req.target.strip_prefix("/s/") else {
        write_json_error(
            &mut client,
            404,
            "SERVICE_NOT_FOUND",
            "Missing service name in /s/<service>/<path>",
        )
        .await?;
        return Ok(());
    };

    let (service, rest_path) = match after_prefix.find(['/', '?']) {
        Some(idx) => {
            let svc = &after_prefix[..idx];
            let tail = &after_prefix[idx..];
            let rest = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (svc, rest)
        }
        None => (after_prefix, "/".to_string()),
    };

    if service.is_empty() {
        write_json_error(
            &mut client,
            404,
            "SERVICE_NOT_FOUND",
            "Empty service name in /s/<service>/<path>",
        )
        .await?;
        return Ok(());
    }

    let Some(binding) = state.runtime.find_binding(service).cloned() else {
        write_json_error(
            &mut client,
            404,
            "UNKNOWN_SERVICE",
            &format!("No phantom token binding registered for service \"{service}\""),
        )
        .await?;
        return Ok(());
    };

    let parsed = match parse_http_url(&binding.upstream_base_url) {
        Ok(p) => p,
        Err(err) => {
            write_json_error(
                &mut client,
                502,
                "INVALID_UPSTREAM_URL",
                &format!("Invalid upstream URL for \"{service}\": {err}"),
            )
            .await?;
            return Ok(());
        }
    };

    let raw_upstream_path = join_base_and_rest_path(&parsed.path_and_query, &rest_path);
    let forward_path = normalize_request_target(&raw_upstream_path);

    let cost_cents = match parse_declared_cost_cents(&req.headers) {
        Ok(c) => c,
        Err(err) => {
            write_json_error(&mut client, 400, "INVALID_COST_HEADER", &err.to_string()).await?;
            return Ok(());
        }
    };

    let scan_buf = serialize_headers_and_body_for_scan(&req.headers, &req.body);
    let check_host = parsed.connect_addr();

    let decision = state.runtime.check_request(
        &check_host,
        &req.method,
        &raw_upstream_path,
        &scan_buf,
        cost_cents,
        Some(&binding.service),
    );
    let Some(event_id) =
        authorize_decision(&mut client, decision, Some(&binding.service), &state).await?
    else {
        return Ok(());
    };

    // Build outbound headers: swap phantom token -> real secret (or inject auth header)
    // ONLY if upstream scheme + host:port is pinned to this binding.
    let is_pinned = binding.is_pinned_target(&parsed.scheme, &check_host);
    let mut out_headers = Vec::with_capacity(req.headers.len() + 3);
    for (name, val) in &req.headers {
        if is_stripped_forward_header(name) {
            continue;
        }
        // Rebuild the configured credential header once, even if an SDK sent
        // a different prefix or placed its phantom in a different header.
        if is_pinned
            && (name.eq_ignore_ascii_case(&binding.inject_header)
                || val.contains(&binding.phantom_token))
        {
            continue;
        }
        out_headers.push((name.clone(), Zeroizing::new(sanitize_header_value(val))));
    }
    if is_pinned && binding.hub_forward.is_some() {
        return forward_via_hub(
            &mut client,
            &binding,
            &parsed,
            &req.method,
            &forward_path,
            out_headers,
            &req.body,
            event_id,
            &state,
        )
        .await;
    }
    if is_pinned && !binding.inject_header.is_empty() {
        let credential = match credential_header(&binding, &state, false).await {
            Ok(value) => value,
            Err(err) => {
                state.runtime.record_upstream_status_for(event_id, 0);
                write_json_error(
                    &mut client,
                    502,
                    "OAUTH_TOKEN_UNAVAILABLE",
                    &state.runtime.redact_text(&err.to_string()),
                )
                .await?;
                return Ok(());
            }
        };
        out_headers.push((binding.inject_header.clone(), credential));
    }

    let is_llm_service = matches!(
        binding.service.to_ascii_lowercase().as_str(),
        "openai" | "anthropic" | "gemini" | "llm"
    );

    forward_http_request(
        &mut client,
        &parsed,
        &req.method,
        &forward_path,
        out_headers,
        &req.body,
        event_id,
        is_llm_service,
        binding
            .oauth_connection_id
            .as_ref()
            .map(|_| binding.clone()),
        &state,
        shutdown_rx,
    )
    .await
}

/// Mode B: HTTP/HTTPS Forward Proxy (`GET/POST http(s)://host/path HTTP/1.1`).
async fn handle_forward_proxy(
    mut client: TcpStream,
    req: HttpRequest,
    parsed: ParsedHttpUrl,
    state: ProxyState,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    let cost_cents = match parse_declared_cost_cents(&req.headers) {
        Ok(c) => c,
        Err(err) => {
            write_json_error(&mut client, 400, "INVALID_COST_HEADER", &err.to_string()).await?;
            return Ok(());
        }
    };

    let scan_buf = serialize_headers_and_body_for_scan(&req.headers, &req.body);
    let check_host = parsed.connect_addr();

    // Look up matching PhantomTokenBinding (by detected phantom token or pinned scheme+host:port)
    // so per-binding `allowed_methods` and `allowed_path_prefixes` are enforced in Mode B too!
    let matched_service = find_mode_b_service_hint(
        state.runtime.bindings(),
        &parsed.scheme,
        &check_host,
        &req.headers,
        &req.body,
    );

    let decision = state.runtime.check_request(
        &check_host,
        &req.method,
        &parsed.path_and_query,
        &scan_buf,
        cost_cents,
        matched_service.as_deref(),
    );
    let Some(event_id) =
        authorize_decision(&mut client, decision, matched_service.as_deref(), &state).await?
    else {
        return Ok(());
    };

    let forward_path = normalize_request_target(&parsed.path_and_query);

    // Swap phantom token -> real secret ONLY for bindings whose pinned scheme + host:port match.
    let matched_binding = matched_service.as_deref().and_then(|service| {
        state
            .runtime
            .find_binding(service)
            .filter(|binding| binding.is_pinned_target(&parsed.scheme, &check_host))
            .cloned()
    });
    let should_inject = matched_binding.as_ref().is_some_and(|binding| {
        req.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case(&binding.inject_header)
                || value.contains(&binding.phantom_token)
        })
    });
    let brokered = should_inject
        && matched_binding
            .as_ref()
            .is_some_and(|binding| binding.hub_forward.is_some());
    let credential = if should_inject && !brokered {
        match credential_header(matched_binding.as_ref().expect("checked"), &state, false).await {
            Ok(value) => Some(value),
            Err(err) => {
                state.runtime.record_upstream_status_for(event_id, 0);
                write_json_error(
                    &mut client,
                    502,
                    "OAUTH_TOKEN_UNAVAILABLE",
                    &state.runtime.redact_text(&err.to_string()),
                )
                .await?;
                return Ok(());
            }
        }
    } else {
        None
    };
    let mut out_headers = Vec::with_capacity(req.headers.len() + 2);
    for (name, val) in &req.headers {
        if is_stripped_forward_header(name) {
            continue;
        }
        if should_inject
            && matched_binding.as_ref().is_some_and(|binding| {
                name.eq_ignore_ascii_case(&binding.inject_header)
                    || val.contains(&binding.phantom_token)
            })
        {
            continue;
        }
        out_headers.push((name.clone(), Zeroizing::new(sanitize_header_value(val))));
    }
    if brokered {
        return forward_via_hub(
            &mut client,
            matched_binding.as_ref().expect("checked"),
            &parsed,
            &req.method,
            &forward_path,
            out_headers,
            &req.body,
            event_id,
            &state,
        )
        .await;
    }
    if let (Some(binding), Some(credential)) = (matched_binding.as_ref(), credential) {
        out_headers.push((binding.inject_header.clone(), credential));
    }

    forward_http_request(
        &mut client,
        &parsed,
        &req.method,
        &forward_path,
        out_headers,
        &req.body,
        event_id,
        false,
        matched_binding.filter(|binding| should_inject && binding.oauth_connection_id.is_some()),
        &state,
        shutdown_rx,
    )
    .await
}

/// Largest `POST /api/wrap/forward` reply read from Loop Hub: a 4 MiB body is about 5.6 MiB of
/// base64, plus response headers and the JSON envelope.
const HUB_FORWARD_MAX_REPLY_BYTES: usize = 8 * 1024 * 1024;
/// Loop Hub gives the destination 30 s; this adds headroom for the hub round trip.
const HUB_FORWARD_TIMEOUT: Duration = Duration::from_secs(45);
const HUB_FORWARD_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];
/// Caller credential and framing headers never sent to Loop Hub for a brokered request.
const HUB_FORWARD_DROPPED_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "host",
    "content-length",
    "accept-encoding",
];
const HUB_FORWARD_MAX_APPROVAL_POLL: Duration = Duration::from_secs(5);

#[derive(Deserialize)]
struct HubForwardReply {
    status: u16,
    #[serde(default)]
    headers: std::collections::BTreeMap<String, String>,
    #[serde(default, rename = "bodyBase64")]
    body_base64: String,
    #[serde(default)]
    truncated: bool,
}

/// Sends one pinned request of a brokered Vault binding through Loop Hub
/// (`POST {hub}/api/wrap/forward`), which adds the credential, and returns the destination's
/// status, headers, and body to the child. A `409 APPROVAL_REQUIRED` prints the approve link on
/// stderr and re-sends the same request until the owner decides or the approval wait
/// (`--approval-timeout`) ends; then the child gets `403 APPROVAL_REQUIRED`.
#[allow(clippy::too_many_arguments)]
async fn forward_via_hub(
    client: &mut TcpStream,
    binding: &crate::envelope::PhantomTokenBinding,
    upstream: &ParsedHttpUrl,
    method: &str,
    upstream_path: &str,
    headers: Vec<(String, Zeroizing<String>)>,
    body: &[u8],
    event_id: u64,
    state: &ProxyState,
) -> Result<()> {
    let target = binding
        .hub_forward
        .as_ref()
        .expect("forward_via_hub requires a brokered binding");
    let method = method.trim().to_ascii_uppercase();
    if !HUB_FORWARD_METHODS.contains(&method.as_str()) {
        state.runtime.record_upstream_status_for(event_id, 405);
        write_json_error(
            client,
            405,
            "METHOD_NOT_ALLOWED",
            "Loop Hub forwards only GET, HEAD, POST, PUT, PATCH, and DELETE for this service",
        )
        .await?;
        return Ok(());
    }
    if body.len() > MAX_BODY_BYTES {
        state.runtime.record_upstream_status_for(event_id, 413);
        write_json_error(
            client,
            413,
            "REQUEST_TOO_LARGE",
            &format!("Request body exceeds {MAX_BODY_BYTES} bytes"),
        )
        .await?;
        return Ok(());
    }

    let mut forward_headers = serde_json::Map::new();
    for (name, value) in &headers {
        let lower = name.to_ascii_lowercase();
        if HUB_FORWARD_DROPPED_HEADERS.contains(&lower.as_str())
            || lower.eq_ignore_ascii_case(&binding.inject_header)
        {
            continue;
        }
        let joined = match forward_headers.get(&lower).and_then(serde_json::Value::as_str) {
            Some(existing) => format!("{existing}, {}", value.as_str()),
            None => value.to_string(),
        };
        forward_headers.insert(lower, json!(joined));
    }
    let mut payload = json!({
        "method": method,
        "url": format!("{}://{}{}", upstream.scheme, upstream.host_header(), upstream_path),
        "headers": forward_headers,
    });
    match (&target.connection_id, &target.vault_key) {
        (Some(connection_id), _) => payload["connectionId"] = json!(connection_id),
        (None, Some(vault_key)) => payload["vaultKey"] = json!(vault_key),
        (None, None) => bail!("Brokered Vault binding has no connectionId or vaultKey"),
    }
    if !body.is_empty() {
        payload["bodyBase64"] = json!(STANDARD.encode(body));
    }
    let endpoint = format!("{}/api/wrap/forward", target.hub_url.trim_end_matches('/'));
    let approval_deadline = state
        .wire_approval
        .as_ref()
        .map(|config| tokio::time::Instant::now() + Duration::from_secs(config.timeout_secs.max(1)));
    let mut announced_approval = false;
    let mut poll_wait = Duration::from_secs(1);

    let reply = loop {
        let response = request_hub_json_capped(
            "POST",
            &endpoint,
            target.hub_token.as_deref().map(String::as_str),
            None,
            Some(&payload),
            HUB_FORWARD_TIMEOUT,
            HUB_FORWARD_MAX_REPLY_BYTES,
        )
        .await;
        let (status, value) = match response {
            Ok(resp) => (resp.status, resp.body),
            Err(err) => {
                state.runtime.record_upstream_status_for(event_id, 0);
                let message = sanitize_terminal_text(&state.runtime.redact_text(&format!(
                    "Loop Hub could not forward the request: {err:#}"
                )));
                write_json_error(client, 502, "HUB_FORWARD_FAILED", &message).await?;
                return Ok(());
            }
        };
        let text_field = |key: &str| {
            value
                .get(key)
                .and_then(serde_json::Value::as_str)
                .map(sanitize_terminal_text)
                .filter(|s| !s.is_empty())
        };
        if (200..300).contains(&status) {
            match serde_json::from_value::<HubForwardReply>(value) {
                Ok(reply) => break reply,
                Err(_) => {
                    state.runtime.record_upstream_status_for(event_id, 0);
                    write_json_error(
                        client,
                        502,
                        "HUB_FORWARD_FAILED",
                        "Loop Hub returned an invalid forward response",
                    )
                    .await?;
                    return Ok(());
                }
            }
        }
        let code = text_field("code").unwrap_or_default();
        if status == 409 && code == "APPROVAL_REQUIRED" {
            let approval_id = text_field("approvalId");
            let approve_url = text_field("approveUrl");
            if !announced_approval {
                announced_approval = true;
                eprintln!(
                    "[loop wrap] approval required for {} {} {}: approve in Loop{}",
                    sanitize_terminal_text(&binding.service),
                    method,
                    sanitize_terminal_text(&upstream.host),
                    approve_url
                        .as_deref()
                        .map(|url| format!(" at {url}"))
                        .unwrap_or_default()
                );
            }
            let remaining = approval_deadline
                .map(|deadline| deadline.saturating_duration_since(tokio::time::Instant::now()))
                .unwrap_or_default();
            if remaining > poll_wait {
                tokio::time::sleep(poll_wait).await;
                poll_wait = (poll_wait * 2).min(HUB_FORWARD_MAX_APPROVAL_POLL);
                continue;
            }
            state.runtime.record_upstream_status_for(event_id, 403);
            let message = text_field("error")
                .unwrap_or_else(|| "The owner must approve this request in Loop".into());
            write_approval_error(
                client,
                "APPROVAL_REQUIRED",
                &message,
                approval_id.as_deref(),
                approve_url.as_deref(),
            )
            .await?;
            return Ok(());
        }
        let relay_status = if matches!(status, 400 | 403 | 413) { status } else { 502 };
        state.runtime.record_upstream_status_for(event_id, relay_status);
        let code = if code.is_empty() { "HUB_FORWARD_FAILED".to_string() } else { code };
        let message = text_field("error")
            .map(|msg| format!("Loop Hub refused the request (HTTP {status}): {msg}"))
            .unwrap_or_else(|| format!("Loop Hub refused the request (HTTP {status})"));
        write_json_error(client, relay_status, &code, &state.runtime.redact_text(&message)).await?;
        return Ok(());
    };

    let Ok(body_bytes) = STANDARD.decode(reply.body_base64.as_bytes()) else {
        state.runtime.record_upstream_status_for(event_id, 0);
        write_json_error(
            client,
            502,
            "HUB_FORWARD_FAILED",
            "Loop Hub returned an invalid forward body",
        )
        .await?;
        return Ok(());
    };
    state.runtime.record_upstream_status_for(event_id, reply.status);
    let no_body = method == "HEAD" || matches!(reply.status, 100..=199 | 204 | 304);
    let redacted_body = state.runtime.redact_bytes(&body_bytes);
    let response_headers: Vec<(String, String)> = reply
        .headers
        .into_iter()
        .filter(|(name, _)| !name.is_empty() && name.bytes().all(is_valid_http_token_byte))
        .collect();
    let mut out = Vec::with_capacity(256 + redacted_body.len());
    out.extend_from_slice(
        format!(
            "HTTP/1.1 {} {}\r\n",
            reply.status,
            default_reason_phrase(reply.status)
        )
        .as_bytes(),
    );
    write_redacted_response_headers(&mut out, &response_headers, &state.runtime);
    if reply.truncated {
        out.extend_from_slice(b"X-Loop-Truncated: true\r\n");
    }
    if !no_body {
        out.extend_from_slice(format!("Content-Length: {}\r\n", redacted_body.len()).as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    if !no_body {
        out.extend_from_slice(&redacted_body);
    }
    let _ = tokio::time::timeout(IO_TIMEOUT, client.write_all(&out)).await;
    let _ = client.flush().await;
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OAuthTokenReply {
    access_token: String,
    #[serde(default)]
    expires_at: Option<u64>,
    #[serde(default)]
    token_type: Option<String>,
}

impl Drop for OAuthTokenReply {
    fn drop(&mut self) {
        self.access_token.zeroize();
    }
}

async fn credential_header(
    binding: &crate::envelope::PhantomTokenBinding,
    state: &ProxyState,
    force_refresh: bool,
) -> Result<Zeroizing<String>> {
    let Some(connection_id) = binding.oauth_connection_id.as_deref() else {
        let mut value = Zeroizing::new(format!("{}{}", binding.inject_prefix, binding.real_secret));
        value.retain(|c| !matches!(c, '\r' | '\n' | '\0'));
        return Ok(value);
    };
    if force_refresh {
        state.runtime.invalidate_oauth_token(connection_id).await;
    }
    let now = crate::identity::now_unix_secs();
    let (token, token_type) = match state.runtime.cached_oauth_token(connection_id, now).await {
        Some(cached) => cached,
        None => {
            let hub_url = binding
                .oauth_hub_url
                .as_deref()
                .ok_or_else(|| anyhow!("OAuth binding is missing oauth_hub_url"))?;
            let endpoint = format!("{}/api/wrap/oauth-token", hub_url.trim_end_matches('/'));
            let payload = if force_refresh {
                json!({ "connectionId": connection_id, "forceRefresh": true })
            } else {
                json!({ "connectionId": connection_id })
            };
            let (status, value) = request_hub_json(
                "POST",
                &endpoint,
                binding.oauth_hub_token.as_deref(),
                None,
                Some(&payload),
                IO_TIMEOUT,
            )
            .await
            .context("Failed to refresh OAuth access token")?;
            if !(200..300).contains(&status) {
                let detail = value
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .map(sanitize_terminal_text)
                    .filter(|s| !s.is_empty())
                    .map(|s| format!(": {s}"))
                    .unwrap_or_default();
                bail!("OAuth token broker returned HTTP {status}{detail}");
            }
            let mut reply: OAuthTokenReply = serde_json::from_value(value)
                .context("OAuth token broker returned an invalid response")?;
            if reply.access_token.trim().is_empty() {
                bail!("OAuth token broker returned an empty access token");
            }
            let token = Zeroizing::new(reply.access_token.clone());
            let token_type = reply.token_type.clone();
            let expires_at = reply.expires_at.map(normalize_unix_timestamp_secs);
            state
                .runtime
                .cache_oauth_token(
                    connection_id.to_string(),
                    std::mem::take(&mut reply.access_token),
                    expires_at,
                    token_type.clone(),
                )
                .await;
            (token, token_type)
        }
    };
    let prefix = if binding.inject_prefix.is_empty() {
        token_type
            .as_deref()
            .filter(|kind| !kind.trim().is_empty())
            .map(|kind| format!("{} ", kind.trim()))
            .unwrap_or_default()
    } else {
        binding.inject_prefix.clone()
    };
    let mut value = Zeroizing::new(format!("{prefix}{}", token.as_str()));
    value.retain(|c| !matches!(c, '\r' | '\n' | '\0'));
    Ok(value)
}

fn find_mode_b_service_hint(
    bindings: &[crate::envelope::PhantomTokenBinding],
    scheme: &str,
    check_host: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Option<String> {
    // 1. Prefer a binding pinned to this destination whose phantom token appears in the request.
    for b in bindings {
        if b.is_pinned_target(scheme, check_host) {
            let in_headers = headers.iter().any(|(_, v)| v.contains(&b.phantom_token));
            let in_body = find_subslice(body, b.phantom_token.as_bytes()).is_some();
            if in_headers || in_body {
                return Some(b.service.clone());
            }
        }
    }
    // 2. Otherwise match any binding pinned to this scheme + host:port.
    for b in bindings {
        if b.is_pinned_target(scheme, check_host) {
            return Some(b.service.clone());
        }
    }
    None
}

/// Forwards an HTTP/1.1 request over validated TCP or TLS 1.3/1.2, reads and redacts the upstream
/// response (using sliding-window Aho-Corasick streaming passthrough for SSE/streaming responses),
/// updates race-free audit status + consecutive-error/thrash metrics, and writes sanitized output.
#[allow(clippy::too_many_arguments)]
async fn forward_http_request(
    client: &mut TcpStream,
    parsed: &ParsedHttpUrl,
    method: &str,
    upstream_path: &str,
    mut headers: Vec<(String, Zeroizing<String>)>,
    body: &[u8],
    event_id: u64,
    meter_llm_usage: bool,
    oauth_binding: Option<crate::envelope::PhantomTokenBinding>,
    state: &ProxyState,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    let can_retry_oauth = oauth_binding.is_some()
        && matches!(
            method.to_ascii_uppercase().as_str(),
            "GET" | "HEAD" | "PUT" | "DELETE" | "OPTIONS"
        );
    let mut retried_oauth = false;
    let (mut upstream, mut head) = loop {
        let mut upstream = match connect_validated_upstream(parsed, state).await {
            Ok(s) => s,
            Err(ConnectError::ProxyLoop(msg)) => {
                state.runtime.record_upstream_status_for(event_id, 400);
                write_json_error(client, 400, "PROXY_LOOP_BLOCKED", &msg).await?;
                return Ok(());
            }
            Err(ConnectError::SsrfBlocked(msg)) => {
                state.runtime.record_upstream_status_for(event_id, 403);
                write_json_error(client, 403, "SSRF_IP_BLOCKED", &msg).await?;
                return Ok(());
            }
            Err(ConnectError::Timeout(msg)) => {
                state.runtime.record_upstream_status_for(event_id, 0);
                write_json_error(client, 504, "UPSTREAM_CONNECT_TIMEOUT", &msg).await?;
                return Ok(());
            }
            Err(ConnectError::Failed(msg)) => {
                state.runtime.record_upstream_status_for(event_id, 0);
                write_json_error(client, 502, "UPSTREAM_CONNECT_FAILED", &msg).await?;
                return Ok(());
            }
        };

        // Assemble HTTP/1.1 request wire bytes, forcing identity encoding so compressed
        // responses can never bypass token redaction.
        let header_len: usize = headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum();
        let mut wire = Zeroizing::new(Vec::with_capacity(
            256 + header_len + body.len() + method.len() + upstream_path.len() + parsed.host.len(),
        ));
        wire.extend_from_slice(method.as_bytes());
        wire.extend_from_slice(b" ");
        wire.extend_from_slice(upstream_path.as_bytes());
        wire.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        wire.extend_from_slice(parsed.host_header().as_bytes());
        wire.extend_from_slice(b"\r\nAccept-Encoding: identity\r\n");
        for (name, val) in &headers {
            wire.extend_from_slice(name.as_bytes());
            wire.extend_from_slice(b": ");
            wire.extend_from_slice(val.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
        if !body.is_empty()
            || method.eq_ignore_ascii_case("POST")
            || method.eq_ignore_ascii_case("PUT")
            || method.eq_ignore_ascii_case("PATCH")
        {
            wire.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        wire.extend_from_slice(b"Connection: close\r\n\r\n");
        wire.extend_from_slice(body);

        let write = tokio::time::timeout(IO_TIMEOUT, upstream.write_all(&wire)).await;
        drop(wire);
        match write {
            Err(_) => {
                state.runtime.record_upstream_status_for(event_id, 0);
                write_json_error(
                    client,
                    504,
                    "UPSTREAM_WRITE_TIMEOUT",
                    "Upstream write timed out",
                )
                .await?;
                return Ok(());
            }
            Ok(Err(err)) => {
                state.runtime.record_upstream_status_for(event_id, 0);
                write_json_error(
                    client,
                    502,
                    "UPSTREAM_WRITE_FAILED",
                    &format!("Upstream write failed: {err}"),
                )
                .await?;
                return Ok(());
            }
            Ok(Ok(())) => {}
        }
        let _ = upstream.flush().await;

        let head = match read_http_response_head(&mut upstream).await {
            Ok(h) => h,
            Err(err) => {
                state.runtime.record_upstream_status_for(event_id, 0);
                write_json_error(
                    client,
                    502,
                    "UPSTREAM_READ_FAILED",
                    &format!("Failed to read upstream response headers: {err}"),
                )
                .await?;
                return Ok(());
            }
        };
        let content_type = head
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.to_ascii_lowercase())
            .unwrap_or_default();
        let streaming = content_type.contains("text/event-stream")
            || (head.is_chunked && !content_type.contains("application/json"));
        if head.status == 401 && can_retry_oauth && !retried_oauth && !streaming {
            let binding = oauth_binding
                .as_ref()
                .expect("OAuth retry requires a binding");
            let credential = match credential_header(binding, state, true).await {
                Ok(value) => value,
                Err(err) => {
                    state.runtime.record_upstream_status_for(event_id, 0);
                    write_json_error(
                        client,
                        502,
                        "OAUTH_TOKEN_UNAVAILABLE",
                        &state.runtime.redact_text(&err.to_string()),
                    )
                    .await?;
                    return Ok(());
                }
            };
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case(&binding.inject_header));
            headers.push((binding.inject_header.clone(), credential));
            retried_oauth = true;
            continue;
        }
        break (upstream, head);
    };

    head.reason = state.runtime.redact_text(&head.reason);
    state
        .runtime
        .record_upstream_status_for(event_id, head.status);

    let no_body =
        method.eq_ignore_ascii_case("HEAD") || matches!(head.status, 100..=199 | 204 | 304);
    let content_type = head
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .unwrap_or_default();
    let is_sse = content_type.contains("text/event-stream");
    let is_json = content_type.contains("application/json");

    // Stream SSE (`text/event-stream`) and non-JSON chunked responses directly with sliding-window
    // Aho-Corasick redaction without buffering the full body or hitting 30s single-read stalls!
    if !no_body && (is_sse || (head.is_chunked && !is_json)) {
        return stream_redacted_response(
            client,
            &mut upstream,
            head,
            meter_llm_usage || is_sse,
            &state.runtime,
            shutdown_rx,
        )
        .await;
    }

    // Fast buffered path for bounded non-streaming responses (JSON, fixed Content-Length, HEAD, etc.).
    let body_bytes = if no_body {
        Vec::new()
    } else if head.is_chunked {
        match read_chunked_body(&mut upstream, &mut head.leftover).await {
            Ok(b) => b,
            Err(err) => {
                write_json_error(
                    client,
                    502,
                    "UPSTREAM_READ_FAILED",
                    &format!("Failed to read chunked upstream response: {err}"),
                )
                .await?;
                return Ok(());
            }
        }
    } else if let Some(len) = head.content_length {
        if len > MAX_BODY_BYTES {
            write_json_error(
                client,
                502,
                "UPSTREAM_BODY_TOO_LARGE",
                &format!("Upstream response body exceeds cap ({len} > {MAX_BODY_BYTES})"),
            )
            .await?;
            return Ok(());
        }
        match read_exact_body(&mut upstream, &mut head.leftover, len).await {
            Ok(b) => b,
            Err(err) => {
                write_json_error(
                    client,
                    502,
                    "UPSTREAM_READ_FAILED",
                    &format!("Failed to read upstream response body: {err}"),
                )
                .await?;
                return Ok(());
            }
        }
    } else {
        match read_eof_body(&mut upstream, &mut head.leftover).await {
            Ok(b) => b,
            Err(err) => {
                write_json_error(
                    client,
                    502,
                    "UPSTREAM_READ_FAILED",
                    &format!("Failed to read upstream EOF response: {err}"),
                )
                .await?;
                return Ok(());
            }
        }
    };

    // Scrub ALL real secrets from response headers and response body before returning to child.
    let redacted_body = state.runtime.redact_bytes(&body_bytes);

    if meter_llm_usage || is_json {
        if let Some(usage) = extract_llm_token_usage(&redacted_body) {
            let model = extract_llm_model(&redacted_body);
            state.runtime.record_llm_usage_with_model(usage, model.as_deref());
        }
    }

    let mut out = Vec::with_capacity(256 + redacted_body.len());
    out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", head.status, head.reason).as_bytes());
    write_redacted_response_headers(&mut out, &head.headers, &state.runtime);
    if !no_body {
        out.extend_from_slice(format!("Content-Length: {}\r\n", redacted_body.len()).as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    if !no_body {
        out.extend_from_slice(&redacted_body);
    }

    let _ = tokio::time::timeout(IO_TIMEOUT, client.write_all(&out)).await;
    let _ = client.flush().await;
    Ok(())
}

fn write_redacted_response_headers(
    out: &mut Vec<u8>,
    headers: &[(String, String)],
    runtime: &EnvelopeRuntime,
) {
    for (name, val) in headers {
        let lower = name.to_ascii_lowercase();
        if lower == "content-length"
            || lower == "transfer-encoding"
            || lower == "connection"
            || lower == "keep-alive"
        {
            continue;
        }
        if runtime.redact_text(name) != *name {
            continue;
        }
        let safe_val = sanitize_header_value(&runtime.redact_text(val));
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(safe_val.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
}

async fn write_http_chunk(client: &mut TcpStream, data: &[u8]) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let header = format!("{:x}\r\n", data.len());
    client.write_all(header.as_bytes()).await?;
    client.write_all(data).await?;
    client.write_all(b"\r\n").await?;
    client.flush().await?;
    Ok(())
}

/// Streams SSE / chunked responses directly to `client` using `Transfer-Encoding: chunked`
/// and a bounded sliding-window `StreamRedactor`. Supports immediate breaker teardown and
/// lightweight SSE LLM token usage metering.
async fn stream_redacted_response<S: AsyncRead + Unpin>(
    client: &mut TcpStream,
    upstream: &mut S,
    mut head: HttpResponseHead,
    meter_usage: bool,
    runtime: &EnvelopeRuntime,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    let mut header_wire = Vec::with_capacity(256);
    header_wire
        .extend_from_slice(format!("HTTP/1.1 {} {}\r\n", head.status, head.reason).as_bytes());
    write_redacted_response_headers(&mut header_wire, &head.headers, runtime);
    header_wire.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    header_wire.extend_from_slice(b"Connection: close\r\n\r\n");
    client.write_all(&header_wire).await?;
    client.flush().await?;

    let mut redactor = runtime.stream_redactor();
    let mut usage_capture: Vec<u8> = Vec::new();
    const MAX_USAGE_CAPTURE: usize = 64 * 1024;

    let mut record_usage_slice = |slice: &[u8]| {
        if !meter_usage || slice.is_empty() {
            return;
        }
        if slice.windows(5).any(|w| w == b"usage") || !usage_capture.is_empty() {
            if usage_capture.len() < MAX_USAGE_CAPTURE {
                let take = slice.len().min(MAX_USAGE_CAPTURE - usage_capture.len());
                usage_capture.extend_from_slice(&slice[..take]);
            }
        }
    };

    if head.is_chunked {
        loop {
            let line_bytes =
                match read_crlf_line_stream(upstream, &mut head.leftover, runtime, shutdown_rx)
                    .await
                {
                    Ok(l) => l,
                    Err(_) => break,
                };
            let Ok(line_str) = std::str::from_utf8(&line_bytes) else {
                break;
            };
            let size_hex = line_str.split(';').next().unwrap_or("").trim();
            let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
                break;
            };
            if chunk_len == 0 {
                // Consume bounded trailers
                for _ in 0..=MAX_CHUNK_TRAILER_LINES {
                    match read_crlf_line_stream(upstream, &mut head.leftover, runtime, shutdown_rx)
                        .await
                    {
                        Ok(t) if t.is_empty() => break,
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
                break;
            }
            if chunk_len > MAX_BODY_BYTES {
                break;
            }
            if ensure_buffered_stream(
                upstream,
                &mut head.leftover,
                chunk_len + 2,
                runtime,
                shutdown_rx,
            )
            .await
            .is_err()
            {
                break;
            }
            if &head.leftover[chunk_len..chunk_len + 2] != b"\r\n" {
                break;
            }
            let emitted = redactor.push(&head.leftover[..chunk_len]);
            head.leftover.drain(..chunk_len + 2);
            if !emitted.is_empty() {
                record_usage_slice(&emitted);
                if write_http_chunk(client, &emitted).await.is_err() {
                    return Ok(());
                }
            }
        }
    } else if let Some(mut remaining) = head.content_length {
        if !head.leftover.is_empty() {
            let take = head.leftover.len().min(remaining);
            let emitted = redactor.push(&head.leftover[..take]);
            remaining -= take;
            if !emitted.is_empty() {
                record_usage_slice(&emitted);
                if write_http_chunk(client, &emitted).await.is_err() {
                    return Ok(());
                }
            }
        }
        let mut buf = [0u8; 8192];
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            let read_res = tokio::select! {
                biased;
                _ = runtime.wait_tripped() => break,
                _ = wait_shutdown(shutdown_rx) => break,
                r = tokio::time::timeout(STREAM_IDLE_TIMEOUT, upstream.read(&mut buf[..to_read])) => r,
            };
            match read_res {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    remaining -= n;
                    let emitted = redactor.push(&buf[..n]);
                    if !emitted.is_empty() {
                        record_usage_slice(&emitted);
                        if write_http_chunk(client, &emitted).await.is_err() {
                            return Ok(());
                        }
                    }
                }
            }
        }
    } else {
        // EOF-framed streaming SSE
        if !head.leftover.is_empty() {
            let emitted = redactor.push(&head.leftover);
            head.leftover.clear();
            if !emitted.is_empty() {
                record_usage_slice(&emitted);
                if write_http_chunk(client, &emitted).await.is_err() {
                    return Ok(());
                }
            }
        }
        let mut buf = [0u8; 8192];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = runtime.wait_tripped() => break,
                _ = wait_shutdown(shutdown_rx) => break,
                r = tokio::time::timeout(STREAM_IDLE_TIMEOUT, upstream.read(&mut buf)) => r,
            };
            match read_res {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    let emitted = redactor.push(&buf[..n]);
                    if !emitted.is_empty() {
                        record_usage_slice(&emitted);
                        if write_http_chunk(client, &emitted).await.is_err() {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }

    let tail = redactor.finish();
    if !tail.is_empty() {
        record_usage_slice(&tail);
        let _ = write_http_chunk(client, &tail).await;
    }

    if meter_usage && !usage_capture.is_empty() {
        if let Some(usage) = extract_llm_token_usage(&usage_capture) {
            let model = extract_llm_model(&usage_capture);
            runtime.record_llm_usage_with_model(usage, model.as_deref());
        }
    }

    let _ = client.write_all(b"0\r\n\r\n").await;
    let _ = client.flush().await;
    Ok(())
}

async fn read_crlf_line_stream<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    runtime: &EnvelopeRuntime,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<Vec<u8>> {
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(pos) = find_subslice(buf, b"\r\n") {
            let line = buf[..pos].to_vec();
            buf.drain(..pos + 2);
            return Ok(line);
        }
        if buf.len() > MAX_HEADER_BYTES {
            bail!("Chunk line exceeds limit");
        }
        let res = tokio::select! {
            biased;
            _ = runtime.wait_tripped() => bail!("Circuit breaker tripped"),
            _ = wait_shutdown(shutdown_rx) => bail!("Proxy shutdown"),
            r = tokio::time::timeout(STREAM_IDLE_TIMEOUT, stream.read(&mut tmp)) => r,
        };
        let n = res
            .map_err(|_| anyhow!("Timed out reading streaming chunk line"))?
            .context("I/O error reading streaming chunk line")?;
        if n == 0 {
            bail!("Unexpected EOF while reading chunked stream");
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn ensure_buffered_stream<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    needed: usize,
    runtime: &EnvelopeRuntime,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    let mut tmp = [0u8; 8192];
    while buf.len() < needed {
        let to_read = (needed - buf.len()).min(tmp.len());
        let res = tokio::select! {
            biased;
            _ = runtime.wait_tripped() => bail!("Circuit breaker tripped"),
            _ = wait_shutdown(shutdown_rx) => bail!("Proxy shutdown"),
            r = tokio::time::timeout(STREAM_IDLE_TIMEOUT, stream.read(&mut tmp[..to_read])) => r,
        };
        let n = res
            .map_err(|_| anyhow!("Timed out reading streaming chunk data"))?
            .context("I/O error reading streaming chunk data")?;
        if n == 0 {
            bail!("Unexpected EOF while reading chunk data");
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(())
}

async fn read_http_request(stream: &mut TcpStream) -> Result<Option<HttpRequest>> {
    let Some((header_block, mut leftover)) = read_header_block(stream).await? else {
        return Ok(None);
    };
    let header_str =
        std::str::from_utf8(&header_block).context("HTTP request headers must be valid UTF-8")?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| anyhow!("Empty HTTP request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow!("Missing HTTP method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| anyhow!("Missing HTTP target"))?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| anyhow!("Missing HTTP version"))?;
    if !version.starts_with("HTTP/1.") || parts.next().is_some() {
        bail!("Unsupported or malformed HTTP version \"{version}\"");
    }

    let headers = parse_headers(lines)?;

    // Reject Transfer-Encoding + Content-Length smuggling and unknown Transfer-Encoding values.
    let (content_length, is_chunked) = validate_body_framing(&headers)?;

    // Support `Expect: 100-continue` cleanly for clients like `curl`.
    if headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("expect") && v.eq_ignore_ascii_case("100-continue"))
    {
        if content_length.is_some_and(|n| n > MAX_BODY_BYTES) {
            bail!("Payload too large");
        }
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .context("Failed to send 100 Continue")?;
        stream.flush().await?;
    }

    let body = if method.eq_ignore_ascii_case("CONNECT") {
        Vec::new()
    } else if is_chunked {
        read_chunked_body(stream, &mut leftover).await?
    } else if let Some(len) = content_length {
        if len > MAX_BODY_BYTES {
            bail!("Payload too large ({len} bytes > {MAX_BODY_BYTES} cap)");
        }
        read_exact_body(stream, &mut leftover, len).await?
    } else {
        Vec::new()
    };

    Ok(Some(HttpRequest {
        method,
        target,
        headers,
        body,
        leftover,
    }))
}

async fn read_http_response_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<HttpResponseHead> {
    read_http_response_head_with_timeout(stream, IO_TIMEOUT).await
}

async fn read_http_response_head_with_timeout<S: AsyncRead + Unpin>(
    stream: &mut S,
    header_timeout: Duration,
) -> Result<HttpResponseHead> {
    let mut carry = Vec::new();
    loop {
        let Some((header_block, leftover)) =
            read_header_block_with_seed_timeout(stream, carry, header_timeout).await?
        else {
            bail!("Upstream closed connection before sending HTTP response headers");
        };
        let header_str = std::str::from_utf8(&header_block)
            .context("Upstream HTTP response headers were not valid UTF-8")?;
        let mut lines = header_str.split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| anyhow!("Empty HTTP status line from upstream"))?;
        let mut parts = status_line.splitn(3, ' ');
        let version = parts
            .next()
            .ok_or_else(|| anyhow!("Missing HTTP version in upstream response"))?;
        if !version.starts_with("HTTP/1.") {
            bail!("Unsupported upstream HTTP version \"{version}\"");
        }
        let status: u16 = parts
            .next()
            .ok_or_else(|| anyhow!("Missing status code in upstream response"))?
            .parse()
            .context("Invalid upstream HTTP status code")?;
        let reason = parts
            .next()
            .unwrap_or_else(|| default_reason_phrase(status))
            .to_string();

        // Skip interim 1xx responses (e.g., 100 Continue).
        if (100..200).contains(&status) && status != 101 {
            carry = leftover;
            continue;
        }

        let headers = parse_headers(lines)?;
        let (content_length, is_chunked) = validate_body_framing(&headers)?;

        return Ok(HttpResponseHead {
            status,
            reason,
            headers,
            content_length,
            is_chunked,
            leftover,
        });
    }
}

async fn read_header_block<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    read_header_block_with_seed_timeout(stream, Vec::new(), IO_TIMEOUT).await
}

async fn read_header_block_with_seed_timeout<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut buf: Vec<u8>,
    header_timeout: Duration,
) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut chunk = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + header_timeout.max(Duration::from_millis(1));
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            let header_bytes = buf[..pos].to_vec();
            let leftover = buf[pos + 4..].to_vec();
            return Ok(Some((header_bytes, leftover)));
        }
        if buf.len() > MAX_HEADER_BYTES {
            bail!("HTTP headers exceed {MAX_HEADER_BYTES} bytes");
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!("Timed out reading HTTP headers");
        }
        let n = tokio::time::timeout(remaining, stream.read(&mut chunk))
            .await
            .map_err(|_| anyhow!("Timed out reading HTTP headers"))?
            .context("I/O error reading HTTP headers")?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            bail!("Unexpected EOF before end of HTTP headers");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn is_valid_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Parses HTTP/1.1 header lines strictly per RFC 9112 §5.1:
/// rejects ANY whitespace before `:` (preventing obs-fold / header-smuggling differentials).
fn parse_headers<'a, I: Iterator<Item = &'a str>>(lines: I) -> Result<Vec<(String, String)>> {
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (raw_name, val) = line
            .split_once(':')
            .ok_or_else(|| anyhow!("Malformed HTTP header line: \"{line}\""))?;
        if raw_name.is_empty() || !raw_name.bytes().all(is_valid_http_token_byte) {
            bail!("Invalid HTTP header name per RFC 9112 §5.1: \"{raw_name}\"");
        }
        headers.push((raw_name.to_string(), val.trim().to_string()));
    }
    Ok(headers)
}

fn validate_body_framing(headers: &[(String, String)]) -> Result<(Option<usize>, bool)> {
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut is_chunked = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            let trimmed = v.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                bail!("Invalid Content-Length header: \"{v}\"");
            }
            let parsed: usize = trimmed
                .parse()
                .map_err(|_| anyhow!("Invalid Content-Length header: \"{v}\""))?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    bail!("Conflicting duplicate Content-Length headers");
                }
            }
            content_length = Some(parsed);
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
            let tokens: Vec<String> = v
                .split(',')
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect();
            if tokens.is_empty() {
                bail!("Empty Transfer-Encoding header");
            }
            for tok in tokens {
                if tok == "chunked" {
                    if is_chunked {
                        bail!("Duplicate chunked Transfer-Encoding");
                    }
                    is_chunked = true;
                } else {
                    bail!("Unsupported Transfer-Encoding value: \"{tok}\"");
                }
            }
        }
    }
    if has_transfer_encoding && content_length.is_some() {
        bail!("Rejected ambiguous message with both Transfer-Encoding and Content-Length");
    }
    Ok((content_length, is_chunked))
}

async fn read_exact_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    leftover: &mut Vec<u8>,
    len: usize,
) -> Result<Vec<u8>> {
    let mut body = Vec::with_capacity(len);
    let take = leftover.len().min(len);
    body.extend_from_slice(&leftover[..take]);
    leftover.drain(..take);

    let mut buf = [0u8; 8192];
    while body.len() < len {
        let remaining = len - body.len();
        let to_read = remaining.min(buf.len());
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut buf[..to_read]))
            .await
            .map_err(|_| anyhow!("Timed out reading HTTP body"))?
            .context("I/O error reading HTTP body")?;
        if n == 0 {
            bail!(
                "Unexpected EOF reading HTTP body (got {} of {} bytes)",
                body.len(),
                len
            );
        }
        body.extend_from_slice(&buf[..n]);
    }
    Ok(body)
}

async fn read_eof_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    leftover: &mut Vec<u8>,
) -> Result<Vec<u8>> {
    read_eof_body_capped(stream, leftover, MAX_BODY_BYTES).await
}

async fn read_eof_body_capped<S: AsyncRead + Unpin>(
    stream: &mut S,
    leftover: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let mut body = std::mem::take(leftover);
    if body.len() > max_bytes {
        bail!("Payload too large (exceeds {max_bytes} bytes)");
    }
    let mut buf = [0u8; 8192];
    loop {
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut buf))
            .await
            .map_err(|_| anyhow!("Timed out reading HTTP EOF body"))?
            .context("I/O error reading HTTP EOF body")?;
        if n == 0 {
            break;
        }
        if body.len() + n > max_bytes {
            bail!("Payload too large (exceeds {max_bytes} bytes)");
        }
        body.extend_from_slice(&buf[..n]);
    }
    Ok(body)
}

async fn read_chunked_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>> {
    read_chunked_body_capped(stream, buf, MAX_BODY_BYTES).await
}

async fn read_chunked_body_capped<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let mut decoded = Vec::new();
    loop {
        let line_bytes = read_crlf_line(stream, buf).await?;
        let line_str = std::str::from_utf8(&line_bytes).context("Chunk size line must be UTF-8")?;
        let size_hex = line_str.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| anyhow!("Invalid chunk size \"{size_hex}\""))?;

        if chunk_len == 0 {
            // Consume bounded trailer lines until the terminating empty line.
            let mut trailer_count = 0usize;
            loop {
                let trailer = read_crlf_line(stream, buf).await?;
                if trailer.is_empty() {
                    break;
                }
                trailer_count += 1;
                if trailer_count > MAX_CHUNK_TRAILER_LINES {
                    bail!(
                        "Chunked message exceeded maximum trailer line limit ({MAX_CHUNK_TRAILER_LINES})"
                    );
                }
            }
            return Ok(decoded);
        }

        if decoded.len().saturating_add(chunk_len) > max_bytes {
            bail!("Payload too large (chunked body exceeds {max_bytes} bytes)");
        }

        ensure_buffered(stream, buf, chunk_len + 2).await?;
        decoded.extend_from_slice(&buf[..chunk_len]);
        if &buf[chunk_len..chunk_len + 2] != b"\r\n" {
            bail!("Malformed chunked encoding: missing CRLF after chunk payload");
        }
        buf.drain(..chunk_len + 2);
    }
}

async fn read_crlf_line<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>> {
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(pos) = find_subslice(buf, b"\r\n") {
            let line = buf[..pos].to_vec();
            buf.drain(..pos + 2);
            return Ok(line);
        }
        if buf.len() > MAX_HEADER_BYTES {
            bail!("Chunk line exceeds limit");
        }
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut tmp))
            .await
            .map_err(|_| anyhow!("Timed out reading chunk line"))?
            .context("I/O error reading chunk line")?;
        if n == 0 {
            bail!("Unexpected EOF while reading chunked stream");
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn ensure_buffered<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    needed: usize,
) -> Result<()> {
    let mut tmp = [0u8; 8192];
    while buf.len() < needed {
        let to_read = (needed - buf.len()).min(tmp.len());
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut tmp[..to_read]))
            .await
            .map_err(|_| anyhow!("Timed out reading chunk data"))?
            .context("I/O error reading chunk data")?;
        if n == 0 {
            bail!("Unexpected EOF while reading chunk data");
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn serialize_headers_and_body_for_scan(headers: &[(String, String)], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + body.len());
    for (k, v) in headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\n");
    }
    out.extend_from_slice(b"\n");
    out.extend_from_slice(body);
    out
}

fn parse_declared_cost_cents(headers: &[(String, String)]) -> Result<u64> {
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("x-loop-cost-cents") {
            let cost = v
                .trim()
                .parse::<u64>()
                .map_err(|_| anyhow!("Invalid X-Loop-Cost-Cents value \"{v}\""))?;
            return Ok(cost);
        }
    }
    Ok(0)
}

pub(crate) fn is_stripped_forward_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "host"
        || lower == "content-length"
        || lower == "accept-encoding"
        || lower == "expect"
        || lower == "x-loop-cost-cents"
        || lower == "x-loop-proxy-auth"
        || lower == "x-loop-action-class"
        || lower == "x-loop-risk"
        || HOP_BY_HOP_HEADERS.contains(&lower.as_str())
}

fn sanitize_header_value(val: &str) -> String {
    val.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect()
}

fn join_base_and_rest_path(base_path: &str, rest_path: &str) -> String {
    let base_clean = base_path.split('?').next().unwrap_or(base_path);
    let base_trimmed = base_clean.trim_end_matches('/');
    let rest_norm = if rest_path.starts_with('/') {
        rest_path.to_string()
    } else {
        format!("/{rest_path}")
    };
    if base_trimmed.is_empty() {
        rest_norm
    } else if rest_norm == "/" {
        format!("{base_trimmed}/")
    } else if rest_norm.starts_with("/?") {
        format!("{base_trimmed}{}", &rest_norm[1..])
    } else {
        format!("{base_trimmed}{rest_norm}")
    }
}

async fn write_json_error(
    stream: &mut TcpStream,
    status: u16,
    code: &str,
    message: &str,
) -> Result<()> {
    let body = serde_json::to_vec(&json!({
        "ok": false,
        "code": code,
        "error": message,
    }))
    .unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        default_reason_phrase(status),
        body.len()
    );
    let mut wire = Vec::with_capacity(head.len() + body.len());
    wire.extend_from_slice(head.as_bytes());
    wire.extend_from_slice(&body);
    stream.write_all(&wire).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

async fn write_approval_error(
    stream: &mut TcpStream,
    code: &str,
    message: &str,
    approval_id: Option<&str>,
    approval_url: Option<&str>,
) -> Result<()> {
    let body = serde_json::to_vec(&json!({
        "error": message,
        "code": code,
        "approvalId": approval_id,
        "approvalUrl": approval_url,
    }))
    .unwrap_or_else(|_| b"{\"code\":\"APPROVAL_TIMEOUT\"}".to_vec());
    let head = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

fn default_reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        407 => "Proxy Authentication Required",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
        if *rx.borrow() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn join_paths_handles_root_prefix_and_query() {
        assert_eq!(join_base_and_rest_path("/", "/v1/charges"), "/v1/charges");
        assert_eq!(
            join_base_and_rest_path("/api", "/v1/charges"),
            "/api/v1/charges"
        );
        assert_eq!(
            join_base_and_rest_path("/api/", "/v1/charges"),
            "/api/v1/charges"
        );
        assert_eq!(join_base_and_rest_path("/api", "/?limit=5"), "/api?limit=5");
    }

    #[test]
    fn validate_body_framing_blocks_smuggling_and_unknown_te() {
        let bad = vec![
            ("Transfer-Encoding".into(), "chunked".into()),
            ("Content-Length".into(), "10".into()),
        ];
        assert!(validate_body_framing(&bad).is_err());

        let conflict = vec![
            ("Content-Length".into(), "10".into()),
            ("Content-Length".into(), "12".into()),
        ];
        assert!(validate_body_framing(&conflict).is_err());

        let unknown_te = vec![("Transfer-Encoding".into(), "gzip, chunked".into())];
        assert!(validate_body_framing(&unknown_te).is_err());

        let dup_chunked = vec![("Transfer-Encoding".into(), "chunked, chunked".into())];
        assert!(validate_body_framing(&dup_chunked).is_err());

        let ok_chunked = vec![("Transfer-Encoding".into(), "chunked".into())];
        assert_eq!(validate_body_framing(&ok_chunked).unwrap(), (None, true));
    }

    #[test]
    fn parse_headers_rejects_whitespace_before_colon() {
        assert!(parse_headers(["Transfer-Encoding : chunked"].into_iter()).is_err());
        assert!(parse_headers([" Content-Length: 5"].into_iter()).is_err());
        assert!(parse_headers(["Host\t: evil.com"].into_iter()).is_err());
        let ok = parse_headers(["Host: api.example.com", "X-Custom: val"].into_iter()).unwrap();
        assert_eq!(ok.len(), 2);
    }

    #[test]
    fn ssrf_ip_filter_blocks_private_imds_cgnat_ula_unspecified_and_mapped_loopback() {
        // Loopback
        assert!(is_ssrf_blocked_ip(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            false
        ));
        assert!(!is_ssrf_blocked_ip(
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            true
        ));
        assert!(is_ssrf_blocked_ip(IpAddr::V6(Ipv6Addr::LOCALHOST), false));
        assert!(!is_ssrf_blocked_ip(IpAddr::V6(Ipv6Addr::LOCALHOST), true));
        let mapped_lo: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(is_ssrf_blocked_ip(mapped_lo, false));
        assert!(!is_ssrf_blocked_ip(mapped_lo, true));

        // Always blocked even with allow_loopback = true
        for ip_str in [
            "0.0.0.0",
            "::",
            "::ffff:0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "100.64.0.1",
            "224.0.0.1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "64:ff9b::169.254.169.254",
        ] {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(
                is_ssrf_blocked_ip(ip, true),
                "{ip_str} must always be blocked by Anti-SSRF filter"
            );
        }

        // Public IPs allowed
        assert!(!is_ssrf_blocked_ip("1.1.1.1".parse().unwrap(), false));
        assert!(!is_ssrf_blocked_ip("8.8.8.8".parse().unwrap(), false));
        assert!(!is_ssrf_blocked_ip(
            "2606:4700:4700::1111".parse().unwrap(),
            false
        ));
    }

    #[test]
    fn extract_tls_client_hello_sni_parses_hostname() {
        let host = b"api.stripe.com";
        // Build minimal valid TLS 1.2/1.3 ClientHello with SNI extension
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + host.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes()); // extension_type = server_name
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        ch.extend_from_slice(&[0xaa; 32]); // random
        ch.push(0x00); // session_id_len
        ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites
        ch.extend_from_slice(&[0x01, 0x00]); // compression_methods
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = ch.len();
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&ch);

        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert_eq!(
            extract_tls_client_hello_sni(&rec).unwrap().as_deref(),
            Some("api.stripe.com")
        );
    }

    #[test]
    fn sanitize_terminal_text_strips_ansi_escapes_and_control_chars() {
        assert_eq!(
            sanitize_terminal_text("\x1b[31mError:\x1b[0m bad\r\nvalue\x07"),
            "Error: bad  value"
        );
        assert_eq!(
            sanitize_terminal_text("\x1b]0;EvilTitle\x07hello \x1b]2;Again\x1b\\world"),
            "hello world"
        );
        assert_eq!(sanitize_terminal_text("\u{009B}2Jclean"), "clean");
    }

    #[tokio::test]
    async fn request_hub_json_sends_cookie_and_preserves_percent_encoded_path_segments() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = r#"{"ok":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: loop_session=sess123; HttpOnly; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            raw
        });

        let url = format!("http://{addr}/api/items/foo%2Fbar%20baz%0D%0A?q=1");
        let resp = request_hub_json_with_headers(
            "GET",
            &url,
            None,
            Some("loop_session=abc"),
            None,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(resp.status, 200);
        assert!(resp
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("set-cookie") && v.contains("loop_session=sess123")));

        let raw_req = server.await.unwrap();
        let first_line = raw_req.lines().next().unwrap_or_default();
        assert_eq!(
            first_line,
            "GET /api/items/foo%2Fbar%20baz%0D%0A?q=1 HTTP/1.1"
        );
        assert!(raw_req.contains("Cookie: loop_session=abc\r\n"));

        // Raw CR/LF in URL must be rejected before dialing.
        assert!(request_hub_json(
            "GET",
            &format!("http://{addr}/api/test\r\nEvil: 1"),
            None,
            None,
            None,
            Duration::from_secs(5),
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn oauth_credential_header_sends_force_refresh_and_normalizes_ms_expires_at() {
        use crate::envelope::{AutonomousEnvelope, PhantomTokenBinding};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_srv = calls.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut bodies = Vec::new();
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                let body_str = raw.split("\r\n\r\n").nth(1).unwrap_or_default();
                let parsed: serde_json::Value = serde_json::from_str(body_str).unwrap();
                bodies.push(parsed);
                let idx = calls_srv.fetch_add(1, Ordering::SeqCst);
                let now_ms = (crate::identity::now_unix_secs() + 3600) * 1000;
                let tok = if idx == 0 { "tok-ms-v1" } else { "tok-ms-v2" };
                let reply = json!({
                    "accessToken": tok,
                    "expiresAt": now_ms,
                    "tokenType": "Bearer"
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.len(),
                    reply
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            bodies
        });

        let binding = PhantomTokenBinding::new_oauth(
            "github",
            "GITHUB_TOKEN",
            "https://api.github.com",
            "conn_gh_1",
            format!("http://{addr}"),
            Some("hub-tok".into()),
        )
        .unwrap();
        let runtime = Arc::new(EnvelopeRuntime::new(
            AutonomousEnvelope::new("env_oauth", "task_oauth"),
            vec![binding.clone()],
        ));
        let state = ProxyState {
            proxy_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            runtime: runtime.clone(),
            tls_config: default_tls_client_config(),
            auth_token: None,
            wire_approval: None,
        };

        // Call 1: initial fetch (no forceRefresh) with ms expiresAt -> cached properly.
        let h1 = credential_header(&binding, &state, false).await.unwrap();
        assert_eq!(h1.as_str(), "Bearer tok-ms-v1");
        // Cached token is still valid (ms -> secs normalized, not treated as far future or expired).
        let cached = runtime
            .cached_oauth_token("conn_gh_1", crate::identity::now_unix_secs())
            .await;
        assert_eq!(cached.unwrap().0.as_str(), "tok-ms-v1");
        // Past normalized expiry (now + 4000s) MUST expire the cached token (proves ms -> secs)!
        assert!(runtime
            .cached_oauth_token("conn_gh_1", crate::identity::now_unix_secs() + 4000)
            .await
            .is_none());

        // Call 2: forced refresh (e.g. after 401) sends `"forceRefresh": true`.
        let h2 = credential_header(&binding, &state, true).await.unwrap();
        assert_eq!(h2.as_str(), "Bearer tok-ms-v2");

        let sent = server.await.unwrap();
        assert_eq!(sent[0], json!({ "connectionId": "conn_gh_1" }));
        assert_eq!(
            sent[1],
            json!({ "connectionId": "conn_gh_1", "forceRefresh": true })
        );
    }

    #[tokio::test]
    async fn approval_poll_includes_connection_id_and_retries_pending_until_allow() {
        use crate::envelope::{AutonomousEnvelope, PhantomTokenBinding};

        let broker_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let broker_addr = broker_listener.local_addr().unwrap();
        let broker = tokio::spawn(async move {
            let mut payloads = Vec::new();
            for step in 0..2 {
                let (mut sock, _) = broker_listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                let body_str = raw.split("\r\n\r\n").nth(1).unwrap_or_default();
                payloads.push(serde_json::from_str::<serde_json::Value>(body_str).unwrap());
                let reply = if step == 0 {
                    json!({ "decision": "timeout", "approvalId": "apr_poll_1" })
                } else {
                    json!({ "decision": "allow", "approvalId": "apr_poll_1" })
                }
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.len(),
                    reply
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            payloads
        });

        let mut env = AutonomousEnvelope::new("env_poll", "task_poll");
        env.network.allow_loopback = true;
        env.network.allowed_hosts = vec!["127.0.0.1".into()];
        env.reputation_risk.require_approval_for_destructive = true;
        let mut binding = PhantomTokenBinding::new(
            "linear",
            "LINEAR_API_KEY",
            "lin_secret_synthetic",
            "http://127.0.0.1:19999",
        )
        .unwrap();
        binding.hub_connection_id = Some("conn_linear_acct2".into());

        let runtime = Arc::new(EnvelopeRuntime::new(env, vec![binding]));
        let state = ProxyState {
            proxy_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            runtime: runtime.clone(),
            tls_config: default_tls_client_config(),
            auth_token: None,
            wire_approval: Some(WireApprovalConfig {
                broker_url: format!("http://{broker_addr}"),
                auth_token: Some("hub-tok".into()),
                timeout_secs: 5,
            }),
        };

        let decision = runtime.check_request(
            "127.0.0.1:19999",
            "DELETE",
            "/issues/42",
            b"",
            0,
            Some("linear"),
        );

        let dummy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dummy_addr = dummy_listener.local_addr().unwrap();
        let accept_fut = dummy_listener.accept();
        let connect_fut = TcpStream::connect(dummy_addr);
        let (acc, conn) = tokio::join!(accept_fut, connect_fut);
        let _server_side = acc.unwrap().0;
        let mut client_side = conn.unwrap();

        let approved_event = authorize_decision(&mut client_side, decision, Some("linear"), &state)
            .await
            .unwrap();
        assert!(approved_event.is_some());

        let sent = broker.await.unwrap();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0]["connectionId"], "conn_linear_acct2");
        assert!(sent[0].get("approvalId").is_none());
        assert_eq!(sent[1]["connectionId"], "conn_linear_acct2");
        assert_eq!(sent[1]["approvalId"], "apr_poll_1");
    }
}
