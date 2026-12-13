// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust Loop OAuth 2.1 sign-in (RFC 8414 + RFC 7591 + PKCE S256 + RFC 8628 Device Flow).
//! Provides one-click Loop account sign-in as an alternative to manual pairing tickets.
//! Sensitive tokens are passed to `curl` via stdin (`-K -`) so they never appear in `ps`.

use std::collections::HashMap;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use loop_pipe::client::start_daemon_background;
use loop_pipe::identity::{atomic_write_private, hex_encode, now_unix_secs, random_bytes};
use loop_pipe::state::parse_duration_secs;
use loop_pipe::sys::ensure_private_dir;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::process::Command;

pub const DEFAULT_ORIGIN: &str = "https://useloop.sh";
const OAUTH_SCOPE: &str = "mcp:tools";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthSession {
    pub origin: String,
    pub client_id: String,
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub expires_at: Option<u64>,
    pub token_endpoint: String,
    #[serde(default)]
    pub revocation_endpoint: Option<String>,
    pub signed_in_at: u64,
}

#[derive(Debug, Deserialize)]
struct AuthServerMeta {
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    device_authorization_endpoint: Option<String>,
    revocation_endpoint: Option<String>,
    registration_endpoint: Option<String>,
}

struct HttpResponse {
    status: u16,
    body: String,
}

pub fn default_origin() -> String {
    std::env::var("LOOP_ORIGIN")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_ORIGIN.to_string())
}

pub fn validate_origin(raw: &str) -> Result<String> {
    let origin = raw.trim().trim_end_matches('/').to_string();
    let is_https = origin.starts_with("https://");
    let is_loopback =
        origin.starts_with("http://127.0.0.1") || origin.starts_with("http://localhost");
    ensure!(
        (is_https || is_loopback)
            && !origin.chars().any(|c| c.is_whitespace() || c.is_control()),
        "Invalid Loop origin \"{origin}\" (expected https:// or loopback http://)."
    );
    Ok(origin)
}

fn auth_file(data_dir: &Path) -> PathBuf {
    data_dir.join("auth.json")
}

pub fn load_session(data_dir: &Path) -> Option<AuthSession> {
    let bytes = fs::read(auth_file(data_dir)).ok()?;
    serde_json::from_slice::<AuthSession>(&bytes).ok()
}

fn load_cli_login_origin(data_dir: &Path) -> Option<String> {
    let bytes = fs::read(data_dir.join("login-account.json")).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    v["origin"].as_str().map(str::to_owned)
}

fn save_session(data_dir: &Path, session: &AuthSession) -> Result<()> {
    ensure_private_dir(data_dir)?;
    let bytes = serde_json::to_vec_pretty(session)?;
    atomic_write_private(&auth_file(data_dir), &bytes)
        .context("Failed to save Loop OAuth session")?;
    Ok(())
}

pub fn is_signed_in(data_dir: &Path) -> bool {
    load_session(data_dir).is_some() || load_cli_login_origin(data_dir).is_some()
}

pub fn status_json(data_dir: &Path) -> Value {
    if let Some(s) = load_session(data_dir) {
        let now = now_unix_secs();
        let expired = s.expires_at.is_some_and(|exp| exp <= now);
        return json!({
            "signedIn": true,
            "method": "oauth",
            "origin": s.origin,
            "signedInAt": s.signed_in_at,
            "expiresAt": s.expires_at,
            "expired": expired,
            "canRefresh": s.refresh_token.is_some(),
        });
    }
    if let Some(origin) = load_cli_login_origin(data_dir) {
        return json!({
            "signedIn": true,
            "method": "loop_login",
            "origin": origin,
        });
    }
    json!({
        "signedIn": false,
        "origin": default_origin(),
    })
}

fn quote_curl_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' => {}
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

async fn http_request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<HttpResponse> {
    let is_https = url.starts_with("https://");
    let is_loopback = url.starts_with("http://127.0.0.1") || url.starts_with("http://localhost");
    ensure!(
        is_https || is_loopback,
        "Refusing non-HTTPS request to {url}"
    );

    let mut cfg = String::new();
    cfg.push_str(&format!("url = {}\n", quote_curl_value(url)));
    cfg.push_str(&format!("request = {}\n", quote_curl_value(method)));
    for (k, v) in headers {
        cfg.push_str(&format!(
            "header = {}\n",
            quote_curl_value(&format!("{k}: {v}"))
        ));
    }
    if let Some(payload) = body {
        cfg.push_str(&format!("data-raw = {}\n", quote_curl_value(payload)));
    }

    let mut cmd = Command::new("curl");
    cmd.args([
        "-q",
        "-sS",
        "-i",
        "--connect-timeout",
        "10",
        "--max-time",
        "60",
        "-K",
        "-",
    ]);
    if is_https {
        cmd.args(["--proto", "=https", "--tlsv1.2"]);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("curl is required for Loop OAuth sign-in")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(cfg.as_bytes()).await?;
        drop(stdin);
    }

    let out = child.wait_with_output().await?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("HTTP request failed: {stderr}");
    }

    parse_http_response(&String::from_utf8_lossy(&out.stdout))
}

fn parse_http_response(raw: &str) -> Result<HttpResponse> {
    let mut rest = raw;
    loop {
        let split = rest
            .find("\r\n\r\n")
            .map(|idx| (idx, 4))
            .or_else(|| rest.find("\n\n").map(|idx| (idx, 2)))
            .ok_or_else(|| anyhow!("Malformed HTTP response"))?;
        let head = &rest[..split.0];
        let after = &rest[split.0 + split.1..];
        let status_line = head.lines().next().unwrap_or_default();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| anyhow!("Missing HTTP status in response"))?;
        if status == 100 && after.starts_with("HTTP/") {
            rest = after;
            continue;
        }
        return Ok(HttpResponse {
            status,
            body: after.to_string(),
        });
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(val) = u8::from_str_radix(hex, 16) {
                        out.push(val);
                        i += 3;
                        continue;
                    }
                }
                out.push(b'%');
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();

    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

async fn discover_endpoints(origin: &str) -> (String, String, String, String, String) {
    let meta_url = format!("{origin}/.well-known/oauth-authorization-server");
    let meta = http_request("GET", &meta_url, &[("Accept", "application/json")], None)
        .await
        .ok()
        .filter(|r| (200..300).contains(&r.status))
        .and_then(|r| serde_json::from_str::<AuthServerMeta>(&r.body).ok());

    let auth_ep = meta
        .as_ref()
        .and_then(|m| m.authorization_endpoint.clone())
        .unwrap_or_else(|| format!("{origin}/oauth/authorize"));
    let token_ep = meta
        .as_ref()
        .and_then(|m| m.token_endpoint.clone())
        .unwrap_or_else(|| format!("{origin}/oauth/token"));
    let register_ep = meta
        .as_ref()
        .and_then(|m| m.registration_endpoint.clone())
        .unwrap_or_else(|| format!("{origin}/oauth/register"));
    let revoke_ep = meta
        .as_ref()
        .and_then(|m| m.revocation_endpoint.clone())
        .unwrap_or_else(|| format!("{origin}/oauth/revoke"));
    let device_ep = meta
        .as_ref()
        .and_then(|m| m.device_authorization_endpoint.clone())
        .unwrap_or_else(|| format!("{origin}/oauth/device/code"));

    (auth_ep, token_ep, register_ep, revoke_ep, device_ep)
}

async fn register_client(register_ep: &str, redirect_uri: &str) -> Result<String> {
    let payload = json!({
        "client_name": "Loop",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    })
    .to_string();

    let resp = http_request(
        "POST",
        register_ep,
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ],
        Some(&payload),
    )
    .await
    .context("Failed to register OAuth client with Loop")?;

    ensure!(
        (200..300).contains(&resp.status),
        "Loop OAuth registration failed (HTTP {}): {}",
        resp.status,
        resp.body.trim()
    );

    let parsed: Value = serde_json::from_str(&resp.body)
        .context("Invalid JSON from Loop OAuth registration endpoint")?;
    parsed["client_id"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("Loop OAuth registration did not return a client_id"))
}

async fn wait_for_oauth_callback(listener: TcpListener, expected_state: &str) -> Result<String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        ensure!(
            !remaining.is_zero(),
            "Timed out waiting for Loop sign-in callback."
        );

        let (mut stream, _) = tokio::time::timeout(remaining, listener.accept())
            .await
            .map_err(|_| anyhow!("Timed out waiting for Loop sign-in callback."))??;

        let mut buf = [0u8; 8192];
        let n = stream.read(&mut buf).await?;
        let req = String::from_utf8_lossy(&buf[..n]);
        let request_line = req.lines().next().unwrap_or_default();
        let target = request_line.split_whitespace().nth(1).unwrap_or_default();

        if !target.starts_with("/callback") {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            continue;
        }

        let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
        let mut params = HashMap::<String, String>::new();
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            params.insert(percent_decode(k), percent_decode(v));
        }

        if let Some(err) = params.get("error") {
            let desc = params
                .get("error_description")
                .map(String::as_str)
                .unwrap_or(err.as_str());
            let html = "<!doctype html><html><body style='font-family:system-ui;padding:40px'><h2>Loop sign-in cancelled</h2><p>You can close this tab.</p></body></html>";
            let _ = stream
                .write_all(
                    format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                        html.len()
                    )
                    .as_bytes(),
                )
                .await;
            bail!("Loop sign-in failed: {desc}");
        }

        let state = params.get("state").map(String::as_str).unwrap_or("");
        let code = params.get("code").map(String::as_str).unwrap_or("");
        if state != expected_state || code.is_empty() {
            let html = "<!doctype html><html><body style='font-family:system-ui;padding:40px'><h2>Invalid sign-in response</h2><p>Please try signing in again.</p></body></html>";
            let _ = stream
                .write_all(
                    format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                        html.len()
                    )
                    .as_bytes(),
                )
                .await;
            bail!("OAuth state mismatch or missing authorization code.");
        }

        let html = "<!doctype html><html><body style='font-family:system-ui;padding:40px'><h2>Signed in to Loop</h2><p>Loop is now signed in. You can close this tab.</p></body></html>";
        let _ = stream
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                    html.len()
                )
                .as_bytes(),
            )
            .await;
        return Ok(code.to_string());
    }
}

pub async fn login_browser(data_dir: &Path, origin: &str, no_open: bool) -> Result<AuthSession> {
    let origin = validate_origin(origin)?;
    let (auth_ep, token_ep, register_ep, revoke_ep, _) = discover_endpoints(&origin).await;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("Failed to bind local loopback port for OAuth callback")?;
    let port = listener.local_addr()?.port();
    let redirect_uri = format!("http://127.0.0.1:{port}/callback");

    let client_id = register_client(&register_ep, &redirect_uri).await?;
    let verifier = URL_SAFE_NO_PAD.encode(random_bytes::<32>()?);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state = hex_encode(&random_bytes::<24>()?);

    let authorize_url = format!(
        "{auth_ep}?{}",
        form_encode(&[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", &redirect_uri),
            ("scope", OAUTH_SCOPE),
            ("state", &state),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ])
    );

    eprintln!("Sign in to Loop in your browser:\n  {authorize_url}");
    if !no_open {
        open_browser(&authorize_url);
    }

    let code = wait_for_oauth_callback(listener, &state).await?;
    let body = form_encode(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("redirect_uri", &redirect_uri),
        ("client_id", &client_id),
        ("code_verifier", &verifier),
    ]);

    let resp = http_request(
        "POST",
        &token_ep,
        &[
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Accept", "application/json"),
        ],
        Some(&body),
    )
    .await
    .context("Failed to exchange Loop authorization code")?;

    ensure!(
        (200..300).contains(&resp.status),
        "Loop token exchange failed (HTTP {}): {}",
        resp.status,
        resp.body.trim()
    );

    let tok: Value =
        serde_json::from_str(&resp.body).context("Invalid JSON from Loop token endpoint")?;
    let access_token = tok["access_token"]
        .as_str()
        .ok_or_else(|| anyhow!("Missing access_token in Loop OAuth response"))?
        .to_string();
    let refresh_token = tok["refresh_token"].as_str().map(str::to_owned);
    let now = now_unix_secs();
    let expires_at = tok["expires_in"]
        .as_u64()
        .map(|secs| now.saturating_add(secs));

    let session = AuthSession {
        origin,
        client_id,
        access_token,
        refresh_token,
        expires_at,
        token_endpoint: token_ep,
        revocation_endpoint: Some(revoke_ep),
        signed_in_at: now,
    };
    save_session(data_dir, &session)?;
    Ok(session)
}

pub async fn login_device(data_dir: &Path, origin: &str, no_open: bool) -> Result<AuthSession> {
    let origin = validate_origin(origin)?;
    let (_, token_ep, register_ep, revoke_ep, device_ep) = discover_endpoints(&origin).await;
    let client_id = register_client(&register_ep, "http://127.0.0.1/callback").await?;

    let body = form_encode(&[("client_id", &client_id), ("scope", OAUTH_SCOPE)]);
    let resp = http_request(
        "POST",
        &device_ep,
        &[
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Accept", "application/json"),
        ],
        Some(&body),
    )
    .await
    .context("Failed to start Loop device sign-in")?;

    ensure!(
        (200..300).contains(&resp.status),
        "Loop device sign-in failed (HTTP {}): {}",
        resp.status,
        resp.body.trim()
    );

    let dc: Value = serde_json::from_str(&resp.body)?;
    let device_code = dc["device_code"]
        .as_str()
        .ok_or_else(|| anyhow!("Missing device_code"))?;
    let user_code = dc["user_code"].as_str().unwrap_or_default();
    let uri = dc["verification_uri_complete"]
        .as_str()
        .or_else(|| dc["verification_uri"].as_str())
        .ok_or_else(|| anyhow!("Missing verification_uri"))?;
    let mut interval = dc["interval"].as_u64().unwrap_or(5).max(1);
    let expires_in = dc["expires_in"].as_u64().unwrap_or(600);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(expires_in);

    eprintln!("Approve Loop in your browser:\n  URL:  {uri}\n  Code: {user_code}");
    if !no_open {
        open_browser(uri);
    }

    loop {
        tokio::time::sleep(Duration::from_secs(interval)).await;
        ensure!(
            tokio::time::Instant::now() < deadline,
            "Loop device sign-in expired."
        );

        let poll_body = form_encode(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device_code),
            ("client_id", &client_id),
        ]);
        let poll = http_request(
            "POST",
            &token_ep,
            &[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Accept", "application/json"),
            ],
            Some(&poll_body),
        )
        .await?;

        let parsed: Value = serde_json::from_str(&poll.body).unwrap_or_else(|_| json!({}));
        if (200..300).contains(&poll.status) {
            if let Some(access_token) = parsed["access_token"].as_str() {
                let now = now_unix_secs();
                let session = AuthSession {
                    origin,
                    client_id,
                    access_token: access_token.to_string(),
                    refresh_token: parsed["refresh_token"].as_str().map(str::to_owned),
                    expires_at: parsed["expires_in"]
                        .as_u64()
                        .map(|secs| now.saturating_add(secs)),
                    token_endpoint: token_ep,
                    revocation_endpoint: Some(revoke_ep),
                    signed_in_at: now,
                };
                save_session(data_dir, &session)?;
                return Ok(session);
            }
        }

        match parsed["error"].as_str() {
            Some("authorization_pending") => continue,
            Some("slow_down") => {
                interval = (interval + 5).min(30);
                continue;
            }
            Some(err) => {
                let desc = parsed["error_description"].as_str().unwrap_or(err);
                bail!("Loop sign-in failed: {desc}");
            }
            None => bail!(
                "Unexpected response during Loop device sign-in (HTTP {})",
                poll.status
            ),
        }
    }
}

fn prompt_line(prompt: &str) -> Result<String> {
    print!("{prompt} ");
    io::stdout().flush()?;
    let mut s = String::new();
    if io::stdin().read_line(&mut s)? == 0 {
        return Ok(String::new());
    }
    Ok(s.trim().to_owned())
}

pub async fn cmd_login(data_dir: &Path, args: &[String], json_mode: bool) -> Result<i32> {
    let mut origin = default_origin();
    let mut device = false;
    let mut no_open = false;
    let mut no_relay = false;
    let mut agents_arg: Option<String> = None;
    let mut only_arg: Option<String> = None;
    let mut ttl_secs: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--origin" => {
                origin = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("--origin requires a URL"))?
                    .clone();
                i += 2;
            }
            "--agents" => {
                agents_arg = Some(
                    args.get(i + 1)
                        .ok_or_else(|| anyhow!("--agents requires comma-separated agent names"))?
                        .clone(),
                );
                i += 2;
            }
            "--only" => {
                only_arg = Some(
                    args.get(i + 1)
                        .ok_or_else(|| anyhow!("--only requires comma-separated tool names"))?
                        .clone(),
                );
                i += 2;
            }
            "--ttl" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("--ttl requires a duration (e.g. 1h)"))?;
                ttl_secs = Some(parse_duration_secs(raw)?);
                i += 2;
            }
            "--device" => {
                device = true;
                i += 1;
            }
            "--no-open" => {
                no_open = true;
                i += 1;
            }
            "--no-relay" => {
                no_relay = true;
                i += 1;
            }
            other => bail!(
                "Usage: loop login [--agents codex,claude] [--only <tools>] [--ttl <dur>] [--origin <url>] [--device] [--no-open] [--disconnect] (unknown: {other})"
            ),
        }
    }

    let agent_names: Vec<String> = agents_arg
        .unwrap_or_else(|| "assistant,codex,claude".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    for a in &agent_names {
        crate::profiles::validate(a)?;
    }

    // 1. Complete Loop OAuth sign-in.
    let session = if device {
        login_device(data_dir, &origin, no_open).await?
    } else {
        login_browser(data_dir, &origin, no_open).await?
    };

    // 2. Ensure the local Loop daemon is running so the agent plugin is immediately usable.
    let daemon = start_daemon_background(
        data_dir,
        None,
        crate::env_relay_url().as_deref(),
        no_relay,
    )
    .await;

    let mut authorized_agents: Vec<String> = Vec::new();
    let mut granted_tools: Vec<String> = Vec::new();

    if let Ok(ref st) = daemon {
        if st.plugin_ready && !agent_names.is_empty() {
            let grants = if let Some(ref only) = only_arg {
                Some(crate::profiles::resolve_selected(data_dir, only).await?)
            } else if !json_mode && io::stdin().is_terminal() && io::stdout().is_terminal() {
                let avail = crate::profiles::available(data_dir).await.unwrap_or_default();
                if avail.is_empty() {
                    println!(
                        "No tools exposed yet. Expose installed commands or MCP servers with `loop expose`, then run `loop agents add codex --only <tool>`."
                    );
                    None
                } else {
                    println!("\nAvailable tools in My Loop:");
                    for g in &avail {
                        println!(
                            "  {}/{}{}",
                            g.computer,
                            g.tool,
                            if g.kind == "mcp" {
                                " · MCP server"
                            } else {
                                ""
                            }
                        );
                    }
                    let answer = prompt_line(&format!(
                        "Grant to {} (comma-separated, Enter for all listed, or 'skip'):",
                        agent_names.join(", ")
                    ))?;
                    if answer.eq_ignore_ascii_case("skip") {
                        None
                    } else if answer.is_empty() {
                        Some(avail)
                    } else {
                        Some(crate::profiles::resolve_selected(data_dir, &answer).await?)
                    }
                }
            } else {
                None
            };

            if let Some(grants) = grants {
                granted_tools = grants
                    .iter()
                    .map(|g| format!("{}/{}", g.computer, g.tool))
                    .collect();
                for agent in &agent_names {
                    crate::profiles::enroll_grants(data_dir, agent, grants.clone(), ttl_secs, true)
                        .await?;
                    authorized_agents.push(agent.clone());
                }
            }
        }
    }

    if json_mode {
        crate::print_json(&json!({
            "ok": true,
            "origin": session.origin,
            "expiresAt": session.expires_at,
            "daemonOnline": daemon.is_ok(),
            "authorizedAgents": authorized_agents,
            "tools": granted_tools,
        }));
    } else {
        println!("Signed in to Loop ({}).", session.origin);
        if !authorized_agents.is_empty() {
            println!(
                "Authorized {} for: {}",
                authorized_agents.join(", "),
                granted_tools.join(", ")
            );
            println!("Your Codex and Claude Code plugins are ready to use.");
        } else if daemon.is_ok() {
            println!(
                "Loop daemon is online. Grant tools anytime with `loop agents add codex --only <tool>` or `loop setup`."
            );
        } else if let Err(err) = daemon {
            eprintln!("Note: signed in, but could not start local Loop daemon automatically ({err:#}). Run `loop up` when ready.");
        }
    }
    Ok(0)
}

pub async fn cmd_logout(data_dir: &Path, args: &[String], json_mode: bool) -> Result<i32> {
    ensure!(args.is_empty(), "Usage: loop logout");
    let path = auth_file(data_dir);
    if let Some(session) = load_session(data_dir) {
        if let Some(revoke_ep) = &session.revocation_endpoint {
            let token = session
                .refresh_token
                .as_deref()
                .unwrap_or(&session.access_token);
            let body = form_encode(&[("token", token), ("client_id", &session.client_id)]);
            let _ = http_request(
                "POST",
                revoke_ep,
                &[("Content-Type", "application/x-www-form-urlencoded")],
                Some(&body),
            )
            .await;
        }
        let _ = fs::remove_file(&path);
        if json_mode {
            crate::print_json(&json!({"ok": true, "signedOut": true}));
        } else {
            println!("Signed out of Loop.");
        }
    } else if json_mode {
        crate::print_json(&json!({"ok": true, "signedOut": false}));
    } else {
        println!("Not currently signed in to Loop.");
    }
    Ok(0)
}
