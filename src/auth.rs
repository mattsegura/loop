// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust Loop OAuth 2.1 sign-in (RFC 8414 + RFC 7591 + PKCE S256 + RFC 8628 Device Flow).
//! Provides one-click Loop account sign-in as an alternative to manual pairing tickets.
//! Sensitive tokens are passed to `curl` via stdin (`-K -`) so they never appear in `ps`.

use std::collections::HashMap;
use std::fs;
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
use zeroize::Zeroizing;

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_computer: Option<crate::connect::Pair>,
}

#[derive(Debug, Deserialize)]
struct AuthServerMeta {
    loop_core_connect: Option<u8>,
    loop_core_login_proof: Option<u8>,
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    device_authorization_endpoint: Option<String>,
    revocation_endpoint: Option<String>,
    registration_endpoint: Option<String>,
}

pub(crate) struct HttpResponse {
    pub status: u16,
    pub body: String,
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
        (is_https || is_loopback) && !origin.chars().any(|c| c.is_whitespace() || c.is_control()),
        "Invalid Loop address \"{origin}\" (use https://, or http:// on this computer)."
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

pub(crate) fn save_session(data_dir: &Path, session: &AuthSession) -> Result<()> {
    ensure_private_dir(data_dir)?;
    let bytes = serde_json::to_vec_pretty(session)?;
    atomic_write_private(&auth_file(data_dir), &bytes)
        .context("Could not save your Loop sign-in")?;
    Ok(())
}

/// Clears a stale `paired_computer` entry when Loop Cloud rejects it with HTTP 401
/// (e.g. after the computer was removed from the dashboard), only if origin and token still match.
pub(crate) fn clear_paired_computer(data_dir: &Path, origin: &str, token: &str) {
    let Ok(_operation) = account_lock(data_dir) else {
        return;
    };
    let Some(mut session) = load_session(data_dir) else {
        return;
    };
    if session.origin == origin
        && session
            .paired_computer
            .as_ref()
            .is_some_and(|p| p.token == token)
    {
        session.paired_computer = None;
        let _ = save_session(data_dir, &session);
    }
}

/// Seconds before the stored expiry at which a saved `loop login` access token counts as expired,
/// so a hub call does not race the deadline.
const ACCESS_TOKEN_EXPIRY_SKEW_SECS: u64 = 30;

fn access_token_expired(session: &AuthSession, now: u64) -> bool {
    session
        .expires_at
        .is_some_and(|exp| exp <= now.saturating_add(ACCESS_TOKEN_EXPIRY_SKEW_SECS))
}

/// Renews the saved `loop login` access token with its refresh token at the token endpoint saved
/// by `loop login`, then saves the updated session atomically (0600). `stale_access_token` is the
/// token the caller found expired or rejected: when another process already replaced it, the
/// saved session is returned without another refresh. Tokens never appear in errors.
pub async fn refresh_session(data_dir: &Path, stale_access_token: &str) -> Result<AuthSession> {
    let _operation = account_lock(data_dir)?;
    let mut session = load_session(data_dir)
        .ok_or_else(|| anyhow!("Not signed in to Loop (run `loop login`)"))?;
    if session.access_token != stale_access_token
        && !access_token_expired(&session, now_unix_secs())
    {
        return Ok(session);
    }
    let refresh_token = session
        .refresh_token
        .clone()
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| {
            anyhow!("Your Loop sign-in expired and cannot be renewed. Run `loop login` again.")
        })?;
    let body = Zeroizing::new(form_encode(&[
        ("grant_type", "refresh_token"),
        ("refresh_token", &refresh_token),
        ("client_id", &session.client_id),
    ]));
    let resp = http_request(
        "POST",
        &session.token_endpoint,
        &[
            ("Content-Type", "application/x-www-form-urlencoded"),
            ("Accept", "application/json"),
        ],
        Some(&body),
    )
    .await
    .context("Could not renew your Loop sign-in")?;
    drop(body);
    let parsed: Value = serde_json::from_str(&resp.body).unwrap_or(Value::Null);
    if !(200..300).contains(&resp.status) {
        let code = parsed["error"].as_str().map(crate::sanitize_terminal_text).unwrap_or_default();
        bail!(
            "Loop did not renew your sign-in (code {}{}). Run `loop login` again.",
            resp.status,
            if code.is_empty() { String::new() } else { format!(": {code}") }
        );
    }
    let access_token = parsed["access_token"]
        .as_str()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| anyhow!("Loop did not send a renewed sign-in"))?;
    let now = now_unix_secs();
    session.access_token = access_token.to_string();
    if let Some(rotated) = parsed["refresh_token"]
        .as_str()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        session.refresh_token = Some(rotated.to_string());
    }
    session.expires_at = parsed["expires_in"].as_u64().map(|secs| now.saturating_add(secs));
    save_session(data_dir, &session)?;
    Ok(session)
}

/// Returns the saved `loop login` session for `origin`, renewing its access token first when the
/// stored expiry has passed. A failed renewal keeps the saved session so the hub can answer 401.
pub async fn current_session_for_origin(data_dir: &Path, origin: &str) -> Option<AuthSession> {
    let session = load_session(data_dir)?;
    if session.origin.trim().trim_end_matches('/') != origin.trim().trim_end_matches('/') {
        return None;
    }
    if !access_token_expired(&session, now_unix_secs()) || session.refresh_token.is_none() {
        return Some(session);
    }
    match refresh_session(data_dir, &session.access_token).await {
        Ok(renewed) => Some(renewed),
        Err(err) => {
            eprintln!("Note: {err:#}");
            Some(session)
        }
    }
}

pub fn is_signed_in(data_dir: &Path) -> bool {
    load_session(data_dir).is_some()
}

pub fn status_json(data_dir: &Path) -> Value {
    if let Some(s) = load_session(data_dir) {
        let now = now_unix_secs();
        let expired = s.expires_at.is_some_and(|exp| exp <= now);
        return json!({
            "signedIn": true,
            "method": "oauth",
            "origin": s.origin,
            "computerPaired": s.paired_computer.is_some(),
            "signedInAt": s.signed_in_at,
            "expiresAt": s.expires_at,
            "expired": expired,
            "canRefresh": s.refresh_token.is_some(),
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

pub(crate) async fn http_request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<HttpResponse> {
    let is_https = url.starts_with("https://");
    let is_loopback = url.starts_with("http://127.0.0.1") || url.starts_with("http://localhost");
    ensure!(
        is_https || is_loopback,
        "Loop will not connect to {url} without https://"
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
    cmd.kill_on_drop(true).args(["--max-filesize", "2097152"]);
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
        .context("curl is needed to sign in to Loop")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(cfg.as_bytes()).await?;
        drop(stdin);
    }

    let out = child.wait_with_output().await?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!("Could not reach Loop: {stderr}");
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
            .ok_or_else(|| anyhow!("Loop sent an answer that cannot be read"))?;
        let head = &rest[..split.0];
        let after = &rest[split.0 + split.1..];
        let status_line = head.lines().next().unwrap_or_default();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| anyhow!("Loop sent an answer that cannot be read"))?;
        // Skip 1xx interim responses (e.g. 100 Continue) and proxy CONNECT tunnel headers
        // (e.g. HTTP/1.1 200 Connection established) when another HTTP response block follows.
        if (status == 100
            || (status == 200
                && status_line
                    .to_ascii_lowercase()
                    .contains("connection established")))
            && after.starts_with("HTTP/")
        {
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

pub(crate) fn open_browser(url: &str) {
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

async fn discover_endpoints(origin: &str) -> (String, String, String, String, String, bool) {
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

    (
        auth_ep,
        token_ep,
        register_ep,
        revoke_ep,
        device_ep,
        meta.as_ref()
            .is_some_and(|m| m.loop_core_connect == Some(1) && m.loop_core_login_proof == Some(1)),
    )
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
    .context("Could not start the sign-in with Loop")?;

    ensure!(
        (200..300).contains(&resp.status),
        "Could not start the sign-in with Loop (code {}): {}",
        resp.status,
        resp.body.trim()
    );

    let parsed: Value = serde_json::from_str(&resp.body)
        .context("Loop sent an answer that cannot be read")?;
    parsed["client_id"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("Loop did not finish starting the sign-in"))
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
            bail!("The sign-in did not match. Try again.");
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

// Serialize account changes across CLI, setup and dashboard processes.
pub(crate) fn account_lock(root: &Path) -> Result<loop_pipe::sys::DaemonLock> {
    loop_pipe::sys::DaemonLock::acquire(&root.join("account-operation"))
        .context("Another Loop sign-in or sign-out is in progress")
}
pub async fn account_command(data_dir: &Path, args: &[String], json_mode: bool) -> Result<i32> {
    ensure!(args.len() == 1, "Usage: loop account status|login|logout");
    match args[0].as_str() {
        "status" => {}
        "login" => {
            let _operation = account_lock(data_dir)?;
            if !load_session(data_dir).is_some_and(|s| s.paired_computer.is_some()) {
                let session = login_device(data_dir, DEFAULT_ORIGIN, false, false).await?;
                save_session(data_dir, &session)?;
                if session.paired_computer.is_some()
                    && std::env::var_os("LOOP_NO_AUTOSTART").is_none()
                {
                    let _ = crate::autostart::enable_quiet(data_dir);
                }
            }
        }
        "logout" => return cmd_logout(data_dir, &[], json_mode).await,
        _ => bail!("Usage: loop account status|login|logout"),
    }
    let status = status_json(data_dir);
    if json_mode {
        crate::print_json(&status);
    } else if status["computerPaired"] == true {
        println!("Signed in to Loop.");
    } else if status["signedIn"] == true {
        println!("Account only. Run loop login to connect this computer.");
    } else {
        println!("Signed out of Loop.");
    }
    Ok(0)
}

pub async fn login_browser(data_dir: &Path, origin: &str, no_open: bool, no_relay: bool) -> Result<AuthSession> {
    let origin = validate_origin(origin)?;
    if origin == DEFAULT_ORIGIN {
        return login_device(data_dir, &origin, no_open, no_relay).await;
    }
    let (auth_ep, token_ep, register_ep, revoke_ep, _, core) = discover_endpoints(&origin).await;
    if core {
        return login_device(data_dir, &origin, no_open, no_relay).await;
    }

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("Could not open a local address for the sign-in")?;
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
    .context("Could not finish signing in to Loop")?;

    ensure!(
        (200..300).contains(&resp.status),
        "Could not finish signing in to Loop (code {}): {}",
        resp.status,
        resp.body.trim()
    );

    let tok: Value =
        serde_json::from_str(&resp.body).context("Loop sent an answer that cannot be read")?;
    let access_token = tok["access_token"]
        .as_str()
        .ok_or_else(|| anyhow!("Loop did not send a sign-in"))?
        .to_string();
    let refresh_token = tok["refresh_token"].as_str().map(str::to_owned);
    let now = now_unix_secs();
    let expires_at = tok["expires_in"]
        .as_u64()
        .map(|secs| now.saturating_add(secs));

    let session = AuthSession {
        paired_computer: None,
        origin,
        client_id,
        access_token,
        refresh_token,
        expires_at,
        token_endpoint: token_ep,
        revocation_endpoint: Some(revoke_ep),
        signed_in_at: now,
    };
    ensure!(!load_session(data_dir).is_some_and(|s| s.paired_computer.is_some()), "Sign out of the current network first");
    Ok(session)
}

async fn login_device(data_dir: &Path, origin: &str, no_open: bool, no_relay: bool) -> Result<AuthSession> {
    let origin = validate_origin(origin)?;
    let (_, mut token_ep, register_ep, revoke_ep, device_ep, core) =
        discover_endpoints(&origin).await;
    ensure!(!load_session(data_dir).is_some_and(|s| s.paired_computer.is_some()), "Already connected. Sign out before switching accounts.");
    ensure!(core || origin != DEFAULT_ORIGIN, "Network sign-in is unavailable on this server. Your existing account is unchanged.");
    let mut owner = String::new();
    let (client_id, body, content_type) = if core {
        ensure!(
            device_ep == format!("{origin}/oauth/device/code"),
            "Invalid Loop address"
        );
        token_ep = format!("{origin}/oauth/device/token");
        start_daemon_background(data_dir, None, crate::env_relay_url().as_deref(), no_relay).await?;
        let mut request = crate::connect::pair_request(data_dir).await?;
        owner = request["network_owner"].as_str().unwrap_or_default().to_owned();
        request
            .as_object_mut()
            .ok_or_else(|| anyhow!("Unexpected pairing request payload"))?
            .insert("scope".to_owned(), Value::String(OAUTH_SCOPE.to_owned()));
        (
            "loop-core".to_owned(),
            request.to_string(),
            "application/json",
        )
    } else {
        let id = register_client(&register_ep, "http://127.0.0.1/callback").await?;
        let body = form_encode(&[("client_id", &id), ("scope", OAUTH_SCOPE)]);
        (id, body, "application/x-www-form-urlencoded")
    };
    let resp = http_request(
        "POST",
        &device_ep,
        &[
            ("Content-Type", content_type),
            ("Accept", "application/json"),
        ],
        Some(&body),
    )
    .await
    .context("Could not start signing in to Loop")?;

    ensure!(
        (200..300).contains(&resp.status),
        "Signing in to Loop failed (code {}): {}",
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
    let proof = if core {
        ensure!(uri.starts_with(&format!("{origin}/")), "Unexpected sign-in address");
        Some(crate::connect::login_proof(data_dir, device_code, &owner)?)
    } else {
        None
    };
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
            "The sign-in code has expired. Try again."
        );

        let mut fields = vec![
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", device_code),
            ("client_id", client_id.as_str()),
        ];
        if let Some(signature) = proof.as_deref() {
            fields.push(("device_signature", signature));
        }
        let poll_body = form_encode(&fields);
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
                ensure!(!core || parsed["paired_computer"].is_object(), "This computer was not connected. Sign in again.");
                let now = now_unix_secs();
                let session = AuthSession {
                    paired_computer: if core && !parsed["paired_computer"].is_null() {
                        Some(
                            serde_json::from_value(parsed["paired_computer"].clone())
                                .context("Loop did not send what this computer needs to join")?,
                        )
                    } else {
                        None
                    },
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
                "Unexpected answer while signing in to Loop (code {})",
                poll.status
            ),
        }
    }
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
                        .ok_or_else(|| anyhow!("--only needs comma-separated action names"))?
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
                "Usage: loop login [--origin <url>] [--device] [--no-open] [--no-relay] [--agents <names>] [--only <tools>] [--ttl <dur>] (unknown: {other})"
            ),
        }
    }

    let origin = validate_origin(&origin)?;
    let mut agent_names: Vec<String> = agents_arg
        .unwrap_or_else(|| "assistant,codex,claude".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    for a in &agent_names {
        crate::profiles::validate(a)?;
    }

    // Fail fast on invalid `--only` selections if the local daemon is already running,
    // before opening the browser OAuth flow.
    let prevalidated_grants = if let Some(ref only) = only_arg {
        if loop_pipe::client::rpc_call(data_dir, &loop_pipe::protocol::DaemonRequest::Status)
            .await
            .is_ok()
        {
            Some(crate::profiles::resolve_selected(data_dir, only).await?)
        } else {
            None
        }
    } else {
        None
    };

    let _operation = account_lock(data_dir)?;
    // 1. Complete Loop OAuth sign-in.
    let current = load_session(data_dir);
    let session = if let Some(existing) = current.filter(|s| s.origin == origin && s.paired_computer.is_some()) {
        existing
    } else if device {
        login_device(data_dir, &origin, no_open, no_relay).await?
    } else {
        login_browser(data_dir, &origin, no_open, no_relay).await?
    };

    // 2. Ensure the local Loop daemon is running so local agents can connect immediately.
    let daemon =
        start_daemon_background(data_dir, None, crate::env_relay_url().as_deref(), no_relay).await;

    // Do not publish a new device credential until its restrictions are installed.
    if session.paired_computer.is_some() && (only_arg.is_some() || ttl_secs.is_some()) {
        ensure!(
            daemon.as_ref().is_ok_and(|s| s.plugin_ready),
            "Restart Loop with the latest version before you add this computer with limited access"
        );
        if !agent_names.iter().any(|v| v == "hosted") {
            agent_names.push("hosted".into());
        }
    }
    let mut authorized_agents: Vec<String> = Vec::new();
    let mut granted_tools: Vec<String> = Vec::new();

    // Local agents see My Loop dynamically by default. Only write custom per-agent restrictions
    // or TTLs when the owner explicitly passes `--only` or `--ttl`.
    if let Ok(ref st) = daemon {
        if st.plugin_ready && !agent_names.is_empty() && (only_arg.is_some() || ttl_secs.is_some())
        {
            if let Some(ref only) = only_arg {
                let grants = match prevalidated_grants {
                    Some(grants) => grants,
                    None => crate::profiles::resolve_selected(data_dir, only).await?,
                };
                granted_tools = grants
                    .iter()
                    .map(|g| format!("{}/{}", g.computer, g.tool))
                    .collect();
                for agent in &agent_names {
                    crate::profiles::enroll_grants(data_dir, agent, grants.clone(), ttl_secs, true)
                        .await?;
                    authorized_agents.push(agent.clone());
                }
            } else {
                for agent in &agent_names {
                    crate::profiles::enroll_my_loop(data_dir, agent, ttl_secs, true).await?;
                    authorized_agents.push(agent.clone());
                }
            }
        }
    }

    save_session(data_dir, &session)?;
    let autostart_enabled = if session.paired_computer.is_some()
        && std::env::var_os("LOOP_NO_AUTOSTART").is_none()
    {
        crate::autostart::enable_quiet(data_dir).is_ok()
    } else {
        false
    };
    if json_mode {
        crate::print_json(&json!({
            "ok": true,
            "origin": session.origin,
            "expiresAt": session.expires_at,
            "daemonOnline": daemon.is_ok(),
            "computerPaired": session.paired_computer.is_some(),
            "autostartEnabled": autostart_enabled,
            "defaultAccess": "My Loop",
            "authorizedAgents": authorized_agents,
            "tools": granted_tools,
        }));
    } else {
        println!("Signed in to Loop ({}).", session.origin);
        if session.paired_computer.is_some() {
            println!("This computer is added. Run `loop status` to check.");
        } else {
            println!("Signed in. Use `loop network join` to connect this computer.");
        }
        if !authorized_agents.is_empty() && !granted_tools.is_empty() {
            println!(
                "Limited these agents ({}) to: {}",
                authorized_agents.join(", "),
                granted_tools.join(", ")
            );
            println!(
                "Use `loop agents config {}` to copy the settings for your agent.",
                authorized_agents[0]
            );
        } else if !authorized_agents.is_empty() {
            println!(
                "Gave these agents access to everything in your Loop for a time: {}",
                authorized_agents.join(", ")
            );
            println!(
                "Use `loop agents config {}` to copy the settings for your agent.",
                authorized_agents[0]
            );
        } else if daemon.is_ok() {
            println!("Loop is running. By default, unrestricted agents can use computer tools and the apps you add with `loop add`.");
            println!("Use `loop agents config` for the settings, or `loop agents add <name> --only <action>` to limit an agent.");
        } else if let Err(err) = daemon {
            eprintln!("Note: you are signed in, but Loop could not start on this computer ({err:#}). Run `loop up` when you are ready.");
        }
    }
    Ok(0)
}

pub async fn cmd_logout(data_dir: &Path, args: &[String], json_mode: bool) -> Result<i32> {
    ensure!(args.is_empty(), "Usage: loop logout");
    let _operation = account_lock(data_dir)?;
    let path = auth_file(data_dir);
    if let Some(session) = load_session(data_dir) {
        let mut remote_confirmed = true;
        if let Some(pair) = session.paired_computer.clone() {
            remote_confirmed = matches!(
                tokio::time::timeout(Duration::from_secs(6), crate::connect::logout(data_dir, &session.origin, pair)).await,
                Ok(Ok(()))
            );
        }
        fs::remove_file(&path).context("Could not sign out on this computer")?;
        if let Some(revoke_ep) = session.revocation_endpoint.as_ref().filter(|_| session.paired_computer.is_none()) {
            let token = session
                .refresh_token
                .as_deref()
                .unwrap_or(&session.access_token);
            let body = form_encode(&[("token", token), ("client_id", &session.client_id)]);
            remote_confirmed = matches!(tokio::time::timeout(Duration::from_secs(8), http_request(
                "POST",
                revoke_ep,
                &[("Content-Type", "application/x-www-form-urlencoded")],
                Some(&body),
            )).await, Ok(Ok(response)) if (200..300).contains(&response.status));
        }
        if !remote_confirmed {
            eprintln!("Signed out locally. Loop could not confirm cloud revocation.");
        }
        if json_mode {
            crate::print_json(&json!({"ok": true, "signedOut": true, "remoteConfirmed": remote_confirmed}));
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// One-shot mock OAuth token endpoint: reads one full request, answers `status` + `response`,
    /// and returns the raw request text.
    pub(crate) async fn spawn_mock_token_endpoint(
        status: u16,
        response: Value,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw).to_string();
                if let Some(idx) = text.find("\r\n\r\n") {
                    let len = text[..idx]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if raw.len() >= idx + 4 + len {
                        break;
                    }
                }
            }
            let body = response.to_string();
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&raw).to_string()
        });
        (format!("http://127.0.0.1:{}/oauth/token", addr.port()), handle)
    }

    pub(crate) fn test_session(origin: &str, token_endpoint: &str, expires_at: Option<u64>) -> AuthSession {
        AuthSession {
            origin: origin.into(),
            client_id: "cid_test".into(),
            access_token: "tok-old-access".into(),
            refresh_token: Some("tok-refresh-1".into()),
            expires_at,
            token_endpoint: token_endpoint.into(),
            revocation_endpoint: None,
            signed_in_at: 1,
            paired_computer: None,
        }
    }

    fn temp_data_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "loop-auth-{tag}-{}",
            hex_encode(&random_bytes::<8>().unwrap())
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn current_session_for_origin_renews_expired_access_token_and_saves_0600() {
        let dir = temp_data_dir("renew");
        let (token_ep, handle) = spawn_mock_token_endpoint(
            200,
            json!({"access_token": "tok-new-access", "refresh_token": "tok-refresh-2", "expires_in": 3600, "token_type": "Bearer"}),
        )
        .await;
        save_session(&dir, &test_session("https://hub.example", &token_ep, Some(10))).unwrap();

        let renewed = current_session_for_origin(&dir, "https://hub.example/").await.unwrap();
        assert_eq!(renewed.access_token, "tok-new-access");
        let raw = handle.await.unwrap();
        assert!(raw.starts_with("POST /oauth/token HTTP/1.1"));
        let body = raw.split("\r\n\r\n").nth(1).unwrap_or_default();
        assert!(body.contains("grant_type=refresh_token"), "{body}");
        assert!(body.contains("refresh_token=tok-refresh-1"), "{body}");
        assert!(body.contains("client_id=cid_test"), "{body}");

        let saved = load_session(&dir).unwrap();
        assert_eq!(saved.access_token, "tok-new-access");
        assert_eq!(saved.refresh_token.as_deref(), Some("tok-refresh-2"));
        assert!(saved.expires_at.unwrap() > now_unix_secs() + 3000);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("auth.json")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // A token that is not expired is used as-is (no token endpoint call), and another origin
        // never receives the saved session.
        assert_eq!(
            current_session_for_origin(&dir, "https://hub.example").await.unwrap().access_token,
            "tok-new-access"
        );
        assert!(current_session_for_origin(&dir, "https://other.example").await.is_none());

        // Another process already replaced the rejected token: no second refresh.
        let again = refresh_session(&dir, "tok-old-access").await.unwrap();
        assert_eq!(again.access_token, "tok-new-access");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn refresh_session_rejection_keeps_saved_session_and_hides_tokens() {
        let dir = temp_data_dir("renew-fail");
        let (token_ep, handle) =
            spawn_mock_token_endpoint(400, json!({"error": "invalid_grant"})).await;
        save_session(&dir, &test_session("https://hub.example", &token_ep, None)).unwrap();
        let err = refresh_session(&dir, "tok-old-access").await.unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("invalid_grant") && msg.contains("loop login"), "{msg}");
        assert!(!msg.contains("tok-refresh-1") && !msg.contains("tok-old-access"));
        handle.await.unwrap();
        assert_eq!(load_session(&dir).unwrap().access_token, "tok-old-access");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_http_response_skips_100_and_proxy_connect() {
        let raw = "HTTP/1.1 200 Connection established\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/2 200\r\ncontent-type: application/json\r\n\r\n{\"ok\":true}";
        let resp = parse_http_response(raw).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, "{\"ok\":true}");
    }
}
