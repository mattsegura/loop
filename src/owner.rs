// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
//! Zero-UI Owner CLI commands (`digest`, `approvals`, `alerts`, `policy`, cloud `agents`,
//! `connections`, `settings`) authenticated via dedicated owner credentials (session cookie,
//! `loop_owner_...` owner token / `owner_auth.json`, or local loopback password login) — never
//! ordinary `auth.json` MCP agent tokens.

use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use loop_pipe::envelope::{is_loopback_host, parse_http_url};
use loop_pipe::proxy::{request_hub_json, request_hub_json_with_headers};
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::{auth, next_val, print_json, sanitize_terminal_text};

const OWNER_HUB_TIMEOUT: Duration = Duration::from_secs(30);
const OWNER_TOKEN_PREFIX: &str = "loop_owner_";

#[derive(Clone, Default)]
struct OwnerCliFlags {
    hub_url: Option<String>,
    owner_cookie: Option<String>,
    owner_token: Option<String>,
}

#[derive(Clone, Default)]
struct OwnerEnv {
    hub_url: Option<String>,
    owner_origin: Option<String>,
    owner_cookie: Option<String>,
    owner_token: Option<String>,
    owner_password: Option<String>,
}

impl OwnerEnv {
    fn from_process() -> Self {
        let get = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        Self {
            hub_url: get("LOOP_HUB_URL"),
            owner_origin: get("LOOP_OWNER_ORIGIN"),
            owner_cookie: get("LOOP_OWNER_COOKIE"),
            owner_token: get("LOOP_OWNER_TOKEN"),
            owner_password: get("LOOP_OWNER_PASSWORD"),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SavedOwnerAuth {
    #[serde(alias = "hub_url", alias = "hubUrl")]
    origin: String,
    #[serde(
        alias = "owner_token",
        alias = "ownerToken",
        alias = "access_token",
        alias = "accessToken"
    )]
    token: String,
}

impl Drop for SavedOwnerAuth {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

#[derive(Clone)]
enum OwnerCredential {
    Cookie(Zeroizing<String>),
    Bearer(Zeroizing<String>),
    LocalPassword(Zeroizing<String>),
}

impl std::fmt::Debug for OwnerCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OwnerCredential::Cookie(_) => f.write_str("Cookie([REDACTED])"),
            OwnerCredential::Bearer(_) => f.write_str("Bearer([REDACTED])"),
            OwnerCredential::LocalPassword(_) => f.write_str("LocalPassword([REDACTED])"),
        }
    }
}

#[derive(Debug, Clone)]
struct OwnerHubClient {
    base_url: String,
    credential: OwnerCredential,
}

fn load_saved_owner_auth(data_dir: &Path) -> Option<SavedOwnerAuth> {
    let bytes = std::fs::read(data_dir.join("owner_auth.json")).ok()?;
    serde_json::from_slice::<SavedOwnerAuth>(&bytes).ok()
}

fn normalize_origin(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    ensure!(!trimmed.is_empty(), "Loop Hub URL cannot be empty.");
    ensure!(
        !trimmed.chars().any(|c| c.is_control() || c.is_whitespace()),
        "Invalid Loop Hub URL."
    );
    let parsed = parse_http_url(trimmed).context("Invalid Loop Hub URL")?;
    ensure!(
        parsed.scheme == "https" || (parsed.scheme == "http" && is_loopback_host(&parsed.host)),
        "Loop Hub URLs must use https:// (http:// is allowed only on 127.0.0.1 or localhost)."
    );
    ensure!(
        parsed.path_and_query == "/",
        "Loop Hub URL must be an origin without a path or query string."
    );
    Ok(trimmed.to_string())
}

fn origins_match(a: &str, b: &str) -> bool {
    let (Ok(pa), Ok(pb)) = (parse_http_url(a), parse_http_url(b)) else {
        return false;
    };
    pa.scheme.eq_ignore_ascii_case(&pb.scheme)
        && pa.host.eq_ignore_ascii_case(&pb.host)
        && pa.port == pb.port
}

fn missing_owner_auth_error(base_url: Option<&str>) -> anyhow::Error {
    let target = base_url
        .map(|u| format!(" for {u}"))
        .unwrap_or_default();
    anyhow!(
        "No Loop owner credential is configured{target}. Ordinary `loop login` agent tokens (`loop_...`) cannot access owner routes.\n\
         Configure one of:\n\
           • Dedicated owner token: set `LOOP_OWNER_TOKEN=loop_owner_...` (or pass `--owner-token`, or save `owner_auth.json`)\n\
           • Owner browser session cookie: set `LOOP_OWNER_COOKIE=...` (or pass `--owner-cookie`)\n\
           • Local Loop on 127.0.0.1 / localhost: set `LOOP_OWNER_PASSWORD=...` (auto-exchanged via POST /api/auth/login)"
    )
}

fn validate_owner_token(raw: &str) -> Result<Zeroizing<String>> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty() && !trimmed.chars().any(char::is_control),
        "Invalid owner token."
    );
    if !trimmed.starts_with(OWNER_TOKEN_PREFIX) {
        bail!(
            "Owner token must be a dedicated owner CLI token starting with `{OWNER_TOKEN_PREFIX}` (ordinary `loop_...` MCP agent tokens cannot access owner routes)."
        );
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

fn validate_owner_cookie(raw: &str) -> Result<Zeroizing<String>> {
    let trimmed = raw.trim();
    ensure!(
        !trimmed.is_empty() && !trimmed.chars().any(char::is_control),
        "Invalid owner cookie."
    );
    Ok(Zeroizing::new(trimmed.to_string()))
}

fn extract_cookie_header(headers: &[(String, String)]) -> Option<Zeroizing<String>> {
    let mut pairs = Vec::new();
    for (name, val) in headers {
        if !name.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let pair = val.split(';').next().unwrap_or_default().trim();
        if !pair.is_empty() && pair.contains('=') && !pair.chars().any(char::is_control) {
            pairs.push(pair.to_string());
        }
    }
    if pairs.is_empty() {
        None
    } else {
        Some(Zeroizing::new(pairs.join("; ")))
    }
}

impl OwnerHubClient {
    fn resolve(data_dir: &Path, flags: OwnerCliFlags) -> Result<Self> {
        Self::resolve_with_env(data_dir, flags, &OwnerEnv::from_process())
    }

    fn resolve_with_env(
        data_dir: &Path,
        flags: OwnerCliFlags,
        env: &OwnerEnv,
    ) -> Result<Self> {
        let saved_owner = load_saved_owner_auth(data_dir);
        let saved_session = auth::load_session(data_dir);

        let explicit_url = flags
            .hub_url
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let env_url = env.hub_url.as_deref().filter(|v| !v.is_empty());

        let raw_base_url = explicit_url
            .or(env_url)
            .or_else(|| {
                saved_owner
                    .as_ref()
                    .map(|s| s.origin.trim())
                    .filter(|v| !v.is_empty())
            })
            .or_else(|| {
                saved_session
                    .as_ref()
                    .map(|s| s.origin.trim())
                    .filter(|v| !v.is_empty())
            })
            .ok_or_else(|| {
                anyhow!(
                    "No Loop Hub URL configured. Pass `--hub-url <url>`, set `LOOP_HUB_URL`, or run `loop login`.\n{}",
                    missing_owner_auth_error(None)
                )
            })?;
        let base_url = normalize_origin(raw_base_url)?;
        let parsed_base = parse_http_url(&base_url)?;

        // Prevent ambient env owner credentials from leaking to a different explicit `--hub-url`
        // or a mismatched `LOOP_OWNER_ORIGIN`.
        let env_origin_ok = {
            let owner_origin_match = env
                .owner_origin
                .as_deref()
                .is_none_or(|orig| origins_match(orig, &base_url));
            let explicit_matches_env_hub = match (explicit_url, env_url) {
                (Some(_), Some(env_u)) => origins_match(env_u, &base_url),
                _ => true,
            };
            owner_origin_match && explicit_matches_env_hub
        };

        // (a) Explicit --owner-cookie / LOOP_OWNER_COOKIE (origin-checked)
        if let Some(raw_cookie) = flags
            .owner_cookie
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            return Ok(Self {
                base_url,
                credential: OwnerCredential::Cookie(validate_owner_cookie(raw_cookie)?),
            });
        }
        if let Some(raw_cookie) = env.owner_cookie.as_deref().filter(|v| !v.is_empty()) {
            ensure!(
                env_origin_ok,
                "Refusing to send LOOP_OWNER_COOKIE to {base_url} because it does not match the configured owner origin."
            );
            return Ok(Self {
                base_url,
                credential: OwnerCredential::Cookie(validate_owner_cookie(raw_cookie)?),
            });
        }

        // (b) Explicit --owner-token / LOOP_OWNER_TOKEN or saved owner_auth.json (origin-checked)
        if let Some(raw_token) = flags
            .owner_token
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            return Ok(Self {
                base_url,
                credential: OwnerCredential::Bearer(validate_owner_token(raw_token)?),
            });
        }
        if let Some(raw_token) = env.owner_token.as_deref().filter(|v| !v.is_empty()) {
            ensure!(
                env_origin_ok,
                "Refusing to send LOOP_OWNER_TOKEN to {base_url} because it does not match the configured owner origin."
            );
            return Ok(Self {
                base_url,
                credential: OwnerCredential::Bearer(validate_owner_token(raw_token)?),
            });
        }
        if let Some(saved) = saved_owner.as_ref() {
            if origins_match(&saved.origin, &base_url) && !saved.token.trim().is_empty() {
                return Ok(Self {
                    base_url,
                    credential: OwnerCredential::Bearer(validate_owner_token(&saved.token)?),
                });
            }
        }

        // (c) For loopback local Loop (127.0.0.1 / localhost): LOOP_OWNER_PASSWORD
        if is_loopback_host(&parsed_base.host) {
            if let Some(password) = env.owner_password.as_deref().filter(|v| !v.is_empty()) {
                ensure!(
                    env_origin_ok,
                    "Refusing to send LOOP_OWNER_PASSWORD to {base_url} because it does not match the configured owner origin."
                );
                return Ok(Self {
                    base_url,
                    credential: OwnerCredential::LocalPassword(Zeroizing::new(
                        password.to_string(),
                    )),
                });
            }
        }

        Err(missing_owner_auth_error(Some(&base_url)))
    }

    async fn connect(data_dir: &Path, flags: OwnerCliFlags) -> Result<Self> {
        let mut client = Self::resolve(data_dir, flags)?;
        client.exchange_local_password_if_needed().await?;
        Ok(client)
    }

    async fn exchange_local_password_if_needed(&mut self) -> Result<()> {
        let password = match &self.credential {
            OwnerCredential::LocalPassword(pw) => pw.clone(),
            _ => return Ok(()),
        };
        let parsed = parse_http_url(&self.base_url)?;
        ensure!(
            is_loopback_host(&parsed.host),
            "LOOP_OWNER_PASSWORD is only permitted for local Loop on 127.0.0.1 or localhost."
        );
        let url = format!("{}/api/auth/login", self.base_url);
        let body = json!({ "password": password.as_str() });
        let resp = request_hub_json_with_headers(
            "POST",
            &url,
            None,
            None,
            Some(&body),
            OWNER_HUB_TIMEOUT,
        )
        .await
        .with_context(|| format!("Could not reach local Loop login at {}", self.base_url))?;
        if !(200..300).contains(&resp.status) {
            let detail = resp
                .body
                .get("error")
                .and_then(Value::as_str)
                .map(sanitize_terminal_text)
                .filter(|s| !s.is_empty())
                .map(|m| format!(": {m}"))
                .unwrap_or_default();
            bail!(
                "Local Loop owner login failed (HTTP {}){detail}. Check LOOP_OWNER_PASSWORD.",
                resp.status
            );
        }
        let cookie = extract_cookie_header(&resp.headers).ok_or_else(|| {
            anyhow!(
                "Local Loop login at {} succeeded but did not return a Set-Cookie session header.",
                self.base_url
            )
        })?;
        self.credential = OwnerCredential::Cookie(cookie);
        Ok(())
    }

    async fn request(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let url = format!("{}{path}", self.base_url);
        let (bearer, cookie) = match &self.credential {
            OwnerCredential::Bearer(tok) => (Some(tok.as_str()), None),
            OwnerCredential::Cookie(c) => (None, Some(c.as_str())),
            OwnerCredential::LocalPassword(_) => {
                bail!("Local owner password was not exchanged for a session cookie.");
            }
        };
        let (status, value) =
            request_hub_json(method, &url, bearer, cookie, body, OWNER_HUB_TIMEOUT)
                .await
                .with_context(|| format!("Could not reach Loop at {}", self.base_url))?;
        check_hub_response(status, value, &self.base_url)
    }
}

fn check_hub_response(status: u16, value: Value, hub_url: &str) -> Result<Value> {
    if (200..300).contains(&status) {
        return Ok(value);
    }
    let code = value
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let server_msg = value
        .get("error")
        .and_then(Value::as_str)
        .map(sanitize_terminal_text)
        .filter(|s| !s.is_empty());

    if code == "guard_no_password" {
        bail!(
            "Guard requires a Vault PIN, and you have none set yet. Open Loop in your browser ({hub_url}) to set a Vault PIN in Settings, then confirm this action there."
        );
    }
    if code == "guard_password" {
        bail!(
            "This action is protected by Guard and requires your Vault PIN. Confirm it on the Loop web page at {hub_url}."
        );
    }
    let detail = server_msg
        .as_deref()
        .map(|m| format!(": {m}"))
        .unwrap_or_default();
    match status {
        401 => bail!(
            "Loop rejected your owner credential (HTTP 401){detail}. Set a valid LOOP_OWNER_TOKEN (`loop_owner_...`), LOOP_OWNER_COOKIE, or LOOP_OWNER_PASSWORD (for local Loop)."
        ),
        403 => bail!("Loop refused this request (HTTP 403){detail}"),
        404 => {
            if let Some(msg) = server_msg {
                bail!("{msg}");
            }
            bail!("Item not found on Loop (HTTP 404).");
        }
        _ => bail!("Loop returned HTTP {status}{detail}"),
    }
}

fn extract_owner_flags(args: &[String]) -> Result<(OwnerCliFlags, Vec<String>)> {
    let mut flags = OwnerCliFlags::default();
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--hub-url" => {
                flags.hub_url = Some(next_val(args, &mut i, "--hub-url")?.to_string());
            }
            "--owner-token" => {
                flags.owner_token = Some(next_val(args, &mut i, "--owner-token")?.to_string());
            }
            "--owner-cookie" => {
                flags.owner_cookie = Some(next_val(args, &mut i, "--owner-cookie")?.to_string());
            }
            "--hub-token" => {
                bail!(
                    "`--hub-token` is for MCP/wrap agent tokens and cannot authenticate owner routes. Use `--owner-token` (`loop_owner_...`), `--owner-cookie`, or `LOOP_OWNER_PASSWORD` (for local Loop)."
                );
            }
            other => {
                rest.push(other.to_string());
                i += 1;
            }
        }
    }
    Ok((flags, rest))
}

fn parse_owner_flags(args: &[String], cmd: &str) -> Result<(OwnerCliFlags, Vec<String>)> {
    let (flags, rest) = extract_owner_flags(args)?;
    for arg in &rest {
        if arg.starts_with('-') {
            bail!("Unknown option for `{cmd}`: {arg}");
        }
    }
    Ok((flags, rest))
}

fn parse_on_off(raw: &str, flag: &str) -> Result<bool> {
    if raw.eq_ignore_ascii_case("on") {
        Ok(true)
    } else if raw.eq_ignore_ascii_case("off") {
        Ok(false)
    } else {
        bail!(
            "Invalid value for `{flag}`: expected `on` or `off`, got `{}`.",
            sanitize_terminal_text(raw)
        );
    }
}

/// Strictly validates owner-managed resource IDs (approvals, alerts, agents, connections) against
/// `^[A-Za-z0-9_.:-]+$` (rejecting `/`, `\`, `..`, `.`, `%`, whitespace, and control characters)
/// before constructing any request path.
fn validate_owner_id<'a>(raw: &'a str, label: &str) -> Result<&'a str> {
    if raw.is_empty()
        || raw == "."
        || raw.contains("..")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
    {
        bail!(
            "Invalid {label}: expected only letters, digits, '_', '.', ':', or '-' (no '/', '\\\\', '..', '%', whitespace, or control characters)."
        );
    }
    Ok(raw)
}

fn str_field<'a>(obj: &'a Value, key: &str) -> &'a str {
    obj.get(key).and_then(Value::as_str).unwrap_or_default()
}

pub async fn cmd_digest(data_dir: &Path, args: &[String], json_mode: bool) -> Result<i32> {
    let (flags, rest) = parse_owner_flags(args, "loop digest")?;
    if let Some(extra) = rest.first() {
        bail!("Unexpected argument for `loop digest`: {extra}");
    }
    let client = OwnerHubClient::connect(data_dir, flags).await?;
    let digest = client.request("GET", "/api/approvals/digest", None).await?;
    if json_mode {
        print_json(&digest);
        return Ok(0);
    }

    let unlocks = digest
        .get("unlocks")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let approvals = digest
        .get("approvals")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let alerts = digest
        .get("alerts")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let leverage = &digest["leverage"];
    let silent = leverage["silentVerifiedRuns"].as_u64().unwrap_or(0);
    let pending_exc = leverage["pendingExceptions"]
        .as_u64()
        .unwrap_or((unlocks.len() + approvals.len() + alerts.len()) as u64);
    let earned = leverage["activeEarnedEnvelopes"].as_u64().unwrap_or(0);
    let ratio = leverage["autonomyRatio"].as_f64().unwrap_or(1.0);

    // An idle workspace reports a ratio of 1 even when nothing has run: say so instead of 100%.
    if silent == 0 && pending_exc == 0 {
        println!(
            "Autonomy leverage: n/a (no verified runs yet, {earned} active earned envelope(s))"
        );
    } else {
        println!(
            "Autonomy leverage: {:.1}% ({silent} silent verified runs, {pending_exc} pending exception(s), {earned} active earned envelope(s))",
            ratio * 100.0
        );
    }

    // How well agents get on with Loop itself (last 7 days). Absent on an older Loop.
    let experience = &digest["agentExperience"];
    let runs = experience["runs"].as_u64().unwrap_or(0);
    if runs > 0 {
        let pct = |key: &str| {
            experience[key]
                .as_f64()
                .map(|v| format!("{:.0}%", v * 100.0))
                .unwrap_or_else(|| "n/a".into())
        };
        println!(
            "Agent runs (7 days): {runs}, {} ended with a result, {} failed on a wrong handle name, {} waited for you",
            pct("runSuccessRate"),
            pct("wrongHandleRate"),
            pct("waitedForOwnerRate")
        );
    }

    if unlocks.is_empty() && approvals.is_empty() && alerts.is_empty() {
        println!("All clear — no pending unlocks, approvals, or alerts.");
        return Ok(0);
    }

    if !unlocks.is_empty() {
        println!("\nUnlocks ({}):", unlocks.len());
        for item in unlocks {
            let kind = sanitize_terminal_text(str_field(item, "kind"));
            let id = sanitize_terminal_text(str_field(item, "id"));
            let summary = match kind.as_str() {
                "vault_key" => {
                    let label = sanitize_terminal_text(str_field(item, "label"));
                    let dest = sanitize_terminal_text(str_field(item, "destination"));
                    if dest.is_empty() {
                        label
                    } else {
                        format!("{label} ({dest})")
                    }
                }
                "computer_offline" => {
                    sanitize_terminal_text(str_field(item, "computerName"))
                }
                "account_choice" => sanitize_terminal_text(str_field(item, "service")),
                _ => sanitize_terminal_text(str_field(item, "label")),
            };
            println!("  [{kind}] {id}  {summary}");
        }
    }

    if !approvals.is_empty() {
        println!("\nPending approvals ({}):", approvals.len());
        for item in approvals {
            let id = sanitize_terminal_text(str_field(item, "id"));
            let target = sanitize_terminal_text(str_field(item, "target"));
            let action_class = sanitize_terminal_text(str_field(item, "actionClass"));
            let guard = item["guard"].as_bool().unwrap_or(false);
            let high_impact = item["highImpact"].as_bool().unwrap_or(false);
            let badge = if guard {
                "[PIN]"
            } else if high_impact {
                "[HIGH]"
            } else {
                "[ASK]"
            };
            let agent = sanitize_terminal_text(str_field(item, "agentId"));
            let agent_tag = if agent.is_empty() {
                String::new()
            } else {
                format!(" (agent: {agent})")
            };
            let class_tag = if action_class.is_empty() {
                String::new()
            } else {
                format!(" [{action_class}]")
            };
            println!("  {badge} {id}  {target}{agent_tag}{class_tag}");
        }
        println!("  Run `loop approvals allow <id>` or `loop approvals allow-all` (PIN items require the Loop web page).");
    }

    if !alerts.is_empty() {
        println!("\nAlerts ({}):", alerts.len());
        for item in alerts {
            let id = sanitize_terminal_text(str_field(item, "id"));
            let kind = sanitize_terminal_text(str_field(item, "kind"));
            let subject = sanitize_terminal_text(str_field(item, "subject"));
            let reason = sanitize_terminal_text(str_field(item, "reason"));
            println!("  [{kind}] {id}  {subject}");
            if !reason.is_empty() {
                println!("    Reason: {reason}");
            }
            let hint = sanitize_terminal_text(str_field(item, "fallbackHint"));
            if !hint.is_empty() {
                println!("    Hint:   {hint}");
            }
        }
        println!("  Run `loop alerts dismiss <id>` or `loop alerts clear`.");
    }

    Ok(0)
}

pub async fn cmd_approvals(data_dir: &Path, args: &[String], json_mode: bool) -> Result<i32> {
    let (flags, rest) = parse_owner_flags(args, "loop approvals")?;
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    let client = OwnerHubClient::connect(data_dir, flags).await?;

    match words.as_slice() {
        [] | ["list"] => {
            let data = client.request("GET", "/api/approvals", None).await?;
            if json_mode {
                print_json(&data);
                return Ok(0);
            }
            let pending = data
                .get("pending")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if pending.is_empty() {
                println!("No pending approvals.");
            } else {
                println!("Pending approvals ({}):", pending.len());
                for item in pending {
                    let id = sanitize_terminal_text(str_field(item, "id"));
                    let target = sanitize_terminal_text(str_field(item, "target"));
                    let guard = item["guard"].as_bool().unwrap_or(false);
                    let badge = if guard { "[PIN]" } else { "[ASK]" };
                    let agent = sanitize_terminal_text(
                        item.get("agentName")
                            .and_then(Value::as_str)
                            .or_else(|| item.get("agentId").and_then(Value::as_str))
                            .unwrap_or_default(),
                    );
                    let reason = sanitize_terminal_text(str_field(item, "reason"));
                    let agent_tag = if agent.is_empty() {
                        String::new()
                    } else {
                        format!(" ({agent})")
                    };
                    println!("  {badge} {id}  {target}{agent_tag}");
                    if !reason.is_empty() {
                        println!("    {reason}");
                    }
                }
            }
            let temp_count = data
                .get("temporaryAllows")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            if temp_count > 0 {
                println!("Active temporary allows: {temp_count}");
            }
            Ok(0)
        }
        ["allow" | "approve", id] => {
            let valid_id = validate_owner_id(id, "approval ID")?;
            let path = format!("/api/approvals/{valid_id}/approve");
            let data = client.request("POST", &path, Some(&json!({}))).await?;
            if json_mode {
                print_json(&data);
            } else {
                let target = sanitize_terminal_text(str_field(&data["approval"], "target"));
                if target.is_empty() {
                    println!("Approved {valid_id}.");
                } else {
                    println!("Approved {valid_id} ({target}).");
                }
            }
            Ok(0)
        }
        ["deny", id] => {
            let valid_id = validate_owner_id(id, "approval ID")?;
            let path = format!("/api/approvals/{valid_id}/deny");
            let data = client.request("POST", &path, Some(&json!({}))).await?;
            if json_mode {
                print_json(&data);
            } else {
                let target = sanitize_terminal_text(str_field(&data["approval"], "target"));
                if target.is_empty() {
                    println!("Denied {valid_id}.");
                } else {
                    println!("Denied {valid_id} ({target}).");
                }
            }
            Ok(0)
        }
        ["allow-all"] => {
            let data = client
                .request(
                    "POST",
                    "/api/approvals/decide-all",
                    Some(&json!({"decision": "approve"})),
                )
                .await?;
            if json_mode {
                print_json(&data);
            } else {
                let count = data["count"].as_u64().unwrap_or(0);
                let skipped = data["skippedGuard"].as_u64().unwrap_or(0);
                println!("Approved {count} pending approval(s).");
                if skipped > 0 {
                    println!(
                        "Skipped {skipped} Guard-protected approval(s) — confirm those with your Vault PIN on the Loop web page ({}).",
                        client.base_url
                    );
                }
            }
            Ok(0)
        }
        ["deny-all"] => {
            let data = client
                .request(
                    "POST",
                    "/api/approvals/decide-all",
                    Some(&json!({"decision": "deny"})),
                )
                .await?;
            if json_mode {
                print_json(&data);
            } else {
                let count = data["count"].as_u64().unwrap_or(0);
                println!("Denied {count} pending approval(s).");
            }
            Ok(0)
        }
        _ => bail!(
            "Usage: loop approvals [list | allow <id> | deny <id> | allow-all | deny-all] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]"
        ),
    }
}

pub async fn cmd_alerts(data_dir: &Path, args: &[String], json_mode: bool) -> Result<i32> {
    let (flags, rest) = parse_owner_flags(args, "loop alerts")?;
    let words: Vec<&str> = rest.iter().map(String::as_str).collect();
    let client = OwnerHubClient::connect(data_dir, flags).await?;

    match words.as_slice() {
        [] | ["list"] => {
            let digest = client.request("GET", "/api/approvals/digest", None).await?;
            let alerts = digest
                .get("alerts")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if json_mode {
                print_json(&json!({
                    "ok": true,
                    "count": alerts.len(),
                    "alerts": alerts,
                }));
                return Ok(0);
            }
            if alerts.is_empty() {
                println!("No active alerts.");
            } else {
                println!("Alerts ({}):", alerts.len());
                for item in &alerts {
                    let id = sanitize_terminal_text(str_field(item, "id"));
                    let kind = sanitize_terminal_text(str_field(item, "kind"));
                    let subject = sanitize_terminal_text(str_field(item, "subject"));
                    let reason = sanitize_terminal_text(str_field(item, "reason"));
                    let hint = sanitize_terminal_text(str_field(item, "fallbackHint"));
                    println!("  [{kind}] {id}  {subject}");
                    if !reason.is_empty() {
                        println!("    Reason: {reason}");
                    }
                    if !hint.is_empty() {
                        println!("    Hint:   {hint}");
                    }
                }
            }
            Ok(0)
        }
        ["dismiss", id] => {
            let valid_id = validate_owner_id(id, "alert ID")?;
            let path = format!("/api/approvals/needs/{valid_id}");
            let data = client.request("DELETE", &path, None).await?;
            if json_mode {
                print_json(&data);
            } else {
                println!("Dismissed alert {valid_id}.");
            }
            Ok(0)
        }
        ["clear"] => {
            let digest = client.request("GET", "/api/approvals/digest", None).await?;
            let alerts = digest
                .get("alerts")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut dismissed = Vec::new();
            let mut failed = Vec::new();
            for item in &alerts {
                let id = str_field(item, "id");
                if id.is_empty() {
                    continue;
                }
                match validate_owner_id(id, "alert ID") {
                    Ok(valid_id) => {
                        let path = format!("/api/approvals/needs/{valid_id}");
                        match client.request("DELETE", &path, None).await {
                            Ok(_) => dismissed.push(valid_id.to_string()),
                            Err(err) => failed.push(json!({
                                "id": valid_id,
                                "error": format!("{err:#}"),
                            })),
                        }
                    }
                    Err(err) => failed.push(json!({
                        "id": sanitize_terminal_text(id),
                        "error": format!("{err:#}"),
                    })),
                }
            }
            if json_mode {
                print_json(&json!({
                    "ok": failed.is_empty(),
                    "count": dismissed.len(),
                    "dismissed": dismissed,
                    "failed": failed,
                }));
                // Exit nonzero directly without returning Err so main() never prints a second JSON object.
                return Ok(if failed.is_empty() { 0 } else { 1 });
            }
            if dismissed.is_empty() && failed.is_empty() {
                println!("No active alerts to clear.");
            } else {
                println!("Cleared {} alert(s).", dismissed.len());
                for item in &failed {
                    eprintln!(
                        "Warning: could not dismiss {}: {}",
                        sanitize_terminal_text(str_field(item, "id")),
                        sanitize_terminal_text(str_field(item, "error"))
                    );
                }
            }
            if !failed.is_empty() {
                bail!("Could not clear {} alert(s).", failed.len());
            }
            Ok(0)
        }
        _ => bail!(
            "Usage: loop alerts [list | dismiss <id> | clear] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]"
        ),
    }
}

/// `ask`: every rule asks. `auto`: nothing asks, with the same protected exceptions as the dashboard's
/// "Allow everything": money keeps asking (unless `include_payments`, which you should pair with a daily card
/// limit), and adding a local program or moving an app's address stay at their protected defaults.
fn policy_preset_patch(mode: &str, include_payments: bool) -> Value {
    if mode != "auto" {
        return json!({
            "default": mode,
            "toolKinds": { "write": mode, "destructive": mode, "unmarked": mode, "payment": mode },
            "vaultTypes": { "payment": mode },
            "actions": {
                "cleanup": mode, "organize": mode, "delete": mode,
                "add_local": mode, "repoint": mode, "schedule_tool": mode
            }
        });
    }
    let payment = if include_payments { "auto" } else { "always_ask" };
    json!({
        "default": "auto",
        "toolKinds": { "write": "auto", "destructive": "auto", "unmarked": "auto", "payment": payment },
        "vaultTypes": { "payment": payment },
        "actions": {
            "cleanup": "auto", "organize": "auto", "delete": "auto", "schedule_tool": "auto",
            "add_local": null, "repoint": null
        }
    })
}

fn print_policy_human(policies: &Value) {
    let default_mode = sanitize_terminal_text(str_field(policies, "default"));
    println!(
        "Default: {}",
        if default_mode.is_empty() {
            "auto"
        } else {
            &default_mode
        }
    );

    if let Some(kinds) = policies.get("toolKinds").and_then(Value::as_object) {
        let mut keys: Vec<&String> = kinds.keys().collect();
        keys.sort();
        let pairs: Vec<String> = keys
            .into_iter()
            .map(|k| {
                format!(
                    "{}={}",
                    sanitize_terminal_text(k),
                    sanitize_terminal_text(kinds[k].as_str().unwrap_or_default())
                )
            })
            .collect();
        if !pairs.is_empty() {
            println!("Tool kinds: {}", pairs.join(", "));
        }
    }

    if let Some(vtypes) = policies.get("vaultTypes").and_then(Value::as_object) {
        let mut keys: Vec<&String> = vtypes.keys().collect();
        keys.sort();
        let pairs: Vec<String> = keys
            .into_iter()
            .map(|k| {
                format!(
                    "{}={}",
                    sanitize_terminal_text(k),
                    sanitize_terminal_text(vtypes[k].as_str().unwrap_or_default())
                )
            })
            .collect();
        if !pairs.is_empty() {
            println!("Vault types: {}", pairs.join(", "));
        }
    }

    if let Some(actions) = policies.get("actions").and_then(Value::as_object) {
        let mut keys: Vec<&String> = actions.keys().collect();
        keys.sort();
        let pairs: Vec<String> = keys
            .into_iter()
            .map(|k| {
                format!(
                    "{}={}",
                    sanitize_terminal_text(k),
                    sanitize_terminal_text(actions[k].as_str().unwrap_or_default())
                )
            })
            .collect();
        if !pairs.is_empty() {
            println!("Actions: {}", pairs.join(", "));
        }
    }

    let conn_count = policies
        .get("connections")
        .and_then(Value::as_object)
        .map(|m| m.len())
        .unwrap_or(0);
    let tool_count = policies
        .get("tools")
        .and_then(Value::as_object)
        .map(|m| m.len())
        .unwrap_or(0);
    let arg_count = policies
        .get("argRules")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    if conn_count > 0 || tool_count > 0 || arg_count > 0 {
        println!(
            "Overrides: {conn_count} app rule(s), {tool_count} tool rule(s), {arg_count} argument rule(s)"
        );
    }
}

pub async fn cmd_policy(data_dir: &Path, args: &[String], json_mode: bool) -> Result<i32> {
    let (flags, rest) = parse_owner_flags(args, "loop policy")?;
    let include_payments = rest.iter().any(|w| w == "--include-payments");
    let words: Vec<&str> = rest
        .iter()
        .map(String::as_str)
        .filter(|w| *w != "--include-payments")
        .collect();
    let client = OwnerHubClient::connect(data_dir, flags).await?;

    match words.as_slice() {
        [] | ["show"] => {
            let data = client.request("GET", "/api/policies", None).await?;
            if json_mode {
                print_json(&data);
            } else {
                print_policy_human(&data["policies"]);
            }
            Ok(0)
        }
        ["auto"] => {
            let patch = policy_preset_patch("auto", include_payments);
            let data = client
                .request("PATCH", "/api/policies", Some(&patch))
                .await?;
            if json_mode {
                print_json(&data);
            } else {
                println!("Policy updated to auto.");
                if !include_payments {
                    println!("Payments still ask. Set a daily card limit in the Vault, then run `loop policy auto --include-payments`.");
                }
                print_policy_human(&data["policies"]);
            }
            Ok(0)
        }
        ["ask"] => {
            let patch = policy_preset_patch("always_ask", false);
            let data = client
                .request("PATCH", "/api/policies", Some(&patch))
                .await?;
            if json_mode {
                print_json(&data);
            } else {
                println!("Policy updated to ask (always_ask).");
                print_policy_human(&data["policies"]);
            }
            Ok(0)
        }
        _ => bail!(
            "Usage: loop policy [show | auto [--include-payments] | ask] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]"
        ),
    }
}

/// Returns `true` when `loop agents <args...>` targets cloud owner routes instead of local
/// `profiles::command` (`list`, `config`, `inspect`, `add`, `allow`, `revoke`).
pub fn is_cloud_agents_args(args: &[String]) -> bool {
    let mut i = 0;
    let mut saw_owner_flag = false;
    while i < args.len() {
        match args[i].as_str() {
            "--hub-url" | "--owner-token" | "--owner-cookie" | "--hub-token" => {
                saw_owner_flag = true;
                i += 2;
            }
            "--json" => {
                i += 1;
            }
            "--hub" => return true,
            "dedupe" | "delete" | "set" => return true,
            "list" => return saw_owner_flag || args[i + 1..].iter().any(|a| a == "--hub"),
            _ => return false,
        }
    }
    false
}

fn print_cloud_agent_row(agent: &Value) {
    let id = sanitize_terminal_text(str_field(agent, "id"));
    let name = sanitize_terminal_text(str_field(agent, "name"));
    let mut meta = Vec::new();
    if agent.get("enabled").and_then(Value::as_bool) == Some(false) {
        meta.push("disabled".to_string());
    }
    let tool_mode = sanitize_terminal_text(str_field(agent, "toolMode"));
    if !tool_mode.is_empty() {
        meta.push(format!("mode={tool_mode}"));
    }
    let profile = sanitize_terminal_text(str_field(agent, "profile"));
    if !profile.is_empty() {
        meta.push(format!("profile={profile}"));
    }
    if agent.get("canManage").and_then(Value::as_bool) == Some(true) {
        meta.push("canManage".to_string());
    }
    if agent.get("autoProvision").and_then(Value::as_bool) == Some(true) {
        meta.push("autoProvision".to_string());
    }
    if meta.is_empty() {
        println!("  {id}  {name}");
    } else {
        println!("  {id}  {name}  [{}]", meta.join(", "));
    }
}

pub async fn cmd_agents(data_dir: &Path, args: &[String], json_mode: bool) -> Result<i32> {
    let (flags, rest) = extract_owner_flags(args)?;
    match rest.first().map(String::as_str) {
        Some("list") | Some("--hub") => {
            let mut saw_hub = false;
            let start = usize::from(rest.first().map(String::as_str) == Some("list"));
            for arg in &rest[start..] {
                if arg == "--hub" {
                    saw_hub = true;
                } else if arg.starts_with('-') {
                    bail!("Unknown option for `loop agents list --hub`: {arg}");
                } else {
                    bail!("Unexpected argument for `loop agents list --hub`: {arg}");
                }
            }
            ensure!(saw_hub, "Use `loop agents list --hub` to list cloud agents.");
            let client = OwnerHubClient::connect(data_dir, flags).await?;
            let data = client.request("GET", "/api/agents", None).await?;
            if json_mode {
                print_json(&data);
                return Ok(0);
            }
            let agents = data
                .get("agents")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if agents.is_empty() {
                println!("No cloud agents configured.");
            } else {
                println!("Cloud agents ({}):", agents.len());
                for agent in agents {
                    print_cloud_agent_row(agent);
                }
            }
            Ok(0)
        }
        Some("dedupe") => {
            let mut dry_run = false;
            for arg in &rest[1..] {
                if arg == "--dry-run" {
                    dry_run = true;
                } else if arg.starts_with('-') {
                    bail!("Unknown option for `loop agents dedupe`: {arg}");
                } else {
                    bail!("Unexpected argument for `loop agents dedupe`: {arg}");
                }
            }
            let client = OwnerHubClient::connect(data_dir, flags).await?;
            let payload = json!({ "dryRun": dry_run });
            let data = client
                .request("POST", "/api/agents/dedupe", Some(&payload))
                .await?;
            if json_mode {
                print_json(&data);
                return Ok(0);
            }
            let effective_dry_run = data
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(dry_run);
            let removed_arr = data
                .get("removed")
                .or_else(|| data.get("removedIds"))
                .or_else(|| data.get("duplicates"))
                .and_then(Value::as_array);
            let count = data
                .get("removedCount")
                .or_else(|| data.get("duplicateCount"))
                .or_else(|| data.get("mergedCount"))
                .or_else(|| data.get("count"))
                .and_then(Value::as_u64)
                .or_else(|| removed_arr.map(|a| a.len() as u64))
                .unwrap_or(0);
            if count == 0 {
                println!("No duplicate agents found.");
            } else if effective_dry_run {
                println!("Dry run: {count} duplicate agent(s) would be removed.");
            } else {
                println!("Removed {count} duplicate agent(s).");
            }
            if let Some(items) = removed_arr {
                for item in items {
                    if let Some(id) = item.as_str() {
                        println!("  - {}", sanitize_terminal_text(id));
                    } else {
                        let id = sanitize_terminal_text(str_field(item, "id"));
                        let name = sanitize_terminal_text(str_field(item, "name"));
                        if !id.is_empty() && !name.is_empty() {
                            println!("  - {id} ({name})");
                        } else if !id.is_empty() {
                            println!("  - {id}");
                        }
                    }
                }
            }
            Ok(0)
        }
        Some("delete") => {
            if rest.len() != 2 || rest[1].starts_with('-') {
                bail!(
                    "Usage: loop agents delete <id> [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]"
                );
            }
            let valid_id = validate_owner_id(&rest[1], "agent ID")?;
            let client = OwnerHubClient::connect(data_dir, flags).await?;
            let path = format!("/api/agents/{valid_id}");
            let data = client.request("DELETE", &path, None).await?;
            if json_mode {
                print_json(&data);
            } else {
                println!("Deleted agent {valid_id}.");
            }
            Ok(0)
        }
        Some("set") => {
            let mut target_id: Option<String> = None;
            let mut patch = serde_json::Map::new();
            let sub = &rest[1..];
            let mut i = 0;
            while i < sub.len() {
                match sub[i].as_str() {
                    "--tool-mode" => {
                        let val = next_val(sub, &mut i, "--tool-mode")?;
                        if !matches!(val, "code_first" | "gateway" | "direct" | "hybrid") {
                            bail!(
                                "Invalid value for `--tool-mode`: expected `code_first`, `gateway`, `direct`, or `hybrid`, got `{}`.",
                                sanitize_terminal_text(val)
                            );
                        }
                        patch.insert("toolMode".into(), json!(val));
                    }
                    "--auto-provision" => {
                        let raw = next_val(sub, &mut i, "--auto-provision")?;
                        let enabled = parse_on_off(raw, "--auto-provision")?;
                        patch.insert("autoProvision".into(), json!(enabled));
                    }
                    "--can-manage" => {
                        let raw = next_val(sub, &mut i, "--can-manage")?;
                        let enabled = parse_on_off(raw, "--can-manage")?;
                        patch.insert("canManage".into(), json!(enabled));
                    }
                    "--profile" => {
                        let raw = next_val(sub, &mut i, "--profile")?.trim();
                        ensure!(
                            !raw.is_empty() && !raw.chars().any(char::is_control),
                            "Invalid value for `--profile`: must be non-empty without control characters."
                        );
                        patch.insert("profile".into(), json!(raw));
                    }
                    // What the agent may pay each day with the cards of the Vault, in whole dollars. `none` clears it.
                    "--day-limit" => {
                        let raw = next_val(sub, &mut i, "--day-limit")?.trim();
                        let value = if raw == "none" {
                            Value::Null
                        } else {
                            let dollars: u64 = raw.trim_start_matches('$').parse().map_err(|_| {
                                anyhow!("Invalid value for `--day-limit`: a whole number of dollars (1-100000) or `none`.")
                            })?;
                            ensure!(
                                (1..=100_000).contains(&dollars),
                                "Invalid value for `--day-limit`: a whole number of dollars (1-100000) or `none`."
                            );
                            json!(dollars)
                        };
                        patch.insert("dayLimit".into(), value);
                    }
                    // What the agent mostly works on: loop__resolve ranks the apps of this profile first.
                    // Unlike `--profile` it never limits access. `none` clears it.
                    "--focus" => {
                        let raw = next_val(sub, &mut i, "--focus")?.trim();
                        ensure!(
                            !raw.is_empty() && !raw.chars().any(char::is_control),
                            "Invalid value for `--focus`: must be a profile id or `none`."
                        );
                        patch.insert(
                            "focus".into(),
                            if raw == "none" { Value::Null } else { json!(raw) },
                        );
                    }
                    other if other.starts_with('-') => {
                        bail!("Unknown option for `loop agents set`: {other}");
                    }
                    pos => {
                        if target_id.is_none() {
                            target_id = Some(pos.to_string());
                            i += 1;
                        } else {
                            bail!("Unexpected argument for `loop agents set`: {pos}");
                        }
                    }
                }
            }
            let Some(raw_id) = target_id.as_deref() else {
                bail!(
                    "Usage: loop agents set <id> [--tool-mode code_first|gateway|direct|hybrid] [--auto-provision on|off] [--can-manage on|off] [--profile <p>] [--focus <profile>|none] [--day-limit <dollars>|none] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]"
                );
            };
            let valid_id = validate_owner_id(raw_id, "agent ID")?;
            if patch.is_empty() {
                bail!(
                    "Usage: loop agents set <id> [--tool-mode code_first|gateway|direct|hybrid] [--auto-provision on|off] [--can-manage on|off] [--profile <p>] [--focus <profile>|none] [--day-limit <dollars>|none] (pass at least one setting to update)"
                );
            }
            let client = OwnerHubClient::connect(data_dir, flags).await?;
            let path = format!("/api/agents/{valid_id}");
            let body = Value::Object(patch);
            let data = client.request("PATCH", &path, Some(&body)).await?;
            if json_mode {
                print_json(&data);
            } else {
                println!("Updated agent {valid_id}.");
                if let Some(agent) = data.get("agent").filter(|v| v.is_object()) {
                    print_cloud_agent_row(agent);
                }
            }
            Ok(0)
        }
        _ => bail!(
            "Usage: loop agents [list --hub | dedupe [--dry-run] | delete <id> | set <id> [--tool-mode code_first|gateway|direct|hybrid] [--auto-provision on|off] [--can-manage on|off] [--profile <p>] [--focus <profile>|none] [--day-limit <dollars>|none]] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]"
        ),
    }
}

fn is_connection_broken(conn: &Value) -> bool {
    if let Some(readiness) = conn.get("readiness").and_then(Value::as_object) {
        if let Some(ready) = readiness.get("ready").and_then(Value::as_bool) {
            return !ready;
        }
        if let Some(state) = readiness.get("state").and_then(Value::as_str) {
            return !state.eq_ignore_ascii_case("ready");
        }
    }
    if conn.get("enabled").and_then(Value::as_bool) == Some(false) {
        return true;
    }
    if conn.get("ready").and_then(Value::as_bool) == Some(false)
        || conn.get("healthy").and_then(Value::as_bool) == Some(false)
    {
        return true;
    }
    if conn.get("tokenRejected").and_then(Value::as_bool) == Some(true)
        || conn.get("authRequired").and_then(Value::as_bool) == Some(true)
    {
        return true;
    }
    if let Some(sib) = conn.get("signInBroken") {
        if !sib.is_null() && sib != &Value::Bool(false) {
            return true;
        }
    }
    if conn
        .get("lastError")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return true;
    }
    if let Some(status) = conn.get("status").and_then(Value::as_str) {
        if !matches!(
            status.trim().to_ascii_lowercase().as_str(),
            "ready" | "ok" | "healthy" | "connected"
        ) {
            return true;
        }
    }
    false
}

fn filter_connections_response(mut data: Value, broken_only: bool) -> (Value, Vec<Value>) {
    let key = if data.get("mcps").and_then(Value::as_array).is_some() {
        Some("mcps")
    } else if data.get("connections").and_then(Value::as_array).is_some() {
        Some("connections")
    } else {
        None
    };
    let items: Vec<Value> = key
        .and_then(|k| data.get(k).and_then(Value::as_array).cloned())
        .unwrap_or_default();
    if !broken_only {
        return (data, items);
    }
    let broken: Vec<Value> = items
        .into_iter()
        .filter(is_connection_broken)
        .collect();
    if let Some(obj) = data.as_object_mut() {
        obj.insert(key.unwrap_or("mcps").into(), Value::Array(broken.clone()));
        obj.insert("brokenOnly".into(), json!(true));
        obj.insert("count".into(), json!(broken.len()));
    }
    (data, broken)
}

pub async fn cmd_connections(data_dir: &Path, args: &[String], json_mode: bool) -> Result<i32> {
    let (flags, rest) = extract_owner_flags(args)?;
    match rest.first().map(String::as_str) {
        None | Some("list") | Some("--broken") => {
            let mut broken_only = false;
            let start = usize::from(rest.first().map(String::as_str) == Some("list"));
            for arg in &rest[start..] {
                if arg == "--broken" {
                    broken_only = true;
                } else if arg.starts_with('-') {
                    bail!("Unknown option for `loop connections`: {arg}");
                } else {
                    bail!("Unexpected argument for `loop connections`: {arg}");
                }
            }
            let client = OwnerHubClient::connect(data_dir, flags).await?;
            let data = client.request("GET", "/api/mcps", None).await?;
            let (out_json, items) = filter_connections_response(data, broken_only);
            if json_mode {
                print_json(&out_json);
                return Ok(0);
            }
            if items.is_empty() {
                if broken_only {
                    println!("No broken connections.");
                } else {
                    println!("No cloud connections configured.");
                }
                return Ok(0);
            }
            if broken_only {
                println!("Broken connections ({}):", items.len());
            } else {
                println!("Connections ({}):", items.len());
            }
            for item in &items {
                let id = sanitize_terminal_text(str_field(item, "id"));
                let name = sanitize_terminal_text(str_field(item, "name"));
                let transport = sanitize_terminal_text(str_field(item, "transport"));
                let state = item
                    .get("readiness")
                    .and_then(|r| r.get("label").or_else(|| r.get("state")))
                    .and_then(Value::as_str)
                    .map(sanitize_terminal_text)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        if item.get("enabled").and_then(Value::as_bool) == Some(false) {
                            "Off".into()
                        } else if is_connection_broken(item) {
                            "Broken".into()
                        } else {
                            "Ready".into()
                        }
                    });
                let transport_tag = if transport.is_empty() {
                    String::new()
                } else {
                    format!(" ({transport})")
                };
                println!("  [{state}] {id}  {name}{transport_tag}");
                let last_error = sanitize_terminal_text(str_field(item, "lastError"));
                if !last_error.is_empty() {
                    println!("    Error: {last_error}");
                } else if is_connection_broken(item) {
                    let next_step = item
                        .get("readiness")
                        .and_then(|r| r.get("nextStep"))
                        .and_then(Value::as_str)
                        .map(sanitize_terminal_text)
                        .unwrap_or_default();
                    if !next_step.is_empty() {
                        println!("    Next:  {next_step}");
                    }
                }
            }
            Ok(0)
        }
        Some("prune-broken") => {
            let mut dry_run = false;
            let mut include_disabled = false;
            for arg in &rest[1..] {
                match arg.as_str() {
                    "--dry-run" => dry_run = true,
                    "--include-disabled" => include_disabled = true,
                    other if other.starts_with('-') => {
                        bail!("Unknown option for `loop connections prune-broken`: {other}");
                    }
                    other => {
                        bail!("Unexpected argument for `loop connections prune-broken`: {other}");
                    }
                }
            }
            let client = OwnerHubClient::connect(data_dir, flags).await?;
            let payload = json!({
                "dryRun": dry_run,
                "includeDisabled": include_disabled,
            });
            let data = client
                .request("POST", "/api/mcps/prune-broken", Some(&payload))
                .await?;
            if json_mode {
                print_json(&data);
                return Ok(0);
            }
            let effective_dry_run = data
                .get("dryRun")
                .and_then(Value::as_bool)
                .unwrap_or(dry_run);
            let pruned_arr = data
                .get("pruned")
                .or_else(|| data.get("removed"))
                .or_else(|| data.get("candidates"))
                .and_then(Value::as_array);
            let count = data
                .get("prunedCount")
                .or_else(|| data.get("removedCount"))
                .or_else(|| data.get("count"))
                .and_then(Value::as_u64)
                .or_else(|| pruned_arr.map(|a| a.len() as u64))
                .unwrap_or(0);
            if count == 0 {
                println!("No broken connections to prune.");
            } else if effective_dry_run {
                println!("Dry run: {count} broken connection(s) would be pruned.");
            } else {
                println!("Pruned {count} broken connection(s).");
            }
            if let Some(items) = pruned_arr {
                for item in items {
                    if let Some(id) = item.as_str() {
                        println!("  - {}", sanitize_terminal_text(id));
                    } else {
                        let id = sanitize_terminal_text(str_field(item, "id"));
                        let name = sanitize_terminal_text(str_field(item, "name"));
                        if !id.is_empty() && !name.is_empty() {
                            println!("  - {id} ({name})");
                        } else if !id.is_empty() {
                            println!("  - {id}");
                        }
                    }
                }
            }
            Ok(0)
        }
        Some("delete") => {
            if rest.len() != 2 || rest[1].starts_with('-') {
                bail!(
                    "Usage: loop connections delete <id> [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]"
                );
            }
            let valid_id = validate_owner_id(&rest[1], "connection ID")?;
            let client = OwnerHubClient::connect(data_dir, flags).await?;
            let path = format!("/api/mcps/{valid_id}");
            let data = client.request("DELETE", &path, None).await?;
            if json_mode {
                print_json(&data);
            } else {
                println!("Deleted connection {valid_id}.");
            }
            Ok(0)
        }
        Some("sync-all") => {
            let mut broken_only = false;
            let mut dry_run = false;
            for arg in &rest[1..] {
                match arg.as_str() {
                    "--broken" => broken_only = true,
                    "--dry-run" => dry_run = true,
                    other if other.starts_with('-') => {
                        bail!("Unknown option for `loop connections sync-all`: {other}");
                    }
                    other => {
                        bail!("Unexpected argument for `loop connections sync-all`: {other}");
                    }
                }
            }
            let client = OwnerHubClient::connect(data_dir, flags).await?;
            let data = client.request("GET", "/api/mcps", None).await?;
            let (_, items) = filter_connections_response(data, broken_only);
            let targets: Vec<String> = items
                .iter()
                .filter(|item| item.get("enabled").and_then(Value::as_bool) != Some(false))
                .filter_map(|item| {
                    let id = str_field(item, "id").trim();
                    validate_owner_id(id, "connection ID")
                        .ok()
                        .map(str::to_owned)
                })
                .collect();
            if dry_run {
                if json_mode {
                    print_json(&json!({
                        "dryRun": true,
                        "brokenOnly": broken_only,
                        "count": targets.len(),
                        "ids": targets,
                    }));
                } else if targets.is_empty() {
                    println!("No matching enabled connections to sync.");
                } else {
                    println!("Would sync {} connection(s): {}", targets.len(), targets.join(", "));
                }
                return Ok(0);
            }
            let mut synced: Vec<String> = Vec::new();
            let mut failed: Vec<Value> = Vec::new();
            for valid_id in &targets {
                let path = format!("/api/mcps/{valid_id}/sync");
                match client.request("POST", &path, Some(&json!({}))).await {
                    Ok(_) => synced.push(valid_id.clone()),
                    Err(err) => failed.push(json!({
                        "id": valid_id,
                        "error": err.to_string(),
                    })),
                }
            }
            if json_mode {
                print_json(&json!({
                    "ok": failed.is_empty(),
                    "synced": synced,
                    "failed": failed,
                }));
            } else {
                println!(
                    "Synced {} of {} connection(s){}.",
                    synced.len(),
                    targets.len(),
                    if failed.is_empty() { "" } else { " (some failed)" }
                );
                for f in &failed {
                    eprintln!(
                        "  [failed] {}: {}",
                        sanitize_terminal_text(str_field(f, "id")),
                        sanitize_terminal_text(str_field(f, "error")),
                    );
                }
            }
            Ok(if failed.is_empty() { 0 } else { 1 })
        }
        Some(action @ ("approve" | "sync")) => {
            if rest.len() != 2 || rest[1].starts_with('-') {
                bail!(
                    "Usage: loop connections {action} <id> [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]"
                );
            }
            let valid_id = validate_owner_id(&rest[1], "connection ID")?;
            let client = OwnerHubClient::connect(data_dir, flags).await?;
            let path = if action == "approve" {
                format!("/api/mcps/{valid_id}/approve-name")
            } else {
                format!("/api/mcps/{valid_id}/sync")
            };
            let data = client.request("POST", &path, Some(&json!({}))).await?;
            if json_mode {
                print_json(&data);
            } else if action == "approve" {
                println!("Approved connection {valid_id} for every agent.");
            } else {
                println!("Synced connection {valid_id}.");
            }
            Ok(0)
        }
        Some("set") => {
            let (raw_id, patch) = parse_connection_set_args(&rest[1..])?;
            let valid_id = validate_owner_id(&raw_id, "connection ID")?;
            let client = OwnerHubClient::connect(data_dir, flags).await?;
            let path = format!("/api/mcps/{valid_id}");
            let body = Value::Object(patch);
            let data = client.request("PATCH", &path, Some(&body)).await?;
            if json_mode {
                print_json(&data);
            } else {
                println!("Updated connection {valid_id}.");
            }
            Ok(0)
        }
        Some(other) if other.starts_with('-') => {
            bail!("Unknown option for `loop connections`: {other}");
        }
        _ => bail!(
            "Usage: loop connections [list [--broken] | prune-broken [--dry-run] [--include-disabled] | sync-all [--broken] [--dry-run] | delete <id> | approve <id> | sync <id> | set <id> [--url <https url>] [--name <n>] [--enable|--disable]] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]"
        ),
    }
}

const CONNECTIONS_SET_USAGE: &str = "Usage: loop connections set <id> [--url <https url>] [--name <n>] [--enable|--disable] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]";

/// Parses `loop connections set <id> ...` into the connection ID and the PATCH body for
/// `/api/mcps/<id>`; rejects an empty patch and non-https URLs.
fn parse_connection_set_args(sub: &[String]) -> Result<(String, serde_json::Map<String, Value>)> {
    let mut target_id: Option<String> = None;
    let mut patch = serde_json::Map::new();
    let mut i = 0;
    while i < sub.len() {
        match sub[i].as_str() {
            "--url" => {
                let raw = next_val(sub, &mut i, "--url")?.trim();
                ensure!(
                    !raw.chars().any(|c| c.is_control() || c.is_whitespace()),
                    "Invalid value for `--url`: must not contain whitespace or control characters."
                );
                let parsed = parse_http_url(raw).context("Invalid value for `--url`")?;
                ensure!(
                    parsed.scheme == "https",
                    "Invalid value for `--url`: connection URLs must use https://."
                );
                patch.insert("url".into(), json!(raw));
            }
            "--name" => {
                let raw = next_val(sub, &mut i, "--name")?.trim();
                ensure!(
                    !raw.is_empty() && !raw.chars().any(char::is_control),
                    "Invalid value for `--name`: must be non-empty without control characters."
                );
                patch.insert("name".into(), json!(raw));
            }
            flag @ ("--enable" | "--disable") => {
                let enabled = flag == "--enable";
                if patch.get("enabled").and_then(Value::as_bool) == Some(!enabled) {
                    bail!("Pass only one of `--enable` or `--disable`.");
                }
                patch.insert("enabled".into(), json!(enabled));
                i += 1;
            }
            other if other.starts_with('-') => {
                bail!("Unknown option for `loop connections set`: {other}");
            }
            pos => {
                if target_id.is_some() {
                    bail!("Unexpected argument for `loop connections set`: {pos}");
                }
                target_id = Some(pos.to_string());
                i += 1;
            }
        }
    }
    let Some(raw_id) = target_id else {
        bail!("{CONNECTIONS_SET_USAGE}");
    };
    if patch.is_empty() {
        bail!("{CONNECTIONS_SET_USAGE} (pass at least one setting to update)");
    }
    Ok((raw_id, patch))
}

fn print_settings_human(data: &Value) {
    let settings = data.get("settings").unwrap_or(data);
    let raw_tool_mode = sanitize_terminal_text(str_field(settings, "defaultToolMode"));
    let tool_mode = if raw_tool_mode.is_empty() {
        "gateway"
    } else {
        raw_tool_mode.as_str()
    };
    let auto_provision = settings
        .get("defaultAutoProvision")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let shared_api_keys = settings
        .get("sharedWorkspaceApiKeys")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let draft_first = settings
        .get("draftFirst")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let on_off = |b: bool| if b { "on" } else { "off" };

    println!("Default tool mode:         {tool_mode}");
    println!("Default auto-provision:    {}", on_off(auto_provision));
    println!("Shared workspace API keys: {}", on_off(shared_api_keys));
    println!("Draft-first safety:        {}", on_off(draft_first));

    let default_profile = sanitize_terminal_text(str_field(settings, "defaultProfile"));
    if !default_profile.is_empty() {
        println!("Default profile:           {default_profile}");
    }
    if settings.get("paused").and_then(Value::as_bool) == Some(true) {
        println!("Workspace paused:          yes");
    }
}

pub async fn cmd_computers(data_dir: &Path, args: &[String], json_mode: bool) -> Result<i32> {
    let (flags, rest) = extract_owner_flags(args)?;
    match rest.first().map(String::as_str) {
        None | Some("list") | Some("--online") | Some("--offline") => {
            let mut online_filter: Option<bool> = None;
            let start = usize::from(rest.first().map(String::as_str) == Some("list"));
            for arg in &rest[start..] {
                match arg.as_str() {
                    "--online" => online_filter = Some(true),
                    "--offline" => online_filter = Some(false),
                    other if other.starts_with('-') => {
                        bail!("Unknown option for `loop computers`: {other}");
                    }
                    other => {
                        bail!("Unexpected argument for `loop computers`: {other}");
                    }
                }
            }
            let client = OwnerHubClient::connect(data_dir, flags).await?;
            let mut data = client.request("GET", "/api/connect/devices", None).await?;
            let all_devices = data
                .get("devices")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let filtered: Vec<Value> = all_devices
                .into_iter()
                .filter(|d| match online_filter {
                    Some(want) => d.get("online").and_then(Value::as_bool).unwrap_or(false) == want,
                    None => true,
                })
                .collect();
            if online_filter.is_some() {
                if let Some(obj) = data.as_object_mut() {
                    obj.insert("devices".into(), Value::Array(filtered.clone()));
                }
            }
            if json_mode {
                print_json(&data);
                return Ok(0);
            }
            if filtered.is_empty() {
                println!("No matching paired computers.");
                return Ok(0);
            }
            let online_count = filtered
                .iter()
                .filter(|d| d.get("online").and_then(Value::as_bool) == Some(true))
                .count();
            println!(
                "Paired computers ({} total, {} online):",
                filtered.len(),
                online_count
            );
            for dev in &filtered {
                let id = sanitize_terminal_text(str_field(dev, "id"));
                let name = sanitize_terminal_text(str_field(dev, "name"));
                let online = dev.get("online").and_then(Value::as_bool) == Some(true);
                let is_default = dev.get("isDefault").and_then(Value::as_bool) == Some(true);
                let status = if online { "online" } else { "offline" };
                let default_tag = if is_default { " [default]" } else { "" };
                let caps = dev.get("hostCapabilities").and_then(Value::as_object);
                let mut specs = Vec::new();
                if let Some(os) = caps.and_then(|c| c.get("os")).and_then(Value::as_str) {
                    let arch = caps
                        .and_then(|c| c.get("arch"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if arch.is_empty() {
                        specs.push(sanitize_terminal_text(os));
                    } else {
                        specs.push(format!(
                            "{}/{}",
                            sanitize_terminal_text(os),
                            sanitize_terminal_text(arch)
                        ));
                    }
                }
                if let Some(cpus) = caps.and_then(|c| c.get("cpus")).and_then(Value::as_u64) {
                    specs.push(format!("{cpus}c"));
                }
                if let Some(mem) = caps.and_then(|c| c.get("memoryGb")).and_then(Value::as_u64) {
                    specs.push(format!("{mem}GB"));
                }
                if let Some(gpu) = caps.and_then(|c| c.get("gpu")).and_then(Value::as_str) {
                    specs.push(format!("gpu:{}", sanitize_terminal_text(gpu)));
                }
                let cli_count = caps
                    .and_then(|c| c.get("clis"))
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                if cli_count > 0 {
                    specs.push(format!("{cli_count} clis"));
                }
                let spec_str = if specs.is_empty() {
                    String::new()
                } else {
                    format!("  ({})", specs.join(", "))
                };
                println!("  [{status}] {id}  {name}{default_tag}{spec_str}");
            }
            Ok(0)
        }
        Some("default") => {
            if rest.len() != 2 || rest[1].starts_with('-') {
                bail!(
                    "Usage: loop computers default <id|none> [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]"
                );
            }
            let target = rest[1].trim();
            let payload = if target.eq_ignore_ascii_case("none") || target.eq_ignore_ascii_case("clear") {
                json!({ "deviceId": Value::Null })
            } else {
                let valid_id = validate_owner_id(target, "computer ID")?;
                json!({ "deviceId": valid_id })
            };
            let client = OwnerHubClient::connect(data_dir, flags).await?;
            let data = client
                .request("PATCH", "/api/connect/devices/default", Some(&payload))
                .await?;
            if json_mode {
                print_json(&data);
            } else if payload["deviceId"].is_null() {
                println!("Cleared default paired computer.");
            } else {
                println!(
                    "Set default paired computer to {}.",
                    sanitize_terminal_text(payload["deviceId"].as_str().unwrap_or_default())
                );
            }
            Ok(0)
        }
        Some(other) if other.starts_with('-') => {
            bail!("Unknown option for `loop computers`: {other}");
        }
        _ => bail!(
            "Usage: loop computers [list [--online|--offline] | default <id|none>] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]"
        ),
    }
}

pub async fn cmd_settings(data_dir: &Path, args: &[String], json_mode: bool) -> Result<i32> {
    let (flags, rest) = extract_owner_flags(args)?;
    match rest.first().map(String::as_str) {
        None | Some("show") => {
            if rest.len() > 1 {
                let extra = &rest[1];
                if extra.starts_with('-') {
                    bail!("Unknown option for `loop settings`: {extra}");
                }
                bail!("Unexpected argument for `loop settings`: {extra}");
            }
            let client = OwnerHubClient::connect(data_dir, flags).await?;
            let data = client.request("GET", "/api/settings", None).await?;
            if json_mode {
                print_json(&data);
            } else {
                print_settings_human(&data);
            }
            Ok(0)
        }
        Some("set") => {
            let mut patch = serde_json::Map::new();
            let sub = &rest[1..];
            let mut i = 0;
            while i < sub.len() {
                match sub[i].as_str() {
                    "--tool-mode" => {
                        let val = next_val(sub, &mut i, "--tool-mode")?;
                        if !matches!(val, "code_first" | "gateway") {
                            bail!(
                                "Invalid value for `--tool-mode`: expected `code_first` or `gateway`, got `{}`.",
                                sanitize_terminal_text(val)
                            );
                        }
                        patch.insert("defaultToolMode".into(), json!(val));
                    }
                    "--auto-provision" => {
                        let raw = next_val(sub, &mut i, "--auto-provision")?;
                        let enabled = parse_on_off(raw, "--auto-provision")?;
                        patch.insert("defaultAutoProvision".into(), json!(enabled));
                    }
                    "--shared-api-keys" => {
                        let raw = next_val(sub, &mut i, "--shared-api-keys")?;
                        let enabled = parse_on_off(raw, "--shared-api-keys")?;
                        patch.insert("sharedWorkspaceApiKeys".into(), json!(enabled));
                    }
                    "--draft-first" => {
                        let raw = next_val(sub, &mut i, "--draft-first")?;
                        let enabled = parse_on_off(raw, "--draft-first")?;
                        patch.insert("draftFirst".into(), json!(enabled));
                    }
                    other if other.starts_with('-') => {
                        bail!("Unknown option for `loop settings set`: {other}");
                    }
                    pos => {
                        bail!("Unexpected argument for `loop settings set`: {pos}");
                    }
                }
            }
            if patch.is_empty() {
                bail!(
                    "Usage: loop settings set [--tool-mode code_first|gateway] [--auto-provision on|off] [--shared-api-keys on|off] [--draft-first on|off] (pass at least one setting to update)"
                );
            }
            let client = OwnerHubClient::connect(data_dir, flags).await?;
            let body = Value::Object(patch);
            let data = client.request("PATCH", "/api/settings", Some(&body)).await?;
            if json_mode {
                print_json(&data);
            } else {
                println!("Workspace settings updated.");
                print_settings_human(&data);
            }
            Ok(0)
        }
        Some(other) if other.starts_with('-') => {
            bail!("Unknown option for `loop settings`: {other}");
        }
        _ => bail!(
            "Usage: loop settings [show | set [--tool-mode code_first|gateway] [--auto-provision on|off] [--shared-api-keys on|off] [--draft-first on|off]] [--hub-url <url>] [--owner-token <tok>] [--owner-cookie <cookie>]"
        ),
    }
}

// ---------------------------------------------------------------------------------------------------------------
// `loop owner login | status | logout`: one browser click gives this terminal a revocable `loop_owner_...` token.
// The terminal starts a request with no credential, the signed-in owner allows its short code on
// `#owner-cli?code=...`, and only this terminal (holding the secret device code) can claim the token, once.

const DEFAULT_OWNER_ORIGIN: &str = "https://useloop.sh";
const OWNER_LOGIN_MAX_WAIT: Duration = Duration::from_secs(10 * 60);

fn local_client_name() -> String {
    let from_cmd = std::process::Command::new("hostname")
        .arg("-s")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());
    let host = from_cmd
        .or_else(|| std::env::var("HOSTNAME").ok().filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| "this computer".to_string());
    let clean: String = sanitize_terminal_text(&host).chars().take(60).collect();
    format!("loop CLI on {clean}")
}

fn owner_login_origin(data_dir: &Path, flags: &OwnerCliFlags, env: &OwnerEnv) -> Result<String> {
    let explicit = flags.hub_url.as_deref().map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
    let raw = explicit
        .or_else(|| env.hub_url.clone())
        .or_else(|| load_saved_owner_auth(data_dir).map(|s| s.origin.trim().to_string()).filter(|v| !v.is_empty()))
        .or_else(|| auth::load_session(data_dir).map(|s| s.origin.trim().to_string()).filter(|v| !v.is_empty()))
        .unwrap_or_else(|| DEFAULT_OWNER_ORIGIN.to_string());
    normalize_origin(&raw)
}

fn save_owner_auth(data_dir: &Path, origin: &str, token: &str) -> Result<()> {
    let body = Zeroizing::new(serde_json::to_vec_pretty(&json!({ "origin": origin, "token": token }))?);
    let suffix = hex_suffix();
    loop_pipe::sys::atomic_write_file(&data_dir.join("owner_auth.json"), &body, true, &suffix)
        .context("Could not save owner_auth.json")
}

fn hex_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{nanos:08x}")
}

fn token_hint(token: &str) -> String {
    let tail: String = token.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
    format!("{OWNER_TOKEN_PREFIX}…{tail}")
}

async fn hub_post(url: &str, body: &Value) -> Result<Value> {
    let (status, value) = request_hub_json("POST", url, None, None, Some(body), OWNER_HUB_TIMEOUT)
        .await
        .with_context(|| format!("Could not reach {url}"))?;
    if !(200..300).contains(&status) {
        let msg = value
            .get("error")
            .and_then(Value::as_str)
            .map(sanitize_terminal_text)
            .unwrap_or_else(|| format!("HTTP {status}"));
        bail!("{msg}");
    }
    Ok(value)
}

async fn owner_login(data_dir: &Path, flags: OwnerCliFlags, no_open: bool, json_mode: bool) -> Result<i32> {
    let env = OwnerEnv::from_process();
    let origin = owner_login_origin(data_dir, &flags, &env)?;
    let client_name = local_client_name();
    let started = hub_post(&format!("{origin}/api/owner-cli/start"), &json!({ "clientName": client_name })).await?;
    let device_code = Zeroizing::new(
        started
            .get("deviceCode")
            .and_then(Value::as_str)
            .filter(|c| c.starts_with("ocd_"))
            .ok_or_else(|| anyhow!("This Loop does not support `loop owner login` yet. Update Loop Cloud and try again."))?
            .to_string(),
    );
    let user_code = sanitize_terminal_text(str_field(&started, "userCode"));
    ensure!(
        user_code.len() == 9 && user_code.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
        "Loop answered with an invalid code."
    );
    let verify_url = format!("{origin}/#owner-cli?code={user_code}");
    let mut interval = started.get("interval").and_then(Value::as_u64).unwrap_or(2).clamp(1, 10);
    let expires_in = started.get("expiresIn").and_then(Value::as_u64).unwrap_or(600);
    let deadline = std::time::Instant::now() + Duration::from_secs(expires_in).min(OWNER_LOGIN_MAX_WAIT);

    eprintln!("Allow this terminal to manage your Loop:");
    eprintln!("  1. Open {verify_url}");
    eprintln!("  2. Check that the page shows the code {user_code}, then click Allow.");
    if !no_open {
        auth::open_browser(&verify_url);
    }
    eprintln!("Waiting for you to click Allow…");

    loop {
        ensure!(
            std::time::Instant::now() < deadline,
            "The code {user_code} ended before you allowed it. Run `loop owner login` again."
        );
        tokio::time::sleep(Duration::from_secs(interval)).await;
        let polled = match hub_post(&format!("{origin}/api/owner-cli/poll"), &json!({ "deviceCode": device_code.as_str() })).await {
            Ok(v) => v,
            Err(_) => continue, // a network blip: try again until the deadline
        };
        match polled.get("status").and_then(Value::as_str).unwrap_or("") {
            "pending" => {}
            "slow_down" => interval = (interval + 1).min(10),
            "denied" => bail!("You said no in the browser. Nothing was saved."),
            "expired" => bail!("The code {user_code} ended. Run `loop owner login` again."),
            "approved" => {
                let token = Zeroizing::new(
                    polled
                        .get("token")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                );
                let token = validate_owner_token(&token)?;
                save_owner_auth(data_dir, &origin, &token)?;
                let hint = token_hint(&token);
                if json_mode {
                    print_json(&json!({ "ok": true, "origin": origin, "token": hint, "saved": "owner_auth.json" }));
                } else {
                    println!("This terminal can manage your Loop at {origin} ({hint}).");
                    println!("Try: loop digest · loop settings · loop agents dedupe --dry-run · loop connections prune-broken --dry-run");
                }
                return Ok(0);
            }
            other => bail!("Loop answered with an unknown status: {}", sanitize_terminal_text(other)),
        }
    }
}

pub async fn cmd_owner(data_dir: &Path, args: &[String], json_mode: bool) -> Result<i32> {
    let mut no_open = false;
    let filtered: Vec<String> = args
        .iter()
        .filter(|a| {
            if a.as_str() == "--no-open" || a.as_str() == "--headless" {
                no_open = true;
                false
            } else {
                true
            }
        })
        .cloned()
        .collect();
    let (flags, rest) = extract_owner_flags(&filtered)?;
    match rest.first().map(String::as_str) {
        Some("login") if rest.len() == 1 => owner_login(data_dir, flags, no_open, json_mode).await,
        None | Some("status") if rest.len() <= 1 => {
            let saved = load_saved_owner_auth(data_dir);
            let Some(saved) = saved else {
                if json_mode {
                    print_json(&json!({ "ok": false, "signedIn": false }));
                } else {
                    println!("This terminal cannot manage your Loop yet. Run `loop owner login`.");
                }
                return Ok(1);
            };
            let origin = saved.origin.clone();
            let hint = token_hint(&saved.token);
            drop(saved);
            let check = match OwnerHubClient::connect(data_dir, OwnerCliFlags { hub_url: Some(origin.clone()), ..flags }).await {
                Ok(client) => client.request("GET", "/api/settings", None).await.map(|_| ()),
                Err(err) => Err(err),
            };
            let works = check.is_ok();
            if json_mode {
                print_json(&json!({ "ok": works, "signedIn": true, "origin": origin, "token": hint }));
            } else if works {
                println!("This terminal manages your Loop at {origin} ({hint}).");
            } else {
                println!("The saved owner token for {origin} ({hint}) no longer works. Run `loop owner login` again.");
            }
            Ok(if works { 0 } else { 1 })
        }
        Some("logout") if rest.len() == 1 => {
            let path = data_dir.join("owner_auth.json");
            let existed = path.exists();
            if existed {
                std::fs::remove_file(&path).context("Could not remove owner_auth.json")?;
            }
            if json_mode {
                print_json(&json!({ "ok": true, "removed": existed }));
            } else if existed {
                println!("This terminal no longer manages your Loop. To end the token everywhere, revoke it in Loop Settings.");
            } else {
                println!("This terminal had no owner token.");
            }
            Ok(0)
        }
        _ => bail!("Usage: loop owner [login [--no-open] [--hub-url <url>] | status | logout]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use loop_pipe::identity::{hex_encode, random_bytes};
    use std::path::PathBuf;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "loop-owner-{tag}-{}",
            hex_encode(&random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn spawn_one_shot(
        expected_method: &'static str,
        expected_path: &'static str,
        expected_header_substr: Option<&'static str>,
        status: u16,
        response: Value,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let first = raw.lines().next().unwrap_or_default();
            assert_eq!(first, format!("{expected_method} {expected_path} HTTP/1.1"));
            if let Some(hdr) = expected_header_substr {
                assert!(
                    raw.to_ascii_lowercase().contains(&hdr.to_ascii_lowercase()),
                    "missing expected header `{hdr}` in request:\n{raw}"
                );
            }
            let body = response.to_string();
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            raw
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn validate_owner_id_enforces_strict_allowlist() {
        for good in ["apr_abc123", "drift_cap1", "need:v1.2-abc_9", "A-Z.0_9:x"] {
            assert_eq!(validate_owner_id(good, "ID").unwrap(), good);
        }
        for bad in [
            "",
            ".",
            "..",
            "a..b",
            "apr/123",
            "apr\\123",
            "apr%20123",
            "apr%2F123",
            "apr 123",
            " apr_123",
            "apr_123\r\n",
            "apr_123\x00",
            "apr_123?x=1",
            "apr_123#frag",
        ] {
            assert!(
                validate_owner_id(bad, "ID").is_err(),
                "expected rejection for `{bad:?}`"
            );
        }
    }

    #[test]
    fn owner_hub_client_refuses_agent_auth_json_and_enforces_precedence_and_origin() {
        let dir = temp_dir("auth");

        // Save ordinary MCP agent session in auth.json (`loop_...`).
        let session = auth::AuthSession {
            origin: "https://useloop.sh".into(),
            client_id: "cid".into(),
            access_token: "loop_agent_token_must_never_be_sent".into(),
            refresh_token: None,
            expires_at: None,
            token_endpoint: "https://useloop.sh/oauth/token".into(),
            revocation_endpoint: None,
            signed_in_at: 1,
            paired_computer: None,
        };
        auth::save_session(&dir, &session).unwrap();

        // Must NOT send auth.json agent token; must return plain-English owner-credential guidance!
        let err = OwnerHubClient::resolve_with_env(&dir, OwnerCliFlags::default(), &OwnerEnv::default())
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("LOOP_OWNER_TOKEN"), "msg={msg}");
        assert!(msg.contains("LOOP_OWNER_COOKIE"), "msg={msg}");
        assert!(msg.contains("LOOP_OWNER_PASSWORD"), "msg={msg}");

        // Reject ordinary `loop_...` token even when passed to --owner-token!
        assert!(OwnerHubClient::resolve_with_env(
            &dir,
            OwnerCliFlags {
                hub_url: Some("https://useloop.sh".into()),
                owner_token: Some("loop_not_an_owner_token".into()),
                owner_cookie: None,
            },
            &OwnerEnv::default(),
        )
        .is_err());

        // Saved owner_auth.json works for matching origin, NOT for another origin!
        std::fs::write(
            dir.join("owner_auth.json"),
            json!({
                "origin": "https://useloop.sh",
                "token": "loop_owner_saved_123"
            })
            .to_string(),
        )
        .unwrap();

        let from_saved =
            OwnerHubClient::resolve_with_env(&dir, OwnerCliFlags::default(), &OwnerEnv::default())
                .unwrap();
        assert_eq!(from_saved.base_url, "https://useloop.sh");
        match from_saved.credential {
            OwnerCredential::Bearer(ref tok) => assert_eq!(tok.as_str(), "loop_owner_saved_123"),
            other => panic!("expected Bearer from owner_auth.json, got {other:?}"),
        }

        // Different origin must NOT inherit owner_auth.json token.
        assert!(OwnerHubClient::resolve_with_env(
            &dir,
            OwnerCliFlags {
                hub_url: Some("https://other.example".into()),
                ..Default::default()
            },
            &OwnerEnv::default(),
        )
        .is_err());

        // Precedence: cookie > owner token > local password
        let cookie_wins = OwnerHubClient::resolve_with_env(
            &dir,
            OwnerCliFlags {
                hub_url: Some("http://127.0.0.1:8799".into()),
                owner_cookie: Some("loop_session=abc".into()),
                owner_token: Some("loop_owner_tok".into()),
            },
            &OwnerEnv {
                owner_password: Some("local-pass".into()),
                ..Default::default()
            },
        )
        .unwrap();
        match cookie_wins.credential {
            OwnerCredential::Cookie(ref c) => assert_eq!(c.as_str(), "loop_session=abc"),
            other => panic!("expected Cookie precedence, got {other:?}"),
        }

        // LOOP_OWNER_ORIGIN mismatch blocks env cookie/token leakage.
        assert!(OwnerHubClient::resolve_with_env(
            &dir,
            OwnerCliFlags {
                hub_url: Some("https://other.example".into()),
                ..Default::default()
            },
            &OwnerEnv {
                owner_origin: Some("https://useloop.sh".into()),
                owner_cookie: Some("loop_session=secret".into()),
                ..Default::default()
            },
        )
        .is_err());

        // LOOP_OWNER_PASSWORD is allowed ONLY on loopback (127.0.0.1 / localhost), never remote!
        assert!(OwnerHubClient::resolve_with_env(
            &dir,
            OwnerCliFlags {
                hub_url: Some("https://other.example".into()),
                ..Default::default()
            },
            &OwnerEnv {
                owner_password: Some("secret-pw".into()),
                ..Default::default()
            },
        )
        .is_err());

        let local_pw = OwnerHubClient::resolve_with_env(
            &dir,
            OwnerCliFlags {
                hub_url: Some("http://127.0.0.1:8799".into()),
                ..Default::default()
            },
            &OwnerEnv {
                owner_password: Some("secret-pw".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(matches!(local_pw.credential, OwnerCredential::LocalPassword(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn guard_pin_and_auth_errors_emit_plain_english_hints() {
        let err_pin = check_hub_response(
            403,
            json!({"code": "guard_password", "error": "Enter your Vault PIN."}),
            "https://useloop.sh",
        )
        .unwrap_err();
        let msg = format!("{err_pin:#}");
        assert!(msg.contains("Vault PIN"));
        assert!(msg.contains("https://useloop.sh"));

        let err_no_pin = check_hub_response(
            409,
            json!({"code": "guard_no_password", "error": "Set one up"}),
            "https://useloop.sh",
        )
        .unwrap_err();
        assert!(format!("{err_no_pin:#}").contains("none set yet"));

        let err_401 = check_hub_response(
            401,
            json!({"error": "Sign in required"}),
            "https://useloop.sh",
        )
        .unwrap_err();
        let msg_401 = format!("{err_401:#}");
        assert!(msg_401.contains("LOOP_OWNER_TOKEN"));
        assert!(msg_401.contains("LOOP_OWNER_COOKIE"));
    }

    #[tokio::test]
    async fn local_owner_password_exchanges_login_cookie_and_calls_owner_route() {
        let dir = temp_dir("local-login");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // 1. POST /api/auth/login
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut b1 = vec![0u8; 4096];
            let n1 = s1.read(&mut b1).await.unwrap();
            let req1 = String::from_utf8_lossy(&b1[..n1]).to_string();
            assert_eq!(req1.lines().next().unwrap(), "POST /api/auth/login HTTP/1.1");
            let body1 = req1.split("\r\n\r\n").nth(1).unwrap_or_default();
            assert_eq!(
                serde_json::from_str::<Value>(body1).unwrap(),
                json!({"password": "my-local-password"})
            );
            let resp1 = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: loop_session=local_sess_xyz; HttpOnly; Path=/\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
            s1.write_all(resp1.as_bytes()).await.unwrap();

            // 2. GET /api/approvals/digest with Cookie header
            let (mut s2, _) = listener.accept().await.unwrap();
            let mut b2 = vec![0u8; 4096];
            let n2 = s2.read(&mut b2).await.unwrap();
            let req2 = String::from_utf8_lossy(&b2[..n2]).to_string();
            assert_eq!(
                req2.lines().next().unwrap(),
                "GET /api/approvals/digest HTTP/1.1"
            );
            assert!(req2.contains("Cookie: loop_session=local_sess_xyz\r\n"));
            assert!(!req2.to_ascii_lowercase().contains("authorization:"));
            let digest = json!({"unlocks": [], "approvals": [], "alerts": []}).to_string();
            let resp2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                digest.len(),
                digest
            );
            s2.write_all(resp2.as_bytes()).await.unwrap();
        });

        let mut client = OwnerHubClient::resolve_with_env(
            &dir,
            OwnerCliFlags {
                hub_url: Some(format!("http://{addr}")),
                ..Default::default()
            },
            &OwnerEnv {
                owner_password: Some("my-local-password".into()),
                ..Default::default()
            },
        )
        .unwrap();
        client.exchange_local_password_if_needed().await.unwrap();
        let digest = client.request("GET", "/api/approvals/digest", None).await.unwrap();
        assert_eq!(digest["alerts"], json!([]));
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn owner_cli_commands_hit_exact_cloud_endpoints_and_methods() {
        let dir = temp_dir("endpoints");

        // 1. digest -> GET /api/approvals/digest (via saved owner_auth.json)
        let (url, h) = spawn_one_shot(
            "GET",
            "/api/approvals/digest",
            Some("authorization: bearer loop_owner_saved_1"),
            200,
            json!({
                "needsAttention": false,
                "unlocks": [],
                "approvals": [],
                "alerts": [],
                "leverage": {"silentVerifiedRuns": 12, "pendingExceptions": 0, "activeEarnedEnvelopes": 2, "autonomyRatio": 1.0}
            }),
        )
        .await;
        std::fs::write(
            dir.join("owner_auth.json"),
            json!({"origin": url, "token": "loop_owner_saved_1"}).to_string(),
        )
        .unwrap();
        assert_eq!(cmd_digest(&dir, &[], true).await.unwrap(), 0);
        h.await.unwrap();

        // 2. approvals allow <id> -> POST /api/approvals/<id>/approve via --owner-cookie
        let (url2, h2) = spawn_one_shot(
            "POST",
            "/api/approvals/apr_abc123/approve",
            Some("cookie: loop_session=cookie_ok"),
            200,
            json!({"approval": {"id": "apr_abc123", "target": "stripe__refund", "status": "approved"}}),
        )
        .await;
        let args = vec![
            "allow".into(),
            "apr_abc123".into(),
            "--hub-url".into(),
            url2,
            "--owner-cookie".into(),
            "loop_session=cookie_ok".into(),
        ];
        assert_eq!(cmd_approvals(&dir, &args, true).await.unwrap(), 0);
        h2.await.unwrap();

        // 3. alerts dismiss <id> -> DELETE /api/approvals/needs/<id> via --owner-token
        let (url3, h3) = spawn_one_shot(
            "DELETE",
            "/api/approvals/needs/drift_cap1",
            Some("authorization: bearer loop_owner_explicit"),
            200,
            json!({"ok": true}),
        )
        .await;
        let args3 = vec![
            "dismiss".into(),
            "drift_cap1".into(),
            "--hub-url".into(),
            url3,
            "--owner-token".into(),
            "loop_owner_explicit".into(),
        ];
        assert_eq!(cmd_alerts(&dir, &args3, true).await.unwrap(), 0);
        h3.await.unwrap();

        // 4. policy auto -> PATCH /api/policies with auto preset fields
        let (url4, h4) = spawn_one_shot(
            "PATCH",
            "/api/policies",
            Some("authorization: bearer loop_owner_explicit"),
            200,
            json!({"policies": {"default": "auto", "toolKinds": {"payment": "auto"}, "vaultTypes": {"payment": "auto"}, "actions": {"delete": "auto"}}}),
        )
        .await;
        let args4 = vec![
            "auto".into(),
            "--hub-url".into(),
            url4,
            "--owner-token".into(),
            "loop_owner_explicit".into(),
        ];
        assert_eq!(cmd_policy(&dir, &args4, true).await.unwrap(), 0);
        let raw_req = h4.await.unwrap();
        let body_str = raw_req.split("\r\n\r\n").nth(1).unwrap_or_default();
        let sent: Value = serde_json::from_str(body_str).unwrap();
        assert_eq!(sent["default"], "auto");
        assert_eq!(sent["toolKinds"]["payment"], "always_ask", "auto keeps money asking by default");
        assert_eq!(sent["vaultTypes"]["payment"], "always_ask");
        assert_eq!(sent["actions"]["delete"], "auto");
        assert!(sent["actions"]["add_local"].is_null() && sent["actions"]["repoint"].is_null());
        assert_eq!(policy_preset_patch("auto", true)["toolKinds"]["payment"], "auto");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn alerts_clear_json_partial_failure_returns_nonzero_ok_without_error_double_print() {
        let dir = temp_dir("clear-partial");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // 1. GET /api/approvals/digest -> 2 alerts
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut b1 = vec![0u8; 4096];
            let _ = s1.read(&mut b1).await.unwrap();
            let digest = json!({
                "alerts": [
                    {"id": "alert_ok_1", "kind": "drift", "subject": "a"},
                    {"id": "alert_fail_2", "kind": "drift", "subject": "b"}
                ]
            })
            .to_string();
            let r1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                digest.len(),
                digest
            );
            s1.write_all(r1.as_bytes()).await.unwrap();

            // 2. DELETE alert_ok_1 -> 200
            let (mut s2, _) = listener.accept().await.unwrap();
            let mut b2 = vec![0u8; 4096];
            let _ = s2.read(&mut b2).await.unwrap();
            s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}")
                .await
                .unwrap();

            // 3. DELETE alert_fail_2 -> 500
            let (mut s3, _) = listener.accept().await.unwrap();
            let mut b3 = vec![0u8; 4096];
            let _ = s3.read(&mut b3).await.unwrap();
            let err_body = json!({"error": "cannot dismiss"}).to_string();
            let r3 = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                err_body.len(),
                err_body
            );
            s3.write_all(r3.as_bytes()).await.unwrap();
        });

        let args = vec![
            "clear".into(),
            "--hub-url".into(),
            format!("http://{addr}"),
            "--owner-token".into(),
            "loop_owner_test".into(),
        ];
        // Must return Ok(1) (single JSON document already printed), NOT Err(...)!
        let exit = cmd_alerts(&dir, &args, true).await.unwrap();
        assert_eq!(exit, 1);
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn is_cloud_agents_args_preserves_local_agents_subcommands() {
        let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_string()).collect::<Vec<_>>();
        // Local commands MUST remain untouched -> false
        assert!(!is_cloud_agents_args(&s(&[])));
        assert!(!is_cloud_agents_args(&s(&["list"])));
        assert!(!is_cloud_agents_args(&s(&["config"])));
        assert!(!is_cloud_agents_args(&s(&["config", "codex"])));
        assert!(!is_cloud_agents_args(&s(&["inspect", "codex"])));
        assert!(!is_cloud_agents_args(&s(&["add", "codex", "--only", "git"])));
        assert!(!is_cloud_agents_args(&s(&["allow", "codex"])));
        assert!(!is_cloud_agents_args(&s(&["revoke", "codex"])));

        // Cloud owner subcommands -> true
        assert!(is_cloud_agents_args(&s(&["list", "--hub"])));
        assert!(is_cloud_agents_args(&s(&["list", "--hub-url", "https://useloop.sh", "--hub"])));
        assert!(is_cloud_agents_args(&s(&["dedupe"])));
        assert!(is_cloud_agents_args(&s(&["dedupe", "--dry-run"])));
        assert!(is_cloud_agents_args(&s(&["delete", "ag_123"])));
        assert!(is_cloud_agents_args(&s(&["set", "ag_123", "--tool-mode", "code_first"])));
    }

    #[test]
    fn connections_broken_filter_identifies_non_ready_and_keeps_ready_out() {
        let payload = json!({
            "mcps": [
                {"id": "mcp_ready", "name": "GitHub", "enabled": true, "readiness": {"ready": true, "state": "ready", "label": "Ready"}},
                {"id": "mcp_err", "name": "Broken", "enabled": true, "readiness": {"ready": false, "state": "error", "label": "Error"}, "lastError": "ECONNREFUSED"},
                {"id": "mcp_auth", "name": "Stripe", "enabled": true, "readiness": {"ready": false, "state": "needs_sign_in", "label": "Needs sign-in"}, "authRequired": true},
                {"id": "mcp_off", "name": "Paused", "enabled": false, "readiness": {"ready": false, "state": "disabled", "label": "Off"}},
                {"id": "mcp_fallback_ok", "name": "SimpleOK", "enabled": true, "lastError": null},
                {"id": "mcp_fallback_err", "name": "SimpleErr", "enabled": true, "lastError": "timeout"},
                {"id": "mcp_fallback_rej", "name": "BadKey", "enabled": true, "tokenRejected": true},
                {"id": "mcp_fallback_sib", "name": "BadLogin", "enabled": true, "signInBroken": {"reason": "expired"}}
            ]
        });

        let (all_json, all_items) = filter_connections_response(payload.clone(), false);
        assert_eq!(all_items.len(), 8);
        assert_eq!(all_json["mcps"].as_array().unwrap().len(), 8);

        let (broken_json, broken_items) = filter_connections_response(payload, true);
        let ids: Vec<&str> = broken_items
            .iter()
            .map(|c| c["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            vec![
                "mcp_err",
                "mcp_auth",
                "mcp_off",
                "mcp_fallback_err",
                "mcp_fallback_rej",
                "mcp_fallback_sib",
            ]
        );
        assert_eq!(broken_json["brokenOnly"], json!(true));
        assert_eq!(broken_json["count"], json!(6));
        assert_eq!(broken_json["mcps"].as_array().unwrap().len(), 6);
    }

    #[tokio::test]
    async fn cloud_agents_commands_hit_exact_endpoints_payloads_and_validate_inputs() {
        let dir = temp_dir("cloud-agents");

        // 1. loop agents list --hub -> GET /api/agents
        let (url1, h1) = spawn_one_shot(
            "GET",
            "/api/agents",
            Some("authorization: bearer loop_owner_ag1"),
            200,
            json!({
                "agents": [
                    {"id": "ag_1", "name": "Codex", "toolMode": "code_first", "canManage": true, "autoProvision": true, "profile": "work"}
                ]
            }),
        )
        .await;
        let args1 = vec![
            "list".into(),
            "--hub".into(),
            "--hub-url".into(),
            url1,
            "--owner-token".into(),
            "loop_owner_ag1".into(),
        ];
        assert_eq!(cmd_agents(&dir, &args1, true).await.unwrap(), 0);
        h1.await.unwrap();

        // 2. loop agents dedupe --dry-run -> POST /api/agents/dedupe with {"dryRun": true}
        let (url2, h2) = spawn_one_shot(
            "POST",
            "/api/agents/dedupe",
            Some("cookie: loop_session=dedupe_c"),
            200,
            json!({"dryRun": true, "removedCount": 2, "removed": ["ag_dup1", "ag_dup2"]}),
        )
        .await;
        let args2 = vec![
            "dedupe".into(),
            "--dry-run".into(),
            "--hub-url".into(),
            url2,
            "--owner-cookie".into(),
            "loop_session=dedupe_c".into(),
        ];
        assert_eq!(cmd_agents(&dir, &args2, false).await.unwrap(), 0);
        let raw2 = h2.await.unwrap();
        let body2: Value =
            serde_json::from_str(raw2.split("\r\n\r\n").nth(1).unwrap_or_default()).unwrap();
        assert_eq!(body2, json!({"dryRun": true}));

        // 3. loop agents dedupe (no --dry-run) -> POST /api/agents/dedupe with {"dryRun": false}
        let (url3, h3) = spawn_one_shot(
            "POST",
            "/api/agents/dedupe",
            Some("authorization: bearer loop_owner_ag1"),
            200,
            json!({"dryRun": false, "removedCount": 0, "removed": []}),
        )
        .await;
        let args3 = vec![
            "dedupe".into(),
            "--hub-url".into(),
            url3,
            "--owner-token".into(),
            "loop_owner_ag1".into(),
        ];
        assert_eq!(cmd_agents(&dir, &args3, true).await.unwrap(), 0);
        let raw3 = h3.await.unwrap();
        let body3: Value =
            serde_json::from_str(raw3.split("\r\n\r\n").nth(1).unwrap_or_default()).unwrap();
        assert_eq!(body3, json!({"dryRun": false}));

        // 4. loop agents delete <id> -> DELETE /api/agents/<id>
        let (url4, h4) = spawn_one_shot(
            "DELETE",
            "/api/agents/ag_stale_9",
            Some("authorization: bearer loop_owner_ag1"),
            200,
            json!({"removed": true}),
        )
        .await;
        let args4 = vec![
            "delete".into(),
            "ag_stale_9".into(),
            "--hub-url".into(),
            url4,
            "--owner-token".into(),
            "loop_owner_ag1".into(),
        ];
        assert_eq!(cmd_agents(&dir, &args4, true).await.unwrap(), 0);
        h4.await.unwrap();

        // 5. loop agents set <id> ... -> PATCH /api/agents/<id> with exact camelCase payload
        let (url5, h5) = spawn_one_shot(
            "PATCH",
            "/api/agents/ag_main_1",
            Some("authorization: bearer loop_owner_ag1"),
            200,
            json!({"agent": {"id": "ag_main_1", "name": "Main", "toolMode": "code_first", "autoProvision": true, "canManage": true, "profile": "dev"}}),
        )
        .await;
        let args5 = vec![
            "set".into(),
            "ag_main_1".into(),
            "--tool-mode".into(),
            "code_first".into(),
            "--auto-provision".into(),
            "on".into(),
            "--can-manage".into(),
            "on".into(),
            "--profile".into(),
            "dev".into(),
            "--hub-url".into(),
            url5,
            "--owner-token".into(),
            "loop_owner_ag1".into(),
        ];
        assert_eq!(cmd_agents(&dir, &args5, false).await.unwrap(), 0);
        let raw5 = h5.await.unwrap();
        let body5: Value =
            serde_json::from_str(raw5.split("\r\n\r\n").nth(1).unwrap_or_default()).unwrap();
        assert_eq!(
            body5,
            json!({
                "toolMode": "code_first",
                "autoProvision": true,
                "canManage": true,
                "profile": "dev"
            })
        );

        // 6. Reject empty patch on `loop agents set <id>` with clear Usage error
        let empty_err = cmd_agents(
            &dir,
            &["set".into(), "ag_main_1".into()],
            true,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{empty_err:#}").starts_with("Usage: loop agents set"),
            "err={empty_err:#}"
        );

        // 7. Reject invalid IDs on delete & set (traversal / slashes / percent-encoding)
        for bad_id in ["../etc", "ag/1", "ag%2F1", "ag 1", ".."] {
            assert!(
                cmd_agents(&dir, &["delete".into(), bad_id.into()], true)
                    .await
                    .is_err(),
                "expected delete to reject `{bad_id}`"
            );
            assert!(
                cmd_agents(
                    &dir,
                    &[
                        "set".into(),
                        bad_id.into(),
                        "--tool-mode".into(),
                        "gateway".into()
                    ],
                    true
                )
                .await
                .is_err(),
                "expected set to reject `{bad_id}`"
            );
        }

        // 8. Reject invalid --tool-mode, invalid --auto-provision, and --hub-token
        assert!(cmd_agents(
            &dir,
            &[
                "set".into(),
                "ag_1".into(),
                "--tool-mode".into(),
                "bogus".into()
            ],
            true
        )
        .await
        .is_err());
        assert!(cmd_agents(
            &dir,
            &[
                "set".into(),
                "ag_1".into(),
                "--auto-provision".into(),
                "maybe".into()
            ],
            true
        )
        .await
        .is_err());
        assert!(cmd_agents(
            &dir,
            &["list".into(), "--hub".into(), "--hub-token".into(), "loop_abc".into()],
            true
        )
        .await
        .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn connections_commands_hit_exact_endpoints_payloads_and_validate_ids() {
        let dir = temp_dir("connections");

        // 1. loop connections [list] --broken -> GET /api/mcps
        let (url1, h1) = spawn_one_shot(
            "GET",
            "/api/mcps",
            Some("authorization: bearer loop_owner_conn"),
            200,
            json!({
                "mcps": [
                    {"id": "mcp_ok", "name": "Good", "transport": "http", "enabled": true, "readiness": {"ready": true, "state": "ready", "label": "Ready"}},
                    {"id": "mcp_bad", "name": "Bad", "transport": "stdio", "enabled": true, "readiness": {"ready": false, "state": "error", "label": "Error"}, "lastError": "not found"}
                ]
            }),
        )
        .await;
        let args1 = vec![
            "list".into(),
            "--broken".into(),
            "--hub-url".into(),
            url1,
            "--owner-token".into(),
            "loop_owner_conn".into(),
        ];
        assert_eq!(cmd_connections(&dir, &args1, false).await.unwrap(), 0);
        h1.await.unwrap();

        // 2. loop connections --broken (implicit list) -> GET /api/mcps
        let (url1b, h1b) = spawn_one_shot(
            "GET",
            "/api/mcps",
            Some("authorization: bearer loop_owner_conn"),
            200,
            json!({"mcps": []}),
        )
        .await;
        let args1b = vec![
            "--broken".into(),
            "--hub-url".into(),
            url1b,
            "--owner-token".into(),
            "loop_owner_conn".into(),
        ];
        assert_eq!(cmd_connections(&dir, &args1b, true).await.unwrap(), 0);
        h1b.await.unwrap();

        // 3. loop connections prune-broken --dry-run --include-disabled -> POST /api/mcps/prune-broken
        let (url2, h2) = spawn_one_shot(
            "POST",
            "/api/mcps/prune-broken",
            Some("cookie: loop_session=prune_c"),
            200,
            json!({"dryRun": true, "prunedCount": 2, "pruned": ["mcp_bad", "mcp_off"]}),
        )
        .await;
        let args2 = vec![
            "prune-broken".into(),
            "--dry-run".into(),
            "--include-disabled".into(),
            "--hub-url".into(),
            url2,
            "--owner-cookie".into(),
            "loop_session=prune_c".into(),
        ];
        assert_eq!(cmd_connections(&dir, &args2, false).await.unwrap(), 0);
        let raw2 = h2.await.unwrap();
        let body2: Value =
            serde_json::from_str(raw2.split("\r\n\r\n").nth(1).unwrap_or_default()).unwrap();
        assert_eq!(body2, json!({"dryRun": true, "includeDisabled": true}));

        // 4. loop connections prune-broken (defaults false/false)
        let (url2b, h2b) = spawn_one_shot(
            "POST",
            "/api/mcps/prune-broken",
            Some("authorization: bearer loop_owner_conn"),
            200,
            json!({"dryRun": false, "prunedCount": 0, "pruned": []}),
        )
        .await;
        let args2b = vec![
            "prune-broken".into(),
            "--hub-url".into(),
            url2b,
            "--owner-token".into(),
            "loop_owner_conn".into(),
        ];
        assert_eq!(cmd_connections(&dir, &args2b, true).await.unwrap(), 0);
        let raw2b = h2b.await.unwrap();
        let body2b: Value =
            serde_json::from_str(raw2b.split("\r\n\r\n").nth(1).unwrap_or_default()).unwrap();
        assert_eq!(body2b, json!({"dryRun": false, "includeDisabled": false}));

        // 5. loop connections delete <id> -> DELETE /api/mcps/<id>
        let (url3, h3) = spawn_one_shot(
            "DELETE",
            "/api/mcps/mcp_broken_1",
            Some("authorization: bearer loop_owner_conn"),
            200,
            json!({"removed": true}),
        )
        .await;
        let args3 = vec![
            "delete".into(),
            "mcp_broken_1".into(),
            "--hub-url".into(),
            url3,
            "--owner-token".into(),
            "loop_owner_conn".into(),
        ];
        assert_eq!(cmd_connections(&dir, &args3, true).await.unwrap(), 0);
        h3.await.unwrap();

        // 6. Strict ID validation on connections delete
        for bad_id in ["../mcps", "a/b", "a%2Fb", "a b", ""] {
            assert!(
                cmd_connections(&dir, &["delete".into(), bad_id.into()], true)
                    .await
                    .is_err(),
                "expected connections delete to reject `{bad_id}`"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn connections_approve_set_sync_hit_exact_endpoints_and_validate_inputs() {
        let dir = temp_dir("connections-approve-set-sync");
        let owner_args = |url: String| -> Vec<String> {
            vec![
                "--hub-url".into(),
                url,
                "--owner-token".into(),
                "loop_owner_conn".into(),
            ]
        };

        // 1. loop connections approve <id> -> POST /api/mcps/<id>/approve-name
        let (url1, h1) = spawn_one_shot(
            "POST",
            "/api/mcps/mcp_agent_1/approve-name",
            Some("authorization: bearer loop_owner_conn"),
            200,
            json!({"mcp": {"id": "mcp_agent_1"}, "approvedIds": []}),
        )
        .await;
        let mut args1: Vec<String> = vec!["approve".into(), "mcp_agent_1".into()];
        args1.extend(owner_args(url1));
        assert_eq!(cmd_connections(&dir, &args1, false).await.unwrap(), 0);
        h1.await.unwrap();

        // 2. loop connections sync <id> -> POST /api/mcps/<id>/sync
        let (url2, h2) = spawn_one_shot(
            "POST",
            "/api/mcps/mcp_agent_1/sync",
            Some("authorization: bearer loop_owner_conn"),
            200,
            json!({"mcp": {"id": "mcp_agent_1"}, "syncedSiblings": 0}),
        )
        .await;
        let mut args2: Vec<String> = vec!["sync".into(), "mcp_agent_1".into()];
        args2.extend(owner_args(url2));
        assert_eq!(cmd_connections(&dir, &args2, true).await.unwrap(), 0);
        h2.await.unwrap();

        // 3. loop connections set <id> --url --name --disable -> PATCH /api/mcps/<id>
        let (url3, h3) = spawn_one_shot(
            "PATCH",
            "/api/mcps/mcp_agent_1",
            Some("authorization: bearer loop_owner_conn"),
            200,
            json!({"mcp": {"id": "mcp_agent_1"}}),
        )
        .await;
        let mut args3: Vec<String> = vec![
            "set".into(),
            "mcp_agent_1".into(),
            "--url".into(),
            "https://mcp.example.com/v2".into(),
            "--name".into(),
            "Example".into(),
            "--disable".into(),
        ];
        args3.extend(owner_args(url3));
        assert_eq!(cmd_connections(&dir, &args3, false).await.unwrap(), 0);
        let raw3 = h3.await.unwrap();
        let body3: Value =
            serde_json::from_str(raw3.split("\r\n\r\n").nth(1).unwrap_or_default()).unwrap();
        assert_eq!(
            body3,
            json!({"url": "https://mcp.example.com/v2", "name": "Example", "enabled": false})
        );

        // 4. Input validation happens before any request.
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<String>>();
        for bad in [
            s(&["set", "mcp_agent_1"]),
            s(&["set", "--enable"]),
            s(&["set", "mcp_agent_1", "--url", "http://mcp.example.com"]),
            s(&["set", "mcp_agent_1", "--url", "not a url"]),
            s(&["set", "mcp_agent_1", "--name", ""]),
            s(&["set", "mcp_agent_1", "--enable", "--disable"]),
            s(&["set", "mcp_agent_1", "--bogus"]),
            s(&["set", "a/b", "--enable"]),
            s(&["approve", "../x"]),
            s(&["approve"]),
            s(&["sync", "a%2Fb"]),
            s(&["sync", "one", "two"]),
        ] {
            assert!(
                cmd_connections(&dir, &bad, true).await.is_err(),
                "expected `loop connections {bad:?}` to be rejected"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn settings_commands_hit_exact_endpoints_payloads_and_guard_401_hints() {
        let dir = temp_dir("settings");

        // 1. loop settings [show] -> GET /api/settings
        let (url1, h1) = spawn_one_shot(
            "GET",
            "/api/settings",
            Some("authorization: bearer loop_owner_set"),
            200,
            json!({
                "settings": {
                    "defaultToolMode": "code_first",
                    "defaultAutoProvision": true,
                    "sharedWorkspaceApiKeys": true,
                    "draftFirst": false
                }
            }),
        )
        .await;
        let args1 = vec![
            "show".into(),
            "--hub-url".into(),
            url1,
            "--owner-token".into(),
            "loop_owner_set".into(),
        ];
        assert_eq!(cmd_settings(&dir, &args1, false).await.unwrap(), 0);
        h1.await.unwrap();

        // 2. loop settings set ... -> PATCH /api/settings with exact camelCase payload
        let (url2, h2) = spawn_one_shot(
            "PATCH",
            "/api/settings",
            Some("authorization: bearer loop_owner_set"),
            200,
            json!({
                "settings": {
                    "defaultToolMode": "code_first",
                    "defaultAutoProvision": true,
                    "sharedWorkspaceApiKeys": false,
                    "draftFirst": true
                }
            }),
        )
        .await;
        let args2 = vec![
            "set".into(),
            "--tool-mode".into(),
            "code_first".into(),
            "--auto-provision".into(),
            "on".into(),
            "--shared-api-keys".into(),
            "off".into(),
            "--draft-first".into(),
            "on".into(),
            "--hub-url".into(),
            url2,
            "--owner-token".into(),
            "loop_owner_set".into(),
        ];
        assert_eq!(cmd_settings(&dir, &args2, false).await.unwrap(), 0);
        let raw2 = h2.await.unwrap();
        let body2: Value =
            serde_json::from_str(raw2.split("\r\n\r\n").nth(1).unwrap_or_default()).unwrap();
        assert_eq!(
            body2,
            json!({
                "defaultToolMode": "code_first",
                "defaultAutoProvision": true,
                "sharedWorkspaceApiKeys": false,
                "draftFirst": true
            })
        );

        // 3. Reject empty patch & invalid --tool-mode (e.g. `direct` is not valid for workspace default)
        let empty_err = cmd_settings(&dir, &["set".into()], true).await.unwrap_err();
        assert!(
            format!("{empty_err:#}").starts_with("Usage: loop settings set"),
            "err={empty_err:#}"
        );
        assert!(cmd_settings(
            &dir,
            &["set".into(), "--tool-mode".into(), "direct".into()],
            true
        )
        .await
        .is_err());

        // 4. Guard PIN (guard_password) hint surfaced on cloud owner commands
        let (url3, h3) = spawn_one_shot(
            "PATCH",
            "/api/settings",
            Some("authorization: bearer loop_owner_set"),
            403,
            json!({"code": "guard_password", "error": "Enter your Vault PIN."}),
        )
        .await;
        let args3 = vec![
            "set".into(),
            "--draft-first".into(),
            "off".into(),
            "--hub-url".into(),
            url3.clone(),
            "--owner-token".into(),
            "loop_owner_set".into(),
        ];
        let pin_err = cmd_settings(&dir, &args3, true).await.unwrap_err();
        let pin_msg = format!("{pin_err:#}");
        assert!(pin_msg.contains("Vault PIN"), "msg={pin_msg}");
        assert!(pin_msg.contains(&url3), "msg={pin_msg}");
        h3.await.unwrap();

        // 5. 401 owner credential hint surfaced on cloud owner commands
        let (url4, h4) = spawn_one_shot(
            "DELETE",
            "/api/mcps/mcp_1",
            Some("authorization: bearer loop_owner_bad"),
            401,
            json!({"error": "Owner sign-in required"}),
        )
        .await;
        let args4 = vec![
            "delete".into(),
            "mcp_1".into(),
            "--hub-url".into(),
            url4,
            "--owner-token".into(),
            "loop_owner_bad".into(),
        ];
        let unauth_err = cmd_connections(&dir, &args4, true).await.unwrap_err();
        let unauth_msg = format!("{unauth_err:#}");
        assert!(unauth_msg.contains("HTTP 401"), "msg={unauth_msg}");
        assert!(unauth_msg.contains("LOOP_OWNER_TOKEN"), "msg={unauth_msg}");
        assert!(unauth_msg.contains("LOOP_OWNER_COOKIE"), "msg={unauth_msg}");
        h4.await.unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn computers_and_connections_sync_all_hit_exact_endpoints() {
        let dir = temp_dir("computers-sync-all");

        // 1. loop computers --online -> GET /api/connect/devices
        let (url1, h1) = spawn_one_shot(
            "GET",
            "/api/connect/devices",
            Some("authorization: bearer loop_owner_fleet"),
            200,
            json!({
                "defaultDeviceId": "dev_1",
                "devices": [
                    {"id": "dev_1", "name": "hetzner", "online": true, "isDefault": true, "hostCapabilities": {"os": "linux", "arch": "x86_64", "cpus": 16, "memoryGb": 32, "clis": ["docker", "git"]}},
                    {"id": "dev_2", "name": "mbp", "online": false, "isDefault": false}
                ]
            }),
        )
        .await;
        let args1 = vec![
            "--online".into(),
            "--hub-url".into(),
            url1,
            "--owner-token".into(),
            "loop_owner_fleet".into(),
        ];
        assert_eq!(cmd_computers(&dir, &args1, false).await.unwrap(), 0);
        h1.await.unwrap();

        // 2. loop computers default dev_1 -> PATCH /api/connect/devices/default
        let (url2, h2) = spawn_one_shot(
            "PATCH",
            "/api/connect/devices/default",
            Some("authorization: bearer loop_owner_fleet"),
            200,
            json!({"ok": true, "defaultDeviceId": "dev_1"}),
        )
        .await;
        let args2 = vec![
            "default".into(),
            "dev_1".into(),
            "--hub-url".into(),
            url2,
            "--owner-token".into(),
            "loop_owner_fleet".into(),
        ];
        assert_eq!(cmd_computers(&dir, &args2, true).await.unwrap(), 0);
        let req2 = h2.await.unwrap();
        assert!(req2.contains("\"deviceId\":\"dev_1\""), "req2={req2}");

        // 3. loop connections sync-all --broken --dry-run -> GET /api/mcps (never POSTs during dry-run)
        let (url3, h3) = spawn_one_shot(
            "GET",
            "/api/mcps",
            Some("authorization: bearer loop_owner_fleet"),
            200,
            json!({
                "mcps": [
                    {"id": "mcp_ok", "name": "Good", "enabled": true, "readiness": {"ready": true, "state": "ready"}},
                    {"id": "mcp_broken", "name": "Broken", "enabled": true, "readiness": {"ready": false, "state": "failing"}},
                    {"id": "mcp_off", "name": "Disabled", "enabled": false, "readiness": {"ready": false, "state": "disabled"}}
                ]
            }),
        )
        .await;
        let args3 = vec![
            "sync-all".into(),
            "--broken".into(),
            "--dry-run".into(),
            "--hub-url".into(),
            url3,
            "--owner-token".into(),
            "loop_owner_fleet".into(),
        ];
        assert_eq!(cmd_connections(&dir, &args3, true).await.unwrap(), 0);
        h3.await.unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }
}
