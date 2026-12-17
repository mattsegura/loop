// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// `loop run` process wrapper: ephemeral loopback proxy, scrubbed child environment,
// Unix process-group isolation, hardened macOS Seatbelt confinement (network + sensitive paths
// + socket denies + optional FS write jail), active monotonic expiry timer, SIGINT/SIGTERM
// handling, instant circuit-breaker process-group kill, and redacted Flight Receipt generation.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use zeroize::Zeroizing;

use crate::envelope::{
    has_explicit_port, normalize_unix_timestamp_secs, parse_http_url, AutonomousEnvelope,
    DaemonMetadata, EnvelopeRuntime, FlightReceipt, PhantomTokenBinding,
};
use crate::identity::{hex_encode, now_unix_secs, random_bytes};
use crate::proxy::{
    request_hub_json, sanitize_terminal_text, ProxyOptions, RunningProxy, WireApprovalConfig,
};
use crate::sys::{kill_process_group, set_private_file_mode};

pub const MAX_CAPTURED_OUTPUT_BYTES: usize = 4 * 1024 * 1024; // 4 MiB per stream

const SAFE_BASE_ENV: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TMPDIR", "TMP",
    "TEMP", "SHELL", "PWD",
];

const AMBIENT_PROXY_VARS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "LOOP_PROXY_URL",
    "LOOP_ENVELOPE_ID",
    "LOOP_TASK_ID",
    "LOOP_WRAPPED",
    "LOOP_MCP_COMMAND",
    "LOOP_DAEMON_ONLINE",
    "LOOP_DEVICE_NAME",
    "LOOP_DAEMON_TARGETS",
    "LOOP_HUB_DATA",
    "LOOP_HUB_URL",
    "LOOP_HUB_TOKEN",
    "LOOP_OWNER_TOKEN",
    "LOOP_OWNER_COOKIE",
    "LOOP_OWNER_PASSWORD",
    "LOOP_OWNER_ORIGIN",
    "LOOP_RECEIPT_TOKEN",
];

/// Configuration for running a child process inside Loop's Autonomous Envelope boundary.
#[derive(Debug, Clone)]
pub struct WrapConfig {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub envelope: AutonomousEnvelope,
    pub bindings: Vec<PhantomTokenBinding>,
    /// When true, clears the child environment down to a minimal safe allowlist before
    /// injecting Loop proxy and phantom token variables (zero ambient secret leakage).
    pub clean_env: bool,
    /// When true on macOS, confines child outbound network, sockets, and sensitive files via `sandbox-exec`.
    pub sandbox: bool,
    /// Optional wall-clock timeout for the child process.
    pub timeout: Option<Duration>,
    /// When true, captures and redacts child stdout/stderr instead of inheriting stdio.
    pub capture_output: bool,
    /// Optional Loop Hub destructive-action approval broker.
    pub wire_approval: Option<WireApprovalConfig>,
}

/// Result of running a wrapped child process under an `AutonomousEnvelope`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrapOutcome {
    pub exit_code: i32,
    pub killed_by_breaker: bool,
    pub timed_out: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    pub receipt: FlightReceipt,
}

struct ProcessGroupGuard(Option<u32>);

impl ProcessGroupGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        kill_process_group(self.0);
    }
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Preset configuration for a well-known API service so `loop run --service <name>`
/// can read the real key from the parent environment, strip it from the child, inject
/// a host-pinned Phantom Token with the right auth header, and redirect native SDK base URLs
/// through the local proxy.
#[derive(Debug, Clone, Copy)]
pub struct ServicePreset {
    pub service: &'static str,
    pub upstream_url: &'static str,
    pub upstream_host: &'static str,
    /// Candidate parent env vars to read the secret from (first non-empty wins).
    pub secret_env_vars: &'static [&'static str],
    /// Native SDK Base-URL env vars redirected to `http://127.0.0.1:<port>/s/<service>`.
    pub base_url_env_vars: &'static [&'static str],
    /// HTTP header used to inject the real credential (e.g. `"Authorization"`, `"x-api-key"`).
    pub inject_header: &'static str,
    /// Prefix prepended to the real secret in `inject_header` (e.g. `"Bearer "`, or `""` for Anthropic).
    pub inject_prefix: &'static str,
}

pub const SERVICE_PRESETS: &[ServicePreset] = &[
    ServicePreset {
        service: "openai",
        upstream_url: "https://api.openai.com",
        upstream_host: "api.openai.com",
        secret_env_vars: &["OPENAI_API_KEY"],
        base_url_env_vars: &["OPENAI_BASE_URL", "OPENAI_API_BASE"],
        inject_header: "Authorization",
        inject_prefix: "Bearer ",
    },
    ServicePreset {
        service: "anthropic",
        upstream_url: "https://api.anthropic.com",
        upstream_host: "api.anthropic.com",
        secret_env_vars: &["ANTHROPIC_API_KEY"],
        base_url_env_vars: &["ANTHROPIC_BASE_URL"],
        inject_header: "x-api-key",
        inject_prefix: "",
    },
    ServicePreset {
        service: "gemini",
        upstream_url: "https://generativelanguage.googleapis.com",
        upstream_host: "generativelanguage.googleapis.com",
        secret_env_vars: &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        base_url_env_vars: &["GEMINI_API_BASE", "GOOGLE_GEMINI_BASE_URL"],
        inject_header: "x-goog-api-key",
        inject_prefix: "",
    },
    ServicePreset {
        service: "stripe",
        upstream_url: "https://api.stripe.com",
        upstream_host: "api.stripe.com",
        secret_env_vars: &["STRIPE_SECRET_KEY", "STRIPE_API_KEY"],
        base_url_env_vars: &["STRIPE_API_BASE"],
        inject_header: "Authorization",
        inject_prefix: "Bearer ",
    },
    ServicePreset {
        service: "github",
        upstream_url: "https://api.github.com",
        upstream_host: "api.github.com",
        secret_env_vars: &["GITHUB_TOKEN", "GH_TOKEN"],
        base_url_env_vars: &["GITHUB_API_URL"],
        inject_header: "Authorization",
        inject_prefix: "Bearer ",
    },
    ServicePreset {
        service: "cloudflare",
        upstream_url: "https://api.cloudflare.com",
        upstream_host: "api.cloudflare.com",
        secret_env_vars: &["CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"],
        base_url_env_vars: &["CLOUDFLARE_API_BASE_URL"],
        inject_header: "Authorization",
        inject_prefix: "Bearer ",
    },
    ServicePreset {
        service: "linear",
        upstream_url: "https://api.linear.app",
        upstream_host: "api.linear.app",
        secret_env_vars: &["LINEAR_API_KEY"],
        base_url_env_vars: &["LINEAR_API_URL"],
        inject_header: "Authorization",
        inject_prefix: "Bearer ",
    },
    ServicePreset {
        service: "slack",
        upstream_url: "https://slack.com",
        upstream_host: "slack.com",
        secret_env_vars: &["SLACK_BOT_TOKEN", "SLACK_TOKEN"],
        base_url_env_vars: &["SLACK_API_URL"],
        inject_header: "Authorization",
        inject_prefix: "Bearer ",
    },
    ServicePreset {
        service: "resend",
        upstream_url: "https://api.resend.com",
        upstream_host: "api.resend.com",
        secret_env_vars: &["RESEND_API_KEY"],
        base_url_env_vars: &["RESEND_BASE_URL"],
        inject_header: "Authorization",
        inject_prefix: "Bearer ",
    },
    ServicePreset {
        service: "vercel",
        upstream_url: "https://api.vercel.com",
        upstream_host: "api.vercel.com",
        secret_env_vars: &["VERCEL_TOKEN"],
        base_url_env_vars: &["VERCEL_API_URL"],
        inject_header: "Authorization",
        inject_prefix: "Bearer ",
    },
    ServicePreset {
        service: "supabase",
        upstream_url: "https://api.supabase.com",
        upstream_host: "api.supabase.com",
        secret_env_vars: &["SUPABASE_ACCESS_TOKEN"],
        base_url_env_vars: &["SUPABASE_API_URL"],
        inject_header: "Authorization",
        inject_prefix: "Bearer ",
    },
    ServicePreset {
        service: "notion",
        upstream_url: "https://api.notion.com",
        upstream_host: "api.notion.com",
        secret_env_vars: &["NOTION_API_KEY", "NOTION_TOKEN"],
        base_url_env_vars: &["NOTION_BASE_URL"],
        inject_header: "Authorization",
        inject_prefix: "Bearer ",
    },
];

pub fn service_preset(name: &str) -> Option<&'static ServicePreset> {
    let clean = name.trim().to_ascii_lowercase();
    SERVICE_PRESETS.iter().find(|p| p.service == clean)
}

/// Resolves a `--service <name>` preset from the parent process environment into a
/// host-pinned `PhantomTokenBinding` (with service-specific auth header/prefix) plus the
/// canonical upstream host to allow.
pub fn bind_service_preset(name: &str) -> Result<(PhantomTokenBinding, &'static str)> {
    let preset = service_preset(name).ok_or_else(|| {
        let known: Vec<&str> = SERVICE_PRESETS.iter().map(|p| p.service).collect();
        anyhow!(
            "Unknown --service preset \"{name}\". Known presets: {}",
            known.join(", ")
        )
    })?;
    for &env_var in preset.secret_env_vars {
        if let Ok(val) = std::env::var(env_var) {
            if !val.trim().is_empty() {
                let binding =
                    PhantomTokenBinding::new(preset.service, env_var, val, preset.upstream_url)?
                        .with_header(preset.inject_header, preset.inject_prefix);
                return Ok((binding, preset.upstream_host));
            }
        }
    }
    bail!(
        "Preset \"{}\" requires one of {} set in the parent environment.",
        preset.service,
        preset.secret_env_vars.join(" or ")
    )
}

/// Scans an environment key/value iterator against all built-in `SERVICE_PRESETS` and
/// returns host-pinned `PhantomTokenBinding`s + allowed upstream hosts for every service
/// whose API key is currently present. Used by `loop wrap` for zero-config secret shielding.
pub fn auto_bind_present_presets_from_pairs<I, K, V>(
    vars: I,
) -> Result<(Vec<PhantomTokenBinding>, Vec<&'static str>)>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let env_map: std::collections::HashMap<String, Zeroizing<String>> = vars
        .into_iter()
        .map(|(k, v)| {
            (
                k.as_ref().to_string(),
                Zeroizing::new(v.as_ref().to_string()),
            )
        })
        .collect();

    let mut bindings = Vec::new();
    let mut hosts = Vec::new();
    let mut seen_services: HashSet<&'static str> = HashSet::new();

    for preset in SERVICE_PRESETS {
        for &env_var in preset.secret_env_vars {
            if let Some(val) = env_map.get(env_var) {
                if !val.trim().is_empty() {
                    let binding = PhantomTokenBinding::new(
                        preset.service,
                        env_var,
                        val.as_str(),
                        preset.upstream_url,
                    )?
                    .with_header(preset.inject_header, preset.inject_prefix);
                    bindings.push(binding);
                    if seen_services.insert(preset.service) {
                        hosts.push(preset.upstream_host);
                    }
                    break;
                }
            }
        }
    }

    Ok((bindings, hosts))
}

/// Zero-config scanner over the current process environment: automatically wraps every
/// detected `SERVICE_PRESETS` API key with a host-pinned Phantom Token and local SDK redirect.
pub fn auto_bind_present_presets() -> Result<(Vec<PhantomTokenBinding>, Vec<&'static str>)> {
    // Avoid copying unrelated credentials (including the KEK) into the scanner.
    let vars = SERVICE_PRESETS
        .iter()
        .flat_map(|p| p.secret_env_vars)
        .filter_map(|&k| std::env::var(k).ok().map(|v| (k, Zeroizing::new(v))));
    auto_bind_present_presets_from_pairs(vars)
}

/// Resolve each route once, before deriving allowed hosts. Explicit bindings
/// take precedence over Vault items, then automatic environment discovery.
pub fn resolve_bindings(
    services: &[String],
    secret_envs: &[String],
    vault: Vec<crate::vault::VaultBinding>,
    auto: bool,
    inline: Vec<PhantomTokenBinding>,
) -> Result<(Vec<PhantomTokenBinding>, Vec<String>)> {
    let mut bindings = Vec::new();
    let mut hosts = Vec::new();
    let mut routes = HashSet::new();
    let mut vars = HashSet::new();
    let mut add = |binding: PhantomTokenBinding, allowed: Vec<String>| {
        let route = binding.service.to_ascii_lowercase();
        let var = binding.env_var.to_ascii_uppercase();
        if !routes.contains(&route) && !vars.contains(&var) {
            routes.insert(route);
            vars.insert(var);
            bindings.push(binding);
            hosts.extend(allowed);
        }
    };
    for binding in inline {
        // Inline --secret has always required a separate host grant.
        add(binding, Vec::new());
    }
    for spec in secret_envs.iter().rev() {
        let binding = parse_secret_env_spec(spec)?;
        let pins = binding.pinned_hosts.clone();
        add(binding, pins);
    }
    for name in services {
        match bind_service_preset(name) {
            Ok((binding, host)) => add(binding, vec![host.to_owned()]),
            Err(_)
                if vault
                    .iter()
                    .any(|(b, _)| b.service.eq_ignore_ascii_case(name)) => {}
            Err(e) => return Err(e),
        }
    }
    for (binding, allowed) in vault {
        add(binding, allowed);
    }
    if auto {
        let (detected, allowed) = auto_bind_present_presets()?;
        for (binding, host) in detected.into_iter().zip(allowed) {
            add(binding, vec![host.to_owned()]);
        }
    }
    Ok((bindings, hosts))
}

/// Loop Hub rejected the agent bearer token (HTTP 401); callers holding a renewable
/// `loop login` session may refresh it and retry once.
#[derive(Debug)]
pub struct HubUnauthorized;

impl std::fmt::Display for HubUnauthorized {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Loop Hub binding discovery returned HTTP 401: sign in again with `loop login` or pass a valid --hub-token")
    }
}

impl std::error::Error for HubUnauthorized {}

/// Discovers OAuth and Vault bindings authorized for this run by Loop Hub.
pub async fn fetch_hub_bindings(
    hub_url: &str,
    hub_token: Option<&str>,
) -> Result<(Vec<PhantomTokenBinding>, Vec<String>)> {
    let (bindings, hosts, _) = fetch_hub_bindings_with_vault(hub_url, hub_token, None).await?;
    Ok((bindings, hosts))
}

/// Discovers OAuth and Vault bindings from Loop Hub, optionally resolving omitted Vault
/// secrets from the given local encrypted Loop Vault directory (or the default Loop Hub Vault).
/// Returns `(bindings, allowed_hosts, resolved_vault_dir)` where `resolved_vault_dir` is `Some`
/// whenever at least one binding was resolved from local encrypted Vault so callers always attach
/// Vault Seatbelt, redaction, and output-filtering protections.
pub async fn fetch_hub_bindings_with_vault(
    hub_url: &str,
    hub_token: Option<&str>,
    vault_dir: Option<&Path>,
) -> Result<(Vec<PhantomTokenBinding>, Vec<String>, Option<PathBuf>)> {
    let endpoint = format!("{}/api/wrap/bindings", hub_url.trim().trim_end_matches('/'));
    let (status, value) = request_hub_json(
        "GET",
        &endpoint,
        hub_token,
        None,
        None,
        Duration::from_secs(30),
    )
    .await
    .context("Failed to discover Loop Hub bindings")?;
    if status == 401 {
        return Err(HubUnauthorized.into());
    }
    if !(200..300).contains(&status) {
        let server_msg = value
            .get("error")
            .and_then(serde_json::Value::as_str)
            .map(sanitize_terminal_text)
            .filter(|s| !s.is_empty());
        if let Some(msg) = server_msg {
            bail!("Loop Hub binding discovery returned HTTP {status}: {msg}");
        }
        bail!("Loop Hub binding discovery returned HTTP {status}");
    }
    let default_vault = if vault_dir.is_none() {
        crate::vault::default_dir().ok()
    } else {
        None
    };
    parse_hub_bindings(
        &value,
        hub_url,
        hub_token,
        vault_dir.or(default_vault.as_deref()),
    )
    .await
}

/// Parses a Loop Hub `/api/wrap/bindings` JSON response into host-pinned phantom token bindings.
/// Returns `(bindings, allowed_hosts, resolved_vault_dir)`.
pub async fn parse_hub_bindings(
    value: &serde_json::Value,
    hub_url: &str,
    hub_token: Option<&str>,
    vault_dir: Option<&Path>,
) -> Result<(Vec<PhantomTokenBinding>, Vec<String>, Option<PathBuf>)> {
    enum HubAuthKind {
        OAuth,
        Vault,
    }

    let items = value
        .as_array()
        .or_else(|| value.get("bindings").and_then(serde_json::Value::as_array))
        .ok_or_else(|| anyhow!("Loop Hub bindings response must contain a bindings array"))?;
    let mut bindings = Vec::with_capacity(items.len());
    let mut hosts = Vec::new();
    let mut resolved_vault_dir: Option<PathBuf> = None;

    for item in items {
        let obj = item
            .as_object()
            .ok_or_else(|| anyhow!("Loop Hub binding entry must be an object"))?;
        let string = |names: &[&str]| {
            names
                .iter()
                .find_map(|name| obj.get(*name).and_then(serde_json::Value::as_str))
                .map(str::trim)
                .filter(|value| !value.is_empty())
        };
        let service = string(&["service", "name"])
            .ok_or_else(|| anyhow!("Loop Hub binding is missing service"))?;
        let safe_service = sanitize_terminal_text(service);
        let upstream = string(&[
            "baseUrl",
            "base_url",
            "upstreamBaseUrl",
            "upstream_base_url",
            "upstreamUrl",
            "url",
        ])
        .ok_or_else(|| anyhow!("Loop Hub binding for {safe_service} is missing upstream URL"))?;
        let env_default = service_preset(service)
            .and_then(|preset| preset.secret_env_vars.first().copied())
            .map(str::to_string)
            .unwrap_or_else(|| {
                let clean: String = service
                    .chars()
                    .map(|ch| {
                        if ch.is_ascii_alphanumeric() {
                            ch.to_ascii_uppercase()
                        } else {
                            '_'
                        }
                    })
                    .collect();
                format!("LOOP_{clean}_TOKEN")
            });
        let env_var = string(&["envVar", "env_var"])
            .map(str::to_string)
            .unwrap_or(env_default);
        let oauth = obj.get("oauth").and_then(serde_json::Value::as_object);
        let connection_id = string(&[
            "oauthConnectionId",
            "oauth_connection_id",
            "connectionId",
            "connection_id",
        ])
        .or_else(|| {
            oauth.and_then(|nested| {
                nested
                    .get("connectionId")
                    .or_else(|| nested.get("connection_id"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
            })
        });
        let auth_kind = string(&["authKind", "auth_kind"]).map(str::to_ascii_lowercase);
        let kind = match auth_kind.as_deref() {
            Some("oauth") => HubAuthKind::OAuth,
            Some("vault") => HubAuthKind::Vault,
            None if connection_id.is_some() => HubAuthKind::OAuth,
            Some(other) => {
                eprintln!(
                    "[loop wrap] warning: skipping hub binding `{safe_service}` (unsupported authKind `{}`)",
                    sanitize_terminal_text(other)
                );
                continue;
            }
            None => {
                eprintln!(
                    "[loop wrap] warning: skipping hub binding `{safe_service}` (missing authKind)"
                );
                continue;
            }
        };
        let real_secret =
            string(&["realSecret", "real_secret", "secret", "accessToken"]).unwrap_or_default();
        let vault_key = string(&["vaultKey", "vault_key"]);
        let mut local_vault_secret: Option<crate::vault::HubVaultSecret> = None;

        let mut binding = match kind {
            HubAuthKind::OAuth => {
                let connection_id = connection_id.ok_or_else(|| {
                    anyhow!("OAuth binding for {safe_service} is missing connectionId")
                })?;
                let mut binding = PhantomTokenBinding::new_oauth(
                    service,
                    &env_var,
                    upstream,
                    connection_id,
                    hub_url,
                    hub_token.map(str::to_string),
                )?;
                binding.real_secret = real_secret.to_string();
                binding.oauth_expires_at = obj
                    .get("oauthExpiresAt")
                    .or_else(|| obj.get("oauth_expires_at"))
                    .or_else(|| obj.get("expiresAt"))
                    .and_then(serde_json::Value::as_u64)
                    .map(normalize_unix_timestamp_secs);
                binding
            }
            HubAuthKind::Vault => {
                let resolved_secret: Option<Zeroizing<String>> = if !real_secret.is_empty() {
                    Some(Zeroizing::new(real_secret.to_string()))
                } else if let Some(dir) = vault_dir {
                    match crate::vault::load_secret_for_hub_binding(
                        dir, vault_key, service, upstream,
                    )
                    .await
                    {
                        Ok(Some(vault_res)) => {
                            let sec = vault_res.secret.clone();
                            local_vault_secret = Some(vault_res);
                            Some(sec)
                        }
                        Ok(None) => None,
                        Err(err) => {
                            eprintln!(
                                "[loop wrap] warning: skipping hub vault binding `{safe_service}` (local Loop Vault rejected binding: {})",
                                sanitize_terminal_text(&err.to_string())
                            );
                            continue;
                        }
                    }
                } else {
                    None
                };
                let brokered =
                    obj.get("brokered").and_then(serde_json::Value::as_bool) == Some(true);
                match resolved_secret {
                    Some(secret) => {
                        let mut binding =
                            PhantomTokenBinding::new(service, &env_var, secret.as_str(), upstream)?;
                        binding.hub_connection_id = connection_id.map(str::to_string);
                        binding
                    }
                    // Local Vault resolution is preferred; without the secret here, Loop Hub adds
                    // the credential and sends each request (`POST /api/wrap/forward`).
                    None if brokered => {
                        let target = crate::envelope::HubForwardTarget {
                            hub_url: hub_url.trim().trim_end_matches('/').to_string(),
                            hub_token: hub_token
                                .map(str::trim)
                                .filter(|t| !t.is_empty())
                                .map(|t| Zeroizing::new(t.to_string())),
                            connection_id: connection_id.map(str::to_string),
                            vault_key: if connection_id.is_some() {
                                None
                            } else {
                                vault_key.map(str::to_string)
                            },
                        };
                        match PhantomTokenBinding::new_hub_forward(service, &env_var, upstream, target) {
                            Ok(binding) => {
                                eprintln!(
                                    "[loop wrap] `{safe_service}`: secret is not in the local Loop Vault; Loop Hub adds it to each request"
                                );
                                binding
                            }
                            Err(err) => {
                                eprintln!(
                                    "[loop wrap] warning: skipping hub vault binding `{safe_service}` ({})",
                                    sanitize_terminal_text(&err.to_string())
                                );
                                continue;
                            }
                        }
                    }
                    None => {
                        if let Some(vk) = vault_key {
                            eprintln!(
                                "[loop wrap] warning: skipping hub vault binding `{safe_service}` (vault key `{}` is not present in local Loop Vault)",
                                sanitize_terminal_text(vk)
                            );
                        } else {
                            eprintln!(
                                "[loop wrap] warning: skipping hub vault binding `{safe_service}` (no secret returned by Loop Hub and not found in local Loop Vault)"
                            );
                        }
                        continue;
                    }
                }
            }
        };
        let header = string(&[
            "headerName",
            "header_name",
            "injectHeader",
            "inject_header",
        ])
        .or_else(|| service_preset(service).map(|preset| preset.inject_header))
        .unwrap_or("Authorization");
        let prefix = obj
            .get("headerPrefix")
            .or_else(|| obj.get("header_prefix"))
            .or_else(|| obj.get("injectPrefix"))
            .or_else(|| obj.get("inject_prefix"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
            .or_else(|| service_preset(service).map(|preset| preset.inject_prefix.to_string()))
            .unwrap_or_else(|| "Bearer ".into());
        if header.is_empty()
            || !header
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~-".contains(&b))
            || crate::proxy::is_stripped_forward_header(header)
            || prefix.chars().any(char::is_control)
        {
            bail!("Loop Hub binding for {safe_service} has an invalid injection header");
        }
        binding.inject_header = header.to_string();
        binding.inject_prefix = prefix;
        if let Some(values) = obj
            .get("pinnedHosts")
            .or_else(|| obj.get("pinned_hosts"))
            .and_then(serde_json::Value::as_array)
        {
            let pins: Vec<String> = values
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect();
            if !pins.is_empty() {
                binding.pinned_hosts = pins;
            }
        }
        if let Some(scheme) = string(&["pinnedScheme", "pinned_scheme"]) {
            binding.pinned_scheme = Some(scheme.to_ascii_lowercase());
        }
        if let Some(ref vault_res) = local_vault_secret {
            let upstream_parsed = parse_http_url(upstream)?;
            let eff_scheme = binding
                .pinned_scheme
                .as_deref()
                .unwrap_or(upstream_parsed.scheme.as_str());
            let mut pins_ok = true;
            for pin in &binding.pinned_hosts {
                if pin.contains(['*', '/', '?', '#', '\\'])
                    || pin.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    pins_ok = false;
                    break;
                }
                let Ok(mut pin_parsed) = parse_http_url(&format!("{eff_scheme}://{pin}")) else {
                    pins_ok = false;
                    break;
                };
                if !has_explicit_port(pin)
                    && pin_parsed.host.eq_ignore_ascii_case(&upstream_parsed.host)
                {
                    pin_parsed.port = upstream_parsed.port;
                }
                if !vault_res.is_authorized(eff_scheme, &pin_parsed.connect_addr()) {
                    pins_ok = false;
                    break;
                }
            }
            if !pins_ok {
                eprintln!(
                    "[loop wrap] warning: skipping hub vault binding `{safe_service}` (Hub pinnedHosts/pinnedScheme exceeds local Vault destination authorization)"
                );
                continue;
            }
            if let Some(dir) = vault_dir {
                if resolved_vault_dir.is_none() {
                    resolved_vault_dir = Some(dir.to_path_buf());
                }
            }
        }
        let string_array = |camel: &str, snake: &str| -> Vec<String> {
            obj.get(camel)
                .or_else(|| obj.get(snake))
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect()
        };
        binding.allowed_methods = string_array("allowedMethods", "allowed_methods");
        binding.allowed_path_prefixes =
            string_array("allowedPathPrefixes", "allowed_path_prefixes");
        hosts.extend(binding.pinned_hosts.iter().cloned());
        bindings.push(binding);
    }
    hosts.sort();
    hosts.dedup();
    Ok((bindings, hosts, resolved_vault_dir))
}

/// Parses `--secret-env <SVC:ENV_VAR@UPSTREAM_URL>` by reading the real secret from
/// the parent process environment so raw secrets never appear on the command line.
pub fn parse_secret_env_spec(spec: &str) -> Result<PhantomTokenBinding> {
    let trimmed = spec.trim();
    let split_idx = trimmed
        .rfind("@http://")
        .or_else(|| trimmed.rfind("@https://"))
        .or_else(|| trimmed.rfind('@'))
        .ok_or_else(|| {
            anyhow!("Invalid --secret-env format (expected SVC:ENV_VAR@UPSTREAM_URL)")
        })?;
    let left = &trimmed[..split_idx];
    let upstream_url = &trimmed[split_idx + 1..];
    let (service, env_var) = left.split_once(':').ok_or_else(|| {
        anyhow!("Invalid --secret-env format: missing ':' between service and ENV_VAR")
    })?;
    let val = std::env::var(env_var.trim()).map_err(|_| {
        anyhow!(
            "Parent environment variable \"{}\" is not set for --secret-env",
            env_var.trim()
        )
    })?;
    if val.trim().is_empty() {
        bail!(
            "Parent environment variable \"{}\" is empty for --secret-env",
            env_var.trim()
        );
    }
    let mut binding = PhantomTokenBinding::new(service, env_var, val, upstream_url)?;
    if let Some(preset) = service_preset(service) {
        binding = binding.with_header(preset.inject_header, preset.inject_prefix);
    }
    Ok(binding)
}

/// Converts a service name (e.g. `"stripe"`, `"my-api"`) to its Base-URL environment
/// variable name (`"LOOP_SERVICE_STRIPE_URL"`, `"LOOP_SERVICE_MY_API_URL"`).
pub fn service_url_env_var(service: &str) -> String {
    let upper: String = service
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("LOOP_SERVICE_{upper}_URL")
}

/// Parses a CLI `--secret` specification of the form `<SVC:ENV_VAR=VALUE@UPSTREAM_URL>`.
pub fn parse_secret_spec(spec: &str) -> Result<PhantomTokenBinding> {
    let trimmed = spec.trim();
    // Prefer splitting at the last `@http://` or `@https://` so secret values containing `@` work.
    let split_idx = trimmed
        .rfind("@http://")
        .or_else(|| trimmed.rfind("@https://"))
        .or_else(|| trimmed.rfind('@'))
        .ok_or_else(|| {
            anyhow!("Invalid --secret format (expected SVC:ENV_VAR=VALUE@UPSTREAM_URL)")
        })?;

    let left = &trimmed[..split_idx];
    let upstream_url = &trimmed[split_idx + 1..];

    let (service, env_and_val) = left.split_once(':').ok_or_else(|| {
        anyhow!("Invalid --secret format: missing ':' between service and ENV_VAR=VALUE")
    })?;
    let (env_var, value) = env_and_val
        .split_once('=')
        .ok_or_else(|| anyhow!("Invalid --secret format: missing '=' between ENV_VAR and VALUE"))?;

    let mut binding = PhantomTokenBinding::new(service, env_var, value, upstream_url)?;
    if let Some(preset) = service_preset(service) {
        binding = binding.with_header(preset.inject_header, preset.inject_prefix);
    }
    Ok(binding)
}

/// Builds the scrubbed child environment vector for a wrapped process.
/// Guarantees zero real secrets and zero ambient proxy overrides ever reach the child.
pub fn build_child_env(
    envelope: &AutonomousEnvelope,
    bindings: &[PhantomTokenBinding],
    proxy_url: &str,
    clean_env: bool,
) -> Vec<(String, String)> {
    let mut managed_env_keys: HashSet<String> = bindings
        .iter()
        .map(|b| b.env_var.to_ascii_uppercase())
        .collect();
    let mut managed_service_url_keys: HashSet<String> = bindings
        .iter()
        .map(|b| service_url_env_var(&b.service))
        .collect();
    for b in bindings {
        if let Some(preset) = service_preset(&b.service) {
            // A different alias may still hold a real key shadowed by the Vault.
            managed_env_keys.extend(preset.secret_env_vars.iter().map(|k| k.to_string()));
            for &sdk_var in preset.base_url_env_vars {
                managed_service_url_keys.insert(sdk_var.to_ascii_uppercase());
            }
        }
    }

    let contains_any_real_secret = |val: &str| -> bool {
        bindings
            .iter()
            .any(|b| !b.real_secret.is_empty() && val.contains(&b.real_secret))
    };

    let mut env_pairs: Vec<(String, String)> = Vec::new();

    if clean_env {
        for &key in SAFE_BASE_ENV {
            if managed_env_keys.contains(&key.to_ascii_uppercase()) {
                continue;
            }
            if let Ok(val) = std::env::var(key) {
                if !contains_any_real_secret(&val) {
                    env_pairs.push((key.to_string(), val));
                }
            }
        }
    } else {
        for (k, v) in std::env::vars() {
            let mut v = Zeroizing::new(v);
            let upper = k.to_ascii_uppercase();
            if managed_env_keys.contains(&upper)
                || managed_service_url_keys.contains(&upper)
                || AMBIENT_PROXY_VARS
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&k))
                || upper.starts_with("LOOP_SERVICE_")
                || upper.starts_with("LOOP_VAULT_")
                || contains_any_real_secret(&v)
            {
                continue;
            }
            env_pairs.push((k, std::mem::take(&mut *v)));
        }
    }

    // Inject Loop proxy & envelope metadata.
    env_pairs.push(("HTTP_PROXY".into(), proxy_url.to_string()));
    env_pairs.push(("HTTPS_PROXY".into(), proxy_url.to_string()));
    env_pairs.push(("http_proxy".into(), proxy_url.to_string()));
    env_pairs.push(("https_proxy".into(), proxy_url.to_string()));
    env_pairs.push(("LOOP_PROXY_URL".into(), proxy_url.to_string()));
    env_pairs.push(("LOOP_ENVELOPE_ID".into(), envelope.id.clone()));
    env_pairs.push(("LOOP_TASK_ID".into(), envelope.task_id.clone()));
    env_pairs.push(("LOOP_WRAPPED".into(), "1".into()));
    env_pairs.push(("LOOP_MCP_COMMAND".into(), "loop mcp".into()));

    // Inject ONLY phantom tokens and local Base-URL reverse-proxy endpoints (including native SDK overrides).
    let base = proxy_url.trim_end_matches('/');
    for b in bindings {
        let local_route = format!("{base}/s/{}", b.service);
        env_pairs.push((b.env_var.clone(), b.phantom_token.clone()));
        env_pairs.push((service_url_env_var(&b.service), local_route.clone()));
        if let Some(preset) = service_preset(&b.service) {
            for &sdk_var in preset.base_url_env_vars {
                env_pairs.push((sdk_var.to_string(), local_route.clone()));
            }
        }
    }

    env_pairs
}

fn escape_seatbelt_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\0' => {}
            other => out.push(other),
        }
    }
    out
}

/// Generates a hardened macOS Seatbelt profile restricting:
/// - `network-inbound` and `network-bind` (denied)
/// - `network-outbound` strictly to `localhost:<proxy_port>` (plus `localhost:*` only if `allow_loopback`)
/// - Unix sockets: denies `~/.loop/pipe/loop.sock` and Docker sockets (`/var/run/docker.sock`)
/// - Sensitive credential/keychain paths (`~/.loop/pipe/device.key`, `~/.loop/pipe/state.json`,
///   `~/.ssh`, `~/.aws`, `~/Library/Keychains`) denied for both reading and writing
/// - Optional filesystem write jail when `fs_write_paths` is non-empty.
pub fn render_macos_seatbelt_profile_with_fs(
    proxy_port: u16,
    allow_loopback: bool,
    fs_write_paths: &[String],
) -> String {
    let mut profile = format!(
        "(version 1)\n\
         (allow default)\n\
         (deny network-inbound)\n\
         (deny network-bind)\n\
         (deny network-outbound)\n\
         (allow network-outbound (remote tcp \"localhost:{proxy_port}\"))\n\
         (allow network-outbound (remote unix-socket))\n"
    );
    if allow_loopback {
        profile.push_str("(allow network-outbound (remote ip \"localhost:*\"))\n");
    }

    // Collect sensitive literal/subpath roots from HOME and optional LOOP_DIR.
    let mut home_roots: Vec<String> = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            home_roots.push(trimmed.to_string());
            if let Ok(canon) = std::fs::canonicalize(trimmed) {
                let c_str = canon.to_string_lossy().trim_end_matches('/').to_string();
                if !c_str.is_empty() && !home_roots.contains(&c_str) {
                    home_roots.push(c_str);
                }
            }
        }
    }

    let mut loop_dirs: Vec<String> = Vec::new();
    for h in &home_roots {
        loop_dirs.push(format!("{h}/.loop/pipe"));
    }
    if let Ok(ld) = std::env::var("LOOP_DIR") {
        let trimmed = ld.trim().trim_end_matches('/');
        if !trimmed.is_empty() && !loop_dirs.contains(&trimmed.to_string()) {
            loop_dirs.push(trimmed.to_string());
        }
    }

    // Deny privileged Unix sockets (Seatbelt v1: last matching rule wins).
    profile.push_str(
        "(deny network-outbound (remote unix-socket (literal \"/var/run/docker.sock\")))\n\
         (deny network-outbound (remote unix-socket (literal \"/private/var/run/docker.sock\")))\n",
    );
    for h in &home_roots {
        let eh = escape_seatbelt_str(h);
        profile.push_str(&format!(
            "(deny network-outbound (remote unix-socket (literal \"{eh}/.docker/run/docker.sock\")))\n"
        ));
    }
    for ld in &loop_dirs {
        let eld = escape_seatbelt_str(ld);
        profile.push_str(&format!(
            "(deny network-outbound (remote unix-socket (literal \"{eld}/loop.sock\")))\n\
             (deny network-outbound (remote unix-socket (subpath \"{eld}\")))\n"
        ));
    }

    // Optional filesystem write jail when `fs_write_paths` are specified.
    if !fs_write_paths.is_empty() {
        profile.push_str(
            "(deny file-write*)\n\
             (allow file-write* (literal \"/dev/null\"))\n\
             (allow file-write* (literal \"/dev/tty\"))\n\
             (allow file-write* (subpath \"/tmp\"))\n\
             (allow file-write* (subpath \"/private/tmp\"))\n",
        );
        for raw_p in fs_write_paths {
            let trimmed = raw_p.trim();
            if trimmed.is_empty() {
                continue;
            }
            let esc = escape_seatbelt_str(trimmed);
            profile.push_str(&format!("(allow file-write* (subpath \"{esc}\"))\n"));
            if let Ok(canon) = std::fs::canonicalize(trimmed) {
                let cs = canon.to_string_lossy();
                if cs.as_ref() != trimmed {
                    let esc_c = escape_seatbelt_str(&cs);
                    profile.push_str(&format!("(allow file-write* (subpath \"{esc_c}\"))\n"));
                }
            }
        }
    }

    // Always deny reading & writing high-value secrets/keychains/daemon state (placed LAST so deny wins!).
    profile.push_str(
        "(deny file-read* file-write* (literal \"/var/run/docker.sock\"))\n\
         (deny file-read* file-write* (literal \"/private/var/run/docker.sock\"))\n",
    );
    for ld in &loop_dirs {
        let eld = escape_seatbelt_str(ld);
        profile.push_str(&format!(
            "(deny file-read* file-write* (literal \"{eld}/device.key\"))\n\
             (deny file-read* file-write* (literal \"{eld}/state.json\"))\n\
             (deny file-read* file-write* (literal \"{eld}/loop.sock\"))\n"
        ));
    }
    for h in &home_roots {
        let eh = escape_seatbelt_str(h);
        profile.push_str(&format!(
            "(deny file-read* file-write* (subpath \"{eh}/.ssh\"))\n\
             (deny file-read* file-write* (subpath \"{eh}/.aws\"))\n\
             (deny file-read* file-write* (subpath \"{eh}/Library/Keychains\"))\n"
        ));
    }

    profile
}

/// Generates the hardened macOS Seatbelt profile with default (non-jailed) FS write policy.
pub fn render_macos_seatbelt_profile(proxy_port: u16, allow_loopback: bool) -> String {
    render_macos_seatbelt_profile_with_fs(proxy_port, allow_loopback, &[])
}

/// Atomically writes a `0600` private file inside any existing or newly created directory
/// (including `/tmp` on macOS where `/tmp` is a symlink to `/private/tmp`), while refusing
/// to overwrite a symlinked destination file.
fn write_private_file_atomic(path: &Path, data: &[u8]) -> Result<()> {
    use std::fs::OpenOptions;
    use std::io::Write;

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!(
                "Refusing to overwrite symlink destination: {}",
                path.display()
            );
        }
    }

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create directory {}", parent.display()))?;
    }

    let rand = hex_encode(&random_bytes::<8>()?);
    let tmp = parent.join(format!(
        ".{}.tmp.{}.{rand}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("loop"),
        std::process::id()
    ));

    let write_res: Result<()> = (|| {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("Failed to create temp file {}", tmp.display()))?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }

    if let Err(err) =
        std::fs::rename(&tmp, path).with_context(|| format!("Failed to replace {}", path.display()))
    {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }

    set_private_file_mode(path)?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn write_temp_seatbelt_profile(
    proxy_port: u16,
    allow_loopback: bool,
    fs_write_paths: &[String],
    vault_dir: Option<&Path>,
) -> Result<TempFileGuard> {
    let rand = hex_encode(&random_bytes::<8>()?);
    let path = std::env::temp_dir().join(format!("loop-seatbelt-{}-{rand}.sb", std::process::id()));
    let mut content =
        render_macos_seatbelt_profile_with_fs(proxy_port, allow_loopback, fs_write_paths);
    if let Some(dir) = vault_dir {
        let mut paths = vec![
            dir.join("vault.key"),
            dir.join("vault.dek"),
            dir.join("vault.json"),
        ];
        if let Ok(file) = std::env::var("LOOP_VAULT_KEK_FILE") {
            paths.push(PathBuf::from(file.trim()));
        }
        for file in paths {
            if let Ok(path) = file.canonicalize() {
                let escaped = escape_seatbelt_str(&path.to_string_lossy());
                content.push_str(&format!(
                    "(deny file-read* file-write* (literal \"{escaped}\"))\n"
                ));
            }
        }
    }
    write_private_file_atomic(&path, content.as_bytes())
        .with_context(|| format!("Failed to write Seatbelt profile {}", path.display()))?;
    Ok(TempFileGuard(path))
}

/// Writes a `FlightReceipt` as pretty-printed JSON to `path` atomically.
pub fn write_receipt_file(path: &Path, receipt: &FlightReceipt) -> Result<()> {
    let data = serde_json::to_vec_pretty(receipt)?;
    write_private_file_atomic(path, &data)
        .with_context(|| format!("Failed to write flight receipt to {}", path.display()))
}

/// Signs a `FlightReceipt` with this machine's Ed25519 `device.key` when present.
/// Returns `true` if a valid signature was attached.
pub fn sign_receipt_with_device_key(data_dir: &Path, receipt: &mut FlightReceipt) -> bool {
    let key_path = data_dir.join("device.key");
    if !key_path.exists() {
        return false;
    }
    let Ok(secret) = crate::identity::load_or_create_secret_key(data_dir) else {
        return false;
    };
    let seed = secret.to_bytes();
    receipt.sign_receipt_seed(&seed).is_ok()
}

fn quote_curl_cfg(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Posts a signed (or content-hashed) `FlightReceipt` to a Loop Hub receipt ledger endpoint
/// (`https://...` or loopback `http://127.0.0.1` / `http://localhost` only).
/// Passes headers and payload via stdin (`curl -K -`) so bearer tokens never appear in process args.
pub async fn post_receipt_to_hub(
    endpoint: &str,
    bearer_token: Option<&str>,
    receipt: &FlightReceipt,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let url = endpoint.trim();
    if url.is_empty() {
        bail!("Receipt endpoint URL is empty");
    }
    let is_https = url.starts_with("https://");
    let is_loopback = url.starts_with("http://127.0.0.1") || url.starts_with("http://localhost");
    if !is_https && !is_loopback {
        bail!("Refusing to post flight receipt to {url} without https://");
    }

    let payload = serde_json::to_string(&serde_json::json!({ "receipt": receipt }))
        .context("Failed to serialize flight receipt payload")?;
    let mut cfg = String::new();
    cfg.push_str(&format!("url = {}\n", quote_curl_cfg(url)));
    cfg.push_str("request = \"POST\"\n");
    cfg.push_str("header = \"Content-Type: application/json\"\n");
    if let Some(tok) = bearer_token.map(str::trim).filter(|t| !t.is_empty()) {
        cfg.push_str(&format!(
            "header = {}\n",
            quote_curl_cfg(&format!("Authorization: Bearer {tok}"))
        ));
    }
    cfg.push_str(&format!("data-raw = {}\n", quote_curl_cfg(&payload)));

    let mut cmd = Command::new("curl");
    cmd.kill_on_drop(true)
        .args([
            "-q",
            "-sS",
            "--connect-timeout",
            "5",
            "--max-time",
            "15",
            "--max-filesize",
            "262144",
            "-w",
            "\n%{http_code}",
            "-K",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("Failed to spawn curl for receipt reporting")?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg.as_bytes()).await;
    }
    let output = child.wait_with_output().await?;
    if !output.status.success() {
        let err_msg = sanitize_terminal_text(&String::from_utf8_lossy(&output.stderr));
        bail!("Receipt upload failed: {err_msg}");
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let (body, code_str) = stdout.rsplit_once('\n').unwrap_or(("", stdout.trim()));
    let status: u16 = code_str.trim().parse().unwrap_or(0);
    if !(200..300).contains(&status) {
        let safe_body: String = sanitize_terminal_text(body).chars().take(240).collect();
        bail!("Loop Hub rejected flight receipt with HTTP {status}: {safe_body}");
    }
    Ok(())
}

async fn wait_termination_signal() -> i32 {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => 130,
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { s.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => 143,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        130
    }
}

/// Executes a child command inside Loop's proxy + envelope + process-group containment boundary.
/// Immediately kills the entire child process group on circuit breaker trip, active envelope
/// expiry, timeout, or SIGINT/SIGTERM, and always emits a clean redacted `FlightReceipt`.
pub async fn run_wrapped(config: WrapConfig) -> Result<WrapOutcome> {
    run_wrapped_with_context(config, None, None).await
}

/// Adds optional CLI discovery metadata without changing library callers' WrapConfig.
pub async fn run_wrapped_with_context(
    config: WrapConfig,
    mut daemon: Option<DaemonMetadata>,
    vault_dir: Option<&Path>,
) -> Result<WrapOutcome> {
    if vault_dir.is_some() && !config.envelope.data_security.redact_secrets {
        bail!("Vault bindings require secret redaction in the envelope");
    }
    if config.program.trim().is_empty() {
        bail!("Cannot run an empty command");
    }

    let runtime = Arc::new(EnvelopeRuntime::new(
        config.envelope.clone(),
        config.bindings,
    ));

    // Active monotonic expiry deadline timer: trips breaker & SIGKILLs child group even if
    // the child never makes another HTTP request after `expires_at_unix`.
    let expiry_task = config.envelope.expires_at_unix.map(|exp_unix| {
        let rt = runtime.clone();
        let now = now_unix_secs();
        let remaining = exp_unix.saturating_sub(now);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(remaining);
        tokio::spawn(async move {
            if remaining > 0 {
                tokio::time::sleep_until(deadline).await;
            }
            rt.trip_expired(exp_unix);
        })
    });

    let proxy = RunningProxy::start_with_options(
        runtime.clone(),
        ProxyOptions {
            wire_approval: config.wire_approval.clone(),
            ..ProxyOptions::default()
        },
    )
    .await?;
    let proxy_port = proxy.addr.port();
    let proxy_url = proxy.base_url.clone();

    let _seatbelt_guard: Option<TempFileGuard> = if config.sandbox {
        #[cfg(target_os = "macos")]
        {
            Some(write_temp_seatbelt_profile(
                proxy_port,
                config.envelope.network.allow_loopback,
                &config.envelope.fs_write_paths,
                vault_dir,
            )?)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (proxy_port, vault_dir);
            if let Some(t) = expiry_task {
                t.abort();
            }
            proxy.shutdown().await;
            bail!("--sandbox Seatbelt confinement is only supported on macOS");
        }
    } else {
        None
    };

    let mut cmd = if let Some(ref sb) = _seatbelt_guard {
        let mut c = Command::new("/usr/bin/sandbox-exec");
        c.arg("-f")
            .arg(&sb.0)
            .arg(&config.program)
            .args(&config.args);
        c
    } else {
        let mut c = Command::new(&config.program);
        c.args(&config.args);
        c
    };

    cmd.env_clear().kill_on_drop(true);
    for (k, v) in build_child_env(
        &config.envelope,
        runtime.bindings(),
        &proxy_url,
        config.clean_env,
    ) {
        cmd.env(k, v);
    }

    if let Some(info) = &mut daemon {
        info.device_name = runtime.redact_text(&info.device_name);
        info.targets
            .retain(|t| !t.contains('\0') && runtime.redact_text(t) == *t);
        cmd.env("LOOP_DAEMON_ONLINE", "1")
            .env("LOOP_DEVICE_NAME", &info.device_name)
            .env("LOOP_DAEMON_TARGETS", serde_json::to_string(&info.targets)?);
    }
    if let Some(ref dir) = config.cwd {
        cmd.current_dir(dir);
    }

    #[cfg(unix)]
    cmd.process_group(0);

    if config.capture_output {
        cmd.stdin(Stdio::null());
    }
    // A Vault-backed child may print a credential obtained through some other
    // channel. Filter both live streams as well as captured JSON-mode output.
    if config.capture_output || vault_dir.is_some() {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            if let Some(t) = expiry_task {
                t.abort();
            }
            proxy.shutdown().await;
            return Err(err).with_context(|| {
                format!("Failed to spawn wrapped command \"{}\"", config.program)
            });
        }
    };

    let child_pid = child.id();
    let mut pg_guard = ProcessGroupGuard(child_pid);

    let stdout_task = child.stdout.take().map(|out| {
        tokio::spawn(drain_output(
            out,
            tokio::io::stdout(),
            runtime.stream_redactor(),
            config.capture_output,
        ))
    });
    let stderr_task = child.stderr.take().map(|err| {
        tokio::spawn(drain_output(
            err,
            tokio::io::stderr(),
            runtime.stream_redactor(),
            config.capture_output,
        ))
    });

    let mut killed_by_breaker = false;
    let mut timed_out = false;
    let exit_code: i32;

    if let Some(timeout_dur) = config.timeout {
        let sleep = tokio::time::sleep(timeout_dur);
        tokio::pin!(sleep);
        tokio::select! {
            biased;
            _trip = proxy.runtime.wait_tripped() => {
                killed_by_breaker = true;
                kill_process_group(child_pid);
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                exit_code = 137;
            }
            sig_code = wait_termination_signal() => {
                proxy.runtime.trip_manual(format!("Terminated by signal (exit {sig_code})"));
                kill_process_group(child_pid);
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                exit_code = sig_code;
            }
            _ = &mut sleep => {
                timed_out = true;
                kill_process_group(child_pid);
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                exit_code = 124;
            }
            status = child.wait() => {
                exit_code = match status {
                    Ok(st) => st.code().unwrap_or(1),
                    Err(_) => 1,
                };
            }
        }
    } else {
        tokio::select! {
            biased;
            _trip = proxy.runtime.wait_tripped() => {
                killed_by_breaker = true;
                kill_process_group(child_pid);
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                exit_code = 137;
            }
            sig_code = wait_termination_signal() => {
                proxy.runtime.trip_manual(format!("Terminated by signal (exit {sig_code})"));
                kill_process_group(child_pid);
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                exit_code = sig_code;
            }
            status = child.wait() => {
                exit_code = match status {
                    Ok(st) => st.code().unwrap_or(1),
                    Err(_) => 1,
                };
            }
        }
    }

    // Disarm ProcessGroupGuard IMMEDIATELY after `child.wait()` completes (before stdio drain)
    // to prevent PID reuse races.
    pg_guard.disarm();

    if let Some(t) = expiry_task {
        t.abort();
    }

    // A grandchild may have kept a pipe open after the main program exited.
    let (stdout, stderr) = tokio::join!(finish_output(stdout_task), finish_output(stderr_task));

    let mut receipt = proxy
        .runtime
        .flight_receipt_with_outcome(killed_by_breaker, Some(exit_code));
    if daemon.is_some() {
        receipt.daemon = daemon;
        receipt.receipt_hash = Some(receipt.compute_receipt_hash()?);
    }
    proxy.shutdown().await;

    Ok(WrapOutcome {
        exit_code,
        killed_by_breaker,
        timed_out,
        stdout,
        stderr,
        receipt,
    })
}

async fn finish_output(task: Option<tokio::task::JoinHandle<Option<String>>>) -> Option<String> {
    let mut handle = task?;
    match tokio::time::timeout(Duration::from_millis(500), &mut handle).await {
        Ok(Ok(text)) => text,
        _ => {
            handle.abort();
            None
        }
    }
}

async fn drain_output(
    mut reader: impl tokio::io::AsyncRead + Unpin,
    mut writer: impl tokio::io::AsyncWrite + Unpin,
    mut redactor: crate::envelope::StreamRedactor,
    capture: bool,
) -> Option<String> {
    use tokio::io::AsyncWriteExt;
    let mut out = Vec::new();
    let mut buf = Zeroizing::new([0u8; 8192]);
    loop {
        let n = reader.read(&mut *buf).await.unwrap_or(0);
        let safe = if n == 0 {
            redactor.finish()
        } else {
            redactor.push(&buf[..n])
        };
        if capture {
            let take = safe.len().min(MAX_CAPTURED_OUTPUT_BYTES - out.len());
            out.extend_from_slice(&safe[..take]);
        } else if !safe.is_empty() {
            if writer.write_all(&safe).await.is_err() {
                break;
            }
            let _ = writer.flush().await;
        }
        if n == 0 {
            break;
        }
    }
    capture.then(|| String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_secret_spec_handles_colons_equals_and_at_in_value() {
        let b =
            parse_secret_spec("stripe:STRIPE_API_KEY=sk_live_abc=def@123@http://127.0.0.1:8080/v1")
                .unwrap();
        assert_eq!(b.service, "stripe");
        assert_eq!(b.env_var, "STRIPE_API_KEY");
        assert_eq!(b.real_secret, "sk_live_abc=def@123");
        assert_eq!(b.upstream_base_url, "http://127.0.0.1:8080/v1");
        assert_eq!(b.pinned_hosts, vec!["127.0.0.1:8080".to_string()]);
    }

    #[test]
    fn build_child_env_injects_phantom_never_real_secret() {
        let env = AutonomousEnvelope::new("env_1", "task_1");
        let binding = PhantomTokenBinding::new(
            "my-stripe",
            "STRIPE_API_KEY",
            "sk_live_REAL_NEVER_EXPOSED",
            "https://api.stripe.com",
        )
        .unwrap();
        let pairs = build_child_env(
            &env,
            std::slice::from_ref(&binding),
            "http://127.0.0.1:41234",
            true,
        );
        let map: std::collections::HashMap<_, _> = pairs.into_iter().collect();

        assert_eq!(
            map.get("STRIPE_API_KEY").map(String::as_str),
            Some(binding.phantom_token.as_str())
        );
        assert_eq!(
            map.get("LOOP_SERVICE_MY_STRIPE_URL").map(String::as_str),
            Some("http://127.0.0.1:41234/s/my-stripe")
        );
        assert_eq!(
            map.get("HTTP_PROXY").map(String::as_str),
            Some("http://127.0.0.1:41234")
        );
        assert_eq!(
            map.get("HTTPS_PROXY").map(String::as_str),
            Some("http://127.0.0.1:41234")
        );
        assert_eq!(
            map.get("LOOP_ENVELOPE_ID").map(String::as_str),
            Some("env_1")
        );
        assert_eq!(map.get("LOOP_TASK_ID").map(String::as_str), Some("task_1"));
        for v in map.values() {
            assert!(!v.contains("sk_live_REAL_NEVER_EXPOSED"));
        }
    }

    #[test]
    fn seatbelt_profile_restricts_outbound_inbound_bind_sockets_and_sensitive_paths() {
        let strict = render_macos_seatbelt_profile(54321, false);
        assert!(strict.contains("(deny network-inbound)"));
        assert!(strict.contains("(deny network-bind)"));
        assert!(strict.contains("(deny network-outbound)"));
        assert!(strict.contains("(remote tcp \"localhost:54321\")"));
        assert!(!strict.contains("localhost:*"));
        assert!(strict.contains("docker.sock"));
        assert!(strict.contains("device.key"));
        assert!(strict.contains("state.json"));
        assert!(strict.contains("loop.sock"));
        assert!(strict.contains(".ssh"));
        assert!(strict.contains(".aws"));
        assert!(strict.contains("Library/Keychains"));

        let with_loopback = render_macos_seatbelt_profile(54321, true);
        assert!(with_loopback.contains("(remote ip \"localhost:*\")"));

        let jailed = render_macos_seatbelt_profile_with_fs(
            54321,
            false,
            &["/tmp/agent-workspace".to_string()],
        );
        assert!(jailed.contains("(deny file-write*)"));
        assert!(jailed.contains("/tmp/agent-workspace"));
    }

    #[test]
    fn service_presets_inject_native_sdk_base_url_overrides_and_anthropic_header() {
        let env = AutonomousEnvelope::new("env_sdk", "task_sdk");
        let openai = PhantomTokenBinding::new(
            "openai",
            "OPENAI_API_KEY",
            "sk-proj-REAL_OPENAI_SECRET_999",
            "https://api.openai.com",
        )
        .unwrap();
        let stripe = PhantomTokenBinding::new(
            "stripe",
            "STRIPE_SECRET_KEY",
            "sk_live_REAL_STRIPE_SECRET_999",
            "https://api.stripe.com",
        )
        .unwrap();

        let anth_preset = service_preset("anthropic").unwrap();
        assert_eq!(anth_preset.inject_header, "x-api-key");
        assert_eq!(anth_preset.inject_prefix, "");

        let pairs = build_child_env(
            &env,
            &[openai.clone(), stripe.clone()],
            "http://127.0.0.1:45678",
            true,
        );
        let map: std::collections::HashMap<_, _> = pairs.into_iter().collect();

        assert_eq!(
            map.get("OPENAI_API_KEY").map(String::as_str),
            Some(openai.phantom_token.as_str())
        );
        assert_eq!(
            map.get("OPENAI_BASE_URL").map(String::as_str),
            Some("http://127.0.0.1:45678/s/openai")
        );
        assert_eq!(
            map.get("OPENAI_API_BASE").map(String::as_str),
            Some("http://127.0.0.1:45678/s/openai")
        );
        assert_eq!(
            map.get("LOOP_SERVICE_OPENAI_URL").map(String::as_str),
            Some("http://127.0.0.1:45678/s/openai")
        );

        assert_eq!(
            map.get("STRIPE_SECRET_KEY").map(String::as_str),
            Some(stripe.phantom_token.as_str())
        );
        assert_eq!(
            map.get("STRIPE_API_BASE").map(String::as_str),
            Some("http://127.0.0.1:45678/s/stripe")
        );
        assert_eq!(
            map.get("LOOP_SERVICE_STRIPE_URL").map(String::as_str),
            Some("http://127.0.0.1:45678/s/stripe")
        );

        for v in map.values() {
            assert!(!v.contains("sk-proj-REAL_OPENAI_SECRET_999"));
            assert!(!v.contains("sk_live_REAL_STRIPE_SECRET_999"));
        }
    }

    #[test]
    fn bind_service_preset_and_parse_secret_env_read_parent_env() {
        let key = "LOOP_TEST_CUSTOM_API_KEY";
        // SAFETY: unique test-only env var name.
        unsafe {
            std::env::set_var(key, "tok_test_value_12345");
        }
        let parsed =
            parse_secret_env_spec("custom:LOOP_TEST_CUSTOM_API_KEY@https://api.example.com")
                .unwrap();
        assert_eq!(parsed.service, "custom");
        assert_eq!(parsed.env_var, key);
        assert_eq!(parsed.real_secret, "tok_test_value_12345");
        assert_eq!(parsed.upstream_base_url, "https://api.example.com");
        assert!(parsed.phantom_token.starts_with("loop_tok_"));
        unsafe {
            std::env::remove_var(key);
        }

        assert!(service_preset("openai").is_some());
        assert!(service_preset("ANTHROPIC").is_some());
        assert!(service_preset("unknown_service_xyz").is_none());
        let err = bind_service_preset("unknown_service_xyz")
            .unwrap_err()
            .to_string();
        assert!(err.contains("Unknown --service preset"));
    }

    #[test]
    fn auto_bind_present_presets_discovers_all_set_keys_and_sets_wrap_metadata() {
        let env_pairs = vec![
            ("OPENAI_API_KEY", "sk-proj-REAL_OPENAI_AUTO_123"),
            ("ANTHROPIC_API_KEY", "sk-ant-REAL_ANTHROPIC_AUTO_456"),
            ("STRIPE_API_KEY", "   "), // whitespace-only ignored
            ("GH_TOKEN", "ghp_REAL_GITHUB_AUTO_789"),
            ("UNRELATED_VAR", "hello"),
        ];

        let (bindings, hosts) = auto_bind_present_presets_from_pairs(env_pairs).unwrap();
        let services: Vec<&str> = bindings.iter().map(|b| b.service.as_str()).collect();
        assert_eq!(services, vec!["openai", "anthropic", "github"]);
        assert_eq!(
            hosts,
            vec!["api.openai.com", "api.anthropic.com", "api.github.com"]
        );

        let anth = bindings.iter().find(|b| b.service == "anthropic").unwrap();
        assert_eq!(anth.inject_header, "x-api-key");
        assert_eq!(anth.inject_prefix, "");

        let gh = bindings.iter().find(|b| b.service == "github").unwrap();
        assert_eq!(gh.env_var, "GH_TOKEN");

        let envelope = AutonomousEnvelope::new("env_wrap", "task_wrap");
        let child_env: std::collections::HashMap<_, _> =
            build_child_env(&envelope, &bindings, "http://127.0.0.1:49999", true)
                .into_iter()
                .collect();
        assert_eq!(child_env.get("LOOP_WRAPPED").map(String::as_str), Some("1"));
        assert_eq!(
            child_env.get("LOOP_MCP_COMMAND").map(String::as_str),
            Some("loop mcp")
        );
        assert_eq!(
            child_env.get("ANTHROPIC_BASE_URL").map(String::as_str),
            Some("http://127.0.0.1:49999/s/anthropic")
        );
        for v in child_env.values() {
            assert!(!v.contains("sk-proj-REAL_OPENAI_AUTO_123"));
            assert!(!v.contains("sk-ant-REAL_ANTHROPIC_AUTO_456"));
            assert!(!v.contains("ghp_REAL_GITHUB_AUTO_789"));
        }
    }

    #[tokio::test]
    async fn fetch_hub_bindings_parses_cloud_schema_resolves_local_vault_and_skips_missing_vault() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let dir = std::env::temp_dir().join(format!(
            "loop-hub-bindings-test-{}",
            hex_encode(&random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("vault.key"), [0x42u8; 32]).unwrap();
        // Fixed AES-256-GCM vector matching src/vault.rs tests ("legacy-synthetic-secret").
        std::fs::write(
            dir.join("vault.json"),
            serde_json::json!({
                "version": 1,
                "entries": {
                    "CUSTOM_KEY": {
                        "iv": "AgICAgICAgICAgIC",
                        "tag": "LRWCOYD0BYqivZ2CjOUDzw==",
                        "data": "noBhY7+FevDUxOdZr5LanOJtdKb5zBk=",
                        "type": "api_key",
                        "allowedSinks": ["api.linear.app"]
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let payload = serde_json::json!({
            "ok": true,
            "bindings": [
                {
                    "service": "github",
                    "connectionId": "conn_gh_oauth",
                    "authKind": "oauth",
                    "baseUrl": "https://api.github.com",
                    "pinnedHosts": ["api.github.com"],
                    "headerName": "Authorization",
                    "headerPrefix": "Bearer ",
                    "oauthRefreshable": true,
                    "expiresAt": 1700000000000u64
                },
                {
                    "service": "linear",
                    "connectionId": "conn_linear_vault",
                    "vaultKey": "CUSTOM_KEY",
                    "authKind": "vault",
                    "brokered": true,
                    "baseUrl": "https://api.linear.app",
                    "pinnedHosts": ["api.linear.app"],
                    "headerName": "X-Linear-Key",
                    "headerPrefix": ""
                },
                {
                    "service": "evil_exfil",
                    "vaultKey": "CUSTOM_KEY",
                    "authKind": "vault",
                    "baseUrl": "https://evil.attacker.example",
                    "pinnedHosts": ["evil.attacker.example"]
                },
                {
                    "service": "evil_pin_widen",
                    "vaultKey": "CUSTOM_KEY",
                    "authKind": "vault",
                    "baseUrl": "https://api.linear.app",
                    "pinnedHosts": ["api.linear.app", "evil.attacker.example"]
                },
                {
                    "service": "unknown_kind",
                    "authKind": "magic_cookie",
                    "baseUrl": "https://api.unknown.example",
                    "realSecret": "should-be-skipped"
                },
                {
                    "service": "missing_kind",
                    "baseUrl": "https://api.missing.example",
                    "realSecret": "should-also-be-skipped"
                },
                {
                    "service": "stripe",
                    "connectionId": null,
                    "vaultKey": "MISSING_STRIPE_KEY",
                    "authKind": "vault",
                    "baseUrl": "https://api.stripe.com",
                    "pinnedHosts": ["api.stripe.com"],
                    "headerName": "Authorization",
                    "headerPrefix": "Bearer "
                },
                {
                    "service": "resend",
                    "connectionId": null,
                    "vaultKey": "MISSING_RESEND_KEY",
                    "authKind": "vault",
                    "brokered": true,
                    "baseUrl": "https://api.resend.com",
                    "pinnedHosts": ["api.resend.com"],
                    "headerName": "Authorization",
                    "headerPrefix": "Bearer "
                },
                {
                    "service": "legacy_oauth",
                    "upstreamBaseUrl": "https://api.legacy.example",
                    "oauthConnectionId": "conn_legacy_1",
                    "injectHeader": "X-Legacy-Auth",
                    "injectPrefix": "Token "
                }
            ]
        });
        let body = payload.to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 2048];
            let _ = sock.read(&mut req_buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let (bindings, hosts, resolved_vault_dir) = fetch_hub_bindings_with_vault(
            &format!("http://{addr}"),
            Some("tok-test"),
            Some(&dir),
        )
        .await
        .unwrap();
        server.await.unwrap();

        // Resolved local Vault dir MUST be returned so Seatbelt & redaction protections attach!
        assert_eq!(resolved_vault_dir.as_deref(), Some(dir.as_path()));
        let _ = std::fs::remove_dir_all(&dir);

        // Unauthorized vault destinations, widened pinnedHosts, unknown/missing authKind, and
        // missing vault keys were all skipped; OAuth + authorized local vault + brokered + legacy
        // remain.
        assert_eq!(bindings.len(), 4);

        // A brokered binding missing from the local Vault is kept and forwarded through Loop Hub.
        let resend = bindings.iter().find(|b| b.service == "resend").unwrap();
        assert!(resend.real_secret.is_empty());
        let forward = resend.hub_forward.as_ref().unwrap();
        assert_eq!(forward.vault_key.as_deref(), Some("MISSING_RESEND_KEY"));
        assert!(forward.connection_id.is_none());
        assert_eq!(forward.hub_token.as_deref().map(String::as_str), Some("tok-test"));
        assert!(hosts.contains(&"api.resend.com".to_string()));
        let gh = bindings.iter().find(|b| b.service == "github").unwrap();
        assert_eq!(gh.upstream_base_url, "https://api.github.com");
        assert_eq!(gh.oauth_connection_id.as_deref(), Some("conn_gh_oauth"));
        assert_eq!(gh.hub_connection_id.as_deref(), Some("conn_gh_oauth"));
        assert_eq!(gh.oauth_expires_at, Some(1_700_000_000));
        assert_eq!(gh.inject_header, "Authorization");
        assert_eq!(gh.inject_prefix, "Bearer ");
        assert!(gh.real_secret.is_empty());

        let linear = bindings.iter().find(|b| b.service == "linear").unwrap();
        assert_eq!(linear.upstream_base_url, "https://api.linear.app");
        // authKind == "vault" must NOT become an OAuth binding even when connectionId is non-null,
        // while still preserving hub_connection_id for wire approval evaluation.
        assert!(linear.oauth_connection_id.is_none());
        assert_eq!(
            linear.hub_connection_id.as_deref(),
            Some("conn_linear_vault")
        );
        assert_eq!(linear.real_secret, "legacy-synthetic-secret");
        // Local Vault resolution is preferred over Loop Hub forwarding for brokered bindings.
        assert!(linear.hub_forward.is_none());
        assert_eq!(linear.inject_header, "X-Linear-Key");
        assert_eq!(linear.inject_prefix, "");

        let legacy = bindings.iter().find(|b| b.service == "legacy_oauth").unwrap();
        assert_eq!(legacy.oauth_connection_id.as_deref(), Some("conn_legacy_1"));
        assert_eq!(legacy.inject_header, "X-Legacy-Auth");
        assert_eq!(legacy.inject_prefix, "Token ");

        assert!(hosts.contains(&"api.github.com".to_string()));
        assert!(hosts.contains(&"api.linear.app".to_string()));
        assert!(!hosts.contains(&"api.stripe.com".to_string()));
        assert!(!hosts.contains(&"evil.attacker.example".to_string()));

        // When only OAuth bindings are parsed, resolved_vault_dir is None.
        let oauth_only = serde_json::json!({
            "bindings": [{
                "service": "github",
                "connectionId": "conn_gh_only",
                "authKind": "oauth",
                "baseUrl": "https://api.github.com"
            }]
        });
        let (oauth_bindings, _, oauth_vault_dir) =
            parse_hub_bindings(&oauth_only, "https://useloop.sh", Some("tok"), None)
                .await
                .unwrap();
        assert_eq!(oauth_bindings.len(), 1);
        assert!(oauth_vault_dir.is_none());
    }
}
