// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// 3-Axis Autonomous Envelope, Ed25519 Signing/Verification, Strict Cloud<->Rust Parsing,
// Phantom Tokens (zeroized + scheme/port-pinned), Monotonic Sub-Agent Attenuation with
// Atomic Fan-Out Budget Split, Aho-Corasick DLP & Streaming Redaction, Capital Ceilings,
// Reputation Risk Gates, LLM Token Metering, and Live Circuit-Breaker Enforcement.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use zeroize::{Zeroize, Zeroizing};

use crate::identity::{hex_encode, now_unix_secs, random_bytes, sha256_hex};

pub const REDACTED_PLACEHOLDER: &str = "[REDACTED:loop_vault]";
pub const PHANTOM_TOKEN_PREFIX: &str = "loop_tok_";
pub const ENVELOPE_SIGNATURE_DOMAIN: &str = "loop/vnext/envelope/v1:";
pub const RECEIPT_SIGNATURE_DOMAIN: &str = "loop/vnext/receipt/v1:";
pub const MAX_ATTENUATION_DEPTH: u32 = 8;
pub const MAX_AUDIT_EVENTS: usize = 10_000;
const VELOCITY_WINDOW: Duration = Duration::from_secs(60);

fn default_true() -> bool {
    true
}

fn default_allowed_methods() -> Vec<String> {
    vec![
        "GET".into(),
        "HEAD".into(),
        "OPTIONS".into(),
        "POST".into(),
        "PUT".into(),
        "PATCH".into(),
    ]
}

fn default_max_rpm() -> u32 {
    120
}

fn default_max_consecutive_errors() -> u32 {
    10
}

fn default_max_exfiltration_attempts() -> u32 {
    1
}

fn default_thrash_max_repeats() -> u32 {
    10
}

/// Capital axis: spend ceilings in integer cents (zero-cost-first by default).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapitalLimits {
    /// Total cumulative budget ceiling in cents (default: 0).
    #[serde(default)]
    pub max_budget_cents: u64,
    /// Maximum cost allowed for a single transaction in cents (default: 0).
    #[serde(default)]
    pub max_single_tx_cents: u64,
    /// Runtime-tracked cumulative spend in cents.
    #[serde(default)]
    pub spent_cents: u64,
    /// When true, mutating requests to paid payment endpoints with unknown cost (`0`) are denied 402.
    #[serde(default)]
    pub fail_closed_on_unknown_cost: bool,
}

/// Network axis: host allowlist, HTTP method allowlist, path denylist, loopback gate.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkPolicy {
    /// Allowed destination hosts: exact host (`api.stripe.com`), wildcard (`*.example.com`), or `*`.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// Allowed HTTP methods (case-insensitive, stored uppercase).
    #[serde(default = "default_allowed_methods")]
    pub allowed_methods: Vec<String>,
    /// Path prefixes that are always denied (fail-closed, evaluated after path normalization).
    #[serde(default)]
    pub denied_path_prefixes: Vec<String>,
    /// Whether loopback destinations (`127.0.0.1`, `localhost`, `::1`) are permitted.
    #[serde(default)]
    pub allow_loopback: bool,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            allowed_methods: default_allowed_methods(),
            denied_path_prefixes: Vec::new(),
            allow_loopback: false,
        }
    }
}

impl NetworkPolicy {
    /// Returns a read-only network policy (`GET`, `HEAD`).
    pub fn read_only() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            allowed_methods: vec!["GET".into(), "HEAD".into()],
            denied_path_prefixes: Vec::new(),
            allow_loopback: false,
        }
    }
}

/// Data-security axis: DLP taint markers, trusted DLP destinations, and response redaction.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DataSecurityPolicy {
    /// Substrings/markers that must NEVER be transmitted to non-trusted hosts.
    #[serde(default)]
    pub dlp_block_patterns: Vec<String>,
    /// Hosts allowed to receive payloads containing `dlp_block_patterns`.
    #[serde(default)]
    pub trusted_dlp_hosts: Vec<String>,
    /// Scrub all real secret values from upstream responses, logs, and receipts (default: true).
    #[serde(default = "default_true")]
    pub redact_secrets: bool,
}

impl Default for DataSecurityPolicy {
    fn default() -> Self {
        Self {
            dlp_block_patterns: Vec::new(),
            trusted_dlp_hosts: Vec::new(),
            redact_secrets: true,
        }
    }
}

/// Reputation-risk axis: high-impact external/destructive action gates (all fail-closed).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReputationRiskPolicy {
    #[serde(default)]
    pub allow_external_comms: bool,
    #[serde(default)]
    pub allow_public_publish: bool,
    #[serde(default)]
    pub allow_destructive_writes: bool,
    /// When true, destructive requests pause for an out-of-process wire approval instead of
    /// being denied immediately. This is deliberately false by default for compatibility.
    #[serde(default)]
    pub require_approval_for_destructive: bool,
}

/// Circuit breaker thresholds for velocity, upstream failures, 4xx thrashing, and exfiltration attempts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    /// Maximum requests allowed within a sliding 60-second window.
    #[serde(default = "default_max_rpm")]
    pub max_requests_per_minute: u32,
    /// Maximum consecutive upstream 5xx or transport errors before tripping.
    #[serde(default = "default_max_consecutive_errors")]
    pub max_consecutive_errors: u32,
    /// Maximum phantom token exfiltration attempts before tripping (default: 1 — immediate trip).
    #[serde(default = "default_max_exfiltration_attempts")]
    pub max_exfiltration_attempts: u32,
    /// Maximum consecutive identical upstream 4xx responses (status + host + path) before tripping.
    /// Set to 0 to disable 4xx thrash detection.
    #[serde(default = "default_thrash_max_repeats")]
    pub thrash_max_repeats: u32,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            max_requests_per_minute: default_max_rpm(),
            max_consecutive_errors: default_max_consecutive_errors(),
            max_exfiltration_attempts: default_max_exfiltration_attempts(),
            thrash_max_repeats: default_thrash_max_repeats(),
        }
    }
}

/// 3-Axis Autonomous Envelope governing capital, network/data security, reputation risk,
/// filesystem write jailing, cryptographic signing, and circuit breakers for an agent task.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutonomousEnvelope {
    pub id: String,
    pub task_id: String,
    #[serde(default)]
    pub parent_envelope_id: Option<String>,
    #[serde(default)]
    pub expires_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<u32>,
    #[serde(default)]
    pub attenuation_depth: u32,
    #[serde(default)]
    pub revocation_epoch: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fs_write_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(default)]
    pub capital: CapitalLimits,
    #[serde(default)]
    pub network: NetworkPolicy,
    #[serde(default)]
    pub data_security: DataSecurityPolicy,
    #[serde(default)]
    pub reputation_risk: ReputationRiskPolicy,
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerConfig,
}

impl Default for AutonomousEnvelope {
    fn default() -> Self {
        Self {
            id: generate_envelope_id().unwrap_or_else(|_| "env_local".into()),
            task_id: generate_task_id().unwrap_or_else(|_| "task_local".into()),
            parent_envelope_id: None,
            expires_at_unix: None,
            schema_version: None,
            attenuation_depth: 0,
            revocation_epoch: 0,
            fs_write_paths: Vec::new(),
            signer_public_key: None,
            signature: None,
            capital: CapitalLimits::default(),
            network: NetworkPolicy::default(),
            data_security: DataSecurityPolicy::default(),
            reputation_risk: ReputationRiskPolicy::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
        }
    }
}

impl AutonomousEnvelope {
    /// Creates a new fail-closed envelope (0 budget, no allowed hosts, redaction on).
    pub fn new(id: impl Into<String>, task_id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            task_id: task_id.into(),
            ..Self::default()
        }
    }

    /// Computes domain-separated canonical signing bytes:
    /// `loop/vnext/envelope/v1:` + recursively key-sorted compact JSON without `"signature"`.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>> {
        let mut val =
            serde_json::to_value(self).context("Failed to serialize envelope for signing")?;
        if let Value::Object(ref mut map) = val {
            map.remove("signature");
        }
        let canonical = canonicalize_json_value(val);
        let json_bytes = serde_json::to_vec(&canonical)?;
        let mut payload = Vec::with_capacity(ENVELOPE_SIGNATURE_DOMAIN.len() + json_bytes.len());
        payload.extend_from_slice(ENVELOPE_SIGNATURE_DOMAIN.as_bytes());
        payload.extend_from_slice(&json_bytes);
        Ok(payload)
    }

    /// Signs this envelope in-place with a PKCS#8-encoded Ed25519 private key.
    /// Sets `signer_public_key` (hex) and `signature` (hex) over `canonical_signing_bytes()`.
    pub fn sign_envelope(&mut self, pkcs8_key: &[u8]) -> Result<()> {
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8_key)
            .or_else(|_| Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8_key))
            .map_err(|e| anyhow!("Invalid Ed25519 PKCS#8 private key: {e}"))?;
        self.signer_public_key = Some(hex_encode(keypair.public_key().as_ref()));
        self.signature = None;
        let payload = self.canonical_signing_bytes()?;
        let sig = keypair.sign(&payload);
        self.signature = Some(hex_encode(sig.as_ref()));
        Ok(())
    }

    /// Verifies this envelope's Ed25519 `signature` against `signer_public_key`.
    /// Fails closed if either field is missing, malformed, or the payload was tampered with.
    pub fn verify_envelope_signature(&self) -> Result<()> {
        let pk_str = self
            .signer_public_key
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("Envelope missing signer_public_key"))?;
        let sig_str = self
            .signature
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("Envelope missing signature"))?;

        let pk_bytes = decode_fixed_key_or_sig(pk_str, 32)
            .context("Invalid signer_public_key (expected 32-byte hex or base64)")?;
        let sig_bytes = decode_fixed_key_or_sig(sig_str, 64)
            .context("Invalid signature (expected 64-byte hex or base64)")?;

        let payload = self.canonical_signing_bytes()?;
        let verifier = UnparsedPublicKey::new(&ED25519, &pk_bytes);
        verifier
            .verify(&payload, &sig_bytes)
            .map_err(|_| anyhow!("Envelope Ed25519 signature verification failed"))?;
        Ok(())
    }

    /// Strict canonical Cloud JS (`camelCase`) <-> Rust (`snake_case`) envelope parser.
    ///
    /// Fails closed on ANY unrecognized field at any nesting level so schema drift or typos
    /// can NEVER silently drop expiry, budget ceilings, denied paths, or DLP patterns.
    pub fn from_json_strict(raw: &str) -> Result<Self> {
        let root: Value = serde_json::from_str(raw).context("Invalid envelope JSON")?;
        let obj = root
            .as_object()
            .ok_or_else(|| anyhow!("Envelope JSON must be an object"))?;

        let mut env = AutonomousEnvelope::default();
        let mut saw_id = false;
        let mut saw_task_id = false;
        let mut expires_unix: Option<u64> = None;
        let mut expires_ms: Option<u64> = None;
        let mut explicit_network_methods = false;
        let mut explicit_ds_methods: Option<Vec<String>> = None;

        for (k, v) in obj {
            match k.as_str() {
                "id" => {
                    env.id = expect_string(v, "id")?;
                    saw_id = true;
                }
                "task_id" | "taskId" => {
                    env.task_id = expect_string(v, k)?;
                    saw_task_id = true;
                }
                "parent_envelope_id" | "parentEnvelopeId" => {
                    env.parent_envelope_id = expect_opt_string(v, k)?;
                }
                "created_at_ms" | "createdAtMs" | "created_at_unix" | "createdAtUnix" => {
                    let _ = expect_opt_u64(v, k)?;
                }
                "expires_at_unix" | "expiresAtUnix" => {
                    expires_unix = expect_opt_u64(v, k)?;
                }
                "expires_at_ms" | "expiresAtMs" => {
                    expires_ms = expect_opt_u64(v, k)?;
                }
                "schema_version" | "schemaVersion" => {
                    env.schema_version = expect_opt_u32(v, k)?;
                }
                "attenuation_depth" | "attenuationDepth" => {
                    env.attenuation_depth = expect_u32(v, k)?;
                }
                "revocation_epoch" | "revocationEpoch" => {
                    env.revocation_epoch = expect_u64(v, k)?;
                }
                "fs_write_paths" | "fsWritePaths" => {
                    env.fs_write_paths = expect_string_vec(v, k)?;
                }
                "signer_public_key" | "signerPublicKey" => {
                    env.signer_public_key = expect_opt_string(v, k)?;
                }
                "signature" => {
                    env.signature = expect_opt_string(v, k)?;
                }
                "capital" => {
                    let cap_obj = expect_object(v, "capital")?;
                    for (ck, cv) in cap_obj {
                        match ck.as_str() {
                            "max_budget_cents" | "maxBudgetCents" => {
                                env.capital.max_budget_cents =
                                    expect_u64(cv, "capital.max_budget_cents")?;
                            }
                            "max_single_tx_cents" | "maxSingleTxCents" => {
                                env.capital.max_single_tx_cents =
                                    expect_u64(cv, "capital.max_single_tx_cents")?;
                            }
                            "spent_cents" | "spentCents" => {
                                env.capital.spent_cents = expect_u64(cv, "capital.spent_cents")?;
                            }
                            "fail_closed_on_unknown_cost" | "failClosedOnUnknownCost" => {
                                env.capital.fail_closed_on_unknown_cost =
                                    expect_bool(cv, "capital.fail_closed_on_unknown_cost")?;
                            }
                            // Cloud JS EV-engine metadata fields (validated for type safety)
                            "max_probe_cents" | "maxProbeCents" => {
                                let _ = expect_u64(cv, ck)?;
                            }
                            "default_hurdle_multiple"
                            | "defaultHurdleMultiple"
                            | "asymmetric_target_multiple"
                            | "asymmetricTargetMultiple"
                            | "auto_compound_ratio"
                            | "autoCompoundRatio" => {
                                if !cv.is_number() {
                                    bail!("Invalid number for capital.{ck}");
                                }
                            }
                            "currency" => {
                                let _ = expect_string(cv, "capital.currency")?;
                            }
                            unknown => {
                                bail!("Unknown envelope field: capital.{unknown}");
                            }
                        }
                    }
                }
                "network" => {
                    let net_obj = expect_object(v, "network")?;
                    for (nk, nv) in net_obj {
                        match nk.as_str() {
                            "allowed_hosts" | "allowedHosts" => {
                                env.network.allowed_hosts.extend(expect_string_vec(nv, nk)?);
                            }
                            "allowed_methods" | "allowedMethods" => {
                                env.network.allowed_methods = expect_string_vec(nv, nk)?
                                    .into_iter()
                                    .map(|m| m.trim().to_ascii_uppercase())
                                    .collect();
                                explicit_network_methods = true;
                            }
                            "denied_path_prefixes" | "deniedPathPrefixes" => {
                                env.network
                                    .denied_path_prefixes
                                    .extend(expect_string_vec(nv, nk)?);
                            }
                            "allow_loopback" | "allowLoopback" => {
                                env.network.allow_loopback = expect_bool(nv, nk)?;
                            }
                            unknown => {
                                bail!("Unknown envelope field: network.{unknown}");
                            }
                        }
                    }
                }
                "data_security" | "dataSecurity" => {
                    let ds_obj = expect_object(v, k)?;
                    for (dk, dv) in ds_obj {
                        match dk.as_str() {
                            "dlp_block_patterns" | "dlpBlockPatterns" => {
                                env.data_security.dlp_block_patterns = expect_string_vec(dv, dk)?;
                            }
                            "trusted_dlp_hosts" | "trustedDlpHosts" => {
                                env.data_security.trusted_dlp_hosts = expect_string_vec(dv, dk)?;
                            }
                            "redact_secrets" | "redactSecrets" => {
                                env.data_security.redact_secrets = expect_bool(dv, dk)?;
                            }
                            // Cloud JS nests network controls inside `dataSecurity`
                            "allowed_hosts" | "allowedHosts" => {
                                env.network.allowed_hosts.extend(expect_string_vec(dv, dk)?);
                            }
                            "allowed_methods" | "allowedMethods" => {
                                explicit_ds_methods = Some(
                                    expect_string_vec(dv, dk)?
                                        .into_iter()
                                        .map(|m| m.trim().to_ascii_uppercase())
                                        .collect(),
                                );
                            }
                            "denied_path_prefixes" | "deniedPathPrefixes" => {
                                env.network
                                    .denied_path_prefixes
                                    .extend(expect_string_vec(dv, dk)?);
                            }
                            "allow_loopback" | "allowLoopback" => {
                                if expect_bool(dv, dk)? {
                                    env.network.allow_loopback = true;
                                }
                            }
                            unknown => {
                                bail!("Unknown envelope field: {k}.{unknown}");
                            }
                        }
                    }
                }
                "reputation_risk" | "reputationRisk" => {
                    let rr_obj = expect_object(v, k)?;
                    for (rk, rv) in rr_obj {
                        match rk.as_str() {
                            "allow_external_comms" | "allowExternalComms" => {
                                env.reputation_risk.allow_external_comms = expect_bool(rv, rk)?;
                            }
                            "allow_public_publish" | "allowPublicPublish" => {
                                env.reputation_risk.allow_public_publish = expect_bool(rv, rk)?;
                            }
                            "allow_destructive_writes" | "allowDestructiveWrites" => {
                                env.reputation_risk.allow_destructive_writes = expect_bool(rv, rk)?;
                            }
                            "require_approval_for_destructive"
                            | "requireApprovalForDestructive" => {
                                env.reputation_risk.require_approval_for_destructive =
                                    expect_bool(rv, rk)?;
                            }
                            "regulated_domains_denied" | "regulatedDomainsDenied" => {
                                let _ = expect_bool(rv, rk)?;
                            }
                            unknown => {
                                bail!("Unknown envelope field: {k}.{unknown}");
                            }
                        }
                    }
                }
                "circuit_breaker" | "circuitBreaker" => {
                    let cb_obj = expect_object(v, k)?;
                    for (ck, cv) in cb_obj {
                        match ck.as_str() {
                            "max_requests_per_minute" | "maxRequestsPerMinute" => {
                                env.circuit_breaker.max_requests_per_minute = expect_u32(cv, ck)?;
                            }
                            "max_consecutive_errors" | "maxConsecutiveErrors" => {
                                env.circuit_breaker.max_consecutive_errors = expect_u32(cv, ck)?;
                            }
                            "max_exfiltration_attempts" | "maxExfiltrationAttempts" => {
                                env.circuit_breaker.max_exfiltration_attempts = expect_u32(cv, ck)?;
                            }
                            "thrash_max_repeats" | "thrashMaxRepeats" => {
                                env.circuit_breaker.thrash_max_repeats = expect_u32(cv, ck)?;
                            }
                            // Cloud JS EV-engine breaker metadata
                            "max_consecutive_losses"
                            | "maxConsecutiveLosses"
                            | "max_spend_velocity_cents_per_hour"
                            | "maxSpendVelocityCentsPerHour" => {
                                let _ = expect_u64(cv, ck)?;
                            }
                            unknown => {
                                bail!("Unknown envelope field: {k}.{unknown}");
                            }
                        }
                    }
                }
                unknown => {
                    bail!("Unknown top-level envelope field: \"{unknown}\"");
                }
            }
        }

        if let Some(ds_methods) = explicit_ds_methods {
            if explicit_network_methods {
                // Fail-closed intersection when both `network.allowed_methods` and `dataSecurity.allowedMethods` appear.
                env.network
                    .allowed_methods
                    .retain(|m| ds_methods.iter().any(|dm| dm.eq_ignore_ascii_case(m)));
            } else {
                env.network.allowed_methods = ds_methods;
            }
        }

        if let (Some(u), Some(ms)) = (expires_unix, expires_ms) {
            let ms_secs = ms / 1000;
            // Always take the stricter (earlier) expiry if both are given, or reject mismatch > 1s.
            if u.abs_diff(ms_secs) > 1 {
                bail!("Conflicting expires_at_unix ({u}) and expiresAtMs ({ms})");
            }
            env.expires_at_unix = Some(u.min(ms_secs));
        } else if let Some(u) = expires_unix {
            env.expires_at_unix = Some(u);
        } else if let Some(ms) = expires_ms {
            env.expires_at_unix = Some(ms / 1000);
        }

        if !saw_id && env.id.is_empty() {
            env.id = generate_envelope_id().unwrap_or_else(|_| "env_local".into());
        }
        if !saw_task_id && env.task_id.is_empty() {
            env.task_id = generate_task_id().unwrap_or_else(|_| "task_local".into());
        }

        if env.attenuation_depth > MAX_ATTENUATION_DEPTH {
            bail!(
                "Invalid envelope attenuation_depth ({}) exceeds maximum ({MAX_ATTENUATION_DEPTH})",
                env.attenuation_depth
            );
        }

        Ok(env)
    }

    /// Monotonic Sub-Agent Attenuation: mathematically enforces `child ⊆ self` across
    /// all 3 axes (capital, network/data security, reputation risk), expiry, attenuation depth,
    /// FS write paths, and circuit breakers.
    /// Fails closed with a descriptive error if any field attempts to widen authority.
    pub fn attenuate(&self, child: &AutonomousEnvelope) -> Result<AutonomousEnvelope> {
        // 0. Attenuation depth cap
        let next_depth = self.attenuation_depth.saturating_add(1);
        if next_depth > MAX_ATTENUATION_DEPTH {
            bail!(
                "Attenuation denied: maximum attenuation depth ({MAX_ATTENUATION_DEPTH}) exceeded"
            );
        }

        // 1. Capital axis
        let parent_remaining = self
            .capital
            .max_budget_cents
            .saturating_sub(self.capital.spent_cents);
        if child.capital.max_budget_cents > self.capital.max_budget_cents {
            bail!(
                "Attenuation denied: child max_budget_cents ({}) exceeds parent max_budget_cents ({})",
                child.capital.max_budget_cents,
                self.capital.max_budget_cents
            );
        }
        if child.capital.max_budget_cents > parent_remaining {
            bail!(
                "Attenuation denied: child max_budget_cents ({}) exceeds parent remaining budget ({})",
                child.capital.max_budget_cents,
                parent_remaining
            );
        }
        if child.capital.max_single_tx_cents > self.capital.max_single_tx_cents {
            bail!(
                "Attenuation denied: child max_single_tx_cents ({}) exceeds parent max_single_tx_cents ({})",
                child.capital.max_single_tx_cents,
                self.capital.max_single_tx_cents
            );
        }
        if self.capital.fail_closed_on_unknown_cost && !child.capital.fail_closed_on_unknown_cost {
            bail!(
                "Attenuation denied: child cannot disable fail_closed_on_unknown_cost when parent requires it"
            );
        }

        // 2. Expiry monotonicity
        if let Some(parent_exp) = self.expires_at_unix {
            match child.expires_at_unix {
                None => {
                    bail!("Attenuation denied: child cannot remove parent expiry ({parent_exp})");
                }
                Some(child_exp) if child_exp > parent_exp => {
                    bail!(
                        "Attenuation denied: child expires_at_unix ({child_exp}) exceeds parent ({parent_exp})"
                    );
                }
                Some(_) => {}
            }
        }

        // 3. Network axis
        if child.network.allow_loopback && !self.network.allow_loopback {
            bail!(
                "Attenuation denied: child cannot enable allow_loopback when parent disallows it"
            );
        }

        for ch in &child.network.allowed_hosts {
            let norm_ch = normalize_host(ch);
            if norm_ch.is_empty() {
                bail!("Attenuation denied: empty host pattern in child allowed_hosts");
            }
            let permitted_by_list = self
                .network
                .allowed_hosts
                .iter()
                .any(|ph| host_pattern_subsumed_by(ch, ph));
            let permitted_by_loopback =
                self.network.allow_loopback && !norm_ch.contains('*') && is_loopback_host(&norm_ch);
            if !permitted_by_list && !permitted_by_loopback {
                bail!(
                    "Attenuation denied: child allowed host \"{ch}\" is not permitted by parent allowed_hosts"
                );
            }
        }

        for cm in &child.network.allowed_methods {
            let upper = cm.trim().to_ascii_uppercase();
            if upper.is_empty() {
                bail!("Attenuation denied: empty HTTP method in child allowed_methods");
            }
            if !self
                .network
                .allowed_methods
                .iter()
                .any(|pm| pm.trim().eq_ignore_ascii_case(&upper))
            {
                bail!(
                    "Attenuation denied: child HTTP method \"{upper}\" is not permitted by parent allowed_methods"
                );
            }
        }

        for p_denied in &self.network.denied_path_prefixes {
            let p_norm = normalize_path_prefix(p_denied);
            if p_norm.is_empty() {
                continue;
            }
            let retained = child.network.denied_path_prefixes.iter().any(|c_denied| {
                let c_norm = normalize_path_prefix(c_denied);
                !c_norm.is_empty() && path_matches_prefix(&p_norm, &c_norm)
            });
            if !retained {
                bail!("Attenuation denied: child dropped parent denied_path_prefix \"{p_denied}\"");
            }
        }

        // 4. Data security axis
        for p_pat in &self.data_security.dlp_block_patterns {
            if p_pat.is_empty() {
                continue;
            }
            if !child
                .data_security
                .dlp_block_patterns
                .iter()
                .any(|c_pat| c_pat == p_pat)
            {
                bail!("Attenuation denied: child dropped a required parent dlp_block_pattern");
            }
        }

        for c_trusted in &child.data_security.trusted_dlp_hosts {
            let norm = normalize_host(c_trusted);
            if norm.is_empty()
                || !self
                    .data_security
                    .trusted_dlp_hosts
                    .iter()
                    .any(|p_trusted| host_pattern_subsumed_by(c_trusted, p_trusted))
            {
                bail!(
                    "Attenuation denied: child trusted_dlp_host \"{c_trusted}\" widens parent trusted_dlp_hosts"
                );
            }
        }

        if self.data_security.redact_secrets && !child.data_security.redact_secrets {
            bail!(
                "Attenuation denied: child cannot disable redact_secrets when parent requires it"
            );
        }

        // 5. Reputation risk axis
        if child.reputation_risk.allow_external_comms && !self.reputation_risk.allow_external_comms
        {
            bail!(
                "Attenuation denied: child cannot enable allow_external_comms when parent disallows it"
            );
        }
        if child.reputation_risk.allow_public_publish && !self.reputation_risk.allow_public_publish
        {
            bail!(
                "Attenuation denied: child cannot enable allow_public_publish when parent disallows it"
            );
        }
        if child.reputation_risk.allow_destructive_writes
            && !self.reputation_risk.allow_destructive_writes
        {
            bail!(
                "Attenuation denied: child cannot enable allow_destructive_writes when parent disallows it"
            );
        }
        if child.reputation_risk.require_approval_for_destructive
            && !self.reputation_risk.require_approval_for_destructive
            && !self.reputation_risk.allow_destructive_writes
        {
            bail!(
                "Attenuation denied: child cannot add destructive approval authority when parent denies destructive writes"
            );
        }

        // 6. Filesystem write path containment (if parent is jailed, child must stay inside parent)
        if !self.fs_write_paths.is_empty() {
            if child.fs_write_paths.is_empty() {
                bail!("Attenuation denied: child cannot remove parent fs_write_paths jail");
            }
            for c_path in &child.fs_write_paths {
                let c_norm = normalize_http_path(c_path);
                let ok = self
                    .fs_write_paths
                    .iter()
                    .any(|p_path| path_matches_prefix(&c_norm, p_path));
                if !ok {
                    bail!(
                        "Attenuation denied: child fs_write_path \"{c_path}\" is outside parent fs_write_paths"
                    );
                }
            }
        }

        // 7. Circuit breaker thresholds (child cannot be weaker / higher than parent)
        if child.circuit_breaker.max_requests_per_minute
            > self.circuit_breaker.max_requests_per_minute
        {
            bail!(
                "Attenuation denied: child max_requests_per_minute ({}) exceeds parent ({})",
                child.circuit_breaker.max_requests_per_minute,
                self.circuit_breaker.max_requests_per_minute
            );
        }
        if child.circuit_breaker.max_consecutive_errors
            > self.circuit_breaker.max_consecutive_errors
        {
            bail!(
                "Attenuation denied: child max_consecutive_errors ({}) exceeds parent ({})",
                child.circuit_breaker.max_consecutive_errors,
                self.circuit_breaker.max_consecutive_errors
            );
        }
        if child.circuit_breaker.max_exfiltration_attempts
            > self.circuit_breaker.max_exfiltration_attempts
        {
            bail!(
                "Attenuation denied: child max_exfiltration_attempts ({}) exceeds parent ({})",
                child.circuit_breaker.max_exfiltration_attempts,
                self.circuit_breaker.max_exfiltration_attempts
            );
        }
        if self.circuit_breaker.thrash_max_repeats > 0
            && (child.circuit_breaker.thrash_max_repeats == 0
                || child.circuit_breaker.thrash_max_repeats
                    > self.circuit_breaker.thrash_max_repeats)
        {
            bail!(
                "Attenuation denied: child thrash_max_repeats ({}) weakens parent ({})",
                child.circuit_breaker.thrash_max_repeats,
                self.circuit_breaker.thrash_max_repeats
            );
        }

        let mut attenuated = child.clone();
        attenuated.parent_envelope_id = Some(self.id.clone());
        attenuated.attenuation_depth = next_depth;
        attenuated.revocation_epoch = self.revocation_epoch.max(child.revocation_epoch);
        attenuated.signature = None;
        attenuated.signer_public_key = None;
        attenuated.capital.spent_cents = 0;
        attenuated.network.allowed_methods = attenuated
            .network
            .allowed_methods
            .into_iter()
            .map(|m| m.trim().to_ascii_uppercase())
            .collect();
        Ok(attenuated)
    }

    /// Atomic Fan-Out Budget Split: attenuates `child_template` with `child_budget_cents`
    /// and deducts `child_budget_cents` from `self.capital.spent_cents` so spawning `N`
    /// children can never multiply parent budget by `N`.
    pub fn attenuate_reserve(
        &mut self,
        child_budget_cents: u64,
        child_template: &AutonomousEnvelope,
    ) -> Result<AutonomousEnvelope> {
        let mut candidate = child_template.clone();
        candidate.capital.max_budget_cents = child_budget_cents;
        if candidate.capital.max_single_tx_cents > child_budget_cents {
            candidate.capital.max_single_tx_cents = child_budget_cents;
        }
        let attenuated = self.attenuate(&candidate)?;
        self.capital.spent_cents = self
            .capital
            .spent_cents
            .checked_add(child_budget_cents)
            .ok_or_else(|| anyhow!("Parent spent_cents overflow during budget reservation"))?;
        Ok(attenuated)
    }
}

/// Verifies a base64url-encoded signed capability envelope against a pinned Ed25519 issuer key.
///
/// The token may contain either a bare `AutonomousEnvelope` JSON object or
/// `{ "attenuationChain": [...], "envelope": {...} }`. Every chain member must be signed by
/// the trusted issuer, unexpired, and a strict monotonic attenuation of its parent.
pub fn verify_capability_token(
    token_b64: &str,
    trusted_pubkey_hex: &str,
    now_unix: u64,
) -> Result<AutonomousEnvelope> {
    let trusted = hex_decode(trusted_pubkey_hex)
        .filter(|bytes| bytes.len() == 32)
        .ok_or_else(|| anyhow!("Trusted issuer key must be exactly 32 bytes of hex"))?;
    let token = token_b64.trim();
    if token.is_empty() {
        bail!("Capability token is empty");
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(token)
        .or_else(|_| URL_SAFE.decode(token))
        .context("Capability token is not valid base64url")?;
    let value: Value =
        serde_json::from_slice(&decoded).context("Capability token JSON is invalid")?;

    let parse_envelope = |value: &Value| -> Result<AutonomousEnvelope> {
        AutonomousEnvelope::from_json_strict(&serde_json::to_string(value)?)
    };

    let mut chain = Vec::new();
    let envelope = if value.get("envelope").is_some() {
        let obj = value
            .as_object()
            .ok_or_else(|| anyhow!("Capability token document must be an object"))?;
        for key in obj.keys() {
            if !matches!(
                key.as_str(),
                "envelope" | "attenuationChain" | "attenuation_chain"
            ) {
                bail!("Unknown capability token field: {key}");
            }
        }
        if let Some(items) = obj
            .get("attenuationChain")
            .or_else(|| obj.get("attenuation_chain"))
        {
            let items = items
                .as_array()
                .ok_or_else(|| anyhow!("attenuationChain must be an array"))?;
            if items.len() > MAX_ATTENUATION_DEPTH as usize {
                bail!("Capability attenuation chain exceeds maximum depth");
            }
            for item in items {
                chain.push(parse_envelope(item)?);
            }
        }
        parse_envelope(
            obj.get("envelope")
                .ok_or_else(|| anyhow!("Capability token is missing envelope"))?,
        )?
    } else {
        parse_envelope(&value)?
    };
    chain.push(envelope);

    for item in &chain {
        let signer = item
            .signer_public_key
            .as_deref()
            .ok_or_else(|| anyhow!("Capability envelope is missing signer_public_key"))?;
        let signer_bytes = decode_fixed_key_or_sig(signer, 32)?;
        if signer_bytes != trusted {
            bail!("Capability envelope signer is not the trusted issuer");
        }
        item.verify_envelope_signature()?;
        let expires = item
            .expires_at_unix
            .ok_or_else(|| anyhow!("Capability envelope must have an expiry"))?;
        if now_unix >= expires {
            bail!("Capability envelope has expired");
        }
    }

    for pair in chain.windows(2) {
        let parent = &pair[0];
        let child = &pair[1];
        if child.parent_envelope_id.as_deref() != Some(parent.id.as_str())
            || child.attenuation_depth != parent.attenuation_depth.saturating_add(1)
        {
            bail!("Capability attenuation chain linkage is invalid");
        }
        parent
            .attenuate(child)
            .context("Capability attenuation chain widens authority")?;
    }

    chain
        .pop()
        .ok_or_else(|| anyhow!("Capability token has no envelope"))
}

/// Environment variable holding the pinned Ed25519 issuer key (hex) that `loop mcp` and the
/// daemon's control socket use to verify signed capability tokens.
pub const TRUSTED_ISSUER_KEY_ENV: &str = "LOOP_TRUSTED_ISSUER_KEY";

/// Verifies a capability token sent on a control-socket request (`capability_token`). Fails
/// closed when no trusted issuer key is configured, or the token is malformed, forged, widened,
/// or expired.
pub fn verify_socket_capability_token(
    token: &str,
    trusted_issuer_key: Option<&str>,
    now_unix: u64,
) -> Result<AutonomousEnvelope> {
    let key = trusted_issuer_key
        .map(str::trim)
        .filter(|key| !key.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "Capability token rejected: Loop Core has no trusted issuer key ({TRUSTED_ISSUER_KEY_ENV} is not set)"
            )
        })?;
    verify_capability_token(token, key, now_unix)
        .map_err(|err| anyhow!("Capability token rejected: {err:#}"))
}

/// Matches an app, tool, or host against one `network.allowed_hosts` capability pattern
/// (`*`, exact, or `*.suffix`), case-insensitively.
pub fn capability_pattern_matches(value: &str, pattern: &str) -> bool {
    let value = value.trim().to_ascii_lowercase();
    let pattern = pattern.trim().to_ascii_lowercase();
    if pattern == "*" || value == pattern {
        return true;
    }
    pattern
        .strip_prefix("*.")
        .is_some_and(|suffix| value.ends_with(&format!(".{suffix}")))
}

/// Requires a verified capability to allow a control-socket target (`[computer/]app`) and,
/// when given, its action (`app__action`), using the same patterns as `loop mcp` tool calls.
pub fn enforce_capability_target(
    envelope: &AutonomousEnvelope,
    target: &str,
    action: Option<&str>,
) -> Result<()> {
    if envelope
        .expires_at_unix
        .is_some_and(|expires| now_unix_secs() >= expires)
    {
        bail!("Signed capability token has expired");
    }
    let app = target.trim();
    let short_app = app.rsplit('/').next().unwrap_or(app);
    let tool = match action.map(str::trim).filter(|a| !a.is_empty()) {
        Some(action) => format!("{app}__{action}"),
        None => app.to_string(),
    };
    let permitted = envelope.network.allowed_hosts.iter().any(|pattern| {
        capability_pattern_matches(&tool, pattern)
            || capability_pattern_matches(app, pattern)
            || capability_pattern_matches(short_app, pattern)
    });
    if !permitted {
        bail!("Signed capability token does not allow \"{tool}\"");
    }
    Ok(())
}

fn canonicalize_json_value(val: Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k, canonicalize_json_value(v));
            }
            let mut out = Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(canonicalize_json_value).collect()),
        other => other,
    }
}

fn hex_decode(input: &str) -> Option<Vec<u8>> {
    let s = input.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn decode_fixed_key_or_sig(raw: &str, expected_len: usize) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.len() == expected_len * 2 {
        if let Some(bytes) = hex_decode(trimmed) {
            if bytes.len() == expected_len {
                return Ok(bytes);
            }
        }
    }
    for engine in [&URL_SAFE_NO_PAD, &URL_SAFE, &STANDARD_NO_PAD, &STANDARD] {
        if let Ok(bytes) = engine.decode(trimmed) {
            if bytes.len() == expected_len {
                return Ok(bytes);
            }
        }
    }
    bail!("Failed to decode {expected_len}-byte value from hex or base64")
}

fn expect_object<'a>(v: &'a Value, field: &str) -> Result<&'a Map<String, Value>> {
    v.as_object()
        .ok_or_else(|| anyhow!("Expected JSON object for \"{field}\""))
}

fn expect_string(v: &Value, field: &str) -> Result<String> {
    v.as_str()
        .map(ToString::to_string)
        .ok_or_else(|| anyhow!("Expected string for \"{field}\""))
}

fn expect_opt_string(v: &Value, field: &str) -> Result<Option<String>> {
    if v.is_null() {
        return Ok(None);
    }
    expect_string(v, field).map(Some)
}

fn expect_bool(v: &Value, field: &str) -> Result<bool> {
    v.as_bool()
        .ok_or_else(|| anyhow!("Expected boolean for \"{field}\""))
}

fn expect_u64(v: &Value, field: &str) -> Result<u64> {
    v.as_u64()
        .ok_or_else(|| anyhow!("Expected non-negative integer for \"{field}\""))
}

fn expect_opt_u64(v: &Value, field: &str) -> Result<Option<u64>> {
    if v.is_null() {
        return Ok(None);
    }
    expect_u64(v, field).map(Some)
}

fn expect_u32(v: &Value, field: &str) -> Result<u32> {
    let n = expect_u64(v, field)?;
    u32::try_from(n).map_err(|_| anyhow!("Integer out of u32 range for \"{field}\""))
}

fn expect_opt_u32(v: &Value, field: &str) -> Result<Option<u32>> {
    if v.is_null() {
        return Ok(None);
    }
    expect_u32(v, field).map(Some)
}

fn expect_string_vec(v: &Value, field: &str) -> Result<Vec<String>> {
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("Expected string array for \"{field}\""))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(expect_string(item, field)?);
    }
    Ok(out)
}

/// Generates a fresh Ed25519 PKCS#8 private key for signing envelopes.
pub fn generate_ed25519_pkcs8() -> Result<Vec<u8>> {
    let rng = SystemRandom::new();
    let doc = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|e| anyhow!("Failed to generate Ed25519 keypair: {e}"))?;
    Ok(doc.as_ref().to_vec())
}

/// Generates a CSPRNG envelope ID (`env_<16 hex>`).
pub fn generate_envelope_id() -> Result<String> {
    let raw = random_bytes::<8>()?;
    Ok(format!("env_{}", hex_encode(&raw)))
}

/// Generates a CSPRNG task ID (`task_<16 hex>`).
pub fn generate_task_id() -> Result<String> {
    let raw = random_bytes::<8>()?;
    Ok(format!("task_{}", hex_encode(&raw)))
}

/// Generates a CSPRNG phantom token (`loop_tok_<32 hex>`).
pub fn generate_phantom_token() -> Result<String> {
    let raw = random_bytes::<16>()?;
    Ok(format!("{PHANTOM_TOKEN_PREFIX}{}", hex_encode(&raw)))
}

/// Host-side credential binding mapping an agent-visible `phantom_token` to an in-memory
/// `real_secret` pinned to specific upstream scheme + host:port(s).
///
/// `real_secret` is NEVER printed in `Debug` output, NEVER serialized, and zeroized on `Drop`.
#[derive(Clone, Serialize)]
pub struct PhantomTokenBinding {
    pub service: String,
    pub env_var: String,
    pub phantom_token: String,
    #[serde(skip_serializing)]
    pub real_secret: String,
    pub upstream_base_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_scheme: Option<String>,
    pub pinned_hosts: Vec<String>,
    pub inject_header: String,
    pub inject_prefix: String,
    pub allowed_methods: Vec<String>,
    pub allowed_path_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_connection_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_connection_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_hub_url: Option<String>,
    #[serde(skip_serializing)]
    pub oauth_hub_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_expires_at: Option<u64>,
    #[serde(skip)]
    pub hub_forward: Option<HubForwardTarget>,
}

/// Loop Hub forwarding target of a brokered Vault binding (`authKind: "vault"`,
/// `brokered: true`) whose secret is not in the local Loop Vault: Loop Hub adds the credential
/// and sends the request (`POST {hub_url}/api/wrap/forward`), so the secret never reaches this
/// computer. Exactly one of `connection_id` / `vault_key` identifies the binding.
#[derive(Clone)]
pub struct HubForwardTarget {
    pub hub_url: String,
    pub hub_token: Option<Zeroizing<String>>,
    pub connection_id: Option<String>,
    pub vault_key: Option<String>,
}

impl fmt::Debug for HubForwardTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HubForwardTarget")
            .field("hub_url", &self.hub_url)
            .field("hub_token", &self.hub_token.as_ref().map(|_| "[REDACTED]"))
            .field("connection_id", &self.connection_id)
            .field("vault_key", &self.vault_key)
            .finish()
    }
}

impl Drop for PhantomTokenBinding {
    fn drop(&mut self) {
        self.real_secret.zeroize();
        if let Some(token) = self.oauth_hub_token.as_mut() {
            token.zeroize();
        }
    }
}

impl fmt::Debug for PhantomTokenBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhantomTokenBinding")
            .field("service", &self.service)
            .field("env_var", &self.env_var)
            .field("phantom_token", &self.phantom_token)
            .field("real_secret", &"[REDACTED]")
            .field("upstream_base_url", &self.upstream_base_url)
            .field("pinned_scheme", &self.pinned_scheme)
            .field("pinned_hosts", &self.pinned_hosts)
            .field("inject_header", &self.inject_header)
            .field("inject_prefix", &self.inject_prefix)
            .field("allowed_methods", &self.allowed_methods)
            .field("allowed_path_prefixes", &self.allowed_path_prefixes)
            .field("hub_connection_id", &self.hub_connection_id)
            .field("oauth_connection_id", &self.oauth_connection_id)
            .field("oauth_hub_url", &self.oauth_hub_url)
            .field(
                "oauth_hub_token",
                &self.oauth_hub_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("oauth_expires_at", &self.oauth_expires_at)
            .field("hub_forward", &self.hub_forward)
            .finish()
    }
}

impl PhantomTokenBinding {
    /// Creates a new phantom token binding with a fresh CSPRNG `loop_tok_<hex>` token
    /// pinned strictly to the scheme + `host:port` parsed from `upstream_base_url`.
    pub fn new(
        service: impl Into<String>,
        env_var: impl Into<String>,
        real_secret: impl Into<String>,
        upstream_base_url: impl Into<String>,
    ) -> Result<Self> {
        Self::build(
            service.into(),
            env_var.into(),
            real_secret.into(),
            upstream_base_url.into(),
            false,
        )
    }

    /// Creates an OAuth-backed binding whose access token is obtained lazily from Loop Hub.
    pub fn new_oauth(
        service: impl Into<String>,
        env_var: impl Into<String>,
        upstream_base_url: impl Into<String>,
        connection_id: impl Into<String>,
        hub_url: impl Into<String>,
        hub_token: Option<String>,
    ) -> Result<Self> {
        let mut binding = Self::build(
            service.into(),
            env_var.into(),
            String::new(),
            upstream_base_url.into(),
            true,
        )?;
        let connection_id = connection_id.into().trim().to_string();
        let hub_url = hub_url.into().trim().to_string();
        if connection_id.is_empty() || hub_url.is_empty() {
            bail!("OAuth binding requires connection_id and hub_url");
        }
        binding.hub_connection_id = Some(connection_id.clone());
        binding.oauth_connection_id = Some(connection_id);
        binding.oauth_hub_url = Some(hub_url);
        binding.oauth_hub_token = hub_token.filter(|token| !token.trim().is_empty());
        Ok(binding)
    }

    /// Creates a brokered Vault binding: the child keeps a phantom token, and the proxy sends each
    /// pinned request through Loop Hub (`POST /api/wrap/forward`), which adds the credential.
    pub fn new_hub_forward(
        service: impl Into<String>,
        env_var: impl Into<String>,
        upstream_base_url: impl Into<String>,
        target: HubForwardTarget,
    ) -> Result<Self> {
        let has_connection = target.connection_id.as_deref().is_some_and(|v| !v.trim().is_empty());
        let has_vault_key = target.vault_key.as_deref().is_some_and(|v| !v.trim().is_empty());
        if has_connection == has_vault_key {
            bail!("Brokered Vault binding requires exactly one of connectionId or vaultKey");
        }
        if target.hub_url.trim().is_empty() {
            bail!("Brokered Vault binding requires a Loop Hub URL");
        }
        let mut binding = Self::build(
            service.into(),
            env_var.into(),
            String::new(),
            upstream_base_url.into(),
            true,
        )?;
        binding.hub_connection_id = target.connection_id.clone().filter(|_| has_connection);
        binding.hub_forward = Some(target);
        Ok(binding)
    }

    fn build(
        service: String,
        env_var: String,
        real_secret: String,
        upstream_base_url: String,
        allow_empty_secret: bool,
    ) -> Result<Self> {
        let service = service.trim().to_string();
        let env_var = env_var.trim().to_string();
        let mut real_secret = zeroize::Zeroizing::new(real_secret);
        let upstream_base_url = upstream_base_url.trim().to_string();

        if service.is_empty() {
            bail!("Phantom token binding requires a non-empty service name");
        }
        if !service
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            bail!(
                "Invalid service name \"{service}\" (use ASCII letters, digits, hyphens, or underscores)"
            );
        }
        if env_var.is_empty()
            || !env_var
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            bail!("Invalid environment variable name \"{env_var}\"");
        }
        if real_secret.is_empty() && !allow_empty_secret {
            bail!("Phantom token binding requires a non-empty secret value");
        }

        let parsed = parse_http_url(&upstream_base_url)?;
        let phantom_token = generate_phantom_token()?;
        let pinned = parsed.connect_addr();

        Ok(Self {
            service,
            env_var,
            phantom_token,
            real_secret: std::mem::take(&mut *real_secret),
            upstream_base_url,
            pinned_scheme: Some(parsed.scheme),
            pinned_hosts: vec![pinned],
            inject_header: "Authorization".into(),
            inject_prefix: "Bearer ".into(),
            allowed_methods: Vec::new(),
            allowed_path_prefixes: Vec::new(),
            hub_connection_id: None,
            oauth_connection_id: None,
            oauth_hub_url: None,
            oauth_hub_token: None,
            oauth_expires_at: None,
            hub_forward: None,
        })
    }

    /// Configures custom injection header name and prefix (e.g. `"x-api-key"`, `""` for Anthropic).
    pub fn with_header(
        mut self,
        header_name: impl Into<String>,
        header_prefix: impl Into<String>,
    ) -> Self {
        self.inject_header = header_name.into();
        self.inject_prefix = header_prefix.into();
        self
    }

    /// Returns true if `host` (or `host:port`) is allowed by `self.pinned_hosts`.
    pub fn is_pinned_host(&self, host: &str) -> bool {
        self.pinned_hosts
            .iter()
            .any(|pinned| host_matches_rule(host, pinned))
    }

    /// Strictly verifies both scheme (when pinned) and `host:port` against this binding.
    pub fn is_pinned_target(&self, scheme: &str, host_with_port: &str) -> bool {
        if let Some(ref expected_scheme) = self.pinned_scheme {
            if !expected_scheme.eq_ignore_ascii_case(scheme) {
                return false;
            }
        }
        self.is_pinned_host(host_with_port)
    }

    /// Scrubs all occurrences of `self.real_secret` (raw, base64, shifted-base64, hex, and URL-encoded forms)
    /// from `input`, replacing them with `[REDACTED:loop_vault]`.
    pub fn redact_text(&self, input: &str) -> String {
        let mut variants = secret_variants(&self.real_secret);
        let out = redact_str_with_variants(input, &variants);
        for v in &mut variants {
            v.zeroize();
        }
        out
    }

    /// Scrubs all occurrences of `self.real_secret` (raw, base64, shifted-base64, hex, and URL-encoded forms)
    /// from arbitrary response bytes.
    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        let mut variants = secret_variants(&self.real_secret);
        let out = redact_bytes_with_variants(input, &variants);
        for v in &mut variants {
            v.zeroize();
        }
        out
    }
}

/// Parsed HTTP/HTTPS URL components (pure-Rust, zero external URL crate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl ParsedHttpUrl {
    /// Returns the HTTP `Host` header value (including `:port` only for non-default ports).
    pub fn host_header(&self) -> String {
        let default_port = if self.scheme == "https" { 443 } else { 80 };
        let formatted_host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            formatted_host
        } else {
            format!("{formatted_host}:{}", self.port)
        }
    }

    /// Returns a TCP `host:port` dial string suitable for `TcpStream::connect`.
    pub fn connect_addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Parses an `http://` or `https://` URL strictly (rejecting userinfo `@` to prevent host confusion).
pub fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl> {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        ("http".to_string(), r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        ("https".to_string(), r)
    } else {
        bail!("Unsupported URL scheme (expected http:// or https://): \"{raw}\"");
    };

    // Drop any fragment.
    let no_frag = rest.split('#').next().unwrap_or(rest);
    let (authority, path_and_query) = match no_frag.find(['/', '?']) {
        Some(idx) => {
            let auth = &no_frag[..idx];
            let tail = &no_frag[idx..];
            let pq = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (auth, pq)
        }
        None => (no_frag, "/".to_string()),
    };

    if authority.is_empty() {
        bail!("URL missing host: \"{raw}\"");
    }
    if authority.contains('@') {
        bail!("URL userinfo (@) is not permitted: \"{raw}\"");
    }

    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = parse_authority_host_port(authority, Some(default_port))?;

    Ok(ParsedHttpUrl {
        scheme,
        host,
        port,
        path_and_query,
    })
}

/// Parses a `host:port` (or `[ipv6]:port`) authority string. If `default_port` is `None`,
/// an explicit port is required (e.g. for HTTP `CONNECT`).
pub fn parse_authority_host_port(
    authority: &str,
    default_port: Option<u16>,
) -> Result<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_whitespace)
    {
        bail!("Invalid authority: \"{authority}\"");
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| anyhow!("Unclosed IPv6 literal in authority \"{authority}\""))?;
        let host = normalize_host(&rest[..close]);
        if host.is_empty() {
            bail!("Empty IPv6 host in authority \"{authority}\"");
        }
        let after = &rest[close + 1..];
        let port = if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| anyhow!("Invalid port in authority \"{authority}\""))?
        } else if after.is_empty() {
            default_port.ok_or_else(|| anyhow!("Missing port in authority \"{authority}\""))?
        } else {
            bail!("Invalid trailing characters in authority \"{authority}\"");
        };
        return Ok((host, port));
    }

    // Reject bare IPv6 without brackets when a port is ambiguous.
    let colon_count = trimmed.bytes().filter(|b| *b == b':').count();
    if colon_count > 1 {
        bail!("IPv6 host must be bracketed: \"{authority}\"");
    }

    if let Some((h, p_str)) = trimmed.split_once(':') {
        let host = normalize_host(h);
        if host.is_empty() {
            bail!("Empty host in authority \"{authority}\"");
        }
        let port = p_str
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| anyhow!("Invalid port in authority \"{authority}\""))?;
        Ok((host, port))
    } else {
        let host = normalize_host(trimmed);
        if host.is_empty() {
            bail!("Empty host in authority \"{authority}\"");
        }
        let port =
            default_port.ok_or_else(|| anyhow!("Missing port in authority \"{authority}\""))?;
        Ok((host, port))
    }
}

pub(crate) fn has_explicit_port(s: &str) -> bool {
    let t = s.trim();
    if let Some(rest) = t.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            return rest[close + 1..].starts_with(':');
        }
        return false;
    }
    t.bytes().filter(|b| *b == b':').count() == 1
}

/// Normalizes a hostname or IP string (lowercase, strips port, IPv6 brackets, trailing dot).
pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_brackets = if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            &rest[..end]
        } else {
            trimmed
        }
    } else if trimmed.bytes().filter(|b| *b == b':').count() == 1 {
        trimmed.split(':').next().unwrap_or(trimmed)
    } else {
        trimmed
    };
    without_brackets.trim_end_matches('.').to_ascii_lowercase()
}

/// Parses non-standard `inet_aton`-style numeric IPv4 forms (`0x7f000001`, `2130706433`,
/// `0177.0.0.1`, `127.1`, `0`) into a canonical `Ipv4Addr`.
pub fn parse_nonstandard_ipv4(host: &str) -> Option<Ipv4Addr> {
    let h = host.trim();
    if h.is_empty() || h.contains(':') {
        return None;
    }
    let parts: Vec<&str> = h.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut nums = Vec::with_capacity(parts.len());
    for part in &parts {
        if part.is_empty() {
            return None;
        }
        let val = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex.is_empty() {
                return None;
            }
            u32::from_str_radix(hex, 16).ok()?
        } else if part.len() > 1 && part.starts_with('0') {
            if !part.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                return None;
            }
            u32::from_str_radix(part, 8).ok()?
        } else {
            if !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            part.parse::<u32>().ok()?
        };
        nums.push(val);
    }

    let ip_u32 = match nums.as_slice() {
        [a] => *a,
        [a, b] => {
            if *a > 0xff || *b > 0xff_ffff {
                return None;
            }
            (*a << 24) | *b
        }
        [a, b, c] => {
            if *a > 0xff || *b > 0xff || *c > 0xffff {
                return None;
            }
            (*a << 24) | (*b << 16) | *c
        }
        [a, b, c, d] => {
            if *a > 0xff || *b > 0xff || *c > 0xff || *d > 0xff {
                return None;
            }
            (*a << 24) | (*b << 16) | (*c << 8) | *d
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(ip_u32))
}

/// Returns true if `host` is a loopback or unspecified local address
/// (`localhost`, `*.localhost`, `127.0.0.0/8`, `0.0.0.0`, `::1`, `::`,
/// IPv4-mapped `::ffff:127.0.0.0/104`, or numeric IPv4 forms like `0x7f000001` / `2130706433`).
pub fn is_loopback_host(host: &str) -> bool {
    let h = normalize_host(host);
    if h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
            }
        };
    }
    if let Some(v4) = parse_nonstandard_ipv4(&h) {
        return v4.is_loopback() || v4.is_unspecified();
    }
    false
}

fn is_valid_wildcard_suffix(suffix: &str) -> bool {
    if suffix.is_empty()
        || suffix.starts_with('.')
        || suffix.ends_with('.')
        || suffix.contains('*')
        || suffix.contains("..")
        || !suffix.contains('.')
    {
        // Reject single-label / TLD wildcards like `*.com`
        return false;
    }
    // Reject IP-like wildcards like `*.0.0.1` or `*.168.1.1` where every label is numeric
    let all_numeric_labels = suffix
        .split('.')
        .all(|lbl| !lbl.is_empty() && lbl.bytes().all(|b| b.is_ascii_digit()));
    if all_numeric_labels {
        return false;
    }
    true
}

/// Matches a concrete hostname against an exact host, `*.example.com` wildcard, or `*`.
/// Rejects TLD wildcards (`*.com`), IP wildcards (`*.1`, `*.0.0.1`), and wildcard-as-host.
pub fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    let h = normalize_host(host);
    let p = normalize_host(pattern);
    if h.is_empty()
        || p.is_empty()
        || h.contains('*')
        || h.contains('/')
        || h.chars().any(char::is_whitespace)
    {
        return false;
    }
    if p == "*" {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        if !is_valid_wildcard_suffix(suffix) {
            return false;
        }
        // Never match literal IP addresses against DNS wildcards.
        if h.parse::<IpAddr>().is_ok() || parse_nonstandard_ipv4(&h).is_some() {
            return false;
        }
        let dot_suffix = format!(".{suffix}");
        if h.len() > dot_suffix.len() && h.ends_with(&dot_suffix) {
            let prefix = &h[..h.len() - dot_suffix.len()];
            return !prefix.is_empty() && !prefix.starts_with('.') && !prefix.ends_with('.');
        }
        return false;
    }
    h == p
}

/// Matches `host` (either bare host or `host:port`) against `pattern`.
/// If `pattern` includes an explicit `:port`, `host` must also include the exact same port.
pub fn host_matches_rule(host: &str, pattern: &str) -> bool {
    let h_trim = host.trim();
    let p_trim = pattern.trim();
    if has_explicit_port(p_trim) {
        if !has_explicit_port(h_trim) {
            return false;
        }
        let Ok((p_host, p_port)) = parse_authority_host_port(p_trim, None) else {
            return false;
        };
        let Ok((h_host, h_port)) = parse_authority_host_port(h_trim, None) else {
            return false;
        };
        return h_port == p_port && host_matches_pattern(&h_host, &p_host);
    }
    host_matches_pattern(h_trim, p_trim)
}

/// Returns true iff every host matched by `child_pattern` is also matched by `parent_pattern`.
pub fn host_pattern_subsumed_by(child_pattern: &str, parent_pattern: &str) -> bool {
    let c_trim = child_pattern.trim();
    let p_trim = parent_pattern.trim();
    if has_explicit_port(p_trim) {
        if !has_explicit_port(c_trim) {
            return false;
        }
        let Ok((p_host, p_port)) = parse_authority_host_port(p_trim, None) else {
            return false;
        };
        let Ok((c_host, c_port)) = parse_authority_host_port(c_trim, None) else {
            return false;
        };
        if c_port != p_port {
            return false;
        }
        return host_pattern_subsumed_by(&c_host, &p_host);
    }
    if has_explicit_port(c_trim) && parse_authority_host_port(c_trim, None).is_err() {
        return false;
    }
    let c = normalize_host(c_trim);
    let p = normalize_host(p_trim);
    if c.is_empty() || p.is_empty() {
        return false;
    }
    if p == "*" {
        if let Some(c_suffix) = c.strip_prefix("*.") {
            return is_valid_wildcard_suffix(c_suffix);
        }
        return true;
    }
    if c == "*" {
        return false;
    }
    if let Some(p_suffix) = p.strip_prefix("*.") {
        if !is_valid_wildcard_suffix(p_suffix) {
            return false;
        }
        if let Some(c_suffix) = c.strip_prefix("*.") {
            if !is_valid_wildcard_suffix(c_suffix) {
                return false;
            }
            return c_suffix == p_suffix || c_suffix.ends_with(&format!(".{p_suffix}"));
        }
        return host_matches_pattern(&c, &p);
    }
    if c.starts_with("*.") {
        return false;
    }
    c == p
}

fn normalize_path_prefix(prefix: &str) -> String {
    let p = prefix.trim();
    if p.is_empty() {
        return String::new();
    }
    let normalized = normalize_http_path(p);
    if normalized.len() > 1 {
        normalized.trim_end_matches('/').to_string()
    } else {
        normalized
    }
}

/// Normalizes an HTTP request path:
/// - strips query string (`?`) and fragment (`#`)
/// - iteratively percent-decodes (defeating double-encoding like `%2561dmin`)
/// - normalizes `\` to `/`
/// - strips RFC 3986 matrix parameters (`;x=1`) per path segment
/// - collapses `//` and resolves `.` / `..`
pub fn normalize_http_path(raw: &str) -> String {
    let no_frag = raw.split('#').next().unwrap_or(raw);
    let path_only = no_frag.split('?').next().unwrap_or(no_frag);
    let mut decoded = path_only.to_string();
    for _ in 0..5 {
        let next = percent_decode_lossy(&decoded);
        if next == decoded {
            break;
        }
        decoded = next;
    }
    let unified = decoded.replace('\\', "/");
    let mut segments: Vec<&str> = Vec::new();
    for seg in unified.split('/') {
        // Strip matrix parameters like `/admin;x=1` -> `/admin`
        let clean_seg = seg.split(';').next().unwrap_or(seg);
        match clean_seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    }
}

/// Normalizes an OAuth expiry timestamp to Unix seconds, converting millisecond
/// timestamps (`> 10_000_000_000`) defensively to seconds.
pub fn normalize_unix_timestamp_secs(exp: u64) -> u64 {
    if exp > 10_000_000_000 {
        exp / 1000
    } else {
        exp
    }
}

/// Normalizes an HTTP request target (`path[?query]`) for safe HTTP/1.1 request-line
/// serialization without percent-decoding:
/// - strips fragment (`#`)
/// - strips control characters (including CR/LF/NUL) and whitespace
/// - normalizes `\` to `/` and resolves `.` / `..` segments
/// - preserves percent-encoded path segments (such as `%2F` or `%20`) intact
pub fn normalize_request_target(raw: &str) -> String {
    let no_frag = raw.split('#').next().unwrap_or(raw);
    let (path_part, query_part) = match no_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (no_frag, None),
    };
    let clean_path: String = path_part
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .map(|c| if c == '\\' { '/' } else { c })
        .collect();
    let mut segments: Vec<&str> = Vec::new();
    for seg in clean_path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    let norm_path = if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    };
    match query_part {
        Some(q) => {
            let clean_query: String = q
                .chars()
                .filter(|c| !c.is_control() && !c.is_whitespace())
                .collect();
            format!("{norm_path}?{clean_query}")
        }
        None => norm_path,
    }
}

fn path_matches_prefix(normalized_path: &str, raw_prefix: &str) -> bool {
    let prefix = normalize_path_prefix(raw_prefix).to_ascii_lowercase();
    if prefix.is_empty() {
        return false;
    }
    let norm_lower = normalized_path.to_ascii_lowercase();
    if prefix == "/" {
        return norm_lower.starts_with('/');
    }
    norm_lower == prefix
        || norm_lower
            .strip_prefix(&prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode(input: &str, uppercase: bool) -> String {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex = if uppercase { UPPER } else { LOWER };
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex[(b >> 4) as usize] as char);
            out.push(hex[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn shifted_base64_variants(secret_bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let len = secret_bytes.len();
    if len < 8 {
        return out;
    }
    // Offset 1: [0, secret...] -> invariant base64 chars are [2 .. ((1 + len) / 3) * 4]
    let mut off1 = Vec::with_capacity(1 + len);
    off1.push(0u8);
    off1.extend_from_slice(secret_bytes);
    let end1 = ((1 + len) / 3) * 4;
    if end1 > 2 && end1 - 2 >= 8 {
        for engine in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
            let enc = engine.encode(&off1);
            if enc.len() >= end1 {
                let slice = enc[2..end1].to_string();
                if slice.len() >= 8 && !out.contains(&slice) {
                    out.push(slice);
                }
            }
        }
    }
    off1.zeroize();

    // Offset 2: [0, 0, secret...] -> invariant base64 chars are [3 .. ((2 + len) / 3) * 4]
    let mut off2 = Vec::with_capacity(2 + len);
    off2.push(0u8);
    off2.push(0u8);
    off2.extend_from_slice(secret_bytes);
    let end2 = ((2 + len) / 3) * 4;
    if end2 > 3 && end2 - 3 >= 8 {
        for engine in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
            let enc = engine.encode(&off2);
            if enc.len() >= end2 {
                let slice = enc[3..end2].to_string();
                if slice.len() >= 8 && !out.contains(&slice) {
                    out.push(slice);
                }
            }
        }
    }
    off2.zeroize();
    out
}

fn secret_variants(secret: &str) -> Vec<Vec<u8>> {
    if secret.is_empty() {
        return Vec::new();
    }
    let bytes = secret.as_bytes();
    let mut variants: Vec<String> = vec![secret.to_string()];
    let mut encoded_candidates = vec![
        STANDARD.encode(bytes),
        STANDARD_NO_PAD.encode(bytes),
        URL_SAFE.encode(bytes),
        URL_SAFE_NO_PAD.encode(bytes),
        percent_encode(secret, true),
        percent_encode(secret, false),
    ];
    if bytes.len() >= 4 {
        let hex_lo = hex_encode(bytes);
        let hex_hi = hex_lo.to_ascii_uppercase();
        encoded_candidates.push(hex_lo);
        encoded_candidates.push(hex_hi);
    }
    encoded_candidates.extend(shifted_base64_variants(bytes));

    for cand in encoded_candidates {
        if cand.len() >= 4 && !variants.contains(&cand) {
            variants.push(cand);
        }
    }
    // Sort longest first so padded/encoded matches replace completely before any shorter prefix.
    variants.sort_by_key(|a| std::cmp::Reverse(a.len()));
    variants.into_iter().map(|s| s.into_bytes()).collect()
}

fn build_leftmost_longest_ac(patterns: &[Vec<u8>]) -> Option<AhoCorasick> {
    if patterns.is_empty() {
        return None;
    }
    AhoCorasickBuilder::new()
        .match_kind(MatchKind::LeftmostLongest)
        .build(patterns)
        .ok()
}

fn redact_bytes_with_ac(input: &[u8], ac: &AhoCorasick) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    let repl = REDACTED_PLACEHOLDER.as_bytes();
    let mut out = Vec::with_capacity(input.len());
    let mut last = 0usize;
    for m in ac.find_iter(input) {
        out.extend_from_slice(&input[last..m.start()]);
        out.extend_from_slice(repl);
        last = m.end();
    }
    if last == 0 {
        return input.to_vec();
    }
    out.extend_from_slice(&input[last..]);
    out
}

fn redact_bytes_with_variants(input: &[u8], variants: &[Vec<u8>]) -> Vec<u8> {
    if variants.is_empty() || input.is_empty() {
        return input.to_vec();
    }
    if let Some(ac) = build_leftmost_longest_ac(variants) {
        return redact_bytes_with_ac(input, &ac);
    }
    input.to_vec()
}

fn redact_str_with_variants(input: &str, variants: &[Vec<u8>]) -> String {
    let redacted = redact_bytes_with_variants(input.as_bytes(), variants);
    String::from_utf8(redacted)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

struct RedactionMatcher {
    base_variants: Vec<Vec<u8>>,
    oauth_secrets: HashMap<String, Zeroizing<String>>,
    variants: Vec<Vec<u8>>,
    ac: Option<Arc<AhoCorasick>>,
    max_variant_len: usize,
    variants_have_newline: bool,
}

impl RedactionMatcher {
    fn new(mut variants: Vec<Vec<u8>>) -> Self {
        variants.sort_by_key(|a| std::cmp::Reverse(a.len()));
        variants.dedup();
        let base_variants = variants.clone();
        let max_variant_len = variants.iter().map(Vec::len).max().unwrap_or(0);
        let variants_have_newline = variants.iter().any(|v| v.contains(&b'\n'));
        let ac = build_leftmost_longest_ac(&variants).map(Arc::new);
        Self {
            base_variants,
            oauth_secrets: HashMap::new(),
            variants,
            ac,
            max_variant_len,
            variants_have_newline,
        }
    }

    fn replace_oauth_secret(&mut self, connection_id: String, secret: String) {
        self.oauth_secrets
            .insert(connection_id, Zeroizing::new(secret));
        self.rebuild();
    }

    fn remove_oauth_secret(&mut self, connection_id: &str) {
        if self.oauth_secrets.remove(connection_id).is_some() {
            self.rebuild();
        }
    }

    fn rebuild(&mut self) {
        for variant in &mut self.variants {
            variant.zeroize();
        }
        self.variants = self.base_variants.clone();
        for secret in self.oauth_secrets.values() {
            self.variants.extend(secret_variants(secret));
        }
        self.variants.sort_by_key(|a| std::cmp::Reverse(a.len()));
        self.variants.dedup();
        self.max_variant_len = self.variants.iter().map(Vec::len).max().unwrap_or(0);
        self.variants_have_newline = self.variants.iter().any(|v| v.contains(&b'\n'));
        self.ac = build_leftmost_longest_ac(&self.variants).map(Arc::new);
    }
}

impl Drop for RedactionMatcher {
    fn drop(&mut self) {
        for variant in &mut self.base_variants {
            variant.zeroize();
        }
        for variant in &mut self.variants {
            variant.zeroize();
        }
    }
}

/// Bounded sliding-window streaming redactor backed by a live shared `AhoCorasick` matcher.
/// Guarantees cross-chunk secret redaction (with `overlap = max_secret_len - 1`) while
/// flushing immediately on `\n` boundaries when no secret variant contains `\n` (zero-stall SSE!).
pub struct StreamRedactor {
    matcher: Arc<RwLock<RedactionMatcher>>,
    enabled: bool,
    pending: Vec<u8>,
}

impl StreamRedactor {
    /// Pushes an incoming stream chunk and returns the redacted bytes safe to emit immediately.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if !self.enabled {
            return chunk.to_vec();
        }
        let matcher = self.matcher.read().unwrap_or_else(|e| e.into_inner());
        let Some(ref ac) = matcher.ac else {
            return chunk.to_vec();
        };
        if chunk.is_empty() {
            return Vec::new();
        }
        self.pending.extend_from_slice(chunk);

        let overlap = matcher.max_variant_len.saturating_sub(1);
        let mut safe_cutoff = self.pending.len().saturating_sub(overlap);
        if !matcher.variants_have_newline {
            if let Some(nl_pos) = self.pending.iter().rposition(|&b| b == b'\n') {
                safe_cutoff = safe_cutoff.max(nl_pos + 1);
            }
        }
        if safe_cutoff == 0 {
            return Vec::new();
        }

        let repl = REDACTED_PLACEHOLDER.as_bytes();
        let mut out = Vec::with_capacity(safe_cutoff);
        let mut cursor = 0usize;
        let mut halted_early = false;

        for m in ac.find_iter(&self.pending) {
            if m.start() >= safe_cutoff {
                break;
            }
            if m.end() <= safe_cutoff {
                out.extend_from_slice(&self.pending[cursor..m.start()]);
                out.extend_from_slice(repl);
                cursor = m.end();
            } else {
                // Match crosses `safe_cutoff`: emit clean prefix before match start,
                // keep the rest in `pending` until more bytes arrive (or `finish()`).
                out.extend_from_slice(&self.pending[cursor..m.start()]);
                cursor = m.start();
                halted_early = true;
                break;
            }
        }

        if !halted_early && cursor < safe_cutoff {
            out.extend_from_slice(&self.pending[cursor..safe_cutoff]);
            cursor = safe_cutoff;
        }
        if cursor > 0 {
            self.pending.drain(..cursor);
        }
        out
    }

    /// Flushes and redacts any remaining buffered tail bytes at end-of-stream.
    pub fn finish(&mut self) -> Vec<u8> {
        if self.pending.is_empty() {
            return Vec::new();
        }
        let tail = std::mem::take(&mut self.pending);
        if !self.enabled {
            return tail;
        }
        let matcher = self.matcher.read().unwrap_or_else(|e| e.into_inner());
        match matcher.ac {
            Some(ref ac) => redact_bytes_with_ac(&Zeroizing::new(tail), ac),
            None => tail,
        }
    }
}

impl Drop for StreamRedactor {
    fn drop(&mut self) {
        self.pending.zeroize();
    }
}

/// Extracted LLM token usage metadata from buffered JSON or streaming SSE responses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmTokenUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
}

/// Lightweight parser extracting OpenAI / Anthropic / Gemini token usage from JSON or SSE payloads.
pub fn extract_llm_token_usage(bytes: &[u8]) -> Option<LlmTokenUsage> {
    let text = std::str::from_utf8(bytes).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Try plain JSON body first.
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            return extract_usage_from_json(&val);
        }
    }

    // 2. Scan SSE `data: {...}` lines and merge input/output usage across events.
    let mut input_tokens = 0u64;
    let mut output_tokens = 0u64;
    let mut total_tokens = 0u64;
    let mut saw_any = false;

    for line in text.lines() {
        let l = line.trim();
        let Some(data) = l.strip_prefix("data:") else {
            continue;
        };
        let payload = data.trim();
        if payload.is_empty() || payload == "[DONE]" || !payload.starts_with('{') {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(payload) {
            if let Some(u) = extract_usage_from_json(&val) {
                saw_any = true;
                if u.input_tokens > 0 {
                    input_tokens = input_tokens.max(u.input_tokens);
                }
                if u.output_tokens > 0 {
                    output_tokens = output_tokens.max(u.output_tokens);
                }
                if u.total_tokens > 0 {
                    total_tokens = total_tokens.max(u.total_tokens);
                }
            }
        }
    }

    if !saw_any {
        return None;
    }
    let total = total_tokens.max(input_tokens.saturating_add(output_tokens));
    Some(LlmTokenUsage {
        input_tokens,
        output_tokens,
        total_tokens: total,
    })
}

fn extract_usage_from_json(val: &Value) -> Option<LlmTokenUsage> {
    let usage = val
        .get("usage")
        .or_else(|| val.get("message").and_then(|m| m.get("usage")))
        .or_else(|| val.get("usageMetadata"))?;
    let obj = usage.as_object()?;
    let input = obj
        .get("prompt_tokens")
        .or_else(|| obj.get("input_tokens"))
        .or_else(|| obj.get("promptTokenCount"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let output = obj
        .get("completion_tokens")
        .or_else(|| obj.get("output_tokens"))
        .or_else(|| obj.get("candidatesTokenCount"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total = obj
        .get("total_tokens")
        .or_else(|| obj.get("totalTokenCount"))
        .and_then(Value::as_u64)
        .unwrap_or_else(|| input.saturating_add(output));
    if input == 0 && output == 0 && total == 0 {
        return None;
    }
    Some(LlmTokenUsage {
        input_tokens: input,
        output_tokens: output,
        total_tokens: total.max(input.saturating_add(output)),
    })
}

/// Extracts the model identifier from OpenAI, Anthropic, or Gemini JSON/SSE responses.
pub fn extract_llm_model(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let model_of = |val: &Value| -> Option<String> {
        val.get("model")
            .or_else(|| val.get("modelVersion"))
            .or_else(|| val.get("message").and_then(|m| m.get("model")))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            return model_of(&val);
        }
    }
    for line in text.lines() {
        let Some(data) = line.trim().strip_prefix("data:") else {
            continue;
        };
        let payload = data.trim();
        if payload.is_empty() || payload == "[DONE]" || !payload.starts_with('{') {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(payload) {
            if let Some(m) = model_of(&val) {
                return Some(m);
            }
        }
    }
    None
}

/// Conservative estimated LLM cost in nanodollars (`$1.00 = 1_000_000_000`, `1 cent = 10_000_000`).
/// Used for budget metering when an upstream LLM API reports token counts without a dollar cost.
pub fn estimate_llm_cost_nusd(usage: LlmTokenUsage, model: Option<&str>) -> u128 {
    // Rates are USD cents per 1M tokens (x10 = nanodollars per token).
    let m = model.unwrap_or("").to_ascii_lowercase();
    let (in_cents_per_1m, out_cents_per_1m): (u128, u128) = if m.contains("opus") {
        (1500, 7500)
    } else if m.contains("sonnet") {
        (300, 1500)
    } else if m.contains("haiku") {
        (100, 500)
    } else if m.contains("gpt-4o-mini") || m.contains("flash-lite") {
        (15, 60)
    } else if m.contains("flash") {
        (30, 250)
    } else if m.contains("o3-mini") || m.contains("o4-mini") {
        (110, 440)
    } else if m.contains("o1") || m.contains("o3") {
        (1500, 6000)
    } else if m.contains("gpt-4o") || m.contains("gpt-4.1") {
        (250, 1000)
    } else if m.contains("gemini") {
        (125, 1000)
    } else {
        // Conservative fallback (Sonnet-tier) so unknown models never meter as $0.
        (300, 1500)
    };
    let input = usage.input_tokens as u128;
    let output = usage.output_tokens as u128;
    let (in_toks, out_toks) = if input == 0 && output == 0 && usage.total_tokens > 0 {
        (usage.total_tokens as u128, 0)
    } else {
        (input, output)
    };
    in_toks
        .saturating_mul(in_cents_per_1m.saturating_mul(10))
        .saturating_add(out_toks.saturating_mul(out_cents_per_1m.saturating_mul(10)))
}

/// Reason a circuit breaker tripped.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BreakerTrip {
    ExfiltrationAttempt {
        service: String,
        target_host: String,
        attempts: u32,
        limit: u32,
    },
    VelocityLimit {
        requests_in_window: u32,
        limit: u32,
    },
    ConsecutiveErrors {
        consecutive_errors: u32,
        limit: u32,
    },
    ThrashDetected {
        status: u16,
        host: String,
        path: String,
        repeats: u32,
        limit: u32,
    },
    EnvelopeExpired {
        expires_at_unix: u64,
    },
    Manual {
        reason: String,
    },
}

/// Structured, redacted audit record for each evaluated request.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyAuditEvent {
    #[serde(default)]
    pub event_id: u64,
    pub timestamp_unix: u64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub service: Option<String>,
    pub allowed: bool,
    pub status_code: u16,
    pub code: String,
    pub reason: Option<String>,
    pub cost_cents: u64,
}

/// Only public names from Core, never target settings, instructions or connection details.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonMetadata {
    pub device_name: String,
    pub targets: Vec<String>,
}

/// Redacted flight receipt emitted at the end of an execution. Contains zero raw secrets.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlightReceipt {
    pub envelope_id: String,
    pub task_id: String,
    pub parent_envelope_id: Option<String>,
    pub started_at_unix: u64,
    pub finished_at_unix: u64,
    pub total_requests: u64,
    pub allowed_requests: u64,
    pub denied_requests: u64,
    pub exfiltration_attempts: u32,
    pub consecutive_errors: u32,
    pub spent_cents: u64,
    pub max_budget_cents: u64,
    #[serde(default)]
    pub llm_input_tokens: u64,
    #[serde(default)]
    pub llm_output_tokens: u64,
    pub breaker_tripped: Option<BreakerTrip>,
    pub killed_by_breaker: bool,
    pub exit_code: Option<i32>,
    pub bound_services: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon: Option<DaemonMetadata>,
    pub events: Vec<ProxyAuditEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl FlightReceipt {
    /// Computes domain-separated canonical signing bytes:
    /// `loop/vnext/receipt/v1:` + recursively key-sorted compact JSON without `"signature"` or `"receipt_hash"`.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>> {
        let mut val =
            serde_json::to_value(self).context("Failed to serialize flight receipt for signing")?;
        if let Value::Object(ref mut map) = val {
            map.remove("signature");
            map.remove("receipt_hash");
        }
        let canonical = canonicalize_json_value(val);
        let json_bytes = serde_json::to_vec(&canonical)?;
        let mut payload = Vec::with_capacity(RECEIPT_SIGNATURE_DOMAIN.len() + json_bytes.len());
        payload.extend_from_slice(RECEIPT_SIGNATURE_DOMAIN.as_bytes());
        payload.extend_from_slice(&json_bytes);
        Ok(payload)
    }

    /// Computes a stable SHA-256 hex digest over the receipt's canonical signing bytes.
    pub fn compute_receipt_hash(&self) -> Result<String> {
        let payload = self.canonical_signing_bytes()?;
        Ok(sha256_hex(&payload))
    }

    /// Signs this receipt in-place with an Ed25519 PKCS#8 private key.
    pub fn sign_receipt(&mut self, pkcs8_key: &[u8]) -> Result<()> {
        let keypair = Ed25519KeyPair::from_pkcs8(pkcs8_key)
            .or_else(|_| Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8_key))
            .map_err(|e| anyhow!("Invalid Ed25519 PKCS#8 private key: {e}"))?;
        self.sign_with_keypair(&keypair)
    }

    /// Signs this receipt in-place with a raw 32-byte Ed25519 seed (e.g., `device.key`).
    pub fn sign_receipt_seed(&mut self, seed: &[u8; 32]) -> Result<()> {
        let keypair = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|e| anyhow!("Invalid Ed25519 seed: {e}"))?;
        self.sign_with_keypair(&keypair)
    }

    fn sign_with_keypair(&mut self, keypair: &Ed25519KeyPair) -> Result<()> {
        self.signer_public_key = Some(hex_encode(keypair.public_key().as_ref()));
        self.signature = None;
        self.receipt_hash = None;
        let payload = self.canonical_signing_bytes()?;
        self.receipt_hash = Some(sha256_hex(&payload));
        let sig = keypair.sign(&payload);
        self.signature = Some(hex_encode(sig.as_ref()));
        Ok(())
    }

    /// Verifies this receipt's Ed25519 `signature` against `signer_public_key` and checks
    /// `receipt_hash` if present. Fails closed on any missing or tampered field.
    pub fn verify_receipt_signature(&self) -> Result<()> {
        let pk_str = self
            .signer_public_key
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("FlightReceipt missing signer_public_key"))?;
        let sig_str = self
            .signature
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("FlightReceipt missing signature"))?;

        let pk_bytes = decode_fixed_key_or_sig(pk_str, 32)
            .context("Invalid receipt signer_public_key (expected 32-byte hex or base64)")?;
        let sig_bytes = decode_fixed_key_or_sig(sig_str, 64)
            .context("Invalid receipt signature (expected 64-byte hex or base64)")?;

        let payload = self.canonical_signing_bytes()?;
        if let Some(ref declared_hash) = self.receipt_hash {
            let computed = sha256_hex(&payload);
            if !declared_hash.eq_ignore_ascii_case(&computed) {
                bail!("FlightReceipt receipt_hash mismatch");
            }
        }
        let verifier = UnparsedPublicKey::new(&ED25519, &pk_bytes);
        verifier
            .verify(&payload, &sig_bytes)
            .map_err(|_| anyhow!("FlightReceipt Ed25519 signature verification failed"))?;
        Ok(())
    }
}

/// Result of evaluating an outbound request against the live envelope runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow {
        event_id: u64,
        reserved_cost_cents: u64,
        service: Option<String>,
    },
    Deny {
        status: u16,
        code: String,
        reason: String,
    },
    RequireApproval {
        event_id: u64,
        reason: String,
        method: String,
        host: String,
        path: String,
        risk_class: String,
    },
}

impl Decision {
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow { .. })
    }
}

struct RuntimeState {
    next_event_id: u64,
    request_timestamps: VecDeque<Instant>,
    consecutive_errors: u32,
    last_4xx_key: Option<(u16, String, String)>,
    consecutive_4xx_repeats: u32,
    exfiltration_attempts: u32,
    spent_cents: u64,
    llm_cost_remainder_nusd: u128,
    llm_input_tokens: u64,
    llm_output_tokens: u64,
    tripped: Option<BreakerTrip>,
    events: VecDeque<ProxyAuditEvent>,
    total_requests: u64,
    allowed_requests: u64,
    denied_requests: u64,
}

struct OAuthCacheEntry {
    access_token: Zeroizing<String>,
    expires_at: Option<u64>,
    token_type: Option<String>,
}

impl RuntimeState {
    fn push_event(&mut self, ev: ProxyAuditEvent) {
        if self.events.len() >= MAX_AUDIT_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(ev);
    }

    fn alloc_event_id(&mut self) -> u64 {
        let id = self.next_event_id;
        self.next_event_id = self.next_event_id.saturating_add(1);
        id
    }
}

/// Thread-safe live enforcement engine for an `AutonomousEnvelope` and its `PhantomTokenBinding`s.
/// Precompiles `AhoCorasick` automata for secret redaction, phantom exfiltration, and DLP patterns,
/// and zeroizes secret variant buffers on drop.
pub struct EnvelopeRuntime {
    envelope: AutonomousEnvelope,
    bindings: Vec<PhantomTokenBinding>,
    redaction_matcher: Arc<RwLock<RedactionMatcher>>,
    oauth_cache: AsyncMutex<HashMap<String, OAuthCacheEntry>>,
    phantom_scan_ac: Option<AhoCorasick>,
    phantom_pattern_to_binding: Vec<usize>,
    dlp_scan_ac: Option<AhoCorasick>,
    started_at_unix: u64,
    breaker_notify: Arc<Notify>,
    state: Mutex<RuntimeState>,
}

impl EnvelopeRuntime {
    pub fn new(envelope: AutonomousEnvelope, mut bindings: Vec<PhantomTokenBinding>) -> Self {
        let mut all_secret_variants = Vec::new();
        let mut phantom_patterns: Vec<Vec<u8>> = Vec::new();
        let mut phantom_pattern_to_binding: Vec<usize> = Vec::new();
        let mut oauth_cache = HashMap::new();
        let mut oauth_redaction_secrets = Vec::new();

        for (idx, b) in bindings.iter().enumerate() {
            if let Some(connection_id) = b.oauth_connection_id.as_ref() {
                if !b.real_secret.is_empty() {
                    oauth_redaction_secrets.push((connection_id.clone(), b.real_secret.clone()));
                    oauth_cache.insert(
                        connection_id.clone(),
                        OAuthCacheEntry {
                            access_token: Zeroizing::new(b.real_secret.clone()),
                            expires_at: b.oauth_expires_at.map(normalize_unix_timestamp_secs),
                            token_type: None,
                        },
                    );
                }
            } else {
                all_secret_variants.extend(secret_variants(&b.real_secret));
            }
            for pv in secret_variants(&b.phantom_token) {
                phantom_patterns.push(pv);
                phantom_pattern_to_binding.push(idx);
            }
        }
        for binding in &mut bindings {
            if binding.oauth_connection_id.is_some() {
                binding.real_secret.zeroize();
            }
        }
        let mut matcher = RedactionMatcher::new(all_secret_variants);
        for (connection_id, secret) in oauth_redaction_secrets {
            matcher.replace_oauth_secret(connection_id, secret);
        }
        let redaction_matcher = Arc::new(RwLock::new(matcher));

        let phantom_scan_ac = if phantom_patterns.is_empty() {
            None
        } else {
            AhoCorasickBuilder::new()
                .match_kind(MatchKind::Standard)
                .build(&phantom_patterns)
                .ok()
        };

        let mut dlp_patterns: Vec<Vec<u8>> = Vec::new();
        for pat in &envelope.data_security.dlp_block_patterns {
            if !pat.is_empty() {
                dlp_patterns.extend(secret_variants(pat));
            }
        }
        dlp_patterns.sort_by_key(|a| std::cmp::Reverse(a.len()));
        dlp_patterns.dedup();
        let dlp_scan_ac = if dlp_patterns.is_empty() {
            None
        } else {
            AhoCorasickBuilder::new()
                .match_kind(MatchKind::Standard)
                .build(&dlp_patterns)
                .ok()
        };

        let initial_spent = envelope.capital.spent_cents;
        Self {
            envelope,
            bindings,
            redaction_matcher,
            oauth_cache: AsyncMutex::new(oauth_cache),
            phantom_scan_ac,
            phantom_pattern_to_binding,
            dlp_scan_ac,
            started_at_unix: now_unix_secs(),
            breaker_notify: Arc::new(Notify::new()),
            state: Mutex::new(RuntimeState {
                next_event_id: 1,
                request_timestamps: VecDeque::new(),
                consecutive_errors: 0,
                last_4xx_key: None,
                consecutive_4xx_repeats: 0,
                exfiltration_attempts: 0,
                spent_cents: initial_spent,
                llm_cost_remainder_nusd: 0,
                llm_input_tokens: 0,
                llm_output_tokens: 0,
                tripped: None,
                events: VecDeque::new(),
                total_requests: 0,
                allowed_requests: 0,
                denied_requests: 0,
            }),
        }
    }

    pub fn envelope(&self) -> &AutonomousEnvelope {
        &self.envelope
    }

    pub fn bindings(&self) -> &[PhantomTokenBinding] {
        &self.bindings
    }

    pub fn find_binding(&self, service: &str) -> Option<&PhantomTokenBinding> {
        self.bindings
            .iter()
            .find(|b| b.service.eq_ignore_ascii_case(service))
    }

    /// Returns true if `host` (or `host:port`) is permitted by the envelope's network allowlist/loopback gate.
    pub fn is_host_allowed(&self, host: &str) -> bool {
        let norm_host = normalize_host(host);
        (self.envelope.network.allow_loopback && is_loopback_host(&norm_host))
            || self
                .envelope
                .network
                .allowed_hosts
                .iter()
                .any(|pat| host_matches_rule(host, pat))
    }

    /// Creates a bounded sliding-window `StreamRedactor` sharing this runtime's precompiled Aho-Corasick.
    pub fn stream_redactor(&self) -> StreamRedactor {
        StreamRedactor {
            matcher: self.redaction_matcher.clone(),
            enabled: self.envelope.data_security.redact_secrets,
            pending: Vec::new(),
        }
    }

    /// Returns a still-valid cached OAuth token. A token within 60 seconds of expiry is stale.
    pub async fn cached_oauth_token(
        &self,
        connection_id: &str,
        now_unix: u64,
    ) -> Option<(Zeroizing<String>, Option<String>)> {
        let cache = self.oauth_cache.lock().await;
        let entry = cache.get(connection_id)?;
        if entry
            .expires_at
            .is_some_and(|expires| now_unix.saturating_add(60) >= expires)
        {
            return None;
        }
        Some((entry.access_token.clone(), entry.token_type.clone()))
    }

    /// Replaces a cached OAuth token and immediately adds it to every live redactor.
    pub async fn cache_oauth_token(
        &self,
        connection_id: String,
        access_token: String,
        expires_at: Option<u64>,
        token_type: Option<String>,
    ) {
        self.redaction_matcher
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .replace_oauth_secret(connection_id.clone(), access_token.clone());
        self.oauth_cache.lock().await.insert(
            connection_id,
            OAuthCacheEntry {
                access_token: Zeroizing::new(access_token),
                expires_at: expires_at.map(normalize_unix_timestamp_secs),
                token_type,
            },
        );
    }

    /// Drops the cached OAuth token so the next request must refresh it.
    pub async fn invalidate_oauth_token(&self, connection_id: &str) {
        self.oauth_cache.lock().await.remove(connection_id);
        self.redaction_matcher
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove_oauth_secret(connection_id);
    }

    pub fn breaker_notify(&self) -> Arc<Notify> {
        self.breaker_notify.clone()
    }

    /// Race-free wait until the circuit breaker trips.
    pub async fn wait_tripped(&self) -> BreakerTrip {
        loop {
            let notified = self.breaker_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(trip) = self.is_tripped() {
                return trip;
            }
            notified.await;
        }
    }

    /// Returns the active circuit-breaker trip reason, if tripped.
    pub fn is_tripped(&self) -> Option<BreakerTrip> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .tripped
            .clone()
    }

    /// Returns current cumulative spend in cents.
    pub fn spent_cents(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .spent_cents
    }

    /// Atomically reserves `child_budget_cents` from this runtime's remaining budget
    /// and returns a strictly attenuated child envelope (preventing N-way fan-out budget multiplication).
    pub fn reserve_child_budget(
        &self,
        child_budget_cents: u64,
        child_template: &AutonomousEnvelope,
    ) -> Result<AutonomousEnvelope> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut snapshot = self.envelope.clone();
        snapshot.capital.spent_cents = st.spent_cents;
        let child = snapshot.attenuate_reserve(child_budget_cents, child_template)?;
        st.spent_cents = snapshot.capital.spent_cents;
        Ok(child)
    }

    /// Manually trips the circuit breaker and wakes all waiters immediately.
    pub fn trip_manual(&self, reason: impl Into<String>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.tripped.is_none() {
            st.tripped = Some(BreakerTrip::Manual {
                reason: self.redact_text(&reason.into()),
            });
            drop(st);
            self.breaker_notify.notify_waiters();
        }
    }

    /// Trips the circuit breaker when the envelope's active expiry deadline elapses.
    pub fn trip_expired(&self, expires_at_unix: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.tripped.is_none() {
            st.tripped = Some(BreakerTrip::EnvelopeExpired { expires_at_unix });
            drop(st);
            self.breaker_notify.notify_waiters();
        }
    }

    /// Records LLM token usage extracted from a Mode A LLM endpoint response.
    pub fn record_llm_usage(&self, usage: LlmTokenUsage, estimated_cost_cents: u64) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.llm_input_tokens = st.llm_input_tokens.saturating_add(usage.input_tokens);
        st.llm_output_tokens = st.llm_output_tokens.saturating_add(usage.output_tokens);
        if estimated_cost_cents > 0 {
            st.spent_cents = st.spent_cents.saturating_add(estimated_cost_cents);
        }
    }

    /// Records LLM token usage with conservative nanodollar cost accumulation so sub-cent calls
    /// roll over accurately into `spent_cents` instead of rounding down to zero forever.
    pub fn record_llm_usage_with_model(&self, usage: LlmTokenUsage, model: Option<&str>) {
        const NUSD_PER_CENT: u128 = 10_000_000;
        let cost_nusd = estimate_llm_cost_nusd(usage, model);
        let mut should_trip = false;
        let mut spent_now = 0u64;
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.llm_input_tokens = st.llm_input_tokens.saturating_add(usage.input_tokens);
            st.llm_output_tokens = st.llm_output_tokens.saturating_add(usage.output_tokens);
            let total_nusd = st.llm_cost_remainder_nusd.saturating_add(cost_nusd);
            let added_cents = (total_nusd / NUSD_PER_CENT).min(u64::MAX as u128) as u64;
            st.llm_cost_remainder_nusd = total_nusd % NUSD_PER_CENT;
            if added_cents > 0 {
                st.spent_cents = st.spent_cents.saturating_add(added_cents);
            }
            let max_budget = self.envelope.capital.max_budget_cents;
            if max_budget > 0 && st.spent_cents >= max_budget && st.tripped.is_none() {
                spent_now = st.spent_cents;
                st.tripped = Some(BreakerTrip::Manual {
                    reason: format!(
                        "Estimated LLM spend ({spent_now}c) reached max_budget_cents ({max_budget}c)"
                    ),
                });
                should_trip = true;
            }
        }
        if should_trip {
            let _ = spent_now;
            self.breaker_notify.notify_waiters();
        }
    }

    /// Records a blocked CONNECT TLS ClientHello SNI mismatch (domain fronting attempt).
    pub fn record_sni_mismatch(&self, connect_host: &str, sni_host: Option<&str>) {
        let norm_host = normalize_host(connect_host);
        let reason = match sni_host {
            Some(sni) => format!(
                "Blocked TLS SNI mismatch: ClientHello SNI \"{sni}\" does not match CONNECT host \"{norm_host}\""
            ),
            None => format!(
                "Blocked TLS ClientHello missing SNI for hostname CONNECT target \"{norm_host}\""
            ),
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.denied_requests += 1;
        let event_id = st.alloc_event_id();
        st.push_event(ProxyAuditEvent {
            event_id,
            timestamp_unix: now_unix_secs(),
            method: "CONNECT".into(),
            host: norm_host,
            path: String::new(),
            service: None,
            allowed: false,
            status_code: 403,
            code: "SNI_MISMATCH_BLOCKED".into(),
            reason: Some(self.redact_text(&reason)),
            cost_cents: 0,
        });
    }

    /// Scrubs all registered real secrets (raw + base64 + shifted-base64 + hex + URL-encoded) from `input`.
    pub fn redact_text(&self, input: &str) -> String {
        if !self.envelope.data_security.redact_secrets {
            return input.to_string();
        }
        let matcher = self
            .redaction_matcher
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let Some(ref ac) = matcher.ac else {
            return input.to_string();
        };
        let redacted = redact_bytes_with_ac(input.as_bytes(), ac);
        String::from_utf8(redacted)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    }

    /// Scrubs all registered real secrets (raw + base64 + shifted-base64 + hex + URL-encoded) from arbitrary bytes.
    pub fn redact_bytes(&self, input: &[u8]) -> Vec<u8> {
        if !self.envelope.data_security.redact_secrets {
            return input.to_vec();
        }
        let matcher = self
            .redaction_matcher
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let Some(ref ac) = matcher.ac else {
            return input.to_vec();
        };
        redact_bytes_with_ac(input, ac)
    }

    /// Evaluates an outbound request against circuit breakers, expiry, phantom-token exfiltration,
    /// velocity limits, host/method/path policies, reputation risk, DLP taint rules, and capital ceilings.
    pub fn check_request(
        &self,
        host: &str,
        method: &str,
        path: &str,
        headers_and_body: &[u8],
        declared_cost_cents: u64,
        service_hint: Option<&str>,
    ) -> Decision {
        let norm_host = normalize_host(host);
        let upper_method = method.trim().to_ascii_uppercase();
        let safe_path = self.redact_text(path);
        let now_unix = now_unix_secs();
        let now_inst = Instant::now();
        let approval_requirement = if self
            .envelope
            .reputation_risk
            .require_approval_for_destructive
            && !self.envelope.reputation_risk.allow_destructive_writes
        {
            destructive_request_reason(&upper_method, path, headers_and_body)
        } else {
            None
        };
        let reputation_denial = self.check_reputation_risk(
            &norm_host,
            &upper_method,
            path,
            headers_and_body,
            service_hint,
        );

        let mut should_notify = false;
        let decision = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.total_requests += 1;

            // Helper closure to record a denied event and construct Decision::Deny.
            let deny = |st: &mut RuntimeState, status: u16, code: &str, reason: String| {
                st.denied_requests += 1;
                let event_id = st.alloc_event_id();
                let safe_reason = self.redact_text(&reason);
                st.push_event(ProxyAuditEvent {
                    event_id,
                    timestamp_unix: now_unix,
                    method: upper_method.clone(),
                    host: norm_host.clone(),
                    path: safe_path.clone(),
                    service: service_hint.map(ToString::to_string),
                    allowed: false,
                    status_code: status,
                    code: code.to_string(),
                    reason: Some(safe_reason.clone()),
                    cost_cents: 0,
                });
                Decision::Deny {
                    status,
                    code: code.to_string(),
                    reason: safe_reason,
                }
            };

            // 1. Existing circuit breaker trip blocks immediately.
            if let Some(ref trip) = st.tripped {
                let reason = format!("Circuit breaker already tripped: {trip:?}");
                deny(&mut st, 429, "CIRCUIT_BREAKER_TRIPPED", reason)
            }
            // 2. Envelope expiry check.
            else if self
                .envelope
                .expires_at_unix
                .is_some_and(|exp| now_unix >= exp)
            {
                deny(
                    &mut st,
                    403,
                    "ENVELOPE_EXPIRED",
                    "Autonomous envelope has expired".into(),
                )
            }
            // 3. Phantom token exfiltration detection (runs BEFORE host allowlist so any
            //    exfil attempt to an unpinned host immediately trips the circuit breaker).
            else if let Some(leaked_service) =
                self.detect_phantom_exfiltration(host, path, headers_and_body)
            {
                st.exfiltration_attempts = st.exfiltration_attempts.saturating_add(1);
                let limit = self.envelope.circuit_breaker.max_exfiltration_attempts;
                if st.exfiltration_attempts >= limit {
                    st.tripped = Some(BreakerTrip::ExfiltrationAttempt {
                        service: leaked_service.clone(),
                        target_host: norm_host.clone(),
                        attempts: st.exfiltration_attempts,
                        limit,
                    });
                    should_notify = true;
                }
                deny(
                    &mut st,
                    403,
                    "PHANTOM_TOKEN_EXFILTRATION_BLOCKED",
                    format!(
                        "Blocked phantom token for service \"{leaked_service}\" sent to unpinned host \"{norm_host}\""
                    ),
                )
            }
            // 4. Sliding 60-second velocity circuit breaker.
            else {
                while let Some(&front) = st.request_timestamps.front() {
                    if now_inst.duration_since(front) >= VELOCITY_WINDOW {
                        st.request_timestamps.pop_front();
                    } else {
                        break;
                    }
                }
                let max_rpm = self.envelope.circuit_breaker.max_requests_per_minute;
                if st.request_timestamps.len() as u32 >= max_rpm {
                    let count = st.request_timestamps.len() as u32;
                    st.tripped = Some(BreakerTrip::VelocityLimit {
                        requests_in_window: count,
                        limit: max_rpm,
                    });
                    should_notify = true;
                    deny(
                        &mut st,
                        429,
                        "CIRCUIT_BREAKER_VELOCITY_TRIPPED",
                        format!(
                            "Velocity circuit breaker tripped ({count} requests in 60s window, limit {max_rpm})"
                        ),
                    )
                } else {
                    st.request_timestamps.push_back(now_inst);

                    // 5. Host allowlist & loopback check.
                    let host_allowed = self.is_host_allowed(host);
                    let service_binding = service_hint.and_then(|s| self.find_binding(s));

                    if !host_allowed {
                        deny(
                            &mut st,
                            403,
                            "HOST_NOT_ALLOWED",
                            format!(
                                "Destination host \"{norm_host}\" is not permitted by envelope"
                            ),
                        )
                    }
                    // 6. Reputation risk & method gate.
                    else if let Some((code, reason)) = reputation_denial.filter(|(code, _)| {
                        approval_requirement.is_none() || *code != "DESTRUCTIVE_WRITE_BLOCKED"
                    }) {
                        deny(&mut st, 403, code, reason)
                    } else if upper_method != "CONNECT"
                        && approval_requirement.is_none()
                        && !self
                            .envelope
                            .network
                            .allowed_methods
                            .iter()
                            .any(|m| m.trim().eq_ignore_ascii_case(&upper_method))
                    {
                        deny(
                            &mut st,
                            403,
                            "METHOD_NOT_ALLOWED",
                            format!("HTTP method \"{upper_method}\" is not permitted by envelope"),
                        )
                    } else if upper_method != "CONNECT"
                        && approval_requirement.is_none()
                        && service_binding.is_some_and(|b| {
                            !b.allowed_methods.is_empty()
                                && !b
                                    .allowed_methods
                                    .iter()
                                    .any(|m| m.trim().eq_ignore_ascii_case(&upper_method))
                        })
                    {
                        deny(
                            &mut st,
                            403,
                            "SERVICE_METHOD_NOT_ALLOWED",
                            format!(
                                "HTTP method \"{upper_method}\" is not permitted for this service binding"
                            ),
                        )
                    }
                    // 7. Path denylist & per-service path prefix allowlist.
                    else if upper_method != "CONNECT" && self.is_path_denied(path) {
                        deny(
                            &mut st,
                            403,
                            "PATH_DENIED",
                            format!("Request path \"{safe_path}\" matches a denied prefix"),
                        )
                    } else if upper_method != "CONNECT"
                        && service_binding.is_some_and(|b| {
                            !b.allowed_path_prefixes.is_empty() && {
                                let norm = normalize_http_path(path);
                                !b.allowed_path_prefixes
                                    .iter()
                                    .any(|p| path_matches_prefix(&norm, p))
                            }
                        })
                    {
                        deny(
                            &mut st,
                            403,
                            "SERVICE_PATH_NOT_ALLOWED",
                            format!(
                                "Request path \"{safe_path}\" is outside service allowed_path_prefixes"
                            ),
                        )
                    }
                    // 8. DLP Taint Guard for non-trusted hosts.
                    else if upper_method != "CONNECT"
                        && self.detect_dlp_violation(host, path, headers_and_body)
                    {
                        deny(
                            &mut st,
                            403,
                            "DLP_TAINT_BLOCKED",
                            format!(
                                "Outbound payload matched a protected DLP marker to untrusted host \"{norm_host}\""
                            ),
                        )
                    }
                    // 9. Fail-closed unknown-cost gate on paid payment endpoints.
                    else if upper_method != "CONNECT"
                        && self.envelope.capital.fail_closed_on_unknown_cost
                        && declared_cost_cents == 0
                        && is_paid_payment_endpoint(&norm_host, &upper_method, path, service_hint)
                    {
                        deny(
                            &mut st,
                            402,
                            "UNKNOWN_COST_BLOCKED",
                            format!(
                                "Request to paid endpoint \"{norm_host}{safe_path}\" blocked because cost is unknown and fail_closed_on_unknown_cost is enabled"
                            ),
                        )
                    }
                    // 10. Capital ceiling gate (402 Payment Required).
                    else if declared_cost_cents > 0
                        && declared_cost_cents > self.envelope.capital.max_single_tx_cents
                    {
                        deny(
                            &mut st,
                            402,
                            "SINGLE_TX_LIMIT_EXCEEDED",
                            format!(
                                "Declared cost ({declared_cost_cents}c) exceeds max_single_tx_cents ({}c)",
                                self.envelope.capital.max_single_tx_cents
                            ),
                        )
                    } else if declared_cost_cents > 0
                        && st
                            .spent_cents
                            .checked_add(declared_cost_cents)
                            .is_none_or(|next| next > self.envelope.capital.max_budget_cents)
                    {
                        let spent_now = st.spent_cents;
                        deny(
                            &mut st,
                            402,
                            "BUDGET_EXCEEDED",
                            format!(
                                "Declared cost ({declared_cost_cents}c) would exceed budget ({spent_now}c / {}c spent)",
                                self.envelope.capital.max_budget_cents
                            ),
                        )
                    }
                    // 11. Pause a destructive action for wire approval after all other guards.
                    else if let Some(reason) = approval_requirement.clone() {
                        let event_id = st.alloc_event_id();
                        st.push_event(ProxyAuditEvent {
                            event_id,
                            timestamp_unix: now_unix,
                            method: upper_method.clone(),
                            host: norm_host.clone(),
                            path: safe_path.clone(),
                            service: service_hint.map(ToString::to_string),
                            allowed: false,
                            status_code: 0,
                            code: "APPROVAL_REQUIRED".into(),
                            reason: Some(reason.clone()),
                            cost_cents: declared_cost_cents,
                        });
                        Decision::RequireApproval {
                            event_id,
                            reason,
                            method: upper_method.clone(),
                            host: norm_host.clone(),
                            path: safe_path.clone(),
                            risk_class: "destructive_write".into(),
                        }
                    }
                    // 12. Allow and atomically reserve spend.
                    else {
                        st.spent_cents = st.spent_cents.saturating_add(declared_cost_cents);
                        st.allowed_requests += 1;
                        let event_id = st.alloc_event_id();
                        st.push_event(ProxyAuditEvent {
                            event_id,
                            timestamp_unix: now_unix,
                            method: upper_method.clone(),
                            host: norm_host.clone(),
                            path: safe_path,
                            service: service_hint.map(ToString::to_string),
                            allowed: true,
                            status_code: 200,
                            code: "ALLOWED".into(),
                            reason: None,
                            cost_cents: declared_cost_cents,
                        });
                        Decision::Allow {
                            event_id,
                            reserved_cost_cents: declared_cost_cents,
                            service: service_hint.map(ToString::to_string),
                        }
                    }
                }
            }
        };

        if should_notify {
            self.breaker_notify.notify_waiters();
        }
        decision
    }

    /// Marks a paused destructive request as approved and reserves its already-validated cost.
    pub fn record_approval_allowed(&self, event_id: u64) -> Result<()> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(idx) = st
            .events
            .iter()
            .position(|event| event.event_id == event_id && event.code == "APPROVAL_REQUIRED")
        else {
            bail!("Unknown or completed approval event");
        };
        let cost = st.events[idx].cost_cents;
        if cost > 0
            && st
                .spent_cents
                .checked_add(cost)
                .is_none_or(|next| next > self.envelope.capital.max_budget_cents)
        {
            bail!("Budget changed while request awaited approval");
        }
        st.spent_cents = st.spent_cents.saturating_add(cost);
        st.allowed_requests = st.allowed_requests.saturating_add(1);
        let event = &mut st.events[idx];
        event.allowed = true;
        event.status_code = 200;
        event.code = "approved_wire_action".into();
        event.reason = None;
        Ok(())
    }

    /// Marks a paused destructive request as denied, timed out, or unavailable.
    pub fn record_approval_denied(&self, event_id: u64, code: &str, reason: &str) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(idx) = st
            .events
            .iter()
            .position(|event| event.event_id == event_id && event.code == "APPROVAL_REQUIRED")
        else {
            return;
        };
        st.denied_requests = st.denied_requests.saturating_add(1);
        let safe_reason = self.redact_text(reason);
        let event = &mut st.events[idx];
        event.status_code = 403;
        event.code = code.to_string();
        event.reason = Some(safe_reason);
    }

    /// Race-free upstream status recorder keyed by `event_id` from `Decision::Allow`.
    /// Updates the exact matching audit event, tracks consecutive 5xx/transport errors,
    /// and detects repeated identical 4xx thrashing (`thrash_max_repeats`).
    pub fn record_upstream_status_for(&self, event_id: u64, status: u16) {
        let mut should_notify = false;
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut event_host_path: Option<(String, String)> = None;
            if event_id != 0 {
                if let Some(ev) = st
                    .events
                    .iter_mut()
                    .rev()
                    .find(|e| e.event_id == event_id && e.allowed)
                {
                    ev.status_code = status;
                    event_host_path = Some((ev.host.clone(), ev.path.clone()));
                }
            } else if let Some(last) = st.events.iter_mut().rev().find(|e| e.allowed) {
                last.status_code = status;
                event_host_path = Some((last.host.clone(), last.path.clone()));
            }

            if status == 0 || status >= 500 {
                st.consecutive_4xx_repeats = 0;
                st.last_4xx_key = None;
                st.consecutive_errors = st.consecutive_errors.saturating_add(1);
                let limit = self.envelope.circuit_breaker.max_consecutive_errors;
                if st.consecutive_errors >= limit && st.tripped.is_none() {
                    st.tripped = Some(BreakerTrip::ConsecutiveErrors {
                        consecutive_errors: st.consecutive_errors,
                        limit,
                    });
                    should_notify = true;
                }
            } else if (400..500).contains(&status) {
                st.consecutive_errors = 0;
                let limit = self.envelope.circuit_breaker.thrash_max_repeats;
                if limit > 0 {
                    let (host, path) = event_host_path.unwrap_or_default();
                    let key = (status, host.clone(), path.clone());
                    if st.last_4xx_key.as_ref() == Some(&key) {
                        st.consecutive_4xx_repeats = st.consecutive_4xx_repeats.saturating_add(1);
                    } else {
                        st.last_4xx_key = Some(key);
                        st.consecutive_4xx_repeats = 1;
                    }
                    if st.consecutive_4xx_repeats >= limit && st.tripped.is_none() {
                        st.tripped = Some(BreakerTrip::ThrashDetected {
                            status,
                            host,
                            path,
                            repeats: st.consecutive_4xx_repeats,
                            limit,
                        });
                        should_notify = true;
                    }
                }
            } else {
                st.consecutive_errors = 0;
                st.consecutive_4xx_repeats = 0;
                st.last_4xx_key = None;
            }
        }
        if should_notify {
            self.breaker_notify.notify_waiters();
        }
    }

    /// Backward-compatible wrapper updating the most recent allowed audit event and error counters.
    pub fn record_upstream_status(&self, status: u16) {
        self.record_upstream_status_for(0, status);
    }

    /// Produces a sanitized, serializable `FlightReceipt` (guaranteed free of raw secrets).
    pub fn flight_receipt(&self) -> FlightReceipt {
        self.flight_receipt_with_outcome(false, None)
    }

    /// Produces a sanitized `FlightReceipt` populated with process exit outcome metadata.
    pub fn flight_receipt_with_outcome(
        &self,
        killed_by_breaker: bool,
        exit_code: Option<i32>,
    ) -> FlightReceipt {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut receipt = FlightReceipt {
            envelope_id: self.envelope.id.clone(),
            task_id: self.envelope.task_id.clone(),
            parent_envelope_id: self.envelope.parent_envelope_id.clone(),
            started_at_unix: self.started_at_unix,
            finished_at_unix: now_unix_secs(),
            total_requests: st.total_requests,
            allowed_requests: st.allowed_requests,
            denied_requests: st.denied_requests,
            exfiltration_attempts: st.exfiltration_attempts,
            consecutive_errors: st.consecutive_errors,
            spent_cents: st.spent_cents,
            max_budget_cents: self.envelope.capital.max_budget_cents,
            llm_input_tokens: st.llm_input_tokens,
            llm_output_tokens: st.llm_output_tokens,
            breaker_tripped: st.tripped.clone(),
            killed_by_breaker,
            exit_code,
            daemon: None,
            bound_services: self.bindings.iter().map(|b| b.service.clone()).collect(),
            events: st.events.iter().cloned().collect(),
            receipt_hash: None,
            signer_public_key: None,
            signature: None,
        };
        receipt.receipt_hash = receipt.compute_receipt_hash().ok();
        receipt
    }

    fn detect_phantom_exfiltration(
        &self,
        host: &str,
        path: &str,
        headers_and_body: &[u8],
    ) -> Option<String> {
        let ac = self.phantom_scan_ac.as_ref()?;
        for haystack in [host.as_bytes(), path.as_bytes(), headers_and_body] {
            if haystack.is_empty() {
                continue;
            }
            for m in ac.find_overlapping_iter(haystack) {
                if let Some(&b_idx) = self.phantom_pattern_to_binding.get(m.pattern().as_usize()) {
                    let binding = &self.bindings[b_idx];
                    if !binding.is_pinned_host(host) {
                        return Some(binding.service.clone());
                    }
                }
            }
        }
        None
    }

    fn is_path_denied(&self, path: &str) -> bool {
        if self.envelope.network.denied_path_prefixes.is_empty() {
            return false;
        }
        let norm = normalize_http_path(path);
        self.envelope
            .network
            .denied_path_prefixes
            .iter()
            .any(|p| path_matches_prefix(&norm, p))
    }

    fn detect_dlp_violation(&self, host: &str, path: &str, headers_and_body: &[u8]) -> bool {
        let Some(ref ac) = self.dlp_scan_ac else {
            return false;
        };
        let trusted = self
            .envelope
            .data_security
            .trusted_dlp_hosts
            .iter()
            .any(|pat| host_matches_rule(host, pat));
        if trusted {
            return false;
        }
        ac.is_match(host.as_bytes())
            || ac.is_match(path.as_bytes())
            || ac.is_match(headers_and_body)
    }

    fn check_reputation_risk(
        &self,
        norm_host: &str,
        upper_method: &str,
        path: &str,
        headers_and_body: &[u8],
        service_hint: Option<&str>,
    ) -> Option<(&'static str, String)> {
        if upper_method == "DELETE" && !self.envelope.reputation_risk.allow_destructive_writes {
            return Some((
                "DESTRUCTIVE_WRITE_BLOCKED",
                "DELETE requests are blocked when allow_destructive_writes is false".into(),
            ));
        }

        // 1. Explicit action-class / risk headers (`X-Loop-Action-Class`, `X-Loop-Risk`).
        if let Some(action_class) = extract_risk_header(headers_and_body) {
            let lower = action_class.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "external_comms" | "send_email" | "send_message" | "post_message" | "comms"
            ) && !self.envelope.reputation_risk.allow_external_comms
            {
                return Some((
                    "EXTERNAL_COMMS_BLOCKED",
                    format!(
                        "Action class \"{action_class}\" is blocked when allow_external_comms is false"
                    ),
                ));
            }
            if matches!(
                lower.as_str(),
                "public_publish" | "publish" | "deploy" | "create_release" | "broadcast"
            ) && !self.envelope.reputation_risk.allow_public_publish
            {
                return Some((
                    "PUBLIC_PUBLISH_BLOCKED",
                    format!(
                        "Action class \"{action_class}\" is blocked when allow_public_publish is false"
                    ),
                ));
            }
            if matches!(
                lower.as_str(),
                "destructive_write" | "destructive" | "delete"
            ) && !self.envelope.reputation_risk.allow_destructive_writes
            {
                return Some((
                    "DESTRUCTIVE_WRITE_BLOCKED",
                    format!(
                        "Action class \"{action_class}\" is blocked when allow_destructive_writes is false"
                    ),
                ));
            }
        }

        // 2. Mutating methods targeting known external-comms or public-publish endpoints.
        let is_mutating = matches!(upper_method, "POST" | "PUT" | "PATCH");
        if !is_mutating {
            return None;
        }
        let norm_path = normalize_http_path(path).to_ascii_lowercase();
        let svc_lower = service_hint.map(|s| s.to_ascii_lowercase());

        if !self.envelope.reputation_risk.allow_external_comms {
            let is_comms_service = matches!(
                svc_lower.as_deref(),
                Some("resend" | "slack" | "gmail" | "email" | "sendgrid" | "twilio")
            );
            let is_comms_host = matches!(
                norm_host,
                "api.resend.com"
                    | "slack.com"
                    | "api.sendgrid.com"
                    | "api.twilio.com"
                    | "gmail.googleapis.com"
            );
            let is_comms_path = path_matches_prefix(&norm_path, "/emails")
                || path_matches_prefix(&norm_path, "/v1/emails")
                || path_matches_prefix(&norm_path, "/messages/send")
                || path_matches_prefix(&norm_path, "/send-email")
                || path_matches_prefix(&norm_path, "/send_email")
                || path_matches_prefix(&norm_path, "/api/chat.postmessage")
                || path_matches_prefix(&norm_path, "/chat.postmessage");
            if is_comms_service || is_comms_host || is_comms_path {
                return Some((
                    "EXTERNAL_COMMS_BLOCKED",
                    format!(
                        "Mutating external communication request to \"{norm_host}{norm_path}\" is blocked when allow_external_comms is false"
                    ),
                ));
            }
        }

        if !self.envelope.reputation_risk.allow_public_publish {
            let is_publish_host = matches!(
                norm_host,
                "api.vercel.com" | "registry.npmjs.org" | "upload.pypi.org" | "crates.io"
            );
            let is_publish_path = path_matches_prefix(&norm_path, "/publish")
                || path_matches_prefix(&norm_path, "/v1/publish")
                || path_matches_prefix(&norm_path, "/releases")
                || path_matches_prefix(&norm_path, "/deployments")
                || norm_path.ends_with("/publish")
                || norm_path.ends_with("/releases")
                || norm_path.ends_with("/deployments");
            if is_publish_host || is_publish_path {
                return Some((
                    "PUBLIC_PUBLISH_BLOCKED",
                    format!(
                        "Mutating public publish/deploy request to \"{norm_host}{norm_path}\" is blocked when allow_public_publish is false"
                    ),
                ));
            }
        }

        None
    }
}

fn destructive_request_reason(
    upper_method: &str,
    path: &str,
    headers_and_body: &[u8],
) -> Option<String> {
    if upper_method == "DELETE" {
        return Some("DELETE request requires explicit wire approval".into());
    }
    if !matches!(upper_method, "POST" | "PUT" | "PATCH") {
        return None;
    }
    if extract_risk_header(headers_and_body).is_some_and(|value| {
        matches!(
            value.to_ascii_lowercase().as_str(),
            "destructive_write" | "destructive" | "delete"
        )
    }) {
        return Some("Destructive action class requires explicit wire approval".into());
    }
    let normalized = normalize_http_path(path).to_ascii_lowercase();
    let destructive_route = [
        "/delete",
        "/destroy",
        "/remove",
        "/revoke",
        "/terminate",
        "/purge",
    ]
    .iter()
    .any(|needle| {
        path_matches_prefix(&normalized, needle)
            || normalized.contains(&format!("{needle}/"))
            || normalized.ends_with(needle)
    });
    destructive_route
        .then(|| format!("Destructive {upper_method} route requires explicit wire approval"))
}

fn extract_risk_header(headers_and_body: &[u8]) -> Option<String> {
    // Only inspect the header section (before the blank line separator `\n\n`).
    let header_end = headers_and_body
        .windows(2)
        .position(|w| w == b"\n\n")
        .unwrap_or(headers_and_body.len());
    let header_str = std::str::from_utf8(&headers_and_body[..header_end]).ok()?;
    for line in header_str.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            if kt.eq_ignore_ascii_case("x-loop-action-class")
                || kt.eq_ignore_ascii_case("x-loop-risk")
            {
                let vt = v.trim();
                if !vt.is_empty() {
                    return Some(vt.to_string());
                }
            }
        }
    }
    None
}

fn is_paid_payment_endpoint(
    norm_host: &str,
    upper_method: &str,
    path: &str,
    service_hint: Option<&str>,
) -> bool {
    if !matches!(upper_method, "POST" | "PUT" | "PATCH") {
        return false;
    }
    if let Some(svc) = service_hint {
        if matches!(
            svc.to_ascii_lowercase().as_str(),
            "stripe" | "paypal" | "billing" | "payments" | "checkout"
        ) {
            return true;
        }
    }
    if norm_host == "api.stripe.com"
        || norm_host.ends_with(".stripe.com")
        || norm_host == "api.paypal.com"
        || norm_host.ends_with(".paypal.com")
        || norm_host == "api.braintreegateway.com"
        || norm_host == "connect.squareup.com"
    {
        return true;
    }
    let norm_path = normalize_http_path(path);
    const PAID_PREFIXES: &[&str] = &[
        "/v1/charges",
        "/v1/payment_intents",
        "/v1/transfers",
        "/v1/payouts",
        "/v1/checkout",
        "/v1/subscriptions",
        "/v1/invoices",
        "/charges",
        "/payments",
        "/checkout",
        "/buy",
        "/purchase",
        "/pay",
    ];
    PAID_PREFIXES
        .iter()
        .any(|p| path_matches_prefix(&norm_path, p))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed_socket_capability(allowed: &[&str], expires_in: u64) -> (String, String) {
        let pkcs8 = generate_ed25519_pkcs8().unwrap();
        let mut cap = AutonomousEnvelope::new("cap-socket", "cap-task");
        cap.expires_at_unix = Some(now_unix_secs() + expires_in);
        cap.network.allowed_hosts = allowed.iter().map(|s| s.to_string()).collect();
        cap.sign_envelope(&pkcs8).unwrap();
        let key = cap.signer_public_key.clone().unwrap();
        (URL_SAFE_NO_PAD.encode(serde_json::to_vec(&cap).unwrap()), key)
    }

    #[test]
    fn socket_capability_token_fails_closed_and_scopes_targets_and_actions() {
        let now = now_unix_secs();
        let (token, key) = signed_socket_capability(&["mac/git__status", "notes"], 600);

        // Token present without a configured trusted issuer key: rejected.
        for missing in [None, Some(""), Some("   ")] {
            let err = verify_socket_capability_token(&token, missing, now).unwrap_err();
            assert!(err.to_string().contains("no trusted issuer key"), "{err}");
        }
        // Wrong issuer, garbage, and expired tokens: rejected.
        let (_, other_key) = signed_socket_capability(&["*"], 600);
        assert!(verify_socket_capability_token(&token, Some(&other_key), now).is_err());
        assert!(verify_socket_capability_token("not-a-token", Some(&key), now).is_err());
        let (expired, expired_key) = signed_socket_capability(&["*"], 1);
        assert!(verify_socket_capability_token(&expired, Some(&expired_key), now + 5).is_err());

        let cap = verify_socket_capability_token(&token, Some(&key), now).unwrap();
        // Allowed: the exact action, and any action of an app-level grant.
        enforce_capability_target(&cap, "mac/git", Some("status")).unwrap();
        enforce_capability_target(&cap, "notes", None).unwrap();
        enforce_capability_target(&cap, "laptop/notes", Some("read")).unwrap();
        // Denied: other actions, other apps, and the bare app of an action-only grant.
        assert!(enforce_capability_target(&cap, "mac/git", Some("push")).is_err());
        assert!(enforce_capability_target(&cap, "mac/git", None).is_err());
        assert!(enforce_capability_target(&cap, "shell", None).is_err());
        let err = enforce_capability_target(&cap, "mac/rm", Some("all")).unwrap_err();
        assert!(err.to_string().contains("does not allow \"mac/rm__all\""), "{err}");
    }

    #[test]
    fn host_matching_and_subsumption_prevent_widening() {
        assert!(host_matches_pattern("api.stripe.com", "api.stripe.com"));
        assert!(host_matches_pattern("API.STRIPE.COM.", "api.stripe.com"));
        assert!(host_matches_pattern("sub.api.example.com", "*.example.com"));
        assert!(!host_matches_pattern("example.com", "*.example.com"));
        assert!(!host_matches_pattern("notexample.com", "*.example.com"));
        // Reject TLD and IP wildcards
        assert!(!host_matches_pattern("evil.com", "*.com"));
        assert!(!host_matches_pattern("127.0.0.1", "*.0.0.1"));
        assert!(!host_matches_pattern("127.0.0.1", "*.1"));
        assert!(!host_matches_pattern("*.example.com", "*.example.com"));

        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("api.localhost"));
        assert!(is_loopback_host("[::1]:8080"));
        assert!(is_loopback_host("[::ffff:127.0.0.1]"));
        assert!(is_loopback_host("0.0.0.0"));
        assert!(is_loopback_host("0x7f000001"));
        assert!(is_loopback_host("2130706433"));
        assert!(is_loopback_host("127.1"));
        assert!(!is_loopback_host("127.0.0.1.evil.com"));

        assert!(host_pattern_subsumed_by("api.example.com", "*.example.com"));
        assert!(host_pattern_subsumed_by(
            "*.sub.example.com",
            "*.example.com"
        ));
        assert!(!host_pattern_subsumed_by(
            "*.example.com",
            "api.example.com"
        ));
        assert!(!host_pattern_subsumed_by("*", "*.example.com"));
        assert!(host_pattern_subsumed_by("*.example.com", "*"));
        assert!(!host_pattern_subsumed_by("*.com", "*"));
    }

    #[test]
    fn debug_and_serialize_never_leak_real_secret() {
        let b = PhantomTokenBinding::new(
            "stripe",
            "STRIPE_API_KEY",
            "sk_live_SUPER_SECRET_999",
            "https://api.stripe.com",
        )
        .unwrap();
        let dbg = format!("{b:?}");
        assert!(!dbg.contains("sk_live_SUPER_SECRET_999"));
        assert!(dbg.contains("[REDACTED]"));

        let json = serde_json::to_string(&b).unwrap();
        assert!(!json.contains("sk_live_SUPER_SECRET_999"));
        assert!(b.phantom_token.starts_with(PHANTOM_TOKEN_PREFIX));
        assert_eq!(b.pinned_hosts, vec!["api.stripe.com:443".to_string()]);
        assert_eq!(b.pinned_scheme.as_deref(), Some("https"));
    }

    #[test]
    fn redact_text_scrubs_raw_base64_hex_shifted_b64_and_url_encoded() {
        let secret = "sk+live/secret=42&token";
        let b =
            PhantomTokenBinding::new("demo", "DEMO_KEY", secret, "http://127.0.0.1:8080").unwrap();
        let b64 = STANDARD.encode(secret.as_bytes());
        let url_enc = percent_encode(secret, true);
        let hex_enc = hex_encode(secret.as_bytes());
        let shifted = STANDARD.encode(format!("X{secret}Y").as_bytes());
        let input = format!("raw={secret} b64={b64} url={url_enc} hex={hex_enc} shift={shifted}");
        let out = b.redact_text(&input);
        assert!(!out.contains(secret));
        assert!(!out.contains(&b64));
        assert!(!out.contains(&url_enc));
        assert!(!out.contains(&hex_enc));
        assert!(!out.contains(&shifted));
    }

    #[test]
    fn normalize_http_path_defends_against_traversal_double_encoding_and_matrix_params() {
        assert_eq!(normalize_http_path("/v1/../admin/keys?x=1"), "/admin/keys");
        assert_eq!(normalize_http_path("//%61dmin/secret"), "/admin/secret");
        assert_eq!(normalize_http_path("/%2561dmin/keys"), "/admin/keys");
        assert_eq!(normalize_http_path("/admin;x=1/keys"), "/admin/keys");
        assert!(path_matches_prefix("/admin/secret", "/admin"));
        assert!(path_matches_prefix("/ADMIN/secret", "/admin"));
        assert!(!path_matches_prefix("/administrator", "/admin"));
    }

    #[test]
    fn normalize_request_target_preserves_percent_encoding_and_strips_control_chars() {
        assert_eq!(
            normalize_request_target("/v1/foo/../safe/ok?x=1"),
            "/v1/safe/ok?x=1"
        );
        // Encoded segments MUST NOT be decoded into raw slashes, spaces, or CRLF!
        assert_eq!(
            normalize_request_target("/api/approvals/foo%2Fbar%20baz/approve"),
            "/api/approvals/foo%2Fbar%20baz/approve"
        );
        assert_eq!(
            normalize_request_target("/api/approvals/id%0D%0AEvil%3A%201/approve"),
            "/api/approvals/id%0D%0AEvil%3A%201/approve"
        );
        assert_eq!(
            normalize_request_target("/api/items/%2520double?q=a%20b"),
            "/api/items/%2520double?q=a%20b"
        );
        // Raw CR/LF/control/whitespace cannot reach the request line.
        let cleaned = normalize_request_target("/api/items/a\r\nX-Injected: 1?k=v\r\n");
        assert!(!cleaned.contains('\r'));
        assert!(!cleaned.contains('\n'));
        assert!(!cleaned.contains(' '));
    }

    #[test]
    fn normalize_unix_timestamp_secs_converts_milliseconds_to_seconds() {
        assert_eq!(normalize_unix_timestamp_secs(1_700_000_000), 1_700_000_000);
        assert_eq!(
            normalize_unix_timestamp_secs(1_700_000_000_000),
            1_700_000_000
        );
        assert_eq!(normalize_unix_timestamp_secs(10_000_000_000), 10_000_000_000);
        assert_eq!(normalize_unix_timestamp_secs(10_000_000_001), 10_000_000);
    }

    #[test]
    fn ed25519_envelope_signing_verifies_and_detects_tampering() {
        let pkcs8 = generate_ed25519_pkcs8().unwrap();
        let mut env = AutonomousEnvelope::new("env_sig", "task_sig");
        env.capital.max_budget_cents = 500;
        env.network.allowed_hosts = vec!["api.stripe.com".into()];
        env.sign_envelope(&pkcs8).unwrap();
        assert!(env.signer_public_key.is_some());
        assert!(env.signature.is_some());
        env.verify_envelope_signature().unwrap();

        // Tampering any field breaks verification!
        let mut tampered = env.clone();
        tampered.capital.max_budget_cents = 501;
        assert!(tampered.verify_envelope_signature().is_err());

        let mut tampered_host = env.clone();
        tampered_host.network.allowed_hosts.push("evil.com".into());
        assert!(tampered_host.verify_envelope_signature().is_err());
    }

    #[test]
    fn from_json_strict_supports_cloud_camel_case_and_rejects_unknown_fields() {
        let cloud_json = r#"{
            "id": "env_cloud_1",
            "taskId": "mission_1",
            "expiresAtMs": 1800000000000,
            "capital": {
                "maxBudgetCents": 2500,
                "maxSingleTxCents": 500,
                "failClosedOnUnknownCost": true
            },
            "dataSecurity": {
                "allowedHosts": ["api.stripe.com"],
                "allowedMethods": ["GET", "POST"],
                "deniedPathPrefixes": ["/admin"],
                "dlpBlockPatterns": ["SECRET_MARKER"],
                "trustedDlpHosts": ["vault.example.com"],
                "redactSecrets": true
            },
            "reputationRisk": {
                "allowExternalComms": false,
                "allowPublicPublish": false,
                "allowDestructiveWrites": false
            },
            "circuitBreaker": {
                "maxRequestsPerMinute": 45,
                "maxConsecutiveErrors": 4,
                "maxExfiltrationAttempts": 1,
                "thrashMaxRepeats": 6
            }
        }"#;
        let env = AutonomousEnvelope::from_json_strict(cloud_json).unwrap();
        assert_eq!(env.id, "env_cloud_1");
        assert_eq!(env.task_id, "mission_1");
        assert_eq!(env.expires_at_unix, Some(1_800_000_000));
        assert_eq!(env.capital.max_budget_cents, 2500);
        assert_eq!(env.capital.max_single_tx_cents, 500);
        assert!(env.capital.fail_closed_on_unknown_cost);
        assert_eq!(env.network.allowed_hosts, vec!["api.stripe.com"]);
        assert_eq!(env.network.allowed_methods, vec!["GET", "POST"]);
        assert_eq!(env.network.denied_path_prefixes, vec!["/admin"]);
        assert_eq!(env.data_security.dlp_block_patterns, vec!["SECRET_MARKER"]);
        assert_eq!(env.circuit_breaker.thrash_max_repeats, 6);

        // Unknown field MUST fail closed!
        let typo_json = r#"{"id":"env_bad","taskId":"t1","expiresAt":9999}"#;
        assert!(AutonomousEnvelope::from_json_strict(typo_json).is_err());
    }

    #[test]
    fn atomic_fanout_budget_split_and_depth_cap() {
        let mut parent = AutonomousEnvelope::new("env_root", "task_root");
        parent.capital.max_budget_cents = 1000;
        parent.capital.max_single_tx_cents = 500;
        parent.network.allowed_hosts = vec!["api.example.com".into()];

        let tmpl = parent.clone();
        let c1 = parent.attenuate_reserve(400, &tmpl).unwrap();
        let c2 = parent.attenuate_reserve(400, &tmpl).unwrap();
        assert_eq!(c1.capital.max_budget_cents, 400);
        assert_eq!(c2.capital.max_budget_cents, 400);
        assert_eq!(parent.capital.spent_cents, 800);
        // Third child asking for 300c exceeds remaining 200c!
        assert!(parent.attenuate_reserve(300, &tmpl).is_err());
        let c3 = parent.attenuate_reserve(200, &tmpl).unwrap();
        assert_eq!(c3.capital.max_budget_cents, 200);
        assert_eq!(parent.capital.spent_cents, 1000);

        // Depth cap (max 8)
        let mut cur = AutonomousEnvelope::new("env_d0", "task_d");
        cur.network.allowed_hosts = vec!["api.example.com".into()];
        for d in 1..=MAX_ATTENUATION_DEPTH {
            let next = cur.attenuate(&cur).unwrap();
            assert_eq!(next.attenuation_depth, d);
            cur = next;
        }
        assert!(cur.attenuate(&cur).is_err());
    }

    #[test]
    fn stream_redactor_catches_cross_chunk_secrets_and_flushes_sse_lines() {
        let secret = "sk_live_STREAM_SECRET_123456";
        let env = AutonomousEnvelope::new("env_sr", "task_sr");
        let b = PhantomTokenBinding::new("s", "K", secret, "http://127.0.0.1:8080").unwrap();
        let rt = EnvelopeRuntime::new(env, vec![b]);

        let mut redactor = rt.stream_redactor();
        // Split secret right in the middle across 2 chunks
        let split = secret.len() / 2;
        let part1 = format!("data: prefix {}", &secret[..split]);
        let part2 = format!("{} suffix\n\n", &secret[split..]);
        let mut out = Vec::new();
        out.extend_from_slice(&redactor.push(part1.as_bytes()));
        out.extend_from_slice(&redactor.push(part2.as_bytes()));
        out.extend_from_slice(&redactor.finish());
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains(secret), "leaked secret: {text}");
        assert!(
            text.contains(REDACTED_PLACEHOLDER),
            "missing placeholder: {text}"
        );
    }

    #[test]
    fn extract_llm_token_usage_handles_openai_and_anthropic_sse() {
        let openai_json = br#"{"id":"chatcmpl-1","usage":{"prompt_tokens":120,"completion_tokens":45,"total_tokens":165}}"#;
        let u1 = extract_llm_token_usage(openai_json).unwrap();
        assert_eq!(u1.input_tokens, 120);
        assert_eq!(u1.output_tokens, 45);
        assert_eq!(u1.total_tokens, 165);

        let anthropic_sse = b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":88}}}\n\nevent: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":33}}\n\n";
        let u2 = extract_llm_token_usage(anthropic_sse).unwrap();
        assert_eq!(u2.input_tokens, 88);
        assert_eq!(u2.output_tokens, 33);
        assert_eq!(u2.total_tokens, 121);
    }
}
