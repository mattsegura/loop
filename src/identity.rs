// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Cryptographic machine identity (`device.key`), SHA-256 helpers, and pairing tickets (`loop1_...`).

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use iroh::SecretKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::sys::{atomic_write_file, ensure_private_dir, set_private_file_mode};

pub const TICKET_PREFIX: &str = "loop1_";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InviteTicket {
    pub v: u8,
    pub endpoint_id: String,
    pub host_name: String,
    #[serde(default)]
    pub addrs: Vec<String>,
    #[serde(default)]
    pub relay_url: Option<String>,
    pub code: String,
    pub expires_at: u64,
    #[serde(default)]
    pub auto_allow: bool,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn default_data_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("LOOP_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".loop").join("pipe");
        }
    }
    PathBuf::from(".loop-pipe")
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| anyhow!("OS CSPRNG failed: {e}"))?;
    Ok(buf)
}

pub fn sha256_hex(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    hex_encode(&digest)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Generates a readable high-entropy invite code (`LOOP-XXXX-XXXX-XXXX`).
pub fn generate_invite_code() -> Result<String> {
    const ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let raw = random_bytes::<16>()?;
    let chars: Vec<char> = raw
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect();
    Ok(format!(
        "LOOP-{}-{}-{}-{}",
        chars[0..4].iter().collect::<String>(),
        chars[4..8].iter().collect::<String>(),
        chars[8..12].iter().collect::<String>(),
        chars[12..16].iter().collect::<String>(),
    ))
}

/// Loads or creates the 32-byte raw Ed25519 key (`0600` on Unix) used directly by `iroh`.
pub fn load_or_create_secret_key(data_dir: &Path) -> Result<SecretKey> {
    ensure_private_dir(data_dir)?;

    let key_path = data_dir.join("device.key");
    match std::fs::symlink_metadata(&key_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(anyhow!(
                    "Refusing to read symlinked device key: {}",
                    key_path.display()
                ));
            }
            if !meta.is_file() {
                return Err(anyhow!(
                    "Expected regular file at {}, found non-file",
                    key_path.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let my_uid = crate::sys::geteuid();
                if meta.uid() != my_uid {
                    return Err(anyhow!(
                        "Refusing to read device key {} owned by uid {} (expected {})",
                        key_path.display(),
                        meta.uid(),
                        my_uid
                    ));
                }
            }
            let bytes = std::fs::read(&key_path)
                .with_context(|| format!("Failed to read {}", key_path.display()))?;
            let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                anyhow!("Invalid device.key length (expected 32 raw Ed25519 bytes)")
            })?;
            set_private_file_mode(&key_path)?;
            return Ok(SecretKey::from_bytes(&arr));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("Failed to inspect {}", key_path.display()));
        }
    }

    let mut seed = random_bytes::<32>()?;
    let key = SecretKey::from_bytes(&seed);
    let mut raw = key.to_bytes();
    let write_res = atomic_write_private(&key_path, &raw);
    zero_bytes(&mut raw);
    zero_bytes(&mut seed);
    write_res?;
    Ok(key)
}

fn zero_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub fn short_device_id(endpoint_id: &str) -> String {
    let prefix: String = endpoint_id.chars().take(16).collect();
    format!("dev_{prefix}")
}

pub fn encode_ticket(ticket: &InviteTicket) -> Result<String> {
    let json = serde_json::to_vec(ticket)?;
    Ok(format!("{TICKET_PREFIX}{}", URL_SAFE_NO_PAD.encode(json)))
}

pub fn decode_ticket(raw: &str) -> Result<InviteTicket> {
    let trimmed = raw.trim();
    let payload = trimmed
        .strip_prefix(TICKET_PREFIX)
        .ok_or_else(|| anyhow!("Invalid invite ticket (expected {TICKET_PREFIX}...)"))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .context("Failed to decode base64url invite ticket")?;
    let ticket: InviteTicket =
        serde_json::from_slice(&bytes).context("Failed to parse invite ticket JSON")?;
    if ticket.v != 1 {
        return Err(anyhow!("Unsupported invite ticket version {}", ticket.v));
    }
    if ticket.endpoint_id.trim().is_empty() || ticket.code.trim().is_empty() {
        return Err(anyhow!("Invite ticket is missing endpointId or code"));
    }
    Ok(ticket)
}

pub fn default_machine_name() -> String {
    if let Ok(name) = std::env::var("LOOP_NAME") {
        let s = sanitize_label(&name);
        if !s.is_empty() {
            return s;
        }
    }
    if let Ok(name) = std::env::var("HOSTNAME") {
        let s = sanitize_label(&name);
        if !s.is_empty() {
            return s;
        }
    }
    if let Ok(output) = std::process::Command::new("hostname").arg("-s").output() {
        if output.status.success() {
            let s = sanitize_label(&String::from_utf8_lossy(&output.stdout));
            if !s.is_empty() {
                return s;
            }
        }
    }
    "loop-node".to_string()
}

pub fn sanitize_label(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else if ch.is_whitespace() && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 48 {
            break;
        }
    }
    out.trim_matches(|c| c == '-' || c == '.').to_string()
}

pub fn atomic_write_private(path: &Path, data: &[u8]) -> Result<()> {
    let suffix = hex_encode(&random_bytes::<6>()?);
    atomic_write_file(path, data, true, &suffix)
}

pub fn atomic_write_public(path: &Path, data: &[u8]) -> Result<()> {
    let suffix = hex_encode(&random_bytes::<6>()?);
    atomic_write_file(path, data, false, &suffix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_round_trip() {
        let ticket = InviteTicket {
            v: 1,
            endpoint_id: "a".repeat(64),
            host_name: "workstation".into(),
            addrs: vec!["127.0.0.1:4433".into()],
            relay_url: None,
            code: "LOOP-AAAA-BBBB-CCCC-DDDD".into(),
            expires_at: 9999999999,
            auto_allow: false,
        };
        let encoded = encode_ticket(&ticket).unwrap();
        assert!(encoded.starts_with(TICKET_PREFIX));
        let decoded = decode_ticket(&encoded).unwrap();
        assert_eq!(decoded.endpoint_id, ticket.endpoint_id);
        assert_eq!(decoded.host_name, "workstation");
        assert_eq!(decoded.code, ticket.code);
    }
}
