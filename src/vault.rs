// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
//! Read-only compatibility with Loop Hub's vault.mjs and vault-envelope.mjs.
//! The document version and per-item AAD version are independent. Only the
//! value is encrypted. HTTP metadata must come from a trusted local Vault.

use std::path::{Path, PathBuf};
use std::{env, fs, io};

use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::envelope::{has_explicit_port, parse_http_url, PhantomTokenBinding};
use crate::identity::sha256_hex;
use crate::wrap::{ServicePreset, SERVICE_PRESETS};

type SecretBytes = Zeroizing<Vec<u8>>;
pub type VaultBinding = (PhantomTokenBinding, Vec<String>);

/// Hub data-dir.mjs uses a separate location from Core's LOOP_DIR.
pub fn default_dir() -> Result<PathBuf> {
    if let Some(dir) = env::var_os("LOOP_HUB_DATA").filter(|d| !d.is_empty()) {
        return Ok(std::path::absolute(dir)?);
    }
    let home = || env::home_dir().context("Cannot locate home directory. Use --vault-dir");
    if cfg!(target_os = "macos") {
        Ok(home()?.join("Library/Application Support/Loop Hub"))
    } else {
        let data = match env::var_os("XDG_DATA_HOME").filter(|d| !d.is_empty()) {
            Some(dir) => PathBuf::from(dir),
            None => home()?.join(".local/share"),
        };
        Ok(data.join("loop-hub"))
    }
}

fn read_optional(path: &Path) -> Result<Option<SecretBytes>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => bail!("Cannot read Vault key material"),
    }
}

fn parse_encoded_key(raw: &[u8]) -> Result<SecretBytes> {
    let raw = raw.trim_ascii();
    let mut key = Zeroizing::new(Vec::with_capacity(32));
    if raw.len() == 64 && raw.iter().all(u8::is_ascii_hexdigit) {
        for pair in raw.chunks_exact(2) {
            let digit = |b: u8| (b as char).to_digit(16).unwrap() as u8;
            key.push(digit(pair[0]) * 16 + digit(pair[1]));
        }
    } else {
        let engine = if raw.ends_with(b"=") {
            &STANDARD
        } else {
            &STANDARD_NO_PAD
        };
        engine
            .decode_vec(raw, &mut key)
            .map_err(|_| anyhow!("Invalid base64 Vault key"))?;
    }
    ensure!(key.len() == 32, "Expected a 32-byte Vault key");
    Ok(key)
}

fn configured_kek() -> Result<Option<SecretBytes>> {
    let inline = Zeroizing::new(env::var("LOOP_VAULT_KEK").unwrap_or_default());
    let file = env::var("LOOP_VAULT_KEK_FILE").unwrap_or_default();
    if !inline.trim().is_empty() {
        ensure!(
            file.trim().is_empty(),
            "Set only one of LOOP_VAULT_KEK and LOOP_VAULT_KEK_FILE"
        );
        return parse_encoded_key(inline.as_bytes()).map(Some);
    }
    if file.trim().is_empty() {
        return Ok(None);
    }
    let raw = read_optional(Path::new(file.trim()))?.context("Missing LOOP_VAULT_KEK_FILE")?;
    if raw.len() == 32 {
        Ok(Some(raw))
    } else {
        parse_encoded_key(&raw).map(Some)
    }
}

fn open_record(key: &[u8], record: &Value, aad: &[u8]) -> Result<SecretBytes> {
    let decode = |field: &str| {
        let encoded = record[field]
            .as_str()
            .context("Missing encrypted Vault field")?;
        STANDARD
            .decode(encoded)
            .map_err(|_| anyhow!("Invalid Vault encoding"))
    };
    let iv = decode("iv")?;
    let nonce = Nonce::try_assume_unique_for_key(&iv).map_err(|_| anyhow!("Invalid Vault IV"))?;
    let tag = decode("tag")?;
    ensure!(tag.len() == AES_256_GCM.tag_len(), "Invalid Vault tag");
    let mut buf = Zeroizing::new(decode("data")?);
    buf.extend_from_slice(&tag);
    let key = UnboundKey::new(&AES_256_GCM, key).map_err(|_| anyhow!("Invalid Vault key"))?;
    let len = LessSafeKey::new(key)
        .open_in_place(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| anyhow!("Vault authentication failed"))?
        .len();
    buf.truncate(len);
    Ok(buf)
}

fn unwrap_dek(kek: &[u8], envelope: &Value) -> Result<SecretBytes> {
    let hash = sha256_hex(kek);
    let id = &hash[..16];
    ensure!(
        envelope["version"] == 1 && envelope["kek"] == id,
        "Invalid vault.dek or mismatched Vault KEK"
    );
    let dek = open_record(kek, envelope, format!("loop:vault:dek:v1:{id}").as_bytes())?;
    ensure!(dek.len() == 32, "Invalid Vault data key");
    Ok(dek)
}

fn keychain_account(dir: &Path) -> Result<String> {
    // Match Node path.resolve (lexical normalization, no symlink resolution).
    let mut normalized = PathBuf::new();
    for part in std::path::absolute(dir)?.components() {
        if part == std::path::Component::ParentDir {
            normalized.pop();
        } else {
            normalized.push(part);
        }
    }
    let hash = sha256_hex(normalized.to_string_lossy().as_bytes());
    Ok(format!("vault-{}", &hash[..16]))
}

async fn keychain_key(dir: &Path) -> Result<SecretBytes> {
    let account = keychain_account(dir)?;
    let mut cmd = if cfg!(target_os = "macos") {
        let mut cmd = tokio::process::Command::new("/usr/bin/security");
        cmd.args([
            "find-generic-password",
            "-s",
            "sh.useloop.vault",
            "-a",
            &account,
            "-w",
        ]);
        cmd
    } else if cfg!(target_os = "linux") {
        let mut cmd = tokio::process::Command::new("/usr/bin/secret-tool");
        cmd.args(["lookup", "service", "sh.useloop.vault", "account", &account]);
        cmd
    } else {
        bail!("Missing vault.key and no supported OS keychain");
    };
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        cmd.kill_on_drop(true)
            .stderr(std::process::Stdio::null())
            .output(),
    )
    .await
    .context("Vault keychain timed out")?
    .context("Vault keychain unavailable")?;
    let encoded = Zeroizing::new(output.stdout);
    ensure!(
        output.status.success(),
        "Vault key missing from OS keychain"
    );
    parse_encoded_key(&encoded)
}

async fn data_key(dir: &Path) -> Result<SecretBytes> {
    let kek = configured_kek()?;
    let keychain =
        env::var("LOOP_VAULT_KEYSTORE").is_ok_and(|v| v.trim().eq_ignore_ascii_case("keychain"));
    ensure!(
        !(keychain && kek.is_some()),
        "Cannot combine Vault KEK and keychain"
    );
    if let Some(bytes) = read_optional(&dir.join("vault.dek"))? {
        let kek = kek.context("Sealed Vault requires LOOP_VAULT_KEK or LOOP_VAULT_KEK_FILE")?;
        let envelope = serde_json::from_slice(&bytes).map_err(|_| anyhow!("Invalid vault.dek"))?;
        let dek = unwrap_dek(&kek, &envelope)?;
        if let Some(raw) = read_optional(&dir.join("vault.key"))? {
            ensure!(raw == dek, "vault.key and vault.dek disagree");
        }
        return Ok(dek);
    }
    if let Some(raw) = read_optional(&dir.join("vault.key"))? {
        ensure!(!keychain, "vault.key conflicts with keychain mode");
        ensure!(
            raw.len() == 32,
            "vault.key must contain exactly 32 raw bytes"
        );
        return Ok(raw);
    }
    ensure!(kek.is_none(), "Missing vault.dek and vault.key");
    keychain_key(dir).await
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct HttpBinding {
    base_url: Option<String>,
    hosts: Vec<String>,
    header: Option<String>,
    prefix: Option<String>,
}

fn normalized(name: &str) -> String {
    name.to_ascii_uppercase().replace(['-', '.'], "_")
}

fn preset_for(name: &str) -> Option<&'static ServicePreset> {
    SERVICE_PRESETS
        .iter()
        .find(|p| p.service.eq_ignore_ascii_case(name) || p.secret_env_vars.contains(&name))
}

fn http_binding(entry: &Value) -> Option<&Value> {
    let meta = &entry["meta"];
    entry
        .get("http")
        .or_else(|| meta.get("http"))
        .or_else(|| (meta.get("baseUrl").is_some() || meta.get("hosts").is_some()).then_some(meta))
}

fn http_target(
    http: &HttpBinding,
    preset: Option<&ServicePreset>,
) -> Result<(String, Vec<String>)> {
    let url = http
        .base_url
        .clone()
        .or_else(|| http.hosts.first().map(|host| format!("https://{host}")))
        .or_else(|| preset.map(|p| p.upstream_url.to_owned()))
        .context("Vault HTTP binding needs baseUrl or hosts")?;
    let invalid = || anyhow!("Invalid Vault HTTP host or base URL");
    ensure!(
        !url.contains(['*', '?', '#', '\\'])
            && !url.chars().any(|c| c.is_control() || c.is_whitespace()),
        "Invalid Vault base URL"
    );
    let base = parse_http_url(&url).map_err(|_| invalid())?;
    let mut pins = Vec::new();
    for host in &http.hosts {
        ensure!(
            !host.contains(['*', '/', '?', '#'])
                && !host.chars().any(|c| c.is_control() || c.is_whitespace()),
            "Invalid Vault HTTP host"
        );
        let mut pin =
            parse_http_url(&format!("{}://{host}", base.scheme)).map_err(|_| invalid())?;
        // A bare hostname identifying the base URL inherits its explicit port.
        if pin.host == base.host && !has_explicit_port(host) {
            pin.port = base.port;
        }
        let addr = pin.connect_addr();
        if !pins.contains(&addr) {
            pins.push(addr);
        }
    }
    if pins.is_empty() {
        pins.push(base.connect_addr());
    }
    ensure!(
        pins.contains(&base.connect_addr()),
        "Vault base URL is outside its HTTP host pins"
    );
    Ok((url, pins))
}

fn bind_entry(
    key: &[u8],
    name: &str,
    entry: &Value,
    preset: Option<&ServicePreset>,
) -> Result<VaultBinding> {
    let http: HttpBinding = match http_binding(entry) {
        Some(value) => {
            HttpBinding::deserialize(value).map_err(|_| anyhow!("Invalid Vault HTTP binding"))?
        }
        None => HttpBinding::default(),
    };
    let (url, hosts) = http_target(&http, preset)?;
    let header = http
        .header
        .as_deref()
        .unwrap_or_else(|| preset.map_or("Authorization", |p| p.inject_header));
    let prefix = http.prefix.as_deref().unwrap_or_else(|| match preset {
        Some(p) if header.eq_ignore_ascii_case(p.inject_header) => p.inject_prefix,
        _ if header.eq_ignore_ascii_case("authorization") => "Bearer ",
        _ => "",
    });
    ensure!(
        !header.is_empty()
            && header
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            && !crate::proxy::is_stripped_forward_header(header)
            && !prefix.chars().any(char::is_control),
        "Invalid Vault HTTP header"
    );

    let mut env_var = normalized(name);
    let service = match preset {
        Some(p) => {
            if !p.secret_env_vars.contains(&env_var.as_str()) {
                env_var = p.secret_env_vars[0].to_string();
            }
            p.service.to_string()
        }
        None => env_var.to_ascii_lowercase(),
    };
    let aad = match entry.get("aadVersion") {
        None => String::new(),
        Some(v) if v == 1 => String::new(),
        Some(v) if v == 2 || v == 3 => format!("loop:vault:v2:{name}"),
        _ => bail!("Unsupported Vault AAD version"),
    };
    // The decrypted bytes are the value itself, not a JSON wrapper. Never
    // accept a plaintext "value" field from disk, even for legacy records.
    let value = open_record(key, entry, aad.as_bytes())?;
    let secret =
        std::str::from_utf8(&value).map_err(|_| anyhow!("Invalid Vault secret encoding"))?;
    ensure!(
        !secret.trim().is_empty() && !secret.chars().any(char::is_control),
        "Invalid Vault HTTP secret"
    );
    let mut binding = PhantomTokenBinding::new(service, env_var, secret, url)
        .map_err(|_| anyhow!("Invalid Vault binding"))?
        .with_header(header, prefix);
    binding.pinned_hosts.clone_from(&hosts);
    Ok((binding, hosts))
}

fn bindings(
    document: &Value,
    key: &[u8],
    selectors: &[String],
    keys: &[String],
) -> Result<Vec<VaultBinding>> {
    let entries = document["entries"]
        .as_object()
        .context("Invalid Vault entries")?;
    let mut results = Vec::new();
    let mut matched = vec![false; selectors.len() + keys.len()];
    for (name, entry) in entries {
        let var = normalized(name);
        if name.starts_with("__")
            || var.starts_with("LOOP_INTERNAL_")
            || entry["kind"] == "explicit_arg_secret"
            || !entry["source"].is_null()
            || (!entry["type"].is_null() && entry["type"] != "api_key")
        {
            continue;
        }
        let preset = preset_for(&var);
        // Labels and allowedSinks describe the item and its connections.
        // Neither grants additional HTTP destinations or names a credential.
        if preset.is_none() && http_binding(entry).is_none() {
            continue;
        }
        let mut selected = matched.is_empty();
        for (i, s) in selectors.iter().chain(keys).enumerate() {
            let hit = if i < selectors.len() {
                normalized(s) == var || preset.is_some_and(|p| p.service.eq_ignore_ascii_case(s))
            } else {
                s == name
            };
            if hit {
                matched[i] = true;
                selected = true;
            }
        }
        if selected {
            results.push(bind_entry(key, name, entry, preset)?);
        }
    }
    ensure!(
        matched.iter().all(|v| *v),
        "Requested Vault key or service has no eligible HTTP binding"
    );
    Ok(results)
}

/// Decrypt only the requested items. Empty filters select all eligible entries.
pub async fn load_bindings(
    dir: &Path,
    selectors: &[String],
    keys: &[String],
) -> Result<Vec<VaultBinding>> {
    let bytes = Zeroizing::new(fs::read(dir.join("vault.json")).context("Cannot read vault.json")?);
    let doc = serde_json::from_slice(&bytes).map_err(|_| anyhow!("Invalid vault.json"))?;
    bindings(&doc, &data_key(dir).await?, selectors, keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KEY: &[u8; 32] = &[0x42; 32];

    // Fixed Node crypto.createCipheriv("aes-256-gcm", ...) vectors, generated
    // independently of the Rust reader. The spelling of the key is part of AAD.
    fn document() -> Value {
        json!({
            "version": 1,
            "entries": {
                "OpenAI.api-key": {
                    "iv":"AQEBAQEBAQEBAQEB", "tag":"uIKorXFUneZEzSHgPwnMmw==",
                    "data":"XsKbdO069aW6IoCvynjLrsTile77zbt2LQ==", "aadVersion":2,
                    "type":"api_key", "kind":"api_key", "masked":"••••",
                    "allowedSinks":["unrelated.example"], "label":"Different name"
                },
                "CUSTOM_KEY": {
                    "iv":"AgICAgICAgICAgIC", "tag":"LRWCOYD0BYqivZ2CjOUDzw==",
                    "data":"noBhY7+FevDUxOdZr5LanOJtdKb5zBk=",
                    "meta":{"http":{"baseUrl":"https://one.example:8443/v1",
                        "hosts":["one.example","two.example:9443"],"header":"X-Access","prefix":"Token "}}
                },
                "STRIPE_API_KEY": {
                    "iv":"BAQEBAQEBAQEBAQE","tag":"tfo2Gahm1ZjY4n2NJHouPg==",
                    "data":"VW7NMPUZHmyr4tGz79+Q26xUKuoyRTs=", "aadVersion":2,
                    "http":{"hosts":["stripe.example"], "header":"X-Key","prefix":""}
                },
                "__anything":{"http":{"hosts":["bad.example"]}},
                "LOOP_INTERNAL_AUTH":{"http":{"hosts":["bad.example"]}},
                "NOTION_API_KEY":{"kind":"explicit_arg_secret"},
                "ANTHROPIC_API_KEY":{"type":"login"},
                "GITHUB_TOKEN":{"source":"external"},
                "UNRELATED":{"label":"OPENAI_API_KEY"}
            },
            "syncVersions": {}
        })
    }

    #[test]
    fn account_uses_node_resolved_directory_without_following_symlinks() {
        assert_eq!(
            keychain_account(Path::new("/example/sub/../Loop Hub/")).unwrap(),
            "vault-856cabb80162a90e"
        );
    }

    #[test]
    fn all_preset_aliases_reuse_sdk_headers_and_exact_network_pins() {
        let mut legacy = document()["entries"]["CUSTOM_KEY"].take();
        legacy.as_object_mut().unwrap().remove("meta");
        for preset in SERVICE_PRESETS {
            for &alias in preset.secret_env_vars {
                let name = alias.to_ascii_lowercase().replace('_', "-");
                let doc = json!({"version":2, "entries":{(name):legacy}});
                let items = bindings(&doc, KEY, &[preset.service.into()], &[]).unwrap();
                let (binding, hosts) = &items[0];
                assert_eq!(binding.service, preset.service);
                assert_eq!(binding.env_var, alias);
                assert_eq!(binding.inject_header, preset.inject_header);
                assert_eq!(binding.inject_prefix, preset.inject_prefix);
                assert_eq!(hosts, &[format!("{}:443", preset.upstream_host)]);
                assert_eq!(&binding.pinned_hosts, hosts);
            }
        }
    }

    #[test]
    fn opens_legacy_and_authenticated_records_filters_internal_and_honors_http() {
        let items = bindings(&document(), KEY, &[], &[]).unwrap();
        assert_eq!(items.len(), 3);
        let lookup = |name: &str| items.iter().find(|(b, _)| b.service == name).unwrap();
        let (openai, allowed) = lookup("openai");
        assert_eq!(openai.env_var, "OPENAI_API_KEY");
        assert_eq!(openai.real_secret, "sk-synthetic-openai-value");
        assert_eq!(allowed, &["api.openai.com:443"]);
        assert_eq!(openai.inject_prefix, "Bearer ");
        let (custom, allowed) = lookup("custom_key");
        assert_eq!(custom.real_secret, "legacy-synthetic-secret");
        assert_eq!(custom.inject_header, "X-Access");
        assert_eq!(custom.inject_prefix, "Token ");
        assert_eq!(allowed, &["one.example:8443", "two.example:9443"]);
        assert!(!custom.is_pinned_target("http", "one.example:8443"));
        assert!(!custom.is_pinned_target("https", "one.example:443"));
        let (stripe, allowed) = lookup("stripe");
        assert_eq!(stripe.env_var, "STRIPE_API_KEY");
        assert_eq!(stripe.inject_header, "X-Key");
        assert!(stripe.inject_prefix.is_empty());
        assert_eq!(allowed, &["stripe.example:443"]);
        assert!(!format!("{items:?}").contains("synthetic"));
        assert!(!serde_json::to_string(&items).unwrap().contains("synthetic"));
    }

    #[test]
    fn rejects_tampered_tag_ciphertext_key_name_and_downgrade() {
        for (field, bad) in [
            ("tag", json!("AIKorXFUneZEzSHgPwnMmw==")),
            ("data", json!("AsKbdO069aW6IoCvynjLrsTile77zbt2LQ==")),
            ("iv", json!("AQEB")),
            ("aadVersion", json!(1)),
            ("aadVersion", json!(5)),
        ] {
            let mut doc = document();
            doc["entries"]["OpenAI.api-key"][field] = bad;
            let err = bindings(&doc, KEY, &[], &[]).unwrap_err();
            assert!(!format!("{err:#}").contains("synthetic"));
        }
        let renamed = json!({"entries":{"OPENAI_API_KEY":document()["entries"]["OpenAI.api-key"]}});
        assert!(bindings(&renamed, KEY, &[], &[]).is_err());
        assert!(bindings(
            &json!({"entries":{"OPENAI_API_KEY":{"value":"plaintext"}}}),
            KEY,
            &[],
            &[]
        )
        .is_err());
    }

    #[test]
    fn select_before_decrypt_and_fail_on_missing_key() {
        let mut doc = document();
        doc["entries"]["CUSTOM_KEY"]["tag"] = json!("bad");
        let selected = bindings(&doc, KEY, &["OpenAI".into()], &["STRIPE_API_KEY".into()]).unwrap();
        assert_eq!(selected.len(), 2);
        for key in ["__anything", "MISSING", "CUSTOM_KEY"] {
            assert!(bindings(&doc, KEY, &[], &[key.to_owned()]).is_err());
        }
    }

    #[test]
    fn rejects_unsafe_metadata_without_disclosing_it() {
        for http in [
            json!({"baseUrl":"https://bad.example", "hosts":["good.example"]}),
            json!({"baseUrl":"https://synthetic@example.com"}),
            json!({"hosts":["*.example"]}),
            json!({"hosts":["example.com"], "header":"Host"}),
            json!({"hosts":["example.com"], "prefix":"synthetic\r\nX: bad"}),
        ] {
            let mut doc = document();
            doc["entries"]["STRIPE_API_KEY"]["http"] = http;
            let err = bindings(&doc, KEY, &[], &[]).unwrap_err();
            assert!(!format!("{err:#}").contains("synthetic"));
        }
    }

    #[test]
    fn opens_node_sealed_dek_with_hex_and_base64_kek() {
        let mut env = json!({"version":1, "kek":"92a684adefd6ddaf",
            "iv":"AwMDAwMDAwMDAwMD", "tag":"NR17f1sE7qt61zy/RrrdjQ==",
            "data":"O7+kiohVBhPvHRjcg2jOWIYhs4tUTmPA3wgGqafBCoA="});
        for raw in [
            "24".repeat(32),
            STANDARD.encode([0x24; 32]),
            STANDARD_NO_PAD.encode([0x24; 32]),
        ] {
            let kek = parse_encoded_key(raw.as_bytes()).unwrap();
            assert_eq!(unwrap_dek(&kek, &env).unwrap().as_slice(), KEY);
        }
        assert!(unwrap_dek(&[0x25; 32], &env).is_err());
        env["tag"] = json!("AR17f1sE7qt61zy/RrrdjQ==");
        assert!(unwrap_dek(&[0x24; 32], &env).is_err());
    }
}
