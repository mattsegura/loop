// SPDX-License-Identifier: AGPL-3.0-only
//! Owner-side agent enrollment and pinned tool scopes.
//! No MCP request can choose an agent name or mint an invitation.
use anyhow::{bail, ensure, Context, Result};
use loop_pipe::{
    client::rpc_call,
    identity::{atomic_write_private, hex_encode, now_unix_secs, random_bytes, short_device_id},
    protocol::{DaemonData as Data, DaemonRequest as Req},
    state::{parse_duration_secs, validate_target_name},
    sys::ensure_private_dir,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub generation: String,
    pub owner: String,
    pub scope: Scope,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Scope {
    pub grants: Vec<Grant>,
    pub expires: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Grant {
    pub endpoint: String,
    pub computer: String,
    pub tool: String,
    pub kind: String,
}

fn valid_generation(id: &str) -> bool {
    id.len() == 24 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn validate(name: &str) -> Result<()> {
    ensure!(
        validate_target_name(name)? == name && name.len() <= 36,
        "Use a short lowercase agent name"
    );
    Ok(())
}

fn file(root: &Path, name: &str) -> PathBuf {
    root.join("agents").join(format!("{name}.json"))
}

impl Profile {
    fn expired(&self) -> bool {
        self.scope
            .expires
            .is_some_and(|t| t <= now_unix_secs())
    }
    pub fn mode(&self) -> &'static str {
        if self.expired() {
            "Expired"
        } else {
            "Selected tools"
        }
    }
    pub fn load(root: &Path, name: &str) -> Result<Self> {
        validate(name)?;
        let p: Self = serde_json::from_slice(&fs::read(file(root, name)).with_context(|| {
            format!("No access for {name}. Ask the owner to run `loop setup` or `loop agents add {name} --only <tool>`.")
        })?)?;
        ensure!(valid_generation(&p.generation), "Invalid agent record");
        Ok(p)
    }
    pub fn active(root: &Path, name: &str) -> Result<Self> {
        let p = Self::load(root, name)?;
        ensure!(
            !p.expired(),
            "Access expired. Ask the owner to renew it in My agents."
        );
        Ok(p)
    }
    pub async fn connect(&self, root: &Path) -> Result<()> {
        let Data::Status(host) = rpc_call(root, &Req::Status)
            .await
            .context("This computer is offline. Start Loop with loop up.")?
        else {
            bail!("Missing host status")
        };
        ensure!(
            host.endpoint_id == self.owner,
            "Computer identity changed. Reconnect the agent."
        );
        Ok(())
    }
}

pub fn supported(kind: &str, allow_args: bool) -> bool {
    kind == "cmd" || (kind == "mcp" && !allow_args)
}

pub async fn available(root: &Path) -> Result<Vec<Grant>> {
    let Data::Map(data) = rpc_call(
        root,
        &Req::Map {
            query: None,
            peer: None,
        },
    )
    .await?
    else {
        bail!("Could not load My Loop")
    };
    Ok(data
        .targets
        .into_iter()
        .filter(|t| {
            supported(&t.kind, t.allow_args)
                && !t.endpoint_id.is_empty()
                && data.machines.iter().any(|m| {
                    m.endpoint_id == t.endpoint_id
                        && m.online
                        && m.availability == "online"
                        && m.loop_side.as_deref() == Some("yourLoop")
                })
        })
        .map(|t| Grant {
            endpoint: t.endpoint_id,
            computer: t.machine,
            tool: t.name,
            kind: t.kind,
        })
        .collect())
}

fn resolve_grants(available: &[Grant], names: &str, owner: &str) -> Result<Vec<Grant>> {
    let mut grants = Vec::new();
    for raw in names.split(',') {
        let raw = raw.trim();
        let (machine, name) = raw
            .split_once('/')
            .map_or((None, raw), |(m, t)| (Some(m), t));
        let name = validate_target_name(name)?;
        let mut matches = available.iter().filter(|g| {
            g.tool == name
                && match machine {
                    None => g.endpoint == owner,
                    Some(m) if m.eq_ignore_ascii_case("local") || m.eq_ignore_ascii_case("self") => {
                        g.endpoint == owner
                    }
                    Some(m) => {
                        g.computer.eq_ignore_ascii_case(m)
                            || short_device_id(&g.endpoint).eq_ignore_ascii_case(m)
                    }
                }
        });
        let g = matches.next().ok_or_else(|| {
            anyhow::anyhow!(
                "Choose an online command or MCP server from My Loop. Cannot share {raw}."
            )
        })?;
        ensure!(
            matches.next().is_none(),
            "Ambiguous name. Rename the computer before granting access."
        );
        if !grants.contains(g) {
            grants.push(g.clone());
        }
    }
    ensure!(!grants.is_empty(), "Select at least one tool.");
    Ok(grants)
}

pub async fn selected(root: &Path, names: &str) -> Result<Vec<String>> {
    let Data::Targets(list) = rpc_call(root, &Req::Targets).await? else {
        bail!("Cannot read available tools")
    };
    let mut result = Vec::new();
    for name in names.split(',') {
        let name = validate_target_name(name)?;
        ensure!(
            list.targets
                .iter()
                .any(|t| t.name == name && supported(&t.kind, t.allow_args)),
            "Choose an existing command or an explicit --mcp server. Cannot share {name} here."
        );
        if !result.contains(&name) {
            result.push(name);
        }
    }
    ensure!(!result.is_empty(), "Select at least one tool.");
    Ok(result)
}

pub async fn enroll_grants(
    root: &Path,
    name: &str,
    grants: Vec<Grant>,
    ttl: Option<u64>,
    replace: bool,
) -> Result<()> {
    validate(name)?;
    ensure!(!grants.is_empty(), "Select at least one tool.");
    let Data::Status(host) = rpc_call(root, &Req::Status).await? else {
        bail!("Start Loop first")
    };
    ensure!(
        host.plugin_ready,
        "Restart Loop with the plugin build before adding agents."
    );
    ensure_private_dir(&root.join("agents"))?;
    let _lock = loop_pipe::sys::DaemonLock::acquire(&root.join("agents"))?;
    let dest = file(root, name);
    if !replace {
        ensure!(
            !dest.try_exists()?,
            "Agent already enrolled. Revoke it first to change permissions."
        );
    }
    let profile = Profile {
        owner: host.endpoint_id,
        generation: hex_encode(&random_bytes::<12>()?),
        scope: Scope {
            grants,
            expires: ttl.map(|v| now_unix_secs().saturating_add(v)),
        },
    };
    atomic_write_private(&dest, &serde_json::to_vec(&profile)?)
}

pub async fn resolve_selected(root: &Path, names: &str) -> Result<Vec<Grant>> {
    let Data::Status(host) = rpc_call(root, &Req::Status).await? else {
        bail!("Start Loop first")
    };
    resolve_grants(&available(root).await?, names, &host.endpoint_id)
}

async fn enroll(root: &Path, name: &str, names: &str, ttl: Option<u64>) -> Result<()> {
    let grants = resolve_selected(root, names).await?;
    enroll_grants(root, name, grants, ttl, false).await
}

pub fn list(root: &Path) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    let agents = root.join("agents");
    if agents.try_exists()? {
        for entry in fs::read_dir(agents)? {
            let path = entry?.path();
            if path.extension().is_some_and(|x| x == "json") {
                let name = path.file_stem().unwrap_or_default().to_string_lossy();
                let p = Profile::load(root, &name)?;
                let tools: Vec<String> = p
                    .scope
                    .grants
                    .iter()
                    .map(|g| format!("{}/{}", g.computer, g.tool))
                    .collect();
                out.push(json!({"name":name,"access":p.mode(),"tools":tools,"expiresAt":p.scope.expires}));
            }
        }
    }
    out.sort_by_key(|v| v["name"].to_string());
    Ok(out)
}

pub async fn command(root: &Path, args: &[String], machine: bool) -> Result<i32> {
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    let result = match words.as_slice() {
        [] | ["list"] => {
            let agents = list(root)?;
            if !machine {
                println!("My agents");
                if agents.is_empty() {
                    println!("  No agents enrolled. Run `loop agents add <name> --only <tool>` or `loop setup`.");
                }
                for item in &agents {
                    println!(
                        "  {}  ·  {}  {}",
                        item["name"].as_str().unwrap(),
                        item["access"].as_str().unwrap(),
                        item["tools"]
                            .as_array()
                            .map(|a| a
                                .iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(", "))
                            .unwrap_or_default()
                    );
                }
            }
            json!({"agents":agents})
        }
        ["config", name] => {
            Profile::active(root, name)?;
            let cmd = std::env::current_exe()?.canonicalize()?;
            let dir = root.canonicalize()?;
            let args = json!(["--dir", dir, "mcp", "--agent", name]);
            let config = json!({"mcpServers":{"loop":{"command":cmd,"args":args}}});
            if !machine {
                println!(
                    "Claude Desktop / Cursor (JSON)\n{}",
                    serde_json::to_string_pretty(&config)?
                );
                println!(
                    "Codex (config.toml)\n[mcp_servers.loop]\ncommand = {}\nargs = {}",
                    json!(cmd),
                    args
                );
            }
            config
        }
        ["add", name, "--only", names, rest @ ..] => {
            let ttl = match rest {
                [] => None,
                ["--ttl", s] => Some(parse_duration_secs(s)?),
                _ => bail!("Use --only storage,studio/uptime [--ttl 1h]"),
            };
            enroll(root, name, names, ttl).await?;
            json!({"agent":name,"access":"Selected tools"})
        }
        ["revoke", name] => {
            validate(name)?;
            let _lock = loop_pipe::sys::DaemonLock::acquire(&root.join("agents"))?;
            let _ = Profile::load(root, name)?;
            fs::remove_file(file(root, name))?;
            json!({"agent":name,"access":"Removed"})
        }
        _ => bail!("See `loop help agents`"),
    };
    if machine {
        crate::print_json(&result)
    } else if let Some(name) = result["agent"].as_str() {
        println!("{name} · {}", result["access"].as_str().unwrap());
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profiles_fail_closed() {
        let root = std::env::temp_dir().join(hex_encode(&random_bytes::<12>().unwrap()));
        ensure_private_dir(&root).unwrap();
        for invalid in ["", "../owner", "./reader", "UPPER", "a/b", "*"] {
            assert!(validate(invalid).is_err());
        }
        let dest = file(&root, "reader");
        assert!(Profile::active(&root, "reader").is_err());
        let mut profile = json!({"generation":"a".repeat(24),"owner":"b".repeat(64)});
        atomic_write_private(&dest, &serde_json::to_vec(&profile).unwrap()).unwrap();
        assert!(Profile::active(&root, "reader").is_err());
        profile["scope"] = json!({
            "grants": [{"endpoint":"b".repeat(64),"computer":"laptop","tool":"storage","kind":"cmd"}],
            "expires": 1
        });
        atomic_write_private(&dest, &serde_json::to_vec(&profile).unwrap()).unwrap();
        assert!(Profile::active(&root, "reader").is_err());
        assert_eq!(list(&root).unwrap()[0]["access"], "Expired");
        profile["scope"]["expires"] = Value::Null;
        atomic_write_private(&dest, &serde_json::to_vec(&profile).unwrap()).unwrap();
        assert!(Profile::active(&root, "reader").is_ok());
        fs::remove_file(dest).unwrap();
        assert!(Profile::active(&root, "reader").is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn selection_resolves_exact_computers() {
        let grants = vec![
            Grant {
                endpoint: "a".repeat(64),
                computer: "laptop".into(),
                tool: "storage".into(),
                kind: "cmd".into(),
            },
            Grant {
                endpoint: "b".repeat(64),
                computer: "studio".into(),
                tool: "storage".into(),
                kind: "cmd".into(),
            },
        ];
        let owner = "a".repeat(64);
        let selected = resolve_grants(&grants, "storage,Studio/storage", &owner).unwrap();
        assert_eq!(selected, grants);
        assert!(resolve_grants(&grants, "studio/*", &owner).is_err());
        assert!(resolve_grants(&grants, "missing/storage", &owner).is_err());
        assert!(resolve_grants(&grants, "studio/shell", &owner).is_err());
    }
}
