//! Project identity and access from the active daemon. This is a display model:
//! never infer membership, authorization or remote readiness from this view.
use crate::{
    client::rpc_call,
    identity::{atomic_write_private, local_agent_endpoints, short_device_id},
    network::{Action, LoopSide},
    operations::map,
    protocol::{DaemonData, DaemonRequest, MapReplyData, PeerSummary},
    state::PeerStatus,
};
use anyhow::{bail, ensure, Context, Result};
use iroh::{SecretKey, Signature};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Preference {
    name: String,
    #[serde(default)]
    updated: u64,
}

/// Older development builds keep just the last active ID. Upgrade on the
/// first explicit update so leaving a network restores the device name.
#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Preferences {
    ById {
        profiles: BTreeMap<String, Preference>,
    },
    Legacy {
        id: String,
        name: String,
        #[serde(default)]
        updated: u64,
    },
}

impl Preferences {
    fn load(path: &Path) -> Result<BTreeMap<String, Preference>> {
        if !path.try_exists()? {
            return Ok(BTreeMap::new());
        }
        Ok(match serde_json::from_slice(&fs::read(path)?)? {
            Self::ById { profiles } => profiles,
            Self::Legacy { id, name, updated } => {
                BTreeMap::from([(id, Preference { name, updated })])
            }
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Show,
    Rename(String),
    Export,
    Import(Box<Document>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    profile: SharedProfile,
    signature: Signature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SharedProfile {
    id: String,
    name: String,
    network_owner: String,
    network_revision: u64,
    issued_micros: u64,
}

impl SharedProfile {
    fn message(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&("loop/home/profile/v1", self))?)
    }
}

fn label(raw: &str) -> Result<&str> {
    let name = raw.trim();
    ensure!(
        !name.is_empty()
            && name.chars().count() <= 64
            && !raw.chars().any(|c| c.is_control()
                || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')),
        "Use a display name with 1–64 printable characters"
    );
    Ok(name)
}

// The daemon resolves the ID and current signer under the same roster read
// lock. Profile changes never call any network mutation or grant operation.
pub(crate) fn handle(
    dir: &Path,
    request: Request,
    key: &SecretKey,
    id: String,
    roster: Option<(&str, u64)>,
) -> Result<DaemonData> {
    let endpoint = key.public().to_string();
    let _lock = if !matches!(request, Request::Show) {
        let f = crate::sys::open_private_append(&dir.join("home.lock"))?;
        f.try_lock()
            .context("Another display name update is in progress")?;
        Some(f)
    } else {
        None
    };
    let path = dir.join("home.json");
    let mut profiles = Preferences::load(&path)?;
    let mut local = profiles.remove(&id).unwrap_or_else(|| Preference {
        name: "My Loop".into(),
        updated: 0,
    });
    label(&local.name)?;
    let save = matches!(request, Request::Rename(_) | Request::Import(_));
    let now = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_micros(),
    )?;
    match request {
        Request::Show => (),
        Request::Rename(name) => {
            local.name = label(&name)?.into();
            local.updated = local.updated.max(now);
        }
        Request::Export => {
            let (owner, revision) = roster.context("Create or join a personal network first")?;
            ensure!(
                owner == endpoint,
                "Only the current network owner can export the Loop name"
            );
            let profile = SharedProfile {
                id,
                name: local.name,
                network_owner: endpoint,
                network_revision: revision,
                issued_micros: now,
            };
            let signature = key.sign(&profile.message()?);
            return Ok(DaemonData::Report {
                report: serde_json::to_value(Document { profile, signature })?,
            });
        }
        Request::Import(doc) => {
            let (owner, revision) = roster.context("Join this personal network first")?;
            let p = doc.profile;
            ensure!(
                p.id == id && p.network_owner == owner && p.network_revision == revision,
                "Profile is for a different Loop, owner or network revision"
            );
            crate::transport::parse_endpoint_id(owner)?
                .verify(&p.message()?, &doc.signature)
                .map_err(|_| anyhow::anyhow!("Invalid owner signature"))?;
            ensure!(
                p.issued_micros > local.updated
                    && p.issued_micros <= now.saturating_add(300_000_000)
                    && now.saturating_sub(p.issued_micros) < 86_400_000_000,
                "Stale or replayed profile. Check clocks and export a fresh copy"
            );
            local.name = label(&p.name)?.into();
            local.updated = p.issued_micros;
        }
    }
    let name = local.name.clone();
    if save {
        profiles.insert(id.clone(), local);
        atomic_write_private(&path, &serde_json::to_vec(&Preferences::ById { profiles })?)?;
    }
    Ok(DaemonData::Report {
        report: json!({
            "id":id, "name":name, "deviceEndpoint":endpoint,
            "source":if roster.is_some() {"network"} else {"device"},
            "networkOwner":roster.map(|r| r.0), "networkRevision":roster.map(|r|r.1),
        }),
    })
}

#[derive(Default)]
struct Groups {
    devices: Vec<Value>,
    agents: Vec<Value>,
    people: Vec<Value>,
}

impl Groups {
    fn add(&mut self, side: LoopSide, row: Value) {
        match side {
            LoopSide::YourLoop => &mut self.devices,
            LoopSide::YourAgent => &mut self.agents,
            LoopSide::OtherLoop => &mut self.people,
        }
        .push(row);
    }
}

/// Only fields from the caller's existing filtered map are available to MCP.
/// A workspace can exclude all actions on a machine without hiding its name
/// in the underlying map. Do not advertise such devices in a scoped home.
pub fn for_agent(view: &MapReplyData) -> Value {
    project(view, None)
}

struct Owner {
    identity: Value,
    peers: Vec<PeerSummary>,
    contacts: BTreeMap<String, String>,
    agent_ids: BTreeSet<String>,
}

fn project(view: &MapReplyData, owner: Option<Owner>) -> Value {
    let mut groups = Groups::default();
    let mut resources = Vec::new();
    let mut incoming = Vec::new();
    let mut outgoing = Vec::new();
    let mut visible = BTreeSet::new();
    for t in &view.targets {
        visible.insert((&t.machine, &t.location));
        let row = json!({
            "target":t.target, "name":t.name, "machine":t.machine, "kind":t.kind,
            "trustTier":t.trust_tier, "summary":t.summary,
            "resource":t.resource, "capabilityId":t.capability.id,
            "effect":t.capability.effect,
        });
        if t.location == "local" {
            resources.push(row);
        } else {
            incoming.push(row);
        }
    }

    // Only attach full endpoint IDs to peer records obtained from the owner
    // socket. A display name or truncated device ID cannot identify a principal.
    for m in &view.machines {
        if owner.is_some() && m.location != "local" {
            continue;
        }
        if view.scope.is_some() && !visible.contains(&(&m.name, &m.location)) {
            continue;
        }
        groups.add(
            m.loop_side,
            json!({
                "name":m.name, "deviceId":m.device_id, "location":m.location,
                "availability":m.availability, "loopSide":m.loop_side,
            }),
        );
    }
    let restricted = owner.is_none();
    let mut identity = Value::Null;
    if let Some(mut o) = owner {
        identity = o.identity;
        let availability: BTreeMap<_, _> = view
            .machines
            .iter()
            .filter(|m| m.location == "remote")
            .map(|m| ((&m.device_id, &m.name), &m.availability))
            .collect();
        for p in o.peers {
            if p.status == PeerStatus::Revoked && !p.outbound {
                continue;
            }
            o.agent_ids.remove(&p.endpoint_id);
            let labels: Vec<_> = o
                .contacts
                .iter()
                .filter(|(_, id)| **id == p.endpoint_id)
                .map(|(n, _)| n)
                .collect();
            let state = availability
                .get(&(&p.device_id, &p.name))
                .map_or("not_checked", |s| s.as_str());
            groups.add(
                p.loop_side,
                json!({
                    "name":p.name, "deviceId":p.device_id, "endpointId":p.endpoint_id,
                    "location":"remote", "availability":state, "loopSide":p.loop_side,
                    "contacts":labels, "inboundStatus":p.status, "outbound":p.outbound,
                }),
            );
            let targets = p.allow_targets.unwrap_or_default();
            if !targets.is_empty() {
                let limits: BTreeMap<_, _> = p
                    .grant_details
                    .into_iter()
                    .filter(|(name, _)| targets.contains(name))
                    .collect();
                outgoing.push(json!({
                    "endpointId":p.endpoint_id, "name":p.name, "targets":targets,
                    "source":p.grant_source, "fullAccess":p.full_access, "limits":limits,
                }));
            }
        }
        for id in o.agent_ids {
            let device = short_device_id(&id);
            groups.add(
                LoopSide::YourAgent,
                json!({
                    "name":device, "deviceId":device, "endpointId":id,
                    "location":"local", "availability":"not_paired", "loopSide":LoopSide::YourAgent,
                }),
            );
        }
    }
    json!({
        "ok":true, "identity":identity, "restricted":restricted, "scope":view.scope,
        "devices":groups.devices, "agents":groups.agents, "people":groups.people,
        "resources":resources, "incoming":incoming, "outgoing":outgoing,
        "notice":"Names and contacts are labels. Verify full endpoint IDs before sharing. Actions are checked again at use."
    })
}

/// Owner CLI only. Naming the Loop is a local preference, never a roster edit.
pub async fn report(
    dir: &Path,
    cwd: Option<String>,
    peer: Option<String>,
    name: Option<&str>,
) -> Result<Value> {
    let cwd = match cwd {
        Some(cwd) => cwd,
        None => std::env::current_dir()?
            .into_os_string()
            .into_string()
            .map_err(|_| anyhow::anyhow!("Workspace path must be UTF-8"))?,
    };
    let request = name.map_or(Request::Show, |n| Request::Rename(n.to_string()));
    inspect(dir, &cwd, peer, request).await
}

pub async fn export(dir: &Path, cwd: &str) -> Result<Value> {
    ensure!(
        crate::router::load_scope_for_cwd(Some(cwd), false)
            .await?
            .is_none(),
        "Cannot export a Loop name from a restricted view"
    );
    query(dir, Request::Export).await
}

pub async fn import(dir: &Path, cwd: &str, path: &Path) -> Result<Value> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && meta.len() <= 4096,
        "Expected a small JSON profile file"
    );
    let doc: Box<Document> = serde_json::from_slice(&fs::read(path)?)?;
    inspect(dir, cwd, None, Request::Import(doc)).await
}

async fn query(dir: &Path, request: Request) -> Result<Value> {
    let DaemonData::Report { report } = rpc_call(
        dir,
        &DaemonRequest::Network {
            action: Action::Home { request },
        },
    )
    .await?
    else {
        bail!("Update and restart the local Loop daemon")
    };
    Ok(report)
}

async fn inspect(dir: &Path, cwd: &str, peer: Option<String>, request: Request) -> Result<Value> {
    let pinned = peer.is_some();
    let view = map(dir, Some(cwd.to_string()), peer).await?;
    if pinned || view.scope.is_some() {
        ensure!(
            matches!(request, Request::Show),
            "Cannot rename a Loop from a restricted view"
        );
        return Ok(for_agent(&view));
    }
    let DaemonData::Status(status) = rpc_call(dir, &DaemonRequest::Status).await? else {
        bail!("Missing daemon status")
    };
    ensure!(
        fs::canonicalize(&status.data_dir)? == fs::canonicalize(dir)?,
        "Unexpected daemon directory"
    );
    let DaemonData::Peers(peers) = rpc_call(dir, &DaemonRequest::Peers { metrics: false }).await?
    else {
        bail!("Missing peers")
    };
    let path = dir.join("contacts.json");
    let contacts = if path.try_exists()? {
        serde_json::from_slice(&fs::read(path)?)?
    } else {
        BTreeMap::new()
    };
    let identity = query(dir, request).await?;
    ensure!(
        identity["deviceEndpoint"] == status.endpoint_id,
        "Loop identity changed during discovery"
    );
    Ok(project(
        &view,
        Some(Owner {
            identity,
            peers: peers.peers,
            contacts,
            agent_ids: local_agent_endpoints(dir),
        }),
    ))
}

pub fn render(home: &Value) -> String {
    let identity = &home["identity"];
    let mut lines = if let Some(name) = identity["name"].as_str() {
        vec![format!(
            "{name}  {}",
            identity["id"].as_str().unwrap_or_default()
        )]
    } else {
        vec!["My Loop  (restricted view)".into()]
    };
    for (key, title) in [
        ("devices", "Devices"),
        ("agents", "Agents"),
        ("people", "Other Loops"),
        ("resources", "On this device"),
        ("incoming", "Available from others"),
        ("outgoing", "Shared by you"),
    ] {
        let Some(rows) = home[key].as_array() else {
            continue;
        };
        lines.push(format!("\n{title} ({})", rows.len()));
        for r in rows {
            let text = |k: &str| r[k].as_str().unwrap_or_default();
            let entry = if let Some(targets) = r["targets"].as_array() {
                format!(
                    "{}  {}",
                    text("name"),
                    targets
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            } else if r["target"].is_string() {
                format!("{}  {}", text("target"), text("kind"))
            } else {
                format!(
                    "{}  {}  {}",
                    text("name"),
                    text("deviceId"),
                    text("availability")
                )
            };
            lines.push(format!("  {}", entry.replace(char::is_control, "")));
        }
    }
    lines.push(format!("\n{}", home["notice"].as_str().unwrap_or_default()));
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_ambiguous_names() {
        assert_eq!(label("  Studio Loop  ").unwrap(), "Studio Loop");
        for name in ["", "   ", "a\nb", "abc\u{202e}def", &"x".repeat(65)] {
            assert!(label(name).is_err());
        }
    }

    #[test]
    fn restricted_home_never_invents_owner_data() {
        let view = MapReplyData {
            ok: true,
            machines: vec![],
            targets: vec![],
            scope: None,
        };
        let report = for_agent(&view);
        assert_eq!(report["restricted"], true);
        assert!(report["identity"].is_null());
        assert_eq!(report["outgoing"], json!([]));
    }
}
