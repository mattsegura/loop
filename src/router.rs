// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Target routing, folder-scope loading, summary projections, and federated `loop map`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::io::BufReader;

use crate::identity::short_device_id;
use crate::protocol::{
    read_json_line, write_json_line, DaemonData, DaemonReply, MapMachine, MapReplyData,
    MapTargetEntry, PeerRequest, PeerResponse, PeerSummary, TargetSummary,
};
use crate::state::{ExposedTarget, PeerRecord};
use crate::store::StateStore;
use crate::transport::PeerTransport;
use crate::whitelist::{
    glob_match, resolve_folder_scope, scope_allows_target_aliases, ResolvedScope,
};

pub enum ResolvedRoute {
    Local {
        target: ExposedTarget,
    },
    Remote {
        peer: PeerRecord,
        target_name: String,
    },
}

pub fn target_to_summary(t: &ExposedTarget) -> TargetSummary {
    match t {
        ExposedTarget::Cmd {
            name,
            allow_args,
            allowed_subcommands,
            ..
        } => TargetSummary {
            capability: crate::capability::Capability {
                id: name.clone(),
                ..Default::default()
            },
            name: name.clone(),
            kind: "cmd".into(),
            summary: t.summary(),
            allowed_subcommands: allowed_subcommands.clone(),
            allow_args: *allow_args,
        },
        ExposedTarget::Tcp { name, .. } => TargetSummary {
            capability: crate::capability::Capability {
                id: name.clone(),
                ..Default::default()
            },
            name: name.clone(),
            kind: "tcp".into(),
            summary: t.summary(),
            allowed_subcommands: vec![],
            allow_args: false,
        },
        ExposedTarget::Unix { name, .. } => TargetSummary {
            capability: crate::capability::Capability {
                id: name.clone(),
                ..Default::default()
            },
            name: name.clone(),
            kind: "unix".into(),
            summary: t.summary(),
            allowed_subcommands: vec![],
            allow_args: false,
        },
        ExposedTarget::Pipe { name, .. } => TargetSummary {
            capability: crate::capability::Capability {
                id: name.clone(),
                ..Default::default()
            },
            name: name.clone(),
            kind: "pipe".into(),
            summary: t.summary(),
            allowed_subcommands: vec![],
            allow_args: false,
        },
        ExposedTarget::Shell { name, .. } => TargetSummary {
            capability: crate::capability::Capability {
                id: name.clone(),
                ..Default::default()
            },
            name: name.clone(),
            kind: "shell".into(),
            summary: t.summary(),
            allowed_subcommands: vec![],
            allow_args: true,
        },
    }
}

pub fn peer_to_summary(p: &PeerRecord, managed: bool) -> PeerSummary {
    PeerSummary {
        grant_source: p.allows_inbound().then(|| {
            if managed {
                "network".into()
            } else {
                "individual".into()
            }
        }),
        name: p.name.clone(),
        device_id: short_device_id(&p.endpoint_id),
        endpoint_id: p.endpoint_id.clone(),
        status: p.status,
        outbound: p.outbound,
        allow_targets: p.allow_targets.clone(),
        full_access: p.full_access,
        updated_at: p.updated_at,
    }
}

/// Loads `.loop.json` on a blocking thread so async daemon workers never block on filesystem walks.
pub async fn load_scope_for_cwd(
    cwd: Option<&str>,
    no_scope: bool,
) -> Result<Option<ResolvedScope>> {
    if no_scope {
        return Ok(None);
    }
    let Some(dir) = cwd else {
        return Ok(None);
    };
    let path = PathBuf::from(dir);
    tokio::task::spawn_blocking(move || resolve_folder_scope(&path))
        .await
        .context("Scope loader worker panicked")?
}

pub async fn resolve_route(
    store: &StateStore,
    my_ep: &str,
    raw_target: &str,
    scope: Option<&ResolvedScope>,
) -> Result<ResolvedRoute> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Target cannot be empty"));
    }

    let (peer_part, target_name) = if let Some((p, t)) = trimmed.split_once('/') {
        (Some(p.trim().to_string()), t.trim().to_lowercase())
    } else if let Some(dp) = scope.and_then(|s| s.default_peer.clone()) {
        (Some(dp), trimmed.to_lowercase())
    } else {
        (None, trimmed.to_lowercase())
    };

    if target_name.is_empty() {
        return Err(anyhow!("Target name cannot be empty"));
    }

    store
        .read(|st| {
            let my_name = &st.name;
            if let Some(ref p) = peer_part {
                let pl = p.to_lowercase();
                let is_self = pl == "local"
                    || pl == "self"
                    || pl == my_name.to_lowercase()
                    || pl == short_device_id(my_ep).to_lowercase()
                    || pl == my_ep.to_lowercase();
                if is_self {
                    if let Some(sc) = scope {
                        if !scope_allows_target_aliases(sc, &[my_name, "local"], &target_name) {
                            return Err(anyhow!(
                                "Target \"{my_name}/{target_name}\" is blocked by .loop.json ({})",
                                sc.file.as_deref().unwrap_or(".loop.json")
                            ));
                        }
                    }
                    let target = st
                        .targets
                        .get(&target_name)
                        .cloned()
                        .ok_or_else(|| anyhow!("Local target \"{target_name}\" is not exposed."))?;
                    return Ok(ResolvedRoute::Local { target });
                }

                let ep_id = st.find_peer_id(p)?;
                let peer = st.peers.get(&ep_id).unwrap().clone();
                if !peer.can_dial_outbound() {
                    return Err(anyhow!(
                        "Peer \"{}\" is {:?} and not enabled for outbound calls.",
                        peer.name,
                        peer.status
                    ));
                }
                if let Some(sc) = scope {
                    if !scope_allows_target_aliases(sc, &[&peer.name], &target_name) {
                        return Err(anyhow!(
                            "Target \"{}/{target_name}\" is blocked by .loop.json ({})",
                            peer.name,
                            sc.file.as_deref().unwrap_or(".loop.json")
                        ));
                    }
                }
                return Ok(ResolvedRoute::Remote { peer, target_name });
            }

            // Bare target name without peer prefix: prefer local if exposed.
            if let Some(target) = st.targets.get(&target_name).cloned() {
                if let Some(sc) = scope {
                    if !scope_allows_target_aliases(sc, &[my_name, "local"], &target_name) {
                        return Err(anyhow!(
                            "Target \"{my_name}/{target_name}\" is blocked by .loop.json ({})",
                            sc.file.as_deref().unwrap_or(".loop.json")
                        ));
                    }
                }
                return Ok(ResolvedRoute::Local { target });
            }

            Err(anyhow!(
                "Target \"{target_name}\" not found locally. Prefix with a peer name like `<peer>/{target_name}`."
            ))
        })
        .await
}

pub async fn handle_local_map<F>(
    store: &StateStore,
    transport: &Arc<PeerTransport>,
    query: Option<String>,
    peer_filter: Option<String>,
    cwd: Option<String>,
    no_scope: bool,
    on_new_conn: F,
) -> DaemonReply
where
    F: Fn(iroh::endpoint::Connection) + Send + Sync + Clone + 'static,
{
    let scope = match load_scope_for_cwd(cwd.as_deref(), no_scope).await {
        Ok(s) => s,
        Err(e) => return DaemonReply::err(e.to_string()),
    };

    let peer_filter_lower = peer_filter.as_deref().map(|s| s.trim().to_lowercase());
    let has_explicit_peer_filter = peer_filter_lower.is_some();

    let (my_name, my_ep, local_targets, peers) = store
        .read(|st| {
            let my_ep = transport.endpoint_id();
            let local_targets: Vec<TargetSummary> = st
                .targets
                .values()
                .map(|t| crate::capability::summary(st, t))
                .collect();
            let peers: Vec<_> = st
                .peers
                .values()
                .filter(|p| {
                    if has_explicit_peer_filter {
                        p.can_dial_outbound()
                    } else {
                        p.outbound && p.can_dial_outbound()
                    }
                })
                .map(|p| {
                    let discovered = st
                        .network
                        .as_ref()
                        .is_some_and(|n| n.managed.contains(&p.endpoint_id));
                    (p.clone(), discovered)
                })
                .collect();
            (st.name.clone(), my_ep, local_targets, peers)
        })
        .await;

    let query_lower = query
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    let mut entries: Vec<MapTargetEntry> = Vec::new();
    let mut machines: Vec<MapMachine> = Vec::new();

    let include_local = peer_filter_lower.as_deref().is_none_or(|pf| {
        pf == "local"
            || pf == "self"
            || pf == my_name.to_lowercase()
            || pf == short_device_id(&my_ep).to_lowercase()
            || (pf.len() >= 4
                && my_ep
                    .to_lowercase()
                    .starts_with(pf.strip_prefix("dev_").unwrap_or(pf)))
    });

    if include_local {
        machines.push(MapMachine {
            name: my_name.clone(),
            device_id: short_device_id(&my_ep),
            location: "local".into(),
            loop_side: Some("yourLoop".into()),
            online: true,
            availability: "online".into(),
            error: None,
        });
        for t in local_targets {
            if let Some(ref sc) = scope {
                if !scope_allows_target_aliases(sc, &[&my_name, "local"], &t.name) {
                    continue;
                }
            }
            if !matches_query(&query_lower, &my_name, &t) {
                continue;
            }
            let share_mode = Some(if t.kind == "shell" {
                "manual".into()
            } else {
                "personal".into()
            });
            entries.push(MapTargetEntry {
                share_mode,
                target: format!("{}/{}", my_name, t.name),
                machine: my_name.clone(),
                location: "local".into(),
                name: t.name,
                kind: t.kind,
                summary: t.summary,
                allow_args: t.allow_args,
                allowed_subcommands: t.allowed_subcommands,
                capability: t.capability,
            });
        }
    }

    // Query outbound peers in parallel.
    let mut tasks = Vec::new();
    for (p, discovered) in peers {
        if let Some(ref pf) = peer_filter_lower {
            let stripped = pf.strip_prefix("dev_").unwrap_or(pf);
            let id_match = stripped.len() >= 4
                && stripped.chars().all(|c| c.is_ascii_hexdigit())
                && p.endpoint_id.to_lowercase().starts_with(stripped);
            if p.name.to_lowercase() != *pf && !id_match {
                continue;
            }
        }
        let tr = transport.clone();
        let cb = on_new_conn.clone();
        tasks.push(tokio::spawn(async move {
            // Share dial capacity across simultaneous searches. Only start the
            // peer timeout once its turn arrives, including on large networks.
            let _slot = tr
                .map_slots
                .acquire()
                .await
                .expect("transport owns its semaphore");
            // A sleeping device should not stall discovery for the entire network.
            // Explicit probes retain the full transport timeout.
            let fetch = fetch_remote_map(&tr, &p, cb);
            let res = if discovered && !has_explicit_peer_filter {
                tokio::time::timeout(Duration::from_secs(2), fetch)
                    .await
                    .unwrap_or_else(|_| Err(anyhow!("Device did not respond within 2s")))
            } else {
                fetch.await
            };
            (p, discovered, res)
        }));
    }

    for task in tasks {
        if let Ok((peer, discovered, res)) = task.await {
            let loop_side = Some(if discovered {
                "yourLoop".into()
            } else {
                "otherLoop".into()
            });
            match res {
                Ok((remote_targets, access, error)) => {
                    // Always pin display and scope checks to our locally stored `peer.name`
                    // (never trust an unverified remote-reported `machine` string from JSON).
                    let pinned_name = peer.name.clone();
                    machines.push(MapMachine {
                        name: pinned_name.clone(),
                        device_id: short_device_id(&peer.endpoint_id),
                        location: "remote".into(),
                        loop_side,
                        online: true,
                        availability: access,
                        error,
                    });
                    for t in remote_targets {
                        if let Some(ref sc) = scope {
                            if !scope_allows_target_aliases(sc, &[&pinned_name], &t.name) {
                                continue;
                            }
                        }
                        if !matches_query(&query_lower, &pinned_name, &t) {
                            continue;
                        }
                        entries.push(MapTargetEntry {
                            share_mode: None,
                            target: format!("{}/{}", pinned_name, t.name),
                            machine: pinned_name.clone(),
                            location: "remote".into(),
                            name: t.name,
                            kind: t.kind,
                            summary: t.summary,
                            allow_args: t.allow_args,
                            allowed_subcommands: t.allowed_subcommands,
                            capability: t.capability,
                        });
                    }
                }
                Err(err) => {
                    machines.push(MapMachine {
                        name: peer.name,
                        device_id: short_device_id(&peer.endpoint_id),
                        location: "remote".into(),
                        loop_side,
                        online: false,
                        availability: "unreachable".into(),
                        error: Some(err.to_string()),
                    });
                }
            }
        }
    }

    DaemonReply::ok(DaemonData::Map(MapReplyData {
        ok: true,
        machines,
        targets: entries,
        scope,
    }))
}

async fn fetch_remote_map<F>(
    transport: &PeerTransport,
    peer: &PeerRecord,
    on_new_conn: F,
) -> Result<(Vec<TargetSummary>, String, Option<String>)>
where
    F: Fn(iroh::endpoint::Connection),
{
    let (conn, mut send, recv, is_new) = transport
        .open_peer_stream(&peer.endpoint_id, &peer.addrs, peer.relay_url.as_deref())
        .await?;
    if is_new {
        on_new_conn(conn);
    }
    write_json_line(&mut send, &PeerRequest::Map).await?;
    let _ = send.finish();
    let mut reader = BufReader::new(recv);
    let reply = tokio::time::timeout(
        Duration::from_secs(6),
        read_json_line::<_, PeerResponse>(&mut reader),
    )
    .await
    .context("Timed out waiting for peer map")??
    .ok_or_else(|| anyhow!("Peer closed map stream"))?;
    match reply {
        PeerResponse::MapReply {
            ok,
            access,
            targets,
            error,
            ..
        } => {
            if !ok {
                let state = access.map(|s| s.as_str()).unwrap_or_else(|| {
                    if error
                        .as_deref()
                        .is_some_and(|s| s.starts_with("Peer inbound status is \"pending\""))
                    {
                        "pending"
                    } else {
                        "denied"
                    }
                });
                return Ok((vec![], state.into(), error));
            }
            Ok((targets, "online".into(), None))
        }
        _ => Err(anyhow!("Unexpected response to map request")),
    }
}

fn matches_query(query: &Option<String>, machine: &str, t: &TargetSummary) -> bool {
    let Some(ref q) = query else {
        return true;
    };
    let full = format!("{machine}/{}", t.name).to_lowercase();
    full.contains(q)
        || t.name.to_lowercase().contains(q)
        || t.capability.id.to_lowercase().contains(q)
        || t.summary.to_lowercase().contains(q)
        || glob_match(q, &full)
}
