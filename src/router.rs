// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Target routing, summary projections, and federated `loop map`.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::io::BufReader;

use crate::identity::{now_unix_secs, short_device_id};
use crate::protocol::{
    read_json_line, write_json_line, DaemonData, DaemonReply, MapMachine, MapReplyData,
    MapTargetEntry, PeerRequest, PeerResponse, PeerSummary, TargetSummary,
};
use crate::state::{ExposedTarget, PeerRecord};
use crate::store::StateStore;
use crate::transport::PeerTransport;
use crate::discovery_search::Search;
use crate::whitelist::glob_match;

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
    let expires_at = t.expires_at();
    let ephemeral = t.is_ephemeral();
    let instructions = t.instructions().to_string();
    match t {
        ExposedTarget::Cmd {
            name,
            allow_args,
            allowed_subcommands,
            ..
        } => TargetSummary {
            name: name.clone(),
            kind: "cmd".into(),
            summary: t.summary(),
            instructions,
            allowed_subcommands: allowed_subcommands.clone(),
            allowed_tools: vec![],
            allow_args: *allow_args,
            expires_at,
            ephemeral,
        },
        ExposedTarget::Tcp { name, .. } => TargetSummary {
            name: name.clone(),
            kind: "tcp".into(),
            summary: t.summary(),
            instructions,
            allowed_subcommands: vec![],
            allowed_tools: vec![],
            allow_args: false,
            expires_at,
            ephemeral,
        },
        ExposedTarget::Unix { name, .. } => TargetSummary {
            name: name.clone(),
            kind: "unix".into(),
            summary: t.summary(),
            instructions,
            allowed_subcommands: vec![],
            allowed_tools: vec![],
            allow_args: false,
            expires_at,
            ephemeral,
        },
        ExposedTarget::Pipe {
            name,
            allow_args,
            allowed_subcommands,
            allowed_tools,
            ..
        } => TargetSummary {
            name: name.clone(),
            kind: t.kind_str().into(),
            summary: t.summary(),
            instructions,
            allowed_subcommands: allowed_subcommands.clone(),
            allowed_tools: allowed_tools.clone(),
            allow_args: *allow_args,
            expires_at,
            ephemeral,
        },
        ExposedTarget::Shell { name, .. } => TargetSummary {
            name: name.clone(),
            kind: "shell".into(),
            summary: t.summary(),
            instructions,
            allowed_subcommands: vec![],
            allowed_tools: vec![],
            allow_args: true,
            expires_at,
            ephemeral,
        },
    }
}

pub fn peer_to_summary(p: &PeerRecord, managed: bool) -> PeerSummary {
    let now = now_unix_secs();
    let active = p.allows_inbound();
    let pending = p.status == crate::state::PeerStatus::Pending;
    PeerSummary {
        grant_source: active.then(|| {
            if managed {
                "network".into()
            } else {
                "individual".into()
            }
        }),
        name: p.name.clone(),
        device_id: short_device_id(&p.endpoint_id),
        endpoint_id: p.endpoint_id.clone(),
        status: p.effective_status(now),
        outbound: p.outbound,
        allow_targets: if active || pending {
            p.allow_targets.clone()
        } else {
            None
        },
        full_access: active && p.full_access,
        expires_at: if active { p.expires_at } else { None },
        pending_grant_ttl_secs: if pending {
            p.pending_grant_ttl_secs
        } else {
            None
        },
        updated_at: p.updated_at,
    }
}

pub async fn resolve_route<F>(
    store: &StateStore,
    transport: &Arc<PeerTransport>,
    raw_target: &str,
    on_new_conn: F,
) -> Result<ResolvedRoute>
where
    F: Fn(iroh::endpoint::Connection) + Send + Sync + Clone + 'static,
{
    let trimmed = raw_target.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("The app name cannot be empty"));
    }

    let (peer_part, target_name) = if let Some((p, t)) = trimmed.split_once('/') {
        (Some(p.trim().to_string()), t.trim().to_lowercase())
    } else {
        (None, trimmed.to_lowercase())
    };

    if target_name.is_empty() {
        return Err(anyhow!("The app name cannot be empty"));
    }

    let my_ep = transport.endpoint_id();
    let local_or_explicit = store
        .read(|st| -> Result<Option<ResolvedRoute>> {
            let my_name = &st.name;
            if let Some(ref p) = peer_part {
                let pl = p.to_lowercase();
                let is_self = pl == "local"
                    || pl == "self"
                    || pl == my_name.to_lowercase()
                    || pl == short_device_id(&my_ep).to_lowercase()
                    || pl == my_ep.to_lowercase();
                if is_self {
                    let now = now_unix_secs();
                    let target = st
                        .targets
                        .get(&target_name)
                        .filter(|t| !t.is_expired(now))
                        .cloned()
                        .ok_or_else(|| anyhow!("\"{target_name}\" is not added on this computer."))?;
                    return Ok(Some(ResolvedRoute::Local { target }));
                }

                let ep_id = st.find_peer_id(p)?;
                let peer = st.peers.get(&ep_id).unwrap().clone();
                if !peer.can_dial_outbound() {
                    return Err(anyhow!(
                        "Computer \"{}\" is {} and cannot be used from here.",
                        peer.name,
                        peer.status.as_str()
                    ));
                }
                return Ok(Some(ResolvedRoute::Remote {
                    peer,
                    target_name: target_name.clone(),
                }));
            }

            // Bare target name without peer prefix: prefer local if exposed.
            let now = now_unix_secs();
            if let Some(target) = st
                .targets
                .get(&target_name)
                .filter(|t| !t.is_expired(now))
                .cloned()
            {
                return Ok(Some(ResolvedRoute::Local { target }));
            }

            let has_remote_peers = st
                .peers
                .values()
                .any(|p| p.outbound && p.can_dial_outbound());
            if !has_remote_peers {
                return Err(anyhow!(
                    "\"{target_name}\" was not found in your Loop. Add it with `loop add` or connect another computer."
                ));
            }
            Ok(None)
        })
        .await?;

    if let Some(route) = local_or_explicit {
        return Ok(route);
    }

    // Location-free resolution across connected computers in your Loop.
    let map = collect_loop_map(store, transport, None, None, on_new_conn).await;
    let mut matches: Vec<MapTargetEntry> = map
        .targets
        .into_iter()
        .filter(|t| t.location == "remote" && t.name == target_name)
        .collect();
    matches.sort_by(|a, b| a.target.cmp(&b.target));

    match matches.as_slice() {
        [] => {
            let mut offline: Vec<String> = map
                .machines
                .into_iter()
                .filter(|m| m.location == "remote" && !m.online)
                .map(|m| m.name)
                .collect();
            offline.sort();
            if offline.is_empty() {
                Err(anyhow!(
                    "\"{target_name}\" was not found in your Loop. Run `loop list` to see what you can use."
                ))
            } else {
                Err(anyhow!(
                    "\"{target_name}\" was not found in your Loop (computers that are off: {}). Run `loop list` to see what you can use.",
                    offline.join(", ")
                ))
            }
        }
        [entry] => {
            if !entry.online {
                return Err(anyhow!(
                    "\"{target_name}\" is on \"{}\", which is currently offline.",
                    entry.machine
                ));
            }
            let ep_id = entry.endpoint_id.clone();
            store
                .read(|st| {
                    let peer = st
                        .peers
                        .get(&ep_id)
                        .filter(|p| p.can_dial_outbound())
                        .cloned()
                        .ok_or_else(|| {
                            anyhow!("Computer \"{}\" is no longer available.", entry.machine)
                        })?;
                    Ok(ResolvedRoute::Remote {
                        peer,
                        target_name: entry.name.clone(),
                    })
                })
                .await
        }
        many => {
            let choices: Vec<String> = many
                .iter()
                .map(|t| {
                    if t.online {
                        t.target.clone()
                    } else {
                        format!("{} (offline)", t.target)
                    }
                })
                .collect();
            Err(anyhow!(
                "\"{target_name}\" is on more than one computer: {}. Use <computer>/{target_name}.",
                choices.join(", ")
            ))
        }
    }
}

pub async fn handle_local_map<F>(
    store: &StateStore,
    transport: &Arc<PeerTransport>,
    query: Option<String>,
    peer_filter: Option<String>,
    on_new_conn: F,
) -> DaemonReply
where
    F: Fn(iroh::endpoint::Connection) + Send + Sync + Clone + 'static,
{
    DaemonReply::ok(DaemonData::Map(
        collect_loop_map(store, transport, query, peer_filter, on_new_conn).await,
    ))
}

pub async fn collect_loop_map<F>(
    store: &StateStore,
    transport: &Arc<PeerTransport>,
    query: Option<String>,
    peer_filter: Option<String>,
    on_new_conn: F,
) -> MapReplyData
where
    F: Fn(iroh::endpoint::Connection) + Send + Sync + Clone + 'static,
{
    let peer_filter_lower = peer_filter.as_deref().map(|s| s.trim().to_lowercase());
    let has_explicit_peer_filter = peer_filter_lower.is_some();

    let (my_name, my_ep, local_targets, peers) = store
        .read(|st| {
            let my_ep = transport.endpoint_id();
            let now = now_unix_secs();
            let local_targets: Vec<TargetSummary> = st
                .targets
                .values()
                .filter(|t| !t.is_expired(now))
                .map(target_to_summary)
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
                        .is_some_and(|n| n.contains_member(&p.endpoint_id));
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
            endpoint_id: my_ep.clone(),
            name: my_name.clone(),
            device_id: short_device_id(&my_ep),
            location: "local".into(),
            loop_side: Some("yourLoop".into()),
            online: true,
            availability: "online".into(),
            error: None,
        });
        for t in local_targets {
            let share_mode = Some(if t.kind == "shell" {
                "manual".into()
            } else {
                "personal".into()
            });
            entries.push(MapTargetEntry {
                endpoint_id: my_ep.clone(),
                share_mode,
                target: format!("{}/{}", my_name, t.name),
                machine: my_name.clone(),
                location: "local".into(),
                online: true,
                name: t.name,
                kind: t.kind,
                summary: t.summary,
                instructions: t.instructions,
                allow_args: t.allow_args,
                allowed_subcommands: t.allowed_subcommands,
                allowed_tools: t.allowed_tools,
                expires_at: t.expires_at,
                ephemeral: t.ephemeral,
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
            // A sleeping device should not stall discovery for the entire Loop.
            // Explicit `--peer` probes retain the full transport timeout.
            let fetch = fetch_remote_map(&tr, &p, cb);
            let res = if !has_explicit_peer_filter {
                tokio::time::timeout(Duration::from_secs(2), fetch)
                    .await
                    .unwrap_or_else(|_| Err(anyhow!("The computer did not answer within 2 seconds")))
            } else {
                fetch.await
            };
            (p, discovered, res)
        }));
    }

    let now = now_unix_secs();
    let mut cache_updates: Vec<(String, Vec<TargetSummary>)> = Vec::new();
    for task in tasks {
        if let Ok((peer, discovered, res)) = task.await {
            let loop_side = Some(if discovered {
                "yourLoop".into()
            } else {
                "otherLoop".into()
            });
            match res {
                Ok((remote_targets, access, error)) => {
                    if access == "online" {
                        cache_updates.push((peer.endpoint_id.clone(), remote_targets.clone()));
                    } else {
                        cache_updates.push((peer.endpoint_id.clone(), vec![]));
                    }
                    // Always pin display and scope checks to our locally stored `peer.name`
                    // (never trust an unverified remote-reported `machine` string from JSON).
                    let pinned_name = peer.name.clone();
                    machines.push(MapMachine {
                        endpoint_id: peer.endpoint_id.clone(),
                        name: pinned_name.clone(),
                        device_id: short_device_id(&peer.endpoint_id),
                        location: "remote".into(),
                        loop_side,
                        online: true,
                        availability: access,
                        error,
                    });
                    for t in remote_targets {
                        entries.push(MapTargetEntry {
                            endpoint_id: peer.endpoint_id.clone(),
                            share_mode: None,
                            target: format!("{}/{}", pinned_name, t.name),
                            machine: pinned_name.clone(),
                            location: "remote".into(),
                            online: true,
                            name: t.name,
                            kind: t.kind,
                            summary: t.summary,
                            instructions: t.instructions,
                            allow_args: t.allow_args,
                            allowed_subcommands: t.allowed_subcommands,
                            allowed_tools: t.allowed_tools,
                            expires_at: t.expires_at,
                            ephemeral: t.ephemeral,
                        });
                    }
                }
                Err(err) => {
                    let pinned_name = peer.name.clone();
                    machines.push(MapMachine {
                        endpoint_id: peer.endpoint_id.clone(),
                        name: pinned_name.clone(),
                        device_id: short_device_id(&peer.endpoint_id),
                        location: "remote".into(),
                        loop_side,
                        online: false,
                        availability: "unreachable".into(),
                        error: Some(err.to_string()),
                    });
                    for t in peer
                        .cached_targets
                        .into_iter()
                        .filter(|t| t.expires_at.is_none_or(|exp| exp > now))
                    {
                        entries.push(MapTargetEntry {
                            endpoint_id: peer.endpoint_id.clone(),
                            share_mode: None,
                            target: format!("{}/{}", pinned_name, t.name),
                            machine: pinned_name.clone(),
                            location: "remote".into(),
                            online: false,
                            name: t.name,
                            kind: t.kind,
                            summary: t.summary,
                            instructions: t.instructions,
                            allow_args: t.allow_args,
                            allowed_subcommands: t.allowed_subcommands,
                            allowed_tools: t.allowed_tools,
                            expires_at: t.expires_at,
                            ephemeral: t.ephemeral,
                        });
                    }
                }
            }
        }
    }

    if !cache_updates.is_empty() {
        let _ = store
            .update_if(|st| {
                let mut changed = false;
                for (ep_id, targets) in cache_updates {
                    if let Some(p) = st.peers.get_mut(&ep_id) {
                        if p.cached_targets != targets {
                            p.cached_targets = targets;
                            p.cached_targets_at = if p.cached_targets.is_empty() {
                                None
                            } else {
                                Some(now)
                            };
                            changed = true;
                        }
                    }
                }
                Ok((changed, ()))
            })
            .await;
    }

    if let Some(q) = &query_lower {
        let search = Search::new(q);
        let mut ranked: Vec<_> = entries
            .into_iter()
            .filter_map(|t| {
                let actions = if t.kind == "mcp" {
                    &t.allowed_tools
                } else {
                    &t.allowed_subcommands
                };
                let score = search
                    .score(&t.target, &t.summary, actions)
                    .or_else(|| glob_match(q, &t.target).then_some(0))?;
                Some((score, t))
            })
            .collect();
        ranked.sort_by_key(|(score, t)| (std::cmp::Reverse(*score), !t.online));
        entries = ranked.into_iter().map(|(_, t)| t).collect();
    }

    MapReplyData {
        ok: true,
        machines,
        targets: entries,
    }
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
    .context("Timed out waiting for the other computer")??
    .ok_or_else(|| anyhow!("The other computer closed the connection"))?;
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
                        .is_some_and(|s| {
                            s.starts_with("Peer inbound status is \"pending\"")
                                || s.starts_with("Access on the host is \"pending\"")
                        })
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
        _ => Err(anyhow!("Unexpected answer from the other computer")),
    }
}
