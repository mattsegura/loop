// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Target routing, folder-scope loading, summary projections, and federated `loop map`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use tokio::io::BufReader;

use crate::binding::Pin;
use crate::identity::short_device_id;
use crate::protocol::{
    read_map, write_json_line, DaemonData, DaemonReply, MapMachine, MapReplyData, MapTargetEntry,
    PeerRequest, PeerResponse, PeerSummary, TargetSummary,
};
use crate::state::{Execution, NodeState, PeerRecord};
use crate::store::StateStore;
use crate::transport::PeerTransport;
use crate::whitelist::{glob_match, resolve_folder_scope, scope_allows_device, ResolvedScope};

pub enum ResolvedRoute {
    Local {
        target: Execution,
    },
    Remote {
        peer: PeerRecord,
        target_name: String,
    },
}

pub fn target_to_summary(capability: &crate::capability::Capability) -> TargetSummary {
    let t = &capability.execution;
    let (allow_args, allowed_subcommands) = match t {
        Execution::Cmd {
            allow_args,
            allowed_subcommands,
            ..
        } => (*allow_args, allowed_subcommands.clone()),
        Execution::Shell { .. } => (true, vec![]),
        _ => (false, vec![]),
    };
    let mut metadata = capability.metadata.clone();
    if metadata.id.is_empty() {
        metadata.id = t.name().into();
    }
    TargetSummary {
        capability: metadata,
        name: t.name().into(),
        kind: t.kind_str().into(),
        summary: t.summary(),
        allow_args,
        allowed_subcommands,
        share_mode: Some(capability.effective_share_mode()),
    }
}

pub fn peer_to_summary(
    p: &PeerRecord,
    network: Option<&crate::network::Network>,
    local_agents: &BTreeSet<String>,
) -> PeerSummary {
    let managed = network.is_some_and(|n| n.managed.contains(&p.endpoint_id));
    PeerSummary {
        grant_details: p
            .grants
            .iter()
            .filter(|(_, g)| g.remaining.is_some() || g.expires_at.is_some() || g.approval_required)
            .map(|(n, g)| {
                (
                    n.clone(),
                    crate::protocol::GrantInfo {
                        remaining: g.remaining,
                        expires_at: g.expires_at,
                        approval_required: g.approval_required,
                    },
                )
            })
            .collect(),
        loop_side: crate::network::LoopSide::for_peer(network, &p.endpoint_id, local_agents),
        grant_source: p.allows_inbound().then(|| p.grant_source(managed).into()),
        name: p.name.clone(),
        device_id: short_device_id(&p.endpoint_id),
        endpoint_id: p.endpoint_id.clone(),
        status: p.inbound_status(),
        outbound: p.outbound,
        allow_targets: Some(p.active_names()),
        full_access: p.full_access(),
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

pub(crate) fn split_target(raw: &str) -> (Option<&str>, String) {
    let (peer, name) = raw
        .trim()
        .split_once('/')
        .map_or((None, raw), |(p, t)| (Some(p.trim()), t));
    (peer, name.trim().to_lowercase())
}

pub(crate) fn provider_id(st: &NodeState, me: &str, peer: &str) -> Result<String> {
    // A full endpoint key must never be shadowed by a display name.
    let key = peer.to_lowercase();
    if st.peers.contains_key(&key) {
        return Ok(key);
    }
    if ["local", "self", &st.name, &short_device_id(me), me]
        .iter()
        .any(|alias| alias.eq_ignore_ascii_case(peer))
    {
        return Ok(me.to_owned());
    }
    st.find_peer_id(peer)
}

pub async fn resolve_route(
    store: &StateStore,
    my_ep: &str,
    raw_target: &str,
    scope: Option<&ResolvedScope>,
) -> Result<ResolvedRoute> {
    store
        .read(|st| route(st, my_ep, split_target(raw_target), scope, None))
        .await
}

// Bind resolution, endpoint selection and scope checks use one snapshot.
// Tunnels and delegation keep their explicit addressing rules.
pub(crate) async fn resolve_command(
    store: &StateStore,
    my_ep: &str,
    raw_target: &str,
    scope: Option<&ResolvedScope>,
    class: Option<&str>,
) -> Result<(ResolvedRoute, Option<Pin>)> {
    store
        .read(|st| {
            let target = split_target(raw_target);
            let pin = st.action_pin(&target.1)?;
            let resolved = route(st, my_ep, target, scope, pin.as_ref())?;
            match &resolved {
                ResolvedRoute::Local { target } => anyhow::ensure!(
                    st.targets[target.name()].metadata.class.as_deref() == class,
                    "Capability class mismatch. Use invoke with the exact advertised class."
                ),
                ResolvedRoute::Remote { .. } => anyhow::ensure!(
                    class.is_none() || pin.is_some(),
                    "Versioned remote calls require a signed resource binding"
                ),
            }
            Ok((resolved, pin))
        })
        .await
}

fn route(
    st: &NodeState,
    my_ep: &str,
    (explicit, target_name): (Option<&str>, String),
    scope: Option<&ResolvedScope>,
    pin: Option<&Pin>,
) -> Result<ResolvedRoute> {
    anyhow::ensure!(!target_name.is_empty(), "Target name cannot be empty");
    let provider = match (explicit, pin) {
        (Some(p), _) => provider_id(st, my_ep, p)?,
        (None, Some(pin)) => pin.provider.clone(),
        (None, None) => match scope.and_then(|s| s.default_peer.as_deref()) {
            Some(p) => provider_id(st, my_ep, p)?,
            None => my_ep.to_owned(),
        },
    };
    let local = provider == my_ep;
    let peer = if local {
        st.check_capability(my_ep, &target_name)?;
        None
    } else {
        st.binding(&provider, &target_name)?;
        let peer = st
            .peers
            .get(&provider)
            .context("Bound provider is not paired")?;
        anyhow::ensure!(
            peer.can_dial_outbound(),
            "Peer \"{}\" is {:?} and not enabled for outbound calls.",
            peer.name,
            peer.status
        );
        Some(peer)
    };
    let name = peer.map_or(&st.name, |p| &p.name);
    if let Some(sc) = scope {
        anyhow::ensure!(
            scope_allows_device(sc, name, &provider, local, &target_name),
            "Target \"{name}/{target_name}\" is blocked by .loop.json ({})",
            sc.file.as_deref().unwrap_or(".loop.json")
        );
    }
    if let Some(peer) = peer {
        return Ok(ResolvedRoute::Remote {
            peer: peer.clone(),
            target_name,
        });
    }
    let target = st.targets.get(&target_name).ok_or_else(|| {
        if explicit.is_none() && pin.is_none() {
            anyhow!("Target \"{target_name}\" not found locally. Use <peer>/{target_name} or bind the resource with loop network bind.")
        } else {
            anyhow!("Local target \"{target_name}\" is not exposed.")
        }
    })?;
    Ok(ResolvedRoute::Local {
        target: target.execution.clone(),
    })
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

    let local_agents = crate::identity::local_agent_endpoints(store.data_dir());
    let (my_name, my_ep, local_targets, peers, bindings) = store
        .read(|st| {
            let my_ep = transport.endpoint_id();
            let local_targets: Vec<TargetSummary> = st
                .targets
                .values()
                .map(crate::router::target_to_summary)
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
                    let side = crate::network::LoopSide::for_peer(
                        st.network.as_ref(),
                        &p.endpoint_id,
                        &local_agents,
                    );
                    (p.clone(), discovered, side)
                })
                .collect();
            (
                st.name.clone(),
                my_ep,
                local_targets,
                peers,
                st.network
                    .as_ref()
                    .map(|n| n.bindings().clone())
                    .unwrap_or_default(),
            )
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
            build: Some(crate::protocol::BuildInfo::current()),
            loop_side: crate::network::LoopSide::YourLoop,
            name: my_name.clone(),
            device_id: short_device_id(&my_ep),
            location: "local".into(),
            online: true,
            availability: "online".into(),
            error: None,
        });
        for t in local_targets {
            if !crate::binding::visible(
                &bindings,
                &my_ep,
                &t.name,
                &t.capability.id,
                &t.kind,
                t.allow_args,
            ) {
                continue;
            }
            if let Some(ref sc) = scope {
                if !scope_allows_device(sc, &my_name, &my_ep, true, &t.name) {
                    continue;
                }
            }
            if !matches_query(&query_lower, &my_name, &t) {
                continue;
            }
            let trust_tier = crate::capability::trust_tier_for(&t.kind, t.allow_args);
            entries.push(MapTargetEntry {
                share_mode: t.share_mode,
                resource: bindings
                    .get_key_value(crate::binding::namespace(&t.name))
                    .map(|(n, _)| n.clone()),
                trust_tier,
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
    for (p, discovered, loop_side) in peers {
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
            (p, loop_side, res)
        }));
    }

    for task in tasks {
        if let Ok((peer, loop_side, res)) = task.await {
            match res {
                Ok((remote_targets, access, error, build)) => {
                    // Always pin display and scope checks to our locally stored `peer.name`
                    // (never trust an unverified remote-reported `machine` string from JSON).
                    let pinned_name = peer.name.clone();
                    machines.push(MapMachine {
                        build,
                        loop_side,
                        name: pinned_name.clone(),
                        device_id: short_device_id(&peer.endpoint_id),
                        location: "remote".into(),
                        online: true,
                        availability: access,
                        error,
                    });
                    for t in remote_targets {
                        if !crate::binding::visible(
                            &bindings,
                            &peer.endpoint_id,
                            &t.name,
                            &t.capability.id,
                            &t.kind,
                            t.allow_args,
                        ) {
                            continue;
                        }
                        if let Some(ref sc) = scope {
                            if !scope_allows_device(
                                sc,
                                &pinned_name,
                                &peer.endpoint_id,
                                false,
                                &t.name,
                            ) {
                                continue;
                            }
                        }
                        if !matches_query(&query_lower, &pinned_name, &t) {
                            continue;
                        }
                        let trust_tier = crate::capability::trust_tier_for(&t.kind, t.allow_args);
                        entries.push(MapTargetEntry {
                            share_mode: t.share_mode,
                            resource: bindings
                                .get_key_value(crate::binding::namespace(&t.name))
                                .map(|(n, _)| n.clone()),
                            trust_tier,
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
                        build: None,
                        loop_side,
                        name: peer.name,
                        device_id: short_device_id(&peer.endpoint_id),
                        location: "remote".into(),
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

type RemoteMap = (
    Vec<TargetSummary>,
    String,
    Option<String>,
    Option<crate::protocol::BuildInfo>,
);
async fn fetch_remote_map<F>(
    transport: &PeerTransport,
    peer: &PeerRecord,
    on_new_conn: F,
) -> Result<RemoteMap>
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
        read_map::<_, PeerResponse>(&mut reader),
    )
    .await
    .context("Timed out waiting for peer map")??
    .ok_or_else(|| anyhow!("Peer closed map stream"))?;
    match reply {
        PeerResponse::MapReply {
            build,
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
                return Ok((vec![], state.into(), error, build));
            }
            if build
                .as_ref()
                .is_some_and(|v| v.protocol != crate::protocol::BuildInfo::current().protocol)
            {
                return Ok((
                    vec![],
                    "incompatible".into(),
                    Some("Incompatible peer protocol. Upgrade both devices.".into()),
                    build,
                ));
            }
            Ok((targets, "online".into(), None, build))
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
        || t.capability
            .class
            .as_deref()
            .is_some_and(|class| class.contains(q))
        || t.summary.to_lowercase().contains(q)
        || glob_match(q, &full)
}
