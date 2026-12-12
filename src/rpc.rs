// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Local control-socket RPC handlers (`loop.sock`): status, invites, join, peers, allow, revoke,
// expose/unexpose, hooks, map, and tunnel preflight.

use std::path::Path;
use std::time::Duration;

use anyhow::anyhow;
use tokio::io::BufReader;

use crate::client::control_socket_path;
use crate::daemon::{spawn_outbound_acceptor, SharedDaemon};
use crate::hooks::{DEFAULT_HOOK_TIMEOUT_SECS, MAX_HOOK_TIMEOUT_SECS};
use crate::identity::{
    decode_ticket, encode_ticket, generate_invite_code, now_unix_secs, sanitize_label,
    short_device_id, InviteTicket,
};
use crate::protocol::{
    read_json_line, write_json_line, AllowReply, DaemonData, DaemonReply, DaemonRequest, HookReply,
    HooksReply, InviteReply, JoinReplyData, PeerRequest, PeerResponse, PeersReply, RemovedReply,
    RevokeReply, ShutdownReply, StatusReply, TargetReply, TargetsReply, TunnelReadyReply,
};
use crate::router::{
    handle_local_map, load_scope_for_cwd, peer_to_summary, resolve_route, target_to_summary,
    ResolvedRoute,
};
use crate::state::{
    is_reserved_peer_name, sanitize_peer_name, validate_target_name, Execution, HookRecord,
    HookStage, PeerRecord, PeerStatus, DEFAULT_CMD_TIMEOUT_SECS, MAX_CMD_TIMEOUT_SECS,
};
use crate::transport::{parse_endpoint_id, HEADER_READ_TIMEOUT};
use crate::whitelist::validate_tcp_addr;

async fn replace_capability(
    shared: &SharedDaemon,
    name: String,
    target: Option<crate::capability::Capability>,
) -> DaemonReply {
    let summary = target.as_ref().map(target_to_summary);
    let changed = shared
        .store
        .update(|st| {
            if let Some((owner, _)) = st
                .extensions
                .iter()
                .find(|(_, ext)| ext.targets.contains(&name))
            {
                return Err(anyhow!(
                    "Target {name} belongs to {owner}. Use loop extension update or remove."
                ));
            }
            if let Some(target) = target {
                anyhow::ensure!(
                    !st.disabled_targets.contains_key(&name),
                    "Target {name} is disabled. Enable or remove it first."
                );
                st.targets.insert(name.clone(), target);
            } else if st.targets.remove(&name).is_none()
                && st.disabled_targets.remove(&name).is_none()
            {
                return Err(anyhow!("Target {name} is not exposed"));
            }
            let ids = crate::network::forget_target(st, &name);
            crate::network::refresh_personal(st);
            Ok(ids)
        })
        .await;
    match changed {
        Err(err) => DaemonReply::err(err.to_string()),
        Ok(ids) => {
            for id in ids {
                shared.transport.disconnect_peer_immediately(&id).await;
            }
            match summary {
                Some(target) => {
                    DaemonReply::ok(DaemonData::Target(TargetReply { ok: true, target }))
                }
                None => DaemonReply::ok(DaemonData::Removed(RemovedReply {
                    ok: true,
                    removed: name,
                })),
            }
        }
    }
}

pub(crate) async fn delegation_route(
    shared: &SharedDaemon,
    recipient: &str,
    from: &str,
    cwd: Option<&str>,
) -> anyhow::Result<(PeerRecord, String, String)> {
    let (provider, _) = from
        .split_once('/')
        .ok_or_else(|| anyhow!("Specify a remote provider/capability"))?;
    let scope = load_scope_for_cwd(cwd, false).await?;
    let ResolvedRoute::Remote { peer, target_name } = resolve_route(
        &shared.store,
        &shared.transport.endpoint_id(),
        from,
        scope.as_ref(),
    )
    .await?
    else {
        return Err(anyhow!("Specify a remote provider/capability"));
    };
    let recipient = match parse_endpoint_id(recipient) {
        Ok(id) => id.to_string(),
        Err(_) => shared.store.read(|st| st.find_peer_id(recipient)).await?,
    };
    if let Ok(pinned) = parse_endpoint_id(provider) {
        anyhow::ensure!(
            peer.endpoint_id == pinned.to_string(),
            "Provider identity changed"
        );
    }
    Ok((peer, target_name, recipient))
}

async fn delegate(
    shared: &SharedDaemon,
    recipient: String,
    from: String,
    uses: u32,
    ttl_secs: Option<u64>,
    cwd: Option<String>,
) -> anyhow::Result<DaemonData> {
    let (peer, target_name, recipient) =
        delegation_route(shared, &recipient, &from, cwd.as_deref()).await?;
    let (conn, mut send, recv, new) = shared
        .transport
        .open_peer_stream(&peer.endpoint_id, &peer.addrs, peer.relay_url.as_deref())
        .await?;
    if new {
        spawn_outbound_acceptor(shared, conn);
    }
    write_json_line(
        &mut send,
        &PeerRequest::Delegate {
            recipient: recipient.clone(),
            target: target_name,
            uses,
            ttl_secs,
        },
    )
    .await?;
    send.finish()?;
    let reply = tokio::time::timeout(
        HEADER_READ_TIMEOUT,
        read_json_line::<_, PeerResponse>(&mut BufReader::new(recv)),
    )
    .await??;
    let Some(PeerResponse::Delegated { result }) = reply else {
        return Err(anyhow!(
            "No delegation reply. Check provider access before retrying."
        ));
    };
    let grant = result.map_err(anyhow::Error::msg)?;
    Ok(DaemonData::Report {
        report: serde_json::json!({"target":from,"recipient":recipient,"grant":grant}),
    })
}

pub(crate) async fn handle_local_rpc(shared: SharedDaemon, req: DaemonRequest) -> DaemonReply {
    match req {
        DaemonRequest::Outbox { action } => match crate::outbox::local(&shared, action).await {
            Ok(report) => DaemonReply::ok(DaemonData::Report { report }),
            Err(e) => DaemonReply::err(e.to_string()),
        },
        DaemonRequest::PinnedRequests {
            expected_endpoint,
            action,
        } => {
            use crate::requests::{Action, Query};
            if expected_endpoint != shared.transport.endpoint_id() {
                return DaemonReply::err("Configured Loop identity changed".to_string());
            }
            let Action::Remote {
                ref peer,
                ref query,
                ..
            } = action
            else {
                return DaemonReply::err("Expected a remote request".to_string());
            };
            if !matches!(
                query,
                Query::List
                    | Query::AskPerson { .. }
                    | Query::PersonStatus { .. }
                    | Query::CancelPerson { .. }
            ) || !parse_endpoint_id(peer).is_ok_and(|id| id.to_string() == *peer)
            {
                return DaemonReply::err(
                    "Use a full recipient endpoint and a person request".to_string(),
                );
            }
            match crate::requests::local(&shared, action).await {
                Ok(report) => DaemonReply::ok(DaemonData::Report { report }),
                Err(e) => DaemonReply::err(e.to_string()),
            }
        }
        DaemonRequest::Requests { action } => match crate::requests::local(&shared, action).await {
            Ok(report) => DaemonReply::ok(DaemonData::Report { report }),
            Err(e) => DaemonReply::err(e.to_string()),
        },
        DaemonRequest::Profile => DaemonReply::ok(DaemonData::Report {
            report: crate::contract::profile(),
        }),
        DaemonRequest::Invoke { request } => {
            match crate::contract::invoke(&shared, *request).await {
                Ok(report) => DaemonReply::ok(DaemonData::Report { report }),
                Err(e) => DaemonReply::err(e.to_string()),
            }
        }
        DaemonRequest::Delegate {
            recipient,
            from,
            uses,
            ttl_secs,
            cwd,
        } => match delegate(&shared, recipient, from, uses, ttl_secs, cwd).await {
            Ok(data) => DaemonReply::ok(data),
            Err(e) => DaemonReply::err(e.to_string()),
        },
        DaemonRequest::Extension { action } => {
            match crate::extensions::handle(&shared, action).await {
                Ok(report) => DaemonReply::ok(DaemonData::Report { report }),
                Err(e) => DaemonReply::err(format!("{e:#}")),
            }
        }
        DaemonRequest::Management { action } => {
            match crate::management::handle(&shared, action).await {
                Ok(report) => DaemonReply::ok(DaemonData::Report { report }),
                Err(e) => DaemonReply::err(format!("{e:#}")),
            }
        }
        DaemonRequest::Control { action } => match crate::operations::handle(&shared, action).await
        {
            Ok(report) => DaemonReply::ok(DaemonData::Report { report }),
            Err(e) => DaemonReply::err(format!("{e:#}")),
        },
        DaemonRequest::Network { action } => match crate::network::handle(&shared, action).await {
            Ok(data) => DaemonReply::ok(data),
            Err(err) => DaemonReply::err(format!("{err:#}")),
        },
        DaemonRequest::Status => {
            let ep_id = shared.transport.endpoint_id();
            let (addrs, relay_url) = shared.transport.collect_self_addrs();
            let sock = control_socket_path(shared.store.data_dir())
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            let reply = shared
                .store
                .read(|st| StatusReply {
                    build: Some(crate::protocol::BuildInfo::current()),
                    ok: true,
                    name: st.name.clone(),
                    device_id: short_device_id(&ep_id),
                    endpoint_id: ep_id,
                    addrs,
                    relay_url,
                    data_dir: shared.store.data_dir().to_string_lossy().to_string(),
                    socket: sock,
                    peer_count: st.peers.len(),
                    allowed_peers: st.peers.values().filter(|p| p.allows_inbound()).count(),
                    target_count: st.targets.len(),
                    hook_count: st.hooks.len(),
                    already_running: false,
                })
                .await;
            DaemonReply::ok(DaemonData::Status(reply))
        }

        DaemonRequest::Shutdown => {
            // Give `loop.sock` a moment to flush the reply when triggered via `management::dispatch`.
            let tx = shared.shutdown_tx.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                let _ = tx.send(true);
            });
            DaemonReply::ok(DaemonData::Shutdown(ShutdownReply {
                ok: true,
                stopped: true,
            }))
        }

        DaemonRequest::Invite {
            ttl_hours,
            max_uses,
            auto_allow,
        } => {
            if auto_allow {
                return DaemonReply::err(
                    "Invitations only pair. Give exact targets after pairing.",
                );
            }
            let code = match generate_invite_code() {
                Ok(c) => c,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let ttl_secs = ttl_hours.clamp(1, 24 * 30) * 3600;
            let (addrs, relay_url) = shared.transport.collect_self_addrs();
            let ep_id = shared.transport.endpoint_id();

            let code_for_store = code.clone();
            let saved = shared
                .store
                .update(|st| {
                    let rec = st.add_invite(&code_for_store, ttl_secs, max_uses, auto_allow);
                    Ok((rec, st.name.clone()))
                })
                .await;

            let (rec, host_name) = match saved {
                Ok(v) => v,
                Err(e) => return DaemonReply::err(format!("Failed to save state: {e}")),
            };
            let ticket = InviteTicket {
                v: 1,
                endpoint_id: ep_id,
                host_name,
                addrs,
                relay_url,
                code,
                expires_at: rec.expires_at,
                auto_allow,
            };
            match encode_ticket(&ticket) {
                Ok(encoded) => DaemonReply::ok(DaemonData::Invite(InviteReply {
                    ok: true,
                    join_link: Some(format!("loopconnect://join/#{encoded}")),
                    join_command: format!("loop join {encoded}"),
                    ticket: encoded,
                    expires_at: rec.expires_at,
                    max_uses: rec.max_uses,
                    auto_allow: rec.auto_allow,
                })),
                Err(e) => DaemonReply::err(e.to_string()),
            }
        }

        DaemonRequest::Join { ticket, name } => {
            let parsed = match decode_ticket(&ticket) {
                Ok(t) => t,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            if let Err(e) = parse_endpoint_id(&parsed.endpoint_id) {
                return DaemonReply::err(e.to_string());
            }
            if parsed.expires_at <= now_unix_secs() {
                return DaemonReply::err("Invite ticket has expired.");
            }
            if parsed.endpoint_id == shared.transport.endpoint_id() {
                return DaemonReply::err("Cannot join this machine to itself.");
            }

            let my_name = if let Some(n) = name {
                let clean = sanitize_label(&n);
                if !clean.is_empty() && !is_reserved_peer_name(&clean) {
                    match shared
                        .store
                        .update(|st| {
                            st.name = clean.clone();
                            Ok(st.name.clone())
                        })
                        .await
                    {
                        Ok(updated) => updated,
                        Err(e) => return DaemonReply::err(format!("Failed to save name: {e}")),
                    }
                } else {
                    shared.store.read(|st| st.name.clone()).await
                }
            } else {
                shared.store.read(|st| st.name.clone()).await
            };

            let (my_addrs, my_relay) = shared.transport.collect_self_addrs();
            let (conn, mut send, recv, is_new) = match shared
                .transport
                .open_peer_stream(
                    &parsed.endpoint_id,
                    &parsed.addrs,
                    parsed.relay_url.as_deref(),
                )
                .await
            {
                Ok(tuple) => tuple,
                Err(e) => return DaemonReply::err(format!("Failed to dial host: {e:#}")),
            };
            if let Err(e) = write_json_line(
                &mut send,
                &PeerRequest::Join {
                    code: parsed.code.clone(),
                    name: my_name,
                    addrs: my_addrs,
                    relay_url: my_relay,
                },
            )
            .await
            {
                return DaemonReply::err(format!("Failed to send join request: {e}"));
            }
            let _ = send.finish();

            let mut reader = BufReader::new(recv);
            let reply = match tokio::time::timeout(
                HEADER_READ_TIMEOUT,
                read_json_line::<_, PeerResponse>(&mut reader),
            )
            .await
            {
                Ok(Ok(Some(r))) => r,
                Ok(Ok(None)) => return DaemonReply::err("Host closed connection during join."),
                Ok(Err(e)) => {
                    return DaemonReply::err(format!("Invalid join reply from host: {e}"))
                }
                Err(_) => return DaemonReply::err("Timed out waiting for join reply from host."),
            };

            match reply {
                PeerResponse::JoinReply {
                    ok,
                    status,
                    host_name,
                    error,
                } => {
                    if !ok {
                        return DaemonReply::err(
                            error.unwrap_or_else(|| "Host rejected join request.".into()),
                        );
                    }
                    // Pin strictly to the QUIC-authenticated EndpointId from the ticket and
                    // never auto-grant inbound access to our own exposed targets.
                    let peer_ep = parsed.endpoint_id.clone();
                    let fallback_id = short_device_id(&peer_ep);
                    let preferred_label = {
                        let c = sanitize_peer_name(&host_name, "");
                        if c.is_empty() {
                            sanitize_peer_name(&parsed.host_name, &fallback_id)
                        } else {
                            c
                        }
                    };

                    let saved_label = shared
                        .store
                        .update(|st| {
                            let existing = st.peers.get(&peer_ep).cloned();
                            let (inbound_status, grants, final_name) = match existing {
                                Some(prev) => (prev.status, prev.grants, prev.name),
                                None => (PeerStatus::Denied, Default::default(), preferred_label),
                            };
                            st.peers.insert(
                                peer_ep.clone(),
                                PeerRecord {
                                    endpoint_id: peer_ep.clone(),
                                    name: final_name.clone(),
                                    status: inbound_status,
                                    outbound: true,
                                    grants,
                                    addrs: parsed.addrs,
                                    relay_url: parsed.relay_url,
                                    updated_at: now_unix_secs(),
                                },
                            );
                            Ok(final_name)
                        })
                        .await;

                    let final_label = match saved_label {
                        Ok(l) => l,
                        Err(e) => {
                            return DaemonReply::err(format!(
                                "Joined, but failed to save state: {e}"
                            ))
                        }
                    };
                    if is_new {
                        spawn_outbound_acceptor(&shared, conn);
                    }
                    DaemonReply::ok(DaemonData::Join(JoinReplyData {
                        ok: true,
                        host_name: final_label,
                        host_device_id: short_device_id(&peer_ep),
                        host_endpoint_id: peer_ep,
                        host_approval_status: status,
                        my_device_id: short_device_id(&shared.transport.endpoint_id()),
                    }))
                }
                _ => DaemonReply::err("Unexpected response type during join."),
            }
        }

        DaemonRequest::Peers { metrics } => {
            let local_agents = crate::identity::local_agent_endpoints(shared.store.data_dir());
            let list = shared
                .store
                .read(|st| {
                    st.peers
                        .values()
                        .map(|p| peer_to_summary(p, st.network.as_ref(), &local_agents))
                        .collect::<Vec<_>>()
                })
                .await;
            DaemonReply::ok(DaemonData::Peers(PeersReply {
                ok: true,
                links: if metrics {
                    Some(shared.transport.link_samples(&list).await)
                } else {
                    None
                },
                peers: list,
            }))
        }

        DaemonRequest::Allow {
            peer,
            only,
            all,
            ttl_secs,
            max_uses,
            approval_required,
            reviewed_epoch,
            delegatable,
            keep,
        } => {
            if delegatable && all {
                return DaemonReply::err("Delegation requires --only");
            }
            if keep && all {
                return DaemonReply::err("Use --keep with --only");
            }
            if ttl_secs == Some(0) || max_uses == Some(0) {
                return DaemonReply::err("Grant limits must be positive");
            }
            if all && only.is_some() {
                return DaemonReply::err("Cannot combine --all and --only on `loop allow`.");
            }
            let local_agents = crate::identity::local_agent_endpoints(shared.store.data_dir());
            let res = shared
                .store
                .update(|st| {
                    let ep_id = st.find_peer_id(&peer)?;
                    if reviewed_epoch.is_some_and(|epoch| epoch != shared.store.epoch()) {
                        return Err(anyhow!(
                            "Configuration changed. Request a fresh grant review."
                        ));
                    }
                    let mut names = if all {
                        st.targets.keys().cloned().collect::<Vec<_>>()
                    } else {
                        only.ok_or_else(|| {
                            anyhow!("Use --only with exact existing names. Pairing grants nothing.")
                        })?
                    };
                    if names.is_empty() {
                        return Err(anyhow!("Select at least one existing target"));
                    }
                    let mut bind_expiry = None;
                    for name in &names {
                        if let Some(rule) =
                            st.check_capability(&shared.transport.endpoint_id(), name)?
                        {
                            if all || ttl_secs.is_none() || max_uses.is_none() {
                                return Err(anyhow!(
                                    "Bound Dial requires --only, --ttl-secs and --max-uses"
                                ));
                            }
                            bind_expiry =
                                Some(rule.expires_at.min(bind_expiry.unwrap_or(u64::MAX)));
                        }
                        let target = st
                            .targets
                            .get(name)
                            .ok_or_else(|| anyhow!("Only exact existing targets can be given"))?;
                        if target.metadata.class.is_some()
                            && st.binding(&shared.transport.endpoint_id(), name)?.is_none()
                        {
                            return Err(anyhow!(
                                "Bind the resource before granting a versioned capability"
                            ));
                        }
                        if !all && target.execution.requires_full_access() {
                            return Err(anyhow!("Shell requires explicit trusted --all access"));
                        }
                    }
                    names.sort();
                    names.dedup();
                    if let Some(net) = &mut st.network {
                        net.managed.remove(&ep_id);
                    }
                    let rec = st.peers.get_mut(&ep_id).unwrap();
                    let expires_at = ttl_secs
                        .map(|secs| {
                            now_unix_secs()
                                .checked_add(secs)
                                .ok_or_else(|| anyhow!("Expiry overflow"))
                        })
                        .transpose()?;
                    if bind_expiry.is_some_and(|end| expires_at.is_none_or(|t| t > end)) {
                        return Err(anyhow!(
                            "Dial cannot outlive Bind. Choose a shorter lifetime."
                        ));
                    }
                    let issuance = if delegatable || max_uses.is_some() || approval_required {
                        Some(crate::identity::hex_encode(
                            &crate::identity::random_bytes::<16>()?,
                        ))
                    } else {
                        None
                    };
                    let narrowed = rec.grants.keys().any(|n| {
                        if names.contains(n) {
                            expires_at.is_some() || max_uses.is_some() || approval_required
                        } else {
                            !keep
                        }
                    });
                    rec.status = PeerStatus::Allowed;
                    if !keep {
                        rec.grants.clear();
                    }
                    for name in names {
                        let shell = st.targets[&name].execution.requires_full_access();
                        rec.grants.insert(
                            name,
                            crate::state::Grant {
                                issuance: issuance.clone(),
                                paused_remaining: None,
                                delegatable,
                                parent: None,
                                shell,
                                remaining: max_uses,
                                expires_at,
                                approval_required,
                            },
                        );
                    }
                    rec.updated_at = now_unix_secs();
                    let summary = peer_to_summary(rec, st.network.as_ref(), &local_agents);
                    Ok((ep_id, narrowed, summary, st.prune_delegations()))
                })
                .await;

            match res {
                Ok((ep_id, narrowed, summary, children)) => {
                    for id in children {
                        shared.transport.disconnect_peer_immediately(&id).await;
                    }
                    if narrowed {
                        shared.transport.disconnect_peer_immediately(&ep_id).await;
                    }
                    DaemonReply::ok(DaemonData::Allow(AllowReply {
                        ok: true,
                        peer: summary,
                    }))
                }
                Err(e) => DaemonReply::err(e.to_string()),
            }
        }

        DaemonRequest::Revoke { peer } => {
            let ep_id = match shared.store.read(|st| st.find_peer_id(&peer)).await {
                Ok(id) => id,
                Err(e) => return DaemonReply::err(e.to_string()),
            };

            let save_res = shared
                .store
                .update(|st| {
                    let rec = st
                        .peers
                        .get_mut(&ep_id)
                        .ok_or_else(|| anyhow!("Peer \"{peer}\" not found"))?;
                    rec.status = PeerStatus::Revoked;
                    rec.outbound = false;
                    rec.grants.clear();
                    rec.updated_at = now_unix_secs();
                    Ok(st.prune_delegations())
                })
                .await;

            shared.transport.disconnect_peer_immediately(&ep_id).await;

            if let Ok(children) = &save_res {
                for id in children {
                    shared.transport.disconnect_peer_immediately(id).await;
                }
            }
            if let Err(e) = save_res {
                return DaemonReply::err(format!(
                    "Disconnected active sessions, but failed to persist revoke: {e}"
                ));
            }
            DaemonReply::ok(DaemonData::Revoke(RevokeReply {
                ok: true,
                revoked: true,
                device_id: short_device_id(&ep_id),
                endpoint_id: ep_id,
            }))
        }

        DaemonRequest::ExposeCmd {
            name,
            program,
            fixed_args,
            allow_args,
            allowed_subcommands,
            cwd,
            env_allow,
            timeout_secs,
            description,
            share_mode,
        } => {
            let clean_name = match validate_target_name(&name) {
                Ok(n) => n,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let prog = program.trim().to_string();
            if prog.is_empty() || prog.contains('\0') {
                return DaemonReply::err("Command program cannot be empty or contain NUL bytes.");
            }
            if !allow_args && !allowed_subcommands.is_empty() {
                return DaemonReply::err("Cannot combine --no-args with --allow-subcmds.");
            }
            if fixed_args.iter().any(|a| a.contains('\0'))
                || allowed_subcommands.iter().any(|s| s.contains('\0'))
                || env_allow
                    .iter()
                    .any(|k| k.contains('\0') || k.contains('='))
                || cwd.as_deref().is_some_and(|d| d.contains('\0'))
            {
                return DaemonReply::err("Target configuration contains invalid characters.");
            }
            let target = Execution::Cmd {
                name: clean_name.clone(),
                program: prog,
                fixed_args,
                allow_args,
                allowed_subcommands,
                cwd,
                env_allow,
                timeout_secs: if timeout_secs == 0 {
                    DEFAULT_CMD_TIMEOUT_SECS
                } else {
                    timeout_secs.min(MAX_CMD_TIMEOUT_SECS)
                },
                description,
            };
            let cap = match crate::capability::Capability::from(target).with_share_mode(share_mode)
            {
                Ok(c) => c,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            replace_capability(&shared, clean_name, Some(cap)).await
        }

        DaemonRequest::ExposeTcp {
            name,
            addr,
            allow_non_loopback,
            description,
            share_mode,
        } => {
            let clean_name = match validate_target_name(&name) {
                Ok(n) => n,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let valid_addr = match validate_tcp_addr(&addr, allow_non_loopback) {
                Ok(a) => a,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let target = Execution::Tcp {
                name: clean_name.clone(),
                addr: valid_addr,
                description,
            };
            let cap = match crate::capability::Capability::from(target).with_share_mode(share_mode)
            {
                Ok(c) => c,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            replace_capability(&shared, clean_name, Some(cap)).await
        }

        DaemonRequest::ExposeUnix {
            name,
            path,
            description,
            share_mode,
        } => {
            let clean_name = match validate_target_name(&name) {
                Ok(n) => n,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let p = path.trim().to_string();
            if p.is_empty() || p.contains('\0') || !Path::new(&p).is_absolute() {
                return DaemonReply::err("Unix socket path must be an absolute path.");
            }
            let target = Execution::Unix {
                name: clean_name.clone(),
                path: p,
                description,
            };
            let cap = match crate::capability::Capability::from(target).with_share_mode(share_mode)
            {
                Ok(c) => c,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            replace_capability(&shared, clean_name, Some(cap)).await
        }

        DaemonRequest::ExposePipe {
            name,
            program,
            fixed_args,
            cwd,
            env_allow,
            description,
            share_mode,
        } => {
            let clean_name = match validate_target_name(&name) {
                Ok(n) => n,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let prog = program.trim().to_string();
            if prog.is_empty() || prog.contains('\0') {
                return DaemonReply::err("Pipe program cannot be empty or contain NUL bytes.");
            }
            if fixed_args.iter().any(|a| a.contains('\0'))
                || env_allow
                    .iter()
                    .any(|k| k.contains('\0') || k.contains('='))
                || cwd.as_deref().is_some_and(|d| d.contains('\0'))
            {
                return DaemonReply::err("Target configuration contains invalid characters.");
            }
            let target = Execution::Pipe {
                name: clean_name.clone(),
                program: prog,
                fixed_args,
                cwd,
                env_allow,
                description,
            };
            let cap = match crate::capability::Capability::from(target).with_share_mode(share_mode)
            {
                Ok(c) => c,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            replace_capability(&shared, clean_name, Some(cap)).await
        }

        DaemonRequest::ExposeShell {
            name,
            cwd,
            timeout_secs,
            description,
        } => {
            let clean_name = match validate_target_name(&name) {
                Ok(n) => n,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            if cwd.as_deref().is_some_and(|d| d.contains('\0')) {
                return DaemonReply::err("Shell cwd contains a NUL byte.");
            }
            let target = Execution::Shell {
                name: clean_name.clone(),
                cwd,
                timeout_secs: if timeout_secs == 0 {
                    300
                } else {
                    timeout_secs.min(MAX_CMD_TIMEOUT_SECS)
                },
                description,
            };
            let cap = crate::capability::Capability::from(target);
            replace_capability(&shared, clean_name, Some(cap)).await
        }

        DaemonRequest::Unexpose { name } => {
            let key = name.trim().to_lowercase();
            replace_capability(&shared, key, None).await
        }

        DaemonRequest::Targets => {
            let reply = shared
                .store
                .read(|st| TargetsReply {
                    ok: true,
                    state_revision: Some(shared.store.epoch()),
                    targets: st
                        .targets
                        .values()
                        .map(crate::router::target_to_summary)
                        .collect(),
                })
                .await;
            DaemonReply::ok(DaemonData::Targets(reply))
        }

        DaemonRequest::HookAdd {
            name,
            stage,
            program,
            fixed_args,
            target_pattern,
            timeout_secs,
        } => {
            let clean_name = match validate_target_name(&name) {
                Ok(n) => n,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let parsed_stage = match stage.trim().to_lowercase().as_str() {
                "before_call" | "before" | "before-call" => HookStage::BeforeCall,
                "after_call" | "after" | "after-call" => HookStage::AfterCall,
                other => {
                    return DaemonReply::err(format!(
                        "Invalid hook stage \"{other}\" (expected before_call or after_call)"
                    ))
                }
            };
            let prog = program.trim().to_string();
            if prog.is_empty() || prog.contains('\0') || fixed_args.iter().any(|a| a.contains('\0'))
            {
                return DaemonReply::err("Hook program or args are invalid.");
            }
            let rec = HookRecord {
                name: clean_name.clone(),
                stage: parsed_stage,
                program: prog,
                fixed_args,
                target_pattern: target_pattern.filter(|s| !s.trim().is_empty()),
                timeout_secs: if timeout_secs == 0 {
                    DEFAULT_HOOK_TIMEOUT_SECS
                } else {
                    timeout_secs.min(MAX_HOOK_TIMEOUT_SECS)
                },
                enabled: true,
            };
            let rec_clone = rec.clone();
            match shared
                .store
                .update(|st| {
                    st.hooks.insert(clean_name, rec_clone);
                    Ok(())
                })
                .await
            {
                Ok(()) => DaemonReply::ok(DaemonData::Hook(HookReply {
                    ok: true,
                    hook: rec,
                })),
                Err(e) => DaemonReply::err(format!("Failed to save state: {e}")),
            }
        }

        DaemonRequest::HookList => {
            let list = shared
                .store
                .read(|st| st.hooks.values().cloned().collect())
                .await;
            DaemonReply::ok(DaemonData::Hooks(HooksReply {
                ok: true,
                hooks: list,
            }))
        }

        DaemonRequest::HookRemove { name } => {
            let key = name.trim().to_lowercase();
            match shared
                .store
                .update(|st| {
                    if st.hooks.remove(&key).is_none() {
                        return Err(anyhow!("Hook \"{key}\" not found."));
                    }
                    Ok(())
                })
                .await
            {
                Ok(()) => DaemonReply::ok(DaemonData::Removed(RemovedReply {
                    ok: true,
                    removed: key,
                })),
                Err(e) => DaemonReply::err(e.to_string()),
            }
        }

        DaemonRequest::HookSetEnabled { name, enabled } => {
            let key = name.trim().to_lowercase();
            match shared
                .store
                .update(|st| {
                    let rec = st
                        .hooks
                        .get_mut(&key)
                        .ok_or_else(|| anyhow!("Hook \"{key}\" not found."))?;
                    rec.enabled = enabled;
                    Ok(rec.clone())
                })
                .await
            {
                Ok(snap) => DaemonReply::ok(DaemonData::Hook(HookReply {
                    ok: true,
                    hook: snap,
                })),
                Err(e) => DaemonReply::err(e.to_string()),
            }
        }

        DaemonRequest::Map {
            query,
            peer,
            cwd,
            no_scope,
        } => {
            let s_for_cb = shared.clone();
            handle_local_map(
                &shared.store,
                &shared.transport,
                query,
                peer,
                cwd,
                no_scope,
                move |conn| spawn_outbound_acceptor(&s_for_cb, conn),
            )
            .await
        }

        DaemonRequest::CheckTunnel {
            target,
            cwd,
            no_scope,
        } => {
            let scope = match load_scope_for_cwd(cwd.as_deref(), no_scope).await {
                Ok(s) => s,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let ep_id = shared.transport.endpoint_id();
            match resolve_route(&shared.store, &ep_id, &target, scope.as_ref()).await {
                Ok(ResolvedRoute::Local { target }) => match target {
                    Execution::Tcp { .. } | Execution::Unix { .. } | Execution::Pipe { .. } => {
                        DaemonReply::ok(DaemonData::TunnelReady(TunnelReadyReply { ok: true }))
                    }
                    Execution::Cmd { name, .. } | Execution::Shell { name, .. } => {
                        DaemonReply::err(format!(
                            "Target \"{name}\" is a command target; use `loop run` instead."
                        ))
                    }
                },
                Ok(ResolvedRoute::Remote { .. }) => {
                    DaemonReply::ok(DaemonData::TunnelReady(TunnelReadyReply { ok: true }))
                }
                Err(e) => DaemonReply::err(e.to_string()),
            }
        }

        DaemonRequest::Run { .. } | DaemonRequest::Tunnel { .. } => {
            DaemonReply::err("Internal routing error")
        }
    }
}
