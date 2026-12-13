// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
// Local control-socket RPC handlers (`loop.sock`): status, invites, join, peers, allow, revoke,
// expose/unexpose, map, and tunnel preflight.

use std::path::Path;

use anyhow::anyhow;
use tokio::io::BufReader;

use crate::client::control_socket_path;
use crate::daemon::{spawn_outbound_acceptor, SharedDaemon};
use crate::identity::{
    decode_ticket, encode_ticket, generate_invite_code, now_unix_secs, sanitize_label,
    short_device_id, InviteTicket,
};
use crate::protocol::{
    read_json_line, write_json_line, AllowReply, DaemonData, DaemonReply, DaemonRequest,
    InviteReply, JoinReplyData, PeerRequest, PeerResponse, PeersReply, RemovedReply, RevokeReply,
    ShutdownReply, StatusReply, TargetReply, TargetsReply, TunnelReadyReply,
};
use crate::router::{
    handle_local_map, peer_to_summary, resolve_route, target_to_summary, ResolvedRoute,
};
use crate::state::{
    is_reserved_peer_name, sanitize_peer_name, validate_target_name, ExposedTarget, PeerRecord,
    PeerStatus, DEFAULT_CMD_TIMEOUT_SECS, MAX_CMD_TIMEOUT_SECS, MAX_TTL_SECS,
};
use crate::transport::{parse_endpoint_id, HEADER_READ_TIMEOUT};
use crate::whitelist::validate_tcp_addr;

fn compute_expires_at(ttl_secs: Option<u64>) -> Result<Option<u64>, String> {
    match ttl_secs {
        None => Ok(None),
        Some(0) => Err("--ttl must be at least 1s.".into()),
        Some(s) if s > MAX_TTL_SECS => Err("--ttl cannot exceed 365d.".into()),
        Some(s) => Ok(Some(now_unix_secs().saturating_add(s))),
    }
}

pub(crate) async fn handle_local_rpc(shared: SharedDaemon, req: DaemonRequest) -> DaemonReply {
    match req {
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
            let now = now_unix_secs();
            let reply = shared
                .store
                .read(|st| StatusReply {
                    plugin_ready: true,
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
                    target_count: st.targets.values().filter(|t| !t.is_expired(now)).count(),
                    already_running: false,
                })
                .await;
            DaemonReply::ok(DaemonData::Status(reply))
        }

        DaemonRequest::Shutdown => {
            let _ = shared.shutdown_tx.send(true);
            DaemonReply::ok(DaemonData::Shutdown(ShutdownReply {
                ok: true,
                stopped: true,
            }))
        }

        DaemonRequest::Invite {
            ttl_hours,
            ttl_secs,
            max_uses,
            auto_allow,
            only,
            grant_ttl_secs,
        } => {
            let cleaned_only = if let Some(patterns) = only {
                let clean: Vec<String> = patterns
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if clean.is_empty() {
                    return DaemonReply::err(
                        "--only requires at least one non-empty target pattern.",
                    );
                }
                Some(clean)
            } else {
                None
            };
            if let Some(g) = grant_ttl_secs {
                if g == 0 || g > MAX_TTL_SECS {
                    return DaemonReply::err("--grant-ttl must be between 1s and 365d.");
                }
            }
            let code = match generate_invite_code() {
                Ok(c) => c,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let invite_ttl_secs = match ttl_secs {
                Some(s) => s.clamp(60, MAX_TTL_SECS),
                None => ttl_hours.clamp(1, 24 * 30) * 3600,
            };
            let (addrs, relay_url) = shared.transport.collect_self_addrs();
            let ep_id = shared.transport.endpoint_id();

            let code_for_store = code.clone();
            let only_for_store = cleaned_only.clone();
            let saved = shared
                .store
                .update(|st| {
                    let rec = st.add_invite(
                        &code_for_store,
                        invite_ttl_secs,
                        max_uses,
                        auto_allow,
                        only_for_store,
                        grant_ttl_secs,
                    );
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
                    join_command: format!("loop join {encoded}"),
                    ticket: encoded,
                    expires_at: rec.expires_at,
                    max_uses: rec.max_uses,
                    auto_allow: rec.auto_allow,
                    allow_targets: cleaned_only,
                    grant_ttl_secs,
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
                            let (
                                inbound_status,
                                allow_targets,
                                full_access,
                                expires_at,
                                final_name,
                            ) = match existing {
                                Some(prev) => (
                                    prev.status,
                                    prev.allow_targets,
                                    prev.full_access,
                                    prev.expires_at,
                                    prev.name,
                                ),
                                None => (PeerStatus::Denied, None, false, None, preferred_label),
                            };
                            st.peers.insert(
                                peer_ep.clone(),
                                PeerRecord {
                                    endpoint_id: peer_ep.clone(),
                                    name: final_name.clone(),
                                    status: inbound_status,
                                    outbound: true,
                                    allow_targets,
                                    full_access,
                                    expires_at,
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

        DaemonRequest::Peers => {
            let list = shared
                .store
                .read(|st| {
                    st.peers
                        .values()
                        .map(|p| {
                            peer_to_summary(
                                p,
                                st.network
                                    .as_ref()
                                    .is_some_and(|n| n.managed.contains(&p.endpoint_id)),
                            )
                        })
                        .collect::<Vec<_>>()
                })
                .await;
            DaemonReply::ok(DaemonData::Peers(PeersReply {
                ok: true,
                peers: list,
            }))
        }

        DaemonRequest::Allow {
            peer,
            only,
            all,
            ttl_secs,
        } => {
            if all && only.is_some() {
                return DaemonReply::err("Cannot combine --all and --only on `loop allow`.");
            }
            let expires_at = match compute_expires_at(ttl_secs) {
                Ok(v) => v,
                Err(e) => return DaemonReply::err(e),
            };
            let cleaned_only = if let Some(patterns) = only {
                let clean: Vec<String> = patterns
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if clean.is_empty() {
                    return DaemonReply::err(
                        "--only requires at least one non-empty target pattern.",
                    );
                }
                Some(clean)
            } else {
                None
            };

            let res = shared
                .store
                .update(|st| {
                    let ep_id = st.find_peer_id(&peer)?;
                    let rec = st.peers.get_mut(&ep_id).unwrap();
                    if st
                        .network
                        .as_ref()
                        .is_some_and(|n| n.managed.contains(&ep_id))
                        && !all
                        && cleaned_only.is_none()
                        && expires_at.is_none()
                    {
                        return Err(anyhow!(
                            "Peer \"{}\" is network-managed; specify --only <targets>, --all, or --ttl <dur> to set an individual override.",
                            rec.name
                        ));
                    }
                    // Explicit per-device grants override the shared network policy.
                    if let Some(net) = &mut st.network {
                        if net.managed.remove(&ep_id) {
                            rec.allow_targets = None;
                        }
                    }
                    rec.status = PeerStatus::Allowed;
                    if all {
                        rec.allow_targets = None;
                        rec.full_access = true;
                    } else if let Some(clean) = cleaned_only {
                        rec.allow_targets = Some(clean);
                        rec.full_access = false;
                    }
                    rec.expires_at = expires_at;
                    rec.updated_at = now_unix_secs();
                    Ok(peer_to_summary(rec, false))
                })
                .await;

            match res {
                Ok(summary) => DaemonReply::ok(DaemonData::Allow(AllowReply {
                    ok: true,
                    peer: summary,
                })),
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
                    rec.allow_targets = None;
                    rec.full_access = false;
                    rec.expires_at = None;
                    rec.updated_at = now_unix_secs();
                    Ok(())
                })
                .await;

            shared.transport.disconnect_peer_immediately(&ep_id).await;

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
            ttl_secs,
            ephemeral,
        } => {
            let expires_at = match compute_expires_at(ttl_secs) {
                Ok(v) => v,
                Err(e) => return DaemonReply::err(e),
            };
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
            let target = ExposedTarget::Cmd {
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
                expires_at,
                ephemeral,
            };
            let summary = target_to_summary(&target);
            match shared
                .store
                .update(|st| {
                    crate::network::forget_target(st, &clean_name);
                    st.targets.insert(clean_name, target);
                    Ok(())
                })
                .await
            {
                Ok(()) => DaemonReply::ok(DaemonData::Target(TargetReply {
                    ok: true,
                    target: summary,
                })),
                Err(e) => DaemonReply::err(format!("Failed to save state: {e}")),
            }
        }

        DaemonRequest::ExposeTcp {
            name,
            addr,
            allow_non_loopback,
            description,
            ttl_secs,
            ephemeral,
        } => {
            let expires_at = match compute_expires_at(ttl_secs) {
                Ok(v) => v,
                Err(e) => return DaemonReply::err(e),
            };
            let clean_name = match validate_target_name(&name) {
                Ok(n) => n,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let valid_addr = match validate_tcp_addr(&addr, allow_non_loopback) {
                Ok(a) => a,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let target = ExposedTarget::Tcp {
                name: clean_name.clone(),
                addr: valid_addr,
                description,
                expires_at,
                ephemeral,
            };
            let summary = target_to_summary(&target);
            match shared
                .store
                .update(|st| {
                    crate::network::forget_target(st, &clean_name);
                    st.targets.insert(clean_name, target);
                    Ok(())
                })
                .await
            {
                Ok(()) => DaemonReply::ok(DaemonData::Target(TargetReply {
                    ok: true,
                    target: summary,
                })),
                Err(e) => DaemonReply::err(format!("Failed to save state: {e}")),
            }
        }

        DaemonRequest::ExposeUnix {
            name,
            path,
            description,
            ttl_secs,
            ephemeral,
        } => {
            let expires_at = match compute_expires_at(ttl_secs) {
                Ok(v) => v,
                Err(e) => return DaemonReply::err(e),
            };
            let clean_name = match validate_target_name(&name) {
                Ok(n) => n,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let p = path.trim().to_string();
            if p.is_empty() || p.contains('\0') || !Path::new(&p).is_absolute() {
                return DaemonReply::err("Unix socket path must be an absolute path.");
            }
            let target = ExposedTarget::Unix {
                name: clean_name.clone(),
                path: p,
                description,
                expires_at,
                ephemeral,
            };
            let summary = target_to_summary(&target);
            match shared
                .store
                .update(|st| {
                    crate::network::forget_target(st, &clean_name);
                    st.targets.insert(clean_name, target);
                    Ok(())
                })
                .await
            {
                Ok(()) => DaemonReply::ok(DaemonData::Target(TargetReply {
                    ok: true,
                    target: summary,
                })),
                Err(e) => DaemonReply::err(format!("Failed to save state: {e}")),
            }
        }

        DaemonRequest::ExposePipe {
            mcp,
            name,
            program,
            fixed_args,
            allow_args,
            allowed_subcommands,
            cwd,
            env_allow,
            description,
            ttl_secs,
            ephemeral,
        } => {
            let expires_at = match compute_expires_at(ttl_secs) {
                Ok(v) => v,
                Err(e) => return DaemonReply::err(e),
            };
            let clean_name = match validate_target_name(&name) {
                Ok(n) => n,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            let prog = program.trim().to_string();
            if prog.is_empty() || prog.contains('\0') {
                return DaemonReply::err("Pipe program cannot be empty or contain NUL bytes.");
            }
            let effective_allow_args = allow_args || !allowed_subcommands.is_empty();
            if fixed_args.iter().any(|a| a.contains('\0'))
                || allowed_subcommands.iter().any(|s| s.contains('\0'))
                || env_allow
                    .iter()
                    .any(|k| k.contains('\0') || k.contains('='))
                || cwd.as_deref().is_some_and(|d| d.contains('\0'))
            {
                return DaemonReply::err("Target configuration contains invalid characters.");
            }
            if mcp && effective_allow_args {
                return DaemonReply::err("MCP servers use fixed launch arguments. Remove --allow-args and --allow-subcmds.");
            }
            let target = ExposedTarget::Pipe {
                mcp,
                name: clean_name.clone(),
                program: prog,
                fixed_args,
                allow_args: effective_allow_args,
                allowed_subcommands,
                cwd,
                env_allow,
                description,
                expires_at,
                ephemeral,
            };
            let summary = target_to_summary(&target);
            match shared
                .store
                .update(|st| {
                    crate::network::forget_target(st, &clean_name);
                    st.targets.insert(clean_name, target);
                    Ok(())
                })
                .await
            {
                Ok(()) => DaemonReply::ok(DaemonData::Target(TargetReply {
                    ok: true,
                    target: summary,
                })),
                Err(e) => DaemonReply::err(format!("Failed to save state: {e}")),
            }
        }

        DaemonRequest::ExposeShell {
            name,
            cwd,
            timeout_secs,
            description,
            ttl_secs,
            ephemeral,
        } => {
            let expires_at = match compute_expires_at(ttl_secs) {
                Ok(v) => v,
                Err(e) => return DaemonReply::err(e),
            };
            let clean_name = match validate_target_name(&name) {
                Ok(n) => n,
                Err(e) => return DaemonReply::err(e.to_string()),
            };
            if cwd.as_deref().is_some_and(|d| d.contains('\0')) {
                return DaemonReply::err("Shell cwd contains a NUL byte.");
            }
            let target = ExposedTarget::Shell {
                name: clean_name.clone(),
                cwd,
                timeout_secs: if timeout_secs == 0 {
                    300
                } else {
                    timeout_secs.min(MAX_CMD_TIMEOUT_SECS)
                },
                description,
                expires_at,
                ephemeral,
            };
            let summary = target_to_summary(&target);
            match shared
                .store
                .update(|st| {
                    crate::network::forget_target(st, &clean_name);
                    st.targets.insert(clean_name, target);
                    Ok(())
                })
                .await
            {
                Ok(()) => DaemonReply::ok(DaemonData::Target(TargetReply {
                    ok: true,
                    target: summary,
                })),
                Err(e) => DaemonReply::err(format!("Failed to save state: {e}")),
            }
        }

        DaemonRequest::Unexpose { name } => {
            let key = name.trim().to_lowercase();
            match shared
                .store
                .update(|st| {
                    crate::network::forget_target(st, &key);
                    if st.targets.remove(&key).is_none() {
                        return Err(anyhow!("Target \"{key}\" is not exposed."));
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

        DaemonRequest::Targets => {
            let now = now_unix_secs();
            let list = shared
                .store
                .read(|st| {
                    st.targets
                        .values()
                        .filter(|t| !t.is_expired(now))
                        .map(target_to_summary)
                        .collect()
                })
                .await;
            DaemonReply::ok(DaemonData::Targets(TargetsReply {
                ok: true,
                targets: list,
            }))
        }

        DaemonRequest::Map { query, peer } => {
            let s_for_cb = shared.clone();
            handle_local_map(
                &shared.store,
                &shared.transport,
                query,
                peer,
                move |conn| spawn_outbound_acceptor(&s_for_cb, conn),
            )
            .await
        }

        DaemonRequest::CheckTunnel { target } => {
            let ep_id = shared.transport.endpoint_id();
            match resolve_route(&shared.store, &ep_id, &target).await {
                Ok(ResolvedRoute::Local { target }) => match target {
                    ExposedTarget::Tcp { .. }
                    | ExposedTarget::Unix { .. }
                    | ExposedTarget::Pipe { .. } => {
                        DaemonReply::ok(DaemonData::TunnelReady(TunnelReadyReply { ok: true }))
                    }
                    ExposedTarget::Cmd { name, .. } | ExposedTarget::Shell { name, .. } => {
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

        DaemonRequest::RunCommand { .. }
        | DaemonRequest::OpenMcp { .. }
        | DaemonRequest::Run { .. }
        | DaemonRequest::Tunnel { .. } => DaemonReply::err("Internal routing error"),
    }
}
