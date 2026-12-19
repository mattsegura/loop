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
    InviteReply, JoinReplyData, McpCallReply, PeerRequest, PeerResponse, PeersReply, RemovedReply,
    RevokeReply, ShutdownReply, StatusReply, TargetReply, TargetsReply, TunnelReadyReply,
    MAX_FRAME_BYTES,
};
use crate::router::{
    collect_loop_map, handle_local_map, peer_to_summary, resolve_route, target_to_summary,
    ResolvedRoute,
};
use crate::state::{
    is_reserved_peer_name, sanitize_peer_name, validate_target_name, ExposedTarget, InviteOptions,
    PeerRecord, PeerStatus, MAX_CMD_TIMEOUT_SECS, MAX_TTL_SECS,
};
use crate::transport::{parse_endpoint_id, HEADER_READ_TIMEOUT};
use crate::whitelist::{split_target_action_pattern, validate_action_pattern, validate_tcp_addr};

const MAX_INSTRUCTIONS_CHARS: usize = 4000;

fn clean_instructions(raw: String) -> String {
    let cleaned = raw.replace('\0', "");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    trimmed.chars().take(MAX_INSTRUCTIONS_CHARS).collect()
}

fn clean_action_patterns(raw: Vec<String>) -> Result<Vec<String>, String> {
    let mut clean: Vec<String> = Vec::new();
    for item in raw {
        let valid = validate_action_pattern(&item).map_err(|err| err.to_string())?;
        if !clean.contains(&valid) {
            clean.push(valid);
        }
    }
    Ok(clean)
}

fn compute_expires_at(ttl_secs: Option<u64>) -> Result<Option<u64>, String> {
    match ttl_secs {
        None => Ok(None),
        Some(0) => Err("--ttl must be at least 1s.".into()),
        Some(s) if s > MAX_TTL_SECS => Err("--ttl cannot exceed 365d.".into()),
        Some(s) => Ok(Some(now_unix_secs().saturating_add(s))),
    }
}

/// Validates the optional `mcp_call` `cwd`: an absolute path to an existing directory, returned
/// canonicalized so symlinks cannot redirect it later.
fn validate_mcp_call_cwd(raw: &str) -> anyhow::Result<std::path::PathBuf> {
    let path = Path::new(raw);
    anyhow::ensure!(
        !raw.contains('\0') && path.is_absolute(),
        "cwd must be an absolute path to an existing directory"
    );
    let canonical = std::fs::canonicalize(path)
        .map_err(|_| anyhow!("cwd must be an absolute path to an existing directory"))?;
    anyhow::ensure!(
        canonical.is_dir(),
        "cwd must be an absolute path to an existing directory"
    );
    Ok(canonical)
}

/// Resolves a computer name or ID to a stable identity: `Some("self")` for this computer, the
/// endpoint ID for a known peer, or `None` when unknown.
fn computer_identity(st: &crate::state::NodeState, my_ep: &str, query: &str) -> Option<String> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return None;
    }
    if q == "local"
        || q == "self"
        || q == st.name.to_lowercase()
        || q == short_device_id(my_ep).to_lowercase()
        || q == my_ep.to_lowercase()
    {
        return Some("self".into());
    }
    st.find_peer_id(query).ok()
}

/// The optional `mcp_call` `peer` is validated only, never used to route: an unknown peer is
/// ignored, and a known peer must match the computer prefix of the call's target, if any.
fn mcp_call_peer_mismatch(
    st: &crate::state::NodeState,
    my_ep: &str,
    peer: &str,
    arguments: &serde_json::Value,
) -> Option<String> {
    let expected = computer_identity(st, my_ep, peer)?;
    let target = ["target", "tool"]
        .iter()
        .find_map(|key| arguments.get(*key).and_then(serde_json::Value::as_str))?;
    let (prefix, _) = target.trim().split_once('/')?;
    let actual = computer_identity(st, my_ep, prefix)?;
    (actual != expected).then(|| {
        format!(
            "peer \"{}\" does not match target \"{}\"",
            crate::proxy::sanitize_terminal_text(peer),
            crate::proxy::sanitize_terminal_text(target)
        )
    })
}

pub(crate) async fn handle_local_rpc(shared: SharedDaemon, req: DaemonRequest) -> DaemonReply {
    match req {
        DaemonRequest::Network { action } => match crate::network::handle(&shared, action).await {
            Ok(data) => DaemonReply::ok(data),
            Err(err) => DaemonReply::err(format!("{err:#}")),
        },
        DaemonRequest::Control(receipt) => {
            let dir = shared.store.data_dir().to_owned();
            let task = tokio::task::spawn_blocking(move || crate::daemon::control_receipt(dir, receipt));
            match task.await {
                Ok(Ok(data)) => DaemonReply::ok(data),
                Ok(Err(err)) => DaemonReply::err(err.to_string()),
                Err(_) => DaemonReply::err("Operation receipt storage unavailable."),
            }
        }
        DaemonRequest::Status => {
            let ep_id = shared.transport.endpoint_id();
            let (addrs, relay_url) = shared.transport.collect_self_addrs();
            let sock = control_socket_path(shared.store.data_dir())
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            let now = now_unix_secs();
            let cloud_paired = shared.bridge.cloud_paired(shared.store.data_dir());
            let reply = shared
                .store
                .read(|st| StatusReply {
                    capabilities: vec![crate::protocol::RECEIPT_CAPABILITY.into()],
                    cloud_paired,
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
            ttl_secs,
            max_uses,
            auto_allow,
            only,
            all,
            grant_ttl_secs,
        } => {
            if all && only.is_some() {
                return DaemonReply::err("Cannot combine --all and --only on `loop invite`.");
            }
            let cleaned_only = if all {
                None
            } else if let Some(patterns) = only {
                let mut clean: Vec<String> = Vec::new();
                for raw in patterns {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Err(err) = split_target_action_pattern(trimmed) {
                        return DaemonReply::err(err.to_string());
                    }
                    clean.push(trimmed.to_string());
                }
                if clean.is_empty() {
                    return DaemonReply::err(
                        "--only needs at least one app name.",
                    );
                }
                Some(clean)
            } else {
                // Selected access fails closed to nothing until items are explicitly shared.
                Some(vec![])
            };
            if let Some(g) = grant_ttl_secs {
                if g == 0 || g > MAX_TTL_SECS {
                    return DaemonReply::err("--grant-ttl must be between 1s and 365d.");
                }
            }
            if max_uses == 0 {
                return DaemonReply::err("--max-uses must be at least 1.");
            }
            let invite_ttl_secs = match ttl_secs {
                Some(s) if !(60..=MAX_TTL_SECS).contains(&s) => {
                    return DaemonReply::err("--ttl on `loop invite` must be between 1m and 365d.");
                }
                Some(s) => s,
                None => 24 * 3600,
            };
            let code = match generate_invite_code() {
                Ok(c) => c,
                Err(e) => return DaemonReply::err(e.to_string()),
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
                        InviteOptions {
                            ttl_secs: invite_ttl_secs,
                            max_uses,
                            auto_allow,
                            allow_targets: only_for_store,
                            full_access: all,
                            grant_ttl_secs,
                        },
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
                    full_access: all,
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
                return DaemonReply::err("This invite code has expired.");
            }
            if parsed.endpoint_id == shared.transport.endpoint_id() {
                return DaemonReply::err("This computer cannot join itself.");
            }

            let my_name = if let Some(n) = name {
                let clean = sanitize_label(&n);
                if clean.is_empty() || is_reserved_peer_name(&clean) {
                    return DaemonReply::err(format!(
                        "Invalid or reserved computer name \"{n}\" (do not use an empty name or a reserved name like `local`, `self`, `all`, or `none`)."
                    ));
                }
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
                Err(e) => return DaemonReply::err(format!("Could not reach the other computer: {e:#}")),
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
                return DaemonReply::err(format!("Could not send the request to join: {e}"));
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
                Ok(Ok(None)) => return DaemonReply::err("The other computer closed the connection while joining."),
                Ok(Err(e)) => {
                    return DaemonReply::err(format!("Invalid answer from the other computer: {e}"))
                }
                Err(_) => return DaemonReply::err("Timed out waiting for the other computer to answer."),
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
                            error.unwrap_or_else(|| "The other computer did not accept the request to join.".into()),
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
                                pending_grant_ttl_secs,
                                final_name,
                                cached_targets,
                                cached_targets_at,
                            ) = match existing {
                                Some(prev) => (
                                    prev.status,
                                    prev.allow_targets,
                                    prev.full_access,
                                    prev.expires_at,
                                    prev.pending_grant_ttl_secs,
                                    prev.name,
                                    prev.cached_targets,
                                    prev.cached_targets_at,
                                ),
                                None => (
                                    PeerStatus::Denied,
                                    None,
                                    false,
                                    None,
                                    None,
                                    preferred_label,
                                    vec![],
                                    None,
                                ),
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
                                    pending_grant_ttl_secs,
                                    addrs: parsed.addrs,
                                    relay_url: parsed.relay_url,
                                    cached_targets,
                                    cached_targets_at,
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
                _ => DaemonReply::err("Unexpected answer while joining."),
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
            add,
            remove,
            all,
            none,
            ttl_secs,
            permanent,
        } => {
            let has_delta = add.is_some() || remove.is_some();
            let scope_flags =
                usize::from(all) + usize::from(none) + usize::from(only.is_some()) + usize::from(has_delta);
            if scope_flags > 1 {
                return DaemonReply::err(
                    "Cannot combine --all, --only, --none, and --add/--remove on `loop allow`.",
                );
            }
            if permanent && ttl_secs.is_some() {
                return DaemonReply::err("Cannot combine --permanent and --ttl on `loop allow`.");
            }
            let expires_at = match compute_expires_at(ttl_secs) {
                Ok(v) => v,
                Err(e) => return DaemonReply::err(e),
            };
            let clean_patterns = |raw_opt: Option<Vec<String>>, flag: &str| -> Result<Option<Vec<String>>, String> {
                let Some(patterns) = raw_opt else {
                    return Ok(None);
                };
                let mut clean: Vec<String> = Vec::new();
                for raw in patterns {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    split_target_action_pattern(trimmed).map_err(|e| e.to_string())?;
                    clean.push(trimmed.to_string());
                }
                if clean.is_empty() {
                    return Err(format!("{flag} needs at least one app name."));
                }
                Ok(Some(clean))
            };
            let cleaned_only = match clean_patterns(only, "--only") {
                Ok(v) => v,
                Err(e) => return DaemonReply::err(e),
            };
            let cleaned_add = match clean_patterns(add, "--add") {
                Ok(v) => v,
                Err(e) => return DaemonReply::err(e),
            };
            let cleaned_remove = match clean_patterns(remove, "--remove") {
                Ok(v) => v,
                Err(e) => return DaemonReply::err(e),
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
                        && !none
                        && cleaned_only.is_none()
                        && cleaned_add.is_none()
                        && cleaned_remove.is_none()
                        && expires_at.is_none()
                        && !permanent
                    {
                        return Err(anyhow!(
                            "\"{}\" is part of your network; use --only <items>, --add <items>, --remove <items>, --none, --all, or --ttl <dur> to give it separate access.",
                            rec.name
                        ));
                    }
                    // Explicit per-device grants override the shared network policy.
                    if let Some(net) = &mut st.network {
                        net.managed.remove(&ep_id);
                    }
                    let now = now_unix_secs();
                    let was_pending = rec.status == PeerStatus::Pending;
                    let was_allowed = rec.allows_inbound();
                    let prev_full = rec.full_access;
                    let prev_targets = rec.allow_targets.clone();
                    if cleaned_add.is_some() || cleaned_remove.is_some() {
                        if rec.full_access {
                            return Err(anyhow!(
                                "\"{}\" currently has full access (--all). Use --only <apps> to switch to selected apps first.",
                                rec.name
                            ));
                        }
                        let mut next = rec.allow_targets.clone().unwrap_or_default();
                        if let Some(to_add) = cleaned_add {
                            for entry in to_add {
                                if !next.iter().any(|existing| existing == &entry) {
                                    next.push(entry);
                                }
                            }
                        }
                        if let Some(to_remove) = cleaned_remove {
                            for rem in to_remove {
                                let (rem_app, rem_act) = split_target_action_pattern(&rem)?;
                                next.retain(|existing| {
                                    let Ok((ex_app, ex_act)) = split_target_action_pattern(existing) else {
                                        return true;
                                    };
                                    if !ex_app.eq_ignore_ascii_case(rem_app) {
                                        return true;
                                    }
                                    match rem_act {
                                        None => false,
                                        Some(ra) => ex_act != Some(ra),
                                    }
                                });
                            }
                        }
                        rec.status = PeerStatus::Allowed;
                        rec.allow_targets = Some(next);
                        rec.full_access = false;
                    } else {
                        rec.status = PeerStatus::Allowed;
                        if all {
                            rec.allow_targets = None;
                            rec.full_access = true;
                        } else if none {
                            rec.allow_targets = Some(vec![]);
                            rec.full_access = false;
                        } else if let Some(clean) = cleaned_only {
                            rec.allow_targets = Some(clean);
                            rec.full_access = false;
                        } else if !rec.full_access && rec.allow_targets.is_none() {
                            // Selected access fails closed to nothing until items are explicitly shared.
                            rec.allow_targets = Some(vec![]);
                        }
                    }
                    if permanent {
                        rec.expires_at = None;
                    } else if let Some(exp) = expires_at {
                        rec.expires_at = Some(exp);
                    } else if was_pending {
                        // Activate invite grant TTL at approval time (or preserve legacy expires_at).
                        if let Some(ttl) = rec.pending_grant_ttl_secs {
                            rec.expires_at = Some(now.saturating_add(ttl));
                        }
                    } else if !was_allowed {
                        rec.expires_at = None;
                    }
                    rec.pending_grant_ttl_secs = None;
                    rec.updated_at = now;
                    let narrowed = was_allowed
                        && ((prev_full && !rec.full_access)
                            || (!rec.full_access
                                && prev_targets.as_ref().is_some_and(|prev| {
                                    rec.allow_targets.as_ref().is_none_or(|cur| {
                                        prev.iter().any(|p| !cur.contains(p))
                                    })
                                })));
                    Ok((ep_id, narrowed, peer_to_summary(rec, false)))
                })
                .await;

            match res {
                Ok((ep_id, narrowed, summary)) => {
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
                        .ok_or_else(|| anyhow!("Computer \"{peer}\" not found"))?;
                    rec.status = PeerStatus::Revoked;
                    rec.outbound = false;
                    rec.allow_targets = None;
                    rec.full_access = false;
                    rec.expires_at = None;
                    rec.pending_grant_ttl_secs = None;
                    rec.cached_targets.clear();
                    rec.cached_targets_at = None;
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

        DaemonRequest::Forget { peer } => {
            let ep_id = match shared.store.read(|st| st.find_peer_id(&peer)).await {
                Ok(id) => id,
                Err(e) => return DaemonReply::err(e.to_string()),
            };

            let removed_label = shared
                .store
                .update(|st| {
                    if st
                        .network
                        .as_ref()
                        .is_some_and(|n| n.contains_member(&ep_id))
                    {
                        return Err(anyhow!(
                            "\"{peer}\" is part of your network. Use `loop network remove <peer>` (on the owner’s computer) or `loop network leave` instead."
                        ));
                    }
                    let rec = st
                        .peers
                        .remove(&ep_id)
                        .ok_or_else(|| anyhow!("Computer \"{peer}\" not found"))?;
                    Ok(format!("{} ({})", rec.name, short_device_id(&ep_id)))
                })
                .await;

            match removed_label {
                Ok(label) => {
                    shared.transport.disconnect_peer_immediately(&ep_id).await;
                    DaemonReply::ok(DaemonData::Removed(RemovedReply {
                        ok: true,
                        removed: label,
                    }))
                }
                Err(e) => DaemonReply::err(e.to_string()),
            }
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
            instructions,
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
                return DaemonReply::err("The app settings contain characters that are not allowed.");
            }
            if cwd.as_deref().is_some_and(|d| !Path::new(d).is_absolute()) {
                return DaemonReply::err("--cwd must be an absolute path.");
            }
            let clean_subcommands = match clean_action_patterns(allowed_subcommands) {
                Ok(v) => v,
                Err(err) => return DaemonReply::err(err),
            };
            if timeout_secs == 0 || timeout_secs > MAX_CMD_TIMEOUT_SECS {
                return DaemonReply::err(format!(
                    "--timeout must be between 1 and {MAX_CMD_TIMEOUT_SECS} seconds."
                ));
            }
            let missing_env: Vec<String> = env_allow
                .iter()
                .filter(|k| std::env::var_os(k).is_none())
                .cloned()
                .collect();
            let target = ExposedTarget::Cmd {
                name: clean_name.clone(),
                program: prog,
                fixed_args,
                allow_args,
                allowed_subcommands: clean_subcommands,
                cwd,
                env_allow,
                timeout_secs,
                description,
                instructions: clean_instructions(instructions),
                expires_at,
                ephemeral,
            };
            let summary = target_to_summary(&target);
            match shared
                .store
                .update(|st| {
                    let unshared = crate::network::forget_target(st, &clean_name);
                    st.targets.insert(clean_name, target);
                    Ok(unshared)
                })
                .await
            {
                Ok(unshared_from_network) => {
                    shared.bridge.notify_target_change();
                    DaemonReply::ok(DaemonData::Target(TargetReply {
                        ok: true,
                        target: summary,
                        unshared_from_network,
                        missing_env,
                    }))
                }
                Err(e) => DaemonReply::err(format!("Failed to save state: {e}")),
            }
        }

        DaemonRequest::ExposeTcp {
            name,
            addr,
            allow_non_loopback,
            description,
            instructions,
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
                instructions: clean_instructions(instructions),
                expires_at,
                ephemeral,
            };
            let summary = target_to_summary(&target);
            match shared
                .store
                .update(|st| {
                    let unshared = crate::network::forget_target(st, &clean_name);
                    st.targets.insert(clean_name, target);
                    Ok(unshared)
                })
                .await
            {
                Ok(unshared_from_network) => {
                    shared.bridge.notify_target_change();
                    DaemonReply::ok(DaemonData::Target(TargetReply {
                        ok: true,
                        target: summary,
                        unshared_from_network,
                        missing_env: vec![],
                    }))
                }
                Err(e) => DaemonReply::err(format!("Failed to save state: {e}")),
            }
        }

        DaemonRequest::ExposeUnix {
            name,
            path,
            description,
            instructions,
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
                return DaemonReply::err("The service file path must be a full path.");
            }
            let target = ExposedTarget::Unix {
                name: clean_name.clone(),
                path: p,
                description,
                instructions: clean_instructions(instructions),
                expires_at,
                ephemeral,
            };
            let summary = target_to_summary(&target);
            match shared
                .store
                .update(|st| {
                    let unshared = crate::network::forget_target(st, &clean_name);
                    st.targets.insert(clean_name, target);
                    Ok(unshared)
                })
                .await
            {
                Ok(unshared_from_network) => {
                    shared.bridge.notify_target_change();
                    DaemonReply::ok(DaemonData::Target(TargetReply {
                        ok: true,
                        target: summary,
                        unshared_from_network,
                        missing_env: vec![],
                    }))
                }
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
            allowed_tools,
            cwd,
            env_allow,
            description,
            instructions,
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
                return DaemonReply::err("The app settings contain characters that are not allowed.");
            }
            if cwd.as_deref().is_some_and(|d| !Path::new(d).is_absolute()) {
                return DaemonReply::err("--cwd must be an absolute path.");
            }
            if mcp && effective_allow_args {
                return DaemonReply::err("An MCP app starts with fixed arguments. Remove --allow-args and --allow-subcmds (use --allow-actions to limit MCP actions).");
            }
            if !mcp && !allowed_tools.is_empty() {
                return DaemonReply::err("--allow-actions only applies to --mcp apps or commands.");
            }
            let clean_subcommands = match clean_action_patterns(allowed_subcommands) {
                Ok(v) => v,
                Err(err) => return DaemonReply::err(err),
            };
            let clean_tools = match clean_action_patterns(allowed_tools) {
                Ok(v) => v,
                Err(err) => return DaemonReply::err(err),
            };
            let missing_env: Vec<String> = env_allow
                .iter()
                .filter(|k| std::env::var_os(k).is_none())
                .cloned()
                .collect();
            let target = ExposedTarget::Pipe {
                mcp,
                name: clean_name.clone(),
                program: prog,
                fixed_args,
                allow_args: effective_allow_args,
                allowed_subcommands: clean_subcommands,
                allowed_tools: clean_tools,
                cwd,
                env_allow,
                description,
                instructions: clean_instructions(instructions),
                expires_at,
                ephemeral,
            };
            let summary = target_to_summary(&target);
            match shared
                .store
                .update(|st| {
                    let unshared = crate::network::forget_target(st, &clean_name);
                    st.targets.insert(clean_name, target);
                    Ok(unshared)
                })
                .await
            {
                Ok(unshared_from_network) => {
                    shared.bridge.notify_target_change();
                    DaemonReply::ok(DaemonData::Target(TargetReply {
                        ok: true,
                        target: summary,
                        unshared_from_network,
                        missing_env,
                    }))
                }
                Err(e) => DaemonReply::err(format!("Failed to save state: {e}")),
            }
        }

        DaemonRequest::ExposeShell {
            name,
            cwd,
            timeout_secs,
            description,
            instructions,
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
                return DaemonReply::err("The working folder contains a character that is not allowed.");
            }
            if cwd.as_deref().is_some_and(|d| !Path::new(d).is_absolute()) {
                return DaemonReply::err("--cwd must be an absolute path.");
            }
            if timeout_secs == 0 || timeout_secs > MAX_CMD_TIMEOUT_SECS {
                return DaemonReply::err(format!(
                    "--timeout must be between 1 and {MAX_CMD_TIMEOUT_SECS} seconds."
                ));
            }
            let target = ExposedTarget::Shell {
                name: clean_name.clone(),
                cwd,
                timeout_secs,
                description,
                instructions: clean_instructions(instructions),
                expires_at,
                ephemeral,
            };
            let summary = target_to_summary(&target);
            match shared
                .store
                .update(|st| {
                    let unshared = crate::network::forget_target(st, &clean_name);
                    st.targets.insert(clean_name, target);
                    Ok(unshared)
                })
                .await
            {
                Ok(unshared_from_network) => {
                    shared.bridge.notify_target_change();
                    DaemonReply::ok(DaemonData::Target(TargetReply {
                        ok: true,
                        target: summary,
                        unshared_from_network,
                        missing_env: vec![],
                    }))
                }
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
                        return Err(anyhow!("\"{key}\" is not added on this computer."));
                    }
                    Ok(())
                })
                .await
            {
                Ok(()) => {
                    shared.bridge.notify_target_change();
                    DaemonReply::ok(DaemonData::Removed(RemovedReply {
                        ok: true,
                        removed: key,
                    }))
                }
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
            let s_for_cb = shared.clone();
            match resolve_route(&shared.store, &shared.transport, &target, move |conn| {
                spawn_outbound_acceptor(&s_for_cb, conn)
            })
            .await
            {
                Ok(ResolvedRoute::Local { target }) => match target {
                    ExposedTarget::Tcp { .. }
                    | ExposedTarget::Unix { .. }
                    | ExposedTarget::Pipe { .. } => DaemonReply::ok(DaemonData::TunnelReady(
                        TunnelReadyReply {
                            ok: true,
                            remote_unverified: false,
                        },
                    )),
                    ExposedTarget::Cmd { name, .. } | ExposedTarget::Shell { name, .. } => {
                        DaemonReply::err(format!(
                            "\"{name}\" is a program; run `loop use` without `--listen`."
                        ))
                    }
                },
                Ok(ResolvedRoute::Remote { .. }) => {
                    DaemonReply::ok(DaemonData::TunnelReady(TunnelReadyReply {
                        ok: true,
                        remote_unverified: true,
                    }))
                }
                Err(e) => DaemonReply::err(e.to_string()),
            }
        }

        DaemonRequest::EffectiveAccess { agent } => {
            let agent_name = agent
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("assistant");
            let s_for_cb = shared.clone();
            let map = collect_loop_map(
                &shared.store,
                &shared.transport,
                None,
                None,
                move |conn| spawn_outbound_acceptor(&s_for_cb, conn),
            )
            .await;
            let ep_id = shared.transport.endpoint_id();
            match shared
                .bridge
                .effective_access(shared.store.data_dir(), &ep_id, agent_name, map)
            {
                Ok(reply) => DaemonReply::ok(DaemonData::EffectiveAccess(reply)),
                Err(e) => DaemonReply::err(e.to_string()),
            }
        }

        DaemonRequest::McpCall {
            agent,
            tool,
            arguments,
            operation_id,
            peer,
            cwd,
            capability_token,
        } => {
            let capability =
                match crate::daemon::verify_socket_capability(capability_token.as_deref()) {
                    Ok(capability) => capability,
                    Err(err) => return DaemonReply::err(format!("{err:#}")),
                };
            let default_exec_cwd = match cwd.as_deref().map(validate_mcp_call_cwd).transpose() {
                Ok(dir) => dir,
                Err(err) => return DaemonReply::err(format!("{err:#}")),
            };
            if let Some(peer) = peer.as_deref() {
                let my_ep = shared.transport.endpoint_id();
                let mismatch = shared
                    .store
                    .read(|st| mcp_call_peer_mismatch(st, &my_ep, peer, &arguments))
                    .await;
                if let Some(err) = mismatch {
                    return DaemonReply::err(err);
                }
            }
            let context = crate::daemon::McpCallContext {
                default_exec_cwd,
                capability,
            };
            let agent_name = agent
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("assistant");
            let args = if arguments.is_null() {
                serde_json::json!({})
            } else {
                arguments
            };
            match shared
                .bridge
                .mcp_call(
                    shared.store.data_dir(),
                    agent_name,
                    &tool,
                    args,
                    operation_id,
                    context,
                )
                .await
            {
                Ok(result) => {
                    let ok = result["ok"] != false && result["isError"] != true;
                    let reply = DaemonReply::ok(DaemonData::McpCall(McpCallReply { ok, result }));
                    if serde_json::to_vec(&reply)
                        .map(|b| b.len() > MAX_FRAME_BYTES)
                        .unwrap_or(true)
                    {
                        DaemonReply::err(
                            "Result too large. Narrow the query. If a command ran, check its outcome before retrying.",
                        )
                    } else {
                        reply
                    }
                }
                Err(e) => DaemonReply::err(e.to_string()),
            }
        }

        DaemonRequest::EnvelopeStatus { envelope_id } => DaemonReply::ok(DaemonData::Report {
            report: serde_json::json!({
                "ok": true,
                "envelope_id": envelope_id,
                "active": false,
                "schema_version": 1,
                "max_attenuation_depth": crate::envelope::MAX_ATTENUATION_DEPTH,
            }),
        }),

        DaemonRequest::RunCommand { .. }
        | DaemonRequest::OpenMcp { .. }
        | DaemonRequest::OpenService { .. }
        | DaemonRequest::Run { .. }
        | DaemonRequest::Tunnel { .. } => DaemonReply::err("Loop could not send this request"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn mcp_call_cwd_must_be_an_absolute_existing_directory() {
        let dir = std::env::temp_dir().join(format!("loop-rpc-cwd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("file.txt");
        std::fs::write(&file, b"x").unwrap();

        let ok = validate_mcp_call_cwd(dir.to_str().unwrap()).unwrap();
        assert_eq!(ok, std::fs::canonicalize(&dir).unwrap());
        for bad in [
            "relative/dir".to_string(),
            "".to_string(),
            dir.join("missing").to_string_lossy().into_owned(),
            file.to_string_lossy().into_owned(),
        ] {
            let err = validate_mcp_call_cwd(&bad).unwrap_err();
            assert!(err.to_string().contains("absolute path to an existing directory"), "{bad}: {err}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_call_peer_is_validated_against_target_prefix_only() {
        let my_ep = "a".repeat(64);
        let laptop_ep = "b".repeat(64);
        let st: crate::state::NodeState = serde_json::from_value(json!({
            "version": crate::state::STATE_VERSION,
            "name": "mac",
            "peers": {
                laptop_ep.clone(): {"endpointId": laptop_ep, "name": "laptop", "status": "allowed", "outbound": true, "updatedAt": 1}
            }
        }))
        .unwrap();
        let run = |target: &str| json!({"target": target});

        // Known peer that matches (by name or ID) the target's computer: accepted.
        assert!(mcp_call_peer_mismatch(&st, &my_ep, "laptop", &run("laptop/git")).is_none());
        assert!(mcp_call_peer_mismatch(&st, &my_ep, &laptop_ep, &run("laptop/git")).is_none());
        assert!(mcp_call_peer_mismatch(&st, &my_ep, "mac", &json!({"tool": "self/git__status"})).is_none());
        // Known peer naming a different computer than the target: rejected.
        let err = mcp_call_peer_mismatch(&st, &my_ep, "laptop", &run("mac/git")).unwrap();
        assert!(err.contains("does not match target"), "{err}");
        assert!(mcp_call_peer_mismatch(&st, &my_ep, "mac", &json!({"tool": "laptop/git__push"})).is_some());
        // Unknown peer is ignored; targets without a computer prefix are never re-routed.
        assert!(mcp_call_peer_mismatch(&st, &my_ep, "ghost", &run("mac/git")).is_none());
        assert!(mcp_call_peer_mismatch(&st, &my_ep, "laptop", &run("git")).is_none());
    }
}
