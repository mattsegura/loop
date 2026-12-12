// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
//! An opt-in, owner-signed device directory. Peers exchange the signed directory,
//! never grants or invite secrets. Calls still use the normal direct QUIC path.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{anyhow, ensure, Context, Result};
use iroh::{SecretKey, Signature};
use serde::{Deserialize, Serialize};
use tokio::io::BufReader;
use tokio::time::timeout;

use crate::binding::{namespace, validate_resource, Binding, Bindings};
use crate::daemon::{spawn_outbound_acceptor, SharedDaemon};
use crate::identity::{
    decode_ticket, encode_ticket, hex_encode, now_unix_secs, random_bytes, sha256_hex,
    short_device_id, InviteTicket, TICKET_PREFIX,
};
use crate::protocol::{
    read_json_line, write_json_line, DaemonData, InviteReply, PeerRequest, PeerResponse,
};
use crate::state::{sanitize_peer_name, validate_target_name, NodeState, PeerRecord, PeerStatus};
use crate::transport::parse_endpoint_id;

const PREFIX: &str = "loopnet1_";
pub const INVITE_LINK: &str = "loopconnect://network/#";
// Part of the hashed, single-use code. Changing a legacy ticket's display
// fields cannot turn it into an invitation to share this device's tools.
const PERSONAL_CODE: &str = "personal-";
const DIRECTORY_CODE: &str = "directory-";

/// Relationship to this device, independent of the grant for any particular tool.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LoopSide {
    YourLoop,
    YourAgent,
    #[default]
    OtherLoop,
}

impl LoopSide {
    pub(crate) fn for_peer(
        network: Option<&Network>,
        endpoint: &str,
        local_agents: &BTreeSet<String>,
    ) -> Self {
        if network.is_some_and(|network| network.is_personal_member(endpoint)) {
            Self::YourLoop
        } else if local_agents.contains(endpoint) {
            Self::YourAgent
        } else {
            Self::OtherLoop
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::YourLoop => "Your Loop",
            Self::YourAgent => "Your Agents",
            Self::OtherLoop => "Other Loop",
        }
    }
}

// Keep the ticket in a fragment so the installer host never receives it.
fn installer_link(site: &str, ticket: &str) -> Option<String> {
    let mut url = url::Url::parse(site).ok()?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    url.set_fragment(Some(&format!("network/{ticket}")));
    Some(url.to_string())
}

pub fn invite_link(ticket: &str) -> String {
    std::env::var("LOOP_CONNECT_SITE")
        .ok()
        .and_then(|site| installer_link(&site, ticket))
        .unwrap_or_else(|| format!("{INVITE_LINK}{ticket}"))
}

pub fn invite_ticket(input: &str) -> &str {
    if let Some(raw) = input.strip_prefix(INVITE_LINK) {
        return raw;
    }
    if input.starts_with("https://") {
        if let Some((_, raw)) = input.split_once("#network/") {
            return raw;
        }
    }
    input
}
// Bound work in flight, independent of how many members are enrolled.
const SYNC_CONCURRENCY: usize = 16;
// A signed roster travels in both NetworkReply and NetworkSync. Leave room for
// the enclosing JSON and a sender contact (64 addresses and a relay URL).
const SYNC_ENVELOPE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Local identity and owner-signed display name. Never grants access.
    Home {
        request: crate::home::Request,
    },
    Create,
    CreateManual,
    Personal,
    Bind {
        resource: String,
        peer: String,
        ttl_secs: u64,
    },
    Unbind {
        resource: String,
    },
    Invite {
        name: String,
        #[serde(default)]
        directory: bool,
    },
    Join {
        ticket: String,
    },
    Share {
        targets: Vec<String>,
    },
    Remove {
        peer: String,
    },
    Transfer {
        peer: String,
    },
    Leave,
    Recover,
    Status,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub ok: bool,
    pub owner: String,
    pub revision: u64,
    pub members: BTreeMap<String, String>,
    pub shared: Vec<String>,
    #[serde(default)]
    pub personal: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bindings: Bindings,
    #[serde(default)]
    pub pending: Vec<String>,
    #[serde(default)]
    pub individual: Vec<String>,
    #[serde(default)]
    pub pending_removals: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub directory_members: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Contact {
    addrs: Vec<String>,
    relay: Option<String>,
}

impl Contact {
    fn local(s: &SharedDaemon) -> Self {
        let (addrs, relay) = s.transport.collect_self_addrs();
        Self { addrs, relay }
    }

    fn check(&self) -> Result<()> {
        ensure!(
            self.addrs.len() <= 64
                && self
                    .addrs
                    .iter()
                    .all(|a| a.len() <= 96 && a.parse::<std::net::SocketAddr>().is_ok()),
            "Invalid network addresses"
        );
        if let Some(url) = &self.relay {
            ensure!(
                url.len() <= 512 && url.parse::<iroh::RelayUrl>().is_ok(),
                "Invalid relay"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Device {
    name: String,
    contact: Contact,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    external: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Transfer {
    from: String,
    to: String,
    revision: u64,
    signature: Signature,
}

fn delegation(generation: &str, from: &str, to: &str, revision: u64) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(
        "loop/network/transfer/v1",
        generation,
        from,
        to,
        revision,
    ))?)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Roster {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    generation: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    transfers: Vec<Transfer>,
    owner: String,
    revision: u64,
    members: BTreeMap<String, Device>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    bindings: Bindings,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    departed: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRoster {
    roster: Roster,
    signature: Signature,
}

impl Roster {
    fn message(&self) -> Result<Vec<u8>> {
        let mut bytes = b"loop/network/roster/v1\0".to_vec();
        serde_json::to_writer(&mut bytes, self)?;
        Ok(bytes)
    }

    fn sign(self, key: &SecretKey) -> Result<SignedRoster> {
        ensure!(
            self.owner == key.public().to_string(),
            "Only the network owner can change membership"
        );
        let signature = key.sign(&self.message()?);
        Ok(SignedRoster {
            roster: self,
            signature,
        })
    }
}

impl SignedRoster {
    /// The first signer and random generation remain stable across signed
    /// transfers. A new member must validate the *entire* chain before using
    /// the first signer's name, not just the latest roster signature.
    fn home_id(&self) -> Result<String> {
        let r = &self.roster;
        let origin = r.transfers.first().map_or(&r.owner, |t| &t.from);
        if !r.transfers.is_empty() {
            self.successor(&Roster {
                owner: origin.clone(),
                revision: 0,
                transfers: vec![],
                ..r.clone()
            })?;
        }
        crate::operations::digest(&("loop/home/network/v1", origin, &r.generation))
    }

    fn successor(&self, previous: &Roster) -> Result<()> {
        let r = &self.roster;
        ensure!(
            r.generation == previous.generation && r.revision > previous.revision,
            "Stale network revision"
        );
        ensure!(
            r.transfers.len() >= previous.transfers.len()
                && serde_json::to_vec(&r.transfers[..previous.transfers.len()])?
                    == serde_json::to_vec(&previous.transfers)?,
            "Invalid ownership history"
        );
        let mut owner = previous.owner.as_str();
        let mut revision = previous.revision;
        for t in r.transfers.iter().skip(previous.transfers.len()) {
            ensure!(
                !r.generation.is_empty()
                    && t.from == owner
                    && t.revision > revision
                    && t.revision <= r.revision
                    && t.to != owner,
                "Invalid ownership transfer"
            );
            parse_endpoint_id(owner)?
                .verify(
                    &delegation(&r.generation, owner, &t.to, t.revision)?,
                    &t.signature,
                )
                .map_err(|_| anyhow!("Unsigned ownership transfer"))?;
            owner = &t.to;
            revision = t.revision;
        }
        ensure!(owner == r.owner, "Owner changed without a signed transfer");
        Ok(())
    }
    fn verify(&self, owner: &str, me: &str, sender: &str) -> Result<()> {
        let r = &self.roster;
        ensure!(
            r.owner == owner
                && [owner, me, sender]
                    .iter()
                    .all(|id| r.members.contains_key(*id)),
            "Invalid network membership"
        );
        // The retiring key signs the transition itself. Only its successor
        // may sign subsequent revisions.
        let signer = r
            .transfers
            .last()
            .filter(|t| t.revision == r.revision && t.to == r.owner)
            .map_or(owner, |t| t.from.as_str());
        parse_endpoint_id(signer)?
            .verify(&r.message()?, &self.signature)
            .map_err(|_| anyhow!("Invalid network signature"))?;
        Ok(())
    }

    fn verify_removal(&self, me: &str, sender: &str) -> Result<()> {
        let r = &self.roster;
        ensure!(
            !r.members.contains_key(me)
                && r.members.contains_key(&r.owner)
                && (sender == r.owner || r.members.contains_key(sender)),
            "Invalid removal roster"
        );
        let signer = r
            .transfers
            .last()
            .filter(|t| t.revision == r.revision && t.to == r.owner)
            .map_or(r.owner.as_str(), |t| t.from.as_str());
        parse_endpoint_id(signer)?
            .verify(&r.message()?, &self.signature)
            .map_err(|_| anyhow!("Invalid network signature"))?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Network {
    signed: SignedRoster,
    pub(crate) sockets: Vec<std::net::SocketAddr>,
    // These fields are local only. Explicit grants always take precedence.
    pub(crate) managed: BTreeSet<String>,
    shared: Vec<String>,
    // Local only. Never let a roster sync change an existing sharing policy.
    #[serde(default)]
    personal: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    local_external: bool,
    invites: BTreeMap<String, (String, u64)>,
    #[serde(default)]
    confirmed: BTreeSet<String>,
    #[serde(default)]
    removals: BTreeMap<String, (u64, u64)>,
}

impl Network {
    pub(crate) fn shares_automatically(&self, target: &crate::capability::Capability) -> bool {
        self.personal
            && !self.local_external
            && target.effective_share_mode() == crate::capability::ShareMode::Personal
            && target.can_share_personally()
            && !self
                .bindings()
                .contains_key(namespace(target.execution.name()))
            && !self.bindings().contains_key(namespace(&target.metadata.id))
    }

    pub(crate) fn is_personal_member(&self, id: &str) -> bool {
        !self.local_external
            && self
                .signed
                .roster
                .members
                .get(id)
                .is_some_and(|d| !d.external)
    }

    #[allow(dead_code)]
    pub(crate) fn member(&self, id: &str) -> bool {
        self.signed.roster.members.contains_key(id)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn private_owner_binding(&self, name: &str) -> Option<u64> {
        let b = self.bindings().get(namespace(name))?;
        (self.shared.is_empty() && b.provider.as_ref() == Some(&self.signed.roster.owner))
            .then_some(b.expires_at)
    }

    pub(crate) fn bindings(&self) -> &Bindings {
        &self.signed.roster.bindings
    }

    pub(crate) fn generation(&self) -> &str {
        &self.signed.roster.generation
    }

    pub(crate) fn forget_namespace(&mut self, resource: &str) {
        self.shared.retain(|name| namespace(name) != resource);
    }
}

// Materialize ordinary grants, so discovery, calls, tunnels, access reports
// and revocation all continue through the same authorization checks.
pub(crate) fn refresh_personal(st: &mut NodeState) {
    let Some(net) = st
        .network
        .as_mut()
        .filter(|n| n.personal && !n.local_external)
    else {
        return;
    };
    let explicit: BTreeSet<_> = st
        .extensions
        .values()
        .filter(|package| package.require_review)
        .flat_map(|package| package.targets.iter())
        .collect();
    net.shared = st
        .targets
        .iter()
        .filter(|(name, target)| !explicit.contains(*name) && net.shares_automatically(target))
        .map(|(name, _)| name.clone())
        .collect();
    for id in &net.managed {
        if let Some(peer) = st
            .peers
            .get_mut(id)
            .filter(|p| p.status == PeerStatus::Allowed)
        {
            for name in &net.shared {
                // Do not replace a separate, limited delegation.
                peer.grants.entry(name.clone()).or_default();
            }
        }
    }
}

fn set_personal(st: &mut NodeState, personal: bool) -> Result<()> {
    let net = st.network.as_mut().context("Not in a network")?;
    if personal {
        ensure!(
            !net.local_external,
            "Directory-only members cannot enable personal sharing"
        );
    }
    if net.personal != personal {
        // A ticket issued with different sharing terms must not enroll later.
        net.invites.clear();
        net.personal = personal;
    }
    refresh_personal(st);
    Ok(())
}

// Switching one tool to manual removes its automatic network grant on managed
// devices while preserving explicit individual grants and active delegations.
pub(crate) fn forget_managed_target(st: &mut NodeState, name: &str) -> Vec<String> {
    let Some(net) = &mut st.network else {
        return vec![];
    };
    net.shared.retain(|target| target != name);
    let mut disconnected = Vec::new();
    for id in &net.managed {
        if let Some(peer) = st.peers.get_mut(id) {
            if peer
                .grants
                .get(name)
                .is_some_and(|grant| grant.parent.is_none())
            {
                peer.grants.remove(name);
                disconnected.push(id.clone());
            }
        }
    }
    disconnected
}

// Replacements always drop stale grants. Personal devices receive a fresh
// grant only when the replacement is itself eligible for automatic sharing.
pub(crate) fn forget_target(st: &mut NodeState, name: &str) -> Vec<String> {
    if let Some(net) = &mut st.network {
        net.shared.retain(|target| target != name);
    }
    st.peers
        .iter_mut()
        .filter_map(|(id, p)| p.grants.remove(name).map(|_| id.clone()))
        .collect()
}

fn network(st: &NodeState) -> Result<&Network> {
    st.network
        .as_ref()
        .context("Run loop network create or loop network join first")
}

fn unrevoked(st: &NodeState, id: &str) -> bool {
    !st.peers
        .get(id)
        .is_some_and(|p| p.status == PeerStatus::Revoked)
}

fn revoke(st: &mut NodeState, id: &str) {
    if let Some(p) = st.peers.get_mut(id) {
        p.status = PeerStatus::Revoked;
        p.outbound = false;
        p.grants.clear();
        p.updated_at = now_unix_secs();
    }
}

fn refresh_roster_contacts(st: &NodeState, r: &mut Roster, me: &str, my_contact: Contact) {
    if let Some(self_device) = r.members.get_mut(me) {
        self_device.contact = my_contact;
    }
    for (id, device) in &mut r.members {
        if id == me {
            continue;
        }
        if let Some(p) = st.peers.get(id) {
            if p.status != PeerStatus::Revoked && (!p.addrs.is_empty() || p.relay_url.is_some()) {
                let contact = Contact {
                    addrs: p.addrs.clone(),
                    relay: p.relay_url.clone(),
                };
                if contact.check().is_ok() {
                    device.contact = contact;
                }
            }
        }
    }
}

// An offline recovery lease can replace a lost signer with a surviving
// member. No signature from the missing key is required. The new signer
// must prove possession, preserve the generation and advance the revision.
fn transition(
    signed: &SignedRoster,
    old: &Roster,
    cert: Option<&crate::owner::Certificate>,
) -> Result<()> {
    if let Some(cert) = cert {
        let r = &signed.roster;
        cert.admit(&r.owner)?;
        if let Some(next) = cert.successor(&old.owner) {
            ensure!(
                r.owner == next
                    && old.members.contains_key(next)
                    && r.generation == old.generation
                    && r.revision > old.revision
                    && !r.members.contains_key(&old.owner)
                    && serde_json::to_vec(&r.transfers)? == serde_json::to_vec(&old.transfers)?,
                "Unexpected recovery transition"
            );
            parse_endpoint_id(next)?
                .verify(&r.message()?, &signed.signature)
                .map_err(|_| anyhow!("Invalid recovery signer"))?;
            return Ok(());
        }
        for t in r.transfers.iter().skip(old.transfers.len()) {
            cert.admit(&t.from)?;
            cert.admit(&t.to)?;
        }
    }
    signed.successor(old)
}

pub(crate) fn apply_owner(
    st: &mut NodeState,
    key: &SecretKey,
    cert: &crate::owner::Certificate,
) -> Result<bool> {
    let mut changed = false;
    for id in cert.revoked() {
        if st
            .peers
            .get(id)
            .is_some_and(|p| p.status != PeerStatus::Revoked || p.outbound || !p.grants.is_empty())
        {
            revoke(st, id);
            changed = true;
        }
    }
    changed |= !st.prune_delegations().is_empty();
    let me = key.public().to_string();
    if let Some(net) = &st.network {
        let mut r = net.signed.roster.clone();
        if cert.successor(&r.owner) == Some(me.as_str()) {
            ensure!(
                r.members.contains_key(&me),
                "Recovery requires a surviving network member"
            );
            r.owner = me.clone();
            r.revision = r
                .revision
                .checked_add(1)
                .context("Network revision exhausted")?;
            r.members.retain(|id, _| !cert.revoked().contains(id));
            for b in r.bindings.values_mut() {
                if b.provider
                    .as_ref()
                    .is_some_and(|id| cert.revoked().contains(id))
                {
                    b.provider = None;
                    b.revision = r.revision;
                }
            }
            install_with_owner(st, &me, r.sign(key)?, Some(cert))?;
            changed = true;
        }
    }
    Ok(changed)
}

// Apply only verified, newer membership. Preserve pinned names and local overrides.
// No automatically discovered peer can ever inherit full access.
fn install(st: &mut NodeState, me: &str, signed: SignedRoster) -> Result<Vec<String>> {
    install_with_owner(st, me, signed, None)
}
fn install_with_owner(
    st: &mut NodeState,
    me: &str,
    signed: SignedRoster,
    cert: Option<&crate::owner::Certificate>,
) -> Result<Vec<String>> {
    // Fail the transaction before consuming an invite or publishing an update
    // that a peer could not receive over the control protocol.
    ensure!(
        serde_json::to_vec(&signed)?.len()
            <= crate::protocol::MAX_FRAME_BYTES - SYNC_ENVELOPE_BYTES,
        "Signed network directory is too large for a 1 MiB sync message"
    );
    let mut removed = Vec::new();
    if let Some(n) = &st.network {
        transition(&signed, &n.signed.roster, cert)?;
    }
    let r = &signed.roster;
    for (resource, binding) in &r.bindings {
        validate_resource(resource)?;
        ensure!(
            binding.revision > 0
                && binding.revision <= r.revision
                && binding
                    .provider
                    .as_ref()
                    .is_none_or(|id| r.members.contains_key(id)),
            "Invalid Bind in network directory"
        );
    }
    if let Some(net) = &st.network {
        for (resource, old) in net.bindings() {
            ensure!(
                r.bindings
                    .get(resource)
                    .is_some_and(|new| new == old || new.revision > net.signed.roster.revision),
                "A binding may only be superseded by a newer signed decision"
            );
        }
    }
    // Older daemons do not enforce reservations. Never let them load a
    // directory containing one and silently discard that policy.
    if !r.bindings.is_empty() {
        st.version = st.version.max(crate::state::BOUND_STATE_VERSION);
    }
    let mut disconnect = Vec::new();
    for (resource, rule) in &r.bindings {
        if st.network.as_ref().and_then(|n| n.bindings().get(resource)) != Some(rule) {
            // Withdrawing a resource disconnects its callers, not their membership.
            disconnect.extend(st.withdraw_namespace(resource));
        }
    }
    let me_external = signed.roster.members.get(me).is_some_and(|d| d.external);
    let mut prev_contacts: BTreeMap<String, Contact> = BTreeMap::new();
    let mut net = match st.network.take() {
        None => Network {
            signed: signed.clone(),
            sockets: Vec::new(),
            managed: BTreeSet::new(),
            shared: vec![],
            personal: false,
            local_external: me_external,
            invites: BTreeMap::new(),
            confirmed: BTreeSet::new(),
            removals: BTreeMap::new(),
        },
        Some(n) => {
            prev_contacts = n
                .signed
                .roster
                .members
                .iter()
                .map(|(id, d)| (id.clone(), d.contact.clone()))
                .collect();
            for id in n.signed.roster.members.keys() {
                if !signed.roster.members.contains_key(id) {
                    if signed.roster.departed.contains(id) {
                        if n.managed.contains(id) && unrevoked(st, id) {
                            st.peers.remove(id);
                        }
                        // Preserve separate individual pairwise grants and do not mark Revoked.
                        removed.push(id.clone());
                    } else {
                        revoke(st, id);
                        removed.push(id.clone());
                    }
                }
            }
            n
        }
    };
    net.local_external = me_external;
    if me_external {
        net.personal = false;
        net.managed.clear();
        net.shared.clear();
    }
    for id in &removed {
        net.managed.remove(id);
    }
    let mut pinned: BTreeSet<_> = st.peers.values().map(|p| p.name.clone()).collect();
    pinned.insert(st.name.clone());
    // Manual shares remain snapshots. Personal grants are refreshed below.
    for (id, d) in &signed.roster.members {
        if id == me {
            continue;
        }
        let personal_pair = !me_external && !d.external;
        if let Some(p) = st.peers.get_mut(id) {
            if p.status != PeerStatus::Revoked {
                let enrolling = matches!(p.status, PeerStatus::Denied | PeerStatus::Pending);
                let has_contact = !d.contact.addrs.is_empty() || d.contact.relay.is_some();
                if has_contact
                    && (enrolling
                        || p.addrs.is_empty()
                        || prev_contacts.get(id) != Some(&d.contact))
                {
                    p.addrs = d.contact.addrs.clone();
                    p.relay_url = d.contact.relay.clone();
                }
                if personal_pair {
                    p.outbound = true;
                    if enrolling {
                        net.managed.insert(id.clone());
                        p.status = PeerStatus::Allowed;
                        p.grants.retain(|_, grant| grant.parent.is_some());
                        p.updated_at = now_unix_secs();
                    }
                } else {
                    net.managed.remove(id);
                    if me_external {
                        p.outbound = true;
                    }
                }
            }
            continue;
        }
        let name = if pinned.insert(d.name.clone()) {
            d.name.clone()
        } else {
            let fallback = short_device_id(id);
            pinned.insert(fallback.clone());
            fallback
        };
        let (status, outbound) = if personal_pair {
            net.managed.insert(id.clone());
            (PeerStatus::Allowed, true)
        } else if me_external {
            (PeerStatus::Denied, true)
        } else {
            (PeerStatus::Pending, false)
        };
        st.peers.insert(
            id.clone(),
            PeerRecord {
                name,
                endpoint_id: id.clone(),
                status,
                outbound,
                grants: Default::default(),
                addrs: d.contact.addrs.clone(),
                relay_url: d.contact.relay.clone(),
                updated_at: now_unix_secs(),
            },
        );
    }
    net.confirmed.clear();
    if net.signed.roster.owner != signed.roster.owner {
        net.invites.clear();
        // The previous owner can finish its own outstanding one-way notices.
    }
    net.signed = signed;
    st.network = Some(net);
    disconnect.extend(removed);
    disconnect.extend(st.prune_delegations());
    refresh_personal(st);
    Ok(disconnect)
}

async fn disconnect(s: &SharedDaemon, ids: Vec<String>) {
    for id in ids {
        s.transport.disconnect_peer_immediately(&id).await;
    }
}

pub(crate) async fn enroll(
    s: &SharedDaemon,
    sender: &str,
    code: String,
    contact: Contact,
) -> Result<SignedRoster> {
    contact.check()?;
    let me = s.transport.endpoint_id();
    let hash = sha256_hex(code.as_bytes());
    s.store
        .read(|st| -> Result<()> {
            ensure!(unrevoked(st, sender), "Revoked peer");
            let net = st.network.as_ref().context("No network")?;
            let r = &net.signed.roster;
            ensure!(
                r.owner == me && !r.members.contains_key(sender),
                "Already enrolled or wrong owner"
            );
            let (name, expiry) = net
                .invites
                .get(&hash)
                .context("Invalid or used network invite")?;
            ensure!(*expiry > now_unix_secs(), "Network invite expired");
            ensure!(
                !r.members.values().any(|m| m.name == *name),
                "Device name taken"
            );
            Ok(())
        })
        .await?;
    let my_contact = Contact::local(s);
    let key = s.transport.endpoint().secret_key();
    let signed = s
        .store
        .update(|st| {
            ensure!(unrevoked(st, sender), "Revoked peer");
            let net = st.network.as_mut().context("No network")?;
            let (name, expiry) = net
                .invites
                .remove(&hash)
                .context("Invalid or used network invite")?;
            ensure!(expiry > now_unix_secs(), "Network invite expired");
            let mut r = net.signed.roster.clone();
            ensure!(
                r.owner == me && !r.members.contains_key(sender),
                "Already enrolled or wrong owner"
            );
            ensure!(
                !r.members.values().any(|m| m.name == name),
                "Device name taken"
            );
            ensure!(r.members.contains_key(&me), "Missing owner");
            refresh_roster_contacts(st, &mut r, &me, my_contact);
            let external = code.starts_with(DIRECTORY_CODE);
            r.departed.remove(sender);
            r.members.insert(
                sender.to_string(),
                Device {
                    name,
                    contact,
                    external,
                },
            );
            r.revision += 1;
            let signed = r.sign(key)?;
            install(st, &me, signed.clone())?;
            Ok(signed)
        })
        .await?;
    // Existing devices can learn about a newcomer even before its first call.
    schedule_sync(s, Some(sender.to_owned()));
    Ok(signed)
}

// The transport supplies sender's authenticated endpoint ID. A new member may
// introduce itself to a stale member using the owner's newer signed roster.
pub(crate) async fn receive(
    s: &SharedDaemon,
    sender: &str,
    signed: SignedRoster,
    contact: Option<Contact>,
) -> Result<SignedRoster> {
    let me = s.transport.endpoint_id();
    let newer = s
        .store
        .read(|st| -> Result<bool> {
            let local = &network(st)?.signed;
            ensure!(unrevoked(st, sender), "Revoked peer");
            if signed.roster.revision > local.roster.revision {
                transition(&signed, &local.roster, s.transport.owner.as_ref())?;
                signed.verify(&signed.roster.owner, &me, sender)?;
                Ok(true)
            } else {
                ensure!(
                    signed.roster.generation == local.roster.generation
                        && local.roster.members.contains_key(sender),
                    "Unknown member"
                );
                Ok(false)
            }
        })
        .await?;
    if let Some(c) = &contact {
        c.check()?;
    }
    let changed = s
        .store
        .read(|st| {
            contact.as_ref().is_some_and(|c| {
                st.peers
                    .get(sender)
                    .is_some_and(|p| p.addrs != c.addrs || p.relay_url != c.relay)
            })
        })
        .await;
    let confirms = s
        .store
        .read(|st| {
            st.network.as_ref().is_some_and(|n| {
                !n.confirmed.contains(sender)
                    && n.signed.signature == signed.signature
                    && n.signed.roster.revision == signed.roster.revision
            })
        })
        .await;
    if newer || changed || confirms {
        let removed = s
            .store
            .update(|st| {
                ensure!(unrevoked(st, sender), "Revoked peer");
                let current = &network(st)?.signed.roster;
                ensure!(
                    current.generation == signed.roster.generation,
                    "Different network"
                );
                let signature = signed.signature;
                let removed = if signed.roster.revision > current.revision {
                    ensure!(newer, "Concurrent membership change");
                    install_with_owner(st, &me, signed, s.transport.owner.as_ref())?
                } else {
                    vec![]
                };
                ensure!(
                    network(st)?.signed.roster.members.contains_key(sender),
                    "Removed member"
                );
                if let Some(n) = &mut st.network {
                    if n.signed.signature == signature {
                        n.confirmed.insert(sender.to_string());
                    }
                }
                if let Some(c) = contact {
                    let peer = st.peers.get_mut(sender).context("Unknown member")?;
                    peer.addrs = c.addrs;
                    peer.relay_url = c.relay;
                }
                Ok(removed)
            })
            .await?;
        disconnect(s, removed).await;
    }
    s.store
        .read(|st| {
            let net = network(st)?;
            ensure!(
                net.signed.roster.members.contains_key(sender) && unrevoked(st, sender),
                "Unknown member"
            );
            Ok(net.signed.clone())
        })
        .await
}

async fn exchange(
    s: &SharedDaemon,
    id: &str,
    contact: Contact,
    request: PeerRequest,
) -> Result<SignedRoster> {
    let (conn, mut send, recv, new) = s
        .transport
        .open_peer_stream(id, &contact.addrs, contact.relay.as_deref())
        .await?;
    if new {
        spawn_outbound_acceptor(s, conn);
    }
    write_json_line(&mut send, &request).await?;
    send.finish()?;
    let mut reader = BufReader::new(recv);
    match read_json_line::<_, PeerResponse>(&mut reader).await? {
        Some(PeerResponse::NetworkReply { result }) => result.map_err(|e| anyhow!(e)),
        _ => Err(anyhow!(
            "No network reply. Check the invitation and Core version."
        )),
    }
}

fn detach(st: &mut NodeState) -> Vec<String> {
    let Some(n) = st.network.take() else {
        return vec![];
    };
    let mut ids: Vec<_> = n
        .signed
        .roster
        .members
        .keys()
        .filter(|id| st.peers.contains_key(*id))
        .cloned()
        .collect();
    for resource in n.bindings().keys() {
        ids.extend(st.withdraw_namespace(resource));
    }
    for id in n.managed {
        if unrevoked(st, &id) {
            st.peers.remove(&id);
        }
    }
    ids.extend(st.prune_delegations());
    ids
}

// One-way notice on an isolated, authenticated connection. It is never put in
// the reusable connection pool or used to accept streams from a removed peer.
async fn notify(s: &SharedDaemon, peer: &PeerRecord, notice: PeerRequest) -> Result<()> {
    let addr = crate::transport::build_peer_endpoint_addr(
        &peer.endpoint_id,
        &peer.addrs,
        peer.relay_url.as_deref(),
    )?;
    let conn = s
        .transport
        .endpoint()
        .connect(addr, crate::protocol::LOOP_PIPE_ALPN)
        .await?;
    let (mut send, recv) = conn.open_bi().await?;
    write_json_line(&mut send, &notice).await?;
    send.finish()?;
    ensure!(
        matches!(
            read_json_line::<_, PeerResponse>(&mut BufReader::new(recv)).await?,
            Some(PeerResponse::RemovalAck)
        ),
        "No acknowledgement"
    );
    Ok(())
}

async fn notify_removed(
    s: &SharedDaemon,
    peer: PeerRecord,
    signed: SignedRoster,
    revision: u64,
) -> Result<()> {
    let generation = signed.roster.generation.clone();
    notify(
        s,
        &peer,
        PeerRequest::NetworkRemoved {
            generation: generation.clone(),
            revision,
            // A retry can run after other devices joined. Never send an
            // updated directory to a peer removed at an earlier revision.
            roster: (signed.roster.revision == revision).then_some(signed),
        },
    )
    .await?;
    s.store
        .update(|st| {
            if let Some(n) = &mut st.network {
                if n.signed.roster.generation == generation
                    && n.removals
                        .get(&peer.endpoint_id)
                        .is_some_and(|(r, _)| *r == revision)
                {
                    n.removals.remove(&peer.endpoint_id);
                }
            }
            Ok(())
        })
        .await
}

fn check_removal(
    local: &Roster,
    me: &str,
    sender: &str,
    revision: u64,
    roster: Option<&SignedRoster>,
) -> Result<()> {
    if let Some(signed) = roster {
        signed.successor(local)?;
        signed.verify_removal(me, sender)?;
    } else {
        ensure!(
            sender == local.owner && revision > local.revision,
            "Invalid removal notice"
        );
    }
    Ok(())
}

pub(crate) async fn removed(
    s: &SharedDaemon,
    sender: &str,
    generation: String,
    revision: u64,
    roster: Option<SignedRoster>,
) -> Result<Vec<String>> {
    let me = s.transport.endpoint_id();
    let should_detach = s
        .store
        .read(|st| -> Result<bool> {
            let Some(n) = &st.network else {
                return Ok(false);
            };
            let local = &n.signed.roster;
            if local.generation != generation {
                return Ok(false);
            }
            check_removal(local, &me, sender, revision, roster.as_ref())?;
            Ok(true)
        })
        .await?;
    if !should_detach {
        return Ok(vec![]);
    }
    s.store
        .update_if(|st| {
            let Some(n) = &st.network else {
                return Ok((false, vec![]));
            };
            let local = &n.signed.roster;
            if local.generation != generation {
                return Ok((false, vec![]));
            }
            check_removal(local, &me, sender, revision, roster.as_ref())?;
            Ok((true, detach(st)))
        })
        .await
}

async fn sync(
    s: &SharedDaemon,
    skip: Option<String>,
    changes: &tokio::sync::watch::Receiver<Option<String>>,
) {
    // One snapshot per pass. Cloning a complete roster for every queued peer
    // makes memory grow quadratically, even before the first network call.
    let Some((signed, peers, notices)) = s
        .store
        .read(|st| {
            let net = st.network.as_ref()?;
            let peers = st
                .peers
                .values()
                .filter(|p| {
                    p.status != PeerStatus::Revoked
                        && net.signed.roster.members.contains_key(&p.endpoint_id)
                        && Some(&p.endpoint_id) != skip.as_ref()
                })
                .map(|p| {
                    (
                        p.endpoint_id.clone(),
                        Contact {
                            addrs: p.addrs.clone(),
                            relay: p.relay_url.clone(),
                        },
                    )
                })
                .collect::<Vec<_>>();
            let notices = net
                .removals
                .iter()
                .filter_map(|(id, (revision, until))| {
                    let p = st.peers.get(id)?;
                    if *until <= now_unix_secs() || net.signed.roster.members.contains_key(id) {
                        return None;
                    }
                    Some((p.clone(), *revision))
                })
                .collect::<Vec<_>>();
            Some((net.signed.clone(), peers, notices))
        })
        .await
    else {
        return;
    };
    let mut tasks = tokio::task::JoinSet::new();
    for (peer, revision) in notices {
        if tasks.len() >= SYNC_CONCURRENCY {
            tasks.join_next().await;
        }
        let shared = s.clone();
        let roster = signed.clone();
        tasks.spawn(async move {
            let _ = timeout(
                Duration::from_secs(4),
                notify_removed(&shared, peer, roster, revision),
            )
            .await;
        });
    }
    for (id, addr) in peers {
        if tasks.len() >= SYNC_CONCURRENCY {
            tasks.join_next().await;
        }
        // Finish any in-flight state writes, then use the latest membership.
        if changes.has_changed().unwrap_or(false) {
            break;
        }
        let shared = s.clone();
        let roster = signed.clone();
        tasks.spawn(async move {
            let req = PeerRequest::NetworkSync {
                roster,
                contact: Contact::local(&shared),
            };
            if let Ok(Ok(reply)) =
                timeout(Duration::from_secs(6), exchange(&shared, &id, addr, req)).await
            {
                let _ = receive(&shared, &id, reply, None).await;
            }
        });
    }
    while tasks.join_next().await.is_some() {}
}

fn schedule_sync(s: &SharedDaemon, skip: Option<String>) {
    // Collapse bursts of enrollments into a single pass over the latest roster.
    s.network_changes.send_replace(skip);
}

pub(crate) async fn maintain(s: SharedDaemon) {
    let mut changes = s.network_changes.subscribe();
    let mut skip = None;
    loop {
        sync(&s, skip, &changes).await;
        skip = tokio::select! {
            _ = changes.changed() => changes.borrow_and_update().clone(),
            _ = tokio::time::sleep(Duration::from_secs(30)) => None,
        };
    }
}

pub fn is_directory_invite(t: &InviteTicket) -> bool {
    t.code.starts_with(DIRECTORY_CODE)
}

pub fn decode_network_invite(ticket: &str) -> Result<InviteTicket> {
    let raw = ticket
        .strip_prefix(PREFIX)
        .context("Expected a loopnet1_ network invite")?;
    let t = decode_ticket(&format!("{TICKET_PREFIX}{raw}"))?;
    let personal = t.code.starts_with(PERSONAL_CODE);
    let directory = is_directory_invite(&t);
    ensure!(
        t.auto_allow == personal && !(personal && directory),
        "Inconsistent network invitation"
    );
    Ok(t)
}

async fn join(s: &SharedDaemon, ticket: String) -> Result<()> {
    let t = decode_network_invite(&ticket)?;
    let personal = t.auto_allow && !is_directory_invite(&t);
    let me = s.transport.endpoint_id();
    ensure!(
        t.expires_at > now_unix_secs() && me != t.endpoint_id,
        "Expired or self invite"
    );
    ensure!(
        s.store
            .read(|st| st.network.is_none() && unrevoked(st, &t.endpoint_id))
            .await,
        "Already in a network or owner locally revoked"
    );
    let addr = Contact {
        addrs: t.addrs,
        relay: t.relay_url,
    };
    addr.check()?;
    let req = PeerRequest::NetworkJoin {
        code: t.code,
        contact: Contact::local(s),
    };
    let signed = timeout(
        Duration::from_secs(18),
        exchange(s, &t.endpoint_id, addr, req),
    )
    .await??;
    signed.verify(&t.endpoint_id, &me, &t.endpoint_id)?;
    s.store
        .update(|st| {
            ensure!(
                st.network.is_none() && unrevoked(st, &t.endpoint_id),
                "Already enrolled or owner revoked"
            );
            install(st, &me, signed)?;
            set_personal(st, personal)?;
            st.network.as_mut().context("Missing network")?.sockets =
                s.transport.endpoint().bound_sockets();
            Ok(())
        })
        .await?;
    // Announce directly, so the owner can disconnect immediately after enrollment.
    schedule_sync(s, None);
    Ok(())
}

// A departure uses the authenticated sender ID only. It cannot name another peer.
pub(crate) async fn remove_member(
    s: &SharedDaemon,
    peer: &str,
    departure: Option<&str>,
) -> Result<Vec<String>> {
    let me = s.transport.endpoint_id();
    let my_contact = Contact::local(s);
    let key = s.transport.endpoint().secret_key();
    let removed = s
        .store
        .update(|st| {
            let id = if departure.is_some() {
                peer.to_owned()
            } else {
                st.find_peer_id(peer)?
            };
            let mut r = network(st)?.signed.roster.clone();
            ensure!(
                me == r.owner && id != me,
                "Only the owner can remove other devices"
            );
            if let Some(generation) = departure {
                ensure!(
                    r.generation == generation && unrevoked(st, &id),
                    "Invalid departure"
                );
            }
            r.members.remove(&id).context("Not a member")?;
            for binding in r.bindings.values_mut() {
                if binding.provider.as_deref() == Some(&id) {
                    binding.provider = None;
                    binding.revision = r.revision + 1;
                }
            }
            if departure.is_some() {
                r.departed.insert(id.clone());
            } else {
                r.departed.remove(&id);
            }
            refresh_roster_contacts(st, &mut r, &me, my_contact);
            r.revision += 1;
            let revision = r.revision;
            let ids = install(st, &me, r.sign(key)?)?;
            if departure.is_none() {
                let net = st.network.as_mut().context("Missing network")?;
                net.removals
                    .retain(|_, (_, until)| *until > now_unix_secs());
                net.removals.insert(id, (revision, now_unix_secs() + 86400));
            }
            Ok(ids)
        })
        .await?;
    schedule_sync(s, None);
    Ok(removed)
}

pub(crate) async fn handle(s: &SharedDaemon, action: Action) -> Result<DaemonData> {
    let me = s.transport.endpoint_id();
    let key = s.transport.endpoint().secret_key();
    match action {
        Action::Home { request } => {
            return s
                .store
                .read(|st| {
                    let network = st.network.as_ref().filter(|n| n.is_personal_member(&me));
                    let id = if let Some(n) = network {
                        // Offline recovery deliberately bypasses a lost signer's
                        // transfer history. Its pinned root remains authoritative
                        // across all renewals and approved recoveries.
                        if let Some(pin) = &st.owner_pin {
                            crate::operations::digest(&(
                                "loop/home/enrolled/v1",
                                pin.root(),
                                n.generation(),
                            ))?
                        } else {
                            n.signed.home_id()?
                        }
                    } else {
                        crate::operations::digest(&("loop/home/device/v1", &me))?
                    };
                    crate::home::handle(
                        s.store.data_dir(),
                        request,
                        key,
                        format!("loop_{id}"),
                        network.map(|n| (n.signed.roster.owner.as_str(), n.signed.roster.revision)),
                    )
                })
                .await;
        }
        Action::Bind { .. } | Action::Unbind { .. } => {
            let changed = s
                .store
                .update(|st| {
                    let mut roster = network(st)?.signed.roster.clone();
                    ensure!(
                        roster.owner == me,
                        "Only the network owner can assign a resource"
                    );
                    roster.revision += 1;
                    let now = now_unix_secs();
                    match action {
                        Action::Bind {
                            resource,
                            peer,
                            ttl_secs,
                        } => {
                            validate_resource(&resource)?;
                            ensure!(ttl_secs > 0, "Bind requires a positive lifetime");
                            let id = if peer == "local" || peer == me {
                                me.clone()
                            } else {
                                st.find_peer_id(&peer)?
                            };
                            ensure!(
                                roster.members.contains_key(&id) && unrevoked(st, &id),
                                "Select an active network member"
                            );
                            ensure!(
                                !roster
                                    .bindings
                                    .get(&resource)
                                    .is_some_and(|r| r.provider.is_some() && r.expires_at > now),
                                "Resource already bound. Unbind it before assigning it again."
                            );
                            roster.bindings.insert(
                                resource,
                                Binding {
                                    provider: Some(id),
                                    revision: roster.revision,
                                    expires_at: now
                                        .checked_add(ttl_secs)
                                        .context("Bind expiry overflow")?,
                                },
                            );
                        }
                        Action::Unbind { resource } => {
                            let rule = roster
                                .bindings
                                .get_mut(&resource)
                                .context("Unknown resource")?;
                            ensure!(rule.provider.take().is_some(), "Resource already unbound");
                            rule.revision = roster.revision;
                        }
                        _ => unreachable!(),
                    }
                    install(st, &me, roster.sign(key)?)
                })
                .await?;
            disconnect(s, changed).await;
            schedule_sync(s, None);
        }
        Action::Leave => {
            let (ids, owner, generation, is_owner) = s
                .store
                .update(|st| {
                    let n = network(st)?;
                    let r = &n.signed.roster;
                    ensure!(
                        r.owner != me || r.members.len() == 1,
                        "Transfer ownership first with loop network transfer <peer>"
                    );
                    if r.transfers
                        .last()
                        .is_some_and(|t| t.from == me && t.revision == r.revision)
                        && !n.confirmed.contains(&r.owner)
                    {
                        return Err(anyhow!(
                            "Wait for the new owner to confirm the transfer before leaving (check loop network status)"
                        ));
                    }
                    let owner = st
                        .peers
                        .get(&r.owner)
                        .filter(|p| p.status != PeerStatus::Revoked)
                        .cloned();
                    let generation = r.generation.clone();
                    let is_owner = r.owner == me;
                    Ok((detach(st), owner, generation, is_owner))
                })
                .await?;
            disconnect(s, ids).await;
            let confirmed = if let Some(owner) = owner {
                matches!(
                    timeout(
                        Duration::from_secs(4),
                        notify(s, &owner, PeerRequest::NetworkDeparture { generation })
                    )
                    .await,
                    Ok(Ok(()))
                )
            } else {
                is_owner
            };
            let message = if confirmed {
                "Left the network. Individual local grants remain separate."
            } else {
                "Left locally. Owner confirmation unavailable. Check the owner's network status and remove this device there if still listed."
            };
            return Ok(DaemonData::Report {
                report: serde_json::json!({"ok":true,"message":message,"ownerConfirmed":confirmed}),
            });
        }
        Action::Transfer { peer } => {
            let my_contact = Contact::local(s);
            s.store
                .update(|st| {
                    let next = st.find_peer_id(&peer)?;
                    let mut r = network(st)?.signed.roster.clone();
                    ensure!(
                        me == r.owner
                            && next != me
                            && r.members.get(&next).is_some_and(|d| !d.external)
                            && unrevoked(st, &next),
                        "Choose another personal network member on the owner device"
                    );
                    ensure!(
                        !r.generation.is_empty(),
                        "Legacy network. Recover to a fresh network before transferring ownership"
                    );
                    refresh_roster_contacts(st, &mut r, &me, my_contact);
                    r.revision += 1;
                    let signature = key.sign(&delegation(&r.generation, &me, &next, r.revision)?);
                    r.transfers.push(Transfer {
                        from: me.clone(),
                        to: next.clone(),
                        revision: r.revision,
                        signature,
                    });
                    r.owner = next;
                    let signed = SignedRoster {
                        signature: key.sign(&r.message()?),
                        roster: r,
                    };
                    install(st, &me, signed)?;
                    Ok(())
                })
                .await?;
            schedule_sync(s, None);
        }
        Action::Create | Action::CreateManual | Action::Recover => {
            let recovery = matches!(action, Action::Recover);
            let personal = !matches!(action, Action::CreateManual);
            let contact = Contact::local(s);
            let ids = s
                .store
                .update(|st| {
                    let ids = if recovery {
                        let owner = network(st)?.signed.roster.owner.clone();
                        ensure!(owner != me, "This device already owns the network");
                        revoke(st, &owner);
                        detach(st)
                    } else {
                        ensure!(st.network.is_none(), "Already in a network");
                        vec![]
                    };
                    let owner = Device {
                        name: st.name.clone(),
                        contact,
                        external: false,
                    };
                    let signed = Roster {
                        generation: hex_encode(&random_bytes::<16>()?),
                        transfers: vec![],
                        owner: me.clone(),
                        revision: 1,
                        members: BTreeMap::from([(me.clone(), owner)]),
                        bindings: Bindings::new(),
                        departed: BTreeSet::new(),
                    }
                    .sign(key)?;
                    install(st, &me, signed)?;
                    set_personal(st, personal)?;
                    st.network.as_mut().context("Missing network")?.sockets =
                        s.transport.endpoint().bound_sockets();
                    Ok(ids)
                })
                .await?;
            disconnect(s, ids).await;
        }
        Action::Invite { name, directory } => {
            ensure!(
                !name.is_empty() && name == sanitize_peer_name(&name, ""),
                "Choose a valid lowercase device name"
            );
            let nonce = hex_encode(&random_bytes::<32>()?);
            let now = now_unix_secs();
            let expires_at = now + 3600;
            let (host_name, code, personal) = s
                .store
                .update(|st| {
                    let n = st
                        .network
                        .as_mut()
                        .context("Run loop network create first")?;
                    ensure!(
                        n.signed.roster.owner == me,
                        "Issue invites on the owner device"
                    );
                    n.invites.retain(|_, (_, expiry)| *expiry > now);
                    ensure!(
                        !n.signed.roster.members.values().any(|m| m.name == name)
                            && !n.invites.values().any(|(n, _)| n == &name),
                        "Name taken or invite pending"
                    );
                    let (code, auto_allow) = if directory {
                        (format!("{DIRECTORY_CODE}{nonce}"), false)
                    } else if n.personal {
                        (format!("{PERSONAL_CODE}{nonce}"), true)
                    } else {
                        (nonce, false)
                    };
                    n.invites
                        .insert(sha256_hex(code.as_bytes()), (name, expires_at));
                    Ok((st.name.clone(), code, auto_allow))
                })
                .await?;
            let (addrs, relay_url) = s.transport.collect_self_addrs();
            let ticket = encode_ticket(&InviteTicket {
                v: 1,
                endpoint_id: me,
                host_name,
                addrs,
                relay_url,
                code,
                expires_at,
                auto_allow: personal,
            })?
            .replacen(TICKET_PREFIX, PREFIX, 1);
            return Ok(DaemonData::Invite(InviteReply {
                ok: true,
                join_link: Some(invite_link(&ticket)),
                join_command: format!("loop network join {ticket}"),
                ticket,
                expires_at,
                max_uses: 1,
                auto_allow: personal,
            }));
        }
        Action::Join { ticket } => join(s, ticket).await?,
        Action::Personal => s.store.update(|st| set_personal(st, true)).await?,
        Action::Share { mut targets } => {
            targets.sort();
            targets.dedup();
            let changed = s
                .store
                .update(|st| {
                    for name in &targets {
                        ensure!(
                            validate_target_name(name)? == *name,
                            "Use exact target names"
                        );
                        ensure!(
                            st.check_capability(&me, name)?.is_none(),
                            "Bound capabilities require individual limited Dial grants"
                        );
                        let target = st.targets.get(name).context("Expose the target first")?;
                        ensure!(
                            target.metadata.class.is_none(),
                            "Versioned capabilities require individual bounded grants"
                        );
                        ensure!(
                            !target.execution.requires_full_access(),
                            "Shell access requires an explicit per-peer grant"
                        );
                    }
                    set_personal(st, false)?;
                    let net = st.network.as_mut().context("Not in a network")?;
                    let narrowing = net.shared.iter().any(|n| !targets.contains(n));
                    net.shared = targets.clone();
                    let mut changed = vec![];
                    for id in &net.managed {
                        if let Some(p) = st.peers.get_mut(id) {
                            if p.status == PeerStatus::Allowed {
                                // Membership changes only network grants. An explicit
                                // owner share of the same name takes precedence.
                                p.grants.retain(|_, grant| grant.parent.is_some());
                                p.grants.extend(
                                    targets
                                        .iter()
                                        .map(|n| (n.clone(), crate::state::Grant::default())),
                                );
                                if narrowing {
                                    changed.push(id.clone());
                                }
                            }
                        }
                    }
                    Ok(changed)
                })
                .await?;
            disconnect(s, changed).await;
        }
        Action::Remove { peer } => {
            let ids = remove_member(s, &peer, None).await?;
            disconnect(s, ids).await;
        }
        Action::Status => {}
    }
    s.store
        .read(|st| {
            let n = network(st)?;
            let r = &n.signed.roster;
            Ok(DaemonData::Network(Status {
                ok: true,
                owner: short_device_id(&r.owner),
                revision: r.revision,
                members: r
                    .members
                    .iter()
                    .map(|(id, d)| (short_device_id(id), d.name.clone()))
                    .collect(),
                shared: n.shared.clone(),
                personal: n.personal,
                bindings: r.bindings.clone(),
                pending: r
                    .members
                    .iter()
                    .filter(|(id, _)| *id != &me && !n.confirmed.contains(*id))
                    .map(|(_, d)| d.name.clone())
                    .collect(),
                individual: st
                    .peers
                    .values()
                    .filter(|p| p.allows_inbound() && !n.managed.contains(&p.endpoint_id))
                    .map(|p| p.name.clone())
                    .collect(),
                pending_removals: n
                    .removals
                    .iter()
                    .filter(|(_, (_, until))| *until > now_unix_secs())
                    .map(|(id, _)| short_device_id(id))
                    .collect(),
                directory_members: r
                    .members
                    .iter()
                    .filter(|(_, d)| d.external)
                    .map(|(id, _)| short_device_id(id))
                    .collect(),
            }))
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn many_members_can_enroll_share_and_revoke_without_relays() {
        use crate::state::Execution;
        use crate::{
            store::StateStore, transport::PeerTransport, whitelist::peer_may_access_target,
        };
        use iroh::{endpoint::presets, Endpoint, RelayMode};
        use tokio::sync::watch;
        let dir = std::env::temp_dir().join(crate::operations::new_id().unwrap());
        crate::sys::ensure_private_dir(&dir).unwrap();
        let endpoint = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await
            .unwrap();
        let mut st = NodeState::new(Some("owner".into()));
        st.targets.insert(
            "ping".into(),
            Execution::Cmd {
                name: "ping".into(),
                program: "/bin/echo".into(),
                fixed_args: vec!["ok".into()],
                allow_args: false,
                allowed_subcommands: vec![],
                cwd: None,
                env_allow: vec![],
                timeout_secs: 5,
                description: "Health check".into(),
            }
            .into(),
        );
        let s = SharedDaemon {
            store: StateStore::new(dir.clone(), st),
            transport: std::sync::Arc::new(PeerTransport::new(endpoint)),
            shutdown_tx: watch::channel(false).0,
            network_changes: watch::channel(None).0,
            approvals: Default::default(),
            ops: crate::operations::OperationStore::new_in_memory(dir.clone()),
            provider_receipts: crate::provider::ProviderStore::new_in_memory(dir.clone()),
        };
        let owner = s.transport.endpoint_id();
        handle(&s, Action::Create).await.unwrap();
        let mut pending = vec![];
        for i in 1..=40u8 {
            let DaemonData::Invite(inv) = handle(
                &s,
                Action::Invite {
                    name: format!("member-{i}"),
                    directory: false,
                },
            )
            .await
            .unwrap() else {
                panic!("expected invite")
            };
            assert_eq!(invite_ticket(inv.join_link.as_deref().unwrap()), inv.ticket);
            let mut t = decode_network_invite(&inv.ticket).unwrap();
            assert!(t.auto_allow);
            t.auto_allow = false;
            let altered = encode_ticket(&t)
                .unwrap()
                .replacen(TICKET_PREFIX, PREFIX, 1);
            assert!(decode_network_invite(&altered).is_err());
            pending.push((SecretKey::from_bytes(&[i; 32]).public().to_string(), t.code));
        }
        assert!(handle(
            &s,
            Action::Invite {
                name: "member-40".into(),
                directory: false,
            }
        )
        .await
        .is_err());
        let contact = Contact {
            addrs: vec![],
            relay: None,
        };
        for (id, code) in &pending {
            let signed = enroll(&s, id, code.clone(), contact.clone()).await.unwrap();
            signed.verify(&owner, id, &owner).unwrap();
        }
        let (last, code) = &pending[39];
        assert!(enroll(&s, last, code.clone(), contact).await.is_err());
        let saved = NodeState::load_or_create(&dir, None).unwrap();
        assert_eq!(network(&saved).unwrap().signed.roster.members.len(), 41);
        assert!(network(&saved).unwrap().personal);
        assert!(peer_may_access_target(
            &saved.peers[last],
            &saved.targets["ping"].execution
        ));
        // An upgrade cannot turn an older manual sharing policy into personal mode.
        let mut old = serde_json::to_value(network(&saved).unwrap()).unwrap();
        old.as_object_mut().unwrap().remove("personal");
        assert!(!serde_json::from_value::<Network>(old).unwrap().personal);
        handle(
            &s,
            Action::Share {
                targets: vec!["ping".into()],
            },
        )
        .await
        .unwrap();
        let providers = pending
            .iter()
            .enumerate()
            .map(|(i, _)| format!("member-{}", i + 1))
            .collect();
        crate::operations::handle(
            &s,
            crate::operations::Action::Submit {
                id: "all-providers".into(),
                scope: String::new(),
                job: crate::operations::Job {
                    target: "ping".into(),
                    args: vec![],
                    providers,
                    cwd: dir.to_string_lossy().into_owned(),
                },
            },
        )
        .await
        .unwrap();
        let signed = s
            .store
            .read(|st| {
                assert!(st
                    .peers
                    .values()
                    .all(|p| peer_may_access_target(p, &st.targets["ping"].execution)
                        && !p.full_access()));
                network(st).unwrap().signed.clone()
            })
            .await;
        let mut replica = NodeState::new(Some("member-1".into()));
        let me = &pending[0].0;
        install(&mut replica, me, signed.clone()).unwrap();
        remove_member(&s, last, None).await.unwrap();
        let revised = s
            .store
            .read(|st| {
                assert!(!peer_may_access_target(
                    &st.peers[last],
                    &st.targets["ping"].execution
                ));
                network(st).unwrap().signed.clone()
            })
            .await;
        revised.verify(&owner, me, &owner).unwrap();
        install(&mut replica, me, revised).unwrap();
        assert_eq!(replica.peers[last].status, PeerStatus::Revoked);
        assert!(install(&mut replica, me, signed).is_err());
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn installer_links_keep_invites_private() {
        let ticket = "loopnet1_example";
        let url = installer_link("https://example.org/install/", ticket).unwrap();
        assert_eq!(url, "https://example.org/install/#network/loopnet1_example");
        assert_eq!(invite_ticket(&url), ticket);
        for site in [
            "http://example.org",
            "https://user@example.org",
            "https://example.org/#x",
            "https://example.org/?q=x",
        ] {
            assert!(installer_link(site, ticket).is_none());
        }
    }

    #[test]
    fn oversized_directory_is_rejected_before_a_state_change() {
        let key = SecretKey::from_bytes(&[1; 32]);
        let owner = key.public().to_string();
        let mut st = NodeState::new(Some("owner".into()));
        let device = Device {
            name: "owner".into(),
            contact: Contact {
                addrs: vec![],
                relay: None,
            },
            external: false,
        };
        let mut roster = Roster {
            generation: "fixture".into(),
            transfers: vec![],
            owner: owner.clone(),
            revision: 1,
            members: BTreeMap::from([(owner.clone(), device.clone())]),
            bindings: Bindings::new(),
            departed: BTreeSet::new(),
        };
        install(&mut st, &owner, roster.clone().sign(&key).unwrap()).unwrap();
        roster.revision += 1;
        let mut other = device;
        other.contact.addrs = vec!["[2001:db8::1]:8888".into(); 64];
        for i in 0..900 {
            roster.members.insert(format!("{i:064x}"), other.clone());
        }
        let err = install(&mut st, &owner, roster.sign(&key).unwrap()).unwrap_err();
        assert!(err.to_string().contains("1 MiB"));
        assert_eq!(network(&st).unwrap().signed.roster.revision, 1);
        assert!(st.peers.is_empty());
    }

    #[test]
    fn loop_identity_follows_signed_transfers_only() {
        let first = SecretKey::from_bytes(&[7; 32]);
        let next = SecretKey::from_bytes(&[8; 32]);
        let owner = first.public().to_string();
        let new_owner = next.public().to_string();
        let mut roster = Roster {
            generation: "demo".into(),
            transfers: vec![],
            owner: owner.clone(),
            revision: 1,
            members: BTreeMap::new(),
            bindings: Bindings::new(),
            departed: BTreeSet::new(),
        };
        let id = roster.clone().sign(&first).unwrap().home_id().unwrap();
        roster.owner = new_owner.clone();
        roster.revision = 2;
        roster.transfers.push(Transfer {
            signature: first.sign(&delegation("demo", &owner, &new_owner, 2).unwrap()),
            from: owner,
            to: new_owner,
            revision: 2,
        });
        assert_eq!(roster.clone().sign(&next).unwrap().home_id().unwrap(), id);
        roster.generation = "replacement".into();
        assert!(roster.sign(&next).unwrap().home_id().is_err());
    }

    #[test]
    fn a_member_cannot_forge_membership_or_restore_a_removed_device() {
        let key = SecretKey::from_bytes(&[1; 32]);
        let owner = key.public().to_string();
        let agent_key = SecretKey::from_bytes(&[2; 32]);
        let agent = agent_key.public().to_string();
        let me = SecretKey::from_bytes(&[3; 32]).public().to_string();
        let device = |name: &str| Device {
            name: name.into(),
            contact: Contact {
                addrs: vec![],
                relay: None,
            },
            external: false,
        };
        let mut r = Roster {
            generation: "fixture".into(),
            transfers: vec![],
            owner: owner.clone(),
            revision: 1,
            members: BTreeMap::from([
                (owner.clone(), device("laptop")),
                (me.clone(), device("tv")),
                (agent.clone(), device("agent")),
            ]),
            bindings: Bindings::new(),
            departed: BTreeSet::new(),
        };
        let original = r.clone().sign(&key).unwrap();
        original.verify(&owner, &me, &agent).unwrap();
        assert!(r.clone().sign(&agent_key).is_err());
        let mut forged = original.clone();
        forged.roster.revision += 10;
        forged.signature = agent_key.sign(&forged.roster.message().unwrap());
        assert!(forged.verify(&owner, &me, &agent).is_err());

        let mut st = NodeState::new(Some("tv".into()));
        install(&mut st, &me, original.clone()).unwrap();
        r.members.remove(&agent);
        r.revision += 1;
        install(&mut st, &me, r.sign(&key).unwrap()).unwrap();
        assert!(install(&mut st, &me, original).is_err());
        assert_eq!(st.peers[&agent].status, PeerStatus::Revoked);
        assert!(!st.peers[&agent].can_dial_outbound());
        assert_eq!(network(&st).unwrap().signed.roster.revision, 2);
    }
}
