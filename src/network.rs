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
// Bound work in flight, independent of how many members are enrolled.
const SYNC_CONCURRENCY: usize = 16;
// A signed roster travels in both NetworkReply and NetworkSync. Leave room for
// the enclosing JSON and a sender contact (64 addresses and a relay URL).
const SYNC_ENVELOPE_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Create,
    Invite { name: String },
    InviteBound { name: String, endpoint: String },
    Join { ticket: String },
    JoinPrivate { ticket: String },
    Share { targets: Vec<String> },
    ShareAll,
    Remove { peer: String },
    Transfer { peer: String },
    Leave,
    Recover,
    Status,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub ok: bool,
    pub owner: String,
    #[serde(default)]
    pub owner_endpoint: String,
    pub revision: u64,
    pub members: BTreeMap<String, String>,
    pub full_access: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub solo_default: bool,
    pub shared: Vec<String>,
    #[serde(default)]
    pub pending: Vec<String>,
    #[serde(default)]
    pub individual: Vec<String>,
    #[serde(default)]
    pub pending_removals: Vec<String>,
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
                "Invalid secure link address"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Device {
    name: String,
    contact: Contact,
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
            "Only the computer that owns the network can change who is in it"
        );
        let signature = key.sign(&self.message()?);
        Ok(SignedRoster {
            roster: self,
            signature,
        })
    }
}

impl SignedRoster {
    fn successor(&self, previous: &Roster) -> Result<()> {
        let r = &self.roster;
        ensure!(
            r.generation == previous.generation && r.revision > previous.revision,
            "This network change is out of date"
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
    // These fields are local only. Explicit per-peer grants always take precedence.
    pub(crate) managed: BTreeSet<String>,
    // By default (restricted = false), devices in Your Loop get full access to all exposed targets.
    #[serde(default)]
    restricted: bool,
    shared: Vec<String>,
    invites: BTreeMap<String, (String, u64)>,
    #[serde(default)]
    bound: BTreeMap<String, String>,
    #[serde(default)]
    confirmed: BTreeSet<String>,
    #[serde(default)]
    removals: BTreeMap<String, (u64, u64)>,
}

impl Network {
    // Membership survives individual grant overrides. Never infer it from a permission.
    pub(crate) fn contains_member(&self, id: &str) -> bool {
        self.signed.roster.members.contains_key(id)
    }

    /// True when this network is an untouched auto-created single-device My Loop owned by `me`
    /// that can be replaced seamlessly by `loop network join` or OAuth auto-enrollment.
    pub(crate) fn is_solo_default(&self, me: &str) -> bool {
        let r = &self.signed.roster;
        r.owner == me
            && r.revision == 1
            && r.members.len() == 1
            && r.members.contains_key(me)
            && r.transfers.is_empty()
            && r.departed.is_empty()
            && self.invites.is_empty()
            && self.bound.is_empty()
            && self.removals.is_empty()
            && !self.restricted
    }
}

// Existing members follow the network's current sharing mode. A computer
// joining the network is a new trusted device and always starts with full
// access, even when the owner narrowed the computers that were already there.
fn grant_full_access(peer: &mut PeerRecord) {
    peer.allow_targets = None;
    peer.full_access = true;
    peer.expires_at = None;
    peer.pending_grant_ttl_secs = None;
}

fn apply_network_policy(net: &Network, peer: &mut PeerRecord) {
    if net.restricted {
        peer.allow_targets = Some(net.shared.clone());
        peer.full_access = false;
        peer.expires_at = None;
        peer.pending_grant_ttl_secs = None;
    } else {
        grant_full_access(peer);
    }
}

// When this device restricts network access to an explicit target list, replacing a target
// requires re-sharing it. In full-access mode, all exposed targets remain accessible.
// Returns true if the target was removed from `network.shared`.
pub(crate) fn forget_target(st: &mut NodeState, name: &str) -> bool {
    if let Some(net) = &mut st.network {
        if net.restricted {
            let before = net.shared.len();
            net.shared.retain(|target| target != name);
            for id in &net.managed {
                if let Some(targets) = st.peers.get_mut(id).and_then(|p| p.allow_targets.as_mut()) {
                    targets.retain(|target| target != name);
                }
            }
            return net.shared.len() != before;
        }
    }
    false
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
        p.allow_targets = None;
        p.full_access = false;
        p.expires_at = None;
        p.cached_targets.clear();
        p.cached_targets_at = None;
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

// Apply only verified, newer membership. Preserve pinned names and explicit individual overrides.
fn install(st: &mut NodeState, me: &str, signed: SignedRoster) -> Result<Vec<String>> {
    // Fail the transaction before consuming an invite or publishing an update
    // that a peer could not receive over the control protocol.
    ensure!(
        serde_json::to_vec(&signed)?.len()
            <= crate::protocol::MAX_FRAME_BYTES - SYNC_ENVELOPE_BYTES,
        "Signed network directory is too large for a 1 MiB sync message"
    );
    let mut removed = Vec::new();
    if let Some(n) = &st.network {
        signed.successor(&n.signed.roster)?;
    }
    let mut prev_contacts: BTreeMap<String, Contact> = BTreeMap::new();
    let mut net = match st.network.take() {
        None => Network {
            signed: signed.clone(),
            sockets: Vec::new(),
            managed: BTreeSet::new(),
            restricted: false,
            shared: vec![],
            invites: BTreeMap::new(),
            bound: BTreeMap::new(),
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
    for id in &removed {
        net.managed.remove(id);
    }
    let mut pinned: BTreeSet<_> = st.peers.values().map(|p| p.name.clone()).collect();
    pinned.insert(st.name.clone());
    for (id, d) in &signed.roster.members {
        if id == me {
            continue;
        }
        if let Some(p) = st.peers.get_mut(id) {
            if p.status != PeerStatus::Revoked {
                p.outbound = true;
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
                if enrolling {
                    net.managed.insert(id.clone());
                    p.status = PeerStatus::Allowed;
                    grant_full_access(p);
                    p.updated_at = now_unix_secs();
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
        net.managed.insert(id.clone());
        let mut peer = PeerRecord {
            name,
            endpoint_id: id.clone(),
            status: PeerStatus::Allowed,
            outbound: true,
            allow_targets: None,
            full_access: true,
            expires_at: None,
            pending_grant_ttl_secs: None,
            addrs: d.contact.addrs.clone(),
            relay_url: d.contact.relay.clone(),
            cached_targets: vec![],
            cached_targets_at: None,
            updated_at: now_unix_secs(),
        };
        grant_full_access(&mut peer);
        st.peers.insert(id.clone(), peer);
    }
    net.confirmed.clear();
    if net.signed.roster.owner != signed.roster.owner {
        net.invites.clear();
        // The previous owner can finish its own outstanding one-way notices.
    }
    net.signed = signed;
    st.network = Some(net);
    Ok(removed)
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
            ensure!(unrevoked(st, sender), "This computer was removed");
            let net = st.network.as_ref().context("No network")?;
            let r = &net.signed.roster;
            ensure!(
                r.owner == me && !r.members.contains_key(sender),
                "Already in this network, or the owner does not match"
            );
            ensure!(
                net.bound.get(&hash).is_none_or(|id| id == sender),
                "This invite code is for a different computer"
            );
            let (name, expiry) = net
                .invites
                .get(&hash)
                .context("This invite code is not valid or was already used")?;
            ensure!(*expiry > now_unix_secs(), "This invite code has expired");
            ensure!(
                !r.members.values().any(|m| m.name == *name),
                "That computer name is already taken"
            );
            Ok(())
        })
        .await?;
    let my_contact = Contact::local(s);
    let key = s.transport.endpoint().secret_key();
    let signed = s
        .store
        .update(|st| {
            ensure!(unrevoked(st, sender), "This computer was removed");
            let net = st.network.as_mut().context("No network")?;
            ensure!(
                net.bound.remove(&hash).is_none_or(|id| id == sender),
                "This invite code is for a different computer"
            );
            let (name, expiry) = net
                .invites
                .remove(&hash)
                .context("This invite code is not valid or was already used")?;
            ensure!(expiry > now_unix_secs(), "This invite code has expired");
            let mut r = net.signed.roster.clone();
            ensure!(
                r.owner == me && !r.members.contains_key(sender),
                "Already in this network, or the owner does not match"
            );
            ensure!(
                !r.members.values().any(|m| m.name == name),
                "That computer name is already taken"
            );
            ensure!(r.members.contains_key(&me), "The network has no owner");
            refresh_roster_contacts(st, &mut r, &me, my_contact);
            r.departed.remove(sender);
            r.members
                .insert(sender.to_string(), Device { name, contact });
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
            ensure!(unrevoked(st, sender), "This computer was removed");
            if signed.roster.revision > local.roster.revision {
                signed.successor(&local.roster)?;
                signed.verify(&signed.roster.owner, &me, sender)?;
                Ok(true)
            } else {
                ensure!(
                    signed.roster.generation == local.roster.generation
                        && local.roster.members.contains_key(sender),
                    "This computer is not in the network"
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
                ensure!(unrevoked(st, sender), "This computer was removed");
                let current = &network(st)?.signed.roster;
                ensure!(
                    current.generation == signed.roster.generation,
                    "Different network"
                );
                let signature = signed.signature;
                let removed = if signed.roster.revision > current.revision {
                    ensure!(newer, "Concurrent membership change");
                    install(st, &me, signed)?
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
                    let peer = st.peers.get_mut(sender).context("This computer is not in the network")?;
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
                "This computer is not in the network"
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
            "No answer from the network. Check the invite code and that both computers run the latest Loop."
        )),
    }
}

fn detach(st: &mut NodeState) -> Vec<String> {
    let Some(n) = st.network.take() else {
        return vec![];
    };
    let ids = n
        .signed
        .roster
        .members
        .keys()
        .filter(|id| st.peers.contains_key(*id))
        .cloned()
        .collect();
    for id in n.managed {
        if unrevoked(st, &id) {
            st.peers.remove(&id);
        }
    }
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
            st.network_left = true;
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

fn restrict_new_member(st: &mut NodeState) -> Result<()> {
    let net = st.network.as_mut().context("Missing network")?;
    net.restricted = true;
    net.shared.clear();
    for id in &net.managed {
        if let Some(peer) = st.peers.get_mut(id) {
            apply_network_policy(net, peer);
        }
    }
    Ok(())
}

pub(crate) async fn ensure_default(s: &SharedDaemon) -> Result<()> {
    let should_create = s
        .store
        .read(|st| st.network.is_none() && !st.network_left)
        .await;
    if !should_create {
        return Ok(());
    }
    let me = s.transport.endpoint_id();
    let key = s.transport.endpoint().secret_key();
    let contact = Contact::local(s);
    let sockets = s.transport.endpoint().bound_sockets();
    s.store
        .update_if(|st| {
            if st.network.is_some() || st.network_left {
                return Ok((false, ()));
            }
            let owner = Device {
                name: st.name.clone(),
                contact: contact.clone(),
            };
            let signed = Roster {
                generation: hex_encode(&random_bytes::<16>()?),
                transfers: vec![],
                owner: me.clone(),
                revision: 1,
                members: BTreeMap::from([(me.clone(), owner)]),
                departed: BTreeSet::new(),
            }
            .sign(key)?;
            install(st, &me, signed)?;
            st.network.as_mut().context("Missing network")?.sockets = sockets.clone();
            Ok((true, ()))
        })
        .await
}

async fn join(s: &SharedDaemon, ticket: String, private: bool) -> Result<()> {
    let raw = ticket
        .strip_prefix(PREFIX)
        .context("Expected a network invite code that starts with loopnet1_")?;
    let t = decode_ticket(&format!("{TICKET_PREFIX}{raw}"))?;
    let me = s.transport.endpoint_id();
    ensure!(
        t.expires_at > now_unix_secs() && me != t.endpoint_id,
        "This invite code has expired, or it is from this computer"
    );
    ensure!(
        s.store
            .read(|st| {
                (st.network.is_none()
                    || st.network.as_ref().is_some_and(|n| n.is_solo_default(&me)))
                    && unrevoked(st, &t.endpoint_id)
            })
            .await,
        "This computer is already in a network, or it was removed from this one"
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
                (st.network.is_none()
                    || st.network.as_ref().is_some_and(|n| n.is_solo_default(&me)))
                    && unrevoked(st, &t.endpoint_id),
                "Already in this network, or the owner removed this computer"
            );
            if st.network.as_ref().is_some_and(|n| n.is_solo_default(&me)) {
                st.network = None;
            }
            st.network_left = false;
            install(st, &me, signed)?;
            // Apply the wizard's connect-only choice inside the enrollment transaction.
            // No momentary broad grant between joining and selecting tools.
            if private {
                restrict_new_member(st)?;
            }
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
                "Only the owner can remove other computers"
            );
            if let Some(generation) = departure {
                ensure!(
                    r.generation == generation && unrevoked(st, &id),
                    "Invalid departure"
                );
            }
            r.members.remove(&id).context("Not a member")?;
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
    let bound = match &action {
        Action::InviteBound { endpoint, .. } => {
            parse_endpoint_id(endpoint)?;
            Some(endpoint.clone())
        }
        _ => None,
    };
    match action {
        Action::Leave => {
            let (ids, owner, generation, is_owner) = s
                .store
                .update(|st| {
                    let n = network(st)?;
                    let r = &n.signed.roster;
                    ensure!(
                        r.owner != me || r.members.len() == 1,
                        "Give ownership to another computer first with loop network transfer <computer>"
                    );
                    if r.transfers
                        .last()
                        .is_some_and(|t| t.from == me && t.revision == r.revision)
                        && !n.confirmed.contains(&r.owner)
                    {
                        return Err(anyhow!(
                            "Wait for the new owner to confirm before you leave (check loop network status)"
                        ));
                    }
                    let owner = st
                        .peers
                        .get(&r.owner)
                        .filter(|p| p.status != PeerStatus::Revoked)
                        .cloned();
                    let generation = r.generation.clone();
                    let is_owner = r.owner == me;
                    st.network_left = true;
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
                "Left the network. Access that you gave to single computers stays."
            } else {
                "Left on this computer. The owner could not be reached. Check the network on the owner’s computer and remove this computer there if it is still listed."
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
                            && r.members.contains_key(&next)
                            && unrevoked(st, &next),
                        "Choose another computer in the network that is on now"
                    );
                    ensure!(
                        !r.generation.is_empty(),
                        "Part of the network data is missing. Run `loop network recover` before you give ownership to another computer."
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
        Action::Create | Action::Recover => {
            let recovery = matches!(action, Action::Recover);
            let contact = Contact::local(s);
            let ids = s
                .store
                .update(|st| {
                    let ids = if recovery {
                        let owner = network(st)?.signed.roster.owner.clone();
                        ensure!(owner != me, "This computer already owns the network");
                        revoke(st, &owner);
                        detach(st)
                    } else if st.network.as_ref().is_some_and(|n| n.is_solo_default(&me)) {
                        st.network_left = false;
                        return Ok(vec![]);
                    } else {
                        ensure!(st.network.is_none(), "Already in a network");
                        vec![]
                    };
                    st.network_left = false;
                    let owner = Device {
                        name: st.name.clone(),
                        contact,
                    };
                    let signed = Roster {
                        generation: hex_encode(&random_bytes::<16>()?),
                        transfers: vec![],
                        owner: me.clone(),
                        revision: 1,
                        members: BTreeMap::from([(me.clone(), owner)]),
                        departed: BTreeSet::new(),
                    }
                    .sign(key)?;
                    install(st, &me, signed)?;
                    st.network.as_mut().context("Missing network")?.sockets =
                        s.transport.endpoint().bound_sockets();
                    Ok(ids)
                })
                .await?;
            disconnect(s, ids).await;
        }
        Action::Invite { name } | Action::InviteBound { name, .. } => {
            ensure!(
                !name.is_empty() && name == sanitize_peer_name(&name, ""),
                "Choose a valid lowercase computer name"
            );
            let code = hex_encode(&random_bytes::<32>()?);
            let now = now_unix_secs();
            let expires_at = now + if bound.is_some() { 120 } else { 3600 };
            let host_name = s
                .store
                .update(|st| {
                    let n = st
                        .network
                        .as_mut()
                        .context("Run loop network create first")?;
                    ensure!(
                        n.signed.roster.owner == me,
                        "Make invite codes on the computer that owns the network"
                    );
                    n.invites.retain(|_, (_, expiry)| *expiry > now);
                    n.bound.retain(|k, _| n.invites.contains_key(k));
                    if let Some(ref endpoint) = bound {
                        ensure!(
                            !n.signed.roster.departed.contains(endpoint)
                                && !n.removals.contains_key(endpoint),
                            "Use a new invite code for a computer that was removed"
                        );
                        n.bound
                            .insert(sha256_hex(code.as_bytes()), endpoint.clone());
                    }
                    ensure!(
                        !n.signed.roster.members.values().any(|m| m.name == name)
                            && !n.invites.values().any(|(n, _)| n == &name),
                        "That name is taken, or an invite for it is waiting"
                    );
                    n.invites
                        .insert(sha256_hex(code.as_bytes()), (name, expires_at));
                    Ok(st.name.clone())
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
                auto_allow: false,
            })?
            .replacen(TICKET_PREFIX, PREFIX, 1);
            return Ok(DaemonData::Invite(InviteReply {
                ok: true,
                join_command: format!("loop network join {ticket}"),
                ticket,
                expires_at,
                max_uses: 1,
                auto_allow: false,
                allow_targets: None,
                full_access: true,
                grant_ttl_secs: None,
            }));
        }
        Action::Join { ticket } => join(s, ticket, false).await?,
        Action::JoinPrivate { ticket } => join(s, ticket, true).await?,
        Action::Share { mut targets } => {
            targets.sort();
            targets.dedup();
            let changed = s
                .store
                .update(|st| {
                    for name in &targets {
                        ensure!(
                            validate_target_name(name)? == *name,
                            "Use exact app names"
                        );
                        let target = st.targets.get(name).context("Add the app first")?;
                        ensure!(
                            !target.requires_full_access(),
                            "Use `loop network share --all` for full access, including full access to this computer"
                        );
                    }
                    let net = st.network.as_mut().context("Not in a network")?;
                    net.restricted = true;
                    net.shared = targets.clone();
                    let mut changed = vec![];
                    for id in &net.managed {
                        if let Some(p) = st.peers.get_mut(id) {
                            if p.status == PeerStatus::Allowed {
                                let changed_peer = p.full_access
                                    || p.allow_targets.as_deref() != Some(targets.as_slice());
                                p.allow_targets = Some(targets.clone());
                                p.full_access = false;
                                if changed_peer {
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
        Action::ShareAll => {
            s.store
                .update(|st| {
                    let net = st.network.as_mut().context("Not in a network")?;
                    net.restricted = false;
                    net.shared.clear();
                    for id in &net.managed {
                        if let Some(p) = st.peers.get_mut(id) {
                            if p.status == PeerStatus::Allowed {
                                p.allow_targets = None;
                                p.full_access = true;
                            }
                        }
                    }
                    Ok(())
                })
                .await?;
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
                owner_endpoint: r.owner.clone(),
                revision: r.revision,
                members: r
                    .members
                    .iter()
                    .map(|(id, d)| (short_device_id(id), d.name.clone()))
                    .collect(),
                full_access: !n.restricted,
                solo_default: n.is_solo_default(&me),
                shared: n.shared.clone(),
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
            }))
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn many_members_can_enroll_share_and_revoke_without_relays() {
        use crate::state::ExposedTarget;
        use crate::{
            store::StateStore, transport::PeerTransport, whitelist::peer_may_access_target,
        };
        use iroh::{endpoint::presets, Endpoint, RelayMode};
        use tokio::sync::watch;
        let dir = std::env::temp_dir().join(format!(
            "loop-net-{}",
            crate::identity::hex_encode(&crate::identity::random_bytes::<8>().unwrap())
        ));
        crate::sys::ensure_private_dir(&dir).unwrap();
        let endpoint = Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await
            .unwrap();
        let mut st = NodeState::new(Some("owner".into()));
        st.targets.insert(
            "ping".into(),
            ExposedTarget::Cmd {
                name: "ping".into(),
                program: "/bin/echo".into(),
                fixed_args: vec!["ok".into()],
                allow_args: false,
                allowed_subcommands: vec![],
                cwd: None,
                env_allow: vec![],
                timeout_secs: 5,
                description: "Health check".into(),
                instructions: String::new(),
                expires_at: None,
                ephemeral: false,
            },
        );
        let s = SharedDaemon {
            bridge: crate::daemon::noop_bridge(),
            store: StateStore::new(dir.clone(), st),
            transport: std::sync::Arc::new(PeerTransport::new(endpoint)),
            shutdown_tx: watch::channel(false).0,
            network_changes: watch::channel(None).0,
        };
        let owner = s.transport.endpoint_id();
        handle(&s, Action::Create).await.unwrap();
        let mut pending = vec![];
        for i in 1..=40u8 {
            let DaemonData::Invite(inv) = handle(
                &s,
                if i == 1 {
                    Action::InviteBound {
                        name: format!("member-{i}"),
                        endpoint: SecretKey::from_bytes(&[i; 32]).public().to_string(),
                    }
                } else {
                    Action::Invite {
                        name: format!("member-{i}"),
                    }
                },
            )
            .await
            .unwrap() else {
                panic!("expected invite")
            };
            let t = decode_ticket(&inv.ticket.replacen(PREFIX, TICKET_PREFIX, 1)).unwrap();
            if i == 1 {
                let other = SecretKey::from_bytes(&[77; 32]).public().to_string();
                assert!(enroll(
                    &s,
                    &other,
                    t.code.clone(),
                    Contact {
                        addrs: vec![],
                        relay: None
                    }
                )
                .await
                .is_err());
            }
            pending.push((SecretKey::from_bytes(&[i; 32]).public().to_string(), t.code));
        }
        assert!(handle(
            &s,
            Action::Invite {
                name: "member-40".into()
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
        // Devices inside Your Loop get full access automatically by default.
        assert!(peer_may_access_target(
            &saved.peers[last],
            &saved.targets["ping"]
        ));
        assert!(saved.peers[last].full_access);
        // Narrowing to an explicit target list restricts access and drops full_access.
        handle(
            &s,
            Action::Share {
                targets: vec!["ping".into()],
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
                    .all(|p| peer_may_access_target(p, &st.targets["ping"]) && !p.full_access));
                network(st).unwrap().signed.clone()
            })
            .await;
        // Restoring full access via ShareAll re-enables full_access across managed members.
        handle(&s, Action::ShareAll).await.unwrap();
        s.store
            .read(|st| {
                assert!(st
                    .peers
                    .values()
                    .all(|p| peer_may_access_target(p, &st.targets["ping"]) && p.full_access));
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
                    &st.targets["ping"]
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
    fn private_join_and_individual_permissions_preserve_membership() {
        let key = SecretKey::from_bytes(&[1; 32]);
        let owner = key.public().to_string();
        let me = SecretKey::from_bytes(&[2; 32]).public().to_string();
        let device = |name: &str| Device {
            name: name.into(),
            contact: Contact {
                addrs: vec![],
                relay: None,
            },
        };
        let roster = Roster {
            generation: "fixture".into(),
            transfers: vec![],
            owner: owner.clone(),
            revision: 1,
            members: BTreeMap::from([
                (owner.clone(), device("home")),
                (me.clone(), device("office")),
            ]),
            departed: BTreeSet::new(),
        };
        let mut state = NodeState::new(Some("office".into()));
        install(&mut state, &me, roster.sign(&key).unwrap()).unwrap();
        restrict_new_member(&mut state).unwrap();
        assert!(!state.peers[&owner].full_access);
        assert_eq!(state.peers[&owner].allow_targets, Some(vec![]));
        state.network.as_mut().unwrap().managed.remove(&owner);
        assert!(network(&state).unwrap().contains_member(&owner));
    }

    #[test]
    fn new_member_starts_with_full_access_after_existing_members_were_narrowed() {
        let key = SecretKey::from_bytes(&[1; 32]);
        let owner = key.public().to_string();
        let existing = SecretKey::from_bytes(&[2; 32]).public().to_string();
        let added = SecretKey::from_bytes(&[3; 32]).public().to_string();
        let device = |name: &str| Device {
            name: name.into(),
            contact: Contact {
                addrs: vec![],
                relay: None,
            },
        };
        let roster = |revision, members| Roster {
            generation: "fixture".into(),
            transfers: vec![],
            owner: owner.clone(),
            revision,
            members,
            departed: BTreeSet::new(),
        };
        let mut state = NodeState::new(Some("home".into()));
        install(
            &mut state,
            &owner,
            roster(
                1,
                BTreeMap::from([
                    (owner.clone(), device("home")),
                    (existing.clone(), device("laptop")),
                ]),
            )
            .sign(&key)
            .unwrap(),
        )
        .unwrap();
        // The owner narrows the computers already in the Loop.
        {
            let net = state.network.as_mut().unwrap();
            net.restricted = true;
            net.shared = vec!["ping".into()];
            apply_network_policy(net, state.peers.get_mut(&existing).unwrap());
        }
        assert!(!state.peers[&existing].full_access);
        // A computer added by an invite or own-account sign-in afterwards must
        // start with full access instead of inheriting the old narrowing.
        install(
            &mut state,
            &owner,
            roster(
                2,
                BTreeMap::from([
                    (owner.clone(), device("home")),
                    (existing.clone(), device("laptop")),
                    (added.clone(), device("phone")),
                ]),
            )
            .sign(&key)
            .unwrap(),
        )
        .unwrap();
        assert!(state.peers[&added].full_access);
        assert_eq!(state.peers[&added].allow_targets, None);
        assert!(network(&state).unwrap().restricted);
        assert_eq!(network(&state).unwrap().shared, vec!["ping".to_string()]);
        assert!(!state.peers[&existing].full_access);
        assert_eq!(
            state.peers[&existing].allow_targets,
            Some(vec!["ping".to_string()])
        );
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
        };
        let mut roster = Roster {
            generation: "fixture".into(),
            transfers: vec![],
            owner: owner.clone(),
            revision: 1,
            members: BTreeMap::from([(owner.clone(), device.clone())]),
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
