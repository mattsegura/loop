//! Optional offline trust root. The signed membership lease is an additional
//! admission check. It never creates an application grant or a network route.
use crate::{
    identity::{atomic_write_private, load_or_create_secret_key, now_unix_secs, sha256_hex},
    sys::DaemonLock,
    transport::parse_endpoint_id,
};
use anyhow::{bail, ensure, Context, Result};
use iroh::Signature;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeSet, io::Read, path::Path};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Directory {
    root: String,
    revision: u64,
    issued: u64,
    expires: u64,
    devices: BTreeSet<String>,
    revoked: BTreeSet<String>,
    successor: Option<(String, String)>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Certificate {
    directory: Directory,
    signature: Signature,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub(crate) struct OwnerPin {
    root: String,
    revision: u64,
    digest: String,
}

impl OwnerPin {
    pub(crate) fn root(&self) -> &str {
        &self.root
    }
}

// A missing lease must never silently downgrade an enrolled directory.
pub(crate) fn pin(st: &mut crate::state::NodeState, owner: Option<&Certificate>) -> Result<bool> {
    let Some(cert) = owner else {
        ensure!(
            st.owner_pin.is_none(),
            "Missing owner lease on enrolled device"
        );
        return Ok(false);
    };
    let current = OwnerPin {
        root: cert.directory.root.clone(),
        revision: cert.directory.revision,
        digest: cert.digest()?,
    };
    if let Some(old) = &st.owner_pin {
        if old == &current {
            return Ok(false);
        }
        ensure!(
            current.root == old.root && current.revision > old.revision,
            "Owner lease rollback or root mismatch"
        );
    }
    st.owner_pin = Some(current);
    st.version = crate::state::OWNER_STATE_VERSION;
    Ok(true)
}

const FILE: &str = "owner-lease.json";
const MAX_TTL: u64 = 30 * 86400;
fn message(d: &Directory) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&("loop/offline-owner/1", d))?)
}
fn canonical(id: &str) -> Result<()> {
    ensure!(
        parse_endpoint_id(id)?.to_string() == id,
        "Expected full canonical endpoint ID"
    );
    Ok(())
}
impl Certificate {
    fn verify(&self) -> Result<()> {
        let d = &self.directory;
        canonical(&d.root)?;
        ensure!(
            d.revision > 0
                && d.expires > d.issued
                && d.expires - d.issued <= MAX_TTL
                && !d.devices.is_empty()
                && d.devices.len() <= 256
                && d.revoked.len() <= 512
                && d.devices.is_disjoint(&d.revoked),
            "Invalid directory limits"
        );
        for id in &d.devices {
            canonical(id)?;
            ensure!(id != &d.root, "An offline root cannot be a device");
        }
        parse_endpoint_id(&d.root)?
            .verify(&message(d)?, &self.signature)
            .map_err(|_| anyhow::anyhow!("Invalid offline signature"))
    }
    pub(crate) fn admit(&self, id: &str) -> Result<()> {
        let d = &self.directory;
        ensure!(
            (d.issued..d.expires).contains(&now_unix_secs()) && d.devices.contains(id),
            "Device absent or offline lease expired"
        );
        Ok(())
    }
    pub(crate) fn successor(&self, previous: &str) -> Option<&str> {
        let (old, next) = self.directory.successor.as_ref()?;
        (old == previous && self.directory.revoked.contains(old) && self.admit(next).is_ok())
            .then_some(next)
    }
    pub(crate) fn revoked(&self) -> &BTreeSet<String> {
        &self.directory.revoked
    }
    pub(crate) fn expiry(&self) -> u64 {
        self.directory.expires
    }
    pub(crate) fn digest(&self) -> Result<String> {
        Ok(sha256_hex(&message(&self.directory)?))
    }
}
pub(crate) fn load(dir: &Path) -> Result<Option<Certificate>> {
    let file = dir.join(FILE);
    if !file.try_exists()? {
        return Ok(None);
    }
    let cert: Certificate = serde_json::from_slice(&std::fs::read(file)?)?;
    cert.verify()?;
    Ok(Some(cert))
}

pub fn cli(dir: &Path, args: &[String]) -> Result<Value> {
    let offline = dir.join("owner.key");
    let _guard = DaemonLock::acquire(dir)?;
    match args {
        [op] if op == "device" => {
            ensure!(!offline.try_exists()?, "Keep the root offline");
            Ok(json!({"device":load_or_create_secret_key(dir)?.public().to_string()}))
        }
        [op] if op == "init" => {
            ensure!(
                !dir.join("device.key").try_exists()? && !offline.try_exists()?,
                "Use a fresh offline directory"
            );
            Ok(json!({"root":crate::identity::load_key(dir,"owner.key")?.public().to_string()}))
        }
        [op, ttl, ids @ ..] if op == "issue" || op == "recover" => {
            ensure!(
                offline.is_file() && !dir.join("device.key").try_exists()?,
                "Initialize an offline root first"
            );
            let key = crate::identity::load_key(dir, "owner.key")?;
            let ttl: u64 = ttl.parse()?;
            ensure!(
                (1..=MAX_TTL).contains(&ttl),
                "Expected 1 to 2592000 seconds"
            );
            let issued = now_unix_secs();
            let mut devices: BTreeSet<String> = ids.iter().cloned().collect();
            let mut successor = None;
            let mut revoked = BTreeSet::new();
            let revision = match load(dir)? {
                Some(prev) => {
                    ensure!(
                        prev.directory.root == key.public().to_string(),
                        "Root changed"
                    );
                    if op == "recover" {
                        let [lost, next] = ids else {
                            bail!("Use owner recover SECONDS LOST_KEY SURVIVING_KEY")
                        };
                        devices = prev.directory.devices.clone();
                        ensure!(
                            devices.remove(lost) && devices.contains(next),
                            "Choose a lost device and a distinct, surviving enrolled successor"
                        );
                        successor = Some((lost.clone(), next.clone()));
                    }
                    revoked = prev.directory.revoked;
                    revoked.extend(prev.directory.devices.difference(&devices).cloned());
                    prev.directory
                        .revision
                        .checked_add(1)
                        .context("Revision exhausted")?
                }
                None => {
                    ensure!(op == "issue", "Missing previous offline directory");
                    1
                }
            };
            let directory = Directory {
                root: key.public().to_string(),
                revision,
                issued,
                expires: issued + ttl,
                devices,
                revoked,
                successor,
            };
            let cert = Certificate {
                signature: key.sign(&message(&directory)?),
                directory,
            };
            cert.verify()?;
            atomic_write_private(&dir.join(FILE), &serde_json::to_vec(&cert)?)?;
            Ok(serde_json::to_value(cert)?)
        }
        [op, root] if op == "install" => {
            ensure!(
                !offline.try_exists()? && dir.join("device.key").is_file(),
                "Expected an existing online device"
            );
            let cert: Certificate = serde_json::from_reader(std::io::stdin().take(65536))?;
            cert.verify()?;
            ensure!(cert.directory.root == *root, "Wrong offline root");
            cert.admit(&load_or_create_secret_key(dir)?.public().to_string())?;
            if let Some(old) = load(dir)? {
                ensure!(
                    old.directory.root == *root && old.directory.revision < cert.directory.revision,
                    "Root mismatch or stale revision"
                );
                ensure!(
                    old.directory.revoked.is_subset(&cert.directory.revoked)
                        && old
                            .directory
                            .devices
                            .difference(&cert.directory.devices)
                            .all(|id| cert.directory.revoked.contains(id)),
                    "Invalid revocation history"
                );
            }
            atomic_write_private(&dir.join(FILE), &serde_json::to_vec(&cert)?)?;
            Ok(json!({"installed":cert.directory}))
        }
        _ => {
            bail!("Use owner init | device | issue SECONDS DEVICE... | recover SECONDS LOST_KEY SURVIVING_KEY | install ROOT < signed.json")
        }
    }
}
