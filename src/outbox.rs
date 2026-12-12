//! Owner-authorized one-shot offline delivery queue for universal requests.
//! Retries delivery of a single pending request (open or capability-targeted) until
//! the paired peer comes online or the 24-hour delivery window expires.
//! Does not perform recurring/scheduled repeat execution.
use crate::{
    contract::MAX_INPUT,
    daemon::SharedDaemon,
    identity::{now_unix_secs, random_bytes},
    operations::valid_id,
    protocol::{b64_decode, b64_encode},
    requests::{self, Query},
    state::NodeState,
};
use anyhow::{bail, ensure, Context, Result};
use ring::{aead, hkdf};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{io::Read, path::Path, time::Duration};

const DAY: u64 = 86_400;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Queue {
        peer: String,
        id: String,
        cwd: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input: Option<Value>,
    },
    List,
    Stop {
        id: String,
    },
}

pub fn parse(args: &[String], cwd: String) -> Result<Action> {
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["list"] => Ok(Action::List),
        ["stop", id] => Ok(Action::Stop { id: id.to_string() }),
        ["queue", peer, id, "--stdin"] => {
            let mut text = String::new();
            std::io::stdin().take(4097).read_to_string(&mut text)?;
            Ok(Action::Queue {
                peer: peer.to_string(),
                id: id.to_string(),
                cwd,
                target: None,
                offer: None,
                input: Some(Value::String(text)),
            })
        }
        ["queue", dest, offer, id] => {
            let (peer, target) = dest.split_once('/').context("Use ENDPOINT/TARGET")?;
            Ok(Action::Queue {
                peer: peer.to_string(),
                id: id.to_string(),
                cwd,
                target: Some(target.to_string()),
                offer: Some(offer.to_string()),
                input: None,
            })
        }
        ["queue", dest, offer, id, flag @ ("--stdin" | "--json-stdin")] => {
            let (peer, target) = dest.split_once('/').context("Use ENDPOINT/TARGET")?;
            let mut raw = String::new();
            std::io::stdin()
                .take(MAX_INPUT as u64 + 1)
                .read_to_string(&mut raw)?;
            let input = if *flag == "--json-stdin" {
                let parsed: Value =
                    serde_json::from_str(&raw).context("Expected valid JSON object")?;
                ensure!(
                    parsed.is_object(),
                    "Expected a JSON object for --json-stdin"
                );
                parsed
            } else {
                Value::String(raw)
            };
            Ok(Action::Queue {
                peer: peer.to_string(),
                id: id.to_string(),
                cwd,
                target: Some(target.to_string()),
                offer: Some(offer.to_string()),
                input: Some(input),
            })
        }
        _ => bail!("Use loop outbox --help"),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum State {
    Queued,
    Sending,
    Delivered,
    Stopped,
    Expired,
    Blocked,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Item {
    peer: String,
    cwd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    offer: Option<String>,
    created: u64,
    retry: u64,
    state: State,
    nonce: [u8; 12],
    sealed: String,
}

impl Item {
    fn active(&self) -> bool {
        matches!(self.state, State::Queued | State::Sending)
    }
    fn finish(&mut self, state: State) {
        self.state = state;
        self.sealed.clear();
    }
    fn operation(&self, id: &str) -> String {
        format!(
            "outbox.{}.{}",
            crate::identity::hex_encode(&self.nonce),
            &crate::identity::sha256_hex(id.as_bytes())[..16]
        )
    }
    fn report(&self, id: &str) -> Value {
        json!({
            "id": id,
            "peer": self.peer,
            "target": self.target,
            "open": self.target.is_none(),
            "state": self.state,
            "created": self.created,
            "expiresAt": self.created + DAY,
            "operationId": self.operation(id),
        })
    }
    fn aad(&self, id: &str) -> Result<aead::Aad<Vec<u8>>> {
        Ok(aead::Aad::from(serde_json::to_vec(&(
            id,
            &self.peer,
            &self.cwd,
            &self.target,
            &self.offer,
            self.created,
        ))?))
    }
    fn open_payload(&self, key: &aead::LessSafeKey, id: &str) -> Result<Option<Value>> {
        let mut buf = b64_decode(&self.sealed)?;
        let bytes = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(self.nonce),
                self.aad(id)?,
                &mut buf,
            )
            .map_err(|_| anyhow::anyhow!("Unable to authenticate queued request"))?;
        Ok(serde_json::from_slice(bytes)?)
    }
}

fn key(s: &SharedDaemon) -> Result<aead::LessSafeKey> {
    let signer = s
        .transport
        .signer
        .as_ref()
        .context("Missing device identity")?;
    let prk =
        hkdf::Salt::new(hkdf::HKDF_SHA256, b"loop-core/outbox/v2").extract(&signer.to_bytes());
    let okm = prk
        .expand(&[b"request payload"], &aead::AES_256_GCM)
        .map_err(|_| anyhow::anyhow!("Cannot derive outbox key"))?;
    Ok(aead::LessSafeKey::new(okm.into()))
}

pub(crate) fn maintain(st: &mut NodeState) {
    let now = now_unix_secs();
    st.outbox.retain(|_, r| {
        if r.active() {
            if !st.peers.get(&r.peer).is_some_and(|p| p.can_dial_outbound()) {
                r.finish(State::Blocked);
            } else if now >= r.created + DAY {
                r.finish(State::Expired);
            }
        }
        now < r.created + 7 * DAY
    });
}

fn check_recipient(
    st: &NodeState,
    peer: &str,
    target: Option<&str>,
    scope: Option<&crate::whitelist::ResolvedScope>,
) -> Result<()> {
    let p = st
        .peers
        .get(peer)
        .filter(|p| p.can_dial_outbound())
        .context("Use the paired recipient's full endpoint")?;
    let scope_target = target.unwrap_or("@open");
    ensure!(
        scope.is_none_or(|sc| crate::whitelist::scope_allows_device(
            sc,
            &p.name,
            peer,
            false,
            scope_target
        )),
        "Outside workspace scope"
    );
    Ok(())
}

pub(crate) async fn local(s: &SharedDaemon, action: Action) -> Result<Value> {
    match action {
        Action::List => Ok(s
            .store
            .read(|st| {
                let items: Vec<_> = st.outbox.iter().map(|(id, r)| r.report(id)).collect();
                json!({"items": items})
            })
            .await),
        Action::Stop { id } => {
            s.store
                .update_runtime_if(|st| {
                    let r = st.outbox.get_mut(&id).context("Unknown outbox ID")?;
                    ensure!(r.active(), "Delivery already closed");
                    r.finish(State::Stopped);
                    Ok((true, r.report(&id)))
                })
                .await
        }
        Action::Queue {
            peer,
            id,
            cwd,
            target,
            offer,
            input,
        } => {
            valid_id(&id)?;
            match (&target, &offer) {
                (None, None) => {
                    let text = input
                        .as_ref()
                        .and_then(Value::as_str)
                        .context("Open requests require nonempty plain text")?;
                    requests::validate_text(text, 4096)?;
                }
                (Some(t), Some(o)) => {
                    ensure!(
                        crate::state::validate_target_name(t)? == *t
                            && o.split_once('.').is_some_and(|(k, _)| k == peer),
                        "Invalid target or offer for this peer"
                    );
                    if let Some(ref val) = input {
                        let size = match val {
                            Value::String(s) => s.len(),
                            Value::Object(_) => serde_json::to_vec(val)?.len(),
                            _ => bail!("Expected string or JSON object input"),
                        };
                        ensure!(size <= MAX_INPUT, "Input exceeds maximum size");
                    }
                }
                _ => bail!("Capability requests require both target and offer"),
            }
            ensure!(
                Path::new(&cwd).is_absolute() && Path::new(&cwd).is_dir(),
                "Workspace unavailable"
            );
            let scope = crate::router::load_scope_for_cwd(Some(&cwd), false).await?;
            let key = key(s)?;
            s.store
                .update_runtime_if(|st| {
                    check_recipient(st, &peer, target.as_deref(), scope.as_ref())?;
                    if let Some(r) = st.outbox.get(&id) {
                        ensure!(
                            r.active()
                                && r.peer == peer
                                && r.cwd == cwd
                                && r.target == target
                                && r.offer == offer
                                && r.open_payload(&key, &id)? == input,
                            "Outbox ID already used. Inspect loop outbox list"
                        );
                        return Ok((false, r.report(&id)));
                    }
                    ensure!(st.outbox.len() < 64, "Outbox full");
                    let now = now_unix_secs();
                    let mut r = Item {
                        peer,
                        cwd,
                        target,
                        offer,
                        created: now,
                        retry: now,
                        state: State::Queued,
                        nonce: random_bytes()?,
                        sealed: String::new(),
                    };
                    let mut data = serde_json::to_vec(&input)?;
                    let nonce = aead::Nonce::assume_unique_for_key(r.nonce);
                    key.seal_in_place_append_tag(nonce, r.aad(&id)?, &mut data)
                        .map_err(|_| anyhow::anyhow!("Cannot protect queued request"))?;
                    r.sealed = b64_encode(&data);
                    let report = r.report(&id);
                    st.outbox.insert(id, r);
                    Ok((true, report))
                })
                .await
        }
    }
}

async fn deliver(s: &SharedDaemon, id: &str, r: &Item) -> Result<State> {
    if !Path::new(&r.cwd).is_dir() {
        return Ok(State::Blocked);
    }
    let Ok(scope) = crate::router::load_scope_for_cwd(Some(&r.cwd), false).await else {
        return Ok(State::Blocked);
    };
    if !s
        .store
        .read(|st| check_recipient(st, &r.peer, r.target.as_deref(), scope.as_ref()).is_ok())
        .await
    {
        return Ok(State::Blocked);
    }
    let Ok(input) = r.open_payload(&key(s)?, id) else {
        return Ok(State::Blocked);
    };
    let remote = |query| requests::Action::Remote {
        peer: r.peer.clone(),
        cwd: r.cwd.clone(),
        query,
    };
    let listed = requests::local(s, remote(Query::List)).await?;
    if let (Some(target), Some(offer)) = (&r.target, &r.offer) {
        let valid_offer = listed["offers"].as_array().is_some_and(|rows| {
            rows.iter()
                .any(|o| o["offer"] == *offer && o["target"] == *target)
        });
        if !valid_offer {
            return Ok(State::Blocked);
        }
    } else if listed["acceptsOpenRequests"] != true {
        return Ok(State::Blocked);
    }
    let ready = s
        .store
        .update_runtime_if(|st| {
            let Some(current) = st.outbox.get_mut(id) else {
                return Ok((false, false));
            };
            if !current.active()
                || current.nonce != r.nonce
                || now_unix_secs() >= current.created + DAY
            {
                return Ok((false, false));
            }
            current.state = State::Sending;
            Ok((true, true))
        })
        .await?;
    if !ready {
        return Ok(State::Stopped);
    }
    let result = requests::local(
        s,
        remote(Query::Submit {
            id: r.operation(id),
            target: r.target.clone(),
            offer: r.offer.clone(),
            input,
        }),
    )
    .await?;
    ensure!(result["ticket"].is_string(), "Unconfirmed delivery");
    Ok(State::Delivered)
}

async fn tick(s: &SharedDaemon) -> Result<()> {
    let now = now_unix_secs();
    let (cleanup, next) = s
        .store
        .read(|st| {
            let cleanup = st
                .outbox
                .values()
                .any(|r| now >= r.created + 7 * DAY || (r.active() && now >= r.created + DAY));
            let next = st
                .outbox
                .iter()
                .filter(|(_, r)| r.active() && now >= r.retry)
                .min_by_key(|(_, r)| r.retry)
                .map(|(id, r)| (id.clone(), r.clone()));
            (cleanup, next)
        })
        .await;
    if cleanup {
        return s
            .store
            .update_runtime_if(|st| {
                maintain(st);
                Ok((true, ()))
            })
            .await;
    }
    let Some((id, r)) = next else {
        return Ok(());
    };
    let result = deliver(s, &id, &r).await;
    s.store
        .update_runtime_if(|st| {
            let Some(item) = st.outbox.get_mut(&id) else {
                return Ok((false, ()));
            };
            if !item.active() || item.nonce != r.nonce {
                return Ok((false, ()));
            }
            match result {
                Ok(state) => item.finish(state),
                Err(_) => {
                    item.state = State::Queued;
                    item.retry = now_unix_secs() + 30;
                }
            }
            Ok((true, ()))
        })
        .await
}

pub(crate) async fn worker(s: SharedDaemon) {
    loop {
        if tick(&s).await.is_err() {
            eprintln!("[loop] unable to update outbox");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
