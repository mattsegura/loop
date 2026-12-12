//! Owner-authorized deferred questions. Only the originating device queues data.
//! Never queue a command, an authorization decision, or an alternate recipient.
use crate::{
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

const DAY: u64 = 86400;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Queue {
        peer: String,
        id: String,
        cwd: String,
        text: String,
        every: u64,
        count: u32,
    },
    List,
    Stop {
        id: String,
    },
}

pub fn parse(args: &[String], cwd: String) -> Result<Action> {
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    let (peer, id, every, count) = match words.as_slice() {
        ["list"] => return Ok(Action::List),
        ["stop", id] => return Ok(Action::Stop { id: id.to_string() }),
        ["queue", peer, id, "--stdin"] => (peer, id, 0, 1),
        ["queue", peer, id, "--every", seconds, count, "--stdin"] => {
            (peer, id, seconds.parse()?, count.parse()?)
        }
        _ => bail!("Use loop outbox --help"),
    };
    let mut text = String::new();
    std::io::stdin().take(4097).read_to_string(&mut text)?;
    Ok(Action::Queue {
        peer: peer.to_string(),
        id: id.to_string(),
        cwd,
        text,
        every,
        count,
    })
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
    created: u64,
    due: u64,
    retry: u64,
    every: u64,
    count: u32,
    delivered: u32,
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
    fn operation(&self, id: &str, index: u32) -> String {
        format!(
            "outbox.{}.{}.{}",
            crate::identity::hex_encode(&self.nonce),
            index + 1,
            &crate::identity::sha256_hex(id.as_bytes())[..16]
        )
    }
    fn report(&self, id: &str) -> Value {
        let delivered: Vec<_> = (0..self.delivered).map(|n| self.operation(id, n)).collect();
        json!({"id":id,"peer":self.peer,"state":self.state,"delivered":delivered,"count":self.count,
            "everySeconds":self.every,"nextDue":self.active().then_some(self.due),
            "operationId":(self.delivered<self.count).then(||self.operation(id,self.delivered))})
    }
    fn aad(&self, id: &str) -> Result<aead::Aad<Vec<u8>>> {
        Ok(aead::Aad::from(serde_json::to_vec(&(
            id,
            &self.peer,
            &self.cwd,
            self.created,
            self.every,
            self.count,
        ))?))
    }
    fn open(&self, key: &aead::LessSafeKey, id: &str) -> Result<String> {
        let mut buf = b64_decode(&self.sealed)?;
        let bytes = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(self.nonce),
                self.aad(id)?,
                &mut buf,
            )
            .map_err(|_| anyhow::anyhow!("Unable to authenticate queued question"))?;
        Ok(std::str::from_utf8(bytes)?.to_owned())
    }
    fn accepted(&mut self, now: u64) {
        self.delivered += 1;
        if self.delivered == self.count {
            self.finish(State::Delivered);
        } else {
            // No catch-up bursts after sleep.
            self.state = State::Queued;
            self.due = now + self.every;
            self.retry = self.due;
        }
    }
}

fn key(s: &SharedDaemon) -> Result<aead::LessSafeKey> {
    let signer = s
        .transport
        .signer
        .as_ref()
        .context("Missing device identity")?;
    let prk =
        hkdf::Salt::new(hkdf::HKDF_SHA256, b"loop-core/outbox/v1").extract(&signer.to_bytes());
    let okm = prk
        .expand(&[b"question payload"], &aead::AES_256_GCM)
        .map_err(|_| anyhow::anyhow!("Cannot derive outbox key"))?;
    Ok(aead::LessSafeKey::new(okm.into()))
}

pub(crate) fn maintain(st: &mut NodeState) {
    let now = now_unix_secs();
    st.outbox.retain(|_, r| {
        if r.active() {
            if !st.peers.get(&r.peer).is_some_and(|p| p.can_dial_outbound()) {
                r.finish(State::Blocked);
            } else if now >= r.due + DAY {
                r.finish(State::Expired);
            }
        }
        now < r.due + 7 * DAY
    });
}

fn check_recipient(
    st: &NodeState,
    peer: &str,
    scope: Option<&crate::whitelist::ResolvedScope>,
) -> Result<()> {
    let p = st
        .peers
        .get(peer)
        .filter(|p| p.can_dial_outbound())
        .context("Use the paired recipient's full endpoint")?;
    ensure!(
        scope.is_none_or(|sc| crate::whitelist::scope_allows_device(
            sc, &p.name, peer, false, "@person"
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
                json!({"items":items})
            })
            .await),
        Action::Stop { id } => {
            s.store
                .update_runtime_if(|st| {
                    let r = st.outbox.get_mut(&id).context("Unknown outbox ID")?;
                    ensure!(r.active(), "Schedule already closed");
                    r.finish(State::Stopped);
                    Ok((true, r.report(&id)))
                })
                .await
        }
        Action::Queue {
            peer,
            id,
            cwd,
            text,
            every,
            count,
        } => {
            valid_id(&id)?;
            requests::validate_text(&text, 4096)?;
            ensure!(
                (count == 1 && every == 0)
                    || ((2..=30).contains(&count) && (3600..=7 * DAY).contains(&every)),
                "Use 2–30 occurrences at intervals of 3600–604800 seconds"
            );
            ensure!(
                Path::new(&cwd).is_absolute() && Path::new(&cwd).is_dir(),
                "Workspace unavailable"
            );
            let scope = crate::router::load_scope_for_cwd(Some(&cwd), false).await?;
            let key = key(s)?;
            s.store
                .update_runtime_if(|st| {
                    check_recipient(st, &peer, scope.as_ref())?;
                    if let Some(r) = st.outbox.get(&id) {
                        ensure!(
                            r.active()
                                && r.peer == peer
                                && r.cwd == cwd
                                && r.every == every
                                && r.count == count
                                && r.open(&key, &id)? == text,
                            "Outbox ID already used. Inspect loop outbox list"
                        );
                        return Ok((false, r.report(&id)));
                    }
                    ensure!(st.outbox.len() < 64, "Outbox full");
                    let now = now_unix_secs();
                    let mut r = Item {
                        peer,
                        cwd,
                        created: now,
                        due: now,
                        retry: now,
                        every,
                        count,
                        delivered: 0,
                        state: State::Queued,
                        nonce: random_bytes()?,
                        sealed: String::new(),
                    };
                    let mut data = text.into_bytes();
                    let nonce = aead::Nonce::assume_unique_for_key(r.nonce);
                    key.seal_in_place_append_tag(nonce, r.aad(&id)?, &mut data)
                        .map_err(|_| anyhow::anyhow!("Cannot protect queued question"))?;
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
    // Distinguish an unreadable or denying policy from a
    // transport failure before attempting discovery. Only the latter may retry.
    let Ok(scope) = crate::router::load_scope_for_cwd(Some(&r.cwd), false).await else {
        return Ok(State::Blocked);
    };
    if !s
        .store
        .read(|st| check_recipient(st, &r.peer, scope.as_ref()).is_ok())
        .await
    {
        return Ok(State::Blocked);
    }
    let Ok(text) = r.open(&key(s)?, id) else {
        return Ok(State::Blocked);
    };
    let remote = |query| requests::Action::Remote {
        peer: r.peer.clone(),
        cwd: r.cwd.clone(),
        query,
    };
    let offers = requests::local(s, remote(Query::List)).await?;
    if offers["acceptsRequests"] != true {
        return Ok(State::Blocked);
    }
    let ready = s
        .store
        .update_runtime_if(|st| {
            let Some(current) = st.outbox.get_mut(id) else {
                return Ok((false, false));
            };
            if !current.active() || current.nonce != r.nonce || now_unix_secs() >= current.due + DAY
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
        remote(Query::AskPerson {
            id: r.operation(id, r.delivered),
            text,
        }),
    )
    .await?;
    ensure!(
        result["person"] == true && result["ticket"].is_string(),
        "Unconfirmed delivery"
    );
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
                .any(|r| now >= r.due + 7 * DAY || r.active() && now >= r.due + DAY);
            let next = st
                .outbox
                .iter()
                .filter(|(_, r)| r.active() && now >= r.retry && now >= r.due)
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
            let now = now_unix_secs();
            match result {
                Ok(State::Delivered) => item.accepted(now),
                Ok(other) => item.finish(other),
                Err(_) => {
                    item.state = State::Queued;
                    item.retry = now + 30;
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
