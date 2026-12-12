// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
//! Interactive client. Reads only the local socket and the tail of the local daemon log.
mod demo;
mod view;

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode as K, KeyEventKind,
    KeyModifiers,
};
use loop_pipe::{
    client::{rpc_call, start_daemon_background},
    management::{preview, Action as Review, Agent},
    network,
    protocol::{
        DaemonData as Data, DaemonRequest as Req, LinkSample, PeerSummary, StatusReply,
        TargetSummary,
    },
    state::{HookRecord, PeerStatus},
};
use tokio::{io::AsyncWriteExt, process::Command, task::JoinHandle};

const DEVICES: &str = include_str!("supported-devices.txt");
const HELP: &str = "Loop · Native terminal dashboard

Usage: loop ui [options]  or  loop-ui [options]

  --demo                Read-only preview with sample devices
  --dir <path>          Loop data directory
  --no-relay            Disable relay when starting the daemon
  --supported-devices   Show supported platforms and exit
  --once                Print one plain-text dashboard snapshot
  --tab <name>          home, devices, tools, details, hooks, logs
                        Aliases: map, overview, peers, targets
  --interval <ms>       Refresh period (minimum 250, default 1000)
  --no-color            Turn off dashboard colors

1–3  Views    Enter  Check tools    T  Agent prompts    P  Approvals    ?  Help";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tab {
    Home,
    Devices,
    Tools,
    Hooks,
    Logs,
    Details,
}

impl Tab {
    const PRIMARY: [Self; 3] = [Self::Home, Self::Devices, Self::Tools];

    fn label(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Devices => "Devices",
            Self::Tools => "Tools",
            Self::Hooks => "Hooks",
            Self::Logs => "Logs",
            Self::Details => "Details",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "home" | "map" | "overview" => Some(Self::Home),
            "devices" | "peers" => Some(Self::Devices),
            "tools" | "targets" => Some(Self::Tools),
            "hooks" => Some(Self::Hooks),
            "logs" => Some(Self::Logs),
            "details" => Some(Self::Details),
            _ => None,
        }
    }

    fn selects_peer(self) -> bool {
        matches!(self, Self::Home | Self::Devices | Self::Details)
    }

    fn cycle(self, forward: bool) -> Self {
        let Some(index) = Self::PRIMARY.iter().position(|&tab| tab == self) else {
            return Self::Home;
        };
        let n = Self::PRIMARY.len();
        Self::PRIMARY[(index + if forward { 1 } else { n - 1 }) % n]
    }
}

const COMMANDS: &[(char, &str)] = &[
    ('1', "Home and connection map"),
    ('2', "Devices and permissions"),
    ('3', "Tools on this device"),
    ('4', "Process hooks"),
    ('5', "Daemon logs"),
    ('d', "Connection details and traffic"),
    ('P', "Review incoming requests"),
    ('T', "Your Loop · agent approval settings"),
    ('s', "Start Loop"),
    ('i', "Your Loop · add a device"),
    ('g', "Other Loop · connect without sharing tools"),
    ('p', "Your Loop · change automatic sharing"),
    ('J', "Join with a ticket"),
    ('m', "Connect an agent"),
    ('v', "Supported devices"),
    ('t', "Change theme"),
    ('r', "Refresh"),
    ('D', "Stop Loop"),
    ('?', "Keyboard shortcuts"),
    ('q', "Quit dashboard"),
];

#[derive(Default)]
struct Snapshot {
    agents: Vec<Agent>,
    network: Option<network::Status>,
    revision: Option<u64>,
    status: Option<StatusReply>,
    peers: Vec<PeerSummary>,
    targets: Vec<TargetSummary>,
    hooks: Vec<HookRecord>,
    links: Option<Vec<LinkSample>>,
    pending: Vec<serde_json::Value>,
}

async fn snapshot(dir: &Path) -> Result<Snapshot> {
    let Data::Status(status) = rpc_call(dir, &Req::Status).await? else {
        bail!("Invalid status reply")
    };
    let (peers, targets, hooks) = tokio::try_join!(
        rpc_call(dir, &Req::Peers { metrics: true }),
        rpc_call(dir, &Req::Targets),
        rpc_call(dir, &Req::HookList)
    )?;
    let (Data::Peers(mut peers), Data::Targets(targets), Data::Hooks(hooks)) =
        (peers, targets, hooks)
    else {
        bail!("Incompatible daemon reply")
    };
    // Older daemons still support the rest of the dashboard.
    let mut pending = match rpc_call(
        dir,
        &Req::Management {
            action: Review::Pending,
        },
    )
    .await
    {
        Ok(Data::Report { report }) => report["pending"].as_array().cloned().unwrap_or_default(),
        _ => vec![],
    };
    use loop_pipe::requests::{call, Action as Requests};
    if let Ok(report) = call(dir, Requests::Inbox).await {
        if let Some(ticket) = report["requests"]
            .as_array()
            .and_then(|rows| rows.iter().find(|r| r["status"] == "waiting"))
            .and_then(|r| r["ticket"].as_str())
        {
            if let Ok(request) = call(
                dir,
                Requests::Review {
                    ticket: ticket.into(),
                },
            )
            .await
            {
                if request["status"] == "waiting" {
                    pending.push(request);
                }
            }
        }
    }
    let agents = match rpc_call(
        dir,
        &Req::Management {
            action: Review::Agents,
        },
    )
    .await
    {
        Ok(Data::Report { mut report }) => {
            serde_json::from_value(report["agents"].take()).unwrap_or_default()
        }
        _ => vec![],
    };
    let network = match rpc_call(
        dir,
        &Req::Network {
            action: network::Action::Status,
        },
    )
    .await
    {
        Ok(Data::Network(status)) => Some(status),
        _ => None,
    };
    peers.peers.sort_by_key(|peer| peer.loop_side);
    Ok(Snapshot {
        agents,
        network,
        pending,
        status: Some(status),
        peers: peers.peers,
        revision: targets.state_revision,
        targets: targets.targets,
        hooks: hooks.hooks,
        links: peers.links,
    })
}

fn log_tail(path: &Path) -> Vec<String> {
    let Ok(mut file) = File::open(path.join("daemon.log")) else {
        return vec![];
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or_default();
    let mut bytes = Vec::new();
    if file
        .seek(SeekFrom::Start(len.saturating_sub(32768)))
        .is_err()
        || file.take(32768).read_to_end(&mut bytes).is_err()
    {
        return vec![];
    }
    String::from_utf8_lossy(&bytes)
        .lines()
        .rev()
        .take(200)
        .map(|line| {
            if line.contains("loop1_") || line.contains("loopnet1_") {
                "[private ticket hidden]".to_owned()
            } else {
                clean(line)
            }
        })
        .collect()
}

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

#[derive(Default)]
struct History {
    samples: Vec<[u64; 3]>,
    previous: Option<(Instant, Vec<LinkSample>)>,
}

impl History {
    fn record(&mut self, links: &[LinkSample], now: Instant) {
        let mut point = [0; 3];
        if let Some((then, old)) = &self.previous {
            let seconds = now.duration_since(*then).as_secs_f64().max(0.001);
            for link in links {
                if let Some(last) = old
                    .iter()
                    .find(|x| x.connection == link.connection && x.endpoint_id == link.endpoint_id)
                {
                    point[0] +=
                        (link.received.saturating_sub(last.received) as f64 / seconds) as u64;
                    point[1] += (link.sent.saturating_sub(last.sent) as f64 / seconds) as u64;
                }
            }
        }
        point[2] = links
            .iter()
            .filter_map(|l| l.rtt_us)
            .max()
            .unwrap_or_default();
        self.previous = Some((now, links.to_vec()));
        self.samples.push(point);
        if self.samples.len() > 120 {
            self.samples.remove(0);
        }
    }
}

fn can_check(peer: &PeerSummary) -> bool {
    // Mirrors PeerRecord::can_dial_outbound, independent of what we share.
    peer.outbound || peer.status == PeerStatus::Allowed
}

struct ToolCheck {
    endpoint: String,
    result: String,
    tools: Vec<String>,
    at: Instant,
}

impl ToolCheck {
    fn from_map(
        endpoint: String,
        device: &str,
        map: loop_pipe::protocol::MapReplyData,
    ) -> Result<Self> {
        // Targets have machine names rather than IDs. Reject ambiguous replies.
        let remote: Vec<_> = map
            .machines
            .iter()
            .filter(|m| m.location == "remote")
            .collect();
        let [machine] = remote.as_slice() else {
            bail!("Could not identify this device. Refresh and try again.")
        };
        if machine.device_id != device {
            bail!("The device changed. Refresh and try again.")
        }
        let mut tools = Vec::new();
        let result = match machine.availability.as_str() {
            _ if !machine.online => "Couldn’t reach this device".into(),
            "incompatible" => "Update Loop on both devices".into(),
            "pending" => "Waiting for their approval".into(),
            "online" => {
                tools = map
                    .targets
                    .into_iter()
                    .filter(|t| t.location == "remote" && t.machine == machine.name)
                    .map(|t| clean(&t.name))
                    .collect();
                match tools.as_slice() {
                    [] if map.scope.is_some() => "No tools in this folder".into(),
                    [] => "No tools shared with you".into(),
                    [name] => name.clone(),
                    names => format!("{} tools", names.len()),
                }
            }
            _ => "Access denied by this device".into(),
        };
        Ok(Self {
            endpoint,
            result,
            tools,
            at: Instant::now(),
        })
    }
}

enum Action {
    Trust {
        id: String,
        trusted: bool,
        approval: Option<String>,
    },
    Check(String, String),
    Start,
    Stop,
    InviteGuest,
    InviteDevice {
        name: String,
        create: bool,
    },
    Personal(bool),
    Remove(String),
    Join(String),
    Allow(String, String, bool, u64),
    Revoke(String),
    Decide(String, bool),
    Request(loop_pipe::requests::Action),
}

// The review text is escaped ASCII. Page it so even the minimum terminal
// can show the whole payload before the approval key becomes active.
const REVIEW_WIDTH: usize = 34;
const REVIEW_PAGE: usize = REVIEW_WIDTH * 5;
enum Overlay {
    Agents(Option<String>),
    GrantTarget {
        peer: String,
        label: String,
        choices: Vec<String>,
        index: usize,
    },
    Review {
        id: String,
        text: String,
        page: usize,
        agent: Option<Agent>,
    },
    Reply {
        ticket: String,
        text: String,
        review_page: Option<usize>,
    },
    Tools(Vec<String>, usize),
    Help,
    Setup,
    Support,
    Palette(String, usize),
    DeviceName(String),
    Join(String),
    Invite {
        ticket: String,
        visible: bool,
        offset: usize,
    },
    Confirm(String, Action),
}

fn request_overlay(item: &serde_json::Value) -> Option<Overlay> {
    let ticket = item["ticket"].as_str()?;
    if item["open"] == true {
        return Some(Overlay::Review {
            id: format!("open/{ticket}"),
            text: review_ascii(&format!(
                "From {}. Open request. Input {}",
                item["peer"], item["input"]
            )),
            agent: None,
            page: 0,
        });
    }
    let (kind, terms) = if item["execute"] == true {
        ("run","Run once uses the exact input below. Run + share also allows 9 more calls with new input within 1 hour.")
    } else {
        (
            "access",
            "Share permits 10 future calls with new input within 1 hour. No call runs now.",
        )
    };
    let text = format!(
        "{} for {}. {terms} Input {}. Action {}",
        item["target"], item["peer"], item["input"], item["action"]
    );
    Some(Overlay::Review {
        id: format!("{kind}/{ticket}"),
        text: review_ascii(&text),
        agent: None,
        page: 0,
    })
}

fn review_ascii(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii_graphic() || c == ' ' {
            safe.push(c);
        } else {
            safe.extend(c.escape_unicode());
        }
    }
    safe
}

fn reply_preview(text: &str) -> String {
    review_ascii(&serde_json::Value::String(text.to_owned()).to_string())
}

async fn perform(dir: PathBuf, action: Action, no_relay: bool) -> Result<OverlayResult> {
    let removing = matches!(action, Action::Remove(_));
    let request = match action {
        Action::Check(endpoint, device) => {
            let request = Req::Map {
                query: None,
                peer: Some(endpoint.clone()),
                cwd: super::current_cwd_string(),
                no_scope: false,
            };
            let Data::Map(map) = rpc_call(&dir, &request).await? else {
                bail!("Unexpected reply while checking tools")
            };
            return Ok(OverlayResult::Checked(ToolCheck::from_map(
                endpoint, &device, map,
            )?));
        }
        Action::Start | Action::Join(_) => {
            start_daemon_background(&dir, None, super::env_relay_url().as_deref(), no_relay)
                .await?;
            let Action::Join(ticket) = action else {
                return Ok(OverlayResult::Message("Loop is running".into()));
            };
            if ticket.starts_with("loopnet1_") {
                Req::Network {
                    action: network::Action::Join { ticket },
                }
            } else {
                Req::Join { ticket, name: None }
            }
        }
        Action::Trust {
            id,
            trusted,
            approval,
        } => Req::Management {
            action: Review::Trust {
                id,
                trusted,
                approval,
            },
        },
        Action::Request(action) => Req::Requests { action },
        Action::Decide(id, allow) => Req::Management {
            action: Review::Decide { id, allow },
        },
        Action::Stop => Req::Shutdown,
        Action::InviteDevice { name, create } => {
            if create {
                rpc_call(
                    &dir,
                    &Req::Network {
                        action: network::Action::Create,
                    },
                )
                .await?;
            }
            Req::Network {
                action: network::Action::Invite {
                    name,
                    directory: false,
                },
            }
        }
        Action::Personal(enable) => Req::Network {
            action: if enable {
                network::Action::Personal
            } else {
                network::Action::Share { targets: vec![] }
            },
        },
        Action::Remove(peer) => Req::Network {
            action: network::Action::Remove { peer },
        },
        Action::InviteGuest => Req::Invite {
            ttl_hours: 1,
            max_uses: 1,
            auto_allow: false,
        },
        Action::Allow(peer, name, limited, revision) => Req::Allow {
            reviewed_epoch: Some(revision),
            delegatable: false,
            keep: false,
            ttl_secs: limited.then_some(600),
            max_uses: limited.then_some(10),
            approval_required: false,
            peer,
            only: Some(vec![name]),
            all: false,
        },
        Action::Revoke(peer) => Req::Revoke { peer },
    };
    let msg = match rpc_call(&dir, &request).await? {
        Data::Invite(inv) => return Ok(OverlayResult::Ticket(inv.ticket)),
        Data::Join(j) => format!(
            "Joined {} · host approval {}",
            j.host_name, j.host_approval_status
        ),
        Data::Network(_) if removing => "Device removed from your Loop".into(),
        Data::Network(n) if n.personal => "Your Loop · automatic sharing enabled".into(),
        Data::Network(_) => "Your Loop · manual sharing".into(),
        Data::Report { report } if report["trusted"] == true => {
            "Agent trusted for this session · T to change".into()
        }
        Data::Report { report } if report["trusted"] == false => {
            "Review restored for this agent".into()
        }
        Data::Report { report } => format!(
            "Request {}",
            report["status"].as_str().unwrap_or("reviewed")
        ),
        Data::Shutdown(_) => "Loop stopped".into(),
        Data::Allow(_) => "Tool access updated".into(),
        Data::Revoke(_) => "Access revoked".into(),
        _ => bail!("Unexpected daemon reply"),
    };
    Ok(OverlayResult::Message(msg))
}

enum OverlayResult {
    Checked(ToolCheck),
    Ticket(String),
    Message(String),
}

async fn copy_ticket(ticket: &str) -> Result<()> {
    let (program, args): (&str, &[&str]) = if cfg!(target_os = "macos") {
        ("pbcopy", &[])
    } else if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        ("wl-copy", &[])
    } else {
        ("xclip", &["-selection", "clipboard"])
    };
    let mut child = Command::new(program)
        .args(args)
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("Cannot start {program}"))?;
    child
        .stdin
        .take()
        .context("Clipboard unavailable")?
        .write_all(ticket.as_bytes())
        .await?;
    if !child.wait().await?.success() {
        bail!("Clipboard unavailable")
    }
    Ok(())
}

struct App {
    demo: bool,
    dir: PathBuf,
    no_relay: bool,
    tab: Tab,
    selected: usize,
    theme: usize,
    data: Snapshot,
    checked: Option<ToolCheck>,
    history: History,
    logs: Vec<String>,
    overlay: Option<Overlay>,
    notice: Option<(String, Instant)>,
    job: Option<JoinHandle<Result<OverlayResult>>>,
    refreshed: Option<Instant>,
    interval: Duration,
    frame: usize,
    offline_reason: Option<String>,
}

fn matches(query: &str) -> Vec<(char, &'static str)> {
    let query = query.to_lowercase();
    COMMANDS
        .iter()
        .copied()
        .filter(|(_, s)| s.to_lowercase().contains(&query))
        .collect()
}

impl App {
    fn new(dir: PathBuf, no_relay: bool) -> Self {
        Self {
            demo: false,
            dir,
            no_relay,
            tab: Tab::Home,
            selected: 0,
            theme: 0,
            data: Snapshot::default(),
            checked: None,
            history: History::default(),
            logs: vec![],
            overlay: None,
            notice: None,
            job: None,
            refreshed: None,
            interval: Duration::from_secs(1),
            frame: 0,
            offline_reason: None,
        }
    }

    fn count(&self) -> usize {
        match self.tab {
            Tab::Tools => self.data.targets.len(),
            Tab::Hooks => self.data.hooks.len(),
            Tab::Logs => self.logs.len(),
            Tab::Home | Tab::Devices | Tab::Details => self.data.peers.len(),
        }
    }

    fn note(&mut self, text: impl Into<String>) {
        self.notice = Some((clean(&text.into()), Instant::now()));
    }

    async fn refresh(&mut self) {
        if self.demo {
            demo::advance(self, 120 + self.frame / 8);
            self.refreshed = Some(Instant::now());
            return;
        }
        let fetched = tokio::time::timeout(Duration::from_millis(800), snapshot(&self.dir)).await;
        self.offline_reason = None;
        match fetched {
            Ok(Ok(data)) => {
                if self.tab.selects_peer() {
                    if let Some(old) = self.data.peers.get(self.selected) {
                        if let Some(index) = data
                            .peers
                            .iter()
                            .position(|p| p.endpoint_id == old.endpoint_id)
                        {
                            self.selected = index;
                        }
                    }
                }
                if let Some(links) = &data.links {
                    self.history.record(links, Instant::now());
                } else {
                    self.history = History::default();
                }
                self.data = data;
            }
            other => {
                self.offline_reason = match other {
                    Ok(Err(e))
                        if !e.downcast_ref::<std::io::Error>().is_some_and(|e| {
                            matches!(
                                e.kind(),
                                std::io::ErrorKind::NotFound
                                    | std::io::ErrorKind::ConnectionRefused
                            )
                        }) =>
                    {
                        Some(clean(&format!("{e:#}")))
                    }
                    Err(_) => Some("Daemon did not respond within 800 ms".into()),
                    _ => None,
                };
                self.history = History::default();
                self.data = Snapshot::default();
                self.checked = None;
            }
        }
        if self.tab == Tab::Logs && !self.demo {
            self.logs = log_tail(&self.dir);
        }
        self.selected = self.selected.min(self.count().saturating_sub(1));
        self.refreshed = Some(Instant::now());
    }

    fn launch(&mut self, action: Action) {
        if self.job.is_some() {
            return;
        }
        let dir = self.dir.clone();
        let no_relay = self.no_relay;
        self.notice = None;
        self.job = Some(tokio::spawn(async move {
            tokio::time::timeout(Duration::from_secs(40), perform(dir, action, no_relay))
                .await
                .context("Request timed out. Check status before retrying.")?
        }));
    }

    async fn tick(&mut self) {
        self.frame = self.frame.wrapping_add(1);
        if self.job.as_ref().is_some_and(|job| job.is_finished()) {
            let job = self.job.take().unwrap();
            match job.await.context("Dashboard task failed").and_then(|r| r) {
                Ok(OverlayResult::Checked(check)) => self.checked = Some(check),
                Ok(OverlayResult::Ticket(t)) => {
                    self.overlay = Some(Overlay::Invite {
                        ticket: t,
                        visible: false,
                        offset: 0,
                    })
                }
                Ok(OverlayResult::Message(msg)) => self.note(msg),
                Err(e) => self.note(format!("{e:#}")),
            }
            self.refreshed = None;
        }
        if self.refreshed.is_none_or(|t| t.elapsed() >= self.interval) {
            self.refresh().await;
        }
        if self
            .notice
            .as_ref()
            .is_some_and(|(_, t)| t.elapsed() > Duration::from_secs(6))
        {
            self.notice = None;
        }
    }

    fn check_for(&self, peer: &PeerSummary) -> Option<&ToolCheck> {
        self.checked.as_ref().filter(|check| {
            can_check(peer)
                && check.endpoint == peer.endpoint_id
                && check.at.elapsed() < Duration::from_secs(60)
        })
    }

    fn check_tools(&mut self) {
        let Some(peer) = self.data.peers.get(self.selected) else {
            return;
        };
        if !can_check(peer) {
            return;
        }
        self.checked = None;
        if self.demo {
            self.checked = Some(ToolCheck {
                endpoint: peer.endpoint_id.clone(),
                result: "Sample build".into(),
                tools: vec!["Sample build".into()],
                at: Instant::now(),
            });
        } else {
            self.launch(Action::Check(
                peer.endpoint_id.clone(),
                peer.device_id.clone(),
            ));
        }
    }

    fn switch(&mut self, tab: Tab) {
        if !self.tab.selects_peer() || !tab.selects_peer() {
            self.selected = 0;
        }
        self.tab = tab;
        if tab == Tab::Logs && !self.demo {
            self.logs = log_tail(&self.dir);
        }
    }

    fn agent_index(&self, selected: &Option<String>) -> usize {
        self.data
            .agents
            .iter()
            .position(|a| Some(&a.id) == selected.as_ref())
            .unwrap_or(0)
    }

    fn confirm_trust(&mut self, agent: &Agent, approval: Option<String>) {
        let label = format!("{:.18} · {:.8}", agent.label, agent.id);
        let prompt = if agent.trusted && agent.trusted_at_launch {
            format!("Restore review for {label}? The --trusted launch flag restores trust after reconnect or daemon restart.")
        } else if agent.trusted {
            format!("Restore review for {label}? Future local changes will need approval.")
        } else {
            let change = if approval.is_some() {
                "Approve this request and trust"
            } else {
                "Trust"
            };
            format!("{change} {label}? This session can run programs and grant access without asking again. T restores review.")
        };
        self.overlay = Some(Overlay::Confirm(
            prompt,
            Action::Trust {
                id: agent.id.clone(),
                trusted: !agent.trusted,
                approval,
            },
        ));
    }

    fn command(&mut self, c: char) -> bool {
        if self.demo
            && matches!(
                c,
                'P' | 'T' | 'A' | 'S' | 'H' | 'J' | 's' | 'D' | 'a' | 'x' | 'i' | 'g' | 'p'
            )
        {
            self.note("Read-only demo. Run loop to manage real devices.");
            return false;
        }
        let online = self.data.status.is_some();
        match c {
            'q' => return true,
            '1' | '6' => self.switch(Tab::Home),
            '2' => self.switch(Tab::Devices),
            '3' => self.switch(Tab::Tools),
            '4' => self.switch(Tab::Hooks),
            '5' => self.switch(Tab::Logs),
            'd' => self.switch(if self.tab == Tab::Details {
                Tab::Home
            } else {
                Tab::Details
            }),
            'l' if self.tab == Tab::Home => {
                if let Some(check) = self
                    .data
                    .peers
                    .get(self.selected)
                    .and_then(|p| self.check_for(p))
                {
                    if !check.tools.is_empty() {
                        self.overlay = Some(Overlay::Tools(check.tools.clone(), 0));
                    }
                }
            }
            'T' if online => self.overlay = Some(Overlay::Agents(self.data.agents.first().map(|a| a.id.clone()))),
            'T' => self.note("Start Loop first with s"),
            'P' => {
                if let Some(item) = self.data.pending.first() {
                    if let Some(review) = request_overlay(item) {
                        self.overlay = Some(review);
                        return false;
                    }
                    let agent = self.data.agents.iter()
                        .find(|a| !a.trusted && item["agentId"] == a.id).cloned();
                    let mut text = preview(item);
                    if let Some(a) = &agent {
                        text = format!("{} [{:.8}]  {text}",a.label,a.id);
                    }
                    self.overlay = Some(Overlay::Review {
                        id: item["approvalId"].as_str().unwrap_or_default().to_string(),
                        text,
                        agent,
                        page: 0,
                    });
                } else {
                    self.note("No pending requests");
                }
            }
            '?' => self.overlay = Some(Overlay::Help),
            'm' => self.overlay=Some(Overlay::Setup),
            'e' if !online && !self.demo => {
                *self=Self::new(self.dir.clone(),self.no_relay);
                self.demo=true;
                demo::populate(self);
            }
            'v' => self.overlay = Some(Overlay::Support),
            ':' | '/' => self.overlay = Some(Overlay::Palette(String::new(), 0)),
            'r' => self.refreshed = None,
            't' => {
                self.theme = (self.theme + 1) % view::THEMES.len();
                self.note(view::THEMES[self.theme].name);
            }
            's' if !online => self.launch(Action::Start),
            's' => self.note("Loop is already running"),
            'J' => self.overlay = Some(Overlay::Join(String::new())),
            'g' if online => self.launch(Action::InviteGuest),
            'i' if online => {
                if self.data.network.as_ref().is_some_and(|n| self.data.status.as_ref().is_some_and(|s| s.device_id != n.owner)) {
                    self.note("Invite your own devices from the network owner");
                } else {
                    self.overlay = Some(Overlay::DeviceName(String::new()));
                }
            }
            'p' if online => match &self.data.network {
                Some(n) if n.personal => self.overlay = Some(Overlay::Confirm(
                    "Stop automatic sharing here and remove network grants? Individual grants stay active. Pending network invites expire.".into(),
                    Action::Personal(false),
                )),
                Some(_) => self.overlay = Some(Overlay::Confirm(
                    "Share current and future eligible tools with all network devices? Individual overrides stay separate. Pending network invites expire.".into(),
                    Action::Personal(true),
                )),
                None => self.note("Press i to add your first device"),
            },
            'D' if online => {
                self.overlay = Some(Overlay::Confirm(
                    "Stop Loop and disconnect all active peers?".into(),
                    Action::Stop,
                ))
            }
            'a' | 'x' if self.tab == Tab::Devices && online => {
                if let Some(p) = self.data.peers.get(self.selected) {
                    let peer = format!("{} ({})", clean(&p.name), p.device_id);
                    let id = p.endpoint_id.clone();
                    if c == 'a' {
                        let choices: Vec<_> = self
                            .data
                            .targets
                            .iter()
                            .filter(|t| {
                                t.kind != "shell"
                                    && loop_pipe::state::validate_target_name(&t.name)
                                        .is_ok_and(|name| name == t.name)
                            })
                            .map(|t| t.name.clone())
                            .collect();
                        if choices.is_empty() {
                            self.switch(Tab::Tools);
                            self.note("Add a shareable tool here first.");
                        } else {
                            self.overlay = Some(Overlay::GrantTarget {
                                peer: id,
                                label: peer,
                                choices,
                                index: 0,
                            });
                        }
                    } else if self.data.network.as_ref().is_some_and(|n|
                        self.data.status.as_ref().is_some_and(|s| s.device_id == n.owner)
                        && n.members.contains_key(&p.device_id)) {
                        self.overlay = Some(Overlay::Confirm(
                            format!("Remove {peer} from your Loop and revoke access across the network?"),
                            Action::Remove(id),
                        ));
                    } else {
                        self.overlay = Some(Overlay::Confirm(
                            format!("Revoke {peer} and disconnect it immediately?"),
                            Action::Revoke(id),
                        ));
                    }
                }
            }
            'i' | 'g' | 'p' | 'D' => self.note("Start Loop first with s"),
            _ => {}
        }
        false
    }

    fn input(&mut self, ev: Event) -> bool {
        if let Event::Paste(text) = ev {
            if let Some(Overlay::Join(s)) = &mut self.overlay {
                s.extend(text.trim().chars().take(16384usize.saturating_sub(s.len())));
            } else if let Some(Overlay::Reply {
                text: draft,
                review_page: None,
                ..
            }) = &mut self.overlay
            {
                if draft.len() + text.len() <= 16384
                    && !text
                        .chars()
                        .any(|c| c.is_control() && !matches!(c, '\n' | '\t' | '\r'))
                {
                    draft.push_str(&text);
                } else {
                    self.note("Paste plain text up to 16384 bytes");
                }
            }
            return false;
        }
        let Event::Key(key) = ev else { return false };
        if key.kind == KeyEventKind::Release {
            return false;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && key.code == K::Char('c') {
            return true;
        }
        if self.job.is_some() {
            if key.code == K::Esc {
                self.overlay = None;
            }
            return key.code == K::Char('q');
        }
        if let Some(mut overlay) = self.overlay.take() {
            if key.code == K::Esc {
                return false;
            }
            match &mut overlay {
                Overlay::Agents(selected) => {
                    let index = self.agent_index(selected);
                    if let Some(agent) = self.data.agents.get(index) {
                        match key.code {
                            K::Up | K::Down => {
                                let next = if key.code == K::Up {
                                    index.saturating_sub(1)
                                } else {
                                    (index + 1).min(self.data.agents.len() - 1)
                                };
                                *selected = Some(self.data.agents[next].id.clone());
                            }
                            K::Enter | K::Char('t' | 'T') => {
                                let agent = agent.clone();
                                self.confirm_trust(&agent, None);
                                return false;
                            }
                            _ => {}
                        }
                    }
                }
                Overlay::Tools(tools, idx) => match key.code {
                    K::Up => *idx = idx.saturating_sub(1),
                    K::Down => *idx = (*idx + 1).min(tools.len().saturating_sub(1)),
                    _ => {}
                },
                Overlay::Palette(s, idx) => match key.code {
                    K::Char(c) if s.len() < 80 => {
                        s.push(c);
                        *idx = 0;
                    }
                    K::Backspace => {
                        s.pop();
                        *idx = 0;
                    }
                    K::Down => *idx = (*idx + 1).min(matches(s).len().saturating_sub(1)),
                    K::Up => *idx = idx.saturating_sub(1),
                    K::Enter => return matches(s).get(*idx).is_some_and(|(c, _)| self.command(*c)),
                    _ => {}
                },
                Overlay::GrantTarget {
                    peer,
                    label,
                    choices,
                    index,
                } => match key.code {
                    K::Up => *index = index.saturating_sub(1),
                    K::Down => *index = (*index + 1).min(choices.len().saturating_sub(1)),
                    K::Enter | K::Char('p') => {
                        if let Some(name) = choices.get(*index) {
                            let Some(revision) = self.data.revision else {
                                self.note("Update the daemon before sharing from the dashboard.");
                                return false;
                            };
                            let Some(target) = self.data.targets.iter().find(|t| t.name == *name)
                            else {
                                self.note("Tool changed. Review again.");
                                return false;
                            };
                            let limited =
                                key.code == K::Enter && target.kind == "cmd" && !target.allow_args;
                            let detail = if limited {
                                "Shared action · 10 calls in 10 min. Check what the provider accepts on stdin."
                            } else {
                                match target.kind.as_str() {
                                    "tcp" | "unix" => {
                                        "Share the full service tunnel. Unlimited until revoked."
                                    }
                                    "pipe" => {
                                        "Share the entire pipe session. Unlimited until revoked."
                                    }
                                    "cmd" => "Allow command access. Unlimited until revoked.",
                                    _ => return false,
                                }
                            };
                            let prompt = format!("{detail} Give {label} only {name}? Replaces current access and network defaults.");
                            self.overlay = Some(Overlay::Confirm(
                                prompt,
                                Action::Allow(peer.clone(), name.clone(), limited, revision),
                            ));
                            return false;
                        }
                    }
                    _ => {}
                },
                Overlay::DeviceName(name) => match key.code {
                    K::Char(c)
                        if name.len() < 48 && (c.is_ascii_alphanumeric() || "-_.".contains(c)) =>
                    {
                        name.push(c.to_ascii_lowercase())
                    }
                    K::Backspace => {
                        name.pop();
                    }
                    K::Enter => {
                        if !name.is_empty()
                            && *name == loop_pipe::state::sanitize_peer_name(name, "")
                        {
                            self.launch(Action::InviteDevice {
                                name: name.clone(),
                                create: self.data.network.is_none(),
                            });
                            return false;
                        }
                        self.note("Enter a valid device name");
                    }
                    _ => {}
                },
                Overlay::Join(s) => match key.code {
                    K::Char(c) if s.len() < 16384 => s.push(c),
                    K::Backspace => {
                        s.pop();
                    }
                    K::Enter => {
                        if let Some(ticket) = s
                            .split_whitespace()
                            .map(loop_pipe::network::invite_ticket)
                            .find(|t| t.starts_with("loop1_") || t.starts_with("loopnet1_"))
                        {
                            self.launch(Action::Join(ticket.into()));
                            return false;
                        }
                        self.note("Paste a Loop ticket or join command");
                    }
                    _ => {}
                },
                Overlay::Invite {
                    ticket,
                    visible,
                    offset,
                } => match key.code {
                    K::Char('c') => {
                        let text = ticket.clone();
                        self.job = Some(tokio::spawn(async move {
                            tokio::time::timeout(Duration::from_secs(3), copy_ticket(&text))
                                .await
                                .context("Clipboard timed out")??;
                            Ok(OverlayResult::Message("Private ticket copied".into()))
                        }));
                    }
                    K::Char('v') => {
                        *visible = !*visible;
                        *offset = 0;
                    }
                    K::Up => *offset = offset.saturating_sub(1),
                    K::Down if *visible => {
                        *offset = offset.saturating_add(1).min(ticket.len() / 36)
                    }
                    K::Char('q') | K::Enter => return false,
                    _ => {}
                },
                Overlay::Reply {
                    ticket,
                    text,
                    review_page,
                } => {
                    if let Some(page) = review_page {
                        let last = reply_preview(text).len().saturating_sub(1) / REVIEW_PAGE;
                        match key.code {
                            K::Right | K::Down => *page = (*page + 1).min(last),
                            K::Left | K::Up => *page = page.saturating_sub(1),
                            K::Char('e') => *review_page = None,
                            K::Char('y') if *page == last => {
                                self.launch(Action::Request(
                                    loop_pipe::requests::Action::Fulfill {
                                        ticket: ticket.clone(),
                                        fulfillment: loop_pipe::requests::Fulfillment::Text {
                                            text: text.clone(),
                                            source: None,
                                        },
                                    },
                                ));
                                return false;
                            }
                            _ => {}
                        }
                    } else {
                        match key.code {
                            K::Char(c)
                                if !ctrl
                                    && !c.is_control()
                                    && text.len() + c.len_utf8() <= 16384 =>
                            {
                                text.push(c)
                            }
                            K::Backspace => {
                                text.pop();
                            }
                            K::Enter if !text.trim().is_empty() => *review_page = Some(0),
                            _ => {}
                        }
                    }
                }
                Overlay::Review {
                    id,
                    text,
                    page,
                    agent,
                } => {
                    let last = text.len().saturating_sub(1) / REVIEW_PAGE;
                    match key.code {
                        K::Right | K::Down => *page = (*page + 1).min(last),
                        K::Left | K::Up => *page = page.saturating_sub(1),
                        K::Char(k @ ('y' | 's' | 'n' | 'r')) if id.contains('/') => {
                            use loop_pipe::requests::{Action as R, Fulfillment, Limit};
                            let (kind, ticket) = id.split_once('/').unwrap();
                            let ticket = ticket.to_string();
                            let action = match k {
                                'n' => R::Decline { ticket },
                                'r' if *page == last && kind == "open" => {
                                    self.overlay = Some(Overlay::Reply {
                                        ticket,
                                        text: String::new(),
                                        review_page: None,
                                    });
                                    return false;
                                }
                                'y' if *page == last && kind == "run" => R::Fulfill {
                                    ticket,
                                    fulfillment: Fulfillment::ApproveTarget { limit: None },
                                },
                                's' if *page == last && matches!(kind, "run" | "access") => {
                                    R::Fulfill {
                                        ticket,
                                        fulfillment: Fulfillment::ApproveTarget {
                                            limit: Some(Limit {
                                                uses: 10,
                                                seconds: 3600,
                                            }),
                                        },
                                    }
                                }
                                _ => {
                                    self.overlay = Some(overlay);
                                    return false;
                                }
                            };
                            self.launch(Action::Request(action));
                            return false;
                        }
                        K::Char('y') if *page == last => {
                            self.launch(Action::Decide(id.clone(), true));
                            return false;
                        }
                        K::Char('t' | 'T') if *page == last => {
                            if let Some(agent) = agent {
                                self.confirm_trust(agent, Some(id.clone()));
                                return false;
                            }
                        }
                        K::Char('n') => {
                            self.launch(Action::Decide(id.clone(), false));
                            return false;
                        }
                        _ => {}
                    }
                }
                Overlay::Confirm(_, _) => {
                    if key.code == K::Char('y') {
                        if let Overlay::Confirm(_, action) = overlay {
                            self.launch(action);
                        }
                    }
                    return false;
                }
                _ => return false,
            }
            self.overlay = Some(overlay);
            return false;
        }
        match key.code {
            K::Char('k') if ctrl => return self.command(':'),
            K::Tab | K::BackTab => self.switch(self.tab.cycle(key.code == K::Tab)),
            K::Esc => self.switch(Tab::Home),
            K::Down | K::Char('j') => {
                self.selected = (self.selected + 1).min(self.count().saturating_sub(1))
            }
            K::Up | K::Char('k') => self.selected = self.selected.saturating_sub(1),
            K::Enter if self.data.status.is_none() => return self.command('s'),
            K::Enter
                if matches!(self.tab, Tab::Home | Tab::Devices) && self.data.peers.is_empty() =>
            {
                return self.command('i')
            }
            K::Enter if self.tab == Tab::Devices => self.switch(Tab::Home),
            K::Enter if self.tab == Tab::Home => self.check_tools(),
            K::Char(c) => return self.command(c),
            _ => {}
        }
        false
    }
}

async fn print_snapshot(app: &mut App) -> Result<()> {
    use std::io::{ErrorKind, Write};
    // Use the same layout as the interactive view without touching terminal modes.
    app.refresh().await;
    let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(108, 30))?;
    terminal.draw(|frame| view::render(frame, app))?;
    let buffer = terminal.backend().buffer();
    let mut output = std::io::stdout().lock();
    for row in buffer.content.chunks(buffer.area.width as usize) {
        let text: String = row.iter().map(|cell| cell.symbol()).collect();
        if let Err(err) = writeln!(output, "{}", text.trim_end()) {
            if err.kind() == ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(err.into());
        }
    }
    Ok(())
}

pub async fn run(dir: PathBuf, args: &[String], interactive: bool) -> Result<i32> {
    let mut app = App::new(dir, false);
    let mut once = false;
    let mut plain = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let (key, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
        let mut value = || {
            inline
                .or_else(|| args.next().map(String::as_str))
                .with_context(|| format!("{key} requires a value"))
        };
        match key {
            "--tab" => {
                app.tab =
                    Tab::parse(value()?).context("Unknown dashboard tab. Run loop ui --help.")?;
            }
            "--interval" => {
                app.interval = Duration::from_millis(
                    value()?
                        .parse::<u64>()
                        .context("Invalid refresh interval")?
                        .max(250),
                )
            }
            _ if inline.is_some() => bail!("Unexpected dashboard option: {key}"),
            "-h" | "--help" => {
                println!("{HELP}");
                return Ok(0);
            }
            "--supported-devices" => {
                let system = match std::env::consts::OS {
                    "macos" => "macOS",
                    "linux" if std::env::var_os("TERMUX_VERSION").is_some() => "Android (Termux)",
                    "linux" => "Linux",
                    other => other,
                };
                let arch = match std::env::consts::ARCH {
                    "x86_64" => "x64",
                    "aarch64" => "arm64",
                    other => other,
                };
                print!(
                    "Loop · Supported devices\nThis terminal uses {system} ({arch})\n\n{DEVICES}"
                );
                return Ok(0);
            }
            "--demo" => app.demo = true,
            "--no-relay" => app.no_relay = true,
            "--once" => once = true,
            "--no-color" => plain = true,
            "--no-mouse" => {} // Native input already leaves terminal mouse selection enabled.
            _ => bail!("Unknown dashboard option: {key}. Run loop ui --help."),
        }
    }
    if app.demo {
        demo::populate(&mut app);
    }
    if once {
        print_snapshot(&mut app).await?;
        return Ok(0);
    }
    if !interactive {
        bail!("Use loop ui in a terminal or pass --once for plain text.");
    }
    let mut terminal = ratatui::try_init()?;
    let result: Result<i32> = async {
        crossterm::execute!(std::io::stdout(), EnableBracketedPaste)?;
        loop {
            app.tick().await;
            terminal.draw(|f| {
                view::render(f, &app);
                if plain {
                    for cell in &mut f.buffer_mut().content {
                        cell.fg = ratatui::style::Color::Reset;
                        cell.bg = ratatui::style::Color::Reset;
                    }
                }
            })?;
            let ev = tokio::task::spawn_blocking(|| -> std::io::Result<Option<Event>> {
                if event::poll(Duration::from_millis(125))? {
                    Ok(Some(event::read()?))
                } else {
                    Ok(None)
                }
            })
            .await??;
            if let Some(ev) = ev {
                if app.input(ev) {
                    break Ok(0);
                }
            }
        }
    }
    .await;
    let _ = crossterm::execute!(std::io::stdout(), DisableBracketedPaste);
    ratatui::restore();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};

    fn preview() -> App {
        let mut app = App::new(PathBuf::new(), true);
        app.demo = true;
        demo::populate(&mut app);
        app
    }

    fn screen(app: &App, w: u16, h: u16) -> String {
        let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
        term.draw(|frame| view::render(frame, app)).unwrap();
        term.backend()
            .buffer()
            .content
            .chunks(w as usize)
            .map(|row| row.iter().map(|c| c.symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn press(app: &mut App, key: K) {
        assert!(!app.input(Event::Key(crossterm::event::KeyEvent::new(
            key,
            KeyModifiers::NONE
        ))));
    }

    const ALL_TABS: [Tab; 6] = [
        Tab::Home,
        Tab::Devices,
        Tab::Tools,
        Tab::Hooks,
        Tab::Logs,
        Tab::Details,
    ];

    #[test]
    fn dashboard_tab_names_and_shortcuts() {
        let mut app = preview();
        for (key, tab) in ['1', '2', '3', '4', '5', 'd'].into_iter().zip(ALL_TABS) {
            press(&mut app, K::Char(key));
            assert_eq!(app.tab, tab);
            assert_eq!(Tab::parse(tab.label()), Some(tab));
        }
        press(&mut app, K::Char('6'));
        assert_eq!(app.tab, Tab::Home);
        press(&mut app, K::Char('4'));
        press(&mut app, K::BackTab);
        assert_eq!(app.tab, Tab::Home);
        assert_eq!(Tab::parse("MAP"), Some(Tab::Home));
        assert_eq!(Tab::parse("overview"), Some(Tab::Home));
        assert_eq!(Tab::parse("peers"), Some(Tab::Devices));
        assert_eq!(Tab::parse("targets"), Some(Tab::Tools));
        assert_eq!(Tab::parse("unknown"), None);
    }

    #[test]
    fn agent_trust_has_a_separate_confirmation_and_never_applies_to_remote_reviews() {
        let mut app = preview();
        app.demo = false;
        let agent = Agent {
            id: "12345678".repeat(8),
            label: "local-client".into(),
            pid: 1234,
            cwd: "/tmp/workspace".into(),
            trusted_at_launch: false,
            trusted: false,
        };
        app.data.agents.push(agent.clone());
        press(&mut app, K::Char('T'));
        for (w, h) in [(48, 14), (104, 30)] {
            let text = screen(&app, w, h);
            assert!(
                text.contains("Trust this agent") && text.contains("12345678"),
                "{text}"
            );
        }
        press(&mut app, K::Enter);
        assert!(matches!(
            &app.overlay,
            Some(Overlay::Confirm(
                _,
                Action::Trust {
                    trusted: true,
                    approval: None,
                    ..
                }
            ))
        ));
        press(&mut app, K::Esc);
        assert!(app.job.is_none());
        app.data
            .pending
            .push(serde_json::json!({"approvalId":"remote","target":"tool","arguments":{}}));
        press(&mut app, K::Char('P'));
        press(&mut app, K::Char('T'));
        assert!(matches!(
            &app.overlay,
            Some(Overlay::Review { agent: None, .. })
        ));
        press(&mut app, K::Esc);
        app.data.pending[0] = serde_json::json!({"approvalId":"local","target":"loop/network.create","agentId":agent.id,
            "arguments":{"large":"a".repeat(300)}});
        press(&mut app, K::Char('P'));
        press(&mut app, K::Char('T'));
        assert!(matches!(
            &app.overlay,
            Some(Overlay::Review { page: 0, .. })
        ));
        for _ in 0..4 {
            press(&mut app, K::Right);
        }
        assert!(screen(&app, 48, 14).contains("Trust this agent"));
        press(&mut app, K::Char('T'));
        assert!(
            matches!(&app.overlay,Some(Overlay::Confirm(_,Action::Trust{id,trusted:true,approval:Some(req)})) if id==&agent.id && req=="local")
        );
    }

    #[test]
    fn open_request_offers_reviewed_reply_without_automatic_share() {
        let mut app = preview();
        app.demo = false;
        app.data.pending = vec![
            serde_json::json!({"ticket":"op_mock","peer":"fixture","open":true,"execute":false,"input":"What's next?"}),
        ];
        press(&mut app, K::Char('P'));
        let question = screen(&app, 48, 14);
        assert!(
            question.contains("r Reply") && !question.contains("Share"),
            "{question}"
        );
        for key in ['s', 'y', 'T'] {
            press(&mut app, K::Char(key));
            assert!(app.job.is_none());
        }
        press(&mut app, K::Char('r'));
        let draft = "Update next week. ".repeat(13);
        app.input(Event::Paste(draft.clone()));
        assert!(screen(&app, 48, 14).contains("Enter Review"));
        press(&mut app, K::Enter);
        press(&mut app, K::Char('y'));
        assert!(app.job.is_none());
        press(&mut app, K::Right);
        assert!(screen(&app, 48, 14).contains("y Send"));
        press(&mut app, K::Char('e'));
        assert!(
            matches!(&app.overlay,Some(Overlay::Reply{ticket,text,review_page:None})
            if ticket=="op_mock" && text==&draft)
        );
        press(&mut app, K::Esc);
        assert!(app.job.is_none() && app.overlay.is_none());
    }

    #[test]
    fn remote_request_requires_full_review_and_distinguishes_access() {
        for execute in [false, true] {
            let mut app = preview();
            app.demo = false;
            app.data.pending = vec![
                serde_json::json!({"ticket":"op_mock","peer":"fixture","execute":execute,"target":"demo","input":"🤣".repeat(80)}),
            ];
            press(&mut app, K::Char('P'));
            press(&mut app, K::Char('s'));
            assert!(
                matches!(&app.overlay,Some(Overlay::Review{page:0,text,..}) if text.is_ascii())
            );
            for _ in 0..15 {
                press(&mut app, K::Right);
            }
            let text = screen(&app, 48, 14);
            assert!(
                text.contains(if execute {
                    "Run once"
                } else {
                    "Share 10 calls"
                }),
                "{text}"
            );
            assert_eq!(text.contains("Run once"), execute);
        }
    }

    #[test]
    fn devices_use_two_groups_and_keep_the_selection_visible_when_scrolling() {
        let mut app = preview();
        app.demo = false;
        app.command('2');
        let text = screen(&app, 90, 24);
        assert_eq!(text.matches("Your Loop").count(), 1, "{text}");
        assert_eq!(text.matches("Other Loop").count(), 1, "{text}");
        assert!(text.find("Your Loop").unwrap() < text.find("studio-mac").unwrap());
        assert!(text.find("Other Loop").unwrap() < text.find("alex-mac").unwrap());
        let first = app.data.peers[0].clone();
        app.data.peers.splice(0..0, vec![first; 12]);
        app.selected = 14;
        let text = screen(&app, 48, 14);
        assert!(
            text.contains("Other Loop") && text.contains("alex-mac"),
            "{text}"
        );
    }

    #[test]
    fn dashboard_separates_your_loop_from_other_loop() {
        let mut app = preview();
        app.demo = false;
        app.command('i');
        assert!(screen(&app, 80, 24).contains("Add to Your Loop"));
        for c in "Laptop".chars() {
            press(&mut app, K::Char(c));
        }
        assert!(matches!(&app.overlay, Some(Overlay::DeviceName(name)) if name == "laptop"));
        press(&mut app, K::Esc);
        app.data.peers[1].loop_side = network::LoopSide::OtherLoop;
        let owner = &app.data.status.as_ref().unwrap().device_id;
        let member = &app.data.peers[0].device_id;
        let guest = app.data.peers[1].endpoint_id.clone();
        app.data.network = Some(
            serde_json::from_value(serde_json::json!({
                "ok":true,"revision":2,"owner":owner,"personal":true,"shared":[],
                "members":{(owner):"local",(member):"member"}
            }))
            .unwrap(),
        );
        app.command('p');
        assert!(matches!(
            app.overlay,
            Some(Overlay::Confirm(_, Action::Personal(false)))
        ));
        press(&mut app, K::Esc);
        app.command('2');
        app.command('x');
        assert!(
            matches!(&app.overlay,Some(Overlay::Confirm(_,Action::Remove(id))) if *id == app.data.peers[0].endpoint_id)
        );
        press(&mut app, K::Esc);
        press(&mut app, K::Down);
        app.command('x');
        assert!(
            matches!(&app.overlay,Some(Overlay::Confirm(_,Action::Revoke(id))) if *id == guest)
        );
    }

    #[test]
    fn home_separates_connectivity_from_access() {
        let mut app = preview();
        app.demo = false;
        app.data.peers.truncate(1);
        app.data.peers[0].allow_targets = Some(vec![]);
        app.data.targets.clear();
        for (w, h) in [(48, 14), (62, 16), (80, 24), (108, 30)] {
            let s = screen(&app, w, h);
            for label in [
                "Connected",
                "studio-mac",
                "home-base",
                "You share",
                "No tools",
                "You can use",
                "Check tools",
                "Details",
                "q Quit",
            ] {
                assert!(s.contains(label), "missing {label} at {w}x{h}\n{s}");
            }
            for hidden in [
                "demo_", "Inbound", "Revoke", "Allow", "Hooks", "Logs", "Tide", " ms", "↑↓",
                "Targets",
            ] {
                assert!(!s.contains(hidden), "found {hidden}");
            }
        }
        app.data.links = Some(vec![]);
        assert!(screen(&app, 80, 24).contains("No active connection"));
        app.data.links = None;
        assert!(screen(&app, 80, 24).contains("Unknown"));
        app.data.peers.clear();
        let s = screen(&app, 48, 14);
        assert!(
            s.contains("Your Loop") && s.contains("Other Loop") && s.contains("Join with ticket")
        );
    }

    #[test]
    fn home_keeps_selection_and_only_checks_on_demand() {
        let mut app = preview();
        press(&mut app, K::Down);
        press(&mut app, K::Tab);
        assert_eq!((app.tab, app.selected), (Tab::Devices, 1));
        press(&mut app, K::Enter);
        assert_eq!((app.tab, app.selected), (Tab::Home, 1));
        assert!(app.checked.is_none());
        press(&mut app, K::Enter);
        assert!(app.job.is_none());
        assert!(screen(&app, 80, 24).contains("Sample build"));
        press(&mut app, K::Up);
        assert!(!screen(&app, 80, 24).contains("Sample build"));
        press(&mut app, K::Char('d'));
        assert!(screen(&app, 80, 24).contains("demo_studio-mac"));
        press(&mut app, K::Esc);
        press(&mut app, K::BackTab);
        assert_eq!(app.tab, Tab::Tools);
        press(&mut app, K::Tab);
        assert_eq!(app.tab, Tab::Home);
        app.selected = 2;
        press(&mut app, K::Enter);
        assert!(app.job.is_none() && screen(&app, 80, 24).contains("Needs review"));
    }

    #[test]
    fn fixed_actions_are_limited_by_default_and_unlimited_access_is_explicit() {
        let mut app = preview();
        app.demo = false;
        app.command('2');
        app.command('a');
        press(&mut app, K::Down);
        press(&mut app, K::Enter);
        assert!(
            matches!(&app.overlay,Some(Overlay::Confirm(text,Action::Allow(_,name,true,0))) if name=="build" && text.contains("10 calls in 10 min"))
        );
        press(&mut app, K::Esc);
        app.command('a');
        press(&mut app, K::Down);
        press(&mut app, K::Char('p'));
        assert!(
            matches!(&app.overlay, Some(Overlay::Confirm(text, Action::Allow(_,name,false,0))) if name=="build" && text.contains("Unlimited"))
        );
    }

    #[test]
    fn sharing_requires_a_specific_tool_and_confirmation() {
        let mut app = preview();
        app.demo = false;
        app.data.targets[1].kind = "shell".into();
        app.data.targets[2].name = "*".into();
        app.command('a');
        assert!(app.overlay.is_none());
        app.command('2');
        app.command('a');
        let Some(Overlay::GrantTarget { choices, .. }) = &app.overlay else {
            panic!("missing picker")
        };
        assert_eq!(choices, &["preview"]);
        press(&mut app, K::Enter);
        assert!(
            matches!(&app.overlay,Some(Overlay::Confirm(text,Action::Allow(id,name,false,0))) if id=="studio-mac" && name=="preview" && text.contains("full service tunnel"))
        );
        press(&mut app, K::Esc);
        assert!(app.job.is_none() && app.overlay.is_none());
        app.data.targets.clear();
        app.command('a');
        assert_eq!(app.tab, Tab::Tools);
        assert!(app.job.is_none() && app.overlay.is_none());
    }

    #[test]
    fn remote_tools_are_pinned_to_the_selected_device() {
        use loop_pipe::protocol::{MapMachine, MapReplyData};
        let mut map = MapReplyData {
            ok: true,
            machines: vec![MapMachine {
                build: None,
                loop_side: network::LoopSide::OtherLoop,
                device_id: "dev_test".into(),
                name: "server".into(),
                location: "remote".into(),
                online: true,
                availability: "online".into(),
                error: None,
            }],
            targets: vec![],
            scope: None,
        };
        assert!(ToolCheck::from_map("a".into(), "different", map.clone()).is_err());
        let check = |map| ToolCheck::from_map("a".into(), "dev_test", map).unwrap();
        assert_eq!(check(map.clone()).result, "No tools shared with you");
        map.machines[0].availability = "pending".into();
        assert!(check(map.clone()).result.contains("approval"));
        map.machines[0].online = false;
        assert!(check(map.clone()).result.contains("reach"));
        map.machines.push(map.machines[0].clone());
        assert!(ToolCheck::from_map("a".into(), "dev_test", map).is_err());
    }

    #[test]
    fn rates_use_elapsed_time_and_ignore_resets_and_new_connections() {
        let mut history = History::default();
        let now = Instant::now();
        let mut link = LinkSample {
            endpoint_id: "test-device".into(),
            connection: 1,
            received: 1500,
            sent: 900,
            rtt_us: Some(1300),
            relay: Some(false),
        };
        history.record(std::slice::from_ref(&link), now);
        link.received += 600;
        link.sent += 1000;
        history.record(std::slice::from_ref(&link), now + Duration::from_secs(2));
        assert_eq!(history.samples[1], [300, 500, 1300]);
        link.received = 0;
        let mut second = link.clone();
        second.connection = 2;
        second.sent = 4000;
        second.rtt_us = Some(4200);
        history.record(&[link, second], now + Duration::from_secs(3));
        assert_eq!(history.samples[2], [0, 0, 4200]);
    }

    #[tokio::test]
    async fn demo_is_read_only_and_never_loads_real_logs() {
        let mut app = preview();
        for cmd in "sDiJax".chars() {
            assert!(!app.command(cmd));
            assert!(app.overlay.is_none() && app.job.is_none());
        }
        app.command('5');
        app.refresh().await;
        assert!(app.logs[0].starts_with("[demo]"));
        assert_eq!(app.data.peers.len(), 4);
    }

    #[test]
    fn views_fit_compact_and_wide_terminals_and_hide_join_input() {
        let mut app = preview();
        for (w, h) in [(48, 14), (62, 16), (80, 24), (130, 38)] {
            let mut term = Terminal::new(TestBackend::new(w, h)).unwrap();
            for tab in ALL_TABS {
                app.tab = tab;
                app.selected = app.count().saturating_sub(1);
                term.draw(|f| view::render(f, &app)).unwrap();
            }
            app.overlay = Some(Overlay::Join("loop1_synthetic_private_value".into()));
            term.draw(|f| view::render(f, &app)).unwrap();
            let plain: String = term
                .backend()
                .buffer()
                .content
                .iter()
                .map(|c| c.symbol())
                .collect();
            assert!(plain.contains("Pair this device"));
            assert!(!plain.contains("loop1_"));
            app.overlay = None;
        }
    }

    #[test]
    fn offline_setup_and_preview_do_not_start_a_daemon() {
        let mut app = App::new(PathBuf::from("demo-only"), true);
        press(&mut app, K::Char('m'));
        assert!(screen(&app, 90, 28).contains("Connect an agent"));
        press(&mut app, K::Esc);
        press(&mut app, K::Char('e'));
        assert!(app.demo);
        press(&mut app, K::Char('s'));
        assert!(app.job.is_none());
        assert!(app.no_relay);
    }

    #[test]
    fn traditional_peer_request_and_response_keep_their_wire_format() {
        let req = Req::Peers { metrics: false };
        assert_eq!(
            serde_json::to_value(req).unwrap(),
            serde_json::json!({"cmd":"peers"})
        );
        let reply: loop_pipe::protocol::PeersReply =
            serde_json::from_str(r#"{"ok":true,"peers":[]}"#).unwrap();
        assert!(reply.links.is_none());
        assert_eq!(
            serde_json::to_value(reply).unwrap(),
            serde_json::json!({"ok":true,"peers":[]})
        );
    }
}
