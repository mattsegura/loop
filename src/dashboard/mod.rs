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
    management::{preview, Action as Review},
    network,
    protocol::{
        DaemonData as Data, DaemonRequest as Req, LinkSample, PeerSummary, StatusReply,
        TargetSummary,
    },
    state::HookRecord,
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
  --tab <name>          overview, devices, targets, hooks, logs, map
  --interval <ms>       Refresh period (minimum 250, default 1000)
  --no-color            Turn off dashboard colors

1–6  Views    Ctrl+K  Commands    t  Theme    ?  Help    q  Quit";

const TABS: [&str; 6] = ["Overview", "Devices", "Targets", "Hooks", "Logs", "Map"];
const COMMANDS: &[(char, &str)] = &[
    ('1', "Overview"),
    ('2', "Devices and permissions"),
    ('3', "Exposed targets"),
    ('4', "Process hooks"),
    ('5', "Daemon logs"),
    ('6', "Connection map"),
    ('P', "Review MCP approvals"),
    ('s', "Start Loop"),
    ('i', "Invite a device"),
    ('J', "Join with a ticket"),
    ('v', "Supported devices"),
    ('t', "Change theme"),
    ('r', "Refresh"),
    ('D', "Stop Loop"),
    ('?', "Keyboard shortcuts"),
    ('q', "Quit dashboard"),
];

#[derive(Default)]
struct Snapshot {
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
    let (Data::Peers(peers), Data::Targets(targets), Data::Hooks(hooks)) = (peers, targets, hooks)
    else {
        bail!("Incompatible daemon reply")
    };
    // Older daemons still support the rest of the dashboard.
    let pending = match rpc_call(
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
    Ok(Snapshot {
        pending,
        status: Some(status),
        peers: peers.peers,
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

enum Action {
    Start,
    Stop,
    Invite,
    Join(String),
    Allow(String),
    Revoke(String),
    Decide(String, bool),
}

// The review text is escaped ASCII. Page it so even the minimum terminal
// can show the whole payload before the approval key becomes active.
const REVIEW_WIDTH: usize = 34;
const REVIEW_PAGE: usize = REVIEW_WIDTH * 5;
enum Overlay {
    Review {
        id: String,
        text: String,
        page: usize,
    },
    Help,
    Support,
    Palette(String, usize),
    Join(String),
    Invite {
        ticket: String,
        visible: bool,
        offset: usize,
    },
    Confirm(String, Action),
}

async fn perform(dir: PathBuf, action: Action, no_relay: bool) -> Result<OverlayResult> {
    let request = match action {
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
        Action::Decide(id, allow) => Req::Management {
            action: Review::Decide { id, allow },
        },
        Action::Stop => Req::Shutdown,
        Action::Invite => Req::Invite {
            ttl_hours: 1,
            max_uses: 1,
            auto_allow: false,
        },
        Action::Allow(peer) => Req::Allow {
            peer,
            only: None,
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
        Data::Network(_) => "Joined device network".into(),
        Data::Report { report } => format!(
            "MCP request {}",
            report["status"].as_str().unwrap_or("reviewed")
        ),
        Data::Shutdown(_) => "Loop stopped".into(),
        Data::Allow(_) => "Standard access granted".into(),
        Data::Revoke(_) => "Access revoked".into(),
        _ => bail!("Unexpected daemon reply"),
    };
    Ok(OverlayResult::Message(msg))
}

enum OverlayResult {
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
    tab: usize,
    selected: usize,
    theme: usize,
    data: Snapshot,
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
            tab: 0,
            selected: 0,
            theme: 0,
            data: Snapshot::default(),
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
            2 => self.data.targets.len(),
            3 => self.data.hooks.len(),
            4 => self.logs.len(),
            _ => self.data.peers.len(),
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
                if matches!(self.tab, 0 | 1 | 5) {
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
            }
        }
        if self.tab == 4 && !self.demo {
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

    fn command(&mut self, c: char) -> bool {
        if self.demo && matches!(c, 'P' | 'J' | 's' | 'D' | 'a' | 'x' | 'i') {
            self.note("Read-only demo. Run loop to manage real devices.");
            return false;
        }
        let online = self.data.status.is_some();
        match c {
            'q' => return true,
            '1'..='6' => {
                self.tab = c as usize - '1' as usize;
                self.selected = 0;
                if self.tab == 4 && !self.demo {
                    self.logs = log_tail(&self.dir);
                }
            }
            'P' => {
                if let Some(item) = self.data.pending.first() {
                    self.overlay = Some(Overlay::Review {
                        id: item["approvalId"].as_str().unwrap_or_default().to_string(),
                        text: preview(item),
                        page: 0,
                    });
                } else {
                    self.note("No pending MCP requests");
                }
            }
            '?' => self.overlay = Some(Overlay::Help),
            'v' => self.overlay = Some(Overlay::Support),
            ':' | '/' => self.overlay = Some(Overlay::Palette(String::new(), 0)),
            'r' => self.refreshed = None,
            't' => self.theme = (self.theme + 1) % view::THEMES.len(),
            's' if !online => self.launch(Action::Start),
            's' => self.note("Loop is already running"),
            'J' => self.overlay = Some(Overlay::Join(String::new())),
            'i' if online => self.launch(Action::Invite),
            'D' if online => {
                self.overlay = Some(Overlay::Confirm(
                    "Stop Loop and disconnect all active peers?".into(),
                    Action::Stop,
                ))
            }
            'a' | 'x' if matches!(self.tab, 0 | 1 | 5) => {
                if let Some(p) = self.data.peers.get(self.selected) {
                    let peer = format!("{} ({})", clean(&p.name), p.device_id);
                    let id = p.endpoint_id.clone();
                    if c == 'a' {
                        if p.allow_targets.is_some() || p.full_access {
                            self.note("Custom permissions in use. Review with loop peers first.");
                        } else {
                            self.overlay = Some(Overlay::Confirm(
                                format!("Allow {peer} to use all standard targets?"),
                                Action::Allow(id),
                            ));
                        }
                    } else {
                        self.overlay = Some(Overlay::Confirm(
                            format!("Revoke {peer} and disconnect it immediately?"),
                            Action::Revoke(id),
                        ));
                    }
                }
            }
            'i' | 'D' => self.note("Start Loop first with s"),
            _ => {}
        }
        false
    }

    fn input(&mut self, ev: Event) -> bool {
        if let Event::Paste(text) = ev {
            if let Some(Overlay::Join(s)) = &mut self.overlay {
                s.extend(text.trim().chars().take(16384usize.saturating_sub(s.len())));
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
                Overlay::Join(s) => match key.code {
                    K::Char(c) if s.len() < 16384 => s.push(c),
                    K::Backspace => {
                        s.pop();
                    }
                    K::Enter => {
                        if let Some(ticket) = s
                            .split_whitespace()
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
                Overlay::Review { id, text, page } => {
                    let last = text.len().saturating_sub(1) / REVIEW_PAGE;
                    match key.code {
                        K::Right | K::Down => *page = (*page + 1).min(last),
                        K::Left | K::Up => *page = page.saturating_sub(1),
                        K::Char('y') if *page == last => {
                            self.launch(Action::Decide(id.clone(), true));
                            return false;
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
            K::Tab | K::BackTab => {
                self.tab = (self.tab + if key.code == K::Tab { 1 } else { 5 }) % 6;
                self.selected = 0;
                if self.tab == 4 && !self.demo {
                    self.logs = log_tail(&self.dir);
                }
            }
            K::Down | K::Char('j') => {
                self.selected = (self.selected + 1).min(self.count().saturating_sub(1))
            }
            K::Up | K::Char('k') => self.selected = self.selected.saturating_sub(1),
            K::Enter if self.data.status.is_none() => return self.command('s'),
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
                let name = value()?;
                app.tab = if name == "peers" {
                    1
                } else {
                    TABS.iter()
                        .position(|t| t.eq_ignore_ascii_case(name))
                        .context("Unknown dashboard tab. Run loop ui --help.")?
                };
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
            for tab in 0..TABS.len() {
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
