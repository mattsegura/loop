// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
use super::{clean, matches, App, Overlay, TABS};
use loop_pipe::protocol::PeerSummary;
use ratatui::{
    layout::{Constraint::*, Layout, Margin, Rect},
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, BorderType, Clear, Paragraph, Sparkline, Wrap},
    Frame,
};

#[derive(Clone, Copy)]
pub(super) struct Theme {
    name: &'static str,
    bg: Color,
    panel: Color,
    edge: Color,
    text: Color,
    muted: Color,
    main: Color,
    alt: Color,
    good: Color,
    warn: Color,
}

use Color::Rgb;
pub(super) const THEMES: [Theme; 3] = [
    Theme {
        name: "Tide",
        bg: Rgb(10, 16, 26),
        panel: Rgb(17, 27, 42),
        edge: Rgb(45, 65, 86),
        text: Rgb(228, 238, 247),
        muted: Rgb(147, 168, 190),
        main: Rgb(83, 219, 235),
        alt: Rgb(174, 151, 255),
        good: Rgb(91, 228, 168),
        warn: Rgb(255, 183, 111),
    },
    Theme {
        name: "Ember",
        bg: Rgb(24, 15, 23),
        panel: Rgb(39, 25, 34),
        edge: Rgb(85, 57, 65),
        text: Rgb(255, 240, 218),
        muted: Rgb(202, 165, 160),
        main: Rgb(255, 176, 100),
        alt: Rgb(253, 128, 166),
        good: Rgb(185, 227, 151),
        warn: Rgb(255, 215, 116),
    },
    Theme {
        name: "Paper",
        bg: Rgb(244, 243, 237),
        panel: Rgb(255, 254, 248),
        edge: Rgb(182, 191, 196),
        text: Rgb(29, 40, 54),
        muted: Rgb(82, 99, 114),
        main: Rgb(0, 98, 137),
        alt: Rgb(109, 69, 159),
        good: Rgb(0, 118, 83),
        warn: Rgb(172, 70, 12),
    },
];

fn area(a: Rect, x: u16, y: u16, w: u16, h: u16) -> Rect {
    Rect::new(a.x + x, a.y + y, w, h).intersection(a)
}
fn center(a: Rect, w: u16, h: u16) -> Rect {
    let (w, h) = (w.min(a.width), h.min(a.height));
    Rect::new(a.x + (a.width - w) / 2, a.y + (a.height - h) / 2, w, h)
}
fn line<'a>(f: &mut Frame, a: Rect, y: u16, s: impl Into<Line<'a>>) {
    if y < a.height {
        f.render_widget(s.into(), area(a, 0, y, a.width, 1));
    }
}
fn panel(f: &mut Frame, a: Rect, p: Theme, title: &str) -> Rect {
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(p.edge))
        .bg(p.panel)
        .title(format!(" {title} ").fg(p.text).bold());
    f.render_widget(block, a);
    a.inner(Margin::new(2, 1))
}
fn rate(v: u64) -> String {
    match v {
        0..=1023 => format!("{v} B/s"),
        1024..=1048575 => format!("{:.1} KiB/s", v as f64 / 1024.),
        _ => format!("{:.1} MiB/s", v as f64 / 1048576.),
    }
}
fn rtt(v: u64) -> String {
    format!("{:.1} ms", v as f64 / 1000.)
}
fn metrics(f: &mut Frame, a: Rect, p: Theme, app: &App) {
    let cells = Layout::horizontal([Ratio(1, 3); 3]).split(a);
    let last = app.history.samples.last().copied().unwrap_or_default();
    let waiting = app.data.links.is_none();
    for (i, (title, col)) in [("↓ IN", p.main), ("↑ OUT", p.alt), ("MAX RTT", p.good)]
        .iter()
        .enumerate()
    {
        let inner = panel(f, cells[i], p, title);
        let value =
            if waiting || (i == 2 && last[i] == 0) || (i < 2 && app.history.samples.len() < 2) {
                "—".to_owned()
            } else if i == 2 {
                rtt(last[i])
            } else {
                rate(last[i])
            };
        line(f, inner, 0, value.fg(*col).bold());
        let chart = area(inner, 0, 1, inner.width, inner.height.saturating_sub(1));
        let width = chart.width as usize;
        let visible = &app.history.samples[app.history.samples.len().saturating_sub(width)..];
        let mut values = vec![0; width.saturating_sub(visible.len())];
        values.extend(visible.iter().map(|x| x[i]));
        if values.iter().any(|n| *n > 0) {
            f.render_widget(
                Sparkline::default()
                    .data(&values)
                    .style(Style::new().fg(*col)),
                chart,
            );
        } else if chart.height > 0 {
            line(f, chart, chart.height - 1, "╌".repeat(width).fg(p.edge));
        }
    }
}

fn welcome(f: &mut Frame, a: Rect, p: Theme) {
    let card = center(a, 74, 18);
    let inner = panel(f, card, p, "Welcome to Loop");
    let mut lines = Vec::new();
    if inner.height >= 13 && inner.width >= 38 {
        for (left, right) in [
            ("  ▄████▄    ", "   ▄████▄  "),
            (" ██    ▀██▄ ", " ▄██▀   ██ "),
            (" ██      ▀██", "██▀     ██ "),
            (" ██    ▄██▀ ", " ▀██▄   ██ "),
            ("  ▀████▀    ", "   ▀████▀  "),
        ] {
            lines.push(Line::from(vec![
                left.fg(p.main).bold(),
                right.fg(p.alt).bold(),
            ]));
        }
        lines.push(Line::raw(""));
    }
    lines.push(Line::from("Connect your devices".fg(p.text).bold()));
    lines.push(Line::from(
        "Start here, then invite another device.".fg(p.muted),
    ));
    lines.push(Line::raw(""));
    lines.push(Line::from(vec![
        "  s  Start Loop  ".fg(p.bg).bg(p.main).bold(),
        "   ".into(),
        " J  Join with ticket ".fg(p.alt).bold(),
    ]));
    if inner.height >= 7 {
        lines.push(Line::raw(""));
        lines.push(Line::from(
            "v  Supported devices    ?  Shortcuts".fg(p.muted),
        ));
    }
    if inner.height >= 14 {
        lines.push(Line::raw(""));
        lines.push(Line::from(
            "Review access before approving new devices.".fg(p.good),
        ));
    }
    let height = lines.len() as u16;
    f.render_widget(
        Paragraph::new(lines).centered(),
        center(inner, inner.width, height),
    );
}

fn link_state(app: &App, peer: &PeerSummary, p: Theme) -> (String, Color) {
    let Some(links) = &app.data.links else {
        return ("unknown".into(), p.muted);
    };
    let Some(link) = links.iter().find(|l| l.endpoint_id == peer.endpoint_id) else {
        return ("idle".into(), p.muted);
    };
    let path = match link.relay {
        Some(true) => "relay",
        Some(false) => "direct",
        None => "active",
    };
    (
        format!("{} {}", path, link.rtt_us.map(rtt).unwrap_or_default()),
        p.good,
    )
}
fn kv<'a>(key: &str, value: impl Into<String>, p: Theme) -> Line<'a> {
    Line::from(vec![
        format!("{key:<11}").fg(p.muted),
        clean(&value.into()).fg(p.text),
    ])
}
fn details(f: &mut Frame, a: Rect, p: Theme, app: &App) {
    let s = app.data.status.as_ref().unwrap();
    let mut rows = vec![];
    let title = if let Some(peer) = app.data.peers.get(app.selected) {
        let (route, c) = link_state(app, peer, p);
        rows.push(Line::from(clean(&peer.name).fg(p.main).bold()));
        rows.push(Line::from(route.fg(c)));
        rows.push(Line::from(peer.device_id.clone().fg(p.muted)));
        rows.push(kv("Inbound", peer.status.as_str(), p));
        rows.push(kv(
            "Outbound",
            if peer.outbound { "paired" } else { "no" },
            p,
        ));
        if let Some(source) = &peer.grant_source {
            rows.push(kv("Grant", source.clone(), p));
        }
        if peer.full_access {
            rows.push(Line::from("Full access".fg(p.warn)));
        }
        if let Some(scope) = &peer.allow_targets {
            let targets = if scope.is_empty() {
                "No targets".into()
            } else {
                scope.join(", ")
            };
            rows.push(kv("Only", targets, p));
        }
        if a.height >= 10 {
            rows.push(Line::raw(""));
        }
        if !app.demo {
            rows.push(Line::from("a  Allow    x  Revoke".fg(p.muted)));
        }
        "Device details"
    } else {
        rows.push(Line::from(clean(&s.name).fg(p.main).bold()));
        rows.push(Line::from(s.device_id.clone().fg(p.muted)));
        rows.push(Line::raw(""));
        rows.push(kv("Targets", s.target_count.to_string(), p));
        rows.push(kv("Hooks", s.hook_count.to_string(), p));
        rows.push(kv(
            "Relay",
            if s.relay_url.is_some() {
                "available"
            } else {
                "none"
            },
            p,
        ));
        "This device"
    };
    let inner = panel(f, a, p, title);
    f.render_widget(Paragraph::new(rows).wrap(Wrap { trim: false }), inner);
}

/// Show only the links observed by this daemon. Idle peers have a dotted branch.
fn topology(f: &mut Frame, a: Rect, p: Theme, app: &App) {
    let s = app.data.status.as_ref().unwrap();
    let total = app.data.peers.len();
    if total == 0 || a.width < 60 || a.height < 9 {
        peers(f, a, p, app);
        return;
    }
    let inner = panel(
        f,
        a,
        p,
        &format!("Connection map  ·  {} of {total}", app.selected + 1),
    );
    let capacity = (inner.height / 5).max(1) as usize;
    let first = app.selected / capacity * capacity;
    let visible = &app.data.peers[first..(first + capacity).min(total)];
    let height = visible.len() as u16 * 5;
    let canvas = center(inner, inner.width, height);
    let [host, bus, devices] = Layout::horizontal([
        Length((canvas.width / 3).min(32)),
        Min(6),
        Length((canvas.width / 2).min(46)),
    ])
    .areas(canvas);
    let local = center(host, host.width, 5);
    let me = panel(f, local, p, "This device");
    line(f, me, 0, clean(&s.name).fg(p.main).bold());
    line(f, me, 1, s.device_id.clone().fg(p.muted));
    line(f, me, 2, format!("{} targets", s.target_count).fg(p.text));
    let hub = bus.width / 2;
    let mid = (local.y - bus.y) + 2;
    let end = height - 3;
    for y in 2..=end {
        let junction = if y == 2 && y == end {
            "─"
        } else if y == 2 {
            "╭"
        } else if y == end {
            "╰"
        } else if y == mid && y % 5 == 2 {
            "┼"
        } else if y == mid {
            "┤"
        } else if y % 5 == 2 {
            "├"
        } else {
            "│"
        };
        line(f, area(bus, hub, 0, 1, height), y, junction.fg(p.main));
    }
    line(f, bus, mid, "─".repeat(hub as usize).fg(p.main));
    for (i, peer) in visible.iter().enumerate() {
        let y = i as u16 * 5;
        let (route, color) = link_state(app, peer, p);
        let selected = app.selected == first + i;
        let width = (bus.width - hub - 1) as usize;
        let mut branch = vec![if color == p.good { '─' } else { '┈' }; width];
        if color == p.good && width > 1 {
            branch[(app.frame / 2) % width] = '●';
        }
        line(
            f,
            area(bus, hub + 1, 0, width as u16, height),
            y + 2,
            branch.into_iter().collect::<String>().fg(color),
        );
        let card = area(devices, 0, y, devices.width, 5);
        let border = if selected { p.main } else { p.edge };
        let label = format!(
            " {}{} ",
            if selected { "▸ " } else { "" },
            clean(&peer.name)
        );
        f.render_widget(
            Block::bordered()
                .border_type(BorderType::Rounded)
                .border_style(Style::new().fg(border))
                .title(label.fg(if selected { p.main } else { p.text }).bold())
                .bg(p.bg),
            card,
        );
        let body = card.inner(Margin::new(2, 1));
        line(f, body, 0, route.fg(color).bold());
        line(f, body, 1, peer.device_id.clone().fg(p.muted));
        line(
            f,
            body,
            2,
            format!("Inbound {}", peer.status.as_str()).fg(p.text),
        );
    }
}

fn peers(f: &mut Frame, a: Rect, p: Theme, app: &App) {
    let list = if a.width >= 74 && a.height >= 9 {
        let [list, detail] =
            Layout::horizontal([Min(40), Length((a.width / 3).clamp(34, 46))]).areas(a);
        details(f, detail, p, app);
        list
    } else {
        a
    };
    let title = format!("Devices  ·  {}", app.data.peers.len());
    let inner = panel(f, list, p, &title);
    let show_access = inner.width >= 44;
    let name_width = (inner.width as usize).saturating_sub(if show_access { 32 } else { 21 });
    if !app.data.peers.is_empty() {
        let header = format!(
            "   {:<name_width$}  {:<17}{}",
            "NAME",
            "LINK",
            if show_access { "INBOUND" } else { "" }
        );
        line(f, inner, 0, header.fg(p.muted));
    }
    if app.data.peers.is_empty() {
        let msg = vec![
            Line::from("No devices paired yet".fg(p.text).bold()),
            Line::from("i  Create a one-use invite".fg(p.main)),
            Line::from("J  Join another device".fg(p.alt)),
        ];
        let rest = area(inner, 0, 1, inner.width, inner.height.saturating_sub(1));
        f.render_widget(Paragraph::new(msg).centered(), center(rest, inner.width, 3));
        return;
    }
    let offset = app
        .selected
        .saturating_sub(inner.height.saturating_sub(2) as usize);
    for (i, peer) in app
        .data
        .peers
        .iter()
        .enumerate()
        .skip(offset)
        .take(inner.height.saturating_sub(1) as usize)
    {
        let (route, col) = link_state(app, peer, p);
        let prefix = if i == app.selected { "▸  " } else { "   " };
        let label: String = clean(&peer.name).chars().take(name_width).collect();
        let access = peer.status.as_str();
        let mut spans = vec![
            prefix.fg(p.main),
            format!("{label:<name_width$}  ").fg(p.text).bold(),
            format!("{route:<17}").fg(col),
        ];
        if show_access {
            spans.push(access.fg(match access {
                "allowed" => p.good,
                "pending" | "revoked" => p.warn,
                _ => p.muted,
            }));
        }
        let row = Line::from(spans);
        line(
            f,
            inner,
            (i - offset + 1) as u16,
            if i == app.selected {
                row.bg(p.edge)
            } else {
                row
            },
        );
    }
}

fn records(f: &mut Frame, a: Rect, p: Theme, app: &App) {
    records_for_tab(f, a, p, app, app.tab);
}

fn records_for_tab(f: &mut Frame, a: Rect, p: Theme, app: &App, tab: usize) {
    let n = match tab {
        2 => app.data.targets.len(),
        3 => app.data.hooks.len(),
        _ => app.logs.len(),
    };
    let preview = app.tab == 0;
    let inner = panel(f, a, p, &format!("{}  ·  {n}", TABS[tab]));
    if n == 0 {
        let text = match tab {
            2 if preview => "No targets · loop expose",
            3 if preview => "No hooks · loop hook add",
            2 => "No targets yet. Use loop expose to share one.",
            3 => "No hooks yet. Use loop hook add to create one.",
            _ => "No daemon logs yet.",
        };
        line(
            f,
            inner,
            inner.height / 2,
            Line::from(text.fg(p.muted)).centered(),
        );
        return;
    }
    let height = inner.height as usize;
    let offset = if preview {
        0
    } else {
        app.selected.saturating_sub(height.saturating_sub(1))
    };
    for i in offset..n.min(offset + height) {
        let item = match tab {
            2 if preview => {
                let t = &app.data.targets[i];
                Line::from(vec![
                    format!(" {:<9}", t.kind).fg(p.alt),
                    clean(&t.name).fg(p.text).bold(),
                ])
            }
            3 if preview => {
                let h = &app.data.hooks[i];
                Line::from(vec![
                    if h.enabled {
                        " ●  ".fg(p.good)
                    } else {
                        " ○  ".fg(p.muted)
                    },
                    format!("{:<14}", h.stage.as_str()).fg(p.main),
                    clean(&h.name).fg(p.text).bold(),
                ])
            }
            2 => {
                let t = &app.data.targets[i];
                Line::from(vec![
                    format!(" {:<10}", t.kind).fg(p.alt),
                    format!("{:<22}", clean(&t.name)).fg(p.text).bold(),
                    clean(&t.summary).fg(p.muted),
                ])
            }
            3 => {
                let h = &app.data.hooks[i];
                Line::from(vec![
                    if h.enabled {
                        " ● on  ".fg(p.good)
                    } else {
                        " ○ off ".fg(p.muted)
                    },
                    format!("{:<22}", clean(&h.name)).fg(p.text).bold(),
                    format!("{:<14}", h.stage.as_str()).fg(p.main),
                    clean(&h.program).fg(p.muted),
                ])
            }
            _ => Line::from(app.logs[i].as_str().fg(p.text)),
        };
        line(
            f,
            inner,
            (i - offset) as u16,
            if !preview && i == app.selected {
                item.bg(p.edge)
            } else {
                item
            },
        );
    }
}

fn popup(f: &mut Frame, a: Rect, p: Theme, overlay: &Overlay) {
    let mut lines = Vec::new();
    let width = a.width.saturating_sub(6).min(68);
    let title = match overlay {
        Overlay::Help => {
            for (key, label) in [
                ("1–6 / Tab", "Switch views"),
                ("↑ ↓ / j k", "Select a row"),
                ("Ctrl+K / :", "Search commands"),
                ("s / D", "Start / stop Loop"),
                ("i / J", "Invite / join a device"),
                ("P", "Review pending MCP requests"),
                ("a / x", "Allow / revoke selected peer"),
                ("t / v", "Theme / supported devices"),
                ("r", "Refresh now"),
                ("q / Ctrl+C", "Leave dashboard, keep Loop running"),
            ] {
                lines.push(kv(key, label, p));
            }
            lines.push(Line::raw(""));
            lines.push(Line::from(
                "Idle means no active link. RTT is round-trip time.".fg(p.muted),
            ));
            "Shortcuts"
        }
        Overlay::Support => {
            lines.extend(super::DEVICES.lines().map(|l| {
                Line::from(if l.starts_with(' ') {
                    l.fg(p.text)
                } else {
                    l.fg(p.main).bold()
                })
            }));
            "Supported devices"
        }
        Overlay::Palette(q, idx) => {
            lines.push(Line::from(format!("❯  {q}▏").fg(p.main).bold()));
            lines.push(Line::raw(""));
            let found = matches(q);
            let h = a.height.saturating_sub(10).clamp(2, 10) as usize;
            if found.is_empty() {
                lines.push(Line::from("No matching commands".fg(p.muted)));
            }
            for (i, (k, label)) in found
                .iter()
                .enumerate()
                .skip(idx.saturating_sub(h - 1))
                .take(h)
            {
                let row = format!(" {}  {k:<3} {label}", if i == *idx { "▸" } else { " " });
                lines.push(Line::from(if i == *idx {
                    row.fg(p.bg).bg(p.main).bold()
                } else {
                    row.fg(p.text)
                }));
            }
            lines.push(Line::raw(""));
            lines.push(Line::from(
                "↑ ↓  Move    Enter  Run    Esc  Cancel".fg(p.muted),
            ));
            "Command palette"
        }
        Overlay::Join(s) => {
            lines.push(Line::from(
                "Paste a private ticket or the full join command.".fg(p.text),
            ));
            lines.push(Line::raw(""));
            lines.push(Line::from(if s.is_empty() {
                "❯  Paste ticket…".fg(p.muted)
            } else {
                format!("❯  ●●●●●●●●  ·  {} characters", s.chars().count()).fg(p.main)
            }));
            lines.push(Line::raw(""));
            lines.push(Line::from(
                "Enter  Start Loop and join    Esc  Cancel".fg(p.muted),
            ));
            "Pair this device"
        }
        Overlay::Invite {
            ticket: t,
            visible,
            offset,
        } => {
            lines.push(Line::from(
                "One use  ·  Expires in 1 hour  ·  Approval required".fg(p.warn),
            ));
            lines.push(Line::raw(""));
            lines.push(Line::from(
                "Share privately. On the other device press J and paste.".fg(p.text),
            ));
            lines.push(Line::from(
                if *visible {
                    "c Copy   v Hide   ↑↓ Scroll   Esc Close"
                } else {
                    "c Copy ticket   v Reveal   Esc Close"
                }
                .fg(p.main)
                .bold(),
            ));
            lines.push(Line::raw(""));
            let limit = width.saturating_sub(4).max(1) as usize;
            let ticket = clean(t);
            if *visible && ticket.is_ascii() {
                let available = a.height.saturating_sub(12).max(1) as usize;
                let start = (*offset).min(ticket.len().div_ceil(limit).saturating_sub(available));
                for chunk in ticket.as_bytes().chunks(limit).skip(start).take(available) {
                    lines.push(Line::from(
                        String::from_utf8_lossy(chunk).into_owned().fg(p.muted),
                    ));
                }
            }
            "Invite a device"
        }
        Overlay::Review { id, text, page } => {
            use super::{REVIEW_PAGE, REVIEW_WIDTH};
            let pages = text.len().div_ceil(REVIEW_PAGE).max(1);
            lines.push(Line::from(
                format!("Request {}   {}/{}", id.get(..8).unwrap_or(id), page + 1, pages)
                    .fg(p.muted),
            ));
            for chunk in text
                .as_bytes()
                .chunks(REVIEW_PAGE)
                .nth(*page)
                .unwrap_or_default()
                .chunks(REVIEW_WIDTH)
            {
                lines.push(Line::from(
                    String::from_utf8_lossy(chunk).into_owned().fg(p.text),
                ));
            }
            let keys = if page + 1 == pages {
                "y Approve once   n Deny   Esc Close"
            } else {
                "← → Read more    n Deny   Esc Close"
            };
            lines.push(Line::from(keys.fg(p.warn).bold()));
            "MCP request"
        }
        Overlay::Confirm(prompt, _) => {
            lines.push(Line::from(prompt.as_str().fg(p.text)));
            lines.push(Line::raw(""));
            lines.push(Line::from("y  Confirm    Esc  Cancel".fg(p.warn).bold()));
            "Confirm change"
        }
    };
    let height = lines
        .iter()
        .map(|l| {
            l.width()
                .div_ceil(width.saturating_sub(4).max(1) as usize)
                .max(1)
        })
        .sum::<usize>() as u16;
    let content = Paragraph::new(lines).wrap(Wrap { trim: false });
    let dialog = center(a, width, (height + 3).min(a.height.saturating_sub(2)));
    f.render_widget(Clear, dialog);
    let inner = panel(f, dialog, p, title);
    f.render_widget(content, inner);
}

pub(super) fn render(f: &mut Frame, app: &App) {
    let p = THEMES[app.theme];
    let a = f.area();
    f.render_widget(Block::default().bg(p.bg).fg(p.text), a);
    if a.width < 48 || a.height < 14 {
        line(
            f,
            a,
            0,
            "Loop needs 48 × 14 or larger. q to quit.".fg(p.warn),
        );
        return;
    }
    let a = a.inner(Margin::new(1, 0));
    let online = app.data.status.is_some();
    let [header, nav, body, note, keys] =
        Layout::vertical([Length(2), Length(2), Min(7), Length(1), Length(1)]).areas(a);
    let dot = ["●", "●", "◉", "◉", "●", "●", "●", "●"][app.frame % 8];
    let mut brand = vec![" ∞ LOOP ".fg(p.bg).bg(p.main).bold()];
    if let Some(s) = &app.data.status {
        brand.push(if app.demo {
            "  ◇ DEMO  ".fg(p.warn).bold()
        } else {
            format!("  {dot} ONLINE  ").fg(p.good).bold()
        });
        brand.push(clean(&s.name).fg(p.text).bold());
    } else {
        brand.push("  ○ OFFLINE".fg(p.warn).bold());
    }
    let right = if !app.data.pending.is_empty() {
        format!(" P  Approvals ({}) ", app.data.pending.len())
    } else if a.width >= 70 {
        format!("{}   ·   Ctrl+K  Commands ", p.name)
    } else {
        " Ctrl+K ".into()
    };
    let [left, rightbox] = Layout::horizontal([Min(1), Length(right.len() as u16)]).areas(header);
    line(f, left, 0, Line::from(brand));
    line(
        f,
        rightbox,
        0,
        right.fg(if app.data.pending.is_empty() {
            p.muted
        } else {
            p.warn
        }),
    );
    let mut tabs = Vec::<Span>::new();
    for (i, label) in TABS.iter().enumerate() {
        let text = if a.width >= 60 || app.tab == i {
            format!(" {} {label} ", i + 1)
        } else {
            format!(" {} ", i + 1)
        };
        tabs.push(if i == app.tab {
            text.fg(p.main).bold().underlined()
        } else {
            text.fg(p.muted)
        });
    }
    line(f, nav, 0, Line::from(tabs));
    if app.tab == 4 {
        records(f, body, p, app);
    } else if !online {
        welcome(f, body, p);
    } else if app.tab == 0 {
        let [stats, devices] =
            Layout::vertical([Length(if body.height >= 16 { 6 } else { 4 }), Min(4)]).areas(body);
        metrics(f, stats, p, app);
        if devices.height >= 14 && devices.width >= 72 {
            let [list, below] =
                Layout::vertical([Min(9), Length((devices.height / 3).clamp(5, 8))]).areas(devices);
            let [targets, hooks] = Layout::horizontal([Ratio(1, 2); 2]).areas(below);
            peers(f, list, p, app);
            records_for_tab(f, targets, p, app, 2);
            records_for_tab(f, hooks, p, app, 3);
        } else {
            peers(f, devices, p, app);
        }
    } else if app.tab == 5 {
        topology(f, body, p, app);
    } else if app.tab == 1 {
        peers(f, body, p, app);
    } else {
        records(f, body, p, app);
    }
    let status = if app.job.is_some() {
        format!(" {} Working…", ["◐", "◓", "◑", "◒"][app.frame % 4]).fg(p.main)
    } else if let Some((message, _)) = &app.notice {
        format!(" {message}").fg(p.warn)
    } else if let Some(msg) = &app.offline_reason {
        format!(" {msg}").fg(p.warn)
    } else if !online {
        format!(" {}", clean(&app.dir.display().to_string())).fg(p.muted)
    } else if let Some(links) = &app.data.links {
        let s = app.data.status.as_ref().unwrap();
        format!(
            " Links {}   ·   Allowed {}   ·   Targets {}   ·   Hooks {}",
            links.len(),
            s.allowed_peers,
            s.target_count,
            s.hook_count
        )
        .fg(p.muted)
    } else {
        " Link metrics unavailable · restart with the new daemon"
            .to_string()
            .fg(p.warn)
    };
    line(f, note, 0, status);
    let key_text = if app.job.is_some() {
        " q  Quit dashboard"
    } else if app.overlay.is_some() {
        " Esc  Close"
    } else if !online {
        " s Start   J Join   v Devices   ? Help   q Quit"
    } else if app.demo {
        " 1–6 Views   t Theme   ? Help   q Exit demo"
    } else if matches!(app.tab, 1 | 5) && !app.data.peers.is_empty() {
        " ↑↓ Select   a Allow   x Revoke   ? Help   q Quit"
    } else if a.width < 72 {
        " i Invite  J Join  t Theme  ? Help  q Quit"
    } else {
        " ↑↓ Select   i Invite   J Join   t Theme   v Devices   ? Help   q Quit"
    };
    line(
        f,
        keys,
        0,
        Line::from(key_text.fg(p.main).bold()).bg(p.panel),
    );
    if let Some(dialog) = &app.overlay {
        popup(f, a, p, dialog);
    }
}
