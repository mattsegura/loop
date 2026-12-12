// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
use super::{clean, matches, App, Overlay, PeerStatus, Tab};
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
    pub(super) name: &'static str,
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
        .bg(p.panel);
    let block = if title.is_empty() {
        block
    } else {
        block.title(format!(" {title} ").fg(p.text).bold())
    };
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
            "e  Explore demo    m  Connect an agent    ?  Help".fg(p.muted),
        ));
    }
    if inner.height >= 14 {
        lines.push(Line::raw(""));
        lines.push(Line::from(
            "After starting, press i for your devices or g for a guest.".fg(p.good),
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
        rows.push(kv("Group", peer.loop_side.label(), p));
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
        for (name, grant) in &peer.grant_details {
            rows.push(kv("Access", format!("{name} · {}", grant.label()), p));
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

fn connection(app: &App, peer: &PeerSummary, p: Theme) -> (&'static str, Color) {
    if !super::can_check(peer) {
        return match peer.status {
            PeerStatus::Pending => ("Needs review", p.warn),
            PeerStatus::Revoked => ("Revoked", p.warn),
            _ => ("No access", p.muted),
        };
    }
    match &app.data.links {
        Some(links) if links.iter().any(|l| l.endpoint_id == peer.endpoint_id) => {
            ("Connected", p.good)
        }
        Some(_) => ("Paired", p.muted),
        None => ("Unknown", p.muted),
    }
}

// A saved connection alone never implies that a device can call our tools.
fn sharing(app: &App, peer: &PeerSummary) -> String {
    if peer.status != PeerStatus::Allowed {
        return "No tools".into();
    }
    // The current daemon requires an explicit list of exact names.
    let patterns = peer.allow_targets.as_deref().unwrap_or_default();
    if patterns.is_empty() {
        return "No tools".into();
    }
    let shared: Vec<_> = app
        .data
        .targets
        .iter()
        .filter(|t| (t.kind != "shell" || peer.full_access) && patterns.contains(&t.name))
        .collect();
    match shared.as_slice() {
        [] => "No matching tools".into(),
        [one] => clean(&one.name),
        many => format!("{} tools", many.len()),
    }
}

fn device_card(f: &mut Frame, a: Rect, p: Theme, name: &str, caption: &str) {
    let inner = panel(f, a, p, "");
    line(
        f,
        inner,
        0,
        Line::from(clean(name).fg(p.text).bold()).centered(),
    );
    line(f, inner, 1, Line::from(caption.fg(p.muted)).centered());
}

fn empty(f: &mut Frame, a: Rect, p: Theme) {
    let inner = center(a, 68, 7);
    line(
        f,
        inner,
        0,
        Line::from("Connect a device".fg(p.text).bold()).centered(),
    );
    line(
        f,
        inner,
        2,
        Line::from("i  Your Loop · add your own device".fg(p.main).bold()).centered(),
    );
    line(
        f,
        inner,
        4,
        Line::from("g  Other Loop · choose what to share".fg(p.alt).bold()).centered(),
    );
    line(
        f,
        inner,
        6,
        Line::from("J  Join with ticket    m  Connect an agent".fg(p.muted)).centered(),
    );
}

fn home(f: &mut Frame, a: Rect, p: Theme, app: &App) {
    let Some(peer) = app.data.peers.get(app.selected) else {
        return empty(f, a, p);
    };
    let local = &app.data.status.as_ref().unwrap().name;
    let (status, color) = connection(app, peer, p);
    let check = app.check_for(peer);
    let many = app.data.peers.len() > 1;
    let compact = a.width < 58 || a.height < 12;
    let a = center(a, 72, if compact { 8 } else { 14 });
    let caption = peer.loop_side.label();
    let start = if compact {
        let [left, right] = Layout::horizontal([Min(1), Length(15)]).areas(a);
        line(f, left, 0, clean(&peer.name).fg(p.text).bold());
        line(
            f,
            right,
            0,
            Line::from(format!("● {status}").fg(color).bold()).right_aligned(),
        );
        line(
            f,
            a,
            1,
            format!("{caption}  ·  From {}", clean(local)).fg(p.muted),
        );
        3
    } else {
        let [me, bridge, other] = Layout::horizontal([Ratio(1, 3), Ratio(1, 3), Ratio(1, 3)])
            .areas(area(a, 0, 0, a.width, 4));
        device_card(f, me, p, local, "Your Loop");
        device_card(f, other, p, &peer.name, caption);
        let connected = status == "Connected";
        let dot = if connected { "●" } else { "○" };
        line(
            f,
            bridge,
            1,
            Line::from(format!("{dot} {status}").fg(color).bold()).centered(),
        );
        line(
            f,
            bridge,
            2,
            if connected {
                "─".repeat(bridge.width as usize).fg(color)
            } else {
                "┄".repeat(bridge.width as usize).fg(p.edge)
            },
        );
        5
    };
    let hint = match status {
        "Paired" => "No active connection. Enter to reconnect.",
        "Unknown" => "Check tools to test the connection.",
        "Needs review" => "Open Devices to review this request.",
        "Revoked" | "No access" => "Open Devices to review access.",
        _ => "",
    };
    let local_access = sharing(app, peer);
    let available = if let Some(c) = check {
        c.result.as_str()
    } else if super::can_check(peer) {
        "Not checked yet"
    } else {
        "Unavailable"
    };
    let pad = if compact { 0 } else { 2 };
    let step = if compact { 1 } else { 2 };
    let rows = area(a, 0, start, a.width, step + 1);
    f.render_widget(Block::default().bg(p.panel), rows);
    for (y, label, value) in [
        (0, "You share", local_access.as_str()),
        (step, "You can use", available),
    ] {
        let row = area(rows, pad, y, rows.width - pad, 1);
        let [key, val] =
            Layout::horizontal([Length(if compact { 14 } else { 21 }), Min(1)]).areas(row);
        line(f, key, 0, label.fg(p.muted));
        line(
            f,
            val,
            0,
            value
                .fg(if y == step && check.is_none() {
                    p.muted
                } else {
                    p.text
                })
                .bold(),
        );
    }
    let mut actions = vec![];
    if super::can_check(peer) {
        let button = if check.is_some() {
            " Enter  Check again "
        } else {
            " Enter  Check tools "
        };
        actions.push(button.fg(p.bg).bg(p.main).bold());
        if check.is_some_and(|c| !c.tools.is_empty()) {
            actions.push("  l List".fg(p.main).bold());
        }
    } else {
        actions.push(" 2  Devices ".fg(p.bg).bg(p.main).bold());
    }
    actions.push("   d Details".fg(p.main).bold());
    let y = if compact { 6 } else { 9 };
    line(f, a, y, Line::from(actions).centered());
    if !hint.is_empty() && check.is_none() {
        line(
            f,
            a,
            if compact { 7 } else { 11 },
            Line::from(hint.fg(p.muted)).centered(),
        );
    }
    if many && a.height >= 13 {
        line(
            f,
            a,
            12,
            Line::from("↑ ↓  Switch device".fg(p.muted)).centered(),
        );
    }
}

fn peers(f: &mut Frame, a: Rect, p: Theme, app: &App) {
    if app.data.peers.is_empty() {
        return empty(f, a, p);
    }
    let a = center(a, 88, a.height);
    let columns = Layout::horizontal([Percentage(37), Length(15), Min(1)]);
    // Keep a group heading visible even when scrolling through a long list.
    let height = a.height.saturating_sub(1) as usize;
    let mut offset = app.selected.saturating_sub(height.saturating_sub(2));
    if app.data.peers.get(offset).map(|p| p.loop_side)
        != app.data.peers.get(app.selected).map(|p| p.loop_side)
        && app.selected.saturating_sub(offset) + 3 > height
    {
        offset += 1;
    }
    let mut previous = None;
    let mut y = 0;
    for (i, peer) in app.data.peers.iter().enumerate().skip(offset) {
        if previous != Some(peer.loop_side) {
            if y + 2 > height {
                break;
            }
            let [heading, status, shared] = columns.areas(area(a, 0, y as u16, a.width, 1));
            let color = match peer.loop_side {
                loop_pipe::network::LoopSide::YourLoop => p.main,
                loop_pipe::network::LoopSide::YourAgent => p.good,
                loop_pipe::network::LoopSide::OtherLoop => p.alt,
            };
            line(f, heading, 0, peer.loop_side.label().fg(color).bold());
            line(f, status, 0, "Connection".fg(p.muted));
            line(f, shared, 0, "You share".fg(p.muted));
            previous = Some(peer.loop_side);
            y += 1;
        }
        if y >= height {
            break;
        }
        let row = area(a, 0, y as u16, a.width, 1);
        y += 1;
        let active = i == app.selected;
        if active {
            f.render_widget(Block::default().bg(p.edge), row)
        }
        let [name, link, share] = columns.areas(row);
        let (state, color) = connection(app, peer, p);
        let mark = if active { " ▸ " } else { "   " };
        line(
            f,
            name,
            0,
            format!("{mark}{}", clean(&peer.name))
                .fg(if active { p.main } else { p.text })
                .bold(),
        );
        line(f, link, 0, state.fg(color));
        line(f, share, 0, sharing(app, peer).fg(p.text));
    }
    if !app.demo {
        line(
            f,
            a,
            a.height - 1,
            " Enter Open   a Share   x Remove or revoke"
                .fg(p.main)
                .bold(),
        );
    }
}

fn records(f: &mut Frame, a: Rect, p: Theme, app: &App) {
    let tab = app.tab;
    let n = app.count();
    if tab == Tab::Tools && n == 0 {
        let inner = center(a, 68, 8);
        line(f, inner, 0, "No tools on this device yet".fg(p.text).bold());
        line(
            f,
            inner,
            2,
            "Tools are commands or services you can share.".fg(p.muted),
        );
        line(
            f,
            inner,
            4,
            "In another terminal, add a tool that says hi".fg(p.muted),
        );
        line(
            f,
            inner,
            5,
            "loop expose cmd hi --no-args -- /bin/echo hi"
                .fg(p.main)
                .bold(),
        );
        line(
            f,
            inner,
            7,
            "Then open Devices and press a to share it.".fg(p.muted),
        );
        return;
    }
    let inner = panel(f, a, p, &format!("{}  ·  {n}", tab.label()));
    if n == 0 {
        let text = match tab {
            Tab::Hooks => "No hooks yet. Use loop hook add to create one.",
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
    let offset = app.selected.saturating_sub(height.saturating_sub(1));
    for i in offset..n.min(offset + height) {
        let item = match tab {
            Tab::Tools => {
                let t = &app.data.targets[i];
                let mode = t
                    .share_mode
                    .map_or("manual", loop_pipe::capability::ShareMode::as_str);
                Line::from(vec![
                    format!(" {:<9}", mode).fg(if mode == "personal" { p.good } else { p.muted }),
                    format!(
                        "{:<16}",
                        loop_pipe::capability::boundary(&t.kind, t.allow_args)
                    )
                    .fg(p.alt),
                    format!("{:<22}", clean(&t.name)).fg(p.text).bold(),
                    clean(&t.summary).fg(p.muted),
                ])
            }
            Tab::Hooks => {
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
            if i == app.selected {
                item.bg(p.edge)
            } else {
                item
            },
        );
    }
}

fn popup(f: &mut Frame, a: Rect, p: Theme, overlay: &Overlay, app: &App) {
    let mut lines = Vec::new();
    let width = a.width.saturating_sub(6).min(68);
    let title = match overlay {
        Overlay::Help if a.height < 21 || width < 52 => {
            for entry in [
                "1 Home   2 Devices   3 Tools",
                "Enter  Check tools on Home",
                "d  Details    Esc  Home",
                "i Your Loop  g Other Loop  J Join",
                "Devices   a Share   x Remove",
                "T Agent prompts   P Approvals",
                "4 Hooks   5 Logs   t Theme",
                "q  Quit dashboard",
            ] {
                lines.push(Line::from(entry.fg(p.text)));
            }
            "Shortcuts"
        }
        Overlay::Help => {
            for (key, label) in [
                ("1–3 / Tab", "Home, Devices, Tools"),
                ("Enter", "Check tools on Home"),
                ("d / Esc", "Details / back to Home"),
                ("4 / 5", "Hooks / logs"),
                ("↑ ↓ / j k", "Select a row"),
                ("Ctrl+K / :", "Search commands"),
                ("s / D", "Start / stop Loop"),
                ("i / g / J", "Your Loop / Other Loop / join"),
                ("p", "Automatic sharing in Your Loop"),
                ("P", "Review action and MCP requests"),
                ("T", "Trust an agent or restore review"),
                ("a / x", "Share / remove in Devices"),
                ("t / v", "Theme / supported devices"),
                ("r", "Refresh now"),
                ("q / Ctrl+C", "Leave dashboard, keep Loop running"),
            ] {
                lines.push(kv(key, label, p));
            }
            "Shortcuts"
        }
        Overlay::Setup => {
            lines.push(Line::from(
                "1  Open your agent’s MCP server settings.".fg(p.text),
            ));
            lines.push(Line::from(
                "2  Add a local stdio server named Loop.".fg(p.text),
            ));
            lines.push(Line::from("   Command   loop".fg(p.main).bold()));
            lines.push(Line::from("   Arguments mcp".fg(p.main).bold()));
            lines.push(Line::from(
                "   For a custom device, append --dir and its path.".fg(p.muted),
            ));
            lines.push(Line::from(
                "3  Reconnect and ask which tools you can use.".fg(p.text),
            ));
            lines.push(Line::from(
                "   Press P here to review pending changes.".fg(p.muted),
            ));
            "Connect an agent"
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
        Overlay::Tools(choices, index) | Overlay::GrantTarget { choices, index, .. } => {
            let sharing = matches!(overlay, Overlay::GrantTarget { .. });
            if let Overlay::GrantTarget { label, .. } = overlay {
                lines.push(Line::from(label.as_str().fg(p.text)));
            }
            let count = a.height.saturating_sub(11).clamp(2, 10) as usize;
            for (i, tool) in choices
                .iter()
                .enumerate()
                .skip(index.saturating_sub(count - 1))
                .take(count)
            {
                let boundary = if sharing {
                    app.data
                        .targets
                        .iter()
                        .find(|t| t.name == *tool)
                        .map(|t| loop_pipe::capability::boundary(&t.kind, t.allow_args))
                        .unwrap_or("Unavailable")
                } else {
                    ""
                };
                let row = format!(
                    " {}  {}  {}",
                    if i == *index { "▸" } else { " " },
                    boundary,
                    clean(tool)
                );
                lines.push(Line::from(if i == *index {
                    row.fg(p.bg).bg(p.main).bold()
                } else {
                    row.fg(p.text)
                }));
            }
            lines.push(Line::raw(""));
            let keys = if sharing {
                "Enter Review   p Unlimited   Esc Cancel"
            } else {
                "↑↓ Scroll   Esc Close"
            };
            lines.push(Line::from(keys.fg(p.muted)));
            if sharing {
                "Choose one tool to share"
            } else {
                "Tools you can use"
            }
        }
        Overlay::DeviceName(name) => {
            let manual = app.data.network.as_ref().is_some_and(|n| !n.personal);
            lines.push(Line::from(if manual {
                "Manual sharing is on. Press Esc then p for automatic sharing.".fg(p.warn)
            } else {
                "Your Loop shares personal tools automatically. Manual tools need explicit grants."
                    .fg(p.text)
            }));
            lines.push(Line::from(
                "For someone else, press Esc then g.".fg(p.muted),
            ));
            lines.push(Line::raw(""));
            lines.push(Line::from(if name.is_empty() {
                "❯  Device name, e.g. laptop".fg(p.muted)
            } else {
                format!("❯  {}", clean(name)).fg(p.main)
            }));
            lines.push(Line::from("Enter  Create invite    Esc  Cancel".fg(p.main)));
            "Add to Your Loop"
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
            if s.split_whitespace()
                .map(loop_pipe::network::invite_ticket)
                .any(|t| {
                    loop_pipe::network::decode_network_invite(t)
                        .is_ok_and(|invite| invite.auto_allow)
                })
            {
                lines.push(Line::from("Your Loop shares personal tools automatically. Manual tools need explicit grants.".fg(p.warn)));
            }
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
            let terms = match loop_pipe::network::decode_network_invite(t) {
                Ok(invite) if loop_pipe::network::is_directory_invite(&invite) => {
                    "Other Loop · directory only · no tools shared"
                }
                Ok(invite) if invite.auto_allow => "Your Loop · personal tools shared",
                Ok(_) => "Your Loop · manual sharing",
                Err(_) => "Other Loop · no tools shared",
            };
            lines.push(Line::from(format!("1 use · 1 hour · {terms}").fg(p.warn)));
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
        Overlay::Agents(selected) => {
            let index = app.agent_index(selected);
            if let Some(agent) = app.data.agents.get(index) {
                let max = width.saturating_sub(4) as usize;
                let count = app.data.agents.len();
                lines.push(Line::from(vec![
                    format!("{:.20}", agent.label).fg(p.text).bold(),
                    format!("   {} of {count}", index + 1).fg(p.muted),
                ]));
                lines.push(Line::from(
                    format!("Session {:.8}  ·  PID {}", agent.id, agent.pid).fg(p.muted),
                ));
                let len = agent.cwd.chars().count();
                let cwd = if len > max {
                    let skip = len.saturating_sub(max.saturating_sub(1));
                    format!("…{}", agent.cwd.chars().skip(skip).collect::<String>())
                } else {
                    agent.cwd.clone()
                };
                lines.push(Line::from(cwd.fg(p.muted)));
                lines.push(Line::from(if agent.trusted_at_launch {
                    "Started with --trusted".fg(p.warn)
                } else {
                    "Match the ID with loop_search".fg(p.muted)
                }));
                lines.push(Line::from(if agent.trusted {
                    "Trusted for this session".fg(p.good).bold()
                } else {
                    "Local changes require review".fg(p.text)
                }));
                lines.push(Line::from(if agent.trusted {
                    "Enter  Restore review".fg(p.main).bold()
                } else {
                    "Enter  Trust this agent".fg(p.main).bold()
                }));
                lines.push(Line::from("↑ ↓  Select agent    Esc  Close".fg(p.muted)));
            } else {
                lines.push(Line::from("No eligible agents connected.".fg(p.text)));
                lines.push(Line::from(
                    "Use loop_search from a client running plain loop mcp.".fg(p.muted),
                ));
                lines.push(Line::from("Esc  Close".fg(p.main)));
            }
            "Your Loop · agent prompts"
        }
        Overlay::Reply {
            ticket,
            text,
            review_page,
        } => {
            use super::{reply_preview, REVIEW_PAGE, REVIEW_WIDTH};
            let preview = reply_preview(text);
            let pages = preview.len().div_ceil(REVIEW_PAGE);
            let page = review_page.unwrap_or(pages - 1);
            lines.push(Line::from(
                format!("Request {:.8}   {}/{}", ticket, page + 1, pages).fg(p.muted),
            ));
            for chunk in preview
                .as_bytes()
                .chunks(REVIEW_PAGE)
                .nth(page)
                .unwrap_or_default()
                .chunks(REVIEW_WIDTH)
            {
                lines.push(Line::from(
                    String::from_utf8_lossy(chunk).into_owned().fg(p.text),
                ));
            }
            let keys = if review_page.is_none() {
                "Enter Review   Esc Cancel"
            } else if page + 1 == pages {
                "y Send   e Edit   Esc Cancel"
            } else {
                "← → Read more   e Edit   Esc Cancel"
            };
            lines.push(Line::from(keys.fg(p.main).bold()));
            if review_page.is_some() {
                "Review reply"
            } else {
                "Write a reply"
            }
        }
        Overlay::Review {
            id,
            text,
            page,
            agent,
        } => {
            use super::{REVIEW_PAGE, REVIEW_WIDTH};
            let pages = text.len().div_ceil(REVIEW_PAGE).max(1);
            lines.push(Line::from(
                format!(
                    "Request {}   {}/{}",
                    id.get(..8).unwrap_or(id),
                    page + 1,
                    pages
                )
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
            let keys = if page + 1 == pages && id.starts_with("person/") {
                "r Reply   n Decline   Esc Close"
            } else if page + 1 == pages && id.starts_with("run/") {
                "y Run once  s Run + share  n Deny"
            } else if page + 1 == pages && id.starts_with("access/") {
                "s Share 10 calls for 1h  n Deny"
            } else if page + 1 == pages && agent.is_some() {
                "y Once   T Trust this agent   n Deny"
            } else if page + 1 == pages {
                "y Approve once   n Deny   Esc Close"
            } else {
                "← → Read more    n Deny   Esc Close"
            };
            lines.push(Line::from(keys.fg(p.warn).bold()));
            if id.starts_with("person/") {
                "Question"
            } else {
                "Approval request"
            }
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
    let mut brand = vec![" ∞ LOOP ".fg(p.bg).bg(p.main).bold()];
    brand.push(if app.demo {
        "  ◇ DEMO".fg(p.warn).bold()
    } else if online {
        "  ● ONLINE".fg(p.good).bold()
    } else {
        "  ○ OFFLINE".fg(p.warn).bold()
    });
    let right = if app.data.pending.is_empty() && !app.data.agents.is_empty() {
        format!("T  Agents ({}) ", app.data.agents.len()).fg(p.main)
    } else if app.data.pending.is_empty() {
        "Ctrl+K  More ".to_owned().fg(p.muted)
    } else {
        format!("P  Approvals ({}) ", app.data.pending.len())
            .fg(p.warn)
            .bold()
    };
    let [left, rightbox] = Layout::horizontal([Min(1), Length(right.width() as u16)]).areas(header);
    line(f, left, 0, Line::from(brand));
    line(f, rightbox, 0, right);
    if !Tab::PRIMARY.contains(&app.tab) {
        line(
            f,
            nav,
            0,
            Line::from(vec![
                " Esc  Home    ".fg(p.muted),
                app.tab.label().fg(p.main).bold(),
            ]),
        );
    } else if online {
        let mut tabs = Vec::<Span>::new();
        for (i, tab) in Tab::PRIMARY.into_iter().enumerate() {
            let text = format!(" {} {} ", i + 1, tab.label());
            tabs.push(if tab == app.tab {
                text.fg(p.main).bold().underlined()
            } else {
                text.fg(p.muted)
            });
            tabs.push("  ".into());
        }
        line(f, nav, 0, Line::from(tabs));
    }
    match app.tab {
        Tab::Logs => records(f, body, p, app),
        _ if !online => welcome(f, body, p),
        Tab::Home => home(f, body, p, app),
        Tab::Devices => peers(f, body, p, app),
        Tab::Details if body.height >= 14 => {
            let [traffic, info] = Layout::vertical([Length(5), Min(9)]).areas(body);
            metrics(f, traffic, p, app);
            details(f, info, p, app);
        }
        Tab::Details => details(f, body, p, app),
        Tab::Tools | Tab::Hooks => records(f, body, p, app),
    }
    if app.job.is_some() {
        line(
            f,
            note,
            0,
            format!(" {} Working…", ["◐", "◓", "◑", "◒"][app.frame % 4]).fg(p.main),
        );
    } else if let Some((msg, _)) = &app.notice {
        line(f, note, 0, format!(" {msg}").fg(p.warn));
    } else if let Some(msg) = &app.offline_reason {
        line(f, note, 0, format!(" {msg}").fg(p.warn));
    }
    let many = app.count() > 1;
    let keys_text = if app.job.is_some() {
        " q  Quit dashboard"
    } else if app.overlay.is_some() {
        " Esc  Close"
    } else if !online {
        " v Supported devices    ? Help    q Quit"
    } else if app.demo {
        " ↑↓ Select    ? Help    q Exit demo"
    } else if many
        && (app.tab == Tab::Devices
            || app.tab == Tab::Home && (body.width < 58 || body.height < 13))
    {
        " ↑↓ Select  i Invite  J Join  ? Help  q Quit"
    } else if !matches!(app.tab, Tab::Home | Tab::Devices) {
        if many {
            " ↑↓ Scroll     Esc Home     ? Help     q Quit"
        } else {
            " Esc Home     ? Help     q Quit"
        }
    } else if app.data.peers.is_empty() {
        " v Supported devices    ? Help    q Quit"
    } else {
        " i Add device    J Join    ? Help    q Quit"
    };
    line(
        f,
        keys,
        0,
        Line::from(keys_text.fg(p.main).bold()).bg(p.panel),
    );
    if let Some(dialog) = &app.overlay {
        popup(f, a, p, dialog, app)
    }
}
