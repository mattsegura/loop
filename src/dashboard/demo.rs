// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
//! Deterministic samples for previewing the dashboard without a daemon.
use super::*;
use loop_pipe::state::{HookStage, PeerStatus};

pub(super) fn populate(app: &mut App) {
    let mut peers = Vec::new();
    for (name, status) in [
        ("studio-mac", PeerStatus::Allowed),
        ("build-server", PeerStatus::Allowed),
        ("kitchen-pi", PeerStatus::Pending),
        ("travel-laptop", PeerStatus::Denied),
    ] {
        peers.push(PeerSummary {
            grant_source: (status == PeerStatus::Allowed).then(|| "individual".to_owned()),
            name: name.into(),
            device_id: format!("demo_{name}"),
            endpoint_id: name.into(),
            status,
            outbound: status != PeerStatus::Pending,
            allow_targets: None,
            full_access: false,
            updated_at: 0,
        });
    }
    let targets = [
        ("preview", "tcp", "localhost:3000"),
        ("build", "cmd", "Run the project build"),
        ("tools", "pipe", "Local tools"),
    ]
    .into_iter()
    .map(|(name, kind, summary)| TargetSummary {
        capability: Default::default(),
        name: name.into(),
        kind: kind.into(),
        summary: summary.into(),
        allowed_subcommands: vec![],
        allow_args: false,
    })
    .collect();
    let hooks = vec![HookRecord {
        name: "audit".into(),
        stage: HookStage::AfterCall,
        program: "record-event".into(),
        fixed_args: vec![],
        target_pattern: None,
        timeout_secs: 5,
        enabled: true,
    }];
    let status = StatusReply {
        ok: true,
        name: "home-base".into(),
        device_id: "demo_home".into(),
        endpoint_id: "home".into(),
        addrs: vec![],
        relay_url: None,
        data_dir: String::new(),
        socket: String::new(),
        peer_count: 4,
        allowed_peers: 2,
        target_count: 3,
        hook_count: 1,
        already_running: true,
    };
    app.data = Snapshot {
        status: Some(status),
        peers,
        targets,
        hooks,
        links: Some(vec![]),
        pending: vec![],
    };
    app.logs = vec![
        "[demo] kitchen-pi requested access",
        "[demo] build-server connected via relay",
        "[demo] studio-mac connected directly",
        "[demo] home-base started",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for n in 0..120 {
        advance(app, n);
    }
}

pub(super) fn advance(app: &mut App, n: usize) {
    let wave = |freq: f64| (n as f64 * freq).sin().mul_add(0.5, 0.5);
    let down = (wave(0.31) * wave(1.34) * 2_400_000. + 180_000.) as u64;
    let up = (wave(0.16) * wave(0.79) * 590_000. + 40_000.) as u64;
    let latency = (19000. + wave(0.26) * 18000. + wave(1.93) * 9000.) as u64;
    app.history.samples.push([down, up, latency]);
    if app.history.samples.len() > 120 {
        app.history.samples.remove(0);
    }
    app.data.links = Some(
        [2200, latency, 4800]
            .iter()
            .enumerate()
            .map(|(i, rtt)| LinkSample {
                endpoint_id: app.data.peers[i].endpoint_id.clone(),
                connection: i,
                received: 0,
                sent: 0,
                rtt_us: Some(*rtt),
                relay: Some(i == 1),
            })
            .collect(),
    );
}
