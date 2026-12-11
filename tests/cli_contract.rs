// Copyright (c) 2026 Matthew Segura, SPDX-License-Identifier: AGPL-3.0-only
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("loop-cli-{:016x}", getrandom::u64().unwrap()));
        fs::create_dir(&dir).unwrap();
        Self(dir.canonicalize().unwrap())
    }

    fn run(&self, args: &[&str], code: i32) -> Output {
        let output = Command::new(env!("CARGO_BIN_EXE_loop"))
            .current_dir(&self.0)
            .env("HOME", &self.0)
            .env("LOOP_DIR", self.0.join("daemon"))
            .env("TOKIO_WORKER_THREADS", "1")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
        output
    }

    fn json(&self, args: &[&str], code: i32) -> Value {
        let output = self.run(args, code);
        assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
        serde_json::from_slice(&output.stdout).expect("exactly one JSON document on stdout")
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn help_is_local_and_scoped_to_the_requested_command() {
    let s = Sandbox::new();
    let full = s.run(&[], 0);
    assert!(full.stderr.is_empty());
    let text = std::str::from_utf8(&full.stdout).unwrap();
    for usage in [
        "loop help [command [action]]",
        "loop version",
        "loop run [--no-scope] <target>",
        "loop expose",
        "loop hook",
    ] {
        assert!(text.contains(usage), "{usage}");
    }
    for alias in ["help", "--help", "-h"] {
        let out = s.run(&[alias], 0);
        assert!(out.stderr.is_empty());
        assert_eq!(out.stdout, full.stdout);
    }
    for topic in [
        "up", "down", "join", "status", "use", "hook", "expose", "run", "version",
    ] {
        let out = s.run(&[topic, "--help"], 0);
        assert!(out.stderr.is_empty());
        let usage = String::from_utf8(out.stdout).unwrap();
        assert!(usage.contains(&format!("  loop {topic} ")));
        assert!(!usage.contains("  loop peers"));
        assert_eq!(s.run(&["help", topic], 0).stdout, usage.as_bytes());
    }
    for (group, action) in [("hook", "remove"), ("hook", "add"), ("expose", "cmd")] {
        let out = s.run(&[group, action, "--help"], 0);
        assert!(out.stderr.is_empty());
        let usage = String::from_utf8(out.stdout).unwrap();
        assert_eq!(usage.lines().count(), 2);
        assert!(usage.contains(&format!("loop {group} {action} ")));
        assert_eq!(s.run(&["help", group, action], 0).stdout, usage.as_bytes());
    }
    assert!(!s.0.join("daemon").exists());
    assert!(!s.0.join(".loop.json").exists());
}

#[test]
fn version_supports_human_and_machine_readers() {
    let s = Sandbox::new();
    let version = env!("CARGO_PKG_VERSION");
    for alias in ["version", "--version", "-v", "-V"] {
        let out = s.run(&[alias], 0);
        assert_eq!(out.stdout, format!("loop {version}\n").as_bytes());
        assert!(out.stderr.is_empty());
    }
    for args in [["version", "--json"], ["--json", "--version"]] {
        assert_eq!(s.json(&args, 0), json!({"version": version}));
    }
}

#[test]
fn local_scope_write_read_clear_matches_disk_and_json() {
    let s = Sandbox::new();
    let file = s.0.join(".loop.json");
    let updated = s.json(
        &[
            "--json",
            "use",
            "work/git",
            "--deny",
            "work/private",
            "--default-peer",
            "work",
        ],
        0,
    );
    let wanted = json!({"allow":["work/git"], "deny":["work/private"], "defaultPeer":"work"});
    assert_eq!(updated["ok"], true);
    assert_eq!(updated["cleared"], false);
    assert_eq!(updated["file"], json!(file));
    assert_eq!(updated["scope"], wanted);
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&file).unwrap()).unwrap(),
        wanted
    );

    let active = s.json(&["use", "--json"], 0);
    assert_eq!(active["ok"], true);
    assert_eq!(active["scope"]["source"], "project");
    assert_eq!(active["scope"]["file"], json!(file));
    for field in ["allow", "deny", "defaultPeer"] {
        assert_eq!(active["scope"][field], wanted[field]);
    }
    let cleared = s.json(&["use", "--clear", "--json"], 0);
    assert_eq!(
        cleared,
        json!({"ok":true, "cleared":true, "file": file, "scope":null})
    );
    assert!(!file.exists());
}

#[test]
fn plain_errors_use_stderr_and_ignore_json_after_separator() {
    let s = Sandbox::new();
    for args in [&["not-a-command"][..], &["not-a-command", "--", "--json"]] {
        let out = s.run(args, 1);
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8(out.stderr)
            .unwrap()
            .contains("Unknown command \"not-a-command\""));
    }
}

#[test]
fn invalid_arguments_return_structured_errors_before_daemon_access() {
    let s = Sandbox::new();
    for (args, expected) in [
        (&["--json"][..], "Missing command"),
        (&["--json", "status", "--dir"], "--dir requires a path"),
        (&["status", "--dir", "--json"], "--dir requires a path"),
        (&["status", "--dir=", "--json"], "--dir requires a path"),
        (&["--json", "status", "--typo"], "Unexpected argument"),
        (&["down", "extra", "--json"], "Unexpected argument"),
        (&["revoke", "one", "two", "--json"], "Unexpected argument"),
        (&["allow", "one", "two", "--json"], "Unexpected argument"),
        (
            &["expose", "list", "extra", "--json"],
            "Unexpected argument",
        ),
        (
            &["hook", "disable", "one", "two", "--json"],
            "Unexpected argument",
        ),
        (
            &["hook", "remove", "--json"],
            "Usage: loop hook remove <name>",
        ),
        (&["use", "--deny", "--json"], "--deny requires a value"),
        (&["help", "not-a-command", "--json"], "Unknown command"),
        (&["version", "extra", "--json"], "Unexpected argument"),
    ] {
        let reply = s.json(args, 1);
        assert_eq!(reply["ok"], false);
        assert!(
            reply["error"].as_str().unwrap().contains(expected),
            "{args:?}: {reply}"
        );
    }
    assert!(!s.0.join("daemon").exists());
    assert!(!s.0.join(".loop.json").exists());
}

#[test]
fn unavailable_daemon_is_an_error_not_help_or_version() {
    let s = Sandbox::new();
    let reply = s.json(&["status", "--json"], 1);
    assert_eq!(reply["ok"], false);
    assert!(reply["error"]
        .as_str()
        .unwrap()
        .contains("Loop daemon is not running"));

    // These switches belong to the target, so Loop must not print its own help or JSON.
    for args in [
        &["run", "local/demo", "--", "--help", "--json"][..],
        &["run", "local/demo", "--help"],
    ] {
        let out = s.run(args, 1);
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8(out.stderr)
            .unwrap()
            .contains("Loop daemon is not running"));
    }
}
