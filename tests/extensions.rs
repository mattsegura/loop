// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
#![cfg(unix)]
use serde_json::{json, Value};
use std::{fs, os::unix::fs::symlink, path::PathBuf, process::Command};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "lp-ext-{}",
            loop_pipe::identity::hex_encode(&loop_pipe::identity::random_bytes::<8>().unwrap())
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn write(&self, v: &Value) {
        fs::write(self.0.join("loop.json"), v.to_string()).unwrap();
    }
    fn command(&self, args: &[&str], expected: bool) -> String {
        let r = Command::new(env!("CARGO_BIN_EXE_loop"))
            .current_dir(&self.0)
            .arg("--dir")
            .arg(self.0.join("data"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(r.status.success(), expected, "{args:?} {r:?}");
        String::from_utf8(r.stdout).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if self.0.join("data").is_dir() {
            let _ = Command::new(env!("CARGO_BIN_EXE_loop"))
                .arg("--dir")
                .arg(self.0.join("data"))
                .arg("down")
                .output();
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn snapshot_atomic_lifecycle() {
    let f = Fixture::new();
    let mut package = json!({"schemaVersion":1,"name":"demo","version":"1","targets":[
        {"name":"message","kind":"cmd","description":"Print sample","program":"/bin/cat","fixedArgs":["./sample"]},
        {"name":"sample-pipe","kind":"pipe","description":"Echo","program":"/bin/cat"},
        {"name":"sample-tcp","kind":"tcp","description":"Example","address":"127.0.0.1:9876"}
    ]});
    f.write(&package);
    fs::write(f.0.join("sample"), "original").unwrap();
    fs::write(f.0.join("ignored"), "unrelated").unwrap();
    let preview: Value =
        serde_json::from_str(&f.command(&["extension", "inspect", "."], true)).unwrap();
    let digest = preview["digest"].as_str().unwrap();
    assert!(!f.0.join("data").exists());
    f.command(&["up", "--no-relay"], true);
    f.command(
        &[
            "expose",
            "cmd",
            "other",
            "--no-args",
            "--",
            "/bin/echo",
            "kept",
        ],
        true,
    );
    f.command(
        &["extension", "install", ".", "--digest", "incorrect"],
        false,
    );
    f.command(&["extension", "install", ".", "--digest", digest], true);
    f.command(&["extension", "install", "."], false);
    f.command(&["expose", "cmd", "message", "--", "/bin/echo"], false);
    f.command(&["unexpose", "message"], false);
    f.command(&["target", "disable", "message"], false);
    f.command(&["run", "local/message", "--", "extra"], false);
    fs::write(f.0.join("sample"), "changed").unwrap();
    f.command(&["extension", "update", ".", "--digest", digest], false);
    package["targets"][2]["name"] = json!("other");
    f.write(&package);
    f.command(&["extension", "update", "."], false);
    assert_eq!(
        f.command(&["run", "local/message"], true).trim(),
        "original"
    );
    let base = f.0.join("data/extensions");
    assert_eq!(fs::read_dir(&base).unwrap().count(), 1);
    let folder = fs::read_dir(&base).unwrap().next().unwrap().unwrap().path();
    assert!(!folder.join("ignored").exists());
    package["targets"].as_array_mut().unwrap().pop();
    package["version"] = json!("2");
    f.write(&package);
    f.command(&["extension", "update", "."], true);
    assert!(!folder.exists());
    f.command(&["down"], true);
    f.command(&["up", "--no-relay"], true);
    let list: Value =
        serde_json::from_str(&f.command(&["--json", "extension", "list"], true)).unwrap();
    assert_eq!(list["extensions"]["demo"]["version"], "2");
    assert_eq!(f.command(&["run", "local/message"], true).trim(), "changed");
    f.command(&["extension", "remove", "demo"], true);
    f.command(&["run", "local/message"], false);
    assert_eq!(f.command(&["run", "local/other"], true).trim(), "kept");
    assert_eq!(fs::read_dir(base).unwrap().count(), 0);
}

#[test]
fn personal_extension_grants_follow_install_update_and_removal() {
    let host = Fixture::new();
    let client = Fixture::new();
    host.command(&["up", "--name", "sample", "--no-relay"], true);
    client.command(&["up", "--name", "mine", "--no-relay"], true);
    host.command(&["network", "create"], true);
    let invite: Value =
        serde_json::from_str(&host.command(&["--json", "network", "invite", "mine"], true))
            .unwrap();
    client.command(
        &["network", "join", invite["ticket"].as_str().unwrap()],
        true,
    );
    for (action, word) in [("install", "first"), ("update", "second")] {
        host.write(&json!({"schemaVersion":1,"name":"fixture","version":"1","targets":[
            {"name":"read","kind":"cmd","description":"Read example","program":"/bin/echo","fixedArgs":[word]}
        ]}));
        let report: Value =
            serde_json::from_str(&host.command(&["--json", "extension", action, "."], true))
                .unwrap();
        assert_eq!(
            report["grants"],
            json!([{"peer":"mine","targets":["read"]}])
        );
        assert_eq!(client.command(&["run", "sample/read"], true).trim(), word);
    }
    host.command(&["extension", "remove", "fixture"], true);
    client.command(&["run", "sample/read"], false);
}

#[test]
fn upgrading_or_removing_a_package_withdraws_peer_access() {
    let host = Fixture::new();
    let caller = Fixture::new();
    host.write(&json!({"schemaVersion":1,"name":"fixture","version":"1","targets":[
        {"name":"read","kind":"cmd","description":"Read example","program":"/bin/echo","fixedArgs":["ready"]}
    ]}));
    host.command(&["add", "--check", "."], true);
    assert!(!host.0.join("data").exists());
    host.command(&["up", "--name", "sample", "--no-relay"], true);
    caller.command(&["up", "--name", "caller", "--no-relay"], true);
    let invite: Value = serde_json::from_str(&host.command(&["--json", "invite"], true)).unwrap();
    caller.command(
        &[
            "join",
            invite["ticket"].as_str().unwrap(),
            "--name",
            "caller",
            "--no-relay",
        ],
        true,
    );
    host.command(
        &[
            "add",
            "direct",
            "--desc",
            "Example",
            "--",
            "/bin/echo",
            "direct",
        ],
        true,
    );
    host.command(&["allow", "caller", "--only", "direct"], true);
    assert_eq!(
        caller.command(&["run", "sample/direct"], true).trim(),
        "direct"
    );
    host.command(&["target", "disable", "direct"], true);
    caller.command(&["run", "sample/direct"], false);
    host.command(&["target", "enable", "direct"], true);
    caller.command(&["run", "sample/direct"], false);
    host.command(&["add", "."], true);
    for change in [
        ["extension", "update", "."],
        ["extension", "remove", "fixture"],
    ] {
        caller.command(&["run", "sample/read"], false);
        host.command(&["allow", "caller", "--only", "read"], true);
        assert_eq!(
            caller.command(&["run", "sample/read"], true).trim(),
            "ready"
        );
        host.command(&change, true);
        caller.command(&["run", "sample/read"], false);
    }
    host.command(&["add", "."], true);
    caller.command(&["run", "sample/read"], false);
}

#[test]
fn inspection_fails_closed() {
    let f = Fixture::new();
    symlink("/bin/cat", f.0.join("link")).unwrap();
    for target in [
        json!({"kind":"tcp","address":"0.0.0.0:1234"}),
        json!({"kind":"shell"}),
        json!({"kind":"cmd","program":"./link"}),
        json!({"kind":"cmd","program":"/bin/cat","fixedArgs":["./../file"]}),
        json!({"kind":"cmd","program":"/bin/cat","noArgs":false}),
        json!({"kind":"cmd","program":"/bin/cat","unexpected":true}),
    ] {
        let mut package = json!({"schemaVersion":1,"name":"demo","version":"1","targets":[target]});
        package["targets"][0]["description"] = json!("Test");
        package["targets"][0]["name"] = json!("test");
        f.write(&package);
        f.command(&["extension", "inspect", "."], false);
    }
}

#[test]
fn direct_connections_keep_settings_without_grants() {
    let f = Fixture::new();
    f.command(&["up", "--no-relay"], true);
    let add = [
        "add",
        "example",
        "--desc",
        "Example",
        "--",
        "/bin/echo",
        "ready",
    ];
    f.command(&add, true);
    f.command(&["target", "disable", "example"], true);
    f.command(&["down"], true);
    f.command(&["up", "--no-relay"], true);
    let list: Value = serde_json::from_str(&f.command(&["target", "list"], true)).unwrap();
    assert_eq!(list["connections"]["example"]["enabled"], false);
    f.command(&["run", "local/example"], false);
    f.command(&add, false);
    f.command(&["expose", "tcp", "example", ":9988"], false);
    f.write(
        &json!({"schemaVersion":1,"name":"demo","version":"1","targets":[
        {"name":"example","kind":"cmd","description":"Test","program":"/bin/echo"}]}),
    );
    f.command(&["extension", "install", "."], false);
    f.command(&["target", "enable", "example"], true);
    assert_eq!(f.command(&["run", "local/example"], true).trim(), "ready");
    f.command(
        &[
            "expose",
            "cmd",
            "example",
            "--no-args",
            "--",
            "/bin/echo",
            "updated",
        ],
        true,
    );
    assert_eq!(f.command(&["run", "local/example"], true).trim(), "updated");
    f.command(&["target", "disable", "example"], true);
    f.command(&["target", "remove", "example"], true);
    f.command(&["target", "inspect", "example"], false);
    f.command(&add, true);
}

#[test]
fn discover_interfaces_without_running_source() {
    let f = Fixture::new();
    f.command(&["up", "--no-relay"], true);
    fs::write(f.0.join("package.json"), "{}").unwrap();
    fs::write(f.0.join("sample.zip"), "no extraction").unwrap();
    let _listener = std::os::unix::net::UnixListener::bind(f.0.join("socket")).unwrap();
    let detect = |input| -> Value {
        let out = f.command(&["add", "--discover", input], true);
        assert!(!out.contains("private-value"));
        serde_json::from_str(&out).unwrap()
    };
    for (input, kind) in [
        ("https://github.com/org/demo", "repository"),
        ("github:org/demo", "repository"),
        ("http://127.0.0.1:8799/a?token=private-value", "http"),
        (":8799", "tcp"),
        ("socket", "unix"),
        ("sample.zip", "archive"),
        (".", "directory"),
    ] {
        assert_eq!(detect(input)["source"]["kind"], kind);
    }
    assert_eq!(detect(".")["source"]["markers"], json!(["package.json"]));
    assert_eq!(
        detect("https://127.0.0.1.example.org")["source"]["loopback"],
        false
    );
    assert_eq!(detect("http://[::1]:8000")["source"]["loopback"], true);
    assert_eq!(detect("/bin/echo")["localExecutable"], "/bin/echo");
    f.command(&["add", "--discover", ":99999"], false);
}
