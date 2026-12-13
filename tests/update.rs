// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
#![cfg(unix)]

use loop_pipe::identity::{hex_encode, random_bytes, sha256_hex};
use serde_json::{json, Value};
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Command};

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn update_checks_verifies_and_replaces_only_the_staged_install() {
    let tmp = Fixture(std::env::temp_dir().join(format!(
        "loop-update-{}",
        hex_encode(&random_bytes::<12>().unwrap())
    )));
    let home = &tmp.0;
    let bin = home.join(".local/bin");
    fs::create_dir_all(&bin).unwrap();
    let exe = bin.join("loop");
    fs::copy(env!("CARGO_BIN_EXE_loop"), &exe).unwrap();
    let fake = bin.join("curl");
    fs::write(&fake, r#"#!/bin/sh
for url do :; done
case "$url" in
  https://api.github.com/repos/mattsegura/loop/releases/latest) exec /bin/cat "$HOME/release" ;;
  https://github.com/mattsegura/loop/releases/download/v99.0.0/loop-*) exec /bin/cat "$HOME/binary" ;;
  https://github.com/mattsegura/loop/releases/download/v99.0.0/SKILL.md) printf 'new skill' ;;
  *) exit 1 ;;
esac
"#).unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    let publish = |version: &str| {
        let assets: Vec<_> = [
            "loop-linux-x64",
            "loop-linux-arm64",
            "loop-darwin-x64",
            "loop-darwin-arm64",
            "SKILL.md",
        ]
        .iter()
        .map(|name| {
            let bytes: &[u8] = if *name == "SKILL.md" {
                b"new skill"
            } else {
                b"replacement"
            };
            json!({"name":name,"digest":format!("sha256:{}",sha256_hex(bytes))})
        })
        .collect();
        fs::write(
            home.join("release"),
            json!({"tag_name":version,"draft":false,"prerelease":false,"assets":assets})
                .to_string(),
        )
        .unwrap();
    };
    let run = |args: &[&str], ok: bool| -> Value {
        let output = Command::new(&exe)
            .env_clear()
            .env("HOME", home)
            .env("PATH", &bin)
            .args(["--json", "update"])
            .args(args)
            .output()
            .unwrap();
        let value: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.success(), ok, "{value}");
        value
    };
    publish("v1.0.0");
    assert_eq!(run(&[], true)["status"], "ahead");
    publish("v99.0.0-beta");
    assert_eq!(run(&[], false)["code"], "update_failed");
    publish("v99.0.0");
    assert_eq!(run(&["--check"], true)["status"], "available");
    fs::write(home.join("binary"), "bad download").unwrap();
    assert!(run(&[], false)["error"]
        .as_str()
        .unwrap()
        .contains("SHA-256 mismatch"));
    let skill = home.join(".agents/skills/loop/SKILL.md");
    fs::create_dir_all(skill.parent().unwrap()).unwrap();
    fs::write(&skill, include_bytes!("../skills/loop/SKILL.md")).unwrap();
    fs::write(home.join("binary"), "replacement").unwrap();
    assert_eq!(run(&[], true)["status"], "updated");
    assert_eq!(fs::read(&exe).unwrap(), b"replacement");
    assert_eq!(fs::read(&skill).unwrap(), b"new skill");
    fs::copy(env!("CARGO_BIN_EXE_loop"), &exe).unwrap();
    assert_eq!(run(&[], true)["skill"], "preserved");
    assert_eq!(fs::read(&skill).unwrap(), b"new skill");
}
