// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::path::Path;

use super::{help_text, print_json, VERSION};

fn schema(topic: &[&str]) -> Result<Value> {
    let mut commands = std::collections::BTreeMap::<String, Vec<&str>>::new();
    for line in help_text()
        .lines()
        .filter_map(|l| l.strip_prefix("  loop "))
    {
        let mut words = line.split_whitespace();
        let name = words.next().unwrap();
        if name.starts_with('[') {
            continue;
        }
        let key = match name {
            "network" | "expose" | "agents" => format!("{name} {}", words.next().unwrap()),
            _ => name.to_owned(),
        };
        if topic.is_empty() || key == topic.join(" ") || (topic.len() == 1 && name == topic[0]) {
            commands.entry(key).or_default().push(line);
        }
    }
    if commands.is_empty() {
        bail!("Unknown help topic. Run loop help");
    }
    let entries: Vec<_> = commands.into_iter().map(|(name, usage)| {
        let mut entry = json!({"name":name, "usage":usage});
        match name.as_str() {
            "update" => {
                entry["options"] = json!({"--check":"boolean, report only"});
                entry["example"] = json!("loop --json update --check");
            }
            "run" => {
                entry["arguments"] = json!({"target":"string","args":"string[] after --"});
                entry["options"] = json!({"--pty":"boolean (alias -t), allocate interactive PTY","--dry-run":"boolean","--no-input":"boolean","--timeout":"positive integer seconds","--operation-id":"string"});
                entry["example"] = json!("loop --json run --no-input --dry-run studio/git -- status");
            }
            "pipe" => {
                entry["arguments"] = json!({"target":"string","args":"optional string[] after --"});
                entry["example"] = json!("loop pipe studio/fs-mcp");
            }
            "allow" => {
                entry["arguments"] = json!({"peer":"string"});
                entry["options"] = json!({"--only":"comma-separated target patterns","--all":"boolean, full trusted access","--ttl":"duration e.g. 30m, 1h, 2d"});
                entry["example"] = json!("loop allow laptop --only screen --ttl 1h");
            }
            "invite" => {
                entry["options"] = json!({"--auto-allow":"boolean","--only":"comma-separated target patterns","--grant-ttl":"duration e.g. 1h","--ttl":"invite duration e.g. 1h","--ttl-hours":"integer hours","--max-uses":"positive integer"});
                entry["example"] = json!("loop invite --auto-allow --only screen --grant-ttl 1h");
            }
            "search" | "map" | "inventory" => {
                entry["options"] = json!({"--peer":"string"});
                if name != "inventory" { entry["arguments"] = json!({"query":"optional string"}); }
                entry["example"] = json!(format!("loop --json {name} --peer studio"));
            }
            "inspect" => {
                entry["arguments"] = json!({"target":"exact machine/name"});
                entry["example"] = json!("loop --json inspect studio/git");
            }
            _ => {}
        }
        entry
    }).collect();
    Ok(
        json!({"schemaVersion":1,"version":VERSION,"globalOptions":{"--dir":"path","--json":"boolean"},"commands":entries}),
    )
}

pub fn help(args: &[String], json_mode: bool) -> Result<bool> {
    let words: Vec<_> = args
        .iter()
        .take_while(|s| *s != "--")
        .map(String::as_str)
        .collect();
    let (topic, machine) = match words.as_slice() {
        [] if args.is_empty() => (&[][..], json_mode),
        ["schema" | "help", "-h" | "--help"] => (&words[..1], json_mode),
        ["schema", rest @ ..] => (rest, true),
        ["help" | "--help" | "-h", rest @ ..] => (rest, json_mode),
        _ => {
            let Some(i) = words.iter().position(|w| matches!(*w, "-h" | "--help")) else {
                return Ok(false);
            };
            let n = if matches!(words[0], "network" | "expose" | "agents") && i > 1 {
                2
            } else {
                1
            };
            (&words[..n], json_mode)
        }
    };
    if machine {
        print_json(&schema(topic)?);
    } else if topic.is_empty() {
        println!("{}", help_text());
    } else {
        let doc = schema(topic)?;
        for command in doc["commands"].as_array().unwrap() {
            for usage in command["usage"].as_array().unwrap() {
                println!("  loop {}", usage.as_str().unwrap());
            }
            if let Some(example) = command["example"].as_str() {
                println!("Example: {example}");
            }
        }
        println!("Global options: --dir <path> --json");
        if topic == ["update"] {
            println!("Install the latest stable GitHub release for installer-managed copies. --check only reports availability. Homebrew users should run brew upgrade mattsegura/tap/loop.");
        }
        if topic == ["run"] {
            println!("Dry runs only parse arguments. --no-input sends EOF. A timeout stops waiting and the outcome may be unknown. Operation IDs block duplicate attempts in this data directory, including after failures. They do not replay results.");
        }
    }
    Ok(true)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RunOptions {
    pub pty: bool,
    pub dry_run: bool,
    pub no_input: bool,
    pub timeout: Option<u32>,
    pub operation_id: Option<String>,
}

impl RunOptions {
    pub fn parse(&mut self, args: &[String], i: &mut usize) -> Result<bool> {
        match args[*i].as_str() {
            "--pty" | "-t" => self.pty = true,
            "--dry-run" => self.dry_run = true,
            "--no-input" => self.no_input = true,
            "--timeout" => {
                let value = super::next_val(args, i, "--timeout")?;
                self.timeout =
                    Some(
                        value.parse().ok().filter(|n| *n > 0).ok_or_else(|| {
                            anyhow!("--timeout requires positive integer seconds")
                        })?,
                    );
                return Ok(true);
            }
            "--operation-id" => {
                let id = super::next_val(args, i, "--operation-id")?;
                if id.is_empty()
                    || id.len() > 128
                    || !id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
                {
                    bail!("--operation-id requires 1-128 ASCII letters, digits, dots, underscores or hyphens");
                }
                self.operation_id = Some(id.to_owned());
                return Ok(true);
            }
            _ => return Ok(false),
        }
        *i += 1;
        Ok(true)
    }
}

pub fn reserve(dir: &Path, id: &str) -> Result<()> {
    let operations = dir.join("operations");
    if !dir.is_dir() {
        bail!("Loop data directory unavailable. Check loop status");
    }
    loop_pipe::sys::ensure_private_dir(&operations)?;
    let path = operations.join(loop_pipe::identity::sha256_hex(id.as_bytes()));
    match std::fs::File::create_new(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => bail!("Operation ID already used. Verify the previous outcome before issuing another operation"),
        Err(e) => Err(e.into()),
    }
}

pub fn error(err: &anyhow::Error) -> Value {
    let message = format!("{err:#}");
    let (code, hint) = if message.starts_with("Update failed") {
        (
            "update_failed",
            "Check connectivity, install location and release availability.",
        )
    } else if message.starts_with("Operation ID already") {
        (
            "duplicate_operation",
            "Check the prior outcome. Do not retry automatically.",
        )
    } else if message.starts_with("Loop daemon is not running") {
        (
            "daemon_unavailable",
            "Check loop status and the selected --dir.",
        )
    } else if message.starts_with("Target not visible") {
        (
            "target_unavailable",
            "Check loop inventory and loop doctor.",
        )
    } else if [
        "Usage:",
        "Unknown ",
        "Unexpected argument",
        "Unexpected extra",
        "--",
    ]
    .iter()
    .any(|s| message.starts_with(s))
    {
        (
            "invalid_arguments",
            "Run loop schema or loop COMMAND --help.",
        )
    } else {
        (
            "command_failed",
            "Check loop doctor and verify the outcome before retrying.",
        )
    };
    json!({"ok":false,"error":message,"code":code,"retryable":false,"hint":hint})
}
