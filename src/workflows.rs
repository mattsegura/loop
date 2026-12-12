//! CLI workflows for local controllers.
use anyhow::{anyhow, bail, ensure, Context, Result};
use loop_pipe::{
    capability::{Effect, Manifest},
    client::{rpc_call, run_capture},
    operations::{control, digest, map, new_id, Action, Job, Outcome},
    protocol::DaemonRequest,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn find_program(program: &str) -> Result<PathBuf> {
    #[cfg(unix)]
    let executable = |p: &Path| {
        use std::os::unix::fs::PermissionsExt;
        p.metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    #[cfg(not(unix))]
    let executable = |p: &Path| p.metadata().is_ok_and(|m| m.is_file());
    let path = if program.contains('/') {
        let p = PathBuf::from(program);
        ensure!(executable(&p), "No executable at this path");
        p
    } else {
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .map(|p| p.join(program))
            .find(|p| executable(p))
            .context("Program missing from PATH")?
    };
    Ok(std::path::absolute(path)?)
}

fn manifest(args: &[String]) -> Result<(Manifest, bool)> {
    let (args, check) = match args.split_first() {
        Some((flag, rest)) if flag == "--check" => (rest, true),
        _ => (args, false),
    };
    let m = match args {
        [file] => {
            ensure!(std::fs::metadata(file)?.len() <= 16384, "Manifest too large");
            serde_json::from_slice(&std::fs::read(file)?)
                .context("Expected a Loop JSON capability manifest")?
        }
        [name, flag, desc, sep, program, rest @ ..] if flag == "--desc" && sep == "--" => {
            let path = find_program(program)?;
            Manifest {
                name: name.clone(),
                description: desc.clone(),
                program: path.to_str().context("Non-UTF8 program path")?.to_owned(),
                fixed_args: rest.to_vec(),
                allowed_subcommands: vec![],
                capability: Default::default(),
            }
        }
        _ => bail!("Use loop add [--check] <manifest.json> or loop add [--check] <name> --desc <description> -- <program> [fixed args]"),
    };
    Ok((m, check))
}

async fn discover(dir: &Path, name: &str) -> Result<Value> {
    let program = find_program(name).ok();
    let visible = map(dir, super::current_cwd_string(), None).await?;
    let query = name.to_lowercase();
    let matches = visible
        .targets
        .iter()
        .filter(|t| {
            t.target.to_lowercase().contains(&query)
                || t.summary.to_lowercase().contains(&query)
                || t.capability.id.to_lowercase().contains(&query)
        })
        .map(|t| &t.target)
        .collect::<Vec<_>>();
    let next = if !matches.is_empty() {
        "Review existing targets with loop map before adding another."
    } else if program.is_some() {
        "Choose fixed arguments. Preview loop add --check <name> --desc <description> -- <program> [args]."
    } else {
        "Find an installed CLI, a device driver, a reachable service or an MCP server on the host. Run loop --help for exposure options."
    };
    Ok(json!({"existing":matches,"localExecutable":program,"nextStep":next}))
}

async fn verify(dir: &Path, target: &str, json_mode: bool) -> Result<i32> {
    let (peer, name) = target
        .split_once('/')
        .context("Use loop verify <provider>/<target>")?;
    let cwd = super::current_cwd_string();
    let m = map(dir, cwd.clone(), Some(peer.to_owned())).await?;
    ensure!(m.machines.len() == 1, "Choose one reachable provider");
    let action = m
        .targets
        .iter()
        .find(|t| t.name == name)
        .context("Target unavailable. Run loop doctor first")?;
    let check = action.capability.verification.as_deref().unwrap_or(name);
    let verifier = m
        .targets
        .iter()
        .find(|t| t.name == check)
        .context("Verification target is not visible")?;
    ensure!(
        verifier.kind == "cmd"
            && !verifier.allow_args
            && verifier.capability.effect == Effect::ReadOnly,
        "Verification requires a visible, fixed command declared readOnly"
    );
    ensure!(
        loop_pipe::state::validate_target_name(check)? == check,
        "Invalid verification target name"
    );
    let req = DaemonRequest::Run {
        target: format!("{peer}/{check}"),
        args: vec![],
        cwd,
        no_scope: false,
    };
    tracked(dir, req, new_id()?, json_mode).await
}

fn submit(args: &[String]) -> Result<Action> {
    let mut parts = args.iter();
    let mut providers = vec![];
    let mut id = None;
    let target = loop {
        match parts.next().map(String::as_str) {
            Some("--operation-id") if id.is_none() => id = Some(parts.next().context("Missing ID")?.clone()),
            Some("--providers") if providers.is_empty() => {
                providers = parts.next().context("Missing providers")?.split(',').map(str::to_owned).collect();
            }
            Some(s) if !s.starts_with('-') => break s.to_owned(),
            _ => bail!("Use loop submit [--operation-id ID] [--providers a,b] <peer/target or capability> [-- args...]"),
        }
    };
    if let Some(sep) = parts.next() {
        ensure!(sep == "--", "Pass job arguments after --");
    }
    let job = Job {
        target,
        args: parts.cloned().collect(),
        providers,
        cwd: super::current_cwd_string().context("No current directory")?,
    };
    Ok(Action::Submit {
        id: id.unwrap_or(new_id()?),
        job,
        scope: String::new(),
    })
}
pub async fn tracked(dir: &Path, req: DaemonRequest, id: String, json_mode: bool) -> Result<i32> {
    let DaemonRequest::Run { ref target, .. } = req else {
        bail!("Expected a command")
    };
    control(
        dir,
        Action::Begin {
            id: id.clone(),
            digest: digest(&req)?,
            target: target.clone(),
            scope: String::new(),
        },
    )
    .await?;
    // A tracked invocation has a complete, replay-identifiable request. No live stdin.
    let response = run_capture(dir, &req, None).await;
    let state = match &response {
        Ok(c) if c.pre_exec => Outcome::Failed,
        Ok(c) if c.timed_out || c.error.is_some() => Outcome::Unknown,
        Ok(c) if c.exit_code == 0 => Outcome::Succeeded,
        Ok(_) => Outcome::Failed,
        Err(_) => Outcome::Unknown,
    };
    let receipt = control(
        dir,
        Action::Finish {
            id: id.clone(),
            state,
        },
    )
    .await
    .context("Unable to finalize receipt. Verify at the provider before retrying")?;
    let c = response.with_context(|| {
        format!("Operation {id} has unknown outcome. Check the provider before retrying.")
    })?;
    if json_mode {
        super::print_json(
            &json!({"ok":c.exit_code==0&&c.error.is_none()&&!c.timed_out,"exitCode":c.exit_code,"error":c.error,"timedOut":c.timed_out,"truncated":c.truncated,"stdout":String::from_utf8_lossy(&c.stdout),"stderr":String::from_utf8_lossy(&c.stderr),"receipt":receipt}),
        );
    } else {
        use std::io::Write;
        std::io::stdout().write_all(&c.stdout)?;
        std::io::stderr().write_all(&c.stderr)?;
        if let Some(e) = c.error {
            eprintln!("{e}");
        }
        eprintln!("Operation {id}  {}", receipt["status"]);
    }
    Ok(c.exit_code)
}
async fn doctor(dir: &Path, args: &[String]) -> Result<Value> {
    ensure!(args.len() <= 1, "Usage: loop doctor [peer[/target]]");
    let peer = args
        .first()
        .map(|s| s.split('/').next().unwrap().to_owned());
    if let Err(e) = rpc_call(dir, &DaemonRequest::Status).await {
        return Ok(
            json!({"ok":false,"daemon":"unreachable","error":e.to_string(),"nextStep":"Run loop up with the same --dir, then run loop doctor again."}),
        );
    }
    let cwd = super::current_cwd_string();
    let m = map(dir, cwd, peer).await?;
    let mut issues = vec![];
    if m.machines.is_empty() {
        issues.push(
            "Unknown provider. Check loop peers and loop network status on this controller."
                .to_owned(),
        );
    }
    for h in &m.machines {
        if h.availability == "pending" {
            issues.push(format!("{} is reachable and awaiting approval. On that host review loop peers, then use loop allow <device> --only <target>.",h.name));
        } else if !h.online {
            issues.push(format!(
                "{} is unreachable. Check loop status there, then run loop map --peer {}.",
                h.name, h.name
            ));
        } else if h.error.is_some() {
            issues.push(format!(
                "{} denied discovery. Check loop access on that host.",
                h.name
            ));
        }
    }
    let requested = args.first().and_then(|t| t.split_once('/')).map(|(_, n)| n);
    if issues.is_empty()
        && !m
            .targets
            .iter()
            .any(|t| requested.is_none_or(|n| n == t.name))
    {
        issues.push("No matching visible target. Check loop use here and loop expose list and loop access on the provider.".to_owned());
    }
    Ok(
        json!({"ok":issues.is_empty(),"daemon":"online","machines":m.machines,"scope":m.scope,"targets":m.targets.iter().map(|t|&t.target).collect::<Vec<_>>(),"issues":issues}),
    )
}
pub async fn run(dir: &Path, sub: &str, args: &[String], json_mode: bool) -> Result<i32> {
    if let ("verify", [target]) = (sub, args) {
        return verify(dir, target, json_mode).await;
    }
    if let ("add", [flag, name]) = (sub, args) {
        if flag == "--discover" {
            super::print_json(&discover(dir, name).await?);
            return Ok(0);
        }
    }
    let report = if sub == "doctor" {
        doctor(dir, args).await?
    } else {
        let action = match (sub, args) {
            ("add", _) => {
                let (manifest, check) = manifest(args)?;
                Action::Add {
                    manifest: Box::new(manifest),
                    check,
                }
            }
            ("describe", [name, file]) => {
                ensure!(
                    std::fs::metadata(file)?.len() <= 4096,
                    "Capability metadata too large"
                );
                let capability = serde_json::from_slice(&std::fs::read(file)?)?;
                Action::Describe {
                    name: name.to_owned(),
                    capability,
                }
            }
            ("access", []) => Action::Access,
            ("submit", _) => submit(args)?,
            ("jobs", []) => Action::List,
            ("jobs", [flag, after]) if flag == "--after" => Action::ListAfter {
                after: after.clone(),
            },
            ("receipt" | "job", [id]) => Action::Inspect {
                id: id.clone(),
                scope: None,
            },
            ("cancel", [id]) => Action::Cancel { id: id.clone() },
            _ => return Err(anyhow!("Check loop --help for {sub} usage")),
        };
        control(dir, action).await?
    };
    if json_mode {
        super::print_json(&report);
    } else if sub == "access" {
        let rows = report["access"]
            .as_array()
            .context("Missing peer details")?;
        if rows.is_empty() {
            println!("No peers. No remote grants.");
        }
        for p in rows {
            println!(
                "{} ({})  {} · {}  targets {}  patterns {}  full access {}",
                p["peer"].as_str().unwrap_or("?"),
                p["deviceId"].as_str().unwrap_or("?"),
                p["source"].as_str().unwrap_or("?"),
                p["inbound"].as_str().unwrap_or("?"),
                p["targets"],
                p["patterns"],
                p["fullAccess"]
            );
        }
    } else if sub == "doctor" {
        if report["ok"] == true {
            println!("Loop is online. Visible targets {}", report["targets"]);
        }
        if let Some(step) = report["nextStep"].as_str() {
            println!("{step}");
        }
        for i in report["issues"].as_array().into_iter().flatten() {
            println!("{}", i.as_str().unwrap_or_default());
        }
    } else if sub == "add" {
        let name = report["name"].as_str().unwrap_or_default();
        println!(
            "{} {name}. Existing grants matching this target {}",
            if report["installed"] == true {
                "Added"
            } else {
                "Checked"
            },
            report["visibleTo"]
        );
        if report["installed"] == true {
            println!("Review loop access before sharing. For a read-only check use loop verify local/{name}.");
        }
    } else {
        super::print_json(&report);
    }
    Ok(if report["ok"] == false { 1 } else { 0 })
}
