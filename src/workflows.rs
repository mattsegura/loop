//! CLI workflows for local controllers.
use anyhow::{anyhow, bail, ensure, Context, Result};
use loop_pipe::{
    capability::{Effect, Manifest, ShareMode},
    client::{rpc_call, run_capture},
    operations::{control, digest, map, new_id, Action, Job, Outcome},
    protocol::{DaemonData, DaemonRequest},
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub(super) fn find_program(program: &str) -> Result<PathBuf> {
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

pub(super) fn manifest(args: &[String]) -> Result<(Manifest, bool)> {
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
                share_mode: None,
            }
        }
        [name, flag, desc, mode, sep, program, rest @ ..]
            if flag == "--desc" && matches!(mode.as_str(), "--personal" | "--manual") && sep == "--" =>
        {
            let path = find_program(program)?;
            Manifest {
                name: name.clone(),
                description: desc.clone(),
                program: path.to_str().context("Non-UTF8 program path")?.to_owned(),
                fixed_args: rest.to_vec(),
                allowed_subcommands: vec![],
                capability: Default::default(),
                share_mode: Some(if mode == "--personal" {
                    ShareMode::Personal
                } else {
                    ShareMode::Manual
                }),
            }
        }
        _ => bail!("Use loop add [--check] <manifest.json> or loop add [--check] <name> --desc <description> [--personal|--manual] -- <program> [fixed args]"),
    };
    Ok((m, check))
}

// Classify explicit inputs only. Never contact the supplied endpoint, execute
// project code, or copy URL credentials and query parameters into the report.
fn source_hint(input: &str) -> Result<Option<(Value, &'static str)>> {
    if input.starts_with("github:") {
        return Ok(Some((json!({"kind":"repository"}), REPOSITORY_STEP)));
    }
    if input.contains("://") {
        let url = url::Url::parse(input).context("Invalid source URL")?;
        ensure!(
            matches!(url.scheme(), "http" | "https"),
            "Use an HTTP(S) URL or a local path"
        );
        if url.host_str() == Some("github.com")
            && url.path().split('/').filter(|p| !p.is_empty()).count() >= 2
            || url.path().ends_with(".git")
        {
            return Ok(Some((json!({"kind":"repository"}), REPOSITORY_STEP)));
        }
        let port = url
            .port_or_known_default()
            .context("Missing service port")?;
        ensure!(port != 0, "Invalid port");
        let local = match url.host() {
            Some(url::Host::Domain("localhost")) => true,
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        return Ok(Some((
            json!({"kind":"http","loopback":local,"port":port}),
            if local {
                SERVICE_STEP
            } else {
                "Review the API and authentication. Connect a provider-side client or a fixed command for the intended action."
            },
        )));
    }
    if let Some(port) = input.strip_prefix(':') {
        let port = port.parse::<u16>().context("Use :PORT")?;
        ensure!(port != 0, "Invalid port");
        return Ok(Some((json!({"kind":"tcp","port":port}), SERVICE_STEP)));
    }
    let path = Path::new(input);
    if path.is_dir() {
        let markers: Vec<_> = [
            "loop.json",
            "package.json",
            "pyproject.toml",
            "requirements.txt",
            "Cargo.toml",
            "go.mod",
            "Dockerfile",
            "compose.yaml",
            "openapi.json",
            "openapi.yaml",
            "SKILL.md",
            "README.md",
        ]
        .into_iter()
        .filter(|file| path.join(file).is_file())
        .collect();
        let next = if markers.contains(&"loop.json") {
            "Check whether this is a Loop package with loop extension inspect DIR. Direct exposure is also available."
        } else {
            REPOSITORY_STEP
        };
        return Ok(Some((json!({"kind":"directory","markers":markers}), next)));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if path.metadata().is_ok_and(|m| m.file_type().is_socket()) {
            return Ok(Some((json!({"kind":"unix"}),"Verify the socket protocol and access. Use loop expose unix NAME /absolute/path for whole-socket access.")));
        }
    }
    if path.is_file()
        && [".zip", ".tar", ".tar.gz", ".tgz", ".tar.xz"]
            .iter()
            .any(|suffix| input.to_ascii_lowercase().ends_with(suffix))
    {
        return Ok(Some((json!({"kind":"archive"}),"Review the archive and extract safely into a fresh directory. Run loop add --discover DIR there.")));
    }
    Ok(None)
}

const REPOSITORY_STEP: &str = "Review the source, setup scripts and dependencies. Verify the CLI, MCP server or local service on the provider, then use loop add or loop expose. No Loop package required.";
const SERVICE_STEP: &str = "Verify the local listener and protocol. Use loop expose tcp NAME ADDRESS for the whole service or a fixed command for one action.";

pub(super) async fn discover(dir: &Path, name: &str) -> Result<Value> {
    let hint = source_hint(name)?;
    let program = if hint.is_none() {
        find_program(name).ok()
    } else {
        None
    };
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
    } else if let Some((_, step)) = &hint {
        *step
    } else if program.is_some() {
        "Choose fixed arguments. Preview loop add --check <name> --desc <description> -- <program> [args]."
    } else {
        "Find an installed CLI, a device driver, a reachable service or an MCP server on the host. Run loop --help for exposure options."
    };
    Ok(
        json!({"existing":matches,"localExecutable":program,"source":hint.as_ref().map(|(value,_)|value),"nextStep":next}),
    )
}

// For read-only discovery, narrow the map to the same key a run would use.
// A dotted peer label is still valid outside an assigned namespace.
async fn discovery_target(dir: &Path, target: &str) -> Result<String> {
    if !target.contains('/') && target.contains('.') {
        let request = DaemonRequest::Network {
            action: loop_pipe::network::Action::Status,
        };
        if let Ok(DaemonData::Network(network)) = rpc_call(dir, &request).await {
            let name = target.trim().to_lowercase();
            if let Some((key, _)) = loop_pipe::binding::resolve(&network.bindings, &name)? {
                return Ok(format!("{key}/{name}"));
            }
        }
    }
    Ok(target.to_owned())
}

async fn verify(dir: &Path, target: &str, json_mode: bool) -> Result<i32> {
    let target = discovery_target(dir, target).await?;
    let (peer, name) = target
        .split_once('/')
        .context("Use loop verify <resource.action|provider/target>")?;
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
        operation_id: None,
        target: format!("{peer}/{check}"),
        args: vec![],
        cwd,
        no_scope: false,
    };
    tracked(dir, req, new_id()?, json_mode, false).await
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
pub async fn tracked(
    dir: &Path,
    mut req: DaemonRequest,
    id: String,
    json_mode: bool,
    capture_stdin: bool,
) -> Result<i32> {
    let DaemonRequest::Run {
        ref target,
        ref args,
        ref mut operation_id,
        ..
    } = req
    else {
        bail!("Expected a command")
    };
    *operation_id = Some(id.clone());
    let args_digest = Some(digest(args)?);
    // Read to EOF before reserving. A partial input must never start work.
    let (input, fingerprint) = if capture_stdin {
        use std::io::Read;
        const LIMIT: u64 = 1024 * 1024;
        let mut bytes = Vec::new();
        std::io::stdin().take(LIMIT + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= LIMIT as usize, "Tracked stdin exceeds 1 MiB");
        let hash = digest(&(&req, loop_pipe::identity::sha256_hex(&bytes)))?;
        (Some(bytes), hash)
    } else {
        (None, digest(&req)?)
    };
    control(
        dir,
        Action::Begin {
            id: id.clone(),
            digest: fingerprint,
            target: target.clone(),
            scope: String::new(),
            args_digest,
        },
    )
    .await?;
    let response = run_capture(dir, &req, input.as_deref()).await;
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
fn key_permissions(dir: &Path, fix: bool) -> Result<(bool, bool)> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let key = dir.join("device.key");
    let valid = |m: &std::fs::Metadata| {
        m.is_file() && m.nlink() == 1 && m.uid() == loop_pipe::sys::geteuid() && m.len() == 32
    };
    let Some(meta) = key.symlink_metadata().ok().filter(&valid) else {
        return Ok((false, false));
    };
    if meta.mode() & 0o077 == 0 {
        return Ok((true, false));
    }
    if !fix {
        return Ok((false, false));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&key)?;
    let current = file.metadata()?;
    ensure!(
        valid(&current) && meta.ino() == current.ino() && meta.dev() == current.dev(),
        "Device key changed during repair"
    );
    file.set_permissions(std::fs::Permissions::from_mode(current.mode() & 0o600))?;
    Ok((file.metadata()?.mode() & 0o077 == 0, true))
}

async fn doctor(dir: &Path, args: &[String]) -> Result<Value> {
    let fix = args.first().is_some_and(|a| a == "--fix");
    let args = &args[usize::from(fix)..];
    ensure!(
        args.len() <= 1 && !args.first().is_some_and(|a| a.starts_with('-')),
        "Usage: loop doctor [--fix] [resource.action|peer[/target]]"
    );
    let status = match rpc_call(dir, &DaemonRequest::Status).await {
        Ok(DaemonData::Status(s)) => s,
        Ok(_) => bail!("Incompatible daemon reply"),
        Err(e) => {
            return Ok(
                json!({"ok":false,"daemon":"unreachable","error":e.to_string(),"nextStep":"Run loop up with the same --dir, then run loop doctor again."}),
            )
        }
    };
    let target = match args.first() {
        Some(name) => Some(discovery_target(dir, name).await?),
        None => None,
    };
    let peer = target
        .as_ref()
        .map(|s| s.split('/').next().unwrap().to_owned());
    let cwd = super::current_cwd_string();
    let m = map(dir, cwd, peer).await?;
    let mut issues = vec![];
    let (key_private, repaired) = key_permissions(dir, fix)?;
    if !key_private {
        issues.push("Check device.key ownership, length and private permissions before using this identity.".into());
    }
    if status
        .build
        .as_ref()
        .is_none_or(|b| b.version != super::VERSION)
    {
        issues.push(
            "CLI and daemon builds differ. Restart with the matching executable when safe.".into(),
        );
    }
    if m.machines.is_empty() {
        issues.push(
            "Unknown provider. Check loop peers and loop network status on this controller."
                .to_owned(),
        );
    }
    for h in &m.machines {
        if h.availability == "incompatible" {
            issues.push(format!(
                "{} uses an incompatible protocol. Upgrade both devices.",
                h.name
            ));
        } else if h.availability == "pending" {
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
    let requested = target
        .as_ref()
        .and_then(|t| t.split_once('/'))
        .map(|(_, n)| n);
    if issues.is_empty()
        && !m
            .targets
            .iter()
            .any(|t| requested.is_none_or(|n| n == t.name))
    {
        issues.push("No matching visible target. Check loop use here and loop expose list and loop access on the provider.".to_owned());
    }
    Ok(
        json!({"ok":issues.is_empty(),"daemon":"online","cliVersion":super::VERSION,"daemonBuild":status.build,"keyPermissionsRepaired":repaired,"keyPrivate":key_private,"relayAdvertised":status.relay_url.is_some(),"machines":m.machines,"scope":m.scope,"targets":m.targets.iter().map(|t|&t.target).collect::<Vec<_>>(),"issues":issues}),
    )
}
pub async fn run(dir: &Path, sub: &str, args: &[String], json_mode: bool) -> Result<i32> {
    if sub == "profile" && args.is_empty() {
        let DaemonData::Report { report } = rpc_call(dir, &DaemonRequest::Profile).await? else {
            bail!("Incompatible Loop daemon");
        };
        super::print_json(&report);
        return Ok(0);
    }
    if sub == "invoke" {
        use loop_pipe::contract::{call, Invocation, MAX_INPUT, PROFILE};
        use std::io::Read;
        let [target, class, flag, id] = args else {
            bail!(
                "Use loop invoke TARGET CLASS@MAJOR --operation-id ID with a JSON object on stdin"
            );
        };
        ensure!(
            flag == "--operation-id",
            "Provide --operation-id before the ID"
        );
        let mut bytes = Vec::new();
        std::io::stdin()
            .take(MAX_INPUT as u64 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= MAX_INPUT, "Input exceeds 32 KiB");
        let report = call(
            dir,
            Invocation {
                task: None,
                profile: PROFILE.into(),
                operation_id: id.clone(),
                target: target.clone(),
                class: class.clone(),
                input: serde_json::from_slice(&bytes).context("Expected a JSON object on stdin")?,
                cwd: super::current_cwd_string().context("Missing workspace")?,
                scope: String::new(),
            },
        )
        .await?;
        super::print_json(&report);
        return Ok(i32::from(report["receipt"]["status"] != "succeeded"));
    }
    let package = match (sub, args) {
        ("add", [path]) => Some(("install", path)),
        ("add", [flag, path]) if flag == "--check" => Some(("inspect", path)),
        _ => None,
    };
    if let Some((action, path)) = package.filter(|(_, path)| Path::new(path).is_dir()) {
        loop_pipe::extensions::run(dir, &[action.into(), path.clone()], json_mode).await?;
        return Ok(0);
    }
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
            ("target", [op]) if op == "list" => Action::Targets { name: None },
            ("target", [op, name]) if op == "inspect" => Action::Targets {
                name: Some(name.clone()),
            },
            ("target", [op, name]) if op == "disable" || op == "enable" => Action::SetEnabled {
                name: name.clone(),
                enabled: op == "enable",
                reviewed_epoch: None,
            },
            ("target", [op, name, mode]) if op == "mode" => Action::SetShareMode {
                name: name.clone(),
                share_mode: ShareMode::parse(mode)?,
                reviewed_epoch: None,
            },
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
            ("receipt", [id, flag]) if flag == "--provider" => Action::InspectProvider {
                id: id.clone(),
                scope: None,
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
            let side: loop_pipe::network::LoopSide =
                serde_json::from_value(p["loopSide"].clone()).unwrap_or_default();
            println!(
                "{} · {} ({}) · {} · inbound {}",
                side.label(),
                p["peer"].as_str().unwrap_or("?"),
                p["deviceId"].as_str().unwrap_or("?"),
                p["source"].as_str().unwrap_or("?"),
                p["inbound"].as_str().unwrap_or("?")
            );
            if p["fullAccess"] == true {
                println!("  Full access");
            }
            if let Some(grants) = p["grants"].as_object() {
                for (name, grant) in grants {
                    let info: loop_pipe::protocol::GrantInfo =
                        serde_json::from_value(grant.clone())?;
                    let delegation = if grant["delegatable"] == true {
                        " · delegatable"
                    } else {
                        ""
                    };
                    let shell = if grant["shell"] == true {
                        " · shell"
                    } else {
                        ""
                    };
                    println!("  {name} · {}{delegation}{shell}", info.label());
                }
            }
            let active = p["targets"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>();
            if active.is_empty() {
                println!("  No usable targets");
            } else {
                println!("  Available · {}", active.join(", "));
            }
        }
    } else if sub == "doctor" {
        if report["keyPermissionsRepaired"] == true {
            println!("Restricted device.key permissions to the owner.");
        }
        if report["daemon"] == "online" {
            println!(
                "CLI {} · daemon {} · relay {}",
                super::VERSION,
                report["daemonBuild"]["version"]
                    .as_str()
                    .unwrap_or("unknown"),
                if report["relayAdvertised"] == true {
                    "advertised"
                } else {
                    "not advertised"
                }
            );
            for h in report["machines"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|h| h["location"] == "remote" && h["online"] == true)
            {
                println!(
                    "{} · {} · version {}",
                    h["name"].as_str().unwrap_or("?"),
                    h["availability"].as_str().unwrap_or("?"),
                    h["build"]["version"].as_str().unwrap_or("unknown")
                );
            }
        }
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
            "{} {name}. Personal devices with access on install {}",
            if report["installed"] == true {
                "Added"
            } else {
                "Checked"
            },
            report["visibleTo"]
        );
        if let Some(access) = report.get("sourceAccess") {
            println!(
                "Caller actions {}. {} Source access {}",
                report["callerActions"], report["callerInput"], access
            );
        }
        if report["installed"] == true {
            println!("Run loop access to review sharing. For a read-only check use loop verify local/{name}.");
        }
    } else {
        super::print_json(&report);
    }
    Ok(if report["ok"] == false { 1 } else { 0 })
}
