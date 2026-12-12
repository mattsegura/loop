// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
//! Owner-only local packages. The daemon publishes all targets and their ownership in one commit.
use crate::{
    capability::{Capability, Metadata, ShareMode},
    client::rpc_call,
    daemon::SharedDaemon,
    identity::{hex_encode, random_bytes},
    protocol::{DaemonData, DaemonRequest},
    state::{validate_target_name, Execution, DEFAULT_CMD_TIMEOUT_SECS, MAX_CMD_TIMEOUT_SECS},
    sys::ensure_private_dir,
    whitelist::validate_tcp_addr,
};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Action {
    List,
    Publish {
        source: PathBuf,
        digest: String,
        update: bool,
        reviewed_epoch: Option<u64>,
    },
    Remove {
        name: String,
        reviewed_epoch: Option<u64>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Installed {
    version: String,
    pub(crate) snapshot: String,
    pub(crate) digest: String,
    pub(crate) targets: Vec<String>,
    #[serde(
        default,
        rename = "requireReview",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub(crate) require_review: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Package {
    schema_version: u32,
    name: String,
    version: String,
    #[serde(default)]
    files: Vec<String>,
    // Preserve the digest of packages predating explicit owner review.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    require_review: bool,
    targets: Vec<Target>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Target {
    kind: String,
    name: String,
    description: String,
    #[serde(default)]
    program: Option<String>,
    #[serde(default)]
    fixed_args: Vec<String>,
    #[serde(default)]
    no_args: Option<bool>,
    #[serde(default)]
    allowed_subcommands: Vec<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    capability: Metadata,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    share_mode: Option<ShareMode>,
}

fn valid_text(s: &str) -> bool {
    !s.trim().is_empty() && !s.chars().any(char::is_control)
}

fn executable(s: &str) -> Result<String> {
    let path = Path::new(s);
    let ok = |p: &Path| {
        p.metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    ensure!(valid_text(s), "Invalid program");
    if s.starts_with("./") {
        return Ok(s.to_owned());
    }
    if path.is_absolute() {
        ensure!(ok(path), "Missing executable {s}");
        return Ok(s.to_owned());
    }
    ensure!(
        !s.contains('/'),
        "Use ./file, an absolute path or a program on PATH"
    );
    let path = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .filter(|p| p.is_absolute())
        .map(|p| p.join(s))
        .find(|p| ok(p))
        .with_context(|| format!("Missing executable {s} on PATH"))?;
    Ok(path
        .to_str()
        .context("Expected UTF-8 program path")?
        .to_owned())
}

impl Target {
    fn validate(&mut self) -> Result<()> {
        ensure!(
            validate_target_name(&self.name)? == self.name,
            "Use lowercase names"
        );
        ensure!(
            valid_text(&self.description) && self.description.len() <= 512,
            "Invalid target description"
        );
        self.capability.validate(&self.name)?;
        ensure!(
            self.capability.class.is_none()
                || (self.kind == "cmd" && self.allowed_subcommands.is_empty()),
            "Versioned capabilities require fixed commands"
        );
        ensure!(
            self.share_mode != Some(ShareMode::Personal) || self.capability.class.is_none(),
            "Versioned capabilities must stay manual"
        );
        if self.kind != "cmd" {
            ensure!(
                self.timeout_secs.is_none()
                    && self.no_args.is_none()
                    && self.allowed_subcommands.is_empty(),
                "Only cmd supports argument controls or timeoutSecs"
            );
        }
        match self.kind.as_str() {
            "tcp" => {
                ensure!(
                    self.program.is_none() && self.fixed_args.is_empty(),
                    "tcp requires only address"
                );
                self.address = Some(validate_tcp_addr(
                    self.address.as_deref().context("Missing TCP address")?,
                    false,
                )?);
            }
            "cmd" | "pipe" => {
                ensure!(self.address.is_none(), "Only tcp accepts address");
                self.program = Some(executable(
                    self.program.as_deref().context("Missing program")?,
                )?);
                ensure!(
                    self.fixed_args.iter().all(|a| !a.contains('\0'))
                        && self.allowed_subcommands.iter().all(|a| valid_text(a)),
                    "Invalid arguments"
                );
                if self.kind == "cmd" {
                    let locked = self.allowed_subcommands.is_empty();
                    ensure!(
                        self.no_args.unwrap_or(locked) == locked,
                        "Use noArgs=true or specify allowedSubcommands"
                    );
                    self.no_args = Some(locked);
                    ensure!(
                        (1..=MAX_CMD_TIMEOUT_SECS)
                            .contains(&self.timeout_secs.unwrap_or(DEFAULT_CMD_TIMEOUT_SECS)),
                        "Invalid timeoutSecs"
                    );
                }
            }
            _ => bail!("Supported kinds are cmd, pipe and tcp"),
        }
        Ok(())
    }

    fn resolve(self, root: &Path, require_review: bool) -> Result<Capability> {
        let resolve = |arg: String| -> Result<String> {
            match arg.strip_prefix("./") {
                Some(file) => Ok(root
                    .join(file)
                    .to_str()
                    .context("Expected UTF-8 path")?
                    .to_owned()),
                None => Ok(arg),
            }
        };
        let name = self.name;
        let description = self.description;
        let fixed_args = self
            .fixed_args
            .into_iter()
            .map(resolve)
            .collect::<Result<Vec<_>>>()?;
        let execution = match self.kind.as_str() {
            "cmd" => Execution::Cmd {
                name,
                description,
                program: resolve(self.program.context("Missing program")?)?,
                fixed_args,
                allowed_subcommands: self.allowed_subcommands,
                allow_args: !self.no_args.unwrap_or(true),
                cwd: None,
                env_allow: vec![],
                timeout_secs: self.timeout_secs.unwrap_or(DEFAULT_CMD_TIMEOUT_SECS),
            },
            "pipe" => Execution::Pipe {
                name,
                description,
                program: resolve(self.program.context("Missing program")?)?,
                fixed_args,
                cwd: None,
                env_allow: vec![],
            },
            "tcp" => Execution::Tcp {
                name,
                description,
                addr: self.address.context("Missing address")?,
            },
            _ => bail!("Unsupported target"),
        };
        let requested = if require_review {
            Some(ShareMode::Manual)
        } else {
            self.share_mode
        };
        Capability {
            execution,
            metadata: self.capability,
            share_mode: None,
        }
        .with_share_mode(requested)
    }
}

struct Bundle {
    package: Package,
    files: BTreeMap<String, Vec<u8>>,
    executables: BTreeSet<String>,
    digest: String,
}

fn read_file(root: &Path, name: &str, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        valid_text(name)
            && !name.starts_with('.')
            && !name.contains('/')
            && !name.contains('\\')
            && !name.to_ascii_lowercase().ends_with(".pem"),
        "Use a regular, non-hidden file in the package root"
    );
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(root.join(name))
        .with_context(|| format!("Cannot open {name}"))?;
    ensure!(file.metadata()?.is_file(), "Expected regular file");
    let mut buf = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() <= limit, "Extension exceeds size limit");
    Ok(buf)
}

impl Bundle {
    fn load(root: &Path) -> Result<Self> {
        let manifest = read_file(root, "loop.json", 64 * 1024)?;
        let mut package: Package = serde_json::from_slice(&manifest)?;
        ensure!(package.schema_version == 1, "Unsupported schemaVersion");
        ensure!(
            validate_target_name(&package.name)? == package.name,
            "Use a lowercase package name"
        );
        ensure!(
            valid_text(&package.version) && package.version.len() <= 64,
            "Invalid version"
        );
        ensure!(
            (1..=64).contains(&package.targets.len()),
            "Expected 1..64 targets"
        );
        let mut names = BTreeSet::new();
        let mut paths: BTreeSet<String> = package.files.iter().cloned().collect();
        let mut executables = BTreeSet::new();
        for target in &mut package.targets {
            target.validate()?;
            ensure!(
                names.insert(target.name.clone()),
                "Duplicate target {}",
                target.name
            );
            if let Some(p) = target.program.as_deref().and_then(|s| s.strip_prefix("./")) {
                executables.insert(p.to_owned());
                paths.insert(p.to_owned());
            }
            paths.extend(
                target
                    .fixed_args
                    .iter()
                    .filter_map(|s| s.strip_prefix("./").map(str::to_owned)),
            );
        }
        for name in ["README.md", "SKILL.md"] {
            if root.join(name).try_exists()? {
                paths.insert(name.to_owned());
            }
        }
        paths.remove("loop.json");
        ensure!(paths.len() <= 128, "Too many package files");
        let mut files = BTreeMap::from([("loop.json".to_owned(), manifest)]);
        let mut remaining = 4 * 1024 * 1024;
        for path in paths {
            let bytes = read_file(root, &path, remaining)?;
            remaining -= bytes.len();
            files.insert(path, bytes);
        }
        // Pin both the bytes and resolved system program paths used by the provider.
        let mut hash = Sha256::new();
        hash.update(serde_json::to_vec(&package)?);
        for (name, bytes) in &files {
            hash.update((name.len() as u64).to_be_bytes());
            hash.update(name.as_bytes());
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        }
        let bundle = Self {
            package,
            files,
            executables,
            digest: hex_encode(&hash.finalize()),
        };
        ensure!(
            !bundle.package.require_review || declaration(&bundle).is_some(),
            "Reviewed integrations need an authority.json object of at most 32 KiB"
        );
        if bundle.files.contains_key("authority.json") {
            let policy = declaration(&bundle).context("Invalid extension authority")?;
            if let Some(mode) = policy.get("isolation") {
                ensure!(
                    matches!(mode.as_str(), Some("sandbox" | "process")),
                    "Unknown extension isolation mode"
                );
            }
            if policy["isolation"] == "sandbox" {
                ensure!(
                    bundle.package.targets.iter().all(|t| t.kind != "tcp"),
                    "A TCP service cannot be isolated by its client"
                );
            }
            if crate::task_runner::action_limits(&policy)?.is_some() {
                ensure!(
                    bundle
                        .package
                        .targets
                        .iter()
                        .all(|t| t.kind == "cmd" && t.no_args == Some(true)),
                    "Action limits require fixed commands"
                );
            }
        }
        Ok(bundle)
    }
    fn stage(self, base: &Path) -> Result<Staged> {
        let snapshot = hex_encode(&random_bytes::<16>()?);
        let root = base.join(&snapshot);
        fs::create_dir(&root)?;
        let mut staged = Staged {
            root,
            cleanup: true,
            name: self.package.name,
            record: Installed {
                snapshot,
                version: self.package.version,
                digest: self.digest,
                targets: vec![],
                require_review: self.package.require_review,
            },
            capabilities: vec![],
        };
        for (name, bytes) in self.files {
            let mode = if self.executables.contains(&name) {
                0o700
            } else {
                0o600
            };
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(staged.root.join(name))?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        for t in self.package.targets {
            staged.record.targets.push(t.name.clone());
            staged
                .capabilities
                .push(t.resolve(&staged.root, staged.record.require_review)?);
        }
        Ok(staged)
    }
}
struct Staged {
    root: PathBuf,
    cleanup: bool,
    name: String,
    record: Installed,
    capabilities: Vec<Capability>,
}
impl Drop for Staged {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

pub(crate) async fn handle(shared: &SharedDaemon, action: Action) -> Result<Value> {
    if matches!(action, Action::List) {
        return Ok(shared
            .store
            .read(|st| json!({"extensions":st.extensions}))
            .await);
    }
    let base = fs::canonicalize(shared.store.data_dir())?.join("extensions");
    ensure_private_dir(&base)?;
    let (name, mut staged, update, reviewed_epoch) = match action {
        Action::List => unreachable!(),
        Action::Remove {
            name,
            reviewed_epoch,
        } => (name, None, true, reviewed_epoch),
        Action::Publish {
            source,
            digest,
            update,
            reviewed_epoch,
        } => {
            let dir = base.clone();
            let package = tokio::task::spawn_blocking(move || {
                ensure!(source.is_absolute(), "Use an absolute source path");
                let bundle = Bundle::load(&source)?;
                ensure!(
                    bundle.digest == digest,
                    "Package changed. Check daemon PATH and review the source again."
                );
                bundle.stage(&dir)
            })
            .await??;
            (package.name.clone(), Some(package), update, reviewed_epoch)
        }
    };
    let (old, disconnect, grants) = shared
        .store
        .update(|st| {
            if let Some(epoch) = reviewed_epoch {
                ensure!(
                    epoch == shared.store.epoch(),
                    "State changed after review. Inspect the extension again."
                );
            }
            let old = st.extensions.remove(&name);
            if update {
                ensure!(old.is_some(), "Extension {name} is not installed")
            } else {
                ensure!(
                    old.is_none(),
                    "Extension {name} already installed. Use update."
                )
            }
            let mut disconnect = BTreeSet::new();
            if let Some(previous) = &old {
                ensure!(
                    previous.snapshot.len() == 32
                        && previous.snapshot.bytes().all(|c| c.is_ascii_hexdigit()),
                    "Invalid extension snapshot id"
                );
                for target in &previous.targets {
                    ensure!(
                        st.targets.remove(target).is_some(),
                        "Missing managed target {target}"
                    );
                    disconnect.extend(crate::network::forget_target(st, target));
                }
            }
            if let Some(package) = &staged {
                for c in &package.capabilities {
                    let target = c.execution.name();
                    ensure!(
                        !st.targets.contains_key(target)
                            && !st.disabled_targets.contains_key(target),
                        "Target {target} already exists. Choose another name."
                    );
                    disconnect.extend(crate::network::forget_target(st, target));
                    st.targets.insert(target.to_owned(), c.clone());
                }
                st.extensions.insert(name.clone(), package.record.clone());
            }
            crate::network::refresh_personal(st);
            let mut grants = Vec::new();
            if let Some(package) = &staged {
                for peer in st.peers.values() {
                    let targets: Vec<_> = package
                        .capabilities
                        .iter()
                        .filter(|c| crate::whitelist::peer_may_access_target(peer, &c.execution))
                        .map(|c| c.execution.name())
                        .collect();
                    if !targets.is_empty() {
                        grants.push(json!({"peer":peer.name, "targets":targets}));
                    }
                }
            }
            Ok((old, disconnect, grants))
        })
        .await?;
    if let Some(package) = &mut staged {
        package.cleanup = false;
    }
    for id in disconnect {
        shared.transport.disconnect_peer_immediately(&id).await;
    }
    let mut report = match staged.as_ref() {
        Some(package) => {
            json!({"installed":name,"updated":update,"extension":package.record,"grants":grants})
        }
        None => json!({"removed":name}),
    };
    if let Some(old) = old {
        let dir = base.join(old.snapshot);
        if let Err(e) = fs::remove_dir_all(&dir) {
            report["warning"] = json!(format!(
                "Registration changed but could not clean up {}: {e}",
                dir.display()
            ));
        }
    }
    Ok(report)
}

// Report the real process boundary independently of publisher-supplied claims.
// Never put provider paths or registration details on the peer map.
pub(crate) fn source_access(kind: &str) -> Value {
    let host = match kind {
        "tcp" | "unix" => "Full listener protocol, including the service's own permissions.",
        _ => "Runs as the provider OS user. Files and network are accessible unless a reviewed launcher restricts them.",
    };
    json!({
        "host": host,
        "account": "Login scopes are unknown. A connected account can have broader read and write permissions than the exposed actions.",
    })
}

fn action_details(name: &str, kind: &str, allow_args: bool, capability: &Metadata) -> Value {
    json!({
        "name": name, "boundary": crate::capability::boundary(kind, allow_args),
        "class": capability.class, "effect": capability.effect,
        "callerInput": match kind {
            "cmd" if capability.class.is_some() => "One JSON input object",
            "cmd" if !allow_args => "Fixed arguments and caller-controlled stdin",
            "cmd" => "Caller arguments and stdin",
            "shell" => "Caller-selected executable, arguments and stdin",
            _ => "An entire session, potentially many calls with caller-controlled arguments",
        }
    })
}

fn declaration(bundle: &Bundle) -> Option<Value> {
    bundle
        .files
        .get("authority.json")
        .filter(|bytes| bytes.len() <= 32768)
        .and_then(|bytes| serde_json::from_slice::<Value>(bytes).ok())
        .filter(Value::is_object)
}

/// Read the declaration from the same bytes that passed installation review.
/// Losing or editing a policy must never downgrade a restricted launch.
pub(crate) fn verified_policy(root: &Path, expected: &str) -> Result<Option<Value>> {
    let bundle = Bundle::load(root)?;
    ensure!(
        bundle.digest == expected,
        "Extension snapshot changed. Review and reinstall the package."
    );
    if !bundle.files.contains_key("authority.json") {
        ensure!(
            !root.join("authority.json").try_exists()?,
            "Undeclared authority file"
        );
        return Ok(None);
    }
    let policy = declaration(&bundle).context("Invalid extension policy")?;
    if let Some(mode) = policy.get("isolation") {
        ensure!(
            matches!(mode.as_str(), Some("process" | "sandbox")),
            "Unknown extension isolation mode"
        );
    }
    Ok(Some(policy))
}

pub fn inspect(source: &Path) -> Result<Value> {
    let bundle = Bundle::load(source)?;
    let authority: Vec<_> = bundle
        .package
        .targets
        .iter()
        .map(|t| {
            let typed = t.capability.class.is_some();
            let mut details =
                action_details(&t.name, &t.kind, t.no_args == Some(false), &t.capability);
            details["mode"] = json!(if t.kind == "cmd" {
                "invocation"
            } else {
                "session"
            });
            details["program"] = json!(t.program);
            details["timeoutSecs"] = json!(
                (t.kind == "cmd").then(|| t.timeout_secs.unwrap_or(DEFAULT_CMD_TIMEOUT_SECS))
            );
            details["workingDirectory"] = json!(if typed {
                "/"
            } else {
                "configured by target or daemon"
            });
            details["environment"] = json!(if typed {
                "empty"
            } else {
                "base and applicable hook variables"
            });
            details["processIdentity"] = json!("daemon user");
            details["sourceAccess"] = source_access(&t.kind);
            details["remoteAdmission"] = json!(if typed {
                "signed assignment and individual limited grant"
            } else if bundle.package.require_review {
                "explicit sharing only"
            } else {
                "eligible for automatic sharing on personal networks"
            });
            details
        })
        .collect();
    Ok(json!({
        "authority": authority,
        "declaredAuthority": declaration(&bundle),
        "authorityNotice": "Package declarations are unverified. Review caller actions, launcher, code, actual login permissions and data paths.",
        "package": bundle.package,
        "files": bundle.files.keys().collect::<Vec<_>>(),
        "digest": bundle.digest,
        "grants": []
    }))
}

/// Resolve the declaration from the installed private snapshot, never from a
/// caller-supplied argument or the original (possibly replaced) directory.
pub(crate) async fn approval_access(shared: &SharedDaemon, names: &[String]) -> Result<Value> {
    let (actions, snapshots) = shared
        .store
        .read(|st| {
            let mut actions = vec![];
            let mut snapshots = BTreeSet::new();
            for name in names {
                let Some(cap) = st
                    .targets
                    .get(name)
                    .or_else(|| st.disabled_targets.get(name))
                else {
                    continue;
                };
                let kind = cap.execution.kind_str();
                let allowed = matches!(
                    &cap.execution,
                    Execution::Cmd {
                        allow_args: true,
                        ..
                    }
                );
                let mut row = action_details(name, kind, allowed, &cap.metadata);
                row["sourceAccess"] = source_access(kind);
                if let Execution::Cmd { program, .. } | Execution::Pipe { program, .. } =
                    &cap.execution
                {
                    row["program"] = json!(program);
                }
                if let Some((package, ext)) = st
                    .extensions
                    .iter()
                    .find(|(_, ext)| ext.targets.contains(name))
                {
                    row["package"] = json!(package);
                    snapshots.insert((package.clone(), ext.snapshot.clone(), ext.require_review));
                }
                actions.push(row);
            }
            (actions, snapshots)
        })
        .await;
    let base = shared.store.data_dir().join("extensions");
    tokio::task::spawn_blocking(move || {
        let mut declarations = BTreeMap::new();
        for (name, snapshot, required) in snapshots {
            ensure!(
                snapshot.len() == 32 && snapshot.bytes().all(|b| b.is_ascii_hexdigit()),
                "Invalid extension snapshot"
            );
            let base = base.join(snapshot);
            let declaration = read_file(&base, "authority.json", 32768)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .filter(Value::is_object);
            ensure!(
                !required || declaration.is_some(),
                "Cannot review installed adapter authority"
            );
            if let Some(data) = declaration {
                declarations.insert(name, data);
            }
        }
        Ok(json!({"callerActions":actions,"unverifiedPackageDeclarations":declarations}))
    })
    .await?
}

pub async fn run(data_dir: &Path, args: &[String], json: bool) -> Result<()> {
    let usage = "Use loop extension inspect DIR | install DIR [--digest SHA256] | update DIR [--digest SHA256] | list | remove NAME";
    let action = match args {
        [op] if op == "list" => Action::List,
        [op, name] if op == "remove" => Action::Remove {
            name: validate_target_name(name)?,
            reviewed_epoch: None,
        },
        [op, dir] if op == "inspect" => {
            println!(
                "{}",
                serde_json::to_string_pretty(&inspect(Path::new(dir))?)?
            );
            return Ok(());
        }
        [op, dir, extra @ ..] if matches!(op.as_str(), "install" | "update") => {
            let source = fs::canonicalize(dir)?;
            let bundle = Bundle::load(&source)?;
            match extra {
                [] => ensure!(
                    !bundle.package.require_review,
                    "Inspect this integration first and pass its exact --digest SHA256"
                ),
                [flag, digest] if flag == "--digest" => {
                    ensure!(
                        digest == &bundle.digest,
                        "Package digest differs from review. Inspect it again."
                    );
                }
                _ => bail!("{usage}"),
            }
            Action::Publish {
                source,
                digest: bundle.digest,
                update: op == "update",
                reviewed_epoch: None,
            }
        }
        _ => bail!("{usage}"),
    };
    let DaemonData::Report { report } =
        rpc_call(data_dir, &DaemonRequest::Extension { action }).await?
    else {
        bail!("Unexpected daemon response")
    };
    if !json {
        if let Some(name) = report["installed"].as_str() {
            let count = report["grants"].as_array().map_or(0, Vec::len);
            println!(
                "Installed {name}. Devices with access now: {count}. Run loop access for details."
            );
        } else if let Some(name) = report["removed"].as_str() {
            println!("Removed {name} and its grants.");
        } else {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        if let Some(warning) = report["warning"].as_str() {
            eprintln!("{warning}");
        }
    } else {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    Ok(())
}
