//! Local contact bindings and finite grants. Never resolve a recipient by peer display name.
use anyhow::{bail, ensure, Context, Result};
use chrono::{Local, TimeZone};
use loop_pipe::{
    client::rpc_call,
    identity::atomic_write_private,
    operations::{control, map, Action},
    protocol::{DaemonData as Data, DaemonRequest as Req},
    state::PeerStatus,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, os::unix::fs::OpenOptionsExt, path::Path};

fn duration(raw: &str) -> Result<u64> {
    let now = Local::now();
    let seconds = if raw == "today" {
        let tomorrow = now
            .date_naive()
            .succ_opt()
            .context("Invalid date")?
            .and_hms_opt(0, 0, 0)
            .unwrap();
        let midnight = Local
            .from_local_datetime(&tomorrow)
            .earliest()
            .context("Use an explicit duration for this date")?;
        u64::try_from(midnight.timestamp() - now.timestamp())?
    } else {
        let i = raw
            .find(|c: char| !c.is_ascii_digit())
            .context("Use today, 30m, 1h or 60s")?;
        let unit = match raw[i..].trim_start() {
            "s" | "second" | "seconds" => 1,
            "m" | "minute" | "minutes" => 60,
            "h" | "hour" | "hours" => 3600,
            _ => bail!("Use today, 30m, 1h or 60s"),
        };
        raw[..i]
            .parse::<u64>()?
            .checked_mul(unit)
            .context("Duration too large")?
    };
    ensure!(
        (1..=31536000).contains(&seconds),
        "Use a positive duration up to one year"
    );
    Ok(seconds)
}

struct Request {
    name: String,
    target: String,
    uses: u32,
    ttl: u64,
    apply: bool,
    replace: bool,
}
fn parse(args: &[&str]) -> Result<Request> {
    let mut options = BTreeMap::new();
    let mut words = args.iter().copied();
    let mut request = None;
    let mut apply = false;
    let mut replace = false;
    while let Some(arg) = words.next() {
        match arg {
            "--apply" => apply = true,
            "--replace" => replace = true,
            "--with" | "--uses" | "--for" => ensure!(
                options
                    .insert(arg, words.next().context("Missing flag value")?)
                    .is_none(),
                "Duplicate {arg}"
            ),
            _ => ensure!(
                !arg.starts_with('-') && request.replace(arg.to_lowercase()).is_none(),
                "Use loop share --help"
            ),
        }
    }
    let raw = request.context("Use loop share --help")?;
    let (name, target, count, time) = if let Some(sentence) = raw.strip_prefix("let ") {
        ensure!(
            options.is_empty(),
            "Use either a sentence or explicit flags"
        );
        let (name, rest) = sentence
            .split_once(" use ")
            .context("Expected Let NAME use ...")?;
        let rest = rest
            .strip_prefix("my ")
            .unwrap_or(rest)
            .trim_end_matches(['.', '!']);
        let (prefix, time) = if let Some(s) = rest.strip_suffix(" today") {
            (s, "today")
        } else {
            rest.rsplit_once(" for ")
                .context("Specify today or a duration")?
        };
        let (prefix, unit) = prefix
            .rsplit_once(' ')
            .context("Specify a number of uses")?;
        ensure!(matches!(unit, "times" | "time"), "Specify a number of uses");
        let (target, count) = prefix
            .rsplit_once(' ')
            .context("Specify target and count")?;
        (name.to_owned(), target, count, time)
    } else {
        (
            options
                .get("--with")
                .context("Specify --with NAME")?
                .to_lowercase(),
            raw.as_str(),
            *options.get("--uses").context("Specify --uses N")?,
            *options.get("--for").context("Specify --for 2h")?,
        )
    };
    let uses = count.parse::<u32>()?;
    ensure!(uses > 0, "At least one use required");
    Ok(Request {
        name,
        target: target.into(),
        uses,
        ttl: duration(&time.to_lowercase())?,
        apply,
        replace,
    })
}

fn access<'a>(report: &'a Value, id: &str) -> Result<&'a Value> {
    let mut rows = report["access"]
        .as_array()
        .context("Missing access report")?
        .iter()
        .filter(|r| r["deviceId"] == id);
    let row = rows.next().context("Missing device")?;
    ensure!(rows.next().is_none(), "Ambiguous device");
    Ok(row)
}

pub async fn run(dir: &Path, command: &str, argv: &[String]) -> Result<Value> {
    let args = argv.iter().map(String::as_str).collect::<Vec<_>>();
    let Data::Status(status) = rpc_call(dir, &Req::Status).await? else {
        bail!("Missing daemon status")
    };
    let root = Path::new(&status.data_dir);
    ensure!(
        fs::canonicalize(root)? == fs::canonicalize(dir)?,
        "Unexpected daemon directory"
    );
    let lock = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(root.join("contacts.lock"))?;
    lock.try_lock().context("Contacts busy")?;
    let path = root.join("contacts.json");
    let mut contacts: BTreeMap<String, String> = if path.try_exists()? {
        serde_json::from_slice(&fs::read(&path)?)?
    } else {
        BTreeMap::new()
    };
    let Data::Peers(reply) = rpc_call(dir, &Req::Peers { metrics: false }).await? else {
        bail!("Could not list peers")
    };
    let peers = reply
        .peers
        .iter()
        .filter(|p| p.status != PeerStatus::Revoked)
        .map(|p| (p.endpoint_id.as_str(), p))
        .collect::<BTreeMap<_, _>>();
    if command == "contacts" {
        if matches!(args.as_slice(), [] | ["list"]) {
            return Ok(
                json!({"contacts":contacts.iter().map(|(n,k)|json!({"name":n,"endpointId":k,"paired":peers.contains_key(k.as_str())})).collect::<Vec<_>>()}),
            );
        }
        let label = args.get(1).context("Supply a contact name")?;
        ensure!(
            (1..=64).contains(&label.chars().count())
                && label.trim() == *label
                && label
                    .chars()
                    .all(|c| c.is_alphanumeric() || " ._'-".contains(c)),
            "Invalid contact name"
        );
        let name = label.to_lowercase();
        match args.as_slice() {
            ["add", _, id] => {
                ensure!(
                    peers.contains_key(*id),
                    "Verify the full endpoint ID in loop --json peers"
                );
                ensure!(
                    contacts.get(&name).is_none_or(|k| k == id),
                    "Contact exists. Review and remove the old binding first."
                );
                contacts.insert(name.clone(), id.to_string());
            }
            ["remove", _] => ensure!(contacts.remove(&name).is_some(), "Unknown contact"),
            _ => bail!("Use loop contacts --help"),
        }
        atomic_write_private(&path, &serde_json::to_vec(&contacts)?)?;
        return Ok(json!({"contact":name,"action":args[0],"grantsChanged":false}));
    }
    let Request {
        name,
        mut target,
        uses,
        ttl,
        apply,
        replace,
    } = parse(&args)?;
    let peer = contacts
        .get(&name)
        .and_then(|k| peers.get(k.as_str()))
        .context(
            "Unverified contact. Verify the full peer ID and use loop contacts add NAME ENDPOINT.",
        )?;
    ensure!(
        status.build.is_some_and(|b| b.supports("bounded-grants")),
        "Update the daemon before sharing bounded access"
    );
    let report = control(dir, Action::Access).await?;
    let revision = report["stateRevision"]
        .as_u64()
        .context("Missing state revision")?;
    let before = access(&report, &peer.device_id)?;
    let Data::Report { report: installed } = rpc_call(
        dir,
        &Req::Extension {
            action: loop_pipe::extensions::Action::List,
        },
    )
    .await?
    else {
        bail!("Cannot verify installed extensions")
    };
    let model = installed["extensions"]["model"]["targets"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if matches!(target.as_str(), "model" | "ai model") {
        ensure!(
            model.len() == 1
                && matches!(
                    model[0].as_str(),
                    Some("complete" | "model.complete" | "model.generate")
                ),
            "No dedicated model extension here. Check --dir."
        );
        target = model[0].as_str().unwrap().into();
    }
    if model.iter().any(|t| t == &target) {
        ensure!(
            uses <= 100 && ttl <= 86400,
            "Model limits are 100 uses and 24 hours"
        )
    }
    let visible = map(dir, super::current_cwd_string(), Some("local".into())).await?;
    let t = visible
        .targets
        .iter()
        .find(|t| t.location == "local" && t.name == target)
        .context("No such local target visible in this workspace")?;
    ensure!(
        t.kind == "cmd" && !t.allow_args,
        "Sharing requires a fixed command"
    );
    let existing = before["grants"].get(&target).is_some();
    let targets = before["targets"]
        .as_array()
        .context("Missing target list")?;
    let other = targets.iter().filter(|t| **t != target).collect::<Vec<_>>();
    let expires = Local::now() + chrono::Duration::seconds(ttl as i64);
    let mut plan = json!({
        "contact": name, "endpointId": peer.endpoint_id, "device": peer.name,
        "target": target, "kind": "cmd", "uses": uses, "ttlSecs": ttl,
        "expires": expires.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "otherAccess": other, "replacesGrant": existing,
        "currentlyUsable": targets.iter().any(|t| *t == target),
        "stateRevision": revision, "applied": false
    });
    if apply {
        ensure!(
            !existing || replace,
            "Existing grant. Use --replace only to intentionally reset its budget."
        );
        let request = Req::Allow {
            peer: peer.endpoint_id.clone(),
            only: Some(vec![target.clone()]),
            all: false,
            ttl_secs: Some(ttl),
            max_uses: Some(uses),
            approval_required: false,
            reviewed_epoch: Some(revision),
            delegatable: false,
            keep: true,
        };
        let Data::Allow(_) = rpc_call(dir, &request).await? else {
            bail!("Check loop access before retrying")
        };
        let updated = control(dir, Action::Access)
            .await
            .context("Check loop access before retrying")?;
        let grant = &access(&updated, &peer.device_id)?["grants"][&target];
        ensure!(
            grant["remaining"].is_u64() && grant["expiresAt"].is_u64(),
            "Check loop access before retrying"
        );
        plan["applied"] = json!(true);
        plan["remaining"] = grant["remaining"].clone();
        plan["expiresAt"] = grant["expiresAt"].clone();
        if let Some(end) = grant["expiresAt"]
            .as_i64()
            .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
        {
            plan["expires"] = json!(end
                .with_timezone(&Local)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
        }
    }
    Ok(plan)
}

pub fn print_plan(report: &Value) {
    let text = |key: &str| report[key].as_str().unwrap_or_default();
    let applied = report["applied"] == true;
    println!(
        "{} · {} → {} ({})",
        if applied { "Shared" } else { "Preview" },
        text("target"),
        text("contact"),
        text("device")
    );
    println!("Endpoint  {}", text("endpointId"));
    println!("{} uses · until {}", report["uses"], text("expires"));
    println!("Other access  {}", report["otherAccess"]);
    if applied {
        println!(
            "{} remaining. Review with loop access.",
            report["remaining"]
        );
    } else if report["replacesGrant"] == true {
        println!("Existing grant. Use --apply --replace only to reset the budget.");
    } else {
        println!("Review this device and amount, then repeat with --apply.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_sharing_preserves_limits() {
        let r = parse(&["Let Alex Smith use my AI model 100 times for 1 hour."]).unwrap();
        assert_eq!(
            (r.name.as_str(), r.target.as_str(), r.uses, r.ttl),
            ("alex smith", "ai model", 100, 3600)
        );
        let r = parse(&[
            "health", "--with", "Alex", "--uses", "3", "--for", "30m", "--apply",
        ])
        .unwrap();
        assert_eq!(r.ttl, 1800);
        assert!(r.apply && !r.replace);
        assert!(duration("today").unwrap() > 0);
        for invalid in ["0h", "366d", "9999999999999999999h", "31536001s", "1"] {
            assert!(duration(invalid).is_err())
        }
        assert!(parse(&["Let Alex use echo 1 time today", "--for", "1s"]).is_err());
        assert!(parse(&["health", "--with", "Alex", "--uses", "0", "--for", "1h"]).is_err());
    }
}
