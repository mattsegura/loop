// Copyright (c) 2026 Matthew Segura — SPDX-License-Identifier: AGPL-3.0-only
//! Loop/1 fixed-action profile. Class semantics live outside the daemon.
use crate::{
    client::{rpc_call, RunCapture},
    daemon::{run_capture_internal, SharedDaemon},
    operations::{begin, digest, finish, Outcome},
    protocol::{DaemonData, DaemonRequest},
    state::validate_target_name,
};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;

pub const PROFILE: &str = "loop/1";
pub const MAX_INPUT: usize = 32768;
const MAX_OUTPUT: usize = 65536;

pub fn profile() -> Value {
    json!({"profile":PROFILE,"peerAlpn":"loop-pipe/1","identity":"ed25519",
        "modes":["invocation","session"],"classModes":["invocation"],
        "maxInputBytes":MAX_INPUT,"maxOutputBytes":MAX_OUTPUT,
        "mapPageBytes":crate::protocol::MAP_PAGE_BYTES,
        "maxMapBytes":crate::protocol::MAX_MAP_BYTES,
        "maxFrameBytes":crate::protocol::MAX_FRAME_BYTES,"receiptSeconds":604800})
}

pub fn validate_class(class: &str) -> Result<()> {
    let (name, version) = class
        .split_once('@')
        .context("Use a versioned class such as loop.memory.search@1")?;
    ensure!(
        class.len() <= 128
            && name.contains('.')
            && name
                .split('.')
                .all(|part| part.starts_with(|c: char| c.is_ascii_lowercase())
                    && part
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'))
            && version
                .parse::<u32>()
                .is_ok_and(|n| n > 0 && n.to_string() == version),
        "Invalid class name or major version"
    );
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Invocation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<crate::task::Lease>,
    pub profile: String,
    pub operation_id: String,
    pub target: String,
    pub class: String,
    pub input: Value,
    pub cwd: String,
    #[serde(default)]
    pub scope: String,
}

pub async fn call(dir: &Path, request: Invocation) -> Result<Value> {
    let id = request.operation_id.clone();
    match rpc_call(
        dir,
        &DaemonRequest::Invoke {
            request: Box::new(request),
        },
    )
    .await
    .with_context(|| format!("Operation {id}. Inspect its receipt before retrying"))?
    {
        DaemonData::Report { report } => Ok(report),
        _ => bail!("Incompatible daemon. Check the receipt for {id}"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    class: String,
    output: Option<Value>,
    error: Option<Fault>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Fault {
    code: String,
    message: String,
}

fn outcome(class: &str, result: Result<RunCapture>) -> (Outcome, Value) {
    // Malformed output may follow committed work. Never translate it to a safe retry.
    let unknown = || {
        (
            Outcome::Unknown,
            json!({"error":{"code":"unknown","message":"Missing or invalid result. Inspect the provider before retrying."}}),
        )
    };
    let Ok(c) = result else { return unknown() };
    if c.pre_exec {
        let message = c
            .error
            .as_deref()
            .unwrap_or("Rejected before execution")
            .chars()
            .take(512)
            .collect::<String>();
        return (
            Outcome::Failed,
            json!({"error":{"code":"rejected","message":message}}),
        );
    }
    if c.timed_out || c.truncated || c.error.is_some() || c.stdout.len() > MAX_OUTPUT {
        return unknown();
    }
    let Ok(reply) = serde_json::from_slice::<Reply>(&c.stdout) else {
        return unknown();
    };
    if reply.class != class {
        return unknown();
    }
    match (c.exit_code, reply.output, reply.error) {
        (0, Some(output), None) if output.is_object() => {
            (Outcome::Succeeded, json!({"output":output}))
        }
        (2, None, Some(e))
            if !e.code.is_empty() && e.code.len() <= 64 && e.message.len() <= 512 =>
        {
            (Outcome::Failed, json!({"error":e}))
        }
        _ => unknown(),
    }
}

async fn quote_matches(
    s: &SharedDaemon,
    target: &str,
    class: &str,
    operation_id: &str,
    input_digest: &str,
    lease: &crate::task::Lease,
) -> Result<bool> {
    Ok(crate::task::quote(
        s,
        target.into(),
        class.into(),
        lease.deadline(),
        operation_id.into(),
        input_digest.into(),
    )
    .await?
        == json!(lease))
}

pub(crate) async fn invoke(s: &SharedDaemon, req: Invocation) -> Result<Value> {
    ensure!(req.profile == PROFILE, "Unsupported invocation profile");
    validate_class(&req.class)?;
    let name = req
        .target
        .split_once('/')
        .map_or(req.target.as_str(), |(_, n)| n);
    ensure!(
        validate_target_name(name)? == name && Path::new(&req.cwd).is_absolute(),
        "Expected canonical action and absolute workspace"
    );
    let bytes = serde_json::to_vec(&json!({"class":req.class,"input":req.input}))?;
    ensure!(
        req.input.is_object() && bytes.len() <= MAX_INPUT,
        "Expected an object within the 32 KiB request limit"
    );
    ensure!(
        req.task.is_none() || !req.target.contains('/'),
        "Tasks require a bound target"
    );
    let fingerprint = digest(&req)?;
    let id = req.operation_id;
    begin(
        s,
        id.clone(),
        fingerprint,
        req.target.clone(),
        req.scope,
        Some(req.class.clone()),
        Some(digest(&Vec::<String>::new())?),
    )
    .await?;
    if let Some(lease) = &req.task {
        // A quote never transmits the input. If the offer cannot be
        // renewed, we know this operation has not reached the adapter.
        let input_digest = crate::identity::sha256_hex(&bytes);
        if !matches!(
            quote_matches(s, &req.target, &req.class, &id, &input_digest, lease).await,
            Ok(true)
        ) {
            let receipt = finish(s, &id, Outcome::Failed, None).await?;
            return Ok(json!({"profile":PROFILE,"receipt":receipt,"error":{
                "code":"task_preflight","message":"No dispatch. The reviewed terms changed or could not be confirmed."}}));
        }
    }
    let capture = run_capture_internal(
        s,
        id.clone(),
        req.target,
        vec![],
        Some(req.cwd),
        Some(((req.class.clone(), req.task), bytes)),
    )
    .await;
    let (state, mut body) = outcome(&req.class, capture);
    let receipt = finish(s, &id, state, None)
        .await
        .with_context(|| format!("Outcome uncertain. Inspect operation {id}"))?;
    body["receipt"] = receipt;
    body["profile"] = json!(PROFILE);
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versions_are_canonical_and_exact() {
        for bad in [
            "foo@1", "x.y", "x.Y@1", "x.y@01", "x.y@0", "x.y@+1", "x..y@1", "x.y@1.0", "x.y@2@1",
        ] {
            assert!(validate_class(bad).is_err(), "{bad}");
        }
        validate_class("loop.memory.search@1").unwrap();
        validate_class("example.custom-kind@42").unwrap();
    }
    #[test]
    fn inconsistent_reply_never_authorizes_replay() {
        let result = |bytes: &[u8], exit_code| {
            outcome(
                "a.b@1",
                Ok(RunCapture {
                    stdout: bytes.to_vec(),
                    stderr: vec![],
                    error: None,
                    timed_out: false,
                    truncated: false,
                    exit_code,
                    pre_exec: false,
                }),
            )
            .0
        };
        let ok = br#"{"class":"a.b@1","output":{}}"#;
        assert_eq!(result(ok, 0), Outcome::Succeeded);
        assert_eq!(result(ok, 2), Outcome::Unknown);
        assert_eq!(
            result(br#"{"class":"a.b@2","output":{}}"#, 0),
            Outcome::Unknown
        );
        assert_eq!(result(b"", 0), Outcome::Unknown);
        assert_eq!(
            result(
                br#"{"class":"a.b@1","error":{"code":"invalid","message":"bad input"}}"#,
                2
            ),
            Outcome::Failed
        );
    }
}
