// SPDX-License-Identifier: AGPL-3.0-only
use super::{nonce, short, valid_id};
use anyhow::{ensure, Context, Result};
use loop_pipe::identity::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

const MAX_ARTIFACT: u64 = 8 * 1024 * 1024;
const ATTEMPTS: u8 = 2;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub goal: String,
    #[serde(default)]
    constraints: Vec<String>,
    steps: Vec<Step>,
}

impl Plan {
    pub fn has_bindings(&self, checks: &BTreeMap<String, Check>) -> bool {
        self.steps.iter().all(|s| checks.contains_key(&s.id))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    id: String,
    task: String,
    #[serde(default)]
    needs: Vec<String>,
    #[serde(default = "one")]
    seconds: u32,
}

fn one() -> u32 {
    1
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Check {
    path: String,
    sha256: String,
}

impl Check {
    fn validate(&self) -> Result<()> {
        let p = Path::new(&self.path);
        short(&self.path)?;
        ensure!(
            p.is_absolute() && p.file_name().is_some(),
            "Supply an absolute artifact path"
        );
        let name = p
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_ascii_lowercase();
        ensure!(
            !name.starts_with(".env") && !name.ends_with(".pem"),
            "Use a non-secret artifact"
        );
        ensure!(
            self.sha256.len() == 64
                && self
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "Use a lowercase SHA-256 digest"
        );
        Ok(())
    }

    // Only local regular files. Do not follow a final symlink or block on a pipe.
    // File contents and observed digests are never persisted.
    fn observe(&self) -> &'static str {
        let path = Path::new(&self.path);
        let meta = match path.symlink_metadata() {
            Ok(m) if m.is_file() && m.len() <= MAX_ARTIFACT => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return "missing",
            _ => return "unavailable",
        };
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let Ok(f) = options.open(path) else {
            return "unavailable";
        };
        if !f
            .metadata()
            .is_ok_and(|m| m.is_file() && m.len() == meta.len())
        {
            return "unavailable";
        }
        let mut bytes = Vec::new();
        if f.take(MAX_ARTIFACT + 1).read_to_end(&mut bytes).is_err()
            || bytes.len() as u64 != meta.len()
        {
            return "unavailable";
        }
        if sha256_hex(&bytes) == self.sha256 {
            "match"
        } else {
            "mismatch"
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Attempt {
    count: u8,
    operation_id: Option<String>,
    agent: String,
    at: u64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    report: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    no_effect_evidence: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Job {
    pub plan: Plan,
    checks: BTreeMap<String, Check>,
    pub deadline: Option<u64>,
    attempts: BTreeMap<String, Attempt>,
}

impl Job {
    pub fn new(
        plan: Plan,
        checks: BTreeMap<String, Check>,
        deadline: Option<u64>,
        now: u64,
    ) -> Result<Self> {
        short(&plan.goal)?;
        ensure!(
            (1..=12).contains(&plan.steps.len()) && plan.constraints.len() <= 12,
            "Use 1–12 steps and up to 12 constraints"
        );
        for rule in &plan.constraints {
            short(rule)?;
        }
        let mut seen = BTreeSet::new();
        for s in &plan.steps {
            valid_id(&s.id)?;
            short(&s.task)?;
            ensure!(
                (1..=86400).contains(&s.seconds),
                "Estimate 1–86400 seconds per step"
            );
            ensure!(
                s.needs.iter().all(|dep| seen.contains(dep))
                    && s.needs.iter().collect::<BTreeSet<_>>().len() == s.needs.len(),
                "Dependencies must be distinct earlier step IDs"
            );
            ensure!(seen.insert(s.id.clone()), "Duplicate step ID");
        }
        for (id, check) in &checks {
            ensure!(seen.contains(id), "Unknown step in checks");
            check.validate()?;
        }
        ensure!(deadline.is_none_or(|d| d > now), "Set a future deadline");
        Ok(Self {
            plan,
            checks,
            deadline,
            attempts: BTreeMap::new(),
        })
    }

    // Rebuild the decision from current evidence, never from a cached 'done' bit.
    pub fn review(&self, now: u64) -> Value {
        let mut done = BTreeSet::new();
        let mut verified = 0;
        let mut ready = Vec::new();
        let mut rows = Vec::new();
        let mut reconcile = false;
        let mut over_budget = false;
        let left = self.deadline.map(|d| d.saturating_sub(now));
        for step in &self.plan.steps {
            let previous = self.attempts.get(&step.id);
            let check = self.checks.get(&step.id);
            let observed = check.map(Check::observe);
            let state = if !step.needs.iter().all(|id| done.contains(id)) {
                "waiting"
            } else if observed == Some("match") {
                verified += 1;
                done.insert(step.id.clone());
                "verified"
            } else if previous.is_some_and(|a| a.report.is_some()) {
                done.insert(step.id.clone());
                "reported"
            } else if previous.is_some_and(|a| a.operation_id.is_some()) {
                reconcile = true;
                "reconcile"
            } else if observed == Some("unavailable") {
                "unavailable"
            } else if previous.is_some_and(|a| a.count >= ATTEMPTS) {
                "stalled"
            } else if left.is_some_and(|n| u64::from(step.seconds) > n) {
                over_budget = true;
                "budget"
            } else {
                ready.push(step);
                "ready"
            };
            rows.push(
                json!({"id":step.id, "task":step.task,"needs":step.needs,"seconds":step.seconds,
                "state":state,"check":check,"observed":observed,"attempt":previous}),
            );
        }
        ready.sort_by_key(|s| s.seconds);
        let (state, advice) = if verified == rows.len() {
            ("verified","All current artifact bytes match the expected hashes. Review meaning and constraints separately.")
        } else if done.len() == rows.len() {
            (
                "reported",
                "Some steps only have agent reports. Do not claim independent verification.",
            )
        } else if !ready.is_empty() {
            ("ready","Claim a ready step first. Check scope, constraints and current state before acting.")
        } else if reconcile {
            ("reconcile","An earlier attempt may have taken effect. Inspect the target first. Never automatically repeat a change.")
        } else if over_budget {
            ("budget", "Stop. No remaining step fits the time left.")
        } else {
            ("blocked","Check inaccessible evidence or change approach. The attempt limit prevents further claims.")
        };
        json!({"goal":self.plan.goal,"constraints":self.plan.constraints,"state":state,"steps":rows,
            "next":ready.first().map(|s|&s.id),"deadlineUnixSeconds":self.deadline,"timeRemainingSeconds":left,
            "nextStep":advice})
    }

    fn state(&self, id: &str, now: u64) -> Result<String> {
        let review = self.review(now);
        let row = review["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .context("Unknown step")?;
        Ok(row["state"].as_str().unwrap().to_owned())
    }

    pub fn claim(&mut self, id: &str, agent: &str, now: u64) -> Result<Value> {
        ensure!(
            self.state(id, now)? == "ready",
            "Step is not ready. Resume before acting."
        );
        let attempt = self.attempts.entry(id.to_owned()).or_default();
        attempt.count += 1;
        attempt.operation_id = Some(format!("work-{}", nonce()?));
        attempt.agent = agent.to_owned();
        attempt.at = now;
        Ok(
            json!({"state":"claimed","step":id,"operationId":attempt.operation_id,"attempt":attempt.count,
            "nextStep":"Use this ID for one authorized effect. Resume to verify the artifact or report external evidence. Never repeat an uncertain operation."}),
        )
    }

    pub fn resolve(
        &mut self,
        id: &str,
        source: &str,
        agent: &str,
        retry: bool,
        now: u64,
    ) -> Result<Value> {
        short(source)?;
        ensure!(
            self.state(id, now)? == "reconcile",
            "No unresolved attempt for this step. Resume for current evidence."
        );
        let attempt = self.attempts.get_mut(id).context("Claim the step first")?;
        if retry {
            attempt.no_effect_evidence = Some(source.to_owned());
            attempt.operation_id = None;
        } else {
            ensure!(
                !self.checks.contains_key(id),
                "A report cannot override a file check. Check the target and resume."
            );
            attempt.report = Some(source.to_owned());
        }
        attempt.agent = agent.to_owned();
        attempt.at = now;
        Ok(self.review(now))
    }
}
