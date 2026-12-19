// SPDX-License-Identifier: AGPL-3.0-only
//! Offline, bounded experiment design. Every prediction and observation comes
//! from the caller. Nothing in a case is a command, an app ID or an access grant.
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{self, IsTerminal, Read};

const MAX_HYPOTHESES: usize = 12;
const MAX_CHECKS: usize = 32;
const MAX_OBSERVATIONS: usize = 64;
const MAX_COST: u32 = 10_000;
const MAX_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    hypotheses: Vec<String>,
    checks: Vec<Check>,
    #[serde(default)]
    observations: Vec<Observation>,
    #[serde(default = "unlimited")]
    budget: u32,
    #[serde(default, rename = "deadlineUnixSeconds")]
    deadline: Option<u64>,
}

fn unlimited() -> u32 {
    u32::MAX
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    id: String,
    yes: Vec<String>,
    no: Vec<String>,
    #[serde(default = "unit")]
    cost: u32,
}

fn unit() -> u32 {
    1
}

#[derive(Deserialize, serde::Serialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Outcome {
    Yes,
    No,
    Unknown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    check: String,
    result: Outcome,
    source: String,
}

pub fn schema() -> Value {
    let label = json!({"type":"string","minLength":1,"maxLength":96});
    let predictions =
        json!({"type":"array","items":label,"uniqueItems":true,"maxItems":MAX_HYPOTHESES});
    json!({
        "type":"object","additionalProperties":false,"required":["hypotheses","checks"],
        "description":"Supply competing explanations and read-only checks. List the names predicting each answer in yes and no. Omitted names allow either answer. Resubmit with observations and remaining budget.",
        "properties":{
            "hypotheses":{"type":"array","items":label,"uniqueItems":true,"minItems":2,"maxItems":MAX_HYPOTHESES},
            "budget":{"type":"integer","minimum":0,"maximum":u32::MAX,"description":"Remaining cost units. Omit for no limit."},
            "deadlineUnixSeconds":{"type":"integer","minimum":0,"description":"Fixed Unix deadline. With a deadline, cost and budget are seconds. Keep it unchanged between calls."},
            "checks":{"type":"array","maxItems":MAX_CHECKS,"items":{
                "type":"object","additionalProperties":false,"required":["id","yes","no"],
                "properties":{"id":label,"yes":predictions,"no":predictions,
                    "cost":{"type":"integer","minimum":1,"maximum":MAX_COST,"default":1}}
            }},
            "observations":{"type":"array","maxItems":MAX_OBSERVATIONS,"items":{
                "type":"object","additionalProperties":false,"required":["check","result","source"],
                "properties":{"check":label,"result":{"type":"string","enum":["yes","no","unknown"]},
                    "source":{"type":"string","minLength":1,"maxLength":256,"description":"Evidence reference for the same target and revision."}}
            }}
        }
    })
}

pub fn example() -> Value {
    json!({
        "hypotheses":["empty source","stale export","wrong filter","render error"],
        "checks":[
            {"id":"export has rows","yes":["wrong filter","render error"],"no":["empty source","stale export"]},
            {"id":"source has rows","yes":["stale export","wrong filter","render error"],"no":["empty source"]},
            {"id":"filtered rows exist","yes":["render error"],"no":["empty source","stale export","wrong filter"]}
        ],
        "observations":[], "budget":2
    })
}

// A set of still-possible hypotheses. The limit bounds the entire search to
// 2^12 states per target, regardless of the number of check orderings.
type Set = u16;

fn label_ok(s: &str, limit: usize) -> bool {
    !s.is_empty() && s.trim() == s && s.chars().count() <= limit && !s.chars().any(char::is_control)
}

struct Split<'a> {
    check: &'a Check,
    yes: Set,
    no: Set,
}

impl Case {
    fn names(&self, set: Set) -> Vec<&str> {
        self.hypotheses
            .iter()
            .enumerate()
            .filter(|(i, _)| set & (1 << i) != 0)
            .map(|(_, name)| name.as_str())
            .collect()
    }

    fn mask(&self, names: &[String]) -> Result<Set> {
        let mut bits = 0;
        for name in names {
            let i = self
                .hypotheses
                .iter()
                .position(|h| h == name)
                .context("Every prediction must name a listed hypothesis")?;
            ensure!(bits & (1 << i) == 0, "Duplicate prediction");
            bits |= 1 << i;
        }
        Ok(bits)
    }

    fn validate(&self, all: Set) -> Result<Vec<Split<'_>>> {
        ensure!(
            self.checks.len() <= MAX_CHECKS,
            "At most {MAX_CHECKS} checks"
        );
        ensure!(
            self.observations.len() <= MAX_OBSERVATIONS,
            "At most {MAX_OBSERVATIONS} observations"
        );
        for (i, name) in self.hypotheses.iter().enumerate() {
            ensure!(
                label_ok(name, 96) && !self.hypotheses[..i].contains(name),
                "Use distinct hypothesis names of 1–96 characters"
            );
        }
        let mut splits = Vec::new();
        for (i, check) in self.checks.iter().enumerate() {
            ensure!(
                label_ok(&check.id, 96) && !self.checks[..i].iter().any(|c| c.id == check.id),
                "Use distinct check IDs of 1–96 characters"
            );
            ensure!(
                (1..=MAX_COST).contains(&check.cost),
                "Check cost must be 1–{MAX_COST}"
            );
            let yes = self
                .mask(&check.yes)
                .with_context(|| format!("Invalid yes list for check {}", i + 1))?;
            let no = self
                .mask(&check.no)
                .with_context(|| format!("Invalid no list for check {}", i + 1))?;
            ensure!(
                yes & no == 0,
                "A hypothesis predicts both answers for check {}",
                i + 1
            );
            // An unspecified prediction survives either answer.
            splits.push(Split {
                check,
                yes: all & !no,
                no: all & !yes,
            });
        }
        Ok(splits)
    }

    fn analyze(&self) -> Result<Value> {
        self.analyze_at(loop_pipe::identity::now_unix_secs())
    }

    fn analyze_at(&self, now: u64) -> Result<Value> {
        let n = self.hypotheses.len();
        ensure!(
            (2..=MAX_HYPOTHESES).contains(&n),
            "Supply 2–{MAX_HYPOTHESES} hypotheses"
        );
        let all = (1 << n) - 1;
        let mut splits = self.validate(all)?;
        let mut allowed = Vec::new();
        let mut conflict = Vec::new();
        let mut remaining = all;
        let mut evidence = Vec::new();
        for (i, obs) in self.observations.iter().enumerate() {
            ensure!(
                label_ok(&obs.source, 256),
                "Supply a short evidence reference for observation {}",
                i + 1
            );
            let split = splits
                .iter()
                .find(|s| s.check.id == obs.check)
                .with_context(|| format!("Unknown check in observation {}", i + 1))?;
            let keep = match obs.result {
                Outcome::Yes => split.yes,
                Outcome::No => split.no,
                Outcome::Unknown => all,
            };
            // Opposite readings of the same check conflict even if a hypothesis
            // with no prediction would otherwise survive both readings.
            if conflict.is_empty() && obs.result != Outcome::Unknown {
                if let Some(j) = self.observations[..i].iter().position(|o| {
                    o.check == obs.check && o.result != Outcome::Unknown && o.result != obs.result
                }) {
                    conflict = vec![j, i];
                }
            }
            evidence.push(json!({
                "check":obs.check, "result":obs.result, "source":obs.source,
                "rulesOut":self.names(all & !keep)
            }));
            allowed.push(keep);
            remaining &= keep;
        }
        let mut report = json!({"ok":true, "remaining":self.names(remaining), "evidence":evidence});
        if remaining == 0 || !conflict.is_empty() {
            if conflict.is_empty() {
                // Remove every redundant observation. What remains is one
                // irreducible conflict, not necessarily the shortest one.
                conflict = (0..allowed.len()).collect();
                for i in 0..allowed.len() {
                    if conflict
                        .iter()
                        .filter(|&&j| j != i)
                        .fold(all, |s, &j| s & allowed[j])
                        == 0
                    {
                        conflict.retain(|&j| j != i);
                    }
                }
            }
            report["remaining"] = json!([]);
            report["conflict"] = json!(conflict.iter().map(|&i| &evidence[i]).collect::<Vec<_>>());
            return Ok(finish(
                report,
                "conflict",
                "Reconcile these readings, their target and revision, or revise the predictions.",
            ));
        }
        if remaining.count_ones() == 1 {
            return Ok(finish(
                report,
                "candidate",
                "One supplied explanation fits. Verify it independently before acting.",
            ));
        }
        let mut budget = self.budget;
        if let Some(deadline) = self.deadline {
            let left = deadline.saturating_sub(now);
            report["timeRemainingSeconds"] = json!(left);
            if left == 0 {
                return Ok(finish(report, "deadline", "The deadline has passed. Stop this investigation and report the open alternatives."));
            }
            budget = budget.min(u32::try_from(left).unwrap_or(u32::MAX));
        }
        // An inconclusive check is spent too. Never suggest retrying it.
        splits.retain(|s| !self.observations.iter().any(|o| o.check == s.check.id));
        splits.retain(|s| remaining & s.yes != remaining && remaining & s.no != remaining);
        // A pair without opposing predictions can follow the same path through
        // every remaining check. Give the agent a concrete gap to investigate.
        if let Some(pair) = inseparable_pair(remaining, &splits) {
            report["indistinguishablePair"] = json!(self.names(pair));
        }
        let Some(cheapest) = splits.iter().map(|s| s.check.cost).min() else {
            return Ok(finish(
                report,
                "need_check",
                "Add a new check with opposing predictions for remaining explanations.",
            ));
        };
        if cheapest > budget {
            report["minimumBudgetForProgress"] = json!(cheapest);
            return Ok(finish(
                report,
                "budget",
                "No useful check fits. Stop or supply a cheaper check.",
            ));
        }
        // Prefer lower immediate cost for tied plans, then caller order.
        splits.sort_by_key(|s| s.check.cost);
        for target in 1..remaining.count_ones() {
            let mut memo = vec![None; 1 << n];
            let cost = min_cost(remaining, target, &splits, &mut memo);
            if cost == IMPOSSIBLE {
                continue;
            }
            if target == 1 {
                report["fullResolutionCost"] = json!(cost);
            }
            if cost > budget {
                continue;
            }
            let (_, index) = memo[remaining as usize].unwrap();
            let s = &splits[index];
            report["next"] = json!({"check":s.check.id, "cost":s.check.cost,
                "yes":self.names(remaining & s.yes), "no":self.names(remaining & s.no)});
            if budget != u32::MAX {
                report["next"]["budgetAfter"] = json!(budget - s.check.cost);
            }
            report["worstCase"] = json!({"remaining":target,"cost":cost});
            return Ok(finish(
                report,
                "check",
                "Check only if authorized. Add the observation and update the remaining budget.",
            ));
        }
        // The cheapest split always removes at least one candidate either way.
        bail!("Could not construct a plan from the available checks")
    }
}

fn finish(mut report: Value, state: &str, message: &str) -> Value {
    report["state"] = json!(state);
    report["message"] = json!(message);
    report
}

const IMPOSSIBLE: u32 = u32::MAX;

fn inseparable_pair(set: Set, splits: &[Split<'_>]) -> Option<Set> {
    for i in 0..MAX_HYPOTHESES {
        for j in 0..i {
            let pair = (1 << i) | (1 << j);
            if set & pair == pair
                && splits
                    .iter()
                    .all(|s| s.yes & pair == pair || s.no & pair == pair)
            {
                return Some(pair);
            }
        }
    }
    None
}

// Minimum worst-case cost to leave at most 'target' candidates. After a
// check, repeating it cannot shrink both branches, so the remaining set is
// a sufficient memo key. Each recursive call strictly removes a candidate.
fn min_cost(set: Set, target: u32, splits: &[Split<'_>], memo: &mut [Option<(u32, usize)>]) -> u32 {
    if set.count_ones() <= target {
        return 0;
    }
    if let Some((cost, _)) = memo[set as usize] {
        return cost;
    }
    let mut best = (IMPOSSIBLE, 0);
    for (index, s) in splits.iter().enumerate() {
        let (yes, no) = (set & s.yes, set & s.no);
        if yes == set || no == set {
            continue;
        }
        let left = min_cost(yes, target, splits, memo);
        let right = min_cost(no, target, splits, memo);
        let cost = s.check.cost.saturating_add(left.max(right));
        if cost < best.0 {
            best = (cost, index);
        }
    }
    memo[set as usize] = Some(best);
    best.0
}

pub fn analyze(value: &Value) -> Result<Value> {
    ensure!(
        serde_json::to_vec(value)?.len() <= MAX_BYTES,
        "Case exceeds 64 KiB"
    );
    Case::deserialize(value)
        .map_err(|e| anyhow::anyhow!("Invalid case: {e}. See loop schema reason"))?
        .analyze()
}

pub fn command(args: &[String], json: bool) -> Result<i32> {
    if args == ["--example"] {
        crate::print_json(&example());
        return Ok(0);
    }
    if !args.is_empty() || io::stdin().is_terminal() {
        bail!("Pipe a JSON case to loop reason. Try: loop reason --example | loop reason");
    }
    let mut bytes = Vec::new();
    io::stdin()
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= MAX_BYTES, "Case exceeds 64 KiB");
    let case: Case =
        serde_json::from_slice(&bytes).context("Invalid case. See loop schema reason")?;
    let report = case.analyze()?;
    if json {
        crate::print_json(&report);
    } else {
        let names = |v: &Value| {
            v.as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_str().unwrap())
                .collect::<Vec<_>>()
                .join(", ")
        };
        if let Some(next) = report.get("next") {
            println!(
                "Check {} (cost {})",
                next["check"].as_str().unwrap(),
                next["cost"]
            );
            println!(
                "  Yes → {}\n  No  → {}",
                names(&next["yes"]),
                names(&next["no"])
            );
            println!(
                "With yes/no answers, at most {} remaining at a total cost of up to {}.",
                report["worstCase"]["remaining"], report["worstCase"]["cost"]
            );
        } else if let Some(items) = report["conflict"].as_array() {
            for item in items {
                println!(
                    "Conflicting check {} → {} ({})",
                    item["check"].as_str().unwrap(),
                    item["result"].as_str().unwrap(),
                    item["source"].as_str().unwrap()
                );
            }
        } else {
            println!("Remaining: {}", names(&report["remaining"]));
            if let Some(cost) = report.get("minimumBudgetForProgress") {
                println!("Cheapest useful check costs {cost}.");
            }
        }
        if let Some(pair) = report.get("indistinguishablePair") {
            println!(
                "No available check distinguishes this pair: {}",
                names(pair)
            );
        }
        println!("{}", report["message"].as_str().unwrap());
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observe(case: &mut Value, check: &str, result: &str) {
        case["observations"].as_array_mut().unwrap().push(json!({
            "check":check, "result":result, "source":"fixture:v1"
        }));
    }

    #[test]
    fn looks_ahead_even_when_the_first_check_is_cheaper() {
        let mut case = example();
        // The cheapest first check can leave three possibilities and cost
        // four units in total. Starting with a balanced split costs three.
        case["checks"][0]["cost"] = json!(2);
        case["checks"].as_array_mut().unwrap().push(json!({
            "id":"second split", "yes":["stale export","render error"],
            "no":["empty source","wrong filter"], "cost":2
        }));
        case["budget"] = json!(3);
        let r = analyze(&case).unwrap();
        assert_eq!(r["next"]["check"], "export has rows");
        assert_eq!(r["next"]["budgetAfter"], 1);
        assert_eq!(r["worstCase"], json!({"remaining":1, "cost":3}));
        for (answer, next, cause) in [
            ("yes", "filtered rows exist", "render error"),
            ("no", "source has rows", "stale export"),
        ] {
            let mut current = case.clone();
            observe(&mut current, "export has rows", answer);
            current["budget"] = json!(1);
            assert_eq!(analyze(&current).unwrap()["next"]["check"], next);
            observe(&mut current, next, "yes");
            current["budget"] = json!(0);
            let r = analyze(&current).unwrap();
            assert_eq!(r["state"], "candidate");
            assert_eq!(r["remaining"], json!([cause]));
            assert!(r.get("next").is_none());
        }
    }

    #[test]
    fn fixed_deadline_limits_every_new_plan_even_when_budget_is_reset() {
        let mut input = example();
        input["deadlineUnixSeconds"] = json!(105);
        let case = Case::deserialize(&input).unwrap();
        assert_eq!(case.analyze_at(100).unwrap()["worstCase"]["remaining"], 1);
        let r = case.analyze_at(104).unwrap();
        assert_eq!(r["timeRemainingSeconds"], 1);
        assert_eq!(r["worstCase"]["remaining"], 2);
        assert_eq!(r["next"]["budgetAfter"], 0);
        let r = case.analyze_at(105).unwrap();
        assert_eq!(r["state"], "deadline");
        assert!(r.get("next").is_none());
        assert_eq!(case.analyze_at(110).unwrap()["state"], "deadline");
    }

    #[test]
    fn best_partial_plan_and_budget_stop_are_distinct() {
        let mut case = example();
        case["budget"] = json!(1);
        let r = analyze(&case).unwrap();
        assert_eq!(r["fullResolutionCost"], 2);
        assert_eq!(r["worstCase"], json!({"remaining":2,"cost":1}));
        case["budget"] = json!(0);
        let r = analyze(&case).unwrap();
        assert_eq!(r["state"], "budget");
        assert_eq!(r["minimumBudgetForProgress"], 1);
        assert!(r.get("next").is_none());
    }

    #[test]
    fn missing_predictions_and_unknown_readings_cannot_rule_anything_out() {
        let mut case = json!({
            "hypotheses":["a","b","c"], "observations":[],
            "checks":[{"id":"probe","yes":["a"],"no":["b"]}]
        });
        let r = analyze(&case).unwrap();
        assert_eq!(r["next"]["yes"], json!(["a", "c"]));
        assert_eq!(r["next"]["no"], json!(["b", "c"]));
        assert_eq!(r["indistinguishablePair"], json!(["a", "c"]));
        assert_eq!(r["worstCase"]["remaining"], 2);
        observe(&mut case, "probe", "unknown");
        let r = analyze(&case).unwrap();
        assert_eq!(r["state"], "need_check");
        assert_eq!(r["remaining"], case["hypotheses"]);
        observe(&mut case, "probe", "no");
        assert_eq!(analyze(&case).unwrap()["remaining"], json!(["b", "c"]));
        observe(&mut case, "probe", "yes");
        let r = analyze(&case).unwrap();
        assert_eq!(r["state"], "conflict");
        assert_eq!(r["conflict"].as_array().unwrap().len(), 2);
        assert!(r.get("next").is_none());
    }

    #[test]
    fn conflict_is_reduced_to_the_evidence_that_matters() {
        let mut case = example();
        observe(&mut case, "filtered rows exist", "no");
        observe(&mut case, "source has rows", "no");
        observe(&mut case, "export has rows", "yes");
        let r = analyze(&case).unwrap();
        assert_eq!(r["state"], "conflict");
        assert_eq!(r["remaining"], json!([]));
        assert_eq!(r["conflict"].as_array().unwrap().len(), 2);
        assert_eq!(r["conflict"][0]["check"], "source has rows");
        assert_eq!(r["conflict"][1]["check"], "export has rows");
    }

    #[test]
    fn rejects_ambiguous_or_unbounded_cases() {
        for (path, value) in [
            ("/hypotheses/1", json!("empty source")),
            ("/hypotheses", json!(vec!["x"; 13])),
            ("/checks/0/yes", json!(["empty source"])),
            ("/checks/0/no", json!(["unknown explanation"])),
            ("/checks/0/no", json!(["empty source", "empty source"])),
            ("/checks/0/id", json!("source has rows")),
            ("/checks/0/id", json!("bad\nlabel")),
            (
                "/observations",
                json!([{"check":"unknown","source":"fixture","result":"yes"}]),
            ),
            (
                "/observations",
                json!([{"check":"source has rows","source":"","result":"no"}]),
            ),
            ("/budget", json!(-1)),
        ] {
            let mut case = example();
            *case.pointer_mut(path).unwrap() = value;
            assert!(analyze(&case).is_err(), "{path}");
        }
        let mut case = example();
        case["checks"][0]["cost"] = json!(0);
        assert!(analyze(&case).is_err());
        let mut case = example();
        case["execute"] = json!(true);
        assert!(analyze(&case).is_err());
    }
}
