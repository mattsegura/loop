// SPDX-License-Identifier: AGPL-3.0-only
//! Short-lived, per-stdio-session feedback. Retain only fingerprints and
//! timing, never raw arguments, results, identities or operation IDs.
use super::discovery_timeout;
use loop_pipe::identity::sha256_hex;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(120);
const SLOW: Duration = Duration::from_secs(15);
const CAPACITY: usize = 32;

pub(super) struct Attempt {
    key: String,
    started: Instant,
    discovery: bool,
}

fn fingerprint(value: &Value) -> String {
    sha256_hex(value.to_string().as_bytes())
}

impl Attempt {
    pub(super) fn start(params: &Value) -> Self {
        let name = match params["name"].as_str().unwrap_or_default() {
            "loop_search" => "loop__search",
            "loop_inspect" => "loop__inspect",
            "loop_run" => "loop__run",
            other => other,
        };
        let mut args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if let Some(object) = args.as_object_mut() {
            object.remove("operationId");
        }
        let discovery = discovery_timeout(name).is_some();
        if discovery {
            if let Some(query) = args["query"].as_str() {
                args["query"] = json!(query.trim().to_lowercase());
            }
        }
        Self {
            key: fingerprint(&json!([name, args])),
            started: Instant::now(),
            discovery,
        }
    }
}

struct History {
    key: String,
    outcome: String,
    last: Instant,
    repeats: u32,
    spent: Duration,
}

#[derive(Default)]
pub(super) struct Progress(VecDeque<History>);

impl Progress {
    pub(super) fn finish(&mut self, attempt: Attempt, result: &mut Value) {
        if !result.is_object() {
            return;
        }
        let now = Instant::now();
        let elapsed = now.duration_since(attempt.started);
        self.0.retain(|item| now.duration_since(item.last) < WINDOW);
        let failed = result["ok"] == false || result["isError"] == true;
        // Consecutive failed attempts count even if error wording varies.
        // Keep successful repeats separate from failures and changed results.
        let outcome = if failed {
            "failed".to_owned()
        } else {
            // A fresh operation ID is not evidence of a different outcome.
            let mut id = None;
            if let Some(obj) = result.as_object_mut() {
                id = obj.remove("operationId");
            }
            let digest = fingerprint(result);
            if let Some(id) = id {
                if let Some(obj) = result.as_object_mut() {
                    obj.insert("operationId".to_owned(), id);
                }
            }
            digest
        };
        let previous = self
            .0
            .iter()
            .position(|item| item.key == attempt.key)
            .and_then(|index| self.0.remove(index))
            .filter(|item| item.outcome == outcome);
        let (repeats, spent) = match previous {
            Some(item) => (item.repeats.saturating_add(1), item.spent + elapsed),
            None => (1, elapsed),
        };
        self.0.push_back(History {
            key: attempt.key,
            outcome,
            last: now,
            repeats,
            spent,
        });
        if self.0.len() > CAPACITY {
            self.0.pop_front();
        }

        let uncertain = result["status"] == "uncertain";
        let warn = if failed {
            repeats >= 2 || spent >= SLOW
        } else if attempt.discovery {
            repeats >= 2
        } else {
            repeats >= 3
        };
        if !warn {
            return;
        }
        let (strategy, next) = if uncertain {
            (
                "reconcile",
                "Check the actual target state before any retry. Do not repeat the change.",
            )
        } else if !attempt.discovery && !failed {
            ("verify", "The same response has repeated. Verify the target state before deciding whether another action is needed.")
        } else if repeats >= 3 {
            ("stop", "Stop repeating this request. Continue independent work and report any remaining blocker.")
        } else if attempt.discovery && result["selection"]["state"] == "inspect" {
            (
                "inspect",
                "Inspect the leading match and verify its scope instead of repeating the search.",
            )
        } else if attempt.discovery {
            ("change_approach", "Use a different source, a narrower query or an exact ID. Keep existing access limits.")
        } else {
            ("change_approach", "Verify the effect and inputs. Choose a different authorized check or continue independent work.")
        };
        result["progress"] = json!({
            "attempts":repeats, "spentMs":spent.as_millis(),
            "signal":if failed {"failed"} else {"unchanged"},
            "strategy":strategy, "nextStep":next
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_course_on_repeats_but_resets_on_progress_or_expiry() {
        let mut track = Progress::default();
        let search =
            |q: &str| Attempt::start(&json!({"name":"loop__search","arguments":{"query":q}}));
        let empty = json!({"ok":true,"apps":[]});
        for (query, strategy) in [
            ("docs", None),
            (" DOCS ", Some("change_approach")),
            ("docs", Some("stop")),
        ] {
            let mut reply = empty.clone();
            track.finish(search(query), &mut reply);
            assert_eq!(reply["progress"]["strategy"].as_str(), strategy);
        }
        let mut found =
            json!({"ok":true,"apps":[{"id":"mac/docs"}],"selection":{"state":"inspect"}});
        track.finish(search("docs"), &mut found);
        assert!(found.get("progress").is_none());
        track.finish(search("docs"), &mut found);
        assert_eq!(found["progress"]["strategy"], "inspect");
        track.0.back_mut().unwrap().last -= WINDOW;
        let mut fresh = empty.clone();
        track.finish(search("docs"), &mut fresh);
        assert!(fresh.get("progress").is_none());
    }

    #[test]
    fn changing_operation_ids_cannot_mask_a_stall_or_change_uncertainty() {
        let mut track = Progress::default();
        for i in 0..3 {
            let request = json!({"name":"loop__run","arguments":{"tool":"notes__save","operationId":format!("op{i}")}});
            let mut reply = json!({"ok":false,"status":"uncertain","operationId":format!("op{i}"),"nextStep":"Check first."});
            track.finish(Attempt::start(&request), &mut reply);
            assert_eq!(reply["operationId"], format!("op{i}"));
            assert_eq!(reply["status"], "uncertain");
            assert_eq!(reply["nextStep"], "Check first.");
            if i > 0 {
                assert_eq!(reply["progress"]["strategy"], "reconcile");
            }
        }
        let mut independent = Progress::default();
        let mut reply = json!({"ok":false});
        independent.finish(
            Attempt::start(&json!({"name":"loop__run","arguments":{"tool":"notes__save"}})),
            &mut reply,
        );
        assert!(reply.get("progress").is_none());
    }

    #[test]
    fn slow_failures_warn_immediately_and_actions_keep_their_own_deadlines() {
        assert_eq!(discovery_timeout("loop__search"), Some(8));
        assert_eq!(discovery_timeout("loop__inspect"), Some(15));
        for name in ["loop__run", "loop_run", "run", "exec", "write_file"] {
            assert_eq!(discovery_timeout(name), None);
        }
        let mut track = Progress::default();
        let mut attempt = Attempt::start(&json!({"name":"loop__run"}));
        attempt.started -= SLOW;
        let mut reply = json!({"ok":false});
        track.finish(attempt, &mut reply);
        assert_eq!(reply["progress"]["strategy"], "change_approach");
        assert!(reply["progress"]["spentMs"].as_u64().unwrap() >= 15_000);
        for i in 0..40 {
            let attempt =
                Attempt::start(&json!({"name":"loop__search","arguments":{"query":i.to_string()}}));
            track.finish(attempt, &mut json!({"ok":true}));
        }
        assert_eq!(track.0.len(), CAPACITY);
    }
}
