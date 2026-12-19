// SPDX-License-Identifier: AGPL-3.0-only
//! Ranking for discovery only. Never use fuzzy matching to resolve an invocation or grant.
use std::collections::BTreeSet;

pub struct Search {
    raw: String,
    qualified_name: Option<String>,
    terms: BTreeSet<String>,
}

fn terms(s: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut words = s
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .peekable();
    while let Some(word) = words.next() {
        let term = match word {
            "pull" if matches!(words.peek(), Some(&"request" | &"requests")) => {
                words.next();
                "pr"
            }
            "prs" => "pr",
            "branches" => "branch",
            "keys" => "key",
            "changes" | "diffs" | "difference" | "differences" => "diff",
            "integration" | "integrations" | "connected" => "connected",
            "apps" | "applications" | "application" => "app",
            "screencapture" | "screenshots" => "screenshot",
            "automate" => "automation",
            "a" | "the" | "an" | "in" | "on" | "and" | "from" | "of" | "for" | "at" | "my"
            | "me" | "this" | "by" | "with" | "to" | "please" | "can" | "you" | "get" | "take"
            | "find" | "show" | "list" | "open" | "look" | "up" | "review" | "capture"
            | "extract" | "filter" | "compare" | "summarize" | "recent" | "run" | "task" => {
                continue
            }
            _ if word.len() > 4 && word.ends_with('s') && !word.ends_with("ss") => {
                &word[..word.len() - 1]
            }
            _ => word,
        };
        out.insert(term.to_string());
    }
    // Keep a subject such as the data format or operation when a generic
    // modifier ("fields", "code") would otherwise require an exact description.
    let modifiers = ["code", "field", "key", "record", "file", "data", "result"];
    if out.iter().any(|w| !modifiers.contains(&w.as_str())) {
        out.retain(|w| !modifiers.contains(&w.as_str()));
    }
    out
}

// In a question like "which tool handles build logs?", the lead-in describes
// discovery itself. Keep these words meaningful in other contexts, e.g.
// "file handles", and never strip words from app or action metadata.
fn query_subject(query: &str) -> &str {
    let mut words = query.splitn(4, ' ');
    match (words.next(), words.next(), words.next(), words.next()) {
        (
            Some("which" | "what"),
            Some("app" | "application" | "tool" | "program" | "service" | "command"),
            Some("handles" | "supports" | "provides" | "for" | "can"),
            Some(subject),
        ) => subject.strip_prefix("i use to ").unwrap_or(subject),
        _ => query,
    }
}

// Match an actual name before a generic category ("show my Atlas services").
// Do this before stemming so Atlas and Atla remain distinct.
fn qualified_name(subject: &str) -> Option<String> {
    let mut words = subject
        .trim_end_matches(['?', '.'])
        .split_whitespace()
        .rev();
    if !matches!(
        words.next()?,
        "service" | "services" | "app" | "apps" | "cli" | "tool" | "tools"
    ) {
        return None;
    }
    let name = words.next()?;
    words
        .all(|word| {
            matches!(
                word,
                "show" | "list" | "find" | "my" | "the" | "me" | "please"
            )
        })
        .then(|| name.to_owned())
}

impl Search {
    pub fn new(query: &str) -> Self {
        let raw = query.trim().to_lowercase();
        let subject = query_subject(&raw);
        Self {
            terms: terms(subject),
            qualified_name: qualified_name(subject),
            raw,
        }
    }

    /// Pass only metadata already visible to this caller, including allowed actions.
    pub fn score(&self, id: &str, description: &str, actions: &[String]) -> Option<u32> {
        if self.raw.is_empty() {
            return Some(0);
        }
        let id = id.to_lowercase();
        let name = id.rsplit('/').next().unwrap_or(&id);
        if self.raw == id || self.raw == name {
            return Some(1000);
        }
        if actions.iter().any(|a| a.to_lowercase() == self.raw) {
            return Some(900);
        }
        if self.qualified_name.as_deref() == Some(name) {
            return Some(750);
        }
        let description = description.to_lowercase();
        let hay = format!("{id} {description} {}", actions.join(" ").to_lowercase());
        if hay.contains(&self.raw) {
            return Some(if name.contains(&self.raw) { 800 } else { 700 });
        }
        if self.terms.is_empty() {
            return None;
        }
        let visible = terms(&hay);
        let hits = self.terms.intersection(&visible).count();
        // Require the entire subject for short phrases. A lone generic word such
        // as "control" must not match a request to control an unrelated object.
        if hits == 0 || hits * 2 < self.terms.len() || (hits == 1 && self.terms.len() > 1) {
            return None;
        }
        let name_hits = self.terms.intersection(&terms(name)).count();
        Some((400 * hits / self.terms.len() + 50 * name_hits.min(3)) as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn natural_phrases_and_negative_controls() {
        for (query, id, summary) in [
            (
                "review a pull request",
                "gh",
                "GitHub repositories, issues, PRs",
            ),
            ("take a screenshot", "aside", "Chrome browser screenshots"),
            ("filter JSON", "jq", "JSON query processor"),
            (
                "compare branches",
                "git",
                "version control, branches and diffs",
            ),
            (
                "query a structured JSON response",
                "jq",
                "JSON query processor for structured API pipelines",
            ),
            ("look up an integration", "apps", "connected app tools"),
            ("trouver des données", "app", "trouver des données"),
        ] {
            assert!(
                Search::new(query).score(id, summary, &[]).is_some(),
                "{query}"
            );
        }
        for q in [
            "control a telescope",
            "filter aquarium water",
            "find an app for tuning a violin",
            "review a restaurant menu",
        ] {
            assert_eq!(
                Search::new(q).score("git", "Version control and connected app tools", &[]),
                None,
                "{q}"
            );
        }
    }

    #[test]
    fn discovery_questions_preserve_the_subject_and_require_real_matches() {
        let github = Search::new("which app handles GitHub issues?");
        assert!(github
            .score("mac/gh", "GitHub CLI", &["issue".into()])
            .is_some());
        assert_eq!(
            github.score("tools", "app handles common issues", &[]),
            None
        );
        assert!(Search::new("What tool can I use to compare branches?")
            .score("git", "Version control and branches", &[])
            .is_some());
        assert!(Search::new("show my AWS services")
            .score("mac/aws", "Amazon Web Services CLI", &[])
            .is_some());
        assert!(Search::new("show my Atlas services")
            .score("mac/atlas", "Database", &[])
            .is_some());
        assert_eq!(
            Search::new("show my AWS services").score("unrelated", "AWS", &[]),
            None
        );
        assert_eq!(
            Search::new("which app handles aquarium water").score(
                "app",
                "manage water samples",
                &[]
            ),
            None
        );
        assert!(Search::new("file handles")
            .score("app", "handles", &[])
            .is_some());
        assert_eq!(
            Search::new("Atlas services").score("atla", "Database", &[]),
            None
        );
    }

    #[test]
    fn exact_id_and_visible_actions_have_priority() {
        let q = Search::new("GH");
        assert!(q.score("mac/gh", "", &[]) > q.score("playwright", "", &[]));
        let q = Search::new("pull requests");
        assert_eq!(q.score("mac/backend", "", &[]), None);
        assert!(q.score("mac/backend", "", &["list_prs".into()]).is_some());
        assert_eq!(Search::new("").score("foo", "", &[]), Some(0));
    }
}
