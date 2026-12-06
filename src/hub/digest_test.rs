//! Mutation proof of the digest: each fact of a sample record appears in its section, and each
//! defect (a lost translation, an answered question, a hidden break, a secret) turns it red.

use serde_json::{Value, json};

use super::{Catalogue, Delivery, LANGUAGES, MESSAGE_BYTES, Sources, compose};

fn event(at: i64, kind: &str, worker: &str, resource: &str, payload: Value) -> Value {
    json!({"at_ms": at, "type": kind, "worker": worker, "resource": resource, "payload": payload})
}

fn sample() -> Sources {
    let join = |w: &str, h: &str| {
        event(
            1,
            "join",
            w,
            "",
            json!({"harness": h, "model": "m1", "host": "kavure"}),
        )
    };
    Sources {
        events: vec![
            join("w1", "opencode"),
            join("w2", "antigravity"),
            event(
                100,
                "question",
                "w1",
                "row:GB-001",
                json!({"id": 3, "text": "merge it?", "recommendation": "yes"}),
            ),
            event(
                101,
                "question",
                "w1",
                "row:GB-002",
                json!({"id": 4, "text": "already settled"}),
            ),
            event(102, "answer", "owner", "row:GB-002", json!({"id": 4})),
            event(105, "lease_expired", "w2", "row:GB-003", json!({})),
            event(
                110,
                "handback",
                "w1",
                "row:GB-003",
                json!({"verdict": "done"}),
            ),
            event(
                111,
                "handback",
                "w2",
                "row:GB-004",
                json!({"verdict": "failed", "remaining": "token=abcdef123456 broke"}),
            ),
            event(
                112,
                "merge",
                "w1",
                "repo:o/r",
                json!({"repo": "o/r", "pr": 7, "title": "fix"}),
            ),
            event(
                113,
                "merge_attempt",
                "w2",
                "repo:o/r",
                json!({"repo": "o/r", "pr": 9}),
            ),
            event(114, "refused", "w2", "row:GB-003", json!({"code": "held"})),
            event(115, "lease_expired", "w2", "row:GB-005", json!({})),
        ],
        gate: vec![json!({"verdict": "deny", "rules": ["GATE-HISTORY"], "harness": "hermes"})],
        dispatch: vec![json!({"verdict": "dispatch_end", "row": "GB-006",
            "harness": "opencode", "outcome": "timeout", "row_state": "stale"})],
        ..Sources::default()
    }
}

fn message(sources: &Sources, language: &str) -> (String, u8, Value) {
    match Catalogue::load(language) {
        Ok(cat) => {
            let d = compose(&cat, sources, 100, "24h", false);
            (d.message, d.priority, d.counts)
        }
        Err(e) => (e.to_string(), 0, Value::Null),
    }
}

fn placeholders(text: &str) -> Vec<String> {
    let mut found: Vec<String> = text
        .split('{')
        .skip(1)
        .filter_map(|t| t.split_once('}').map(|(name, _)| name.to_string()))
        .collect();
    found.sort();
    found
}

/// Two catalogues describe one set of sentences, and so does the code.
fn catalogues_agree() -> bool {
    let tables: Vec<toml::Table> = LANGUAGES
        .iter()
        .filter_map(|(_, raw)| toml::from_str(raw).ok())
        .collect();
    if tables.len() != LANGUAGES.len() {
        return false;
    }
    let shape = |t: &toml::Table| -> Vec<(String, Vec<String>)> {
        t.iter()
            .map(|(k, v)| (k.clone(), placeholders(v.as_str().unwrap_or_default())))
            .collect()
    };
    tables.iter().all(|t| shape(t) == shape(&tables[0]))
}

/// A rendered message never shows a raw key: every sentence the code asks for exists.
fn no_raw_key(text: &str) -> bool {
    let Ok(cat) = Catalogue::load("en") else {
        return false;
    };
    let keys: Vec<&str> = cat.keys().filter(|k| k.contains('_')).collect();
    !keys.iter().any(|k| text.contains(k))
        && !["verdict_", "outcome_", "title_", "act_"]
            .iter()
            .any(|p| text.contains(p))
}

pub fn cases() -> Vec<(String, bool)> {
    let full = sample();
    let (en, priority, counts) = message(&full, "en");
    let (pt, _, _) = message(&full, "pt-BR");
    let quiet = message(&Sources::default(), "en");
    let broken = Sources {
        gate_broken: 2,
        ledger_problem: Some("hub audit".to_string()),
        ..Default::default()
    };
    let broken = message(&broken, "en");
    let mut many = sample();
    for n in 0..200 {
        many.events.push(event(
            200 + n,
            "question",
            "w1",
            "row:GB-009",
            json!({"id": 100 + n, "text": "long ".repeat(80)}),
        ));
    }
    let many = message(&many, "pt-BR").0;
    let late = compose_since(&full, 10_000);
    let mut taught = sample();
    taught.events.push(event(
        120,
        "handback",
        "w1",
        "row:GB-007",
        json!({"verdict": "done", "lesson": "claim before measuring"}),
    ));
    taught.events.push(event(
        121,
        "handback",
        "w2",
        "row:GB-008",
        json!({"verdict": "done", "lesson": "none"}),
    ));
    let taught = message(&taught, "en").2;
    let has = |needle: &str| en.contains(needle);
    let bad = |raw: &str| Delivery::parse(raw).is_err();
    let example = include_str!("../../templates/digest.toml.example");
    [
        (
            "the shipped delivery example is valid",
            Delivery::parse(example)
                .is_ok_and(|d| Catalogue::load(d.language.as_deref().unwrap_or_default()).is_ok()),
        ),
        (
            "a waiting question needs the owner",
            has("Question 3 (GB-001): merge it? [recommended: yes]"),
        ),
        ("an answered question is gone", !has("already settled")),
        (
            "work names harness, model and host",
            has("opencode / m1 / kavure: done GB-003"),
        ),
        (
            "a merge names who",
            has("o/r#7 \"fix\" by opencode / m1 / kavure"),
        ),
        (
            "an unfinished merge is an incident",
            has("Merge of o/r#9 started and no result") && !has("Merge of o/r#7"),
        ),
        (
            "blocks count rules and ledger refusals",
            has("GATE-HISTORY: 1 (hermes 1)") && has("ledger refused held: 1"),
        ),
        (
            "an expired row is an incident",
            has("GB-005: the worker stopped") && !has("GB-003: the worker stopped"),
        ),
        (
            "a timed out session is an incident",
            has("GB-006 on opencode: stopped at the time limit"),
        ),
        (
            "a secret shape never reaches the phone",
            has("[redacted]") && !has("abcdef123456"),
        ),
        (
            "something waiting raises the priority",
            priority == 2 && quiet.1 == 1,
        ),
        (
            "an empty period says nothing waits",
            quiet.0.contains("NEEDS YOU (0)\nNothing."),
        ),
        (
            "a broken record is reported",
            broken.0.contains("chain does not hold in 2") && broken.0.contains("failed its check"),
        ),
        (
            "events before the period are left out, questions are not",
            !late.contains("o/r#7") && late.contains("Question 3"),
        ),
        (
            "counts",
            counts["merges"] == 1 && counts["needs_owner"] == 2,
        ),
        (
            "lessons are told apart from none",
            taught["lessons"] == 1 && taught["lessons_none"] == 1,
        ),
        (
            "translations hold the same keys and placeholders",
            catalogues_agree(),
        ),
        (
            "pt-BR is translated",
            pt.contains("PRECISA DE VOCÊ") && !pt.contains("NEEDS YOU"),
        ),
        ("no raw key", no_raw_key(&en) && no_raw_key(&pt)),
        (
            "a long digest fits one message and says what was cut",
            many.len() <= MESSAGE_BYTES && many.contains("e mais "),
        ),
        (
            "a value with braces is not expanded",
            Catalogue::load("en").is_ok_and(|c| {
                c.say("stuck", &[("row", "{why}"), ("why", "x"), ("verdict", "v")]) == "{why} v: x"
            }),
        ),
        (
            "delivery refuses another scheme, credentials, a path as topic",
            bad("server=\"file:///etc\"\ntopic=\"a\"")
                && bad("server=\"http://u:p@h\"\ntopic=\"a\"")
                && bad("server=\"http://h\"\ntopic=\"a/b\"")
                && !bad("server=\"http://h:8083\"\ntopic=\"alerts\""),
        ),
    ]
    .into_iter()
    .map(|(label, ok)| (format!("digest: {label}"), ok))
    .collect()
}

fn compose_since(sources: &Sources, since: i64) -> String {
    Catalogue::load("en")
        .map(|cat| compose(&cat, sources, since, "1h", false).message)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #[test]
    fn every_case_holds() {
        let failed: Vec<String> = super::cases()
            .into_iter()
            .filter(|(_, ok)| !ok)
            .map(|(label, _)| label)
            .collect();
        assert!(failed.is_empty(), "{failed:?}");
    }
}
