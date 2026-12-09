//! `GRANT-INSTALLED-NEVER-CONSULTED` (GB-626): the owner gate asks for the typed word and never
//! reads the grant store, so a signed grant installed for an action cannot satisfy it.
//!
//! `stenio grant install` appends a signed record to `overrides.jsonl` (and its signed copy), saying
//! which actions it covers. Whether that record is ever read is a property of the source, not of the
//! ledger: the choke point is the `confirm_owner` definition every owner-only command calls, and a
//! gate that returns on "no terminal" before it looks at the store makes every installed grant dead
//! for every action (GB-626: `backlog adopt --queue GB` refused with a grant installed that read
//! "only for actions that contain: backlog adopt").
//!
//! The check is one predicate over a `.rs` tree: at least one public `fn confirm_owner` must name a
//! reader of the store — `covering`, `overrides.jsonl`, `signed-overrides` or a `read_grant` helper.
//! When none does, every definition is a gate that asks the owner to type a word it has already been
//! given in writing. A tree with no `confirm_owner` is not judged.
//!
//! Deliberately not judged: the behaviour of the gate (an agent shell with and without the override
//! installed). That proof is the fix's own test; this rule proves the static half, that the reader is
//! on the path at all — the half that lets the defect survive a green suite.

use super::{SourceFile, case, fixture, violation};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

pub const RULE_ID: &str = "GRANT-INSTALLED-NEVER-CONSULTED";

/// Text that proves a `confirm_owner` body reads the installed grant before it refuses.
const GRANT_READERS: [&str; 4] = [
    "covering",
    "overrides.jsonl",
    "signed-overrides",
    "read_grant",
];

const NAME: &str = "fn confirm_owner";

pub const EXPLAIN: RuleExplanation = RuleExplanation {
    id: RULE_ID,
    name: "Owner Gate Never Reads The Installed Grant",
    severity: "ERROR",
    tag: "agent",
    summary: "Reads the `fn confirm_owner` definitions of every `.rs` file in the scanned tree. When none of them names a reader of the grant store (`covering`, `overrides.jsonl`, `signed-overrides`, `read_grant`), a signed grant installed for an action can never satisfy the gate it was installed for: the gate refuses an agent shell whatever `overrides.jsonl` holds. A tree without an owner gate is not judged.",
    rationale: "GB-626, 2026-12-04: `stenio grant install` (06cf05f9) reported `installed ... only for actions that contain: backlog adopt` and wrote the record to `overrides.jsonl`, yet `stenio backlog adopt --queue GB` still refused because `src/backlog/outside.rs:204` called `gate::confirm_owner(\"ADOPT\")`, whose implementation demanded a terminal and never consulted the store. The grant was written and unreadable at once; no test compared the two sides. Related: GB-622 (the install wrote a record that did not match) and GB-753 (the same choke point as a record).",
    bad_example: "pub fn confirm_owner(word: &str) -> Result<(), String> {\n    if !std::io::stdin().is_terminal() { return Err(\"needs an interactive terminal\".into()); }\n    Ok(())\n}   // overrides.jsonl is never opened: every installed grant is dead",
    good_example: "pub fn confirm_owner(word: &str) -> Result<(), String> {\n    if let Some(g) = crate::gate::grant::covering_session(trust, state, rule, subject, session, now) { return record(g); }\n    if !std::io::stdin().is_terminal() { return Err(\"needs an interactive terminal\".to_string()); }\n    Ok(())\n}",
    remediation: "Consult the grant store (`gate::grant::covering_session`, which verifies a signed record again on every use) before demanding the typed word, and keep the interactive terminal as the fallback. Never let the gate return on `no terminal` before the store was read.",
};

/// `(line, body)` of every public `fn confirm_owner` definition in `content`.
///
/// Only a definition whose line begins with the visibility (`pub`, `pub(crate)`, …) counts: an
/// example inside a string literal or a comment starts with `bad_example:` or `//`, and a private
/// helper is not the gate every command calls.
fn definitions(content: &str) -> Vec<(usize, String)> {
    const VISIBILITY: [&str; 3] = ["pub", "pub(crate)", "pub(super)"];
    let mut out = Vec::new();
    let mut offset = 0usize;
    while let Some(found) = content[offset..].find(NAME) {
        let start = offset + found;
        offset = start + NAME.len();
        let before = content[..start].chars().next_back();
        let after = content[start + NAME.len()..].chars().next();
        if before.is_some_and(|c| c.is_alphanumeric() || c == '_')
            || after.is_some_and(|c| c.is_alphanumeric() || c == '_')
        {
            continue;
        }
        let line_start = content[..start].rfind('\n').map_or(0, |i| i + 1);
        if !VISIBILITY.contains(&content[line_start..start].trim()) {
            continue;
        }
        let Some(body) = body_of(content, start + NAME.len()) else {
            continue;
        };
        let line = content[..start].matches('\n').count() + 1;
        out.push((line, body));
    }
    out
}

/// The braced body that follows the signature beginning at `from`.
fn body_of(content: &str, from: usize) -> Option<String> {
    let open = content[from..].find('{')? + from;
    let mut depth = 0usize;
    for (i, c) in content[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(content[open..=open + i].to_string());
                }
            }
            _ => {}
        }
    }
    None
}

pub fn lint(files: &[SourceFile]) -> Vec<Violation> {
    let gates: Vec<(&SourceFile, Vec<(usize, String)>)> = files
        .iter()
        .filter(|f| f.path.ends_with(".rs"))
        .map(|f| (f, definitions(&f.content)))
        .filter(|(_, defs)| !defs.is_empty())
        .collect();
    if gates.is_empty() {
        return Vec::new();
    }
    let consulted = gates
        .iter()
        .flat_map(|(_, defs)| defs.iter())
        .any(|(_, body)| GRANT_READERS.iter().any(|reader| body.contains(*reader)));
    if consulted {
        return Vec::new();
    }
    let Some((file, first)) = gates
        .first()
        .and_then(|(f, defs)| defs.first().map(|(line, _)| (*f, *line)))
    else {
        return Vec::new();
    };
    let count: usize = gates.iter().map(|(_, defs)| defs.len()).sum();
    vec![violation(
        RULE_ID,
        Severity::Error,
        &file.path,
        first,
        NAME,
        format!(
            "{count} confirm_owner definition(s) and none reads the installed grant: a signed record in overrides.jsonl can never satisfy the gate it was installed for"
        ),
        "Consult gate::grant::covering_session before demanding the typed word; keep the interactive terminal as the fallback.",
    )]
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let gate = |body: &str| {
        [
            "pub fn confirm_owner(word: &str) -> Result<(), String> { ",
            body,
            " }\n",
        ]
        .concat()
    };
    let bad =
        gate("if !std::io::stdin().is_terminal() { return Err(\"tty\".to_string()); } Ok(())");
    let good = gate(
        "if let Some(g) = crate::gate::grant::covering_session(trust, state, rule, subject, session, now) { return record(g); } if !std::io::stdin().is_terminal() { return Err(\"tty\".to_string()); } Ok(())",
    );
    let comment = "// fn confirm_owner(word: &str) -> Result<(), String> { Ok(()) }\n";
    let no_gate = "pub fn something_else() -> usize { 1 }\n";
    vec![
        case(
            "grant-never-consulted: a gate that only demands the typed word fires",
            lint(&fixture(&[("src/gate/mod.rs", &bad)])).len() == 1,
        ),
        case(
            "grant-never-consulted: a gate that reads covering_session is silent",
            lint(&fixture(&[("src/gate/mod.rs", &good)])).is_empty(),
        ),
        case(
            "grant-never-consulted: a commented-out gate is not a gate",
            lint(&fixture(&[("src/gate/mod.rs", comment)])).is_empty(),
        ),
        case(
            "grant-never-consulted: a tree with no owner gate is not judged",
            lint(&fixture(&[("src/other.rs", no_gate)])).is_empty(),
        ),
    ]
}
