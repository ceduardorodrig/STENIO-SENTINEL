//! `GATE-PATH-PARITY` (GB-638): an audit the gate runs must also run in plain `--path` mode.
//!
//! WHY IT EXISTS: GB-036 (PR #83). `src/pipeline.rs` called the duplication pass inside `if
//! req.gate`, so the same tree answered 0 ARCH-DRY-DUPLICATION under `--path` and 79 blocking
//! under `--gate --path` (measured 2026-12-04). Two entry points, two verdicts, and no test
//! compared them: the divergence survived from v4.18.0 to 5.8.1. A verdict that names a tree the
//! command never read is worse than no verdict, because it is evidence of work nobody did.
//!
//! WHAT IS JUDGED: the dispatch source, not a live run. Every audit call of `src/pipeline.rs` is
//! placed in one of two sets — reachable with `gate = false` (the plain `--path` entry point), or
//! reachable only inside a guard that only the gate satisfies. A call in the second set that also
//! receives the audited tree (`req.path` or `scan_target`) is reported: the gate judged a path the
//! plain command never read. Two carve-outs keep the rule about parity and not about taste:
//!
//! - a guard that ORs a second reason (`is_vault_active || req.gate`) still runs with `gate =
//!   false`, so it is parity by construction and silent; so is a `!req.gate` guard, which is the
//!   opposite lens;
//! - an audit whose argument is not the tree (`guardian::audit_stenio_integrity(&guardian_src)`)
//!   judges the engine, not the path: it emits no tree verdict, so it has no parity to keep.
//!
//! OFFLINE BY CONSTRUCTION: one file is read and no process is started, so the rule cannot prove
//! the fixture half of GB-638 (equal counts on a planted duplicate). It proves the shape that
//! produced the divergence — a tree audit behind a gate-only guard — which is the mutation the
//! `dry` call had and the reason `--path` and `--gate --path` disagreed.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

pub const RULE_ID: &str = "GATE-PATH-PARITY";

/// The dispatch file every entry point shares (`src/pipeline.rs`).
const DISPATCH: &str = "pipeline.rs";

pub(crate) static EXPLANATIONS: &[RuleExplanation] = &[RuleExplanation {
    id: RULE_ID,
    name: "Audit Runs Only Under The Gate",
    severity: "ERROR",
    tag: "arch",
    summary: "An audit call that receives the audited tree sits inside a guard only the gate satisfies, so `--path` and `--gate --path` judge the same tree with different rule sets and different counts.",
    rationale: "GB-036: the duplication pass ran only under the gate, and the same tree answered 0 ARCH-DRY-DUPLICATION in one mode and 79 blocking in the other from v4.18.0 to 5.8.1, because no test compared the two entry points.",
    bad_example: "if req.gate {\n    let (found, _, _) = dry::scan_dry_directory(&req.path, 6, &whitelist);\n    report.violations.extend(found);\n}",
    good_example: "let dry_target_is_directory = req.path.is_dir();\nif req.gate || dry_target_is_directory {\n    let (found, _, _) = dry::scan_dry_directory(&req.path, 6, &whitelist);\n    report.violations.extend(found);\n}",
    remediation: "Give the call a second reason to run — the mode the plain entry point already has (`req.path.is_dir()`) — so both entry points run it, and add the fixture both modes answer alike.",
}];

/// One open block of the dispatch source: the depth it opened at, and whether only the gate
/// reaches it.
#[derive(Debug, Clone, Copy)]
struct Guard {
    depth: i32,
    gate_only: bool,
}

/// Drops the content of every double-quoted literal, so a brace inside `format!("{}")` or a word
/// inside a message neither opens a block nor reads as a guard.
fn strip_strings(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut quoted = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quoted, c) {
            (true, '\\') => {
                chars.next();
            }
            (true, '"') => {
                quoted = false;
                out.push('"');
            }
            (true, _) => {}
            (false, '"') => {
                quoted = true;
                out.push('"');
            }
            (false, other) => out.push(other),
        }
    }
    out
}

/// The identifier that ends at byte `at`.
fn identifier_before(line: &str, at: usize) -> &str {
    let bytes = line.as_bytes();
    let mut start = at;
    while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_') {
        start -= 1;
    }
    &line[start..at]
}

/// The identifier that starts at byte `from`.
fn identifier_at(line: &str, from: usize) -> &str {
    let bytes = line.as_bytes();
    let mut end = from;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    &line[from..end]
}

/// The audit-shaped calls of one line: `module::function` where the function judges — `audit`,
/// `scan`, `judge`, `check` or `lint`. A traversal (`walk`), a selector or a formatter is not an
/// audit and is left out, and so is the standard library.
fn calls(line: &str) -> Vec<String> {
    const VERBS: [&str; 5] = ["audit", "scan", "judge", "check", "lint"];
    const NOT_MODULES: [&str; 7] = [
        "crate",
        "super",
        "self",
        "std",
        "toml",
        "serde",
        "serde_json",
    ];
    let mut out = Vec::new();
    for (at, _) in line.match_indices("::") {
        let module = identifier_before(line, at);
        let function = identifier_at(line, at + 2);
        if module.is_empty() || NOT_MODULES.contains(&module) {
            continue;
        }
        if VERBS.iter().any(|verb| function.starts_with(*verb)) {
            out.push(format!("{module}::{function}"));
        }
    }
    out
}

/// Whether the line opens a block that only the gate reaches: its condition names the gate, offers
/// no alternative reason (`||`), and is not the `!req.gate` shape, which is the opposite lens.
/// `pending` is the tail of the previous lines when the condition is split across them.
fn opens_gate_only(pending: &str, line: &str) -> bool {
    if !line.contains('{') {
        return false;
    }
    let head = format!("{pending} {line}");
    let condition = head.split('{').next().unwrap_or_default();
    let unnegated = condition
        .replace("!req.gate", "")
        .replace("! gate", "")
        .replace("!gate", "");
    (condition.contains("if ") || condition.contains("if let "))
        && unnegated.contains("gate")
        && !condition.contains("||")
}

/// Every audit call reachable only with the gate on, as `(line, module::function)`, restricted to
/// the calls that receive the audited tree.
pub fn gate_only_calls(source: &str) -> Vec<(usize, String)> {
    /// The arguments that name the tree the command was given. A call without one of them judges
    /// something else (the engine, a manifest, a catalogue) and has no path parity to keep.
    const TREE: [&str; 2] = ["req.path", "scan_target"];
    let mut gated: BTreeMap<String, usize> = BTreeMap::new();
    let mut plain: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<Guard> = Vec::new();
    let mut depth: i32 = 0;
    let mut pending = String::new();
    for (index, raw) in source.lines().enumerate() {
        let stripped = strip_strings(raw);
        let line = stripped.split("//").next().unwrap_or_default();
        let trimmed = line.trim();
        let opens_with_gate = opens_gate_only(&pending, trimmed);
        let branches = trimmed.starts_with("} else") || trimmed.starts_with("else");
        let inside = (opens_with_gate || stack.iter().any(|guard| guard.gate_only)) && !branches;
        if TREE.iter().any(|arg| line.contains(*arg)) {
            for call in calls(&line) {
                if inside {
                    gated.entry(call).or_insert(index + 1);
                } else {
                    plain.insert(call);
                }
            }
        }
        let opens = line.matches('{').count() as i32;
        let closes = line.matches('}').count() as i32;
        depth += opens - closes;
        if opens > closes {
            stack.push(Guard {
                depth,
                gate_only: inside,
            });
        }
        while stack.last().is_some_and(|guard| guard.depth > depth) {
            stack.pop();
        }
        match line.rfind(|c| c == ';' || c == '{' || c == '}') {
            Some(cut) => pending = line[cut + 1..].to_string(),
            None if !trimmed.is_empty() => {
                pending = format!("{} {trimmed}", pending.trim());
            }
            None => {}
        }
        if trimmed.is_empty() {
            pending.clear();
        }
    }
    gated.retain(|call, _| !plain.contains(call));
    let mut found: Vec<(usize, String)> =
        gated.into_iter().map(|(call, line)| (line, call)).collect();
    found.sort();
    found
}

/// The dispatch file to judge: `root` itself when it is one, else the checkout root of a tree.
fn dispatch_file(root: &Path) -> Option<PathBuf> {
    if root.is_file() {
        return (root.file_name()? == DISPATCH).then(|| root.to_path_buf());
    }
    [root.join("src").join(DISPATCH), root.join(DISPATCH)]
        .into_iter()
        .find(|path| path.is_file())
}

/// One finding: the call, the line it sits on, and the file it must be hoisted out of.
fn finding(file: &Path, line: usize, call: &str) -> Violation {
    Violation {
        rule_id: RULE_ID.to_string(),
        rule_name: "Audit Runs Only Under The Gate".to_string(),
        severity: Severity::Error,
        file_path: file.to_string_lossy().to_string(),
        line_number: line,
        snippet: call.to_string(),
        message: format!(
            "{call} is reached only when the gate is set: the guard around it offers no other \
             reason to run, so plain --path on the same tree never runs it and the two verdicts \
             name different findings"
        ),
        suggestion: Some(
            "Give the call the second reason the plain entry point already has (a directory, a \
             scope, a tag) so both modes run it, and prove it with one fixture both modes answer \
             alike (GB-036)."
                .to_string(),
        ),
    }
}

/// Judges the dispatch source under `root` (a directory or the file itself).
pub fn audit(root: &Path) -> Vec<Violation> {
    let Some(file) = dispatch_file(root) else {
        return Vec::new();
    };
    let Ok(source) = fs::read_to_string(&file) else {
        return Vec::new();
    };
    gate_only_calls(&source)
        .into_iter()
        .map(|(line, call)| finding(&file, line, &call))
        .collect()
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    const MUTATION: &str = "fn run(req: &Request) {\n    if req.gate {\n        let (found, _, _) = dry::scan_dry_directory(&req.path, 6, &whitelist);\n        report.violations.extend(found);\n    }\n}\n";
    const OR_GUARD: &str = "fn run(req: &Request) {\n    if is_vault_active || req.gate {\n        queues::audit(&req.path);\n    }\n}\n";
    const OFF_GUARD: &str = "fn run(req: &Request) {\n    if scope.eq_ignore_ascii_case(\"frappe\") && !req.gate {\n        frappe::audit(&req.path);\n    }\n}\n";
    const ENGINE: &str = "fn run(req: &Request) {\n    if req.gate {\n        let integrity = guardian::audit_stenio_integrity(&guardian_src);\n    }\n}\n";
    const SPLIT: &str = "fn run(req: &Request) {\n    if req.gate\n        && !req.fast\n    {\n        sentinel::audit(&req.path);\n    }\n}\n";
    let names = |source: &str| -> Vec<String> {
        gate_only_calls(source)
            .into_iter()
            .map(|(_, call)| call)
            .collect()
    };
    // The fix of GB-036 holds a block that no longer mentions the gate, and the mutation is the
    // same call hoisted back under it: deleting the plain call turns the second case red.
    let plain_block = MUTATION.replace("    if req.gate {\n", "    {\n");
    let both = format!(
        "{MUTATION}fn again(req: &Request) {{\n    dry::scan_dry_directory(&req.path, 6, &whitelist);\n}}\n"
    );
    let tree = |source: &str| {
        let files = vec![
            ("src/pipeline.rs".to_string(), source.to_string()),
            ("src/other.rs".to_string(), MUTATION.to_string()),
        ];
        let root = crate::frappe::write_fixture("gateparity", &files)?;
        let found = audit(&root);
        let _ = fs::remove_dir_all(&root);
        Some(found)
    };
    let empty = crate::frappe::write_fixture("gateparity-empty", &[]);
    let empty_silent = empty.as_deref().is_some_and(|root| audit(root).is_empty());
    if let Some(root) = &empty {
        let _ = fs::remove_dir_all(root);
    }
    vec![
        (
            "gate parity: mutation, a tree audit inside a gate-only guard is reported".to_string(),
            names(MUTATION) == ["dry::scan_dry_directory"]
                && tree(MUTATION).is_some_and(|found| {
                    found.len() == 1
                        && found.iter().all(|v| v.rule_id == RULE_ID)
                        && found.iter().all(|v| v.file_path.ends_with("pipeline.rs"))
                        && found.iter().all(|v| v.severity == Severity::Error)
                }),
        ),
        (
            "gate parity: the same call reachable without the gate is silent".to_string(),
            names(&plain_block).is_empty()
                && names(&both).is_empty()
                && tree(&plain_block).is_some_and(|found| found.is_empty()),
        ),
        (
            "gate parity: a guard that ORs a second reason, and one that runs when the gate is off"
                .to_string(),
            names(OR_GUARD).is_empty() && names(OFF_GUARD).is_empty(),
        ),
        (
            "gate parity: an audit of the engine itself keeps no path parity".to_string(),
            names(ENGINE).is_empty(),
        ),
        (
            "gate parity: a guard split across lines is still gate-only".to_string(),
            names(SPLIT) == ["sentinel::audit"],
        ),
        (
            "gate parity: a tree without a dispatch file is silent".to_string(),
            empty_silent,
        ),
    ]
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_gate_parity_rule_proves_itself() {
        for (name, ok) in super::self_test_cases() {
            assert!(ok, "{name}");
        }
    }
}
