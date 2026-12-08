//! `DOC-RULE-SEVERITY-PARITY` (GB-310): one severity per rule, three publications.
//!
//! A rule's severity is published three times — the README rule table, the RULES table the
//! engine lists (`--list`, built from `src/rule.rs`) and the `--explain` entry — and nothing
//! compared them: an intermediate commit changed the code to `Warning` while README still said
//! `ERROR` and every test stayed green. This rule reads the three declarations as text and
//! reports the id whose values disagree, naming all three.
//!
//! It is confined to a checkout that carries the engine sources next to its README: a vault or
//! an application tree has no `src/rule.rs` and is not judged. A cell that declares adaptive
//! severity (`**ERROR/WARN**`) publishes no single value, and an id absent from one of the
//! tables is another rule's subject (GB-385, coverage), so both stay silent here.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use regex::Regex;

use super::{Ctx, DocRule, Report, red_green};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

const README: &str = "README.md";
const RULE_TABLE: &str = "src/rule.rs";
const EXPLAIN_TABLE: &str = "src/explain.rs";

pub static RULE: DocRule = DocRule {
    id: "DOC-RULE-SEVERITY-PARITY",
    check,
    self_test,
    explain: RuleExplanation {
        id: "DOC-RULE-SEVERITY-PARITY",
        name: "Rule Severity Differs Between README, RULES and --explain",
        severity: "WARN",
        tag: "doc",
        summary: "For every rule published in all three places, the README rule table, the RULES table (`--list`, `src/rule.rs`) and the `--explain` entry must state the same severity.",
        rationale: "GB-310: an intermediate commit moved a rule to Warning while README still said ERROR and the whole suite stayed green. Three hand-kept copies of one fact drift silently; the acceptance is that mutating any one of them turns --self-test red.",
        bad_example: "| `VAULT-TAG-TAXONOMY` | Docs | **WARN** | ... |   (RULES and --explain say ERROR)",
        good_example: "| `VAULT-TAG-TAXONOMY` | Docs | **ERROR** | ... |  (RULES and --explain say ERROR)",
        remediation: "Decide the severity once, then write the same value in the README row, the RULES table and the --explain entry in the same commit.",
    },
};

fn check(ctx: &Ctx, out: &mut Vec<Violation>) {
    let root = if ctx.target.is_file() {
        ctx.target.parent().unwrap_or_else(|| ctx.target.as_path())
    } else {
        ctx.target.as_path()
    };
    if !root.join(RULE_TABLE).is_file() || !root.join(EXPLAIN_TABLE).is_file() {
        return;
    }
    let readme_path = root.join(README);
    let (Ok(readme), Ok(rules), Ok(explains)) = (
        fs::read_to_string(&readme_path),
        fs::read_to_string(root.join(RULE_TABLE)),
        fs::read_to_string(root.join(EXPLAIN_TABLE)),
    ) else {
        return;
    };
    let findings = judge(&readme, &rules, &explains);
    if findings.is_empty() {
        return;
    }
    let lines: Vec<&str> = readme.lines().collect();
    let mut report = Report::new(out, &RULE.explain, ctx);
    for (idx, message) in findings {
        let line = lines.get(idx).copied().unwrap_or("");
        report.at(&readme_path, idx, line, Severity::Warning, message);
    }
}

/// `(0-based line, id, published severity)` of every catalog row that states one severity.
fn readme_rows(readme: &str) -> Vec<(usize, String, &'static str)> {
    let (Ok(row), Ok(ids)) = (
        Regex::new(r"^\s*\|(.+)\|\s*$"),
        Regex::new(r"`([A-Z][A-Z0-9-]+)`"),
    ) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut in_table = false;
    for (idx, line) in readme.lines().enumerate() {
        if line.contains("| Rule ID |") && line.contains("Severity") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if !line.trim_start().starts_with('|') {
            if !line.trim().is_empty() {
                in_table = false;
            }
            continue;
        }
        let Some(cells) = row.captures(line) else {
            continue;
        };
        let cells: Vec<&str> = cells[1].split('|').collect();
        let (Some(first), Some(severity_cell)) = (cells.first(), cells.get(2)) else {
            continue;
        };
        let Some(severity) = single_severity(severity_cell) else {
            continue;
        };
        for id in ids.captures_iter(first) {
            out.push((idx, id[1].to_string(), severity));
        }
    }
    out
}

/// The one severity a cell declares, or `None` when it publishes a pair or no severity at all.
fn single_severity(cell: &str) -> Option<&'static str> {
    if cell.contains('/') {
        return None;
    }
    let cleaned = cell.replace(['*', '`'], "");
    match cleaned.split_whitespace().next()? {
        "ERROR" => Some("ERROR"),
        "WARN" | "WARNING" => Some("WARN"),
        _ => None,
    }
}

/// `id -> severity` of the RULES table the engine lists (`--list`).
fn rule_table(text: &str) -> BTreeMap<String, String> {
    let Ok(re) = Regex::new(
        r#"(?s)Rule::new\(\s*"([A-Z][A-Z0-9-]+)"\s*,\s*"[^"]*"\s*,\s*Severity::(Error|Warning)"#,
    ) else {
        return BTreeMap::new();
    };
    re.captures_iter(text)
        .map(|c| (c[1].to_string(), normalise(&c[2])))
        .collect()
}

/// `id -> severity` of the `--explain` entries written in `src/explain.rs`.
fn explain_table(text: &str) -> BTreeMap<String, String> {
    let Ok(re) = Regex::new(
        r#"(?s)id:\s*"([A-Z][A-Z0-9-]+)",\s*name:\s*"[^"\n]*",\s*severity:\s*"(ERROR|WARN|WARNING)""#,
    ) else {
        return BTreeMap::new();
    };
    re.captures_iter(text)
        .map(|c| (c[1].to_string(), normalise(&c[2])))
        .collect()
}

fn normalise(word: &str) -> String {
    match word {
        "Warning" | "WARNING" | "WARN" => "WARN".to_string(),
        _ => "ERROR".to_string(),
    }
}

/// Every catalog row whose published severity disagrees with the RULES table or `--explain`.
/// The catalog this repository publishes, read at run time. Embedding it with `include_str!`
/// would make the build depend on a file the image does not carry (it sits outside `src/`), and
/// the rule is about the tree being scanned, not about the one it was compiled in.
fn catalog() -> String {
    std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/README.md")).unwrap_or_default()
}

fn judge(readme: &str, rules: &str, explains: &str) -> Vec<(usize, String)> {
    let rules = rule_table(rules);
    let explains = explain_table(explains);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (idx, id, published) in readme_rows(readme) {
        let (Some(reported), Some(explained)) = (rules.get(&id), explains.get(&id)) else {
            continue;
        };
        if !seen.insert((idx, id.clone())) {
            continue;
        }
        if published != reported.as_str() || published != explained.as_str() {
            out.push((
                idx,
                format!(
                    "severity drift for {id}: README says {published}, RULES says {reported}, --explain says {explained}"
                ),
            ));
        }
    }
    out
}

fn self_test() -> Vec<(String, bool)> {
    const README_GOOD: &str = "| Rule ID | Category | Severity | Description |\n|---|:---:|:---:|---|\n| `RUST-NO-UNWRAP` | Rust | **ERROR** | Strictly forbids unwrap. |\n| `SEC-SUDO` | Sec | **ERROR/WARN** | Adaptive, so no single value. |\n";
    const README_WRONG: &str = "| Rule ID | Category | Severity | Description |\n|---|:---:|:---:|---|\n| `RUST-NO-UNWRAP` | Rust | **WARN** | Strictly forbids unwrap. |\n";
    const RULES_GOOD: &str = "rules.push(Rule::new(\n    \"RUST-NO-UNWRAP\",\n    \"rust\",\n    Severity::Error,\n    \"Use of unwrap()\",\n    \"d\",\n    r\"\\.(unwrap|expect)\\(\",\n    &[\"rs\"],\n    None,\n));\n";
    const RULES_WRONG: &str = "rules.push(Rule::new(\n    \"RUST-NO-UNWRAP\",\n    \"rust\",\n    Severity::Warning,\n    \"Use of unwrap()\",\n    \"d\",\n    r\"\\.(unwrap|expect)\\(\",\n    &[\"rs\"],\n    None,\n));\n";
    const EXPLAINS_GOOD: &str = "pub static EXPLANATIONS: &[RuleExplanation] = &[RuleExplanation {\n    id: \"RUST-NO-UNWRAP\",\n    name: \"Use of unwrap() or expect() in Production Code\",\n    severity: \"ERROR\",\n    tag: \"rust\",\n}];\n";
    const EXPLAINS_WRONG: &str = "pub static EXPLANATIONS: &[RuleExplanation] = &[RuleExplanation {\n    id: \"RUST-NO-UNWRAP\",\n    name: \"Use of unwrap() or expect() in Production Code\",\n    severity: \"WARN\",\n    tag: \"rust\",\n}];\n";
    let good = [
        (README, README_GOOD),
        (RULE_TABLE, RULES_GOOD),
        (EXPLAIN_TABLE, EXPLAINS_GOOD),
    ];
    vec![
        red_green(&RULE, "severity-consistent", &good, &good, 0),
        red_green(
            &RULE,
            "readme-mutated",
            &good,
            &[
                (README, README_WRONG),
                (RULE_TABLE, RULES_GOOD),
                (EXPLAIN_TABLE, EXPLAINS_GOOD),
            ],
            1,
        ),
        red_green(
            &RULE,
            "rules-mutated",
            &good,
            &[
                (README, README_GOOD),
                (RULE_TABLE, RULES_WRONG),
                (EXPLAIN_TABLE, EXPLAINS_GOOD),
            ],
            1,
        ),
        red_green(
            &RULE,
            "explain-mutated",
            &good,
            &[
                (README, README_GOOD),
                (RULE_TABLE, RULES_GOOD),
                (EXPLAIN_TABLE, EXPLAINS_WRONG),
            ],
            1,
        ),
        // The live triple: mutating one real severity turns --self-test red (GB-310).
        (
            format!("{} live-tables", RULE.id),
            judge(
                &catalog(),
                include_str!("../rule.rs"),
                include_str!("../explain.rs"),
            )
            .is_empty(),
        ),
    ]
}
