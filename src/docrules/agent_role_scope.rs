//! `AGENT-ROLE-SCOPE-PARITY` (GB-173): an agent manifest declares a role, the roster says which
//! scopes that role grants, and the manifest must use exactly those scopes — no more, no fewer.
//!
//! WHICH HALF OF GB-173 THIS IS: the row's live-site half (an enabled holder for every documented
//! service role, the role's real DocPerm rows, the endpoint answering JSON-RPC) needs a Frappe
//! bench and a network call, so it is not judged here. This rule judges the text that same defect
//! leaves behind: the grant a role declares and the steps that are supposed to exercise it.
//!
//! THE CONTRACT, all of it text and none of it interpretation:
//! - `governance/agent-roles.toml` declares `[role.<name>] scopes = ["vault", "homelab"]`;
//! - a Markdown file under an `agents/` directory opts in with frontmatter `role: <name>`;
//! - every `scope:<name>` marker in that manifest body is one use of the scope, and the step list
//!   is where those markers live.
//!
//! A granted scope that no step uses is a WARNING (a declared capability nobody exercises: the
//! row's "role but no holder"). A step that uses a scope the role does not grant is an ERROR (the
//! manifest does what its role forbids). A role the roster does not declare is an ERROR: its
//! grants are unknown, so nothing can be compared. Without the roster nothing is declared and
//! nothing is judged, which keeps a fixture tree and a foreign `--path` silent.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use regex::Regex;

use super::{Ctx, DocRule, Report, frontmatter, prose_lines, red_green};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

/// The roster: one table per role, the scopes it grants.
const ROSTER_REL: &str = "governance/agent-roles.toml";

pub static RULE: DocRule = DocRule {
    id: "AGENT-ROLE-SCOPE-PARITY",
    check,
    self_test,
    explain: RuleExplanation {
        id: "AGENT-ROLE-SCOPE-PARITY",
        name: "Agent Manifest Uses a Scope Its Role Does Not Grant",
        severity: "ERROR",
        tag: "doc",
        summary: "A manifest under an `agents/` directory that declares `role:` in its frontmatter is compared with the scopes `governance/agent-roles.toml` grants that role: every `scope:<name>` marker in the manifest must be granted (else ERROR), every granted scope must be used (else WARNING) and the role itself must be declared (else ERROR). The roster is the allowlist; without it nothing is judged. The live platform half of GB-173 (holders, DocPerm rows, the endpoint answering) is out of scope.",
        rationale: "GB-173: Miracena Agent Read was documented as PII-free while its real permission set granted read on Consent Record, Candidate, Group Ranking and Profit Share, and nothing compared the documented scope of a role with what the role actually exercises. A manifest can promise a scope its step list never uses, or reach for one its role never granted; both are text, and nothing read them.",
        bad_example: "role: builder   # roster grants vault, backlog\n1. Read the queue (scope:vault).\n2. Index the host (scope:homelab).   # never granted",
        good_example: "role: builder   # roster grants vault, backlog\n1. Read the queue (scope:vault).\n2. Take a row (scope:backlog).",
        remediation: "Grant the scope in governance/agent-roles.toml (if the step is legitimate), or drop it from the step and from the role when nothing exercises it.",
    },
};

/// The roster file: `[role.<name>] scopes = [...]`.
#[derive(Debug, Default, serde::Deserialize)]
struct Roster {
    #[serde(default)]
    role: BTreeMap<String, Granted>,
}

#[derive(Debug, Default, serde::Deserialize)]
struct Granted {
    #[serde(default)]
    scopes: Vec<String>,
}

/// The roster of the tree being scanned: the vault's, else the scanned root's.
fn roster_path(ctx: &Ctx) -> Option<PathBuf> {
    [ctx.vault.as_deref(), Some(ctx.root())]
        .into_iter()
        .flatten()
        .map(|base| base.join(ROSTER_REL))
        .find(|path| path.is_file())
}

/// Role name (lowercased) to the scopes it grants. `None` when no roster declares a role.
fn load_roster(ctx: &Ctx) -> Option<BTreeMap<String, BTreeSet<String>>> {
    let text = fs::read_to_string(roster_path(ctx)?).ok()?;
    let roster: Roster = toml::from_str(&text).ok()?;
    let declared: BTreeMap<String, BTreeSet<String>> = roster
        .role
        .into_iter()
        .map(|(name, granted)| {
            let scopes = granted
                .scopes
                .into_iter()
                .map(|scope| scope.trim().to_lowercase())
                .filter(|scope| !scope.is_empty())
                .collect();
            (name.trim().to_lowercase(), scopes)
        })
        .collect();
    (!declared.is_empty()).then_some(declared)
}

/// True when a path sits under a directory named `agents`.
fn under_agents(path: &Path) -> bool {
    path.components().any(|c| c.as_os_str() == "agents")
}

/// The `role:` the frontmatter declares, lowercased.
fn declared_role(content: &str) -> Option<String> {
    frontmatter(content)?
        .get("role")?
        .as_str()
        .map(|role| role.trim().to_lowercase())
        .filter(|role| !role.is_empty())
}

/// `(index, line)` of the frontmatter line that declares the role.
fn role_line(content: &str) -> Option<(usize, &str)> {
    content
        .lines()
        .enumerate()
        .find(|(_, line)| line.trim_start().starts_with("role:"))
}

/// The scopes of a set, spelled for a message.
fn spelled(scopes: &BTreeSet<String>) -> String {
    if scopes.is_empty() {
        "no scope".to_string()
    } else {
        scopes.iter().cloned().collect::<Vec<_>>().join(", ")
    }
}

fn check(ctx: &Ctx, out: &mut Vec<Violation>) {
    let Some(roster) = load_roster(ctx) else {
        return;
    };
    let Ok(marker) = Regex::new(r"(?i)\bscope[:=]\s*([a-z][a-z0-9_-]*)") else {
        return;
    };
    let mut report = Report::new(out, &RULE.explain, ctx);
    for (path, content) in ctx.docs() {
        if !under_agents(&path) {
            continue;
        }
        let Some(role) = declared_role(&content) else {
            continue;
        };
        let Some((line_idx, line)) = role_line(&content) else {
            continue;
        };
        let Some(granted) = roster.get(&role) else {
            let why = format!(
                "declares role '{role}', which {ROSTER_REL} does not declare; its granted scopes are unknown"
            );
            report.at(&path, line_idx, line, Severity::Error, why);
            continue;
        };
        let mut used: BTreeSet<String> = BTreeSet::new();
        for (idx, text) in prose_lines(&content) {
            for hit in marker.captures_iter(text) {
                let scope = hit[1].to_lowercase();
                if !granted.contains(&scope) {
                    let why = format!(
                        "a step uses scope '{scope}', but role '{role}' grants {}",
                        spelled(granted)
                    );
                    report.at(&path, idx, text, Severity::Error, why);
                }
                used.insert(scope);
            }
        }
        for unused in granted.iter().filter(|scope| !used.contains(*scope)) {
            let why = format!("role '{role}' grants scope '{unused}' and no step uses it");
            report.at(&path, line_idx, line, Severity::Warning, why);
        }
    }
}

fn self_test() -> Vec<(String, bool)> {
    const ROSTER: &str = "governance/agent-roles.toml";
    const ROSTER_TEXT: &str = "[role.builder]\nscopes = [\"vault\", \"backlog\"]\n";
    const MANIFEST: &str = "agents/demo/manifest.md";
    const GOOD: &str = "---\ntags: [meta, agents]\nrole: builder\n---\n\n# Demo\n\n## Steps\n\n1. Read the queue (scope:vault).\n2. Take a row (scope:backlog).\n";
    // `backlog` is granted and no step uses it: one WARNING.
    let unused = GOOD.replace("2. Take a row (scope:backlog).", "2. Take a row.");
    // The step reaches for a scope the role never granted: one ERROR.
    let ungranted = GOOD.replace("(scope:vault)", "(scope:vault, scope:engine)");
    // The role itself is not in the roster: one ERROR.
    let unknown = GOOD.replace("role: builder", "role: reviewer");
    let silent = [(ROSTER, ROSTER_TEXT), (MANIFEST, GOOD)];
    let unused_tree = [(ROSTER, ROSTER_TEXT), (MANIFEST, unused.as_str())];
    let ungranted_tree = [(ROSTER, ROSTER_TEXT), (MANIFEST, ungranted.as_str())];
    let unknown_tree = [(ROSTER, ROSTER_TEXT), (MANIFEST, unknown.as_str())];
    vec![
        red_green(&RULE, "parity", &silent, &unused_tree, 1),
        red_green(&RULE, "ungranted-scope", &silent, &ungranted_tree, 1),
        red_green(&RULE, "undeclared-role", &silent, &unknown_tree, 1),
        // No roster declares any role, so the manifest promises nothing that can be compared.
        (
            format!("{} silent without a roster", RULE.id),
            super::probe(&RULE, "no-roster", &[(MANIFEST, GOOD)])
                .is_some_and(|found| found.is_empty()),
        ),
    ]
}
