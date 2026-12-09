//! `DEP-PROVIDER-MODEL-EXISTS` (GB-183): a model id a config, a prompt or a code path pins to the
//! provider account must appear in that account's live catalogue file.
//!
//! WHICH HALF OF GB-183 THIS IS: the row's original check ran `opencode models` on each host and
//! compared CLI versions across hosts — a live call and a network read. This rule reads the file
//! the catalogue is generated into instead, which is the same list without a call: `providers.yaml`
//! pointed at a model the account did not serve while the catalogue on disk never lost it, and the
//! engine can compare the two texts on any tree.
//!
//! WHAT IS JUDGED: a pin written as `<account>/<model-id>` (the reference format the catalogue
//! document declares) in a Markdown prompt, a TOML/YAML/JSON config or a shell/Python/TypeScript
//! code path, where `<account>` is the account `[catalogue]` of `src/hub/routing.toml` names. A
//! bare id under a `model` key is not judged: the same key names local Ollama models, which no
//! provider catalogue lists.
//!
//! The id set comes from the generated block of `governance/opencode-models.md` through
//! `hub::route::catalogue_models`, the reader `stenio hub route` already uses, so the rule and the
//! router can never disagree about what is live. No catalogue, no judgement: nothing is proven.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use regex::Regex;

use super::{Ctx, DocRule, Report, probe, red_green};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::hub::route::catalogue_models;
use crate::rule::Severity;

/// The document the catalogue is generated into, relative to the vault root.
const CATALOGUE_REL: &str = "governance/opencode-models.md";
/// The generated block whose table lines carry the live ids (`[catalogue] marker` in routing.toml).
const MARKER: &str = "opencode-go-catalog";
/// The account whose models the catalogue governs (`[catalogue] account` in routing.toml).
const ACCOUNT: &str = "opencode-go";
/// Files a model pin can live in: prompts, configs and code paths. A binary is never one.
const EXTENSIONS: &[&str] = &[
    "md", "toml", "yaml", "yml", "json", "sh", "bash", "fish", "py", "ts", "js",
];

pub static RULE: DocRule = DocRule {
    id: "DEP-PROVIDER-MODEL-EXISTS",
    check,
    self_test,
    explain: RuleExplanation {
        id: "DEP-PROVIDER-MODEL-EXISTS",
        name: "Pinned Provider Model Absent From the Catalogue",
        severity: "ERROR",
        tag: "doc",
        summary: "Every `<account>/<model-id>` pin in a prompt, config or script (account `opencode-go`, the one `src/hub/routing.toml` declares under `[catalogue]`) must appear in the generated block of `governance/opencode-models.md`. The catalogue document itself and the queue files that quote defects verbatim are not judged; a tree without the catalogue is silent. CLI version parity across hosts is a live check and stays out of scope.",
        rationale: "GB-183: kavure ran opencode v2.0.32 while psicopompo ran 2.2.5, and a provider config pinned a model the catalogue did not list (the CLI exposed 10 models against 45). Only a live call revealed it, so a pin could rot in silence between two hosts running different CLIs.",
        bad_example: "command = [\"opencode\", \"-m\", \"opencode-go/glm-5.2\"]   # only glm-5.3 and 5.4 are live",
        good_example: "command = [\"opencode\", \"-m\", \"opencode-go/glm-5.3\"]",
        remediation: "Pin a model the generated catalogue lists, or regenerate the catalogue (`scripts/sync-opencode-go-models.sh`) when the provider really serves the new id.",
    },
};

/// The live ids of the account, from the catalogue of the tree being scanned.
fn catalogue(ctx: &Ctx) -> Option<BTreeSet<String>> {
    let path = [ctx.vault.as_deref(), Some(ctx.root())]
        .into_iter()
        .flatten()
        .map(|base| base.join(CATALOGUE_REL))
        .find(|path| path.is_file())?;
    catalogue_models(&fs::read_to_string(path).ok()?, MARKER)
}

/// True for the catalogue document itself, whose tables quote discontinued ids on purpose.
fn is_catalogue(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name == "opencode-models.md")
}

/// True for a queue, which quotes the defect verbatim.
fn is_queue(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some("backlog.md" | "backlog-archive.md")
    )
}

fn check(ctx: &Ctx, out: &mut Vec<Violation>) {
    let Some(models) = catalogue(ctx) else {
        return;
    };
    let Ok(pin) = Regex::new(&format!(r"\b{ACCOUNT}/([A-Za-z0-9][A-Za-z0-9._-]*)")) else {
        return;
    };
    let mut report = Report::new(out, &RULE.explain, ctx);
    for path in ctx.files(EXTENSIONS) {
        if is_catalogue(&path) || is_queue(&path) {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        for (idx, line) in content.lines().enumerate() {
            for hit in pin.captures_iter(line) {
                // A sentence-ending dot is punctuation, never part of an id.
                let id = hit[1].trim_end_matches(['.', '-', '_']);
                if id.is_empty() || models.contains(id) {
                    continue;
                }
                let why = format!(
                    "pins {ACCOUNT}/{id}, which {CATALOGUE_REL} does not list; the model is not served"
                );
                report.at(&path, idx, line, Severity::Error, why);
            }
        }
    }
}

fn self_test() -> Vec<(String, bool)> {
    const CATALOGUE: &str = "governance/opencode-models.md";
    const TABLE: &str = "| Model | ID | Family |\n|---|---|---|\n<!-- BEGIN GENERATED:opencode-go-catalog -->\n| MiMo-V2.6-Flash | `mimo-v2.6-flash` | mimo-flash |\n<!-- END GENERATED:opencode-go-catalog -->\n";
    const PROMPT: &str = "governance/agent-handoff.md";
    const CONFIG: &str = "governance/stenio/dispatch.toml";
    let prompt = |pin: &str| format!("Default model: `{ACCOUNT}/{pin}`.\n");
    let config = |pin: &str| format!("command = [\"opencode\", \"-m\", \"{ACCOUNT}/{pin}\"]\n");
    let live = "mimo-v2.6-flash";
    let prompt_good = prompt(live);
    let prompt_bad = prompt("mimo-v2.6-flash-free");
    let config_good = config(live);
    let config_bad = config("glm-5.2");
    let gone = prompt_bad.as_str();
    vec![
        // A prompt naming an id the catalogue does not carry.
        red_green(
            &RULE,
            "prompt",
            &[(CATALOGUE, TABLE), (PROMPT, prompt_good.as_str())],
            &[(CATALOGUE, TABLE), (PROMPT, prompt_bad.as_str())],
            1,
        ),
        // The same drift in a TOML config: every judged extension, not only Markdown.
        red_green(
            &RULE,
            "config",
            &[(CATALOGUE, TABLE), (CONFIG, config_good.as_str())],
            &[(CATALOGUE, TABLE), (CONFIG, config_bad.as_str())],
            1,
        ),
        // Without a catalogue nothing is proven, so the same pin is not a finding.
        (
            format!("{} silent without a catalogue", RULE.id),
            probe(&RULE, "no-catalogue", &[(PROMPT, gone)]).is_some_and(|found| found.is_empty()),
        ),
    ]
}
