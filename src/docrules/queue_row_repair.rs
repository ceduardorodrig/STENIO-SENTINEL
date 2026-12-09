//! `DOC-QUEUE-ROW-NAMES-REPAIR` (GB-803): a queue row written in Portuguese must name the command
//! that repairs it, carrying its own id, so the next agent copies a fix instead of re-deriving one
//! -- or, the loss GB-684 exists to prevent, discarding the row and re-filing it under a new id.
//!
//! Judged: the Item cell of each row of a `backlog.md` queue whose text the language rule judges
//! Portuguese. That is the one class of row with a sanctioned in-place remedy, and the row is
//! where an agent looks after the gate fires; a row of that class that never says `repair-text`
//! leaves the fix to be rediscovered under a red gate. The trigger is the same judgement
//! `LANG-ENGLISH-REQUIRED` makes on the same text, so this rule can never be red on a row the
//! gate would pass: an English row is silent. Rows that report nothing and closed rows are not
//! judged.

use std::fs;

use regex::Regex;

use super::{Ctx, DocRule, Report, portuguese_markdown, red_green};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

pub static RULE: DocRule = DocRule {
    id: "DOC-QUEUE-ROW-NAMES-REPAIR",
    check,
    self_test,
    explain: RuleExplanation {
        id: "DOC-QUEUE-ROW-NAMES-REPAIR",
        name: "Queue Row Does Not Name Its Repair",
        severity: "WARN",
        tag: "doc",
        summary: "A row of a `backlog.md` queue whose Item cell is judged Portuguese must carry a backticked command naming `repair-text` for that row; prose that says the text should be English does not tell the next agent how to repair it.",
        rationale: "GB-803: MB-057 and MB-059 were discarded and re-filed because the language error named no remedy, burning ids and leaving a Related link to a dead row; `stenio backlog repair-text <id> --queue <Q> --text <English> --by <agent>` (GB-684) rewrites the cell in place, and nothing in the row said so.",
        bad_example: "| **MB-057** | **Stenio: Fila em portugues.** Evidence: o portao recusou a linha porque o texto nao esta em ingles. |",
        good_example: "| **MB-057** | **Stenio: Queue row is in Portuguese.** Repair: `stenio backlog repair-text MB-057 --queue MB --text \"Queue row in English\" --by agent`. |",
        remediation: "Name the remedy in the Item cell with the row's own id: `stenio backlog repair-text <ID> --queue <GB|HB|MB|SB> --text \"<English>\" --by <agent>`. The cell is rewritten in place; the id, the Ref and every other cell survive, so no row is discarded.",
    },
};

/// The queue prefix of a row id (`MB-057` -> `MB`).
fn queue_of(id: &str) -> &str {
    id.split('-').next().unwrap_or(id)
}

/// True when the cell carries a backticked command naming the in-place repair verb.
fn names_repair(body: &str) -> bool {
    body.split('`')
        .skip(1)
        .step_by(2)
        .any(|span| span.contains("backlog repair-text"))
}

fn check(ctx: &Ctx, out: &mut Vec<Violation>) {
    let Ok(row) = Regex::new(r"^\|\s*\*\*([A-Z]{2}-\d{3})\*\*\s*\|(.*)$") else {
        return;
    };
    let mut report = Report::new(out, &RULE.explain, ctx);
    for path in ctx.files(&["md"]) {
        if path.file_name().and_then(|n| n.to_str()) != Some("backlog.md") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        for (idx, line) in content.lines().enumerate() {
            let Some(c) = row.captures(line) else {
                continue;
            };
            let rest = &c[2];
            // A closed row is history: its repair already happened.
            if rest.contains("| closed |") {
                continue;
            }
            let body = rest.split('|').next().unwrap_or(rest);
            if portuguese_markdown(body).is_empty() || names_repair(body) {
                continue;
            }
            let why = format!(
                "row {} is in Portuguese and names no remedy; the cell is rewritten in place by `stenio backlog repair-text {} --queue {} --text \"<English>\" --by <agent>`",
                &c[1],
                &c[1],
                queue_of(&c[1])
            );
            report.at(&path, idx, line, Severity::Warning, why);
        }
    }
}

fn self_test() -> Vec<(String, bool)> {
    // A row the gate would block: Portuguese, defect reported, no command. The accents are
    // deliberate -- the language judgement fires on them before any word list matters.
    let cell = "**Stenio: Fila em português.** Evidence: o portão recusou a linha porque o texto não está em inglês e a tradução precisa ser escrita antes de entrar na fila.";
    let hint = "Repair: `stenio backlog repair-text MB-057 --queue MB --text \"Queue row in English\" --by agent`.";
    let pt_row = format!("| **MB-057** | {cell} | [`x.md`](x.md) | 🟡 | open | hermes | — |\n");
    let repaired =
        format!("| **MB-057** | {cell} {hint} | [`x.md`](x.md) | 🟡 | open | hermes | — |\n");
    // English rows are the gate's business, not this rule's.
    let english = "| **MB-060** | **Stenio: Size the set.** Evidence: the pending language debt was counted by hand. | [`y.md`](y.md) | 🟡 | open | hermes | — |\n";
    let both = format!("{english}{pt_row}");
    vec![
        red_green(
            &RULE,
            "remedy-named",
            &[("backlog.md", repaired.as_str())],
            &[("backlog.md", pt_row.as_str())],
            1,
        ),
        red_green(
            &RULE,
            "english-row-silent",
            &[("backlog.md", english)],
            &[("backlog.md", both.as_str())],
            1,
        ),
    ]
}
