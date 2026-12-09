//! `DOC-HITL-CANONICAL` (GB-159): a README that carries the Human-in-the-Loop block carries it
//! exactly once, with the canonical title and the two canonical sentences, and closes the file.
//!
//! The canon is `governance/readme-standard.md` §Footer: the block WITH its markdown links, its
//! final periods and its end-of-file position, and the earlier long form ("… & Deterministic
//! Governance") still passing. The decision of 2026-11-27 recorded there rejected the variants
//! proposed in the GB-159 row (no links, no final period, before the first H2), so this rule can
//! only judge what the canon kept: the count, the title, the position and the two canon sentences.
//!
//! A README with no block at all is `DOC-VIBE-DISCLAIMER`'s finding, not a second one here: this
//! rule judges the shape of the block wherever one exists.

use super::{Ctx, DocRule, Report, red_green};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

const TITLE: &str = "Human-in-the-Loop Agentic Engineering";
const LONG_TITLE: &str = "Human-in-the-Loop Agentic Engineering & Deterministic Governance";
const AUTHOR: &str = "Developed by [Carlos Eduardo Rodrigues](https://github.com/ceduardorodrig) with AI coding agents.";
const GATE: &str = "Every change is verified by the deterministic quality gate [StenioSentinel](https://github.com/ceduardorodrig/STENIO-SENTINEL).";

pub static RULE: DocRule = DocRule {
    id: "DOC-HITL-CANONICAL",
    check,
    self_test,
    explain: RuleExplanation {
        id: "DOC-HITL-CANONICAL",
        name: "Human-in-the-Loop Block Duplicated, Retitled Or Moved",
        severity: "ERROR",
        tag: "doc",
        summary: "A README that carries the Human-in-the-Loop block carries it exactly once, with the canonical title (short or long form, never with a colon), the canonical author and gate sentences with their links, and as the last block of the file.",
        rationale: "GB-159: 11 READMEs under /mnt/NVME_PCI/homelab and governance/stenio carried the block in 3 variants (with markdown links, with two trailing spaces, at the foot inside div center), and the count of blocks, the title and the position were verified by hand. The owner decision of 2026-11-27 (governance/readme-standard.md §Footer) kept the link-bearing, end-of-file block canonical and asked for 'exactly one block, exact text'.",
        bad_example: "<div align=\"center\">\n\n### 🛡️ Human-in-the-Loop Agentic Engineering:\n\nDeveloped by Carlos Eduardo Rodrigues with AI coding agents.\n\n</div>\n\n## License",
        good_example: "<div align=\"center\">\n\n### 🛡️ Human-in-the-Loop Agentic Engineering\n\nDeveloped by [Carlos Eduardo Rodrigues](https://github.com/ceduardorodrig) with AI coding agents.\nEvery change is verified by the deterministic quality gate [StenioSentinel](https://github.com/ceduardorodrig/STENIO-SENTINEL).\n\n</div>",
        remediation: "Keep one block, at the end of the README, with the canonical title and the two canonical sentences as governance/readme-standard.md prints them.",
    },
};

fn check(ctx: &Ctx, out: &mut Vec<Violation>) {
    let mut report = Report::new(out, &RULE.explain, ctx);
    for (path, content) in ctx.docs() {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name != "README.md" {
            continue;
        }
        let lines: Vec<&str> = content.lines().collect();
        let heads: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| {
                line.trim_start().starts_with("### ") && line.contains("Human-in-the-Loop")
            })
            .map(|(idx, _)| idx)
            .collect();
        let Some(&at) = heads.first() else {
            continue; // no block: DOC-VIBE-DISCLAIMER judges the absence
        };
        for extra in heads.iter().skip(1) {
            report.at(
                &path,
                *extra,
                lines.get(*extra).copied().unwrap_or(""),
                Severity::Error,
                "a second Human-in-the-Loop block: the README carries exactly one, and it closes the file",
            );
        }
        let title = lines
            .get(at)
            .copied()
            .unwrap_or("")
            .trim_start()
            .trim_start_matches('#')
            .trim();
        let title_problem = if title.contains(':') {
            Some(format!(
                "the block title carries a colon ('{title}'): the canonical title has none"
            ))
        } else if !(title.ends_with(TITLE) || title.ends_with(LONG_TITLE)) {
            Some(format!(
                "the block title '{title}' is not the canonical one: expected '{TITLE}' or '{LONG_TITLE}'"
            ))
        } else {
            None
        };
        if let Some(message) = title_problem {
            report.at(
                &path,
                at,
                lines.get(at).copied().unwrap_or(""),
                Severity::Error,
                message,
            );
        }
        if lines
            .iter()
            .skip(at + 1)
            .any(|line| line.trim_start().starts_with("## "))
        {
            report.at(
                &path,
                at,
                lines.get(at).copied().unwrap_or(""),
                Severity::Error,
                "a section heading follows the Human-in-the-Loop block: the block closes the file, it is not a section",
            );
        }
        let body = lines
            .iter()
            .skip(at + 1)
            .take(8)
            .copied()
            .collect::<Vec<_>>()
            .join("\n");
        if !body.contains(AUTHOR) {
            report.at(
                &path,
                at,
                lines.get(at).copied().unwrap_or(""),
                Severity::Error,
                "the block does not carry the canonical author sentence: 'Developed by [Carlos Eduardo Rodrigues](https://github.com/ceduardorodrig) with AI coding agents.'",
            );
        } else if !body.contains(GATE) {
            report.at(
                &path,
                at,
                lines.get(at).copied().unwrap_or(""),
                Severity::Error,
                "the block does not carry the canonical gate sentence: 'Every change is verified by the deterministic quality gate [StenioSentinel](https://github.com/ceduardorodrig/STENIO-SENTINEL).'",
            );
        }
    }
}

fn self_test() -> Vec<(String, bool)> {
    const BLOCK: &str = "<div align=\"center\">\n\n### 🛡️ Human-in-the-Loop Agentic Engineering\n\nDeveloped by [Carlos Eduardo Rodrigues](https://github.com/ceduardorodrig) with AI coding agents.\nEvery change is verified by the deterministic quality gate [StenioSentinel](https://github.com/ceduardorodrig/STENIO-SENTINEL).\n\n</div>\n";
    let good = format!("# 🏠 Demo\n\nA demo repository.\n\n## Usage\n\nx\n\n{BLOCK}");
    let twice = format!("{good}\n{BLOCK}");
    let colon = good.replace(
        "### 🛡️ Human-in-the-Loop Agentic Engineering",
        "### 🛡️ Human-in-the-Loop Agentic Engineering:",
    );
    let moved = format!("{BLOCK}\n## License\n\nGPL-3.0.\n");
    let no_links = good.replace(
        "Developed by [Carlos Eduardo Rodrigues](https://github.com/ceduardorodrig) with AI coding agents.",
        "Developed by Carlos Eduardo Rodrigues with AI coding agents.",
    );
    let absent = "# 🏠 Demo\n\nNo footer here.\n";
    let case = |name: &str, bad: &str| {
        red_green(
            &RULE,
            name,
            &[("README.md", good.as_str())],
            &[("README.md", bad)],
            1,
        )
    };
    vec![
        case("duplicated", &twice),
        case("colon-title", &colon),
        case("not-last", &moved),
        case("no-links", &no_links),
        red_green(
            &RULE,
            "absent-is-silent",
            &[("README.md", good.as_str()), ("docs/note.md", absent)],
            &[("README.md", good.as_str()), ("docs/note.md", absent)],
            0,
        ),
    ]
}
