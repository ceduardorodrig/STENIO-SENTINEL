//! `DOC-CITE-LINE-EXISTS` (GB-808): a `path:line` citation in a document names a line that file
//! actually has, and that line is not empty. A cite past the end of the file, or on a blank line,
//! cannot be the proof the sentence says it is -- and nothing else in the audit notices, because
//! `DOC-QUOTE-SOURCE-RESOLVES` only judges citations that also carry a quotation.
//!
//! Judged: every `path:line` or `path:line-line` in the prose of a document the audit reads (the
//! queue files are excluded with the rest of the backlog, which cites lines as evidence). A cite
//! whose path does not resolve in the tree is left alone: an external or not-yet-created file is
//! not this rule's business. Whether the cited line *says* what the sentence claims is a semantic
//! judgement and is not attempted here; the quoted half of that problem is GB-228's rule.

use regex::Regex;

use super::sources::Sources;
use super::{Ctx, DocRule, Report, prose_lines, red_green};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

pub static RULE: DocRule = DocRule {
    id: "DOC-CITE-LINE-EXISTS",
    check,
    self_test,
    explain: RuleExplanation {
        id: "DOC-CITE-LINE-EXISTS",
        name: "Citation Points Past the End of the File",
        severity: "WARN",
        tag: "doc",
        summary: "Warns when a `path:line` citation names a line the cited file does not have, or a line of that file that is blank, so the citation cannot support the sentence that carries it.",
        rationale: "GB-808: MB-025 was closed with a note citing `clients/miracena/AGENTS.md:47`, trusted only because the file was opened and read by hand; a stale or invented cite would have been archived as proof.",
        bad_example: "The guard runs first (`src/hub/owner.rs:2246`).   # the file ends at 2100",
        good_example: "The guard runs first (`src/hub/owner.rs:2246-2250`).   # both lines exist and say it",
        remediation: "Open the cited file and correct the number, or drop the citation and quote the line instead, so `DOC-QUOTE-SOURCE-RESOLVES` can hold it to the text.",
    },
};

fn check(ctx: &Ctx, out: &mut Vec<Violation>) {
    let Ok(cite) = Regex::new(r"`?([\w./-]*[\w-]\.[A-Za-z]{1,5}):(\d+)(?:-(\d+))?`?") else {
        return;
    };
    let mut sources = Sources::new(ctx);
    let mut report = Report::new(out, &RULE.explain, ctx);
    for (path, content) in ctx.docs() {
        let bases = Sources::declared_bases(&content);
        for (idx, line) in prose_lines(&content) {
            for c in cite.captures_iter(line) {
                let Ok(first) = c[2].parse::<usize>() else {
                    continue;
                };
                if first == 0 {
                    continue;
                }
                let last = c
                    .get(3)
                    .and_then(|m| m.as_str().parse::<usize>().ok())
                    .unwrap_or(first)
                    .max(first);
                let hits = sources.resolve(&path, &bases, &c[1]);
                if hits.is_empty() {
                    continue;
                }
                for hit in hits {
                    let lines = Sources::lines(&hit);
                    if last > lines.len() {
                        let why = format!(
                            "line {last} is past the end of '{}', which has {} lines",
                            &c[1],
                            lines.len()
                        );
                        report.at(&path, idx, &c[0], Severity::Warning, why);
                        continue;
                    }
                    if lines[first - 1].trim().is_empty() {
                        let why = format!("line {first} of '{}' is blank", &c[1]);
                        report.at(&path, idx, &c[0], Severity::Warning, why);
                    }
                }
            }
        }
    }
}

fn self_test() -> Vec<(String, bool)> {
    let src = ("s.rs", "fn guard() {}\nfn merge() {}\n");
    let blank = ("d.rs", "alpha\n\nbeta\n");
    vec![
        red_green(
            &RULE,
            "past-end",
            &[src, ("n.md", "The guard runs first (`s.rs:2`).\n")],
            &[src, ("n.md", "The guard runs first (`s.rs:9`).\n")],
            1,
        ),
        red_green(
            &RULE,
            "blank-line",
            &[blank, ("b.md", "Alpha holds (`d.rs:1`).\n")],
            &[blank, ("b.md", "Alpha holds (`d.rs:2`).\n")],
            1,
        ),
    ]
}
