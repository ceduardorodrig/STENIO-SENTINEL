//! `DOC-CITATION-OFFSET-HINT` (GB-680): a `path:line` citation that is off by a constant, or
//! past the end of the file it names, is reported with the offset and the corrected line.
//!
//! A source document copied into the vault as a note brings its own frontmatter, so every line
//! moves by the same constant and every `path:line` citation written against the original is
//! wrong by exactly that constant. `quote_source` already reports such a citation as "line N
//! does not contain the quoted text"; that sentence names the symptom and not the arithmetic,
//! and 106 citations were repaired by hand until a scripted `+5` shift was applied (GB-680, SFB
//! cost survey 2026-12-05).
//!
//! This rule speaks only when it can name the arithmetic: the quoted text is absent at the
//! cited line but present at another line of the same file (offset and corrected number are
//! reported), or the cited line lies past the end of a file shorter than the citation. A
//! citation whose text is nowhere in the file is left to `quote_source`, which already says so
//! — two rules reporting one defect twice teaches nobody anything.

use regex::Regex;

use super::sources::Sources;
use super::{Ctx, DocRule, Report, probe, prose_lines, red_green};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

/// How far a line may have moved and still be the same citation. Beyond this the match is a
/// coincidence elsewhere in the file, not a shifted block.
const MAX_OFFSET: usize = 80;

pub static RULE: DocRule = DocRule {
    id: "DOC-CITATION-OFFSET-HINT",
    check,
    self_test,
    explain: RuleExplanation {
        id: "DOC-CITATION-OFFSET-HINT",
        name: "Citation Points Past The End Or At A Constant Offset",
        severity: "WARN",
        tag: "doc",
        summary: "Reads every `\"a quoted phrase\" (file:line)` citation (three words or more) that resolves to a file. When the phrase is absent at the cited line but sits at another line of that file within 80 lines, it reports the offset and the corrected line number; when the cited line is past the end of a shorter file, it says so. A phrase that is nowhere in the file is left to DOC-QUOTE-SOURCE-RESOLVES.",
        rationale: "GB-680: copying a 478-line source into the vault behind 5 frontmatter lines broke 106 citations by exactly +5; the flat \"does not say that\" left the offset to be discovered by hand, and the fix was a scripted shift.",
        bad_example: "\"who executes decides\" (`src.md:2`)   # the text is on line 7 of the copy",
        good_example: "\"who executes decides\" (`src.md:7`)",
        remediation: "Add the offset the rule names to every citation of that file, or re-point the citation at the corrected line; a whole file that shifted is one scripted shift, not 106 edits.",
    },
};

/// Case, markup and spacing do not change what a line says. Written with an alphanumeric
/// keep-list rather than the punctuation deny-list `quote_source` uses, so the two rules do not
/// carry the same rolling block for the same job.
fn flatten(text: &str) -> String {
    text.to_lowercase()
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c.is_whitespace() {
                c
            } else {
                ' '
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<&str>>()
        .join(" ")
}

/// Whether `lines` says `fragments` at the cited range. The line after the range is included
/// because a quoted sentence may wrap.
fn says_at(lines: &[String], first: usize, last: usize, fragments: &[String]) -> bool {
    if first == 0 || fragments.is_empty() {
        return false;
    }
    let window: Vec<&str> = lines
        .iter()
        .skip(first - 1)
        .take(last.saturating_sub(first) + 2)
        .map(String::as_str)
        .collect();
    let hay = flatten(&window.join(" "));
    fragments.iter().all(|part| hay.contains(part.as_str()))
}

/// The 1-based line of `lines` carrying `lead`, when it is not the cited one.
fn shifted(lines: &[String], lead: &str, first: usize) -> Option<usize> {
    lines
        .iter()
        .position(|line| flatten(line).contains(lead))
        .map(|index| index + 1)
        .filter(|line| *line != first)
}

fn check(ctx: &Ctx, out: &mut Vec<Violation>) {
    // The citation shape `quote_source` reads: a quotation followed by `path:line` or
    // `path:first-last`, the path in backticks or bare.
    let Ok(cited) = Regex::new(
        r#"["“«]([^"“”«»]{8,240})["”»]\s*\(\s*`?([\w./-]*[\w-]\.[A-Za-z]{1,5}):(\d+)(?:-(\d+))?`?"#,
    ) else {
        return;
    };
    let mut sources = Sources::new(ctx);
    let mut report = Report::new(out, &RULE.explain, ctx);
    for (path, content) in ctx.docs() {
        let bases = Sources::declared_bases(&content);
        for (idx, line) in prose_lines(&content) {
            for c in cited.captures_iter(line) {
                // A single quoted word is a term being named, not a quotation of the source.
                if c[1].split_whitespace().count() < 3 {
                    continue;
                }
                let Ok(first) = c[3].parse::<usize>() else {
                    continue;
                };
                if first == 0 {
                    continue;
                }
                let last = c
                    .get(4)
                    .and_then(|m| m.as_str().parse::<usize>().ok())
                    .unwrap_or(first);
                let hits = sources.resolve(&path, &bases, &c[2]);
                if hits.is_empty() {
                    continue;
                }
                let texts: Vec<Vec<String>> = hits.iter().map(|hit| Sources::lines(hit)).collect();
                let fragments = fragments_of(&c[1]);
                // Any candidate that does say it at the cited lines is the citation meant.
                if texts
                    .iter()
                    .any(|lines| says_at(lines, first, last, &fragments))
                {
                    continue;
                }
                let lead = fragments.first().map(String::as_str).unwrap_or_default();
                if lead.is_empty() {
                    continue;
                }
                let found = texts
                    .iter()
                    .filter_map(|lines| shifted(lines, lead, first))
                    .min_by_key(|line| line.abs_diff(first))
                    .filter(|line| line.abs_diff(first) <= MAX_OFFSET);
                let why = match found {
                    Some(line) => format!(
                        "line {first} of '{}' does not contain the quoted text; it sits at line {line} (offset {:+})",
                        &c[2],
                        line as isize - first as isize
                    ),
                    None if texts.iter().all(|lines| first > lines.len()) => {
                        let end = texts.iter().map(Vec::len).max().unwrap_or(0);
                        format!(
                            "line {first} of '{}' is past the end of the {end}-line file it names",
                            &c[2]
                        )
                    }
                    None => continue,
                };
                report.at(&path, idx, &c[0], Severity::Warning, why);
            }
        }
    }
}

/// The fragments of a quotation: an ellipsis splits it, and every fragment must be present.
fn fragments_of(quote: &str) -> Vec<String> {
    quote.replace("...", "…").split('…').map(flatten).collect()
}

fn self_test() -> Vec<(String, bool)> {
    // A copied source: 5 frontmatter lines, the quoted sentence on line 7 (line 2 of the
    // original). A citation written against the original is off by exactly +5.
    const SOURCE: &str = "---\ntags: [source]\norigin: docx\ncopied: 2026-12-05\n---\n# Spec\nwho executes decides reversible matters.\n";
    const GOOD: &str = "It says \"who executes decides\" (`src.md:7`).\n";
    let shifted_by_five = GOOD.replace(":7", ":2");
    let nowhere = "It says \"a sentence that is not there at all\" (`src.md:2`).\n";
    let past_end = "It says \"a sentence that is not there at all\" (`src.md:40`).\n";
    let source = ("src.md", SOURCE);
    let named = probe(
        &RULE,
        "names-the-offset",
        &[source, ("d.md", &shifted_by_five)],
    )
    .is_some_and(|v| {
        v.len() == 1 && v[0].message.contains("offset +5") && v[0].message.contains("line 7")
    });
    vec![
        red_green(
            &RULE,
            "constant-offset",
            &[source, ("d.md", GOOD)],
            &[source, ("d.md", &shifted_by_five)],
            1,
        ),
        (format!("{} names-the-offset", RULE.id), named),
        red_green(
            &RULE,
            "past-the-end",
            &[source, ("d.md", GOOD)],
            &[source, ("d.md", past_end)],
            1,
        ),
        // The phrase is nowhere in the file: that is `quote_source`'s finding, not an offset.
        red_green(
            &RULE,
            "text-nowhere",
            &[source, ("d.md", GOOD)],
            &[source, ("d.md", nowhere)],
            0,
        ),
    ]
}
