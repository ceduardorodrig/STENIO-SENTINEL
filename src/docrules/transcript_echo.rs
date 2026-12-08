//! `TRANSCRIPT-ECHO-DUPLICATION` (GB-093): one run of a transcript carries the same assistant
//! paragraph twice — verbatim, or with one capture carrying most of the other's words — which is
//! what two microphones in one room produce after a hand merge.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use super::{Ctx, DocRule, finding, probe, red_green};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

/// Shortest paragraph judged. Below this, a repeat is a salutation, a running header or a name.
const MIN_TOKENS: usize = 10;
/// Share of the shorter paragraph the longer one must carry for a near-echo (GB-093: 0.6).
const OVERLAP: f64 = 0.6;
/// Tokens two paragraphs must share before a near-echo is reported at all.
const MIN_SHARED: usize = 8;
/// How many earlier paragraphs a near-echo is compared with. The exact map covers the whole file,
/// so this bound only limits the fuzzy walk of a quarter-hour transcript.
const NEAR_WINDOW: usize = 200;

pub static RULE: DocRule = DocRule {
    id: "TRANSCRIPT-ECHO-DUPLICATION",
    check,
    self_test,
    explain: RuleExplanation {
        id: "TRANSCRIPT-ECHO-DUPLICATION",
        name: "Transcript Repeats The Same Paragraph In One Run",
        severity: "ERROR",
        tag: "doc",
        summary: "A transcript artifact (`transcript` in the file name, or the `.srt`, `.vtt` or `.jsonl` extension) holds the same paragraph twice: verbatim, or with one paragraph carrying at least 60% of the other's tokens. The window is the file — one run — because a consolidated transcript carries no timestamps the engine could compare. Documents outside that scope are not judged.",
        rationale: "GB-093: the IEB 261020 consolidation put two microphones in one room and the hand merge left 457 repeated lines (e.g. 'As coisas nao acontecem da noite para o dia.' twice, the second with a tail); they were found by eye and removed with an ad-hoc script that nobody can re-run.",
        bad_example: "As coisas nao acontecem da noite para o dia.\n\nAs coisas nao acontecem da noite para o dia, para voce conseguir...",
        good_example: "As coisas nao acontecem da noite para o dia.\n\nA assembleia aprovou o orcamento por unanimidade.",
        remediation: "Keep the complete capture of the speech and delete the other; where the two differ, merge the tails into one paragraph.",
    },
};

/// One finding on `block`, at `line`, with the message the caller supplies.
fn echo(
    out: &mut Vec<Violation>,
    ctx: &Ctx,
    path: &std::path::Path,
    line: usize,
    block: &str,
    message: String,
) {
    out.push(finding(
        &RULE.explain,
        Severity::Error,
        ctx.display(path),
        line,
        block,
        message,
    ));
}

fn check(ctx: &Ctx, out: &mut Vec<Violation>) {
    for path in ctx.files(&["md", "txt", "jsonl", "srt", "vtt"]) {
        if !is_transcript(&path) {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut verbatim: HashMap<String, usize> = HashMap::new();
        let mut seen: Vec<(usize, Vec<String>)> = Vec::new();
        for (idx, block) in blocks_of(&path, &content) {
            let normalized = normalize(&block);
            let tokens: Vec<String> = normalized.split_whitespace().map(str::to_string).collect();
            if tokens.len() < MIN_TOKENS {
                continue;
            }
            if let Some(&first) = verbatim.get(&normalized) {
                let said = format!(
                    "paragraph repeats the one at line {first} word for word: two captures of the same speech in one run."
                );
                echo(out, ctx, &path, idx + 1, &block, said);
                continue;
            }
            let near = seen
                .iter()
                .rev()
                .take(NEAR_WINDOW)
                .find(|(_, other)| near_echo(&tokens, other))
                .map(|(line, _)| *line);
            if let Some(first) = near {
                let said = format!(
                    "paragraph carries most of the one at line {first}: the second microphone's copy of the same speech."
                );
                echo(out, ctx, &path, idx + 1, &block, said);
                continue;
            }
            verbatim.insert(normalized, idx + 1);
            seen.push((idx + 1, tokens));
        }
    }
}

/// Transcript artifacts only: a consolidated transcript names itself so, and the timed formats are
/// transcripts by definition. A note that repeats a paragraph twice is the author's business.
fn is_transcript(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_lowercase();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    name.contains("transcript") || matches!(ext.as_str(), "srt" | "vtt" | "jsonl")
}

/// Blocks a rule compares. A JSONL transcript has one turn per line and no blank separator, so its
/// blocks are its lines; every other format separates paragraphs with blank lines.
fn blocks_of(path: &Path, content: &str) -> Vec<(usize, String)> {
    let jsonl = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("jsonl"));
    if jsonl {
        return content
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
            .map(|(idx, l)| (idx, l.trim().to_string()))
            .collect();
    }
    paragraphs(content)
}

/// Blanks-separated prose blocks with their 0-based first line. Headings and code fences separate
/// blocks instead of joining them: a repeated heading is structure, never an echo.
fn paragraphs(content: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut cur: Option<(usize, String)> = None;
    for (idx, line) in content.lines().enumerate() {
        let t = line.trim();
        let structural =
            t.is_empty() || t.starts_with('#') || t.starts_with("```") || t.starts_with("~~~");
        if structural {
            out.extend(cur.take());
            continue;
        }
        let slot = cur.get_or_insert_with(|| (idx, String::new()));
        slot.1.push_str(t);
        slot.1.push(' ');
    }
    out.extend(cur.take());
    out
}

/// Speech with case, markup and metadata removed. Every non-alphanumeric character becomes a
/// space, so `**Assistant:**` and `"content":"..."` of a JSONL line dissolve without gluing words.
fn normalize(text: &str) -> String {
    let mut body = text.trim();
    for _ in 0..3 {
        let stripped = strip_metadata(body);
        if stripped == body {
            break;
        }
        body = stripped;
    }
    let mut out = String::with_capacity(body.len());
    for c in body.chars() {
        if c.is_alphanumeric() {
            out.extend(c.to_lowercase());
        } else {
            out.push(' ');
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Removes one timecode (`[00:01:02]`, `(00:01.5)`) or one speaker label (`**Assistant:**`,
/// `Falante 2:`) from the head of the line.
fn strip_metadata(text: &str) -> &str {
    let t = text.trim_start();
    if let Some(rest) = t.strip_prefix('[').or_else(|| t.strip_prefix('(')) {
        if let Some(end) = rest.find([']', ')']) {
            let inner = &rest[..end];
            if !inner.is_empty()
                && inner
                    .chars()
                    .all(|c| c.is_ascii_digit() || ":., ".contains(c))
            {
                return rest[end + 1..].trim_start();
            }
        }
    }
    if let Some(rest) = t.strip_prefix("**") {
        if let Some(end) = rest.find("**") {
            return rest[end + 2..].trim_start_matches(':').trim_start();
        }
    }
    if let Some(end) = t.find(':') {
        let label = &t[..end];
        let words = label.split_whitespace().count();
        if !label.is_empty()
            && label.chars().count() <= 24
            && words <= 3
            && !label.contains(['.', ',', '!', '?'])
        {
            return t[end + 1..].trim_start();
        }
    }
    t
}

/// True when one paragraph carries at least [`OVERLAP`] of the other's distinct tokens. A paragraph
/// more than three times longer is a report that quotes a sentence, not the second microphone.
fn near_echo(a: &[String], b: &[String]) -> bool {
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    if short.len() < MIN_TOKENS || long.len() > short.len() * 3 {
        return false;
    }
    let set: HashSet<&String> = long.iter().collect();
    let shared = short.iter().filter(|t| set.contains(t)).count();
    shared >= MIN_SHARED && shared as f64 >= short.len() as f64 * OVERLAP
}

fn self_test() -> Vec<(String, bool)> {
    let speech = "As coisas nao acontecem da noite para o dia, para voce conseguir mudar de vida.";
    let other = "A assembleia aprovou o orcamento anual por unanimidade depois da leitura.";
    let good = format!("Sessao de abertura.\n\n{speech}\n\n{other}\n");
    let verbatim = format!("Sessao de abertura.\n\n{speech}\n\n{speech}\n");
    let near = format!("Sessao de abertura.\n\n{speech}\n\n{speech} com muita calma.\n");
    let case = |name: &str, good: &[(&str, &str)], bad: &[(&str, &str)], n: usize| {
        red_green(&RULE, name, good, bad, n)
    };
    let transcript = "sessao-transcript.md";
    let unrelated = probe(&RULE, "outside-scope", &[("notas.md", verbatim.as_str())])
        .is_some_and(|v| v.is_empty());
    let mut cases = vec![
        case(
            "verbatim",
            &[(transcript, good.as_str())],
            &[(transcript, verbatim.as_str())],
            1,
        ),
        case(
            "second-microphone",
            &[(transcript, good.as_str())],
            &[(transcript, near.as_str())],
            1,
        ),
    ];
    cases.push((format!("{} outside-transcript-scope", RULE.id), unrelated));
    cases
}
