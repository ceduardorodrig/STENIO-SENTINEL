//! `POLKIT-RULE-ACTION-MATCH` (GB-621): a `*.rules` file that authorizes an action id no
//! `*.policy` in the same tree declares, or pins a program the policy annotates differently.
//!
//! polkit decides what exists: a `.policy` declares `<action id="…">`, and a `.rules` file only
//! compares `action.id` against a literal. An id nothing declares makes the branch unreachable, and
//! polkit reports nothing — the grant is simply inert. Both files are needed to judge it, so the
//! rule reads them from the same linted tree and judges nothing when the tree carries no policy.
//! The installed set holds both halves under one root: `--path /usr/share/polkit-1` reads
//! `actions/*.policy` beside `rules.d/*.rules` as an unprivileged user (both 0644).

use regex::Regex;

use super::{SourceFile, case, file_name, fixture, violation};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

pub const RULE_ID: &str = "POLKIT-RULE-ACTION-MATCH";

pub const EXPLAIN: RuleExplanation = RuleExplanation {
    id: RULE_ID,
    name: "Polkit Rule Matches No Declared Action",
    severity: "ERROR",
    tag: "homelab",
    summary: "A *.rules file compares action.id against a literal that no *.policy in the linted tree declares, or pins action.lookup(\"program\") to a path other than the policy's org.freedesktop.policykit.exec.path annotation; polkit skips an unreachable branch silently, so the authorization the file was written for never happens.",
    rationale: "GB-621: 49-noctalia-greeter-passwordless-sync.rules grants org.noctalia.greeter.sync-appearance, declared by a policy whose own file is named org.noctalia.greeter.apply-appearance.policy — the id and the file name disagree, so a reader cannot settle by eye which id exists, and on 2026-12-04 only pkcheck -p PID -d program -d user from root could. A rule that names no declared action is inert and no tool said so.",
    bad_example: "polkit.addRule(function (action, subject) {\n    if (action.id == \"org.noctalia.greeter.sync-appearances\") {\n        return polkit.Result.YES;\n    }\n});",
    good_example: "polkit.addRule(function (action, subject) {\n    if (action.id == \"org.noctalia.greeter.sync-appearance\") {\n        return polkit.Result.YES;\n    }\n});",
    remediation: "Name the id the .policy declares, or ship the .policy that declares it beside the rule.",
};

struct Patterns {
    policy_action: Regex,
    policy_exec: Regex,
    action_id: Regex,
    reversed_id: Regex,
    program: Regex,
}

fn patterns() -> Option<Patterns> {
    Some(Patterns {
        policy_action: Regex::new(r#"<action\s+id="([^"]+)""#).ok()?,
        policy_exec: Regex::new(r#"policykit\.exec\.path">([^<]+)<"#).ok()?,
        action_id: Regex::new(
            r#"(?:action\.id|action\[\s*["']id["']\s*\])\s*[!=]==?\s*["']([^"']+)["']"#,
        )
        .ok()?,
        reversed_id: Regex::new(r#"["']([^"']+)["']\s*[!=]==?\s*action\.id\b"#).ok()?,
        program: Regex::new(
            r#"action\.lookup\(\s*["']program["']\s*\)\s*[!=]==?\s*["']([^"']+)["']"#,
        )
        .ok()?,
    })
}

/// One action a `.policy` declares, with the pkexec path the same action annotates.
struct Declared {
    id: String,
    exec_path: Option<String>,
    path: String,
    line: usize,
}

/// Every `<action id="…">` of the `.policy` files in the set, in file order.
fn declared(files: &[SourceFile], p: &Patterns) -> Vec<Declared> {
    let mut out: Vec<Declared> = Vec::new();
    for f in files.iter().filter(|f| f.path.ends_with(".policy")) {
        // Index of the action the following annotate lines belong to, cleared by `</action>`.
        let mut open: Option<usize> = None;
        for (i, raw) in f.content.lines().enumerate() {
            let l = raw.trim();
            if let Some(c) = p.policy_action.captures(l) {
                out.push(Declared {
                    id: c[1].to_string(),
                    exec_path: None,
                    path: f.path.clone(),
                    line: i + 1,
                });
                open = Some(out.len() - 1);
            } else if l.starts_with("</action") {
                open = None;
            } else if let (Some(at), Some(c)) = (open, p.policy_exec.captures(l)) {
                if let Some(d) = out.get_mut(at) {
                    d.exec_path = Some(c[1].trim().to_string());
                }
            }
        }
    }
    out
}

/// One `if (…)` condition of a rules file: the ids it compares and the programs it pins.
struct Condition {
    ids: Vec<(String, usize)>,
    programs: Vec<String>,
}

/// True when `word` stands at `at` as a whole identifier.
fn word_at(chars: &[char], at: usize, word: &str) -> bool {
    if at + word.len() > chars.len() {
        return false;
    }
    if chars[at..at + word.len()].iter().copied().ne(word.chars()) {
        return false;
    }
    let ident = |c: char| c.is_alphanumeric() || c == '_' || c == '.';
    let before = at.checked_sub(1).and_then(|i| chars.get(i)).copied();
    let after = chars.get(at + word.len()).copied();
    !before.is_some_and(ident) && !after.is_some_and(ident)
}

/// Index of the `)` closing the `(` at `open`.
fn matching_paren(chars: &[char], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (at, c) in chars.iter().enumerate().skip(open) {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
    }
    None
}

/// Blanks `//` and `/* */` comments, keeping every newline so line numbers survive. `//` inside a
/// string is not a comment: the quote state is walked first.
fn strip_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    let mut quote: Option<char> = None;
    let mut block = false;
    while let Some(c) = chars.next() {
        if block {
            if c == '*' && chars.peek() == Some(&'/') {
                chars.next();
                block = false;
                out.push_str("  ");
            } else {
                out.push(if c == '\n' { '\n' } else { ' ' });
            }
            continue;
        }
        if let Some(q) = quote {
            out.push(c);
            if c == '\\' {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            } else if c == q {
                quote = None;
            }
            continue;
        }
        if c == '/' && chars.peek() == Some(&'/') {
            while chars.peek().is_some_and(|n| *n != '\n') {
                chars.next();
            }
            continue;
        }
        if c == '/' && chars.peek() == Some(&'*') {
            chars.next();
            block = true;
            continue;
        }
        match c {
            '\'' | '"' | '`' => {
                quote = Some(c);
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// The ids and program pins of one condition body, anchored at its first line.
fn parse_condition(body: &str, start_line: usize, p: &Patterns) -> Condition {
    let line_of = |offset: usize| start_line + body[..offset].matches('\n').count();
    let mut ids: Vec<(String, usize)> = Vec::new();
    for re in [&p.action_id, &p.reversed_id] {
        for c in re.captures_iter(body) {
            let at = c.get(1).map_or(0, |m| m.start());
            ids.push((c[1].to_string(), line_of(at)));
        }
    }
    let programs = p
        .program
        .captures_iter(body)
        .map(|c| c[1].to_string())
        .collect();
    Condition { ids, programs }
}

/// Every `if (…)` of a rules source, walking past each condition so a later branch is still seen.
fn conditions(src: &str, p: &Patterns) -> Vec<Condition> {
    let text = strip_comments(src);
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let (mut i, mut line) = (0usize, 1usize);
    while i < chars.len() {
        if chars[i] == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        if word_at(&chars, i, "if") {
            let mut open = i + 2;
            while chars.get(open).is_some_and(|c| c.is_whitespace()) {
                if chars[open] == '\n' {
                    line += 1;
                }
                open += 1;
            }
            if chars.get(open) == Some(&'(')
                && let Some(end) = matching_paren(&chars, open)
            {
                let body: String = chars[open + 1..end].iter().collect();
                out.push(parse_condition(&body, line, p));
                line += body.matches('\n').count();
                i = end + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Declared ids sharing the dotted prefix of `id`, to name the likely intent of an orphan.
fn near(declared: &[Declared], id: &str) -> String {
    let prefix = id.rsplit_once('.').map_or(id, |(head, _)| head);
    let close: Vec<&str> = declared
        .iter()
        .map(|d| d.id.as_str())
        .filter(|d| d.starts_with(prefix) && *d != id)
        .take(3)
        .collect();
    if close.is_empty() {
        String::new()
    } else {
        format!(" (declared under {prefix}: {})", close.join(", "))
    }
}

/// One Error against `path:line` for `id`, with the message and the remedy the caller supplies.
fn flag(
    out: &mut Vec<Violation>,
    path: &str,
    line: usize,
    id: &str,
    message: String,
    remedy: &str,
) {
    out.push(violation(
        RULE_ID,
        Severity::Error,
        path,
        line,
        id,
        message,
        remedy,
    ));
}

pub fn lint(files: &[SourceFile]) -> Vec<Violation> {
    let Some(p) = patterns() else {
        return Vec::new();
    };
    let known = declared(files, &p);
    if known.is_empty() {
        // Nothing is declared, so nothing can be orphaned: a tree without policies judges nothing.
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for f in files.iter().filter(|f| f.path.ends_with(".rules")) {
        for cond in conditions(&f.content, &p) {
            for (id, line) in &cond.ids {
                if !seen.insert((f.path.clone(), id.clone())) {
                    continue;
                }
                let Some(d) = known.iter().find(|d| &d.id == id) else {
                    let said = format!(
                        "{} authorizes action id {id} that no .policy here declares{}: polkit skips the branch",
                        file_name(&f.path),
                        near(&known, id)
                    );
                    flag(
                        &mut out,
                        &f.path,
                        *line,
                        id,
                        said,
                        "Name the id the .policy declares, or ship the .policy that declares it.",
                    );
                    continue;
                };
                if let (Some(pin), Some(exec)) = (cond.programs.first(), d.exec_path.as_ref())
                    && pin != exec
                {
                    let said = format!(
                        "{} authorizes {id} only for program {pin}, but {}:{} annotates exec.path {exec}: the branch can never match",
                        file_name(&f.path),
                        file_name(&d.path),
                        d.line
                    );
                    flag(
                        &mut out,
                        &f.path,
                        *line,
                        id,
                        said,
                        "Pin the path the policy annotates, or drop the program pin.",
                    );
                }
            }
        }
    }
    out
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let policy = |id: &str, exec: Option<&str>| {
        let annotate = exec.map_or_else(String::new, |e| {
            format!("    <annotate key=\"org.freedesktop.policykit.exec.path\">{e}</annotate>\n")
        });
        format!(
            "<?xml version=\"1.0\"?>\n<policyconfig>\n  <action id=\"{id}\">\n    <description>d</description>\n{annotate}  </action>\n</policyconfig>\n"
        )
    };
    let rule = |body: &str| {
        format!(
            "polkit.addRule(function (action, subject) {{\n    if ({body}) {{\n        return polkit.Result.YES;\n    }}\n}});\n"
        )
    };
    let n = |rules: String, policies: &str| {
        lint(&fixture(&[
            ("tree/rules.d/49-x.rules", rules.as_str()),
            ("tree/actions/x.policy", policies),
        ]))
        .len()
    };
    let alone =
        |rules: String| lint(&fixture(&[("tree/rules.d/49-x.rules", rules.as_str())])).len();
    vec![
        case(
            "polkit-action: an id no policy declares fires",
            n(
                rule("action.id == \"org.a.b.c\""),
                &policy("org.a.b.other", None),
            ) == 1,
        ),
        case(
            "polkit-action: a declared id is clean",
            n(rule("action.id == \"org.a.b.c\""), &policy("org.a.b.c", None)) == 0,
        ),
        case(
            "polkit-action: a tree without a policy judges nothing",
            alone(rule("action.id == \"org.a.b.c\"")) == 0,
        ),
        case(
            "polkit-action: a program pin the policy does not annotate fires",
            n(
                rule("action.id == \"org.a.b.c\" && action.lookup(\"program\") == \"/usr/bin/pkexec\""),
                &policy("org.a.b.c", Some("/usr/bin/x")),
            ) == 1,
        ),
        case(
            "polkit-action: a program pin matching exec.path is clean",
            n(
                rule("action.id == \"org.a.b.c\" && action.lookup(\"program\") == \"/usr/bin/x\""),
                &policy("org.a.b.c", Some("/usr/bin/x")),
            ) == 0,
        ),
        case(
            "polkit-action: a commented id does not fire",
            n(
                "polkit.addRule(function (action, subject) {\n    // action.id == \"org.a.missing\"\n});\n"
                    .to_string(),
                &policy("org.a.b.c", None),
            ) == 0,
        ),
        case(
            "polkit-action: a regex test on action.id is not judged",
            n(
                rule("$ /^org\\.missing\\./.test(action.id)"),
                &policy("org.a.b.c", None),
            ) == 0,
        ),
    ]
}
