//! FRAPPE-CONFIDENTIAL-FILE-ALIAS (GB-815).
//!
//! No lookahead: the `regex` crate has none, so a word is classified by inspecting the text on
//! each side of the match (`decides`) instead of by a `(?!...)` in the pattern.

use super::*;
use regex::Regex;
use std::collections::BTreeSet;

/// Receivers whose `is_private` / `private` attribute is a decision about a File. `doc` is the
/// controller name in every app that touches one; the rest are the names `file_manager` returns.
const FILE_RECEIVERS: &[&str] = &["file", "file_doc", "attachment", "att", "doc", "f"];

pub(super) static ITEM: Item = Item {
    severity: Severity::Warning,
    rule,
    self_test,
    explain: RuleExplanation {
        id: "FRAPPE-CONFIDENTIAL-FILE-ALIAS",
        name: "File Privacy Decided On Two Different Fields",
        severity: "WARNING",
        tag: "frappe",
        summary: "One module of the app decides a File's privacy on the `is_private` field, another on a second field (`private`, or the `/private/files/` prefix of `file_url`): the same file is private on one route and public on another.",
        rationale: "GB-815: consent PDFs attached to a Project too were readable by every account. `File` carries exactly one privacy field (`is_private`, frappe/core/doctype/file/file.py, `is_private: DF.Check`), while the download route keys on the URL: `find_file_by_url` (frappe/core/doctype/file/utils.py:500) selects File rows by `file_url` and serves the bytes when any row with that URL is readable. A second spelling of the same decision is a second answer for the same file.",
        bad_example: "def can_serve(file):\n\treturn not file.is_private\n\n# ... another module, same decision, another field:\nurl = \"/private/files/\" + file_name",
        good_example: "file_doc = frappe.get_doc({\"doctype\": \"File\", \"file_url\": url, \"is_private\": 1})\nfile_doc.insert()\n# every other module reads file_doc.is_private off the document",
        remediation: "Keep the decision in `File.is_private`: store it there and read the document back; never infer privacy from the `file_url` string or from an attribute the DocType does not have.",
    },
};

/// One place where the app decides whether a File may be shown or served.
struct Decision {
    path: String,
    line: usize,
    snippet: String,
    /// True for the File field `is_private`, false for a second spelling of the same decision.
    canonical: bool,
    /// The field this decision reads, as it is named in the message.
    field: String,
}

/// The token the attribute is read from, lowercased: the word before the `.` of `.is_private`.
fn receiver(code: &str, at: usize) -> Option<String> {
    let before = code.get(..at)?.trim_end().strip_suffix('.')?;
    let start = before
        .rfind(|ch: char| !(ch.is_alphanumeric() || ch == '_'))
        .map_or(0, |i| i + 1);
    before.get(start..).map(|s| s.to_ascii_lowercase())
}

/// Whether the word `is_private` / `private` at `at..end` is a decision about a File.
///
/// Three shapes are read, the ones the fleet writes: an attribute (`doc.is_private`, written or
/// compared — the receiver must be file-ish, so `self.private` of an unrelated class is not one),
/// a quoted key (`{"is_private": 1}` in a filter or a `get_doc` dict) and a keyword argument
/// (`save_file(..., is_private=1)`). `==` is a comparison, never a keyword argument.
fn decides(code: &str, at: usize, end: usize) -> bool {
    let before = code.get(..at).unwrap_or("");
    if before.trim_end().ends_with('.') {
        return receiver(code, at).is_some_and(|r| FILE_RECEIVERS.contains(&r.as_str()));
    }
    let after = code.get(end..).unwrap_or("").trim_start();
    if before.ends_with('"') || before.ends_with('\'') {
        let closer = after.trim_start_matches(|ch| ch == '"' || ch == '\'');
        return closer.trim_start().starts_with(':');
    }
    match after.strip_prefix('=') {
        Some(rest) => !rest.starts_with('='),
        None => false,
    }
}

fn decisions(c: &Ctx) -> Vec<Decision> {
    let (Ok(word), Ok(url)) = (
        Regex::new(r"\b(is_private|private)\b"),
        Regex::new(r#"startswith\(\s*["']/private|["']/private/files/"#),
    ) else {
        return Vec::new();
    };
    // A test asserts what a route does; it is not a route that serves the bytes.
    let tests = format!("{}/", rel(&c.root, &c.pkg.join("tests")));
    let mut out = Vec::new();
    for (path, _, text) in python_under(c, &c.pkg) {
        if path.starts_with(&tests) {
            continue;
        }
        for (i, raw) in text.lines().enumerate() {
            let code = super::super::strip_comment(raw);
            if code.trim().is_empty() {
                continue;
            }
            for m in word.captures_iter(&code) {
                let (Some(all), Some(name)) = (m.get(0), m.get(1)) else {
                    continue;
                };
                if !decides(&code, all.start(), all.end()) {
                    continue;
                }
                let spelling = name.as_str();
                out.push(Decision {
                    path: path.clone(),
                    line: i + 1,
                    snippet: code.trim().to_string(),
                    canonical: spelling == "is_private",
                    field: format!("`{spelling}`"),
                });
            }
            if url.is_match(&code) {
                out.push(Decision {
                    path: path.clone(),
                    line: i + 1,
                    snippet: code.trim().to_string(),
                    canonical: false,
                    field: "the `/private/files/` prefix of `file_url`".to_string(),
                });
            }
        }
    }
    out
}

fn rule(c: &Ctx) -> Vec<Violation> {
    let found = decisions(c);
    let mut seen = BTreeSet::new();
    let Some(witness) = found.iter().find(|d| d.canonical) else {
        return Vec::new();
    };
    let witness = format!("{}:{}", witness.path, witness.line);
    let mut out = Vec::new();
    for d in found.iter().filter(|d| !d.canonical) {
        if !seen.insert((d.path.clone(), d.line, d.field.clone())) {
            continue;
        }
        out.push(hit(
            &ITEM,
            &d.path,
            d.line,
            &d.snippet,
            format!(
                "this module decides a File's privacy on {}; `{witness}` decides it on `is_private`, and the download route serves the bytes by `file_url` — the same file is private on one route and public on the other.",
                d.field
            ),
        ));
    }
    out
}

fn self_test() -> bool {
    let guard = "def can_serve(doc):\n\treturn bool(doc.is_private) and frappe.has_permission(\"File\", \"read\", doc=doc)\n";
    let store = "def attach(content):\n\tfrappe.get_doc({\"doctype\": \"File\", \"file_url\": content, \"is_private\": 1}).insert()\n";
    let run = |files: &[(&str, &str)]| count(&ITEM, files);
    run(&[("app/api.py", guard), ("app/attach.py", store)]) == Some(0)
        && run(&[
            ("app/api.py", guard),
            (
                "app/serve.py",
                "def url(file_name):\n\treturn \"/private/files/\" + file_name\n",
            ),
        ]) == Some(1)
        && run(&[
            ("app/api.py", guard),
            (
                "app/legacy.py",
                "def attach(f):\n\treturn frappe.save_file(f, \"x.pdf\", private=1)\n",
            ),
        ]) == Some(1)
        && run(&[(
            "app/legacy.py",
            "def attach(f):\n\treturn frappe.save_file(f, \"x.pdf\", private=1)\n",
        )]) == Some(0)
        && run(&[
            ("app/api.py", guard),
            (
                "app/model.py",
                "class Thing:\n\tdef __init__(self):\n\t\tself.private = 1\n",
            ),
        ]) == Some(0)
        && run(&[
            ("app/api.py", guard),
            (
                "app/tests/test_url.py",
                "def test_url():\n\tassert \"/private/files/x.pdf\" in serve(\"x.pdf\")\n",
            ),
        ]) == Some(0)
}
