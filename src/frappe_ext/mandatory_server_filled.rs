//! MIRACENA-MANDATORY-SERVER-FILLED (GB-104).

use super::super::{
    Value, balanced_at, doc_event_entries, dotted_target, flag, line_of, py_function, py_sources,
    py_strip_comment, read, str_of,
};
use super::*;
use regex::Regex;

/// Line number of byte offset `at`.
fn line_at(text: &str, at: usize) -> usize {
    text.get(..at)
        .map(|s| s.matches('\n').count() + 1)
        .unwrap_or(1)
}

pub(super) static ITEM: Item = Item {
    severity: Severity::Error,
    rule,
    self_test,
    explain: RuleExplanation {
        id: "MIRACENA-MANDATORY-SERVER-FILLED",
        name: "Mandatory Field The Server Fills Or No Creation Path Types",
        severity: "ERROR",
        tag: "frappe",
        summary: "A DocType field with `reqd: 1`, no `default` and no `fetch_from`, whose `before_validate` handler (a `doc_events` binding — the DocType's own or, for a child table, its parent's — or the controller's own method) writes it, or which a `frappe.get_doc({...}).insert()` call site omits. In the first case `reqd` never refuses an empty form; in the second the insert is refused. Fields a default or a `fetch_from` already fills are not reported.",
        rationale: "GB-104: `Squad/Guild/Cabal Member.from_date` is written by `miracena/membership.py:81 keep_history`, a `before_validate` of the parent that assigns the row, so `reqd` there never refuses; and `proposals.py:95` creates a Squad without `formed_on`, which only a default Today saves. Both were found by hand: the JSON and the writers live in different files and no rule read them together.",
        bad_example: "// squad.json: {\"fieldname\": \"from_date\", \"fieldtype\": \"Date\", \"reqd\": 1}\n# membership.py: def keep_history(doc, method=None): doc.from_date = nowdate()",
        good_example: "// squad.json: {\"fieldname\": \"formed_on\", \"fieldtype\": \"Date\", \"reqd\": 1, \"default\": \"Today\"}\n# the field is typed by its creation path or filled before the mandatory check",
        remediation: "Give the field a `default`, a `fetch_from`, or drop `reqd`; a creation path must pass the value it inserts.",
    },
};

/// Fieldtypes that carry no value of their own.
fn carries_value(fieldtype: &str) -> bool {
    !matches!(
        fieldtype,
        "Section Break" | "Column Break" | "Tab Break" | "Fold" | "Heading" | "HTML" | "Button"
    )
}

/// A `before_validate` handler of the DocType, resolved to its source body.
struct Writer {
    path: String,
    def_line: usize,
    body: String,
}

/// Handlers that run `before_validate` for `doctype` itself: `doc_events` bindings (including the
/// `*` wildcard) and the controller's own method. A `validate` writer is excluded: Frappe's
/// mandatory check has already run by then, which is why only `before_validate` makes `reqd`
/// silent.
fn own_writers(c: &Ctx, doctype: &str, json_rel: &str) -> Vec<Writer> {
    let mut out = Vec::new();
    for (dt, event, paths) in doc_event_entries(c) {
        if event != "before_validate" || (dt != doctype && dt != "*") {
            continue;
        }
        for dotted in paths {
            let Some((file, func)) = dotted_target(c, &dotted) else {
                continue;
            };
            let text = read(&file);
            let lines: Vec<&str> = text.lines().collect();
            if let Some((idx, body)) = py_function(&lines, &func) {
                out.push(Writer {
                    path: rel(&c.root, &file),
                    def_line: idx + 1,
                    body,
                });
            }
        }
    }
    let json = c.root.join(json_rel);
    if let (Some(dir), Some(stem)) = (json.parent(), json.file_stem().and_then(|s| s.to_str())) {
        let py = dir.join(format!("{stem}.py"));
        if py.is_file() {
            let text = read(&py);
            let lines: Vec<&str> = text.lines().collect();
            if let Some((idx, body)) = py_function(&lines, "before_validate") {
                out.push(Writer {
                    path: rel(&c.root, &py),
                    def_line: idx + 1,
                    body,
                });
            }
        }
    }
    out
}

/// Writers that can fill a field of `doctype`: its own `before_validate` handlers, plus, for a
/// child table, the handlers of every parent that carries it — `keep_history` fills a row of
/// `Squad Member` from `Squad`'s `before_validate`, never from the child's own controller.
fn writers_for(c: &Ctx, doctype: &str, json_rel: &str) -> Vec<Writer> {
    let mut out = own_writers(c, doctype, json_rel);
    for parent in &c.doctypes {
        if parent.name == doctype {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(&parent.text) else {
            continue;
        };
        let carries = v
            .get("fields")
            .and_then(|f| f.as_array())
            .is_some_and(|fields| {
                fields.iter().any(|f| {
                    matches!(
                        str_of(f, "fieldtype").as_str(),
                        "Table" | "Table MultiSelect"
                    ) && str_of(f, "options") == doctype
                })
            });
        if carries {
            out.extend(own_writers(c, &parent.name, &parent.rel));
        }
    }
    out
}

/// 1-based line of the first assignment to `.<field>` in the body, on any variable: a handler
/// writes the parent document (`self.field`, `doc.field`) or a row of the child table
/// (`row.field`, `row.set(...)` is a call and not counted). A comparison (`==`) is not an
/// assignment; the attribute boundary keeps `from_date` from matching `from_date_old`.
fn fills(w: &Writer, field: &str) -> Option<usize> {
    let Ok(re) = Regex::new(&format!(r"\b[A-Za-z_]\w*\.{}\b", regex::escape(field))) else {
        return None;
    };
    for (i, line) in w.body.lines().enumerate() {
        let code = py_strip_comment(line);
        for m in re.find_iter(code) {
            let rest = code[m.end()..].trim_start();
            let assigned = (rest.starts_with('=') && !rest.starts_with("=="))
                || rest.starts_with("+=")
                || rest.starts_with("-=")
                || rest.starts_with("|=");
            if assigned {
                return Some(w.def_line + 1 + i);
            }
        }
    }
    None
}

/// One `frappe.get_doc({...}).insert()` literal: the DocType it names and the call text.
struct Site {
    path: String,
    line: usize,
    doctype: String,
    call: String,
}

/// Every chained `frappe.get_doc({...}).insert()` of the production Python, with the DocType its
/// literal dict names. A dict built elsewhere, or an insert not chained to the call, is not
/// judged (the reader does not resolve variables).
fn creation_sites(c: &Ctx) -> Vec<Site> {
    let Ok(name) = Regex::new(r#""doctype"\s*:\s*"([^"]+)""#) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (p, text) in py_sources(c) {
        if rel(&c.pkg, p)
            .split('/')
            .any(|s| s == "tests" || s == "patches")
        {
            continue;
        }
        for (at, _) in text.match_indices("frappe.get_doc(") {
            let paren = at + "frappe.get_doc".len();
            let Some((start, end)) = balanced_at(&text, paren, b'(', b')') else {
                continue;
            };
            let call = &text[start..end];
            let tail: String = text[end..].chars().take(160).collect();
            if !tail.trim_start().starts_with(".insert(") {
                continue;
            }
            let Some(dt) = name.captures(call).and_then(|m| m.get(1)) else {
                continue;
            };
            out.push(Site {
                path: rel(&c.root, p),
                line: line_at(&text, start),
                doctype: dt.as_str().to_string(),
                call: call.to_string(),
            });
        }
    }
    out
}

/// True when the call's literal dict passes `field` as a key.
fn passes_field(site: &Site, field: &str) -> bool {
    match Regex::new(&format!("\"{}\"\\s*:", regex::escape(field))) {
        Ok(re) => re.is_match(&site.call),
        Err(_) => true,
    }
}

fn rule(c: &Ctx) -> Vec<Violation> {
    let mut out = Vec::new();
    let sites = creation_sites(c);
    for d in &c.doctypes {
        let Ok(v) = serde_json::from_str::<Value>(&d.text) else {
            continue;
        };
        let Some(fields) = v.get("fields").and_then(|f| f.as_array()) else {
            continue;
        };
        let writers = writers_for(c, &d.name, &d.rel);
        let created: Vec<&Site> = sites.iter().filter(|s| s.doctype == d.name).collect();
        for f in fields {
            if !flag(f, "reqd")
                || !str_of(f, "default").trim().is_empty()
                || !str_of(f, "fetch_from").trim().is_empty()
                || !carries_value(&str_of(f, "fieldtype"))
            {
                continue;
            }
            let field = str_of(f, "fieldname");
            if field.is_empty() {
                continue;
            }
            let line = line_of(&d.text, &format!("\"{field}\""));
            if let Some((path, at)) = writers
                .iter()
                .find_map(|w| fills(w, &field).map(|at| (w.path.clone(), at)))
            {
                out.push(hit(
                    &ITEM,
                    &d.rel,
                    line,
                    &field,
                    format!(
                        "Mandatory field `{}.{field}` has no default and the before_validate writer `{path}:{at}` fills it: `reqd` never refuses an empty form.",
                        d.name
                    ),
                ));
                continue;
            }
            for site in created.iter().filter(|s| !passes_field(s, &field)) {
                out.push(hit(
                    &ITEM,
                    &site.path,
                    site.line,
                    &field,
                    format!(
                        "Mandatory field `{}.{field}` has no default and the creation path `{}:{}` inserts `{}` without it: the insert is refused.",
                        d.name, site.path, site.line, d.name
                    ),
                ));
            }
        }
    }
    out
}

fn self_test() -> bool {
    let squad = "{\"doctype\":\"DocType\",\"name\":\"Squad\",\"fields\":[\
{\"fieldname\":\"formed_on\",\"fieldtype\":\"Date\",\"reqd\":1,\"default\":\"Today\"},\
{\"fieldname\":\"from_date\",\"fieldtype\":\"Date\",\"reqd\":1}],\"permissions\":[]}";
    let hooks =
        "doc_events = {\n\t\"Squad\": {\"before_validate\": \"app.membership.keep_history\"},\n}\n";
    let writer = "def keep_history(doc, method=None):\n\tdoc.from_date = frappe.utils.nowdate()\n";
    let ok_writer = probe(
        &ITEM,
        &FrappeConfig::default(),
        &[
            ("app/m/doctype/squad/squad.json", squad),
            ("app/hooks.py", hooks),
            ("app/membership.py", writer),
        ],
    )
    .is_some_and(|v| {
        v.len() == 1
            && v[0].message.contains("Squad.from_date")
            && v[0].message.contains("before_validate")
    });
    // A `validate` writer does not save the field: the mandatory check runs before it.
    let late = hooks.replace("before_validate", "validate");
    let ok_late = probe(
        &ITEM,
        &FrappeConfig::default(),
        &[
            ("app/m/doctype/squad/squad.json", squad),
            ("app/hooks.py", late.as_str()),
            ("app/membership.py", writer),
        ],
    )
    .is_some_and(|v| v.is_empty());
    let thing = "{\"doctype\":\"DocType\",\"name\":\"Thing\",\"fields\":[\
{\"fieldname\":\"label_code\",\"fieldtype\":\"Data\",\"reqd\":1}],\"permissions\":[]}";
    let proposals = "def make():\n\tdoc = frappe.get_doc({\"doctype\": \"Thing\", \"title\": \"x\"}).insert()\n";
    let ok_creation = probe(
        &ITEM,
        &FrappeConfig::default(),
        &[
            ("app/m/doctype/thing/thing.json", thing),
            ("app/proposals.py", proposals),
        ],
    )
    .is_some_and(|v| {
        v.len() == 1
            && v[0].message.contains("Thing.label_code")
            && v[0].file_path.ends_with("proposals.py")
    });
    // `reqd` + default is typed by Frappe itself, so it is never reported.
    let ok_default = probe(
        &ITEM,
        &FrappeConfig::default(),
        &[(
            "app/m/doctype/day/day.json",
            "{\"doctype\":\"DocType\",\"name\":\"Day\",\"fields\":[\
{\"fieldname\":\"opened_on\",\"fieldtype\":\"Date\",\"reqd\":1,\"default\":\"Today\"}],\"permissions\":[]}",
        )],
    )
    .is_some_and(|v| v.is_empty());
    // The row's real shape: the parent's before_validate fills a row of the child table.
    let crew = "{\"doctype\":\"DocType\",\"name\":\"Crew\",\"fields\":[\
{\"fieldname\":\"members\",\"fieldtype\":\"Table\",\"options\":\"Crew Member\"}],\"permissions\":[]}";
    let member = "{\"doctype\":\"DocType\",\"name\":\"Crew Member\",\"istable\":1,\"fields\":[\
{\"fieldname\":\"joined_on\",\"fieldtype\":\"Date\",\"reqd\":1}],\"permissions\":[]}";
    let row_writer = "def keep_history(doc, method=None):\n\tfor row in doc.members:\n\t\trow.joined_on = frappe.utils.nowdate()\n";
    let ok_child = probe(
        &ITEM,
        &FrappeConfig::default(),
        &[
            ("app/m/doctype/crew/crew.json", crew),
            ("app/m/doctype/crew_member/crew_member.json", member),
            (
                "app/hooks.py",
                "doc_events = {\n\t\"Crew\": {\"before_validate\": \"app.membership.keep_history\"},\n}\n",
            ),
            ("app/membership.py", row_writer),
        ],
    )
    .is_some_and(|v| v.len() == 1 && v[0].message.contains("Crew Member.joined_on"));
    ok_writer && ok_late && ok_creation && ok_default && ok_child
}
