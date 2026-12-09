//! FRAPPE-DESK-OBJECT-GRAPH (GB-672).
//!
//! The Desk is an object graph: a Workspace shortcut opens a DocType, a Workspace link points at
//! a report, a Dashboard holds Dashboard Charts and Number Cards, a Kanban Board filters a
//! DocType and a List Filter lays out one. Every edge is a string in a JSON record, and nothing
//! resolves it: GB-116 shipped a Workspace shortcut whose Kanban Board had been deleted and the
//! migrate exited 1 in production; GB-085 left the old board behind after a rename; GB-100 kept a
//! board of a deleted squad visible behind a dead filter.
//!
//! This rule resolves the edges the app can answer for itself, from the records it ships:
//!
//! - a Workspace shortcut (`type` + `link_to`, and `kanban_board`) and a Workspace link
//!   (`link_type` + `link_to`) must name an object present in the tree;
//! - a Dashboard `charts[].chart` and `cards[].card` must name a Dashboard Chart and a Number
//!   Card the app ships — the link fields are `chart` and `card` in the Desk doctypes;
//! - a Kanban Board `reference_doctype`, a Number Card `document_type` and a List Filter
//!   `reference_doctype` must name a DocType the app ships or a core one another app provides;
//! - the same object name shipped twice is the orphan a rename leaves behind.
//!
//! A target kind the app ships nothing of (a Report, a Dashboard, a Page) belongs to another
//! installed app and is not judged: guessing its inventory would accuse a correct shortcut. The
//! field existence inside a List Filter or a Kanban Board stays with FRAPPE-DESK-LAYOUT-FIELDS,
//! which owns `columns` and `filters`; this rule owns the edges between objects.
//!
//! Not judged, because it needs the site: an orphan left only in the database (the old row after
//! a rename that removed both file entries), and a `doc_event` resolving to a callable — the
//! second is FRAPPE-HOOK-TARGETS' subject for hooks.py, and a Desk record cannot declare one.

use super::super::*;
use super::support::*;
use crate::explain::RuleExplanation;

pub(super) const EXPLAIN: RuleExplanation = RuleExplanation {
    id: "FRAPPE-DESK-OBJECT-GRAPH",
    name: "Desk Object That Names An Object The App Does Not Ship",
    severity: "ERROR",
    tag: "frappe",
    summary: "Resolves every edge of the shipped Desk objects: a Workspace shortcut or link, a Dashboard chart or card, a Kanban Board `reference_doctype`, a Number Card `document_type` and a List Filter `reference_doctype` must name an object the app ships (or a core DocType), and the same object name shipped twice is an orphan. A target kind the app ships nothing of is not judged.",
    rationale: "GB-672 (mother of GB-085/100/102/116/120/135): GB-116 deleted a Kanban Board and the Workspace shortcut survived it, so `migrate` exited 1 with production down; GB-085 renamed a board and left the old entry as an orphan. Every one of those defects is a string in a JSON record that nothing resolved before a migrate.",
    bad_example: "{\"doctype\": \"Workspace\", \"shortcuts\": [{\"type\": \"DocType\", \"link_to\": \"Squad\", \"kanban_board\": \"Squad Boart\"}]}",
    good_example: "{\"doctype\": \"Workspace\", \"shortcuts\": [{\"type\": \"DocType\", \"link_to\": \"Squad\", \"kanban_board\": \"Squad Board\"}]}",
    remediation: "Point the edge at the object the app ships, ship the missing object, or remove the edge (and the record it left behind) in the same patch.",
};

/// The desk objects whose edges make the graph.
const OBJECTS: &[&str] = &[
    "Workspace",
    "Dashboard",
    "Dashboard Chart",
    "Number Card",
    "Kanban Board",
    "List Filter",
];

/// The array a record stores under `key`, empty when the key is absent or holds something else.
fn array(value: &Value, key: &str) -> Vec<Value> {
    value
        .get(key)
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
}

/// The records of `doctype` the tree ships, or `None` when it ships none: a target kind with no
/// record of its own belongs to another app and is not judged.
fn shipped<'a>(pool: &'a [Record], doctype: &str) -> Option<Vec<&'a Record>> {
    let found: Vec<&Record> = pool.iter().filter(|r| r.doctype == doctype).collect();
    (!found.is_empty()).then_some(found)
}

/// `Some(true)` when the reference resolves, `Some(false)` when it does not and the tree can
/// answer, `None` when the kind is not the app's to answer for.
/// Accuse a shortcut or a link only when the thing it opens is provably absent, and let the caller
/// word the noun: the two call sites differ in nothing else.
fn accuse(
    c: &Ctx,
    pool: &[Record],
    kind: Option<&'static str>,
    target: &str,
    what: &str,
    label: &str,
    report: &mut impl FnMut(&str, String),
) {
    let Some(kind) = kind else { return };
    if resolves(c, pool, kind, target) != Some(false) {
        return;
    }
    let said = format!("{what} `{label}` opens {kind} `{target}`, which the app does not ship.");
    report(&format!("\"{target}\""), said);
}

fn resolves(c: &Ctx, pool: &[Record], doctype: &str, name: &str) -> Option<bool> {
    if name.is_empty() {
        return None;
    }
    if doctype == "DocType" {
        return Some(doctype_shipped(c, name));
    }
    let found = shipped(pool, doctype)?;
    Some(found.iter().any(|r| r.name() == name))
}

/// True when this app ships the DocType `name`, or another installed app does (the core list).
fn doctype_shipped(c: &Ctx, name: &str) -> bool {
    c.doctypes.iter().any(|d| d.name == name) || CORE_LINK_TARGETS.contains(&name)
}

pub(super) fn run(c: &Ctx) -> Vec<Violation> {
    let mut pool = records(c, OBJECTS);
    pool.extend(records(c, &["Report"]));
    let mut out: Vec<Violation> = Vec::new();

    // The same object name shipped twice: the orphan a rename leaves when the old entry stays.
    for (index, record) in pool.iter().enumerate() {
        if !OBJECTS.contains(&record.doctype.as_str()) {
            continue;
        }
        let name = record.name();
        if name.is_empty() {
            continue;
        }
        let earlier = pool[..index]
            .iter()
            .any(|prior| prior.doctype == record.doctype && prior.name() == name);
        if earlier {
            let needle = format!("\"{name}\"");
            out.push(finding(
                &EXPLAIN,
                &record.path,
                record.line(&needle),
                &name,
                format!(
                    "{} `{name}` is shipped more than once: the second entry is the orphan a rename left behind, and it keeps the old board or shortcut alive.",
                    record.doctype
                ),
            ));
        }
    }

    for workspace in pool.iter().filter(|r| r.doctype == "Workspace") {
        let mut report = |needle: &str, msg: String| {
            out.push(finding(
                &EXPLAIN,
                &workspace.path,
                workspace.line(needle),
                needle,
                msg,
            ));
        };
        for shortcut in array(&workspace.value, "shortcuts") {
            let label = str_of(&shortcut, "label");
            let board = str_of(&shortcut, "kanban_board");
            if resolves(c, &pool, "Kanban Board", &board) == Some(false) {
                report(
                    &format!("\"{board}\""),
                    format!(
                        "shortcut `{label}` opens Kanban Board `{board}`, which the app does not ship: the shortcut survives the board it points at."
                    ),
                );
            }
            let kind = str_of(&shortcut, "type");
            let target = str_of(&shortcut, "link_to");
            let resolved_as = match kind.as_str() {
                "DocType" => Some("DocType"),
                "Report" => Some("Report"),
                "Dashboard" => Some("Dashboard"),
                _ => None,
            };
            accuse(
                c,
                &pool,
                resolved_as,
                &target,
                "shortcut",
                &label,
                &mut report,
            );
        }
        for link in array(&workspace.value, "links") {
            // A `Card Break` carries a label and no target: it is the heading of the card below.
            if str_of(&link, "type") != "Link" {
                continue;
            }
            let target = str_of(&link, "link_to");
            let resolved_as = match str_of(&link, "link_type").as_str() {
                "DocType" => Some("DocType"),
                "Report" => Some("Report"),
                _ => None,
            };
            let label = str_of(&link, "label");
            accuse(c, &pool, resolved_as, &target, "link", &label, &mut report);
        }
    }

    for dashboard in pool.iter().filter(|r| r.doctype == "Dashboard") {
        for (key, doctype) in [("charts", "Dashboard Chart"), ("cards", "Number Card")] {
            for entry in array(&dashboard.value, key) {
                // `chart` on Dashboard Chart Link, `card` on Number Card Link.
                let field = if key == "charts" { "chart" } else { "card" };
                let name = str_of(&entry, field);
                if resolves(c, &pool, doctype, &name) != Some(false) {
                    continue;
                }
                let needle = format!("\"{name}\"");
                out.push(finding(
                    &EXPLAIN,
                    &dashboard.path,
                    dashboard.line(&needle),
                    &name,
                    format!(
                        "Dashboard `{}` shows {doctype} `{name}`, which the app does not ship: the panel is empty with no error at migrate.",
                        dashboard.name()
                    ),
                ));
            }
        }
    }

    for board in pool.iter().filter(|r| r.doctype == "Kanban Board") {
        let target = str_of(&board.value, "reference_doctype");
        if resolves(c, &pool, "DocType", &target) != Some(false) {
            continue;
        }
        let needle = format!("\"{target}\"");
        out.push(finding(
            &EXPLAIN,
            &board.path,
            board.line(&needle),
            &target,
            format!(
                "Kanban Board `{}` filters DocType `{target}`, which the app does not ship.",
                board.name()
            ),
        ));
    }

    for card in pool.iter().filter(|r| r.doctype == "Number Card") {
        let target = str_of(&card.value, "document_type");
        if resolves(c, &pool, "DocType", &target) == Some(false) {
            let needle = format!("\"{target}\"");
            out.push(finding(
                &EXPLAIN,
                &card.path,
                card.line(&needle),
                &target,
                format!(
                    "Number Card `{}` counts DocType `{target}`, which the app does not ship.",
                    card.name()
                ),
            ));
        }
        let report = str_of(&card.value, "report_name");
        if str_of(&card.value, "type") == "Report"
            && resolves(c, &pool, "Report", &report) == Some(false)
        {
            let needle = format!("\"{report}\"");
            out.push(finding(
                &EXPLAIN,
                &card.path,
                card.line(&needle),
                &report,
                format!(
                    "Number Card `{}` reads report `{report}`, which the app does not ship.",
                    card.name()
                ),
            ));
        }
    }

    for filter in pool.iter().filter(|r| r.doctype == "List Filter") {
        let target = str_of(&filter.value, "reference_doctype");
        if resolves(c, &pool, "DocType", &target) != Some(false) {
            continue;
        }
        let needle = format!("\"{target}\"");
        out.push(finding(
            &EXPLAIN,
            &filter.path,
            filter.line(&needle),
            &target,
            format!(
                "List Filter `{}` lays out DocType `{target}`, which the app does not ship.",
                filter.name()
            ),
        ));
    }

    out
}

pub(super) fn cases() -> Vec<(String, bool)> {
    let squad = (
        "app/m/doctype/squad/squad.json",
        r#"{"doctype":"DocType","name":"Squad","fields":[{"fieldname":"title","fieldtype":"Data"}]}"#,
    );
    let workspace = |board: &str, target: &str| {
        format!(
            "[{{\"doctype\":\"Workspace\",\"name\":\"Squads\",\"shortcuts\":[{{\"type\":\"DocType\",\"link_to\":\"Squad\",\"kanban_board\":\"{board}\",\"label\":\"Squads\"}}],\"links\":[{{\"type\":\"Link\",\"link_type\":\"DocType\",\"link_to\":\"{target}\",\"label\":\"Cards\"}}]}}]"
        )
    };
    let board = |doctype: &str| {
        format!(
            "[{{\"doctype\":\"Kanban Board\",\"name\":\"Squad Board\",\"kanban_board_name\":\"Squad Board\",\"reference_doctype\":\"{doctype}\"}}]"
        )
    };
    let ws = "app/desk/workspace.json";
    let kb = "app/desk/kanban_board.json";
    let card = |doctype: &str| {
        format!(
            "[{{\"doctype\":\"Number Card\",\"name\":\"Squads\",\"type\":\"Document Type\",\"document_type\":\"{doctype}\"}}]"
        )
    };
    let list_filter = |doctype: &str| {
        format!(
            "[{{\"doctype\":\"List Filter\",\"name\":\"Squads\",\"reference_doctype\":\"{doctype}\",\"for_user\":\"\"}}]"
        )
    };
    let good_ws = workspace("Squad Board", "Squad");
    let good_board = board("Squad");
    vec![(
        EXPLAIN.id.to_string(),
        silent(run, &[squad, (ws, &good_ws), (kb, &good_board)])
            && fires(
                run,
                &[
                    squad,
                    (ws, &workspace("Squad Boart", "Squad")),
                    (kb, &good_board),
                ],
                1,
                &["Squad Boart", "does not ship"],
            )
            && fires(
                run,
                &[
                    squad,
                    (ws, &workspace("Squad Board", "Squadd")),
                    (kb, &good_board),
                ],
                1,
                &["Squadd"],
            )
            && fires(run, &[squad, (kb, &board("Squadd"))], 1, &["Squadd"])
            && fires(
                run,
                &[
                    squad,
                    (kb, &good_board),
                    ("app/desk/kanban_board_old.json", &good_board),
                ],
                1,
                &["shipped more than once"],
            )
            && fires(
                run,
                &[squad, ("app/desk/number_card.json", &card("Squadd"))],
                1,
                &["Number Card", "Squadd"],
            )
            && fires(
                run,
                &[squad, ("app/desk/list_filter.json", &list_filter("Squadd"))],
                1,
                &["List Filter", "Squadd"],
            ),
    )]
}
