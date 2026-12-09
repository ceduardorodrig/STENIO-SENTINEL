//! FRAPPE-NOTIFICATION-NOT-ACTIONABLE (GB-814): a notice that reaches a person must say where.

use super::*;
use regex::Regex;
use std::collections::BTreeSet;

pub(super) static ITEM: Item = Item {
    severity: Severity::Error,
    rule,
    self_test,
    explain: RuleExplanation {
        id: "FRAPPE-NOTIFICATION-NOT-ACTIONABLE",
        name: "Notice That Names No Target",
        severity: "ERROR",
        tag: "frappe",
        summary: "A call that sends a notice to somebody must carry the target the recipient can open, in the same call: a `link`, `route`, `document_type`/`document_name`, `doctype`/`docname`, `reference_type`/`reference_name`, `click_url`, a `primary_action`, a `desk_url(...)`, `self` as the record, or a DocType of this app immediately followed by a record name. Producers are the app's `notify_*` helpers, `assign_to.add`/`add_assignment` and `frappe.publish_realtime`; `msgprint` is judged only when it raises, because a passive dialog reports and does not ask. A producer whose message is a variable is still judged: the target is the argument, not the text.",
        rationale: "GB-814: the 360 and daily sync notices of the miracena app opened Review Cycle and Sprint, screens where nothing can be answered (peer_cycle.py:158-173, daily_reminder.py:96-98, read 2026-12-08). The recipient of a notice is not the caller, so nothing in their screen tells them where the notice points; the fix carries the record itself — `document_type=\"Daily Sync\"`, `link=desk_url(\"Daily Sync\", \"new\")`. Frappe makes the target mandatory where it creates a request: `assign_to.add` reads `args[\"doctype\"]` and `args[\"name\"]` (frappe/desk/form/assign_to.py:81-87, version-16).",
        bad_example: "reminders.notify_members([member], \"Daily Sync\", _(\"You have not posted your Daily Sync today.\"))",
        good_example: "reminders.notify_members(\n\t[member],\n\t\"Daily Sync\",\n\t_(\"You have not posted your Daily Sync today.\"),\n\tdocument_type=\"Daily Sync\",\n\tlink=desk_url(\"Daily Sync\", \"new\"),\n)",
        remediation: "Pass the record the recipient has to act on — `document_type` and `document_name`, a `link`, or a `click_url` — or give the dialog a `primary_action` that opens it. A notice that names nothing leaves the person with nothing to click.",
    },
};

/// The producers this rule reads: the app's `notify_*` helpers, assignments, realtime events and
/// the dialog that raises. A passive `msgprint` reports and asks for nothing.
fn producers() -> Option<Regex> {
    Regex::new(
        r"(?:frappe\.)?\bmsgprint\s*\(|frappe\.publish_realtime\s*\(|assign_to\.add\s*\(|\badd_assignment\s*\(|\bnotify_[a-z0-9_]+\s*\(",
    )
    .ok()
}

/// The target names that mark a notice as actionable: keyword form, and the dict key that
/// `assign_to.add` reads.
fn target_keyword() -> Option<Regex> {
    Regex::new(
        r#"(?i)\b(?:link|route|document_type|document_name|doctype|docname|reference_type|reference_name|reference_doctype|primary_action|click_url)\s*=|["'](?:doctype|document_type|reference_type)["']\s*:"#,
    )
    .ok()
}

/// The same names passed positionally, where the keyword form does not appear.
fn target_positional() -> Option<Regex> {
    Regex::new(
        r"(?i)[,(]\s*(?:link|route|document_type|document_name|doctype|docname|reference_type|reference_name|reference_doctype|click_url)\s*[,)]",
    )
    .ok()
}

/// `msgprint` stops the operation only when it raises; then the dialog is the whole guidance.
fn raising() -> Option<Regex> {
    Regex::new(r"raise_exception\s*=\s*(?:True|1|[A-Z][A-Za-z]*(?:Error|Exception))").ok()
}

fn quoted() -> Option<Regex> {
    Regex::new(r#""([^"\n]*)"|'([^'\n]*)'"#).ok()
}

/// `(name, arguments, whole call)` of the call that starts at `at`, or `None` when it is not
/// closed.
fn call_at<'a>(text: &'a str, at: usize) -> Option<(&'a str, &'a str, &'a str)> {
    let open = text[at..].find('(').map(|i| at + i)?;
    let (_, end) = super::super::balanced_at(text, open, b'(', b')')?;
    let call = text.get(at..end)?;
    let (name, args) = call.split_once('(')?;
    Some((name.trim(), args, call))
}

/// A DocType of this app followed by a record name — `("Ritual Occurrence", occurrence.name)` —
/// is a target passed positionally, the way `notify_members(members, header, subject, args,
/// document_type, document_name, …)` takes it.
fn cited_record(args: &str, doctypes: &BTreeSet<String>) -> bool {
    let Some(re) = quoted() else {
        return false;
    };
    for q in re.captures_iter(args) {
        let (Some(whole), Some(lit)) = (q.get(0), q.get(1).or_else(|| q.get(2))) else {
            continue;
        };
        if !doctypes.contains(lit.as_str().trim()) {
            continue;
        }
        let Some(rest) = args.get(whole.end()..) else {
            continue;
        };
        let Some(after) = rest.trim_start().strip_prefix(',') else {
            continue;
        };
        if after
            .trim_start()
            .starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_')
        {
            return true;
        }
    }
    false
}

/// Whether the call names a target the recipient can open.
fn names_target(call: &str, args: &str, doctypes: &BTreeSet<String>) -> bool {
    if args.contains("desk_url(") {
        return true;
    }
    if target_keyword().is_some_and(|re| re.is_match(call))
        || target_positional().is_some_and(|re| re.is_match(args))
    {
        return true;
    }
    // A controller that notifies about itself is a notice about a record the recipient can open.
    let first = args
        .trim_start()
        .split([',', ')'])
        .next()
        .unwrap_or_default();
    first.trim() == "self" || cited_record(args, doctypes)
}

fn rule(c: &Ctx) -> Vec<Violation> {
    let Some(producer) = producers() else {
        return Vec::new();
    };
    let doctypes: BTreeSet<String> = c.doctypes.iter().map(|d| d.name.clone()).collect();
    let mut out = Vec::new();
    for path in super::super::production_py(c) {
        let text = super::super::read(path);
        let file = rel(&c.root, path);
        for m in producer.find_iter(&text) {
            let line_start = text[..m.start()].rfind('\n').map_or(0, |i| i + 1);
            let line = text[line_start..].lines().next().unwrap_or_default();
            // A producer's own `def` line is a declaration, not a notice.
            if line.trim_start().starts_with("def ") || line.trim_start().starts_with("async def ")
            {
                continue;
            }
            let Some((name, args, call)) = call_at(&text, m.start()) else {
                continue;
            };
            if name.ends_with("msgprint") && !raising().is_some_and(|re| re.is_match(args)) {
                continue;
            }
            if names_target(call, args, &doctypes) {
                continue;
            }
            out.push(hit(
                &ITEM,
                &file,
                text[..m.start()].matches('\n').count() + 1,
                line,
                format!(
                    "`{name}` sends a notice that names no target: pass the record (`document_type` and `document_name`, `link`, `click_url`, `doctype`/`docname`) or a `primary_action`, so the recipient can act on it."
                ),
            ));
        }
    }
    out
}

fn self_test() -> bool {
    const PLAIN: &str = "def remind(member, names):\n\treminders.notify_members([member], \"Daily Sync\", \"You have not posted your Daily Sync today.\")\n";
    const TARGET: &str = "def remind(member, names):\n\treminders.notify_members([member], \"Daily Sync\", subject, document_type=\"Daily Sync\", link=desk_url(\"Daily Sync\", \"new\"))\n";
    const GROUP: &str = "def tell(summary):\n\tnotify_group(\"Miracena People Steward\", _(\"Peer Review\"), summary, tags=[\"bar_chart\"])\n";
    const GROUP_TARGET: &str = "def tell(summary):\n\tnotify_group(\"Miracena People Steward\", _(\"Peer Review\"), summary, click_url=\"/app/peer-review\")\n";
    const POSITIONAL: &str = "def tell(people, occurrence):\n\treminders.notify_members(people, \"Ritual reminder\", \"{0} on {1}.\", (), \"Ritual Occurrence\", occurrence.name)\n";
    const PASSIVE: &str =
        "def show(message):\n\tfrappe.msgprint(message, indicator=\"orange\", alert=True)\n";
    const BLOCKING: &str = "def close(drafts):\n\tfrappe.msgprint(_(\"Cannot close: {0} drafts are open.\"), raise_exception=True)\n";
    const BLOCKING_TARGET: &str = "def close(drafts):\n\tfrappe.msgprint(_(\"Cannot close: drafts are open.\"), raise_exception=True, primary_action={\"label\": _(\"Open\")})\n";
    const ASSIGN: &str = "def hand(user, plan):\n\tassign_to.add({\"assign_to\": [user], \"doctype\": \"PDI\", \"name\": plan})\n";
    const ITSELF: &str = "def on_update(self):\n\tnotify_new_shares(self)\n";
    // A DocType name used as a title is not a target: the record name has to follow it.
    const TITLE_ONLY: &str =
        "def tell(summary):\n\tnotify_group(\"Stewards\", _(\"Peer Review\"), summary)\n";
    let ritual = doctype("Ritual Occurrence", "");
    let peer = doctype("Peer Review", "");
    let run = |py: &str| {
        count(
            &ITEM,
            &[
                ("app/reminders.py", py),
                (
                    "app/m/doctype/ritual_occurrence/ritual_occurrence.json",
                    &ritual,
                ),
                ("app/m/doctype/peer_review/peer_review.json", &peer),
            ],
        )
    };
    run(PLAIN) == Some(1)
        && run(GROUP) == Some(1)
        && run(BLOCKING) == Some(1)
        && run(TITLE_ONLY) == Some(1)
        && run(TARGET) == Some(0)
        && run(GROUP_TARGET) == Some(0)
        && run(POSITIONAL) == Some(0)
        && run(PASSIVE) == Some(0)
        && run(BLOCKING_TARGET) == Some(0)
        && run(ASSIGN) == Some(0)
        && run(ITSELF) == Some(0)
}
