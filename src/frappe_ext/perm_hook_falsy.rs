//! FRAPPE-PERM-HOOK-FALSY (GB-813): a permission hook must name its answer on every exit.

use super::*;
use regex::Regex;

pub(super) static ITEM: Item = Item {
    severity: Severity::Error,
    rule,
    self_test,
    explain: RuleExplanation {
        id: "FRAPPE-PERM-HOOK-FALSY",
        name: "Permission Hook That Can Return Nothing",
        severity: "ERROR",
        tag: "frappe",
        summary: "A function registered under `has_permission` or `permission_query_conditions` in hooks.py must return an explicit value on every exit: no bare `return`, no end of function that falls through, and no explicit `return None` in a `has_permission` hook. Frappe reads a falsy return as a decision — a denial for `has_permission`, no restriction at all for `permission_query_conditions` — so an exit that names nothing means opposite things on the two hooks. A hook whose module the tree does not carry is not judged.",
        rationale: "GB-813: a File `has_permission` hook returned None for ordinary files, its pure test still passed, and the live site denied those files; frappe/permissions.py:497-498 (version-16, read 2026-12-08) is `if not controller_permission: return bool(controller_permission)`, so None denies. The mirror case is frappe/model/db_query.py:1185, `if c := frappe.call(frappe.get_attr(method), self.user, doctype=self.doctype)`, where a falsy condition appends no WHERE clause and every row stays readable.",
        bad_example: "def file_has_permission(doc, ptype=None, user=None):\n\tif doc.is_private:\n\t\treturn doc.owner == user",
        good_example: "def file_has_permission(doc, ptype=None, user=None):\n\tif doc.is_private:\n\t\treturn doc.owner == user\n\treturn True",
        remediation: "Name the answer on every exit: end the function with `return True` or `return False`, and replace a bare `return` or `return None` with the decision you meant. A query hook returns its SQL condition on every branch that must filter.",
    },
};

/// `(hook, dotted path)` pairs hooks.py registers. Comments are dropped first, so the template
/// Frappe ships commented out registers nothing; both layouts the fleet writes are read — the
/// literal key and the `**{dt: \"app.access.query\" for dt in (...)}` spread.
fn registered(c: &Ctx) -> Vec<(&'static str, String)> {
    let mut clean = String::new();
    for raw in super::super::read(&c.pkg.join("hooks.py")).lines() {
        clean.push_str(&super::super::strip_comment(raw));
        clean.push('\n');
    }
    let (Ok(head), Ok(quoted)) = (
        Regex::new(r"(?m)^[ \t]*(has_permission|permission_query_conditions)[ \t]*="),
        Regex::new(r#""([^"\n]*)"|'([^'\n]*)'"#),
    ) else {
        return Vec::new();
    };
    let mut out: Vec<(&'static str, String)> = Vec::new();
    for caps in head.captures_iter(&clean) {
        let (Some(whole), Some(name)) = (caps.get(0), caps.get(1)) else {
            continue;
        };
        let hook = if name.as_str() == "has_permission" {
            "has_permission"
        } else {
            "permission_query_conditions"
        };
        let rest = &clean[whole.end()..];
        let Some(brace) = rest.find('{') else {
            continue;
        };
        // Anything before the brace that is not whitespace or a `**` spread means the dict is
        // built somewhere this rule does not read: not judged.
        if !rest[..brace]
            .trim_start_matches(|ch: char| ch == '*' || ch.is_whitespace())
            .is_empty()
        {
            continue;
        }
        let Some((_, end)) = super::super::balanced_at(rest, brace, b'{', b'}') else {
            continue;
        };
        let Some(block) = rest.get(brace..end) else {
            continue;
        };
        for q in quoted.captures_iter(block) {
            let Some(lit) = q.get(1).or_else(|| q.get(2)) else {
                continue;
            };
            let path = lit.as_str().trim();
            // A dotted literal is the function path; the DocType keys are not dotted.
            if path.contains('.') && !out.iter().any(|(h, p)| *h == hook && p.as_str() == path) {
                out.push((hook, path.to_string()));
            }
        }
    }
    out
}

/// `(path relative to the package, text)` of a dotted hook path, or `None` when this tree does not
/// carry the module: then the function lives in another app and is not judged.
fn resolve(c: &Ctx, dotted: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = dotted.split('.').filter(|s| !s.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }
    let func = parts[parts.len() - 1];
    let module = parts[..parts.len() - 1].join(".");
    let module = module
        .strip_prefix(&format!("{}.", c.app))
        .unwrap_or(&module)
        .to_string();
    let rel_path = if module.is_empty() {
        format!("{func}.py")
    } else {
        format!("{}.py", module.replace('.', "/"))
    };
    let path = c.pkg.join(&rel_path);
    if !c.files.iter().any(|p| p == &path) {
        return None;
    }
    Some((rel_path, super::super::read(&path)))
}

/// Line range of the module-level `def func(`, end exclusive.
fn top_level(lines: &[&str], func: &str) -> Option<(usize, usize)> {
    let head = format!("def {func}(");
    let start = lines
        .iter()
        .position(|l| indent(l) == 0 && l.trim_start().starts_with(head.as_str()))?;
    let end = functions(lines)
        .into_iter()
        .find(|(s, _)| *s == start)
        .map(|(_, e)| e)
        .unwrap_or(lines.len());
    Some((start, end))
}

/// The last statement of the body at the function's own indentation. A closing bracket of a
/// multi-line call or literal ends the previous statement; it does not start one.
fn last_statement<'a>(body: &[&'a str], own: usize) -> Option<&'a str> {
    body.iter()
        .rev()
        .copied()
        .find(|l| indent(l) == own && !l.trim_start().starts_with([')', ']', '}']))
}

fn rule(c: &Ctx) -> Vec<Violation> {
    let (Ok(bare), Ok(none)) = (
        Regex::new(r"^[ \t]*return[ \t]*(?:#.*)?$"),
        Regex::new(r"^[ \t]*return[ \t]+None[ \t]*(?:#.*)?$"),
    ) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (hook, dotted) in registered(c) {
        let Some((rel_path, text)) = resolve(c, &dotted) else {
            continue;
        };
        let func = dotted.rsplit('.').next().unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        let Some((start, end)) = top_level(&lines, func) else {
            continue;
        };
        let body: Vec<&str> = lines[start + 1..end]
            .iter()
            .copied()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#')
            })
            .collect();
        let mut why: Vec<&str> = Vec::new();
        if body.iter().any(|l| bare.is_match(l)) {
            why.push("a bare `return`");
        }
        if hook == "has_permission" && body.iter().any(|l| none.is_match(l)) {
            why.push("`return None`");
        }
        // Falling off the end: the last statement at the function's own indentation has to decide.
        let own = body.first().map_or(0, |l| indent(l));
        let decides = last_statement(&body, own).is_some_and(|l| {
            let t = l.trim_start();
            t.starts_with("return") || t.starts_with("raise")
        });
        if !decides {
            why.push("an end that returns nothing");
        }
        if why.is_empty() {
            continue;
        }
        let reading = if hook == "has_permission" {
            "a denial of every record (frappe/permissions.py:497)"
        } else {
            "no restriction at all (frappe/model/db_query.py:1185)"
        };
        out.push(hit(
            &ITEM,
            &rel_path,
            start + 1,
            lines[start],
            format!(
                "`{dotted}` is registered in hooks.py under `{hook}` and has {}: an exit that names no value reads as {reading}.",
                why.join(" and ")
            ),
        ));
    }
    out
}

fn self_test() -> bool {
    const SIGNATURE: &str = "def file_has_permission(doc, ptype=None, user=None):\n";
    const HOOKS: &str = "app_name = \"app\"\nhas_permission = {\n\t\"File\": \"app.access.file_has_permission\",\n}\n";
    const QUERY_HOOKS: &str = "app_name = \"app\"\npermission_query_conditions = {\n\t**{dt: \"app.access.note_conditions\" for dt in (\"Note\", \"Deal\")},\n}\n";
    let falls_off = format!("{SIGNATURE}\tif doc.is_private:\n\t\treturn doc.owner == user\n");
    let explicit =
        format!("{SIGNATURE}\tif doc.is_private:\n\t\treturn doc.owner == user\n\treturn True\n");
    let bare = format!("{SIGNATURE}\tif not user:\n\t\treturn\n\treturn True\n");
    let none = format!("{SIGNATURE}\tif doc.is_private:\n\t\treturn None\n\treturn True\n");
    let raises = format!(
        "{SIGNATURE}\tif doc.is_private:\n\t\treturn doc.owner == user\n\traise frappe.PermissionError\n"
    );
    // The closing bracket of a multi-line return ends a statement; it is not the last statement.
    let wrapped = format!(
        "{SIGNATURE}\tif doc.is_private:\n\t\treturn doc.owner == user\n\treturn (\n\t\tdoc.owner == user\n\t)\n"
    );
    let admin_none = "def note_conditions(user, doctype=None):\n\tif user == \"Administrator\":\n\t\treturn None\n\treturn \"`tabNote`.owner = %(user)s\"\n";
    let run =
        |hooks: &str, py: &str| count(&ITEM, &[("app/hooks.py", hooks), ("app/access.py", py)]);
    run(HOOKS, &falls_off) == Some(1)
        && run(HOOKS, &bare) == Some(1)
        && run(HOOKS, &none) == Some(1)
        && run(HOOKS, &explicit) == Some(0)
        && run(HOOKS, &raises) == Some(0)
        && run(HOOKS, &wrapped) == Some(0)
        && run(QUERY_HOOKS, admin_none) == Some(0)
        && run("app_name = \"app\"\n", &falls_off) == Some(0)
        && run(
            HOOKS,
            "def unrelated(doc, ptype=None, user=None):\n\treturn True\n",
        ) == Some(0)
}
