//! FRAPPE-SETTINGS-DRIFT (GB-099): a setting the app reads must be declared by the tree that
//! reads it — the Single's DocType JSON, a site config of the tree, or the app's own baseline.

use super::*;
use regex::Regex;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// `frappe.conf` attributes that are methods, not setting keys.
const CONF_METHODS: [&str; 11] = [
    "get",
    "update",
    "keys",
    "values",
    "items",
    "copy",
    "clear",
    "setdefault",
    "pop",
    "extend",
    "update_site_config",
];

pub(super) static ITEM: Item = Item {
    severity: Severity::Error,
    rule,
    self_test,
    explain: RuleExplanation {
        id: "FRAPPE-SETTINGS-DRIFT",
        name: "Setting Read That No Declaration Backs",
        severity: "ERROR",
        tag: "frappe",
        summary: "Three drifts of one class. A `frappe.db.get_single_value(\"D\", \"f\")` naming a Single of this app must name a field of `D`'s DocType JSON. A `frappe.conf` read must name a key declared by a site config of the tree (sites/common_site_config.json, sites/site_config.json, site_config.json) or written by the app itself (`conf[...] =`, `update_site_config`); when the tree declares no conf surface at all, conf reads are not judged. A settings baseline (`SYSTEM_SETTINGS`/`SITE_SETTINGS`/`DEFAULT_SETTINGS`) sets at most a literal empty string: the framework reads empty as unset.",
        rationale: "GB-099: 2026-11-05, security_baseline.SYSTEM_SETTINGS declared keys the installed framework no longer had (allow_error_snapshot_on_email_send_failure is absent from 16.55.1) and left allowed_file_extensions NULL, which means every extension is accepted; both surfaced only when a human compared the live tabSingles.",
        bad_example: "frappe.db.get_single_value(\"Settings\", \"preview_title\")  # no such field\nSYSTEM_SETTINGS = {\"allowed_file_extensions\": \"\"}",
        good_example: "frappe.db.get_single_value(\"Settings\", \"article_title\")\nSYSTEM_SETTINGS = {\"allowed_file_extensions\": \"PDF\\nPNG\"}",
        remediation: "Read a field the DocType declares, declare the conf key in the site config or write it in the hook, and give an empty baseline entry the list it is supposed to hold.",
    },
};

/// Site config files of the tree that a conf read can legitimately come from.
fn site_configs(root: &Path) -> Vec<PathBuf> {
    let fixed = [
        "sites/common_site_config.json",
        "sites/site_config.json",
        "site_config.json",
        "config/site_config.json",
    ];
    let mut out: Vec<PathBuf> = fixed
        .iter()
        .map(|p| root.join(p))
        .filter(|p| p.is_file())
        .collect();
    if let Ok(entries) = std::fs::read_dir(root.join("sites")) {
        let mut more: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "json"))
            .collect();
        more.sort();
        out.extend(more);
    }
    out.sort();
    out.dedup();
    out
}

fn line_at(text: &str, at: usize) -> usize {
    text[..at].matches('\n').count() + 1
}

/// Keys the tree declares for `frappe.conf`: the site config files plus the writes the app performs
/// in its hooks/install. `None` when the tree declares no conf surface, so the rule does not judge.
fn declared_conf(c: &Ctx) -> Option<BTreeSet<String>> {
    let (Ok(write_index), Ok(write_update)) = (
        Regex::new(r#"conf\s*\[\s*["']([A-Za-z0-9_]+)["']\s*\]\s*="#),
        Regex::new(r#"update_site_config\(\s*["']([A-Za-z0-9_]+)["']"#),
    ) else {
        return None;
    };
    let mut keys: BTreeSet<String> = BTreeSet::new();
    let mut surface = false;
    for path in site_configs(&c.root) {
        surface = true;
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&super::super::read(&path)) {
            for key in v.as_object().into_iter().flat_map(|m| m.keys()) {
                keys.insert(key.clone());
            }
        }
    }
    for path in super::super::production_py(c) {
        let text = super::super::read(path);
        for caps in write_index.captures_iter(&text) {
            surface = true;
            keys.insert(caps[1].to_string());
        }
        for caps in write_update.captures_iter(&text) {
            surface = true;
            keys.insert(caps[1].to_string());
        }
    }
    surface.then_some(keys)
}

/// One finding whose match starts at byte `at` of `text`, anchored on that line.
fn report(
    out: &mut Vec<Violation>,
    file: &str,
    text: &str,
    at: usize,
    found: &str,
    message: String,
) {
    out.push(hit(&ITEM, file, line_at(text, at), found, message));
}

fn rule(c: &Ctx) -> Vec<Violation> {
    let (Ok(single), Ok(conf_get), Ok(conf_index), Ok(conf_attr), Ok(empty_entry), Ok(baseline)) = (
        Regex::new(r#"get_single_value\(\s*["']([^"']+)["']\s*,\s*["']([^"']+)["']"#),
        Regex::new(r#"frappe\.conf\.get\(\s*["']([A-Za-z0-9_]+)["']"#),
        Regex::new(r#"frappe\.conf\s*\[\s*["']([A-Za-z0-9_]+)["']\s*\]"#),
        Regex::new(r#"frappe\.conf\.([a-z][a-z0-9_]*)"#),
        Regex::new(
            r#"(?m)^[ \t]*"([A-Za-z0-9_]+)"[ \t]*:[ \t]*(?:"[ \t]*"|'[ \t]*')[ \t]*,?[ \t]*(?:#.*)?$"#,
        ),
        Regex::new(r#"(?m)^(SYSTEM_SETTINGS|SITE_SETTINGS|DEFAULT_SETTINGS)\s*=\s*\{"#),
    ) else {
        return Vec::new();
    };
    let conf_keys = declared_conf(c);
    let mut out = Vec::new();
    for path in super::super::production_py(c) {
        let text = super::super::read(path);
        let file = rel(&c.root, path);
        for caps in single.captures_iter(&text) {
            let Some(found) = caps.get(0) else { continue };
            let (doctype, field) = (&caps[1], &caps[2]);
            let Some(d) = c
                .doctypes
                .iter()
                .find(|d| d.is_single && d.name.eq_ignore_ascii_case(doctype))
            else {
                continue;
            };
            if crate::frappe::desk::standard_column(&field)
                || d.fields.iter().any(|f| f.fieldname == *field)
            {
                continue;
            }
            let said = format!(
                "`{doctype}` is a Single of this app and declares no field `{field}`: the read returns nothing (removed or renamed by an upgrade)."
            );
            report(&mut out, &file, &text, found.start(), found.as_str(), said);
        }
        if let Some(declared) = &conf_keys {
            for (re, group) in [(&conf_get, 1), (&conf_index, 1), (&conf_attr, 1)] {
                for caps in re.captures_iter(&text) {
                    let Some(found) = caps.get(0) else { continue };
                    let Some(key) = caps.get(group) else { continue };
                    if CONF_METHODS.contains(&key.as_str()) {
                        continue;
                    }
                    if declared.contains(key.as_str()) {
                        continue;
                    }
                    let said = format!(
                        "reads `frappe.conf` key `{}` that no site config of the tree declares and the app never writes: the value is unset on every site (GB-099).",
                        key.as_str()
                    );
                    report(&mut out, &file, &text, found.start(), found.as_str(), said);
                }
            }
        }
        let Some(head) = baseline.find(&text) else {
            continue;
        };
        let body = &text[head.end()..];
        let end = body.find("\n}").unwrap_or(body.len());
        for caps in empty_entry.captures_iter(&body[..end]) {
            let Some(found) = caps.get(0) else { continue };
            out.push(hit(
                &ITEM,
                &file,
                line_at(&text, head.end() + found.start()),
                found.as_str(),
                format!(
                    "the baseline sets `{}` to an empty string: the framework reads empty as unset (for allowed_file_extensions, every extension is accepted).",
                    &caps[1]
                ),
            ));
        }
    }
    out
}

fn self_test() -> bool {
    const SETTINGS: &str = r#"{"doctype":"DocType","name":"Settings","issingle":1,"fields":[{"fieldname":"article_title","fieldtype":"Data"}],"permissions":[]}"#;
    let dt = ("app/m/doctype/settings/settings.json", SETTINGS);
    let good_read =
        "def title():\n\treturn frappe.db.get_single_value(\"Settings\", \"article_title\")\n";
    let gone_read =
        "def title():\n\treturn frappe.db.get_single_value(\"Settings\", \"preview_title\")\n";
    let cfg = (
        "sites/common_site_config.json",
        "{\"mail_footer\": \"Miracena\"}",
    );
    let conf_ok = "def footer():\n\treturn frappe.conf.get(\"mail_footer\")\n";
    let conf_gone = "def footer():\n\treturn frappe.conf.get(\"newsletter_sender\")\n";
    let empty = "SYSTEM_SETTINGS = {\n\t\"allowed_file_extensions\": \"\",\n}\n";
    let filled = "SYSTEM_SETTINGS = {\n\t\"allowed_file_extensions\": \"PDF\\nPNG\",\n}\n";
    let n = |files: &[(&str, &str)]| probe(&ITEM, &FrappeConfig::default(), files).map(|v| v.len());
    n(&[dt, ("app/api.py", good_read), cfg]) == Some(0)
        && n(&[dt, ("app/api.py", gone_read), cfg]) == Some(1)
        && n(&[("app/api.py", conf_ok), cfg]) == Some(0)
        && n(&[("app/api.py", conf_gone), cfg]) == Some(1)
        && n(&[("app/api.py", conf_gone)]) == Some(0)
        && n(&[("app/security_baseline.py", empty)]) == Some(1)
        && n(&[("app/security_baseline.py", filled)]) == Some(0)
}
