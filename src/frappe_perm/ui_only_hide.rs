//! `FRAPPE-UI-ONLY-HIDE` (GB-039): a field hidden from a role by `depends_on` or
//! `mandatory_depends_on` stays writable through the API while it sits at permlevel 0.

use super::{Case, Rule, Tree, data_field, doctype_file, flag, int_of, str_of, viol};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

pub static RULE: Rule = Rule {
    id: "FRAPPE-UI-ONLY-HIDE",
    name: "Role-Hidden Field Still Writable At Permlevel 0",
    severity: Severity::Error,
    run,
    cases,
    explain: RuleExplanation {
        id: "FRAPPE-UI-ONLY-HIDE",
        name: "Role-Hidden Field Still Writable At Permlevel 0",
        severity: "ERROR",
        tag: "frappe",
        summary: "A field at permlevel 0 whose `depends_on` or `mandatory_depends_on` gates visibility by role through `frappe.user_roles`, while a level-0 permission row still grants write.",
        rationale: "GB-039: `depends_on` runs in the Desk only. A role hidden from the field in the form still writes it through `doc.save()`, a whitelisted endpoint or an import, so the UI is the only enforcement. A permlevel above 0 moves the decision to the permission rows, where the server reads it.",
        bad_example: "{\"fieldname\": \"salary\", \"permlevel\": 0, \"depends_on\": \"eval:frappe.user_roles.includes('Member')\"}\n// permissions: [{\"role\": \"Member\", \"write\": 1}]",
        good_example: "{\"fieldname\": \"salary\", \"permlevel\": 1, \"depends_on\": \"eval:frappe.user_roles.includes('Member')\"}\n// permissions: [{\"role\": \"Member\", \"permlevel\": 1, \"write\": 0}]",
        remediation: "Raise the field to a permlevel whose write rows exclude the hidden roles, or stop hiding it by role and enforce the rule on the server.",
    },
};

fn run(t: &Tree) -> Vec<Violation> {
    let mut out = Vec::new();
    for d in t.docs.iter().filter(|d| !d.is_child()) {
        let writers: Vec<&str> = d
            .perms()
            .iter()
            .filter(|p| int_of(p, "permlevel") == 0 && flag(p, "write"))
            .map(|p| str_of(p, "role"))
            .filter(|r| !r.is_empty())
            .collect();
        if writers.is_empty() {
            continue; // nobody writes the DocType, so no hidden writer exists
        }
        for f in d.fields().iter().filter(|f| data_field(f)) {
            if flag(f, "read_only") || flag(f, "is_virtual") || int_of(f, "permlevel") != 0 {
                continue;
            }
            for key in ["depends_on", "mandatory_depends_on"] {
                if !str_of(f, key).contains("frappe.user_roles") {
                    continue;
                }
                let name = str_of(f, "fieldname");
                let roles = writers.join("`, `");
                out.push(viol(
                    &RULE,
                    &d.rel,
                    d.field_line(name),
                    &format!("{name} {key}"),
                    format!(
                        "`{}.{name}` gates the field by role in `{key}` (`frappe.user_roles`) but stays at permlevel 0, where role(s) `{roles}` write it: the expression runs only in the Desk, so the API still writes the field.",
                        d.name
                    ),
                    "Raise the field to a permlevel whose write rows exclude the roles the expression hides, or enforce the rule on the server.",
                ));
            }
        }
    }
    out
}

fn cases() -> Vec<Case> {
    let case = |label, field: &str, perms: &str, expect| Case {
        label,
        files: vec![doctype_file("Member", "", field, perms)],
        validated: &[],
        expect,
    };
    let writer = r#"{"role":"Member","read":1,"write":1}"#;
    let level_one = r#"{"role":"Member","read":1,"write":1},{"role":"Member","permlevel":1,"read":1,"write":0}"#;
    vec![
        case(
            "depends_on hides a level-0 writer through frappe.user_roles",
            r#"{"fieldname":"salary","fieldtype":"Currency","depends_on":"eval:frappe.user_roles.includes('Member')"}"#,
            writer,
            1,
        ),
        case(
            "mandatory_depends_on hides a level-0 writer through frappe.user_roles.includes",
            r#"{"fieldname":"salary","fieldtype":"Currency","mandatory_depends_on":"eval:frappe.user_roles.includes('Member')"}"#,
            writer,
            1,
        ),
        case(
            "the same field at permlevel 1 is accepted",
            r#"{"fieldname":"salary","fieldtype":"Currency","permlevel":1,"depends_on":"eval:frappe.user_roles.includes('Member')"}"#,
            level_one,
            0,
        ),
        case(
            "a DocType nobody writes is accepted",
            r#"{"fieldname":"salary","fieldtype":"Currency","depends_on":"eval:frappe.user_roles.includes('Member')"}"#,
            r#"{"role":"Manager","read":1}"#,
            0,
        ),
        case(
            "a data expression without frappe.user_roles is accepted",
            r#"{"fieldname":"salary","fieldtype":"Currency","depends_on":"eval:doc.kind=='Salary'"}"#,
            writer,
            0,
        ),
        case(
            "a read-only field is accepted",
            r#"{"fieldname":"salary","fieldtype":"Currency","read_only":1,"depends_on":"eval:frappe.user_roles.includes('Member')"}"#,
            writer,
            0,
        ),
    ]
}
