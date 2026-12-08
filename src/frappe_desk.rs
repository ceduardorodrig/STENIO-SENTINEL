//! Desk, UI and i18n rules of scope `frappe`, one file per rule in `src/frappe_desk/`.
//!
//! The module is a child of `frappe` so a rule reads the same parsed context as the core rules.
//! A rule is one `Item`: its `--explain` entry (id, name and severity live there, once), the
//! check, and its mutation proof for `--self-test`.

use super::*;
use crate::explain::RuleExplanation;

#[path = "frappe_desk/calendar_map.rs"]
mod calendar_map;
#[path = "frappe_desk/css_token_resolution.rs"]
mod css_token_resolution;
#[path = "frappe_desk/desk_field_real.rs"]
mod desk_field_real;
#[path = "frappe_desk/desk_object_graph.rs"]
mod desk_object_graph;
#[path = "frappe_desk/fieldname_shadow.rs"]
mod fieldname_shadow;
#[path = "frappe_desk/fix.rs"]
pub(crate) mod fix;
#[path = "frappe_desk/hooks_assets.rs"]
mod hooks_assets;
#[path = "frappe_desk/include_target.rs"]
mod include_target;
#[path = "frappe_desk/js_registered.rs"]
mod js_registered;
#[path = "frappe_desk/list_filter_fields.rs"]
mod list_filter_fields;
#[path = "frappe_desk/po_resolves.rs"]
mod po_resolves;
#[path = "frappe_desk/print_css.rs"]
mod print_css;
#[path = "frappe_desk/print_grid.rs"]
mod print_grid;
#[path = "frappe_desk/print_var.rs"]
mod print_var;
#[path = "frappe_desk/report_chart.rs"]
mod report_chart;
#[path = "frappe_desk/reqd_messages.rs"]
mod reqd_messages;
#[path = "frappe_desk/single_count.rs"]
mod single_count;
#[path = "frappe_desk/support.rs"]
mod support;
pub(crate) use support::standard_column;
#[path = "frappe_desk/table_section.rs"]
mod table_section;
#[path = "frappe_desk/template_literals.rs"]
mod template_literals;
#[path = "frappe_desk/untranslated.rs"]
mod untranslated;
#[path = "frappe_desk/version_endpoint.rs"]
mod version_endpoint;

pub(super) struct Item {
    explain: &'static RuleExplanation,
    run: fn(&Ctx) -> Vec<Violation>,
    cases: fn() -> Vec<(String, bool)>,
}

const ITEMS: &[Item] = &[
    Item {
        explain: &desk_object_graph::EXPLAIN,
        run: desk_object_graph::run,
        cases: desk_object_graph::cases,
    },
    Item {
        explain: &css_token_resolution::EXPLAIN,
        run: css_token_resolution::run,
        cases: css_token_resolution::cases,
    },
    Item {
        explain: &po_resolves::EXPLAIN,
        run: po_resolves::run,
        cases: po_resolves::cases,
    },
    Item {
        explain: &reqd_messages::EXPLAIN,
        run: reqd_messages::run,
        cases: reqd_messages::cases,
    },
    Item {
        explain: &fieldname_shadow::EXPLAIN,
        run: fieldname_shadow::run,
        cases: fieldname_shadow::cases,
    },
    Item {
        explain: &table_section::EXPLAIN,
        run: table_section::run,
        cases: table_section::cases,
    },
    Item {
        explain: &desk_field_real::EXPLAIN,
        run: desk_field_real::run,
        cases: desk_field_real::cases,
    },
    Item {
        explain: &list_filter_fields::EXPLAIN,
        run: list_filter_fields::run,
        cases: list_filter_fields::cases,
    },
    Item {
        explain: &report_chart::EXPLAIN,
        run: report_chart::run,
        cases: report_chart::cases,
    },
    Item {
        explain: &single_count::EXPLAIN,
        run: single_count::run,
        cases: single_count::cases,
    },
    Item {
        explain: &calendar_map::EXPLAIN,
        run: calendar_map::run,
        cases: calendar_map::cases,
    },
    Item {
        explain: &include_target::EXPLAIN,
        run: include_target::run,
        cases: include_target::cases,
    },
    Item {
        explain: &js_registered::EXPLAIN,
        run: js_registered::run,
        cases: js_registered::cases,
    },
    Item {
        explain: &version_endpoint::EXPLAIN,
        run: version_endpoint::run,
        cases: version_endpoint::cases,
    },
    Item {
        explain: &print_grid::EXPLAIN,
        run: print_grid::run,
        cases: print_grid::cases,
    },
    Item {
        explain: &print_var::EXPLAIN,
        run: print_var::run,
        cases: print_var::cases,
    },
    Item {
        explain: &template_literals::EXPLAIN,
        run: template_literals::run,
        cases: template_literals::cases,
    },
    Item {
        explain: &untranslated::EXPLAIN,
        run: untranslated::run,
        cases: untranslated::cases,
    },
];

fn severity(e: &RuleExplanation) -> Severity {
    if e.severity == "ERROR" {
        Severity::Error
    } else {
        Severity::Warning
    }
}

/// `(id, name, severity)` of every rule here, appended to the core table for `--list`.
pub(super) fn rule_table() -> impl Iterator<Item = (&'static str, &'static str, Severity)> {
    ITEMS
        .iter()
        .map(|i| (i.explain.id, i.explain.name, severity(i.explain)))
}

pub(crate) fn explanations() -> impl Iterator<Item = &'static RuleExplanation> {
    ITEMS.iter().map(|i| i.explain)
}

pub(super) fn audit(c: &Ctx) -> Vec<Violation> {
    ITEMS.iter().flat_map(|i| (i.run)(c)).collect()
}

pub(super) fn self_test_cases() -> Vec<(String, bool)> {
    ITEMS
        .iter()
        .flat_map(|i| (i.cases)())
        .chain(fix::cases())
        .collect()
}
