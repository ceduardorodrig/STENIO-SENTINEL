//! `stenio frappe-cabal`: does every active cabal carry the function it exists for, and enough
//! people to carry it? (GB-219, Miracena)
//!
//! The numbers are not in the engine. They live in the governance document
//! (`clients/miracena/plataforma/acesso-por-funcao.md`, section `## Cabal requirements`): a table
//! of functions with the minimum active members each one needs, and a table of cabals with the
//! function each one must carry. Change the document, and the audit follows; the engine only knows
//! how to read the two tables.
//!
//! The records come from a read-only snapshot of the site: `--records <file|->` takes the Cabal
//! documents with their child rows inside, which is the shape Frappe itself returns
//! (`doc.as_dict()` in the Child / Table DocType page of docs.frappe.io, and `/api/resource/Cabal`
//! in the REST API page). A top-level array, `{"cabals": [...]}` and `{"data": [...]}` (the REST
//! list envelope) are all accepted.
//!
//! Read-only: it opens no connection, writes nothing, and its only output is the verdict.

use chrono::NaiveDate;
use clap::Parser;
use serde_json::Value;
use std::path::PathBuf;

/// Fewer active members than the document asks for.
pub const RULE_MIN_MEMBERS: &str = "MIRACENA-CABAL-SENSITIVE-MIN-MEMBERS";
/// The cabal does not carry the function the document gives it.
pub const RULE_MISSING_FUNCTION: &str = "MIRACENA-CABAL-MISSING-FUNCTION";

/// Heading that starts the machine-read section of the governance document.
const DEFAULT_ANCHOR: &str = "## Cabal requirements";
/// Section of the vault that states the minimums, relative to the vault root.
const POLICY_REL: &str = "clients/miracena/plataforma/acesso-por-funcao.md";
/// Environment variable that points at another copy of the document (CI, another checkout).
const POLICY_ENV: &str = "STENIO_CABAL_POLICY";

#[derive(Parser, Debug)]
#[command(
    name = "stenio frappe-cabal",
    about = "Audit the minimum members and the required function of every active cabal, from a read-only snapshot"
)]
struct Args {
    #[arg(
        long,
        value_name = "FILE",
        help = "Cabal snapshot: a JSON file, or - to read stdin"
    )]
    records: String,
    #[arg(
        long,
        value_name = "FILE",
        help = "Governance document that states the minimums (default: STENIO_CABAL_POLICY, else the vault copy)"
    )]
    policy: Option<PathBuf>,
    #[arg(
        long,
        value_name = "YYYY-MM-DD",
        help = "Day the audit looks at (default: today)"
    )]
    as_of: Option<String>,
    #[arg(
        long,
        value_name = "HEADING",
        default_value = DEFAULT_ANCHOR,
        help = "Heading of the section that holds the two tables"
    )]
    section: String,
    #[arg(long, help = "One JSON object instead of text lines")]
    json: bool,
}

/// One markdown table row: `| Function | 2 |` -> ["Function", "2"].
fn cells(line: &str) -> Vec<String> {
    line.trim()
        .trim_start_matches('|')
        .trim_end_matches('|')
        .split('|')
        .map(|c| c.trim().trim_matches(['`', '*', '_', ' ']).to_string())
        .collect()
}

/// A separator row (`|---|---|`), which carries no data.
fn is_separator(row: &[String]) -> bool {
    !row.is_empty()
        && row
            .iter()
            .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':'))
}

/// The requirements the governance document states.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Function -> minimum active members. Order kept as written.
    pub minimums: Vec<(String, usize)>,
    /// Cabal -> the function it must carry.
    pub required: Vec<(String, String)>,
}

impl Policy {
    /// Minimum active members for a function, when the document states one.
    pub fn minimum(&self, function: &str) -> Option<usize> {
        self.minimums
            .iter()
            .find(|(name, _)| name == function)
            .map(|(_, min)| *min)
    }

    /// The function the document gives a cabal, matched by name or by title.
    pub fn required_function(&self, cabal: &Cabal) -> Option<&str> {
        self.required
            .iter()
            .find(|(name, _)| *name == cabal.name || *name == cabal.title)
            .map(|(_, function)| function.as_str())
    }
}

/// Reads the two tables under `anchor`. The first table whose header names a minimum is the
/// function table; the first table whose header names a function and no minimum is the cabal
/// table. A section without either is an error: a silent empty policy would pass everything.
pub fn parse_policy(doc: &str, anchor: &str) -> Result<Policy, String> {
    let mut inside = false;
    let mut table_rows: Vec<Vec<String>> = Vec::new();
    let mut tables: Vec<Vec<Vec<String>>> = Vec::new();

    for line in doc.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with(anchor) {
            inside = true;
            continue;
        }
        if !inside {
            continue;
        }
        if trimmed.starts_with('#') {
            // A heading at any level ends the section.
            if !table_rows.is_empty() {
                tables.push(std::mem::take(&mut table_rows));
            }
            break;
        }
        if trimmed.starts_with('|') {
            table_rows.push(cells(trimmed));
        } else if !table_rows.is_empty() {
            tables.push(std::mem::take(&mut table_rows));
        }
    }
    if !table_rows.is_empty() {
        tables.push(table_rows);
    }
    if tables.is_empty() {
        return Err(format!(
            "no markdown table under `{anchor}`: the section must state the minimums"
        ));
    }

    let mut policy = Policy::default();
    for table in tables {
        let Some(header) = table.first() else {
            continue;
        };
        let head: Vec<String> = header.iter().map(|c| c.to_lowercase()).collect();
        let is_minimum = head.iter().any(|c| c.contains("minimum"));
        let is_required = !is_minimum && head.iter().any(|c| c.contains("function"));
        for row in table.iter().skip(1) {
            if is_separator(row) || row.len() < 2 {
                continue;
            }
            if is_minimum {
                if let Ok(min) = row[row.len() - 1].parse::<usize>()
                    && !row[0].is_empty()
                {
                    policy.minimums.push((row[0].clone(), min));
                }
            } else if is_required {
                policy.required.push((row[0].clone(), row[1].clone()));
            }
        }
    }
    if policy.minimums.is_empty() {
        return Err(format!(
            "the tables under `{anchor}` state no minimum: without a number there is nothing to audit"
        ));
    }
    Ok(policy)
}

/// Child row of `Cabal Member`: the person and the period they were in the cabal.
#[derive(Debug, Clone, Default)]
pub struct Member {
    pub member: String,
    pub from: Option<NaiveDate>,
    pub to: Option<NaiveDate>,
}

/// One Cabal document, as the snapshot carries it.
#[derive(Debug, Clone, Default)]
pub struct Cabal {
    pub name: String,
    pub title: String,
    pub status: String,
    pub start: Option<NaiveDate>,
    pub dissolve: Option<NaiveDate>,
    pub functions: Vec<String>,
    pub members: Vec<Member>,
}

impl Cabal {
    /// Inside its mandate on `day`: the same test `miracena.functions._in_mandate` applies before
    /// handing a function role out, so the audit and the site agree on which cabals count.
    pub fn in_mandate(&self, day: NaiveDate) -> bool {
        if self.status == "Dissolved" {
            return false;
        }
        if self.start.is_some_and(|d| d > day) {
            return false;
        }
        !self.dissolve.is_some_and(|d| d < day)
    }

    /// People in the cabal on `day`, counted once (a duplicated row is one person).
    pub fn active_members(&self, day: NaiveDate) -> usize {
        let mut names: Vec<&str> = self
            .members
            .iter()
            .filter(|m| m.from.is_none_or(|d| d <= day))
            .filter(|m| m.to.is_none_or(|d| d > day))
            .map(|m| m.member.as_str())
            .filter(|m| !m.is_empty())
            .collect();
        names.sort_unstable();
        names.dedup();
        names.len()
    }
}

/// A date field as Frappe writes it: `2026-11-02` or `2026-11-02 00:00:00`.
fn day_of(value: Option<&Value>) -> Option<NaiveDate> {
    let text = value?.as_str()?.trim();
    let head: String = text.chars().take(10).collect();
    NaiveDate::parse_from_str(&head, "%Y-%m-%d").ok()
}

fn text_of(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn child_rows(value: Option<&Value>) -> Vec<&Value> {
    value
        .and_then(Value::as_array)
        .map(|rows| rows.iter().collect())
        .unwrap_or_default()
}

fn cabal_from(row: &Value) -> Cabal {
    let name = ["name", "id"]
        .iter()
        .map(|k| text_of(row.get(*k)))
        .find(|s| !s.is_empty())
        .unwrap_or_default();
    let title = ["cabal_name", "title"]
        .iter()
        .map(|k| text_of(row.get(*k)))
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| name.clone());
    let status = ["status"]
        .iter()
        .map(|k| text_of(row.get(*k)))
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| "Active".to_string());
    let functions = child_rows(row.get("functions"))
        .into_iter()
        .map(|f| match f {
            Value::String(s) => s.trim().to_string(),
            other => text_of(other.get("function")),
        })
        .filter(|f| !f.is_empty())
        .collect();
    let members = child_rows(row.get("members"))
        .into_iter()
        .map(|m| Member {
            member: ["member", "member_name", "name"]
                .iter()
                .map(|k| text_of(m.get(*k)))
                .find(|s| !s.is_empty())
                .unwrap_or_default(),
            from: day_of(m.get("from_date")),
            to: day_of(m.get("to_date")),
        })
        .collect();
    Cabal {
        name,
        title,
        status,
        start: day_of(row.get("start_date")),
        dissolve: day_of(row.get("dissolve_date")).or_else(|| day_of(row.get("dissolution_date"))),
        functions,
        members,
    }
}

/// The snapshot: a top-level array, `{"cabals": [...]}` or the REST list envelope `{"data": [...]}`.
pub fn parse_records(text: &str) -> Result<Vec<Cabal>, String> {
    let value: Value =
        serde_json::from_str(text).map_err(|e| format!("snapshot is not JSON: {e}"))?;
    let rows = match &value {
        Value::Array(rows) => rows.iter().collect::<Vec<_>>(),
        Value::Object(map) => ["cabals", "data"]
            .iter()
            .find_map(|k| map.get(*k).and_then(Value::as_array))
            .map(|rows| rows.iter().collect())
            .ok_or_else(|| {
                "snapshot has no `cabals` or `data` array (and is not an array)".to_string()
            })?,
        _ => return Err("snapshot must be a JSON array or object".to_string()),
    };
    Ok(rows.iter().map(|row| cabal_from(row)).collect())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule: &'static str,
    pub cabal: String,
    pub message: String,
}

/// The verdict: every active cabal inside its mandate carries the function the document gives it
/// and at least the number of active people the document asks for.
pub fn audit(policy: &Policy, cabals: &[Cabal], day: NaiveDate) -> Vec<Finding> {
    let mut out = Vec::new();
    for cabal in cabals {
        if !cabal.in_mandate(day) {
            continue;
        }
        let members = cabal.active_members(day);
        if let Some(required) = policy.required_function(cabal)
            && !cabal.functions.iter().any(|f| f.as_str() == required)
        {
            out.push(Finding {
                rule: RULE_MISSING_FUNCTION,
                cabal: cabal.title.clone(),
                message: format!(
                    "cabal \"{}\" ({}, {}) carries no `{}`; the document gives it that function",
                    cabal.title, cabal.name, cabal.status, required
                ),
            });
        }
        for function in &cabal.functions {
            let Some(min) = policy.minimum(function) else {
                continue;
            };
            if members < min {
                out.push(Finding {
                    rule: RULE_MIN_MEMBERS,
                    cabal: cabal.title.clone(),
                    message: format!(
                        "cabal \"{}\" ({}) carries `{}` with {} active member(s); the document requires {}",
                        cabal.title, cabal.name, function, members, min
                    ),
                });
            }
        }
    }
    out
}

fn policy_path(args: &Args) -> Result<PathBuf, String> {
    if let Some(path) = &args.policy {
        return Ok(path.clone());
    }
    if let Some(path) = std::env::var_os(POLICY_ENV) {
        return Ok(PathBuf::from(path));
    }
    crate::opportunity::vault_root(None)
        .map(|root| root.join(POLICY_REL))
        .map_err(|e| crate::hub::guard::failure_text(&e))
}

fn read_source(records: &str) -> Result<String, String> {
    if records == "-" {
        use std::io::Read;
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(|e| format!("cannot read stdin: {e}"))?;
        return Ok(text);
    }
    std::fs::read_to_string(records).map_err(|e| format!("cannot read {records}: {e}"))
}

fn parse_day(given: Option<&str>) -> Result<NaiveDate, String> {
    match given {
        Some(text) => NaiveDate::parse_from_str(text.trim(), "%Y-%m-%d")
            .map_err(|_| format!("`{text}` is not a YYYY-MM-DD date")),
        None => Ok(chrono::Local::now().date_naive()),
    }
}

pub fn run_cli(argv: &[String]) -> i32 {
    let args = match Args::try_parse_from(argv) {
        Ok(a) => a,
        Err(e) => return crate::util::usage_exit(&e),
    };
    let day = match parse_day(args.as_of.as_deref()) {
        Ok(d) => d,
        Err(e) => {
            println!("ERROR {e}");
            return 2;
        }
    };
    let path = match policy_path(&args) {
        Ok(p) => p,
        Err(e) => {
            println!("ERROR {e}");
            return 2;
        }
    };
    let doc = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            println!(
                "ERROR cannot read the governance document {}: {e}\n  Point --policy at it (or set {POLICY_ENV}); without it there is no number to audit against.",
                path.display()
            );
            return 2;
        }
    };
    let policy = match parse_policy(&doc, &args.section) {
        Ok(p) => p,
        Err(e) => {
            println!("ERROR {}: {e}", path.display());
            return 2;
        }
    };
    let text = match read_source(&args.records) {
        Ok(t) => t,
        Err(e) => {
            println!("ERROR {e}");
            return 2;
        }
    };
    let cabals = match parse_records(&text) {
        Ok(c) => c,
        Err(e) => {
            println!("ERROR {e}");
            return 2;
        }
    };
    let findings = audit(&policy, &cabals, day);
    let errors = findings.len();
    if args.json {
        let rows: Vec<Value> = findings
            .iter()
            .map(|f| {
                serde_json::json!({
                    "rule": f.rule,
                    "severity": "ERROR",
                    "cabal": f.cabal,
                    "message": f.message,
                })
            })
            .collect();
        let out = serde_json::json!({
            "cabals": cabals.len(),
            "as_of": day.to_string(),
            "policy": path.display().to_string(),
            "errors": errors,
            "findings": rows,
        });
        println!("{out}");
    } else {
        for finding in &findings {
            println!("ERROR {} {}", finding.rule, finding.message);
        }
        println!(
            "{} {} cabal(s) checked as of {}, {} ERROR, minimums from {}",
            if errors == 0 { "PASS" } else { "FAIL" },
            cabals.len(),
            day,
            errors,
            path.display()
        );
    }
    i32::from(errors > 0)
}

/// The synthetic cases the engine self-test runs.
pub fn self_test_cases() -> Vec<(String, bool)> {
    let policy = parse_policy(SELF_TEST_POLICY, DEFAULT_ANCHOR);
    let ok = policy.is_ok();
    let policy = policy.unwrap_or_default();
    let cabals = parse_records(SELF_TEST_RECORDS).unwrap_or_default();
    let day = NaiveDate::from_ymd_opt(2026, 12, 4).unwrap_or_default();
    let two = cabals
        .first()
        .map(|one| audit(&policy, std::slice::from_ref(one), day))
        .unwrap_or_default();
    let lone = cabals
        .get(1)
        .map(|one| audit(&policy, std::slice::from_ref(one), day));
    vec![
        (
            "frappe-cabal: the document's two tables are read".into(),
            ok && policy.minimum("Miracena People Steward") == Some(2)
                && policy.required.len() == 1,
        ),
        (
            "frappe-cabal: two members pass, one member fails".into(),
            two.is_empty()
                && lone
                    .as_ref()
                    .is_some_and(|f| f.len() == 1 && f[0].rule == RULE_MIN_MEMBERS),
        ),
    ]
}

const SELF_TEST_POLICY: &str = "\
## Cabal requirements

| Function | Minimum active members |
|---|---|
| Miracena People Steward | 2 |

| Cabal | Function it must carry |
|---|---|
| Pessoas e Pagamentos | Miracena People Steward |

## Next section
";

const SELF_TEST_RECORDS: &str = r#"[
 {"name":"a","cabal_name":"Pessoas e Pagamentos","status":"Active","start_date":"2026-11-02",
  "functions":[{"function":"Miracena People Steward"}],
  "members":[{"member":"ana","from_date":"2026-11-02"},{"member":"bruno","from_date":"2026-11-06"}]},
 {"name":"a","cabal_name":"Pessoas e Pagamentos","status":"Active","start_date":"2026-11-02",
  "functions":[{"function":"Miracena People Steward"}],
  "members":[{"member":"ana","from_date":"2026-11-02"}]}
]"#;

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: &str = "\
# Access by function

## Cabal requirements (read by `stenio frappe-cabal`)

An Active cabal carries the function below and at least the number of people stated.

| Function | Minimum active members |
|---|---|
| Miracena People Steward | 2 |
| Miracena Finance Steward | 2 |
| Miracena Strategy Steward | 1 |

| Cabal | Function it must carry |
|---|---|
| Pessoas e Pagamentos | Miracena People Steward |

## Today
| Ignored | 9 |
";

    fn day(y: i32, m: u32, d: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, d).unwrap_or_default()
    }

    fn cabal(
        name: &str,
        title: &str,
        functions: &[&str],
        members: &[(&str, &str, &str)],
    ) -> String {
        let functions: Vec<String> = functions
            .iter()
            .map(|f| format!("{{\"function\":\"{f}\"}}"))
            .collect();
        let members: Vec<String> = members
            .iter()
            .map(|(m, from, to)| {
                format!("{{\"member\":\"{m}\",\"from_date\":\"{from}\",\"to_date\":\"{to}\"}}")
            })
            .collect();
        format!(
            "{{\"name\":\"{name}\",\"cabal_name\":\"{title}\",\"status\":\"Active\",\"start_date\":\"2026-11-02\",\"dissolve_date\":null,\"functions\":[{}],\"members\":[{}]}}",
            functions.join(","),
            members.join(",")
        )
    }

    fn audit_one(record: &str) -> Vec<Finding> {
        let policy = parse_policy(POLICY, DEFAULT_ANCHOR).expect("policy parses");
        let cabals = parse_records(&format!("[{record}]")).expect("records parse");
        audit(&policy, &cabals, day(2026, 12, 4))
    }

    #[test]
    fn valid_cabal_has_no_findings() {
        let record = cabal(
            "5rtk",
            "Pessoas e Pagamentos",
            &["Miracena People Steward"],
            &[("ana", "2026-11-02", ""), ("bruno", "2026-11-06", "")],
        );
        assert_eq!(audit_one(&record), Vec::new());
    }

    #[test]
    fn one_member_is_exactly_one_error_naming_the_cabal() {
        let record = cabal(
            "5rtk",
            "Pessoas e Pagamentos",
            &["Miracena People Steward"],
            &[("ana", "2026-11-02", "")],
        );
        let findings = audit_one(&record);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, RULE_MIN_MEMBERS);
        assert_eq!(findings[0].cabal, "Pessoas e Pagamentos");
        assert!(findings[0].message.contains("1 active member(s)"));
        assert!(findings[0].message.contains("requires 2"));
    }

    #[test]
    fn a_cabal_without_the_required_function_is_one_error() {
        let record = cabal(
            "5rtk",
            "Pessoas e Pagamentos",
            &["Miracena Strategy Steward"],
            &[("ana", "2026-11-02", ""), ("bruno", "2026-11-06", "")],
        );
        let findings = audit_one(&record);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, RULE_MISSING_FUNCTION);
        assert!(findings[0].message.contains("Miracena People Steward"));
    }

    #[test]
    fn an_empty_cabal_carrying_nothing_is_one_error() {
        let record = cabal("5rtk", "Pessoas e Pagamentos", &[], &[]);
        let findings = audit_one(&record);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, RULE_MISSING_FUNCTION);
    }

    #[test]
    fn the_number_follows_the_document() {
        let strict = POLICY.replace(
            "| Miracena People Steward | 2 |",
            "| Miracena People Steward | 3 |",
        );
        let policy = parse_policy(&strict, DEFAULT_ANCHOR).expect("policy parses");
        assert_eq!(policy.minimum("Miracena People Steward"), Some(3));
        let record = cabal(
            "5rtk",
            "Pessoas e Pagamentos",
            &["Miracena People Steward"],
            &[("ana", "2026-11-02", ""), ("bruno", "2026-11-06", "")],
        );
        let cabals = parse_records(&format!("[{record}]")).expect("records parse");
        let findings = audit(&policy, &cabals, day(2026, 12, 4));
        assert_eq!(findings.len(), 1);
        assert!(findings[0].message.contains("requires 3"));
    }

    #[test]
    fn a_member_who_left_does_not_count_and_duplicates_count_once() {
        let left = cabal(
            "5rtk",
            "Pessoas e Pagamentos",
            &["Miracena People Steward"],
            &[
                ("ana", "2026-11-02", ""),
                ("bruno", "2026-11-02", "2026-11-20"),
            ],
        );
        assert_eq!(audit_one(&left).len(), 1);
        let duplicate = cabal(
            "5rtk",
            "Pessoas e Pagamentos",
            &["Miracena People Steward"],
            &[("ana", "2026-11-02", ""), ("ana", "2026-11-06", "")],
        );
        assert_eq!(audit_one(&duplicate).len(), 1);
    }

    #[test]
    fn a_dissolved_or_future_cabal_is_not_audited() {
        let dissolved = cabal(
            "5rtk",
            "Pessoas e Pagamentos",
            &["Miracena People Steward"],
            &[("ana", "2026-11-02", "")],
        )
        .replace("\"status\":\"Active\"", "\"status\":\"Dissolved\"")
        .replace("\"dissolve_date\":null", "\"dissolve_date\":\"2026-11-20\"");
        assert_eq!(audit_one(&dissolved), Vec::new());
        let future = cabal(
            "5rtk",
            "Pessoas e Pagamentos",
            &["Miracena People Steward"],
            &[("ana", "2026-11-02", "")],
        )
        .replace(
            "\"2026-11-02\",\"dissolve_date\"",
            "\"2026-12-20\",\"dissolve_date\"",
        );
        assert_eq!(audit_one(&future), Vec::new());
    }

    #[test]
    fn a_sensitive_function_needs_two_even_without_a_document_row() {
        let record = cabal(
            "other",
            "Financeiro",
            &["Miracena Finance Steward"],
            &[("ana", "2026-11-02", "")],
        );
        let findings = audit_one(&record);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, RULE_MIN_MEMBERS);
        assert!(findings[0].message.contains("Miracena Finance Steward"));
    }

    #[test]
    fn a_strategy_cabal_of_one_passes() {
        let record = cabal(
            "s",
            "Estratégia",
            &["Miracena Strategy Steward"],
            &[("ana", "2026-11-02", "")],
        );
        assert_eq!(audit_one(&record), Vec::new());
    }

    #[test]
    fn the_rest_list_envelope_and_bare_array_are_both_read() {
        let rows = format!(
            "[{}]",
            cabal(
                "5rtk",
                "Pessoas e Pagamentos",
                &["Miracena People Steward"],
                &[]
            )
        );
        assert_eq!(parse_records(&rows).map(|c| c.len()), Ok(1));
        assert_eq!(
            parse_records(&format!("{{\"data\":{rows}}}")).map(|c| c.len()),
            Ok(1)
        );
        assert_eq!(
            parse_records(&format!("{{\"cabals\":{rows}}}")).map(|c| c.len()),
            Ok(1)
        );
        assert!(parse_records("{\"nope\":1}").is_err());
        assert!(parse_records("not json").is_err());
    }

    #[test]
    fn a_document_without_the_tables_is_an_error_not_an_empty_pass() {
        assert!(parse_policy("# Nothing\n\n| a | b |\n|---|---|\n", DEFAULT_ANCHOR).is_err());
        let only_cabals = "## Cabal requirements\n\n| Cabal | Function |\n|---|---|\n| X | Y |\n";
        assert!(parse_policy(only_cabals, DEFAULT_ANCHOR).is_err());
        let only_numbers =
            "## Cabal requirements\n\n| Function | Minimum |\n|---|---|\n| X | 2 |\n";
        assert_eq!(
            parse_policy(only_numbers, DEFAULT_ANCHOR).map(|p| p.minimum("X")),
            Ok(Some(2))
        );
        assert!(
            parse_policy(
                "## Other\n| Cabal | Function |\n|---|---|\n",
                DEFAULT_ANCHOR
            )
            .is_err()
        );
    }

    #[test]
    fn the_engine_self_test_passes() {
        assert!(self_test_cases().iter().all(|(_, ok)| *ok));
    }
}
