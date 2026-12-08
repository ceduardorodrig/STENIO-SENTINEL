//! `DOC-TABLE-TOTAL-ARITHMETIC` (GB-679): a Markdown table whose last row declares a total must
//! equal the sum of the column above it.

use std::path::Path;

use super::{Ctx, DocRule, Report, probe, prose_lines, red_green};
use crate::engine::Violation;
use crate::explain::RuleExplanation;
use crate::rule::Severity;

pub static RULE: DocRule = DocRule {
    id: "DOC-TABLE-TOTAL-ARITHMETIC",
    check,
    self_test,
    explain: RuleExplanation {
        id: "DOC-TABLE-TOTAL-ARITHMETIC",
        name: "Declared Table Total Differs From the Column Sum",
        severity: "ERROR",
        tag: "doc",
        summary: "The last row of a Markdown table whose first cell is `Total`, `Total geral`, `Grand total`, `Soma`, `Sum` or `Valor total` is checked: every numeric cell of that row must equal the sum of the numeric cells of the same column in the rows above. `Subtotal`/`Parcial` rows are not summed; a cell that starts with a number and adds only a parenthetical note counts as that number, and a cell carrying a unit or a percent sign is ignored.",
        rationale: "GB-679: the SFB consultation specs (v2.docx.md:150,165) declared 40+70 as 100 and 'Total geral 830' against 840 by modality rule; only a hand recount found it.",
        bad_example: "| Item | Valor |\n| --- | --- |\n| A | 40 |\n| B | 70 |\n| **Total** | **100** |",
        good_example: "| Item | Valor |\n| --- | --- |\n| A | 40 |\n| B | 70 |\n| **Total** | **110** |",
        remediation: "Recompute the total from the rows above (or fix the value of the row that is wrong) before publishing the document.",
    },
};

fn check(ctx: &Ctx, out: &mut Vec<Violation>) {
    for (path, content) in ctx.docs() {
        let lines: Vec<&str> = content.lines().collect();
        let mut prose = vec![false; lines.len()];
        for (idx, _) in prose_lines(&content) {
            if let Some(slot) = prose.get_mut(idx) {
                *slot = true;
            }
        }
        let allowed = |i: usize| prose.get(i).copied().unwrap_or(false);
        let mut i = 0;
        while i + 1 < lines.len() {
            if !allowed(i) || !allowed(i + 1) || !is_row(lines[i]) || !is_separator(lines[i + 1]) {
                i += 1;
                continue;
            }
            let mut end = i + 2;
            while end < lines.len() && allowed(end) && is_row(lines[end]) {
                end += 1;
            }
            judge(&path, &lines, i, end, ctx, out);
            i = end;
        }
    }
}

/// Checks the last row of the table `lines[start..end]` when it declares a total.
fn judge(
    path: &Path,
    lines: &[&str],
    start: usize,
    end: usize,
    ctx: &Ctx,
    out: &mut Vec<Violation>,
) {
    if end < start + 4 {
        return;
    }
    let rows: Vec<(usize, Vec<String>)> = (start..end).map(|k| (k, cells(lines[k]))).collect();
    let Some((total_line, total)) = rows.last() else {
        return;
    };
    if total.first().is_none_or(|cell| !is_total(cell)) {
        return;
    }
    let Some(header) = rows.first().map(|(_, cells)| cells) else {
        return;
    };
    let body = &rows[2..rows.len() - 1];
    let first_line = body.first().map(|(idx, _)| idx + 1).unwrap_or(0);
    let last_line = body.last().map(|(idx, _)| idx + 1).unwrap_or(0);
    let mut report = Report::new(out, &RULE.explain, ctx);
    for (col, declared) in total.iter().enumerate() {
        let Some(declared) = cents(declared) else {
            continue;
        };
        let mut sum = 0i64;
        let mut seen = false;
        let mut overflow = false;
        for (_, cells) in body {
            if cells
                .first()
                .is_some_and(|cell| is_total(cell) || is_subtotal(cell))
            {
                continue;
            }
            let Some(value) = cells.get(col).and_then(|cell| cents(cell)) else {
                continue;
            };
            match sum.checked_add(value) {
                Some(next) => sum = next,
                None => {
                    overflow = true;
                    break;
                }
            }
            seen = true;
        }
        if overflow || !seen || sum == declared {
            continue;
        }
        let name = header
            .get(col)
            .map(|cell| heading(cell))
            .filter(|n| !n.is_empty());
        let name = name.map_or_else(|| format!("column {}", col + 1), |n| format!("'{n}'"));
        let why = format!(
            "{name} sums to {} over lines {first_line}-{last_line} but the total row declares {}",
            amount(sum),
            amount(declared)
        );
        report.at(path, *total_line, lines[*total_line], Severity::Error, why);
    }
}

/// True when the trimmed line carries at least two cells of a Markdown table.
fn is_row(line: &str) -> bool {
    let text = line.trim_start();
    text.starts_with('|') && text.matches('|').count() >= 2
}

/// True for the `| --- | :---: |` line under a header.
fn is_separator(line: &str) -> bool {
    let parsed = cells(line);
    !parsed.is_empty()
        && parsed.iter().all(|cell| {
            let text = cell.trim();
            let text = text.strip_prefix(':').unwrap_or(text);
            let text = text.strip_suffix(':').unwrap_or(text);
            !text.is_empty() && text.chars().all(|c| c == '-')
        })
}

/// The cells of one table line, with `\|` kept inside its cell and the outer pipes dropped.
fn cells(line: &str) -> Vec<String> {
    let text = line.trim();
    let text = text.strip_prefix('|').unwrap_or(text);
    let text = text.strip_suffix('|').unwrap_or(text);
    let mut out = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for c in text.chars() {
        if escaped {
            if c != '|' {
                current.push('\\');
            }
            current.push(c);
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '|' {
            out.push(current.trim().to_string());
            current.clear();
        } else {
            current.push(c);
        }
    }
    if escaped {
        current.push('\\');
    }
    out.push(current.trim().to_string());
    out
}

/// The visible text of a cell, markup removed and spacing collapsed, lowercased for a label.
fn label(cell: &str) -> String {
    cell.chars()
        .filter(|c| !matches!(c, '*' | '_' | '`' | '~'))
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// The visible text of a cell, markup removed, for a column heading.
fn heading(cell: &str) -> String {
    cell.chars()
        .filter(|c| !matches!(c, '*' | '_' | '`' | '~'))
        .collect::<String>()
        .trim()
        .to_string()
}

/// True when `label` is `word` or starts with `word` followed by a space.
fn starts_word(label: &str, word: &str) -> bool {
    label == word
        || label
            .strip_prefix(word)
            .is_some_and(|rest| rest.starts_with(' '))
}

fn is_total(cell: &str) -> bool {
    let base = label(cell);
    let base = base
        .split(|c| c == '(' || c == ':')
        .next()
        .unwrap_or("")
        .trim();
    matches!(
        base,
        "total"
            | "total geral"
            | "total general"
            | "grand total"
            | "total bruto"
            | "total liquido"
            | "total líquido"
            | "valor total"
            | "soma"
            | "sum"
    )
}

fn is_subtotal(cell: &str) -> bool {
    let label = label(cell);
    ["subtotal", "sub-total", "sub total", "parcial", "partial"]
        .iter()
        .any(|word| starts_word(&label, word))
}

/// The amount of a table cell in cents. A cell that starts with a number and adds only a
/// parenthetical note (`3 (SB-010)`, `172 (49%)`) is that number; a cell carrying a unit or a
/// percent sign (`40 un`, `12%`) is not an amount.
fn cents(raw: &str) -> Option<i64> {
    let mut text: String = raw
        .chars()
        .filter(|c| !matches!(c, '*' | '_' | '`' | '~'))
        .collect();
    for token in ["R$", "US$", "EUR", "€", "$"] {
        text = text.replace(token, "");
    }
    let text = text.trim();
    if let Some(value) = parse_amount(text) {
        return Some(value);
    }
    let token: String = text
        .chars()
        .take_while(|c| c.is_ascii_digit() || matches!(c, '.' | ',' | '-' | '+'))
        .collect();
    let rest = text.get(token.len()..).map(str::trim_start).unwrap_or("");
    if token.is_empty() || !rest.starts_with('(') {
        return None;
    }
    parse_amount(&token)
}

/// A number with `.`/`,` grouping, in cents; no annotation, currency or markup.
fn parse_amount(text: &str) -> Option<i64> {
    if text.is_empty()
        || !text
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '.' | ',' | '-' | '+'))
    {
        return None;
    }
    let (sign, body) = match text.strip_prefix('-') {
        Some(rest) => (-1i64, rest),
        None => (1, text.strip_prefix('+').unwrap_or(text)),
    };
    if body.is_empty() || body.contains('-') || body.contains('+') {
        return None;
    }
    let (whole, fraction) = if let Some((whole, fraction)) = body.split_once(',') {
        if fraction.contains(',')
            || !whole.chars().all(|c| c.is_ascii_digit() || c == '.')
            || !fraction.chars().all(|c| c.is_ascii_digit())
        {
            return None;
        }
        (whole.replace('.', ""), fraction.to_string())
    } else if body.matches('.').count() >= 2
        || body.rsplit_once('.').is_some_and(|(whole, fraction)| {
            fraction.len() == 3
                && !whole.is_empty()
                && whole.len() <= 3
                && whole.chars().all(|c| c.is_ascii_digit())
        })
    {
        if !body.chars().all(|c| c.is_ascii_digit() || c == '.') {
            return None;
        }
        (body.replace('.', ""), String::new())
    } else if let Some((whole, fraction)) = body.split_once('.') {
        if !whole.chars().all(|c| c.is_ascii_digit())
            || !fraction.chars().all(|c| c.is_ascii_digit())
        {
            return None;
        }
        (whole.to_string(), fraction.to_string())
    } else {
        (body.to_string(), String::new())
    };
    if whole.is_empty() {
        return None;
    }
    let whole: i64 = whole.parse().ok()?;
    let fraction: String = fraction.chars().take(2).collect();
    let fraction: i64 = match fraction.len() {
        0 => 0,
        1 => fraction.parse::<i64>().ok()?.checked_mul(10)?,
        _ => fraction.parse().ok()?,
    };
    sign.checked_mul(whole.checked_mul(100)?.checked_add(fraction)?)
}

/// The amount for a message: `1.200,50`, or `1.200` when the cents are zero.
fn amount(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let absolute = cents.unsigned_abs();
    let whole = grouped(absolute / 100);
    match absolute % 100 {
        0 => format!("{sign}{whole}"),
        rest => format!("{sign}{whole},{rest:02}"),
    }
}

/// Digits grouped in threes with `.` as the thousands separator.
fn grouped(n: u64) -> String {
    let text = n.to_string();
    let mut out = String::new();
    for (i, c) in text.chars().enumerate() {
        if i > 0 && (text.len() - i) % 3 == 0 {
            out.push('.');
        }
        out.push(c);
    }
    out
}

fn self_test() -> Vec<(String, bool)> {
    const ROWS: &str = "# Orçamento\n\n| Item | Valor |\n| --- | ---: |\n| Projeto A | 40 |\n| Projeto B | 70 |\n| **Total** | **110** |\n";
    let hundred = ROWS.replace("**110**", "**100**");
    const GENERAL: &str = "| Módulo | Valor (R$) |\n|:--|--:|\n| 1 | 1.000,00 |\n| 2 | 200,50 |\n| Total geral | 1.200,50 |\n";
    let short = GENERAL.replace("1.200,50", "1.200,00");
    const MULTI: &str = "| Etapa | Qtd | Valor |\n| --- | --- | --- |\n| A | 10 | 400 |\n| B | 20 | 440 |\n| Total geral | 30 | 830 |\n";
    const SUBTOTAL: &str = "| Item | Valor |\n| --- | --- |\n| A | 10 |\n| B | 20 |\n| Subtotal | 30 |\n| C | 5 |\n| Total | 35 |\n";
    const ANNOTATED: &str = "| Bucket | `GB-` |\n|---|---:|\n| (a) | **172** (49.0% — pure) |\n| (b) | **60** (17.1%) |\n| Total | **232** |\n";
    const FIELD: &str =
        "| Campo | Valor |\n|---|---|\n| Monthly Salary | 1400 |\n| Total Experience* | 10 |\n";
    let annotated =
        probe(&RULE, "annotated-counts", &[("d.md", ANNOTATED)]).is_some_and(|v| v.is_empty());
    let field = probe(&RULE, "total-field-not-a-row-total", &[("d.md", FIELD)])
        .is_some_and(|v| v.is_empty());
    let both_amounts = probe(&RULE, "names-both-amounts", &[("d.md", MULTI)]).is_some_and(|v| {
        v.len() == 1
            && v[0].line_number == 5
            && v[0].message.contains("840")
            && v[0].message.contains("830")
    });
    let subtotal_skipped = probe(&RULE, "subtotal-not-double-counted", &[("d.md", SUBTOTAL)])
        .is_some_and(|v| v.is_empty());
    vec![
        red_green(
            &RULE,
            "row-sum",
            &[("d.md", ROWS)],
            &[("d.md", hundred.as_str())],
            1,
        ),
        red_green(
            &RULE,
            "total-geral",
            &[("d.md", GENERAL)],
            &[("d.md", short.as_str())],
            1,
        ),
        (format!("{} names-both-amounts", RULE.id), both_amounts),
        (
            format!("{} subtotal-not-double-counted", RULE.id),
            subtotal_skipped,
        ),
        (format!("{} annotated-counts", RULE.id), annotated),
        (format!("{} total-field-not-a-row-total", RULE.id), field),
    ]
}
