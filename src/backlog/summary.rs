//! `stenio backlog --summary` (GB-842): open and archived counts by priority and state, per
//! queue and in total, plus the critical rows and the rows the counts cannot classify.
//! Read only. Priorities are matched as Unicode characters, so the locale never changes a count.

use std::fs;
use std::path::Path;

use super::{
    ARCHIVE_REL, BACKLOG_REL, VALID_STATES, ids_in, parse_table, registry, resolve_queue_dir,
    row_at, split_row,
};

const PRIORITIES: [(char, &str); 6] = [
    ('🔴', "critical"),
    ('🟠', "high"),
    ('🟡', "medium"),
    ('🟢', "low"),
    ('🔵', "info"),
    ('💡', "idea"),
];

/// Counts of one file (active or archive). The last slot of each array is "unknown".
#[derive(Default)]
struct Tally {
    rows: usize,
    priority: [usize; PRIORITIES.len() + 1],
    state: [usize; VALID_STATES.len() + 1],
}

impl Tally {
    fn add(&mut self, other: &Tally) {
        self.rows += other.rows;
        for (sum, n) in self.priority.iter_mut().zip(other.priority) {
            *sum += n;
        }
        for (sum, n) in self.state.iter_mut().zip(other.state) {
            *sum += n;
        }
    }

    fn lines(&self, label: &str) -> [String; 3] {
        let priorities = PRIORITIES.map(|(glyph, name)| format!("{glyph} {name}"));
        [
            format!("  {label}: {}", self.rows),
            format!("    priority: {}", counts(&priorities, &self.priority)),
            format!("    state: {}", counts(&VALID_STATES, &self.state)),
        ]
    }
}

fn counts<S: AsRef<str>>(names: &[S], values: &[usize]) -> String {
    names
        .iter()
        .map(AsRef::as_ref)
        .chain(["unknown"])
        .zip(values)
        .map(|(name, n)| format!("{name} {n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Tallies one file, appending its critical rows and the rows it could not classify.
fn tally(
    content: &str,
    prefix: &str,
    label: &str,
    critical: &mut Vec<String>,
    uncovered: &mut Vec<String>,
) -> Tally {
    let table = parse_table(content, prefix);
    let mut tally = Tally::default();
    for item in &table.items {
        let cells = split_row(row_at(content, item.line));
        let cell = |column: Option<usize>| {
            column
                .and_then(|idx| cells.get(idx))
                .map(String::as_str)
                .unwrap_or_default()
        };
        let marker = cell(table.columns.as_ref().map(|c| c.severity));
        let priority = PRIORITIES
            .iter()
            .position(|(glyph, _)| marker.contains(*glyph));
        let state = VALID_STATES.iter().position(|s| *s == item.state.trim());
        tally.rows += 1;
        tally.priority[priority.unwrap_or(PRIORITIES.len())] += 1;
        tally.state[state.unwrap_or(VALID_STATES.len())] += 1;

        // The first glyph of the table is the critical one.
        if label == "open" && priority == Some(0) {
            let title = cell(table.columns.as_ref().and_then(|c| c.item));
            // A title is a whole paragraph; its bold lead or first 100 characters name the row.
            let short: String = title
                .split("**")
                .find(|part| !part.trim().is_empty())
                .unwrap_or_default()
                .chars()
                .take(100)
                .collect();
            critical.push(format!("  {} [{}] {short}", item.id, item.state));
        }
        let mut missing = Vec::new();
        if priority.is_none() {
            missing.push("unknown priority");
        }
        if state.is_none() {
            missing.push("unknown state");
        }
        if !missing.is_empty() {
            uncovered.push(format!("  {} ({label}): {}", item.id, missing.join(", ")));
        }
    }
    for id in ids_in(content, prefix.trim_end_matches('-')) {
        if !table.items.iter().any(|item| item.id == id) {
            uncovered.push(format!("  {id} ({label}): row not parsed, not counted"));
        }
    }
    tally
}

/// The report, one line per element. A queue file that exists but cannot be read is an error:
/// counting it as empty would be a wrong answer.
pub fn report(repo_root: &Path) -> Result<Vec<String>, String> {
    let read = |path: &Path| match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    };
    let mut out = Vec::new();
    let (mut open, mut archived) = (Tally::default(), Tally::default());
    let (mut critical, mut uncovered) = (Vec::new(), Vec::new());
    for q in registry() {
        let Some(dir) = resolve_queue_dir(repo_root, &q) else {
            continue;
        };
        if !dir.join(BACKLOG_REL).is_file() {
            continue;
        }
        let active = read(&dir.join(BACKLOG_REL))?;
        let archive = read(&dir.join(ARCHIVE_REL))?;
        let here = tally(&active, &q.prefix, "open", &mut critical, &mut uncovered);
        let past = tally(
            &archive,
            &q.prefix,
            "archived",
            &mut critical,
            &mut uncovered,
        );
        out.push(format!("{} ({})", q.name, q.prefix));
        out.extend(here.lines("open"));
        out.extend(past.lines("archived"));
        open.add(&here);
        archived.add(&past);
    }
    if out.is_empty() {
        return Err("no backlog queue under this path (see backlog-queues.toml)".to_string());
    }
    out.push("total".to_string());
    out.extend(open.lines("open"));
    out.extend(archived.lines("archived"));
    for (title, rows) in [
        ("critical open rows", critical),
        ("uncovered rows", uncovered),
    ] {
        out.push(format!("{title}: {}", rows.len()));
        out.extend(rows);
    }
    Ok(out)
}
