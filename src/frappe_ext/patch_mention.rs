//! FRAPPE-PATCH-MENTIONED (GB-169).
//!
//! A comment or docstring that tells the reader to run `<app>.patches.<name>` is an instruction, and
//! an instruction is a promise: `patches/<name>.py` must exist and the module must be listed in
//! `patches.txt`, or the reader follows it into a module that `bench migrate` never runs.

use super::*;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};

/// Suffixes that belong to file names a comment mentions (`patches.txt`), never to a module.
const FILE_SUFFIXES: &[&str] = &[
    "txt", "py", "json", "md", "toml", "csv", "log", "lock", "html",
];

pub(super) static ITEM: Item = Item {
    severity: Severity::Error,
    rule,
    self_test,
    explain: RuleExplanation {
        id: "FRAPPE-PATCH-MENTIONED",
        name: "Documented Patch Module Missing Or Unregistered",
        severity: "ERROR",
        tag: "frappe",
        summary: "A comment or docstring that names `<app>.patches.<name>` must point at a module that exists in `patches/` and is listed in `patches.txt`; either half missing means the instruction runs nothing.",
        rationale: "GB-169: sprint_cycle.py:24-25 instructed the leader to run `miracena.patches.sprint_cycle_backfill` while the module lived in `proposed_migrations/` and was absent from `patches/` and from tabPatch Log (0 sprints backfilled with 3 active squads). A docstring is read as the procedure; the gate has to hold it to the code.",
        bad_example: "def open_cycles():\n\t\"\"\"Then run `miracena.patches.sprint_cycle_backfill` for every squad.\"\"\"",
        good_example: "def open_cycles():\n\t\"\"\"Then run `miracena.patches.sprint_cycle_backfill` (promoted and listed in patches.txt).\"\"\"",
        remediation: "Promote the module to `patches/<name>.py` and list `<app>.patches.<name>` in `patches.txt`, or drop the instruction from the comment.",
    },
};

/// `module -> line` of every module `patches.txt` lists.
fn listed(c: &Ctx) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for (i, raw) in super::super::read(&c.pkg.join("patches.txt"))
        .lines()
        .enumerate()
    {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('[') || line.starts_with("execute:") {
            continue;
        }
        if let Some(name) = line.split_whitespace().next() {
            out.insert(name.to_string(), i + 1);
        }
    }
    out
}

/// The module a mention names: the first segment after `.patches.`.
///
/// `app.patches.backfill.execute` and `app.patches.backfill` name the same module — `execute` is a
/// method of the patch, not a package — and a nested patch package is already judged by
/// FRAPPE-PATCH-REGISTERED against the files on disk.
fn module_of(rest: &str) -> String {
    rest.chars()
        .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        .collect()
}

fn rule(c: &Ctx) -> Vec<Violation> {
    let registered = listed(c);
    let Ok(mention) = Regex::new(&format!(
        r"(?:^|[^\w.]){}\.patches\.([a-z_][a-z0-9_]*)",
        regex::escape(&c.app)
    )) else {
        return Vec::new();
    };
    let mut seen: BTreeSet<(String, usize)> = BTreeSet::new();
    let mut out = Vec::new();
    for (path, _file, text) in python_under(c, &c.pkg) {
        for (idx, line) in text.lines().enumerate() {
            for cap in mention.captures_iter(line) {
                let Some(first) = cap.get(1) else {
                    continue;
                };
                let name = module_of(&line[first.start()..]);
                if name.is_empty() || FILE_SUFFIXES.contains(&name.as_str()) {
                    continue; // `patches.txt`, `patches.py`: a file name, not a module
                }
                let module = format!("{}.patches.{name}", c.app);
                let file = c.pkg.join("patches").join(format!("{name}.py"));
                let exists = c.files.contains(&file);
                let is_listed = registered.contains_key(&module);
                if exists && is_listed {
                    continue;
                }
                if !seen.insert((path.clone(), idx + 1)) {
                    continue;
                }
                let why = if !exists {
                    format!(
                        "`{module}` is offered as an instruction but `patches/{name}.py` does not exist: the reader runs a module that was never promoted."
                    )
                } else {
                    format!(
                        "`{module}` exists but `patches.txt` does not list it: `bench migrate` never runs it."
                    )
                };
                out.push(hit(&ITEM, &path, idx + 1, line, why));
            }
        }
    }
    out
}

fn self_test() -> bool {
    const PATCH: &str = "def execute():\n\tpass\n";
    let good = count(
        &ITEM,
        &[
            ("app/patches.txt", "app.patches.vocabulary\n"),
            ("app/patches/vocabulary.py", PATCH),
            (
                "app/sprint_cycle.py",
                "def open_cycles():\n\t\"\"\"Run app.patches.vocabulary first, then open the cycles.\"\"\"\n",
            ),
        ],
    );
    let unpromoted = count(
        &ITEM,
        &[
            ("app/patches.txt", ""),
            (
                "app/sprint_cycle.py",
                "def open_cycles():\n\t\"\"\"Then run app.patches.sprint_cycle_backfill for every squad.\"\"\"\n",
            ),
        ],
    );
    let unregistered = count(
        &ITEM,
        &[
            ("app/patches.txt", ""),
            ("app/patches/vocabulary.py", PATCH),
            (
                "app/sprint_cycle.py",
                "def open_cycles():\n\t# see app.patches.vocabulary\n\tpass\n",
            ),
        ],
    );
    let file_name = count(
        &ITEM,
        &[
            ("app/patches.txt", "app.patches.vocabulary\n"),
            ("app/patches/vocabulary.py", PATCH),
            (
                "app/sprint_cycle.py",
                "def open_cycles():\n\t\"\"\"Register it in app.patches.txt.\"\"\"\n",
            ),
        ],
    );
    good == Some(0) && unpromoted == Some(1) && unregistered == Some(1) && file_name == Some(0)
}
