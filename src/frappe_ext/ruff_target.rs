//! RUFF-FORMAT-PEP758 (GB-094).

use super::*;

pub(super) static ITEM: Item = Item {
    severity: Severity::Error,
    rule,
    self_test,
    explain: RuleExplanation {
        id: "RUFF-FORMAT-PEP758",
        name: "Formatter Target Allows Syntax The Gate Rejects",
        severity: "ERROR",
        tag: "frappe",
        summary: "The effective target of the ruff format step — a `--target-version` pinned on the `ruff-format` pre-commit hook, else `[tool.ruff] target-version` — is Python 3.14 or later, so `ruff format` rewrites `except (A, B):` into the PEP 758 `except A, B:` that a Frappe 15 bench (Python 3.12) refuses at import. A tree that declares no target is silent: ruff's own default predates 3.14.",
        rationale: "GB-094: on miracena rc97 the repo's own ruff-format hook, with `target-version = \"py314\"` in pyproject.toml, rewrote `except (OSError, ValueError):` in miracena/boards.py into the 3.14-only clause; the module imported on 3.14.9, the pure test passed, and only FRAPPE-PY-MIN-SYNTAX caught it — after the formatter had run. The formatter must not be able to produce what the gate rejects.",
        bad_example: "pyproject.toml: [tool.ruff]\ntarget-version = \"py314\"\n.pre-commit-config.yaml: - id: ruff-format   (no --target-version)",
        good_example: ".pre-commit-config.yaml:\n  - id: ruff-format\n    args: [\"--target-version\", \"py312\"]",
        remediation: "Pin the formatter below 3.14: `args: [\"--target-version\", \"py312\"]` on the hook (it wins over the project table), or set `target-version = \"py312\"` in `[tool.ruff]`.",
    },
};

/// First Python release whose grammar accepts a bare tuple in `except` (PEP 758).
const PEP758: (u32, u32) = (3, 14);

/// The hook that rewrites the source; plain `ruff` only lints.
const FORMAT_HOOK: &str = "ruff-format";

fn rule(c: &Ctx) -> Vec<Violation> {
    let project = super::super::read(&c.root.join("pyproject.toml"));
    let hooks = super::super::read(&c.root.join(".pre-commit-config.yaml"));
    // A flag on the hook is what the hook runs with, so it wins over the project table.
    let pinned = hook_entry(&hooks, FORMAT_HOOK).and_then(|(line, block)| {
        target_in(&block).map(|t| (t, line, "the `ruff-format` hook", ".pre-commit-config.yaml"))
    });
    let declared = pyproject_target(&project)
        .map(|(t, line)| (t, line, "`[tool.ruff] target-version`", "pyproject.toml"));
    let (target, line, source, path) = match (pinned, declared) {
        (Some(found), _) | (None, Some(found)) => found,
        (None, None) => return Vec::new(),
    };
    if !target_of(&target).is_some_and(|v| v >= PEP758) {
        return Vec::new();
    }
    let text = if path == "pyproject.toml" {
        &project
    } else {
        &hooks
    };
    let snippet = text.lines().nth(line.saturating_sub(1)).unwrap_or_default();
    vec![hit(
        &ITEM,
        path,
        line,
        snippet,
        format!(
            "`{path}:{line}` sets the formatter target to `{target}` through {source}, so `ruff format` rewrites `except (A, B):` into the PEP 758 `except A, B:` that the Python 3.12 bench refuses at import. The hook runs before the gate, so the rewrite is already in the tree when the gate sees it."
        ),
    )]
}

/// Tuple `(major, minor)` of a ruff target id (`py39`, `py312`, `py314`), when it has that shape.
fn target_of(id: &str) -> Option<(u32, u32)> {
    let digits = id.trim().trim_start_matches("py");
    let major = digits.chars().next()?.to_digit(10)?;
    let minor: u32 = digits.get(1..)?.parse().ok()?;
    Some((major, minor))
}

/// A ruff target id written inside `text` (`py312`, `=py312`, `\"py314]`).
fn target_token(text: &str) -> Option<String> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .find(|w| target_of(w).is_some())
        .map(str::to_ascii_lowercase)
}

/// True when `line` opens a YAML mapping item (`- id: …`), not a bare string item (`- \"…\"`).
fn entry_start(line: &str) -> bool {
    let Some(rest) = line.trim_start().strip_prefix("- ") else {
        return false;
    };
    rest.split_once(':')
        .is_some_and(|(key, _)| !key.trim().is_empty() && !key.contains(['"', '\'']))
}

/// First line (1-based) and lines of the pre-commit entry that names the hook `hook`, when the
/// file declares it. Every hook is its own `- id:` item, so an item's lines end at the next one;
/// a bare string item (`- \"py312\"`, the list form of `args`) does not open an entry.
fn hook_entry<'a>(text: &'a str, hook: &str) -> Option<(usize, Vec<&'a str>)> {
    let lines: Vec<&str> = text.lines().collect();
    let starts: Vec<usize> = (0..lines.len())
        .filter(|&i| entry_start(lines[i]))
        .collect();
    for (k, &start) in starts.iter().enumerate() {
        let end = starts.get(k + 1).copied().unwrap_or(lines.len());
        let block = &lines[start..end];
        let declared = block.iter().find_map(|l| {
            l.trim_start()
                .trim_start_matches("- ")
                .strip_prefix("id:")
                .map(|v| v.trim().trim_matches(['"', '\'']).to_string())
        });
        if declared.as_deref() == Some(hook) {
            return Some((start + 1, block.to_vec()));
        }
    }
    None
}

/// The target of a `--target-version` flag inside `block`: inline (`--target-version py312`,
/// `--target-version=py312`, `args: [\"--target-version\", \"py312\"]`) or the YAML list form where
/// the flag and its value are two items on the following lines.
fn target_in(block: &[&str]) -> Option<String> {
    for (i, line) in block.iter().enumerate() {
        let Some((_, rest)) = line.split_once("--target-version") else {
            continue;
        };
        if let Some(t) = target_token(rest) {
            return Some(t);
        }
        if let Some(t) = block
            .iter()
            .skip(i + 1)
            .take(2)
            .find_map(|l| target_token(l))
        {
            return Some(t);
        }
    }
    None
}

/// `target-version` of the `[tool.ruff]` table of `pyproject.toml` and its line. Sub-tables
/// (`[tool.ruff.lint]`, `[tool.ruff.format]`) are not this table, so their keys are skipped.
fn pyproject_target(text: &str) -> Option<(String, usize)> {
    let mut section = String::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name.trim().trim_matches(['"', '\'']).to_string();
            continue;
        }
        if section != "tool.ruff" {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "target-version" {
            continue;
        }
        let target = value.trim().trim_matches(['"', '\'']).to_string();
        if target_of(&target).is_some() {
            return Some((target, i + 1));
        }
    }
    None
}

fn self_test() -> bool {
    const PY314: &str =
        "[tool.ruff]\ntarget-version = \"py314\"\n\n[tool.ruff.lint]\nselect = [\"E\"]\n";
    const PY312: &str = "[tool.ruff]\ntarget-version = \"py312\"\n";
    const HOOK_BARE: &str = "repos:\n  - repo: https://github.com/astral-sh/ruff-pre-commit\n    rev: v0.17.6\n    hooks:\n      - id: ruff-format\n      - id: ruff\n        args: [\"--fix\"]\n";
    const HOOK_PINNED: &str = "repos:\n  - repo: https://github.com/astral-sh/ruff-pre-commit\n    hooks:\n      - id: ruff-format\n        args: [\"--target-version\", \"py312\"]\n";
    const HOOK_DEEP_314: &str = "repos:\n  - repo: https://github.com/astral-sh/ruff-pre-commit\n    hooks:\n      - id: ruff-format\n        args:\n          - \"--target-version\"\n          - \"py314\"\n";
    let run = |project: &str, hooks: &str| {
        count(
            &ITEM,
            &[
                ("pyproject.toml", project),
                (".pre-commit-config.yaml", hooks),
            ],
        )
    };
    run(PY314, HOOK_BARE) == Some(1)
        && run(PY314, HOOK_PINNED) == Some(0)
        && run(PY312, HOOK_BARE) == Some(0)
        && run("", HOOK_BARE) == Some(0)
        && run(PY314, "") == Some(1)
        && run(PY314, HOOK_DEEP_314) == Some(1)
}
