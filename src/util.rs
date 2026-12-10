//! Small shared helpers extracted to satisfy `ARCH-DRY-DUPLICATION` across
//! modules (Fase 2 debt pay-down, 2026-10-09).

use std::path::Path;

use colored::Colorize;
use sha2::{Digest, Sha256};

use crate::rule::Severity;

/// Prints a clap parse result and returns the exit code: `--help` and `--version` are a
/// successful run, anything else is a usage error.
pub fn usage_exit(e: &clap::Error) -> i32 {
    let _ = e.print();
    match e.kind() {
        clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion => 0,
        _ => 2,
    }
}

/// Parses a subcommand's argv: the arguments, or the exit code clap asked for. Every `run_cli`
/// starts with it, so the `--help`/`--version` rule lives in one place.
pub fn parse_cli<T: clap::Parser>(argv: &[String]) -> Result<T, i32> {
    T::try_parse_from(argv).map_err(|e| usage_exit(&e))
}

/// Plain severity label (`ERROR` / `WARN`).
pub fn severity_label(sev: Severity) -> &'static str {
    match sev {
        Severity::Error => "ERROR",
        Severity::Warning => "WARN",
    }
}

/// Colored severity badge (`[ERROR]` / `[WARN] `).
pub fn severity_badge(sev: Severity) -> colored::ColoredString {
    match sev {
        Severity::Error => "[ERROR]".red().bold(),
        Severity::Warning => "[WARN] ".yellow().bold(),
    }
}

/// Lowercased file extension of `path` (`""` when absent or non-UTF8).
pub fn lower_ext(path: &Path) -> String {
    path.extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase()
}

/// Splits a CSV line into trimmed fields.
pub fn csv_fields(line: &str) -> Vec<&str> {
    line.split(',').map(|s| s.trim()).collect()
}

/// Directories never walked: vendored code, build output, caches and sync history. One list for
/// every walker of the engine — a second copy drifted once already (`.tox` in one, not the other).
pub const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".stversions",
    "dist",
    "build",
    "site-packages",
];

/// True when a directory name is never walked, `extra` being the caller's own additions.
pub fn skips_dir(name: &str, extra: &[&str]) -> bool {
    SKIP_DIRS.contains(&name) || extra.contains(&name)
}

/// The `WalkBuilder::filter_entry` predicate that drops a skipped directory, so every walk of the
/// engine prunes the same set (`extra` is the caller's own additions).
pub fn skip_dirs_filter(
    extra: &'static [&'static str],
) -> impl Fn(&ignore::DirEntry) -> bool + Send + Sync + 'static {
    move |e| {
        e.file_name()
            .to_str()
            .map(|n| !skips_dir(n, extra))
            .unwrap_or(true)
    }
}

/// Undoes the backslash escapes of a Python string literal (`\n`, `\t`, `\r`, quotes, `\\`), so a
/// literal from source compares with the unescaped `msgid` of a catalogue.
pub fn unescape_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('"') => out.push('"'),
            Some('\'') => out.push('\''),
            Some('\\') => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Runs `git` in `dir` as a fixture repository: an explicit identity so no user config is needed,
/// signing off, and the extra `-c key=value` pairs in `extra`. `None` when git did not run.
pub fn git_fixture(dir: &Path, extra: &[&str], args: &[&str]) -> Option<bool> {
    let mut cmd = std::process::Command::new("git");
    cmd.arg("-C").arg(dir).args([
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@t",
        "-c",
        "commit.gpgsign=false",
    ]);
    cmd.args(extra).args(args);
    cmd.output().ok().map(|o| o.status.success())
}

/// The lowercase hex SHA-256 of the bytes of `path`, or `None` when it cannot be read.
pub fn sha256_file_hex(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(
        Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// A compiled pattern, built once per call site; `None` only for a broken literal.
macro_rules! re {
    ($pat:expr) => {{
        static RE: ::std::sync::OnceLock<Option<::regex::Regex>> = ::std::sync::OnceLock::new();
        RE.get_or_init(|| ::regex::Regex::new($pat).ok()).as_ref()
    }};
}
pub(crate) use re;

/// True when `re` compiled and matches `text`.
pub fn regex_hit(re: Option<&regex::Regex>, text: &str) -> bool {
    re.is_some_and(|r| r.is_match(text))
}
