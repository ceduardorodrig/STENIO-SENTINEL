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

/// The arguments of a release subcommand: the repository it runs on and the config file it names.
pub trait ReleaseArgs: clap::Parser {
    fn repo(&self) -> &Path;
    fn config_file(&self) -> Option<&Path>;
}

/// Parses a release subcommand and loads the Frappe half of its configuration, then hands both to
/// `body`. A usage error, `--help`, and a configuration that does not parse all end here, with the
/// exit code the run must return.
pub fn with_release_args<T, F>(argv: &[String], body: F) -> i32
where
    T: ReleaseArgs,
    F: FnOnce(T, crate::config::FrappeConfig) -> i32,
{
    let a = match T::try_parse_from(argv) {
        Ok(a) => a,
        Err(e) => return usage_exit(&e),
    };
    let fc = match crate::config::SteniocheckConfig::frappe_for_cli(a.repo(), a.config_file()) {
        Ok(fc) => fc,
        Err(code) => return code,
    };
    body(a, fc)
}
