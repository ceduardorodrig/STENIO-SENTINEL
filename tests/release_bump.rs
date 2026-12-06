//! GB-683: one command moves the three files that must name the same version — `Cargo.toml`, the
//! `stenio-sentinel` entry of `Cargo.lock` and the `stenio-check` action default — refuses before
//! writing when a fourth tracked file still names the old version, and does nothing the second
//! time the same version is asked for.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_stenio")
}

struct Fixture {
    base: PathBuf,
    work: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn git(dir: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
        ])
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn manifest(version: &str) -> String {
    format!("[package]\nname = \"stenio-sentinel\"\nversion = \"{version}\"\nedition = \"2024\"\n")
}

fn lockfile(version: &str) -> String {
    format!(
        "version = 4\n\n[[package]]\nname = \"clap\"\nversion = \"4.5.0\"\n\n[[package]]\nname = \"stenio-sentinel\"\nversion = \"{version}\"\ndependencies = [\n \"clap\",\n]\n"
    )
}

fn action(version: &str) -> String {
    format!(
        "name: stenio-check\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: |\n        VERSION=\"${{INPUT_VERSION:-v{version}}}\"\n"
    )
}

/// A checkout with the three files at `version` and one commit on `main`.
fn fixture(label: &str, version: &str) -> Option<Fixture> {
    let base = std::env::temp_dir().join(format!(
        "stenio-release-bump-{}-{label}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let work = base.join("work");
    fs::create_dir_all(work.join(".github/actions/stenio-check")).ok()?;
    fs::write(base.join("gitconfig"), "[commit]\n gpgsign = false\n").ok()?;
    fs::write(work.join("Cargo.toml"), manifest(version)).ok()?;
    fs::write(work.join("Cargo.lock"), lockfile(version)).ok()?;
    fs::write(
        work.join(".github/actions/stenio-check/action.yml"),
        action(version),
    )
    .ok()?;
    fs::write(work.join("README.md"), "fixture\n").ok()?;
    let fixture = Fixture { base, work };
    if !git(&fixture.work, &["init", "--quiet", "-b", "main"]) {
        return None;
    }
    if !git(&fixture.work, &["add", "-A"]) {
        return None;
    }
    if !git(&fixture.work, &["commit", "--quiet", "-m", "fixture"]) {
        return None;
    }
    Some(fixture)
}

fn bump(fixture: &Fixture, args: &[&str]) -> Option<Output> {
    Command::new(bin())
        .current_dir(&fixture.work)
        .env("GIT_CONFIG_GLOBAL", fixture.base.join("gitconfig"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .args(args)
        .output()
        .ok()
}

fn read(fixture: &Fixture, rel: &str) -> String {
    fs::read_to_string(fixture.work.join(rel)).unwrap_or_default()
}

fn commits(fixture: &Fixture) -> usize {
    Command::new("git")
        .arg("-C")
        .arg(&fixture.work)
        .args(["rev-list", "--count", "HEAD"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
        .unwrap_or(0)
}

fn dirty(fixture: &Fixture) -> String {
    Command::new("git")
        .arg("-C")
        .arg(&fixture.work)
        .args(["status", "--porcelain"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|e| format!("git status failed: {e}"))
}

fn says(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn one_run_writes_the_three_files_and_the_commit() {
    let Some(f) = fixture("writes", "5.9.1") else {
        panic!("fixture could not be created")
    };
    let out = bump(&f, &["release-bump", "--to", "5.9.2", "--no-pr"])
        .unwrap_or_else(|| panic!("the binary did not run"));
    assert_eq!(out.status.code(), Some(0), "{}", says(&out));
    let manifest = read(&f, "Cargo.toml");
    assert!(manifest.contains("version = \"5.9.2\""), "{manifest}");
    assert!(!manifest.contains("5.9.1"), "{manifest}");
    let lock = read(&f, "Cargo.lock");
    assert!(
        lock.contains("name = \"stenio-sentinel\"\nversion = \"5.9.2\""),
        "{lock}"
    );
    assert!(
        lock.contains("name = \"clap\"\nversion = \"4.5.0\""),
        "an unrelated lock entry moved: {lock}"
    );
    let action = read(&f, ".github/actions/stenio-check/action.yml");
    assert!(action.contains("INPUT_VERSION:-v5.9.2"), "{action}");
    assert_eq!(commits(&f), 2, "the bump is one commit");
    let log = Command::new("git")
        .arg("-C")
        .arg(&f.work)
        .args(["log", "-1", "--pretty=%s"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    assert_eq!(log, "chore(release): 5.9.2");
    assert_eq!(dirty(&f), "", "the commit left the tree dirty");
}

#[test]
fn a_fourth_file_that_names_the_old_version_refuses_before_writing() {
    let Some(f) = fixture("fourth", "5.9.1") else {
        panic!("fixture could not be created")
    };
    fs::create_dir_all(f.work.join("deploy")).ok();
    fs::write(
        f.work.join("deploy/rollout.toml"),
        "[engine]\nversion = \"5.9.1\"\n",
    )
    .ok();
    assert!(git(&f.work, &["add", "-A"]) && git(&f.work, &["commit", "-m", "pin"]));
    let out = bump(&f, &["release-bump", "--to", "5.9.2", "--no-pr"])
        .unwrap_or_else(|| panic!("the binary did not run"));
    assert_eq!(out.status.code(), Some(1), "{}", says(&out));
    let said = says(&out);
    assert!(said.contains("deploy/rollout.toml"), "{said}");
    assert!(said.contains("5.9.1"), "{said}");
    assert!(read(&f, "Cargo.toml").contains("version = \"5.9.1\""));
    assert!(read(&f, "Cargo.lock").contains("5.9.1"));
    assert!(read(&f, ".github/actions/stenio-check/action.yml").contains("v5.9.1"));
    assert_eq!(commits(&f), 2, "a refusal commits nothing");
    assert_eq!(dirty(&f), "", "a refusal writes nothing");
}

#[test]
fn a_second_run_with_the_same_version_is_a_no_op() {
    let Some(f) = fixture("noop", "5.9.1") else {
        panic!("fixture could not be created")
    };
    let first = bump(&f, &["release-bump", "--to", "5.9.2", "--no-pr"])
        .unwrap_or_else(|| panic!("the binary did not run"));
    assert_eq!(first.status.code(), Some(0), "{}", says(&first));
    let second = bump(&f, &["release-bump", "--to", "5.9.2", "--no-pr"])
        .unwrap_or_else(|| panic!("the binary did not run"));
    assert_eq!(second.status.code(), Some(0), "{}", says(&second));
    assert!(says(&second).contains("nothing to do"), "{}", says(&second));
    assert_eq!(commits(&f), 2, "the second run committed nothing");
    assert_eq!(dirty(&f), "");
    assert!(read(&f, "Cargo.toml").contains("version = \"5.9.2\""));
}

#[test]
fn a_version_that_does_not_move_forward_is_refused() {
    let Some(f) = fixture("backwards", "5.9.1") else {
        panic!("fixture could not be created")
    };
    let out = bump(&f, &["release-bump", "--to", "5.9.0", "--no-pr"])
        .unwrap_or_else(|| panic!("the binary did not run"));
    assert_eq!(out.status.code(), Some(1), "{}", says(&out));
    assert!(
        says(&out).contains("does not move forward"),
        "{}",
        says(&out)
    );
    assert!(read(&f, "Cargo.toml").contains("version = \"5.9.1\""));
    assert_eq!(commits(&f), 1, "nothing was committed");
}

#[test]
fn a_dry_run_prints_the_three_diffs_and_writes_nothing() {
    let Some(f) = fixture("dry", "5.9.1") else {
        panic!("fixture could not be created")
    };
    let out = bump(&f, &["release-bump", "--to", "6.0.0", "--dry-run"])
        .unwrap_or_else(|| panic!("the binary did not run"));
    assert_eq!(out.status.code(), Some(0), "{}", says(&out));
    let said = says(&out);
    for rel in [
        "a/Cargo.toml",
        "a/Cargo.lock",
        "a/.github/actions/stenio-check/action.yml",
    ] {
        assert!(said.contains(rel), "{rel} missing from {said}");
    }
    assert!(said.contains("+version = \"6.0.0\""), "{said}");
    assert!(read(&f, "Cargo.toml").contains("version = \"5.9.1\""));
    assert_eq!(commits(&f), 1);
    assert_eq!(dirty(&f), "");
}
