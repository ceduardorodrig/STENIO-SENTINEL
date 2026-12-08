//! GB-304/GB-305: the verdict belongs to the tree, not to the machine around it.
//!
//! `cd <x>; stenio --scope frappe` must count exactly what `stenio --scope frappe --path <x>`
//! counts, and a checkout that happens to sit beside `<x>` (`miracena-infra/…`, another agent's
//! worktree) must change neither. Both properties are about a process invocation, so this lives
//! here: a unit test would have to move the test process's own working directory, which then races
//! every other test in the crate.

#[path = "../src/scratch_dir.rs"]
mod scratch;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A module that prints the verdict line and never fails the exit: half of the contract.
const HALF: &str = "def run():\n\tprint(\"w4 \" + (\"OK\" if not f else f\"{len(f)} FAILED\"))\n";

/// A rehearsal script that iterates ANOTHER checkout's modules (`member_pure` is not in the tree).
const OTHER_TREE: &str = "TESTS=(member_pure)\nfor t in \"${TESTS[@]}\"; do\n  python3 -I app/tests/$t.py || rc=$?\ndone\n";

const ARGS: [&str; 5] = [
    "--scope",
    "frappe",
    "--only",
    "FRAPPE-TEST-VERDICT",
    "--compact",
];

/// A minimal Frappe app at `<root>/repo`; with `sibling`, also a rehearsal script beside it.
fn tree(tag: &str, sibling: bool) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root =
        scratch::scratch_dir(&format!("stenio-gb304-{tag}-{nanos}")).expect("scratch directory");
    let repo = root.join("repo");
    for (path, text) in [
        ("app/__init__.py", "__version__ = \"0.1.0\"\n"),
        ("app/hooks.py", "app_name = \"app\"\n"),
        ("app/tests/w4.py", HALF),
    ] {
        let file = repo.join(path);
        let dir = file.parent().unwrap_or(repo.as_path()).to_path_buf();
        assert!(fs::create_dir_all(&dir).is_ok(), "{}", dir.display());
        assert!(fs::write(&file, text).is_ok(), "{}", file.display());
    }
    if sibling {
        let script = root.join("miracena-infra/compose/frappe/scripts/rehearse.sh");
        let dir = script.parent().unwrap_or(root.as_path()).to_path_buf();
        assert!(fs::create_dir_all(&dir).is_ok(), "{}", dir.display());
        assert!(
            fs::write(&script, OTHER_TREE).is_ok(),
            "{}",
            script.display()
        );
    }
    root
}

/// The engine's stdout, run with `cwd` as the working directory.
fn run(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_stenio"))
        .args(args)
        .current_dir(cwd)
        .output();
    assert!(out.is_ok(), "the engine must run in {}", cwd.display());
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(e) => panic!("the engine must run in {}: {e}", cwd.display()),
    }
}

/// The last line: the one summary every run ends with (`N error(s), M warning(s)`).
fn summary(out: &str) -> String {
    out.lines()
        .rev()
        .find(|l| l.contains("error(s)"))
        .unwrap_or("")
        .trim()
        .to_string()
}

/// The same tree in two places, only one of them with a sibling checkout beside it.
#[test]
fn a_sibling_checkout_does_not_change_the_count() {
    let alone = tree("alone", false);
    let beside = tree("beside", true);
    let (a, b) = (
        run(&alone.join("repo"), &ARGS),
        run(&beside.join("repo"), &ARGS),
    );
    let (clean_a, clean_b) = (fs::remove_dir_all(&alone), fs::remove_dir_all(&beside));
    assert!(clean_a.is_ok() && clean_b.is_ok(), "fixture cleanup");
    assert_eq!(
        summary(&a),
        "1 error(s), 0 warning(s)",
        "the half-contract module is judged when this tree has no rehearsal:\n{a}"
    );
    assert_eq!(
        a, b,
        "a sibling checkout changed the verdict of the same tree"
    );
}

/// `cd <x>; stenio` must judge exactly what `stenio --path <x>` judges from anywhere else.
#[test]
fn the_implicit_root_is_the_explicit_root() {
    let root = tree("parity", true);
    let repo = root.join("repo");
    let implicit = run(&repo, &ARGS);
    let mut with_path = ARGS.to_vec();
    let spelled = repo.to_string_lossy().to_string();
    with_path.push("--path");
    with_path.push(&spelled);
    // A different working directory: the explicit path, not the cwd, must decide.
    let elsewhere = root
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.clone());
    let explicit = run(&elsewhere, &with_path);
    let clean = fs::remove_dir_all(&root);
    assert!(clean.is_ok(), "fixture cleanup");
    assert_eq!(
        summary(&implicit),
        summary(&explicit),
        "`cd <x>; stenio` and `stenio --path <x>` disagree"
    );
    assert_eq!(
        implicit, explicit,
        "the two invocations printed different findings"
    );
}
