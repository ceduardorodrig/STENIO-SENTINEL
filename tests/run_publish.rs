//! GB-838: `stenio run publish` runs `cargo fmt --check`, `scripts/gate-self-check.sh` with the
//! branch's own release binary, and a merge of `origin/main` before opening or updating a pull
//! request; the supervisor also publishes a clean commit when a session ends without publishing.
//!
//! All branch code checks run inside the sandbox (stand-in `bwrap` records every invocation and
//! enforces the mount translation), never unsandboxed in the supervisor.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_NONCE: AtomicU64 = AtomicU64::new(0);

/// Stand-in `bwrap` that records every sandbox launch (proving publish checks and worktree state
/// inspection run inside the sandbox) and translates `/stenio/*` mounts to their host paths.
const PUBLISH_BWRAP: &str = r#"#!/bin/sh
ipc=""
bin=""
snap=""
workdir=""
i=1
while [ "$i" -le "$#" ]; do
  eval "arg=\${$i}"
  if [ "$arg" = "--" ]; then
    i=$((i+1))
    break
  fi
  if [ "$arg" = "--ro-bind" ]; then
    eval "src=\${$((i+1))}"
    eval "dst=\${$((i+2))}"
    if [ "$dst" = "/stenio/ipc" ]; then ipc=$src; fi
    if [ "$dst" = "/stenio/bin/stenio" ]; then bin=$src; fi
    if [ "$dst" = "/stenio/publish-snapshot.bundle" ]; then snap=$src; fi
    i=$((i+3))
    continue
  fi
  if [ "$arg" = "--chdir" ]; then
    eval "workdir=\${$((i+1))}"
    i=$((i+2))
    continue
  fi
  i=$((i+1))
done
while [ "$i" -gt 1 ]; do
  shift
  i=$((i-1))
done
if [ -n "$STENIO_BWRAP_LOG" ]; then
  printf 'bwrap:%s\n' "$*" >> "$STENIO_BWRAP_LOG"
fi
if [ -n "$ipc" ]; then
  STENIO_RUN_IPC=$ipc
  export STENIO_RUN_IPC
fi
if [ -n "$workdir" ]; then
  cd "$workdir" || exit 1
fi
first=$1
shift
if [ "$first" = "/stenio/bin/stenio" ] && [ -n "$bin" ]; then
  first=$bin
fi
set -- "$first" "$@"
# Rewrite the mounted bundle path when running publish-check outside real bubblewrap.
if [ -n "$snap" ]; then
  out=""
  replaced=0
  for a in "$@"; do
    if [ "$a" = "/stenio/publish-snapshot.bundle" ]; then
      replaced=1
    fi
  done
  if [ "$replaced" = 1 ]; then
    # Positional args for `stenio run publish-check <snap> <branch>`
    exec "$1" "$2" "$3" "$snap" "$5"
  fi
fi
exec "$@"
"#;

/// Stand-in `git` on the supervisor's PATH only: rewrites the test repository's public GitHub URL
/// argument to the local bare `origin.git` so `broker::publish` fetches and pushes locally while
/// `git remote get-url origin` still reports `https://github.com/probe/publish.git`.
const FAKE_GIT: &str = r#"#!/bin/sh
origin="$STENIO_FAKE_ORIGIN"
if [ -n "$origin" ]; then
  new_args=""
  i=1
  for a in "$@"; do
    if [ "$a" = "https://github.com/probe/publish.git" ]; then
      set -- "$@" "$origin"
    else
      set -- "$@" "$a"
    fi
    shift
  done
fi
exec /usr/bin/git "$@"
"#;

/// Stand-in `gh` on the supervisor's PATH only (never mounted in the sandbox). Supports
/// `pr list`, `pr create`, and `pr edit`, persisting open PRs in `$STENIO_FAKE_GH_STATE`.
const FAKE_GH: &str = r#"#!/usr/bin/env python3
import json, os, pathlib, sys

state_path = pathlib.Path(os.environ["STENIO_FAKE_GH_STATE"])
prs = json.loads(state_path.read_text()) if state_path.exists() else []
args = sys.argv[1:]
opts = {}
pos = []
for a in args:
    if a.startswith("--") and "=" in a:
        k, v = a[2:].split("=", 1)
        opts[k] = v
    else:
        pos.append(a)

cmd = pos[:2]
if cmd == ["pr", "list"]:
    head = opts.get("head", "")
    repo = opts.get("repo", "")
    found = [{"url": p["url"]} for p in prs if p["head"] == head and p["repo"] == repo]
    print(json.dumps(found))
elif cmd == ["pr", "create"]:
    num = len(prs) + 1
    repo = opts.get("repo", "")
    url = f"https://github.com/{repo}/pull/{num}"
    prs.append({
        "url": url,
        "repo": repo,
        "head": opts.get("head", ""),
        "title": opts.get("title", ""),
        "body": opts.get("body", ""),
        "edits": 0,
    })
    state_path.write_text(json.dumps(prs))
    print(url)
elif cmd == ["pr", "edit"]:
    url = pos[2]
    for p in prs:
        if p["url"] == url:
            if "title" in opts:
                p["title"] = opts["title"]
            if "body" in opts:
                p["body"] = opts["body"]
            p["edits"] += 1
    state_path.write_text(json.dumps(prs))
    print(url)
else:
    sys.stderr.write(f"unexpected gh args: {args}\n")
    sys.exit(2)
"#;

struct Harness {
    root: PathBuf,
    home: PathBuf,
    host_bin: PathBuf,
    origin: PathBuf,
    source: PathBuf,
    gh_state: PathBuf,
    bwrap_log: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("git must start");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn write_exec(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, content).expect("write script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod script");
}

fn find_tool(name: &str) -> PathBuf {
    let out = Command::new("which")
        .arg(name)
        .output()
        .expect("which must run");
    assert!(out.status.success(), "{name} must exist on PATH");
    PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
}

impl Harness {
    fn new(name: &str, files: &[(&str, &str, bool)]) -> Self {
        let seq = TEST_NONCE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("srp-{name}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let host_bin = root.join("host-bin");
        let origin = root.join("origin.git");
        let seed = root.join("seed");
        let source = root.join("source");
        for dir in [&home, &host_bin, &origin, &seed] {
            fs::create_dir_all(dir).expect("create harness dir");
        }
        write_exec(&home.join(".local/bin/bwrap"), PUBLISH_BWRAP);
        write_exec(&host_bin.join("gh"), FAKE_GH);
        write_exec(&host_bin.join("git"), FAKE_GIT);
        // Link the host rustup/cargo toolchain into the test HOME so `cargo fmt` and `cargo build`
        // run inside the stand-in sandbox with the exact same PATH layout as a real run.
        let real_home = PathBuf::from(std::env::var("HOME").expect("HOME set"));
        let real_rustup = std::env::var_os("RUSTUP_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| real_home.join(".rustup"));
        if real_rustup.exists() {
            symlink(&real_rustup, home.join(".rustup")).expect("symlink .rustup");
        }
        let cargo_bin = home.join(".cargo/bin");
        fs::create_dir_all(&cargo_bin).expect("create cargo bin");
        // `cargo fmt` is the external subcommand `cargo-fmt`: a CI runner has it only beside the
        // other proxies in `~/.cargo/bin`, so the test HOME must carry it too.
        for tool in ["cargo", "cargo-fmt", "rustc", "rustfmt"] {
            let real = find_tool(tool);
            symlink(real, cargo_bin.join(tool)).expect("symlink rust tool");
        }

        run_git(&origin, &["init", "--bare", "--quiet", "-b", "main"]);
        run_git(&seed, &["init", "--quiet", "-b", "main"]);
        for (rel, content, exec) in files {
            let path = seed.join(rel);
            if *exec {
                write_exec(&path, content);
            } else {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent).expect("create seed parent");
                }
                fs::write(&path, content).expect("write seed file");
            }
        }
        run_git(&seed, &["add", "."]);
        run_git(
            &seed,
            &[
                "-c",
                "user.name=Seed",
                "-c",
                "user.email=seed@example.invalid",
                "commit",
                "--quiet",
                "-m",
                "initial commit",
            ],
        );
        run_git(
            &seed,
            &["remote", "add", "origin", origin.to_str().expect("utf8")],
        );
        run_git(&seed, &["push", "--quiet", "-u", "origin", "main"]);

        let clone = Command::new("git")
            .args([
                "clone",
                "--quiet",
                origin.to_str().expect("utf8"),
                source.to_str().expect("utf8"),
            ])
            .output()
            .expect("clone source");
        assert!(clone.status.success());
        run_git(
            &source,
            &[
                "remote",
                "set-url",
                "origin",
                "https://github.com/probe/publish.git",
            ],
        );

        Harness {
            gh_state: root.join("gh-prs.json"),
            bwrap_log: root.join("bwrap.log"),
            root,
            home,
            host_bin,
            origin,
            source,
        }
    }

    fn advance_origin_main(&self, rel: &str, content: &str, message: &str) -> String {
        let tmp = self
            .root
            .join(format!("advance-{}", message.replace(' ', "_")));
        let _ = fs::remove_dir_all(&tmp);
        let clone = Command::new("git")
            .args([
                "clone",
                "--quiet",
                self.origin.to_str().expect("utf8"),
                tmp.to_str().expect("utf8"),
            ])
            .output()
            .expect("clone origin");
        assert!(clone.status.success());
        let path = tmp.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(&path, content).expect("write origin file");
        run_git(&tmp, &["add", "."]);
        run_git(
            &tmp,
            &[
                "-c",
                "user.name=Main",
                "-c",
                "user.email=main@example.invalid",
                "commit",
                "--quiet",
                "-m",
                message,
            ],
        );
        run_git(&tmp, &["push", "--quiet", "origin", "main"]);
        run_git(&tmp, &["rev-parse", "HEAD"])
    }

    fn run_shell(&self, script: &str) -> Output {
        let path = format!(
            "{}:{}:{}",
            self.host_bin.display(),
            self.home.join(".local/bin").display(),
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string())
        );
        Command::new(env!("CARGO_BIN_EXE_stenio"))
            .args([
                "run",
                "--harness",
                "none",
                "--net",
                "none",
                "--no-ledger",
                "--no-cache",
                "--repo",
                self.source.to_str().expect("utf8"),
                "--pass-env",
                "STENIO_TEST_BIN",
                "--pass-env",
                "STENIO_BWRAP_LOG",
                "--",
                "/bin/bash",
                "-euo",
                "pipefail",
                "-c",
                script,
            ])
            .current_dir(&self.root)
            .env("HOME", &self.home)
            .env("PATH", path)
            .env("STENIO_TEST_BIN", env!("CARGO_BIN_EXE_stenio"))
            .env("STENIO_FAKE_GH_STATE", &self.gh_state)
            .env("STENIO_FAKE_ORIGIN", &self.origin)
            .env("STENIO_BWRAP_LOG", &self.bwrap_log)
            .env_remove("STENIO_RUN_IPC")
            .env_remove("STENIO_HUB_DB")
            .env_remove("STENIO_HUB_CONFIG")
            .env_remove("XDG_STATE_HOME")
            .env_remove("XDG_CACHE_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .stdin(Stdio::null())
            .output()
            .expect("stenio run must start")
    }

    fn prs(&self) -> Vec<serde_json::Value> {
        if !self.gh_state.is_file() {
            return Vec::new();
        }
        serde_json::from_str(&fs::read_to_string(&self.gh_state).expect("read gh state"))
            .expect("parse gh state")
    }

    fn bwrap_calls(&self) -> String {
        fs::read_to_string(&self.bwrap_log).unwrap_or_default()
    }
}

const MINI_CARGO: &str = r#"[package]
name = "mini"
version = "0.1.0"
edition = "2024"
"#;

const CLEAN_MAIN_RS: &str = "fn main() {\n    println!(\"ok\");\n}\n";

#[test]
fn formatting_diff_is_refused_and_fixed_branch_publishes() {
    let h = Harness::new(
        "fmt",
        &[
            ("Cargo.toml", MINI_CARGO, false),
            ("src/main.rs", CLEAN_MAIN_RS, false),
        ],
    );

    let out = h.run_shell(
        r#"
        git checkout -q -b agent/fmt-check
        printf 'fn main(){let x=1;println!("{}",x);}\n' > src/main.rs
        git -c user.name=A -c user.email=a@test commit -qam "unformatted"
        if "$STENIO_TEST_BIN" run publish --branch agent/fmt-check --title "fmt test" 2>refusal.err; then
            echo "EXPECTED REFUSAL" >&2
            exit 99
        fi
        cat refusal.err >&2
        echo "---FIXING---" >&2
        cargo fmt
        git -c user.name=A -c user.email=a@test commit -qam "formatted"
        "$STENIO_TEST_BIN" run publish --branch agent/fmt-check --title "fmt test"
        "#,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "expected fixed branch to publish\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let (before_fix, after_fix) = stderr.split_once("---FIXING---").expect("marker present");
    assert!(
        before_fix.contains("refused:") && before_fix.contains("cargo fmt --check failed"),
        "expected formatting refusal before fix:\n{before_fix}"
    );
    assert!(
        after_fix.contains("cargo fmt --check: ok")
            && after_fix
                .contains("scripts/gate-self-check.sh: skipped (no scripts/gate-self-check.sh)"),
        "expected gate notes after fix:\n{after_fix}"
    );
    assert!(stdout.contains("https://github.com/probe/publish/pull/1"));
    let prs = h.prs();
    assert_eq!(prs.len(), 1);
    assert_eq!(
        prs[0]["edits"], 0,
        "already-published head must not be auto-published again"
    );
    assert!(
        h.bwrap_calls().contains("publish-check"),
        "publish-check must execute inside the sandbox:\n{}",
        h.bwrap_calls()
    );
}

#[test]
fn dry_finding_over_baseline_with_branch_release_binary_is_refused_and_fixed_publishes() {
    // The fixture's own release binary counts DRY errors in the branch; `scripts/gate-self-check.sh`
    // runs the built binary `$2` (proving it uses the branch's own release binary) against
    // `governance/gate-baseline.json`.
    let gate_script = r#"#!/usr/bin/env bash
set -euo pipefail
root=${1:-.}
bin=${2:-}
if [ -z "$bin" ] || [ ! -x "$bin" ]; then
    echo "missing branch release binary: $bin" >&2
    exit 2
fi
case "$bin" in
    */release/mini) ;;
    *) echo "expected branch release binary, got: $bin" >&2; exit 2 ;;
esac
errors=$("$bin" "$root")
baseline=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["errors"])' "$root/governance/gate-baseline.json")
echo "gate on its own tree: $errors error(s), baseline $baseline"
if [ "$errors" -gt "$baseline" ]; then
    echo "ARCH-DRY-DUPLICATION: $errors error(s) exceeds baseline $baseline"
    exit 1
fi
echo "ok: within baseline"
"#;
    let bin_main = r#"fn main() {
    let root = std::env::args().nth(1).unwrap_or_else(|| ".".to_string());
    let text = std::fs::read_to_string(format!("{root}/src/lib.rs")).unwrap_or_default();
    let count = if text.contains("DUPLICATE_BLOCK") { 10 } else { 8 };
    println!("{count}");
}
"#;
    let h = Harness::new(
        "dry",
        &[
            ("Cargo.toml", MINI_CARGO, false),
            ("src/main.rs", bin_main, false),
            ("src/lib.rs", "pub fn ok() {}\n", false),
            ("governance/gate-baseline.json", "{\"errors\": 8}\n", false),
            ("scripts/gate-self-check.sh", gate_script, true),
        ],
    );

    let out = h.run_shell(
        r#"
        git checkout -q -b agent/dry-check
        printf 'pub fn a() { let _ = "DUPLICATE_BLOCK"; }\n' > src/lib.rs
        cargo fmt
        git -c user.name=A -c user.email=a@test commit -qam "adds dry debt"
        if "$STENIO_TEST_BIN" run publish --branch agent/dry-check --title "dry test" 2>refusal.err; then
            echo "EXPECTED REFUSAL" >&2
            exit 99
        fi
        cat refusal.err >&2
        echo "---FIXING---" >&2
        printf 'pub fn a() {}\n' > src/lib.rs
        cargo fmt
        git -c user.name=A -c user.email=a@test commit -qam "removes dry debt"
        "$STENIO_TEST_BIN" run publish --branch agent/dry-check --title "dry test"
        "#,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "expected fixed branch to publish\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let (before_fix, after_fix) = stderr.split_once("---FIXING---").expect("marker present");
    assert!(
        before_fix.contains("refused:")
            && before_fix.contains("scripts/gate-self-check.sh failed")
            && before_fix.contains("ARCH-DRY-DUPLICATION: 10 error(s) exceeds baseline 8"),
        "expected DRY baseline refusal before fix:\n{before_fix}"
    );
    assert!(
        after_fix.contains("cargo fmt --check: ok")
            && after_fix.contains("scripts/gate-self-check.sh: ok"),
        "expected both gates ok after fix:\n{after_fix}"
    );
    assert!(stdout.contains("https://github.com/probe/publish/pull/1"));
    assert_eq!(h.prs().len(), 1);
}

#[test]
fn conflict_with_main_is_refused_and_clean_merge_publishes_and_updates_pr() {
    let h = Harness::new("conflict", &[("README.md", "line 1\n", false)]);
    let main_tip = h.advance_origin_main("README.md", "from origin main\n", "main edit");
    let main_tip2 = h.advance_origin_main("EXTRA.txt", "extra from main\n", "main extra");
    assert_ne!(main_tip, main_tip2);

    let out = h.run_shell(
        r#"
        git checkout -q -b agent/conflict-test
        printf 'from agent branch\n' > README.md
        git -c user.name=A -c user.email=a@test commit -qam "conflicting edit"
        if "$STENIO_TEST_BIN" run publish --branch agent/conflict-test --title "conflict test" 2>refusal.err; then
            echo "EXPECTED REFUSAL" >&2
            exit 99
        fi
        cat refusal.err >&2
        echo "---RESOLVING---" >&2
        # Revert conflicting change and make a non-conflicting change so origin/main merges cleanly.
        git reset -q --hard HEAD~1
        printf 'agent work\n' > WORK.txt
        git add WORK.txt
        git -c user.name=A -c user.email=a@test commit -qm "non-conflicting work"
        "$STENIO_TEST_BIN" run publish --branch agent/conflict-test --title "conflict test"
        echo "---UPDATING---" >&2
        printf 'more agent work\n' >> WORK.txt
        git -c user.name=A -c user.email=a@test commit -qam "follow-up commit"
        "$STENIO_TEST_BIN" run publish --branch agent/conflict-test --title "conflict test v2"
        "#,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "expected resolved branch to publish and update\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let (before, rest) = stderr
        .split_once("---RESOLVING---")
        .expect("resolving marker");
    assert!(
        before.contains("refused:") && before.contains("merge conflict with origin/main"),
        "expected merge conflict refusal:\n{before}"
    );
    let (first_pub, second_pub) = rest.split_once("---UPDATING---").expect("updating marker");
    assert!(
        first_pub.contains("merge origin/main: merged cleanly"),
        "expected clean merge note:\n{first_pub}"
    );
    assert!(
        first_pub.contains("cargo fmt --check: skipped (no Cargo.toml)")
            && first_pub
                .contains("scripts/gate-self-check.sh: skipped (no scripts/gate-self-check.sh)"),
        "non-applicable checks must be reported:\n{first_pub}"
    );
    assert!(
        second_pub.contains("merge origin/main: merged cleanly"),
        "expected clean merge on update:\n{second_pub}"
    );

    // Verify the pushed branch on origin contains origin/main's EXTRA.txt and agent's WORK.txt.
    let pushed_files = run_git(
        &h.origin,
        &["ls-tree", "--name-only", "refs/heads/agent/conflict-test"],
    );
    assert!(
        pushed_files.contains("EXTRA.txt") && pushed_files.contains("WORK.txt"),
        "pushed branch must contain merged main and agent work:\n{pushed_files}"
    );
    let prs = h.prs();
    assert_eq!(
        prs.len(),
        1,
        "re-publish must update existing PR, not create a second: {prs:?}"
    );
    assert_eq!(prs[0]["title"], "conflict test v2");
    assert_eq!(prs[0]["edits"], 1);
}

#[test]
fn supervisor_auto_publishes_clean_commit_when_session_ends_without_publishing() {
    let h = Harness::new("autopub", &[("README.md", "hello\n", false)]);

    let out = h.run_shell(
        r#"
        git checkout -q -b agent/forgot-publish
        printf 'work\n' > NOTE.txt
        git add NOTE.txt
        git -c user.name=A -c user.email=a@test commit -qm "feat: auto publish me"
        "#,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "supervisor auto-publish must succeed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stderr.contains(
            "auto-published agent/forgot-publish: https://github.com/probe/publish/pull/1"
        ),
        "expected auto-publish notice:\n{stderr}"
    );
    let prs = h.prs();
    assert_eq!(prs.len(), 1, "expected 1 auto-published PR: {prs:?}");
    assert_eq!(prs[0]["head"], "agent/forgot-publish");
    assert_eq!(prs[0]["title"], "feat: auto publish me");
    let bwrap = h.bwrap_calls();
    assert!(
        bwrap.contains("publish-state") && bwrap.contains("publish-check"),
        "both state inspection and checks must run inside the sandbox:\n{bwrap}"
    );
}

#[test]
fn supervisor_auto_publish_skips_dirty_tree_and_refuses_bad_fmt() {
    let h = Harness::new(
        "autodirty",
        &[
            ("Cargo.toml", MINI_CARGO, false),
            ("src/main.rs", CLEAN_MAIN_RS, false),
        ],
    );

    // Dirty tree with a commit: must NOT auto-publish.
    let dirty = h.run_shell(
        r#"
        git checkout -q -b agent/dirty
        printf 'dirty\n' > UNTRACKED.txt
        printf '// ok\nfn main() {\n    println!("ok");\n}\n' > src/main.rs
        git -c user.name=A -c user.email=a@test commit -qam "clean commit but dirty tree"
        "#,
    );
    assert!(
        dirty.status.success(),
        "dirty run exits cleanly without auto-publishing:\n{}",
        String::from_utf8_lossy(&dirty.stderr)
    );
    assert!(
        h.prs().is_empty(),
        "dirty worktree must not auto-publish: {:?}",
        h.prs()
    );

    // Clean commit with a formatting diff: supervisor auto-publish must refuse it.
    let bad_fmt = h.run_shell(
        r#"
        git checkout -q -b agent/auto-bad-fmt
        printf 'fn main(){println!("bad");}\n' > src/main.rs
        git -c user.name=A -c user.email=a@test commit -qam "bad fmt"
        "#,
    );
    let stderr = String::from_utf8_lossy(&bad_fmt.stderr);
    assert!(
        !bad_fmt.status.success(),
        "auto-publish with formatting diff must fail:\n{stderr}"
    );
    assert!(
        stderr.contains("auto-publish of agent/auto-bad-fmt refused:")
            && stderr.contains("cargo fmt --check failed"),
        "expected auto-publish fmt refusal:\n{stderr}"
    );
    assert!(h.prs().is_empty(), "refused auto-publish must create no PR");
}
