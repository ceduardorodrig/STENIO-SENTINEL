//! End-to-end tests for GB-840 (`pre-release` and `release-engine --auto` run `engine-gate`
//! before any tag exists) and GB-841 (`release-engine` syncs the audited source tree and runs
//! the installed binary's `--guardian` from outside the build checkout as its last step).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use stenio_sentinel::release_engine::{Real, Status, sync_source_tree};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_stenio")
}

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> std::io::Result<Self> {
        let dir =
            std::env::temp_dir().join(format!("stenio-relgates-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git_ok(dir: &Path, args: &[&str]) -> bool {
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
        .is_ok_and(|o| o.status.success())
}

fn git_stdout(dir: &Path, args: &[&str]) -> String {
    Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let dest = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &dest)?;
        } else {
            fs::copy(entry.path(), dest)?;
        }
    }
    Ok(())
}

fn write_executable(path: &Path, body: &str) -> std::io::Result<()> {
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

fn has_tag(repo: &Path, origin: &Path, tag: &str) -> bool {
    let local = !git_stdout(repo, &["tag", "-l", tag]).is_empty();
    let remote = !git_stdout(origin, &["tag", "-l", tag]).is_empty();
    local || remote
}

const VALID_AGENTS: &str = "# StenioSentinel\n\n\
1. **One:** first.\n\
2. **Two:** second.\n\
3. **Three:** third.\n\
4. **Four:** fourth.\n\
5. **Five:** fifth.\n";

const DUP_FN: &str = "fn compute_metrics() {\n\
    let alpha = 10;\n\
    let beta = 20;\n\
    let gamma = alpha + beta;\n\
    let delta = gamma * 2;\n\
    let eps = delta - 5;\n\
    let zeta = eps + 7;\n\
    let eta = zeta * zeta;\n\
    println!(\"{alpha} {beta} {gamma} {delta} {eps} {zeta} {eta}\");\n\
}\n";

fn run_cmd(args: &[&str], cwd: &Path, extra_path: Option<&Path>) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args).current_dir(cwd);
    if let Some(dir) = extra_path {
        let prev = std::env::var("PATH").unwrap_or_default();
        cmd.env("PATH", format!("{}:{prev}", dir.display()));
    }
    cmd.output()
        .unwrap_or_else(|e| panic!("failed to run {}: {e}", bin()))
}

/// GB-840: on a tree with one blocking finding (even with a green `ci.yml`), `pre-release` fails
/// naming the finding and `release-engine --auto` refuses before creating any tag; with the
/// finding fixed, both pass.
#[test]
fn gb840_pre_release_and_auto_block_on_one_finding_then_pass_when_fixed() -> std::io::Result<()> {
    let root = TempRoot::new("gb840")?;
    let origin = root.0.join("origin.git");
    let work = root.0.join("work");
    let install_dir = root.0.join("install");
    let fake_bin = root.0.join("bin");
    fs::create_dir_all(&origin)?;
    fs::create_dir_all(work.join("src"))?;
    fs::create_dir_all(work.join(".github/workflows"))?;
    fs::create_dir_all(&install_dir)?;
    fs::create_dir_all(&fake_bin)?;

    write_executable(
        &install_dir.join("stenio"),
        &format!("#!/bin/sh\nexec \"{}\" \"$@\"\n", bin()),
    )?;
    write_executable(
        &fake_bin.join("gh"),
        "#!/bin/sh\nprintf '%s\\n' '[{\"workflowName\":\"ci\",\"status\":\"completed\",\"conclusion\":\"success\"},{\"workflowName\":\"docker\",\"status\":\"completed\",\"conclusion\":\"success\"}]'\n",
    )?;

    assert!(git_ok(&origin, &["init", "-q", "--bare", "-b", "main"]));
    assert!(git_ok(&work, &["init", "-q", "-b", "main"]));
    fs::write(
        work.join("Cargo.toml"),
        "[package]\nname = \"stenio-sentinel\"\nversion = \"0.9.0\"\n",
    )?;
    fs::write(work.join("AGENTS.md"), VALID_AGENTS)?;
    fs::write(
        work.join(".github/workflows/ci.yml"),
        "on: [push]\njobs:\n  v:\n    steps:\n      - name: ok\n        run: \"true\"\n",
    )?;
    fs::write(work.join("src/dup.rs"), DUP_FN)?;
    assert!(git_ok(&work, &["add", "-A"]));
    assert!(git_ok(&work, &["commit", "-q", "-m", "initial"]));
    assert!(git_ok(&work, &["tag", "-a", "-m", "v0.9.0", "v0.9.0"]));
    assert!(git_ok(
        &work,
        &["remote", "add", "origin", &origin.to_string_lossy()]
    ));
    assert!(git_ok(&work, &["push", "-q", "origin", "main", "v0.9.0"]));

    // Bump to 1.0.0 and plant one blocking ARCH-DRY-DUPLICATION finding.
    fs::write(
        work.join("Cargo.toml"),
        "[package]\nname = \"stenio-sentinel\"\nversion = \"1.0.0\"\n",
    )?;
    fs::write(work.join("src/dup.rs"), format!("{DUP_FN}\n{DUP_FN}"))?;
    assert!(git_ok(&work, &["add", "-A"]));
    assert!(git_ok(&work, &["commit", "-q", "-m", "plant duplication"]));
    assert!(git_ok(&work, &["push", "-q", "origin", "main"]));

    let repo_arg = work.to_string_lossy().to_string();
    let inst_arg = install_dir.to_string_lossy().to_string();

    // 1. pre-release must fail at engine-gate naming the blocking finding before any tag exists.
    let pre_red = run_cmd(
        &["pre-release", "--repo", &repo_arg, "--tag", "v1.0.0"],
        &work,
        None,
    );
    let pre_red_out = String::from_utf8_lossy(&pre_red.stdout);
    assert!(
        !pre_red.status.success(),
        "pre-release should fail on blocking finding:\n{pre_red_out}"
    );
    assert!(
        pre_red_out.contains("FAIL engine-gate")
            && pre_red_out.contains("ARCH-DRY-DUPLICATION")
            && pre_red_out.contains("src/dup.rs"),
        "pre-release should name the blocking finding:\n{pre_red_out}"
    );
    assert!(!has_tag(&work, &origin, "v1.0.0"));

    // 2. release-engine --auto --yes must refuse at engine-gate and create no tag.
    let auto_red = run_cmd(
        &[
            "release-engine",
            "--auto",
            "--yes",
            "--repo",
            &repo_arg,
            "--install-dir",
            &inst_arg,
        ],
        &work,
        Some(&fake_bin),
    );
    let auto_red_out = String::from_utf8_lossy(&auto_red.stdout);
    assert!(
        !auto_red.status.success(),
        "release-engine --auto should refuse on blocking finding:\n{auto_red_out}"
    );
    assert!(
        auto_red_out.contains("REFUSE engine-gate")
            && auto_red_out.contains("ARCH-DRY-DUPLICATION"),
        "release-engine --auto should refuse at engine-gate naming the finding:\n{auto_red_out}"
    );
    assert!(
        !has_tag(&work, &origin, "v1.0.0"),
        "release-engine --auto must not create or push a tag when engine-gate fails"
    );

    // 3. Fix the blocking finding: both pre-release and release-engine --auto preflight pass.
    fs::write(work.join("src/dup.rs"), DUP_FN)?;
    assert!(git_ok(&work, &["add", "-A"]));
    assert!(git_ok(&work, &["commit", "-q", "-m", "fix duplication"]));
    assert!(git_ok(&work, &["push", "-q", "origin", "main"]));

    let pre_green = run_cmd(
        &["pre-release", "--repo", &repo_arg, "--tag", "v1.0.0"],
        &work,
        None,
    );
    let pre_green_out = String::from_utf8_lossy(&pre_green.stdout);
    assert!(
        pre_green.status.success(),
        "pre-release should pass once finding is fixed:\n{pre_green_out}"
    );
    assert!(
        pre_green_out.contains("PASS engine-gate") && pre_green_out.contains("0 FAIL"),
        "expected PASS engine-gate and 0 FAIL:\n{pre_green_out}"
    );

    let auto_green = run_cmd(
        &[
            "release-engine",
            "--auto",
            "--dry-run",
            "--repo",
            &repo_arg,
            "--install-dir",
            &inst_arg,
        ],
        &work,
        Some(&fake_bin),
    );
    let auto_green_out = String::from_utf8_lossy(&auto_green.stdout);
    assert!(
        auto_green.status.success(),
        "release-engine --auto preflight should pass once finding is fixed:\n{auto_green_out}"
    );
    assert!(
        auto_green_out.contains("PREFLIGHT ok"),
        "expected PREFLIGHT ok:\n{auto_green_out}"
    );
    Ok(())
}

/// GB-841: `source-sync` fast-forwards a behind audited tree to the release commit (and refuses
/// dirty or diverged trees naming the tree path and fix), after which `--guardian` from an
/// unrelated directory exits 0; the dry-run plan places `source-sync` after `binary-parity` and
/// `installed-guardian` last.
#[test]
fn gb841_source_sync_updates_behind_tree_and_guardian_passes_outside_checkout()
-> std::io::Result<()> {
    let root = TempRoot::new("gb841")?;
    let origin = root.0.join("origin.git");
    let build_repo = root.0.join("build-repo");
    let audited = root.0.join("audited-tree");
    let diverged = root.0.join("diverged-tree");
    let unrelated = root.0.join("unrelated-cwd");
    fs::create_dir_all(&origin)?;
    fs::create_dir_all(&build_repo)?;
    fs::create_dir_all(&unrelated)?;

    assert!(git_ok(&origin, &["init", "-q", "--bare", "-b", "main"]));
    assert!(git_ok(&build_repo, &["init", "-q", "-b", "main"]));

    // Commit 1: full engine sources WITHOUT src/lib.rs (the exact GB-841 stale-tree failure).
    let real_src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    copy_dir(&real_src, &build_repo.join("src"))?;
    fs::remove_file(build_repo.join("src/lib.rs"))?;
    assert!(git_ok(&build_repo, &["add", "-A"]));
    assert!(git_ok(
        &build_repo,
        &["commit", "-q", "-m", "old commit without lib.rs"]
    ));
    assert!(git_ok(
        &build_repo,
        &["remote", "add", "origin", &origin.to_string_lossy()]
    ));
    assert!(git_ok(&build_repo, &["push", "-q", "origin", "main"]));

    // Clone audited and diverged trees at Commit 1 (behind the release).
    assert!(git_ok(
        &root.0,
        &[
            "clone",
            "-q",
            &origin.to_string_lossy(),
            &audited.to_string_lossy()
        ]
    ));
    assert!(git_ok(
        &root.0,
        &[
            "clone",
            "-q",
            &origin.to_string_lossy(),
            &diverged.to_string_lossy()
        ]
    ));

    // Commit 2 in build_repo restores src/lib.rs and pushes to origin.
    fs::copy(real_src.join("lib.rs"), build_repo.join("src/lib.rs"))?;
    assert!(git_ok(&build_repo, &["add", "-A"]));
    assert!(git_ok(&build_repo, &["commit", "-q", "-m", "add lib.rs"]));
    assert!(git_ok(&build_repo, &["push", "-q", "origin", "main"]));
    let release_commit = git_stdout(&build_repo, &["rev-parse", "HEAD"]);
    assert!(!release_commit.is_empty());

    // Before sync: `--guardian` from an unrelated directory fails naming lib.rs.
    let audited_arg = audited.to_string_lossy().to_string();
    let before = run_cmd(&["--guardian", "--path", &audited_arg], &unrelated, None);
    let before_out = String::from_utf8_lossy(&before.stdout);
    assert!(
        !before.status.success() && before_out.contains("core module 'lib.rs' was deleted"),
        "expected guardian to fail on behind tree missing lib.rs:\n{before_out}"
    );

    // Dirty audited tree: source-sync must refuse naming the path and fix.
    fs::write(audited.join("dirty.txt"), "uncommitted\n")?;
    let dirty_res = sync_source_tree(&Real, &audited, "origin", &release_commit);
    assert_eq!(dirty_res.status, Status::Fail);
    assert!(
        dirty_res.detail.contains(&audited_arg) && dirty_res.detail.contains("merge --ff-only"),
        "expected path and fix in dirty failure: {}",
        dirty_res.detail
    );
    fs::remove_file(audited.join("dirty.txt"))?;

    // Clean behind tree: source-sync fast-forwards it to release_commit.
    let synced = sync_source_tree(&Real, &audited, "origin", &release_commit);
    assert_eq!(
        synced.status,
        Status::Pass,
        "sync failed: {}",
        synced.detail
    );
    assert!(synced.detail.contains("fast-forwarded"));
    assert_eq!(git_stdout(&audited, &["rev-parse", "HEAD"]), release_commit);
    assert!(audited.join("src/lib.rs").is_file());

    // After sync: `--guardian` from an unrelated directory exits 0.
    let after = run_cmd(&["--guardian", "--path", &audited_arg], &unrelated, None);
    let after_out = String::from_utf8_lossy(&after.stdout);
    assert!(
        after.status.success(),
        "expected guardian to exit 0 after sync:\n{after_out}"
    );

    // Diverged tree: cannot fast-forward, must fail naming the path and fix.
    fs::write(diverged.join("local.txt"), "diverged\n")?;
    assert!(git_ok(&diverged, &["add", "-A"]));
    assert!(git_ok(
        &diverged,
        &["commit", "-q", "-m", "local diverged commit"]
    ));
    let div_res = sync_source_tree(&Real, &diverged, "origin", &release_commit);
    assert_eq!(div_res.status, Status::Fail);
    assert!(
        div_res
            .detail
            .contains(&diverged.to_string_lossy().to_string())
            && div_res.detail.contains("merge --ff-only"),
        "expected path and fix in diverged failure: {}",
        div_res.detail
    );

    // Dry-run plan confirms `source-sync` after `binary-parity` and `installed-guardian` last.
    let dry = run_cmd(
        &["release-engine", "--tag", "v5.11.1", "--dry-run"],
        &unrelated,
        None,
    );
    let dry_out = String::from_utf8_lossy(&dry.stdout);
    assert!(dry.status.success(), "dry-run failed:\n{dry_out}");
    let plan_names: Vec<&str> = dry_out
        .lines()
        .filter_map(|l| l.trim().strip_prefix("PLAN "))
        .filter_map(|rest| rest.split_whitespace().next())
        .collect();
    let bp = plan_names.iter().position(|n| *n == "binary-parity");
    let ss = plan_names.iter().position(|n| *n == "source-sync");
    assert!(bp.is_some() && ss.is_some() && bp < ss, "{plan_names:?}");
    assert_eq!(
        plan_names.last(),
        Some(&"installed-guardian"),
        "{plan_names:?}"
    );
    Ok(())
}
