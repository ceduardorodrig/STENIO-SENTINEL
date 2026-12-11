//! GB-848 (`HOST-AGENT-CLUTTER-OUTSIDE-SCRATCH`): end-to-end fixture tests and mutation proofs
//! exercising the `stenio` binary for agent clutter detection, owner acceptance, btrfs-excluded
//! plain-directory detection, loose home `*.sh` detection, and report-only guarantees.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

type Fallible = Result<(), Box<dyn std::error::Error>>;

struct FixtureDir(PathBuf);

impl FixtureDir {
    fn new(label: &str) -> std::io::Result<Self> {
        let dir = std::env::temp_dir().join(format!("stenio-gb848-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn write(&self, rel: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, bytes)?;
        Ok(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_stenio(args: &[&str]) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_stenio"))
        .args(args)
        .env_remove("STENIO_RUN_IPC")
        .env_remove("STENIO_IPC")
        .output()
}

fn parse_json(out: &Output) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(serde_json::from_str(&stdout)?)
}

fn finding_paths(doc: &serde_json::Value) -> Vec<(String, String, u64, u64)> {
    doc["findings"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|f| {
                    (
                        f["kind"].as_str().unwrap_or("").to_string(),
                        f["path"].as_str().unwrap_or("").to_string(),
                        f["bytes"].as_u64().unwrap_or(0),
                        f["age_secs"].as_u64().unwrap_or(0),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn clone_outside_scratch_reported_while_inside_scratch_and_declared_repo_are_clean() -> Fallible {
    let fx = FixtureDir::new("clones")?;
    let scan = fx.path().join("data");
    let scratch = scan.join("agent-scratch");

    // 1. Stray clone outside scratch root (full .git dir, known payload, backdated 3 days).
    let stray_head = fx.write("data/stray-clone/.git/HEAD", b"ref: refs/heads/main\n")?;
    let stray_payload = fx.write("data/stray-clone/data.bin", &[b'a'; 8192])?;
    let three_days_ago = SystemTime::now()
        .checked_sub(Duration::from_secs(3 * 86_400 + 60))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    fs::File::options()
        .write(true)
        .open(&stray_head)?
        .set_modified(three_days_ago)?;
    fs::File::options()
        .write(true)
        .open(&stray_payload)?
        .set_modified(three_days_ago)?;

    // 2. Stray git worktree outside scratch root (.git file).
    fx.write("data/wt-check/.git", b"gitdir: /somewhere/else\n")?;
    fx.write("data/wt-check/file.rs", &[b'b'; 1024])?;

    // 3. Same clone inside scratch root (must NOT be reported).
    fx.write(
        "data/agent-scratch/stray-clone/.git/HEAD",
        b"ref: refs/heads/main\n",
    )?;
    fx.write("data/agent-scratch/stray-clone/data.bin", &[b'a'; 8192])?;

    // 4. Declared project repository with its own target/ (must NOT be reported).
    fx.write("data/my-project/.git/HEAD", b"ref: refs/heads/main\n")?;
    fx.write(
        "data/my-project/target/CACHEDIR.TAG",
        b"Signature: 8a477f597d28d172789f06886806bc55\n",
    )?;

    // 5. Legitimate user folder with plain files (must NOT be reported).
    fx.write("data/photos/2026.jpg", &[b'c'; 512])?;

    let scan_s = scan.to_string_lossy().into_owned();
    let scratch_s = scratch.to_string_lossy().into_owned();
    let declared_s = scan.join("my-project").to_string_lossy().into_owned();

    // JSON check.
    let out = run_stenio(&[
        "hostops",
        "agent-clutter",
        "--scan-root",
        &scan_s,
        "--scratch-root",
        &scratch_s,
        "--declared-repo",
        &declared_s,
        "--json",
    ])?;
    // Report-only: exit 0 even with findings.
    assert_eq!(out.status.code(), Some(0));
    let doc = parse_json(&out)?;
    assert_eq!(
        doc["rule"].as_str(),
        Some("HOST-AGENT-CLUTTER-OUTSIDE-SCRATCH")
    );
    assert_eq!(doc["mode"].as_str(), Some("report-only"));

    let items = finding_paths(&doc);
    assert_eq!(
        items.len(),
        2,
        "expected stray-clone and wt-check: {items:?}"
    );
    let stray = items
        .iter()
        .find(|(_, p, _, _)| p.ends_with("/data/stray-clone"))
        .ok_or("stray-clone missing")?;
    assert_eq!(stray.0, "clone");
    assert!(
        stray.2 >= 8192,
        "expected payload size >= 8192, got {}",
        stray.2
    );
    assert!(
        items
            .iter()
            .any(|(k, p, _, _)| k == "clone" && p.ends_with("/data/wt-check")),
        "worktree clone missing: {items:?}"
    );
    assert!(
        !items.iter().any(|(_, p, _, _)| p.contains("agent-scratch")),
        "scratch clone must not be reported: {items:?}"
    );
    assert!(
        !items.iter().any(|(_, p, _, _)| p.contains("my-project")),
        "declared repo must not be reported: {items:?}"
    );
    assert!(
        !items.iter().any(|(_, p, _, _)| p.contains("photos")),
        "normal user folder must not be reported: {items:?}"
    );

    // Human-readable output reports path, size, age, and exits 0 without deleting anything.
    let text_out = run_stenio(&[
        "hostops",
        "agent-clutter",
        "--scan-root",
        &scan_s,
        "--scratch-root",
        &scratch_s,
        "--declared-repo",
        &declared_s,
    ])?;
    assert_eq!(text_out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(stdout.contains("stray-clone"), "{stdout}");
    assert!(stdout.contains("size="), "{stdout}");
    assert!(stdout.contains("age="), "{stdout}");
    assert!(stdout.contains("report-only"), "{stdout}");
    assert!(
        stray_payload.is_file(),
        "report-only check must never delete files"
    );

    // Mutation proof: removing my-project from --declared-repo causes it to be reported.
    let mutated = run_stenio(&[
        "hostops",
        "agent-clutter",
        "--scan-root",
        &scan_s,
        "--scratch-root",
        &scratch_s,
        "--json",
    ])?;
    assert_eq!(mutated.status.code(), Some(0));
    let mutated_items = finding_paths(&parse_json(&mutated)?);
    assert!(
        mutated_items
            .iter()
            .any(|(k, p, _, _)| k == "clone" && p.ends_with("/data/my-project")),
        "undeclared repo must be reported once removed from declared_repos: {mutated_items:?}"
    );
    Ok(())
}

#[test]
fn build_output_and_task_folders_detected_without_flagging_normal_dirs() -> Fallible {
    let fx = FixtureDir::new("evidence-patterns")?;
    let scan = fx.path().join("mnt");
    let scratch = scan.join("agent-scratch");

    // Evidence patterns from GB-848:
    fx.write("mnt/work/repo-a/.git/HEAD", b"ref: refs/heads/main\n")?;
    fx.write("mnt/work/repo-a/big.bin", &[b'w'; 4096])?;
    fx.write("mnt/agentic-ai-tmp/blob.bin", &[b't'; 2048])?;
    fx.write("mnt/homelab/.agents-work/run.log", b"log\n")?;
    fx.write("mnt/homelab/real-repo/.git/HEAD", b"ref: refs/heads/main\n")?;
    fx.write("mnt/.cache/stenio-run/20261211/out.bin", &[b's'; 1024])?;
    fx.write("mnt/cargo-target-wt736/debug/app", &[b'c'; 3072])?;
    fx.write(
        "mnt/orphan/target/CACHEDIR.TAG",
        b"Signature: 8a477f597d28d172789f06886806bc55\n",
    )?;

    // Non-clutter directories that MUST NOT be flagged:
    // - plain `target` folder with no Cargo markers
    fx.write("mnt/archery/target/scores.txt", b"10 10 9\n")?;
    // - a `work` folder containing plain user documents (no clones/targets/agent dirs)
    fx.write("mnt/personal/work/taxes.txt", b"2026\n")?;

    let scan_s = scan.to_string_lossy().into_owned();
    let scratch_s = scratch.to_string_lossy().into_owned();
    let declared_s = scan
        .join("homelab/real-repo")
        .to_string_lossy()
        .into_owned();

    let out = run_stenio(&[
        "hostops",
        "agent-clutter",
        "--scan-root",
        &scan_s,
        "--scratch-root",
        &scratch_s,
        "--declared-repo",
        &declared_s,
        "--json",
    ])?;
    assert_eq!(out.status.code(), Some(0));
    let items = finding_paths(&parse_json(&out)?);

    let has = |kind: &str, suffix: &str| {
        items
            .iter()
            .any(|(k, p, _, _)| k == kind && p.ends_with(suffix))
    };

    assert!(has("task-folder", "/mnt/work"), "{items:?}");
    // Must not double-report repo-a nested inside the already-flagged /mnt/work.
    assert!(
        !items
            .iter()
            .any(|(_, p, _, _)| p.ends_with("/mnt/work/repo-a")),
        "nested clone inside flagged work/ should not be double-reported: {items:?}"
    );
    assert!(has("task-folder", "/mnt/agentic-ai-tmp"), "{items:?}");
    assert!(has("task-folder", "/mnt/homelab/.agents-work"), "{items:?}");
    assert!(has("task-folder", "/mnt/.cache/stenio-run"), "{items:?}");
    assert!(has("build-output", "/mnt/cargo-target-wt736"), "{items:?}");
    assert!(has("build-output", "/mnt/orphan/target"), "{items:?}");

    assert!(
        !items.iter().any(|(_, p, _, _)| p.contains("real-repo")),
        "{items:?}"
    );
    assert!(
        !items.iter().any(|(_, p, _, _)| p.contains("archery")),
        "{items:?}"
    );
    assert!(
        !items.iter().any(|(_, p, _, _)| p.contains("personal")),
        "{items:?}"
    );
    Ok(())
}

#[test]
fn owner_can_accept_a_folder_once_so_it_is_never_reported_again() -> Fallible {
    let fx = FixtureDir::new("accept")?;
    let scan = fx.path().join("data");
    let scratch = scan.join("agent-scratch");
    let accepted_file = fx.path().join("accepted.txt");

    fx.write("data/owner-clone/.git/HEAD", b"ref: refs/heads/main\n")?;
    fx.write("data/other-clone/.git/HEAD", b"ref: refs/heads/main\n")?;

    let scan_s = scan.to_string_lossy().into_owned();
    let scratch_s = scratch.to_string_lossy().into_owned();
    let accepted_s = accepted_file.to_string_lossy().into_owned();
    let owner_clone_s = scan.join("owner-clone").to_string_lossy().into_owned();

    // Before acceptance: both clones are reported.
    let before = run_stenio(&[
        "hostops",
        "agent-clutter",
        "--scan-root",
        &scan_s,
        "--scratch-root",
        &scratch_s,
        "--accepted",
        &accepted_s,
        "--json",
    ])?;
    assert_eq!(finding_paths(&parse_json(&before)?).len(), 2);

    // Accept owner-clone once.
    let acc1 = run_stenio(&[
        "hostops",
        "agent-clutter",
        "accept",
        &owner_clone_s,
        "--accepted",
        &accepted_s,
        "--reason",
        "legitimate owner mirror",
    ])?;
    assert_eq!(acc1.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&acc1.stdout).contains("ACCEPTED"),
        "{}",
        String::from_utf8_lossy(&acc1.stdout)
    );

    // Repeating accept is idempotent (no duplicate entry).
    let acc2 = run_stenio(&[
        "hostops",
        "agent-clutter",
        "accept",
        &owner_clone_s,
        "--accepted",
        &accepted_s,
    ])?;
    assert_eq!(acc2.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&acc2.stdout).contains("ALREADY ACCEPTED"),
        "{}",
        String::from_utf8_lossy(&acc2.stdout)
    );
    let content = fs::read_to_string(&accepted_file)?;
    assert_eq!(
        content.lines().count(),
        1,
        "accepted file must not duplicate lines: {content}"
    );

    // After acceptance: owner-clone is silenced, other-clone is still reported.
    let after = run_stenio(&[
        "hostops",
        "agent-clutter",
        "--scan-root",
        &scan_s,
        "--scratch-root",
        &scratch_s,
        "--accepted",
        &accepted_s,
        "--json",
    ])?;
    let after_items = finding_paths(&parse_json(&after)?);
    assert_eq!(after_items.len(), 1, "{after_items:?}");
    assert!(after_items[0].1.ends_with("/data/other-clone"));

    // Mutation proof: clearing the accepted file flips owner-clone back to reported.
    fs::write(&accepted_file, "")?;
    let unaccepted = run_stenio(&[
        "hostops",
        "agent-clutter",
        "--scan-root",
        &scan_s,
        "--scratch-root",
        &scratch_s,
        "--accepted",
        &accepted_s,
        "--json",
    ])?;
    assert_eq!(finding_paths(&parse_json(&unaccepted)?).len(), 2);
    Ok(())
}

#[test]
fn btrfs_excluded_recreated_as_plain_dir_is_reported() -> Fallible {
    let fx = FixtureDir::new("btrfs")?;
    let scratch = fx.path().join("agent-scratch");
    let cache = fx.path().join("stenio-run");
    let missing = fx.path().join("not-present");
    let subvols = fx.path().join("subvolumes.txt");

    fx.write("agent-scratch/file.bin", &[b'x'; 2048])?;
    fx.write("stenio-run/run.bin", &[b'y'; 512])?;

    let scratch_s = scratch.to_string_lossy().into_owned();
    let cache_s = cache.to_string_lossy().into_owned();
    let missing_s = missing.to_string_lossy().into_owned();
    let subvols_s = subvols.to_string_lossy().into_owned();

    // Healthy state: both existing dirs are declared btrfs subvolumes -> 0 findings.
    fs::write(&subvols, format!("{scratch_s}\n{cache_s}\n"))?;
    let healthy = run_stenio(&[
        "hostops",
        "agent-clutter",
        "--scratch-root",
        &scratch_s,
        "--btrfs-excluded",
        &scratch_s,
        "--btrfs-excluded",
        &cache_s,
        "--btrfs-excluded",
        &missing_s,
        "--subvolumes-file",
        &subvols_s,
        "--json",
    ])?;
    assert_eq!(healthy.status.code(), Some(0));
    assert!(
        finding_paths(&parse_json(&healthy)?).is_empty(),
        "healthy subvolumes must not be reported"
    );

    // Mutation proof: agent-scratch recreated as plain directory (missing from subvolumes list).
    fs::write(&subvols, format!("{cache_s}\n"))?;
    let recreated = run_stenio(&[
        "hostops",
        "agent-clutter",
        "--scratch-root",
        &scratch_s,
        "--btrfs-excluded",
        &scratch_s,
        "--btrfs-excluded",
        &cache_s,
        "--btrfs-excluded",
        &missing_s,
        "--subvolumes-file",
        &subvols_s,
        "--json",
    ])?;
    assert_eq!(recreated.status.code(), Some(0));
    let items = finding_paths(&parse_json(&recreated)?);
    assert_eq!(items.len(), 1, "{items:?}");
    assert_eq!(items[0].0, "btrfs-plain-dir");
    assert!(items[0].1.ends_with("/agent-scratch"));
    assert!(items[0].2 >= 2048);
    Ok(())
}

#[test]
fn loose_shell_scripts_in_home_directory_are_reported() -> Fallible {
    let fx = FixtureDir::new("home-sh")?;
    let home = fx.path().join("home");
    let accepted = fx.path().join("accepted.txt");

    // Per 2026-12-11 correction, no *.sh is expected loose in home (even owner-latest.sh).
    fx.write("home/owner-latest.sh", b"#!/bin/sh\necho handover\n")?;
    fx.write("home/tmp-fix.sh", b"#!/bin/sh\necho fix\n")?;
    fx.write("home/notes.txt", b"plain text\n")?;
    fx.write("home/.bashrc", b"export PATH=$PATH\n")?;
    fx.write("home/bin/nested.sh", b"#!/bin/sh\necho nested\n")?;
    fs::create_dir_all(home.join("dir-named.sh"))?;

    let home_s = home.to_string_lossy().into_owned();
    let accepted_s = accepted.to_string_lossy().into_owned();

    let out = run_stenio(&[
        "hostops",
        "agent-clutter",
        "--home",
        &home_s,
        "--accepted",
        &accepted_s,
        "--json",
    ])?;
    assert_eq!(out.status.code(), Some(0));
    let items = finding_paths(&parse_json(&out)?);
    assert_eq!(items.len(), 2, "{items:?}");
    assert!(items.iter().all(|(k, _, _, _)| k == "loose-home-script"));
    assert!(
        items
            .iter()
            .any(|(_, p, _, _)| p.ends_with("/home/owner-latest.sh"))
    );
    assert!(
        items
            .iter()
            .any(|(_, p, _, _)| p.ends_with("/home/tmp-fix.sh"))
    );

    // Accepting one script silences only that script.
    let fix_s = home.join("tmp-fix.sh").to_string_lossy().into_owned();
    let acc = run_stenio(&[
        "hostops",
        "agent-clutter",
        "accept",
        &fix_s,
        "--accepted",
        &accepted_s,
    ])?;
    assert_eq!(acc.status.code(), Some(0));

    let after = run_stenio(&[
        "hostops",
        "agent-clutter",
        "--home",
        &home_s,
        "--accepted",
        &accepted_s,
        "--json",
    ])?;
    let after_items = finding_paths(&parse_json(&after)?);
    assert_eq!(after_items.len(), 1, "{after_items:?}");
    assert!(after_items[0].1.ends_with("/home/owner-latest.sh"));

    // Mutation proof: removing the remaining loose *.sh yields 0 findings.
    fs::remove_file(home.join("owner-latest.sh"))?;
    let clean = run_stenio(&[
        "hostops",
        "agent-clutter",
        "--home",
        &home_s,
        "--accepted",
        &accepted_s,
        "--json",
    ])?;
    assert!(finding_paths(&parse_json(&clean)?).is_empty());
    Ok(())
}

#[test]
fn config_file_explain_and_invalid_inputs() -> Fallible {
    let fx = FixtureDir::new("config")?;
    let data = fx.path().join("data");
    let scratch = data.join("scratch");
    let home = fx.path().join("home");
    let repo = data.join("declared");
    let accepted_dir = data.join("kept-tmp");

    fx.write("data/stray-tmp/a.bin", &[b'z'; 512])?;
    fx.write("data/kept-tmp/b.bin", &[b'k'; 512])?;
    fx.write("data/declared/.git/HEAD", b"ref: refs/heads/main\n")?;
    fx.write("data/scratch/ok-tmp/c.bin", &[b's'; 512])?;
    fx.write("home/stray.sh", b"#!/bin/sh\n")?;

    let cfg_path = fx.write(
        "agent-clutter.toml",
        format!(
            "scratch_root = {:?}\n\
             scan_roots = [{:?}]\n\
             home_dir = {:?}\n\
             declared_repos = [{:?}]\n\
             accepted = [{:?}]\n\
             max_depth = 3\n",
            scratch.to_string_lossy(),
            data.to_string_lossy(),
            home.to_string_lossy(),
            repo.to_string_lossy(),
            accepted_dir.to_string_lossy(),
        )
        .as_bytes(),
    )?;

    let cfg_s = cfg_path.to_string_lossy().into_owned();
    let out = run_stenio(&["hostops", "agent-clutter", "--config", &cfg_s, "--json"])?;
    assert_eq!(out.status.code(), Some(0));
    let items = finding_paths(&parse_json(&out)?);
    assert_eq!(items.len(), 2, "{items:?}");
    assert!(
        items
            .iter()
            .any(|(k, p, _, _)| k == "task-folder" && p.ends_with("/data/stray-tmp"))
    );
    assert!(
        items
            .iter()
            .any(|(k, p, _, _)| k == "loose-home-script" && p.ends_with("/home/stray.sh"))
    );

    // Unknown TOML key fails closed with exit 2.
    let bad_cfg = fx.write("bad.toml", b"unknown_option = true\n")?;
    let bad_s = bad_cfg.to_string_lossy().into_owned();
    let bad_out = run_stenio(&["hostops", "agent-clutter", "--config", &bad_s])?;
    assert_eq!(bad_out.status.code(), Some(2));

    // Missing explicit --config exits 2.
    let missing_s = fx.path().join("nope.toml").to_string_lossy().into_owned();
    let missing_out = run_stenio(&["hostops", "agent-clutter", "--config", &missing_s])?;
    assert_eq!(missing_out.status.code(), Some(2));

    // Missing path argument to `accept` exits 2.
    let bad_accept = run_stenio(&["hostops", "agent-clutter", "accept"])?;
    assert_eq!(bad_accept.status.code(), Some(2));

    // `--explain HOST-AGENT-CLUTTER-OUTSIDE-SCRATCH` works.
    let explain = run_stenio(&["--explain", "HOST-AGENT-CLUTTER-OUTSIDE-SCRATCH"])?;
    assert_eq!(explain.status.code(), Some(0));
    let explain_out = String::from_utf8_lossy(&explain.stdout);
    assert!(
        explain_out.contains("HOST-AGENT-CLUTTER-OUTSIDE-SCRATCH"),
        "{explain_out}"
    );
    Ok(())
}
