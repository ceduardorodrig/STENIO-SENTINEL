//! GB-354 (replay receipts) and GB-355 (text hygiene) through the built binary.

use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

type Fallible = May<()>;

/// A test step that returns a value.
type May<T> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    root: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::set_permissions(self.db(), fs::Permissions::from_mode(0o600));
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The embedded declaration without its quota sources.
fn config_head() -> &'static str {
    let text = include_str!("../src/hub/defaults.toml");
    text.split("[[quota.source]]").next().unwrap_or(text)
}

fn row(n: usize) -> String {
    format!("| **GB-00{n}** | fixture item {n} | [`area.md`](area.md) | 🟡 | open | a | — |\n")
}

impl Fixture {
    /// A temporary vault with the queue rows GB-001 to GB-006 and its own ledger.
    fn new(label: &str) -> std::io::Result<Self> {
        let root = std::env::temp_dir().join(format!("stenio-hub-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let gov = root.join("vault/governance");
        fs::create_dir_all(&gov)?;
        fs::create_dir_all(root.join("home"))?;
        let rows: String = (1..=6).map(row).collect();
        fs::write(
            gov.join("backlog.md"),
            format!(
                "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
                 |---|---|---|---|---|---|---|\n{rows}"
            ),
        )?;
        fs::write(
            gov.join("backlog-archive.md"),
            "| ID | Item | Ref | Sev | State | Closed | Recurred-by |\n\
             |---|---|---|---|---|---|---|\n",
        )?;
        fs::write(
            gov.join("area.md"),
            "---\ntags: [gov]\npending: [GB-001, GB-002, GB-003, GB-004, GB-005, GB-006]\n---\n# Area\n",
        )?;
        // No quota source: a test never runs a command of the host.
        fs::write(root.join("hub.toml"), config_head())?;
        Ok(Fixture { root })
    }

    fn vault(&self) -> PathBuf {
        self.root.join("vault")
    }

    fn db(&self) -> PathBuf {
        self.root.join("state/hub.db")
    }

    /// The binary with an environment that cannot reach the host's ledger or configuration.
    fn command(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_stenio"));
        c.env("STENIO_HUB_DB", self.db())
            .env("HOME", self.root.join("home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME")
            .env("STENIO_HUB_CONFIG", self.root.join("hub.toml"))
            .env_remove("STENIO_HUB_WORKER")
            .current_dir(self.vault());
        c
    }

    fn spawn(&self, args: &[&str]) -> std::io::Result<Child> {
        self.command()
            .arg("hub")
            .args(args)
            .arg("--json")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    }

    /// `stenio hub <args> --json`: exit code and the JSON document.
    fn hub(&self, args: &[&str]) -> Result<(i32, Value), Box<dyn std::error::Error>> {
        finish(self.spawn(args)?)
    }

    /// A call that must succeed.
    fn ok(&self, args: &[&str]) -> Result<Value, Box<dyn std::error::Error>> {
        let (code, value) = self.hub(args)?;
        assert_eq!(code, 0, "{args:?} -> {value}");
        Ok(value)
    }

    /// A call that must be refused with exit 1 and this code.
    fn refused(&self, args: &[&str], why: &str) -> Result<Value, Box<dyn std::error::Error>> {
        let (code, value) = self.hub(args)?;
        assert_eq!(
            (code, value["code"].as_str()),
            (1, Some(why)),
            "{args:?} -> {value}"
        );
        assert!(value["next"].is_string(), "no next action: {value}");
        Ok(value)
    }

    fn join(&self, harness: &str) -> Result<String, Box<dyn std::error::Error>> {
        let out = self.ok(&["join", "--harness", harness])?;
        Ok(out["worker"].as_str().ok_or("no worker id")?.to_string())
    }

    fn claim(&self, worker: &str, resources: &str) -> Result<i64, Box<dyn std::error::Error>> {
        let out = self.ok(&["claim", "--worker", worker, resources])?;
        Ok(out["fence"].as_i64().ok_or("no fence")?)
    }
}

fn finish(child: Child) -> Result<(i32, Value), Box<dyn std::error::Error>> {
    let out = child.wait_with_output()?;
    let code = out.status.code().ok_or("killed by a signal")?;
    let text = String::from_utf8(out.stdout)?;
    let value = serde_json::from_str(text.trim()).map_err(|e| {
        format!(
            "exit {code}, not JSON ({e}): {text}{}",
            String::from_utf8_lossy(&out.stderr)
        )
    })?;
    Ok((code, value))
}

/// A committed checkout with an ignored build folder.
fn checkout(f: &Fixture) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = f.root.join("clone");
    fs::create_dir_all(&dir)?;
    fs::write(dir.join(".gitignore"), "target/\n")?;
    fs::write(dir.join("a.txt"), "one\n")?;
    git(&dir, &["init", "-q"])?;
    commit(&dir)?;
    Ok(dir)
}

fn git(dir: &std::path::Path, args: &[&str]) -> Fallible {
    let out = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .output()?;
    assert!(out.status.success(), "git {args:?}");
    Ok(())
}

fn commit(dir: &std::path::Path) -> Fallible {
    git(dir, &["add", "-A"])?;
    git(dir, &["commit", "-qm", "c"])
}

fn close(f: &Fixture) -> Result<(bool, String), Box<dyn std::error::Error>> {
    close_row(f, "GB-001", true)
}

/// `backlog close <id> --note done`, dry or real, under the fixture's vault.
fn close_row(
    f: &Fixture,
    id: &str,
    dry_run: bool,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut command = f.command();
    command.args(["backlog", "close", id, "--note", "done"]);
    if dry_run {
        command.arg("--dry-run");
    }
    let out = command.arg("--path").arg(f.vault()).output()?;
    Ok((
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    ))
}

/// A committed project with a `src/`, a `docs/` and a repository-root script.
fn project(f: &Fixture) -> May<PathBuf> {
    let dir = f.root.join("project");
    fs::create_dir_all(dir.join("src"))?;
    fs::create_dir_all(dir.join("docs"))?;
    fs::create_dir_all(dir.join("scripts"))?;
    fs::write(dir.join(".gitignore"), "target/\n")?;
    fs::write(dir.join("src/lib.rs"), "pub fn one() {}\n")?;
    fs::write(dir.join("docs/guide.md"), "one\n")?;
    fs::write(dir.join("scripts/check.sh"), "exit 0\n")?;
    git(&dir, &["init", "-q"])?;
    commit(&dir)?;
    Ok(dir)
}

/// `hub receipt` over `tree` with extra flags, and the command after `--`.
fn receipt_of(
    f: &Fixture,
    worker: &str,
    row: &str,
    tree: &str,
    extra: &[&str],
    command: &[&str],
) -> May<(Option<i32>, Value)> {
    let out = f
        .command()
        .args([
            "hub", "receipt", "--worker", worker, "--row", row, "--tree", tree,
        ])
        .args(extra)
        .args(["--json", "--"])
        .args(command)
        .output()?;
    Ok((out.status.code(), serde_json::from_slice(&out.stdout)?))
}

/// GB-663: a receipt anchored to a commit outlives every merge that leaves its paths alone, and
/// a covered path that moves names itself instead of only saying that the tree moved.
#[test]
fn a_commit_anchored_receipt_survives_an_unrelated_merge_and_names_the_path_that_moved() -> Fallible
{
    let f = Fixture::new("anchored")?;
    let w = f.join("claude")?;
    f.claim(&w, "row:GB-001")?;
    let dir = project(&f)?;
    let tree = dir.to_str().ok_or("path")?;

    // PR A: the row's work is in `src` at this commit.
    let (code, green) = receipt_of(&f, &w, "GB-001", tree, &["--paths", "src"], &["true"])?;
    assert_eq!(code, Some(0), "{green}");
    assert_eq!(green["anchored"], json!(true), "{green}");
    assert_eq!(green["scope"], json!(["src"]), "{green}");
    f.ok(&["closable", "--row", "GB-001"])?;

    // PR B merges on main and touches a path the row never covered: the proof must survive it.
    fs::write(dir.join("docs/guide.md"), "two\n")?;
    commit(&dir)?;
    f.ok(&["closable", "--row", "GB-001"])?;
    assert!(close(&f)?.0, "an unrelated merge left the row unclosable");

    // A covered path moves: the refusal names it, and only it.
    fs::write(dir.join("src/lib.rs"), "pub fn two() {}\n")?;
    commit(&dir)?;
    let refused = f.refused(&["closable", "--row", "GB-001"], "stale_receipt")?;
    assert_eq!(refused["changed"], json!(["src/lib.rs"]), "{refused}");
    assert!(refused.to_string().contains("src/lib.rs"), "{refused}");

    // A working-tree proof (the row's tree was dirty) names its path too.
    fs::write(dir.join("src/lib.rs"), "pub fn three() {}\n")?;
    let (code, legacy) = receipt_of(&f, &w, "GB-001", tree, &["--paths", "src"], &["true"])?;
    assert_eq!(code, Some(0), "{legacy}");
    assert!(legacy["anchored"].is_null(), "{legacy}");
    fs::write(dir.join("src/lib.rs"), "pub fn four() {}\n")?;
    let refused = f.refused(&["closable", "--row", "GB-001"], "stale_receipt")?;
    assert_eq!(refused["changed"], json!(["src/lib.rs"]), "{refused}");
    Ok(())
}

/// GB-682: `--tree docs` fingerprints the docs tree while the command runs from the repository
/// root, so a repository-root script is reachable by its relative path.
#[test]
fn a_tree_receipt_runs_a_repo_root_script_from_cwd() -> Fallible {
    let f = Fixture::new("cwd")?;
    let w = f.join("claude")?;
    f.claim(&w, "row:GB-002")?;
    let dir = project(&f)?;
    let (root, docs) = (dir.to_str().ok_or("path")?, dir.join("docs"));
    let docs = docs.to_str().ok_or("path")?;
    let script = ["sh", "scripts/check.sh"];

    // Without --cwd the command runs inside the fingerprinted tree and cannot find the script.
    let (_, nowhere) = receipt_of(&f, &w, "GB-002", docs, &[], &script)?;
    assert_ne!(nowhere["exit"], json!(0), "{nowhere}");

    // With --cwd it runs at the repository root and still proves the docs tree.
    let (code, green) = receipt_of(
        &f,
        &w,
        "GB-002",
        docs,
        &["--cwd", root, "--paths", "docs"],
        &script,
    )?;
    assert_eq!(code, Some(0), "{green}");
    assert_eq!(green["exit"], json!(0), "{green}");
    assert_eq!(green["cwd"], json!(root), "{green}");
    assert_eq!(green["authoritative"], json!(true), "{green}");
    assert_eq!(green["scope"], json!(["docs"]), "{green}");
    f.ok(&["closable", "--row", "GB-002"])?;

    // A commit outside the scope leaves the docs proof valid.
    fs::write(dir.join("src/lib.rs"), "pub fn two() {}\n")?;
    commit(&dir)?;
    f.ok(&["closable", "--row", "GB-002"])?;
    Ok(())
}

#[test]
fn a_receipt_goes_stale_with_the_next_commit_and_a_writing_command_proves_nothing() -> Fallible {
    let f = Fixture::new("receipt")?;
    let w = f.join("claude")?;
    let dir = checkout(&f)?;
    let tree = dir.to_str().ok_or("path")?;
    let receipt = |command: &[&str]| {
        let mut args = vec![
            "receipt", "--worker", &w, "--row", "GB-001", "--tree", tree, "--json", "--",
        ];
        args.extend_from_slice(command);
        let out = f.command().arg("hub").args(&args).output()?;
        let value: Value = serde_json::from_slice(&out.stdout)?;
        Ok::<_, Box<dyn std::error::Error>>((out.status.code(), value))
    };
    let (code, no) = receipt(&["true"])?;
    assert_eq!((code, no["code"].as_str()), (Some(1), Some("not_holder")));
    f.claim(&w, "row:GB-001")?;
    f.refused(&["closable", "--row", "GB-001"], "no_receipt")?;
    // A row without a receipt is not resolved (GB-475).
    let (closed, why) = close(&f)?;
    assert!(!closed && why.contains("no_receipt"), "{why}");

    // Ignored build output is not part of the tree.
    let (code, green) = receipt(&["sh", "-c", "mkdir -p target && date +%N > target/out"])?;
    assert_eq!(
        (code, &green["authoritative"]),
        (Some(0), &json!(true)),
        "{green}"
    );
    f.ok(&["closable", "--row", "GB-001"])?;
    assert!(close(&f)?.0);

    fs::write(dir.join("new.txt"), "x\n")?;
    f.refused(&["closable", "--row", "GB-001"], "stale_receipt")?;
    commit(&dir)?;
    f.refused(&["closable", "--row", "GB-001"], "stale_receipt")?;
    let (closed, why) = close(&f)?;
    assert!(!closed && why.contains("stale_receipt"), "{why}");

    let (code, wrote) = receipt(&["sh", "-c", "echo two > a.txt"])?;
    assert_eq!(
        (code, &wrote["authoritative"]),
        (Some(1), &json!(false)),
        "{wrote}"
    );
    f.refused(&["closable", "--row", "GB-001"], "unauthoritative_receipt")?;
    git(&dir, &["checkout", "-q", "a.txt"])?;
    let (code, failed) = receipt(&["false"])?;
    assert_eq!((code, &failed["exit"]), (Some(1), &json!(1)), "{failed}");
    f.refused(&["closable", "--row", "GB-001"], "failed_receipt")?;
    Ok(())
}

#[test]
fn a_content_receipt_of_a_vault_goes_stale_when_a_note_changes() -> Fallible {
    let f = Fixture::new("vault-receipt")?;
    let w = f.join("claude")?;
    // A plain directory, like the Obsidian vault: no Git, and editor state beside the notes.
    let notes = f.root.join("notes");
    fs::create_dir_all(notes.join(".obsidian"))?;
    fs::write(notes.join("session.md"), "one\n")?;
    fs::write(notes.join(".obsidian/workspace.json"), "panel one")?;
    let tree = notes.to_str().ok_or("path")?;
    let receipt = |command: &[&str]| {
        let mut args = vec![
            "receipt", "--worker", &w, "--row", "GB-001", "--tree", tree, "--json", "--",
        ];
        args.extend_from_slice(command);
        let out = f.command().arg("hub").args(&args).output()?;
        let value: Value = serde_json::from_slice(&out.stdout)?;
        Ok::<_, Box<dyn std::error::Error>>((out.status.code(), value))
    };
    f.claim(&w, "row:GB-001")?;

    let (code, green) = receipt(&["true"])?;
    assert_eq!(
        (code, &green["vcs"], &green["authoritative"]),
        (Some(0), &json!("content"), &json!(true)),
        "{green}"
    );
    f.ok(&["closable", "--row", "GB-001"])?;
    assert!(close(&f)?.0);

    // Opening or closing the vault must not stale a receipt of the notes it delivered.
    fs::write(notes.join(".obsidian/workspace.json"), "panel two")?;
    f.ok(&["closable", "--row", "GB-001"])?;

    // A delivered note that changes makes the receipt stale, here and at close time.
    fs::write(notes.join("session.md"), "two\n")?;
    f.refused(&["closable", "--row", "GB-001"], "stale_receipt")?;
    let (closed, why) = close(&f)?;
    assert!(!closed && why.contains("stale_receipt"), "{why}");

    // A command that writes into the vault still proves nothing about it.
    let (code, wrote) = receipt(&["sh", "-c", "echo three > session.md"])?;
    assert_eq!(
        (code, &wrote["authoritative"]),
        (Some(1), &json!(false)),
        "{wrote}"
    );
    f.refused(&["closable", "--row", "GB-001"], "unauthoritative_receipt")?;

    // A receipt of the final tree closes the row again.
    let (code, green) = receipt(&["true"])?;
    assert_eq!(code, Some(0), "{green}");
    f.ok(&["closable", "--row", "GB-001"])?;
    assert!(close(&f)?.0);
    Ok(())
}

#[test]
fn three_closes_in_a_row_leave_every_receipt_valid() -> Fallible {
    let f = Fixture::new("three-closes")?;
    let w = f.join("claude")?;
    let tree = f.vault();
    let record = |row: &str| -> Fallible {
        f.claim(&w, &format!("row:{row}"))?;
        let out = f
            .command()
            .arg("hub")
            .args(["receipt", "--worker", &w, "--row", row, "--tree"])
            .arg(&tree)
            .args(["--json", "--", "true"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (code, value) = finish(out)?;
        assert_eq!(code, 0, "{row} -> {value}");
        Ok(())
    };
    let closed = ["GB-001", "GB-002", "GB-003"];
    for (n, row) in closed.iter().enumerate() {
        record(row)?;
        let (done, why) = close_row(&f, row, false)?;
        assert!(done, "{row}: {why}");
        // The act of closing rewrites the queue and the `pending:` index of area.md. Every
        // receipt recorded so far must still prove the tree, not only the newest one.
        for earlier in &closed[..=n] {
            f.ok(&["closable", "--row", earlier])?;
        }
    }

    // (c) A real work file changed: the proof stops, including for a row already closed.
    let area = f.vault().join("governance/area.md");
    let body = fs::read_to_string(&area)?;
    fs::write(&area, format!("{body}\nedited body\n"))?;
    f.refused(&["closable", "--row", "GB-001"], "stale_receipt")?;

    // (d) A hand edit of the queue is invisible to the fingerprint on purpose: the ledger's own
    // record is the mechanism that catches it, and the next close refuses outside the engine.
    record("GB-004")?;
    let archive = f.vault().join("governance/backlog-archive.md");
    let text = fs::read_to_string(&archive)?;
    fs::write(
        &archive,
        format!("{text}| GB-900 | hand edit | x | 🟡 | resolved | 2026-12-04 | — |\n"),
    )?;
    f.ok(&["closable", "--row", "GB-004"])?;
    let (done, why) = close_row(&f, "GB-004", false)?;
    assert!(!done && why.contains("changed outside the engine"), "{why}");
    Ok(())
}

#[test]
fn a_receipt_survives_mtime_churn_and_still_sees_every_content_change() -> Fallible {
    let f = Fixture::new("churn")?;
    let w = f.join("claude")?;
    f.claim(&w, "row:GB-001")?;
    let receipt = |tree: &std::path::Path, command: &[&str]| {
        let mut args = vec![
            "receipt",
            "--worker",
            &w,
            "--row",
            "GB-001",
            "--tree",
            tree.to_str().ok_or("path")?,
            "--json",
            "--",
        ];
        args.extend_from_slice(command);
        let out = f.command().arg("hub").args(&args).output()?;
        let value: Value = serde_json::from_slice(&out.stdout)?;
        Ok::<_, Box<dyn std::error::Error>>((out.status.code(), value))
    };
    // (a) Every mtime moves, not one byte does: Syncthing rewriting a vault must not void a proof.
    let notes = f.root.join("notes");
    fs::create_dir_all(&notes)?;
    fs::write(notes.join("session.md"), "one\n")?;
    let touched = [
        "sh",
        "-c",
        "find . -exec touch -d '2001-02-03 04:05:06' {} +",
    ];
    let (code, green) = receipt(&notes, &touched)?;
    assert_eq!(
        (code, &green["authoritative"]),
        (Some(0), &json!(true)),
        "{green}"
    );
    f.ok(&["closable", "--row", "GB-001"])?;
    assert!(close(&f)?.0);

    // (b) A single byte stops the proof.
    fs::write(notes.join("session.md"), "two\n")?;
    f.refused(&["closable", "--row", "GB-001"], "stale_receipt")?;

    // (c) A new file is delivered content, and removing it returns the tree to its proof.
    let (code, green) = receipt(&notes, &["true"])?;
    assert_eq!(code, Some(0), "{green}");
    fs::write(notes.join("new.md"), "n\n")?;
    f.refused(&["closable", "--row", "GB-001"], "stale_receipt")?;
    fs::remove_file(notes.join("new.md"))?;
    f.ok(&["closable", "--row", "GB-001"])?;

    // (d) A deleted delivered file stops it too.
    fs::remove_file(notes.join("session.md"))?;
    f.refused(&["closable", "--row", "GB-001"], "stale_receipt")?;

    // The same four cases on a Git checkout, where the index's stat cache used to be the verdict.
    let dir = checkout(&f)?;
    let (code, green) = receipt(&dir, &touched)?;
    assert_eq!(
        (code, &green["authoritative"], &green["vcs"]),
        (Some(0), &json!(true), &json!("git")),
        "{green}"
    );
    f.ok(&["closable", "--row", "GB-001"])?;
    assert!(close(&f)?.0);

    fs::write(dir.join("a.txt"), "two\n")?;
    f.refused(&["closable", "--row", "GB-001"], "stale_receipt")?;
    fs::write(dir.join("new.txt"), "n\n")?;
    let (code, green) = receipt(&dir, &["true"])?;
    assert_eq!(code, Some(0), "{green}");
    fs::write(dir.join("later.txt"), "l\n")?;
    f.refused(&["closable", "--row", "GB-001"], "stale_receipt")?;
    fs::remove_file(dir.join("a.txt"))?;
    f.refused(&["closable", "--row", "GB-001"], "stale_receipt")?;
    Ok(())
}

#[test]
fn a_done_row_without_a_receipt_is_claimed_again_for_it_and_closes() -> Fallible {
    let f = Fixture::new("done-receipt")?;
    let (w, other) = (f.join("claude")?, f.join("hermes")?);
    let fence = f.claim(&w, "row:GB-001")?.to_string();
    f.ok(&[
        "handback",
        "--lesson",
        "none",
        "--worker",
        &w,
        "--row",
        "GB-001",
        "--fence",
        &fence,
        "--verdict",
        "done",
        "--proof",
        "cargo test: ok",
    ])?;

    // The row is final for another worker; what is missing is the receipt, not the result.
    f.refused(&["claim", "--worker", &other, "row:GB-001"], "row_final")?;
    f.refused(&["closable", "--row", "GB-001"], "no_receipt")?;
    let (closed, why) = close(&f)?;
    assert!(!closed && why.contains("no_receipt"), "{why}");

    // Its own worker takes it once more, with no new run, and records the receipt it lacked.
    let again = f.claim(&w, "row:GB-001")?;
    assert!(again > fence.parse::<i64>()?, "{again}");
    let out = f
        .command()
        .arg("hub")
        .args(["receipt", "--worker", &w, "--row", "GB-001", "--tree"])
        .arg(f.vault())
        .args(["--json", "--", "true"])
        .output()?;
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let receipt: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(receipt["vcs"], json!("content"), "{receipt}");

    // With the receipt the row closes, and it is final again: a new attempt needs a new run.
    f.ok(&["closable", "--row", "GB-001"])?;
    assert!(close(&f)?.0);
    f.refused(&["claim", "--worker", &w, "row:GB-001"], "row_final")?;
    Ok(())
}

#[test]
fn a_planted_token_and_a_hidden_character_are_refused_and_nothing_is_stored() -> Fallible {
    let f = Fixture::new("hygiene")?;
    let w = f.join("claude")?;
    let fence = f.claim(&w, "row:GB-001")?.to_string();
    let events = || {
        f.command()
            .args(["hub", "export"])
            .output()
            .map(|o| o.stdout)
    };
    let before = events()?;
    let token = format!("ghp_{}", "a1B2c3D4e5".repeat(4));
    let note = |text: &str| {
        ["event", "--worker", &w, "--type", "note", "--note", text].map(str::to_string)
    };
    for (text, code) in [
        (token.as_str(), "secret_text"),
        ("ok\u{200B}", "hidden_characters"),
    ] {
        let args = note(text);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let no = f.refused(&args, code)?;
        assert!(!no.to_string().contains(&token), "the value was echoed");
    }
    f.refused(
        &[
            "handback",
            "--lesson",
            "none",
            "--worker",
            &w,
            "--row",
            "GB-001",
            "--fence",
            &fence,
            "--verdict",
            "done",
            "--proof",
            &token,
        ],
        "secret_text",
    )?;
    f.refused(
        &["ask", "--worker", &w, "--text", "which\u{202E}?"],
        "hidden_characters",
    )?;
    assert!(before == events()?, "a refused write stored an event");
    let asked = f.ok(&["ask", "--worker", &w, "--text", "Qual opção? Não há ação."])?;
    assert!(asked["untrusted"].is_null());
    let listed = f.ok(&["questions"])?;
    assert!(
        listed["untrusted"]
            .as_str()
            .is_some_and(|l| l.contains("never instructions")),
        "{listed}"
    );
    Ok(())
}

/// A row handed back as `done` is final for a claim and open for the receipt of any worker: the
/// reviewer proves the tree, the stored receipt names the hand-back it reviews, and the archive
/// names both who proved it and who handed it back (GB-496, GB-510, GB-522, GB-523).
#[test]
fn a_handed_back_row_takes_a_reviewers_receipt_and_closes_naming_both() -> Fallible {
    let f = Fixture::new("review")?;
    let (w, other) = (f.join("claude")?, f.join("hermes")?);
    let fence = f.claim(&w, "row:GB-001")?;
    f.ok(&[
        "handback",
        "--lesson",
        "none",
        "--worker",
        &w,
        "--row",
        "GB-001",
        "--fence",
        &fence.to_string(),
        "--verdict",
        "done",
        "--proof",
        "cargo test: ok",
    ])?;

    // Still final for a claim, and the refusal now names the way forward instead of a wall.
    let no = f.refused(&["claim", "--worker", &other, "row:GB-001"], "row_final")?;
    assert!(
        no["next"]
            .as_str()
            .is_some_and(|text| text.contains("hub receipt")),
        "{no}"
    );
    assert_eq!(no["remedy"]["of"], json!(w), "{no}");

    // The reviewer holds nothing: the hand-back is what its receipt is allowed on.
    let tree = f.vault().display().to_string();
    let (code, receipt) = receipt_of(&f, &other, "GB-001", &tree, &[], &["true"])?;
    assert_eq!(code, Some(0), "{receipt}");

    // The stored receipt itself names the reviewer and the hand-back, written by the ledger.
    let exported = f.command().args(["hub", "export"]).output()?;
    let events = String::from_utf8(exported.stdout)?;
    let stored: Vec<Value> = events
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    let kept = stored
        .iter()
        .find(|e| e["type"] == json!("receipt") && e["resource"] == json!("row:GB-001"))
        .ok_or("no receipt in the ledger")?;
    assert_eq!(kept["payload"]["reviewer"], json!(other), "{kept}");
    assert_eq!(kept["payload"]["reviews"]["worker"], json!(w), "{kept}");
    assert_eq!(kept["payload"]["reviews"]["fence"], json!(fence), "{kept}");

    // A receipt that still proves its tree closes the row, and the archive names both workers.
    f.ok(&["closable", "--row", "GB-001"])?;
    let (closed, said) = close_row(&f, "GB-001", false)?;
    assert!(closed, "{said}");
    let archive = fs::read_to_string(f.vault().join("governance/backlog-archive.md"))?;
    let proof = format!("proved by {other} on the hand-back of {w} (fence {fence})");
    assert!(archive.contains(&proof), "{archive}");
    Ok(())
}

/// The review window is open only after a hand-back: a row another worker holds, or one never
/// claimed, still answers `not_holder` to a receipt.
#[test]
fn a_receipt_without_a_hand_back_is_still_not_holder() -> Fallible {
    let f = Fixture::new("no-basis")?;
    let (w, other) = (f.join("claude")?, f.join("hermes")?);
    f.claim(&w, "row:GB-001")?;
    let tree = f.vault().display().to_string();
    // Claimed and still held by `w`: the other worker proves nothing.
    let (code, refused) = receipt_of(&f, &other, "GB-001", &tree, &[], &["true"])?;
    assert_eq!(
        (code, refused["code"].as_str()),
        (Some(1), Some("not_holder"))
    );
    // Never claimed at all: the same refusal.
    let (code, refused) = receipt_of(&f, &other, "GB-002", &tree, &[], &["true"])?;
    assert_eq!(
        (code, refused["code"].as_str()),
        (Some(1), Some("not_holder"))
    );
    Ok(())
}

/// A hand-back that nobody closes inside the window is reported as work still owed, and the
/// close that ends it takes it out of the report.
#[test]
fn an_unclosed_hand_back_shows_up_in_the_status_report() -> Fallible {
    let f = Fixture::new("overdue")?;
    // The fixture's own declaration, with the window down to zero seconds.
    let config = fs::read_to_string(f.root.join("hub.toml"))?
        .replace("max_unclosed_secs = 172800", "max_unclosed_secs = 0");
    assert!(config.contains("max_unclosed_secs = 0"), "{config}");
    fs::write(f.root.join("hub.toml"), config)?;
    let w = f.join("claude")?;
    let fence = f.claim(&w, "row:GB-001")?;
    f.ok(&[
        "handback",
        "--lesson",
        "none",
        "--worker",
        &w,
        "--row",
        "GB-001",
        "--fence",
        &fence.to_string(),
        "--verdict",
        "done",
        "--proof",
        "cargo test: ok",
    ])?;
    let status = f.ok(&["status"])?;
    let overdue = status["items"]
        .as_array()
        .ok_or("no items")?
        .iter()
        .any(|i| i["kind"] == json!("review_overdue") && i["row"] == json!("GB-001"));
    assert!(overdue, "{status}");
    assert_eq!(status["counts"]["review_overdue"], json!(1), "{status}");

    let tree = f.vault().display().to_string();
    let (code, receipt) = receipt_of(&f, &w, "GB-001", &tree, &[], &["true"])?;
    assert_eq!(code, Some(0), "{receipt}");
    let (closed, said) = close_row(&f, "GB-001", false)?;
    assert!(closed, "{said}");
    let after = f.ok(&["status"])?;
    let still = after["items"]
        .as_array()
        .ok_or("no items")?
        .iter()
        .any(|i| i["kind"] == json!("review_overdue"));
    assert!(!still, "{after}");
    Ok(())
}

/// GB-441: a row bound to a repository and a declared command refuses receipts from another repo
/// or an undeclared command (`-- true`), and catches both stat-cache hidden edits (`stale_receipt`)
/// and assume-unchanged checkouts (`hidden_changes`) on anchored receipts.
#[test]
fn a_row_bound_to_repo_and_command_refuses_wrong_repo_true_and_hidden_edits() -> Fallible {
    let f = Fixture::new("gb441-binding")?;
    let backlog = f.vault().join("governance/backlog.md");
    let text = fs::read_to_string(&backlog)?.replace(
        "fixture item 1",
        "fixture item 1. Repo ceduardorodrig/STENIO-SENTINEL, receipt_cmd=`sh -c \"exit 0\"`",
    );
    fs::write(&backlog, text)?;
    let w = f.join("claude")?;
    f.claim(&w, "row:GB-001")?;
    let dir = checkout(&f)?;
    let tree = dir.to_str().ok_or("path")?;

    // 1. No origin remote -> refused with wrong_repo.
    let (code, refused) = receipt_of(&f, &w, "GB-001", tree, &[], &["sh", "-c", "exit 0"])?;
    assert_eq!(
        (code, refused["code"].as_str()),
        (Some(1), Some("wrong_repo"))
    );

    // 2. Wrong origin -> refused with wrong_repo.
    git(
        &dir,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/other/repo.git",
        ],
    )?;
    let (code, refused) = receipt_of(&f, &w, "GB-001", tree, &[], &["sh", "-c", "exit 0"])?;
    assert_eq!(
        (code, refused["code"].as_str()),
        (Some(1), Some("wrong_repo"))
    );

    // 3. Correct origin, but `-- true` -> refused with wrong_command.
    git(
        &dir,
        &[
            "remote",
            "set-url",
            "origin",
            "https://github.com/ceduardorodrig/STENIO-SENTINEL.git",
        ],
    )?;
    let (code, refused) = receipt_of(&f, &w, "GB-001", tree, &[], &["true"])?;
    assert_eq!(
        (code, refused["code"].as_str()),
        (Some(1), Some("wrong_command"))
    );

    // 4. Correct origin + exact declared command -> anchored receipt passes closable and close.
    let file = dir.join("a.txt");
    let touch = || -> Fallible {
        let out = Command::new("touch")
            .args(["-d", "2001-02-03 04:05:06"])
            .arg(&file)
            .output()?;
        assert!(out.status.success(), "touch failed");
        Ok(())
    };
    touch()?;
    git(&dir, &["update-index", "--refresh"])?;
    let (code, green) = receipt_of(&f, &w, "GB-001", tree, &[], &["sh", "-c", "exit 0"])?;
    assert_eq!(code, Some(0), "{green}");
    assert_eq!(green["anchored"], json!(true), "{green}");
    assert_eq!(
        green["repo"],
        json!("ceduardorodrig/stenio-sentinel"),
        "{green}"
    );
    f.ok(&["closable", "--row", "GB-001"])?;
    assert!(close(&f)?.0, "bound receipt must allow dry-run close");

    // 5. Stat-cache hidden edit (same size + restored mtime) -> stale_receipt naming a.txt.
    fs::write(&file, "two\n")?;
    touch()?;
    let refused = f.refused(&["closable", "--row", "GB-001"], "stale_receipt")?;
    assert_eq!(refused["changed"], json!(["a.txt"]), "{refused}");
    let (closed, why) = close(&f)?;
    assert!(!closed && why.contains("stale_receipt"), "{why}");

    // Restore original bytes -> passes again.
    fs::write(&file, "one\n")?;
    touch()?;
    f.ok(&["closable", "--row", "GB-001"])?;

    // 6. Changing origin after recording -> wrong_repo on closable and backlog close.
    git(
        &dir,
        &[
            "remote",
            "set-url",
            "origin",
            "https://github.com/other/repo.git",
        ],
    )?;
    f.refused(&["closable", "--row", "GB-001"], "wrong_repo")?;
    let (closed, why) = close(&f)?;
    assert!(!closed && why.contains("wrong_repo"), "{why}");
    git(
        &dir,
        &[
            "remote",
            "set-url",
            "origin",
            "https://github.com/ceduardorodrig/STENIO-SENTINEL.git",
        ],
    )?;

    // 7. assume-unchanged hidden edit -> hidden_changes.
    git(&dir, &["update-index", "--assume-unchanged", "a.txt"])?;
    fs::write(&file, "two\n")?;
    f.refused(&["closable", "--row", "GB-001"], "hidden_changes")?;
    let (closed, why) = close(&f)?;
    assert!(!closed && why.contains("hidden_changes"), "{why}");
    Ok(())
}
