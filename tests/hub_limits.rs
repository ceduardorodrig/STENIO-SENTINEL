//! What a caller says is not believed: limits, ledger choice, receipts and finished rows.

use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

type Fallible = Result<(), Box<dyn std::error::Error>>;
type Made<T> = Result<T, Box<dyn std::error::Error>>;

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn shipped() -> String {
    let text = include_str!("../src/hub/defaults.toml");
    let head = text.split("\n[[quota.source]]").next().unwrap_or(text);
    format!("{head}\n")
}

impl Fixture {
    fn new(label: &str, config: &str) -> Made<Self> {
        let root =
            std::env::temp_dir().join(format!("stenio-limits-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let gov = root.join("vault/governance");
        fs::create_dir_all(&gov)?;
        fs::create_dir_all(root.join("home"))?;
        fs::write(
            gov.join("backlog.md"),
            "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n|---|---|---|---|---|---|---|\n| **GB-001** | item | [`a.md`](a.md) | low | open | a | - |\n",
        )?;
        fs::write(root.join("hub.toml"), config)?;
        Ok(Fixture(root))
    }

    fn command(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_stenio"));
        c.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.0.join("home"))
            .env("STENIO_HUB_DB", self.0.join("state/hub.db"))
            .env("STENIO_HUB_CONFIG", self.0.join("hub.toml"))
            .current_dir(self.0.join("vault"));
        c
    }

    fn hub(&self, args: &[&str]) -> Made<(i32, Value)> {
        let out = self
            .command()
            .arg("hub")
            .args(args)
            .arg("--json")
            .output()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let value = serde_json::from_str(text.trim()).unwrap_or_else(|_| json!(text.trim()));
        Ok((out.status.code().unwrap_or(-1), value))
    }

    fn ok(&self, args: &[&str]) -> Made<Value> {
        let (code, value) = self.hub(args)?;
        assert_eq!(code, 0, "{args:?} -> {value}");
        Ok(value)
    }

    fn refused(&self, args: &[&str], why: &str) -> Made<()> {
        let (code, value) = self.hub(args)?;
        assert_eq!(
            (code, value["code"].as_str()),
            (1, Some(why)),
            "{args:?} -> {value}"
        );
        Ok(())
    }

    fn join(&self) -> Made<String> {
        let out = self.ok(&["join", "--harness", "claude-code", "--account", "a"])?;
        Ok(out["worker"].as_str().ok_or("no worker")?.to_string())
    }
}

#[test]
fn an_override_file_cannot_loosen_the_shipped_limits() -> Fallible {
    let loose = shipped()
        .replace("stop_percent = 100.0", "stop_percent = 1000.0")
        .replace("ceiling = 5", "ceiling = 50");
    let f = Fixture::new("floor", &loose)?;
    let w = f.join()?;
    f.ok(&[
        "quota",
        "put",
        "--account",
        "a",
        "--window",
        "w",
        "--used",
        "100",
    ])?;
    f.refused(&["claim", "--worker", &w, "row:GB-001"], "quota")?;
    f.refused(&["claim", "--worker", &w, "fleet:slot/40"], "quota")?;
    Ok(())
}

#[test]
fn a_reading_does_not_fall_inside_its_window() -> Fallible {
    let f = Fixture::new("monotone", &shipped())?;
    let w = f.join()?;
    let reset = (chrono::Utc::now().timestamp() + 3600).to_string();
    let put = |used: &str| {
        f.ok(&[
            "quota",
            "put",
            "--account",
            "a",
            "--window",
            "w",
            "--used",
            used,
            "--resets-at",
            &reset,
        ])
    };
    put("100")?;
    put("1")?;
    f.refused(&["claim", "--worker", &w, "row:GB-001"], "quota")?;
    Ok(())
}

#[test]
fn an_owner_answer_needs_a_terminal() -> Fallible {
    let f = Fixture::new("answer", &shipped())?;
    let w = f.join()?;
    f.ok(&["ask", "--worker", &w, "--text", "which?"])?;
    f.refused(&["answer", "--id", "1", "--text", "a"], "owner_only")?;
    Ok(())
}

#[test]
fn a_named_missing_ledger_does_not_free_the_queue() -> Fallible {
    let f = Fixture::new("missing", &shipped())?;
    let out = f
        .command()
        .env("STENIO_HUB_DB", f.0.join("nowhere/hub.db"))
        .args([
            "opportunity",
            "add",
            "--title",
            "X-RULE",
            "--evidence",
            "e",
            "--desired",
            "d",
            "--acceptance",
            "a",
            "--ref",
            "governance/backlog.md",
            "--path",
        ])
        .arg(f.0.join("vault"))
        .output()?;
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(3), "{said}");
    assert!(said.contains("does not exist"), "{said}");
    Ok(())
}

#[test]
fn a_host_without_a_ledger_does_not_release() -> Fallible {
    let f = Fixture::new("norelease", &shipped())?;
    let repo = f.0.join("repo");
    fs::create_dir_all(&repo)?;
    let out = f
        .command()
        .arg("release-engine")
        .args(["--tag", "v0.0.1", "--repo"])
        .arg(&repo)
        .output()?;
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("FAIL lease"), "{said}");
    assert!(said.contains("no ledger"), "{said}");
    Ok(())
}

#[test]
fn a_hidden_change_and_a_finished_row_are_refused() -> Fallible {
    let f = Fixture::new("receipt", &shipped())?;
    let w = f.join()?;
    let clone = f.0.join("clone");
    fs::create_dir_all(&clone)?;
    fs::write(clone.join("a.txt"), "one\n")?;
    let git = |args: &[&str]| -> Fallible {
        let out = Command::new("git")
            .current_dir(&clone)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .output()?;
        assert!(out.status.success(), "git {args:?}");
        Ok(())
    };
    git(&["init", "-q"])?;
    git(&["add", "-A"])?;
    git(&["commit", "-qm", "c"])?;
    let fence = f.ok(&["claim", "--worker", &w, "row:GB-001"])?["fence"]
        .as_i64()
        .ok_or("no fence")?
        .to_string();
    let tree = clone.to_str().ok_or("path")?;
    let out = f
        .command()
        .args([
            "hub", "receipt", "--worker", &w, "--row", "GB-001", "--tree", tree, "--", "true",
        ])
        .output()?;
    assert!(out.status.success(), "{out:?}");
    git(&["update-index", "--assume-unchanged", "a.txt"])?;
    fs::write(clone.join("a.txt"), "two\n")?;
    f.refused(&["closable", "--row", "GB-001"], "hidden_changes")?;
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
        "p",
    ])?;
    let run = f.ok(&[
        "run", "start", "--path", ".", "--rows", "GB-001", "--slots", "1",
    ])?;
    assert!(run["run"].is_string());
    // Listed by a new run the row opens again; this is the only way.
    f.ok(&["claim", "--worker", &w, "row:GB-001"])?;
    Ok(())
}

#[test]
fn a_done_row_is_final_except_for_the_receipt_its_worker_owes() -> Fallible {
    let f = Fixture::new("done", &shipped())?;
    let w = f.join()?;
    let run = f.ok(&[
        "run", "start", "--path", ".", "--rows", "GB-001", "--slots", "1",
    ])?;
    let run = run["run"].as_str().ok_or("no run")?.to_string();
    let fence = f.ok(&["claim", "--worker", &w, "row:GB-001"])?["fence"]
        .as_i64()
        .ok_or("no fence")?
        .to_string();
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
        "p",
    ])?;
    f.ok(&["run", "close", "--run", &run])?;
    // Outside a new run the row is final for another worker; the one that handed it back may
    // claim it again only to record the missing receipt (hub_proof closes it with one).
    let other = f.join()?;
    f.refused(&["claim", "--worker", &other, "row:GB-001"], "row_final")?;
    f.ok(&["claim", "--worker", &w, "row:GB-001"])?;
    Ok(())
}

#[test]
fn an_empty_folder_is_not_compliant() -> Fallible {
    let f = Fixture::new("empty", &shipped())?;
    let empty = f.0.join("empty");
    fs::create_dir_all(&empty)?;
    let out = f
        .command()
        .args(["--scope", "project", "--path"])
        .arg(&empty)
        .output()?;
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{said}");
    assert!(said.contains("nothing judged"), "{said}");
    Ok(())
}

impl Fixture {
    fn sql(&self, statement: &str) -> Fallible {
        let db = rusqlite::Connection::open(self.0.join("state/hub.db"))?;
        assert!(db.execute(statement, [])? > 0, "{statement}");
        Ok(())
    }

    fn audit_fails(&self, why: &str) -> Fallible {
        let (code, value) = self.hub(&["audit"])?;
        assert_eq!(code, 1, "{value}");
        let problems = value["problems"].to_string();
        assert!(problems.contains(why), "{why}: {problems}");
        Ok(())
    }

    fn fenced(&self, worker: &str) -> Made<String> {
        Ok(
            self.ok(&["claim", "--worker", worker, "row:GB-001"])?["fence"]
                .as_i64()
                .ok_or("no fence")?
                .to_string(),
        )
    }
}

#[test]
fn a_new_account_label_does_not_leave_the_declared_account() -> Fallible {
    let f = Fixture::new("label", &shipped())?;
    f.ok(&[
        "quota",
        "put",
        "--account",
        "anthropic",
        "--window",
        "w",
        "--used",
        "100",
    ])?;
    let w = f.join()?;
    f.refused(&["claim", "--worker", &w, "row:GB-001"], "quota")?;
    Ok(())
}

#[test]
fn an_account_the_configuration_does_not_name_does_not_escape_exhaustion() -> Fallible {
    let f = Fixture::new("invented", &shipped())?;
    f.ok(&[
        "quota",
        "put",
        "--account",
        "a",
        "--window",
        "w",
        "--used",
        "100",
    ])?;
    let invented: [&[&str]; 3] = [
        &["--harness", "claude-code", "--account", "b"],
        &["--harness", "newname", "--account", "c"],
        &["--harness", "newname"],
    ];
    for who in invented {
        let out = f.ok(&[&["join"], who].concat())?;
        let w = out["worker"].as_str().ok_or("no worker")?;
        f.refused(&["claim", "--worker", w, "row:GB-001"], "quota")?;
    }
    // A declared account with room of its own still works.
    let out = f.ok(&["join", "--harness", "hermes"])?;
    let w = out["worker"].as_str().ok_or("no worker")?;
    f.ok(&["claim", "--worker", w, "row:GB-001"])?;
    Ok(())
}

#[test]
fn another_reset_time_does_not_lower_an_unexpired_reading() -> Fallible {
    let f = Fixture::new("reset", &shipped())?;
    let w = f.join()?;
    let now = chrono::Utc::now().timestamp();
    let held = now + 3600;
    let put = |used: &str, reset: Option<i64>| -> Fallible {
        let reset = reset.map(|r| r.to_string());
        let mut args = vec![
            "quota",
            "put",
            "--account",
            "a",
            "--window",
            "w",
            "--used",
            used,
        ];
        if let Some(reset) = &reset {
            args.extend(["--resets-at", reset.as_str()]);
        }
        f.ok(&args)?;
        Ok(())
    };
    put("100", Some(held))?;
    for reset in [Some(held + 60), Some(now - 60), None] {
        put("1", reset)?;
        f.refused(&["claim", "--worker", &w, "row:GB-001"], "quota")?;
    }
    // An equal reading cannot bring the reset closer and so let the window expire early.
    for reset in [Some(now - 60), None] {
        put("100", reset)?;
        f.refused(&["claim", "--worker", &w, "row:GB-001"], "quota")?;
    }
    f.sql(&format!(
        "UPDATE quota SET reason = NULL WHERE resets_at = {}",
        held * 1000
    ))?;
    Ok(())
}

#[test]
fn an_override_written_beside_the_chain_lifts_nothing() -> Fallible {
    let f = Fixture::new("forged", &shipped())?;
    let w = f.join()?;
    f.ok(&[
        "quota",
        "put",
        "--account",
        "a",
        "--window",
        "w",
        "--used",
        "100",
    ])?;
    f.sql(
        "INSERT INTO meta(key, value) VALUES('quota_override:a', \
         '{\"account\":\"a\",\"until_ms\":99999999999999}')",
    )?;
    f.refused(&["claim", "--worker", &w, "row:GB-001"], "quota")?;
    f.audit_fails("quota_override:a")?;
    Ok(())
}

#[test]
fn an_audit_sees_edited_results_questions_and_sessions() -> Fallible {
    let f = Fixture::new("audit", &shipped())?;
    let joined = f.ok(&[
        "join",
        "--harness",
        "claude-code",
        "--account",
        "a",
        "--session",
        "s1",
    ])?;
    let w = joined["worker"].as_str().ok_or("no worker")?.to_string();
    let fence = f.fenced(&w)?;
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
        "partial",
        "--remaining",
        "r",
    ])?;
    f.ok(&["ask", "--worker", &w, "--text", "which?"])?;
    assert_eq!(f.ok(&["audit"])?["ok"], json!(true));
    f.sql("UPDATE results SET remaining = 'nothing'")?;
    f.audit_fails("result of GB-001")?;
    f.sql("UPDATE results SET remaining = 'r'")?;
    // The lesson is part of the stored row: editing it is caught like any other column.
    f.sql("UPDATE results SET lesson = 'forged'")?;
    f.audit_fails("result of GB-001")?;
    f.sql("UPDATE results SET lesson = 'none'")?;
    f.sql("UPDATE meta SET value = 's2' WHERE key LIKE 'session:%'")?;
    f.audit_fails("session of")?;
    f.sql("UPDATE meta SET value = 's1' WHERE key LIKE 'session:%'")?;
    f.sql("DELETE FROM questions")?;
    f.audit_fails("no longer stored")?;
    Ok(())
}

#[test]
fn claims_given_up_or_blocked_spend_the_attempt_budget() -> Fallible {
    let f = Fixture::new("churn", &shipped())?;
    let w = f.join()?;
    for _ in 0..5 {
        let fence = f.fenced(&w)?;
        f.ok(&["release", "--worker", &w, "--fence", &fence])?;
    }
    let fence = f.fenced(&w)?;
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
        "blocked",
        "--remaining",
        "r",
    ])?;
    f.refused(&["claim", "--worker", &w, "row:GB-001"], "attempts")?;
    Ok(())
}

#[test]
fn a_backup_of_another_ledger_does_not_pass_the_check() -> Fallible {
    let f = Fixture::new("foreign", &shipped())?;
    f.join()?;
    let out = f.0.join("backups");
    let out = out.to_str().ok_or("path")?;
    f.ok(&["backup", "--out", out])?;
    f.ok(&["backup", "--check", out])?;
    // Later events do not make the snapshot foreign.
    f.join()?;
    f.ok(&["backup", "--check", out])?;
    fs::remove_dir_all(f.0.join("state"))?;
    f.join()?;
    f.refused(&["backup", "--check", out], "backup_foreign")?;
    Ok(())
}

#[test]
fn a_close_without_a_receipt_says_so_and_an_owner_act_names_its_actor() -> Fallible {
    let f = Fixture::new("said", &shipped())?;
    f.join()?;
    let out = f
        .command()
        .args([
            "backlog",
            "close",
            "GB-001",
            "--note",
            "n",
            "--dry-run",
            "--path",
        ])
        .arg(f.0.join("vault"))
        .output()?;
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && said.contains("no_receipt"),
        "{said}"
    );
    let out = f
        .command()
        .args([
            "backlog",
            "close",
            "GB-001",
            "--note",
            "n",
            "--state",
            "discarded",
            "--dry-run",
            "--path",
        ])
        .arg(f.0.join("vault"))
        .output()?;
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(said.contains("unverified GB-001"), "{said}");
    Ok(())
}
