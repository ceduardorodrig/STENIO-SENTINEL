//! An audit must never call an empty store healthy. Three outcomes, never two: `PASS` over N
//! items, `FAIL` over N items, and `UNKNOWN` — with exit 3 — when there was nothing to look at.
//! The audit also never creates the ledger it was asked to check; a missing path is named.

#[path = "../src/scratch_dir.rs"]
mod scratch;

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type Fallible = Result<(), Box<dyn std::error::Error>>;

struct Fixture {
    root: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::set_permissions(self.db(), fs::Permissions::from_mode(0o600));
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The shipped declaration without its quota sources: a test never runs a command of the host.
fn config_head() -> String {
    let text = include_str!("../src/hub/defaults.toml");
    let head = text.split("\n[[quota.source]]").next().unwrap_or(text);
    format!("{head}\n")
}

impl Fixture {
    /// A temporary home, vault and ledger path, isolated from the host.
    fn new(label: &str) -> std::io::Result<Self> {
        let root =
            scratch::scratch_dir(&format!("stenio-audit-{label}")).expect("scratch directory");
        fs::create_dir_all(root.join("home"))?;
        fs::create_dir_all(root.join("vault"))?;
        fs::write(root.join("vault/area.md"), "# Area\n")?;
        fs::write(root.join("hub.toml"), config_head())?;
        Ok(Fixture { root })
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
            .current_dir(self.root.join("vault"));
        c
    }

    fn run(&self, args: &[&str]) -> Result<Output, Box<dyn std::error::Error>> {
        Ok(self.command().args(args).output()?)
    }

    /// `stenio hub <args> --json`: the exit code and the document, or the text that was printed.
    fn json(&self, args: &[&str]) -> Result<(i32, Value), Box<dyn std::error::Error>> {
        let out = self.run(&[args, &["--json"]].concat())?;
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

    /// Exit code and both streams, for the text output.
    fn text(&self, args: &[&str]) -> Result<(i32, String), Box<dyn std::error::Error>> {
        let out = self.run(args)?;
        let code = out.status.code().ok_or("killed by a signal")?;
        let said = format!(
            "{}{}",
            String::from_utf8(out.stdout)?,
            String::from_utf8_lossy(&out.stderr)
        );
        Ok((code, said))
    }

    fn ok(&self, args: &[&str]) -> Result<Value, Box<dyn std::error::Error>> {
        let (code, value) = self.json(args)?;
        assert_eq!(code, 0, "{args:?} -> {value}");
        Ok(value)
    }

    fn worker(&self) -> Result<String, Box<dyn std::error::Error>> {
        let out = self.ok(&["hub", "join", "--harness", "hermes"])?;
        Ok(out["worker"].as_str().ok_or("no worker id")?.to_string())
    }

    /// An initialized ledger nobody has written to: the schema exists, every table is empty.
    fn empty_ledger(&self) -> Fallible {
        let out = self.run(&["hub", "status"])?;
        assert!(
            out.status.success(),
            "status refused to initialize the ledger"
        );
        assert!(self.db().is_file(), "no ledger was initialized");
        Ok(())
    }

    fn tamper(&self, statement: &str) -> Fallible {
        let db = rusqlite::Connection::open(self.db())?;
        let changed = db.execute(statement, [])?;
        assert_eq!(changed, 1, "{statement}");
        Ok(())
    }
}

fn bytes(path: &Path) -> std::io::Result<Vec<u8>> {
    fs::read(path)
}

#[test]
fn an_audit_of_a_missing_ledger_exits_three_names_the_path_and_creates_nothing() -> Fallible {
    let f = Fixture::new("missing")?;
    assert!(!f.db().exists(), "the fixture must start without a ledger");

    let (code, said) = f.text(&["hub", "audit"])?;
    assert_eq!(code, 3, "{said}");
    assert!(said.contains("UNKNOWN"), "no UNKNOWN in: {said}");
    assert!(
        said.contains(&f.db().display().to_string()),
        "the path is not named: {said}"
    );
    assert!(!f.db().exists(), "the audit created the ledger it audited");
    assert!(
        !f.db().parent().unwrap_or(&f.root).exists(),
        "the audit created the state directory"
    );

    let (code, value) = f.json(&["hub", "audit"])?;
    assert_eq!(code, 3, "{value}");
    assert_eq!(value["ok"], false);
    assert_eq!(value["verdict"], "UNKNOWN");
    assert_eq!(value["code"], "nothing_to_verify");
    assert!(
        value["path"]
            .as_str()
            .is_some_and(|p| p.ends_with("hub.db")),
        "{value}"
    );
    assert!(!f.db().exists(), "the audit created the ledger it audited");
    Ok(())
}

#[test]
fn an_audit_of_an_empty_ledger_says_unknown_and_exits_three() -> Fallible {
    let f = Fixture::new("empty")?;
    f.empty_ledger()?;

    let (code, said) = f.text(&["hub", "audit"])?;
    assert_eq!(code, 3, "{said}");
    assert!(said.contains("UNKNOWN"), "{said}");
    assert!(said.contains("nothing to verify"), "{said}");

    let (code, value) = f.json(&["hub", "audit"])?;
    assert_eq!(code, 3, "{value}");
    assert_eq!(value["verdict"], "UNKNOWN");
    assert_eq!(value["ok"], false);
    assert_eq!(value["examined"], 0, "{value}");
    assert_eq!(value["ledger"]["total"], 0, "{value}");
    Ok(())
}

#[test]
fn an_audit_of_a_ledger_with_one_bad_row_exits_one_and_names_it() -> Fallible {
    let f = Fixture::new("bad")?;
    let worker = f.worker()?;
    f.ok(&["hub", "claim", "--worker", &worker, "row:GB-001"])?;
    // The claim event says one thing and the state table another.
    f.tamper("UPDATE claims SET expires = expires + 1000")?;

    let (code, said) = f.text(&["hub", "audit"])?;
    assert_eq!(code, 1, "{said}");
    assert!(said.contains("FAIL"), "{said}");
    assert!(said.contains("GB-001"), "the row is not named: {said}");

    let (code, value) = f.json(&["hub", "audit"])?;
    assert_eq!(code, 1, "{value}");
    assert_eq!(value["verdict"], "FAIL");
    assert_eq!(value["ok"], false);
    assert_eq!(value["code"], "audit_failed");
    assert!(value["examined"].as_u64().is_some_and(|n| n > 0), "{value}");
    let problems = value["problems"].to_string();
    assert!(problems.contains("GB-001"), "{problems}");
    Ok(())
}

#[test]
fn an_audit_of_a_clean_ledger_passes_over_the_items_it_counted() -> Fallible {
    let f = Fixture::new("clean")?;
    let worker = f.worker()?;
    f.ok(&["hub", "claim", "--worker", &worker, "row:GB-001"])?;
    let before = bytes(&f.db())?;

    let (code, said) = f.text(&["hub", "audit"])?;
    assert_eq!(code, 0, "{said}");
    assert!(said.starts_with("PASS "), "{said}");
    assert!(said.contains(" items"), "{said}");

    let (code, value) = f.json(&["hub", "audit"])?;
    assert_eq!(code, 0, "{value}");
    assert_eq!(value["verdict"], "PASS");
    assert_eq!(value["ok"], true);
    let examined = value["examined"].as_u64().ok_or("no examined count")?;
    assert!(examined >= 5, "an audit of {examined} items: {value}");
    assert_eq!(value["ledger"]["total"], examined, "{value}");

    // The audit read the ledger and left it byte for byte as it was.
    assert!(
        bytes(&f.db())? == before,
        "the audit wrote to the ledger it audited"
    );
    Ok(())
}
