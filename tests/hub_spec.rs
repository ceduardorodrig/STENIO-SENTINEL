//! GB-513: the spec approval gate. Only a row that explicitly carries the `requires_spec`
//! metadata is judged, an approval pins the exact SHA-256 of the spec, and editing that spec
//! invalidates the approval until it is approved again. A review receipt records its stage and
//! verdict.

#[path = "../src/scratch_dir.rs"]
mod scratch;

use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

type Fallible = Result<(), Box<dyn std::error::Error>>;

struct Fixture {
    root: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The embedded ledger policy without its quota sources: a test never runs a host command.
fn config_head() -> String {
    let text = include_str!("../src/hub/defaults.toml");
    let head = text.split("\n[[quota.source]]").next().unwrap_or(text);
    format!("{head}\n")
}

fn git(dir: &std::path::Path) -> Fallible {
    let run = |args: &[&str]| -> Fallible {
        let out = Command::new("git").arg("-C").arg(dir).args(args).output()?;
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(())
    };
    run(&["init", "-q", "-b", "main"])?;
    run(&["add", "-A"])?;
    run(&[
        "-c",
        "user.email=test@example.invalid",
        "-c",
        "user.name=test",
        "commit",
        "-q",
        "-m",
        "fixture",
    ])
}

impl Fixture {
    /// A vault with a routine row (GB-001) and one explicitly marked large/risky row (GB-007),
    /// plus its own ledger and git history for receipt trees.
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let root =
            scratch::scratch_dir(&format!("stenio-spec-{label}")).expect("scratch directory");
        let gov = root.join("vault/governance");
        fs::create_dir_all(gov.join("specs"))?;
        fs::create_dir_all(root.join("home"))?;
        fs::write(
            gov.join("backlog.md"),
            "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
             |---|---|---|---|---|---|---|\n\
             | **GB-001** | routine item | [`area.md`](area.md) | 🟡 | open | a | — |\n\
             | **GB-007** | large risky item requires_spec=specs/GB-007.md | [`area.md`](area.md) | 🟠 | open | a | — |\n",
        )?;
        fs::write(
            gov.join("backlog-archive.md"),
            "| ID | Item | Ref | Sev | State | Closed | Recurred-by |\n\
             |---|---|---|---|---|---|---|\n",
        )?;
        fs::write(
            gov.join("area.md"),
            "---\ntags: [gov]\npending: [GB-001, GB-007]\n---\n# Area\n",
        )?;
        fs::write(
            gov.join("specs/GB-007.md"),
            "# GB-007 spec\n\nDo the large thing, in reviewed stages.\n",
        )?;
        fs::write(root.join("hub.toml"), config_head())?;
        git(&root.join("vault"))?;
        Ok(Fixture { root })
    }

    fn vault(&self) -> PathBuf {
        self.root.join("vault")
    }

    fn spec(&self) -> PathBuf {
        self.vault().join("governance/specs/GB-007.md")
    }

    fn db(&self) -> PathBuf {
        self.root.join("state/hub.db")
    }

    fn command(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_stenio"));
        c.env("STENIO_HUB_DB", self.db())
            .env("HOME", self.root.join("home"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME")
            .env("STENIO_HUB_CONFIG", self.root.join("hub.toml"))
            .env_remove("STENIO_HUB_WORKER")
            // A test is not a sandboxed session: never forward `hub` to a supervisor.
            .env_remove("STENIO_RUN_IPC")
            .current_dir(self.vault());
        c
    }

    fn hub(&self, args: &[&str]) -> Result<(i32, Value), Box<dyn std::error::Error>> {
        // `--json` is a global flag: it must come before the `--` of a receipt command.
        let mut full = vec!["hub"];
        match args.iter().position(|arg| *arg == "--") {
            Some(at) => {
                full.extend_from_slice(&args[..at]);
                full.push("--json");
                full.extend_from_slice(&args[at..]);
            }
            None => {
                full.extend_from_slice(args);
                full.push("--json");
            }
        }
        let out = self
            .command()
            .args(full)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()?;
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

    fn ok(&self, args: &[&str]) -> Result<Value, Box<dyn std::error::Error>> {
        let (code, value) = self.hub(args)?;
        assert_eq!(code, 0, "{args:?} -> {value}");
        Ok(value)
    }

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

    fn claim(&self, worker: &str, row: &str) -> Result<i64, Box<dyn std::error::Error>> {
        let out = self.ok(&["claim", "--worker", worker, row])?;
        Ok(out["fence"].as_i64().ok_or("no fence")?)
    }

    fn export(&self) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
        let out = self.command().args(["hub", "export"]).output()?;
        assert!(out.status.success(), "export failed");
        String::from_utf8(out.stdout)?
            .lines()
            .map(|l| Ok(serde_json::from_str(l)?))
            .collect()
    }
}

#[test]
fn only_marked_rows_are_gated_and_an_edit_invalidates_approval() -> Fallible {
    let f = Fixture::new("gate")?;
    let (w1, w2) = (f.join("claude")?, f.join("hermes")?);
    let spec_text = fs::read_to_string(f.spec())?;
    let first_sha = sha256(&spec_text);

    // Routine work: no marker, no spec event, no new step.
    let routine = f.claim(&w1, "row:GB-001")?;
    let routine_fence = routine.to_string();
    f.ok(&["release", "--worker", &w1, "--fence", &routine_fence])?;

    // A marked row cannot be claimed before its spec is approved.
    let no_approval = f.refused(&["claim", "--worker", &w1, "row:GB-007"], "spec_unapproved")?;
    assert_eq!(
        no_approval["current_sha256"],
        json!(first_sha),
        "{no_approval}"
    );
    assert_eq!(no_approval["approved_sha256"], json!(""), "{no_approval}");

    // Drafting records the hash but is deliberately not an approval.
    let drafted = f.ok(&["spec", "draft", "--worker", &w1, "--row", "GB-007"])?;
    assert_eq!(drafted["event"], json!("spec.drafted"));
    assert_eq!(drafted["payload"]["sha256"], json!(first_sha));
    f.refused(&["claim", "--worker", &w1, "row:GB-007"], "spec_unapproved")?;

    // Approval is what opens the row.
    let approved = f.ok(&["spec", "approve", "--worker", &w1, "--row", "GB-007"])?;
    assert_eq!(approved["event"], json!("spec.approved"));
    assert_eq!(approved["payload"]["sha256"], json!(first_sha));
    let fence = f.claim(&w1, "row:GB-007")?;

    // A per-stage Goldfish review receipt records its stage, verdict and the exact spec hash.
    let receipt = f.ok(&[
        "receipt",
        "--worker",
        &w1,
        "--row",
        "GB-007",
        "--tree",
        f.vault().to_str().ok_or("non-UTF-8 vault")?,
        "--stage",
        "spec-review",
        "--verdict",
        "approve",
        "--",
        "true",
    ])?;
    assert_eq!(receipt["stage"], json!("spec-review"), "{receipt}");
    assert_eq!(receipt["verdict"], json!("approve"), "{receipt}");
    assert_eq!(receipt["spec_sha256"], json!(first_sha), "{receipt}");

    let status = f.ok(&["spec", "status", "--row", "GB-007"])?;
    assert_eq!(status["required"], json!(true), "{status}");
    assert_eq!(status["approved_current"], json!(true), "{status}");
    assert_eq!(status["current_sha256"], json!(first_sha), "{status}");
    assert_eq!(
        status["reviews"][0]["stage"],
        json!("spec-review"),
        "{status}"
    );
    assert_eq!(
        status["reviews"][0]["verdict"],
        json!("approve"),
        "{status}"
    );

    let events = f.export()?;
    let kinds: Vec<&str> = events.iter().filter_map(|e| e["type"].as_str()).collect();
    assert!(kinds.contains(&"spec.drafted"), "{kinds:?}");
    assert!(kinds.contains(&"spec.approved"), "{kinds:?}");
    let review = events
        .iter()
        .find(|e| e["type"] == json!("receipt") && e["payload"]["stage"] == json!("spec-review"))
        .ok_or("no staged receipt event")?;
    assert_eq!(review["payload"]["verdict"], json!("approve"), "{review}");

    // Editing the approved spec invalidates the approval: the row is refused until re-approved.
    let fence_arg = fence.to_string();
    f.ok(&["release", "--worker", &w1, "--fence", &fence_arg])?;
    fs::write(
        f.spec(),
        format!("{spec_text}\nA mutant sentence was appended after approval.\n"),
    )?;
    let edited_sha = sha256(&fs::read_to_string(f.spec())?);
    assert_ne!(edited_sha, first_sha);
    let stale = f.refused(&["claim", "--worker", &w2, "row:GB-007"], "spec_unapproved")?;
    assert_eq!(stale["current_sha256"], json!(edited_sha), "{stale}");
    assert_eq!(stale["approved_sha256"], json!(first_sha), "{stale}");
    let stale_status = f.ok(&["spec", "status", "--row", "GB-007"])?;
    assert_eq!(
        stale_status["approved_current"],
        json!(false),
        "{stale_status}"
    );

    // Re-approving the new content opens the row again.
    let reapproved = f.ok(&["spec", "approve", "--worker", &w2, "--row", "GB-007"])?;
    assert_eq!(reapproved["payload"]["sha256"], json!(edited_sha));
    f.claim(&w2, "row:GB-007")?;
    let fresh = f.ok(&["spec", "status", "--row", "GB-007"])?;
    assert_eq!(fresh["approved_current"], json!(true), "{fresh}");
    Ok(())
}

fn sha256(text: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
