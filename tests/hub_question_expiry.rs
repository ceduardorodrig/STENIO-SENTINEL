//! GB-735: hub questions carrying an expiry (grant link, `approve_before`, deadline) surface that
//! expiry in `hub status` and flip to `state=stale` once it passes so expired approval links are
//! never presented as plain `waiting`.

use rusqlite::Connection;
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

type Outcome = Result<(), Box<dyn std::error::Error>>;

struct Sandbox {
    dir: PathBuf,
    db: PathBuf,
    cfg: PathBuf,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Sandbox {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("stenio-gb735-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let db = dir.join("hub.db");
        let cfg = dir.join("hub.toml");
        let defaults = include_str!("../src/hub/defaults.toml");
        let head = defaults
            .split("\n[[quota.source]]")
            .next()
            .unwrap_or(defaults);
        fs::write(&cfg, format!("{head}\n"))?;
        Ok(Self { dir, db, cfg })
    }

    fn run(&self, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
        let out = Command::new(env!("CARGO_BIN_EXE_stenio"))
            .arg("hub")
            .args(args)
            .env("HOME", &self.dir)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("XDG_STATE_HOME")
            .env("STENIO_HUB_DB", &self.db)
            .env("STENIO_HUB_CONFIG", &self.cfg)
            .env_remove("STENIO_HUB_SERVER")
            .env_remove("STENIO_HUB_TOKEN")
            .env_remove("STENIO_HUB_WORKER")
            .env_remove("STENIO_RUN_IPC")
            .output()?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if !out.status.success() {
            return Err(format!("hub {args:?} failed: stdout={stdout} stderr={stderr}").into());
        }
        Ok(stdout)
    }

    fn json(&self, args: &[&str]) -> Result<Value, Box<dyn std::error::Error>> {
        let mut full = Vec::with_capacity(args.len() + 1);
        full.extend_from_slice(args);
        full.push("--json");
        let raw = self.run(&full)?;
        Ok(serde_json::from_str(&raw)?)
    }

    fn join(&self) -> Result<String, Box<dyn std::error::Error>> {
        let joined = self.json(&["join", "--harness", "claude", "--account", "a"])?;
        Ok(joined["worker"]
            .as_str()
            .ok_or("missing worker id")?
            .to_string())
    }
}

#[test]
fn question_with_past_approve_before_and_fresh_expiry_in_hub_status() -> Outcome {
    let sb = Sandbox::new("cli-expiry")?;
    let worker = sb.join()?;
    let past_iso = "2020-01-01T00:00:00Z";
    let future_iso = "2099-01-01T00:00:00Z";
    let expired_grant = "11112222333344445555666677778888";
    let fresh_grant = "aaaa2222333344445555666677778888";

    sb.json(&[
        "ask",
        "--worker",
        &worker,
        "--row",
        "GB-735",
        "--grant",
        expired_grant,
        "--approve-before",
        past_iso,
        "--text",
        &format!("Merge PR #181: https://hub.example/approve/{expired_grant}"),
    ])?;

    sb.json(&[
        "ask",
        "--worker",
        &worker,
        "--row",
        "GB-738",
        "--grant",
        fresh_grant,
        "--approve-before",
        future_iso,
        "--text",
        &format!("Merge PR #182: https://hub.example/approve/{fresh_grant}"),
    ])?;

    let status_json = sb.json(&["status"])?;
    let items = status_json["items"]
        .as_array()
        .ok_or("status items array")?;
    let stale = items
        .iter()
        .find(|i| i["row"] == json!("GB-735"))
        .ok_or("stale question missing from status --json")?;
    assert_eq!(stale["state"], json!("stale"), "{stale}");
    assert_eq!(stale["grant"], json!(expired_grant), "{stale}");
    assert_eq!(stale["approve_before"], json!(past_iso), "{stale}");

    let fresh = items
        .iter()
        .find(|i| i["row"] == json!("GB-738"))
        .ok_or("fresh question missing from status --json")?;
    assert_eq!(fresh["state"], json!("waiting"), "{fresh}");
    assert_eq!(fresh["grant"], json!(fresh_grant), "{fresh}");
    assert_eq!(fresh["approve_before"], json!(future_iso), "{fresh}");

    let plain = sb.run(&["status"])?;
    let stale_line = plain
        .lines()
        .find(|l| l.contains("row=GB-735"))
        .ok_or("stale question line missing from plain hub status")?;
    assert!(stale_line.contains("state=stale"), "{stale_line}");
    assert!(
        stale_line.contains(&format!("grant={expired_grant}")),
        "{stale_line}"
    );
    assert!(!stale_line.contains("state=waiting"), "{stale_line}");

    let fresh_line = plain
        .lines()
        .find(|l| l.contains("row=GB-738"))
        .ok_or("fresh question line missing from plain hub status")?;
    assert!(fresh_line.contains("state=waiting"), "{fresh_line}");
    assert!(
        fresh_line.contains(&format!("approve_before={future_iso}")),
        "{fresh_line}"
    );

    let audit = sb.json(&["audit"])?;
    assert_eq!(audit["verdict"], json!("PASS"), "{audit}");
    Ok(())
}

#[test]
fn seeded_expired_grant_names_stale_question_never_plain_waiting_with_mutation_proof() -> Outcome {
    let sb = Sandbox::new("seeded-grant")?;
    let worker = sb.join()?;
    let gid = "deadbeef01234567deadbeef01234567";
    let past_ms: i64 = 1_577_836_800_000; // 2020-01-01T00:00:00Z
    let future_ms: i64 = 4_070_908_800_000; // 2099-01-01T00:00:00Z

    // Seed the ledger with an expired grant directly (matching a pre-existing expired window).
    let conn = Connection::open(&sb.db)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS grants(
           id TEXT PRIMARY KEY, act TEXT NOT NULL, same TEXT NOT NULL, worker TEXT NOT NULL,
           doc TEXT NOT NULL, state TEXT NOT NULL, created INTEGER NOT NULL,
           approve_before INTEGER NOT NULL, proof TEXT, signer TEXT, decided INTEGER, batch TEXT,
           reminded INTEGER);",
    )?;
    conn.execute(
        "INSERT INTO grants(id, act, same, worker, doc, state, created, approve_before) \
         VALUES(?1, 'merge.approve', 'same-hash', ?2, '{}', 'expired', ?3, ?4)",
        rusqlite::params![gid, worker, past_ms - 1_800_000, past_ms],
    )?;

    // Ask a question carrying only the one-click grant link (no explicit expiry flag).
    sb.json(&[
        "ask",
        "--worker",
        &worker,
        "--row",
        "GB-735",
        "--text",
        &format!("Please sign merge PR #181: https://hub.example/approve/{gid}"),
    ])?;

    let status_json = sb.json(&["status"])?;
    assert_eq!(
        status_json["counts"]["questions_stale"],
        json!(1),
        "{status_json}"
    );
    assert!(
        status_json["counts"].get("question").is_none(),
        "{status_json}"
    );
    let items = status_json["items"].as_array().ok_or("items")?;
    let q = items
        .iter()
        .find(|i| i["kind"] == json!("question"))
        .ok_or("question item missing")?;
    assert_eq!(q["state"], json!("stale"), "{q}");
    assert_eq!(q["grant"], json!(gid), "{q}");
    assert_eq!(q["approve_before"], json!("2020-01-01T00:00:00Z"), "{q}");

    let plain = sb.run(&["status"])?;
    assert!(plain.contains("state=stale"), "{plain}");
    assert!(plain.contains(gid), "{plain}");
    assert!(
        !plain.contains("state=waiting"),
        "expired grant question must never be listed as plain waiting: {plain}"
    );

    // Mutation proof: restore the grant to pending with a future approve_before and clear the
    // snapshotted expiry -> hub status now reports waiting with the future expiry.
    conn.execute(
        "UPDATE grants SET state = 'pending', approve_before = ?1 WHERE id = ?2",
        rusqlite::params![future_ms, gid],
    )?;
    conn.execute("UPDATE question_expiries SET approve_before = NULL", [])?;

    let mutated = sb.json(&["status"])?;
    let mq = mutated["items"]
        .as_array()
        .ok_or("items")?
        .iter()
        .find(|i| i["kind"] == json!("question"))
        .ok_or("question missing after mutation")?;
    assert_eq!(mq["state"], json!("waiting"), "{mq}");
    assert_eq!(mq["approve_before"], json!("2099-01-01T00:00:00Z"), "{mq}");
    Ok(())
}
