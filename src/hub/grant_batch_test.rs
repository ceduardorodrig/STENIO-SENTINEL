//! Acceptance and unit tests for GB-712 and GB-717: one signature for a batch, `patch.apply`,
//! `merge.approve` tree-hash pinning, trust-anchor batch gating, per-item revocation, partial
//! failure isolation, and `hub audit` verification.

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use clap::Parser;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::approve::Page;
use super::grant::{self, BATCH, Doc, GATE, MERGE, NEVER_GRANTABLE, PATCH_APPLY, QUOTA, RESET};
use super::grant_cli::GrantCmd;
use super::grant_fixture::{Assertion, Fixture, ORIGIN, code, ssh_key, ssh_sign};
use super::grant_patch::sha256_bytes;
use super::signers::SSH_NAMESPACE;
use super::store::Store;
use super::{HubError, HubResult, audit, ledger, now_ms, owner, quota};
use crate::gate::testing as gate;

type Outcome = Result<(), Box<dyn std::error::Error>>;

#[derive(Parser)]
struct GrantCliHarness {
    #[command(subcommand)]
    cmd: GrantCmd,
}

fn args(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

fn headers(host: &str, origin: Option<&str>) -> Result<HeaderMap, Box<dyn std::error::Error>> {
    let mut map = HeaderMap::new();
    map.insert(header::HOST, HeaderValue::from_str(host)?);
    if let Some(o) = origin {
        map.insert(header::ORIGIN, HeaderValue::from_str(o)?);
    }
    Ok(map)
}

fn body(proof: &super::signers::Proof) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut value = serde_json::to_value(proof)?;
    if let Some(map) = value.as_object_mut() {
        map.remove("kind");
    }
    Ok(serde_json::to_vec(&value)?)
}

fn git(repo: &Path, argv: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(argv)
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            argv.join(" "),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn init_git_repo(dir: &Path, name: &str) -> Result<(PathBuf, String), Box<dyn std::error::Error>> {
    let repo = dir.join(name);
    std::fs::create_dir_all(repo.join("src/hub"))?;
    git(&repo, &["init", "-q"])?;
    git(&repo, &["config", "user.name", "Test User"])?;
    git(&repo, &["config", "user.email", "test@example.com"])?;
    std::fs::write(repo.join("README.md"), "initial readme\n")?;
    std::fs::write(
        repo.join("src/hub/grant.rs"),
        "// anchor stub\npub const VERSION: u32 = 1;\n",
    )?;
    git(&repo, &["add", "."])?;
    git(&repo, &["commit", "-q", "-m", "initial commit"])?;
    let base = git(&repo, &["rev-parse", "HEAD"])?;
    Ok((repo, base))
}

/// Produces unified git diff bytes, their SHA-256, and the exact resulting git tree hash,
/// restoring the repo cleanly to `HEAD`.
fn make_patch_and_tree(
    repo: &Path,
    rel_path: &str,
    new_content: &str,
) -> Result<(Vec<u8>, String, String), Box<dyn std::error::Error>> {
    std::fs::write(repo.join(rel_path), new_content)?;
    let diff = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["diff", "--", rel_path])
        .output()?;
    if !diff.status.success() {
        return Err("git diff failed".into());
    }
    let patch_bytes = diff.stdout;
    git(repo, &["add", "--", rel_path])?;
    let tree = git(repo, &["write-tree"])?;
    git(repo, &["reset", "-q", "--hard", "HEAD"])?;
    let sha = sha256_bytes(&patch_bytes);
    Ok((patch_bytes, sha, tree))
}

fn ask(f: &Fixture, store: &mut Store) -> HubResult<i64> {
    let reply = ledger::ask(
        store,
        &ledger::Question {
            worker: f.worker.clone(),
            row: None,
            text: "ship the batch?".to_string(),
            options: vec!["yes".to_string(), "no".to_string()],
            recommendation: Some("yes".to_string()),
            ..Default::default()
        },
    )?;
    reply["question"]
        .as_i64()
        .ok_or_else(|| HubError::Store("no question id".to_string()))
}

fn overridden(store: &mut Store, account: &str) -> HubResult<bool> {
    store.read(|c| {
        Ok(quota::overridden(c)?
            .iter()
            .any(|o| o["account"] == account))
    })
}

fn request_batch_via_cli(
    store: &mut Store,
    worker: &str,
    batch_file: &Path,
    extra_reason: Option<&str>,
) -> HubResult<Value> {
    let mut argv = vec![
        "grant".to_string(),
        "request".to_string(),
        "--worker".to_string(),
        worker.to_string(),
        "--batch".to_string(),
        batch_file.display().to_string(),
    ];
    if let Some(r) = extra_reason {
        argv.push("--reason".to_string());
        argv.push(r.to_string());
    }
    let parsed =
        GrantCliHarness::try_parse_from(argv).map_err(|e| HubError::Usage(e.to_string()))?;
    parsed.cmd.run(|op, payload| {
        let map = args(payload)
            .into_iter()
            .filter(|(_, v)| !v.is_null())
            .collect();
        grant::operate(store, op, &map)
    })
}

/// Acceptance check 1: `patch.apply` refuses a patch altered by a single byte, naming both
/// expected and found SHA-256 hashes, and a failing item in a batch does not block other items.
#[test]
fn acceptance_1_batch_refuses_patch_altered_by_one_byte_naming_both_hashes() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(true, "")?;
    let (repo, base) = init_git_repo(&f.dir, "repo1")?;
    let (patch_bytes, orig_sha, _) = make_patch_and_tree(&repo, "README.md", "updated readme\n")?;
    let patch_file = f.dir.join("change.patch");
    std::fs::write(&patch_file, &patch_bytes)?;

    let batch_file = f.dir.join("batch.json");
    std::fs::write(
        &batch_file,
        serde_json::to_string_pretty(&json!({
            "reason": "apply patch and lift quota",
            "items": [
                {
                    "act": PATCH_APPLY,
                    "repo": repo.display().to_string(),
                    "base": base,
                    "patch_sha256": orig_sha,
                    "patch_path": patch_file.display().to_string(),
                    "reason": "update README"
                },
                {
                    "act": QUOTA,
                    "account": "acc-batch-1",
                    "for": "30m",
                    "reason": "continue wave"
                }
            ]
        }))?,
    )?;

    let requested = request_batch_via_cli(&mut store, &f.worker, &batch_file, None)?;
    let batch_id = requested["batch"].as_str().unwrap_or_default().to_string();
    assert_eq!(requested["grant"], batch_id);
    assert_eq!(requested["items"].as_array().map(Vec::len), Some(2));
    for item in requested["items"].as_array().into_iter().flatten() {
        assert_eq!(item["batch"], batch_id);
    }

    // Alter exactly 1 byte of the patch file after requesting approval.
    let mut altered = patch_bytes.clone();
    let idx = altered.len().saturating_sub(2);
    altered[idx] = if altered[idx] == b'e' { b'E' } else { b'e' };
    let found_sha = sha256_bytes(&altered);
    assert_ne!(orig_sha, found_sha);
    std::fs::write(&patch_file, &altered)?;

    let batch_doc = store.read(|c| grant::row(c, &batch_id))?.doc;
    let reply = f.approve(&mut store, &batch_id, &batch_doc)?;
    assert_eq!(reply["ok"], true);
    assert_eq!(reply["applied"], 1);
    assert_eq!(reply["failed"], 1);

    let results = reply["results"].as_array().ok_or("missing results")?;
    assert_eq!(results[0]["act"], PATCH_APPLY);
    assert_eq!(results[0]["ok"], false);
    assert_eq!(results[0]["code"], "patch_hash_mismatch");
    let err_text = results[0]["error"].as_str().unwrap_or_default();
    assert!(
        err_text.contains(&orig_sha) && err_text.contains(&found_sha),
        "error must name expected ({orig_sha}) and found ({found_sha}): {err_text}"
    );
    // Repository must remain untouched at base commit.
    assert_eq!(git(&repo, &["rev-parse", "HEAD"])?, base);

    // Sibling item in the same batch was NOT blocked by the failing patch.
    assert_eq!(results[1]["act"], QUOTA);
    assert_eq!(results[1]["ok"], true);
    assert!(overridden(&mut store, "acc-batch-1")?);

    let report = audit::audit(&mut store, None, false)?;
    assert_eq!(report["verdict"], "PASS", "{report}");
    assert_eq!(report["ok"], true);
    Ok(())
}

/// Acceptance check 2: `merge.approve` in the same batch pins the head produced by `patch.apply`
/// via its deterministic git tree hash, and refuses when the tree hash does not match.
#[test]
fn acceptance_2_batch_merge_approve_pins_patch_tree_and_refuses_mismatch() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(true, "")?;

    // Part A: matching tree hash succeeds and pins the exact commit produced by patch.apply.
    let (repo_ok, base_ok) = init_git_repo(&f.dir, "repo-ok")?;
    let (patch_bytes, patch_sha, expected_tree) =
        make_patch_and_tree(&repo_ok, "README.md", "patched for merge\n")?;
    let patch_file = f.dir.join("ok.patch");
    std::fs::write(&patch_file, &patch_bytes)?;

    let batch_ok = grant::request_at(
        &mut store,
        &args(json!({
            "worker": f.worker,
            "reason": "apply patch and approve merge",
            "items": [
                {
                    "act": PATCH_APPLY,
                    "repo": repo_ok.display().to_string(),
                    "base": base_ok,
                    "patch_sha256": patch_sha,
                    "patch_path": patch_file.display().to_string(),
                },
                {
                    "act": MERGE,
                    "pulls": ["owner/repo#42"],
                    "tree": expected_tree,
                    "for_secs": 3600,
                }
            ]
        })),
        now_ms(),
    )?;
    let batch_ok_id = batch_ok["batch"].as_str().unwrap_or_default().to_string();
    let batch_ok_doc = store.read(|c| grant::row(c, &batch_ok_id))?.doc;
    let done = f.approve(&mut store, &batch_ok_id, &batch_ok_doc)?;
    assert_eq!(done["applied"], 2, "{done}");
    assert_eq!(done["failed"], 0, "{done}");

    let produced_head = git(&repo_ok, &["rev-parse", "HEAD"])?;
    let produced_tree = git(&repo_ok, &["rev-parse", "HEAD^{tree}"])?;
    assert_ne!(produced_head, base_ok);
    assert_eq!(produced_tree, expected_tree);

    let live = store.read(|c| owner::approvals(c, "owner/repo", now_ms()))?;
    assert_eq!(live.len(), 1, "{live:?}");
    assert_eq!(live[0]["pr"], 42);
    assert_eq!(live[0]["head"], produced_head);
    assert_eq!(live[0]["tree"], expected_tree);
    assert_eq!(live[0]["batch"], batch_ok_id);

    // Part B: wrong tree hash is refused and records no merge approval.
    let (repo_bad, base_bad) = init_git_repo(&f.dir, "repo-bad")?;
    let (patch_bytes2, patch_sha2, actual_tree2) =
        make_patch_and_tree(&repo_bad, "README.md", "different content\n")?;
    let wrong_tree = "0".repeat(40);
    assert_ne!(actual_tree2, wrong_tree);
    let patch_file2 = f.dir.join("bad-tree.patch");
    std::fs::write(&patch_file2, &patch_bytes2)?;

    let batch_bad = grant::request_at(
        &mut store,
        &args(json!({
            "worker": f.worker,
            "reason": "mismatched tree batch",
            "items": [
                {
                    "act": PATCH_APPLY,
                    "repo": repo_bad.display().to_string(),
                    "base": base_bad,
                    "patch_sha256": patch_sha2,
                    "patch_path": patch_file2.display().to_string(),
                },
                {
                    "act": MERGE,
                    "pulls": ["owner/repo#99"],
                    "tree": wrong_tree,
                    "for_secs": 3600,
                }
            ]
        })),
        now_ms(),
    )?;
    let batch_bad_id = batch_bad["batch"].as_str().unwrap_or_default().to_string();
    let batch_bad_doc = store.read(|c| grant::row(c, &batch_bad_id))?.doc;
    let done_bad = f.approve(&mut store, &batch_bad_id, &batch_bad_doc)?;
    assert_eq!(done_bad["applied"], 1, "{done_bad}");
    assert_eq!(done_bad["failed"], 1, "{done_bad}");
    let results_bad = done_bad["results"].as_array().ok_or("missing results")?;
    assert_eq!(results_bad[1]["act"], MERGE);
    assert_eq!(results_bad[1]["ok"], false);
    assert_eq!(results_bad[1]["code"], "tree_mismatch");
    let err = results_bad[1]["error"].as_str().unwrap_or_default();
    assert!(
        err.contains(&wrong_tree) && err.contains(&actual_tree2),
        "error should name expected and found tree: {err}"
    );
    let live_after = store.read(|c| owner::approvals(c, "owner/repo", now_ms()))?;
    assert!(
        !live_after.iter().any(|a| a["pr"] == 99),
        "mismatched merge.approve must not record approval"
    );

    let report = audit::audit(&mut store, None, false)?;
    assert_eq!(report["verdict"], "PASS", "{report}");
    Ok(())
}

/// Acceptance check 3: `GATE-TRUST` and `GATE-SECRET` stay ungrantable even inside a batch;
/// `patch.apply` touching a trust anchor is refused outside a signed batch, allowed inside an
/// owner-signed batch, and records the signature id on the commit message.
#[test]
fn acceptance_3_never_grantable_refused_in_batch_and_anchor_requires_signed_batch() -> Outcome {
    assert_eq!(NEVER_GRANTABLE, ["GATE-TRUST", "GATE-SECRET"]);
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(true, "")?;

    // Part A: NEVER_GRANTABLE refused inside a batch request.
    for rule in NEVER_GRANTABLE {
        let attempt = grant::request_at(
            &mut store,
            &args(json!({
                "worker": f.worker,
                "reason": "sneak never-grantable into batch",
                "items": [
                    {"act": QUOTA, "account": "a", "for_secs": 60},
                    {"act": GATE, "rule": rule, "match": "edit anchor", "host": "h", "for_secs": 60}
                ]
            })),
            now_ms(),
        );
        assert_eq!(code(attempt), "never_grantable", "batch must refuse {rule}");
    }

    // Part B: standalone (non-batch) patch.apply editing a trust anchor is refused.
    let (repo, base) = init_git_repo(&f.dir, "repo-anchor")?;
    let (anchor_patch, anchor_sha, _) = make_patch_and_tree(
        &repo,
        "src/hub/grant.rs",
        "// anchor stub\npub const VERSION: u32 = 2;\n",
    )?;
    let anchor_file = f.dir.join("anchor.patch");
    std::fs::write(&anchor_file, &anchor_patch)?;

    let (solo_id, solo_doc) = f.request(
        &mut store,
        json!({
            "act": PATCH_APPLY,
            "repo": repo.display().to_string(),
            "base": base,
            "patch_sha256": anchor_sha,
            "patch_path": anchor_file.display().to_string(),
        }),
        now_ms(),
    )?;
    let solo_attempt = f.approve(&mut store, &solo_id, &solo_doc);
    assert_eq!(
        code(solo_attempt),
        "anchor_requires_signed_batch",
        "standalone patch.apply must not write a trust anchor"
    );
    assert_eq!(git(&repo, &["rev-parse", "HEAD"])?, base);

    // Part C: inside an owner-signed batch, patch.apply writes the anchor and records signature id.
    let batch = grant::request_at(
        &mut store,
        &args(json!({
            "worker": f.worker,
            "reason": "owner-signed anchor update",
            "items": [
                {
                    "act": PATCH_APPLY,
                    "repo": repo.display().to_string(),
                    "base": base,
                    "patch_sha256": anchor_sha,
                    "patch_path": anchor_file.display().to_string(),
                }
            ]
        })),
        now_ms(),
    )?;
    let batch_id = batch["batch"].as_str().unwrap_or_default().to_string();
    let batch_doc = store.read(|c| grant::row(c, &batch_id))?.doc;
    let signed = f.approve(&mut store, &batch_id, &batch_doc)?;
    assert_eq!(signed["applied"], 1, "{signed}");
    assert_eq!(signed["failed"], 0, "{signed}");
    let sig_id = signed["signature_id"].as_str().unwrap_or_default();
    assert_eq!(sig_id.len(), 64, "signature_id must be a sha256 hex digest");

    let commit_msg = git(&repo, &["log", "-1", "--format=%B"])?;
    assert!(
        commit_msg.contains(&format!("Signature-Id: {sig_id}")),
        "commit message must record Signature-Id: {commit_msg}"
    );
    assert!(
        commit_msg.contains(&format!("Batch: {batch_id}")),
        "commit message must record Batch id: {commit_msg}"
    );

    let report = audit::audit(&mut store, None, false)?;
    assert_eq!(report["verdict"], "PASS", "{report}");
    Ok(())
}

/// Acceptance check 4: one approval page lists every act with its consequence; items are
/// individually revocable before the signature (a signature over the stale pre-revocation digest
/// is refused); one confirmation applies all remaining acts; `hub audit` reports one signature
/// covering N acts.
#[test]
fn acceptance_4_one_approval_page_per_item_revocation_and_single_signature_audit() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(true, "")?;
    let q = ask(&f, &mut store)?;

    let batch_file = f.dir.join("three-acts.json");
    std::fs::write(
        &batch_file,
        serde_json::to_string_pretty(&json!({
            "reason": "evening owner batch",
            "items": [
                {"act": QUOTA, "account": "acc-a", "for": "1h", "reason": "lift quota"},
                {"act": grant::ANSWER, "question": q, "answer": "yes", "reason": "answer q"},
                {"act": RESET, "row": "GB-712", "reason": "reset attempts"}
            ]
        }))?,
    )?;

    let req = request_batch_via_cli(&mut store, &f.worker, &batch_file, None)?;
    let batch_id = req["batch"].as_str().unwrap_or_default().to_string();
    let items = req["items"].as_array().ok_or("missing items")?;
    assert_eq!(items.len(), 3);
    let item2_id = items[1]["grant"].as_str().unwrap_or_default().to_string();

    let page = Page::new(f.db(), vec!["hub.test".to_string()], f.trust()?);
    let good = headers("hub.test", Some(ORIGIN))?;

    // Index lists the batch as ONE entry, not 3 separate items.
    let index = page.list(&good);
    assert_eq!(index.status, StatusCode::OK);
    assert!(index.body.contains(&format!("/approve/{batch_id}")));
    assert!(!index.body.contains(&format!("/approve/{item2_id}")));

    // One approval page lists all 3 acts with consequences and individual revoke buttons.
    let shown = page.show(&good, &batch_id);
    assert_eq!(shown.status, StatusCode::OK);
    assert!(shown.body.contains("acc-a"), "{}", shown.body);
    assert!(
        shown.body.contains(&format!("question {q}")),
        "{}",
        shown.body
    );
    assert!(shown.body.contains("GB-712"), "{}", shown.body);
    assert!(shown.body.contains("Approve batch with passkey"));
    assert!(shown.body.contains(&format!("data-item=\"{item2_id}\"")));

    // Sign over the pre-revocation batch bytes.
    let pre_revoke_doc = store.read(|c| grant::row(c, &batch_id))?.doc;
    let stale_assertion = body(&Assertion::default().sign(&pre_revoke_doc)?)?;

    // Revoke item 2 before signing.
    let revoked = page.revoke_item(&good, &batch_id, &item2_id);
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.body);
    let revoked_json: Value = serde_json::from_str(&revoked.body)?;
    assert_eq!(revoked_json["remaining"], 2);
    assert_ne!(revoked_json["batch_sha256"], req["batch_sha256"]);

    // Submitting the stale pre-revocation signature MUST be refused.
    let stale_reply = page.submit(&good, &batch_id, &stale_assertion);
    assert_eq!(
        stale_reply.status,
        StatusCode::CONFLICT,
        "{}",
        stale_reply.body
    );
    assert!(
        stale_reply.body.contains("bad_signature"),
        "{}",
        stale_reply.body
    );
    assert!(!overridden(&mut store, "acc-a")?);

    // One passkey signature over the updated batch digest approves the 2 remaining acts.
    let updated_doc = store.read(|c| grant::row(c, &batch_id))?.doc;
    assert_ne!(updated_doc, pre_revoke_doc);
    let fresh_assertion = body(&Assertion::default().sign(&updated_doc)?)?;
    let approved = page.submit(&good, &batch_id, &fresh_assertion);
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let approved_json: Value = serde_json::from_str(&approved.body)?;
    assert_eq!(approved_json["applied"], 2);
    assert_eq!(approved_json["failed"], 0);

    // Item 1 and item 3 applied; revoked item 2 stayed untouched.
    assert!(overridden(&mut store, "acc-a")?);
    let q_state: String = store.read(|c| {
        Ok(
            c.query_row("SELECT state FROM questions WHERE id = ?1", [q], |r| {
                r.get(0)
            })?,
        )
    })?;
    assert_eq!(q_state, "waiting", "revoked item must not be applied");

    // Replaying the batch signature is refused.
    let replay = page.submit(&good, &batch_id, &fresh_assertion);
    assert_eq!(replay.status, StatusCode::CONFLICT);
    assert!(replay.body.contains("grant_used"), "{}", replay.body);

    // `hub audit` passes and reports 1 signature covering 2 signed acts.
    let report = audit::audit(&mut store, None, false)?;
    if std::env::var_os("STENIO_PRINT_AUDIT").is_some() {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    assert_eq!(report["verdict"], "PASS", "{report}");
    assert_eq!(report["ok"], true);
    let batches = report["batches"]
        .as_array()
        .ok_or("missing batches in audit")?;
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0]["batch"], batch_id);
    assert_eq!(batches[0]["signatures"], 1);
    assert_eq!(batches[0]["signed_acts"], 2);
    assert_eq!(batches[0]["applied"], 2);
    assert_eq!(batches[0]["failed"], 0);
    Ok(())
}

/// Additional checks: direct submission of a child item is refused; `gate.override` inside a
/// signed batch installs and verifies on the host; revoking every item rejects the batch.
#[test]
fn batch_child_direct_submit_refused_gate_bundle_verifies_and_full_revoke_closes_batch() -> Outcome
{
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(true, "")?;

    let req = grant::request_at(
        &mut store,
        &args(json!({
            "worker": f.worker,
            "reason": "gate override in batch",
            "items": [
                {
                    "act": GATE,
                    "rule": "GATE-DB",
                    "match": "drop table temp_batch",
                    "host": crate::gate::this_host(),
                    "for_secs": 600,
                }
            ]
        })),
        now_ms(),
    )?;
    let batch_id = req["batch"].as_str().unwrap_or_default().to_string();
    let item_id = req["items"][0]["grant"]
        .as_str()
        .unwrap_or_default()
        .to_string();

    // Direct submission of a child item is refused.
    let item_doc = store.read(|c| grant::row(c, &item_id))?.doc;
    let child_proof = ssh_sign(&ssh_key(1), SSH_NAMESPACE, &item_doc)?;
    assert_eq!(
        code(grant::submit_at(
            &mut store,
            &item_id,
            &child_proof,
            now_ms()
        )),
        "batch_item"
    );

    // Signing the parent batch approves the host-side gate item with batch_doc in bundle.
    let batch_doc = store.read(|c| grant::row(c, &batch_id))?.doc;
    let done = f.approve(&mut store, &batch_id, &batch_doc)?;
    assert_eq!(done["applied"], 1);
    let bundle = grant::operate(&mut store, "grant_bundle", &args(json!({"id": item_id})))?;
    assert!(bundle["batch_doc"].is_string());
    gate::install(&f.trust()?, &f.dir.join("gate"), &bundle)?;
    assert!(gate::covers(
        &f.trust()?,
        &f.dir.join("gate"),
        "GATE-DB",
        "drop table temp_batch",
        now_ms(),
    ));
    let report = audit::audit(&mut store, None, false)?;
    assert_eq!(report["verdict"], "PASS", "{report}");

    // Revoking every item in a pending batch rejects the batch itself.
    let req2 = grant::request_at(
        &mut store,
        &args(json!({
            "worker": f.worker,
            "reason": "revoke all",
            "items": [{"act": QUOTA, "account": "z", "for_secs": 60}]
        })),
        now_ms(),
    )?;
    let batch2 = req2["batch"].as_str().unwrap_or_default().to_string();
    let item2 = req2["items"][0]["grant"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let r = grant::reject_batch_item(&mut store, &batch2, &item2)?;
    assert_eq!(r["batch_state"], "rejected");
    assert_eq!(r["remaining"], 0);
    let parent_state = store.read(|c| grant::row(c, &batch2))?.state;
    assert_eq!(parent_state, "rejected");

    // Verify Doc::parse still parses BATCH act cleanly.
    let parsed = Doc::parse(&batch_doc)?;
    assert_eq!(parsed.act, BATCH);
    Ok(())
}
