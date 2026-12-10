//! Mutation proof of the waiting queue: each relaxation is paired with what stays refused.

use serde_json::{Value, json};

use super::*;
use crate::hub::config::Config;
use crate::hub::ledger::{Join, Question};
use crate::hub::view;

const HEAD: &str = "aaaabbbbccccddddeeeeffff0000111122223333";

struct Pulls;

impl Forge for Pulls {
    fn get(&self, path: &str) -> Result<Option<Value>, String> {
        Ok(Some(if path.contains("/files") {
            json!([{"filename": "src/gate/policy.toml"}])
        } else {
            json!({"state": "open", "title": "guarded", "changed_files": 1, "additions": 1,
                "deletions": 0, "head": {"sha": HEAD}})
        }))
    }

    fn raw(&self, _: &str) -> Result<String, String> {
        Err("not read".to_string())
    }

    fn merge(&self, _: &str, _: &str) -> Result<Value, String> {
        Err("an approval merges nothing".to_string())
    }
}

struct Blind;

impl Forge for Blind {
    fn get(&self, _: &str) -> Result<Option<Value>, String> {
        Err("no forge here".to_string())
    }

    fn raw(&self, _: &str) -> Result<String, String> {
        Err("no forge here".to_string())
    }

    fn merge(&self, _: &str, _: &str) -> Result<Value, String> {
        Err("no forge here".to_string())
    }
}

fn code<T>(result: HubResult<T>) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(HubError::Refused(r)) => r.code,
        Err(_) => "error",
    }
}

fn fresh(label: &str) -> (Store, String, std::path::PathBuf) {
    let dir =
        std::env::temp_dir().join(format!("stenio-owner-test-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut store = Store::open(&dir.join("hub.db")).expect("ledger");
    let join = Join {
        harness: "t".to_string(),
        session: Some(label.to_string()),
        ..Join::default()
    };
    let cfg = Config::load().expect("config");
    let worker = ledger::join(&mut store, &cfg, &join).expect("join")["worker"]
        .as_str()
        .expect("worker")
        .to_string();
    (store, worker, dir)
}

fn question(store: &mut Store, worker: &str, terms: bool) -> i64 {
    let request = Question {
        worker: worker.to_string(),
        text: "Do you merge PR 7?".to_string(),
        deadline_secs: terms.then_some(60),
        fallback: terms.then(|| "leave it open".to_string()),
        ..Question::default()
    };
    ledger::ask(store, &request).expect("ask")["question"]
        .as_i64()
        .expect("id")
}

fn state(store: &mut Store, id: i64) -> String {
    store
        .read(|c| {
            Ok(
                c.query_row("SELECT state FROM questions WHERE id = ?1", [id], |r| {
                    r.get(0)
                })?,
            )
        })
        .expect("state")
}

fn held(store: &mut Store) -> usize {
    let sql = format!("SELECT COUNT(*) FROM questions WHERE state IN {HOLDING}");
    store
        .read(|c| Ok(c.query_row(&sql, [], |r| r.get::<_, i64>(0))?))
        .expect("count") as usize
}

#[test]
fn a_default_applies_after_its_deadline_and_still_holds_the_merge() {
    let (mut store, worker, dir) = fresh("default");
    let id = question(&mut store, &worker, true);
    store
        .write(|tx| apply_defaults(tx, now_ms()))
        .expect("early");
    assert_eq!(state(&mut store, id), "waiting");
    store
        .write(|tx| apply_defaults(tx, now_ms() + 120_000))
        .expect("late");
    assert_eq!(state(&mut store, id), "defaulted");
    assert_eq!(held(&mut store), 1);
    let found = view::questions_view(&mut store, true, 0).expect("view");
    assert!(found.to_string().contains("leave it open"), "{found}");
    let checked = crate::hub::audit::audit(&mut store, None, false).expect("audit");
    assert_eq!(checked["ok"], json!(true), "{checked}");
    // A half-declared default is refused.
    let half = Question {
        worker,
        text: "x".to_string(),
        deadline_secs: Some(60),
        ..Question::default()
    };
    assert_eq!(code(ledger::ask(&mut store, &half)), "error");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn only_a_stale_or_own_question_is_retired_and_only_the_owner_releases() {
    let (mut store, worker, dir) = fresh("retire");
    let cfg = Config::load().expect("config");
    let join = Join {
        harness: "t".to_string(),
        session: Some("other".to_string()),
        ..Join::default()
    };
    let other = ledger::join(&mut store, &cfg, &join).expect("join")["worker"]
        .as_str()
        .expect("worker")
        .to_string();
    let id = question(&mut store, &worker, false);
    assert_eq!(
        code(end_question(&mut store, id, Some(&other), "tidy")),
        "not_stale"
    );
    // The same question, two days old and its asker silent.
    store
        .write(|tx| {
            tx.execute("UPDATE questions SET asked = asked - 172800000", [])?;
            tx.execute(
                "UPDATE workers SET last_beat = last_beat - 172800000 WHERE id = ?1",
                [&worker],
            )?;
            Ok(())
        })
        .expect("age");
    assert_eq!(
        code(end_question(&mut store, id, Some(&other), "tidy")),
        "ok"
    );
    assert_eq!(state(&mut store, id), "retired");
    assert_eq!(held(&mut store), 1, "an agent releases nothing");
    assert_eq!(code(end_question(&mut store, id, None, "settled")), "ok");
    assert_eq!(held(&mut store), 0);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_batch_approval_needs_the_yes_and_expires() {
    let (mut store, _, dir) = fresh("approve");
    let pulls = ["o/r#7".to_string(), "o/r#8".to_string()];
    let no = approve(&mut store, &Pulls, &pulls, 3600, |_| false);
    assert_eq!(code(no), "not_approved");
    let live = |store: &mut Store, at: i64| {
        store
            .read(|c| approvals(c, "o/r", at))
            .expect("approvals")
            .len()
    };
    assert_eq!(live(&mut store, now_ms()), 0);
    let yes = approve(&mut store, &Pulls, &pulls, 3600, |shown| {
        shown.contains("o/r#8") && shown.contains(HEAD) && shown.contains("policy.toml")
    });
    assert_eq!(code(yes), "ok");
    assert_eq!(live(&mut store, now_ms()), 2);
    assert_eq!(live(&mut store, now_ms() + 3_700_000), 0);
    let long = approve(&mut store, &Pulls, &pulls, APPROVAL_MAX_SECS + 1, |_| true);
    assert_eq!(code(long), "error");
    // A pinned head needs no forge; a stale one, a short one and an unpinned unreadable one fail.
    let pinned = [format!("o/r#9@{HEAD}")];
    assert_eq!(
        code(approve(&mut store, &Blind, &pinned, 60, |_| true)),
        "ok"
    );
    let stale = [format!("o/r#9@{}", "0".repeat(40))];
    assert_eq!(
        code(approve(&mut store, &Pulls, &stale, 60, |_| true)),
        "head_moved"
    );
    assert_eq!(
        code(approve(&mut store, &Blind, &pulls, 60, |_| true)),
        "unreadable"
    );
    assert!(pin("o/r#9@abc123").is_err());
    // No agent event kind can write an approval.
    assert!(!ledger::EVENT_KINDS.contains(&APPROVAL));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn the_workstation_reads_heads_and_sends_only_the_pins() {
    let (_store, _, dir) = fresh("remote-approve");
    let pulls = ["o/r#7".to_string(), "o/r#8".to_string()];
    let mut sent: Option<(String, Value)> = None;
    let out = approve_remote(
        |op, args| {
            sent = Some((op.to_string(), args.clone()));
            Ok(json!({"ok": true, "approved": args["pulls"]}))
        },
        &Pulls,
        &pulls,
        3600,
        |shown| shown.contains("o/r#8") && shown.contains(HEAD) && shown.contains("policy.toml"),
    )
    .expect("remote approve");
    assert_eq!(out["ok"], true);
    let (op, args) = sent.expect("the pins were sent");
    assert_eq!(op, "merge_approve");
    assert_eq!(args["for_secs"], 3600);
    let pins = args["pulls"].as_array().expect("pulls");
    assert_eq!(pins.len(), 2);
    assert!(
        pins.iter()
            .all(|p| p.as_str().is_some_and(|p| p.ends_with(HEAD)))
    );
    // Nothing was recorded on this machine: only the pins left it.
    assert_eq!(
        code(approve_remote(
            |_, _| unreachable!("nothing is sent"),
            &Pulls,
            &pulls,
            3600,
            |_| false
        )),
        "not_approved"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn the_ledger_host_records_a_pinned_approval_without_a_forge() {
    let (mut store, _, dir) = fresh("remote-record");
    let pins = [format!("o/r#7@{HEAD}")];
    let out = record_from_workstation(&mut store, &pins, 3600).expect("record");
    assert_eq!(out["approved"].as_array().map(Vec::len), Some(1));
    let live = store
        .read(|c| approvals(c, "o/r", now_ms()))
        .expect("approvals");
    assert_eq!(live.len(), 1);
    assert_eq!(live[0]["head"], HEAD);
    // A pin without a head does not say what the owner read; a longer window is refused.
    assert_eq!(
        code(record_from_workstation(
            &mut store,
            &["o/r#7".to_string()],
            3600
        )),
        "unreadable"
    );
    assert_eq!(
        code(record_from_workstation(
            &mut store,
            &pins,
            APPROVAL_MAX_SECS + 1
        )),
        "error"
    );
    let said = store.read(store::events).expect("events");
    assert!(said.iter().any(|e| e.kind == APPROVAL
        && e.payload.contains(r#""via":"workstation""#)
        && e.payload.contains(HEAD)));
    let _ = std::fs::remove_dir_all(dir);
}

fn served_client(role: &str) -> crate::hub::server::Client {
    toml::from_str(&format!(
        "name = \"c\"\nsha256 = \"{}\"\nrole = \"{role}\"\n",
        "0".repeat(64)
    ))
    .expect("client")
}

#[test]
fn only_an_owner_client_may_record_a_workstation_approval() {
    let (_, _, dir) = fresh("remote-role");
    let db = dir.join("hub.db");
    let args = || {
        json!({"pulls": [format!("o/r#7@{HEAD}")], "for_secs": 3600})
            .as_object()
            .cloned()
            .expect("object")
    };
    assert_eq!(
        code(crate::hub::server::dispatch(
            &db,
            &served_client("worker"),
            "merge_approve",
            args()
        )),
        "owner_only"
    );
    let out = crate::hub::server::dispatch(&db, &served_client("owner"), "merge_approve", args())
        .expect("the owner client records it");
    assert_eq!(out["approved"].as_array().map(Vec::len), Some(1));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn an_agent_session_is_refused_even_at_an_interactive_terminal() {
    assert_eq!(code(at_owner_terminal_with(false, true)), "ok");
    // Remove either half of the check and one of these becomes ok.
    assert_eq!(code(at_owner_terminal_with(true, true)), "owner_only");
    assert_eq!(code(at_owner_terminal_with(true, false)), "owner_only");
    assert_eq!(code(at_owner_terminal_with(false, false)), "owner_only");
}

#[test]
fn a_join_that_named_another_session_is_bound_to_the_one_that_ran_it() {
    use crate::hub::{guard, hooks};
    let (mut store, worker, dir) = fresh("invented");
    let tree = "/w/task";
    let claim = ledger::ClaimRequest {
        worker: worker.clone(),
        resources: vec![format!("tree:{tree}")],
        ..ledger::ClaimRequest::default()
    };
    ledger::claim(&mut store, &Config::load().expect("config"), &claim).expect("claim");
    let path = store
        .read(|c| ledger::claims(c, "WHERE released IS NULL", []))
        .expect("claims")
        .first()
        .map(|c| format!("{}/a.rs", c.resource.trim_start_matches("tree:")))
        .expect("tree");
    // The worker recorded the session "invented"; the call that joined it names it.
    let call = |text: &str| format!("hub join --session invented\u{1}{text}");
    let refused = |store: &mut Store, session: &str, agent: &str| {
        store
            .read(|c| {
                let mine = hooks::tree_speakers(c, session, agent)?;
                Ok(guard::tree_refusal(c, &path, &mine)?.is_some())
            })
            .expect("guard")
    };
    assert!(refused(&mut store, "real", "sub"), "not yet bound");
    // A hook that did not see this worker's id binds nothing.
    hooks::learn_join(&mut store, "real", "sub", &call("no id here")).expect("hook");
    // A call that only prints the id (a listing in another session) takes nothing.
    let listing = format!("hub join --session mine-else\u{1}{worker}");
    hooks::learn_join(&mut store, "thief", "x", &listing).expect("hook");
    assert!(refused(&mut store, "thief", "x"));
    assert!(refused(&mut store, "real", "sub"));
    hooks::learn_join(&mut store, "real", "sub", &call(&worker)).expect("hook");
    assert!(!refused(&mut store, "real", "sub"), "the holder edits");
    assert!(refused(&mut store, "real", "sibling"), "a sibling does not");
    // The first binding stays: another session that prints the id takes nothing.
    hooks::learn_join(&mut store, "other", "x", &call(&worker)).expect("hook");
    assert!(refused(&mut store, "other", "x"));
    assert!(!refused(&mut store, "real", "sub"));
    // An old join is never re-bound.
    let (mut old, stale, old_dir) = fresh("old-join");
    old.write(|tx| {
        tx.execute("UPDATE workers SET joined = joined - 600000", [])?;
        Ok(())
    })
    .expect("age");
    let said = format!("hub join --session old-join\u{1}{stale}");
    hooks::learn_join(&mut old, "real", "sub", &said).expect("hook");
    let bound = old
        .read(|c| ledger::session_workers(c, "real"))
        .expect("sessions");
    assert!(bound.is_empty(), "{bound:?}");
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(old_dir);
}

/// GB-735: question expiry parsing, stale classification, `status_at` reporting, and mutation
/// proof across boundary instants and terminal states.
#[test]
fn gb735_question_expiry_stale_and_mutation_proof() {
    assert_eq!(
        extract_grant_id("Sign https://hub.ts.net/approve/abcdef0123456789 before merge."),
        Some("abcdef0123456789".to_string())
    );
    assert_eq!(
        extract_grant_id("[Approve](https://hub.ts.net/approve/g_42-a)"),
        Some("g_42-a".to_string())
    );
    assert_eq!(
        extract_grant_id("approval is yours: grant 8eb4fd6a1ff3c303d01fa8662d6470a5 is pending"),
        Some("8eb4fd6a1ff3c303d01fa8662d6470a5".to_string())
    );
    assert_eq!(extract_grant_id("grant access to the host"), None);
    assert_eq!(
        extract_grant_id("See https://hub.ts.net/approve/ for list"),
        None
    );
    assert_eq!(extract_grant_id("No grant link here"), None);

    // Pure boundary + mutation proof: past/at now -> stale; now + 1 -> not stale; non-waiting
    // terminal states are never overridden to stale.
    let now = 1_765_400_000_000i64;
    assert!(question_is_stale("waiting", Some(now), None, None, now));
    assert!(!question_is_stale(
        "waiting",
        Some(now + 1),
        None,
        None,
        now
    ));
    assert!(question_is_stale(
        "waiting",
        Some(now + 60_000),
        Some("expired"),
        None,
        now
    ));
    for done in ["answered", "dismissed", "retired", "defaulted"] {
        assert!(
            !question_is_stale(
                done,
                Some(now - 60_000),
                Some("expired"),
                Some(now - 1),
                now
            ),
            "{done} must never flip to stale"
        );
    }

    let (mut store, worker, dir) = fresh("gb735-stale");
    let past = now - 5 * 60 * 1000;
    let future = now + 20 * 60 * 1000;
    let expired_gid = "deadbeef000011112222333344445555";
    let fresh_gid = "cafebabe000011112222333344445555";

    ledger::ask(
        &mut store,
        &Question {
            worker: worker.clone(),
            row: Some("GB-735".to_string()),
            text: format!("Approve merge: https://hub.example/approve/{expired_gid}"),
            approve_before_ms: Some(past),
            ..Default::default()
        },
    )
    .expect("ask stale");

    ledger::ask(
        &mut store,
        &Question {
            worker: worker.clone(),
            row: Some("GB-736".to_string()),
            text: format!("Approve merge: https://hub.example/approve/{fresh_gid}"),
            approve_before_ms: Some(future),
            ..Default::default()
        },
    )
    .expect("ask fresh");

    ledger::ask(
        &mut store,
        &Question {
            worker,
            row: Some("GB-737".to_string()),
            text: "Use default fallback?".to_string(),
            deadline_secs: Some(3600),
            fallback: Some("keep current".to_string()),
            ..Default::default()
        },
    )
    .expect("ask deadline");

    let cfg = Config::embedded().expect("cfg");
    let report = view::status_at(&mut store, &cfg, None, 0, now).expect("status");
    assert_eq!(report["counts"]["questions_stale"], json!(1), "{report}");
    assert_eq!(report["counts"]["question"], json!(2), "{report}");

    let items = report["items"].as_array().expect("items");
    let stale_q = items
        .iter()
        .find(|i| i["row"] == json!("GB-735"))
        .expect("stale question");
    assert_eq!(stale_q["state"], json!("stale"), "{stale_q}");
    assert_eq!(stale_q["grant"], json!(expired_gid), "{stale_q}");
    assert_eq!(stale_q["approve_before"], json!(iso(past)), "{stale_q}");

    let fresh_q = items
        .iter()
        .find(|i| i["row"] == json!("GB-736"))
        .expect("fresh question");
    assert_eq!(fresh_q["state"], json!("waiting"), "{fresh_q}");
    assert_eq!(fresh_q["grant"], json!(fresh_gid), "{fresh_q}");
    assert_eq!(fresh_q["approve_before"], json!(iso(future)), "{fresh_q}");

    let deadline_q = items
        .iter()
        .find(|i| i["row"] == json!("GB-737"))
        .expect("deadline question");
    assert_eq!(deadline_q["state"], json!("waiting"), "{deadline_q}");
    assert!(
        deadline_q["deadline"]
            .as_str()
            .is_some_and(|s| s.ends_with('Z')),
        "fresh deadline question prints its deadline: {deadline_q}"
    );

    let _ = std::fs::remove_dir_all(dir);
}
