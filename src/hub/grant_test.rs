//! Signed owner grants, tests G1 to G15 of the design (`stenio-owner-grants-design.md`). Every
//! key here is thrown away with its temporary directory. G16 and G17 are live proofs on the
//! owner's server and phone.

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use serde_json::{Map, Value, json};
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::approve::Page;
use super::grant::{
    self, ADOPT, ANSWER, CLOSE_UNVERIFIED, DISMISS, GATE, GATE_SESSION, QUOTA, RELEASE, RESET,
    RESUME,
};
use super::grant_fixture::{
    Assertion, Fixture, ORIGIN, code, passkey_public, set_mode, ssh_entry, ssh_key, ssh_sign,
};
use super::server::{self, Client};
use super::signers::{Proof, SSH_NAMESPACE, Signers, Trust, When};
use super::store::Store;
use super::{HubError, HubResult, audit, ledger, merge, now_ms, owner, quota};
use crate::gate::testing as gate;

type Outcome = Result<(), Box<dyn std::error::Error>>;

const MINUTE: i64 = 60_000;

fn args(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

fn submit(store: &mut Store, id: &str, proof: &Proof) -> String {
    code(grant::submit_at(store, id, proof, now_ms()))
}

fn overridden(store: &mut Store, account: &str) -> HubResult<bool> {
    store.read(|c| {
        Ok(quota::overridden(c)?
            .iter()
            .any(|o| o["account"] == account))
    })
}

fn ask(f: &Fixture, store: &mut Store) -> HubResult<i64> {
    let reply = ledger::ask(
        store,
        &ledger::Question {
            worker: f.worker.clone(),
            row: None,
            text: "merge it?".to_string(),
            options: vec!["yes".to_string(), "no".to_string()],
            recommendation: Some("no".to_string()),
            ..Default::default()
        },
    )?;
    reply["question"]
        .as_i64()
        .ok_or_else(|| HubError::Store("no question id".to_string()))
}

fn clean(store: &mut Store) -> HubResult<Value> {
    audit::audit(store, None, false)
}

fn state(store: &mut Store, id: &str) -> HubResult<String> {
    Ok(store.read(|c| grant::row(c, id))?.state)
}

fn sql(f: &Fixture, statement: &str) -> Result<(), rusqlite::Error> {
    rusqlite::Connection::open(f.db())?.execute_batch(statement)
}

/// Without a signer file, and with one that enrolls nobody, nothing differs from before.
#[test]
fn off_by_default_the_old_owner_paths_are_unchanged() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    for file in [None, Some("enforce = true\n")] {
        if let Some(text) = file {
            f.write_signers(text)?;
        }
        quota::set_override(&mut store, "a", 600, "owner", true)?;
        assert_eq!(
            code(quota::set_override(&mut store, "a", 600, "agent", false)),
            "owner_only"
        );
        ledger::reset_attempts(&mut store, "GB-001", "owner", true)?;
        let q = ask(&f, &mut store)?;
        ledger::answer(&mut store, q, "yes", "cli")?;
        assert!(!grant::required(&mut store)?);
        assert_eq!(code(f.quota_request(&mut store, "a")), "grants_off");
    }
    let tables: i64 = rusqlite::Connection::open(f.db())?.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE name = 'grants'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(tables, 0, "the ledger gains no table while grants are off");
    assert_eq!(clean(&mut store)?["ok"], true);
    // An enrolled signer without `enforce` adds a path and removes none.
    f.enroll(false, "")?;
    quota::set_override(&mut store, "a", 600, "owner", true)?;
    assert_eq!(
        code(quota::set_override(&mut store, "a", 600, "agent", false)),
        "owner_only"
    );
    Ok(())
}

/// G4 and GB-411: each ledger act applies once, is recorded as verified and passes the audit.
#[test]
fn g4_a_signed_grant_applies_each_ledger_act() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(true, "")?;
    let (id, doc) = f.quota_request(&mut store, "a")?;
    assert!(!overridden(&mut store, "a")?);
    f.approve(&mut store, &id, &doc)?;
    assert!(overridden(&mut store, "a")?);

    let q = ask(&f, &mut store)?;
    let (id, doc) = f.request(
        &mut store,
        json!({"act": ANSWER, "question": q, "answer": "yes"}),
        now_ms(),
    )?;
    // The passkey signs too.
    assert_eq!(
        submit(&mut store, &id, &Assertion::default().sign(&doc)?),
        "ok"
    );

    let (id, doc) = f.request(&mut store, json!({"act": RESET, "row": "GB-001"}), now_ms())?;
    f.approve(&mut store, &id, &doc)?;

    let events = store.read(super::store::events)?;
    let acts: Vec<_> = events
        .iter()
        .filter(|e| ["quota_override", "answer", "attempts_reset"].contains(&e.kind.as_str()))
        .collect();
    assert_eq!(acts.len(), 3);
    assert!(acts.iter().all(|e| e.payload.contains("\"verified\":true")));
    assert!(
        events
            .iter()
            .any(|e| e.kind == "grant_consumed" && e.payload.contains("fingerprint"))
    );
    let report = clean(&mut store)?;
    assert_eq!(report["ok"], true, "{report}");
    Ok(())
}

/// GB-524: the owner may sign a dismissal, and the question ends as dismissed (never answered).
#[test]
fn a_signed_grant_dismisses_a_question() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(true, "")?;
    let q = ask(&f, &mut store)?;
    let (id, doc) = f.request(&mut store, json!({"act": DISMISS, "question": q}), now_ms())?;
    assert!(doc.contains("question.dismiss"));
    f.approve(&mut store, &id, &doc)?;
    let state: String = store.read(|c| {
        Ok(
            c.query_row("SELECT state FROM questions WHERE id = ?1", [q], |r| {
                r.get(0)
            })?,
        )
    })?;
    assert_eq!(state, "dismissed");
    assert_eq!(clean(&mut store)?["ok"], true);
    Ok(())
}

/// GB-524: the four owner acts that had no grant path are requestable, signed and kept approved
/// for the host-side command that uses them.
#[test]
fn the_missing_owner_acts_have_a_signed_request() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(true, "")?;
    let requests = [
        json!({"act": ADOPT, "queue": "GB", "path": "/vault", "host": "h"}),
        json!({"act": CLOSE_UNVERIFIED, "row": "GB-1"}),
        json!({"act": RESUME, "host": "h"}),
    ];
    for ask in requests {
        let act = ask["act"].as_str().unwrap_or_default().to_string();
        let (id, doc) = f.request(&mut store, ask, now_ms())?;
        assert!(doc.contains(&act), "{doc}");
        let done = f.approve(&mut store, &id, &doc)?;
        assert_eq!(done["state"], "approved", "{act}: {done}");
    }
    // A gate.session grant names the session in the signed bytes and carries no rule of its own.
    let (id, doc) = f.request(
        &mut store,
        json!({"act": GATE_SESSION, "rule": "GATE-SELF", "session": "ses-1",
            "match": "settings.json", "host": crate::gate::this_host(), "for_secs": 600}),
        now_ms(),
    )?;
    assert!(doc.contains("gate.session") && doc.contains("ses-1"));
    let done = f.approve(&mut store, &id, &doc)?;
    assert_eq!(done["state"], "approved", "{done}");
    Ok(())
}

#[test]
fn an_unsigned_owner_act_is_recorded_as_unverified() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    quota::set_override(&mut store, "a", 600, "owner", true)?;
    let events = store.read(super::store::events)?;
    let act = events.iter().find(|e| e.kind == "quota_override");
    assert!(act.is_some_and(|e| e.payload.contains("\"verified\":false")));
    Ok(())
}

/// Forged grants: another key, an agent's own signature, garbage, and rows written by hand.
#[test]
fn forged_grants_are_refused_and_visible() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(false, "")?;
    let (id, doc) = f.quota_request(&mut store, "a")?;
    let forged = [
        ssh_sign(&ssh_key(9), SSH_NAMESPACE, &doc)?,
        Proof::Ssh {
            signature: "not a signature".to_string(),
        },
        Assertion {
            seed: 9,
            ..Assertion::default()
        }
        .sign(&doc)?,
    ];
    for proof in &forged {
        assert_eq!(submit(&mut store, &id, proof), "bad_signature");
    }
    assert!(!overridden(&mut store, "a")?);
    assert_eq!(state(&mut store, &id)?, "pending");
    let events = store.read(super::store::events)?;
    assert_eq!(
        events.iter().filter(|e| e.kind == "grant_refused").count(),
        3
    );
    // An agent that writes the database marks its own grant approved.
    sql(
        &f,
        &format!(
            "UPDATE grants SET state = 'approved', proof = \
             '{{\"kind\":\"ssh\",\"signature\":\"x\"}}' WHERE id = '{id}'"
        ),
    )?;
    let report = clean(&mut store)?;
    assert_eq!(report["ok"], false);
    assert!(report["problems"].to_string().contains(&id), "{report}");
    Ok(())
}

/// G5: one use, also when twenty submissions race.
#[test]
fn g5_a_grant_is_used_once() -> Outcome {
    let f = Arc::new(Fixture::new()?);
    let mut store = f.store()?;
    f.enroll(false, "")?;
    let (id, doc) = f.quota_request(&mut store, "a")?;
    let proof = ssh_sign(&ssh_key(1), SSH_NAMESPACE, &doc)?;
    let accepted = Arc::new(AtomicUsize::new(0));
    let threads: Vec<_> = (0..20)
        .map(|_| {
            let (f, id, proof, accepted) = (f.clone(), id.clone(), proof.clone(), accepted.clone());
            std::thread::spawn(move || {
                if let Ok(mut store) = f.store()
                    && submit(&mut store, &id, &proof) == "ok"
                {
                    accepted.fetch_add(1, Ordering::SeqCst);
                }
            })
        })
        .collect();
    for t in threads {
        assert!(t.join().is_ok());
    }
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    // The replay after a revocation does not bring the override back.
    quota::set_override(&mut store, "a", 0, "revoked", true)?;
    assert_eq!(submit(&mut store, &id, &proof), "grant_used");
    assert!(!overridden(&mut store, "a")?);
    Ok(())
}

/// G6: the time to approve and the effect both end.
#[test]
fn g6_expired_grants_are_refused() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(false, "")?;
    let (id, doc) = f.quota_request(&mut store, "a")?;
    let proof = ssh_sign(&ssh_key(1), SSH_NAMESPACE, &doc)?;
    let late = grant::submit_at(&mut store, &id, &proof, now_ms() + 31 * MINUTE);
    assert_eq!(code(late), "grant_expired");
    let short = json!({"act": QUOTA, "account": "b", "for_secs": 60});
    let (id, doc) = f.request(&mut store, short, now_ms())?;
    let proof = ssh_sign(&ssh_key(1), SSH_NAMESPACE, &doc)?;
    let over = grant::submit_at(&mut store, &id, &proof, now_ms() + 2 * MINUTE);
    assert_eq!(code(over), "grant_expired");
    assert!(!overridden(&mut store, "b")?);
    // A request whose time passed is marked, and cannot be revived.
    let past = now_ms() - 40 * MINUTE;
    let old = json!({"act": QUOTA, "account": "c", "for_secs": 3600});
    let (id, doc) = f.request(&mut store, old, past)?;
    grant::operate(&mut store, "grant_status", &Map::new())?;
    assert_eq!(state(&mut store, &id)?, "expired");
    let proof = ssh_sign(&ssh_key(1), SSH_NAMESPACE, &doc)?;
    assert_ne!(submit(&mut store, &id, &proof), "ok");
    let long = json!({"act": QUOTA, "account": "d", "for_secs": 90_000});
    assert_eq!(code(f.request(&mut store, long, now_ms())), "usage");
    Ok(())
}

/// G7: a signature covers exactly its parameters.
#[test]
fn g7_a_changed_scope_is_refused() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(false, "")?;
    let (id, doc) = f.quota_request(&mut store, "a")?;
    let proof = ssh_sign(&ssh_key(1), SSH_NAMESPACE, &doc)?;
    sql(
        &f,
        &format!(
            "UPDATE grants SET doc = replace(doc, '\"account\":\"a\"', '\"account\":\"z\"') \
             WHERE id = '{id}'"
        ),
    )?;
    assert_eq!(submit(&mut store, &id, &proof), "bad_signature");
    assert!(!overridden(&mut store, "z")?);
    // A signature moved to another request.
    let (other, _) = f.quota_request(&mut store, "b")?;
    assert_eq!(submit(&mut store, &other, &proof), "bad_signature");

    let q = ask(&f, &mut store)?;
    let answer = json!({"act": ANSWER, "question": q, "answer": "yes"});
    let (id, doc) = f.request(&mut store, answer, now_ms())?;
    sql(&f, "UPDATE questions SET text = 'delete it?'")?;
    assert_eq!(code(f.approve(&mut store, &id, &doc)), "scope");
    assert_eq!(state(&mut store, &id)?, "pending");
    // Room for the next requests of this worker.
    sql(&f, "UPDATE grants SET state = 'rejected'")?;

    let reset = json!({"act": RESET, "row": "GB-002"});
    let (id, doc) = f.request(&mut store, reset, now_ms())?;
    store.write(|tx| {
        super::store::append(
            tx,
            super::store::NewEvent {
                worker: "w",
                run: None,
                kind: "lease_expired",
                resource: "row:GB-002",
                payload: json!({"fence": 7}),
            },
        )
    })?;
    assert_eq!(code(f.approve(&mut store, &id, &doc)), "scope");

    // A document of another ledger, inserted here with its valid signature.
    let elsewhere = Fixture::new()?;
    let mut theirs = elsewhere.store()?;
    elsewhere.enroll(false, "")?;
    let (foreign, doc) = elsewhere.quota_request(&mut theirs, "a")?;
    let proof = ssh_sign(&ssh_key(1), SSH_NAMESPACE, &doc)?;
    sql(
        &f,
        &format!(
            "INSERT INTO grants(id, act, same, worker, doc, state, created, approve_before) \
             VALUES('{foreign}', 'quota.override', 's', 'w', '{doc}', 'pending', 0, {})",
            now_ms() + MINUTE
        ),
    )?;
    assert_eq!(submit(&mut store, &foreign, &proof), "scope");
    Ok(())
}

/// G8: unknown, revoked, ended or removed signers, and a signer file others could write.
#[test]
fn g8_only_an_active_signer_of_a_guarded_file_counts() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(false, "")?;
    let (id, doc) = f.quota_request(&mut store, "a")?;
    let proof = ssh_sign(&ssh_key(1), SSH_NAMESPACE, &doc)?;
    let other = ssh_entry("other", &ssh_key(2), "")?;
    for gone in ["revoked = true", "valid_before = \"2000-01-01T00:00:00Z\""] {
        let entry = ssh_entry("phone-key", &ssh_key(1), gone)?;
        f.write_signers(&format!("{entry}{other}"))?;
        assert_eq!(submit(&mut store, &id, &proof), "bad_signature");
    }
    f.write_signers(&other)?;
    assert_eq!(submit(&mut store, &id, &proof), "bad_signature");

    f.enroll(false, "")?;
    for mode in [0o620, 0o602] {
        set_mode(&f.signer_file(), mode)?;
        assert_eq!(submit(&mut store, &id, &proof), "grants_off");
    }
    set_mode(&f.signer_file(), 0o600)?;
    set_mode(&f.dir, 0o770)?;
    assert_eq!(submit(&mut store, &id, &proof), "grants_off");
    set_mode(&f.dir, 0o700)?;
    // Owned by somebody else than the declared owner.
    let me = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&f.dir)?);
    store.trust = Trust::at(&f.signer_file(), me.wrapping_add(1));
    assert_eq!(submit(&mut store, &id, &proof), "grants_off");
    // A link to a good file.
    let link = f.dir.join("link.toml");
    std::os::unix::fs::symlink(f.signer_file(), &link)?;
    store.trust = Trust::at(&link, me);
    assert_eq!(submit(&mut store, &id, &proof), "grants_off");
    store.trust = f.trust()?;
    assert_eq!(submit(&mut store, &id, &proof), "ok");
    Ok(())
}

/// G9: another namespace, origin or relying party.
#[test]
fn g9_a_signature_made_for_something_else_is_refused() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(false, "")?;
    let (id, doc) = f.quota_request(&mut store, "a")?;
    let cases = [
        ssh_sign(&ssh_key(1), "file", &doc)?,
        ssh_sign(&ssh_key(1), "git", &doc)?,
        Assertion {
            origin: "https://evil.test",
            ..Assertion::default()
        }
        .sign(&doc)?,
        Assertion {
            rp: "evil.test",
            ..Assertion::default()
        }
        .sign(&doc)?,
        Assertion {
            kind: "webauthn.create",
            ..Assertion::default()
        }
        .sign(&doc)?,
        Assertion::default().sign("another document")?,
    ];
    for proof in &cases {
        assert_eq!(submit(&mut store, &id, proof), "bad_signature");
    }
    Ok(())
}

/// A security key signature as OpenSSH builds it, with chosen presence flags.
fn security_key(doc: &str, flags: u8) -> Result<(String, Proof), Box<dyn std::error::Error>> {
    use sha2::{Digest, Sha256};
    use signature::Signer as _;
    use ssh_key::private::Ed25519Keypair;
    use ssh_key::public::{KeyData, SkEd25519};
    use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey, Signature, SshSig};
    let pair = Ed25519Keypair::from_seed(&[5; 32]);
    let public = SkEd25519::new(pair.public, "ssh:");
    let message = SshSig::signed_data(SSH_NAMESPACE, HashAlg::Sha256, doc.as_bytes())?;
    let mut trailer = vec![flags];
    trailer.extend_from_slice(&1u32.to_be_bytes());
    let mut signed = Sha256::digest(b"ssh:").to_vec();
    signed.extend_from_slice(&trailer);
    signed.extend_from_slice(&Sha256::digest(&message));
    let raw: Signature = PrivateKey::from(pair).try_sign(&signed)?;
    let mut data = raw.as_bytes().to_vec();
    data.extend_from_slice(&trailer);
    let signature = SshSig::new(
        KeyData::SkEd25519(public.clone()),
        SSH_NAMESPACE,
        HashAlg::Sha256,
        Signature::new(Algorithm::SkEd25519, data)?,
    )?
    .to_pem(LineEnding::LF)?;
    let line = PublicKey::from(KeyData::SkEd25519(public)).to_openssh()?;
    let entry = format!("[[signer]]\nname = \"sk\"\nkind = \"ssh\"\npublic_key = \"{line}\"\n");
    Ok((entry, Proof::Ssh { signature }))
}

/// G10: touch and PIN or biometric, and no synced passkey unless the file allows it.
#[test]
fn g10_presence_and_verification_are_required() -> Outcome {
    let doc = "{\"grant\":1}";
    for (flags, ok) in [(0x05, true), (0x01, false), (0x04, false), (0x00, false)] {
        let (entry, proof) = security_key(doc, flags)?;
        let signers = Signers::parse(&entry)?;
        let verdict = signers.verify(doc.as_bytes(), &proof, When::Now(now_ms()));
        assert_eq!(
            verdict.is_ok(),
            ok,
            "security key flags {flags}: {:?}",
            verdict.err()
        );
    }
    let passkey = format!(
        "[webauthn]\nrp_id = \"hub.test\"\norigin = \"{ORIGIN}\"\n[[signer]]\nname = \"p\"\n\
         kind = \"webauthn\"\npublic_key = \"{}\"\ncredential_id = \"{}\"\n",
        passkey_public(3)?,
        super::grant_fixture::CREDENTIAL
    );
    let strict = Signers::parse(&passkey)?;
    let synced = Signers::parse(&format!("{passkey}allow_synced = true\n"))?;
    for (flags, with_strict, with_synced) in [
        (0x05, true, true),
        (0x01, false, false),
        (0x04, false, false),
        (0x0d, false, true),
    ] {
        let proof = Assertion {
            flags,
            ..Assertion::default()
        }
        .sign(doc)?;
        let judged = |s: &Signers| {
            s.verify(doc.as_bytes(), &proof, When::Now(now_ms()))
                .is_ok()
        };
        assert_eq!(judged(&strict), with_strict, "passkey flags {flags}");
        assert_eq!(judged(&synced), with_synced, "passkey flags {flags}");
    }
    Ok(())
}

/// The real `ssh-keygen` of the machine signs the bytes `grant show` writes.
#[test]
fn a_signature_of_ssh_keygen_is_accepted() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    let key = f.dir.join("throwaway");
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f"])
        .arg(&key)
        .status()?;
    assert!(made.success());
    let public = std::fs::read_to_string(key.with_extension("pub"))?;
    f.write_signers(&format!(
        "[[signer]]\nname = \"k\"\nkind = \"ssh\"\npublic_key = \"{}\"\n",
        public.trim()
    ))?;
    let (id, doc) = f.quota_request(&mut store, "a")?;
    let bytes = f.dir.join("grant");
    std::fs::write(&bytes, &doc)?;
    let signed = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-n", SSH_NAMESPACE, "-f"])
        .arg(&key)
        .arg(&bytes)
        .stderr(Stdio::null())
        .status()?;
    assert!(signed.success());
    let signature = std::fs::read_to_string(f.dir.join("grant.sig"))?;
    assert_eq!(submit(&mut store, &id, &Proof::Ssh { signature }), "ok");
    Ok(())
}

fn client(role: &str) -> Result<Client, toml::de::Error> {
    toml::from_str(&format!(
        "name = \"c\"\nsha256 = \"{}\"\nrole = \"{role}\"\n",
        "0".repeat(64)
    ))
}

/// G2, G11 and G15: the owner role is not enough once enforced, a request cannot name another
/// signer file, and a missing or unusable file brings no old path back.
#[test]
fn g2_g15_no_role_and_no_missing_file_restores_the_old_path() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    let owner = client("owner")?;
    let override_args = || args(json!({"account": "a", "secs": 60, "reason": "owner"}));
    // Before enforcement the owner role works, as before.
    server::dispatch(&f.db(), &owner, "quota_override", override_args())?;
    f.enroll(true, "")?;
    assert!(grant::required(&mut store)?);
    let q = ask(&f, &mut store)?;
    let refused = |op: &str, a: Map<String, Value>| code(server::dispatch(&f.db(), &owner, op, a));
    // The server of this test reads no signer file: only the latch of the ledger speaks, which
    // is the state after the file went missing.
    assert_eq!(
        refused("quota_override", override_args()),
        "owner_grant_required"
    );
    assert_eq!(
        refused("answer", args(json!({"id": q, "text": "yes", "via": "x"}))),
        "owner_grant_required"
    );
    assert_eq!(
        refused("dismiss", args(json!({"id": q, "reason": "owner"}))),
        "owner_grant_required"
    );
    assert_eq!(
        refused(
            "attempts_reset",
            args(json!({"row": "GB-001", "reason": "owner"}))
        ),
        "owner_grant_required"
    );
    assert_eq!(
        refused(
            "merge_approve",
            args(json!({"pulls": [format!("o/r#1@{}", "a".repeat(40))], "for_secs": 60}))
        ),
        "owner_grant_required"
    );
    // G11: naming a signer file in a request changes nothing.
    let named = json!({"worker": f.worker, "act": QUOTA, "account": "a", "for_secs": 60,
        "reason": "r", "signers": f.signer_file(), "trust": f.signer_file()});
    assert_eq!(
        code(grant::operate(
            &mut Store::open(&f.db())?,
            "grant_request",
            &args(named),
        )),
        "grants_off"
    );

    std::fs::remove_file(f.signer_file())?;
    let terminal = |store: &mut Store| code(quota::set_override(store, "a", 60, "tty", true));
    assert_eq!(terminal(&mut store), "owner_grant_required");
    f.write_signers("this is not toml [")?;
    assert_eq!(terminal(&mut store), "owner_grant_required");
    f.write_signers("enforce = true\n")?;
    assert_eq!(terminal(&mut store), "owner_grant_required");
    // Revoking reduces authority and stays possible.
    quota::set_override(&mut store, "a", 0, "revoke", true)?;
    // Only a usable file of the declared owner that says so turns it off.
    f.enroll(false, "")?;
    assert_eq!(terminal(&mut store), "ok");
    std::fs::remove_file(f.signer_file())?;
    assert_eq!(terminal(&mut store), "ok");
    Ok(())
}

/// G12: an edited grant row, or an owner event without a grant after enforcement, fails audit.
#[test]
fn g12_the_audit_verifies_every_signed_act_again() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(true, "")?;
    let (id, doc) = f.quota_request(&mut store, "a")?;
    f.approve(&mut store, &id, &doc)?;
    assert_eq!(clean(&mut store)?["ok"], true);
    sql(
        &f,
        "UPDATE grants SET doc = replace(doc, '\"account\":\"a\"', '\"account\":\"z\"')",
    )?;
    let report = clean(&mut store)?;
    assert_eq!(report["ok"], false);
    assert!(report["problems"].to_string().contains(&id), "{report}");

    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(true, "")?;
    assert!(grant::required(&mut store)?);
    // An act written past the check, as a tampered engine would.
    store.write(|tx| quota::override_tx(tx, "a", now_ms() + MINUTE, "bypass", None))?;
    let report = clean(&mut store)?;
    assert!(
        report["problems"].to_string().contains("without a grant"),
        "{report}"
    );
    // One grant does not cover a second act.
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(true, "")?;
    let (id, doc) = f.quota_request(&mut store, "a")?;
    f.approve(&mut store, &id, &doc)?;
    store.write(|tx| quota::override_tx(tx, "z", now_ms() + MINUTE, "reuse", Some(&id)))?;
    let report = clean(&mut store)?;
    assert!(
        report["problems"].to_string().contains("does not cover"),
        "{report}"
    );
    // A question whose deadline passed is given its declared default by the ledger itself
    // (`owner::apply_defaults`): state 'defaulted', answered_via 'deadline', an answer event with
    // via = "deadline". Nobody decided anything, so no grant can cover it and the audit must not
    // ask for one.
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(true, "")?;
    assert!(grant::required(&mut store)?);
    ledger::ask(
        &mut store,
        &ledger::Question {
            worker: f.worker.clone(),
            row: Some("GB-575".to_string()),
            text: "close the row?".to_string(),
            options: Vec::new(),
            recommendation: None,
            deadline_secs: Some(60),
            fallback: Some("stay blocked".to_string()),
            ..Default::default()
        },
    )?;
    store.write(|tx| super::owner::apply_defaults(tx, now_ms() + 2 * MINUTE).map(|_| ()))?;
    let report = clean(&mut store)?;
    assert_eq!(report["ok"], true, "{report}");
    Ok(())
}

/// A server that counts the notices it receives and keeps their text.
fn ntfy() -> std::io::Result<(String, Arc<std::sync::Mutex<Vec<String>>>)> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://127.0.0.1:{}/topic", listener.local_addr()?.port());
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut text = Vec::new();
            let mut buffer = [0u8; 4096];
            while let Ok(n) = stream.read(&mut buffer) {
                text.extend_from_slice(&buffer[..n]);
                let said = String::from_utf8_lossy(&text).to_ascii_lowercase();
                let complete = said.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                    head.lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .is_none_or(|length| body.len() >= length)
                });
                if n == 0 || complete {
                    break;
                }
            }
            if let Ok(mut all) = kept.lock() {
                all.push(String::from_utf8_lossy(&text).into_owned());
            }
            if let Err(e) = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            {
                eprintln!("test notice server: {e}");
            }
        }
    });
    Ok((url, seen))
}

/// G13 and G14: a notice that fails approves nothing; floods are capped; one notice per merged
/// request; a notice only opens a page.
#[test]
fn g13_g14_notices_have_no_power_and_requests_are_capped() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(false, "[notify]\nurl = \"http://127.0.0.1:1/closed\"")?;
    let (id, _) = f.quota_request(&mut store, "a")?;
    assert_eq!(state(&mut store, &id)?, "pending");
    assert!(!overridden(&mut store, "a")?);

    let f = Fixture::new()?;
    let mut store = f.store()?;
    let (url, seen) = ntfy()?;
    f.enroll(false, &format!("[notify]\nurl = \"{url}\""))?;
    let (first, doc) = f.quota_request(&mut store, "a")?;
    let (again, _) = f.quota_request(&mut store, "a")?;
    assert_eq!(first, again, "an identical request is merged");
    f.quota_request(&mut store, "b")?;
    f.quota_request(&mut store, "c")?;
    assert_eq!(code(f.quota_request(&mut store, "d")), "grant_limit");
    let notices = || seen.lock().map(|s| s.clone()).unwrap_or_default();
    assert_eq!(notices().len(), 3);
    let text = notices().join("\n");
    assert!(text.contains(&format!("view, Review, {ORIGIN}/approve/{first}")));
    assert!(!text.contains("http, "), "no action that sends a request");
    f.approve(&mut store, &first, &doc)?;
    assert_eq!(notices().len(), 4, "a use is reported");
    // An unsigned act is reported too (GB-411).
    quota::set_override(&mut store, "z", 60, "owner", true)?;
    assert!(
        notices()
            .last()
            .is_some_and(|n| n.contains("unsigned owner act"))
    );
    // Ten pending in total, whoever asks.
    let mut refused = 0;
    for n in 0..12 {
        let other = f.join(&mut store)?;
        let a = args(
            json!({"worker": other, "act": QUOTA, "account": format!("x{n}"),
            "for_secs": 60, "reason": "r"}),
        );
        refused += usize::from(code(grant::request_at(&mut store, &a, now_ms())) == "grant_limit");
    }
    assert_eq!(refused, 12 - 8);
    Ok(())
}

/// The gate: a typed override counts until grants are required; a signed one is verified again
/// at every evaluation, covers its match only, and ends with a revocation.
#[test]
fn the_gate_honours_only_a_verified_override_once_enforced() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    let state_dir = f.dir.join("gate");
    let now = now_ms();
    gate::typed(&state_dir, "GATE-DB", now + MINUTE, now)?;
    let covers = |trust: &Trust, subject: &str| {
        gate::covers(trust, &state_dir, "GATE-DB", subject, now_ms())
    };
    assert!(covers(&Trust::default(), "drop table x"), "as before");
    f.enroll(true, "")?;
    assert!(!covers(&f.trust()?, "drop table x"), "typed is refused");
    assert!(!covers(&Trust::default(), "drop table x"), "latched");

    let ask = json!({"act": GATE, "rule": "GATE-DB", "match": "drop table x",
        "host": crate::gate::this_host(), "for_secs": 600});
    let (id, doc) = f.request(&mut store, ask, now_ms())?;
    assert_eq!(
        code(gate::install(
            &f.trust()?,
            &state_dir,
            &json!({"doc": doc, "proof":
            ssh_sign(&ssh_key(9), SSH_NAMESPACE, &doc)?})
        )),
        "bad_signature"
    );
    f.approve(&mut store, &id, &doc)?;
    let bundle = grant::operate(&mut store, "grant_bundle", &args(json!({"id": id})))?;
    gate::install(&f.trust()?, &state_dir, &bundle)?;
    grant::operate(&mut store, "grant_consume", &args(json!({"id": id})))?;
    let again = grant::operate(&mut store, "grant_consume", &args(json!({"id": id})));
    assert_eq!(code(again), "grant_used");
    assert!(covers(&f.trust()?, "drop table x"));
    assert!(!covers(&f.trust()?, "drop table y"), "another match");
    assert!(!gate::covers(
        &f.trust()?,
        &state_dir,
        "GATE-POWER",
        "drop table x",
        now_ms()
    ));
    let later = now_ms() + 11 * MINUTE;
    assert!(!gate::covers(
        &f.trust()?,
        &state_dir,
        "GATE-DB",
        "drop table x",
        later
    ));
    // The signer is revoked: the stored override stops counting.
    let enrolled = std::fs::read_to_string(f.signer_file())?;
    f.write_signers(&enrolled.replace(
        "name = \"phone-key\"",
        "name = \"phone-key\"\nrevoked = true",
    ))?;
    assert!(!covers(&f.trust()?, "drop table x"));
    f.write_signers(&enrolled)?;
    assert!(covers(&f.trust()?, "drop table x"));
    gate::typed(&state_dir, "GATE-DB", 0, now_ms())?;
    assert!(!covers(&f.trust()?, "drop table x"), "revoked");
    // A line an agent appends by hand is verified like any other.
    let forged = json!({"doc": doc.replace("drop table x", "drop table"),
        "proof": bundle["proof"]});
    let file = state_dir.join("signed-overrides.jsonl");
    std::fs::write(&file, format!("{forged}\n"))?;
    assert!(!covers(&f.trust()?, "drop table x"));

    for rule in grant::NEVER_GRANTABLE {
        let ask = json!({"act": GATE, "rule": rule, "match": "anything", "host": "h",
            "for_secs": 60});
        assert_eq!(
            code(f.request(&mut store, ask, now_ms())),
            "never_grantable"
        );
    }
    Ok(())
}

/// GB-524: `gate::decide` installs an approved grant from the ledger before it refuses, a
/// match-pinned GATE-SELF grant lifts a configuration edit, and a trust anchor stays refused. A
/// `gate.session` grant covers only the session it names.
#[test]
fn an_approved_gate_grant_is_installed_before_the_refusal() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(true, "")?;
    let trust = f.trust()?;
    let rule = "GATE-SELF";
    let subject = "write to /home/agent/.claude/settings.json";
    let ask = json!({"act": GATE, "rule": rule, "match": "settings.json",
        "host": crate::gate::this_host(), "for_secs": 600});
    let (id, doc) = f.request(&mut store, ask, now_ms())?;
    f.approve(&mut store, &id, &doc)?;
    let bundle = grant::operate(&mut store, "grant_bundle", &args(json!({"id": id})))?;
    let state = f.dir.join("gate-auto");
    gate::approved(vec![
        json!({"id": id, "doc": bundle["doc"], "proof": bundle["proof"]}),
    ]);
    assert_eq!(
        gate::verdict(&trust, &state, rule, subject, None),
        "override"
    );
    assert!(state.join("signed-overrides.jsonl").is_file());
    assert!(gate::covers(&trust, &state, rule, subject, now_ms()));

    // The trust anchors are not grantable at all, and a GATE-SELF grant never covers one.
    assert_eq!(
        code(f.request(
            &mut store,
            json!({"act": GATE, "rule": "GATE-TRUST", "match": "src/gate/mod.rs",
                "host": crate::gate::this_host(), "for_secs": 60}),
            now_ms()
        )),
        "never_grantable"
    );
    assert!(!gate::covers(
        &trust,
        &state,
        "GATE-TRUST",
        "write to /w/STENIO/src/gate/mod.rs",
        now_ms()
    ));

    // A session grant is installed the same way and covers only its own session.
    let ask = json!({"act": GATE_SESSION, "rule": rule, "match": "settings.json",
        "session": "ses-42", "host": crate::gate::this_host(), "for_secs": 600});
    let (id, doc) = f.request(&mut store, ask, now_ms())?;
    f.approve(&mut store, &id, &doc)?;
    let bundle = grant::operate(&mut store, "grant_bundle", &args(json!({"id": id})))?;
    let session_state = f.dir.join("gate-session");
    gate::approved(vec![
        json!({"id": id, "doc": bundle["doc"], "proof": bundle["proof"]}),
    ]);
    assert_eq!(
        gate::verdict(&trust, &session_state, rule, subject, Some("ses-42")),
        "override"
    );
    assert!(gate::covers_session(
        &trust,
        &session_state,
        rule,
        subject,
        Some("ses-42"),
        now_ms()
    ));
    assert!(!gate::covers_session(
        &trust,
        &session_state,
        rule,
        subject,
        Some("ses-other"),
        now_ms()
    ));
    assert!(!gate::covers_session(
        &trust,
        &session_state,
        rule,
        subject,
        None,
        now_ms()
    ));
    Ok(())
}

/// A release grant names one release, tag and commit, and is used once.
#[test]
fn a_release_grant_covers_one_commit_once() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(true, "")?;
    let ask = json!({"act": RELEASE, "release": "stenio", "tag": "v9.0.0", "commit": "abc123"});
    let (id, doc) = f.request(&mut store, ask, now_ms())?;
    let send = |op: &str, a: Value| grant::operate(&mut f.store()?, op, &args(a));
    let trust = f.trust()?;
    let spend = |commit: &str| {
        code(grant::use_release(
            &trust, send, &id, "stenio", "v9.0.0", commit,
        ))
    };
    assert_eq!(spend("abc123"), "grant_used", "not yet approved");
    f.approve(&mut store, &id, &doc)?;
    assert_eq!(spend("def456"), "scope");
    assert_eq!(spend("abc123"), "ok");
    assert_eq!(spend("abc123"), "grant_used");
    assert_eq!(clean(&mut store)?["ok"], true);
    Ok(())
}

fn headers(host: &str, origin: Option<&str>) -> Result<HeaderMap, header::InvalidHeaderValue> {
    let mut map = HeaderMap::new();
    map.insert(header::HOST, HeaderValue::from_str(host)?);
    if let Some(origin) = origin {
        map.insert(header::ORIGIN, HeaderValue::from_str(origin)?);
    }
    Ok(map)
}

fn body(proof: &Proof) -> Result<Vec<u8>, serde_json::Error> {
    let mut value = serde_json::to_value(proof)?;
    if let Some(map) = value.as_object_mut() {
        map.remove("kind");
    }
    serde_json::to_vec(&value)
}

/// The approval page: off without its section, escaped text, `Host` and `Origin`, limits.
#[test]
fn the_approval_page_accepts_only_a_signed_answer() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    let page = |f: &Fixture| -> HubResult<Page> {
        Ok(Page::new(f.db(), vec!["hub.test".to_string()], f.trust()?))
    };
    let good = headers("hub.test", Some(ORIGIN))?;
    let off = page(&f)?;
    assert_eq!(off.enroll(&good).status, StatusCode::NOT_FOUND);
    assert_eq!(off.show(&good, "x").status, StatusCode::NOT_FOUND);
    assert_eq!(off.submit(&good, "x", b"{}").status, StatusCode::NOT_FOUND);
    f.write_signers(&ssh_entry("k", &ssh_key(1), "")?)?;
    assert_eq!(off.enroll(&good).status, StatusCode::NOT_FOUND);

    f.enroll(false, "")?;
    let page = page(&f)?;
    // One instant for the whole test: the per-minute budget must not roll in the middle of the
    // flood below, or the count of refused attempts depends on how slow the machine is.
    page.pin_clock(now_ms());
    assert_eq!(page.enroll(&good).status, StatusCode::OK);
    let ask = json!({"act": QUOTA, "account": "a", "for_secs": 60,
        "reason": "<script>alert('x')</script>"});
    let (id, doc) = f.request(&mut store, ask, now_ms())?;
    let shown = page.show(&good, &id);
    assert_eq!(shown.status, StatusCode::OK);
    assert!(shown.body.contains("account a") && shown.body.contains("&lt;script&gt;"));
    assert!(!shown.body.contains("<script>alert"));
    assert!(
        shown
            .body
            .contains(&super::signers::challenge(doc.as_bytes()))
    );
    let elsewhere = headers("evil.test", Some(ORIGIN))?;
    assert_eq!(
        page.show(&elsewhere, &id).status,
        StatusCode::MISDIRECTED_REQUEST
    );
    let signed = body(&Assertion::default().sign(&doc)?)?;
    for origin in [None, Some("https://evil.test")] {
        let h = headers("hub.test", origin)?;
        assert_eq!(page.submit(&h, &id, &signed).status, StatusCode::FORBIDDEN);
    }
    assert_eq!(
        page.submit(&good, &id, &vec![b' '; 20_000]).status,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let forged = body(
        &Assertion {
            seed: 9,
            ..Assertion::default()
        }
        .sign(&doc)?,
    )?;
    assert_eq!(
        page.submit(&good, &id, &forged).status,
        StatusCode::CONFLICT
    );
    assert!(!overridden(&mut store, "a")?);
    assert_eq!(page.submit(&good, &id, &signed).status, StatusCode::OK);
    assert!(overridden(&mut store, "a")?);
    let replay = page.submit(&good, &id, &signed);
    assert_eq!(replay.status, StatusCode::CONFLICT);
    assert!(replay.body.contains("grant_used"), "{}", replay.body);
    let flood = (0..40)
        .map(|_| page.submit(&good, &id, &forged).status)
        .filter(|s| *s == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert!(flood >= 20, "{flood}");
    Ok(())
}

/// GB-524: `GET /approve` lists every waiting request with its one-click approval link.
#[test]
fn the_approval_index_lists_pending_grants() -> Outcome {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    let page = Page::new(f.db(), vec!["hub.test".to_string()], f.trust()?);
    let good = headers("hub.test", Some(ORIGIN))?;
    assert_eq!(page.list(&good).status, StatusCode::NOT_FOUND);
    f.enroll(false, "")?;
    assert_eq!(page.list(&good).status, StatusCode::OK);
    assert!(page.list(&good).body.contains("No request is waiting"));
    let (first, _) = f.quota_request(&mut store, "a")?;
    let (second, _) = f.quota_request(&mut store, "b")?;
    let listed = page.list(&good);
    assert_eq!(listed.status, StatusCode::OK);
    assert!(
        listed.body.contains(&format!("/approve/{first}")),
        "{}",
        listed.body
    );
    assert!(listed.body.contains(&format!("/approve/{second}")));
    assert!(listed.body.contains("account a") && listed.body.contains("account b"));
    grant::operate(&mut store, "grant_reject", &args(json!({"id": first})))?;
    let after = page.list(&good);
    assert!(!after.body.contains(&format!("/approve/{first}")));
    assert!(after.body.contains(&format!("/approve/{second}")));
    let elsewhere = headers("evil.test", Some(ORIGIN))?;
    assert_eq!(
        page.list(&elsewhere).status,
        StatusCode::MISDIRECTED_REQUEST
    );
    Ok(())
}

const PTY_DIR: &str = "STENIO_TEST_PTY_DIR";

/// A forge nobody can read: the answer tells whether the approval got as far as reading it.
struct NoForge;

impl merge::Forge for NoForge {
    fn get(&self, _path: &str) -> Result<Option<Value>, String> {
        Err("no forge in this test".to_string())
    }
    fn raw(&self, _path: &str) -> Result<String, String> {
        Err("no forge in this test".to_string())
    }
    fn merge(&self, _path: &str, _head: &str) -> Result<Value, String> {
        Err("no forge in this test".to_string())
    }
}

/// What runs inside the pseudo terminal that `g1` opens.
fn inside_the_terminal(dir: &std::path::Path) -> Outcome {
    use std::io::IsTerminal;
    // What the command line judges: this is what `ssh -tt` gives an agent.
    let terminal = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let me = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(dir)?);
    let mut store = Store::open(&dir.join("hub.db"))?;
    store.trust = Trust::at(&dir.join("owner-signers.toml"), me);
    // Two waiting questions: the older one is dismissed, the newer one answered.
    let (older, q): (i64, i64) = rusqlite::Connection::open(dir.join("hub.db"))?.query_row(
        "SELECT MIN(id), MAX(id) FROM questions WHERE state = 'waiting'",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let pinned = [format!("o/r#1@{}", "a".repeat(40))];
    let outcomes = [
        code(quota::set_override(&mut store, "a", 60, "tty", terminal)),
        code(ledger::reset_attempts(
            &mut store, "GB-001", "tty", terminal,
        )),
        code(ledger::answer(&mut store, q, "yes", "tty")),
        gate::covers(
            &store.trust,
            &dir.join("gate"),
            "GATE-DB",
            "drop table x",
            now_ms(),
        )
        .to_string(),
        grant::required(&mut store)?.to_string(),
        // GB-412: `hub dismiss`, then `hub approve-merge` against a served and a local ledger.
        code(owner::end_question(&mut store, older, None, "tty")),
        code(owner::record_from_workstation(&mut store, &pinned, 60)),
        code(owner::approve(
            &mut store,
            &NoForge,
            &["o/r#2".to_string()],
            60,
            |_| terminal,
        )),
    ];
    std::fs::write(
        dir.join("pty.out"),
        format!("{terminal} {}", outcomes.join(" ")),
    )?;
    Ok(())
}

/// Runs `pty_child` with a new pseudo terminal as its input and output.
fn in_a_pseudo_terminal(dir: &std::path::Path) -> Result<String, Box<dyn std::error::Error>> {
    let (mut master, mut slave) = (0, 0);
    // SAFETY: `openpty` writes two descriptors; the name, settings and size are not asked for.
    let opened = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if opened != 0 {
        return Err("no pseudo terminal".into());
    }
    // SAFETY: both descriptors were just opened and are owned from here on by these files.
    let (mut master, slave) = unsafe {
        (
            std::fs::File::from_raw_fd(master),
            std::fs::File::from_raw_fd(slave),
        )
    };
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args([
            "--exact",
            "hub::grant_test::g1_a_forced_pseudo_terminal_is_refused_once_enforced",
            "--nocapture",
        ])
        .env(PTY_DIR, dir)
        // A scripted terminal that hides its harness session.
        .env_remove("CLAUDE_CODE_SESSION_ID")
        .env_remove("HERMES_SESSION_ID")
        .env_remove("OPENCODE_SESSION_ID")
        .env_remove("ANTIGRAVITY_CONVERSATION_ID")
        .stdin(slave.try_clone()?)
        .stdout(slave.try_clone()?)
        .stderr(slave);
    let mut child = command.spawn()?;
    drop(command);
    let drain = std::thread::spawn(move || {
        let mut said = Vec::new();
        // Reading ends with an error once the last descriptor of the other side closes.
        let ended = master.read_to_end(&mut said);
        (said, ended.is_ok())
    });
    let status = child.wait()?;
    let said = drain.join().map(|(said, _)| said).unwrap_or_default();
    if !status.success() {
        return Err(String::from_utf8_lossy(&said).into_owned().into());
    }
    Ok(std::fs::read_to_string(dir.join("pty.out"))?)
}

/// G1 and G3: a real pseudo terminal satisfies the old checks (the incident of 2026-11-28) and
/// is refused once grants are required.
#[test]
fn g1_a_forced_pseudo_terminal_is_refused_once_enforced() -> Outcome {
    // The same test is the program that runs inside the terminal it opens.
    if let Some(dir) = std::env::var_os(PTY_DIR) {
        return inside_the_terminal(std::path::Path::new(&dir));
    }
    let f = Fixture::new()?;
    let mut store = f.store()?;
    let now = now_ms();
    gate::typed(&f.dir.join("gate"), "GATE-DB", now + 10 * MINUTE, now)?;
    ask(&f, &mut store)?;
    ask(&f, &mut store)?;
    f.enroll(false, "")?;
    // `unreadable` is the forge of this test: the terminal approval got past the owner check.
    assert_eq!(
        in_a_pseudo_terminal(&f.dir)?,
        "true ok ok ok true false ok ok unreadable",
        "without enforcement a pseudo terminal counts as the owner"
    );
    ask(&f, &mut store)?;
    ask(&f, &mut store)?;
    f.enroll(true, "")?;
    let before = owner_state(&f)?;
    assert_eq!(
        in_a_pseudo_terminal(&f.dir)?,
        "true owner_grant_required owner_grant_required owner_grant_required false true \
         owner_grant_required owner_grant_required owner_grant_required"
    );
    assert_eq!(owner_state(&f)?, before, "a refused act changes nothing");
    Ok(())
}

/// What the owner acts write: waiting questions, and the number of recorded events.
fn owner_state(f: &Fixture) -> Result<(i64, i64), rusqlite::Error> {
    rusqlite::Connection::open(f.db())?.query_row(
        "SELECT (SELECT COUNT(*) FROM questions WHERE state = 'waiting'), \
         (SELECT COUNT(*) FROM events)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
}

/// GB-735: a pending approval is re-announced once before expiry, never twice, and never after
/// signature or expiry. Includes a mutation proof that the `reminded` marker is the live guard.
#[test]
fn gb735_pending_grant_reminds_once_before_expiry_never_twice_and_none_after_signature() -> Outcome
{
    let f = Fixture::new()?;
    let mut store = f.store()?;
    let (url, seen) = ntfy()?;
    f.enroll(false, &format!("[notify]\nurl = \"{url}\""))?;
    let notices = || seen.lock().map(|s| s.clone()).unwrap_or_default();
    let t0 = now_ms();

    // 1. Single pending grant: initial notice at t0, zero reminders before window, one inside
    //    window, never two, and zero after expiry.
    let (g1, _) = f.request(
        &mut store,
        json!({"act": QUOTA, "account": "acct-remind-1", "for_secs": 60}),
        t0,
    )?;
    assert_eq!(notices().len(), 1, "initial request notice");
    assert_eq!(grant::remind_pending_at(&mut store, t0 + 5 * MINUTE)?, 0);
    assert_eq!(notices().len(), 1, "too early for reminder");

    // 9 minutes left (inside REMIND_BEFORE_MS = 10 min): sends exactly one reminder.
    assert_eq!(grant::remind_pending_at(&mut store, t0 + 21 * MINUTE)?, 1);
    assert_eq!(notices().len(), 2, "one reminder sent before expiry");
    let reminder = notices().last().cloned().unwrap_or_default();
    assert!(
        reminder.contains("expiring soon")
            && reminder.contains(&g1)
            && reminder.contains(&format!("view, Review, {ORIGIN}/approve/{g1}")),
        "reminder must carry title, grant id, and review link: {reminder}"
    );

    // Calling again before expiry never sends a second reminder.
    assert_eq!(grant::remind_pending_at(&mut store, t0 + 25 * MINUTE)?, 0);
    assert_eq!(notices().len(), 2, "never two reminders");

    // Mutation proof: clearing the `reminded` guard lets the reminder fire again, proving the
    // persisted guard is what prevents a duplicate notice.
    store.write(|tx| {
        tx.execute("UPDATE grants SET reminded = NULL WHERE id = ?1", [&g1])?;
        Ok(())
    })?;
    assert_eq!(grant::remind_pending_at(&mut store, t0 + 26 * MINUTE)?, 1);
    assert_eq!(notices().len(), 3, "guard removed -> reminder fires again");

    // Past expiry: never reminds an expired grant.
    assert_eq!(grant::remind_pending_at(&mut store, t0 + 31 * MINUTE)?, 0);
    assert_eq!(notices().len(), 3, "no reminder after expiry");

    // 2. Signed grant: once signed before the window, no reminder is ever sent.
    let (g2, doc2) = f.request(
        &mut store,
        json!({"act": QUOTA, "account": "acct-remind-2", "for_secs": 3600}),
        t0,
    )?;
    assert_eq!(notices().len(), 4, "initial notice for g2");
    let proof2 = ssh_sign(&ssh_key(1), SSH_NAMESPACE, &doc2)?;
    grant::submit_at(&mut store, &g2, &proof2, t0 + 5 * MINUTE)?;
    assert_eq!(notices().len(), 5, "grant used notice for g2");
    assert_eq!(grant::remind_pending_at(&mut store, t0 + 21 * MINUTE)?, 0);
    assert_eq!(notices().len(), 5, "no reminder after signature");

    // 3. Batch grant: one reminder for the batch itself, never for child items, never twice.
    let batch_reply = grant::request_batch_at(
        &mut store,
        &args(json!({
            "worker": f.worker,
            "reason": "batch remind test",
            "items": [
                {"act": QUOTA, "account": "acct-b1", "for_secs": 60, "reason": "b1"},
                {"act": QUOTA, "account": "acct-b2", "for_secs": 60, "reason": "b2"}
            ]
        })),
        t0,
    )?;
    let batch_id = batch_reply["batch"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert_eq!(notices().len(), 6, "initial batch notice");
    assert_eq!(grant::remind_pending_at(&mut store, t0 + 21 * MINUTE)?, 1);
    assert_eq!(notices().len(), 7, "one reminder for the whole batch");
    let batch_rem = notices().last().cloned().unwrap_or_default();
    assert!(
        batch_rem.contains("batch approval expiring soon") && batch_rem.contains(&batch_id),
        "batch reminder names batch: {batch_rem}"
    );
    assert_eq!(grant::remind_pending_at(&mut store, t0 + 25 * MINUTE)?, 0);
    assert_eq!(notices().len(), 7, "never two batch reminders");
    Ok(())
}
