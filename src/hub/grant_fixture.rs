//! A throwaway ledger, signer file and keys, for the self-test and the unit tests of signed
//! grants. The keys come from fixed seeds and sign nothing outside the temporary directory.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use p256::ecdsa::signature::Signer as _;
use p256::pkcs8::EncodePublicKey as _;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use ssh_key::private::Ed25519Keypair;
use ssh_key::{HashAlg, LineEnding, PrivateKey, SshSig};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use super::config::Config;
use super::grant;
use super::signers::{Proof, SSH_NAMESPACE, Trust, challenge};
use super::store::Store;
use super::{HubError, HubResult, ledger, now_ms, quota};

pub const RP: &str = "hub.test";
pub const ORIGIN: &str = "https://hub.test";
pub const CREDENTIAL: &str = "dGVzdC1jcmVkZW50aWFs";

pub struct Fixture {
    pub dir: PathBuf,
    pub worker: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.dir) {
            eprintln!("stenio: could not remove {}: {e}", self.dir.display());
        }
    }
}

fn io(e: std::io::Error) -> HubError {
    HubError::Store(e.to_string())
}

fn broken(why: impl std::fmt::Display) -> HubError {
    HubError::Store(format!("grant fixture: {why}"))
}

/// A software key, as if on the owner's phone.
pub fn ssh_key(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

pub fn ssh_sign(key: &PrivateKey, namespace: &str, doc: &str) -> HubResult<Proof> {
    let signature = SshSig::sign(key, namespace, HashAlg::Sha256, doc.as_bytes())
        .and_then(|s| s.to_pem(LineEnding::LF))
        .map_err(broken)?;
    Ok(Proof::Ssh { signature })
}

fn passkey_key(seed: u8) -> HubResult<p256::ecdsa::SigningKey> {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32]).map_err(broken)
}

pub fn passkey_public(seed: u8) -> HubResult<String> {
    let der = passkey_key(seed)?
        .verifying_key()
        .to_public_key_der()
        .map_err(broken)?;
    Ok(STANDARD.encode(der.as_bytes()))
}

/// What an authenticator would answer, with every field a test may want to falsify.
pub struct Assertion<'a> {
    pub seed: u8,
    pub rp: &'a str,
    pub origin: &'a str,
    pub flags: u8,
    pub kind: &'a str,
}

impl Default for Assertion<'_> {
    fn default() -> Self {
        Assertion {
            seed: 3,
            rp: RP,
            origin: ORIGIN,
            // User present and verified, not backup eligible.
            flags: 0x05,
            kind: "webauthn.get",
        }
    }
}

impl Assertion<'_> {
    pub fn sign(&self, doc: &str) -> HubResult<Proof> {
        let mut authenticator = Sha256::digest(self.rp.as_bytes()).to_vec();
        authenticator.push(self.flags);
        authenticator.extend_from_slice(&[0, 0, 0, 1]);
        let client = json!({"type": self.kind, "challenge": challenge(doc.as_bytes()),
            "origin": self.origin})
        .to_string();
        let mut signed = authenticator.clone();
        signed.extend_from_slice(&Sha256::digest(client.as_bytes()));
        let signature: p256::ecdsa::Signature = passkey_key(self.seed)?.sign(&signed);
        Ok(Proof::Webauthn {
            credential_id: CREDENTIAL.to_string(),
            authenticator_data: URL_SAFE_NO_PAD.encode(&authenticator),
            client_data_json: URL_SAFE_NO_PAD.encode(client),
            signature: URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
        })
    }
}

/// The signer entry of an SSH key.
pub fn ssh_entry(name: &str, key: &PrivateKey, extra: &str) -> HubResult<String> {
    let line = key.public_key().to_openssh().map_err(broken)?;
    Ok(format!(
        "[[signer]]\nname = \"{name}\"\nkind = \"ssh\"\npublic_key = \"{line}\"\n{extra}\n"
    ))
}

impl Fixture {
    pub fn new() -> HubResult<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "stenio-grant-{}-{}-{}",
            std::process::id(),
            now_ms(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).map_err(io)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).map_err(io)?;
        let mut fixture = Fixture {
            dir,
            worker: String::new(),
        };
        let mut store = fixture.store()?;
        fixture.worker = fixture.join(&mut store)?;
        Ok(fixture)
    }

    pub fn join(&self, store: &mut Store) -> HubResult<String> {
        let joined = ledger::join(
            store,
            &Config::embedded()?,
            &ledger::Join {
                harness: "test".to_string(),
                account: Some("test".to_string()),
                // Bound to no harness session of the machine that runs the test.
                session: Some(format!("fixture-{}", std::process::id())),
                ..Default::default()
            },
        )?;
        joined["worker"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| broken("join gave no worker"))
    }

    pub fn db(&self) -> PathBuf {
        self.dir.join("hub.db")
    }

    pub fn signer_file(&self) -> PathBuf {
        self.dir.join("owner-signers.toml")
    }

    /// The trust of this directory: its file, owned by whoever runs the test.
    pub fn trust(&self) -> HubResult<Trust> {
        let uid = std::fs::metadata(&self.dir).map_err(io)?.uid();
        Ok(Trust::at(&self.signer_file(), uid))
    }

    pub fn store(&self) -> HubResult<Store> {
        let mut store = Store::open(&self.db())?;
        store.trust = self.trust()?;
        Ok(store)
    }

    pub fn write_signers(&self, text: &str) -> HubResult<()> {
        let path = self.signer_file();
        std::fs::write(&path, text).map_err(io)?;
        set_mode(&path, 0o600)
    }

    /// An SSH signer (seed 1) and a passkey (seed 3), with or without enforcement.
    pub fn enroll(&self, enforce: bool, extra: &str) -> HubResult<()> {
        let ssh = ssh_entry("phone-key", &ssh_key(1), "")?;
        let public = passkey_public(3)?;
        self.write_signers(&format!(
            "enforce = {enforce}\n[webauthn]\nrp_id = \"{RP}\"\norigin = \"{ORIGIN}\"\n{extra}\n\
             {ssh}[[signer]]\nname = \"phone\"\nkind = \"webauthn\"\npublic_key = \"{public}\"\n\
             credential_id = \"{CREDENTIAL}\"\n"
        ))
    }

    /// A request by the fixture's worker; returns the grant id and its bytes.
    pub fn request(
        &self,
        store: &mut Store,
        mut args: Value,
        now: i64,
    ) -> HubResult<(String, String)> {
        args["worker"] = json!(self.worker);
        if args["reason"].is_null() {
            args["reason"] = json!("test request");
        }
        let args: Map<String, Value> = args.as_object().cloned().unwrap_or_default();
        let reply = grant::request_at(store, &args, now)?;
        let id = reply["grant"].as_str().unwrap_or_default().to_string();
        let doc = store.read(|c| grant::row(c, &id))?.doc;
        Ok((id, doc))
    }

    pub fn quota_request(&self, store: &mut Store, account: &str) -> HubResult<(String, String)> {
        self.request(
            store,
            json!({"act": grant::QUOTA, "account": account, "for_secs": 3600}),
            now_ms(),
        )
    }

    /// Signed by the enrolled SSH key and handed in now.
    pub fn approve(&self, store: &mut Store, id: &str, doc: &str) -> HubResult<Value> {
        let proof = ssh_sign(&ssh_key(1), SSH_NAMESPACE, doc)?;
        grant::submit_at(store, id, &proof, now_ms())
    }
}

pub fn set_mode(path: &Path, mode: u32) -> HubResult<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(io)
}

pub fn code<T>(outcome: HubResult<T>) -> String {
    match outcome {
        Ok(_) => "ok".to_string(),
        Err(e) => e.code().to_string(),
    }
}

fn judged() -> HubResult<[bool; 5]> {
    let f = Fixture::new()?;
    let mut store = f.store()?;
    f.enroll(false, "")?;
    let (id, doc) = f.quota_request(&mut store, "a")?;
    let stranger = ssh_sign(&ssh_key(9), SSH_NAMESPACE, &doc)?;
    let forged = code(grant::submit_at(&mut store, &id, &stranger, now_ms())) == "bad_signature";
    let owner = ssh_sign(&ssh_key(1), SSH_NAMESPACE, &doc)?;
    let late = now_ms() + 31 * 60 * 1000;
    let expired = code(grant::submit_at(&mut store, &id, &owner, late)) == "grant_expired";
    let once = code(f.approve(&mut store, &id, &doc)) == "ok"
        && code(grant::submit_at(&mut store, &id, &owner, now_ms())) == "grant_used";
    let (id, doc) = f.quota_request(&mut store, "b")?;
    let unverified = Assertion {
        flags: 0x01,
        ..Assertion::default()
    }
    .sign(&doc)?;
    let verified = Assertion::default().sign(&doc)?;
    let passkey = code(grant::submit_at(&mut store, &id, &unverified, now_ms())) == "bad_signature"
        && code(grant::submit_at(&mut store, &id, &verified, now_ms())) == "ok";
    // A terminal is what a forced pseudo terminal gives: it stops counting once enforced.
    f.enroll(true, "")?;
    let terminal = |store: &mut Store| code(quota::set_override(store, "a", 60, "tty", true));
    let enforced = terminal(&mut store) == "owner_grant_required";
    std::fs::remove_file(f.signer_file()).map_err(io)?;
    let still = terminal(&mut store) == "owner_grant_required"
        && code(ledger::reset_attempts(&mut store, "GB-001", "tty", true))
            == "owner_grant_required";
    Ok([forged, expired, once, passkey, enforced && still])
}

pub fn self_test_cases() -> Vec<(String, bool)> {
    let held = judged().unwrap_or_else(|e| {
        eprintln!("stenio: the grant self-test could not run: {e}");
        [false; 5]
    });
    [
        "hub grant: a signature of a key nobody enrolled is refused",
        "hub grant: a grant signed after its time is refused",
        "hub grant: a signed grant applies once and a replay is refused",
        "hub grant: a passkey needs user verification",
        "hub grant: once enforced a terminal is refused, also after the signer file is gone",
    ]
    .into_iter()
    .map(str::to_string)
    .zip(held)
    .collect()
}
