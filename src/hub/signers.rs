//! Who may sign an owner grant, and the check of a signature (GB-409, GB-410).
//!
//! The signer file is the trust anchor. Its path is fixed and it must belong to root: no flag,
//! environment variable, client argument or vault file selects it. Without the file, or without an
//! active signer in it, grants are off and the engine behaves as before.
//!
//! Limit: whoever can become root on the host that verifies can replace this file or the binary.
//! Signed grants stop an agent that follows the engine, not a hostile one with that access.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use p256::ecdsa::signature::Verifier as _;
use p256::pkcs8::DecodePublicKey as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use ssh_key::public::KeyData;
use ssh_key::{HashAlg, PublicKey, SshSig};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The ledger server's file first, then the file of a gate or release host.
const SYSTEM_PATHS: [&str; 2] = [
    "/etc/stenio-hub/owner-signers.toml",
    "/etc/stenio/owner-signers.toml",
];
/// The namespace of an SSH signature over a grant: a signature made for anything else is refused.
pub const SSH_NAMESPACE: &str = "grant@stenio";
/// What precedes the grant bytes in a passkey challenge.
const CHALLENGE_PREFIX: &[u8] = b"stenio-grant-v1\0";

const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
const FLAG_BACKUP_ELIGIBLE: u8 = 0x08;

/// Where the signer file is looked for. Only code builds one, as with the ledger's `Faults`.
#[derive(Debug, Clone, Default)]
pub struct Trust {
    paths: Vec<PathBuf>,
    owner_uid: u32,
}

impl Trust {
    /// The fixed paths, owned by root. Unit tests of the engine never read the host's file.
    pub fn system() -> Self {
        if cfg!(test) {
            return Trust::default();
        }
        Trust {
            paths: SYSTEM_PATHS.map(PathBuf::from).to_vec(),
            owner_uid: 0,
        }
    }

    /// A file named by code (tests and self-tests).
    pub(crate) fn at(path: &Path, owner_uid: u32) -> Self {
        Trust {
            paths: vec![path.to_path_buf()],
            owner_uid,
        }
    }

    pub fn load(&self) -> Loaded {
        for path in &self.paths {
            match std::fs::symlink_metadata(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Loaded::Bad(format!("{}: {e}", path.display())),
                Ok(meta) => {
                    return match self.read(path, &meta) {
                        Ok(file) => Loaded::Found(Box::new(file)),
                        Err(why) => Loaded::Bad(format!("{}: {why}", path.display())),
                    };
                }
            }
        }
        Loaded::Absent
    }

    fn read(&self, path: &Path, meta: &std::fs::Metadata) -> Result<Signers, String> {
        let guarded = |meta: &std::fs::Metadata, what: &str| {
            if meta.uid() != self.owner_uid {
                return Err(format!("{what} is not owned by uid {}", self.owner_uid));
            }
            if meta.mode() & 0o022 != 0 {
                return Err(format!("{what} is writable by group or others"));
            }
            Ok(())
        };
        if !meta.is_file() {
            return Err("it is not a regular file".to_string());
        }
        guarded(meta, "the file")?;
        let parent = path.parent().ok_or("it has no directory")?;
        let dir = std::fs::metadata(parent).map_err(|e| e.to_string())?;
        guarded(&dir, "its directory")?;
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        Signers::parse(&text)
    }
}

pub enum Loaded {
    Absent,
    /// Present and not usable: nothing it says is believed.
    Bad(String),
    Found(Box<Signers>),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signers {
    /// Owner acts need a grant. Only this file turns it on or off.
    #[serde(default)]
    pub enforce: bool,
    #[serde(default)]
    pub webauthn: Option<WebAuthn>,
    #[serde(default)]
    pub notify: Option<Notify>,
    #[serde(default)]
    pub signer: Vec<Signer>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthn {
    /// The host name the passkey belongs to.
    pub rp_id: String,
    /// Where the approval page is reached, such as `https://host.example.ts.net:8443`.
    pub origin: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notify {
    /// The ntfy topic URL.
    pub url: String,
    #[serde(default)]
    pub token_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Ssh,
    Webauthn,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signer {
    pub name: String,
    pub kind: Kind,
    /// An OpenSSH public key line, or the base64 of a passkey's public key (DER).
    pub public_key: String,
    #[serde(default)]
    pub credential_id: Option<String>,
    /// Accept a passkey that its provider may copy to other devices.
    #[serde(default)]
    pub allow_synced: bool,
    /// RFC 3339; the signer is refused from then on.
    #[serde(default)]
    pub valid_before: Option<String>,
    #[serde(default)]
    pub revoked: bool,
}

/// A signature over a grant, as submitted and stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Proof {
    Ssh {
        signature: String,
    },
    Webauthn {
        credential_id: String,
        authenticator_data: String,
        client_data_json: String,
        signature: String,
    },
}

/// The challenge a passkey signs for these grant bytes.
pub fn challenge(doc: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(CHALLENGE_PREFIX);
    hash.update(doc);
    URL_SAFE_NO_PAD.encode(hash.finalize())
}

fn passkey(public_key: &str) -> Result<(p256::ecdsa::VerifyingKey, String), String> {
    let der = STANDARD
        .decode(public_key.trim())
        .map_err(|e| format!("not base64: {e}"))?;
    let key = p256::ecdsa::VerifyingKey::from_public_key_der(&der)
        .map_err(|e| format!("not an ES256 public key: {e}"))?;
    let print = format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&der)));
    Ok((key, print))
}

fn ssh(public_key: &str) -> Result<PublicKey, String> {
    PublicKey::from_openssh(public_key.trim()).map_err(|e| format!("not an SSH public key: {e}"))
}

impl Signer {
    pub fn fingerprint(&self) -> Result<String, String> {
        match self.kind {
            Kind::Ssh => Ok(ssh(&self.public_key)?
                .fingerprint(HashAlg::Sha256)
                .to_string()),
            Kind::Webauthn => Ok(passkey(&self.public_key)?.1),
        }
    }

    /// Not revoked and not past its end.
    pub fn active(&self, now: i64) -> bool {
        let ended = self.valid_before.as_deref().is_some_and(|end| {
            chrono::DateTime::parse_from_rfc3339(end).is_ok_and(|t| now >= t.timestamp_millis())
        });
        !self.revoked && !ended
    }

    fn checked(&self) -> Result<(), String> {
        self.fingerprint()?;
        if self.kind == Kind::Webauthn && self.credential_id.is_none() {
            return Err("a passkey needs credential_id".to_string());
        }
        if let Some(end) = &self.valid_before {
            chrono::DateTime::parse_from_rfc3339(end)
                .map_err(|e| format!("valid_before is not RFC 3339: {e}"))?;
        }
        Ok(())
    }
}

/// Whether a signature is judged for a new use, or re-read later by `hub audit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum When {
    /// The signer must be active now.
    Now(i64),
    /// It was accepted before; a signer revoked since then still proves that act.
    Past,
}

impl Signers {
    pub fn parse(text: &str) -> Result<Self, String> {
        let file: Signers = toml::from_str(text).map_err(|e| e.to_string())?;
        for signer in &file.signer {
            signer
                .checked()
                .map_err(|why| format!("signer '{}': {why}", signer.name))?;
        }
        Ok(file)
    }

    pub fn any_active(&self, now: i64) -> bool {
        self.signer.iter().any(|s| s.active(now))
    }

    /// The signer whose signature over exactly `doc` this proof is.
    pub fn verify(&self, doc: &[u8], proof: &Proof, when: When) -> Result<&Signer, String> {
        let usable = |s: &&Signer| match when {
            When::Now(now) => s.active(now),
            When::Past => true,
        };
        match proof {
            Proof::Ssh { signature } => self.verify_ssh(doc, signature, usable),
            Proof::Webauthn {
                credential_id,
                authenticator_data,
                client_data_json,
                signature,
            } => {
                let signer = self
                    .signer
                    .iter()
                    .filter(|s| s.kind == Kind::Webauthn)
                    .filter(usable)
                    .find(|s| s.credential_id.as_deref() == Some(credential_id.as_str()))
                    .ok_or("that passkey is not an enrolled, active signer")?;
                self.verify_passkey(
                    signer,
                    doc,
                    &decode(authenticator_data)?,
                    &decode(client_data_json)?,
                    &decode(signature)?,
                )?;
                Ok(signer)
            }
        }
    }

    fn verify_ssh(
        &self,
        doc: &[u8],
        pem: &str,
        usable: impl Fn(&&Signer) -> bool,
    ) -> Result<&Signer, String> {
        let signature = SshSig::from_pem(pem).map_err(|e| format!("not an SSH signature: {e}"))?;
        let signer = self
            .signer
            .iter()
            .filter(|s| s.kind == Kind::Ssh)
            .filter(usable)
            .find(|s| ssh(&s.public_key).is_ok_and(|k| k.key_data() == signature.public_key()))
            .ok_or("that SSH key is not an enrolled, active signer")?;
        ssh(&signer.public_key)?
            .verify(SSH_NAMESPACE, doc, &signature)
            .map_err(|e| format!("the SSH signature does not match these grant bytes: {e}"))?;
        // `ssh-keygen -Y verify` does not require touch or PIN of a security key: the engine does.
        if matches!(
            signature.public_key(),
            KeyData::SkEd25519(_) | KeyData::SkEcdsaSha2NistP256(_)
        ) {
            // The signature ends with the flags byte and a four byte counter.
            let bytes = signature.signature().as_bytes();
            let flags = bytes
                .len()
                .checked_sub(5)
                .and_then(|at| bytes.get(at))
                .copied()
                .ok_or("the security key signature carries no flags")?;
            require_flags(flags)?;
        }
        Ok(signer)
    }

    fn verify_passkey(
        &self,
        signer: &Signer,
        doc: &[u8],
        authenticator: &[u8],
        client: &[u8],
        signature: &[u8],
    ) -> Result<(), String> {
        let site = self
            .webauthn
            .as_ref()
            .ok_or("the signer file has no [webauthn] section")?;
        let said: serde_json::Value = serde_json::from_slice(client)
            .map_err(|e| format!("the client data is not JSON: {e}"))?;
        if said["type"] != "webauthn.get" {
            return Err("the client data is not a sign-in assertion".to_string());
        }
        if said["challenge"].as_str() != Some(challenge(doc).as_str()) {
            return Err("the challenge does not match these grant bytes".to_string());
        }
        if said["origin"].as_str() != Some(site.origin.as_str()) {
            return Err("the assertion was made on another origin".to_string());
        }
        if said["crossOrigin"].as_bool() == Some(true) {
            return Err("the assertion was made in a cross-origin frame".to_string());
        }
        let (rp_hash, rest) = authenticator
            .split_at_checked(32)
            .ok_or("the authenticator data is too short")?;
        let flags = *rest.first().ok_or("the authenticator data has no flags")?;
        if rp_hash != Sha256::digest(site.rp_id.as_bytes()).as_slice() {
            return Err("the assertion belongs to another relying party".to_string());
        }
        require_flags(flags)?;
        if flags & FLAG_BACKUP_ELIGIBLE != 0 && !signer.allow_synced {
            return Err(
                "this passkey can be synced to other devices and the signer file does not allow it"
                    .to_string(),
            );
        }
        let mut signed = authenticator.to_vec();
        signed.extend_from_slice(&Sha256::digest(client));
        let signature = p256::ecdsa::Signature::from_der(signature)
            .map_err(|e| format!("not an ES256 signature: {e}"))?;
        passkey(&signer.public_key)?
            .0
            .verify(&signed, &signature)
            .map_err(|_| "the passkey signature does not match".to_string())
    }
}

/// Both a touch and a PIN or biometric; the bits are the same in FIDO and WebAuthn.
fn require_flags(flags: u8) -> Result<(), String> {
    if flags & FLAG_USER_PRESENT == 0 {
        return Err("the signature was made without user presence (touch)".to_string());
    }
    if flags & FLAG_USER_VERIFIED == 0 {
        return Err("the signature was made without user verification (PIN or biometric)".into());
    }
    Ok(())
}

fn decode(text: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(text.trim_end_matches('='))
        .map_err(|e| format!("not base64url: {e}"))
}
