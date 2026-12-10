//! `patch.apply` verification and execution for signed grants (GB-712 / GB-717).
//!
//! A `patch.apply` grant pins the target repository, the base commit, and the exact SHA-256 of the
//! patch bytes. Applying verifies the digest against the actual bytes before touching git, refuses
//! any 1-byte mismatch naming both expected and found hashes, restricts trust-anchor edits to
//! owner-signed batches, and records the signature id on the resulting commit message.

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Component, Path};
use std::process::{Command, Stdio};

use super::grant::Doc;
use super::{HubError, HubResult};

/// Context from the verified owner signature that authorizes a `patch.apply`.
pub struct PatchContext<'a> {
    /// `Some(batch_id)` only when verified as part of an owner-signed batch.
    pub batch_id: Option<&'a str>,
    /// Stable identifier of the verified signature (`sha256` of the stored proof).
    pub signature_id: &'a str,
    pub signer_name: &'a str,
    pub fingerprint: &'a str,
}

/// Outcome of applying and committing a verified patch.
#[derive(Debug, Clone)]
pub struct PatchOutcome {
    pub repo: String,
    pub base: String,
    pub commit: String,
    pub tree: String,
    pub patch_sha256: String,
    pub anchors: Vec<String>,
    pub signature_id: String,
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.chars().all(|c| c.is_ascii_hexdigit())
}

fn clean_diff_path(raw: &str) -> Option<String> {
    let trimmed = raw
        .split('\t')
        .next()
        .unwrap_or(raw)
        .trim()
        .trim_end_matches('\r');
    if trimmed.is_empty() || trimmed == "/dev/null" {
        return None;
    }
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    let stripped = unquoted
        .strip_prefix("a/")
        .or_else(|| unquoted.strip_prefix("b/"))
        .unwrap_or(unquoted);
    let stripped = stripped.strip_prefix("./").unwrap_or(stripped);
    if stripped.is_empty() || stripped == "/dev/null" {
        return None;
    }
    Some(stripped.to_string())
}

/// Extracts all file paths referenced by a unified or git diff patch.
pub fn touched_paths(patch: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(patch);
    let mut paths = BTreeSet::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            let mut parts = rest.split_whitespace();
            if let Some(left) = parts.next()
                && let Some(p) = clean_diff_path(left)
            {
                paths.insert(p);
            }
            if let Some(right) = parts.next()
                && let Some(p) = clean_diff_path(right)
            {
                paths.insert(p);
            }
        } else if let Some(rest) = line
            .strip_prefix("+++ ")
            .or_else(|| line.strip_prefix("--- "))
            .or_else(|| line.strip_prefix("rename from "))
            .or_else(|| line.strip_prefix("rename to "))
            .or_else(|| line.strip_prefix("copy from "))
            .or_else(|| line.strip_prefix("copy to "))
        {
            if let Some(p) = clean_diff_path(rest) {
                paths.insert(p);
            }
        }
    }
    paths.into_iter().collect()
}

fn escapes_repo(path: &str) -> bool {
    let p = Path::new(path);
    if p.is_absolute() {
        return true;
    }
    p.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

/// Trust anchor paths touched by a patch, using the gate engine's canonical definition.
pub fn trust_anchors(patch: &[u8]) -> Vec<String> {
    touched_paths(patch)
        .into_iter()
        .filter(|p| crate::gate::is_trust_anchor(Path::new(p)))
        .collect()
}

fn git_output(repo: &str, args: &[&str]) -> HubResult<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .map_err(|e| HubError::Store(format!("cannot run git in {repo}: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(HubError::refused(
            "git_failed",
            format!("git {} failed in {repo}: {stderr}", args.join(" ")),
            "inspect the target repository and base commit",
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn git_with_stdin(repo: &str, args: &[&str], stdin_bytes: &[u8]) -> HubResult<String> {
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| HubError::Store(format!("cannot run git in {repo}: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(stdin_bytes)
            .map_err(|e| HubError::Store(format!("cannot write to git stdin: {e}")))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| HubError::Store(format!("cannot wait for git: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(HubError::refused(
            "patch_apply_failed",
            format!("git {} failed in {repo}: {stderr}", args.join(" ")),
            "check that the patch applies cleanly onto the signed base commit",
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn has_git_config(repo: &str, key: &str) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["config", "--get", key])
        .output()
        .is_ok_and(|o| o.status.success() && !String::from_utf8_lossy(&o.stdout).trim().is_empty())
}

/// Verifies the patch digest, trust-anchor authorization, and base commit, then applies and
/// commits the patch recording the owner's signature id in the commit message.
pub fn apply_patch(doc: &Doc, bytes: &[u8], ctx: &PatchContext<'_>) -> HubResult<PatchOutcome> {
    let expected = doc.text("patch_sha256").to_ascii_lowercase();
    let found = sha256_bytes(bytes);
    if found != expected {
        return Err(HubError::refused(
            "patch_hash_mismatch",
            format!("patch sha256 mismatch: expected {expected}, found {found}"),
            "the patch bytes differ from what the owner signed; request a new grant",
        ));
    }

    let touched = touched_paths(bytes);
    if touched.is_empty() {
        return Err(HubError::refused(
            "bad_patch",
            "patch touches no files",
            "supply a valid unified git patch",
        ));
    }
    if let Some(bad) = touched.iter().find(|p| escapes_repo(p)) {
        return Err(HubError::refused(
            "bad_patch",
            format!("patch path '{bad}' escapes the repository"),
            "use repository-relative paths only",
        ));
    }

    let anchors = trust_anchors(bytes);
    if !anchors.is_empty() && ctx.batch_id.is_none() {
        return Err(HubError::refused(
            "anchor_requires_signed_batch",
            format!(
                "patch.apply writes trust anchor(s) ({}) which is allowed only inside a batch the owner signed",
                anchors.join(", ")
            ),
            "request patch.apply inside a signed batch: stenio hub grant request --batch <file.json>",
        ));
    }

    let repo = doc.text("repo");
    let base = doc.text("base").to_ascii_lowercase();
    if repo.is_empty() || !Path::new(repo).exists() {
        return Err(HubError::refused(
            "unknown_repo",
            format!("target repository '{repo}' does not exist"),
            "pass an existing git checkout path in 'repo'",
        ));
    }
    let head = git_output(repo, &["rev-parse", "HEAD"])?.to_ascii_lowercase();
    if head != base {
        return Err(HubError::refused(
            "base_mismatch",
            format!("repository HEAD is {head}, expected base {base}"),
            "check out the signed base commit before applying",
        ));
    }

    // Dry-run before mutating the index or working tree.
    git_with_stdin(repo, &["apply", "--check", "--index", "-"], bytes)?;
    git_with_stdin(repo, &["apply", "--index", "-"], bytes)?;

    let mut message = format!("patch.apply: {}\n\nGrant: {}\n", doc.reason, doc.id);
    if let Some(batch) = ctx.batch_id {
        message.push_str(&format!("Batch: {batch}\n"));
    }
    message.push_str(&format!(
        "Signature-Id: {}\nSigner: {} ({})\nPatch-Sha256: {}\n",
        ctx.signature_id, ctx.signer_name, ctx.fingerprint, expected
    ));

    let mut commit_args: Vec<&str> = Vec::new();
    if !has_git_config(repo, "user.name") {
        commit_args.extend(["-c", "user.name=StenioSentinel"]);
    }
    if !has_git_config(repo, "user.email") {
        commit_args.extend(["-c", "user.email=stenio@local"]);
    }
    commit_args.extend(["commit", "-F", "-"]);
    git_with_stdin(repo, &commit_args, message.as_bytes())?;

    let commit = git_output(repo, &["rev-parse", "HEAD"])?.to_ascii_lowercase();
    let tree = git_output(repo, &["rev-parse", "HEAD^{tree}"])?.to_ascii_lowercase();

    Ok(PatchOutcome {
        repo: repo.to_string(),
        base,
        commit,
        tree,
        patch_sha256: expected,
        anchors,
        signature_id: ctx.signature_id.to_string(),
    })
}
