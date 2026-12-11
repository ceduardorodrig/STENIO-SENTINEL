//! GB-849: five engine false positives from the 2026-12-11 vault audit.
//!
//! Each test plants a real-shape false positive alongside true positives of the same rule
//! and invokes the real `stenio` binary with `--json`, proving every false positive stays
//! silent while every true positive still fails at its original severity (`Error`) — no
//! per-path whitelist, no suppression, and no lowered severity.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

type Fallible<T = ()> = Result<T, Box<dyn std::error::Error>>;

static NONCE: AtomicU64 = AtomicU64::new(1);

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
struct Finding {
    file_path: String,
    severity: String,
}

impl Tree {
    fn new(label: &str) -> Fallible<Self> {
        let seq = NONCE.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("stenio-gb849-{label}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root)?;
        Ok(Self(root))
    }

    fn put(&self, rel: &str, body: &str) -> Fallible {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, body)?;
        Ok(())
    }

    fn mkdir(&self, rel: &str) -> Fallible {
        fs::create_dir_all(self.0.join(rel))?;
        Ok(())
    }

    fn scan_rule(&self, sub: Option<&str>, rule_id: &str) -> Fallible<Vec<Finding>> {
        let target = match sub {
            Some(rel) => self.0.join(rel),
            None => self.0.clone(),
        };
        let mut args = vec![
            "--path".to_string(),
            target.to_string_lossy().to_string(),
            "--scope".to_string(),
            "project".to_string(),
            "--json".to_string(),
        ];
        if rule_id != "ARCH-DRY-DUPLICATION" {
            args.push("--only".to_string());
            args.push(rule_id.to_string());
        }
        let out = Command::new(env!("CARGO_BIN_EXE_stenio"))
            .args(&args)
            .output()?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let parsed: Value = serde_json::from_str(&stdout).map_err(|e| {
            format!(
                "invalid json (rc={:?}): {e}\nstdout:\n{stdout}\nstderr:\n{}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            )
        })?;
        let mut results = Vec::new();
        if let Some(arr) = parsed.get("violations").and_then(Value::as_array) {
            for v in arr {
                if v.get("rule_id").and_then(Value::as_str) == Some(rule_id) {
                    results.push(Finding {
                        file_path: v
                            .get("file_path")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                        severity: v
                            .get("severity")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string(),
                    });
                }
            }
        }
        Ok(results)
    }
}

const HOOK_SCRIPT: &str = r#"#!/usr/bin/env bash
set -euo pipefail
payload="$(cat)"
cmd="$(printf '%s' "$payload" | jq -r '.tool_input.command // empty')"
if [ -z "$cmd" ]; then
    exit 0
fi
if printf '%s' "$cmd" | rg -q '^\s*(ls|find|grep)\b'; then
    echo "blocked legacy command" >&2
    exit 2
fi
printf '%s\n' "ok:$cmd"
"#;

const HOOK_SCRIPT_DRIFTED: &str = r#"#!/usr/bin/env bash
set -euo pipefail
payload="$(cat)"
cmd="$(printf '%s' "$payload" | jq -r '.tool_input.command // empty')"
if [ -z "$cmd" ]; then
    exit 0
fi
if printf '%s' "$cmd" | rg -q '^\s*(ls|find|grep)\b'; then
    echo "blocked legacy command" >&2
    exit 2
fi
printf '%s\n' "ok-v2:$cmd"
"#;

const RUST_DUP: &str = r#"pub fn evaluate_window(values: &[u64], floor: u64) -> u64 {
    let mut total = 0u64;
    for &item in values {
        if item >= floor {
            total = total.saturating_add(item.saturating_sub(floor));
        }
    }
    total.saturating_mul(2)
}
"#;

// ── 1. ARCH-DRY-DUPLICATION: install mirror in a nested checkout ────────────

#[test]
fn dry_nested_checkout_install_mirror_is_one_source() -> Fallible {
    let tree = Tree::new("dry-mirror-dir")?;
    tree.mkdir("governance/stenio/.git")?;
    tree.put(
        "governance/stenio/deploy/agent-hooks/rust-tools-guard.sh",
        HOOK_SCRIPT,
    )?;
    tree.put(
        "scripts/agent-hooks/rust-tools-guard.sh",
        HOOK_SCRIPT_DRIFTED,
    )?;

    let found = tree.scan_rule(None, "ARCH-DRY-DUPLICATION")?;
    assert!(
        found.is_empty(),
        "install mirror in nested checkout must be treated as one source: {found:?}"
    );

    // Also works when `.git` is a file (submodule or git worktree).
    let worktree = Tree::new("dry-mirror-file")?;
    worktree.put("nested/repo/.git", "gitdir: /some/other/path\n")?;
    worktree.put("nested/repo/deploy/hook.sh", HOOK_SCRIPT)?;
    worktree.put("installed/hook.sh", HOOK_SCRIPT)?;
    let found_wt = worktree.scan_rule(None, "ARCH-DRY-DUPLICATION")?;
    assert!(
        found_wt.is_empty(),
        "install mirror in nested git-file checkout must be one source: {found_wt:?}"
    );

    // Also applies to Rust AST duplication across a nested checkout mirror.
    let rust_mirror = Tree::new("dry-mirror-rust")?;
    rust_mirror.mkdir("nested/repo/.git")?;
    rust_mirror.put("nested/repo/src/eval.rs", RUST_DUP)?;
    rust_mirror.put("installed/eval.rs", RUST_DUP)?;
    let found_rs = rust_mirror.scan_rule(None, "ARCH-DRY-DUPLICATION")?;
    assert!(
        found_rs.is_empty(),
        "Rust mirror across nested checkout must be one source: {found_rs:?}"
    );
    Ok(())
}

#[test]
fn dry_true_positives_still_fire() -> Fallible {
    // Same checkout, same filename -> true positive.
    let same_repo = Tree::new("dry-tp-same")?;
    same_repo.put("scripts/a/rust-tools-guard.sh", HOOK_SCRIPT)?;
    same_repo.put("scripts/b/rust-tools-guard.sh", HOOK_SCRIPT)?;
    let found = same_repo.scan_rule(None, "ARCH-DRY-DUPLICATION")?;
    assert!(
        found.iter().any(|f| f.severity == "Error"),
        "duplicate in same checkout must still fail as Error: {found:?}"
    );

    // Inside the same nested checkout -> true positive.
    let inside_nested = Tree::new("dry-tp-nested")?;
    inside_nested.mkdir("governance/stenio/.git")?;
    inside_nested.put("governance/stenio/deploy/a.sh", HOOK_SCRIPT)?;
    inside_nested.put("governance/stenio/deploy/b.sh", HOOK_SCRIPT)?;
    let found_nested = inside_nested.scan_rule(None, "ARCH-DRY-DUPLICATION")?;
    assert!(
        found_nested.iter().any(|f| f.severity == "Error"),
        "duplicate inside a nested checkout must still fail as Error: {found_nested:?}"
    );

    // Across nested checkout boundary, different filenames -> true positive.
    let diff_name = Tree::new("dry-tp-diffname")?;
    diff_name.mkdir("governance/stenio/.git")?;
    diff_name.put("governance/stenio/deploy/source.sh", HOOK_SCRIPT)?;
    diff_name.put("scripts/unrelated.sh", HOOK_SCRIPT)?;
    let found_diff = diff_name.scan_rule(None, "ARCH-DRY-DUPLICATION")?;
    assert!(
        found_diff.iter().any(|f| f.severity == "Error"),
        "duplicate with different filename across checkout must still fail: {found_diff:?}"
    );
    Ok(())
}

// ── 2. PUBLISHED-REF-OUTSIDE-TREE: only published queues ────────────────────

#[test]
fn published_ref_outside_tree_skips_unpublished_queues_and_flags_published() -> Fallible {
    let tree = Tree::new("published-ref")?;
    tree.put(
        "governance/backlog.md",
        "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
         |---|---|---|---|---|---|---|\n\
         | **GB-277** | **Stenio: HYPR-DIRECT-SCANOUT-CM.** | [`psicopompo-gaming.md`](../mnemocine/servers/psicopompo-gaming.md) | 🟡 | open | antigravity | — |\n",
    )?;
    tree.put(
        "clients/miracena/backlog.md",
        "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
         |---|---|---|---|---|---|---|\n\
         | **MB-010** | **Product item.** | [`note.md`](../governance/note.md) | 🟡 | open | agent | — |\n",
    )?;
    tree.put(
        "mnemocine/backlog.md",
        "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
         |---|---|---|---|---|---|---|\n\
         | **HB-001** | **Homelab item.** | [`dns.md`](network/dns.md) | 🟡 | open | agent | — |\n",
    )?;

    let clean = tree.scan_rule(None, "PUBLISHED-REF-OUTSIDE-TREE")?;
    assert!(
        clean.is_empty(),
        "unpublished queues with ../ refs must stay silent: {clean:?}"
    );

    // Plant a true positive in the published queue (mnemocine/backlog.md).
    tree.put(
        "mnemocine/backlog.md",
        "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
         |---|---|---|---|---|---|---|\n\
         | **HB-001** | **Homelab item.** | [`agent.md`](../agents/a.md) | 🟡 | open | agent | — |\n",
    )?;

    let from_root = tree.scan_rule(None, "PUBLISHED-REF-OUTSIDE-TREE")?;
    assert_eq!(
        from_root.len(),
        1,
        "published queue ../ ref must fail once from vault root: {from_root:?}"
    );
    assert_eq!(from_root[0].severity, "Error");
    assert!(from_root[0].file_path.ends_with("mnemocine/backlog.md"));

    // Scanning the published queue directory or file directly must also fire.
    let from_dir = tree.scan_rule(Some("mnemocine"), "PUBLISHED-REF-OUTSIDE-TREE")?;
    assert_eq!(
        from_dir.len(),
        1,
        "scanning mnemocine/ directly must fail: {from_dir:?}"
    );

    let from_file = tree.scan_rule(Some("mnemocine/backlog.md"), "PUBLISHED-REF-OUTSIDE-TREE")?;
    assert_eq!(
        from_file.len(),
        1,
        "scanning mnemocine/backlog.md directly must fail: {from_file:?}"
    );

    // Scanning an unpublished queue file directly must stay silent.
    let from_unpub = tree.scan_rule(Some("governance/backlog.md"), "PUBLISHED-REF-OUTSIDE-TREE")?;
    assert!(
        from_unpub.is_empty(),
        "scanning governance/backlog.md directly must stay silent: {from_unpub:?}"
    );

    // Scanning `--path .` with cwd inside the published queue directory must also fire.
    let out = Command::new(env!("CARGO_BIN_EXE_stenio"))
        .current_dir(tree.0.join("mnemocine"))
        .args([
            "--path",
            ".",
            "--scope",
            "project",
            "--only",
            "PUBLISHED-REF-OUTSIDE-TREE",
            "--json",
        ])
        .output()?;
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    let cwd_hits = parsed
        .get("violations")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|v| {
                    v.get("rule_id").and_then(Value::as_str) == Some("PUBLISHED-REF-OUTSIDE-TREE")
                })
                .count()
        })
        .unwrap_or(0);
    assert_eq!(
        cwd_hits, 1,
        "scanning `--path .` inside mnemocine/ must fire PUBLISHED-REF-OUTSIDE-TREE"
    );
    Ok(())
}

// ── 3. DOC-CANARY-BLOCKED: needs designation context ────────────────────────

#[test]
fn doc_canary_blocked_ignores_prohibitions_and_incident_narrations() -> Fallible {
    let tree = Tree::new("canary-fp")?;
    tree.put(
        "docs/dns.md",
        "\
# DNS Notes\n\
Do not use ge.globo.com as a resolver-parity canary (both deny lists block it).\n\
Never pick `ge.globo.com` as the canary domain; Pi-hole returns 0.0.0.0.\n\
Avoid ge.globo.com as canary and query example.net instead.\n\
GB-731: three notes named ge.globo.com as the resolver-parity canary while both deny lists carried it.\n\
2026-12-06: replaced ge.globo.com canary with example.net because AdGuard answered 0.0.0.0.\n\
Canary: `example.net` (not `ge.globo.com`, which is on the deny list).\n\
dig +short example.net @192.168.1.10   # canary (not ge.globo.com)\n\
",
    )?;
    let found = tree.scan_rule(None, "DOC-CANARY-BLOCKED")?;
    assert!(
        found.is_empty(),
        "prohibitions and incident narrations must not trigger DOC-CANARY-BLOCKED: {found:?}"
    );
    Ok(())
}

#[test]
fn doc_canary_blocked_fires_on_designations() -> Fallible {
    let cases = [
        "dig +short ge.globo.com   # resolver-parity canary",
        "dig +short ge.globo.com @192.168.1.10   # canary: expect public IP (not 0.0.0.0)",
        "**Resolver-parity canary:** `ge.globo.com`",
        "| Canary | `ge.globo.com` |",
        "CANARY_DOMAIN=ge.globo.com",
        "Use `ge.globo.com` as the resolver-parity canary.",
        "The resolver-parity canary is ge.globo.com.",
    ];
    for (idx, line) in cases.iter().enumerate() {
        let tree = Tree::new(&format!("canary-tp-{idx}"))?;
        tree.put("docs/dns.md", &format!("{line}\n"))?;
        let found = tree.scan_rule(None, "DOC-CANARY-BLOCKED")?;
        assert_eq!(
            found.len(),
            1,
            "designation line must fire DOC-CANARY-BLOCKED: `{line}` -> {found:?}"
        );
        assert_eq!(found[0].severity, "Error");
    }
    Ok(())
}

// ── 4. DOC-TRUNCATED-SUBSHELL: ellipsis must be inside a path token ─────────

#[test]
fn doc_truncated_subshell_ignores_non_path_ellipses() -> Fallible {
    let tree = Tree::new("subshell-fp")?;
    tree.put(
        "docs/ops.md",
        "\
# Operations\n\
docker inspect $(docker compose ps -q ...)\n\
docker logs $(docker compose -f /srv/app/compose.yml ps -q ...)\n\
The incident log quoted \"$(some-cmd ...)\" from tool output.\n\
Write the full path inside $(...) before verifying.\n\
",
    )?;
    let found = tree.scan_rule(None, "DOC-TRUNCATED-SUBSHELL")?;
    assert!(
        found.is_empty(),
        "non-path ellipses inside $(...) must not trigger DOC-TRUNCATED-SUBSHELL: {found:?}"
    );
    Ok(())
}

#[test]
fn doc_truncated_subshell_fires_when_ellipsis_is_in_path_token() -> Fallible {
    let cases = [
        "Run `$(/mnt...t.sh acl)` first.",
        "Run `$(cat /mnt/NVME_PCI/.../sops-decrypt.sh)` to verify.",
        "Run `$(./scripts/...deploy.sh)` now.",
        "Run `$(.../sops-decrypt.sh acl)` now.",
    ];
    for (idx, line) in cases.iter().enumerate() {
        let tree = Tree::new(&format!("subshell-tp-{idx}"))?;
        tree.put("docs/guide.md", &format!("{line}\n"))?;
        let found = tree.scan_rule(None, "DOC-TRUNCATED-SUBSHELL")?;
        assert_eq!(
            found.len(),
            1,
            "path-token ellipsis inside $(...) must fire DOC-TRUNCATED-SUBSHELL: `{line}` -> {found:?}"
        );
        assert_eq!(found[0].severity, "Error");
    }
    Ok(())
}

// ── 5. ARCH-NO-PYTHON: reports once per file ────────────────────────────────

#[test]
fn arch_no_python_reports_once_per_file() -> Fallible {
    let tree = Tree::new("py-once")?;
    let body: String = (1..=20).map(|i| format!("x_{i} = {i}\n")).collect();
    tree.put("tools/alpha.py", &body)?;
    tree.put("tools/beta.py", &body)?;

    let found = tree.scan_rule(None, "ARCH-NO-PYTHON")?;
    assert_eq!(
        found.len(),
        2,
        "ARCH-NO-PYTHON must report once per file (2 files, not 40 lines): {found:?}"
    );
    assert!(found.iter().all(|f| f.severity == "Error"));
    assert!(
        found
            .iter()
            .any(|f| f.file_path.ends_with("tools/alpha.py"))
    );
    assert!(found.iter().any(|f| f.file_path.ends_with("tools/beta.py")));
    Ok(())
}
