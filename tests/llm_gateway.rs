//! GB-172: `HOMELAB-LLM-GATEWAY` decided end to end, with the consumer
//! allowlist resolved from the repo's data file (not the built-in fallback).
//!
//! The three outcomes the rule owns: a declared consumer that goes through the
//! gateway (silent), a consumer nobody declared (reported), and a direct call to
//! an external provider (reported, even when declared). `STENIO_TEST_BIN`
//! points the suite at another build.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

const RULE: &str = "HOMELAB-LLM-GATEWAY";

fn binary() -> String {
    std::env::var("STENIO_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_stenio").to_string())
}

struct Tree(PathBuf);

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Tree {
    fn new(label: &str) -> Option<Self> {
        let root = std::env::temp_dir().join(format!("stenio-llm-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).ok()?;
        Some(Self(root))
    }

    fn put(&self, rel: &str, body: &str) {
        let path = self.0.join(rel);
        if let Some(dir) = path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        assert!(fs::write(&path, body).is_ok(), "write {rel}");
    }

    /// One rendered block per `HOMELAB-LLM-GATEWAY` finding: the header line
    /// (`[WARN]  RULE name: message`) plus its `Location:` line, so a test can
    /// assert severity, message and file in one string.
    fn findings(&self) -> Vec<String> {
        // `mirror` is the scope that audits an arbitrary tree's infrastructure
        // without dragging in the vault, the NAS compose mirror or the hub.
        let out = Command::new(binary())
            .current_dir(&self.0)
            .args(["--scope", "mirror", "--path"])
            .arg(&self.0)
            .output()
            .expect("run stenio");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        let mut blocks: Vec<String> = Vec::new();
        let mut current: Option<String> = None;
        for line in text.lines() {
            let is_header = line.starts_with("[WARN]") || line.starts_with("[ERROR]");
            if is_header {
                if let Some(block) = current.take() {
                    blocks.push(block);
                }
                if line.contains(RULE) {
                    current = Some(line.to_string());
                }
                continue;
            }
            if let Some(block) = current.as_mut()
                && line.trim_start().starts_with("Location:")
            {
                block.push('\n');
                block.push_str(line.trim());
            }
        }
        if let Some(block) = current {
            blocks.push(block);
        }
        blocks
    }
}

fn mentioning<'a>(findings: &'a [String], needle: &str) -> Vec<&'a String> {
    findings
        .iter()
        .filter(|block| block.contains(needle))
        .collect()
}

#[test]
fn declared_consumer_via_the_gateway_is_silent_and_the_rest_fire() {
    let Some(tree) = Tree::new("outcomes") else {
        return; // no writable temp dir in this environment
    };
    tree.put(
        "mnemocine/network/llm-consumers.txt",
        "# LLM consumers — data, not engine code.\nhl-infer\nstenio-hub\nsteniobot\n",
    );

    // (1) declared consumer, model reached through the gateway: silent.
    tree.put(
        "stacks/declared/compose.yml",
        "services:\n  steniobot:\n    image: steniobot:latest\n    restart: unless-stopped\n    healthcheck: {test: [CMD, true]}\n    environment:\n      - HL_INFER_URL=http://hl-infer:9095\n      - OPENAI_API_KEY=${STENIOBOT_LLM_KEY}\n",
    );
    // (2) model consumer the data file does not declare: reported.
    tree.put(
        "stacks/undeclared/compose.yml",
        "services:\n  rogue-worker:\n    image: rogue-worker:latest\n    restart: unless-stopped\n    healthcheck: {test: [CMD, true]}\n    environment:\n      - OPENAI_API_KEY=${ROGUE_KEY}\n",
    );
    // (3) direct external provider: reported even though steniobot is declared.
    tree.put(
        "stacks/direct/compose.yml",
        "services:\n  steniobot:\n    image: steniobot:latest\n    restart: unless-stopped\n    healthcheck: {test: [CMD, true]}\n    environment:\n      - LLM_URL=https://api.openai.com/v1/chat/completions\n",
    );

    let found = tree.findings();
    let declared = mentioning(&found, "stacks/declared/");
    let undeclared = mentioning(&found, "stacks/undeclared/");
    let direct = mentioning(&found, "stacks/direct/");

    assert!(
        declared.is_empty(),
        "the declared gateway consumer must be silent: {declared:?}"
    );
    assert_eq!(undeclared.len(), 1, "the undeclared consumer must fire");
    assert!(
        undeclared[0].contains("not a declared consumer"),
        "{}",
        undeclared[0]
    );
    assert_eq!(direct.len(), 1, "the direct provider call must fire");
    assert!(direct[0].contains("api.openai.com"), "{}", direct[0]);
    for block in [undeclared[0], direct[0]] {
        assert!(block.starts_with("[WARN]"), "rollout severity: {block}");
    }
}

#[test]
fn the_gateway_itself_is_the_only_direct_caller() {
    let Some(tree) = Tree::new("gateway") else {
        return;
    };
    tree.put("mnemocine/network/llm-consumers.txt", "stenio-hub\n");
    tree.put(
        "stacks/gateway/compose.yml",
        "services:\n  hl-infer:\n    image: hl-infer:local\n    restart: unless-stopped\n    healthcheck: {test: [CMD, true]}\n    environment:\n      - UPSTREAM=https://api.anthropic.com\n",
    );

    let found = tree.findings();
    assert!(
        found.is_empty(),
        "the gateway holds the provider credential: {found:?}"
    );
}
