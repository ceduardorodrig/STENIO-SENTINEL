//! Shared memory and model routing through the built binary: command line, join, guide and stdio
//! MCP, against a throwaway vault and ledger.

#[path = "../src/scratch_dir.rs"]
mod scratch;

use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

type Fallible = Result<(), Box<dyn std::error::Error>>;

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Fixture {
    fn new(label: &str) -> std::io::Result<Self> {
        let root =
            scratch::scratch_dir(&format!("stenio-memory-it-{label}")).expect("scratch directory");
        let gov = root.join("vault/governance");
        fs::create_dir_all(&gov)?;
        fs::create_dir_all(root.join("home"))?;
        fs::write(
            gov.join("backlog.md"),
            "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n|---|---|---|---|---|---|---|\n\
             | **GB-001** | x | - | 🟡 | open | a | - |\n",
        )?;
        fs::write(
            gov.join("models.md"),
            "<!-- BEGIN GENERATED:opencode-go-catalog -->\n| M | `mimo-v2.6-flash` | f |\n\
             <!-- END GENERATED:opencode-go-catalog -->\n",
        )?;
        let shipped = include_str!("../src/hub/defaults.toml");
        let head = shipped
            .split("\n[[quota.source]]")
            .next()
            .unwrap_or(shipped);
        // No quota source: a test never runs a command of the host.
        fs::write(root.join("hub.toml"), format!("{head}\n"))?;
        let routing = include_str!("../src/hub/routing.toml")
            .replace("governance/opencode-models.md", "governance/models.md");
        fs::write(root.join("routing.toml"), routing)?;
        Ok(Fixture(root))
    }

    fn command(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_stenio"));
        c.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("STENIO_HUB_DB", self.0.join("state/hub.db"))
            .env("HOME", self.0.join("home"))
            .env("STENIO_HUB_CONFIG", self.0.join("hub.toml"))
            .env("STENIO_ROUTING_CONFIG", self.0.join("routing.toml"))
            .current_dir(self.0.join("vault"));
        c
    }

    fn hub(&self, args: &[&str]) -> Result<(i32, Value), Box<dyn std::error::Error>> {
        let out = self
            .command()
            .arg("hub")
            .args(args)
            .arg("--json")
            .output()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let value = serde_json::from_str(text.trim()).unwrap_or(Value::String(text.into_owned()));
        Ok((out.status.code().unwrap_or(-1), value))
    }

    fn join(&self) -> Result<String, Box<dyn std::error::Error>> {
        let (_, joined) = self.hub(&["join", "--harness", "opencode", "--session", "s"])?;
        Ok(joined["worker"].as_str().unwrap_or_default().to_string())
    }

    fn add(
        &self,
        worker: &str,
        title: &str,
        text: &str,
    ) -> Result<(i32, Value), Box<dyn std::error::Error>> {
        self.hub(&[
            "memory",
            "add",
            "--worker",
            worker,
            "--kind",
            "instruction",
            "--author",
            "owner",
            "--source",
            "governance/rules.md:1",
            "--title",
            title,
            "--text",
            text,
        ])
    }
}

#[test]
fn a_recorded_entry_reaches_the_join_the_guide_and_the_index() -> Fallible {
    let f = Fixture::new("cli")?;
    let worker = f.join()?;
    let (code, added) = f.add(
        &worker,
        "Merge only with the engine",
        "Use the merge command.",
    )?;
    assert_eq!(code, 0, "{added}");
    assert!(f.0.join("vault/governance/memory/MEM-0001.md").is_file());
    let (_, joined) = f.hub(&["join", "--harness", "hermes", "--session", "t"])?;
    assert!(
        joined["memory"]
            .to_string()
            .contains("Merge only with the engine"),
        "{joined}"
    );
    let (_, guide) = f.hub(&["guide"])?;
    let guide = guide.as_str().unwrap_or_default();
    assert!(guide.contains("## Shared memory") && guide.contains("MEM-0001"));
    let (code, checked) = f.hub(&["memory", "check"])?;
    assert_eq!((code, &checked["ok"]), (0, &json!(true)), "{checked}");
    let (code, refused) = f.add(&worker, "Access", &format!("password: {}", "Zk39sLm4Qp7v"))?;
    assert_eq!(
        (code, &refused["code"]),
        (1, &json!("secret_text")),
        "{refused}"
    );
    assert!(!refused.to_string().contains("Zk39"));
    let file = f.0.join("vault/governance/memory/MEM-0001.md");
    let changed = fs::read_to_string(&file)?.replace("the merge command", "any command");
    fs::write(&file, changed)?;
    let (code, checked) = f.hub(&["memory", "check"])?;
    assert_eq!(code, 1, "{checked}");
    // An unknown worker writes nothing.
    let (code, _) = f.add("nobody-0", "Second", "Text of the second entry.")?;
    assert_eq!(code, 1);
    assert!(!f.0.join("vault/governance/memory/MEM-0002.md").exists());
    Ok(())
}

#[test]
fn routing_reads_the_catalogue_and_the_ledger_quota() -> Fallible {
    let f = Fixture::new("route")?;
    let (code, answer) = f.hub(&["route", "--size", "s", "--risk", "low", "--row", "GB-001"])?;
    assert_eq!(code, 0, "{answer}");
    assert_eq!(answer["pick"]["model"], "mimo-v2.6-flash");
    assert_eq!(answer["pick"]["quota"]["state"], "unknown", "{answer}");
    assert_eq!(answer["catalogue"], "verified: 1 live models");
    for account in ["opencode-go", "antigravity"] {
        let (code, put) = f.hub(&[
            "quota",
            "put",
            "--account",
            account,
            "--window",
            "week",
            "--used",
            "100",
        ])?;
        assert_eq!(code, 0, "{put}");
    }
    let (_, answer) = f.hub(&["route", "--size", "s", "--risk", "low"])?;
    assert_eq!(answer["pick"]["account"], "anthropic", "{answer}");
    Ok(())
}

#[test]
fn the_stdio_server_offers_and_runs_the_tools() -> Fallible {
    let f = Fixture::new("mcp")?;
    let worker = f.join()?;
    let requests = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "hub_memory_add",
            "arguments": {"worker": worker, "kind": "lesson", "source": "a.md:1",
                "title": "Verify the artifact", "text": "Check the version of the binary."}}}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "hub_memory",
            "arguments": {"query": "artifact"}}}),
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "hub_route",
            "arguments": {"size": "l", "risk": "high"}}}),
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "hub_join",
            "arguments": {"harness": "hermes"}}}),
    ];
    let mut child = f
        .command()
        .arg("--mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut input) = child.stdin.take() {
        for r in &requests {
            writeln!(input, "{r}")?;
        }
    }
    let out = child.wait_with_output()?;
    let answers: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let of = |id: i64| {
        answers
            .iter()
            .find(|a| a["id"] == json!(id))
            .map(|a| a["result"].clone())
            .unwrap_or_default()
    };
    let tools = of(1)["tools"].to_string();
    for name in ["hub_memory", "hub_memory_add", "hub_route"] {
        assert!(tools.contains(name), "{name}");
    }
    assert_eq!(of(2)["structuredContent"]["id"], "MEM-0001", "{}", of(2));
    assert_eq!(of(3)["structuredContent"]["items"][0]["id"], "MEM-0001");
    assert_eq!(
        of(4)["structuredContent"]["pick"]["model"],
        // The fixture catalogue lists one model: the larger one of that account is excluded.
        "opus",
        "{}",
        of(4)
    );
    assert!(
        of(5)["structuredContent"]["memory"]
            .to_string()
            .contains("Verify the artifact")
    );
    Ok(())
}
