//! `stenio sentinel` and the infrastructure tools, exercised against the real binary (GB-329,
//! GB-330). Every host, address and secret here is made up; the host commands are stand-ins on a
//! private `PATH`, so no test observes or touches the machine it runs on.

#[path = "../src/scratch_dir.rs"]
mod scratch;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

type Outcome = Result<(), Box<dyn std::error::Error>>;

const TOOLS: [&str; 10] = [
    "stenio_hosts",
    "stenio_services",
    "stenio_units",
    "stenio_health",
    "stenio_backups",
    "stenio_ports",
    "stenio_versions",
    "stenio_map",
    "stenio_where",
    "stenio_drift",
];

/// A scratch directory removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> std::io::Result<Self> {
        let dir =
            scratch::scratch_dir(&format!("stenio-sentinel-{name}")).expect("scratch directory");
        if dir.exists() {
            std::fs::remove_dir_all(&dir)?;
        }
        std::fs::create_dir_all(dir.join("bin"))?;
        std::fs::create_dir_all(dir.join("home"))?;
        let scratch = Self(dir.canonicalize()?);
        // The machine the tests run on is never asked.
        for name in ["tailscale", "docker", "systemctl", "ss", "df"] {
            scratch.command(name, "exit 1")?;
        }
        Ok(scratch)
    }

    fn file(&self, relative: &str, content: &str) -> std::io::Result<PathBuf> {
        let path = self.0.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, content)?;
        Ok(path)
    }

    /// A stand-in command: it records that it ran, then prints `body`.
    fn command(&self, name: &str, script: &str) -> std::io::Result<()> {
        let log = self.0.join("ran.log");
        let path = self.file(
            &format!("bin/{name}"),
            &format!(
                "#!/bin/sh\necho \"{name} $*\" >> '{}'\n{script}\n",
                log.display()
            ),
        )?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
    }

    fn checkout(&self, relative: &str, remote: &str) -> std::io::Result<()> {
        self.file(
            &format!("{relative}/.git/config"),
            &format!("[remote \"origin\"]\n\turl = {remote}\n"),
        )?;
        self.file(&format!("{relative}/.git/HEAD"), "ref: refs/heads/main\n")?;
        Ok(())
    }

    fn stenio(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_stenio"));
        let path = format!("{}:/usr/bin:/bin", self.0.join("bin").display());
        c.current_dir(&self.0)
            .env("PATH", path)
            .env("HOME", self.0.join("home"))
            .env("STENIO_SENTINEL_DIR", self.0.join("state"))
            .env_remove("STENIO_LOCATIONS")
            .env_remove("XDG_STATE_HOME")
            .env_remove("STENIO_MCP_TOKEN");
        c
    }

    fn run(&self, args: &[&str]) -> std::io::Result<(i32, String)> {
        let out = self.stenio().args(args).output()?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        Ok((out.status.code().unwrap_or(-1), text))
    }

    /// Names, sizes and contents of every file, to prove that nothing changed.
    fn fingerprint(&self) -> std::io::Result<Vec<(PathBuf, Vec<u8>)>> {
        let mut files = Vec::new();
        let mut pending = vec![self.0.clone()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(dir)? {
                let path = entry?.path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    files.push((path.clone(), std::fs::read(path)?));
                }
            }
        }
        files.sort();
        Ok(files)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            eprintln!("scratch directory not removed: {e}");
        }
    }
}

fn listing(scratch: &Scratch, peers: &[(&str, bool)]) -> std::io::Result<PathBuf> {
    let peer: serde_json::Map<String, Value> = peers
        .iter()
        .map(|(name, online)| {
            (
                format!("id-{name}"),
                json!({"HostName": name, "Online": online, "OS": "linux"}),
            )
        })
        .collect();
    let status = json!({
        "Self": {"HostName": "node-a", "Online": true, "OS": "linux"},
        "Peer": peer,
    });
    scratch.file("hosts.json", &status.to_string())
}

/// Strings that no answer may repeat. Assembled so that no file holds a token-shaped literal.
fn secrets() -> Vec<String> {
    vec![
        format!("ghp_{}", "a1B2c3D4e5".repeat(4)),
        format!("Zk39sLm4{}", "Qp7vRt8z"),
        format!("DB_{}", "PASSWORD"),
        format!("SIGNING_{}", "KEY"),
    ]
}

/// Every host command prints secrets in the fields that are collected and in ones that are not.
fn hostile_host(scratch: &Scratch) -> std::io::Result<()> {
    let [token, value, name, key] = <[String; 4]>::try_from(secrets()).unwrap_or_default();
    scratch.command(
        "docker",
        &format!(
            "printf '%s\\t%s\\t%s\\t%s\\t%s\\n' web running 'Up (healthy)' 'https://bot:{value}@forge.invalid/img' shop\n\
             printf '%s\\t%s\\t%s\\t%s\\t%s\\n' '{token}' running 'Up' 'nginx:1' '{name}={value}'\n\
             echo '{key}={value}' >&2"
        ),
    )?;
    scratch.command(
        "systemctl",
        &format!(
            "case \"$1\" in\n\
             list-units) echo '[{{\"unit\":\"{name}.service\",\"description\":\"{token}\"}},{{\"unit\":\"sync.service\",\"description\":\"{value}\"}}]' ;;\n\
             *) echo '[]' ;;\nesac"
        ),
    )?;
    scratch.command(
        "ss",
        "echo 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:*'\necho 'LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*'",
    )?;
    scratch.command("df", "echo header\necho '/dev/x 100 50 50 50% /'")?;
    scratch.file(&format!("receipts/{key}-last-ok"), &value)?;
    scratch.file("receipts/nightly-backup-last-ok", &value)?;
    scratch.checkout(
        "repos/app",
        &format!("https://bot:{value}@forge.invalid/team/app.git"),
    )?;
    scratch.file(
        "governance/locations.toml",
        &format!(
            "receipt_dirs = [\"{0}/receipts\"]\n\
             [[receipt]]\nname = \"nightly-backup\"\nmax_age_hours = 24\n\
             [roots.\"node-a\"]\nrepos = [\"{0}/repos\"]\n",
            scratch.0.display()
        ),
    )?;
    Ok(())
}

fn collect(scratch: &Scratch, hosts: &Path) -> std::io::Result<(i32, String)> {
    scratch.run(&[
        "sentinel",
        "collect",
        "--host",
        "node-a",
        "--hosts-from",
        &hosts.display().to_string(),
    ])
}

/// One request per line to the stdio server; the answers in order.
fn mcp(scratch: &Scratch, requests: &[Value]) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let mut child = scratch
        .stenio()
        .arg("--mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = child.stdin.take().ok_or("no stdin")?;
    for request in requests {
        writeln!(input, "{request}")?;
    }
    drop(input);
    let output = child.stdout.take().ok_or("no stdout")?;
    let mut answers = Vec::new();
    for line in BufReader::new(output).lines() {
        answers.push(serde_json::from_str(&line?)?);
    }
    child.wait()?;
    Ok(answers)
}

fn call(id: usize, tool: &str, arguments: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
           "params": {"name": tool, "arguments": arguments}})
}

#[test]
fn a_planted_second_checkout_is_a_duplicate() -> Outcome {
    let scratch = Scratch::new("duplicate")?;
    let hosts = listing(&scratch, &[])?;
    scratch.checkout("repos/app", "git@forge.invalid:team/app.git")?;
    scratch.checkout("repos/work/app", "https://forge.invalid/team/app")?;
    scratch.file(
        "locations.toml",
        &format!(
            "[roots.\"node-a\"]\nrepos = [\"{0}/repos\"]\nworkdirs = [\"{0}/repos/work\"]\n",
            scratch.0.display()
        ),
    )?;
    let registry = scratch.0.join("locations.toml").display().to_string();
    let hosts = hosts.display().to_string();
    let args = [
        "sentinel",
        "check",
        "--host",
        "node-a",
        "--hosts-from",
        &hosts,
        "--registry",
        &registry,
    ];
    // A declared workdir is not a second checkout.
    let (code, out) = scratch.run(&args)?;
    assert_eq!(code, 0, "{out}");

    scratch.checkout("repos/app-copy", "https://forge.invalid/team/app.git")?;
    let (code, out) = scratch.run(&args)?;
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("ERROR LOC-DUPLICATE-CHECKOUT"), "{out}");
    assert!(out.contains("repos/app-copy"), "{out}");
    Ok(())
}

#[test]
fn an_unreachable_host_makes_the_run_incomplete() -> Outcome {
    let scratch = Scratch::new("unreachable")?;
    scratch.checkout("repos/app", "git@forge.invalid:team/app.git")?;
    let repos = scratch.0.join("repos").display().to_string();
    let alone = listing(&scratch, &[])?.display().to_string();
    let args = |hosts: &str| {
        [
            "sentinel",
            "check",
            "--host",
            "node-a",
            "--root",
            &repos,
            "--hosts-from",
            hosts,
        ]
        .map(str::to_string)
    };
    let run = |a: [String; 8]| scratch.run(&a.each_ref().map(String::as_str));
    let (code, out) = run(args(&alone))?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("observed=1/expected=1"), "{out}");

    let two = listing(&scratch, &[("node-b", false)])?
        .display()
        .to_string();
    let (code, out) = run(args(&two))?;
    assert_eq!(code, 3, "{out}");
    assert!(
        out.contains("blind: node-b: no snapshot; discovery reports it offline"),
        "{out}"
    );
    assert!(out.contains("observed=1/expected=2"), "{out}");

    // A dated waiver is listed and never counted as observed.
    let registry = scratch
        .file(
            "waiver.toml",
            "[[host]]\nname = \"node-b\"\noffline_ok = \"phone\"\nuntil = \"2999-01-01\"\n",
        )?
        .display()
        .to_string();
    let mut waived = args(&two).to_vec();
    waived.extend(["--registry".to_string(), registry]);
    let waived: Vec<&str> = waived.iter().map(String::as_str).collect();
    let (code, out) = scratch.run(&waived)?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("waived: node-b"), "{out}");
    assert!(out.contains("observed=1/expected=2"), "{out}");

    // No discovery and no root at all is a blind run, never a clean one.
    let missing = scratch.0.join("absent.json").display().to_string();
    let (code, out) = scratch.run(&[
        "sentinel",
        "check",
        "--host",
        "node-a",
        "--hosts-from",
        &missing,
    ])?;
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("no repository root"), "{out}");
    Ok(())
}

#[test]
fn no_secret_reaches_a_snapshot_or_a_tool_result() -> Outcome {
    let scratch = Scratch::new("secrets")?;
    let hosts = listing(&scratch, &[])?;
    hostile_host(&scratch)?;
    let (code, out) = collect(&scratch, &hosts)?;
    assert_eq!(code, 0, "{out}");
    let stored = std::fs::read_to_string(scratch.0.join("state/node-a.json"))?;

    // A snapshot made by something else carries secrets in known and unknown fields.
    let mut foreign: Value = serde_json::from_str(&stored)?;
    let planted = secrets();
    foreign["host"] = json!("node-c");
    foreign["environment"] = json!(planted);
    foreign["containers"]["items"] = json!([{
        "name": planted[0], "state": "running", "health": "healthy",
        "image": format!("{}={}", planted[2], planted[1]), "env": planted,
    }]);
    foreign["checkouts"]["items"] =
        json!([{"path": format!("/x/{}", planted[3]), "remote": planted[0]}]);
    foreign["units"]["unknown"] = json!([planted[0]]);
    scratch.file("state/node-c.json", &foreign.to_string())?;
    scratch.file("state/broken.json", &format!("{{\"{}\":", planted[0]))?;

    let mut requests = vec![json!({"jsonrpc": "2.0", "id": 0, "method": "tools/list"})];
    for (i, tool) in TOOLS.iter().enumerate() {
        requests.push(call(i + 1, tool, json!({"name": "", "limit": 500})));
    }
    requests.push(call(99, "stenio_where", json!({"name": "x"})));
    let answers = mcp(&scratch, &requests)?;
    assert_eq!(answers.len(), requests.len());
    let everything = answers
        .iter()
        .skip(1)
        .map(Value::to_string)
        .collect::<String>();
    for secret in &planted {
        assert!(!stored.contains(secret.as_str()), "stored: {secret}");
        assert!(!everything.contains(secret.as_str()), "answered: {secret}");
    }
    assert!(everything.contains("[withheld]"), "{everything}");
    // The facts themselves are there.
    for expected in ["web", "sync.service", "nightly-backup", "wildcard"] {
        assert!(everything.contains(expected), "{expected}: {everything}");
    }
    Ok(())
}

#[test]
fn the_tools_are_read_only() -> Outcome {
    let scratch = Scratch::new("readonly")?;
    let hosts = listing(&scratch, &[])?;
    hostile_host(&scratch)?;
    collect(&scratch, &hosts)?;
    scratch.command("tailscale", "echo '{}'")?;
    scratch.command("git", "exit 0")?;
    std::fs::remove_file(scratch.0.join("ran.log"))?;
    let before = scratch.fingerprint()?;

    let mut requests = vec![json!({"jsonrpc": "2.0", "id": 0, "method": "tools/list"})];
    for (i, tool) in TOOLS.iter().enumerate() {
        // Arguments that name paths or commands are ignored.
        requests.push(call(
            i + 1,
            tool,
            json!({"name": "app", "host": "node-a", "path": "/", "command": "touch x",
                   "state_dir": "/", "offset": u64::MAX}),
        ));
    }
    let answers = mcp(&scratch, &requests)?;
    assert_eq!(
        scratch.fingerprint()?,
        before,
        "a tool wrote or ran something"
    );

    let listed = answers[0]["result"]["tools"]
        .as_array()
        .ok_or("no tool list")?;
    for tool in TOOLS {
        let entry = listed
            .iter()
            .find(|t| t["name"] == tool)
            .ok_or_else(|| format!("{tool} is not listed"))?;
        assert_eq!(entry["annotations"]["readOnlyHint"], true, "{tool}");
        assert_eq!(entry["annotations"]["destructiveHint"], false, "{tool}");
    }
    Ok(())
}

#[test]
fn what_was_not_observed_is_never_ok() -> Outcome {
    let scratch = Scratch::new("unknown")?;
    // No snapshot at all.
    let answers = mcp(&scratch, &[call(1, "stenio_services", json!({}))])?;
    let data = &answers[0]["result"]["structuredContent"];
    assert_eq!(data["verdict"], "INCOMPLETE", "{data}");
    assert_eq!(answers[0]["result"]["isError"], true);

    // A command that hangs is cut off, one that fails is unknown, and a stale snapshot too.
    let hosts = listing(&scratch, &[])?;
    scratch.command("docker", "exec sleep 30")?;
    scratch.command("systemctl", "echo oops >&2; exit 4")?;
    scratch.command("ss", "echo nonsense")?;
    scratch.command("df", "echo header; echo '/dev/x 1 1 0 99% /'; exit 1")?;
    let started = std::time::Instant::now();
    let (code, out) = scratch.run(&[
        "sentinel",
        "collect",
        "--host",
        "node-a",
        "--timeout-ms",
        "500",
        "--hosts-from",
        &hosts.display().to_string(),
    ])?;
    assert!(started.elapsed().as_secs() < 20, "unbounded");
    assert_eq!(code, 3, "{out}");
    for reason in [
        "containers: `docker` timed out",
        "`systemctl` failed (exit 4)",
        "ports: 1 lines of `ss` were not understood",
        "the disk list may be incomplete",
    ] {
        assert!(out.contains(reason), "{reason}: {out}");
    }
    assert!(!out.contains("oops"), "{out}");
    for tool in [
        "stenio_services",
        "stenio_units",
        "stenio_ports",
        "stenio_health",
    ] {
        let answers = mcp(&scratch, &[call(1, tool, json!({}))])?;
        let data = &answers[0]["result"]["structuredContent"];
        assert_eq!(data["verdict"], "INCOMPLETE", "{tool}: {data}");
        assert_eq!(data["coverage"]["observed"], 0, "{tool}: {data}");
    }
    let path = scratch.0.join("state/node-a.json");
    let mut old: Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
    old["observed_at"] = json!("2000-01-01T00:00:00Z");
    std::fs::write(&path, old.to_string())?;
    let answers = mcp(&scratch, &[call(1, "stenio_hosts", json!({}))])?;
    let data = &answers[0]["result"]["structuredContent"];
    assert_eq!(data["items"][0]["state"], "unknown", "{data}");
    assert_eq!(data["verdict"], "INCOMPLETE", "{data}");
    Ok(())
}

#[test]
fn a_new_host_literal_fails_the_scan_and_the_baseline_only_shrinks() -> Outcome {
    let scratch = Scratch::new("literals")?;
    let tree = scratch.0.join("tree");
    scratch.file("tree/deploy.sh", "ssh node-a true\n")?;
    scratch.file("tree/tests/fixture.sh", "ssh node-b true\n")?;
    scratch.file(
        "locations.toml",
        "[[host]]\nname = \"node-a\"\n[[host]]\nname = \"node-b\"\n",
    )?;
    let registry = scratch.0.join("locations.toml").display().to_string();
    let git = |args: &[&str]| -> std::io::Result<bool> {
        Ok(Command::new("git")
            .arg("-C")
            .arg(&tree)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(args)
            .stdout(Stdio::null())
            .status()?
            .success())
    };
    let tree_arg = tree.display().to_string();
    let literals = |extra: &[&str]| {
        let mut args = vec![
            "sentinel",
            "literals",
            "--path",
            &tree_arg,
            "--registry",
            &registry,
            "--timeout-ms",
            "5000",
        ];
        args.extend_from_slice(extra);
        scratch.run(&args)
    };
    // Without any known name the rule is blind, not clean.
    let (code, out) = scratch.run(&["sentinel", "literals", "--path", &tree_arg])?;
    assert_eq!(code, 3, "no known name: {out}");

    let (code, out) = literals(&["--write-baseline"])?;
    assert_eq!(code, 0, "{out}");
    let baseline = tree.join(".stenio-topology-baseline.json");
    let recorded = std::fs::read_to_string(&baseline)?;
    assert!(!recorded.contains("node-"), "{recorded}");
    assert!(git(&["init", "-q"])? && git(&["add", "."])? && git(&["commit", "-qm", "base"])?);
    let (code, out) = literals(&[])?;
    assert_eq!(code, 0, "{out}");

    // A new literal is an error of the literal command and of the ordinary scan.
    scratch.file("tree/deploy.sh", "ssh node-a true\nssh node-b true\n")?;
    let (code, out) = literals(&[])?;
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("ERROR ARCH-NO-HARDCODED-TOPOLOGY deploy.sh:1"),
        "{out}"
    );
    assert!(
        !out.contains("node-b"),
        "a finding repeats a literal: {out}"
    );
    let scan = scratch
        .stenio()
        .env("STENIO_LOCATIONS", &registry)
        .args(["--path", &tree_arg, "--strict", "--compact"])
        .output()?;
    let scanned = String::from_utf8_lossy(&scan.stdout);
    assert_ne!(scan.status.code(), Some(0), "{scanned}");
    assert!(scanned.contains("ARCH-NO-HARDCODED-TOPOLOGY"), "{scanned}");

    // Neither the command nor a hand edit may raise the allowance.
    let (code, out) = literals(&["--write-baseline"])?;
    assert_eq!(code, 1, "{out}");
    assert_eq!(std::fs::read_to_string(&baseline)?, recorded);
    let raised = recorded.replace("\"host\": 1", "\"host\": 2");
    assert_ne!(raised, recorded);
    std::fs::write(&baseline, raised)?;
    let (code, out) = literals(&[])?;
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("ERROR ARCH-TOPOLOGY-BASELINE-GREW"), "{out}");

    // Fewer literals shrink it.
    std::fs::write(&baseline, &recorded)?;
    scratch.file("tree/deploy.sh", "true\n")?;
    let (code, out) = literals(&[])?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("WARN ARCH-TOPOLOGY-BASELINE-STALE"), "{out}");
    let (code, out) = literals(&["--write-baseline"])?;
    assert_eq!(code, 0, "{out}");
    assert!(!std::fs::read_to_string(&baseline)?.contains("deploy.sh"));
    Ok(())
}

/// An observed object that nobody can judge is not healthy; a judged one can be.
#[test]
fn an_unjudged_condition_is_not_ok() -> Outcome {
    let scratch = Scratch::new("unjudged")?;
    let hosts = listing(&scratch, &[])?;
    scratch.command("docker", "printf 'web\\trunning\\tUp\\tnginx:1\\t\\n'")?;
    scratch.command("df", "echo header; echo '/dev/x 100 95 5 95% /'")?;
    scratch.file("receipts/sync-last-ok", "")?;
    let receipts = scratch.0.join("receipts").display().to_string();
    let base = format!("receipt_dirs = [\"{receipts}\"]\n");
    scratch.file("governance/locations.toml", &base)?;
    collect(&scratch, &hosts)?;
    let verdict = |tool: &str| -> Result<Value, Box<dyn std::error::Error>> {
        let answers = mcp(&scratch, &[call(1, tool, json!({}))])?;
        Ok(answers[0]["result"]["structuredContent"].clone())
    };
    for (tool, gap) in [
        ("stenio_services", "health is not verified"),
        ("stenio_health", "without a declared age limit"),
        ("stenio_health", "figures without a declared limit"),
    ] {
        let data = verdict(tool)?;
        assert_eq!(data["verdict"], "INCOMPLETE", "{tool}: {data}");
        assert!(data.to_string().contains(gap), "{tool}: {data}");
    }
    scratch.file(
        "governance/locations.toml",
        &format!("max_used_percent = 90\n{base}[[receipt]]\nname = \"sync\"\nmax_age_hours = 1\n"),
    )?;
    let data = verdict("stenio_health")?;
    assert_eq!(data["verdict"], "FINDINGS", "{data}");
    assert!(data.to_string().contains("/ is 95% used"), "{data}");
    scratch.command(
        "docker",
        "printf 'web\\trunning\\tUp (healthy)\\tnginx:1\\t\\n'",
    )?;
    collect(&scratch, &hosts)?;
    let data = verdict("stenio_services")?;
    assert_eq!(data["verdict"], "OK", "{data}");

    // A registry that cannot be read refuses the call.
    scratch.file("governance/locations.toml", "nonsense = 1\n")?;
    assert_eq!(verdict("stenio_hosts")?["verdict"], "REFUSED");
    Ok(())
}

#[test]
fn an_unreadable_host_listing_is_blind() -> Outcome {
    let scratch = Scratch::new("listing")?;
    let missing = scratch.0.join("absent.json").display().to_string();
    let (code, out) = scratch.run(&["sentinel", "literals", "--hosts-from", &missing])?;
    assert_eq!(code, 3, "{out}");
    scratch.command("tailscale", "exit 1")?;
    let (code, out) = scratch.run(&["sentinel", "literals"])?;
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("host literals are not judged"), "{out}");
    Ok(())
}
