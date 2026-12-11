//! The served ledger, driven through the built binary: a server on a loopback port and clients
//! that reach it with their own tokens.

use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

type Fallible = Result<(), Box<dyn std::error::Error>>;
type Made<T> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    root: PathBuf,
    server: Option<Child>,
    address: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop();
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn bin(root: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_stenio"));
    c.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.join("home"))
        .env("STENIO_HUB_CONFIG", root.join("hub.toml"))
        .current_dir(root.join("vault"));
    c
}

fn finish(mut c: Command) -> Made<(i32, Value)> {
    let out = c.arg("--json").output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let value = serde_json::from_str(text.trim()).unwrap_or_else(|_| json!(text.trim()));
    Ok((out.status.code().unwrap_or(-1), value))
}

impl Fixture {
    fn new(label: &str) -> Made<Self> {
        Self::with_server_path(label, None)
    }

    /// A ledger host with no `gh` on its PATH, as the owner's server has none.
    fn without_gh(label: &str) -> Made<Self> {
        let root =
            std::env::temp_dir().join(format!("stenio-remote-{}-{label}", std::process::id()));
        Self::with_server_path(label, Some(root.join("server-path")))
    }

    fn with_server_path(label: &str, server_path: Option<PathBuf>) -> Made<Self> {
        let root =
            std::env::temp_dir().join(format!("stenio-remote-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let gov = root.join("vault/governance");
        fs::create_dir_all(&gov)?;
        fs::create_dir_all(root.join("home"))?;
        if let Some(path) = &server_path {
            fs::create_dir_all(path)?;
        }
        fs::write(
            gov.join("backlog.md"),
            "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
             |---|---|---|---|---|---|---|\n\
             | **GB-001** | one | [`a.md`](a.md) | low | open | a | none |\n",
        )?;
        let defaults = include_str!("../src/hub/defaults.toml");
        let head = defaults
            .split("[[quota.source]]")
            .next()
            .unwrap_or(defaults);
        fs::write(root.join("hub.toml"), head)?;
        // The fixture owns its trust root, so a machine whose `/etc/stenio/owner-signers.toml`
        // enforces owner grants does not decide whether this suite passes (GB-623).
        let trust = root.join("owner-signers.toml");
        fs::write(&trust, "enforce = false\n")?;
        let mut clients = String::new();
        for (name, role) in [("alpha", "worker"), ("beta", "worker"), ("boss", "owner")] {
            let mut c = bin(&root);
            c.args(["hub", "token", "--client", name, "--out"])
                .arg(root.join(format!("{name}.token")));
            let (code, out) = finish(c)?;
            assert_eq!(code, 0, "{out}");
            clients.push_str(out["entry"].as_str().ok_or("no entry")?);
            clients.push_str(&format!("role = \"{role}\"\n"));
            if name == "beta" {
                clients.push_str("accounts = [\"beta\"]\n");
            }
        }
        fs::write(root.join("clients.toml"), clients)?;
        let mut serve = bin(&root);
        if let Some(path) = &server_path {
            serve.env("PATH", path);
        }
        serve
            .env("STENIO_HUB_DB", root.join("state/hub.db"))
            .args(["hub", "serve", "--port", "0", "--clients"])
            .arg(root.join("clients.toml"))
            .arg("--signers")
            .arg(&trust)
            .stderr(Stdio::piped());
        let mut child = serve.spawn()?;
        let mut line = String::new();
        BufReader::new(child.stderr.take().ok_or("no stderr")?).read_line(&mut line)?;
        let address = line
            .split("listening on ")
            .nth(1)
            .and_then(|rest| rest.split(',').next())
            .ok_or_else(|| format!("server did not start: {line}"))?
            .to_string();
        Ok(Fixture {
            root,
            server: Some(child),
            address,
        })
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.server.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// A command of the client `name`.
    fn client(&self, name: &str) -> Command {
        let mut c = bin(&self.root);
        c.env("STENIO_HUB_URL", format!("http://{}", self.address))
            .env(
                "STENIO_HUB_TOKEN_FILE",
                self.root.join(format!("{name}.token")),
            );
        c
    }

    fn hub(&self, name: &str, args: &[&str]) -> Made<(i32, Value)> {
        let mut c = self.client(name);
        c.arg("hub").args(args);
        finish(c)
    }

    fn ok(&self, name: &str, args: &[&str]) -> Made<Value> {
        let (code, value) = self.hub(name, args)?;
        assert_eq!(code, 0, "{name} {args:?} -> {value}");
        Ok(value)
    }

    fn refused(&self, name: &str, args: &[&str], why: &str) -> Made<()> {
        let (code, value) = self.hub(name, args)?;
        assert_eq!(
            (code, value["code"].as_str()),
            (1, Some(why)),
            "{name} {args:?} -> {value}"
        );
        Ok(())
    }

    fn join(&self, name: &str) -> Made<String> {
        let out = self.ok(
            name,
            &["join", "--harness", "claude-code", "--account", name],
        )?;
        Ok(out["worker"].as_str().ok_or("no worker")?.to_string())
    }

    /// The body of the answer to one operation sent by the client `name`, as it chose to
    /// fill it.
    fn op(&self, name: &str, body: &Value) -> Made<Value> {
        let token = fs::read_to_string(self.root.join(format!("{name}.token")))?;
        let body = body.to_string();
        let mut stream = TcpStream::connect(&self.address)?;
        write!(
            stream,
            "POST /v1/op HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: \
             application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.address,
            token.trim(),
            body.len()
        )?;
        let mut reply = String::new();
        stream.read_to_string(&mut reply)?;
        let sent = reply.split("\r\n\r\n").nth(1).ok_or("no body")?;
        Ok(serde_json::from_str(sent.trim())?)
    }

    /// The status line of a raw request.
    fn raw(&self, headers: &str) -> Made<String> {
        let mut stream = TcpStream::connect(&self.address)?;
        let body = r#"{"op":"hub_status","args":{}}"#;
        write!(
            stream,
            "POST /v1/op HTTP/1.1\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )?;
        let mut reply = String::new();
        stream.read_to_string(&mut reply)?;
        Ok(reply.lines().next().unwrap_or_default().to_string())
    }
}

#[test]
fn transport_admits_only_a_known_token_on_an_allowed_host() -> Fallible {
    let f = Fixture::new("transport")?;
    let token = fs::read_to_string(f.root.join("alpha.token"))?;
    let host = format!("Host: {}\r\n", f.address);
    let auth = format!("Authorization: Bearer {token}\r\n");
    assert!(f.raw(&format!("{host}{auth}"))?.contains("200"));
    assert!(f.raw(&host)?.contains("401"));
    assert!(
        f.raw(&format!(
            "{host}Authorization: Bearer {}\r\n",
            "0".repeat(64)
        ))?
        .contains("401")
    );
    assert!(
        f.raw(&format!("Host: evil.example\r\n{auth}"))?
            .contains("421")
    );
    assert!(
        f.raw(&format!("{host}{auth}Origin: https://evil.example\r\n"))?
            .contains("403")
    );
    Ok(())
}

#[test]
fn clients_share_claims_and_cannot_act_for_each_other() -> Fallible {
    let f = Fixture::new("claims")?;
    let a = f.join("alpha")?;
    let b = f.join("beta")?;
    let tree = format!("tree:{}", f.root.join("vault").display());
    let held = f.ok("alpha", &["claim", "--worker", &a, "row:GB-001", &tree])?;
    f.refused("beta", &["claim", "--worker", &b, "row:GB-001"], "held")?;
    // The same path on another machine is another tree.
    f.ok("beta", &["claim", "--worker", &b, &tree])?;
    let fence = held["fence"].to_string();
    f.refused("beta", &["beat", "--worker", &a], "wrong_client")?;
    f.ok(
        "alpha",
        &[
            "release",
            "--worker",
            &a,
            "--fence",
            &fence,
            "--resource",
            &tree,
        ],
    )?;
    let asked = f.ok("alpha", &["ask", "--worker", &a, "--text", "why?"])?;
    let id = asked["question"].to_string();
    f.refused(
        "alpha",
        &["answer", "--id", &id, "--text", "no"],
        "owner_only",
    )?;
    // The owner client records it. The terminal check happens on the workstation, before the
    // request, so this script talks to the server as the owner client that passed it.
    let answered = f.op(
        "boss",
        &json!({"op": "answer", "args": {"id": id.parse::<i64>()?, "text": "yes",
            "via": "cli"}}),
    )?;
    assert_eq!(answered["exit"], 0, "{answered}");
    let audit = f.ok("beta", &["audit"])?;
    assert_eq!(audit["ok"], json!(true), "{audit}");
    // Nothing was created on the clients.
    assert!(!f.root.join("home/.local/state/stenio/hub.db").exists());
    Ok(())
}

#[test]
fn queue_writes_honor_the_served_claim_and_stop_without_the_server() -> Fallible {
    let mut f = Fixture::new("queue")?;
    let a = f.join("alpha")?;
    let b = f.join("beta")?;
    let claim = f.ok("alpha", &["claim", "--worker", &a, "backlog:GB:write"])?;
    let add = |f: &Fixture, who: &str, worker: &str| -> Made<i32> {
        let mut c = f.client(who);
        c.args([
            "opportunity",
            "add",
            "--worker",
            worker,
            "--title",
            "remote guard",
            "--evidence",
            "test",
            "--desired",
            "refused",
            "--acceptance",
            "exit code",
            "--path",
        ])
        .arg(f.root.join("vault"));
        Ok(c.output()?.status.code().unwrap_or(-1))
    };
    let queue = f.root.join("vault/governance/backlog.md");
    let before = fs::read_to_string(&queue)?;
    assert_ne!(add(&f, "beta", &b)?, 0);
    assert_eq!(fs::read_to_string(&queue)?, before);
    let fence = claim["fence"].to_string();
    f.ok("alpha", &["release", "--worker", &a, "--fence", &fence])?;
    assert_eq!(add(&f, "beta", &b)?, 0);
    let written = fs::read_to_string(&queue)?;
    assert_ne!(written, before);
    // The short claim of the write is gone.
    f.ok("alpha", &["claim", "--worker", &a, "backlog:GB:write"])?;
    f.stop();
    let (code, out) = f.hub("alpha", &["claim", "--worker", &a, "row:GB-001"])?;
    assert_eq!(code, 3, "{out}");
    assert_eq!(add(&f, "beta", &b)?, 3);
    assert_eq!(fs::read_to_string(&queue)?, written);
    assert!(!f.root.join("home/.local/state/stenio/hub.db").exists());
    Ok(())
}

#[test]
fn a_bound_client_reports_only_its_own_accounts() -> Fallible {
    let f = Fixture::new("accounts")?;
    let put = |client: &str, account: &str| {
        f.hub(
            client,
            &[
                "quota",
                "put",
                "--account",
                account,
                "--window",
                "w",
                "--used",
                "1",
            ],
        )
    };
    f.refused(
        "beta",
        &[
            "quota",
            "put",
            "--account",
            "alpha",
            "--window",
            "w",
            "--used",
            "0",
        ],
        "wrong_client",
    )?;
    assert_eq!(put("beta", "beta")?.0, 0);
    // A client without a list reports any account, as before.
    assert_eq!(put("alpha", "beta")?.0, 0);
    Ok(())
}

#[test]
fn another_client_cannot_zero_the_reading_of_an_account() -> Fallible {
    let f = Fixture::new("zeroed")?;
    let joined = f.ok(
        "beta",
        &["join", "--harness", "claude-code", "--account", "beta"],
    )?;
    let beta = joined["worker"].as_str().ok_or("no worker")?.to_string();
    let put = |client: &str, used: &str| {
        f.ok(
            client,
            &[
                "quota",
                "put",
                "--account",
                "beta",
                "--window",
                "w",
                "--used",
                used,
            ],
        )
    };
    put("beta", "100")?;
    put("alpha", "0")?;
    f.refused("beta", &["claim", "--worker", &beta, "row:GB-001"], "quota")?;
    Ok(())
}

#[test]
fn a_client_speaks_only_for_its_own_workers_and_whole_receipts() -> Fallible {
    let f = Fixture::new("believed")?;
    let a = f.join("alpha")?;
    f.ok("alpha", &["claim", "--worker", &a, "release:x"])?;
    let held = |client: &str| -> Made<Value> {
        let asked = json!({"op": "publish_lease", "args": {"mine": [a.clone()]}});
        Ok(f.op(client, &asked)?["body"]["held"].clone())
    };
    assert_eq!(held("alpha")?, json!(true));
    assert_eq!(held("beta")?, json!(false));
    let thin = json!({"op": "receipt_put", "args": {"worker": a, "row": "GB-001",
        "payload": {"authoritative": true, "exit": 0}}});
    let said = f.op("alpha", &thin)?;
    assert_eq!(said["body"]["code"], json!("incomplete_receipt"), "{said}");
    Ok(())
}

#[test]
fn served_guard_protects_trees_and_binds_sub_agents() -> Fallible {
    let mut f = Fixture::new("tree")?;
    let join = |f: &Fixture, session: &str| -> Made<String> {
        let out = f.ok(
            "alpha",
            &[
                "join",
                "--harness",
                "claude-code",
                "--account",
                "alpha",
                "--session",
                session,
            ],
        )?;
        Ok(out["worker"].as_str().ok_or("no worker")?.to_string())
    };
    let hook = |f: &Fixture, args: &[&str], payload: &Value| -> Made<(i32, String)> {
        let mut c = f.client("alpha");
        c.arg("hub")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn()?;
        child
            .stdin
            .take()
            .ok_or("no stdin")?
            .write_all(payload.to_string().as_bytes())?;
        let out = child.wait_with_output()?;
        Ok((
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    };
    let main = join(&f, "s")?;
    let child = join(&f, "s")?;
    join(&f, "s-other")?;
    // The hook of each agent reports its own join.
    for (worker, agent) in [(&main, ""), (&child, "a1")] {
        let seen = json!({"session_id": "s", "agent_id": agent, "tool_name": "Bash",
            "tool_input": {"command": "stenio hub join --harness t"},
            "tool_response": {"stdout": format!("worker: {worker}")}});
        assert_eq!(hook(&f, &["beat", "--from-hook"], &seen)?.0, 0);
    }
    let tree = f.root.join("clone");
    fs::create_dir_all(&tree)?;
    let name = format!("tree:{}", tree.display());
    f.ok("alpha", &["claim", "--worker", &child, &name])?;
    let edit = |session: &str, agent: &str| {
        json!({"session_id": session, "agent_id": agent, "tool_name": "Edit",
            "tool_input": {"file_path": tree.join("a.rs").display().to_string()}})
    };
    assert_eq!(hook(&f, &["guard"], &edit("s", "a1"))?.0, 0);
    let (code, err) = hook(&f, &["guard"], &edit("s-other", ""))?;
    assert_eq!(code, 2, "{err}");
    assert!(err.contains(&child), "{err}");
    // The sub-agent holds it: neither the main thread nor a sibling edits there.
    assert_eq!(hook(&f, &["guard"], &edit("s", ""))?.0, 2);
    assert_eq!(hook(&f, &["guard"], &edit("s", "a2"))?.0, 2);
    // Without the server nothing is blocked.
    f.stop();
    assert_eq!(hook(&f, &["guard"], &edit("s-other", ""))?.0, 0);
    Ok(())
}

#[test]
fn any_client_may_reset_attempts_and_the_agent_path_is_capped() -> Fallible {
    let f = Fixture::new("attempts")?;
    // GB-751: the server decides by role. A worker client resets as an agent (recorded, capped
    // at two per row per day); the owner client goes through the grant rules.
    let args = ["reset-attempts", "--row", "GB-001", "--reason", "x"];
    f.ok("alpha", &args)?;
    f.ok("alpha", &args)?;
    f.refused("alpha", &args, "owner_only")?;
    f.ok("boss", &args)?;
    Ok(())
}

#[test]
fn an_owner_answer_from_a_script_is_refused_before_the_request() -> Fallible {
    let f = Fixture::new("answer-script")?;
    let worker = f.join("alpha")?;
    let asked = f.ok("alpha", &["ask", "--worker", &worker, "--text", "why?"])?;
    let id = asked["question"].to_string();
    f.refused(
        "boss",
        &["answer", "--id", &id, "--text", "yes"],
        "owner_only",
    )?;
    Ok(())
}

const APPROVED_HEAD: &str = "aaaabbbbccccddddeeeeffff0000111122223333";

fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// GB-510: one command on the owner's workstation reads the heads with its own `gh` and sends
/// only the recorded approval; the ledger host has no `gh` on its PATH. The same command inside
/// an agent session is refused even though it has an interactive terminal.
#[test]
fn one_workstation_command_approves_a_batch_without_gh_on_the_ledger_host() -> Fallible {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::without_gh("owner-approve")?;
    let fake = f.root.join("bin");
    fs::create_dir_all(&fake)?;
    let gh = fake.join("gh");
    fs::write(
        &gh,
        format!(
            "#!/bin/sh\npath=\"\"\nfor arg in \"$@\"; do path=\"$arg\"; done\n\
             case \"$path\" in\n  */files*) printf '%s\\n' '[{{\"filename\":\"README.md\"}}]' ;;\n\
               *) printf '%s\\n' '{{\"state\":\"open\",\"title\":\"test\",\"changed_files\":1,\
             \"additions\":1,\"deletions\":0,\"head\":{{\"sha\":\"{APPROVED_HEAD}\"}}}}' ;;\n\
             esac\n"
        ),
    )?;
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755))?;
    let run = |agent: bool| -> Made<(i32, String)> {
        let line = format!(
            "{} hub --json approve-merge --pr 'o/r#7' --pr 'o/r#8' --for 1h",
            shell_quote(env!("CARGO_BIN_EXE_stenio"))
        );
        let mut c = Command::new("script");
        c.args(["-qec", &line, "/dev/null"]);
        c.env_clear()
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    fake.display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env("HOME", f.root.join("home"))
            .env("STENIO_HUB_CONFIG", f.root.join("hub.toml"))
            .env("STENIO_HUB_URL", format!("http://{}", f.address))
            .env("STENIO_HUB_TOKEN_FILE", f.root.join("boss.token"));
        if agent {
            c.env("CLAUDE_CODE_SESSION_ID", "agent-session");
        }
        let mut child = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(stdin) = child.stdin.as_mut() {
            // The command may already have refused (an agent session) and closed its input.
            let _ = stdin.write_all(b"yes\n");
        }
        drop(child.stdin.take());
        let out = child.wait_with_output()?;
        Ok((
            out.status.code().unwrap_or(-1),
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        ))
    };
    let (code, text) = run(false)?;
    assert_eq!(code, 0, "{text}");
    let exported = f.ok("boss", &["export"])?;
    let events = exported.as_str().unwrap_or_default();
    assert!(events.contains(APPROVED_HEAD), "{events}");
    assert!(events.contains("\"merge_approval\""), "{events}");
    assert!(events.contains("\"via\":\"workstation\""), "{events}");
    let (code, text) = run(true)?;
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("owner_only"), "{text}");
    Ok(())
}

fn git(dir: &Path, args: &[&str]) -> Fallible {
    let out = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .output()?;
    assert!(out.status.success(), "git {args:?}");
    Ok(())
}

#[test]
fn a_client_of_the_served_ledger_records_and_checks_receipts() -> Fallible {
    let f = Fixture::new("receipt")?;
    let worker = f.join("alpha")?;
    let clone = f.root.join("clone");
    fs::create_dir_all(&clone)?;
    fs::write(clone.join("a.txt"), "one\n")?;
    git(&clone, &["init", "-q"])?;
    git(&clone, &["add", "-A"])?;
    git(&clone, &["commit", "-qm", "c"])?;
    let tree = clone.to_str().ok_or("path")?;
    let receipt = [
        "receipt", "--worker", &worker, "--row", "GB-001", "--tree", tree,
    ];
    let run = || -> Made<(i32, Value)> {
        // `--json` belongs before the command that follows `--`.
        let mut c = f.client("alpha");
        c.arg("hub").args(receipt).args(["--json", "--", "true"]);
        let out = c.output()?;
        Ok((
            out.status.code().unwrap_or(-1),
            serde_json::from_slice(&out.stdout)?,
        ))
    };
    let (code, no) = run()?;
    assert_eq!((code, no["code"].as_str()), (1, Some("not_holder")), "{no}");
    f.ok("alpha", &["claim", "--worker", &worker, "row:GB-001"])?;
    f.refused("alpha", &["closable", "--row", "GB-001"], "no_receipt")?;
    let (code, green) = run()?;
    assert_eq!(code, 0, "{green}");
    f.ok("alpha", &["closable", "--row", "GB-001"])?;
    fs::write(clone.join("a.txt"), "two\n")?;
    f.refused("alpha", &["closable", "--row", "GB-001"], "stale_receipt")?;
    let close = f
        .client("alpha")
        .args([
            "backlog",
            "close",
            "GB-001",
            "--note",
            "n",
            "--dry-run",
            "--path",
        ])
        .arg(f.root.join("vault"))
        .output()?;
    let why = String::from_utf8_lossy(&close.stderr).into_owned();
    assert!(
        !close.status.success() && why.contains("stale_receipt"),
        "{why}"
    );
    Ok(())
}

#[test]
fn a_beat_returns_within_its_timeout_while_stdin_stays_open() -> Fallible {
    let f = Fixture::new("beat")?;
    // A server that accepts the connection and never answers.
    let silent = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = silent.local_addr()?;
    let token = f.root.join("alpha.token");
    let remote = f.root.join("home/.config/stenio/hub-remote.toml");
    fs::create_dir_all(remote.parent().ok_or("no parent")?)?;
    fs::write(
        &remote,
        format!(
            "url = \"http://{address}\"\ntoken_file = \"{}\"\ntimeout_secs = 1\n",
            token.display()
        ),
    )?;
    let started = std::time::Instant::now();
    let mut child = bin(&f.root)
        .args(["hub", "beat", "--worker", "w-1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed().as_secs() > 15 {
            child.kill()?;
            return Err("beat did not return".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(3));
    Ok(())
}
