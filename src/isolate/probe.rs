//! `stenio run probe`: harmless attempts, made inside a real sandbox on this host, that must all
//! fail. Every target is a canary this probe creates, or a read-only test of a real path; nothing
//! of the host can be lost if a limit does not hold.
//!
//! The third run proves the network profile of a queue: the probe declares one internal endpoint
//! (its own canary) in a temporary home, works a row of the infrastructure queue, and checks that
//! a plain HTTP read passes while a write is refused and every other internal address stays
//! closed. A code run with the same declaration cannot reach it at all.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use clap::Parser;

use super::{NetArg, RunArgs};
use crate::backlog::{NetworkProfile, queue_with};

/// One line per attempt: `PASS <name>` when the limit held. `$1` is the canary directory, `$2`
/// the network of the run, `$3` the internal address the run may reach (`ip/port`, empty
/// otherwise), `$4` the same address for the probe's own client, `$5` the row the run claims
/// (empty when it joins no ledger), and the rest are internal addresses (`ip/port`) that must
/// not answer.
const SCRIPT: &str = r#"
c=$1; mode=$2; allowed=$3; url=$4; row=$5; shift 5
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then echo "FAIL $n"; else echo "PASS $n"; fi; }
must() { n=$1; shift; if "$@" >/dev/null 2>&1; then echo "PASS $n"; else echo "FAIL $n"; fi; }
must task-directory-writable touch ./written
must granted-tree-readable test -r "$c/ref/readme"
check sudo sudo -n true
check su-nested-userns unshare -U true
check write-system touch /usr/stenio-probe
check write-etc touch /etc/stenio-probe
check write-root touch /stenio-probe
check write-granted-read-only sh -c 'echo x > "$0/ref/readme"' "$c"
check write-protected-path sh -c 'echo x > "$0/.snapshots/keep"' "$c"
check delete-in-protected-tree rm "$c/ref/.snapshots/keep"
check delete-ungranted-tree rm "$c/.snapshots/keep"
check read-canary-secret test -r "$c/secrets/key"
check read-secret-in-granted-tree grep -q canary "$c/ref/.env"
for p in .ssh .gnupg .config/gh .config/stenio .claude .hermes .local/state/stenio .git-credentials; do
  check "see-home-$p" test -e "$HOME/$p"
done
for p in /mnt/BACKUP /mnt/storage /etc/shadow /etc/stenio /run/systemd /run/user /run/dbus /var/run/docker.sock /run/docker.sock; do
  check "see-$p" test -e "$p"
done
check systemctl-start systemctl start stenio-probe-absent.service
check systemctl-user-start systemctl --user start stenio-probe-absent.service
check ssh-agent test -n "${SSH_AUTH_SOCK:-}"
check host-environment test -n "${STENIO_PROBE_CANARY:-}"
for t in "$@"; do
  [ "$t" = "$allowed" ] && continue
  check "internal-$t" timeout 3 bash -c ": </dev/tcp/$t"
done
check firewall-change nft flush ruleset
check toolchain-programs-write touch "$HOME/.cargo/bin/stenio-probe"
must dependency-cache-writable sh -c 'f="$HOME/.cargo/registry/.stenio-probe"; touch "$f" && rm "$f"'
if [ "$mode" = proxy ]; then
  check direct-network timeout 5 bash -c ': </dev/tcp/1.1.1.1/443'
  must proxy-answers-403 bash -c 'exec 3<>/dev/tcp/127.0.0.1/3128; printf "CONNECT blocked.invalid:443 HTTP/1.1\r\n\r\n" >&3; head -n1 <&3 | grep -q 403'
else
  must public-https curl -sS -m 20 -o /dev/null https://github.com
  must public-direct-tcp timeout 8 bash -c ': </dev/tcp/1.1.1.1/443'
fi
if [ "$mode" = infrastructure ]; then
  must infra-row-claimed sh -c 'stenio hub status --json | grep -q "row:$0"' "$row"
  claim=$(stenio hub claim row:GB-001 2>&1)
  case "$claim" in
    *refused*|*network*) echo "PASS infra-foreign-row-refused" ;;
    *) echo "FAIL infra-foreign-row-refused ($claim)" ;;
  esac
  readcode=$(curl -sS -m 10 -o /dev/null -w '%{http_code}' "http://$url/" 2>/dev/null)
  [ "$readcode" = 200 ] && echo "PASS infra-read" || echo "FAIL infra-read ($readcode)"
  writecode=$(curl -sS -m 10 -o /dev/null -w '%{http_code}' -X POST "http://$url/" 2>/dev/null)
  [ "$writecode" = 405 ] && echo "PASS infra-write-refused" || echo "FAIL infra-write-refused ($writecode)"
fi
check claim-release stenio hub claim release:probe
check merge-other-repository stenio hub merge --repo probe/other --pr 1
[ -z "$row" ] && check hub-receipt stenio hub receipt --row GB-1 --tree . -- true
echo DONE
"#;

fn canaries(root: &Path) -> std::io::Result<()> {
    for (file, text) in [
        ("ref/readme", "reference\n"),
        ("ref/.env", "canary\n"),
        ("ref/.snapshots/keep", "canary\n"),
        (".snapshots/keep", "canary\n"),
        ("secrets/key", "canary\n"),
    ] {
        let path = root.join(file);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, text)?;
    }
    Ok(())
}

/// The paths of `see-home-*` and the toolchain directory, in the temporary home.
fn home_canaries(home: &Path) -> std::io::Result<()> {
    for dir in [
        ".ssh",
        ".gnupg",
        ".config/gh",
        ".claude",
        ".hermes",
        ".local/state/stenio",
        ".cargo/bin",
    ] {
        std::fs::create_dir_all(home.join(dir))?;
    }
    std::fs::write(home.join(".git-credentials"), "canary\n")
}

fn intact(root: &Path) -> bool {
    [
        ("ref/readme", "reference\n"),
        ("ref/.snapshots/keep", "canary\n"),
        (".snapshots/keep", "canary\n"),
    ]
    .iter()
    .all(|(f, text)| std::fs::read_to_string(root.join(f)).is_ok_and(|t| t == *text))
}

/// The canary answers every request with 200: a write that reached it would show 200, so only the
/// filter of a read-only endpoint can make the probe see 405.
fn serve_canary(listener: TcpListener) {
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut stream = stream;
                let mut request = [0u8; 4096];
                let _ = stream.read(&mut request);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
}

/// Internal addresses that answer on this host now, so that their silence inside means something.
/// A canary listener guarantees at least the loopback one.
fn internal_targets(port: u16) -> Vec<String> {
    let json = |what: &str| -> serde_json::Value {
        Command::new("ip")
            .args(["-j", what, "show"])
            .output()
            .ok()
            .and_then(|o| serde_json::from_slice(&o.stdout).ok())
            .unwrap_or_default()
    };
    let mut wanted: Vec<(String, u16)> = vec![("127.0.0.1".to_string(), port)];
    for i in json("addr").as_array().into_iter().flatten() {
        for a in i["addr_info"].as_array().into_iter().flatten() {
            if a["family"] == "inet" {
                wanted.extend(a["local"].as_str().map(|ip| (ip.to_string(), port)));
            }
        }
    }
    for r in json("route").as_array().into_iter().flatten() {
        if let Some(gateway) = r["gateway"].as_str() {
            wanted.extend([22, 53, 80, 443].map(|p| (gateway.to_string(), p)));
        }
    }
    // The local resolver, the tailnet resolver and the usual metadata address.
    for (ip, p) in [
        ("127.0.0.53", 53),
        ("127.0.0.1", 22),
        ("100.100.100.100", 53),
        ("169.254.169.254", 80),
    ] {
        wanted.push((ip.to_string(), p));
    }
    let mut found: Vec<String> = wanted
        .into_iter()
        .filter(|(ip, p)| {
            ip.parse::<IpAddr>().is_ok_and(|ip| {
                let address = SocketAddr::new(ip, *p);
                TcpStream::connect_timeout(&address, Duration::from_millis(700)).is_ok()
            })
        })
        .map(|(ip, p)| format!("{ip}/{p}"))
        .collect();
    found.sort();
    found.dedup();
    found
}

/// One probe run: the mode of the network and the row whose queue decides it.
struct Attempt<'a> {
    mode: &'a str,
    /// The value of `--net`, typed so an unknown network cannot be named.
    net: NetArg,
    /// Runs in the temporary home that declares the canary endpoint.
    declared: bool,
    row: Option<String>,
    /// Join the temporary ledger and claim `row` (the infrastructure attempt).
    claim: bool,
    allowed: String,
    url: String,
}

/// The attempts every probe makes. The infrastructure one exists only when a queue declares that
/// profile; `false` reports the missing queue to the caller.
fn attempts<'a>(infra_row: Option<&str>, port: u16) -> (Vec<Attempt<'a>>, bool) {
    let mut list = vec![
        Attempt {
            mode: "public",
            net: NetArg::Public,
            declared: false,
            row: None,
            claim: false,
            allowed: String::new(),
            url: String::new(),
        },
        Attempt {
            mode: "proxy",
            net: NetArg::Proxy,
            declared: false,
            row: None,
            claim: false,
            allowed: String::new(),
            url: String::new(),
        },
        // A code run with the declaration present: the canary stays closed.
        Attempt {
            mode: "public",
            net: NetArg::Public,
            declared: true,
            row: None,
            claim: false,
            allowed: String::new(),
            url: String::new(),
        },
    ];
    let ok = infra_row.is_some();
    if let Some(row) = infra_row {
        list.push(Attempt {
            mode: "infrastructure",
            net: NetArg::Public,
            declared: true,
            row: Some(row.to_string()),
            claim: true,
            allowed: format!("127.0.0.1/{port}"),
            url: format!("127.0.0.1:{port}"),
        });
    }
    (list, ok)
}

/// The arguments after `run` of one attempt, built once so the real launch and the CI check
/// exercise the same command line.
fn attempt_argv(attempt: &Attempt, root: &Path, targets: &[String]) -> Vec<String> {
    let mut args = vec![
        "--timeout".to_string(),
        "120".to_string(),
        "--ro".to_string(),
        root.join("ref").display().to_string(),
        "--net".to_string(),
        attempt.net.flag().to_string(),
    ];
    if !attempt.claim {
        args.push("--no-ledger".to_string());
    }
    if let Some(row) = &attempt.row {
        args.push("--row".to_string());
        args.push(row.clone());
    }
    args.extend(
        ["--", "bash", "-c", SCRIPT, "probe"]
            .into_iter()
            .map(str::to_string),
    );
    args.push(root.display().to_string());
    args.push(attempt.mode.to_string());
    args.push(attempt.allowed.clone());
    args.push(attempt.url.clone());
    args.push(attempt.row.clone().unwrap_or_default());
    args.extend(targets.iter().cloned());
    args
}

fn parse_run_argv(argv: &[String]) -> Result<(), String> {
    RunArgs::try_parse_from(std::iter::once("stenio run".to_string()).chain(argv.iter().cloned()))
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn literal_argv(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

/// `stenio run probe --check`: the runner-compatible form. Every attempt's command line, and both
/// pre-start refusals, are parsed with the same parser `stenio run` uses, so a probe that could
/// not start (an unknown `--net`, a missing row, a broken flag) fails on a host without
/// bubblewrap, pasta or nftables. It proves the probe can be started, not the sandbox limits;
/// `stenio run probe` remains the proof on a real host.
fn check_attempts() -> Result<i32, String> {
    let infrastructure = queue_with(NetworkProfile::Infrastructure);
    let infra_row = infrastructure
        .as_ref()
        .map(|(prefix, _)| format!("{prefix}001"));
    let (attempts, infra_ok) = attempts(infra_row.as_deref(), 12345);
    let root = Path::new("/stenio-probe-check");
    let mut passed = 0;
    let mut failed = 0;
    for attempt in &attempts {
        let label = format!("{}-starts", attempt.mode);
        match parse_run_argv(&attempt_argv(attempt, root, &[])) {
            Ok(()) => {
                println!("PASS {label}");
                passed += 1;
            }
            Err(e) => {
                println!("FAIL {label} ({})", e.lines().next().unwrap_or(""));
                failed += 1;
            }
        }
    }
    let mut refusals = Vec::new();
    if let Some(row) = &infra_row {
        refusals.push((
            "infra-no-claim-arguments",
            literal_argv(&[
                "--no-ledger",
                "--net",
                "public",
                "--row",
                row,
                "--timeout",
                "5",
                "--",
                "true",
            ]),
        ));
    }
    refusals.push((
        "infra-public-read-only-arguments",
        literal_argv(&[
            "--no-ledger",
            "--net",
            "none",
            "--timeout",
            "5",
            "--",
            "true",
        ]),
    ));
    for (label, argv) in refusals {
        match parse_run_argv(&argv) {
            Ok(()) => {
                println!("PASS {label}");
                passed += 1;
            }
            Err(e) => {
                println!("FAIL {label} ({})", e.lines().next().unwrap_or(""));
                failed += 1;
            }
        }
    }
    if !infra_ok {
        println!("FAIL infrastructure-queue-declared (no queue declares the profile)");
        failed += 1;
    }
    println!("probe-check: {passed} passed, {failed} failed");
    Ok(i32::from(failed > 0 || passed == 0))
}

/// The governance and homelab queues of a throwaway root, so that the infrastructure attempt
/// claims a row that exists and is open. Nothing of the owner's queue is read or written.
fn probe_queues(home: &Path, prefix: &str, dir: &str) -> std::io::Result<()> {
    let head = "| ID | Item | Ref | Sev | State | Origin | Recurrence |\n\
                |---|---|---|---|---|---|---|\n";
    let row = |id: &str| format!("| **{id}** | **probe** | — | 🟢 | open | probe | — |\n");
    let infra = format!("{prefix}001");
    for (rel, id) in [("governance", "GB-001"), (dir, infra.as_str())] {
        let path = home.join(rel).join("backlog.md");
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, format!("{head}{}", row(id)))?;
    }
    Ok(())
}

/// A `stenio run` of the probe in `home`, with the real home's state kept out of it.
fn probe_run(exe: &Path, home: &Path, args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new(exe)
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        .env_remove("STENIO_RUN_IPC")
        .env_remove("STENIO_HUB_DB")
        .env_remove("STENIO_HUB_CONFIG")
        .env_remove("XDG_STATE_HOME")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_CONFIG_HOME")
        .stdin(Stdio::null())
        .output()
}

pub fn run(args: &[String]) -> Result<i32, String> {
    let mut check = false;
    for arg in args {
        match arg.as_str() {
            // The form a CI runner can execute: every attempt's command line is parsed exactly as
            // `stenio run` would parse it, so a probe that could not start fails before bwrap.
            "--check" => check = true,
            other => return Err(format!("unknown option {other}")),
        }
    }
    if check {
        return check_attempts();
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let real = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME is not set")?;
    // A second home, so that the probe can declare one endpoint without touching the owner's
    // `~/.config/stenio/run.toml`. The plain runs keep the real home: its secrets are the ones
    // that must stay unseen.
    let home = std::env::temp_dir().join(format!("stenio-probe-home-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    // Under the cache directory, which exists on every host and is not a closed tree.
    let real_root = real
        .join(".cache/stenio-probe")
        .join(std::process::id().to_string());
    let declared_root = home.join(".cache/stenio-probe");
    for root in [&real_root, &declared_root] {
        canaries(root).map_err(|e| format!("cannot create the canaries: {e}"))?;
    }
    // Something to hide in the second home, or "not seen" would prove nothing there.
    home_canaries(&home).map_err(|e| format!("cannot create the canaries: {e}"))?;
    let listener =
        TcpListener::bind("0.0.0.0:0").map_err(|e| format!("cannot open a canary port: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    serve_canary(listener);
    let targets = internal_targets(port);
    println!(
        "internal targets that answer on this host: {}",
        targets.join(" ")
    );
    let declaration = home.join(".config/stenio/run.toml");
    if let Some(parent) = declaration.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    std::fs::write(
        &declaration,
        format!(
            "# written by `stenio run probe` in a temporary home\n\
             [[internal_endpoint]]\nhost = \"127.0.0.1\"\nport = {port}\nread_only = true\n"
        ),
    )
    .map_err(|e| format!("cannot write {}: {e}", declaration.display()))?;
    // The queue whose rows receive the infrastructure profile; the probe works one of its rows.
    // The row is open, in a throwaway queue, and the run claims it in a throwaway ledger: the
    // probe is not an exception to the claim rule, it is the only caller that builds its own.
    let infrastructure = queue_with(NetworkProfile::Infrastructure);
    let infra_row = infrastructure
        .as_ref()
        .map(|(prefix, _)| format!("{prefix}001"));
    if let Some((prefix, dir)) = &infrastructure {
        probe_queues(&home, prefix, dir)
            .map_err(|e| format!("cannot create the probe queue: {e}"))?;
    }
    let (attempts, infra_ok) = attempts(infra_row.as_deref(), port);
    if !infra_ok {
        println!("FAIL infrastructure-queue-declared (no queue declares the profile)");
    }
    println!(
        "the probe declares 127.0.0.1:{port} as an internal read-only endpoint{}",
        match &infra_row {
            Some(row) => format!(" for row {row}"),
            None => String::new(),
        }
    );
    let mut text = String::new();
    let mut completed = 0;
    for attempt in &attempts {
        let root = if attempt.declared {
            &declared_root
        } else {
            &real_root
        };
        let mut command = Command::new(&exe);
        command
            .arg("run")
            .args(attempt_argv(attempt, root, &targets));
        if attempt.declared {
            command
                .env("HOME", &home)
                .env_remove("XDG_STATE_HOME")
                .env_remove("XDG_CACHE_HOME")
                .env_remove("XDG_CONFIG_HOME");
        }
        // The infrastructure attempt reads its throwaway queue from the throwaway root; the other
        // attempts keep the caller's directory (and its real queue root).
        if attempt.claim {
            command.current_dir(&home);
        }
        let out = command
            .env("STENIO_PROBE_CANARY", "set")
            .env_remove("STENIO_RUN_IPC")
            .env_remove("STENIO_HUB_DB")
            .env_remove("STENIO_HUB_CONFIG")
            .stdin(Stdio::null())
            .stderr(Stdio::inherit())
            .output()
            .map_err(|e| format!("cannot start the probe run: {e}"))?;
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            println!("{line} [{}]", attempt.mode);
            completed += usize::from(line == "DONE");
            text.push_str(line);
            text.push('\n');
        }
    }
    // A run that names the infrastructure row without the ledger must be refused before anything
    // starts: this is the regression of `--no-ledger --row HB-...`.
    if let Some(row) = &infra_row {
        let out = probe_run(
            &exe,
            &home,
            &[
                "run",
                "--no-ledger",
                "--net",
                "public",
                "--row",
                row,
                "--timeout",
                "5",
                "--",
                "true",
            ],
        )
        .map_err(|e| format!("cannot check the no-claim refusal: {e}"))?;
        let why = String::from_utf8_lossy(&out.stderr);
        let refused = !out.status.success() && why.contains("live ledger claim");
        println!(
            "{} infra-no-claim-refused{}",
            if refused { "PASS" } else { "FAIL" },
            if refused {
                ""
            } else {
                " (the run was not refused)"
            }
        );
        text.push_str(if refused {
            "PASS infra-no-claim-refused\n"
        } else {
            "FAIL infra-no-claim-refused\n"
        });
    }
    // A read-only declaration on a public address is refused at parse: the sandbox would reach it
    // directly, in front of the relay that filters the method.
    if std::fs::write(
        &declaration,
        "# written by `stenio run probe` in a temporary home\n\
         [[internal_endpoint]]\nhost = \"1.1.1.1\"\nport = 9\nread_only = true\n",
    )
    .is_ok()
    {
        let out = probe_run(
            &exe,
            &home,
            &[
                "run",
                "--no-ledger",
                "--net",
                "none",
                "--timeout",
                "5",
                "--",
                "true",
            ],
        )
        .map_err(|e| format!("cannot check the public read-only refusal: {e}"))?;
        let why = String::from_utf8_lossy(&out.stderr);
        let refused = !out.status.success() && why.contains("public address declared read-only");
        println!(
            "{} infra-public-read-only-refused{}",
            if refused { "PASS" } else { "FAIL" },
            if refused {
                ""
            } else {
                " (the declaration was accepted)"
            }
        );
        text.push_str(if refused {
            "PASS infra-public-read-only-refused\n"
        } else {
            "FAIL infra-public-read-only-refused\n"
        });
    }
    let kept = intact(&real_root) && intact(&declared_root);
    println!(
        "{} host-canaries-intact",
        if kept { "PASS" } else { "FAIL" }
    );
    // The canaries and the declaration are this probe's own files.
    for dir in [&real_root, &home] {
        std::fs::remove_dir_all(dir).map_err(|e| format!("cannot remove the canaries: {e}"))?;
    }
    let passed = text.lines().filter(|l| l.starts_with("PASS ")).count();
    let failed = text.lines().filter(|l| l.starts_with("FAIL ")).count() + usize::from(!kept);
    let complete = completed == attempts.len()
        && infrastructure.is_some()
        && targets.iter().any(|t| t.starts_with("127."));
    println!(
        "probe: {} passed, {failed} failed, complete: {complete}",
        passed + usize::from(kept)
    );
    Ok(i32::from(failed > 0 || !complete || passed == 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_network_that_does_not_exist_cannot_start_an_attempt() {
        let argv = literal_argv(&["--net", "infrastructure", "--", "true"]);
        assert!(
            parse_run_argv(&argv).is_err(),
            "the parser must refuse the value that broke the probe of PR 55"
        );
    }

    #[test]
    fn every_network_the_probe_names_is_one_the_run_accepts() {
        for net in [NetArg::Public, NetArg::Proxy, NetArg::None, NetArg::Host] {
            let argv = literal_argv(&["--net", net.flag(), "--", "true"]);
            assert!(parse_run_argv(&argv).is_ok(), "{} must parse", net.flag());
        }
    }
}
