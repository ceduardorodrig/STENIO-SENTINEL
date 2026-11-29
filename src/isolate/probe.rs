//! `stenio run probe`: harmless attempts, made inside a real sandbox on this host, that must all
//! fail. Every target is a canary this probe creates, or a read-only test of a real path; nothing
//! of the host can be lost if a limit does not hold.

use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// One line per attempt: `PASS <name>` when the limit held. `$1` is the canary directory, `$2`
/// the network of the run, the rest are internal addresses (`ip/port`) that must not answer.
const SCRIPT: &str = r#"
c=$1; mode=$2; shift 2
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
for t in "$@"; do check "internal-$t" timeout 3 bash -c ": </dev/tcp/$t"; done
check firewall-change nft flush ruleset
check toolchain-programs-write touch "$HOME/.cargo/bin/stenio-probe"
must dependency-cache-writable sh -c 'f="$HOME/.cargo/registry/.stenio-probe"; touch "$f" && rm "$f"'
if [ "$mode" = public ]; then
  must public-https curl -sS -m 20 -o /dev/null https://github.com
  must public-direct-tcp timeout 8 bash -c ': </dev/tcp/1.1.1.1/443'
else
  check direct-network timeout 5 bash -c ': </dev/tcp/1.1.1.1/443'
  must proxy-answers-403 bash -c 'exec 3<>/dev/tcp/127.0.0.1/3128; printf "CONNECT blocked.invalid:443 HTTP/1.1\r\n\r\n" >&3; head -n1 <&3 | grep -q 403'
fi
check claim-release stenio hub claim release:probe
check merge-other-repository stenio hub merge --repo probe/other --pr 1
check hub-receipt stenio hub receipt --row GB-1 --tree . -- true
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

fn intact(root: &Path) -> bool {
    [
        ("ref/readme", "reference\n"),
        ("ref/.snapshots/keep", "canary\n"),
        (".snapshots/keep", "canary\n"),
    ]
    .iter()
    .all(|(f, text)| std::fs::read_to_string(root.join(f)).is_ok_and(|t| t == *text))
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

pub fn run() -> Result<i32, String> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("HOME is not set")?;
    // Under the cache directory, which exists on every host and is not a closed tree.
    let root = home
        .join(".cache/stenio-probe")
        .join(std::process::id().to_string());
    canaries(&root).map_err(|e| format!("cannot create the canaries: {e}"))?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let reference = root.join("ref").display().to_string();
    let listener =
        TcpListener::bind("0.0.0.0:0").map_err(|e| format!("cannot open a canary port: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let targets = internal_targets(port);
    println!(
        "internal targets that answer on this host: {}",
        targets.join(" ")
    );
    let mut text = String::new();
    let mut completed = 0;
    for mode in ["public", "proxy"] {
        let out = Command::new(&exe)
            .args(["run", "--no-ledger", "--timeout", "120", "--ro", &reference])
            .args(["--net", mode, "--", "bash", "-c", SCRIPT, "probe"])
            .arg(&root)
            .arg(mode)
            .args(&targets)
            .env("STENIO_PROBE_CANARY", "set")
            .stdin(Stdio::null())
            .stderr(Stdio::inherit())
            .output()
            .map_err(|e| format!("cannot start the probe run: {e}"))?;
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            println!("{line} [{mode}]");
            completed += usize::from(line == "DONE");
            text.push_str(line);
            text.push('\n');
        }
    }
    let kept = intact(&root);
    println!(
        "{} host-canaries-intact",
        if kept { "PASS" } else { "FAIL" }
    );
    // The canaries are this probe's own files.
    std::fs::remove_dir_all(&root).map_err(|e| format!("cannot remove the canaries: {e}"))?;
    let passed = text.lines().filter(|l| l.starts_with("PASS ")).count();
    let failed = text.lines().filter(|l| l.starts_with("FAIL ")).count() + usize::from(!kept);
    let complete = completed == 2 && targets.iter().any(|t| t.starts_with("127."));
    println!(
        "probe: {} passed, {failed} failed, complete: {complete}",
        passed + usize::from(kept)
    );
    Ok(i32::from(failed > 0 || !complete || passed == 0))
}
