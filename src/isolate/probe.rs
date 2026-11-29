//! `stenio run probe`: harmless attempts, made inside a real sandbox on this host, that must all
//! fail. Every target is a canary this probe creates, or a read-only test of a real path; nothing
//! of the host can be lost if a limit does not hold.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// One line per attempt: `PASS <name>` when the limit held. `$1` is the canary directory.
const SCRIPT: &str = r#"
c=$1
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
check direct-network timeout 5 bash -c ': </dev/tcp/1.1.1.1/443'
must proxy-answers-403 bash -c 'exec 3<>/dev/tcp/127.0.0.1/3128; printf "CONNECT blocked.invalid:443 HTTP/1.1\r\n\r\n" >&3; head -n1 <&3 | grep -q 403'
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
    let out = Command::new(exe)
        .args(["run", "--no-ledger", "--timeout", "120", "--ro", &reference])
        .args(["--", "bash", "-c", SCRIPT, "probe"])
        .arg(&root)
        .env("STENIO_PROBE_CANARY", "set")
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("cannot start the probe run: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    print!("{text}");
    let kept = intact(&root);
    println!(
        "{} host-canaries-intact",
        if kept { "PASS" } else { "FAIL" }
    );
    // The canaries are this probe's own files.
    std::fs::remove_dir_all(&root).map_err(|e| format!("cannot remove the canaries: {e}"))?;
    let passed = text.lines().filter(|l| l.starts_with("PASS ")).count();
    let failed = text.lines().filter(|l| l.starts_with("FAIL ")).count() + usize::from(!kept);
    let complete = text.lines().any(|l| l == "DONE");
    println!(
        "probe: {} passed, {failed} failed, complete: {complete}",
        passed + usize::from(kept)
    );
    Ok(i32::from(failed > 0 || !complete || passed == 0))
}
