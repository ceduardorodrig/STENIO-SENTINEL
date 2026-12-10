//! GB-566: end-to-end tests and mutation proofs for `BACKUP-SRC-COVERAGE` and `stenio backups`.
//!
//! Uses a fake `ssh` binary on `PATH` and a temporary mirror directory so nothing touches the
//! network or any host filesystem.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

type Fallible = Result<(), Box<dyn std::error::Error>>;

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(label: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "stenio-gb566-{label}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("bin"))?;
        fs::create_dir_all(root.join("mirror"))?;
        Ok(Self { root })
    }

    fn write(&self, rel: &str, body: &str) -> std::io::Result<PathBuf> {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, body)?;
        Ok(path)
    }

    /// Installs a fake `ssh` that reads `<root>/fake-ssh/<host>.out` (or exits 255 if absent)
    /// and logs every invoked host to `<root>/ssh-calls`.
    fn install_fake_ssh(&self) -> std::io::Result<()> {
        let fake_dir = self.root.join("fake-ssh");
        fs::create_dir_all(&fake_dir)?;
        let calls = self.root.join("ssh-calls");
        let ssh = self.root.join("bin/ssh");
        let script = format!(
            "#!/bin/sh\n\
set -eu\n\
host=\"\"\n\
while [ $# -gt 0 ]; do\n\
  case \"$1\" in\n\
    -o) shift 2 ;;\n\
    -*) shift ;;\n\
    *) host=\"$1\"; break ;;\n\
  esac\n\
done\n\
printf '%s\\n' \"$host\" >> '{}'\n\
out='{}/'\"$host\".out\n\
if [ -f \"$out\" ]; then\n\
  cat \"$out\"\n\
  exit 0\n\
fi\n\
echo \"ssh: connect to host $host: Connection timed out\" >&2\n\
exit 255\n",
            calls.display(),
            fake_dir.display(),
        );
        fs::write(&ssh, script)?;
        fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755))?;
        Ok(())
    }

    fn set_host_output(&self, host: &str, body: &str) -> std::io::Result<()> {
        self.write(&format!("fake-ssh/{host}.out"), body)?;
        Ok(())
    }

    fn ssh_calls(&self) -> String {
        fs::read_to_string(self.root.join("ssh-calls")).unwrap_or_default()
    }

    fn run(&self, args: &[&str]) -> std::io::Result<Output> {
        let path_env = std::env::var("PATH").unwrap_or_default();
        Command::new(env!("CARGO_BIN_EXE_stenio"))
            .args(args)
            .env(
                "PATH",
                format!("{}:{path_env}", self.root.join("bin").display()),
            )
            .env_remove("STENIO_RUN_IPC")
            .env_remove("STENIO_LOCATIONS")
            .env_remove("STENIO_SOURCES")
            .env_remove("STENIO_CONFIG_MIRROR")
            .current_dir(&self.root)
            .output()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn sha256_hex(content: &str) -> String {
    Sha256::digest(content.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn declare_hosts(f: &Fixture, hosts: &[&str]) -> std::io::Result<()> {
    let mut toml = format!(
        "config_mirror = \"{}\"\n\n",
        f.root.join("mirror").display()
    );
    for h in hosts {
        toml.push_str(&format!("[[host]]\nname = \"{h}\"\n\n"));
    }
    f.write("governance/locations.toml", &toml)?;
    Ok(())
}

#[test]
fn stenio_backups_prints_table_and_catches_uncovered_stale_and_blind() -> Fallible {
    let f = Fixture::new("table")?;
    f.install_fake_ssh()?;
    declare_hosts(&f, &["node-a", "node-b", "node-c"])?;

    let compose_v1 = "services:\n  web:\n    image: nginx:1.27\n";
    let compose_v2 = "services:\n  web:\n    image: nginx:1.28\n";
    let sha_v1 = sha256_hex(compose_v1);
    let sha_v2 = sha256_hex(compose_v2);

    // node-a: one covered stack (home-relative), one stale stack (mirror has v1, live has v2).
    f.write("mirror/node-a/data/pihole/compose.yml", compose_v1)?;
    f.write("mirror/node-a/srv/data/proxy/compose.yml", compose_v1)?;
    f.set_host_output(
        "node-a",
        &format!(
            "pihole|/home/ops/data/pihole|/home/ops/data/pihole/compose.yml|/home/ops/data/pihole/compose.yml=100:{sha_v1}\n\
             proxy|/srv/data/proxy|/srv/data/proxy/compose.yml|/srv/data/proxy/compose.yml=200:{sha_v2}\n"
        ),
    )?;

    // node-b: uncovered stack /srv/data/app despite decoy on node-a and basename decoy on node-b.
    f.write("mirror/node-a/srv/data/app/compose.yml", compose_v1)?;
    f.write("mirror/node-b/app/compose.yml", compose_v1)?;
    f.write("mirror/node-b/data/app/README.md", "# decoy\n")?;
    f.set_host_output(
        "node-b",
        &format!(
            "app|/srv/data/app|/srv/data/app/compose.yml|/srv/data/app/compose.yml=100:{sha_v1}\n"
        ),
    )?;
    // node-c: no fake output file -> ssh exits 255 -> blind spot.

    let out = f.run(&["backups", "--path", f.root.to_str().unwrap_or(".")])?;
    let stdout = stdout_str(&out);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr_str(&out));
    assert!(stdout.contains("HOST") && stdout.contains("PROJECT") && stdout.contains("COVERED"));
    assert!(stdout.contains("node-a") && stdout.contains("pihole") && stdout.contains("yes"));
    assert!(stdout.contains("proxy") && stdout.contains("STALE"));
    assert!(stdout.contains("node-b") && stdout.contains("app") && stdout.contains("NO"));
    assert!(stdout.contains("node-c") && stdout.contains("BLIND"));
    assert!(stdout.contains("1 uncovered, 1 stale, 1 blind spot(s)"));

    // Mutation proof: fix stale copy on node-a, add exact full path on node-b, bring node-c online.
    f.write("mirror/node-a/srv/data/proxy/compose.yml", compose_v2)?;
    f.write("mirror/node-b/srv/data/app/compose.yml", compose_v1)?;
    f.set_host_output("node-c", "##none\n")?;

    let clean = f.run(&["backups", "--path", f.root.to_str().unwrap_or(".")])?;
    let clean_out = stdout_str(&clean);
    assert_eq!(
        clean.status.code(),
        Some(0),
        "expected exit 0 after fix:\n{clean_out}\nstderr: {}",
        stderr_str(&clean)
    );
    assert!(clean_out.contains("0 uncovered, 0 stale, 0 blind spot(s)"));
    Ok(())
}

#[test]
fn stenio_backups_exits_nonzero_on_blind_spot_even_with_zero_uncovered() -> Fallible {
    let f = Fixture::new("blind-exit")?;
    f.install_fake_ssh()?;
    declare_hosts(&f, &["node-ok", "node-down"])?;
    f.set_host_output("node-ok", "##none\n")?;

    let out = f.run(&["backups", "--path", f.root.to_str().unwrap_or(".")])?;
    let stdout = stdout_str(&out);
    assert_eq!(
        out.status.code(),
        Some(2),
        "blind spot must exit 2, got:\n{stdout}\n{}",
        stderr_str(&out)
    );
    assert!(stdout.contains("node-down") && stdout.contains("BLIND"));
    Ok(())
}

#[test]
fn homelab_scope_treats_uncovered_and_stale_as_error_and_blind_as_warning() -> Fallible {
    let f = Fixture::new("homelab-scope")?;
    f.install_fake_ssh()?;
    declare_hosts(&f, &["host-1", "host-2"])?;
    // Minimal homelab note so the scan selects at least one file.
    f.write(
        "mnemocine/note.md",
        "---\ntags: [homelab]\n---\n\n# Homelab Note\n",
    )?;

    let compose = "services:\n  s:\n    image: alpine:3.20\n";
    let sha = sha256_hex(compose);
    f.set_host_output(
        "host-1",
        &format!("stack|/srv/data/stack|/srv/data/stack/compose.yml|/srv/data/stack/compose.yml=10:{sha}\n"),
    )?;
    // host-2 has no fake output -> uninspectable blind spot.

    let out = f.run(&[
        "--scope",
        "homelab",
        "--compact",
        "--path",
        f.root.to_str().unwrap_or("."),
    ])?;
    let stdout = stdout_str(&out);
    assert_eq!(
        out.status.code(),
        Some(1),
        "uncovered stack must fail --scope homelab:\n{stdout}\n{}",
        stderr_str(&out)
    );
    assert!(
        stdout.contains("[ERROR]") && stdout.contains("[BACKUP-SRC-COVERAGE]"),
        "expected ERROR violation:\n{stdout}"
    );
    assert!(
        stdout.contains("[WARN]") && stdout.contains("blind spot: host-2"),
        "expected blind spot warning:\n{stdout}"
    );

    // Mutation proof: mirror host-1 at full path, bring host-2 online -> zero BACKUP-SRC-COVERAGE.
    f.write("mirror/host-1/srv/data/stack/compose.yml", compose)?;
    f.set_host_output("host-2", "##none\n")?;
    let after = f.run(&[
        "--scope",
        "homelab",
        "--compact",
        "--path",
        f.root.to_str().unwrap_or("."),
    ])?;
    let after_out = stdout_str(&after);
    assert!(
        !after_out.contains("BACKUP-SRC-COVERAGE"),
        "expected no BACKUP-SRC-COVERAGE findings after fix:\n{after_out}"
    );
    Ok(())
}

#[test]
fn homelab_scope_without_declared_hosts_never_shells_out_to_ssh() -> Fallible {
    let f = Fixture::new("offline")?;
    f.install_fake_ssh()?;
    f.write("mnemocine/note.md", "---\ntags: [homelab]\n---\n\n# Note\n")?;

    let _ = f.run(&[
        "--scope",
        "homelab",
        "--compact",
        "--path",
        f.root.to_str().unwrap_or("."),
    ])?;
    assert!(
        f.ssh_calls().is_empty(),
        "a tree without declared hosts must stay offline; ssh calls: {}",
        f.ssh_calls()
    );
    Ok(())
}

#[test]
fn explain_and_json_contract_work_for_backup_src_coverage() -> Fallible {
    let f = Fixture::new("explain-json")?;
    f.install_fake_ssh()?;
    declare_hosts(&f, &["node-j"])?;
    f.set_host_output("node-j", "##none\n")?;

    let exp = f.run(&["--explain", "BACKUP-SRC-COVERAGE"])?;
    assert!(exp.status.success(), "stderr: {}", stderr_str(&exp));
    let exp_out = stdout_str(&exp);
    assert!(exp_out.contains("BACKUP-SRC-COVERAGE"));
    assert!(exp_out.contains("ERROR"));

    let js = f.run(&[
        "backups",
        "--json",
        "--path",
        f.root.to_str().unwrap_or("."),
    ])?;
    assert!(js.status.success(), "stderr: {}", stderr_str(&js));
    let parsed: serde_json::Value = serde_json::from_str(&stdout_str(&js))?;
    assert_eq!(parsed["hosts_declared"], 1);
    assert_eq!(parsed["hosts_observed"], 1);
    assert_eq!(parsed["uncovered"], 0);
    assert_eq!(parsed["stale"], 0);
    Ok(())
}

#[test]
fn sources_toml_discovery_works_without_locations_toml() -> Fallible {
    let f = Fixture::new("sources-only")?;
    f.install_fake_ssh()?;
    let compose = "services:\n  api:\n    image: alpine:3.20\n";
    let sha = sha256_hex(compose);
    f.write(
        "sources.toml",
        "[[source]]\nhost = \"node-s\"\ntransport = \"ssh\"\nparser = \"docker_names\"\ncommand = \"docker ps\"\n",
    )?;
    f.write("configs-homelab/node-s/srv/api/compose.yml", compose)?;
    f.set_host_output(
        "node-s",
        &format!("api|/srv/api|/srv/api/compose.yml|/srv/api/compose.yml=10:{sha}\n"),
    )?;

    let out = f.run(&["backups", "--path", f.root.to_str().unwrap_or(".")])?;
    let stdout = stdout_str(&out);
    assert_eq!(
        out.status.code(),
        Some(0),
        "expected clean run via sources.toml + local configs-homelab:\n{stdout}\n{}",
        stderr_str(&out)
    );
    assert!(stdout.contains("node-s") && stdout.contains("api") && stdout.contains("yes"));
    // Verify ssh was actually invoked for the discovered host.
    assert!(f.ssh_calls().contains("node-s"));
    // Verify unused Path import warning does not occur by using Path helper.
    assert!(Path::new(&f.root.join("sources.toml")).is_file());
    Ok(())
}
