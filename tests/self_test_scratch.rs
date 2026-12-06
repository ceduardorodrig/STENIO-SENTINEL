//! GB-303: `--self-test` owns one private scratch directory per run.
//!
//! Two runs at the same time must not see each other's files, and neither may leave a directory
//! behind. A run must also pass with a sibling `stenio-*` directory left by another agent, which
//! is what made the old host-wide proof fail.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type Fallible = Result<(), Box<dyn std::error::Error>>;

struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Root {
    fn new(label: &str) -> std::io::Result<Self> {
        let root = std::env::temp_dir().join(format!(
            "stenio-self-test-it-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root)?;
        Ok(Root(root))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

fn run(dir: &Path) -> std::io::Result<Output> {
    Command::new(env!("CARGO_BIN_EXE_stenio"))
        .arg("--self-test")
        .env("STENIO_SELF_TEST_DIR", dir)
        .output()
}

fn assert_green(label: &str, dir: &Path, out: &Output) {
    assert!(
        out.status.success(),
        "{label} failed for {}: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn two_concurrent_runs_leave_no_directory() -> Fallible {
    let root = Root::new("concurrent")?;
    let first = root.path("run-a");
    let second = root.path("run-b");

    let mut a = Command::new(env!("CARGO_BIN_EXE_stenio"))
        .arg("--self-test")
        .env("STENIO_SELF_TEST_DIR", &first)
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let mut b = Command::new(env!("CARGO_BIN_EXE_stenio"))
        .arg("--self-test")
        .env("STENIO_SELF_TEST_DIR", &second)
        .stdout(std::process::Stdio::null())
        .spawn()?;

    let status_a = a.wait()?;
    let status_b = b.wait()?;
    assert!(status_a.success(), "the first concurrent run failed");
    assert!(status_b.success(), "the second concurrent run failed");
    assert!(!first.exists(), "the first run left {}", first.display());
    assert!(!second.exists(), "the second run left {}", second.display());
    Ok(())
}

#[test]
fn a_pre_existing_sibling_does_not_fail_the_run() -> Fallible {
    let root = Root::new("sibling")?;
    let sibling = root.path("stenio-gate-9999-match");
    fs::create_dir_all(&sibling)?;
    fs::write(sibling.join("fixture.txt"), "left by another run")?;

    let ours = root.path("run");
    let out = run(&ours)?;
    assert_green("the run with a sibling", &ours, &out);
    assert!(!ours.exists(), "the run left {}", ours.display());
    assert!(
        sibling.join("fixture.txt").is_file(),
        "the run removed a sibling directory"
    );
    Ok(())
}
