//! Private scratch space for `stenio --self-test`.
//!
//! Every self-test fixture writes under `std::env::temp_dir()`, a namespace shared by every
//! process on the host. Two concurrent runs could therefore delete each other's files, and a
//! leftover from an unrelated run makes "my run left nothing" impossible to prove (GB-303).
//!
//! The run is executed in a child process whose `TMPDIR` is one directory created for that run,
//! so `std::env::temp_dir()` inside every fixture resolves there. The parent removes the whole
//! tree when the child ends, including a child killed by a panic (`panic = "abort"` in release)
//! or by a signal, which a destructor inside the child could not do.
//!
//! `STENIO_SELF_TEST_DIR` pins the exact directory (it must be absent or an empty directory);
//! that is what the review proof uses:
//!
//! ```text
//! SELF_TEST_DIR=$(mktemp -d)
//! STENIO_SELF_TEST_DIR="$SELF_TEST_DIR" stenio --self-test >/dev/null && ! ls -d "$SELF_TEST_DIR"
//! ```

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::time::{SystemTime, UNIX_EPOCH};

/// Prefix of every directory this module creates; a sibling with the same prefix is another run.
const PREFIX: &str = "stenio-self-test-";
/// Pins the private directory of one run. The proof of GB-303 uses it.
pub const DIR_ENV: &str = "STENIO_SELF_TEST_DIR";
/// Set only on the child process, so the child runs the fixtures instead of starting another one.
const CHILD_ENV: &str = "STENIO_SELF_TEST_CHILD";

/// One private directory, removed when it goes out of scope.
pub struct Scratch {
    dir: PathBuf,
}

impl Scratch {
    /// Uses `$STENIO_SELF_TEST_DIR` when set, otherwise a fresh name under `std::env::temp_dir()`.
    pub fn new() -> io::Result<Self> {
        if let Some(pinned) = env::var_os(DIR_ENV).filter(|v| !v.is_empty()) {
            let dir = PathBuf::from(pinned);
            prepare(&dir)?;
            return Ok(Self { dir });
        }
        Self::under(&env::temp_dir())
    }

    /// A fresh directory inside `base`, distinct for every call.
    pub fn under(base: &Path) -> io::Result<Self> {
        let pid = std::process::id();
        for attempt in 0..1000u32 {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let dir = base.join(format!("{PREFIX}{pid}-{nanos}-{attempt}"));
            match fs::create_dir(&dir) {
                Ok(()) => {
                    set_private(&dir)?;
                    return Ok(Self { dir });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("no free {PREFIX} name under {}", base.display()),
        ))
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// True inside the child process that owns the private directory.
pub fn in_child() -> bool {
    env::var_os(CHILD_ENV).is_some_and(|v| v == "1")
}

/// Runs this same binary in a child whose `TMPDIR` is a private directory, then removes it.
///
/// The parent returns the child's exit code (1 when the child died from a signal), so `main`
/// can pass it through unchanged.
pub fn run_isolated(argv: &[String], verbose: bool) -> i32 {
    let scratch = match Scratch::new() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("stenio: self-test scratch: {e}");
            return 1;
        }
    };
    if verbose {
        println!("self-test scratch: {}", scratch.path().display());
    }
    let exe = match env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("stenio: self-test: cannot find this engine: {e}");
            return 1;
        }
    };
    let status = Command::new(exe)
        .args(&argv[1..])
        .env("TMPDIR", scratch.path())
        .env(CHILD_ENV, "1")
        .status();
    let code = match status {
        Ok(s) => exit_code(s),
        Err(e) => {
            eprintln!("stenio: self-test: cannot start the fixture process: {e}");
            1
        }
    };
    drop(scratch);
    code
}

fn exit_code(status: ExitStatus) -> i32 {
    status.code().unwrap_or(1)
}

/// Accepts an absent directory or an empty one; refuses a symlink or a directory with content so
/// a mistyped `STENIO_SELF_TEST_DIR` cannot make the guard delete unrelated files.
fn prepare(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is a symlink", dir.display()),
        )),
        Ok(meta) if !meta.is_dir() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a directory", dir.display()),
        )),
        Ok(_) => {
            let mut entries = fs::read_dir(dir)?;
            if entries.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{} is not empty", dir.display()),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            set_private(dir)
        }
        Err(e) => Err(e),
    }
}

#[cfg(unix)]
fn set_private(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_private(_dir: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    fn test_tree(tag: &str) -> io::Result<PathBuf> {
        let dir = env::temp_dir().join(format!("{PREFIX}case-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn each_run_gets_its_own_directory_and_leaves_nothing() -> io::Result<()> {
        let parent = test_tree("unique")?;
        let first = Scratch::under(&parent)?;
        let second = Scratch::under(&parent)?;
        let first_path = first.path().to_path_buf();
        let second_path = second.path().to_path_buf();
        assert_ne!(first_path, second_path);
        assert!(first_path.is_dir(), "the first run has no directory");
        assert!(second_path.is_dir(), "the second run has no directory");

        drop(first);
        assert!(!first_path.exists(), "the first run left its directory");
        assert!(second_path.is_dir(), "dropping one run removed the other");

        drop(second);
        assert!(!second_path.exists(), "the second run left its directory");
        let _ = fs::remove_dir_all(&parent);
        Ok(())
    }

    #[test]
    fn a_pre_existing_sibling_is_not_touched() -> io::Result<()> {
        let parent = test_tree("sibling")?;
        let sibling = parent.join("stenio-gate-4242-match");
        fs::create_dir_all(&sibling)?;
        fs::write(sibling.join("fixture.txt"), "another run")?;

        let ours = Scratch::under(&parent)?;
        let path = ours.path().to_path_buf();
        fs::write(path.join("fixture.txt"), "this run")?;
        drop(ours);

        assert!(!path.exists(), "the run left its own directory");
        assert!(
            sibling.join("fixture.txt").is_file(),
            "a sibling was removed"
        );
        let _ = fs::remove_dir_all(&parent);
        Ok(())
    }

    #[test]
    fn a_panic_still_removes_the_directory() -> io::Result<()> {
        let parent = test_tree("panic")?;
        let mut created = PathBuf::new();
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let ours = match Scratch::under(&parent) {
                Ok(s) => s,
                Err(e) => panic!("cannot create scratch: {e}"),
            };
            created = ours.path().to_path_buf();
            fs::write(created.join("fixture.txt"), "written before the panic").ok();
            panic!("a fixture panicked");
        }));

        assert!(outcome.is_err(), "the fixture did not panic");
        assert!(!created.as_os_str().is_empty(), "no directory was created");
        assert!(!created.exists(), "the directory survived the panic");
        let _ = fs::remove_dir_all(&parent);
        Ok(())
    }
}
