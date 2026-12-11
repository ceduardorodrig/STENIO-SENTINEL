//! The persistent home of a harness, for one run or several at a time (GB-844).
//!
//! The first run gets the persistent directory itself, as before. A run that starts while it is
//! taken gets a private home of its own, holding a copy of the login and of the few files that
//! identify the installation: no session, conversation or scratch file of any other run. A login
//! the private run refreshed is copied back when it ends, and the private home is removed.
//!
//! Everything below a mounted directory was written by an agent, and the supervisor runs outside
//! the sandbox: a file there is read only if it is a plain file, never through a link.

use super::plan::{self, Login, Profile};
use serde_json::Value;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// A login or identity file is a few hundred bytes; anything much larger is not one.
const FILE_LIMIT: u64 = 64 * 1024;
/// Private homes of the concurrent runs, below the root of a harness. Never mounted as a whole.
const RUNS: &str = "runs";

pub struct HarnessHome {
    /// Host directory and the place inside the sandbox.
    pub mounts: Vec<(PathBuf, PathBuf)>,
    private: Option<Private>,
    /// Held for the whole run: of the persistent directory, or of the private one.
    _lock: File,
}

struct Private {
    root: PathBuf,
    dir: PathBuf,
    /// The login in the persistent directory, its private copy, and what was copied.
    stored: PathBuf,
    copy: PathBuf,
    seed: Vec<u8>,
}

fn slug(inside: &str) -> String {
    inside.replace('/', "_")
}

/// A directory of the host, created if needed, and never a link.
fn directory(dir: &Path) -> Result<(), String> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    if !std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
        return Err(format!("{} is not a plain directory", dir.display()));
    }
    Ok(())
}

fn lock_file(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .map_err(|e| format!("cannot open the lock {}: {e}", path.display()))
}

/// Takes the lock if it is free. `None` means another run holds it.
fn try_hold(path: &Path) -> Result<Option<File>, String> {
    let file = lock_file(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(format!("cannot lock {}: {e}", path.display())),
    }
}

/// Serializes the creation, the removal and the copy back of private homes. Held briefly.
fn setup_lock(root: &Path) -> Result<File, String> {
    let path = root.join("setup.lock");
    let file = lock_file(&path)?;
    file.lock()
        .map_err(|e| format!("cannot lock {}: {e}", path.display()))?;
    Ok(file)
}

/// The bytes of a plain file, or `None` if there is none. A link is an error, not a file: it
/// could point at any secret of the host. `O_NONBLOCK` keeps a planted pipe from blocking.
fn read_plain(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let fail = |e: std::io::Error| format!("cannot read {}: {e}", path.display());
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(fail(e)),
    };
    if !file.metadata().map_err(fail)?.is_file() {
        return Err(format!("{} is not a plain file", path.display()));
    }
    let mut bytes = Vec::new();
    file.take(FILE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(fail)?;
    if bytes.len() as u64 > FILE_LIMIT {
        return Err(format!("{} is too large", path.display()));
    }
    Ok(Some(bytes))
}

/// A new file only the user reads. `create_new` refuses an existing path, links included.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_all()))
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// A refreshed login keeps the shape of the one it replaces: not empty and, when that one was a
/// JSON object, a JSON object with at least the same keys.
fn same_shape(old: &[u8], new: &[u8]) -> bool {
    if new.is_empty() {
        return false;
    }
    match serde_json::from_slice::<Value>(old) {
        Ok(Value::Object(old)) => serde_json::from_slice::<Value>(new).is_ok_and(|new| {
            new.as_object()
                .is_some_and(|new| old.keys().all(|k| new.contains_key(k)))
        }),
        _ => true,
    }
}

/// Where a file named below the home directory lives in the directories of `root`: it must be a
/// direct child of a persisted directory, so that no directory an agent wrote is walked through.
fn place(profile: &Profile, root: &Path, file: &str) -> Result<PathBuf, String> {
    let path = Path::new(file);
    profile
        .persist
        .iter()
        .find_map(|dir| {
            let name = path.strip_prefix(dir).ok()?;
            (name.components().count() == 1).then(|| root.join(slug(dir)).join(name))
        })
        .ok_or_else(|| format!("{file} is not directly inside a persisted directory"))
}

/// Removes the private homes whose supervisor is gone (killed before it could clean up).
fn sweep(runs: &Path) -> Result<(), String> {
    let entries =
        std::fs::read_dir(runs).map_err(|e| format!("cannot read {}: {e}", runs.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("cannot read {}: {e}", runs.display()))?;
        let dir = entry.path();
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        if try_hold(&dir.join("lock"))?.is_some()
            && let Err(e) = std::fs::remove_dir_all(&dir)
        {
            eprintln!("stenio run: cannot remove {}: {e}", dir.display());
        }
    }
    Ok(())
}

/// The home of a run of `profile`; `None` for a harness that keeps nothing between runs.
pub fn open(profile: &Profile, home: &Path, id: &str) -> Result<Option<HarnessHome>, String> {
    if profile.persist.is_empty() {
        return Ok(None);
    }
    let root = home.join(plan::HOME_ROOT).join(profile.name);
    directory(&root)?;
    let mounts = |base: &Path| -> Result<Vec<(PathBuf, PathBuf)>, String> {
        profile
            .persist
            .iter()
            .map(|inside| {
                let dir = base.join(slug(inside));
                directory(&dir)?;
                Ok((dir, home.join(inside)))
            })
            .collect()
    };
    if let Some(lock) = try_hold(&root.join("lock"))? {
        return Ok(Some(HarnessHome {
            mounts: mounts(&root)?,
            private: None,
            _lock: lock,
        }));
    }
    let busy = format!(
        "another run is using the persistent home of {}",
        profile.name
    );
    let Some(login) = &profile.login else {
        return Err(busy);
    };
    let stored = place(profile, &root, login.token)?;
    let setup = setup_lock(&root)?;
    let runs = root.join(RUNS);
    directory(&runs)?;
    sweep(&runs)?;
    let seed = read_plain(&stored)?
        .filter(|bytes| !bytes.is_empty())
        .ok_or_else(|| format!("{busy}, and it holds no login yet: log in with that run first"))?;
    let dir = runs.join(id);
    directory(&dir)?;
    let lock = try_hold(&dir.join("lock"))?.ok_or_else(|| format!("{id} is already running"))?;
    let private = Private {
        root: root.clone(),
        dir: dir.clone(),
        stored,
        copy: place(profile, &dir, login.token)?,
        seed: seed.clone(),
    };
    // From here on a failure drops this value, which removes the half-made home.
    let mut made = HarnessHome {
        mounts: Vec::new(),
        private: Some(private),
        _lock: lock,
    };
    let filled = mounts(&dir).and_then(|m| {
        made.mounts = m;
        copy_in(profile, login, &seed, &root, &dir)
    });
    // Released first: dropping a half-made home takes this lock again.
    drop(setup);
    filled?;
    eprintln!("stenio run: {busy}; this run gets a private home with a copy of the login");
    Ok(Some(made))
}

/// The login (the bytes already read, so that the copy back compares with what the run got) and
/// the identity files, and nothing else of the persistent directories.
fn copy_in(
    profile: &Profile,
    login: &Login,
    seed: &[u8],
    root: &Path,
    dir: &Path,
) -> Result<(), String> {
    write_new(&place(profile, dir, login.token)?, seed)?;
    for file in login.identity {
        if let Some(bytes) = read_plain(&place(profile, root, file)?)? {
            write_new(&place(profile, dir, file)?, &bytes)?;
        }
    }
    Ok(())
}

impl Private {
    /// Copies a refreshed login back, unless the stored one changed since it was copied (then
    /// somebody else refreshed it, and theirs is kept). The replacement is atomic.
    fn keep_login(&self) -> Result<(), String> {
        let Some(new) = read_plain(&self.copy)? else {
            return Ok(());
        };
        if new == self.seed {
            return Ok(());
        }
        if !same_shape(&self.seed, &new) {
            return Err("the login of this run is damaged: the stored one is kept".to_string());
        }
        if read_plain(&self.stored)?.as_ref() != Some(&self.seed) {
            return Ok(());
        }
        // Made outside every mounted directory, so no sandbox can touch it before the rename.
        let next = self.root.join("login.next");
        if let Err(e) = std::fs::remove_file(&next)
            && e.kind() != ErrorKind::NotFound
        {
            return Err(format!("cannot remove {}: {e}", next.display()));
        }
        write_new(&next, &new)?;
        std::fs::rename(&next, &self.stored)
            .map_err(|e| format!("cannot replace {}: {e}", self.stored.display()))
    }
}

impl Drop for HarnessHome {
    fn drop(&mut self) {
        let Some(private) = &self.private else {
            return;
        };
        let setup = setup_lock(&private.root);
        match &setup {
            Ok(_) => {
                if let Err(e) = private.keep_login() {
                    eprintln!("stenio run: the refreshed login was not kept: {e}");
                }
            }
            Err(e) => eprintln!("stenio run: the refreshed login was not kept: {e}"),
        }
        if let Err(e) = std::fs::remove_dir_all(&private.dir) {
            eprintln!("stenio run: cannot remove {}: {e}", private.dir.display());
        }
    }
}

#[cfg(test)]
#[path = "homes_test.rs"]
mod tests;
