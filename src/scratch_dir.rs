//! The one implementation of "give me a directory no other process can be holding".
//!
//! A fixture that names its directory after `std::process::id()` assumes every process has a pid
//! of its own. Inside an agent sandbox every process reports pid 1, so two test processes share
//! one directory — and one sqlite database — and `remove_dir_all` in one deletes the files of the
//! other (GB-758). A unique name is not enough on its own: `create_dir_all` adopts whatever
//! already exists under that name, which is what made the two runs share state.
//!
//! The name carries the clock in nanoseconds and a counter, and the directory is made with
//! `create_dir`, so a name that is already taken is skipped and the next candidate is tried. A
//! name that exists is never adopted.
//!
//! The module is compiled into the binary (`crate::scratch`) and into every integration test
//! through `#[path = "../src/scratch_dir.rs"] mod scratch;`, so the rule lives in one place.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Names tried before giving up. Each attempt reads the clock again.
const ATTEMPTS: u32 = 64;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A directory under [`std::env::temp_dir()`] that no other process can be holding.
///
/// `prefix` names the fixture, so a leftover directory still says what wrote it; the caller owns
/// the result and removes it, as with the `temp_dir().join()` this replaces.
pub fn scratch_dir(prefix: &str) -> io::Result<PathBuf> {
    let base = std::env::temp_dir();
    fs::create_dir_all(&base)?;
    for _ in 0..ATTEMPTS {
        let dir = base.join(format!("{}-{}", safe(prefix), nonce()));
        match fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("no free scratch name for {prefix}"),
    ))
}

/// A suffix no other call in this process repeats, and no other process repeats in the same
/// nanosecond. Used for the directory name and for the temporary files that are written beside a
/// target and renamed: two processes in one sandbox used to write the same `.tmp` and one read
/// the bytes of the other.
pub fn nonce() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    format!("{nanos}-{}", SEQ.fetch_add(1, Ordering::Relaxed))
}

/// The prefix as a single path segment: a tag with a `/` in it must not make `create_dir` fail on
/// a missing parent, and a NUL must not make it fail at all.
fn safe(prefix: &str) -> String {
    prefix
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || c == '\0' {
                '-'
            } else {
                c
            }
        })
        .collect()
}
