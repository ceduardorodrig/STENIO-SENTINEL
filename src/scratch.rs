//! The engine's view of the scratch helpers: the implementation is `scratch_dir.rs`, shared with
//! the integration tests through `#[path]`, and `scratch_path` adds the fallback a `--self-test`
//! fixture needs when it has no way to return an error.

#[path = "scratch_dir.rs"]
mod core;

pub use core::{nonce, scratch_dir};

use std::path::PathBuf;

/// A directory that should already exist, for a fixture that has no way to return an error.
///
/// A temp directory the environment refuses is then reported by the first write, as it was
/// before this helper existed, instead of panicking inside a `--self-test` case. The path is
/// still unique, and a name that exists is still never adopted.
pub fn scratch_path(prefix: &str) -> PathBuf {
    match scratch_dir(prefix) {
        Ok(dir) => dir,
        Err(_) => std::env::temp_dir().join(format!("{}-{}", prefix, nonce())),
    }
}
