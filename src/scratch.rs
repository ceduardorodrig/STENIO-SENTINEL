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

/// A fixed-width directory name for a value that has to stay unique but whose length is set by
/// something else: `stenio run` puts its broker socket under the run directory, and a UNIX socket
/// path holds 108 bytes (`sun_path`), so a readable id as the directory name turns a deep `HOME`
/// or a long clock into "path must be shorter than SUN_LEN" (GB-715).
///
/// The id itself is unchanged everywhere it is read — the ledger, the log line, the `agent/`
/// branch — and only the directory carries the 16-character key. A collision needs two ids equal
/// under FNV-1a's 64 bits, and the directory is created under the owner's own state tree.
pub fn dir_key(value: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}
