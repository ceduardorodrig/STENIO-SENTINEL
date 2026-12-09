//! Helpers shared by the queue-verb tests: an isolated vault and the text a row write produces.

use std::fs;
use std::path::PathBuf;

use super::merge::{self, Rewrite, RowOp, Snapshot};

/// An empty vault under the temp dir, removed when the test ends.
pub struct TempVault(pub PathBuf);

impl TempVault {
    /// Wraps a vault directory the caller named and empties it before the test.
    pub fn at(root: PathBuf) -> Self {
        let _ = fs::remove_dir_all(&root);
        let _ = fs::create_dir_all(root.join("governance"));
        Self(root)
    }
}

impl Drop for TempVault {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The text the write merges into the file, computed the way every write does it.
pub fn merged_text(snapshot: &Snapshot, id: &str, expect: &str, row: &str) -> String {
    let op = RowOp::Replace {
        id: id.to_string(),
        expect: expect.to_string(),
        new: row.to_string(),
    };
    merge::prepare(snapshot, &Rewrite::rows(vec![op]))
        .map(|m| m.text)
        .unwrap_or_default()
}
