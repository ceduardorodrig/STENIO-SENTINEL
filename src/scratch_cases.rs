//! The cases of [`crate::scratch::scratch_dir`]: every call gets a name of its own, and a name
//! that already exists is never adopted. Kept out of `scratch.rs` because that file is compiled
//! into every integration test crate through `#[path]`, and its cases must not be duplicated
//! there.

use crate::scratch::scratch_dir;
use std::fs;

#[test]
fn every_call_gets_a_directory_of_its_own() {
    let first = scratch_dir("stenio-testkit").expect("first scratch");
    let second = scratch_dir("stenio-testkit").expect("second scratch");
    assert_ne!(first, second);
    assert!(first.is_dir() && second.is_dir());
    let _ = fs::remove_dir_all(&first);
    let _ = fs::remove_dir_all(&second);
}

#[test]
fn a_taken_name_is_never_adopted() {
    let first = scratch_dir("stenio-testkit-taken").expect("first scratch");
    let marker = first.join("marker");
    fs::write(&marker, b"mine").expect("marker");
    let second = scratch_dir("stenio-testkit-taken").expect("second scratch");
    assert_ne!(first, second);
    assert!(marker.is_file(), "the first fixture kept its file");
    let _ = fs::remove_dir_all(&first);
    let _ = fs::remove_dir_all(&second);
}

#[test]
fn a_slash_in_the_prefix_stays_one_segment() {
    let dir = scratch_dir("stenio/tag/x").expect("scratch");
    assert_eq!(dir.parent(), Some(std::env::temp_dir().as_path()));
    let _ = fs::remove_dir_all(&dir);
}
