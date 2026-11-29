//! Inside `stenio run` every `stenio hub` call must go to the supervisor, never to a local
//! ledger. A merge that drops that arm of `main` only warns, so this runs the binary.

use std::process::Command;

#[test]
fn hub_inside_a_sandbox_is_forwarded_to_the_supervisor() -> std::io::Result<()> {
    let out = Command::new(env!("CARGO_BIN_EXE_stenio"))
        .args(["hub", "status"])
        .env("STENIO_RUN_IPC", "/nonexistent/stenio-ipc")
        .env("STENIO_HUB_DB", "/nonexistent/hub.db")
        .output()?;
    assert_eq!(out.status.code(), Some(3));
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("the supervisor of this run did not answer"),
        "{said}"
    );
    Ok(())
}
