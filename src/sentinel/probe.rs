//! Bounded, local, read-only commands. Standard error is discarded (it may quote anything), a
//! failure is a fixed reason, and nothing here opens a connection to another host.

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const OUTPUT_LIMIT: u64 = 4 * 1024 * 1024;
/// Variables that would point a client at another machine.
const REMOTE_ENV: [&str; 4] = [
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "SYSTEMD_HOST",
    "SYSTEMD_MACHINE",
];

/// Standard output of `program args`, or why there is none. A failed command gives nothing.
pub fn run(program: &str, args: &[&str], limit: Duration) -> Result<String, String> {
    match output(program, args, limit)? {
        (stdout, None) => Ok(stdout),
        (_, Some(failure)) => Err(failure),
    }
}

/// What the command printed and, when it ended in failure, why: for a command whose partial
/// answer is still an answer as long as it is reported as partial.
pub fn output(
    program: &str,
    args: &[&str],
    limit: Duration,
) -> Result<(String, Option<String>), String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env("LC_ALL", "C");
    for name in REMOTE_ENV {
        command.env_remove(name);
    }
    let deadline = Instant::now() + limit;
    let mut child = command.spawn().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => format!("`{program}` is not installed"),
        kind => format!("`{program}` could not start ({kind})"),
    })?;
    let late = || format!("`{program}` timed out after {} ms", limit.as_millis());
    let (send, receive) = mpsc::sync_channel(1);
    if let Some(stdout) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let read = stdout.take(OUTPUT_LIMIT + 1).read_to_end(&mut bytes);
            // The receiver is gone after a timeout; there is nobody left to tell.
            drop(send.send(read.map(|_| bytes)));
        });
    }
    let output = receive.recv_timeout(limit);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if output.is_ok() && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => break None,
        }
    };
    let bytes = match output {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(e)) => {
            stop(&mut child);
            return Err(format!("`{program}` output unreadable ({})", e.kind()));
        }
        Err(_) => {
            stop(&mut child);
            return Err(late());
        }
    };
    if bytes.len() as u64 > OUTPUT_LIMIT {
        stop(&mut child);
        return Err(format!("`{program}` printed more than the limit"));
    }
    let Some(status) = status else {
        stop(&mut child);
        return Err(late());
    };
    let failure = (!status.success())
        .then(|| format!("`{program}` failed (exit {})", status.code().unwrap_or(-1)));
    Ok((String::from_utf8_lossy(&bytes).into_owned(), failure))
}

/// Ends and reaps a child; one that already ended is only reaped.
fn stop(child: &mut std::process::Child) {
    drop(child.kill());
    drop(child.wait());
}
