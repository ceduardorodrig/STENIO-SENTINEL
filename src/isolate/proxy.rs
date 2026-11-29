//! The only way out of a sandbox with no network: a CONNECT proxy in the supervisor, reached over
//! a Unix socket, that opens a tunnel only to allow-listed names. Inside, a small forwarder offers
//! it on the loopback address so that ordinary HTTPS clients can use it.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const HEAD_LIMIT: usize = 8192;

/// Receives each wanted target and whether it passed, for the audit.
pub type Log = Arc<dyn Fn(&str, bool) + Send + Sync>;

/// `host` allows port 443 of that name, `.host` also its subdomains, `host:port` one other port.
pub fn allowed(rules: &[String], host: &str, port: u16) -> bool {
    let host = host.to_ascii_lowercase();
    rules.iter().any(|rule| {
        let rule = rule.to_ascii_lowercase();
        let (name, wanted) = match rule.rsplit_once(':') {
            Some((n, p)) => match p.parse::<u16>() {
                Ok(p) => (n.to_string(), p),
                Err(_) => return false,
            },
            None => (rule, 443),
        };
        let named = match name.strip_prefix('.') {
            Some(suffix) => host == suffix || host.ends_with(&name),
            None => host == name,
        };
        named && port == wanted
    })
}

/// Host and port of a `CONNECT host:port HTTP/1.1` request line; anything else is refused.
pub fn target(head: &str) -> Option<(String, u16)> {
    let mut words = head.lines().next()?.split_whitespace();
    if words.next()? != "CONNECT" {
        return None;
    }
    let (host, port) = words.next()?.rsplit_once(':')?;
    let plain = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-".contains(c));
    plain.then(|| Some((host.to_string(), port.parse().ok()?)))?
}

fn pump(mut from: impl Read, mut to: impl Write) {
    if let Err(e) = io::copy(&mut from, &mut to) {
        // A closed tunnel is the normal end of a connection.
        if e.kind() != io::ErrorKind::BrokenPipe && e.kind() != io::ErrorKind::ConnectionReset {
            eprintln!("stenio run: tunnel ended: {e}");
        }
    }
}

fn splice(inside: UnixStream, outside: TcpStream) -> io::Result<()> {
    let (i2, o2) = (inside.try_clone()?, outside.try_clone()?);
    let up = std::thread::spawn(move || {
        pump(&i2, &o2);
        o2.shutdown(Shutdown::Write)
    });
    pump(&outside, &inside);
    let closed = inside.shutdown(Shutdown::Both);
    let joined = up.join();
    // Either side may already be gone when the other closes.
    drop((closed, joined));
    Ok(())
}

fn serve_one(
    mut client: UnixStream,
    rules: &[String],
    log: &(dyn Fn(&str, bool) + Send + Sync),
) -> io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < HEAD_LIMIT {
        if client.read(&mut byte)? == 0 {
            return Ok(());
        }
        head.push(byte[0]);
    }
    client.set_read_timeout(None)?;
    let wanted = target(&String::from_utf8_lossy(&head));
    let Some((host, port)) = wanted.filter(|(h, p)| allowed(rules, h, *p)) else {
        let line = String::from_utf8_lossy(&head);
        log(line.lines().next().unwrap_or_default(), false);
        return client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
    };
    log(&format!("{host}:{port}"), true);
    let address = (host.as_str(), port).to_socket_addrs()?;
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address");
    for a in address {
        match TcpStream::connect_timeout(&a, Duration::from_secs(15)) {
            Ok(server) => {
                client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
                return splice(client, server);
            }
            Err(e) => last = e,
        }
    }
    client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")?;
    Err(last)
}

/// Supervisor side. The threads end with the supervisor process.
pub fn serve(socket: &Path, rules: Vec<String>, log: Log) -> io::Result<()> {
    let listener = UnixListener::bind(socket)?;
    let rules = Arc::new(rules);
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let (rules, log) = (rules.clone(), log.clone());
            std::thread::spawn(move || {
                if let Err(e) = serve_one(client, &rules, log.as_ref()) {
                    eprintln!("stenio run: proxy connection failed: {e}");
                }
            });
        }
    });
    Ok(())
}

/// Supervisor side of one declared loopback endpoint: the socket reaches that address only.
pub fn relay(socket: &Path, endpoint: SocketAddr) -> io::Result<()> {
    let listener = UnixListener::bind(socket)?;
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let joined = TcpStream::connect(endpoint).and_then(|out| splice(client, out));
                if let Err(e) = joined {
                    eprintln!("stenio run: cannot reach {endpoint}: {e}");
                }
            });
        }
    });
    Ok(())
}

/// Sandbox side: loopback TCP to the supervisor's socket.
pub fn forward(address: &str, socket: PathBuf) -> io::Result<()> {
    let listener = TcpListener::bind(address)?;
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let socket = socket.clone();
            std::thread::spawn(move || {
                let joined = UnixStream::connect(&socket).and_then(|up| splice(up, client));
                if let Err(e) = joined {
                    eprintln!("stenio run: cannot reach the proxy: {e}");
                }
            });
        }
    });
    Ok(())
}
