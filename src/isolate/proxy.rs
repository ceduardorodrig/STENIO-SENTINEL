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

/// The method of a plain HTTP/1 request that cannot change the endpoint it is sent to. `None` for
/// anything else: another protocol, a TLS handshake, a write verb, a request that announces a
/// body, or a protocol upgrade (which would turn the connection into a channel this filter no
/// longer sees).
pub fn read_request(head: &str) -> Option<&str> {
    // A server may end a line at a bare LF or CR: a second request would hide inside a header.
    if head
        .split("\r\n")
        .any(|line| line.chars().any(|c| c.is_control() && c != '\t'))
    {
        return None;
    }
    let mut first = head.split("\r\n").next()?.split(' ');
    let method = first.next()?;
    let target = first.next()?;
    let version = first.next()?;
    if first.next().is_some() || target.is_empty() || !version.starts_with("HTTP/1.") {
        return None;
    }
    if !matches!(method, "GET" | "HEAD" | "OPTIONS") {
        return None;
    }
    for line in head.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':')?;
        // A name with a space or a folded line is read differently by different servers.
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        let name = name.to_ascii_lowercase();
        // Frameworks let these headers turn a read into another method.
        if name.contains("method-override") || name == "x-http-method" {
            return None;
        }
        match name.as_str() {
            "content-length" if value.trim() != "0" => return None,
            "transfer-encoding" | "upgrade" => return None,
            _ => {}
        }
    }
    Some(method)
}

const REFUSED: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD, OPTIONS\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// The first line of a request, for the audit and the error message.
fn summary(head: &str) -> String {
    head.lines()
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect()
}

/// One complete request head (up to `\r\n\r\n`); `None` at end of stream or when it is too long.
fn head(stream: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= HEAD_LIMIT || stream.read(&mut byte)? == 0 {
            return Ok(None);
        }
        head.push(byte[0]);
    }
    Ok(Some(head))
}

/// One connection to a read-only endpoint: every request head is checked before it is forwarded,
/// and a tunnel that sends anything else is closed.
fn read_only_tunnel(
    mut client: UnixStream,
    endpoint: SocketAddr,
    log: &(dyn Fn(&str, bool) + Send + Sync),
) -> io::Result<()> {
    client.set_read_timeout(Some(Duration::from_secs(30)))?;
    let Some(first) = head(&mut client)? else {
        return Ok(());
    };
    let text = String::from_utf8_lossy(&first);
    let Some(method) = read_request(&text) else {
        log(&format!("{endpoint} {}", summary(&text)), false);
        return client.write_all(REFUSED);
    };
    log(&format!("{endpoint} {method}"), true);
    let mut server = TcpStream::connect_timeout(&endpoint, Duration::from_secs(15))?;
    server.write_all(&first)?;
    let mut up = server;
    let mut down_half = up.try_clone()?;
    let mut back = client.try_clone()?;
    let down = std::thread::spawn(move || {
        pump(&mut down_half, &mut back);
        let _ = back.shutdown(Shutdown::Both);
    });
    client.set_read_timeout(Some(Duration::from_secs(600)))?;
    while let Some(bytes) = head(&mut client)? {
        let text = String::from_utf8_lossy(&bytes);
        match read_request(&text) {
            Some(method) => {
                log(&format!("{endpoint} {method}"), true);
                up.write_all(&bytes)?;
            }
            None => {
                log(&format!("{endpoint} {}", summary(&text)), false);
                break;
            }
        }
    }
    let _ = up.shutdown(Shutdown::Both);
    drop(down.join());
    Ok(())
}

/// Supervisor side of one read-only declared endpoint: the sandbox reaches the address only
/// through plain HTTP reads, and every request is recorded for the audit.
pub fn relay_read_only(socket: &Path, endpoint: SocketAddr, log: Log) -> io::Result<()> {
    let listener = UnixListener::bind(socket)?;
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let log = log.clone();
            std::thread::spawn(move || {
                if let Err(e) = read_only_tunnel(client, endpoint, log.as_ref())
                    && !matches!(
                        e.kind(),
                        io::ErrorKind::BrokenPipe
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::UnexpectedEof
                    )
                {
                    eprintln!("stenio run: read-only endpoint {endpoint}: {e}");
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn reply(stream: &mut UnixStream) -> std::io::Result<String> {
        let mut buffer = [0u8; 128];
        let read = stream.read(&mut buffer)?;
        Ok(String::from_utf8_lossy(&buffer[..read]).to_string())
    }

    #[test]
    fn a_read_request_cannot_hide_a_write() {
        assert_eq!(
            read_request("GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
            Some("GET")
        );
        for head in [
            "GET / HTTP/1.1\r\nX-A: y\n\nPOST /reset HTTP/1.1\r\nHost: x\r\n\r\n",
            "GET / HTTP/1.1\r\nX-A: y\r\rPOST /reset HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\nContent-Length : 5\r\n\r\n",
            "GET / HTTP/1.1\r\nX-A: y\r\n Content-Length: 5\r\n\r\n",
            "GET / HTTP/1.1\r\nX-HTTP-Method-Override: DELETE\r\n\r\n",
            "GET / HTTP/1.1\r\nX-HTTP-Method: DELETE\r\n\r\n",
        ] {
            assert_eq!(read_request(head), None, "{head:?}");
        }
    }

    /// The endpoint behind a read-only relay sees one read and no write: the filter closes the
    /// second connection before it reaches the service.
    #[test]
    fn read_only_relay_forwards_a_read_and_refuses_a_write() -> std::io::Result<()> {
        let dir = std::env::temp_dir().join(format!("stenio-relay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let target = listener.local_addr()?;
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = hits.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut buffer = [0u8; 1024];
                let _ = stream.read(&mut buffer);
                seen.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });
        let socket = dir.join("endpoint.sock");
        relay_read_only(&socket, target, Arc::new(|_: &str, _: bool| {}))?;

        let mut read = UnixStream::connect(&socket)?;
        read.set_read_timeout(Some(Duration::from_secs(5)))?;
        read.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")?;
        assert!(reply(&mut read)?.starts_with("HTTP/1.1 200"));

        let mut write = UnixStream::connect(&socket)?;
        write.set_read_timeout(Some(Duration::from_secs(5)))?;
        write.write_all(b"POST /reset HTTP/1.1\r\nContent-Length: 0\r\n\r\n")?;
        assert!(reply(&mut write)?.starts_with("HTTP/1.1 405"));

        // The read's 200 arrived only after the endpoint had counted it; the refused write
        // never opened a connection, so the count is exactly one.
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "the write must never reach the endpoint"
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
