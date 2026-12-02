//! Notices to the owner's phone through an ntfy topic. A notice carries no secret and no power:
//! its only button opens the approval page. A failed notice never approves or applies anything.

use std::time::Duration;

use super::signers::Notify;

const TIMEOUT: Duration = Duration::from_secs(5);

/// TLS, loopback for a local server, or plain HTTP on the tailnet (GB-524): a phone that cannot
/// use `tailscale serve` still needs a notice, and a `100.64.0.0/10` address or a `*.ts.net`
/// name never routes through the public internet.
fn allowed(url: &str) -> bool {
    if url.starts_with("https://") {
        return true;
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else {
        authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host)
            .trim_end_matches('.')
    };
    if ["127.0.0.1", "localhost", "::1"].contains(&host.to_ascii_lowercase().as_str()) {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        let o = ip.octets();
        if o[0] == 100 && (64..=127).contains(&o[1]) {
            return true;
        }
    }
    let lower = host.to_ascii_lowercase();
    lower.len() > ".ts.net".len() && lower.ends_with(".ts.net")
}

fn post(target: &Notify, title: &str, body: &str, view: Option<&str>) -> Result<(), String> {
    if !allowed(&target.url) {
        return Err("the notice URL must be https, loopback or a tailnet name".to_string());
    }
    let agent = ureq::AgentBuilder::new()
        .timeout(TIMEOUT)
        .redirects(0)
        .build();
    let mut request = agent.post(&target.url).set("Title", title);
    // A view button opens a page; ntfy `http` actions would let the notice itself act.
    if let Some(url) = view.filter(|u| !u.contains([',', ';', '\n'])) {
        request = request.set("Actions", &format!("view, Review, {url}"));
    }
    if let Some(file) = &target.token_file {
        let token = std::fs::read_to_string(file)
            .map_err(|e| format!("cannot read {}: {e}", file.display()))?;
        request = request.set("Authorization", &format!("Bearer {}", token.trim()));
    }
    // The error of the client library may quote the request: only its kind is reported.
    request.send_string(body).map_err(|e| match e {
        ureq::Error::Status(status, _) => format!("HTTP {status}"),
        ureq::Error::Transport(t) => t.kind().to_string(),
    })?;
    Ok(())
}

pub fn send(target: &Notify, title: &str, body: &str, view: Option<&str>) {
    if let Err(why) = post(target, title, body, view) {
        eprintln!("stenio hub: the owner was not notified: {why}");
    }
}

#[cfg(test)]
mod tests {
    use super::allowed;

    #[test]
    fn notices_reach_https_loopback_and_the_tailnet_only() {
        for url in [
            "https://ntfy.example/topic",
            "http://127.0.0.1:8080/topic",
            "http://localhost:8080/topic",
            "http://[::1]:8080/topic",
            "http://100.64.0.1:8080/topic",
            "http://100.127.255.254/topic",
            "http://server.example.ts.net:8080/topic",
            "http://SERVER.EXAMPLE.TS.NET/topic",
        ] {
            assert!(allowed(url), "{url} must be allowed");
        }
        for url in [
            "http://ntfy.example/topic",
            "http://100.63.255.255/topic",
            "http://100.128.0.1/topic",
            "http://100.example.ts.net.evil/topic",
            "http://ts.net/topic",
            "ftp://100.64.0.1/topic",
        ] {
            assert!(!allowed(url), "{url} must be refused");
        }
    }
}
