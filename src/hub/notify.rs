//! Notices to the owner's phone through an ntfy topic. A notice carries no secret and no power:
//! its only button opens the approval page. A failed notice never approves or applies anything.

use std::time::Duration;

use super::signers::Notify;

const TIMEOUT: Duration = Duration::from_secs(5);

/// TLS, or loopback for a local server.
fn allowed(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://127.0.0.1:")
}

fn post(target: &Notify, title: &str, body: &str, view: Option<&str>) -> Result<(), String> {
    if !allowed(&target.url) {
        return Err("the notice URL must be https".to_string());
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
