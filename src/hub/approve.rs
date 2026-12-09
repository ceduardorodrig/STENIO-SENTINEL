//! The approval page of the ledger server (GB-410): the owner opens it on the phone, reads the
//! act and signs it with a passkey. It exists only when the signer file has a `[webauthn]`
//! section; otherwise every route answers 404. It takes no bearer token: the signature is the
//! authority, and the id of a grant is random. `Host` and `Origin` are checked, bodies are small,
//! attempts are limited, and the page loads nothing from anywhere else.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as Segment, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use super::grant::{self, Doc};
use super::signers::{Kind, Loaded, Proof, Signers, Trust, WebAuthn, challenge};
use super::store::Store;
use super::{HubResult, now_ms};

const BODY_LIMIT: usize = 16 * 1024;
/// Signature attempts the page accepts in one minute, from everyone together.
const PER_MINUTE: u32 = 20;

const APPROVE_JS: &str = include_str!("approve.js");
const ENROLL_JS: &str = include_str!("enroll.js");

pub struct Page {
    db: PathBuf,
    hosts: Vec<String>,
    trust: Trust,
    /// The minute and the attempts seen in it.
    window: Mutex<(i64, u32)>,
    /// The instant the page believes it is at, when a test pins it. `None` reads the real
    /// clock: the budget must not be able to roll in the middle of a test that floods it,
    /// and it must always roll in production.
    clock: Mutex<Option<i64>>,
}

/// What a request gets back.
#[derive(Debug)]
pub struct Reply {
    pub status: StatusCode,
    pub kind: &'static str,
    pub body: String,
}

fn plain(status: StatusCode, why: &str) -> Reply {
    Reply {
        status,
        kind: "text/plain; charset=utf-8",
        body: why.to_string(),
    }
}

fn ok(kind: &'static str, body: String) -> Reply {
    Reply {
        status: StatusCode::OK,
        kind,
        body,
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn document(title: &str, data: &str, script: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>{title}</title></head><body {data}><main><h1>{title}</h1>{body}\
         <p id=\"result\" role=\"status\"></p></main><script src=\"{script}\"></script>\
         </body></html>"
    )
}

impl Page {
    pub fn new(db: PathBuf, hosts: Vec<String>, trust: Trust) -> Self {
        Page {
            db,
            hosts,
            trust,
            window: Mutex::new((0, 0)),
            clock: Mutex::new(None),
        }
    }

    /// The signer file and its page section, when the host may be asked for it.
    fn open(&self, headers: &HeaderMap) -> Result<(Box<Signers>, WebAuthn), Reply> {
        let host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(|v| super::server::host_name(v).to_ascii_lowercase());
        if !host.is_some_and(|h| self.hosts.contains(&h)) {
            return Err(plain(StatusCode::MISDIRECTED_REQUEST, "host not allowed"));
        }
        if let Loaded::Found(signers) = self.trust.load()
            && let Some(site) = signers.webauthn.clone()
        {
            return Ok((signers, site));
        }
        Err(plain(StatusCode::NOT_FOUND, "not found"))
    }

    fn store(&self) -> HubResult<Store> {
        let mut store = Store::open(&self.db)?;
        store.trust = self.trust.clone();
        Ok(store)
    }

    /// `/approve.js` and `/enroll.js`.
    pub fn script(&self, headers: &HeaderMap, script: &'static str) -> Reply {
        match self.open(headers) {
            Ok(_) => ok("text/javascript; charset=utf-8", script.to_string()),
            Err(reply) => reply,
        }
    }

    pub fn enroll(&self, headers: &HeaderMap) -> Reply {
        let (_, site) = match self.open(headers) {
            Ok(found) => found,
            Err(reply) => return reply,
        };
        let body = "<p>This page creates a passkey on this device and prints the entry for the \
                    signer file. It changes nothing on the server: only the owner, as root, adds \
                    the entry.</p><p><button id=\"go\" type=\"button\">Create passkey</button></p>\
                    <pre id=\"entry\" style=\"white-space:pre-wrap;word-break:break-all\"></pre>";
        let data = format!("data-rp=\"{}\"", escape(&site.rp_id));
        ok(
            "text/html; charset=utf-8",
            document("Stenio owner enrollment", &data, "/enroll.js", body),
        )
    }

    /// `/approve`: every request that still waits, each with the one link that approves it. A
    /// phone that opened a notice can review the whole batch here.
    pub fn list(&self, headers: &HeaderMap) -> Reply {
        if let Err(reply) = self.open(headers) {
            return reply;
        }
        let now = now_ms();
        let found = self.store().and_then(|mut store| {
            store.read(|c| {
                if !grant::table_exists(c)? {
                    return Ok(Vec::new());
                }
                let sql = if grant::has_batch_column(c)? {
                    "SELECT id, doc FROM grants \
                     WHERE state = 'pending' AND (batch IS NULL OR act = 'batch') \
                     ORDER BY created ASC LIMIT 50"
                } else {
                    "SELECT id, doc FROM grants WHERE state = 'pending' \
                     ORDER BY created ASC LIMIT 50"
                };
                let mut stmt = c.prepare(sql)?;
                let rows =
                    stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
                let mut items = Vec::new();
                for row in rows {
                    let (id, text) = row?;
                    if let Ok(doc) = Doc::parse(&text)
                        && Doc::instant(&doc.approve_before).is_ok_and(|end| end > now)
                    {
                        items.push((id, doc));
                    }
                }
                Ok(items)
            })
        });
        let Ok(items) = found else {
            return plain(StatusCode::NOT_FOUND, "not found");
        };
        let mut body = if items.is_empty() {
            "<p>No request is waiting.</p>".to_string()
        } else {
            format!(
                "<p>{} request(s) wait for the owner. Open one, read it, then approve it with the \
                 passkey on this device.</p><ul>",
                items.len()
            )
        };
        for (id, doc) in &items {
            body.push_str(&format!(
                "<li><a href=\"/approve/{}\">{}</a><br>Asked by {} ({}) until {}.<br>\
                 Reason, written by an agent (not verified): {}</li>",
                escape(id),
                escape(&doc.summary()),
                escape(&doc.requested_by),
                escape(&doc.client),
                escape(&doc.approve_before),
                escape(&doc.reason)
            ));
        }
        if !items.is_empty() {
            body.push_str("</ul>");
        }
        ok(
            "text/html; charset=utf-8",
            document("Stenio owner approvals", "", "/approve.js", &body),
        )
    }

    pub fn show(&self, headers: &HeaderMap, id: &str) -> Reply {
        let (signers, site) = match self.open(headers) {
            Ok(found) => found,
            Err(reply) => return reply,
        };
        let now = now_ms();
        let found = self.store().and_then(|mut store| {
            store.read(|c| {
                let stored = grant::row(c, id)?;
                let parsed = Doc::parse(&stored.doc).ok();
                let question = parsed
                    .as_ref()
                    .filter(|d| d.act == grant::ANSWER)
                    .and_then(|d| {
                        let qid = d.params.get("question")?.as_i64()?;
                        let (sha, text, _) = grant::question_digest(c, qid).ok()?;
                        Some((sha == d.text("question_sha256")).then_some(text))
                    });
                let mut batch_docs = Vec::new();
                if let Some(ref d) = parsed
                    && d.act == grant::BATCH
                {
                    for entry in d.batch_items() {
                        if let Ok(item_row) = grant::row(c, &entry.id)
                            && let Ok(item_doc) = Doc::parse(&item_row.doc)
                        {
                            batch_docs.push((entry.id, item_row.state, item_doc));
                        }
                    }
                }
                Ok((stored, question, batch_docs))
            })
        });
        let Ok((stored, question, batch_docs)) = found else {
            return plain(StatusCode::NOT_FOUND, "not found");
        };
        let Ok(doc) = Doc::parse(&stored.doc) else {
            return plain(StatusCode::NOT_FOUND, "not found");
        };
        let open = stored.state == "pending"
            && Doc::instant(&doc.approve_before).is_ok_and(|end| end > now);
        let credentials: Vec<&str> = signers
            .signer
            .iter()
            .filter(|s| s.kind == Kind::Webauthn && s.active(now))
            .filter_map(|s| s.credential_id.as_deref())
            .collect();
        let mut body = format!("<p><strong>{}</strong></p>", escape(&doc.summary()));
        if doc.act == grant::BATCH {
            body.push_str(&format!(
                "<p>Batch digest (SHA-256): <code id=\"batch-digest\">{}</code></p>\
                 <ol id=\"batch-items\">",
                escape(doc.text("batch_sha256"))
            ));
            for (item_id, item_state, item_doc) in &batch_docs {
                body.push_str(&format!(
                    "<li data-item=\"{}\"><strong>{}</strong>: {}<br>\
                     <small>State: {} &middot; Reason (agent-written, not verified): {}</small>",
                    escape(item_id),
                    escape(&item_doc.act),
                    escape(&item_doc.summary()),
                    escape(item_state),
                    escape(&item_doc.reason),
                ));
                if item_doc.act == grant::PATCH_APPLY {
                    let anchors = item_doc.anchors();
                    if !anchors.is_empty() {
                        body.push_str(&format!(
                            "<br><strong>Trust anchor edit: {}</strong>",
                            escape(&anchors.join(", "))
                        ));
                    }
                }
                if open && item_state == "pending" {
                    body.push_str(&format!(
                        " <button type=\"button\" class=\"revoke\" data-item=\"{}\">Revoke item</button>",
                        escape(item_id)
                    ));
                }
                body.push_str("</li>");
            }
            body.push_str("</ol>");
        }
        match question {
            Some(Some(text)) => body.push_str(&format!(
                "<p>Question, written by an agent:</p><blockquote>{}</blockquote>",
                escape(&text)
            )),
            Some(None) => body.push_str(
                "<p><strong>The question changed after this request. Do not approve.</strong></p>",
            ),
            None => {}
        }
        body.push_str(&format!(
            "<p>Reason, written by an agent (not verified):</p><blockquote>{}</blockquote>\
             <p>Asked by {} ({}). Approve before {}.</p><p>State: {}</p>",
            escape(&doc.reason),
            escape(&doc.requested_by),
            escape(&doc.client),
            escape(&doc.approve_before),
            if open { "waiting" } else { "closed" }
        ));
        let mut data = String::new();
        if open {
            let button_label = if doc.act == grant::BATCH {
                "Approve batch with passkey"
            } else {
                "Approve with passkey"
            };
            body.push_str(&format!(
                "<p><button id=\"go\" type=\"button\">{button_label}</button></p>\
                 <p>To refuse, close this page: the request expires.</p>"
            ));
            let batch_attr = if doc.act == grant::BATCH {
                format!(" data-batch=\"{}\"", escape(id))
            } else {
                String::new()
            };
            data = format!(
                "data-rp=\"{}\" data-challenge=\"{}\" data-credentials=\"{}\"{batch_attr}",
                escape(&site.rp_id),
                challenge(stored.doc.as_bytes()),
                escape(&credentials.join(" "))
            );
        }
        ok(
            "text/html; charset=utf-8",
            document("Stenio owner approval", &data, "/approve.js", &body),
        )
    }

    /// The instant this page reads: the pinned one in a test, the wall clock everywhere else.
    fn now(&self) -> i64 {
        let pinned = self
            .clock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pinned.unwrap_or_else(now_ms)
    }

    /// Pins the page to one instant, so a flood of attempts meets one minute budget.
    #[cfg(test)]
    pub fn pin_clock(&self, at: i64) {
        *self
            .clock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(at);
    }

    fn admitted(&self, now: i64) -> bool {
        let minute = now / 60_000;
        let mut window = self
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if window.0 != minute {
            *window = (minute, 0);
        }
        window.1 += 1;
        window.1 <= PER_MINUTE
    }

    /// Revokes one item from a pending batch before the owner signs, returning the updated digest
    /// and passkey challenge.
    pub fn revoke_item(&self, headers: &HeaderMap, id: &str, item_id: &str) -> Reply {
        let (_, site) = match self.open(headers) {
            Ok(found) => found,
            Err(reply) => return reply,
        };
        let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
        if origin != Some(site.origin.trim_end_matches('/')) {
            return plain(StatusCode::FORBIDDEN, "origin not allowed");
        }
        if !self.admitted(now_ms()) {
            return plain(StatusCode::TOO_MANY_REQUESTS, "wait a minute");
        }
        let done = self
            .store()
            .and_then(|mut store| grant::reject_batch_item(&mut store, id, item_id));
        let (status, answer) = match done {
            Ok(answer) => (StatusCode::OK, answer),
            Err(e) => (StatusCode::CONFLICT, e.to_json()),
        };
        Reply {
            status,
            kind: "application/json",
            body: answer.to_string(),
        }
    }

    pub fn submit(&self, headers: &HeaderMap, id: &str, body: &[u8]) -> Reply {
        let (_, site) = match self.open(headers) {
            Ok(found) => found,
            Err(reply) => return reply,
        };
        let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
        if origin != Some(site.origin.trim_end_matches('/')) {
            return plain(StatusCode::FORBIDDEN, "origin not allowed");
        }
        if body.len() > BODY_LIMIT {
            return plain(StatusCode::PAYLOAD_TOO_LARGE, "too large");
        }
        if !self.admitted(self.now()) {
            return plain(StatusCode::TOO_MANY_REQUESTS, "wait a minute");
        }
        let proof = match serde_json::from_slice::<Value>(body)
            .ok()
            .map(|mut v| {
                v["kind"] = json!("webauthn");
                v
            })
            .and_then(|v| serde_json::from_value::<Proof>(v).ok())
        {
            Some(proof) => proof,
            None => return plain(StatusCode::BAD_REQUEST, "expected a passkey assertion"),
        };
        let done = self
            .store()
            .and_then(|mut store| grant::submit_at(&mut store, id, &proof, now_ms()));
        let (status, answer) = match done {
            Ok(answer) => (StatusCode::OK, answer),
            Err(e) => (StatusCode::CONFLICT, e.to_json()),
        };
        Reply {
            status,
            kind: "application/json",
            body: answer.to_string(),
        }
    }
}

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        let headers = [
            (header::CONTENT_TYPE, self.kind),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'self'; connect-src 'self'; \
                 style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; \
                 frame-ancestors 'none'",
            ),
        ];
        (self.status, headers, self.body).into_response()
    }
}

async fn blocking(work: impl FnOnce() -> Reply + Send + 'static) -> Reply {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|_| plain(StatusCode::INTERNAL_SERVER_ERROR, "operation failed"))
}

pub fn routes(page: Page) -> Router {
    Router::new()
        .route(
            "/approve.js",
            get(|State(p): State<Arc<Page>>, h: HeaderMap| async move {
                p.script(&h, APPROVE_JS)
            }),
        )
        .route(
            "/enroll.js",
            get(|State(p): State<Arc<Page>>, h: HeaderMap| async move {
                p.script(&h, ENROLL_JS)
            }),
        )
        .route(
            "/enroll",
            get(|State(p): State<Arc<Page>>, h: HeaderMap| async move { p.enroll(&h) }),
        )
        .route(
            "/approve",
            get(|State(p): State<Arc<Page>>, h: HeaderMap| async move {
                blocking(move || p.list(&h)).await
            }),
        )
        .route(
            "/approve/{id}",
            get(
                |State(p): State<Arc<Page>>, Segment(id): Segment<String>, h: HeaderMap| async move {
                    blocking(move || p.show(&h, &id)).await
                },
            )
            .post(
                |State(p): State<Arc<Page>>,
                 Segment(id): Segment<String>,
                 h: HeaderMap,
                 body: Bytes| async move {
                    blocking(move || p.submit(&h, &id, &body)).await
                },
            ),
        )
        .route(
            "/approve/{id}/revoke/{item}",
            post(
                |State(p): State<Arc<Page>>,
                 Segment((id, item)): Segment<(String, String)>,
                 h: HeaderMap| async move {
                    blocking(move || p.revoke_item(&h, &id, &item)).await
                },
            ),
        )
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .with_state(Arc::new(page))
}
