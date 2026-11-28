//! The last filter of every fact: a string that carries a secret shape, or that names a
//! credential, is replaced whole. Applied when a snapshot is written (at the source) and again
//! when it is read, so a snapshot made by anything else is judged too.

use regex::Regex;
use serde_json::{Map, Value};
use std::sync::OnceLock;

pub const WITHHELD: &str = "[withheld]";

fn credential_name() -> Option<&'static Regex> {
    static NAME: OnceLock<Option<Regex>> = OnceLock::new();
    NAME.get_or_init(|| {
        Regex::new(concat!(
            r"(?i:passw|passphrase|passwd|senha|secret|token|credential|api[_-]?key",
            r"|private[_-]?key|access[_-]?key|id_(?:rsa|ed25519|ecdsa|dsa)|\.pem\b|\.kdbx|keepass",
            r"|htpasswd|\.env\b|authorization|bearer |://[^/\s]+:[^/\s]*@)",
            // An environment variable that names a key, in its usual upper case.
            r"|\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:KEY|PASS|PWD|AUTH)(?:_[A-Z0-9]+)*\b",
        ))
        .ok()
    })
    .as_ref()
}

/// The string, or [`WITHHELD`] when any judge objects. A judge that cannot be built objects.
pub fn text(value: &str) -> String {
    let Some(name) = credential_name() else {
        return WITHHELD.to_string();
    };
    let objected = name.is_match(value)
        || crate::hub::hygiene::check(&Value::String(value.to_string())).is_err()
        || value.contains("PRIVATE KEY-----");
    if objected {
        WITHHELD.to_string()
    } else {
        value.to_string()
    }
}

/// Every string and every object key of a document.
pub fn json(value: Value) -> Value {
    match value {
        Value::String(s) => Value::String(text(&s)),
        Value::Array(items) => Value::Array(items.into_iter().map(json).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (text(&k), json(v)))
                .collect::<Map<String, Value>>(),
        ),
        other => other,
    }
}
