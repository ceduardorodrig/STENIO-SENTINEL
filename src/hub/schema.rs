//! Which of the two hub declarations a file holds, decided from its top-level keys. A loader that
//! is handed the other one says what the file looks like and where its own file lives, instead of
//! reporting only the first field it did not expect.

use std::path::Path;

/// The two declarations a hub file can be. They live in different files and have disjoint keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `hub.toml`: the ledger policy (`lease`, `fleet`, `quota`, …).
    Settings,
    /// `hub-remote.toml`: the address of a served ledger (`url`, `token_file`, `timeout_secs`).
    Client,
}

impl Kind {
    /// How the declaration is named in a diagnosis.
    fn name(self) -> &'static str {
        match self {
            Kind::Settings => "settings file",
            Kind::Client => "hub client config",
        }
    }

    /// The keys that identify it, as an operator would read them off the file.
    fn keys(self) -> &'static str {
        match self {
            Kind::Settings => "lease/fleet/quota",
            Kind::Client => "url/token_file",
        }
    }
}

/// The declaration these top-level keys belong to, when they clearly belong to one. Ambiguous
/// text (neither set, or both) is `None`: the ordinary parse error is then the honest one.
pub fn looks_like(text: &str) -> Option<Kind> {
    let table: toml::Table = toml::from_str(text).ok()?;
    let client = table.contains_key("url") || table.contains_key("token_file");
    let settings = [
        "lease", "fleet", "quota", "accounts", "session", "backup", "attempts", "merge",
    ]
    .iter()
    .any(|key| table.contains_key(*key));
    match (client, settings) {
        (true, false) => Some(Kind::Client),
        (false, true) => Some(Kind::Settings),
        _ => None,
    }
}

/// The sentence a wrong-file parse error carries: what the file looks like, and the path of the
/// file the loader wanted. `None` when the text is not the other known declaration.
pub fn mismatch(text: &str, wanted: Kind, wanted_path: &Path) -> Option<String> {
    let found = looks_like(text)?;
    if found == wanted {
        return None;
    }
    Some(format!(
        "this looks like the {} ({}); the {} is {}",
        found.name(),
        found.keys(),
        wanted.name(),
        wanted_path.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_declaration_is_recognised_by_its_own_keys() {
        assert_eq!(
            looks_like("url = \"https://h\"\ntoken_file = \"t\"\n"),
            Some(Kind::Client)
        );
        assert_eq!(
            looks_like("[lease]\ndefault_ttl_secs = 1\n"),
            Some(Kind::Settings)
        );
        assert_eq!(looks_like("unrelated = true\n"), None);
        assert_eq!(looks_like("url = \"https://h\"\n[lease]\n"), None);
        assert_eq!(looks_like("not toml"), None);
    }

    #[test]
    fn a_client_config_is_named_when_settings_were_wanted() {
        let said = mismatch(
            "url = \"https://h\"\ntoken_file = \"t\"\n",
            Kind::Settings,
            Path::new("/home/e/.config/stenio/hub.toml"),
        )
        .unwrap_or_default();
        assert!(
            said.contains("this looks like the hub client config (url/token_file)"),
            "{said}"
        );
        assert!(said.contains("/home/e/.config/stenio/hub.toml"), "{said}");
    }

    #[test]
    fn a_settings_file_is_named_when_the_client_config_was_wanted() {
        let said = mismatch(
            "[lease]\ndefault_ttl_secs = 1\n",
            Kind::Client,
            Path::new("/home/e/.config/stenio/hub-remote.toml"),
        )
        .unwrap_or_default();
        assert!(
            said.contains("this looks like the settings file (lease/fleet/quota)"),
            "{said}"
        );
        assert!(
            said.contains("/home/e/.config/stenio/hub-remote.toml"),
            "{said}"
        );
    }

    #[test]
    fn the_right_schema_gets_no_excuse() {
        assert_eq!(
            mismatch("url = \"https://h\"\n", Kind::Client, Path::new("x")),
            None
        );
    }
}
