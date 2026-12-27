//! The shared kinds catalog (`kinds/` at the repository root): the namespaces every library
//! declares so that one app's data can point at another's and the person can say which app opens
//! a kind of data. A library made by the CLI and a library made by an app hold the same set.
//! Some parts belong to one kind of app ([`APP_PARTS`]): only such an app, or the owner, adds them.

use crate::v05::write::records::NamespaceDeclaration;

/// A catalog namespace: its name and its kind documents, as `kinds/<namespace>.kinds.json` holds them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogNamespace {
    /// The namespace's name.
    pub namespace: &'static str,
    /// Its kind documents as a JSON array.
    pub kinds_json: &'static str,
}

/// Display-name metadata, declared only when the owner chooses to share names.
pub const DISPLAY_NAMES: CatalogNamespace = CatalogNamespace {
    namespace: "library.names",
    kinds_json: include_str!("../../../kinds/library.names.kinds.json"),
};

/// What each device decided, as records it signs (`crate::device::records`): the person's choice
/// for a pair of libraries, a finished bring-in, the passkey nudge. Never kept in app files.
pub const DEVICE_DECISIONS: CatalogNamespace = CatalogNamespace {
    namespace: "library.devices",
    kinds_json: include_str!("../../../kinds/library.devices.kinds.json"),
};

/// From where each part of the library can be opened ([`crate::tier`]), declared when the owner
/// first lets one be opened beyond its own computer.
pub const TIERS: CatalogNamespace = CatalogNamespace {
    namespace: "library.tiers",
    kinds_json: include_str!("../../../kinds/library.tiers.kinds.json"),
};

/// How records of one kind read as records of another, declared when the first translation is
/// installed.
pub const TRANSLATIONS: CatalogNamespace = CatalogNamespace {
    namespace: "library.translations",
    kinds_json: include_str!("../../../kinds/library.translations.kinds.json"),
};

/// The apps that have used a library, and which one opens each kind of data.
pub const LIBRARY: &str = "library";

/// Parts a library declares only when an app that keeps them first opens it, or the owner adds
/// them (`colophon namespace add body.workouts`). Never by default: a new part changes the
/// library's rules, and no library should get one from an update to an app that doesn't use it.
/// One name a line, in order, so that apps can be added side by side.
pub const APP_PARTS: &[&str] = &["body.plans", "body.workouts"];

/// Every catalog namespace.
pub const ALL: [CatalogNamespace; 10] = [
    CatalogNamespace {
        namespace: "body.plans",
        kinds_json: include_str!("../../../kinds/body.plans.kinds.json"),
    },
    CatalogNamespace {
        namespace: "body.workouts",
        kinds_json: include_str!("../../../kinds/body.workouts.kinds.json"),
    },
    CatalogNamespace {
        namespace: "connections",
        kinds_json: include_str!("../../../kinds/connections.kinds.json"),
    },
    CatalogNamespace {
        namespace: LIBRARY,
        kinds_json: include_str!("../../../kinds/library.kinds.json"),
    },
    DEVICE_DECISIONS,
    DISPLAY_NAMES,
    CatalogNamespace {
        namespace: "library.purchases",
        kinds_json: include_str!("../../../kinds/library.purchases.kinds.json"),
    },
    TIERS,
    TRANSLATIONS,
    CatalogNamespace {
        namespace: "reading.projects",
        kinds_json: include_str!("../../../kinds/reading.projects.kinds.json"),
    },
];

/// The namespaces a new library declares, the same set the apps' shared flow declares
/// (`LibraryCatalog.defaultNamespaces` in Swift): every catalog namespace but display names, tiers, translations
/// and the parts only some apps keep ([`APP_PARTS`]).
pub fn default_namespaces() -> impl Iterator<Item = CatalogNamespace> {
    ALL.into_iter().filter(|n| {
        ![DISPLAY_NAMES, TIERS, TRANSLATIONS].contains(n) && !APP_PARTS.contains(&n.namespace)
    })
}

/// Look up a catalog namespace by name.
pub fn namespace(name: &str) -> Option<CatalogNamespace> {
    ALL.into_iter().find(|n| n.namespace == name)
}

impl CatalogNamespace {
    /// The kind documents, sorted by name as a declaration stores them.
    pub fn kinds(&self) -> Vec<serde_json::Value> {
        let mut kinds: Vec<serde_json::Value> =
            serde_json::from_str(self.kinds_json).expect("catalog kinds are a JSON array");
        kinds.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        kinds
    }

    /// A declaration of this namespace with no members named.
    pub fn declaration(&self) -> NamespaceDeclaration {
        NamespaceDeclaration {
            namespace: self.namespace.to_owned(),
            kinds: self.kinds(),
            members: Vec::new(),
        }
    }
}

/// The kinds a new library declares where an older one had `carried`: the catalog's own document
/// where that is a later version. A library never changes a kind it has declared, so moving to a
/// new one is when its shared kinds catch up.
pub fn caught_up(name: &str, carried: &[serde_json::Value]) -> Vec<serde_json::Value> {
    let ours = namespace(name).map(|n| n.kinds()).unwrap_or_default();
    let version = |kind: &serde_json::Value| kind["version"].as_u64().unwrap_or_default();
    let later = |had: &serde_json::Value| {
        ours.iter().find(|k| k["name"] == had["name"] && version(k) > version(had)).cloned()
    };
    carried.iter().map(|had| later(had).unwrap_or_else(|| had.clone())).collect()
}

/// The default catalog namespaces a library's declared namespaces lack, in catalog order.
/// `declared` is `Account::declared_namespaces()`.
pub fn missing(declared: &serde_json::Value) -> Vec<CatalogNamespace> {
    let names: Vec<&str> = declared
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| d["namespace"].as_str())
        .collect();
    default_namespaces()
        .filter(|n| !names.contains(&n.namespace))
        .collect()
}

/// The link that opens the record `reference` (a `ref`, see `v05::kinds::valid_ref`) in the app whose
/// `library.app` link template is `template`: `SCHEME://record/{namespace}/{kind}/{id}?anchor={anchor}`.
/// Each value is percent-encoded; the anchor is base64url JSON, empty when the ref has none.
/// `None` for a malformed ref, or a template that is not a link to an app or a site: it is another
/// app's record, so a scheme a page would run or read a file with, or one that names an Android
/// component or its data, is never followed.
pub fn record_link(template: &str, reference: &serde_json::Value) -> Option<String> {
    use base64::engine::{general_purpose::URL_SAFE_NO_PAD, Engine};
    if !crate::v05::kinds::valid_ref(reference) {
        return None;
    }
    let (scheme, rest) = template.split_once("://")?;
    let named = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    let runs = [
        "javascript",
        "data",
        "vbscript",
        "file",
        "blob",
        "about",
        "intent",
        "android-app",
        "content",
    ]
    .contains(&scheme.to_ascii_lowercase().as_str());
    if !named || runs || template.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let text = |key: &str| {
        let value = reference[key].as_str().unwrap_or("");
        let mut out = String::with_capacity(value.len());
        for b in value.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                out.push(char::from(b));
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    };
    let anchor = match reference.get("anchor") {
        Some(a) => URL_SAFE_NO_PAD.encode(crate::v05::encoding::canonical(a).ok()?),
        None => String::new(),
    };
    // Encoded values hold no braces, so none of them can stand in for a later placeholder.
    let rest = rest
        .replace("{namespace}", &text("namespace"))
        .replace("{kind}", &text("kind"))
        .replace("{id}", &text("id"))
        .replace("{anchor}", &anchor);
    Some(format!("{scheme}://{rest}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn every_catalog_file_parses_and_names_its_kinds() {
        for n in ALL {
            let kinds = n.kinds();
            assert!(!kinds.is_empty(), "{}", n.namespace);
            assert!(
                kinds.iter().all(|k| k["name"].is_string()),
                "{}",
                n.namespace
            );
        }
    }

    #[test]
    fn app_parts_are_in_the_catalog_and_never_declared_by_default() {
        for part in APP_PARTS {
            assert!(namespace(part).is_some(), "{part}");
            assert!(default_namespaces().all(|n| n.namespace != *part), "{part}");
        }
        // Their kinds are documents the core takes as written.
        for n in ALL {
            assert!(
                crate::v05::kinds::Kinds::parse(n.kinds()).is_ok(),
                "{}",
                n.namespace
            );
        }
    }

    #[test]
    fn defaults_leave_out_what_is_declared_when_first_used() {
        let names: Vec<_> = default_namespaces().map(|n| n.namespace).collect();
        assert_eq!(
            names,
            [
                "connections",
                "library",
                "library.devices",
                "library.purchases",
                "reading.projects"
            ]
        );
    }

    #[test]
    fn a_link_is_only_one_to_an_app_or_a_site() {
        let r = serde_json::json!({"namespace": "notes", "kind": "note", "id": "a b", "anchor": {"at": 1}});
        assert_eq!(
            record_link(
                "app://record/{namespace}/{kind}/{id}?anchor={anchor}",
                &r
            )
            .as_deref(),
            Some("app://record/notes/note/a%20b?anchor=eyJhdCI6MX0")
        );
        for scheme in ["javascript", "file", "Intent", "android-app", "content", "1a"] {
            assert_eq!(record_link(&format!("{scheme}://x/{{id}}"), &r), None);
        }
    }

    #[test]
    fn a_new_library_takes_the_later_document_of_a_shared_kind() {
        let kind = |name: &str, version: u64| serde_json::json!({"name": name, "version": version});
        let carried = [kind("app", 1), kind("default", 9), kind("mine", 1)];
        let found = caught_up(LIBRARY, &carried);
        assert_eq!(found[0], namespace(LIBRARY).unwrap().kinds()[0]);
        assert_eq!(found[1..], carried[1..]);
        assert_eq!(caught_up("notes", &carried), carried);
    }

    #[test]
    fn every_catalog_file_is_listed() {
        let kinds = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../kinds");
        let mut files: Vec<String> = std::fs::read_dir(kinds)
            .unwrap()
            .filter_map(|e| e.unwrap().file_name().to_str()?.strip_suffix(".kinds.json").map(Into::into))
            .collect();
        files.sort();
        let mut listed: Vec<&str> = ALL.iter().map(|n| n.namespace).collect();
        listed.sort_unstable();
        assert_eq!(files, listed);
    }

    #[test]
    fn missing_lists_only_undeclared_defaults() {
        let declared = serde_json::json!([{"namespace": "library"}, {"namespace": "notes"}]);
        let names: Vec<_> = missing(&declared)
            .into_iter()
            .map(|n| n.namespace)
            .collect();
        assert_eq!(
            names,
            [
                "connections",
                "library.devices",
                "library.purchases",
                "reading.projects"
            ]
        );
    }
}
