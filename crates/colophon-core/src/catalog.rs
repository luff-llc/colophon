//! The shared kinds catalog (`kinds/` at the repository root): the namespaces every library
//! declares so that one app's data can point at another's and the person can say which app opens
//! a kind of data. A library made by the CLI and a library made by an app hold the same set.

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

/// Every catalog namespace.
pub const ALL: [CatalogNamespace; 8] = [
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
/// (`LibraryCatalog.defaultNamespaces` in Swift): every catalog namespace but display names, tiers and translations.
pub fn default_namespaces() -> impl Iterator<Item = CatalogNamespace> {
    ALL.into_iter().filter(|n| ![DISPLAY_NAMES, TIERS, TRANSLATIONS].contains(n))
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
