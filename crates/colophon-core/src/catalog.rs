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

/// Parts a library declares only when an app that keeps them first opens it, or the owner adds
/// them (`colophon namespace add body.workouts`). Never by default: a new part changes the
/// library's rules, and no library should get one from an update to an app that doesn't use it.
/// One name a line, in order, so that apps can be added side by side.
pub const APP_PARTS: &[&str] = &["body.plans", "body.workouts"];

/// Every catalog namespace.
pub const ALL: [CatalogNamespace; 9] = [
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
        namespace: "library",
        kinds_json: include_str!("../../../kinds/library.kinds.json"),
    },
    DEVICE_DECISIONS,
    DISPLAY_NAMES,
    CatalogNamespace {
        namespace: "library.purchases",
        kinds_json: include_str!("../../../kinds/library.purchases.kinds.json"),
    },
    TIERS,
    CatalogNamespace {
        namespace: "reading.projects",
        kinds_json: include_str!("../../../kinds/reading.projects.kinds.json"),
    },
];

/// The namespaces a new library declares, the same set the apps' shared flow declares
/// (`LibraryCatalog.defaultNamespaces` in Swift): every catalog namespace but display names, tiers
/// and the parts only some apps keep ([`APP_PARTS`]).
pub fn default_namespaces() -> impl Iterator<Item = CatalogNamespace> {
    ALL.into_iter()
        .filter(|n| *n != DISPLAY_NAMES && *n != TIERS && !APP_PARTS.contains(&n.namespace))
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
    fn defaults_leave_out_display_names_and_tiers() {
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
