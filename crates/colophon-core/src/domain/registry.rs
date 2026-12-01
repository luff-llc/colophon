//! Client-local composition of statically supplied domain reducers.
use super::{AdmittedOperation, AuthorContext, Spec};
use crate::model::MemberKind;
use crate::v05::terms::{valid_kind, valid_namespace};
use crate::{ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

/// Discriminator of the public JSON contract in `contracts/domain-module/`.
pub const MANIFEST_FORMAT: &str = "colophon/domain-module/1";

/// Installed modules and their SDK-facing contracts.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegistryManifest {
    /// The manifest wire-format discriminator.
    pub format: String,
    /// In stable module-ID order.
    pub modules: Vec<ModuleManifest>,
}

/// Identity used to decide whether a device-local saved projection can be reused.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModuleVersion {
    /// Stable identifier owned by the publisher.
    pub module_id: String,
    /// Version of the reducer's replay semantics.
    pub rules_version: u32,
    /// Version of its serialized projection.
    pub cache_version: u32,
}

/// One statically linked module may serve several namespaces.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ModuleManifest {
    /// Module identity, replay rules and projection format.
    #[serde(flatten)]
    pub version: ModuleVersion,
    /// The complete set of namespaces served by this module.
    pub namespaces: Vec<NamespaceManifest>,
}

/// The public commands and queries of one namespace.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NamespaceManifest {
    /// Namespace as it appears in the account's genesis.
    pub namespace: String,
    /// Domain commands using local wire names.
    pub operations: Vec<Spec>,
    /// Domain queries and their successful result schemas.
    pub queries: Vec<QuerySpec>,
}

impl NamespaceManifest {
    /// Command tool descriptions, using the existing discovery format.
    pub fn operations(&self) -> Vec<Spec> {
        self.operations.clone()
    }
    /// Query tool descriptions, using the existing discovery format.
    pub fn queries(&self) -> Vec<Spec> {
        self.queries.iter().map(|q| q.spec.clone()).collect()
    }
}

/// A named query, including both sides of its JSON interface.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuerySpec {
    /// Wire name, description and input schema.
    #[serde(flatten)]
    pub spec: Spec,
    /// JSON Schema of the successful domain value.
    pub result_schema: Value,
}

/// An app-owned reducer linked into a client. Methods must be deterministic and independent
/// of the host. The core retains the signed records and supplies authenticated author context.
pub trait AppDomain: Send + Sync + 'static {
    /// The module's complete public contract. The registry takes a snapshot at registration.
    fn manifest(&self) -> ModuleManifest;

    /// A new serializable projection for an empty namespace.
    fn initial_state(&self, namespace: &str) -> Value;

    /// Apply one supported operation, including a validated child of an import batch.
    /// The baseline flag is supplied by the authenticated import sidecar.
    fn apply(
        &self,
        namespace: &str,
        state: &mut Value,
        op: &AdmittedOperation,
        context: &AuthorContext,
        baseline: bool,
    );

    /// Return the successful value described by the query's result schema. The account
    /// wraps named results with their revision. A compatibility `read` returns its raw view.
    fn query(&self, namespace: &str, state: &Value, name: &str, args: &Value) -> Result<Value>;

    /// Optional command-specific validation in addition to the schema's basic shape checks.
    fn validate_command(&self, _namespace: &str, _kind: &str, _payload: &Value) -> bool {
        true
    }

    /// Optional local author-role fence, applied within the protocol's grant.
    fn role_allows(&self, _namespace: &str, _kind: &str, _member: MemberKind) -> bool {
        true
    }

    /// Whether an existing object or tombstone occupies an import destination.
    fn identity_exists(
        &self,
        _namespace: &str,
        _state: &Value,
        _category: &str,
        _id: &str,
    ) -> bool {
        false
    }

    /// Category of a command's object ID, for import reservations.
    fn identity_category(&self, _namespace: &str, _kind: &str) -> &str {
        "object"
    }

    /// Whether a command creates an object with the payload's `id`.
    fn creates_identity(&self, _namespace: &str, _kind: &str, _payload: &Value) -> bool {
        false
    }

    /// Optional short summary of a command for the activity ledger.
    fn write_phrase(&self, _namespace: &str, _kind: &str) -> Option<&'static str> {
        None
    }
}

struct Installed {
    manifest: ModuleManifest,
    handler: Option<Arc<dyn AppDomain>>,
}

#[derive(Clone, Default)]
struct Modules {
    installed: BTreeMap<String, Arc<Installed>>,
    // Namespace -> (module ID, index within that module's manifest).
    namespaces: BTreeMap<String, (String, usize)>,
}

/// A client-local registry. Clones share immutable module registrations. Registering a module
/// affects future clones only. The default includes the stock domains selected at build time.
#[derive(Clone)]
pub struct DomainRegistry(Arc<Modules>);

impl Default for DomainRegistry {
    fn default() -> Self {
        static DEFAULT: OnceLock<DomainRegistry> = OnceLock::new();
        DEFAULT
            .get_or_init(|| {
                let mut registry = Self::empty();
                for namespace in super::NAMESPACES {
                    if let Some(module) = super::module(namespace) {
                        registry.insert_builtin(module.as_ref());
                    }
                }
                registry
            })
            .clone()
    }
}

impl DomainRegistry {
    /// Start with no domains installed.
    pub fn empty() -> Self {
        Self(Arc::default())
    }

    /// Install a module supplied by this binary. Duplicate identities, namespaces and tool
    /// names are rejected before modifying the registry.
    pub fn register(&mut self, domain: impl AppDomain) -> Result<()> {
        self.register_shared(Arc::new(domain))
    }

    /// Install an already shared app module.
    pub fn register_shared(&mut self, domain: Arc<dyn AppDomain>) -> Result<()> {
        let manifest = domain.manifest();
        self.insert(manifest, domain)
    }

    /// Install one of the stock domains enabled by this build into a selected registry.
    pub fn register_builtin(&mut self, namespace: &str) -> Result<()> {
        let module = super::module(namespace)
            .ok_or_else(|| crate::Error(format!("Built-in domain unavailable: {namespace}")))?;
        ensure(
            self.module(namespace).is_none() && !self.0.installed.contains_key(namespace),
            "Domain already registered",
        )?;
        self.insert_builtin(module.as_ref());
        Ok(())
    }

    fn insert_builtin(&mut self, module: &dyn super::DomainModule) {
        let ns = module.namespace();
        let queries = module
            .queries()
            .into_iter()
            .map(|spec| QuerySpec {
                result_schema: super::builtin_results::builtin_result_schema(ns, &spec.name),
                spec,
            })
            .collect();
        let manifest = ModuleManifest {
            version: ModuleVersion {
                module_id: ns.into(),
                rules_version: 1,
                cache_version: super::REDUCER_SCHEMA,
            },
            namespaces: vec![NamespaceManifest {
                namespace: ns.into(),
                operations: module.operations(),
                queries,
            }],
        };
        self.store(manifest, None);
    }

    fn insert(&mut self, manifest: ModuleManifest, handler: Arc<dyn AppDomain>) -> Result<()> {
        let version = &manifest.version;
        ensure(
            !version.module_id.trim().is_empty()
                && version.rules_version > 0
                && version.cache_version > 0,
            "Module identity and positive versions required",
        )?;
        ensure(
            !self.0.installed.contains_key(&version.module_id),
            "Duplicate module ID",
        )?;
        ensure(!manifest.namespaces.is_empty(), "Module has no namespaces")?;
        let mut namespaces = BTreeSet::new();
        for ns in &manifest.namespaces {
            ensure(
                valid_namespace(&ns.namespace) && !ns.namespace.starts_with("colophon."),
                "Invalid or reserved module namespace",
            )?;
            ensure(
                !ns.namespace.contains("__") && !ns.namespace.ends_with('_'),
                "Namespace conflicts with the double-underscore tool separator",
            )?;
            ensure(
                self.module(&ns.namespace).is_none() && namespaces.insert(&ns.namespace),
                "Duplicate module namespace",
            )?;
            let mut names = BTreeSet::new();
            for spec in ns
                .operations
                .iter()
                .chain(ns.queries.iter().map(|q| &q.spec))
            {
                ensure(
                    valid_kind(&spec.name)
                        && !spec.name.starts_with("colophon.")
                        && !crate::imports::query_names().contains(&spec.name.as_str()),
                    "Invalid or reserved tool name",
                )?;
                ensure(
                    names.insert(&spec.name),
                    "Duplicate tool name in module namespace",
                )?;
                ensure(
                    spec.input_schema.is_object(),
                    "Tool input schema must be a JSON object",
                )?;
            }
            ensure(
                ns.queries.iter().all(|q| q.result_schema.is_object()),
                "Query result schema must be a JSON object",
            )?;
        }
        self.store(manifest, Some(handler));
        Ok(())
    }

    fn store(&mut self, manifest: ModuleManifest, handler: Option<Arc<dyn AppDomain>>) {
        let id = manifest.version.module_id.clone();
        let modules = Arc::make_mut(&mut self.0);
        for (index, ns) in manifest.namespaces.iter().enumerate() {
            modules
                .namespaces
                .insert(ns.namespace.clone(), (id.clone(), index));
        }
        modules
            .installed
            .insert(id, Arc::new(Installed { manifest, handler }));
    }

    /// The JSON-serializable public manifest for this binary's registry.
    pub fn manifest(&self) -> RegistryManifest {
        RegistryManifest {
            format: MANIFEST_FORMAT.into(),
            modules: self
                .0
                .installed
                .values()
                .map(|m| m.manifest.clone())
                .collect(),
        }
    }

    /// Installed namespaces in deterministic order.
    pub fn namespaces(&self) -> impl Iterator<Item = &str> {
        self.0.namespaces.keys().map(String::as_str)
    }

    fn lookup(&self, ns: &str) -> Option<(&Installed, usize)> {
        let (id, index) = self.0.namespaces.get(ns)?;
        Some((self.0.installed.get(id)?, *index))
    }

    /// Installed command and query contracts for a namespace.
    pub fn module(&self, ns: &str) -> Option<&NamespaceManifest> {
        let (module, index) = self.lookup(ns)?;
        module.manifest.namespaces.get(index)
    }

    /// Identity and cache compatibility for a namespace.
    pub fn version(&self, ns: &str) -> Option<ModuleVersion> {
        self.lookup(ns)
            .map(|(module, _)| module.manifest.version.clone())
    }

    pub(crate) fn handler(&self, ns: &str) -> Option<&dyn AppDomain> {
        self.lookup(ns)?.0.handler.as_deref()
    }

    pub(crate) fn builtin(&self, ns: &str) -> bool {
        self.lookup(ns)
            .is_some_and(|(module, _)| module.handler.is_none())
    }

    /// Whether a registered command's payload satisfies the schema and module validator.
    pub fn validate_command(&self, ns: &str, kind: &str, payload: &Value) -> bool {
        self.check_command(ns, kind, payload) == Some(true)
    }

    /// Unknown record kinds can still be authored and retained by generic clients.
    pub(crate) fn check_command(&self, ns: &str, kind: &str, payload: &Value) -> Option<bool> {
        let (module, index) = self.lookup(ns)?;
        let spec = module.manifest.namespaces[index]
            .operations
            .iter()
            .find(|op| op.name == kind)?;
        Some(
            super::validate_input(&spec.input_schema, payload)
                && module
                    .handler
                    .as_deref()
                    .is_none_or(|m| m.validate_command(ns, kind, payload)),
        )
    }

    /// Role fence used for signing, tool discovery and local replay.
    pub fn role_allows(&self, ns: &str, kind: &str, member: MemberKind) -> bool {
        if kind.starts_with("colophon.") || self.builtin(ns) {
            return super::role_allows(ns, kind, member);
        }
        self.handler(ns)
            .is_none_or(|m| m.role_allows(ns, kind, member))
    }

    /// A ledger entry's past-tense summary, when supplied by the domain.
    pub fn write_phrase(&self, ns: &str, kind: &str) -> Option<&'static str> {
        if self.builtin(ns) {
            super::module(ns)?.write_phrase(kind)
        } else {
            self.handler(ns)?.write_phrase(ns, kind)
        }
    }
}
