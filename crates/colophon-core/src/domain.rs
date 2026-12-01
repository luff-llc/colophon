//! Deterministic domain reducers and generated operation/query specifications.
mod builtin_results;
mod registry;
pub use registry::{
    AppDomain, DomainRegistry, ModuleManifest, ModuleVersion, NamespaceManifest, QuerySpec,
    RegistryManifest, MANIFEST_FORMAT,
};

#[cfg(feature = "domain-books")]
use crate::domains::books::{BooksState, ReadingBooks};
use crate::model::OperationView;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// A portable tool/operation/query description using JSON Schema.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Spec {
    /// Local operation/query name, or fully qualified tool name.
    pub name: String,
    /// Human-readable help.
    pub description: String,
    /// JSON Schema for the input object; unknown fields are retained.
    pub input_schema: Value,
}
/// A domain is pure: fold already-admitted operations in their supplied deterministic order.
pub trait DomainModule {
    /// Stable namespace name.
    fn namespace(&self) -> &'static str;
    /// Human-facing module name used in the library ledger.
    fn display_name(&self) -> &'static str;
    /// Past-tense phrase for a known operation kind.
    fn write_phrase(&self, kind: &str) -> Option<&'static str>;
    /// Singular and plural names for a preserved contribution, grouped by payload ID.
    fn contribution_names(&self, kind: &str) -> (&'static str, &'static str);
    /// Supported operations and their input contracts.
    fn operations(&self) -> Vec<Spec>;
    /// Read-only queries. Every built-in domain exposes `read`.
    fn queries(&self) -> Vec<Spec> {
        let mut specs = vec![Spec {
            name: "read".into(),
            description: format!("Read {} (compatibility full view)", self.namespace()),
            input_schema: json!({"type":"object","properties":{},"additionalProperties":false}),
        }];
        let (single, pages): (&[&str], &[&str]) = match self.namespace() {
            #[cfg(feature = "domain-saved")]
            "reading.saved" => (&["item"], &["items", "conflicts", "invalid"]),
            // Avoid names already used by write tools (episode and queue).
            #[cfg(feature = "domain-podcasts")]
            "listening.podcasts" => (
                &["show", "getEpisode"],
                &["shows", "episodes", "getQueue", "conflicts", "invalid"],
            ),
            #[cfg(feature = "domain-notes")]
            "notes" => (
                &["notebook", "note"],
                &["notebooks", "notes", "conflicts", "invalid"],
            ),
            _ => (&[], &[]),
        };
        for name in single {
            specs.push(spec(
                name,
                "Get one projected object by ID, or null",
                &["id"],
                json!({"id":{"type":"string"}}),
            ));
        }
        for name in pages {
            specs.push(spec(name, "Read a page (default 50, maximum 200); nextOffset is null at the end", &[], json!({"offset":{"type":"integer","minimum":0},"limit":{"type":"integer","minimum":1,"maximum":200}})));
        }
        specs
    }

    /// Fold known kinds, retaining unknown payload fields and ignoring unknown kinds.
    fn fold(&self, operations: &[OperationView]) -> Value;
}
/// Authenticated operation delivered in deterministic admitted order.
pub type AdmittedOperation = OperationView;

/// Incremental domain contract. State contains projections, never an operation journal.
pub trait Reducer: DomainModule {
    /// Serializable, device-local projection state.
    type State: Default + Clone + Serialize + for<'de> Deserialize<'de>;
    /// Apply one admitted operation after the existing prefix.
    fn apply(&self, state: &mut Self::State, operation: &AdmittedOperation);
    /// Read a named projection. Collection queries use offset/limit (default 50, maximum 200).
    fn query(&self, state: &Self::State, name: &str, args: &Value) -> crate::Result<Value>;
}

/// Followed podcasts, episodes, positions and queue.
#[cfg(feature = "domain-podcasts")]
pub use crate::domains::listening::{ListeningPodcasts, PodcastsState};
/// Notebook, cell and entry domain types.
#[cfg(feature = "domain-notes")]
pub use crate::domains::notes::{Notes, NotesState};
/// Saved reading shelf and its attributed state.
#[cfg(feature = "domain-saved")]
pub use crate::domains::saved::{ReadingSaved, SavedState};

fn spec(name: &str, description: &str, required: &[&str], properties: Value) -> Spec {
    Spec {
        name: name.into(),
        description: description.into(),
        input_schema: json!({"type":"object","required":required,"properties":properties,"additionalProperties":true}),
    }
}
/// Validate the JSON Schema subset used by the built-in tool specs, including nested arrays.
pub fn validate_input(schema: &Value, input: &Value) -> bool {
    #[cfg(feature = "domain-books")]
    if let Some(kind) = schema["x-colophon-books-kind"].as_str() {
        return crate::domains::books::validate(kind, input);
    }
    #[cfg(feature = "domain-saved")]
    if let Some(kind) = schema["x-colophon-saved-command"].as_str() {
        return crate::domains::saved::validate_command_input(kind, input);
    }
    let matches_type = |kind: &str| match kind {
        "null" => input.is_null(),
        "object" => input.is_object(),
        "string" => input.is_string(),
        "number" => input.is_number(),
        "integer" => input.as_i64().is_some() || input.as_u64().is_some(),
        "boolean" => input.is_boolean(),
        "array" => input.is_array(),
        _ => false,
    };
    let recognized_type = |kind: &Value| {
        kind.as_str().is_some_and(|kind| {
            matches!(
                kind,
                "object" | "string" | "number" | "integer" | "boolean" | "array" | "null"
            )
        })
    };
    let valid_type = match schema.get("type") {
        None => true,
        Some(Value::String(kind)) => matches_type(kind),
        Some(Value::Array(kinds)) => {
            kinds.iter().all(recognized_type)
                && kinds
                    .iter()
                    .any(|kind| kind.as_str().is_some_and(matches_type))
        }
        _ => false,
    };
    if !valid_type {
        return false;
    }
    if let Some(required) = schema["required"].as_array() {
        for key in required {
            if key.as_str().is_none_or(|k| input.get(k).is_none()) {
                return false;
            }
        }
    }
    if let Some(properties) = schema["properties"].as_object() {
        for (key, s) in properties {
            if let Some(value) = input.get(key) {
                if !validate_input(s, value) {
                    return false;
                }
            }
        }
        if schema["additionalProperties"] == false
            && input
                .as_object()
                .is_some_and(|o| o.keys().any(|k| !properties.contains_key(k)))
        {
            return false;
        }
    }
    // Preserve all signed and unsigned JSON integers before considering float bounds.
    let integer = |value: &Value| {
        value
            .as_i64()
            .map(i128::from)
            .or_else(|| value.as_u64().map(i128::from))
    };
    for (name, forbidden) in [
        ("minimum", std::cmp::Ordering::Less),
        ("maximum", std::cmp::Ordering::Greater),
    ] {
        let bound = &schema[name];
        let ordering = match (integer(input), integer(bound)) {
            (Some(value), Some(bound)) => Some(value.cmp(&bound)),
            _ => input
                .as_f64()
                .zip(bound.as_f64())
                .and_then(|(value, bound)| value.partial_cmp(&bound)),
        };
        if ordering == Some(forbidden) {
            return false;
        }
    }
    if let (Some(items), Some(values)) = (schema.get("items"), input.as_array()) {
        if !values.iter().all(|v| validate_input(items, v)) {
            return false;
        }
    }
    true
}
/// Built-in module lookup; unknown namespaces may still store operations but have an empty fold.
pub fn module(namespace: &str) -> Option<Box<dyn DomainModule>> {
    match namespace {
        #[cfg(feature = "domain-books")]
        "reading.books" => Some(Box::new(ReadingBooks)),
        #[cfg(feature = "domain-saved")]
        "reading.saved" => Some(Box::new(ReadingSaved)),
        #[cfg(feature = "domain-podcasts")]
        "listening.podcasts" => Some(Box::new(ListeningPodcasts)),
        #[cfg(feature = "domain-notes")]
        "notes" => Some(Box::new(Notes)),
        _ => None,
    }
}
/// Names of the four stock modules. Use [`DomainRegistry::namespaces`] for installed modules.
pub const NAMESPACES: [&str; 4] = [
    "reading.saved",
    "listening.podcasts",
    "notes",
    "reading.books",
];

// Authenticated local-cache generation for the complete built-in reducer registry.
// Increment on any projection schema or reducer semantic change, even if serde can decode it.
pub(crate) const REDUCER_SCHEMA: u32 = 8;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) enum ProjectionState {
    #[cfg(feature = "domain-books")]
    Books(Box<BooksState>),
    #[cfg(feature = "domain-saved")]
    Saved(Box<SavedState>),
    #[cfg(feature = "domain-podcasts")]
    Podcasts(Box<PodcastsState>),
    #[cfg(feature = "domain-notes")]
    Notes(NotesState),
    /// Projection supplied by an application. Only JSON state survives checkpointing.
    App {
        namespace: String,
        value: Value,
        #[serde(skip, default = "DomainRegistry::empty")]
        registry: DomainRegistry,
    },
    Unknown,
}
impl ProjectionState {
    pub fn new(namespace: &str) -> Self {
        match namespace {
            #[cfg(feature = "domain-books")]
            "reading.books" => Self::Books(Box::default()),
            #[cfg(feature = "domain-saved")]
            "reading.saved" => Self::Saved(Box::default()),
            #[cfg(feature = "domain-podcasts")]
            "listening.podcasts" => Self::Podcasts(Box::default()),
            #[cfg(feature = "domain-notes")]
            "notes" => Self::Notes(NotesState::default()),
            _ => Self::Unknown,
        }
    }
    pub(crate) fn with_registry(namespace: &str, registry: &DomainRegistry) -> Self {
        if registry.builtin(namespace) {
            Self::new(namespace)
        } else if let Some(handler) = registry.handler(namespace) {
            Self::App {
                namespace: namespace.into(),
                value: handler.initial_state(namespace),
                registry: registry.clone(),
            }
        } else {
            Self::Unknown
        }
    }

    pub(crate) fn valid_import_child(&self, namespace: &str, kind: &str, payload: &Value) -> bool {
        match self {
            Self::App { registry, .. } => registry.validate_command(namespace, kind, payload),
            Self::Unknown => false,
            #[allow(unreachable_patterns)]
            _ => {
                #[cfg(feature = "domain-notes")]
                if namespace == "notes" && !crate::domains::notes::validate_payload(kind, payload) {
                    return false;
                }
                module(namespace)
                    .and_then(|m| m.operations().into_iter().find(|s| s.name == kind))
                    .is_some_and(|s| validate_input(&s.input_schema, payload))
            }
        }
    }

    pub(crate) fn app_role_allows(&self, kind: &str, role: crate::model::MemberKind) -> bool {
        match self {
            Self::App {
                namespace,
                registry,
                ..
            } => registry.role_allows(namespace, kind, role),
            _ => true,
        }
    }

    /// Historical saved writes and application modules enforce their role fences in the sidecar.
    pub(crate) fn native_role_allows(&self, kind: &str, role: crate::model::MemberKind) -> bool {
        #[cfg(feature = "domain-saved")]
        if matches!(self, Self::Saved(_)) {
            return role_allows("reading.saved", kind, role);
        }
        self.app_role_allows(kind, role)
    }

    pub(crate) fn identity_category(&self, namespace: &str, kind: &str) -> &str {
        match self {
            Self::App { registry, .. } => registry
                .handler(namespace)
                .map_or("object", |h| h.identity_category(namespace, kind)),
            Self::Unknown => "object",
            #[allow(unreachable_patterns)]
            _ => crate::imports::identity_category(namespace, kind),
        }
    }

    pub(crate) fn creates_identity(&self, namespace: &str, kind: &str, payload: &Value) -> bool {
        match self {
            Self::App { registry, .. } => registry
                .handler(namespace)
                .is_some_and(|h| h.creates_identity(namespace, kind, payload)),
            Self::Unknown => false,
            #[allow(unreachable_patterns)]
            _ => crate::imports::creates_identity(namespace, kind, payload),
        }
    }

    pub(crate) fn identity_exists(&self, category: &str, id: &str) -> bool {
        match self {
            #[cfg(feature = "domain-books")]
            Self::Books(s) => s.identity_exists(category, id),
            #[cfg(feature = "domain-saved")]
            Self::Saved(s) => s.identity_exists(category, id),
            #[cfg(feature = "domain-podcasts")]
            Self::Podcasts(s) => s.identity_exists(category, id),
            #[cfg(feature = "domain-notes")]
            Self::Notes(s) => s.identity_exists(category, id),
            Self::App {
                namespace,
                value,
                registry,
            } => registry
                .handler(namespace)
                .is_some_and(|h| h.identity_exists(namespace, value, category, id)),
            Self::Unknown => false,
        }
    }
    /// Authenticated role context comes only from the verified authority chain.
    pub fn apply_with_context(
        &mut self,
        op: &AdmittedOperation,
        context: &AuthorContext,
        baseline: bool,
    ) {
        #[cfg(any(
            feature = "domain-books",
            feature = "domain-podcasts",
            feature = "domain-notes"
        ))]
        let kind = Some(context.kind);
        match self {
            #[cfg(feature = "domain-books")]
            Self::Books(s) => ReadingBooks.apply_with_member_kind(s, op, kind),
            #[cfg(feature = "domain-saved")]
            Self::Saved(s) => ReadingSaved.apply(s, op),
            #[cfg(feature = "domain-podcasts")]
            Self::Podcasts(s) => ListeningPodcasts.apply_with_context(
                s,
                op,
                crate::domains::listening::ApplyContext {
                    member_kind: kind,
                    imported_baseline: baseline,
                },
            ),
            #[cfg(feature = "domain-notes")]
            Self::Notes(s) => Notes.apply_with_member_kind(s, op, kind),
            Self::App {
                namespace,
                value,
                registry: r,
            } => {
                if r.validate_command(namespace, &op.kind, &op.payload) {
                    if let Some(handler) = r.handler(namespace) {
                        handler.apply(namespace, value, op, context, baseline);
                    }
                }
            }
            Self::Unknown => {}
        }
    }
    pub fn query(&self, name: &str, args: &Value) -> crate::Result<Value> {
        match self {
            #[cfg(feature = "domain-books")]
            Self::Books(s) => ReadingBooks.query(s, name, args),
            #[cfg(feature = "domain-saved")]
            Self::Saved(s) => ReadingSaved.query(s, name, args),
            #[cfg(feature = "domain-podcasts")]
            Self::Podcasts(s) => ListeningPodcasts.query(s, name, args),
            #[cfg(feature = "domain-notes")]
            Self::Notes(s) => Notes.query(s, name, args),
            Self::App {
                namespace,
                value,
                registry,
            } => {
                let query = registry
                    .module(namespace)
                    .and_then(|m| m.queries.iter().find(|q| q.spec.name == name))
                    .ok_or_else(|| crate::Error(format!("Unknown {namespace} query {name}")))?;
                crate::ensure(
                    validate_input(&query.spec.input_schema, args),
                    "Query arguments do not match the input schema",
                )?;
                let handler = registry.handler(namespace).ok_or_else(|| {
                    crate::Error(format!("Missing domain module for {namespace}"))
                })?;
                handler.query(namespace, value, name, args)
            }
            Self::Unknown => Ok(json!({})),
        }
    }
}

/// Authority-derived reducer identity. Never constructed from operation payload fields.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthorContext {
    /// Authenticated member kind.
    pub kind: crate::model::MemberKind,
    /// Destination library authenticated by the operation header.
    pub library: String,
    /// Immutable approved grant; present for every admitted member.
    pub grant: Option<crate::model::Grant>,
}
impl AuthorContext {
    pub(crate) fn from_member(member: &crate::model::Member, library: &str) -> Self {
        Self {
            library: library.into(),
            kind: member.kind,
            grant: member.grant.clone(),
        }
    }
}
/// Role fence used before signing, in tool filtering and during authenticated replay.
pub fn role_allows(namespace: &str, kind: &str, member: crate::model::MemberKind) -> bool {
    if matches!(
        member,
        crate::model::MemberKind::App | crate::model::MemberKind::Device
    ) {
        return true;
    }
    if matches!(kind, "colophon.blobPublish" | "colophon.blobReference") {
        return true;
    }
    if kind == "colophon.resolveHistorical" {
        return matches!(
            member,
            crate::model::MemberKind::App | crate::model::MemberKind::Device
        );
    }
    let protected = match namespace {
        #[cfg(feature = "domain-books")]
        "reading.books" => kind == "setCopyLoan",
        #[cfg(feature = "domain-notes")]
        "notes" => kind == "reviewProposal",
        #[cfg(feature = "domain-saved")]
        "reading.saved" => {
            crate::domains::saved::protected_kind(kind)
                && module(namespace).is_some_and(|m| m.operations().iter().any(|s| s.name == kind))
        }
        _ => false,
    };
    !protected
        || matches!(
            member,
            crate::model::MemberKind::App | crate::model::MemberKind::Device
        )
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct State {
    pub(crate) projection: ProjectionState,
    sidecar: crate::imports::ImportState,
    // Local cache compatibility only. Never read by the record verifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    module_version: Option<ModuleVersion>,
    #[serde(default)]
    playback_order: std::collections::BTreeMap<String, (u64, String, String)>,
}
impl State {
    pub(crate) fn playback_slice(&self, id: &str) -> Self {
        let mut result = Self::new("listening.podcasts");
        #[cfg(feature = "domain-podcasts")]
        if let ProjectionState::Podcasts(state) = &self.projection {
            result.projection = ProjectionState::Podcasts(Box::new(state.playback_slice(id)));
        }
        if let Some(order) = self.playback_order.get(id) {
            result.playback_order.insert(id.into(), order.clone());
        }
        result
    }

    pub fn new(namespace: &str) -> Self {
        Self {
            projection: ProjectionState::new(namespace),
            sidecar: crate::imports::ImportState::new(namespace),
            module_version: None,
            playback_order: Default::default(),
        }
    }
    pub fn with_registry(namespace: &str, registry: &DomainRegistry) -> Self {
        Self {
            projection: ProjectionState::with_registry(namespace, registry),
            sidecar: crate::imports::ImportState::new(namespace),
            module_version: registry.version(namespace),
            playback_order: Default::default(),
        }
    }

    /// Reattach a matching application adapter only after the local cache seal verified.
    pub(crate) fn restore(
        namespace: &str,
        value: Value,
        registry: &DomainRegistry,
    ) -> Option<Self> {
        let mut saved: Self = serde_json::from_value(value).ok()?;
        if saved.sidecar.namespace() != namespace
            || saved.module_version != registry.version(namespace)
        {
            return None;
        }
        match &mut saved.projection {
            ProjectionState::App {
                namespace: saved_ns,
                registry: binding,
                ..
            } => {
                if saved_ns != namespace || registry.handler(namespace).is_none() {
                    return None;
                }
                *binding = registry.clone();
            }
            ProjectionState::Unknown if registry.module(namespace).is_none() => {}
            #[allow(unreachable_patterns)]
            projection
                if registry.builtin(namespace)
                    && std::mem::discriminant(projection)
                        == std::mem::discriminant(&ProjectionState::new(namespace)) => {}
            _ => return None,
        }
        Some(saved)
    }

    pub(crate) fn view(&self) -> crate::Result<Value> {
        if let ProjectionState::App {
            namespace,
            registry: r,
            ..
        } = &self.projection
        {
            if !r
                .module(namespace)
                .is_some_and(|m| m.queries.iter().any(|q| q.spec.name == "read"))
            {
                return Ok(json!({}));
            }
        }
        self.query("read", &json!({}))
    }

    pub fn apply_with_context(&mut self, op: &AdmittedOperation, context: Option<&AuthorContext>) {
        let Some(context) = context else { return };
        self.sidecar.apply(&mut self.projection, op, context);
        #[cfg(feature = "domain-podcasts")]
        if matches!(
            op.kind.as_str(),
            "position" | "setState" | "recoverPosition" | "completePlayback"
        ) {
            let mut ids = Vec::new();
            if let Some(id) = op.payload["id"].as_str() {
                ids.push(id);
            }
            if let Some(events) = op.payload["events"].as_array() {
                ids.extend(events.iter().filter_map(|e| e["episode"].as_str()));
            }
            for id in ids {
                if let ProjectionState::Podcasts(state) = &self.projection {
                    if state.playback_revision_is(id, &op.id) {
                        self.playback_order
                            .insert(id.into(), (op.clock, op.author.clone(), op.id.clone()));
                    }
                }
            }
        }
    }
    pub(crate) fn bind_admitted_prefix(&mut self, digest: [u8; 32]) {
        if matches!(self.projection, ProjectionState::App { .. }) {
            self.sidecar
                .bind_admitted_prefix(crate::records::hex(&digest));
        }
        #[cfg(feature = "domain-podcasts")]
        if let ProjectionState::Podcasts(state) = &mut self.projection {
            self.sidecar
                .bind_admitted_prefix(crate::records::hex(&digest));
            // A SHA-256 hex digest always satisfies this module's prefix schema.
            let _ = crate::domains::listening::ListeningPodcasts
                .bind_admitted_prefix(state, &crate::records::hex(&digest));
        }
    }
    pub(crate) fn can_insert_retained(&self, op: &AdmittedOperation) -> bool {
        #[cfg(not(feature = "domain-podcasts"))]
        {
            let _ = op;
            false
        }
        #[cfg(feature = "domain-podcasts")]
        {
            self.sidecar.can_insert_retained()
                && matches!(&self.projection, ProjectionState::Podcasts(state) if state.can_insert_retained(op))
        }
    }
    pub(crate) fn live_is_after(&self, op: &AdmittedOperation) -> bool {
        self.playback_order
            .get(op.payload["id"].as_str().unwrap_or(""))
            .is_none_or(|order| (op.clock, &op.author, &op.id) > (order.0, &order.1, &order.2))
    }
    pub fn query(&self, name: &str, args: &Value) -> crate::Result<Value> {
        if let Some(value) = self.sidecar.query(name, args, &self.projection)? {
            return Ok(value);
        }
        let value = self.projection.query(name, args)?;
        if name != "read" && matches!(&self.projection, ProjectionState::App { .. }) {
            return Ok(json!({ "revision": self.sidecar.revision(), "value": value }));
        }
        Ok(value)
    }
    pub(crate) fn validate_import(&self, payload: &Value) -> crate::Result<()> {
        self.sidecar
            .validate_batch(payload, &self.projection)
            .map(|_| ())
    }
}

#[cfg(test)]
mod input_tests {
    use super::*;

    #[test]
    fn signed_integers_respect_bounds() {
        let schema = json!({"type":"integer"});
        for value in [json!(-1), json!(0), json!(u64::MAX)] {
            assert!(validate_input(&schema, &value));
        }
        assert!(!validate_input(&schema, &json!(1.5)));
        assert!(!validate_input(
            &json!({"type":"integer","minimum":0}),
            &json!(-1)
        ));
    }

    #[test]
    fn invalid_type_declarations_fail_closed() {
        for declaration in [
            json!("bogus"),
            json!(["string", "bogus"]),
            json!(["string", 42]),
            json!(null),
            json!(42),
            json!({}),
            json!([]),
        ] {
            let schema = json!({"type": declaration});
            for value in [
                json!("text"),
                json!(42),
                json!(null),
                json!({}),
                json!([]),
                json!(true),
            ] {
                assert!(!validate_input(&schema, &value), "{schema}: {value}");
            }
        }
        assert!(validate_input(&json!({}), &json!("any type")));
    }

    #[test]
    fn integer_bounds_are_exact_above_float_precision() {
        let schema = json!({"type":"integer", "maximum": i64::MAX});
        assert!(validate_input(&schema, &json!(i64::MAX)));
        assert!(!validate_input(&schema, &json!(9223372036854775808u64)));
        let schema = json!({"minimum": 9007199254740993u64});
        assert!(!validate_input(&schema, &json!(9007199254740992u64)));
        assert!(validate_input(&schema, &json!(9007199254740993u64)));
        assert!(validate_input(&schema, &json!(u64::MAX)));
        assert!(!validate_input(&schema, &json!(-1)));
        assert!(!validate_input(&json!({"minimum": -3}), &json!(-4)));
        assert!(validate_input(&json!({"minimum": -3}), &json!(-3)));
        assert!(!validate_input(&json!({"maximum": 1.5}), &json!(2)));
        assert!(validate_input(&json!({"minimum": 1}), &json!(1.5)));
    }

    #[test]
    fn nullable_type_array_checks_each_alternative() {
        let schema = json!({"type":["string","null"]});
        for value in [json!("text"), Value::Null] {
            assert!(validate_input(&schema, &value));
        }
        for value in [json!(42), json!({}), json!(true), json!(false), json!([])] {
            assert!(!validate_input(&schema, &value));
        }
        assert!(validate_input(&json!({"type":"null"}), &Value::Null));
        assert!(!validate_input(&json!({"type":"null"}), &json!("text")));
    }
}
