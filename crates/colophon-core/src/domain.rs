//! Deterministic domain reducers and generated operation/query specifications.
use crate::domains::books::{BooksState, ReadingBooks};
use crate::model::OperationView;
use crate::v05::kinds::{KindState, Kinds};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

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
    /// What calling this tool does for the session that listed it. Set only on the tool list
    /// ([`crate::v05::account::Account::tools`]); a module's own specs leave it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<Effect>,
}

/// What calling a listed tool does for the member it was listed for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    /// A query: answers from the folded state and signs nothing.
    Read,
    /// A record the member may write: folded once admitted.
    Write,
    /// A §11.6 proposal: folded only when a member who may write the kind accepts it.
    Propose,
}

/// How a domain offers one of its operation kinds to `agent` and `server` members. Apps and
/// devices are governed by their grant alone.
///
/// The policy is enforced in two places only: the tool list ([`crate::v05::account::Account::tools`])
/// and the tool-call dispatcher ([`crate::v05::account::Account::begin_tool_call`]). It is not an
/// admission rule: verifiers do not check it, and a member that signs through the lower-level
/// write path is bound by its grant and by the role fence ([`role_allows`]) alone. The security
/// boundary today is the grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentPolicy {
    /// Governed by the grant alone.
    Allowed,
    /// Offered and dispatched as a proposal, even under a `write` grant: edits that replace a
    /// person's words. A record of the kind written through the lower-level write path under a
    /// `write` grant is still admitted.
    ProposeOnly,
    /// Not offered or dispatched, whatever the grant. Admission is decided by the grant and the
    /// role fence, not by this policy.
    Withheld,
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
            effect: None,
        }];
        let (single, pages): (&[&str], &[&str]) = match self.namespace() {
            "reading.saved" => (&["item"], &["items", "conflicts", "invalid"]),
            // Avoid names already used by write tools (episode and queue).
            "listening.podcasts" => (
                &["show", "getEpisode"],
                &["shows", "episodes", "getQueue", "conflicts", "invalid"],
            ),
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

    /// Remap domain-specific references to imported revisions.
    fn translate_import_revisions(&self, _payload: &mut Value, _revisions: &BTreeMap<String, String>) {}

    /// Fold known kinds, retaining unknown payload fields and ignoring unknown kinds.
    fn fold(&self, operations: &[OperationView]) -> Value;

    /// The explicit agent policy of each operation kind. Every kind in [`Self::operations`]
    /// must be named here; a kind left out is withheld from agents.
    fn agent_policies(&self) -> &'static [(&'static str, AgentPolicy)] {
        &[]
    }
    /// How `kind` is offered to agent and server members. Defaults to [`AgentPolicy::Withheld`]
    /// for a kind [`Self::agent_policies`] does not name.
    fn agent_policy(&self, kind: &str) -> AgentPolicy {
        self.agent_policies()
            .iter()
            .find(|(k, _)| *k == kind)
            .map_or(AgentPolicy::Withheld, |(_, p)| *p)
    }
    /// Kinds only an app or device may sign or have folded through the role fence
    /// ([`role_allows`]). Changing this changes which histories are admitted.
    fn role_fenced(&self, _kind: &str) -> bool {
        false
    }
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
pub use crate::domains::listening::{ListeningPodcasts, PodcastsState};
/// Notebook, cell and entry domain types.
pub use crate::domains::notes::{Notes, NotesState};
/// Saved reading shelf and its attributed state.
pub use crate::domains::saved::{ReadingSaved, SavedState};

fn spec(name: &str, description: &str, required: &[&str], properties: Value) -> Spec {
    Spec {
        name: name.into(),
        description: description.into(),
        input_schema: json!({"type":"object","required":required,"properties":properties,"additionalProperties":true}),
        effect: None,
    }
}
/// Validate the JSON Schema subset used by the built-in tool specs, including nested arrays.
pub fn validate_input(schema: &Value, input: &Value) -> bool {
    if let Some(kind) = schema["x-colophon-books-kind"].as_str() {
        let optional_id = schema["required"]
            .as_array()
            .is_some_and(|required| required.iter().all(|field| field != "id"));
        return crate::domains::books::validate_with_optional_id(kind, input, optional_id);
    }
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
        "reading.books" => Some(Box::new(ReadingBooks)),
        "reading.saved" => Some(Box::new(ReadingSaved)),
        "listening.podcasts" => Some(Box::new(ListeningPodcasts)),
        "notes" => Some(Box::new(Notes)),
        _ => None,
    }
}
/// All built-in module namespaces.
pub const NAMESPACES: [&str; 4] = [
    "reading.saved",
    "listening.podcasts",
    "notes",
    "reading.books",
];

#[derive(Clone, Serialize, Deserialize)]
pub(crate) enum ProjectionState {
    Books(Box<BooksState>),
    Saved(Box<SavedState>),
    Podcasts(Box<PodcastsState>),
    Notes(NotesState),
    /// A namespace declared with kind documents: the one generic reducer.
    Kinds {
        state: Box<KindState>,
        invalid_operations: Vec<Value>,
    },
    Unknown,
}
impl ProjectionState {
    /// A namespace declared with kind documents folds by them, whatever its name. Any other is
    /// one of the built-in domains by name, or holds its operations with an empty fold.
    pub fn new(namespace: &str, kinds: Option<&Arc<Kinds>>) -> Self {
        if let Some(kinds) = kinds {
            return Self::Kinds {
                state: Box::new(KindState::new(kinds.clone())),
                invalid_operations: Vec::new(),
            };
        }
        match namespace {
            "reading.books" => Self::Books(Box::default()),
            "reading.saved" => Self::Saved(Box::default()),
            "listening.podcasts" => Self::Podcasts(Box::default()),
            "notes" => Self::Notes(NotesState::default()),
            _ => Self::Unknown,
        }
    }
    pub(crate) fn identity_exists(&self, category: &str, id: &str) -> bool {
        match self {
            Self::Books(s) => s.identity_exists(category, id),
            Self::Saved(s) => s.identity_exists(category, id),
            Self::Podcasts(s) => s.identity_exists(category, id),
            Self::Notes(s) => s.identity_exists(category, id),
            Self::Kinds { .. } | Self::Unknown => false,
        }
    }
    /// Authenticated role context comes only from the verified authority chain.
    pub fn apply_with_context(
        &mut self,
        op: &AdmittedOperation,
        context: &AuthorContext,
        baseline: bool,
    ) {
        let kind = Some(context.kind);
        match self {
            Self::Books(s) => ReadingBooks.apply_with_member_kind(s, op, kind),
            Self::Saved(s) => ReadingSaved.apply(s, op),
            Self::Podcasts(s) => ListeningPodcasts.apply_with_context(
                s,
                op,
                crate::domains::listening::ApplyContext {
                    member_kind: kind,
                    imported_baseline: baseline,
                },
            ),
            Self::Notes(s) => Notes.apply_with_member_kind(s, op, kind),
            Self::Kinds { .. } | Self::Unknown => {}
        }
    }
    pub fn query(&self, name: &str, args: &Value) -> crate::Result<Value> {
        match self {
            Self::Books(s) => ReadingBooks.query(s, name, args),
            Self::Saved(s) => ReadingSaved.query(s, name, args),
            Self::Podcasts(s) => ListeningPodcasts.query(s, name, args),
            Self::Notes(s) => Notes.query(s, name, args),
            Self::Kinds { invalid_operations, .. } if name == "invalidOperations" => {
                if args.as_object().is_some_and(|args| args.is_empty()) {
                    Ok(Value::Array(invalid_operations.clone()))
                } else {
                    Err(crate::Error("invalidOperations: unknown argument".into()))
                }
            }
            Self::Kinds { state, .. } => state.query(name, args),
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
/// Role fence used before signing, in tool filtering and during authenticated replay. The
/// protected kinds are each module's [`DomainModule::role_fenced`].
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
        return false;
    }
    !module(namespace).is_some_and(|m| m.role_fenced(kind))
}

/// How `kind` in `namespace` is offered to a member of kind `member` on the tool surface. Apps
/// and devices are always [`AgentPolicy::Allowed`]; a kind of an unknown namespace is withheld
/// from agents and servers.
pub fn agent_policy(namespace: &str, kind: &str, member: crate::model::MemberKind) -> AgentPolicy {
    if matches!(
        member,
        crate::model::MemberKind::App | crate::model::MemberKind::Device
    ) {
        return AgentPolicy::Allowed;
    }
    module(namespace).map_or(AgentPolicy::Withheld, |m| m.agent_policy(kind))
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct State {
    pub(crate) projection: ProjectionState,
    sidecar: crate::imports::ImportState,
    #[serde(default)]
    playback_order: std::collections::BTreeMap<String, (u64, String, String)>,
}
impl State {
    pub(crate) fn publication_digest(&self, key: &str) -> Option<&str> {
        self.sidecar.publication_digest(key)
    }
    pub(crate) fn blob_descriptor(&self, digest: &str) -> Option<&crate::blobs::BlobDescriptor> {
        self.sidecar.blob_descriptor(digest)
    }

    pub(crate) fn import_evidence(&self, key: &str) -> Option<&Value> {
        self.sidecar.evidence(key)
    }

    pub(crate) fn validate_import(
        &self,
        batch: &crate::imports::ImportBatch,
        kind: Option<&crate::v05::kinds::Kind>,
    ) -> crate::Result<()> {
        let payload = serde_json::to_value(batch)?;
        self.sidecar.validate_batch(&payload, &self.projection, kind)?;
        Ok(())
    }

    pub fn new(namespace: &str, kinds: Option<&Arc<Kinds>>) -> Self {
        Self {
            projection: ProjectionState::new(namespace, kinds),
            sidecar: crate::imports::ImportState::new(namespace),
            playback_order: Default::default(),
        }
    }
    pub fn apply_with_context(
        &mut self,
        op: &AdmittedOperation,
        context: Option<&AuthorContext>,
        kind: crate::v05::kinds::FoldContext<'_>,
    ) {
        let Some(context) = context else { return };
        // Blobs are the core's own operations in every namespace: their manifests are indexed
        // by the sidecar, which answers `blob` and `blobs`, also where kinds are declared.
        if matches!(
            op.kind.as_str(),
            "colophon.blobPublish" | "colophon.blobReference" | crate::imports::BATCH_KIND
        ) && matches!(self.projection, ProjectionState::Kinds { .. })
        {
            self.sidecar.apply(&mut self.projection, op, context, kind);
            return;
        }
        // Kind documents decide ordinary writes in their namespace.
        if let ProjectionState::Kinds {
            state,
            invalid_operations,
        } = &mut self.projection
        {
            invalid_operations.extend(state.apply_with_rejection(op, kind));
            return;
        }
        self.sidecar.apply(&mut self.projection, op, context, kind);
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
        if let ProjectionState::Podcasts(state) = &mut self.projection {
            self.sidecar
                .bind_admitted_prefix(crate::records::hex(&digest));
            // A SHA-256 hex digest always satisfies this module's prefix schema.
            let _ = crate::domains::listening::ListeningPodcasts
                .bind_admitted_prefix(state, &crate::records::hex(&digest));
        }
    }
    pub fn query(&self, name: &str, args: &Value) -> crate::Result<Value> {
        // The engine asks every namespace the sidecar's queries (blobs during exchange), so an
        // empty sidecar still answers them for a namespace declared with kinds.
        if let Some(value) = self.sidecar.query(name, args, &self.projection)? {
            return Ok(value);
        }
        self.projection.query(name, args)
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

#[cfg(test)]
mod agent_policy_tests {
    use super::*;
    use crate::model::MemberKind;

    const KINDS: [MemberKind; 4] = [
        MemberKind::Device,
        MemberKind::App,
        MemberKind::Agent,
        MemberKind::Server,
    ];

    /// The fence as it stood before the modules declared it, kept to pin its behaviour.
    fn previous_role_allows(namespace: &str, kind: &str, member: MemberKind) -> bool {
        if matches!(member, MemberKind::App | MemberKind::Device) {
            return true;
        }
        if matches!(kind, "colophon.blobPublish" | "colophon.blobReference") {
            return true;
        }
        if kind == "colophon.resolveHistorical" {
            return false;
        }
        let protected = match namespace {
            "reading.books" => kind == "setCopyLoan",
            "notes" => kind == "reviewProposal",
            "reading.saved" => {
                crate::domains::saved::protected_kind(kind)
                    && module(namespace)
                        .is_some_and(|m| m.operations().iter().any(|s| s.name == kind))
            }
            _ => false,
        };
        !protected
    }

    #[test]
    fn every_operation_kind_has_an_explicit_agent_policy() {
        for ns in NAMESPACES {
            let m = module(ns).expect("built-in module");
            let ops: Vec<String> = m.operations().into_iter().map(|s| s.name).collect();
            for op in &ops {
                let named = m.agent_policies().iter().filter(|(k, _)| *k == op.as_str()).count();
                assert_eq!(named, 1, "{ns}: {op} needs exactly one agent policy entry");
            }
            for (k, _) in m.agent_policies() {
                assert!(ops.iter().any(|o| o.as_str() == *k), "{ns}: {k} is not an operation");
            }
        }
    }

    #[test]
    fn role_fence_is_unchanged_and_fenced_kinds_are_withheld() {
        let mut kinds: Vec<(String, String)> = Vec::new();
        for ns in NAMESPACES.iter().copied().chain(["other.namespace"]) {
            let ops = module(ns).map(|m| m.operations()).unwrap_or_default();
            for op in ops.iter().map(|s| s.name.clone()).chain(
                [
                    "colophon.blobPublish",
                    "colophon.blobReference",
                    "colophon.resolveHistorical",
                    "colophon.accept",
                    "unknownKind",
                ]
                .map(String::from),
            ) {
                kinds.push((ns.to_string(), op));
            }
        }
        for (ns, op) in &kinds {
            for member in KINDS {
                assert_eq!(
                    role_allows(ns, op, member),
                    previous_role_allows(ns, op, member),
                    "{ns} {op} {member:?}"
                );
                if !role_allows(ns, op, member) && !op.starts_with("colophon.") {
                    assert_eq!(agent_policy(ns, op, member), AgentPolicy::Withheld);
                }
            }
        }
    }

    #[test]
    fn agent_visible_kinds_are_unchanged_except_the_books_table() {
        for ns in NAMESPACES {
            for spec in module(ns).expect("built-in module").operations() {
                let policy = agent_policy(ns, &spec.name, MemberKind::Agent);
                let before = role_allows(ns, &spec.name, MemberKind::Agent);
                if ns == "reading.books" {
                    continue;
                }
                assert_eq!(policy == AgentPolicy::Allowed, before, "{ns} {}", spec.name);
                assert_eq!(
                    agent_policy(ns, &spec.name, MemberKind::Device),
                    AgentPolicy::Allowed
                );
            }
        }
        let books = |k: &str| agent_policy("reading.books", k, MemberKind::Agent);
        assert_eq!(books("addNote"), AgentPolicy::Allowed);
        assert_eq!(books("editNote"), AgentPolicy::ProposeOnly);
        assert_eq!(books("resolveNote"), AgentPolicy::ProposeOnly);
        assert_eq!(books("deleteBook"), AgentPolicy::Withheld);
        assert_eq!(books("deleteNote"), AgentPolicy::Withheld);
        assert_eq!(books("setCopyLoan"), AgentPolicy::Withheld);
        assert_eq!(
            agent_policy("other.namespace", "anything", MemberKind::Agent),
            AgentPolicy::Withheld
        );
    }
}
