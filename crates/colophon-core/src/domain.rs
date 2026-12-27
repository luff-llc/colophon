//! Deterministic domain reducers and generated operation/query specifications.
use crate::model::OperationView;
use crate::v05::kinds::{KindState, Kinds};
use crate::v05::suggest;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};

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
/// write path is bound by its grant and by the role fence ([`ModuleRegistry::role_allows`]) alone. The security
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
pub trait DomainModule: Send + Sync {
    /// Stable namespace name.
    fn namespace(&self) -> &'static str;
    /// Human-facing module name used in the library ledger.
    fn display_name(&self) -> &'static str;
    /// Past-tense phrase for a known operation kind.
    fn write_phrase(&self, kind: &str) -> Option<&'static str>;
    /// Singular and plural names for a preserved contribution, grouped by payload ID.
    fn contribution_names(&self, kind: &str) -> (&'static str, &'static str);
    /// Supported operations and their input contracts. Read once per module type and namespace and kept for the
    /// process (`cached_operations`): the list must depend on nothing else.
    fn operations(&self) -> Vec<Spec>;
    /// Read-only queries.
    fn queries(&self) -> Vec<Spec>;

    /// Start an empty projection for this module.
    fn new_state(&self) -> Box<dyn ModuleState>;

    /// Restore a projection from a device-local checkpoint, the JSON text its `checkpoint` wrote: read straight into the
    /// state, never through a tree of values first.
    fn restore_state(&self, checkpoint: &str) -> crate::Result<Box<dyn ModuleState>>;

    /// Validate the input against a published operation or query schema.
    fn validate_input(&self, schema: &Value, input: &Value) -> bool {
        validate_input(schema, input)
    }

    /// Names the module's type for the contracts cache. Leave the default.
    #[doc(hidden)]
    fn contracts_type(&self) -> &'static str {
        std::any::type_name::<Self>()
    }

    /// Whether a create tool can generate the payload ID when omitted.
    fn generates_id(&self, _kind: &str) -> bool {
        false
    }

    /// Whether the operation creates an identity subject to import reservations.
    fn creates_identity(&self, _kind: &str, _payload: &Value) -> bool {
        false
    }

    /// The least [`READS`](crate::v05::readers::READS) of a version that shows what a record of `kind` says; 0 for a
    /// kind every version has. The engine writes such a record only where every app on the library is known to read it.
    fn read_since(&self, _kind: &str) -> u32 {
        0
    }

    /// Category for the identity reservation index within the namespace.
    fn identity_category(&self, _kind: &str) -> &'static str {
        "object"
    }

    /// Additional checks on children of a common import batch.
    fn validate_import_child(&self, _kind: &str, _payload: &Value) -> crate::Result<()> {
        Ok(())
    }

    /// The payload fields that name an operation by its ID, which a move to another library
    /// changes: paths such as `events.expect`, where a list stands for each of its entries and `*`
    /// for every field. What is not named here moves as it was signed.
    fn revision_fields(&self) -> &'static [&'static str] {
        &["expect", "resolves"]
    }

    /// Like [`Self::revision_fields`], for fields that name either a record by its own `id`, which
    /// a move keeps, or the operation that wrote it. The record comes first, as it does in a read.
    /// Beside each, the kind of operation that makes such a record; empty is the operation's own.
    fn record_or_revision_fields(&self) -> &'static [(&'static str, &'static str)] {
        &[]
    }

    /// The payload fields that point at a record of any library, as `{library, namespace, artifact,
    /// revision}`. One that points at the library a move reads follows the record.
    fn library_references(&self) -> &'static [&'static str] {
        &[]
    }

    /// The payload fields that hold a `ref` `{namespace, kind, id}` to a record of the same library, as paths. A record
    /// named by the operation that made it (an item of an append kind) has another ID where a move brings it, and the
    /// `ref` follows it there. One named by its own `id` keeps it.
    fn record_references(&self) -> &'static [&'static str] {
        &[]
    }

    /// The slot for an operation whose payload qualifies for replaceable live state.
    fn live_slot(&self, _kind: &str, _payload: &Value) -> Option<String> {
        None
    }

    /// The slot whose live head a durable write must retain.
    fn retained_live_slot(&self, _payload: &Value) -> Option<String> {
        None
    }

    /// Whether the import sidecar enforces this module's role fence on replay.
    fn fences_replay(&self) -> bool {
        false
    }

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
    /// Whether a record of `kind` by an agent or a server counts only as a suggestion somebody said yes to, whatever its
    /// grant. One it wrote as a fact is refused before it is signed, and every reader leaves it out of the fold. Only for a
    /// kind that is new to every version: changing it for an older one changes what a library shows.
    fn suggested_only(&self, _kind: &str) -> bool {
        false
    }
    /// Kinds only an app or device may sign or have folded through the role fence
    /// ([`ModuleRegistry::role_allows`]). Changing this changes which histories are admitted.
    fn role_fenced(&self, _kind: &str) -> bool {
        false
    }

    /// What a change says, for when two libraries were joined: the newest word on each thing stands, whichever library
    /// it came from (see [`crate::merge`]). `side` is what its own library said before it. `None`: the change says
    /// nothing that two libraries could disagree on, or it had no effect there.
    fn says(&self, _change: &crate::merge::Change<'_>, _side: &crate::merge::Side) -> Option<crate::merge::Says> {
        None
    }

    /// Whether this kind takes a record away for good. When two libraries are joined, one that is still in use in the
    /// other library stays.
    fn removes(&self, _kind: &str) -> bool {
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

/// Validate the JSON Schema subset used by the built-in tool specs, including nested arrays.
pub fn validate_input(schema: &Value, input: &Value) -> bool {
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
/// The data modules available to a session, in tool-listing order.
#[derive(Clone, Default)]
pub struct ModuleRegistry {
    modules: Vec<&'static dyn DomainModule>,
}

impl std::fmt::Debug for ModuleRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.namespaces()).finish()
    }
}

impl dyn DomainModule + '_ {
    /// This module's operation contracts, built once per process for each module type and namespace.
    ///
    /// A module's contracts never change, but building them (JSON schemas for every
    /// operation) can cost far more than the check that reads them: bringing in a few
    /// thousand saved links spent most of its time rebuilding the list once per link.
    /// Every per-operation lookup goes through here.
    pub fn cached_operations(&self) -> &'static [Spec] {
        use std::sync::{Mutex, OnceLock};
        type Cache = BTreeMap<(&'static str, &'static str), &'static [Spec]>;
        static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();
        // Not the address: the built-in modules are zero-sized, so every one of them sits at the same address, and a
        // second module of one namespace (a newer version, a test double) would read the first one's contracts.
        let key = (self.contracts_type(), self.namespace());
        let cache = CACHE.get_or_init(Default::default);
        if let Some(specs) = cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&key)
        {
            return specs;
        }
        // Built outside the lock: a module's builder may itself read the registry.
        let built: &'static [Spec] = Box::leak(self.operations().into_boxed_slice());
        cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(key)
            .or_insert(built)
    }

    /// The contract of one operation kind, if this module has it.
    pub fn operation_spec(&self, kind: &str) -> Option<&'static Spec> {
        self.cached_operations().iter().find(|s| s.name == kind)
    }
}

impl ModuleRegistry {
    /// Add a module. Duplicate namespaces are a host configuration error.
    pub fn with(mut self, module: &'static dyn DomainModule) -> Self {
        let namespace = module.namespace();
        assert!(
            self.module(namespace).is_none(),
            "duplicate module: {namespace}"
        );
        self.modules.push(module);
        self
    }

    /// Look up a module by namespace.
    pub fn module(&self, namespace: &str) -> Option<&'static dyn DomainModule> {
        self.modules
            .iter()
            .copied()
            .find(|m| m.namespace() == namespace)
    }

    /// Registered namespaces in tool-listing order.
    pub fn namespaces(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.modules.iter().map(|m| m.namespace())
    }

    /// Role fence for a module operation, including the core's own commands.
    pub fn role_allows(
        &self,
        namespace: &str,
        kind: &str,
        member: crate::model::MemberKind,
    ) -> bool {
        role_allows(self.module(namespace), kind, member)
    }

    /// Operations offered to agents by default at this access level (agent access §6).
    /// Read access and unknown namespaces offer no operations. This describes a request,
    /// never a substitute for checking what the signed grant actually permits.
    pub fn default_agent_kinds(&self, namespace: &str, access: &str) -> Vec<String> {
        if !matches!(access, "write" | "propose") {
            return Vec::new();
        }
        self.module(namespace)
            .into_iter()
            .flat_map(|module| module.cached_operations())
            .filter(|op| {
                match self.agent_policy(namespace, &op.name, crate::model::MemberKind::Agent) {
                    AgentPolicy::Allowed => true,
                    AgentPolicy::ProposeOnly => access == "propose",
                    AgentPolicy::Withheld => false,
                }
            })
            .map(|op| op.name.clone())
            .collect()
    }

    /// Whether this member's records of `kind` count only as accepted suggestions ([`DomainModule::suggested_only`]).
    pub(crate) fn only_suggests(&self, namespace: &str, kind: &str, member: crate::model::MemberKind) -> bool {
        use crate::model::MemberKind::{App, Device};
        !matches!(member, App | Device) && self.module(namespace).is_some_and(|m| m.suggested_only(kind))
    }

    /// How a module offers a kind to this member on the tool surface.
    pub fn agent_policy(
        &self,
        namespace: &str,
        kind: &str,
        member: crate::model::MemberKind,
    ) -> AgentPolicy {
        if matches!(
            member,
            crate::model::MemberKind::App | crate::model::MemberKind::Device
        ) {
            return AgentPolicy::Allowed;
        }
        self.module(namespace)
            .map_or(AgentPolicy::Withheld, |m| m.agent_policy(kind))
    }
}

/// A device-local projection of admitted records. Implementations retain state, not a journal.
pub trait ModuleState: Send + Sync {
    /// Copy the state for incremental folds and in-memory checkpoints.
    fn clone_box(&self) -> Box<dyn ModuleState>;

    /// Apply an admitted operation using authenticated author context.
    fn apply(&mut self, op: &AdmittedOperation, author: &AuthorContext, baseline: bool);

    /// Answer a named module query.
    fn query(&self, name: &str, args: &Value) -> crate::Result<Value>;

    /// Whether the projection already holds this identity, including tombstones.
    fn identity_exists(&self, category: &str, id: &str) -> bool;

    /// How many conflicts the projection holds: what a bring-in's preview compares before and after it replays the
    /// incoming records. Counts the `read` query's `conflicts` unless the module knows it without building its read.
    fn conflict_count(&self) -> usize {
        conflicts_in(
            &self
                .query("read", &Value::Object(Default::default()))
                .unwrap_or(Value::Null),
        )
    }

    /// How many of those are for a person to pick from. The rest are answered by [`Self::settle`], or by the state.
    fn choices(&self) -> usize {
        self.conflict_count()
    }

    /// The write that makes the newest word on `place` stand, after another library's records came in. `None` when it
    /// stands already, and when both versions are kept for a person to pick from.
    fn settle(&self, _place: &crate::merge::Place, _words: &[crate::merge::Word]) -> Option<(String, Value)> {
        None
    }

    /// The operations that have no effect here: invalid beside what this state holds, or waiting for
    /// something it lacks. Takes the `read` query's `invalid` unless the module knows more.
    fn without_effect(&self) -> std::collections::BTreeSet<String> {
        let read = self.query("read", &Value::Object(Default::default())).unwrap_or(Value::Null);
        read["invalid"].as_array().into_iter().flatten()
            .filter_map(|row| Some(row.as_str().or_else(|| row["operation"].as_str())?.to_owned()))
            .collect()
    }

    /// Encode the projection for a device-local checkpoint, as JSON text written straight from the state.
    fn checkpoint(&self) -> crate::Result<Box<serde_json::value::RawValue>>;

    /// Check a write against the current state before signing.
    fn check_write(&self, _kind: &str, _payload: &Value) -> crate::Result<()> {
        Ok(())
    }

    /// Check the pending proposals a person is about to accept, before signing. Each is the
    /// authenticated (kind, payload) the judgement holds. Other signing checks still apply.
    fn check_acceptance(&self, _proposals: &[(&str, &Value)]) -> crate::Result<()> {
        Ok(())
    }

    /// Bind cursors to the admitted prefix. Return true if the import sidecar shares that prefix.
    fn bind_admitted_prefix(&mut self, _prefix: [u8; 32]) -> bool {
        false
    }
}

impl Clone for Box<dyn ModuleState> {
    fn clone(&self) -> Self {
        self.clone_box()
    }
}

#[derive(Clone)]
pub(crate) enum ProjectionState {
    Module(Box<dyn ModuleState>),
    Kinds {
        state: Box<KindState>,
        invalid_operations: Vec<Value>,
    },
    Unknown,
}

#[derive(Deserialize)]
enum ProjectionCheckpoint {
    /// The module's own state follows on the checkpoint's second line.
    Module { namespace: String },
    Kinds {
        state: Box<KindState>,
        invalid_operations: Vec<Value>,
    },
    Unknown,
}

/// [`ProjectionCheckpoint`] as a checkpoint writes it.
#[derive(Serialize)]
enum ProjectionOut<'a> {
    Module {
        namespace: &'a str,
    },
    Kinds {
        state: &'a KindState,
        invalid_operations: &'a [Value],
    },
    Unknown,
}

impl ProjectionState {
    pub(crate) fn identity_exists(&self, category: &str, id: &str) -> bool {
        match self {
            Self::Module(state) => state.identity_exists(category, id),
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
        if let Self::Module(state) = self {
            state.apply(op, context, baseline);
        }
    }

    /// How many conflicts the projection holds (see [`ModuleState::conflict_count`]).
    pub fn conflict_count(&self) -> usize {
        match self {
            Self::Module(state) => state.conflict_count(),
            _ => conflicts_in(
                &self
                    .query("read", &Value::Object(Default::default()))
                    .unwrap_or(Value::Null),
            ),
        }
    }

    /// How many of those a person is to pick from (see [`ModuleState::choices`]).
    pub fn choices(&self) -> usize {
        match self {
            Self::Module(state) => state.choices(),
            _ => self.conflict_count(),
        }
    }

    pub fn query(&self, name: &str, args: &Value) -> crate::Result<Value> {
        match self {
            Self::Module(state) => state.query(name, args),
            Self::Kinds {
                invalid_operations, ..
            } if name == "invalidOperations" => {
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

/// The conflicts a projection's `read` answer lists: one array, or arrays grouped by object.
pub fn conflicts_in(read: &Value) -> usize {
    match &read["conflicts"] {
        Value::Array(rows) => rows.len(),
        Value::Object(groups) => groups
            .values()
            .filter_map(Value::as_array)
            .map(Vec::len)
            .sum(),
        _ => 0,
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
/// Role fence used before signing, in tool filtering and during authenticated replay.
pub(crate) fn role_allows(
    module: Option<&dyn DomainModule>,
    kind: &str,
    member: crate::model::MemberKind,
) -> bool {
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
    !module.is_some_and(|m| m.role_fenced(kind))
}

#[derive(Deserialize)]
struct StateCheckpoint {
    projection: ProjectionCheckpoint,
    sidecar: crate::imports::ImportState,
}

/// [`StateCheckpoint`] as a checkpoint writes it.
#[derive(Serialize)]
struct StateOut<'a> {
    projection: ProjectionOut<'a>,
    sidecar: &'a crate::imports::ImportState,
}

#[derive(Clone)]
pub(crate) struct State {
    pub(crate) projection: ProjectionState,
    module: Option<&'static dyn DomainModule>,
    sidecar: crate::imports::ImportState,
}

impl State {
    pub(crate) fn publications(&self) -> impl Iterator<Item = &String> {
        self.sidecar.publications()
    }

    pub(crate) fn publication_digest(&self, key: &str) -> Option<&str> {
        self.sidecar.publication_digest(key)
    }
    /// Admitted operations this namespace refused to apply: engine commands and kind rules.
    pub(crate) fn refused(&self) -> std::collections::BTreeSet<String> {
        let mut out = self.sidecar.refused().clone();
        if let ProjectionState::Kinds { invalid_operations, .. } = &self.projection {
            out.extend(invalid_operations.iter().filter_map(|row| Some(row["operation"].as_str()?.to_owned())));
        }
        out
    }

    /// The operations a module holds without an effect (see [`ModuleState::without_effect`]).
    pub(crate) fn without_effect(&self) -> std::collections::BTreeSet<String> {
        match &self.projection {
            ProjectionState::Module(state) => state.without_effect(),
            _ => Default::default(),
        }
    }

    pub(crate) fn blob_descriptor(&self, digest: &str) -> Option<&crate::blobs::BlobDescriptor> {
        self.sidecar.blob_descriptor(digest)
    }

    /// The published files' manifests, by the digest of the content.
    pub(crate) fn blobs(&self) -> &std::collections::BTreeMap<String, crate::blobs::BlobManifest> {
        self.sidecar.blobs()
    }

    pub(crate) fn blob_references(&self, digest: &str) -> usize {
        self.sidecar.blob_references(digest)
    }

    /// The records as text laid out as [`Self::checkpoint`], with the historical alternatives nobody resolved. Not the
    /// manifests, nor the evidence of an import: those say what a file is and where it came
    /// from, not that something uses it.
    pub(crate) fn records_text(&self) -> crate::Result<String> {
        #[derive(Serialize)]
        struct Shown<'a> {
            projection: ProjectionOut<'a>,
            alternatives: &'a std::collections::BTreeMap<String, Value>,
        }
        let (projection, own) = self.projection_out()?;
        Self::lines(
            &Shown {
                projection,
                alternatives: self.sidecar.alternatives(),
            },
            own,
        )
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
        self.sidecar
            .validate_batch(&payload, &self.projection, self.module, kind)?;
        Ok(())
    }

    pub fn new(namespace: &str, kinds: Option<&Arc<Kinds>>, modules: &ModuleRegistry) -> Self {
        let module = if kinds.is_none() {
            modules.module(namespace)
        } else {
            None
        };
        let projection = match (kinds, module) {
            (Some(kinds), _) => ProjectionState::Kinds {
                state: Box::new(KindState::new(kinds.clone())),
                invalid_operations: Vec::new(),
            },
            (None, Some(module)) => ProjectionState::Module(module.new_state()),
            (None, None) => ProjectionState::Unknown,
        };
        Self {
            projection,
            module,
            sidecar: crate::imports::ImportState::new(namespace),
        }
    }

    /// The state as text, written straight from it: no value tree is built (what saves and rewind points keep).
    /// The first line is JSON for all but a module's own state, which is the second line. Compact JSON holds no line
    /// break, so each line is read once, where JSON inside JSON is read once more for every level around it.
    pub fn checkpoint(&self) -> crate::Result<String> {
        let (projection, own) = self.projection_out()?;
        Self::lines(
            &StateOut {
                projection,
                sidecar: &self.sidecar,
            },
            own,
        )
    }

    /// The projection as a checkpoint's first line has it, and a module's own state for the second.
    #[allow(clippy::type_complexity)]
    fn projection_out(
        &self,
    ) -> crate::Result<(ProjectionOut<'_>, Option<Box<serde_json::value::RawValue>>)> {
        Ok(match &self.projection {
            ProjectionState::Module(state) => (
                ProjectionOut::Module {
                    namespace: self
                        .module
                        .expect("module projection has a module")
                        .namespace(),
                },
                Some(state.checkpoint()?),
            ),
            ProjectionState::Kinds {
                state,
                invalid_operations,
            } => (
                ProjectionOut::Kinds {
                    state,
                    invalid_operations,
                },
                None,
            ),
            ProjectionState::Unknown => (ProjectionOut::Unknown, None),
        })
    }

    fn lines(
        head: &impl Serialize,
        own: Option<Box<serde_json::value::RawValue>>,
    ) -> crate::Result<String> {
        let mut text = serde_json::to_string(head)?;
        if let Some(own) = own {
            // A module's text comes from its own writer, so the one line is made sure of here.
            if own.get().contains('\n') {
                return Err(crate::Error("a module's checkpoint holds a line break".into()));
            }
            text.reserve_exact(1 + own.get().len());
            text.push('\n');
            text.push_str(own.get());
        }
        Ok(text)
    }

    /// The checkpoint as one JSON value, to compare two states: a module's own state is at `projection.Module.state`.
    /// It builds the whole tree, so nothing that opens or saves a library uses it.
    pub fn checkpoint_value(&self) -> crate::Result<Value> {
        let text = self.checkpoint()?;
        let (head, own) = match text.split_once('\n') {
            Some((head, own)) => (head, Some(own)),
            None => (text.as_str(), None),
        };
        let mut value: Value = serde_json::from_str(head)?;
        if let Some(own) = own {
            value["projection"]["Module"]["state"] = serde_json::from_str(own)?;
        }
        Ok(value)
    }

    pub fn restore(
        namespace: &str,
        kinds: Option<&Arc<Kinds>>,
        modules: &ModuleRegistry,
        checkpoint: &str,
    ) -> crate::Result<Self> {
        let (head, own) = match checkpoint.split_once('\n') {
            Some((head, own)) => (head, Some(own)),
            None => (checkpoint, None),
        };
        let StateCheckpoint {
            projection,
            sidecar,
        } = serde_json::from_str(head)?;
        let module = if kinds.is_none() {
            modules.module(namespace)
        } else {
            None
        };
        let projection = match (projection, own, kinds, module) {
            (ProjectionCheckpoint::Module { namespace: tag }, Some(own), None, Some(module)) if tag == namespace => {
                ProjectionState::Module(module.restore_state(own)?)
            }
            (
                ProjectionCheckpoint::Kinds {
                    state,
                    invalid_operations,
                },
                None,
                Some(_),
                None,
            ) => ProjectionState::Kinds {
                state,
                invalid_operations,
            },
            (ProjectionCheckpoint::Unknown, None, None, None) => ProjectionState::Unknown,
            _ => {
                return Err(crate::Error(
                    "checkpoint projection does not match the namespace".into(),
                ))
            }
        };
        Ok(Self {
            projection,
            module,
            sidecar,
        })
    }

    pub fn apply_with_context(
        &mut self,
        op: &AdmittedOperation,
        context: Option<&AuthorContext>,
        kind: crate::v05::kinds::FoldContext<'_>,
    ) {
        let Some(context) = context else { return };
        if op.kind == suggest::KIND && kind.group.is_some() {
            if let ProjectionState::Kinds { state, invalid_operations } = &mut self.projection {
                let rows = state.apply_group(op, kind, false);
                let refused = rows.iter().position(|row| !row["refused"].is_null());
                invalid_operations.extend(refused.map(|at| suggest::refusal(op, at, &rows[at])));
            } else {
                for (at, child) in suggest::children(&op.payload).into_iter().enumerate() {
                    let view = suggest::view(op, &child, at);
                    self.apply_with_context(&view, Some(context), Default::default());
                }
            }
            return;
        }
        // Blobs are the core's own operations in every namespace: their manifests are indexed
        // by the sidecar, which answers `blob` and `blobs`, also where kinds are declared.
        if matches!(
            op.kind.as_str(),
            "colophon.blobPublish" | "colophon.blobReference" | crate::imports::BATCH_KIND
        ) && matches!(self.projection, ProjectionState::Kinds { .. })
        {
            self.sidecar
                .apply(&mut self.projection, self.module, op, context, kind);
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
        self.sidecar
            .apply(&mut self.projection, self.module, op, context, kind);
    }
    pub(crate) fn bind_admitted_prefix(&mut self, digest: [u8; 32]) {
        if let ProjectionState::Module(state) = &mut self.projection {
            if state.bind_admitted_prefix(digest) {
                self.sidecar
                    .bind_admitted_prefix(crate::records::hex(&digest));
            }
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
mod checkpoint_tests {
    use super::*;

    struct Example(&'static str);
    impl DomainModule for Example {
        fn namespace(&self) -> &'static str {
            self.0
        }
        fn display_name(&self) -> &'static str {
            self.0
        }
        fn write_phrase(&self, _: &str) -> Option<&'static str> {
            None
        }
        fn contribution_names(&self, _: &str) -> (&'static str, &'static str) {
            ("item", "items")
        }
        fn operations(&self) -> Vec<Spec> {
            Vec::new()
        }
        fn queries(&self) -> Vec<Spec> {
            Vec::new()
        }
        fn fold(&self, _: &[OperationView]) -> Value {
            Value::Null
        }
        fn new_state(&self) -> Box<dyn ModuleState> {
            Box::new(ExampleState)
        }
        fn restore_state(&self, _: &str) -> crate::Result<Box<dyn ModuleState>> {
            Ok(self.new_state())
        }
    }

    #[derive(Clone)]
    struct ExampleState;
    impl ModuleState for ExampleState {
        fn clone_box(&self) -> Box<dyn ModuleState> {
            Box::new(self.clone())
        }
        fn apply(&mut self, _: &OperationView, _: &AuthorContext, _: bool) {}
        fn query(&self, _: &str, _: &Value) -> crate::Result<Value> {
            Ok(Value::Null)
        }
        fn identity_exists(&self, _: &str, _: &str) -> bool {
            false
        }
        fn checkpoint(&self) -> crate::Result<Box<serde_json::value::RawValue>> {
            Ok(serde_json::value::to_raw_value(&Value::Null)?)
        }
    }

    #[test]
    fn a_fold_checkpoint_requires_the_same_namespace_and_module() -> crate::Result<()> {
        let ns = "example.first";
        let other = "example.second";
        let modules = ModuleRegistry::default()
            .with(&Example("example.first"))
            .with(&Example("example.second"));
        let empty = ModuleRegistry::default();
        let checkpoint = State::new(ns, None, &modules).checkpoint()?;
        assert!(State::restore(ns, None, &modules, &checkpoint).is_ok());
        assert!(State::restore(other, None, &modules, &checkpoint).is_err());
        assert!(State::restore(ns, None, &empty, &checkpoint).is_err());
        let unknown = State::new(ns, None, &empty).checkpoint()?;
        assert!(State::restore(ns, None, &modules, &unknown).is_err());
        // As one value, a module's own state is where it was before it had a line of its own.
        let value = State::new(ns, None, &modules).checkpoint_value()?;
        assert_eq!(value["projection"]["Module"]["namespace"], ns);
        assert!(value["projection"]["Module"].get("state").is_some());
        assert!(value.get("sidecar").is_some());
        assert_eq!(State::new(ns, None, &empty).checkpoint_value()?["projection"], "Unknown");
        Ok(())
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

    #[test]
    fn core_commands_and_unregistered_tools_follow_the_role_rules() {
        let registry = ModuleRegistry::default();
        for member in [
            MemberKind::App,
            MemberKind::Device,
            MemberKind::Agent,
            MemberKind::Server,
        ] {
            let trusted = matches!(member, MemberKind::App | MemberKind::Device);
            for kind in [
                "colophon.blobPublish",
                "colophon.blobReference",
                "colophon.accept",
                "otherKind",
            ] {
                assert!(registry.role_allows("example.items", kind, member));
            }
            assert_eq!(
                registry.role_allows("example.items", "colophon.resolveHistorical", member),
                trusted
            );
            assert_eq!(
                registry.agent_policy("example.items", "otherKind", member),
                if trusted {
                    AgentPolicy::Allowed
                } else {
                    AgentPolicy::Withheld
                }
            );
        }
    }
}

#[cfg(test)]
mod operation_cache_tests {
    use super::*;

    /// Two modules of one namespace with different kinds, as a newer module beside an older one (or a test double)
    /// in one process. Both are zero-sized, like every built-in module, so their addresses say nothing.
    macro_rules! module {
        ($name:ident, $kind:literal) => {
            struct $name;
            impl DomainModule for $name {
                fn namespace(&self) -> &'static str { "example.cache" }
                fn display_name(&self) -> &'static str { "Example" }
                fn write_phrase(&self, _: &str) -> Option<&'static str> { None }
                fn contribution_names(&self, _: &str) -> (&'static str, &'static str) { ("item", "items") }
                fn operations(&self) -> Vec<Spec> {
                    vec![Spec { name: $kind.into(), description: String::new(), input_schema: serde_json::json!({"type": "object"}), effect: None }]
                }
                fn queries(&self) -> Vec<Spec> { Vec::new() }
                fn fold(&self, _: &[OperationView]) -> Value { Value::Null }
                fn new_state(&self) -> Box<dyn ModuleState> { unimplemented!() }
                fn restore_state(&self, _: &str) -> crate::Result<Box<dyn ModuleState>> { unimplemented!() }
            }
        };
    }
    module!(Older, "add");
    module!(Newer, "addWithTags");

    #[test]
    fn each_module_reads_its_own_contracts() {
        let older: &dyn DomainModule = &Older;
        let newer: &dyn DomainModule = &Newer;
        assert!(older.operation_spec("add").is_some());
        assert!(
            newer.operation_spec("addWithTags").is_some(),
            "the newer module got the older one's contracts"
        );
        assert!(newer.operation_spec("add").is_none());
        assert!(older.operation_spec("addWithTags").is_none());
    }
}
