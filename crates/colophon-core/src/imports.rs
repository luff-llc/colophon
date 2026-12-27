//! Encrypted import publication, immutable evidence and historical alternatives.
//! The enclosing ordinary operation supplies encryption, signature, admission and namespace scope.
use super::{Account, LawEvidence, PendingAction, UnprovenKey};
use crate::v05::encoding::from_signed;
use crate::v05::suggest;
use crate::v05::write::SignatureResult;
use crate::{
    domain::{AuthorContext, DomainModule, ProjectionState},
    ensure,
    model::OperationView,
    records::{canonical, digest},
    v05::{
        history::CombinedLibrary,
        malformed,
        records::{Level, Outcome, ProposalState},
        require, Failure, Result as TransferResult,
    },
    Error, Result,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Reserved engine operation. Only a member with an import grant may publish it.
pub const BATCH_KIND: &str = "colophon.importBatch";
pub use super::take_back::TAKE_BACK_LIMIT;
/// Maximum encoded publication size; large originals belong in blobs.
pub const MAX_BATCH_BYTES: usize = 1024 * 1024;
const REFUSED_AT_SOURCE: &str = "refused by the source library when it was written";
/// Why a test copy leaves out what links to an item it can't hold.
pub const LINKS_PAST: &str = "links to an item this key can't read";
/// Why a test copy leaves a change out.
pub const WRITER_ONLY: &str = "only its writer may make this change, or it needs a record this key can't read, so a copy leaves it out";

/// One effective clean output, authenticated by the enclosing batch signature.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportChild {
    /// Stable transform output key, unique within the source batch.
    pub key: String,
    /// Native domain kind, never another engine operation.
    pub kind: String,
    /// Clean domain payload; historical authorship belongs in evidence.
    pub payload: Value,
    /// Trusted importer receipt, never inferred from payload extensions. No 1.0 library has one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub baseline: bool,
}
/// Reserved destination occurrence, scoped by namespace and object category.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityReservation {
    /// Object category within the destination namespace.
    pub category: String,
    /// Destination object identity.
    pub id: String,
}
impl IdentityReservation {
    fn key(&self) -> String {
        identity_key(&self.category, &self.id)
    }
}
fn identity_key(category: &str, id: &str) -> String {
    json!([category, id]).to_string()
}
/// A complete source-unit transaction. One signed record publishes all fields atomically.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImportBatch {
    /// Full source tuple plus transform version (hosts must not use only a clock or old ID).
    pub key: String,
    /// Original attribution, losing candidates, date representation and evaluated receipts.
    pub evidence: Value,
    /// Ordered effective outputs. Rejected historical writes must not appear here.
    #[serde(default)]
    pub children: Vec<ImportChild>,
    /// Full historical alternatives, separate from domain effects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternatives: Vec<Value>,
    /// Source occurrence key to destination object ID. Bound with effects and evidence.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub identities: BTreeMap<String, IdentityReservation>,
    /// Verified encrypted blob manifests, whose bytes the host persists before publication.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blobs: Vec<crate::blobs::BlobManifest>,
}
impl ImportBatch {
    /// Keep of an older library's record what a 1.0 library has a place for, so that every record
    /// can move: its source and who wrote it, a label without what could restyle the words beside
    /// it, each number in the one spelling, and the known fields of a file operation.
    fn close(&mut self) {
        if let Some(evidence) = self.evidence.as_object_mut() {
            evidence.retain(|field, value| {
                SOURCE_FIELDS.contains(&field.as_str()) || field == "written" || (field == "sourceOutput" && value.is_string())
            });
            if let Some(Value::String(label)) = evidence.get_mut("written").and_then(|written| written.get_mut("label")) {
                *label = crate::v05::names::shown(label);
            }
        }
        for child in &mut self.children {
            child.payload = crate::v05::encoding::with_record_numbers(&child.payload);
            if let (true, Some(fields)) = (blob_kind(&child.kind), child.payload.as_object_mut()) {
                fields.retain(|field, value| match field.as_str() {
                    "reference" => true,
                    "manifest" => child.kind == "colophon.blobPublish",
                    "digest" | "retain" => child.kind == "colophon.blobReference",
                    "required" => value.is_boolean(),
                    _ => false,
                });
            }
        }
    }
    /// Say nothing of the library it came from, its writers included: a test copy's batch.
    fn detach(&mut self, token: String, kind: &str) {
        self.key = format!("copy-{token}");
        self.evidence = json!({"copy": token, "kind": kind});
    }
}
/// Read an import batch as a 1.0 library has it: one operation of another library, brought in under
/// its own identity, and never as a suggestion (`conformance/1.0/import/batch.json`). The lists that
/// earlier importers wrote beside it are not part of it.
pub fn read_batch(namespace: &str, suggested: bool, payload: &Value) -> Result<ImportBatch> {
    let only = |value: &Value, fields: &[&str]| value.as_object()
        .is_some_and(|map| map.len() == fields.len() && fields.iter().all(|field| map.contains_key(*field)));
    ensure(!suggested, "An import is not suggested")?;
    let len = crate::v05::encoding::record_len(payload).map_err(|e| Error(e.to_string()))?;
    ensure(len <= MAX_BATCH_BYTES, "Import batch exceeds 1 MiB")?;
    ensure(
        only(payload, &["key", "evidence", "children"])
            && matches!(payload["children"].as_array().map(Vec::as_slice), Some([child])
                if only(child, &["key", "kind", "payload"]) && child["payload"].is_object()),
        "Invalid import batch",
    )?;
    let batch: ImportBatch = serde_json::from_value(payload.clone())?;
    let kind = &batch.children[0].kind;
    ensure(
        preserves_identity(&batch, namespace) && (blob_kind(kind) || !kind.starts_with("colophon.")),
        "Invalid import batch",
    )?;
    // What it says of its source is closed too: a field that only later readers know could change
    // whose record it is.
    let evidence = &batch.evidence;
    let source = |(field, _): (&String, _)| SOURCE_FIELDS.contains(&field.as_str()) || field == "sourceOutput" || field == "written";
    // The key was made of the source's fields, and the kind is the child's: they are all there.
    ensure(
        only(evidence, &["copy", "kind"])
            || evidence.get("copy").is_none()
                && evidence.as_object().is_some_and(|fields| fields.iter().all(source))
                && evidence.get("sourceOutput").is_none_or(|output| output.as_str().is_some_and(is_source_output)),
        "Invalid import evidence",
    )?;
    if let Some(written) = Written::of(evidence)? {
        crate::v05::names::check_label(&written.label).map_err(|e| Error(e.to_string()))?;
    }
    if blob_kind(kind) {
        read_blob_operation(kind, &batch.children[0].payload)?;
    }
    Ok(batch)
}
/// Whether an imported record has the shape of its kind, as the section declares that.
pub(crate) fn check_declared(namespace: &str, kind: Option<&crate::v05::kinds::Kind>, payload: &Value) -> Result<()> {
    let kind = kind.ok_or_else(|| Error("Unknown import child kind".into()))?;
    kind.check(payload).map_err(|why| Error(why.into()))?;
    if is_display_name(namespace, &kind.name) {
        let mut named = payload.clone();
        crate::v05::names::normalize_payload(&mut named).map_err(|e| Error(e.to_string()))?;
        ensure(named == *payload, "Invalid display-name import")?;
    }
    Ok(())
}
/// The fields by which a 1.0 library's import names its source.
const SOURCE_FIELDS: [&str; 6] =
    ["authorID", "kind", "namespace", "operationID", "signedBodyDigest", "sourceLibrary"];
fn is_source_output(output: &str) -> bool {
    (1..=64).contains(&output.len()) && output.bytes().all(|b| (b' '..=b'~').contains(&b))
}
/// Who first wrote an imported record and when, carried in the batch's evidence as `written`.
/// The fold shows and judges the record under it: without it a moved record would take the
/// importer's date and name, and an agent's answer would be refused as the importer's.
/// The import grant is what vouches for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Written {
    /// The first writer's member ID.
    pub author: String,
    /// The writer's label in the source library.
    pub label: String,
    /// The writer's member kind there.
    pub kind: crate::model::MemberKind,
    /// The first operation's `created`, exactly as signed.
    pub created: String,
}
impl Written {
    /// The attribution `evidence` carries; `None` when it carries none.
    pub fn of(evidence: &Value) -> Result<Option<Self>> {
        let Some(value) = evidence.get("written") else {
            return Ok(None);
        };
        // serde also reads a struct from a list, which no other reader of the format takes.
        ensure(value.is_object(), "Invalid import attribution")?;
        let written: Self = from_signed(value)?;
        ensure(
            crate::v05::encoding::is_lower_hex(&written.author, 32)
                && written.label.len() <= 200
                && (written.created.is_empty()
                    || crate::v05::encoding::parse_date(&written.created).is_some()),
            "Invalid import attribution",
        )?;
        Ok(Some(written))
    }

    /// The operation and context as the first writer's, keeping the import's own order.
    fn attribute(&self, op: &mut OperationView, context: &mut AuthorContext) {
        op.author = self.author.clone();
        op.author_label = self.label.clone();
        op.created = self.created.clone();
        op.origin = if self.kind == crate::model::MemberKind::Agent { "ai" } else { "person" }.into();
        context.kind = self.kind;
    }
}

/// Evidence without its attribution, for telling whether two publications carry one source
/// operation: an import made before attribution was carried is still that operation's import.
fn without_written(evidence: &Value) -> Value {
    let mut evidence = evidence.clone();
    if let Some(map) = evidence.as_object_mut() {
        map.remove("written");
    }
    evidence
}

/// Read a file operation as a 1.0 library has it: a file and what refers to it, or one reference
/// more or less, and whether every device fetches it early. Nothing else.
pub(crate) fn read_blob_operation(kind: &str, payload: &Value) -> Result<()> {
    let mut fields: BTreeSet<&str> = payload.as_object().into_iter().flatten().map(|(name, _)| name.as_str()).collect();
    if fields.remove("required") {
        ensure(payload["required"].is_boolean(), "Invalid blob reference")?;
    }
    let own = if kind == "colophon.blobPublish" { &["manifest", "reference"][..] } else { &["digest", "reference", "retain"] };
    ensure(
        fields.into_iter().eq(own.iter().copied()) && crate::v05::encoding::numbers_are_whole(payload),
        "Invalid blob reference",
    )?;
    check_blob_operation(kind, payload)
}

fn check_blob_operation(kind: &str, payload: &Value) -> Result<()> {
    ensure(
        payload["reference"].as_str().is_some_and(|r| !r.is_empty()),
        "Invalid blob reference",
    )?;
    if kind == "colophon.blobPublish" {
        from_signed::<crate::blobs::BlobManifest>(&payload["manifest"])?
            .validate()?;
    } else {
        ensure(
            payload["digest"]
                .as_str()
                .is_some_and(|d| crate::v05::encoding::is_lower_hex(d, 64))
                && payload["retain"].is_boolean(),
            "Invalid blob reference",
        )?;
    }
    Ok(())
}

/// Stable virtual output revision, scoped by destination library, namespace and source unit.
/// The enclosing signed operation authenticates this binding; it is not an old author's signature.
pub fn output_id(library: &str, namespace: &str, batch: &str, child: &str) -> Result<String> {
    Ok(digest(&canonical(&json!([
        "colophon/import-output/1",
        library,
        namespace,
        batch,
        child
    ]))?)[..32]
        .into())
}
/// Deterministic collision/lifecycle identity. Persist its binding in ImportBatch.identities.
pub fn occurrence_id(library: &str, namespace: &str, source: &Value) -> Result<String> {
    Ok(digest(&canonical(&json!([
        "colophon/import-occurrence/1",
        library,
        namespace,
        source
    ]))?)[..32]
        .into())
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct ImportState {
    namespace: String,
    revision: String,
    batches: BTreeMap<String, Value>,
    alternatives: BTreeMap<String, Value>,
    identities: BTreeMap<String, IdentityReservation>,
    occupied: BTreeSet<String>,
    reserved: BTreeSet<String>,
    blobs: BTreeMap<String, crate::blobs::BlobManifest>,
    references: BTreeMap<String, BTreeSet<String>>,
    /// Digests a writer marked for eager download on every device (`required: true`).
    #[serde(default)]
    required: BTreeSet<String>,
    invalid: BTreeSet<String>,
}
impl ImportState {
    /// The keys of the import batches it holds.
    pub(crate) fn publications(&self) -> impl Iterator<Item = &String> {
        self.batches.keys()
    }

    pub(crate) fn publication_digest(&self, key: &str) -> Option<&str> {
        self.batches.get(key)?.get("digest")?.as_str()
    }
    pub(crate) fn blob_descriptor(&self, digest: &str) -> Option<&crate::blobs::BlobDescriptor> {
        self.blobs.get(digest).map(|manifest| &manifest.descriptor)
    }

    pub(crate) fn blobs(&self) -> &BTreeMap<String, crate::blobs::BlobManifest> {
        &self.blobs
    }
    pub(crate) fn blob_references(&self, digest: &str) -> usize {
        self.references.get(digest).map_or(0, BTreeSet::len)
    }
    pub(crate) fn alternatives(&self) -> &BTreeMap<String, Value> {
        &self.alternatives
    }

    pub(crate) fn evidence(&self, key: &str) -> Option<&Value> {
        self.batches.get(key)?.get("evidence")
    }

    /// Operations this namespace admitted and refused to apply.
    pub(crate) fn refused(&self) -> &BTreeSet<String> {
        &self.invalid
    }

    pub(crate) fn bind_admitted_prefix(&mut self, prefix: String) {
        self.revision = prefix;
    }
    pub fn new(namespace: &str) -> Self {
        Self {
            namespace: namespace.into(),
            revision: String::new(),
            batches: BTreeMap::new(),
            alternatives: BTreeMap::new(),
            identities: BTreeMap::new(),
            occupied: BTreeSet::new(),
            reserved: BTreeSet::new(),
            blobs: BTreeMap::new(),
            references: BTreeMap::new(),
            required: BTreeSet::new(),
            invalid: BTreeSet::new(),
        }
    }
    /// `required: true|false` on a blob publication or reference changes the eager-download hint.
    fn mark_required(&mut self, digest: &str, payload: &Value) {
        match payload.get("required").and_then(Value::as_bool) {
            Some(true) => {
                self.required.insert(digest.into());
            }
            Some(false) => {
                self.required.remove(digest);
            }
            None => {}
        }
    }
    pub fn validate_batch(
        &self,
        payload: &Value,
        projection: &ProjectionState,
        module: Option<&dyn DomainModule>,
        declared: Option<&crate::v05::kinds::Kind>,
    ) -> Result<ImportBatch> {
        ensure(
            canonical(payload)?.len() <= MAX_BATCH_BYTES,
            "Import batch exceeds 1 MiB",
        )?;
        let batch: ImportBatch = from_signed(payload)?;
        ensure(
            !batch.key.is_empty() && batch.key.len() <= 8192,
            "Invalid import identity",
        )?;
        ensure(
            batch.evidence.is_object(),
            "Import evidence must be an object",
        )?;
        Written::of(&batch.evidence)?;
        ensure(
            batch.children.len() <= 1024
                && batch.alternatives.len() <= 1024
                && batch.blobs.len() <= 1024
                && batch.identities.len() <= 1024,
            "Import batch count exceeded",
        )?;
        // Every alternative is kept with these beside it.
        let beside = json!([batch.evidence["sourceLibrary"], batch.evidence["object"], batch.evidence["component"]]);
        ensure(
            canonical(&beside)?.len() * batch.alternatives.len() <= MAX_BATCH_BYTES,
            "Import evidence is too large to keep with each alternative",
        )?;
        if let Some(old) = self.batches.get(&batch.key) {
            ensure(
                old["digest"] == digest(&canonical(payload)?),
                "Import identity already bound to different content",
            )?;
            return Ok(batch);
        }
        let preserves_identity = preserves_identity(&batch, &self.namespace);
        let mut outputs = BTreeSet::new();
        for child in &batch.children {
            ensure(
                !child.key.is_empty() && outputs.insert(&child.key),
                "Duplicate import output key",
            )?;
            if crate::imports::blob_kind(&child.kind) {
                ensure(
                    preserves_identity,
                    "a blob operation needs a single current import",
                )?;
                check_blob_operation(&child.kind, &child.payload)?;
                continue;
            }
            ensure(
                !child.kind.starts_with("colophon."),
                "Nested engine command",
            )?;
            ensure(child.payload.is_object(), "Invalid import child payload")?;
            if matches!(projection, ProjectionState::Kinds { .. }) {
                ensure(
                    preserves_identity,
                    "a declared kind needs a single current import",
                )?;
                check_declared(&self.namespace, declared.filter(|k| k.name == child.kind), &child.payload)?;
                continue;
            }
            let module = module.ok_or_else(|| Error("Unknown import child kind".into()))?;
            let spec = module
                .operation_spec(&child.kind)
                .ok_or_else(|| Error("Unknown import child kind".into()))?;
            ensure(
                module.validate_input(&spec.input_schema, &child.payload),
                "Invalid import child schema",
            )?;
            module.validate_import_child(&child.kind, &child.payload)?;
            if !preserves_identity && module.creates_identity(&child.kind, &child.payload) {
                if let Some(id) = child.payload["id"].as_str() {
                    let category = module.identity_category(&child.kind);
                    ensure(
                        !projection.identity_exists(category, id)
                            && !self.occupied.contains(&identity_key(category, id)),
                        "Destination identity occupied; use occurrence_id",
                    )?;
                }
            }
        }
        let mut reserved = BTreeSet::new();
        for (source, destination) in &batch.identities {
            ensure(
                !source.is_empty()
                    && !destination.id.is_empty()
                    && destination.id.len() <= 1024
                    && !destination.category.is_empty()
                    && destination.category.len() <= 128,
                "Invalid identity reservation",
            )?;
            if let Some(old) = self.identities.get(source) {
                ensure(old == destination, "Source identity already reserved")?;
            } else {
                ensure(
                    !projection.identity_exists(&destination.category, &destination.id)
                        && !self.occupied.contains(&destination.key())
                        && reserved.insert(destination.key()),
                    "Destination identity occupied; use occurrence_id",
                )?;
            }
        }
        for blob in &batch.blobs {
            blob.validate()?;
        }
        Ok(batch)
    }
    pub fn apply(
        &mut self,
        projection: &mut ProjectionState,
        module: Option<&dyn DomainModule>,
        op: &OperationView,
        context: &AuthorContext,
        kind: crate::v05::kinds::FoldContext<'_>,
    ) {
        // Every admitted attempt invalidates overlay cursors, including refused engine commands.
        let previous_revision = self.revision.clone();
        self.revision = digest(format!("{}{}", self.revision, op.id).as_bytes());
        if op.kind == BATCH_KIND {
            if context
                .grant
                .as_ref()
                .is_none_or(|g| g.import != Some(true))
            {
                self.invalid.insert(op.id.clone());
                return;
            }
            let Ok(batch) = self.validate_batch(&op.payload, projection, module, kind.kind) else {
                self.invalid.insert(op.id.clone());
                return;
            };
            if self.batches.contains_key(&batch.key) {
                return;
            }
            let written = Written::of(&batch.evidence).ok().flatten();
            // All structural and reservation checks precede every mutation. Domain CAS failures
            // are retained normal alternatives, not a partially published transaction.
            let library = &context.library;
            let prepared = (|| -> Result<_> {
                let payload_digest = digest(&canonical(&op.payload)?);
                let ids = batch
                    .children
                    .iter()
                    .map(|child| output_id(library, &self.namespace, &batch.key, &child.key))
                    .collect::<Result<Vec<_>>>()?;
                let alternatives = batch
                    .alternatives
                    .iter()
                    .enumerate()
                    .map(|(i, c)| canonical(&json!([batch.key, i, c])).map(|b| digest(&b)))
                    .collect::<Result<Vec<_>>>()?;
                Ok((payload_digest, ids, alternatives))
            })();
            let Ok((payload_digest, ids, alternative_ids)) = prepared else {
                self.invalid.insert(op.id.clone());
                return;
            };
            let mut outputs = BTreeMap::new();
            for (child, id) in batch.children.iter().zip(ids) {
                let mut child_op = op.clone();
                child_op.id = id.clone();
                child_op.kind = child.kind.clone();
                child_op.payload = child.payload.clone();
                let mut child_context = context.clone();
                if let Some(written) = &written {
                    written.attribute(&mut child_op, &mut child_context);
                }
                if crate::imports::blob_kind(&child.kind) {
                    if self.apply_blob(&child_op).is_err() {
                        self.invalid.insert(op.id.clone());
                        return;
                    }
                    outputs.insert(child.key.clone(), id);
                    continue;
                }
                if let Some(id) = child.payload["id"].as_str() {
                    self.occupied.insert(identity_key(
                        module.map_or("object", |m| m.identity_category(&child.kind)),
                        id,
                    ));
                }
                if let ProjectionState::Kinds {
                    state,
                    invalid_operations,
                } = projection
                {
                    invalid_operations.extend(state.apply_with_rejection(&child_op, kind));
                } else {
                    projection.apply_with_context(&child_op, &child_context, child.baseline);
                }
                outputs.insert(child.key.clone(), id);
            }
            for (candidate, id) in batch.alternatives.iter().zip(alternative_ids) {
                self.alternatives.insert(id.clone(), json!({"id":id,"batch":batch.key,"historical":true,"candidate":candidate,"importer":op.author,"publication":op.id,"sourceLibrary":batch.evidence["sourceLibrary"],"object":candidate.get("object").unwrap_or(&batch.evidence["object"]),"component":candidate.get("component").unwrap_or(&batch.evidence["component"])}));
            }
            for blob in batch.blobs {
                self.references
                    .entry(blob.descriptor.digest.clone())
                    .or_default()
                    .insert(batch.key.clone());
                self.blobs
                    .entry(blob.descriptor.digest.clone())
                    .or_insert(blob);
            }
            self.occupied
                .extend(batch.identities.values().map(IdentityReservation::key));
            self.reserved
                .extend(batch.identities.values().map(IdentityReservation::key));
            self.identities.extend(batch.identities.clone());
            self.batches.insert(batch.key.clone(), json!({"key":batch.key,"digest":payload_digest,"publication":op.id,"importer":op.author,"evidence":batch.evidence,"outputOperationIDs":outputs,"identities":batch.identities,"alternatives":batch.alternatives,"baselineOutputs":batch.children.iter().filter(|c|c.baseline).map(|c|(&c.key,&outputs[&c.key])).collect::<BTreeMap<_,_>>() }));
        } else if op.kind == "colophon.resolveHistorical" {
            // Resolving only acknowledges reviewed evidence; a separately authored clean command
            // is required to change native state. No rejected old command is replayed implicitly.
            let supplied = op.payload["alternatives"].as_array().and_then(|a| {
                a.iter()
                    .map(|v| v.as_str().map(String::from))
                    .collect::<Option<BTreeSet<_>>>()
            });
            let actual: BTreeSet<_> = self
                .alternatives
                .iter()
                .filter(|(_, row)| {
                    op.payload.get("object").is_none_or(|v| v == &row["object"])
                        && op
                            .payload
                            .get("component")
                            .is_none_or(|v| v == &row["component"])
                })
                .map(|(key, _)| key.clone())
                .collect();
            if !matches!(
                context.kind,
                crate::model::MemberKind::App | crate::model::MemberKind::Device
            ) || supplied.as_ref() != Some(&actual)
                || op.payload["expectedRevision"] != previous_revision
            {
                self.invalid.insert(op.id.clone());
                return;
            }
            self.alternatives.retain(|key, _| !actual.contains(key));
        } else if crate::imports::blob_kind(&op.kind) {
            if self.apply_blob(op).is_err() {
                self.invalid.insert(op.id.clone());
            }
        } else {
            if module.is_some_and(|m| m.creates_identity(&op.kind, &op.payload))
                && op.payload["id"].as_str().is_some_and(|id| {
                    self.reserved.contains(&identity_key(
                        module.map_or("object", |m| m.identity_category(&op.kind)),
                        id,
                    ))
                })
            {
                self.invalid.insert(op.id.clone());
                return;
            }
            if module.is_some_and(|m| m.fences_replay())
                && !crate::domain::role_allows(module, &op.kind, context.kind)
            {
                self.invalid.insert(op.id.clone());
                return;
            }
            if let Some(id) = op.payload["id"].as_str() {
                self.occupied.insert(identity_key(
                    module.map_or("object", |m| m.identity_category(&op.kind)),
                    id,
                ));
            }
            projection.apply_with_context(op, context, false);
        }
    }
    fn apply_blob(&mut self, op: &OperationView) -> Result<()> {
        let reference = op.payload["reference"]
            .as_str()
            .ok_or_else(|| Error("Missing blob reference".into()))?;
        if op.kind == "colophon.blobPublish" {
            ensure(!reference.is_empty(), "Invalid blob reference")?;
            let manifest: crate::blobs::BlobManifest =
                from_signed(&op.payload["manifest"])?;
            manifest.validate()?;
            let digest = manifest.descriptor.digest.clone();
            ensure(
                self.blob_descriptor(&digest)
                    .is_none_or(|old| old == &manifest.descriptor),
                "Blob descriptor conflicts with the stored descriptor",
            )?;
            self.references
                .entry(digest.clone())
                .or_default()
                .insert(reference.into());
            self.mark_required(&digest, &op.payload);
            // The first one stays: the bytes a later one names may not be there.
            self.blobs.entry(digest).or_insert(manifest);
        } else {
            let digest = op.payload["digest"]
                .as_str()
                .filter(|digest| self.blobs.contains_key(*digest))
                .ok_or_else(|| Error("Missing referenced blob".into()))?;
            let references = self.references.entry(digest.into()).or_default();
            if op.payload["retain"] == true {
                references.insert(reference.into());
            } else if op.payload["retain"] == false {
                references.remove(reference);
            }
            self.mark_required(digest, &op.payload);
        }
        Ok(())
    }

    pub fn query(
        &self,
        name: &str,
        args: &Value,
        projection: &ProjectionState,
    ) -> Result<Option<Value>> {
        match name {
            "importEvidence" | "historicalAlternatives" => {
                let limit =
                    args.get("limit")
                        .map_or(Some(50), Value::as_u64)
                        .ok_or_else(|| Error("Invalid limit".into()))? as usize;
                ensure((1..=100).contains(&limit), "Invalid limit")?;
                let filter = json!([
                    args.get("sourceLibrary"),
                    args.get("object"),
                    args.get("component")
                ]);
                let mut after = String::new();
                if let Some(cursor) = args.get("cursor").filter(|v| !v.is_null()) {
                    ensure(
                        cursor["revision"] == self.revision
                            && cursor["query"] == name
                            && cursor["namespace"] == self.namespace
                            && cursor["filter"] == filter,
                        "staleCursor",
                    )?;
                    after = cursor["after"]
                        .as_str()
                        .ok_or_else(|| Error("Invalid cursor".into()))?
                        .into();
                }
                let source = if name == "importEvidence" {
                    &self.batches
                } else {
                    &self.alternatives
                };
                let mut rows = Vec::new();
                let mut bytes = 0;
                let mut last = after.clone();
                let mut more = false;
                for (key, row) in
                    source.range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                {
                    let evidence = if name == "importEvidence" {
                        &row["evidence"]
                    } else {
                        row
                    };
                    if args
                        .get("component")
                        .is_some_and(|v| v != &evidence["component"])
                        || args
                            .get("sourceLibrary")
                            .is_some_and(|v| v != &evidence["sourceLibrary"])
                        || args.get("object").is_some_and(|v| v != &evidence["object"])
                    {
                        continue;
                    }
                    let size = canonical(row)?.len();
                    // One larger than a page is a page of its own.
                    if rows.len() == limit || (!rows.is_empty() && bytes + size > MAX_BATCH_BYTES - 4096) {
                        more = true;
                        break;
                    }
                    rows.push(row);
                    bytes += size;
                    last = key.clone();
                }
                let next = more.then(|| json!({"revision":self.revision,"query":name,"namespace":self.namespace,"filter":filter,"after":last}));
                Ok(Some(
                    json!({"revision":self.revision,"value":{"rows":rows,"next":next,"total":source.values().filter(|row| { let evidence = if name == "importEvidence" { &row["evidence"] } else { row }; !args.get("component").is_some_and(|v| v != &evidence["component"]) && !args.get("sourceLibrary").is_some_and(|v| v != &evidence["sourceLibrary"]) && !args.get("object").is_some_and(|v| v != &evidence["object"]) }).count()}}),
                ))
            }
            "importReceipt" => Ok(Some(
                self.batches
                    .get(
                        args["key"]
                            .as_str()
                            .ok_or_else(|| Error("Missing key".into()))?,
                    )
                    .cloned()
                    .unwrap_or(Value::Null),
            )),
            "importIdentity" => {
                let key = args["key"]
                    .as_str()
                    .ok_or_else(|| Error("Missing key".into()))?;
                let preferred = args["preferred"]
                    .as_str()
                    .ok_or_else(|| Error("Missing preferred identity".into()))?;
                Ok(Some(
                    json!({"reserved":self.identities.get(key).map(|r| &r.id),"occupied":projection.identity_exists(args["category"].as_str().ok_or_else(|| Error("Missing category".into()))?,preferred) || self.occupied.contains(&identity_key(args["category"].as_str().ok_or_else(|| Error("Missing category".into()))?,preferred))}),
                ))
            }
            "blob" => {
                let key = args["digest"]
                    .as_str()
                    .ok_or_else(|| Error("Missing digest".into()))?;
                Ok(Some(
                    json!({"manifest":self.blobs.get(key),"references":self.blob_references(key),"required":self.required.contains(key)}),
                ))
            }
            "blobs" => {
                // Bounded digest-ordered page of published manifests, without chunk metadata.
                let limit = args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .unwrap_or(256)
                    .clamp(1, 1000) as usize;
                let after = args.get("after").and_then(Value::as_str).unwrap_or("");
                let only_required = args.get("required").and_then(Value::as_bool);
                let mut rows = Vec::new();
                let mut next = Value::Null;
                for (digest, manifest) in self
                    .blobs
                    .range::<str, _>((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                {
                    let required = self.required.contains(digest);
                    if only_required.is_some_and(|wanted| wanted != required) {
                        continue;
                    }
                    if rows.len() == limit {
                        next = json!(rows
                            .last()
                            .and_then(|row: &Value| row["digest"].as_str())
                            .unwrap_or(""));
                        break;
                    }
                    rows.push(json!({
                        "digest": digest,
                        "size": manifest.descriptor.size,
                        "mediaType": manifest.descriptor.media_type,
                        "chunks": manifest.chunks.len(),
                        "references": self.blob_references(digest),
                        "required": required,
                    }));
                }
                Ok(Some(json!({"blobs": rows, "next": next})))
            }
            "importInvalid" => Ok(Some(json!(self
                .invalid
                .iter()
                .take(100)
                .collect::<Vec<_>>()))),
            _ => Ok(None),
        }
    }
}

/// Common grant-checked engine queries available in every namespace.
pub fn query_names() -> &'static [&'static str] {
    &[
        "importEvidence",
        "historicalAlternatives",
        "importReceipt",
        "importIdentity",
        "blob",
        "blobs",
        "importInvalid",
    ]
}
pub(crate) fn query_specs() -> Vec<crate::domain::Spec> {
    query_names()
        .iter()
        .map(|name| crate::domain::Spec {
            name: (*name).into(),
            description: "Read encrypted namespace import metadata".into(),
            input_schema: json!({"type":"object"}),
            effect: None,
        })
        .collect()
}

/// One authenticated source operation. Only the account reader constructs this value.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedOperation {
    pub(crate) source_library: String,
    pub(crate) namespace: String,
    pub(crate) author_id: String,
    pub(crate) operation_id: String,
    pub(crate) signed_body_digest: String,
    pub(crate) level: Level,
    pub(crate) kind: String,
    pub(crate) version: u64,
    pub(crate) payload: Value,
    pub(crate) clock: u64,
    pub(crate) declared: bool,
    pub(crate) original: Option<Value>,
    pub(crate) omission: Option<&'static str>,
    pub(crate) written: Written,
    pub(crate) order: Option<(u64, String, String)>,
    /// The accepted suggestion of several records this is a child of.
    pub(crate) group: Option<String>,
}

/// Attribution used by the current importer and the legacy payload translators.
pub fn source_tuple(library: &str, namespace: &str, author: &str, id: &str, digest: &str) -> Value {
    json!({"sourceLibrary": library, "namespace": namespace, "authorID": author,
           "operationID": id, "signedBodyDigest": digest})
}

pub(crate) fn evidence_key(evidence: &Value, namespace: &str) -> Option<String> {
    use crate::v05::encoding::is_lower_hex;
    let library = evidence["sourceLibrary"].as_str()?;
    let author = evidence["authorID"].as_str()?;
    let id = evidence["operationID"].as_str()?;
    let digest = evidence["signedBodyDigest"].as_str()?;
    if !is_lower_hex(library, 64)
        || !is_lower_hex(author, 32)
        || !is_lower_hex(id, 32)
        || !is_lower_hex(digest, 64)
        || evidence["namespace"] != namespace
    {
        return None;
    }
    let mut key = json!(["colophon/combine/1", library, id, digest]);
    if let Some(output) = evidence["sourceOutput"].as_str() {
        key.as_array_mut()?.push(json!(output));
    }
    Some(key.to_string())
}

/// The token of a detached copy's import. It names no source, so nobody can follow it back.
fn copy_token(into: &Account, key: &str) -> TransferResult<String> {
    Ok(crate::records::digest(&crate::v05::encoding::canonical(&json!([
        "colophon/copy/1",
        into.id().as_str(),
        key
    ]))?))
}

pub(crate) fn is_display_name(namespace: &str, kind: &str) -> bool {
    namespace == crate::v05::names::NAMESPACE && kind == crate::v05::names::RECORD
}

/// Whether a part holds what a library says about itself: who may open it, and the names in it.
fn own_say(namespace: &str) -> bool {
    [crate::tier::NAMESPACE, crate::v05::names::NAMESPACE].contains(&namespace)
}

pub(crate) fn blob_kind(kind: &str) -> bool {
    matches!(kind, "colophon.blobPublish" | "colophon.blobReference")
}

/// Current imports preserve an object's identity across libraries. Legacy imports still
/// reserve fresh occurrences in the destination. Both require the same authenticated grant.
pub(crate) fn preserves_identity(batch: &ImportBatch, ns: &str) -> bool {
    let evidence = &batch.evidence;
    if let Some(token) = evidence["copy"].as_str() {
        return crate::v05::encoding::is_lower_hex(token, 64)
            && batch.key == format!("copy-{token}")
            && batch.identities.is_empty()
            && batch.blobs.is_empty()
            && batch.alternatives.is_empty()
            && matches!(batch.children.as_slice(), [child] if !child.baseline && child.key == "0" && evidence["kind"] == child.kind);
    }
    batch.identities.is_empty()
        && batch.blobs.is_empty()
        && batch.alternatives.is_empty()
        && evidence_key(evidence, ns).as_deref() == Some(&batch.key)
        && matches!(batch.children.as_slice(), [child] if !child.baseline && child.key == "0" && evidence["kind"] == child.kind)
}

impl VerifiedOperation {
    pub(crate) fn position(&self) -> (u64, &str, &str) {
        self.order.as_ref().map_or(
            (self.clock, &self.author_id, &self.operation_id),
            |(clock, author, id)| (*clock, author.as_str(), id.as_str()),
        )
    }

    /// The file a blob operation is about.
    pub(super) fn blob_digest(&self) -> Option<&str> {
        match self.kind.as_str() {
            "colophon.blobPublish" => self.payload["manifest"]["descriptor"]["digest"].as_str(),
            "colophon.blobReference" => self.payload["digest"].as_str(),
            _ => None,
        }
    }

    /// Namespace in which to publish this operation and track its translated revisions.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Stable within every destination, including after an interrupted run.
    pub fn import_key(&self) -> String {
        evidence_key(&self.evidence(), &self.namespace).unwrap_or_default()
    }

    fn evidence(&self) -> Value {
        if let Some(evidence) = &self.original {
            let mut evidence = evidence.clone();
            if evidence.get("written").is_none() {
                evidence["written"] = json!(self.written);
            }
            return evidence;
        }
        let mut evidence = source_tuple(
            &self.source_library,
            &self.namespace,
            &self.author_id,
            &self.operation_id,
            &self.signed_body_digest,
        );
        evidence["kind"] = json!(self.kind);
        evidence["payload"] = self.payload.clone();
        if self.kind == "colophon.blobPublish" {
            evidence["payload"]["manifest"] = self.payload["manifest"]["descriptor"].clone();
        }
        evidence["version"] = json!(self.version);
        evidence["written"] = json!(self.written);
        if self.level == Level::Propose {
            evidence["proposal"] = json!("accepted");
        }
        evidence
    }

    /// Replace what `new` answers for among the operations of its own part that a module's operation
    /// names in `payload`.
    fn point_operations<'a>(
        &self,
        module: &dyn crate::domain::DomainModule,
        revisions: &Revisions,
        payload: &mut Value,
        new: &impl Fn(&str) -> Option<&'a String>,
    ) {
        let record = revisions.records.get(&self.namespace);
        // Only what this operation declares: anything else in it is the writer's own.
        let schema = module.operation_spec(&self.kind)
            .map_or(&Value::Null, |spec| &spec.input_schema);
        for path in module.revision_fields().iter().filter(|path| declares(schema, path)) {
            point_revisions(payload, path, new);
        }
        for (path, of) in module.record_or_revision_fields().iter().filter(|(path, _)| declares(schema, path)) {
            let of = if of.is_empty() { &self.kind } else { *of };
            point_revisions(payload, path, &|id| {
                // A record named only later was none when this was written.
                let named = record.and_then(|kinds| kinds.get(of)).and_then(|ids| ids.get(id))
                    .is_some_and(|(clock, author, first)| (*clock, author.as_str(), first.as_str()) <= self.position());
                new(id).filter(|_| !named)
            });
        }
    }

    /// What it refers to in other parts of its own library, by namespace and revision. A move points
    /// these at the library that then has them.
    fn own_references(&self, modules: &crate::domain::ModuleRegistry) -> Vec<(String, String)> {
        let Some(module) = modules.module(&self.namespace).filter(|_| !self.declared) else {
            return Vec::new();
        };
        let schema = module.operation_spec(&self.kind).map_or(&Value::Null, |spec| &spec.input_schema);
        module.library_references().iter()
            .filter(|field| declares(schema, field))
            .filter_map(|field| self.payload.get(*field))
            .filter(|reference| reference["library"] == self.source_library.as_str())
            .filter_map(|r| Some((r["namespace"].as_str()?.to_owned(), r["revision"].as_str()?.to_owned())))
            .collect()
    }

    /// A single destination write binds its projected operation and source evidence. `kind` is the
    /// kept library's document for a declared kind, which says which of its fields are links.
    pub fn import_batch(
        &self,
        revisions: &Revisions,
        modules: &crate::domain::ModuleRegistry,
        kind: Option<&crate::v05::kinds::Kind>,
    ) -> crate::v05::Result<ImportBatch> {
        crate::v05::require(self.omission.is_none(), "operation has no copyable effect")?;
        let evidence = self.evidence();
        let mut payload = self.payload.clone();
        if self.declared {
            if let Some(kind) = kind {
                kind.point_links(&mut payload, |namespace, kind, id| {
                    revisions.item(namespace.unwrap_or(&self.namespace), kind, id)
                });
                // The write it was based on has another ID there.
                if let Some(based) = kind.basis().and_then(|field| payload.get_mut(field)) {
                    let id = based.as_str().and_then(|id| revisions.new_id(&self.namespace, id));
                    if let Some(id) = id {
                        *based = json!(id);
                    }
                }
            }
        } else if let (Some(module), Some(ids)) = (modules.module(&self.namespace), revisions.ids.get(&self.namespace)) {
            self.point_operations(module, revisions, &mut payload, &|id| ids.get(id));
            let schema = module.operation_spec(&self.kind)
                .map_or(&Value::Null, |spec| &spec.input_schema);
            for path in module.record_references().iter().filter(|path| declares(schema, path)) {
                let pointer = format!("/{}", path.replace('.', "/"));
                let Some(reference) = payload.pointer_mut(&pointer) else { continue };
                let new = reference["namespace"].as_str().zip(reference["id"].as_str())
                    .and_then(|(namespace, id)| revisions.item(namespace, reference["kind"].as_str(), id));
                if let Some(new) = new {
                    reference["id"] = json!(new);
                }
            }
            for field in module.library_references().iter().filter(|field| declares(schema, field)) {
                let Some(reference) = payload.get_mut(*field) else { continue };
                if reference["library"] != self.source_library.as_str() {
                    continue;
                }
                let namespace = reference["namespace"].as_str().unwrap_or_default().to_owned();
                // One this move doesn't bring goes on naming the library that has it.
                let Some(revision) = reference["revision"].as_str().and_then(|id| revisions.new_id(&namespace, id)) else {
                    continue;
                };
                reference["revision"] = json!(revision);
                reference["library"] = json!(revisions.into);
                if let Some(item) = reference["artifact"].as_str().and_then(|id| revisions.item(&namespace, None, id)) {
                    reference["artifact"] = json!(item);
                }
            }
        }
        Ok(ImportBatch {
            key: self.import_key(),
            evidence,
            children: vec![ImportChild {
                key: "0".into(),
                kind: self.kind.clone(),
                payload,
                baseline: false,
            }],
            alternatives: vec![],
            identities: Default::default(),
            blobs: vec![],
        })
    }
}

/// The ID each operation of a move gets in the library it goes to, by namespace. It is made for
/// every operation the source can show, so a link reads the same whichever of them went first.
#[derive(Clone, Debug, Default)]
pub struct Revisions {
    ids: BTreeMap<String, BTreeMap<String, String>>,
    /// The operations that are records of their own, as an item of an append kind is, and their
    /// kinds: a link names them by operation ID.
    items: BTreeMap<String, BTreeMap<String, String>>,
    /// The records named by the `id` their payload gives, which does not change, by the kind of
    /// operation that names them, and where each was first named.
    records: BTreeMap<String, BTreeMap<String, BTreeMap<String, Position>>>,
    /// The library they go to.
    into: String,
    /// What the source had from the library it goes to: that one's own operations, by the ID each has
    /// in the source, with the clock each has there.
    own: BTreeMap<String, BTreeMap<String, u64>>,
}
/// The place of an operation among all of its namespace.
type Position = (u64, String, String);

impl Revisions {
    /// Whether a record has this ID.
    fn names(&self, namespace: &str, id: &str) -> bool {
        self.records.get(namespace).is_some_and(|kinds| kinds.values().any(|records| records.contains_key(id)))
    }

    /// The ID an operation gets in the other library.
    pub(super) fn new_id(&self, namespace: &str, id: &str) -> Option<&String> {
        self.ids.get(namespace)?.get(id)
    }

    /// The clock an operation has in the library it goes to, when it is that library's own.
    pub(super) fn own_clock(&self, namespace: &str, id: &str) -> Option<u64> {
        self.own.get(namespace)?.get(id).copied()
    }

    /// The new ID of the item `id`, when a link means that one: one that names a `kind` means an
    /// item of it, and one that does not means a record of that name first.
    fn item(&self, namespace: &str, kind: Option<&str>, id: &str) -> Option<&String> {
        let item = self.items.get(namespace)?.get(id)?;
        let meant = match kind {
            Some(kind) => kind == item,
            None => !self.records.get(namespace)
                .is_some_and(|kinds| kinds.values().any(|records| records.contains_key(id))),
        };
        meant.then(|| self.ids.get(namespace)?.get(id)).flatten()
    }

    /// Every operation: its ID in the source and in the library it goes to.
    pub(super) fn pairs(&self) -> impl Iterator<Item = (&String, &String)> {
        self.ids.values().flatten()
    }
}

/// Whether an operation's schema has the field at `path`.
fn declares(schema: &Value, path: &str) -> bool {
    let (field, rest) = path.split_once('.').unwrap_or((path, ""));
    let inner = if field == "*" { &schema["additionalProperties"] } else { &schema["properties"][field] };
    (inner.is_object() && (rest.is_empty() || declares(inner, rest)))
        || schema["items"].is_object() && declares(&schema["items"], path)
        || ["oneOf", "anyOf"].iter()
            .any(|one| schema[*one].as_array().is_some_and(|all| all.iter().any(|inner| declares(inner, path))))
}

/// Replace what `new` answers for in the strings at `path`: each entry of a list on the way, and
/// every field where the path says `*`.
fn point_revisions<'a>(value: &mut Value, path: &str, new: &impl Fn(&str) -> Option<&'a String>) {
    if let Value::Array(list) = value {
        // A set is written in the order of its IDs, so it is put in that order again.
        let set = path.is_empty() && list.windows(2).all(|w| w[0].as_str() < w[1].as_str());
        list.iter_mut().for_each(|v| point_revisions(v, path, new));
        if set {
            list.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
        }
        return;
    }
    let (field, rest) = path.split_once('.').unwrap_or((path, ""));
    match value {
        Value::String(id) if path.is_empty() => {
            if let Some(new) = new(id) {
                id.clone_from(new);
            }
        }
        Value::Object(map) if field == "*" => map.values_mut().for_each(|v| point_revisions(v, rest, new)),
        Value::Object(map) if !path.is_empty() => {
            if let Some(value) = map.get_mut(field) {
                point_revisions(value, rest, new);
            }
        }
        _ => {}
    }
}

/// A preview of the two replicas, including the ordinary law drafting tools' results.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CombinePlan {
    /// The closing library's verified label.
    pub closing_library_name: Option<String>,
    /// The kept library's verified label.
    pub kept_library_name: Option<String>,
    /// Keys newly named by the kept library's proposed law.
    pub key_access: Vec<String>,
    /// Devices newly named by the kept library's proposed law.
    pub device_access: Vec<String>,
    /// Successor already attested by the source history, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub combined_into: Option<CombinedLibrary>,
    /// Human-readable successor status.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Address line accepted by an open-library action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_kept_library: Option<String>,
    /// Number of source operations by namespace and kind.
    pub operations: BTreeMap<String, BTreeMap<String, usize>>,
    /// Source operations outside this app’s write access in the kept library.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub cant_bring_here: BTreeMap<String, BTreeMap<String, usize>>,
    /// Source operations left out because a trial showed no effect for them in the kept library, and
    /// what builds on those.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub no_effect_here: BTreeMap<String, BTreeMap<String, usize>>,
    /// The built-in operation kinds in the source, for clients grouping counts by domain.
    pub known_kinds: BTreeMap<String, Vec<String>>,
    /// Binds a bring-in review to these libraries, readers, heads and ordered operations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub review: Option<String>,
    /// True only after a full source reader verified each operation in the destination.
    pub can_close_source: bool,
    /// Exact write scopes eligible for a separate, expiring importer under the kept law.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub import_access_namespaces: Vec<String>,
    /// Operations already published with the same source identity.
    pub already_imported: usize,
    /// Distinct shared objects recognized by the domain reducers.
    pub items_present_in_both: usize,
    /// What the source holds for a person to read: distinct records by namespace and the
    /// domain's own category (`show`, `episode`, `book`, `note`…), counted from the records the
    /// operations above are about. `operations` counts changes; this counts things.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub items: BTreeMap<String, BTreeMap<String, usize>>,
    /// The same for the kept library, as this reader sees it.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub kept_items: BTreeMap<String, BTreeMap<String, usize>>,
    /// Changes older than one of the same part that was brought in earlier: here they come after it.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub late: BTreeMap<String, usize>,
    /// New domain conflicts, when every operation could be projected.
    pub conflicts_expected: Option<usize>,
    /// How the things that both libraries hold come together, once [`Account::to_settle`] is done, when every operation
    /// could be projected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merge: Option<crate::merge::Summary>,
    /// The first fields on which the two disagree, with what will stand.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub differences: Vec<crate::merge::Difference>,
    /// Records the other library had removed and this one still uses: they stay, by namespace and kind.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub still_in_use: BTreeMap<String, BTreeMap<String, usize>>,
    /// Changes the current reader cannot carry out.
    pub blockers: Vec<String>,
    /// Record-level import decisions.
    #[serde(flatten)]
    pub imports: ImportReport,
    /// Active app memberships which need a new request and shares in the destination library.
    pub app_access: Vec<Value>,
    /// Proposed destination law in the law file format.
    pub draft: Value,
    /// Ordinary law preview, including the adoption rule in force.
    pub law_preview: Value,
    /// Ordinary law check.
    pub law_check: Value,
}

/// A bring-in at the current heads: its preview, what it publishes, and the operations those
/// publications carry, by namespace and their ID in the source.
pub struct BringIn {
    /// The preview.
    pub plan: CombinePlan,
    /// What it publishes, in order.
    pub batches: Vec<(String, ImportBatch)>,
    /// The operations in `batches`.
    pub operations: BTreeSet<(String, String)>,
}

/// Hosts hold the keys and persist each phase before the next is prepared.
pub trait CombineHost {
    /// A host error can carry a core refusal.
    type Error: From<Failure>;

    /// Borrow the source signer, source readers, destination reader and destination signer
    /// together. The borrow ends before the next effect so hosts can use the engines to write.
    fn inspect<T>(
        &self,
        f: impl FnOnce(&Account, &[&Account], &Account, &Account) -> TransferResult<T>,
    ) -> std::result::Result<T, Self::Error>;
    /// Store the imports in the kept replica.
    fn import(
        &mut self,
        batches: Vec<(String, ImportBatch)>,
    ) -> std::result::Result<(), Self::Error>;
    /// The signature of a key the kept library takes over, by that key itself, over its
    /// `statement`: it proves the key is held.
    fn prove(&mut self, key: &UnprovenKey) -> std::result::Result<SignatureResult, Self::Error>;
    /// Sign and store a kept-library amendment.
    fn adopt(&mut self, evidence: LawEvidence) -> std::result::Result<(), Self::Error>;
    /// Publish the kept replica before closing the source.
    fn publish_destination(&mut self) -> std::result::Result<(), Self::Error>;
    /// Sign and store the source's successor.
    fn record_successor(&mut self, action: PendingAction) -> std::result::Result<(), Self::Error>;
    /// Publish the successor, read all that the source's homes have, and bring the source signer
    /// and every reader up to date with it. Once frozen, a source is never read again.
    fn settle_source(&mut self) -> std::result::Result<(), Self::Error>;
    /// Sign the source's freeze, have its homes accept it ([`Account::sign_ahead`]), and only then
    /// store it.
    fn freeze(&mut self, evidence: LawEvidence) -> std::result::Result<(), Self::Error>;
    /// Publish the source history, including its freeze.
    fn publish_source(&mut self) -> std::result::Result<(), Self::Error>;
}

/// A verified snapshot restricted to this reader's scope.
#[derive(Serialize)]
pub struct CopyPlan {
    /// The requested deadline, when planning a temporary kept library.
    #[serde(rename = "expiresAt", skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Readable namespaces and the operation counts in each.
    pub counts: BTreeMap<String, BTreeMap<String, usize>>,
    /// Record-level import decisions.
    #[serde(flatten)]
    pub imports: ImportReport,
    #[serde(skip)]
    operations: Vec<VerifiedOperation>,
    #[serde(skip)]
    source: String,
    /// What a new library is founded with beside the operations.
    #[serde(skip)]
    pub(super) founded_with: Value,
    /// What the key a copy is made with does not bring along.
    #[serde(flatten)]
    pub left_behind: super::upgrade::LeftBehind,
}

impl CopyPlan {
    /// What the plan moves, as one value: equal only while the library it is of has not changed.
    pub fn fingerprint(&self) -> TransferResult<String> {
        let rows: Vec<_> = self.operations.iter()
            .map(|op| json!([op.namespace, op.operation_id, op.signed_body_digest, op.position()]))
            .collect();
        let parts: Vec<_> = self.counts.keys().collect();
        Ok(digest(&crate::v05::encoding::canonical(&json!([parts, rows, self.founded_with]))?))
    }

    pub(super) fn operations(&self) -> &[VerifiedOperation] {
        &self.operations
    }

    pub(super) fn source(&self) -> &str {
        &self.source
    }

    /// The files these operations publish: namespace and descriptor, each once.
    pub fn files(&self) -> Vec<(String, crate::blobs::BlobDescriptor)> {
        let mut seen = BTreeSet::new();
        self.operations.iter()
            .filter(|op| op.kind == "colophon.blobPublish")
            .filter_map(|op| {
                let descriptor: crate::blobs::BlobDescriptor =
                    from_signed(&op.payload["manifest"]["descriptor"]).ok()?;
                seen.insert((op.namespace.clone(), descriptor.digest.clone()))
                    .then(|| (op.namespace.clone(), descriptor))
            })
            .collect()
    }

    /// Leave out files whose bytes are not here, for a rehearsal that reports them instead.
    pub fn without_files(&mut self, absent: &BTreeSet<(String, String)>) {
        self.operations.retain(|op| {
            op.blob_digest().is_none_or(|d| !absent.contains(&(op.namespace.clone(), d.to_owned())))
        });
    }
}

/// A group of operations with the same namespace, kind, level, version and reason.
#[derive(Clone, Debug, Serialize)]
pub struct ImportIssue {
    namespace: String,
    kind: String,
    level: Level,
    version: u64,
    count: usize,
    reasons: BTreeSet<String>,
}

/// Counts and dispositions for a verified source snapshot.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    /// Number of readable record operations, including import envelopes and proposal answers.
    source_operations: usize,
    /// Grouped record operations that prevent execution.
    pub operation_blockers: Vec<ImportIssue>,
    /// Exclusions and proposal conversions.
    notices: Vec<ImportIssue>,
    /// Number of verified authority entries excluded from the import.
    #[serde(rename = "not copied: authority history")]
    authority_history: usize,
}

impl ImportReport {
    fn issue(groups: &mut Vec<ImportIssue>, op: &VerifiedOperation, reason: &str) {
        if let Some(group) = groups.iter_mut().find(|group| {
            group.namespace == op.namespace
                && group.kind == op.kind
                && group.level == op.level
                && group.version == op.version
                && group.reasons.contains(reason)
        }) {
            group.count += 1;
        } else {
            groups.push(ImportIssue {
                namespace: op.namespace.clone(),
                kind: op.kind.clone(),
                level: op.level,
                version: op.version,
                count: 1,
                reasons: BTreeSet::from([reason.into()]),
            });
        }
    }

    /// Refuse the entire import before any destination writes when an operation cannot be carried.
    pub fn require_clear(&self) -> TransferResult<()> {
        if self.operation_blockers.is_empty() {
            return Ok(());
        }
        let detail = self
            .operation_blockers
            .iter()
            .map(|group| {
                format!(
                    "{}/{} {:?} v{} ({}): {}",
                    group.namespace,
                    group.kind,
                    group.level,
                    group.version,
                    group.count,
                    group.reasons.iter().cloned().collect::<Vec<_>>().join(", ")
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        Err(Failure::Unavailable(format!("Import blocked by {detail}")))
    }
}

#[derive(Default)]
pub(super) struct PreparedImports {
    pub(super) writes: Vec<(String, ImportBatch)>,
    /// The operations in `writes`, by namespace and their ID in the source.
    written: BTreeSet<(String, String)>,
    pub(super) shared: BTreeSet<(String, String, String)>,
    already_imported: usize,
    conflicts_expected: usize,
    /// How many of those are for a person to pick from.
    pub(super) choices_expected: usize,
    excluded: BTreeMap<String, BTreeMap<String, usize>>,
    /// Which those are, by namespace and operation ID.
    excluded_ids: BTreeSet<(String, String)>,
    /// Writes older than one of the same part that an earlier run brought in: they come after it.
    late: BTreeMap<String, usize>,
}

impl PreparedImports {
    fn exclude(&mut self, op: &VerifiedOperation) {
        *self.excluded.entry(op.namespace.clone()).or_default().entry(op.kind.clone()).or_default() += 1;
        self.excluded_ids.insert((op.namespace.clone(), op.operation_id.clone()));
    }
}

/// Refuse to fill a library this tool made out of order: what one change follows would come after it.
pub(super) fn require_in_order(prepared: &PreparedImports) -> TransferResult<()> {
    require(
        prepared.late.is_empty(),
        "the source has changes older than some that were already moved, and they can't go in at their place: \
         start again with another new library",
    )
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum ImportMode {
    Copy,
    Combine,
    BringIn,
}

impl Account {
    /// Every locally held admitted durable operation and current live head, including other
    /// authors. Refuse a partial or unreadable namespace instead of silently omitting records.
    pub fn admitted_operations(&self) -> TransferResult<Vec<VerifiedOperation>> {
        self.read_import_operations(false, None)
    }

    fn read_import_operations(
        &self,
        scoped: bool,
        namespace: Option<&str>,
    ) -> TransferResult<Vec<VerifiedOperation>> {
        self.refuse_if_stopped()?;
        let mut readable = BTreeSet::new();
        for ns in self.d.auth.namespaces() {
            if namespace.is_some_and(|wanted| wanted != ns) {
                continue;
            }
            if self.scope.as_ref().is_some_and(|scope| !scope.contains(ns)) {
                if scoped {
                    continue;
                }
                return Err(Failure::Unavailable(format!(
                    "{ns} is outside the replica’s read scope"
                )));
            }
            if scoped
                && self
                    .authorize(ns, crate::v05::terms::Access::Read)
                    .is_some()
            {
                continue;
            }
            if let Some(denial) = self.access(ns) {
                return Err(Failure::Unavailable(format!("{ns}: {}", denial.detail)));
            }
            readable.insert(ns.as_str());
        }
        let mut out = Vec::new();
        let mut add = |namespace: &str,
                       author: &str,
                       id: &str,
                       digest: &str,
                       level,
                       clock,
                       p: &Value,
                       group: Option<usize>|
         -> TransferResult<()> {
            if !readable.contains(namespace) {
                return Ok(());
            }
            let kind = p["kind"]
                .as_str()
                .ok_or_else(|| malformed("missing kind"))?;
            // Each record of an accepted suggestion moves by itself, under the ID it has here.
            let (id, group) = match group {
                Some(at) => (suggest::child_id(id, at), Some(id.to_owned())),
                None => (id.to_owned(), None),
            };
            let wire_version = p["v"]
                .as_u64()
                .ok_or_else(|| malformed("missing version"))?;
            let version = if wire_version == 1 {
                p["authority"]
                    .as_u64()
                    .and_then(|seq| self.d.auth.state().kind_at(namespace, kind, seq))
                    .map_or(wire_version, |document| document.version)
            } else {
                wire_version
            };
            out.push(VerifiedOperation {
                source_library: self.id().as_str().into(),
                declared: self.d.auth.kinds(namespace).is_some(),
                namespace: namespace.into(),
                author_id: author.into(),
                operation_id: id,
                signed_body_digest: digest.into(),
                level,
                clock,
                kind: kind.into(),
                version,
                payload: p["payload"].clone(),
                original: None,
                omission: None,
                written: {
                    let member = self.d.auth.member(author);
                    Written {
                        author: author.into(),
                        label: member.map_or_else(String::new, |m| m.request.label.clone()),
                        kind: member.map_or(crate::model::MemberKind::Device, |m| {
                            super::derived::model_kind(&m.request.kind)
                        }),
                        created: p["created"].as_str().unwrap_or_default().into(),
                    }
                },
                order: None,
                group,
            });
            Ok(())
        };
        for r in &self.d.judgement.records {
            if r.outcome != Outcome::Admitted
                || r.namespace
                    .as_deref()
                    .is_some_and(|ns| !readable.contains(ns))
            {
                continue;
            }
            let (Some(ns), Some(author), Some(id), Some(digest), Some(level), Some(p)) = (
                &r.namespace,
                &r.author,
                &r.id,
                &r.digest,
                r.level,
                &r.plaintext,
            ) else {
                return Err(Failure::Unavailable(
                    "An admitted operation has not been opened.".into(),
                ));
            };
            if p["kind"] == super::take_back::KIND || self.d.removals.covers(&self.d.auth, r) {
                continue;
            }
            // What an agent stated and may only suggest counts nowhere, so it doesn't move either.
            if level != Level::Propose
                && p["kind"].as_str().is_some_and(|kind| self.d.facts_only_suggested(ns, kind, &p["payload"], author))
            {
                continue;
            }
            if p["kind"] == suggest::KIND && self.d.auth.state().is_v1() {
                for (at, child) in suggest::children(&p["payload"]).into_iter().enumerate() {
                    let mut own = json!({"kind": child.kind, "payload": child.payload});
                    for field in ["v", "authority", "created"] {
                        own[field] = p[field].clone();
                    }
                    add(ns, author, id, digest, level, r.clock, &own, Some(at))?;
                }
                continue;
            }
            add(ns, author, id, digest, level, r.clock, p, None)?;
        }
        for h in &self.d.live.heads {
            add(
                &h.namespace,
                &h.author,
                &h.id,
                &h.digest,
                Level::Write,
                h.generation,
                &h.plaintext,
                None,
            )?;
        }
        let proposals: BTreeMap<_, _> = self
            .d
            .judgement
            .proposals
            .iter()
            .map(|p| ((p.namespace.as_str(), p.id.as_str()), &p.state))
            .collect();
        let is_v1 = self.d.auth.state().is_v1();
        for op in &mut out {
            if op.version == 1 && matches!(op.kind.as_str(), "colophon.accept" | "colophon.decline")
            {
                op.omission = Some("proposal resolution accounted for with the proposal");
            } else if op.level == Level::Propose {
                match proposals.get(&(op.namespace.as_str(), op.group.as_ref().unwrap_or(&op.operation_id).as_str())) {
                    // It counts from its acceptance, except in an older library under a version 1
                    // kind document, which reads it where it was suggested (`FoldContext::at_accept`).
                    Some(ProposalState::Accepted { at, .. }) => {
                        op.order = if op.declared {
                            (op.version > 1 || is_v1).then(|| at.clone())
                        } else {
                            // As `fold_item` places it.
                            Some((at.0, op.author_id.clone(), op.operation_id.clone()))
                        };
                    }
                    Some(ProposalState::Declined { .. }) => {
                        op.omission = Some("declined proposal has no accepted result");
                    }
                    _ => op.omission = Some("pending proposal has no accepted result"),
                }
            }
        }
        // What the source refused to apply must not take effect under an importer's access.
        for ns in &readable {
            let Some(folded) = self.d.folded.get(*ns) else { continue };
            let mut refused = folded.fold.state.refused();
            if let ProjectionState::Kinds { state, .. } = &folded.fold.state.projection {
                refused.extend(state.skipped().iter().cloned());
            }
            if refused.is_empty() {
                continue;
            }
            for op in out.iter_mut().filter(|op| op.namespace == **ns && op.omission.is_none()) {
                if refused.contains(&op.operation_id) || op.group.as_ref().is_some_and(|group| refused.contains(group)) {
                    op.omission = Some(REFUSED_AT_SOURCE);
                }
            }
        }
        out.sort_by(|a, b| {
            (&a.namespace, a.position(), &a.signed_body_digest, &a.operation_id)
                .cmp(&(&b.namespace, b.position(), &b.signed_body_digest, &b.operation_id))
        });
        let mut seen = BTreeSet::new();
        out.retain(|op| seen.insert((op.namespace.clone(), op.signed_body_digest.clone(), op.operation_id.clone())));
        Ok(out)
    }

    /// Whether this member has a verified local controller link for display-name writes.
    pub fn can_import_display_names(&self) -> bool {
        self.is_controller_member(self.identity().id())
    }

    /// Whether a key that holds this library's control vouched for `member` as its own, and still
    /// holds it. Only such a member writes what the kinds reserve for controllers.
    pub fn is_controller_member(&self, member: &str) -> bool {
        self.d.auth.state().member_is_controller_at(member, self.head().0)
    }

    /// Namespaces an ordinary device can hand to a temporary combine importer without
    /// widening its own verified record permissions.
    pub fn combine_import_scope(&self) -> Vec<String> {
        self.import_scope_of(self.identity().id())
            .into_iter()
            .filter(|ns| {
                self.scope.as_ref().is_none_or(|scope| scope.contains(ns))
                    && self.write_denial(ns).is_none()
            })
            .collect()
    }

    /// The same scope for another device of this library, as this replica's verified history
    /// records its grant: the namespaces it writes without kinds, conditions, write limits or an
    /// end. An owner uses it to let a phone's temporary importer in without a writing device
    /// of its own on the same machine. The home still checks every imported write.
    pub fn combine_import_scope_of(&self, member: &str) -> Vec<String> {
        // Signed terms bound the request. A later member.limit can narrow them further.
        let Some(current) = self
            .members()
            .into_iter()
            .find(|m| m.member.id == member && m.member.revoked_at.is_none())
        else {
            return Vec::new();
        };
        self.import_scope_of(member)
            .into_iter()
            .filter(|ns| current.writable.contains(ns))
            .collect()
    }

    fn import_scope_of(&self, member: &str) -> Vec<String> {
        use crate::v05::{members::MemberKind, terms::Access};
        let Some(member) = self.d.auth.member(member) else {
            return Vec::new();
        };
        if member.request.kind != MemberKind::Device
            || member.revoked_seq.is_some()
            || member
                .expires_ms
                .is_some_and(|end| end < super::read::NO_END_MS)
            || member.terms.conditions().is_some()
            || member.terms.writes().is_some()
        {
            return Vec::new();
        }
        let mut spaces: Vec<_> = member
            .terms
            .records()
            .unwrap_or_default()
            .iter()
            .filter(|entry| entry.access == Access::Write && entry.kinds.is_none())
            .map(|entry| entry.namespace.clone())
            .collect();
        spaces.sort();
        spaces
    }

    /// The waiting change of law that lets in the key which signed this import request.
    pub fn pending_combine_import(
        &self,
        request: &[u8],
    ) -> Option<crate::v05::account::WaitingLaw> {
        let member = crate::v05::members::Request::parse(request, false)
            .ok()?
            .member_id();
        self.law_waiting()
            .into_iter()
            .find(|waiting| waiting.admits.iter().any(|(id, _)| *id == member))
    }

    /// Prepare one admitted operation for Engine::begin_import. A retry that finds the
    /// authenticated publication in the destination fold has nothing to write. The revision
    /// map is scoped to this source library and namespace and populated in source fold order.
    pub fn import_operation(
        &self,
        op: &VerifiedOperation,
        revisions: &Revisions,
    ) -> TransferResult<Option<ImportBatch>> {
        self.prepare_import(op, revisions, ImportMode::Combine)
    }

    /// The IDs `operations` get in this library, for [`Self::import_operation`].
    pub fn import_revisions(&self, operations: &[VerifiedOperation]) -> TransferResult<Revisions> {
        self.revisions(operations, false)
    }

    pub(super) fn revisions(&self, operations: &[VerifiedOperation], detached: bool) -> TransferResult<Revisions> {
        let mut out = Revisions { into: self.id().as_str().into(), ..Revisions::default() };
        let came_from_here = |op: &VerifiedOperation| {
            let original = op.original.as_ref().filter(|_| !detached)?;
            (original["sourceLibrary"] == self.id().as_str() && original.get("sourceOutput").is_none())
                .then(|| Some((original["operationID"].as_str()?.to_owned(), original["signedBodyDigest"].as_str()?.to_owned())))?
        };
        // Only when there is one: this library's own operations, by ID and digest.
        let mine: BTreeMap<_, _> = if operations.iter().any(|op| came_from_here(op).is_some()) {
            self.d.judgement.records.iter()
                .filter(|r| r.outcome == Outcome::Admitted)
                .filter_map(|r| Some(((r.namespace.clone()?, r.id.clone()?, r.digest.clone()?), r.clock)))
                .collect()
        } else {
            BTreeMap::new()
        };
        for op in operations.iter().filter(|op| op.omission.is_none()) {
            let own = came_from_here(op)
                .and_then(|(id, digest)| Some((id.clone(), *mine.get(&(op.namespace.clone(), id, digest))?)));
            if let Some((_, clock)) = &own {
                out.own.entry(op.namespace.clone()).or_default().insert(op.operation_id.clone(), *clock);
            }
            if blob_kind(&op.kind) {
                continue;
            }
            let key = if detached { format!("copy-{}", copy_token(self, &op.import_key())?) } else { op.import_key() };
            let new = match own {
                Some((id, _)) => id,
                None => output_id(self.id().projection_id(), &op.namespace, &key, "0")
                    .map_err(|e| malformed(e.to_string()))?,
            };
            if let Some(id) = op.payload["id"].as_str() {
                let (clock, author, first) = op.position();
                let place = (clock, author.to_owned(), first.to_owned());
                let named = out.records.entry(op.namespace.clone()).or_default()
                    .entry(op.kind.clone()).or_default().entry(id.to_owned()).or_insert_with(|| place.clone());
                *named = place.min(named.clone());
            } else if op.declared {
                out.items.entry(op.namespace.clone()).or_default().insert(op.operation_id.clone(), op.kind.clone());
            }
            out.ids.entry(op.namespace.clone()).or_default().insert(op.operation_id.clone(), new);
        }
        Ok(out)
    }

    fn prepare_import(
        &self,
        op: &VerifiedOperation,
        revisions: &Revisions,
        mode: ImportMode,
    ) -> TransferResult<Option<ImportBatch>> {
        let detached = mode == ImportMode::Copy;
        self.refuse_if_stopped()?;
        require(
            self.id().as_str() != op.source_library,
            "choose two different libraries",
        )?;
        if let Some(d) = self.access(&op.namespace) {
            return Err(Failure::Unavailable(d.detail));
        }
        if revisions.own_clock(&op.namespace, &op.operation_id).is_some() {
            return Ok(None);
        }

        self.check_import_kind(op)?;
        let kind = self.d.auth.kinds(&op.namespace).and_then(|kinds| kinds.get(&op.kind));
        let mut batch = op.import_batch(revisions, self.modules(), kind)?;
        if self.d.auth.state().is_v1() {
            batch.close();
        }
        if detached {
            batch.detach(copy_token(self, &batch.key)?, &op.kind);
        }
        let key = batch.key.clone();
        let batch = match self.d.folded[&op.namespace]
            .fold
            .state
            .publication_digest(&key)
        {
            Some(published) => {
                let bytes =
                    crate::records::canonical(&batch).map_err(|e| malformed(e.to_string()))?;
                let mut unattributed = batch.clone();
                unattributed.evidence = without_written(&batch.evidence);
                let earlier = crate::records::canonical(&unattributed)
                    .map_err(|e| malformed(e.to_string()))?;
                require(
                    published == crate::records::digest(&bytes)
                        || published == crate::records::digest(&earlier)
                        // An earlier bring-in may have read less of the source, and left a link as it was.
                        || ((op.kind == "colophon.blobPublish" || mode == ImportMode::BringIn)
                            && self.d.folded[&op.namespace]
                                .fold
                                .state
                                .import_evidence(&key)
                                .map(without_written)
                                == Some(unattributed.evidence)),
                    "source tuple already bound to another import",
                )?;
                None
            }
            None => {
                self.d.folded[&op.namespace]
                    .fold
                    .state
                    .validate_import(&batch, kind)
                    .map_err(|error| malformed(error.to_string()))?;
                Some(batch)
            }
        };
        Ok(batch)
    }

    /// Whether the namespace fold admitted these exact import bytes.
    pub fn has_import(&self, namespace: &str, batch: &ImportBatch) -> TransferResult<bool> {
        let bytes = crate::records::canonical(batch).map_err(|e| malformed(e.to_string()))?;
        Ok(self
            .d
            .folded
            .get(namespace)
            .and_then(|f| f.fold.state.publication_digest(&batch.key))
            == Some(crate::records::digest(&bytes).as_str()))
    }

    fn check_import_kind(&self, op: &VerifiedOperation) -> TransferResult<()> {
        if blob_kind(&op.kind) {
            return require(op.version == 1, "unsupported blob operation version");
        }
        if let Some(kinds) = self.d.auth.kinds(&op.namespace) {
            let kind = kinds
                .get(&op.kind)
                .filter(|_| op.declared)
                .ok_or_else(|| malformed("the kept library needs the source kind declaration"))?;
            require(
                op.version > 0 && op.version <= kind.version,
                "unsupported kind version",
            )?;
            kind.check(&op.payload).map_err(malformed)?;
            if is_display_name(&op.namespace, &op.kind) {
                let mut payload = op.payload.clone();
                crate::v05::names::normalize_payload(&mut payload)?;
                require(payload == op.payload, "invalid display-name record")?;
            }
            Ok(())
        } else {
            require(
                op.version == 1
                    && !op.declared
                    && self
                        .modules()
                        .module(&op.namespace)
                        .is_some_and(|module| module.operation_spec(&op.kind).is_some()),
                "the kept library needs a supported source kind and version",
            )
        }
    }

    fn imported_children(&self, op: &VerifiedOperation) -> TransferResult<Vec<VerifiedOperation>> {
        if op.kind != BATCH_KIND || op.omission.is_some() {
            return Ok(vec![op.clone()]);
        }
        require(
            op.level == Level::Write && op.version == 1,
            "unsupported import envelope version",
        )?;
        let batch: ImportBatch = from_signed(&op.payload)
            .map_err(|_| malformed("invalid source import"))?;
        // As it was signed: fields left out of it are not written back in.
        let bytes = crate::records::canonical(&op.payload).map_err(|e| malformed(e.to_string()))?;
        require(
            self.d.folded[&op.namespace]
                .fold
                .state
                .publication_digest(&batch.key)
                == Some(crate::records::digest(&bytes).as_str()),
            "source import was not applied",
        )?;
        require(
            batch.alternatives.is_empty()
                && batch.blobs.is_empty()
                && batch.children.iter().all(|child| !child.baseline),
            "source import contains historical alternatives, baseline outputs or legacy blobs",
        )?;
        let current = preserves_identity(&batch, &op.namespace);
        let written = Written::of(&batch.evidence).map_err(|e| malformed(e.to_string()))?;
        let refused = self.d.folded[&op.namespace].fold.state.refused();
        batch
            .children
            .iter()
            .map(|child| {
                let id = output_id(
                    self.id().projection_id(),
                    &op.namespace,
                    &batch.key,
                    &child.key,
                )
                .map_err(|e| malformed(e.to_string()))?;
                let original = evidence_key(&batch.evidence, &op.namespace).map(|_| {
                    let mut evidence = batch.evidence.clone();
                    // A 1.0 library takes 64 printable characters of it: a digest is that many.
                    let output = if current { evidence["sourceOutput"].as_str() } else { Some(child.key.as_str()) };
                    if let Some(output) = output.map(str::to_owned) {
                        let fits = is_source_output(&output);
                        evidence["sourceOutput"] = json!(if fits { output } else { digest(output.as_bytes()) });
                    }
                    if !current {
                        evidence["kind"] = json!(child.kind);
                        evidence["payload"] = child.payload.clone();
                        evidence["version"] = json!(1);
                    }
                    evidence
                });
                Ok(VerifiedOperation {
                    omission: refused.contains(&id).then_some(REFUSED_AT_SOURCE),
                    written: written.clone().unwrap_or_else(|| op.written.clone()),
                    operation_id: id,
                    kind: child.kind.clone(),
                    version: original
                        .as_ref()
                        .and_then(|e| e["version"].as_u64())
                        .unwrap_or(1),
                    payload: child.payload.clone(),
                    original,
                    ..op.clone()
                })
            })
            .collect()
    }

    fn scan_import(
        &self,
        source: Vec<VerifiedOperation>,
        allowed: impl Fn(&VerifiedOperation) -> bool,
    ) -> (ImportReport, Vec<VerifiedOperation>) {
        let mut report = ImportReport {
            authority_history: self.d.auth.state().history().len(),
            ..Default::default()
        };
        let mut operations = Vec::new();
        for op in source {
            if !allowed(&op) && op.kind != BATCH_KIND {
                continue;
            }
            match self.imported_children(&op) {
                Ok(children) => {
                    if !allowed(&op) && !children.iter().any(&allowed) {
                        continue;
                    }
                    report.source_operations += 1;
                    for child in children.into_iter().filter(&allowed) {
                        if let Some(reason) = child.omission {
                            ImportReport::issue(&mut report.notices, &child, reason);
                        } else {
                            if child.level == Level::Propose {
                                ImportReport::issue(
                                    &mut report.notices,
                                    &child,
                                    "accepted proposal copied as a write",
                                );
                            }
                        }
                        operations.push(child);
                    }
                }
                Err(error) if allowed(&op) => {
                    report.source_operations += 1;
                    ImportReport::issue(&mut report.operation_blockers, &op, error.detail());
                }
                Err(_) => {}
            }
        }
        (report, operations)
    }

    /// Read one member's verified snapshot. Only counts and decisions are serialized. `copies` are the
    /// other copies of its library kept here: what only they hold is named.
    pub fn copy_plan(&self, copies: &[&Account]) -> TransferResult<CopyPlan> {
        let mut counts = BTreeMap::<String, BTreeMap<String, usize>>::new();
        for ns in self.d.auth.namespaces() {
            if self.scope.as_ref().is_none_or(|scope| scope.contains(ns))
                && self
                    .authorize(ns, crate::v05::terms::Access::Read)
                    .is_none()
                && self.access(ns).is_none()
            {
                counts.insert(ns.clone(), BTreeMap::new());
            }
        }
        let (mut imports, mut operations) = self.scoped_import_operations()?;
        // Without the kinds this key can't read, a copy could show what was changed or deleted since.
        for (ns, kinds) in self.unread_kinds()? {
            for (kind, count) in kinds {
                imports.operation_blockers.push(ImportIssue {
                    namespace: ns.clone(),
                    kind,
                    level: Level::Write,
                    version: 1,
                    count,
                    reasons: BTreeSet::from(["this key can't read changes of this kind".into()]),
                });
            }
        }
        let conflicts = self.applied(operations.iter(), false).1;
        // What needs something that is not copied, and then what needs that.
        loop {
            let mut more = self.leave_out_writer_only(&conflicts, &mut imports, &mut operations);
            let revisions = self.revisions(&operations, false)?;
            for op in operations.iter_mut().filter(|op| op.omission.is_none()) {
                if self.links_past(op, &revisions) {
                    op.omission = Some(LINKS_PAST);
                    ImportReport::issue(&mut imports.notices, op, LINKS_PAST);
                    more = true;
                }
            }
            if !more {
                break;
            }
        }
        let mut plan = self.preview_empty_destination(imports, operations, counts, true);
        plan.left_behind = self.left_behind(copies)?;
        Ok(plan)
    }

    /// Distinct records the operations are about, by namespace and category: a record is its
    /// payload `id` under the category the domain gives the operation (a declared kind is its own
    /// category). Operations without an `id`, and blobs, name no record.
    fn item_counts(&self, ops: &[VerifiedOperation]) -> BTreeMap<String, BTreeMap<String, usize>> {
        let mut seen = BTreeSet::<(String, String, String)>::new();
        for op in ops {
            if blob_kind(&op.kind) || op.kind == BATCH_KIND {
                continue;
            }
            let Some(id) = op.payload["id"].as_str() else {
                continue;
            };
            let category = if op.declared {
                op.kind.clone()
            } else {
                self.modules()
                    .module(&op.namespace)
                    .map_or("object", |module| module.identity_category(&op.kind))
                    .to_owned()
            };
            seen.insert((op.namespace.clone(), category, id.to_owned()));
        }
        let mut counts = BTreeMap::<String, BTreeMap<String, usize>>::new();
        for (ns, category, _) in seen {
            *counts.entry(ns).or_default().entry(category).or_default() += 1;
        }
        counts
    }

    /// Changes in the parts this key reads that are of a kind it can't read, by part and kind.
    pub(super) fn unread_kinds(&self) -> TransferResult<BTreeMap<String, BTreeMap<String, usize>>> {
        let mut out = BTreeMap::<String, BTreeMap<String, usize>>::new();
        for op in self.unread_operations()? {
            *out.entry(op.namespace).or_default().entry(op.kind).or_default() += 1;
        }
        Ok(out)
    }

    /// The changes [`Self::unread_kinds`] counts.
    fn unread_operations(&self) -> TransferResult<Vec<VerifiedOperation>> {
        let limits: BTreeMap<_, _> = self.d.auth.member(self.identity().id())
            .and_then(|member| member.terms.records())
            .into_iter().flatten()
            .filter_map(|entry| Some((entry.namespace.as_str(), entry.kinds.as_ref()?)))
            .collect();
        if limits.is_empty() {
            return Ok(Vec::new());
        }
        let mut operations = self.scan_import(self.read_import_operations(true, None)?, |_| true).1;
        operations.retain(|op| {
            limits.get(op.namespace.as_str()).is_some_and(|kinds| !kinds.contains(&op.kind))
                && op.omission.is_none() && op.namespace != crate::catalog::DEVICE_DECISIONS.namespace
        });
        Ok(operations)
    }

    fn scoped_import_operations(&self) -> TransferResult<(ImportReport, Vec<VerifiedOperation>)> {
        let allowed = |op: &VerifiedOperation| {
            // A device's decisions belong to the library it signed them in: never carried, never
            // counted as left behind.
            op.namespace != crate::catalog::DEVICE_DECISIONS.namespace
                && self
                    .d
                    .auth
                    .member(self.identity().id())
                    .and_then(|member| member.terms.records())
                    .and_then(|terms| terms.iter().find(|entry| entry.namespace == op.namespace))
                    .and_then(|entry| entry.kinds.as_ref())
                    .is_none_or(|kinds| kinds.contains(&op.kind))
        };
        let mut scanned = self.scan_import(self.read_import_operations(true, None)?, allowed);
        for ns in self.d.auth.namespaces() {
            if self.scope.as_ref().is_none_or(|scope| scope.contains(ns))
                && self.authorize(ns, crate::v05::terms::Access::Read).is_none()
            {
                scanned.0.operation_blockers.extend(self.refused_imports(ns));
            }
        }
        Ok(scanned)
    }

    /// The imports of a namespace in a form this version does not take, as what stops a move.
    fn refused_imports(&self, ns: &str) -> Option<ImportIssue> {
        let count = self.d.judgement.records.iter()
            .filter(|record| record.namespace.as_deref() == Some(ns) && self.refuses_import(record))
            .count();
        (count != 0).then(|| ImportIssue {
            namespace: ns.into(),
            kind: BATCH_KIND.into(),
            level: Level::Write,
            version: 1,
            count,
            reasons: BTreeSet::from(["an import in a form this version does not take".into()]),
        })
    }

    /// Whether `record` is an import in a form this version does not take: its records would be
    /// missed by nobody.
    pub(super) fn refuses_import(&self, record: &crate::v05::records::Judged) -> bool {
        record.outcome == Outcome::Refused("invalidPayload")
            && record.author.as_ref().and_then(|author| self.d.auth.member(author))
                .is_some_and(|member| member.terms.import())
    }

    /// Apply `operations` in order, as their writers wrote them or as a copy's own device would.
    /// Answers the state of each part, and which of them its module set aside as a conflict.
    fn applied<'a>(
        &self,
        operations: impl Iterator<Item = &'a VerifiedOperation>,
        as_copy: bool,
    ) -> (BTreeMap<String, crate::domain::State>, BTreeSet<String>) {
        let library: String = self.id().projection_id().into();
        let seq = self.d.auth.authority_seq();
        let mut states = BTreeMap::<String, crate::domain::State>::new();
        let mut set_aside = BTreeSet::new();
        for op in operations.filter(|op| op.omission.is_none() && !blob_kind(&op.kind)) {
            let state = states.entry(op.namespace.clone()).or_insert_with(|| {
                crate::domain::State::new(&op.namespace, self.d.auth.kinds(&op.namespace), self.modules())
            });
            let (clock, author, id) = op.position();
            let position = (clock, author.into(), id.into(), op.signed_body_digest.clone());
            let agent = !as_copy && op.written.kind == crate::model::MemberKind::Agent;
            let view = crate::model::OperationView {
                id: op.operation_id.clone(),
                kind: op.kind.clone(),
                author: if as_copy { "0".repeat(32) } else { op.written.author.clone() },
                author_label: if as_copy { String::new() } else { op.written.label.clone() },
                origin: if agent { "ai" } else { "person" }.into(),
                clock: op.clock,
                authority: Some(seq),
                created: op.written.created.clone(),
                payload: op.payload.clone(),
            };
            let context = crate::domain::AuthorContext {
                kind: if as_copy { crate::model::MemberKind::Device } else { op.written.kind },
                library: library.clone(),
                grant: None,
            };
            // Whether this change adds a conflict to a module's. Declared kinds have none.
            let count = |state: &crate::domain::State| if op.declared { 0 } else { state.projection.conflict_count() };
            let before = count(state);
            state.apply_with_context(&view, Some(&context), crate::v05::kinds::FoldContext {
                kind: self.d.auth.state().kind_at(&op.namespace, &op.kind, seq),
                // What the library took is taken again by an owner's device: an importer is linked as one
                // wherever a kind asks for it.
                controller: true,
                accepter: None,
                position: Some(&position),
                at_accept: self.d.auth.state().is_v1(),
                ..Default::default()
            });
            if count(state) > before {
                set_aside.insert(op.operation_id.clone());
            }
        }
        (states, set_aside)
    }

    /// Leave out, by name, what would not do in a copy what it did here (`conflicts` are those of the
    /// whole library): a change only a named member or an agent may make, since a copy says nothing
    /// of the writers, and one that needs a record this key can't read. Answers whether any was.
    fn leave_out_writer_only(
        &self,
        conflicts: &BTreeSet<String>,
        imports: &mut ImportReport,
        operations: &mut [VerifiedOperation],
    ) -> bool {
        let (states, set_aside) = self.applied(operations.iter(), true);
        let refused: BTreeMap<_, _> = states.into_iter().map(|(ns, state)| {
            let here = self.d.folded.get(&ns).map(|folded| folded.fold.state.without_effect()).unwrap_or_default();
            let mut refused = state.refused();
            refused.extend(state.without_effect().difference(&here).cloned());
            (ns, refused)
        }).collect();
        let mut more = false;
        for op in operations.iter_mut().filter(|op| op.omission.is_none()) {
            // One that stops being a conflict would take effect in the copy and never did here.
            if set_aside.contains(&op.operation_id) != conflicts.contains(&op.operation_id)
                || refused.get(&op.namespace).is_some_and(|ids| ids.contains(&op.operation_id))
            {
                op.omission = Some(WRITER_ONLY);
                ImportReport::issue(&mut imports.notices, op, WRITER_ONLY);
                more = true;
            }
        }
        more
    }

    fn preview_empty_destination(
        &self,
        mut imports: ImportReport,
        mut operations: Vec<VerifiedOperation>,
        mut counts: BTreeMap<String, BTreeMap<String, usize>>,
        detached: bool,
    ) -> CopyPlan {
        operations.retain(|op| {
            *counts
                .entry(op.namespace.clone())
                .or_default()
                .entry(op.kind.clone())
                .or_default() += 1;
            if op.omission.is_some() {
                return false;
            }
            let check = self.check_import_kind(op).and_then(|_| {
                let mut batch = op.import_batch(&Revisions::default(), self.modules(), None)?;
                if detached {
                    batch.detach("0".repeat(64), &op.kind);
                }
                crate::domain::State::new(
                    &op.namespace,
                    self.d.auth.kinds(&op.namespace),
                    self.modules(),
                )
                .validate_import(
                    &batch,
                    self.d
                        .auth
                        .kinds(&op.namespace)
                        .and_then(|ks| ks.get(&op.kind)),
                )
                .map_err(|error| malformed(error.to_string()))
            });
            if let Err(error) = check {
                ImportReport::issue(&mut imports.operation_blockers, op, error.detail());
                return false;
            }
            true
        });
        CopyPlan {
            expires_at: None,
            counts,
            imports,
            operations,
            left_behind: Default::default(),
            source: self.id().as_str().into(),
            founded_with: Value::Null,
        }
    }

    /// Preview a fresh kept library with the source's current namespace documents.
    pub fn combine_new_plan(
        &self,
        readers: &[&Account],
        expires: Option<&crate::v05::account::LibraryExpiry>,
    ) -> TransferResult<CopyPlan> {
        self.check_combine_close()?;
        require(
            self.combined_into().is_none(),
            "the source already has a kept library",
        )?;
        let mut plan = self.fresh_library_plan(readers, &[])?;
        if let Some(expiry) = expires {
            expiry.check_time(self.now_ms)?;
            plan.expires_at = Some(crate::v05::write::format_date(expiry.expires_ms() as i64));
        }
        Ok(plan)
    }

    /// Every operation of this library, checked against an empty library with its kinds.
    pub(super) fn fresh_library_plan(
        &self,
        readers: &[&Account],
        without: &[String],
    ) -> TransferResult<CopyPlan> {
        let (imports, operations) = self.combine_operations_without(readers, without)?;
        let counts = self
            .d
            .auth
            .namespaces()
            .iter()
            .map(|ns| (ns.clone(), BTreeMap::new()))
            .collect();
        Ok(self.preview_empty_destination(imports, operations, counts, false))
    }

    /// The CLI and SDK preview of a combine into a new library.
    pub fn combine_new_preview(
        &self,
        readers: &[&Account],
        expires: Option<&crate::v05::account::LibraryExpiry>,
    ) -> TransferResult<Value> {
        let mut value = json!(self.combine_new_plan(readers, expires)?);
        value["operations"] = value["counts"].take();
        value["intoNew"] = json!(true);
        value["closingLibraryName"] = json!(self.combine_source_label(readers));
        value["appAccess"] = json!(self.combine_app_access(None));
        value["knownKinds"] = json!(self.combine_known_kinds());
        Ok(value)
    }

    fn combine_known_kinds(&self) -> BTreeMap<String, Vec<String>> {
        self.d
            .auth
            .namespaces()
            .iter()
            .filter_map(|space| {
                let module = self.modules().module(space)?;
                let kinds = module
                    .cached_operations()
                    .iter()
                    .map(|operation| operation.name.clone())
                    .collect();
                Some((space.clone(), kinds))
            })
            .collect()
    }

    // A screen names a library by the name its people gave it (`library.names`), never by the
    // label its first key was made with ("Owner", a device's name): with none, the app names
    // it by the app that made it and when.
    fn combine_source_label(&self, readers: &[&Account]) -> Option<String> {
        readers
            .iter()
            .filter(|reader| reader.id() == self.id() && reader.head() == self.head())
            .find_map(|reader| reader.library_display_label())
            .or_else(|| self.library_display_label())
    }

    fn combine_app_access(&self, kept: Option<&Account>) -> Vec<Value> {
        self.d
            .auth
            .state()
            .members()
            .iter()
            .filter(|m| {
                let id = m.request.member_id();
                m.request.kind == crate::v05::members::MemberKind::App
                    && m.revoked_seq.is_none()
                    && m.expires_ms.is_none_or(|end| end >= self.now_ms)
                    && self
                        .d
                        .auth
                        .state()
                        .member_granted_at(&id, false, self.now_ms)
                    && kept.is_none_or(|into| {
                        !into
                            .d
                            .auth
                            .state()
                            .member_granted_at(&id, false, into.now_ms)
                    })
            })
            .map(|m| {
                json!({"label":m.request.label, "member":m.request.member_id(),
                    "records":m.terms.records(), "expiresMs":m.expires_ms})
            })
            .collect()
    }

    /// The seconds the law makes an import grant wait: what it makes every change wait.
    pub fn import_grant_delay(&self) -> u64 {
        self.d.auth.state().law_in_force().amend_delay
    }

    /// Prepare the ordinary import publications for a marked copy. Hosts sign and store
    /// them through Engine::begin_import, exactly as they do for a combine.
    pub fn copy_run(&self, plan: &CopyPlan) -> TransferResult<Vec<(String, ImportBatch)>> {
        require(
            self.id().as_str() != plan.source
                && self
                    .test_copy_expiry()
                    .is_some_and(|end| end > self.now_ms.max(0) as u64),
            "choose an unexpired test copy",
        )?;
        plan.imports.require_clear()?;
        let mut report = ImportReport::default();
        let revisions = self.revisions(&plan.operations, true)?;
        let writes = self.plan_writes(&plan.operations, &revisions, ImportMode::Copy, &mut report);
        report.require_clear()?;
        require_in_order(&writes)?;
        // Everything that is here must still be in the plan: a copy that goes on can't take back.
        let planned = plan.operations.iter().filter(|op| op.omission.is_none())
            .map(|op| Ok((op.namespace.as_str(), format!("copy-{}", copy_token(self, &op.import_key())?))))
            .collect::<TransferResult<BTreeSet<_>>>()?;
        require(
            self.d.folded.iter().all(|(ns, folded)| {
                folded.fold.state.publications().all(|key| planned.contains(&(ns.as_str(), key.clone())))
            }),
            "the source has changed since this copy was begun, and what it no longer holds is in the copy: \
             delete the copy and make a new one",
        )?;
        Ok(writes.writes)
    }

    /// The clock of every operation this library took in by import, by the operation's ID here.
    pub(super) fn imported_clocks(&self, namespace: &str) -> TransferResult<Vec<(String, u64)>> {
        let mut out = Vec::new();
        for op in self.read_import_operations(false, Some(namespace))? {
            if op.kind == BATCH_KIND && op.omission.is_none() {
                out.extend(self.imported_children(&op)?.into_iter().map(|c| (c.operation_id, c.clock)));
            }
        }
        Ok(out)
    }

    pub(super) fn combine_operations(
        &self,
        readers: &[&Account],
    ) -> TransferResult<(ImportReport, Vec<VerifiedOperation>)> {
        self.combine_operations_without(readers, &[])
    }

    /// Whether `reader` is at this replica's head and may read all of `namespace`.
    pub(super) fn reads_all(&self, reader: &Account, namespace: &str) -> bool {
        reader.head() == self.head()
            && reader.scope.as_ref().is_none_or(|scope| scope.contains(namespace))
            && reader.access(namespace).is_none()
            // A key of a later epoch opens nothing written before it.
            && (1..=reader.d.auth.latest_epoch(namespace))
                .all(|epoch| reader.d.keys.get(reader.d.auth.account(), namespace, epoch).is_some())
            && reader.d.auth.member(reader.identity().id()).is_none_or(|member| {
                member.terms.records().is_some_and(|records| {
                    records.iter().any(|entry| entry.namespace == namespace && entry.kinds.is_none())
                })
            })
    }

    /// The same, leaving out the namespaces in `without`.
    pub(super) fn combine_operations_without(
        &self,
        readers: &[&Account],
        without: &[String],
    ) -> TransferResult<(ImportReport, Vec<VerifiedOperation>)> {
        self.refuse_if_stopped()?;
        require(
            readers.iter().all(|reader| reader.id() == self.id()),
            "combine readers must belong to the source library",
        )?;
        let mut operations = Vec::new();
        let mut report = ImportReport {
            authority_history: self.d.auth.state().history().len(),
            ..Default::default()
        };
        for namespace in self.d.auth.namespaces() {
            // Each library keeps its own device decisions: they are never carried or awaited.
            if namespace.as_str() == crate::catalog::DEVICE_DECISIONS.namespace || without.contains(namespace) {
                continue;
            }
            let rows = readers.iter().copied()
                .filter(|reader| self.reads_all(reader, namespace))
                .find_map(|reader| reader.read_import_operations(false, Some(namespace)).ok().map(|rows| {
                    let mut scanned = reader.scan_import(rows, |_| true);
                    scanned.0.operation_blockers.extend(reader.refused_imports(namespace));
                    scanned
                }))
                .ok_or_else(|| Failure::Unavailable(format!(
                    "No source member can read {namespace} at the signing replica's verified head. Sync a member with read access."
                )))?;
            report.source_operations += rows.0.source_operations;
            report.operation_blockers.extend(rows.0.operation_blockers);
            report.notices.extend(rows.0.notices);
            operations.extend(rows.1);
        }
        Ok((report, operations))
    }

    /// Preview a combine using the source signer and the replicas selected for reading.
    pub fn combine_plan(
        from: &Account,
        readers: &[&Account],
        into: &Account,
        labels: &[String],
    ) -> TransferResult<CombinePlan> {
        require(from.id() != into.id(), "choose two different libraries")?;
        into.refuse_if_stopped()?;
        let draft = if from.is_combined_frozen() {
            into.d.auth.state().law_in_force().clone()
        } else {
            from.combine_draft(into, labels)?
        };
        let mut operations = BTreeMap::<String, BTreeMap<String, usize>>::new();
        let mut blockers = BTreeSet::new();
        let successor = from.combined_into().cloned();
        if successor.as_ref().is_some_and(|s| &s.into != into.id()) {
            blockers.insert("The source names a different kept library.".into());
        }
        if successor.is_none() {
            if let Err(error) = into.combine_address() {
                blockers.insert(error.detail().to_owned());
            }
        }
        let app_access = from.combine_app_access(Some(into));
        if !app_access.is_empty() {
            blockers.insert("Apps need to ask for access in the kept library.".into());
        }
        let (mut imports, source_operations) = if from.is_combined_frozen() {
            (ImportReport::default(), Vec::new())
        } else {
            from.check_combine_close()?;
            from.combine_operations(readers)?
        };
        for op in &source_operations {
            *operations
                .entry(op.namespace.clone())
                .or_default()
                .entry(op.kind.clone())
                .or_default() += 1;
        }
        let revisions = into.revisions(&source_operations, false)?;
        let prepared = into.plan_writes(&source_operations, &revisions, ImportMode::Combine, &mut imports);
        let preview = into.law_preview(&draft)?;
        let check = into.law_check(&draft)?;
        let before = colophon_law::law_keys(into.d.auth.state().law_in_force());
        let after = colophon_law::law_keys(&draft);
        let newly_named = |id: &String| after.contains(id) && !before.contains(id);
        let key_access = from
            .controllers()
            .into_iter()
            .filter(|key| newly_named(&key.id))
            .map(|key| key.label)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let device_access = from
            .members()
            .into_iter()
            .filter(|item| {
                item.member.kind == crate::model::MemberKind::Device && newly_named(&item.member.id)
            })
            .map(|item| item.member.label)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        Ok(CombinePlan {
            closing_library_name: from.combine_source_label(readers),
            kept_library_name: into.library_display_label(),
            key_access,
            device_access,
            status: successor.as_ref().map(|s| {
                format!(
                    "Combined into {}",
                    s.label.as_deref().unwrap_or("another library")
                )
            }),
            open_kept_library: successor
                .as_ref()
                .map(|s| format!("{} {}", s.into, s.address)),
            combined_into: successor,
            app_access,
            operations,
            cant_bring_here: BTreeMap::new(),
            no_effect_here: BTreeMap::new(),
            review: None,
            can_close_source: false,
            import_access_namespaces: Vec::new(),
            known_kinds: from.combine_known_kinds(),
            already_imported: prepared.already_imported,
            items_present_in_both: prepared.shared.len(),
            items: BTreeMap::new(),
            kept_items: BTreeMap::new(),
            late: BTreeMap::new(),
            conflicts_expected: imports
                .operation_blockers
                .is_empty()
                .then_some(prepared.conflicts_expected),
            merge: None,
            differences: Vec::new(),
            still_in_use: BTreeMap::new(),
            imports,
            blockers: blockers.into_iter().collect(),
            draft: colophon_law::file::law_json(&draft),
            law_preview: preview.value,
            law_check: check.value,
        })
    }

    /// A separate close must account for the entire source, even when bring-in was
    /// restricted to one app. Compare the original publications, never just counts.
    pub fn check_aside_copies(&self, into: &Account) -> TransferResult<()> {
        self.check_close_destination(into)?;
        require(
            self.status().is_clean() && into.status().is_clean(),
            "verify both libraries before closing",
        )?;
        require(
            !self
                .d
                .judgement
                .records
                .iter()
                .any(|r| match r.outcome {
                    // What a removed member sent too late is never in effect, there or here.
                    Outcome::Held(why) => why != "revokedBackdated",
                    Outcome::NewerFormat => !self.d.auth.stands_alone(r),
                    _ => false,
                }),
            "some source records still need to be verified",
        )?;
        use crate::v05::live::LiveVerdict;
        require(
            !self
                .live_verdicts()
                .iter()
                .any(|(_, v)| matches!(v, LiveVerdict::Quarantined(_) | LiveVerdict::Equivocation)),
            "verify the source's latest changes before closing",
        )?;
        let (report, operations) = self.combine_operations(&[self])?;
        report.require_clear()?;
        let revisions = into.revisions(&operations, false)?;
        // What has no effect, in the source and in the kept library.
        let mut idle = BTreeMap::new();
        for ns in self.d.auth.namespaces().iter().filter(|ns| into.d.folded.contains_key(*ns)) {
            idle.insert(ns.clone(), (self.idle(ns)?, into.idle(ns)?));
        }
        let used = into.used_here(self.id().as_str(), operations.iter().map(|op| op.namespace.as_str()).collect());
        for op in operations {
            if let Some(reason) = op.omission {
                require(
                    reason != "pending proposal has no accepted result",
                    "resolve pending proposals before closing",
                )?;
                continue;
            }
            let arrived = into.import_operation(&op, &revisions)?.is_none();
            // A removal of what the kept library still uses was left out, and said so before.
            if !arrived && (own_say(&op.namespace) || into.keeps_in_use(&used, &op)) {
                continue;
            }
            require(arrived, &format!("the kept library is missing a source operation: {} in {}", op.kind, op.namespace))?;
            require(
                idle.get(&op.namespace).is_none_or(|(from, kept)| from.contains(&op.operation_id)
                    || !revisions.new_id(&op.namespace, &op.operation_id).is_some_and(|here| kept.contains(here))),
                "the kept library has a change of the source that no longer takes effect there",
            )?;
        }
        Ok(())
    }

    /// What this library said about itself and `into` says in its own way, by part: it stays behind, also
    /// when this one closes.
    pub fn left_to(&self, into: &Account) -> TransferResult<BTreeMap<String, usize>> {
        let (_, operations) = self.combine_operations(&[self])?;
        let revisions = into.revisions(&operations, false)?;
        let mut out = BTreeMap::new();
        for op in operations.iter().filter(|op| op.omission.is_none() && own_say(&op.namespace)) {
            if into.import_operation(op, &revisions)?.is_some() {
                *out.entry(op.namespace.clone()).or_default() += 1;
            }
        }
        Ok(out)
    }

    /// Whether a combine brought in everything the source holds now, which can be more than when
    /// the combine was planned.
    pub(super) fn check_combined_copies(&self, readers: &[&Account], into: &Account) -> TransferResult<()> {
        let read: BTreeSet<&str> = readers.iter()
            .flat_map(|reader| reader.records().iter().map(|record| record.path.as_str()))
            .collect();
        require(
            self.records().iter().all(|record| read.contains(record.path.as_str())),
            "a source reader is missing records. Sync it and combine again",
        )?;
        let (mut report, operations) = self.combine_operations(readers)?;
        let revisions = into.revisions(&operations, false)?;
        let imports = into.plan_writes(&operations, &revisions, ImportMode::Combine, &mut report);
        report.require_clear()?;
        require(
            imports.writes.is_empty(),
            "records arrived in the closing library during the combine. Combine again to bring them in",
        )
    }

    /// Preview only the records this source reader can open. Closing and sharing keys
    /// are separate decisions and have no effect on this plan.
    pub fn bring_in_plan(
        from: &Account,
        into: &Account,
        spaces: &[String],
    ) -> TransferResult<CombinePlan> {
        Ok(Self::bring_in(from, into, spaces, &BTreeSet::new())?.plan)
    }

    /// Recheck access and prepare the existing import publications at the current heads.
    pub fn bring_in_batches(
        from: &Account,
        into: &Account,
        spaces: &[String],
    ) -> TransferResult<Vec<(String, ImportBatch)>> {
        let BringIn { plan, batches, .. } = Self::bring_in(from, into, spaces, &BTreeSet::new())?;
        plan.imports.require_clear()?;
        if !plan.blockers.is_empty() {
            return Err(Failure::Refused(crate::v05::Reason::NotGranted));
        }
        Ok(batches)
    }

    /// Whether `op` links to an item of an append kind that `revisions` does not have. Such an item is
    /// named by its operation ID, which changes in another library: who can't read it can't say to
    /// what.
    fn links_past(&self, op: &VerifiedOperation, revisions: &Revisions) -> bool {
        let Some(kind) = self.d.auth.kinds(&op.namespace).and_then(|kinds| kinds.get(&op.kind)) else {
            return false;
        };
        let found = std::cell::Cell::new(false);
        kind.point_links(&mut op.payload.clone(), |ns, name, id| {
            let ns = ns.unwrap_or(&op.namespace);
            // A link that names no kind may mean an item of any, unless a record has that ID.
            let item = || self.d.auth.kinds(ns).is_some_and(|kinds| match name {
                Some(name) => kinds.get(name).is_some_and(|kind| kind.merge == crate::v05::kinds::Merge::Append),
                None => kinds.iter().any(|kind| kind.merge == crate::v05::kinds::Merge::Append)
                    && !revisions.names(ns, id),
            });
            found.set(found.get() || (item() && revisions.item(ns, name, id).is_none()));
            None
        });
        found.get()
    }

    /// Whether both libraries declare the kind of `op` alike. Under another declaration it may lose a
    /// field, hide a record, or have a text read as a link.
    fn same_kind(&self, into: &Account, op: &VerifiedOperation) -> bool {
        let kind = |account: &Account| account.d.auth.kinds(&op.namespace).and_then(|kinds| kinds.get(&op.kind)).cloned();
        kind(self) == kind(into)
    }

    /// What an operation links to by an ID that a move changes: those operations of `items`.
    fn links_to(&self, op: &VerifiedOperation, items: &BTreeSet<(String, String)>, revisions: &Revisions) -> bool {
        if op.own_references(self.modules()).iter().any(|named| items.contains(named)) {
            return true;
        }
        if !op.declared {
            // A module's operation names only those of its own part, but for its references.
            let any = items.range((op.namespace.clone(), String::new())..).next().is_some_and(|(ns, _)| *ns == op.namespace);
            let Some(module) = self.modules().module(&op.namespace).filter(|_| any) else {
                return false;
            };
            let found = std::cell::Cell::new(false);
            op.point_operations(module, revisions, &mut op.payload.clone(), &|id| {
                found.set(found.get() || items.contains(&(op.namespace.clone(), id.to_owned())));
                None
            });
            return found.get();
        }
        let Some(kind) = self.d.auth.kinds(&op.namespace).and_then(|kinds| kinds.get(&op.kind)) else {
            return false;
        };
        let found = std::cell::Cell::new(false);
        kind.point_links(&mut op.payload.clone(), |ns, _, id| {
            let item = (ns.unwrap_or(&op.namespace).to_owned(), id.to_owned());
            found.set(found.get() || items.contains(&item));
            None
        });
        found.get()
    }

    /// The operations a bring-in from here reads.
    pub(super) fn operations_to_bring(&self) -> TransferResult<Vec<VerifiedOperation>> {
        Ok(self.scoped_import_operations()?.1)
    }

    /// Prepare a bring-in without the source's operations in `without`, by namespace and ID, and what
    /// builds on them: a trial showed that the kept library would give them no effect.
    pub fn bring_in(
        from: &Account,
        into: &Account,
        spaces: &[String],
        without: &BTreeSet<(String, String)>,
    ) -> TransferResult<BringIn> {
        require(from.id() != into.id(), "choose two different libraries")?;
        into.require_keeping()?;
        let (mut imports, mut source) = from.scoped_import_operations()?;
        let revisions = into.revisions(&source, false)?;
        // What each library holds, for the person: counted before the kept library's access
        // narrows what comes in. A kept library this reader can't scan reads as unknown (empty).
        let items = from.item_counts(&source);
        let kept_items = into
            .scoped_import_operations()
            .map(|(_, ops)| into.item_counts(&ops))
            .unwrap_or_default();
        let mut operations = BTreeMap::<String, BTreeMap<String, usize>>::new();
        let mut cant_bring_here = BTreeMap::<String, BTreeMap<String, usize>>::new();
        let member = into.d.auth.member(into.identity().id());
        let may_import = member.is_some_and(|m| m.terms.import());
        let may_write = |ns: &str, kind: &str| {
            let Some(member) = member else { return false };
            // Who may open a part of the kept library is not for another library to say.
            if ns == crate::tier::NAMESPACE {
                return false;
            }
            let entry = member
                .terms
                .records()
                .unwrap_or_default()
                .iter()
                .find(|e| e.namespace == ns);
            spaces.iter().any(|space| space == ns)
                && into.scope.as_ref().is_none_or(|scope| scope.contains(ns))
                && into.write_denial(ns).is_none()
                && entry.is_some_and(|e| {
                    e.kinds.as_ref().is_none_or(|kinds| {
                        kinds.iter().any(|k| k == kind)
                            && (!may_import || kinds.iter().any(|k| k == BATCH_KIND))
                    })
                })
                && (!is_display_name(ns, kind) || into.can_import_display_names())
        };
        imports.operation_blockers.retain(|issue| {
            if may_write(&issue.namespace, &issue.kind) {
                return true;
            }
            *cant_bring_here
                .entry(issue.namespace.clone())
                .or_default()
                .entry(issue.kind.clone())
                .or_default() += issue.count;
            false
        });
        // The names a person gave are one record, so the other library's would take the place of all.
        let named = into.display_names().is_some();
        let admits = |op: &VerifiedOperation| {
            may_write(&op.namespace, &op.kind)
                && (!named || !is_display_name(&op.namespace, &op.kind) || matches!(into.import_operation(op, &revisions), Ok(None)))
                // Judged as its first writer's, as the fold does: an agent's answer stays one.
                && into.modules().role_allows(&op.namespace, &op.kind, op.written.kind)
                && !from.links_past(op, &revisions)
                && from.same_kind(into, op)
                && (!may_import
                    || member.is_some_and(|m| m.terms.conditions().is_none())
                    || into.d.auth.kinds(&op.namespace).is_none())
                && (blob_kind(&op.kind)
                    || match into.d.auth.kinds(&op.namespace) {
                        Some(kinds) => op.declared && kinds.get(&op.kind).is_some(),
                        None => {
                            !op.declared
                                && into
                                    .modules()
                                    .module(&op.namespace)
                                    .is_some_and(|m| m.operation_spec(&op.kind).is_some())
                        }
                    })
        };
        // What stays behind takes along what links to it, unless an earlier step brought it in.
        let key = |op: &VerifiedOperation| (op.namespace.clone(), op.operation_id.clone());
        let is_new = |op: &VerifiedOperation| !matches!(into.prepare_import(op, &revisions, ImportMode::BringIn), Ok(None));
        let with_links = |mut out: BTreeSet<(String, String)>| {
            while !out.is_empty() {
                let more: Vec<_> = source.iter()
                    .filter(|op| !out.contains(&key(op)) && from.links_to(op, &out, &revisions) && is_new(op))
                    .map(key)
                    .collect();
                if more.is_empty() {
                    break;
                }
                out.extend(more);
            }
            out
        };
        // A module's change that names one this key can't read could never be pointed at it later.
        let unread: BTreeSet<_> = from.unread_operations()?.iter().map(key).collect();
        // One that refers to a record of another part waits for that record, or it would point at nothing.
        // What this key can't read there may arrive through another key.
        let shut: BTreeSet<_> = from.d.auth.namespaces().iter().filter(|ns| from.access(ns).is_some()).collect();
        let out: BTreeSet<_> = source.iter().filter(|op| !admits(op) && is_new(op)).map(key).collect();
        let waits = |op: &VerifiedOperation| op.own_references(from.modules()).iter()
            .any(|named| out.contains(named) || unread.contains(named) || shut.contains(&named.0));
        let stays = |op: &VerifiedOperation| {
            waits(op) || if op.declared { !admits(op) } else { from.links_to(op, &unread, &revisions) }
        };
        let behind = with_links(source.iter().filter(|op| op.omission.is_none() && stays(op) && is_new(op)).map(key).collect());
        let idle = with_links(source.iter().map(key).filter(|op| without.contains(op)).collect());
        let mut no_effect_here = BTreeMap::<String, BTreeMap<String, usize>>::new();
        // What had no result there, as a declined suggestion, has none to bring.
        source.retain(|op| op.omission.is_none());
        // Nothing that is in use here goes because it was removed there.
        let mut still_in_use = BTreeMap::<String, BTreeMap<String, usize>>::new();
        let used = into.used_here(from.id().as_str(), source.iter().map(|op| op.namespace.as_str()).collect());
        source.retain(|op| {
            let stays = into.keeps_in_use(&used, op) && is_new(op);
            if stays {
                *still_in_use.entry(op.namespace.clone()).or_default().entry(op.kind.clone()).or_default() += 1;
            }
            !stays
        });
        source.retain(|op| {
            let admitted = admits(op) && !behind.contains(&key(op));
            let effective = !idle.contains(&key(op));
            let counts = match (admitted, effective) {
                (true, true) => &mut operations,
                (true, false) => &mut no_effect_here,
                (false, _) => &mut cant_bring_here,
            };
            *counts
                .entry(op.namespace.clone())
                .or_default()
                .entry(op.kind.clone())
                .or_default() += 1;
            admitted && effective
        });
        // What the kept library refuses only once it is tried takes along what links to it, too.
        let mut gone = BTreeSet::new();
        let prepared = loop {
            let mut report = imports.clone();
            let prepared = into.plan_writes(&source, &revisions, ImportMode::BringIn, &mut report);
            gone.extend(prepared.excluded_ids.iter().cloned());
            let linked = |op: &VerifiedOperation| {
                (op.declared || op.own_references(from.modules()).iter().any(|named| gone.contains(named)))
                    && !prepared.excluded_ids.contains(&key(op)) && from.links_to(op, &gone, &revisions) && is_new(op)
            };
            let (behind, rest): (Vec<_>, Vec<_>) = source.into_iter().partition(linked);
            source = rest;
            if behind.is_empty() {
                imports = report;
                break prepared;
            }
            for op in behind {
                if let Some(eligible) = operations.get_mut(&op.namespace).and_then(|kinds| kinds.get_mut(&op.kind)) {
                    *eligible -= 1;
                }
                *cant_bring_here.entry(op.namespace.clone()).or_default().entry(op.kind.clone()).or_default() += 1;
                gone.insert((op.namespace, op.operation_id));
            }
        };
        let (merge, differences) = into.merge_plan(from.id().as_str(), &prepared);
        let merge = imports.operation_blockers.is_empty().then_some(merge);
        for (ns, kinds) in prepared.excluded {
            let excluded = cant_bring_here.entry(ns.clone()).or_default();
            for (kind, count) in kinds {
                *excluded.entry(kind.clone()).or_default() += count;
                if let Some(eligible) = operations
                    .get_mut(&ns)
                    .and_then(|kinds| kinds.get_mut(&kind))
                {
                    *eligible -= count;
                }
            }
        }
        operations.retain(|_, kinds| {
            kinds.retain(|_, count| *count > 0);
            !kinds.is_empty()
        });
        let blockers = if !may_import && !prepared.writes.is_empty() {
            vec!["This key needs import access in the kept library.".into()]
        } else {
            Vec::new()
        };
        let mut import_access_namespaces = Vec::new();
        if !may_import && imports.operation_blockers.is_empty() {
            let scope = into.combine_import_scope();
            let requested: BTreeSet<_> = prepared.writes.iter().map(|(ns, _)| ns.clone()).collect();
            if requested.iter().all(|ns| scope.contains(ns)) {
                import_access_namespaces.extend(requested);
            }
        }
        let can_close_source = prepared.writes.is_empty()
            && cant_bring_here.keys().all(|ns| own_say(ns))
            && no_effect_here.is_empty()
            && from.check_aside_copies(into).is_ok();
        let review = digest(&crate::v05::encoding::canonical(&json!([
            "bring-in",
            from.id().as_str(),
            from.identity().id(),
            from.head(),
            into.id().as_str(),
            into.identity().id(),
            into.head(),
            spaces,
            source
                .iter()
                .map(|op| &op.signed_body_digest)
                .collect::<Vec<_>>(),
            prepared
                .writes
                .iter()
                .map(|(ns, batch)| (ns, &batch.key))
                .collect::<Vec<_>>(),
            operations,
            cant_bring_here,
            no_effect_here,
            idle,
            blockers,
            imports,
            prepared.conflicts_expected,
            prepared.already_imported,
            prepared.late,
            can_close_source,
            import_access_namespaces,
            merge,
            differences,
            still_in_use
        ]))?);
        Ok(BringIn {
            plan: CombinePlan {
                review: Some(review),
                can_close_source,
                import_access_namespaces,
                closing_library_name: from.library_display_label(),
                kept_library_name: into.library_display_label(),
                key_access: Vec::new(),
                device_access: Vec::new(),
                app_access: Vec::new(),
                combined_into: from.combined_into().cloned(),
                status: None,
                open_kept_library: None,
                operations,
                cant_bring_here,
                no_effect_here,
                known_kinds: from.combine_known_kinds(),
                already_imported: prepared.already_imported,
                items_present_in_both: prepared.shared.len(),
                items,
                kept_items,
                late: prepared.late,
                conflicts_expected: imports
                    .operation_blockers
                    .is_empty()
                    .then_some(prepared.conflicts_expected),
                merge,
                differences,
                still_in_use,
                imports,
                blockers,
                draft: Value::Null,
                law_preview: Value::Null,
                law_check: Value::Null,
            },
            batches: prepared.writes,
            operations: prepared.written,
        })
    }

    /// Whether `op` removes a thing that is among `used` ([`Account::used_here`]), which stays then.
    fn keeps_in_use(&self, used: &BTreeSet<(String, String)>, op: &VerifiedOperation) -> bool {
        !op.declared
            && self.modules().module(&op.namespace).is_some_and(|m| m.removes(&op.kind))
            && op.payload["id"].as_str().is_some_and(|id| used.contains(&(op.namespace.clone(), id.to_owned())))
    }

    pub(super) fn permits_bring_in_batch(&self, namespace: &str, batch: &ImportBatch) -> bool {
        use crate::v05::records::{admit_opened, Admission};
        let Some(member) = self.d.auth.member(self.identity().id()) else {
            return false;
        };
        let Some(scope) = member.record_entry_at(namespace, self.d.auth.authority_seq()) else {
            return false;
        };
        let allowed = |op: &Value| admit_opened(op, scope, &member.terms) == Admission::Admitted;
        // Conditions and kind restrictions apply to the remapped child as an everyday
        // write and to the actual signed import envelope under its existing access.
        batch
            .children
            .iter()
            .all(|child| allowed(&json!({"kind":child.kind,"payload":child.payload})))
            && (!member.terms.import() || allowed(&json!({"kind":BATCH_KIND,"payload":batch})))
    }

    pub(super) fn plan_writes(
        &self,
        operations: &[VerifiedOperation],
        revisions: &Revisions,
        mode: ImportMode,
        report: &mut ImportReport,
    ) -> PreparedImports {
        use crate::domain::ProjectionState;
        let mut out = PreparedImports::default();
        let mut projections = BTreeMap::new();
        let mut publications = BTreeSet::new();
        let mut blobs = BTreeMap::new();
        let mut waiting = BTreeMap::<&str, usize>::new();
        let mut before = [0, 0];
        let seq = self.d.auth.authority_seq();
        let author = self.identity().id();
        let controller = self.d.auth.state().member_is_controller_at(author, seq);
        let context = crate::domain::AuthorContext {
            kind: match self.me() {
                super::Standing::Member(m) => m.member.kind,
                _ => crate::model::MemberKind::Device,
            },
            library: self.id().projection_id().into(),
            grant: None,
        };
        for (index, op) in operations
            .iter()
            .filter(|op| op.omission.is_none())
            .enumerate()
        {
            let ns = &op.namespace;
            // A bring-in may leave a file for later, and compares who keeps it afterwards.
            let ordered = mode != ImportMode::BringIn || op.kind != "colophon.blobPublish";
            let batch = match self.prepare_import(op, revisions, mode) {
                Ok(Some(batch)) => batch,
                Ok(None) => {
                    out.already_imported += 1;
                    if let Some(before) = waiting.get(ns.as_str()).filter(|_| ordered) {
                        out.late.insert(ns.clone(), *before);
                    }
                    continue;
                }
                Err(error) => {
                    ImportReport::issue(&mut report.operation_blockers, op, error.detail());
                    continue;
                }
            };
            if mode == ImportMode::BringIn && !self.permits_bring_in_batch(ns, &batch) {
                out.exclude(op);
                continue;
            }
            if !publications.insert((ns.clone(), batch.key.clone())) {
                out.already_imported += 1;
                continue;
            }
            let child = &batch.children[0];
            let fold = &self.d.folded[ns].fold;
            if child.kind == "colophon.blobPublish" {
                let Ok(descriptor) = from_signed::<crate::blobs::BlobDescriptor>(
                    &child.payload["manifest"]["descriptor"],
                ) else {
                    ImportReport::issue(
                        &mut report.operation_blockers,
                        op,
                        "invalid blob descriptor",
                    );
                    continue;
                };
                let key = (ns.as_str(), descriptor.digest.clone());
                let existing = blobs
                    .get(&key)
                    .or_else(|| fold.state.blob_descriptor(&descriptor.digest));
                if existing.is_some_and(|old| old != &descriptor) {
                    ImportReport::issue(
                        &mut report.operation_blockers,
                        op,
                        "the blob has a conflicting destination descriptor",
                    );
                    continue;
                }
                blobs.insert(key, descriptor);
            } else if child.kind == "colophon.blobReference" {
                let digest = child.payload["digest"].as_str().unwrap_or_default();
                if !blobs.contains_key(&(ns.as_str(), digest.to_owned()))
                    && fold.state.blob_descriptor(digest).is_none()
                {
                    ImportReport::issue(
                        &mut report.operation_blockers,
                        op,
                        "the referenced blob has no carried publication",
                    );
                    continue;
                }
            } else {
                let existing = self.d.overlaid(ns);
                let existing = existing
                    .as_ref()
                    .map(|o| &o.fold.state.projection)
                    .unwrap_or(&fold.state.projection);
                if let Some(id) = op.payload["id"].as_str() {
                    let category = if op.declared {
                        &op.kind
                    } else {
                        self.modules()
                            .module(ns)
                            .map_or("object", |module| module.identity_category(&op.kind))
                    };
                    let present = match existing {
                        ProjectionState::Kinds { state, .. } => state
                            .query("get", &json!({"id":id,"kind":category}))
                            .is_ok_and(|v| !v.is_null()),
                        projection => projection.identity_exists(category, id),
                    };
                    if present {
                        out.shared.insert((ns.clone(), category.into(), id.into()));
                    }
                }
                let projection = projections.entry(ns.clone()).or_insert_with(|| {
                    before[0] += conflicts(existing);
                    before[1] += existing.choices();
                    existing.clone()
                });
                let mut projected = crate::model::OperationView {
                    id: revisions.ids.get(ns).and_then(|ids| ids.get(&op.operation_id)).cloned().unwrap_or_default(),
                    kind: op.kind.clone(),
                    author: author.into(),
                    author_label: String::new(),
                    origin: "person".into(),
                    clock: fold.clock.saturating_add(index as u64 + 1),
                    authority: Some(seq),
                    created: self.now_text(),
                    payload: child.payload.clone(),
                };
                let mut context = context.clone();
                // A copy says nothing of the writers, so its own device is judged for each write.
                if mode != ImportMode::Copy {
                    op.written.attribute(&mut projected, &mut context);
                }
                if let ProjectionState::Kinds { state, .. } = projection {
                    let kind = self.d.auth.state().kind_at(ns, &op.kind, seq);
                    let controller = controller || is_display_name(ns, &op.kind);
                    let Some(kind) = kind else {
                        ImportReport::issue(
                            &mut report.operation_blockers,
                            op,
                            "unknown destination kind",
                        );
                        continue;
                    };
                    let fold = crate::v05::kinds::FoldContext {
                        kind: Some(kind),
                        controller,
                        ..Default::default()
                    };
                    if let Err(detail) =
                        state.validate(
                            kind,
                            &projected.payload,
                            fold.writer(&projected.author),
                            Some(&fold.source(kind, &projected)),
                        )
                    {
                        if mode == ImportMode::BringIn {
                            out.exclude(op);
                        } else {
                            ImportReport::issue(&mut report.operation_blockers, op, &detail);
                        }
                        continue;
                    }
                    state.apply_version(&projected, fold);
                } else {
                    projection.apply_with_context(&projected, &context, false);
                }
            }
            if ordered {
                *waiting.entry(ns.as_str()).or_insert(0) += 1;
            }
            out.written.insert((ns.clone(), op.operation_id.clone()));
            out.writes.push((ns.clone(), batch));
        }
        out.conflicts_expected = projections
            .values()
            .map(conflicts)
            .sum::<usize>()
            .saturating_sub(before[0]);
        out.choices_expected = projections.values().map(ProjectionState::choices).sum::<usize>().saturating_sub(before[1]);
        out
    }

    /// Close into a fresh destination whose importer was granted access at creation.
    pub fn combine_new_run<H: CombineHost>(
        host: &mut H,
        labels: &[String],
        expires: Option<&crate::v05::account::LibraryExpiry>,
    ) -> std::result::Result<ImportReport, H::Error> {
        host.inspect(|_, _, into, _| {
            require(
                into.import_grant_delay() == 0
                    && into.records().is_empty()
                    && into
                        .d
                        .auth
                        .member(into.identity().id())
                        .is_some_and(|member| member.terms.import()),
                "the new kept library must be empty and have an initial import grant",
            )
        })?;
        Self::combine_run_at_home(host, labels, expires)
    }

    /// Copy, adopt, record the successor and freeze, committing each phase in that order.
    pub fn combine_run<H: CombineHost>(
        host: &mut H,
        labels: &[String],
    ) -> std::result::Result<ImportReport, H::Error> {
        Self::combine_run_at_home(host, labels, None)
    }

    /// Run a combine, checking that the kept library carries any requested signed expiry.
    pub fn combine_run_at_home<H: CombineHost>(
        host: &mut H,
        labels: &[String],
        expires: Option<&crate::v05::account::LibraryExpiry>,
    ) -> std::result::Result<ImportReport, H::Error> {
        let prepared = host.inspect(|from, readers, into, owner| {
            if let Some(expiry) = expires {
                expiry.check_destination(into)?;
            }
            require(from.id() != into.id(), "choose two different libraries")?;
            if let Some(successor) = from.combined_into() {
                require(
                    &successor.into == into.id(),
                    "the source names a different kept library",
                )?;
                if from.is_combined_frozen() {
                    return Ok(None);
                }
            }
            from.check_close_destination(into)?;
            let source_signer = from.identity().id().to_owned();
            from.check_combine_amend(&source_signer)?;
            require(
                owner.id() == into.id(),
                "the destination key must be from the kept library",
            )?;
            let kept_signer = owner.identity().id().to_owned();
            let adoption = Self::begin_combine_law_evidence(from, owner, labels, &kept_signer)?;
            if adoption.is_some() {
                owner.check_combine_amend(&kept_signer)?;
            }
            let (mut report, operations) = from.combine_operations(readers)?;
            let revisions = into.revisions(&operations, false)?;
            let imports = into.plan_writes(&operations, &revisions, ImportMode::Combine, &mut report);
            report.require_clear()?;
            Ok(Some((
                into.id().clone(),
                source_signer,
                kept_signer,
                adoption,
                report,
                imports.writes,
            )))
        })?;
        let Some((destination, source_signer, kept_signer, adoption, report, writes)) = prepared
        else {
            host.publish_source()?;
            return Ok(ImportReport::default());
        };
        if !writes.is_empty() {
            host.import(writes)?;
        }
        if let Some(prior) = adoption {
            // Obtaining an import grant can advance the kept library's authority head.
            // Prepare the same law again against the head that will record it.
            let adoption = host.inspect(|from, _, _, owner| {
                Self::begin_combine_law_evidence(from, owner, labels, &kept_signer)
            })?;
            if let Some(mut adoption) = adoption {
                for key in adoption.unproven_keys()? {
                    let signature = host.prove(&key)?;
                    adoption = adoption.prove_key(&key.id, &signature)?;
                }
                require(
                    prior.change() == adoption.change(),
                    "the kept library's law changed during import",
                )?;
                host.adopt(adoption)?;
            }
        }
        host.publish_destination()?;
        Self::close_aside_to(host, &[source_signer], Some(&destination))?;
        Ok(report)
    }
}

fn conflicts(projection: &crate::domain::ProjectionState) -> usize {
    projection.conflict_count()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Whatever an older library holds about a record's source, the record can move.
    #[test]
    fn a_batch_keeps_what_a_1_0_library_has_a_place_for() {
        let hex = |c: &str, n: usize| c.repeat(n);
        let key = json!(["colophon/combine/1", hex("1", 64), hex("3", 32), hex("4", 64)]).to_string();
        let evidence = json!({"sourceLibrary": hex("1", 64), "authorID": hex("2", 32), "operationID": hex("3", 32),
            "signedBodyDigest": hex("4", 64), "namespace": "notes", "kind": "colophon.blobReference"});
        let mut older = evidence.clone();
        let written = |label: &str| json!({"author": hex("2", 32), "label": label, "kind": "device", "created": ""});
        for (field, value) in [("version", json!(1)), ("proposal", json!(true)), ("sourceOutput", Value::Null), ("written", written("Kitchen\niPad\u{202e}"))] {
            older[field] = value;
        }
        let reference = json!({"digest": hex("5", 64), "reference": "a", "retain": true});
        let mut payload = reference.clone();
        payload["note"] = json!("more");
        payload["required"] = Value::Null;
        let mut batch: ImportBatch = serde_json::from_value(json!({"key": key, "evidence": older,
            "children": [{"key": "0", "kind": "colophon.blobReference", "payload": payload}]})).unwrap();
        assert!(read_batch("notes", false, &json!(batch)).is_err());
        batch.close();
        let read = read_batch("notes", false, &json!(batch)).unwrap();
        let mut closed = evidence;
        closed["written"] = written("Kitchen iPad ");
        assert_eq!((read.evidence, &read.children[0].payload), (closed, &reference));
    }

    /// Only a field the operation declares holds references, and a set stays in the order of its IDs.
    #[test]
    fn a_reference_moves_only_where_its_operation_declares_it() {
        let schema = json!({"properties": {
            "expect": {"type": ["string", "null"]},
            "resolves": {"type": "array", "items": {"type": "string"}},
            "changes": {"type": "array", "items": {"properties": {"expect": {"type": "string"}}}},
            "inputs": {"type": "object", "additionalProperties": {"type": "string"}},
        }});
        for (path, declared) in [("expect", true), ("resolves", true), ("changes.expect", true),
            ("inputs.*", true), ("changes.value", false), ("parents", false), ("metadata.expect", false)]
        {
            assert_eq!(declares(&schema, path), declared, "{path}");
        }
        let ids: BTreeMap<_, _> = [("a", "z"), ("b", "y")].map(|(old, new)| (old.to_owned(), new.to_owned())).into();
        let mut payload = json!({"title": "a", "expect": "a", "resolves": ["a", "b"], "order": ["b", "a"],
            "changes": [{"expect": "b", "value": "b"}], "inputs": {"a": "a"}});
        for path in ["expect", "resolves", "order", "changes.expect", "inputs.*"] {
            point_revisions(&mut payload, path, &|id| ids.get(id));
        }
        assert_eq!(payload, json!({"title": "a", "expect": "z", "resolves": ["y", "z"], "order": ["y", "z"],
            "changes": [{"expect": "y", "value": "b"}], "inputs": {"a": "z"}}));
    }
}
