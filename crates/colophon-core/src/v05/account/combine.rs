//! Combine verified replicas through the ordinary import and authority writers.
use super::{Account, LawChange, LawEvidence, PendingAction};
use crate::domains::import::{blob_kind, evidence_key, VerifiedOperation};
use crate::v05::history::CombinedLibrary;
use crate::v05::ids::AccountId;
use crate::v05::records::{Level, Outcome, ProposalState};
use crate::v05::write::{authority::prepare_signed, format_date, Kind};
use crate::v05::{malformed, require, Failure, Result};
use colophon_law::{Law, Validator};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// A preview of the two replicas, including the ordinary law drafting tools' results.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CombinePlan {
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
    /// Operations already published with the same source identity.
    pub already_imported: usize,
    /// Distinct shared objects recognized by the domain reducers.
    pub items_present_in_both: usize,
    /// New domain conflicts, when every operation could be projected.
    pub conflicts_expected: Option<usize>,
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

/// Hosts hold the keys and persist each phase before the next is prepared.
pub trait CombineHost {
    /// A host error can carry a core refusal.
    type Error: From<Failure>;

    /// The source replica which will sign and publish the close.
    fn source(&self) -> &Account;
    /// Replicas selected for reading the source namespaces.
    fn source_readers(&self) -> Vec<&Account>;
    /// The current destination replica used to import records.
    fn destination(&self) -> &Account;
    /// The kept library's amend session. It is needed only when its law changes.
    fn destination_owner(&self) -> &Account;
    /// Store the imports in the kept replica.
    fn import(
        &mut self,
        batches: Vec<(String, crate::imports::ImportBatch)>,
    ) -> std::result::Result<(), Self::Error>;
    /// Sign and store a kept-library amendment.
    fn adopt(&mut self, evidence: LawEvidence) -> std::result::Result<(), Self::Error>;
    /// Publish the kept replica before closing the source.
    fn publish_destination(&mut self) -> std::result::Result<(), Self::Error>;
    /// Sign and store the source's successor.
    fn record_successor(&mut self, action: PendingAction) -> std::result::Result<(), Self::Error>;
    /// Sign and store the source's freeze.
    fn freeze(&mut self, evidence: LawEvidence) -> std::result::Result<(), Self::Error>;
    /// Publish the source history, including its freeze.
    fn publish_source(&mut self) -> std::result::Result<(), Self::Error>;
}

/// A verified snapshot restricted to this reader's scope.
#[derive(Serialize)]
pub struct CopyPlan {
    /// Readable namespaces and the operation counts in each.
    pub counts: BTreeMap<String, BTreeMap<String, usize>>,
    /// Record-level import decisions.
    #[serde(flatten)]
    pub imports: ImportReport,
    #[serde(skip)]
    operations: Vec<VerifiedOperation>,
    #[serde(skip)]
    source: String,
}

/// A group of operations with the same namespace, kind, level and version.
#[derive(Debug, Serialize)]
pub struct ImportIssue {
    namespace: String,
    kind: String,
    level: Level,
    version: u64,
    count: usize,
    reasons: BTreeSet<String>,
}

/// Counts and dispositions for a verified source snapshot.
#[derive(Debug, Default, Serialize)]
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
        }) {
            group.count += 1;
            group.reasons.insert(reason.into());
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
    pub fn require_clear(&self) -> Result<()> {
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
struct PreparedImports {
    writes: Vec<(String, crate::imports::ImportBatch)>,
    shared: BTreeSet<(String, String, String)>,
    already_imported: usize,
    conflicts_expected: usize,
}

/// Whether import access comes from creation or from a subsequent grant.
#[derive(Clone, Copy)]
pub enum ImportDestination {
    /// The initial device receives import access before the home is appointed.
    New,
    /// An existing library grants import access under its current policy.
    Existing,
}

/// Preserve joint-signature requirements when carrying over selected keys.
fn selected(rule: &Validator, keys: &BTreeSet<String>) -> Validator {
    use Validator::*;
    match rule {
        Key(k) if keys.contains(k) => rule.clone(),
        Both(a, b) => Validator::both(selected(a, keys), selected(b, keys)),
        Either(a, b) => Validator::either(selected(a, keys), selected(b, keys)),
        AtLeast(n, v) if *n > 0 => AtLeast(*n, v.iter().map(|r| selected(r, keys)).collect()),
        _ => Nobody,
    }
}

// A retry may find a selected rule already added as one arm of an earlier amendment.
fn has_alternative(existing: &Validator, wanted: &Validator) -> bool {
    existing == wanted
        || match existing {
            Validator::Either(a, b) => has_alternative(a, wanted) || has_alternative(b, wanted),
            _ => false,
        }
}

impl Account {
    /// Every locally held admitted durable operation and current live head, including other
    /// authors. Refuse a partial or unreadable namespace instead of silently omitting records.
    pub fn admitted_operations(&self) -> Result<Vec<VerifiedOperation>> {
        self.read_import_operations(false, None)
    }

    fn read_import_operations(
        &self,
        scoped: bool,
        namespace: Option<&str>,
    ) -> Result<Vec<VerifiedOperation>> {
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
                       p: &Value|
         -> Result<()> {
            if !readable.contains(namespace) {
                return Ok(());
            }
            let kind = p["kind"]
                .as_str()
                .ok_or_else(|| malformed("missing kind"))?;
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
                operation_id: id.into(),
                signed_body_digest: digest.into(),
                level,
                clock,
                kind: kind.into(),
                version,
                payload: p["payload"].clone(),
                original: None,
                omission: None,
                order: None,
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
            add(ns, author, id, digest, level, r.clock, p)?;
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
            )?;
        }
        let proposals: BTreeMap<_, _> = self
            .d
            .judgement
            .proposals
            .iter()
            .map(|p| ((p.namespace.as_str(), p.id.as_str()), &p.state))
            .collect();
        for op in &mut out {
            if op.version == 1 && matches!(op.kind.as_str(), "colophon.accept" | "colophon.decline")
            {
                op.omission = Some("proposal resolution accounted for with the proposal");
            } else if op.level == Level::Propose {
                match proposals.get(&(op.namespace.as_str(), op.operation_id.as_str())) {
                    Some(ProposalState::Accepted { at, .. }) => op.order = Some(at.clone()),
                    Some(ProposalState::Declined { .. }) => {
                        op.omission = Some("declined proposal has no accepted result");
                    }
                    _ => op.omission = Some("pending proposal has no accepted result"),
                }
            }
        }
        out.sort_by(|a, b| {
            (&a.namespace, a.position(), &a.signed_body_digest).cmp(&(
                &b.namespace,
                b.position(),
                &b.signed_body_digest,
            ))
        });
        let mut seen = BTreeSet::new();
        out.retain(|op| seen.insert((op.namespace.clone(), op.signed_body_digest.clone())));
        Ok(out)
    }

    /// Whether this member has a verified local controller link for display-name writes.
    pub fn can_import_display_names(&self) -> bool {
        self.d
            .auth
            .state()
            .member_is_controller_at(self.identity().id(), self.head().0)
    }

    /// Namespaces an ordinary device can hand to a temporary combine importer without
    /// widening its own verified record permissions.
    pub fn combine_import_scope(&self) -> Vec<String> {
        use crate::v05::{members::MemberKind, terms::Access};
        let Some(member) = self.d.auth.member(self.identity().id()) else {
            return Vec::new();
        };
        if member.request.kind != MemberKind::Device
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
            .filter(|entry| {
                entry.access == Access::Write
                    && entry.kinds.is_none()
                    && self
                        .scope
                        .as_ref()
                        .is_none_or(|scope| scope.contains(&entry.namespace))
                    && self.write_denial(&entry.namespace).is_none()
            })
            .map(|entry| entry.namespace.clone())
            .collect();
        spaces.sort();
        spaces
    }

    /// Prepare one admitted operation for Engine::begin_import. A retry that finds the
    /// authenticated publication in the destination fold has nothing to write. The revision
    /// map is scoped to this source library and namespace and populated in source fold order.
    pub fn import_operation(
        &self,
        op: &VerifiedOperation,
        revisions: &mut BTreeMap<String, String>,
    ) -> Result<Option<crate::imports::ImportBatch>> {
        self.prepare_import(op, revisions, false)
    }

    fn prepare_import(
        &self,
        op: &VerifiedOperation,
        revisions: &mut BTreeMap<String, String>,
        detached: bool,
    ) -> Result<Option<crate::imports::ImportBatch>> {
        self.refuse_if_stopped()?;
        require(
            self.id().as_str() != op.source_library,
            "choose two different libraries",
        )?;
        if let Some(d) = self.access(&op.namespace) {
            return Err(Failure::Unavailable(d.detail));
        }

        self.check_import_kind(op)?;
        let mut batch = op.import_batch(revisions)?;
        if detached && op.original.is_none() {
            let token = crate::records::digest(&crate::v05::encoding::canonical(&json!([
                "colophon/copy/1",
                self.id().as_str(),
                batch.key
            ]))?);
            batch.key = format!("copy-{token}");
            batch.evidence = json!({"copy":token,"kind":op.kind});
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
                require(
                    published == crate::records::digest(&bytes)
                        || (op.kind == "colophon.blobPublish"
                            && self.d.folded[&op.namespace]
                                .fold
                                .state
                                .import_evidence(&key)
                                == Some(&batch.evidence)),
                    "source tuple already bound to another import",
                )?;
                None
            }
            None => {
                self.d.folded[&op.namespace]
                    .fold
                    .state
                    .validate_import(
                        &batch,
                        self.d
                            .auth
                            .kinds(&op.namespace)
                            .and_then(|kinds| kinds.get(&op.kind)),
                    )
                    .map_err(|error| malformed(error.to_string()))?;
                Some(batch)
            }
        };
        let output = crate::imports::output_id(self.id().projection_id(), &op.namespace, &key, "0")
            .map_err(|e| malformed(e.to_string()))?;
        revisions.insert(op.operation_id.clone(), output);
        Ok(batch)
    }

    /// Whether the namespace fold admitted these exact import bytes.
    pub fn has_import(&self, namespace: &str, batch: &crate::imports::ImportBatch) -> Result<bool> {
        let bytes = crate::records::canonical(batch).map_err(|e| malformed(e.to_string()))?;
        Ok(self
            .d
            .folded
            .get(namespace)
            .and_then(|f| f.fold.state.publication_digest(&batch.key))
            == Some(crate::records::digest(&bytes).as_str()))
    }

    fn check_import_kind(&self, op: &VerifiedOperation) -> Result<()> {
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
            if crate::domains::import::is_display_name(&op.namespace, &op.kind) {
                let mut payload = op.payload.clone();
                crate::v05::names::normalize_payload(&mut payload)?;
                require(payload == op.payload, "invalid display-name record")?;
            }
            Ok(())
        } else {
            require(
                op.version == 1
                    && !op.declared
                    && crate::domain::module(&op.namespace).is_some_and(|module| {
                        module.operations().iter().any(|kind| kind.name == op.kind)
                    }),
                "the kept library needs a supported source kind and version",
            )
        }
    }

    fn imported_children(&self, op: &VerifiedOperation) -> Result<Vec<VerifiedOperation>> {
        if op.kind != crate::imports::BATCH_KIND {
            return Ok(vec![op.clone()]);
        }
        require(
            op.level == Level::Write && op.version == 1,
            "unsupported import envelope version",
        )?;
        let batch: crate::imports::ImportBatch = serde_json::from_value(op.payload.clone())
            .map_err(|_| malformed("invalid source import"))?;
        let bytes = crate::records::canonical(&batch).map_err(|e| malformed(e.to_string()))?;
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
        let current = crate::domains::import::preserves_identity(&batch, &op.namespace);
        batch
            .children
            .iter()
            .map(|child| {
                let id = crate::imports::output_id(
                    self.id().projection_id(),
                    &op.namespace,
                    &batch.key,
                    &child.key,
                )
                .map_err(|e| malformed(e.to_string()))?;
                let original = evidence_key(&batch.evidence, &op.namespace).map(|_| {
                    let mut evidence = batch.evidence.clone();
                    if !current {
                        evidence["sourceOutput"] = json!(child.key);
                        evidence["kind"] = json!(child.kind);
                        evidence["payload"] = child.payload.clone();
                        evidence["version"] = json!(1);
                    }
                    evidence
                });
                Ok(VerifiedOperation {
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
            if !allowed(&op) && op.kind != crate::imports::BATCH_KIND {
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

    /// Read one member's verified snapshot. Only counts and decisions are serialized.
    pub fn copy_plan(&self) -> Result<CopyPlan> {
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
        let (imports, operations) =
            self.scan_import(self.read_import_operations(true, None)?, |op| {
                self.d
                    .auth
                    .member(self.identity().id())
                    .and_then(|member| member.terms.records())
                    .and_then(|terms| terms.iter().find(|entry| entry.namespace == op.namespace))
                    .and_then(|entry| entry.kinds.as_ref())
                    .is_none_or(|kinds| kinds.contains(&op.kind))
            });
        Ok(self.preview_empty_destination(imports, operations, counts))
    }

    fn preview_empty_destination(
        &self,
        mut imports: ImportReport,
        mut operations: Vec<VerifiedOperation>,
        mut counts: BTreeMap<String, BTreeMap<String, usize>>,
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
                let batch = op.import_batch(&BTreeMap::new())?;
                crate::domain::State::new(&op.namespace, self.d.auth.kinds(&op.namespace))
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
            counts,
            imports,
            operations,
            source: self.id().as_str().into(),
        }
    }

    /// Preview a fresh kept library with the source's current namespace documents.
    pub fn combine_new_plan(&self, readers: &[&Account]) -> Result<CopyPlan> {
        self.check_combine_close()?;
        require(
            self.combined_into().is_none(),
            "the source already has a kept library",
        )?;
        let (imports, operations) = self.combine_operations(readers)?;
        let counts = self
            .d
            .auth
            .namespaces()
            .iter()
            .map(|ns| (ns.clone(), BTreeMap::new()))
            .collect();
        Ok(self.preview_empty_destination(imports, operations, counts))
    }

    /// Select the import grant wait from the destination's creation state.
    pub fn import_grant_delay(&self, destination: ImportDestination) -> u64 {
        match destination {
            ImportDestination::New => 0,
            ImportDestination::Existing => self.policy().recovery_delay,
        }
    }

    /// A marker in the copy's signed law. Its empty grant conveys no authority.
    pub fn test_copy_law(&self, expires_ms: u64) -> Result<Law> {
        require(
            self.test_copy_expiry().is_none(),
            "library already marked as a copy",
        )?;
        let mut law = self.d.auth.state().law_in_force().clone();
        law.grants.push(colophon_law::Grant {
            id: "library.test-copy".into(),
            holder: Validator::Nobody,
            acts: vec![],
            pass_on: false,
            expires: Some(expires_ms / 1000),
            reach: colophon_law::Level::Use,
            since: 0,
            cap: None,
            budget: None,
        });
        Ok(law)
    }

    /// Expiry in milliseconds since the Unix epoch, read from the adopted law.
    pub fn test_copy_expiry(&self) -> Option<u64> {
        self.d.auth.state().test_copy_expiry()
    }

    /// Prepare the ordinary import publications for a marked copy. Hosts sign and store
    /// them through Engine::begin_import, exactly as they do for a combine.
    pub fn copy_run(&self, plan: &CopyPlan) -> Result<Vec<(String, crate::imports::ImportBatch)>> {
        require(
            self.id().as_str() != plan.source
                && self
                    .test_copy_expiry()
                    .is_some_and(|end| end > self.now_ms.max(0) as u64),
            "choose an unexpired test copy",
        )?;
        plan.imports.require_clear()?;
        let mut report = ImportReport::default();
        let writes = self.plan_writes(&plan.operations, true, &mut report);
        report.require_clear()?;
        Ok(writes.writes)
    }

    fn combine_draft(&self, into: &Account, labels: &[String]) -> Result<Law> {
        let left = self.d.auth.state().law_in_force();
        let mut draft = into.d.auth.state().law_in_force().clone();
        let mut names = self.key_labels();
        names.extend(self.controllers().into_iter().map(|c| (c.id, c.label)));
        let mut keys = BTreeSet::new();
        for label in labels {
            let mut matches = names.iter().filter(|(_, name)| *name == label);
            let (id, _) = matches
                .next()
                .ok_or_else(|| malformed(format!("unknown key label: {label}")))?;
            require(matches.next().is_none(), "key label is ambiguous")?;
            keys.insert(id.clone());
        }
        for (before, after) in [
            (&left.use_, &mut draft.use_),
            (&left.sensitive, &mut draft.sensitive),
            (&left.amend, &mut draft.amend),
            (&left.veto, &mut draft.veto),
            (&left.recovery, &mut draft.recovery),
        ] {
            let rule = selected(before, &keys);
            if !rule.closed() && !has_alternative(after, &rule) {
                *after = Validator::either(after.clone(), rule);
            }
        }
        let apps: BTreeSet<_> = self
            .members()
            .into_iter()
            .filter(|m| {
                m.member.kind == crate::model::MemberKind::App
                    && m.member.revoked_at.is_none()
                    && m.expires_ms.is_none_or(|end| end >= self.now_ms)
            })
            .map(|m| m.member.id)
            .collect();
        for grant in &left.grants {
            let app = matches!(&grant.holder, Validator::Key(id) if apps.contains(id));
            let holder = if app {
                grant.holder.clone()
            } else {
                selected(&grant.holder, &keys)
            };
            if holder.closed() {
                continue;
            }
            let mut carried = grant.clone();
            carried.holder = holder;
            carried.since = 0;
            if let Some(existing) = draft.grants.iter_mut().find(|g| g.id == carried.id) {
                carried.since = existing.since;
                let holder = carried.holder;
                carried.holder = existing.holder.clone();
                require(
                    existing == &carried,
                    "a grant ID has different access in the two libraries",
                )?;
                if !has_alternative(&existing.holder, &holder) {
                    existing.holder = Validator::either(existing.holder.clone(), holder);
                }
            } else {
                draft.grants.push(carried);
            }
        }
        Ok(draft)
    }

    /// Prepare the kept library's device signature over the law shown in the preview.
    /// The normal begin_law and finish methods check the evidence under the prior law.
    pub fn begin_combine_law_evidence(
        from: &Account,
        into: &Account,
        labels: &[String],
        signer: &str,
    ) -> Result<Option<super::LawEvidence>> {
        require(from.id() != into.id(), "choose two different libraries")?;
        let draft = from.combine_draft(into, labels)?;
        if &draft == into.d.auth.state().law_in_force() {
            return Ok(None);
        }
        let directory = into.d.auth.state().signer_directory();
        require(
            directory
                .get(signer)
                .is_some_and(|c| c.key().webauthn().is_none()),
            "a device key in the kept library must sign the change",
        )?;
        let mut descriptors = Vec::new();
        for c in from
            .controllers()
            .into_iter()
            .filter(|c| labels.contains(&c.label) && !directory.contains_key(&c.id))
        {
            use crate::v05::encoding::encode_base64;
            let mut key = json!({"form":c.form, "signing":encode_base64(c.key.signing())});
            if let Some(a) = c.key.agreement() {
                key["agreement"] = json!(encode_base64(a));
            }
            if let Some(w) = c.key.webauthn() {
                key["rp"] = json!(w.rp());
                key["credential"] = json!(encode_base64(w.credential()));
                if !w.origins().is_empty() {
                    key["origins"] = json!(w.origins());
                }
                if let Some(origins) = w.authority_origins() {
                    key["authorityOrigins"] = json!(origins);
                }
            }
            let mut value = json!({"label":c.label,"roles":c.roles,"key":key});
            if c.verification {
                value["verification"] = json!(true);
            }
            if let Some(holder) = c.holder {
                value["holder"] = json!(holder);
            }
            if let Some(audiences) = from.d.auth.state().signer_directory()[&c.id].audiences() {
                value["audiences"] = json!(audiences);
            }
            descriptors.push(value);
        }
        into.begin_law_evidence(
            super::LawChange::Amend(draft),
            descriptors,
            &[signer.to_owned()],
        )
        .map(Some)
    }

    /// The successor from this replica's verified authority history.
    pub fn combined_into(&self) -> Option<&CombinedLibrary> {
        self.d.auth.state().combined_into.as_ref()
    }

    /// Whether the signed successor was followed by a freeze.
    pub fn is_combined_frozen(&self) -> bool {
        self.d.auth.state().combined_frozen()
    }

    fn combine_address(&self) -> Result<String> {
        let mut homes = self.homes();
        homes.retain(|h| h.status == "home");
        homes.sort_by_key(|h| !h.primary);
        homes
            .into_iter()
            .flat_map(|h| h.endpoints)
            .find(|e| CombinedLibrary::check_address(e).is_ok())
            .ok_or_else(|| malformed("the kept library needs an HTTPS home address"))
    }

    /// Prepare a successor entry under this library's current amend rule.
    pub fn begin_library_combined(
        &self,
        into: AccountId,
        address: String,
        signers: &[String],
    ) -> Result<PendingAction> {
        self.require_writable()?;
        require(
            self.combined_into().is_none(),
            "the library already has a successor",
        )?;
        require(self.id() != &into, "the successor must be another library")?;
        CombinedLibrary::check_address(&address)?;
        let issued = self.now_ms.max(self.d.auth.state().last_issued_ms());
        let kind = Kind::LibraryCombined(CombinedLibrary {
            into,
            address,
            at: format_date(issued),
        });
        let batch = prepare_signed(&self.writable_objects(), self.now_ms, kind, issued, signers)?;
        Ok(self.batch_action(CombinedLibrary::KIND, batch))
    }

    fn check_combine_amend(&self, signer: &str) -> Result<()> {
        self.require_writable()?;
        let state = self.d.auth.state();
        state.check_combined_signers(
            &[signer.to_owned()],
            self.now_ms.max(state.last_issued_ms()),
        )?;
        require(
            state.law_in_force().amend_delay == 0,
            "the law requires a delayed amendment",
        )?;
        require(
            state
                .signer_directory()
                .get(signer)
                .is_some_and(|c| c.key().webauthn().is_none()),
            "a raw device key must sign the amendment",
        )
    }

    /// Check whether this session's key can sign an immediate combine close.
    pub fn check_combine_close(&self) -> Result<()> {
        self.check_combine_amend(self.identity().id())
    }

    fn combine_operations(
        &self,
        readers: &[&Account],
    ) -> Result<(ImportReport, Vec<VerifiedOperation>)> {
        self.refuse_if_stopped()?;
        require(
            readers.iter().all(|reader| reader.id() == self.id()),
            "combine readers must belong to the source library",
        )?;
        let head = self.head();
        let mut operations = Vec::new();
        let mut report = ImportReport {
            authority_history: self.d.auth.state().history().len(),
            ..Default::default()
        };
        for namespace in self.d.auth.namespaces() {
            let rows = readers.iter().copied()
                .filter(|reader| {
                    reader.head() == head
                        && reader.scope.as_ref().is_none_or(|scope| scope.contains(namespace))
                        && reader.access(namespace).is_none()
                        && reader.d.auth.member(reader.identity().id()).is_none_or(|member| {
                            member.terms.records().is_some_and(|records| {
                                records.iter().any(|entry| &entry.namespace == namespace && entry.kinds.is_none())
                            })
                        })
                })
                .find_map(|reader| reader.read_import_operations(false, Some(namespace)).ok()
                    .map(|rows| reader.scan_import(rows, |_| true)))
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
    ) -> Result<CombinePlan> {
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
        let app_access = from
            .d
            .auth
            .state()
            .members()
            .iter()
            .filter(|m| {
                m.request.kind == crate::v05::members::MemberKind::App
                    && m.revoked_seq.is_none()
                    && m.expires_ms.is_none_or(|end| end >= from.now_ms)
                    && from.d.auth.state().member_granted_at(
                        &m.request.member_id(),
                        false,
                        from.now_ms,
                    )
            })
            .map(|m| {
                json!({"label":m.request.label, "member":m.request.member_id(),
                "records":m.terms.records(), "expiresMs":m.expires_ms})
            })
            .collect::<Vec<_>>();
        if !app_access.is_empty() {
            blockers.insert(
                "Apps need a membership request signed for the kept library and new shares.".into(),
            );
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
        let prepared = into.plan_writes(&source_operations, false, &mut imports);
        let preview = into.law_preview(&draft)?;
        let check = into.law_check(&draft)?;
        Ok(CombinePlan {
            status: successor
                .as_ref()
                .map(|s| format!("Combined into {}", s.name())),
            open_kept_library: successor
                .as_ref()
                .map(|s| format!("{} {}", s.into, s.address)),
            combined_into: successor,
            app_access,
            operations,
            already_imported: prepared.already_imported,
            items_present_in_both: prepared.shared.len(),
            conflicts_expected: imports
                .operation_blockers
                .is_empty()
                .then_some(prepared.conflicts_expected),
            imports,
            blockers: blockers.into_iter().collect(),
            draft: colophon_law::file::law_json(&draft),
            law_preview: preview.value,
            law_check: check.value,
        })
    }

    fn plan_writes(
        &self,
        operations: &[VerifiedOperation],
        detached: bool,
        report: &mut ImportReport,
    ) -> PreparedImports {
        use crate::domain::ProjectionState;
        let mut out = PreparedImports::default();
        let mut revisions = BTreeMap::<String, BTreeMap<String, String>>::new();
        let mut projections = BTreeMap::new();
        let mut publications = BTreeSet::new();
        let mut blobs = BTreeMap::new();
        let mut before = 0;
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
            let revisions = revisions.entry(ns.clone()).or_default();
            let batch = match self.prepare_import(op, revisions, detached) {
                Ok(Some(batch)) => batch,
                Ok(None) => {
                    out.already_imported += 1;
                    continue;
                }
                Err(error) => {
                    ImportReport::issue(&mut report.operation_blockers, op, error.detail());
                    continue;
                }
            };
            if !publications.insert((ns.clone(), batch.key.clone())) {
                out.already_imported += 1;
                continue;
            }
            let child = &batch.children[0];
            let fold = &self.d.folded[ns].fold;
            if child.kind == "colophon.blobPublish" {
                let Ok(descriptor) = serde_json::from_value::<crate::blobs::BlobDescriptor>(
                    child.payload["manifest"]["descriptor"].clone(),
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
                        crate::imports::identity_category(ns, &op.kind)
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
                    before += conflicts(existing);
                    existing.clone()
                });
                let projected = crate::model::OperationView {
                    id: revisions[&op.operation_id].clone(),
                    kind: op.kind.clone(),
                    author: author.into(),
                    author_label: String::new(),
                    origin: "person".into(),
                    clock: fold.clock.saturating_add(index as u64 + 1),
                    authority: Some(seq),
                    created: self.now_text(),
                    payload: child.payload.clone(),
                };
                if let ProjectionState::Kinds { state, .. } = projection {
                    let kind = self.d.auth.state().kind_at(ns, &op.kind, seq);
                    let controller =
                        controller || crate::domains::import::is_display_name(ns, &op.kind);
                    let Some(kind) = kind else {
                        ImportReport::issue(
                            &mut report.operation_blockers,
                            op,
                            "unknown destination kind",
                        );
                        continue;
                    };
                    if let Err(detail) =
                        state.validate(kind, &projected.payload, author, controller)
                    {
                        ImportReport::issue(&mut report.operation_blockers, op, &detail);
                        continue;
                    }
                    state.apply_version(
                        &projected,
                        crate::v05::kinds::FoldContext {
                            kind: Some(kind),
                            controller,
                            position: None,
                        },
                    );
                } else {
                    projection.apply_with_context(&projected, &context, false);
                }
            }
            out.writes.push((ns.clone(), batch));
        }
        out.conflicts_expected = projections
            .values()
            .map(conflicts)
            .sum::<usize>()
            .saturating_sub(before);
        out
    }

    /// Close into a fresh destination whose importer was granted access at creation.
    pub fn combine_new_run<H: CombineHost>(
        host: &mut H,
        labels: &[String],
    ) -> std::result::Result<ImportReport, H::Error> {
        let into = host.destination();
        require(
            into.import_grant_delay(ImportDestination::New) == 0
                && into.records().is_empty()
                && into
                    .d
                    .auth
                    .member(into.identity().id())
                    .is_some_and(|member| member.terms.import()),
            "the new kept library must be empty and have an initial import grant",
        )?;
        Self::combine_run(host, labels)
    }

    /// Copy, adopt, record the successor and freeze, committing each phase in that order.
    pub fn combine_run<H: CombineHost>(
        host: &mut H,
        labels: &[String],
    ) -> std::result::Result<ImportReport, H::Error> {
        let from = host.source();
        let into = host.destination();
        require(from.id() != into.id(), "choose two different libraries")?;
        if let Some(successor) = from.combined_into() {
            require(
                &successor.into == into.id(),
                "the source names a different kept library",
            )?;
            if from.is_combined_frozen() {
                host.publish_source()?;
                return Ok(ImportReport::default());
            }
        }
        into.require_writable()?;
        let to = into.id().clone();
        let address = match from.combined_into() {
            Some(successor) => successor.address.clone(),
            None => into.combine_address()?,
        };
        let source_signer = from.identity().id().to_owned();
        from.check_combine_amend(&source_signer)?;
        let owner = host.destination_owner();
        require(
            owner.id() == into.id(),
            "the destination owner must be from the kept library",
        )?;
        let kept_signer = owner.identity().id().to_owned();
        let adoption = Self::begin_combine_law_evidence(from, owner, labels, &kept_signer)?;
        if adoption.is_some() {
            owner.check_combine_amend(&kept_signer)?;
        }
        let (mut report, operations) = from.combine_operations(&host.source_readers())?;
        let imports = into.plan_writes(&operations, false, &mut report);
        report.require_clear()?;
        if !imports.writes.is_empty() {
            host.import(imports.writes)?;
        }
        if let Some(prior) = adoption {
            // Obtaining an import grant can advance the kept library's authority head.
            // Prepare the same law again against the head that will record it.
            if let Some(adoption) = Self::begin_combine_law_evidence(
                host.source(),
                host.destination_owner(),
                labels,
                &kept_signer,
            )? {
                require(
                    prior.change() == adoption.change(),
                    "the kept library's law changed during import",
                )?;
                host.adopt(adoption)?;
            }
        }
        host.publish_destination()?;
        if host.source().combined_into().is_none() {
            let action = host.source().begin_library_combined(
                to.clone(),
                address,
                std::slice::from_ref(&source_signer),
            )?;
            host.record_successor(action)?;
        }
        require(
            host.source()
                .combined_into()
                .is_some_and(|successor| successor.into == to),
            "the source must attest this kept library before freezing",
        )?;
        let freeze = LawChange::Amend(Law::single(Validator::Nobody));
        let freeze = host
            .source()
            .begin_law_evidence(freeze, vec![], &[source_signer])?;
        host.freeze(freeze)?;
        host.publish_source()?;
        Ok(report)
    }
}

fn conflicts(projection: &crate::domain::ProjectionState) -> usize {
    let read = projection.query("read", &json!({})).unwrap_or(Value::Null);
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
