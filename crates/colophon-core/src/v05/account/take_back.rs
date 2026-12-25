//! A signed write can retract specific earlier import publications. The records stay in
//! verified history. Every reader folds the remaining operations in their original order.
use super::Account;
use crate::v05::{
    encoding::{canonical, digest, is_lower_hex},
    members::MemberKind,
    records::{admit_opened, Admission, Judged, Level, Outcome, RecordAuthority},
    require, Failure, Reason, Result,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub(crate) const KIND: &str = "colophon.takeBack";
/// Maximum number of publications named by a single signed take-back.
pub const TAKE_BACK_LIMIT: usize = 256;

/// The source library and the publications a take-back names, if its payload names them.
pub(crate) fn named(payload: &Value) -> Option<(&str, Vec<&str>)> {
    let source = payload["sourceLibrary"].as_str().filter(|source| is_lower_hex(source, 64))?;
    let digests = payload["publications"].as_array()?;
    let digests: Vec<_> =
        digests.iter().map(|v| v.as_str().filter(|s| is_lower_hex(s, 64))).collect::<Option<_>>()?;
    (1..=TAKE_BACK_LIMIT).contains(&digests.len()).then_some((source, digests))
}

struct Removal {
    source: String,
    namespace: String,
    signer: String,
    authority: u64,
    /// Whether it counts as from one of the owner's devices.
    owners: bool,
    clock: u64,
}

/// An index of authenticated removal requests, including ones received ahead of their imports.
#[derive(Default)]
pub(super) struct Removals(BTreeMap<String, Vec<Arc<Removal>>>);

impl Removals {
    pub(super) fn add(&mut self, record: &Judged) -> bool {
        let Some(plain) = &record.plaintext else {
            return false;
        };
        if plain["kind"] != KIND
            || !record.folded
            || record.level != Some(Level::Write)
            || record.outcome != Outcome::Admitted
            || record.live
        {
            return false;
        }
        let (Some(author), Some(namespace), Some((source, digests))) =
            (&record.author, &record.namespace, named(&plain["payload"]))
        else {
            return false;
        };
        let request = Arc::new(Removal {
            signer: author.clone(),
            namespace: namespace.clone(),
            source: source.into(),
            authority: record.authority,
            owners: record.owners,
            clock: record.clock,
        });
        for digest in digests {
            self.0
                .entry(digest.into())
                .or_default()
                .push(request.clone());
        }
        true
    }

    pub(super) fn covers(&self, auth: &RecordAuthority, record: &Judged) -> bool {
        let Some(requests) = record.digest.as_ref().and_then(|d| self.0.get(d)) else {
            return false;
        };
        let Some(plain) = &record.plaintext else {
            return false;
        };
        requests.iter().any(|request| {
            record.namespace.as_ref() == Some(&request.namespace)
                && record.authority <= request.authority
                && record.clock < request.clock
                && plain["kind"] == crate::imports::BATCH_KIND
                && plain["payload"]["evidence"]["sourceLibrary"] == request.source
                && may_remove(
                    auth,
                    &request.signer,
                    record.author.as_ref() == Some(&request.signer),
                    (request.authority, request.owners),
                    &request.namespace,
                    &plain["payload"],
                )
        })
    }
}

// The marker is an ordinary signed write. Check its effective child kinds, payload conditions
// and field writers as well, against the authority cited by that write.
fn may_remove(
    auth: &RecordAuthority,
    signer: &str,
    made: bool,
    (seq, linked): (u64, bool),
    namespace: &str,
    batch: &Value,
) -> bool {
    let Some(member) = auth.member(signer) else {
        return false;
    };
    let Some(scope) = member.record_entry_at(namespace, seq) else {
        return false;
    };
    matches!(member.request.kind, MemberKind::App | MemberKind::Device)
        && batch["children"].as_array().is_some_and(|children| {
            children.iter().all(|child| {
                let kind = child["kind"].as_str().unwrap_or("");
                admit_opened(child, scope, &member.terms) == Admission::Admitted
                    && (linked || !crate::imports::is_display_name(namespace, kind))
                    && (auth.kinds(namespace).is_none()
                        || crate::imports::blob_kind(kind)
                        || auth
                            .state()
                            .kind_at(namespace, kind, seq)
                            .is_some_and(|document| {
                                document.can_retract(&child["payload"], signer, linked, made)
                            }))
            })
        })
}

impl Account {
    fn imported_publications(&self, source: &str) -> Result<BTreeMap<String, BTreeSet<String>>> {
        require(
            is_lower_hex(source, 64) && source != self.id().as_str(),
            "Choose a different source library.",
        )?;
        self.require_writable()?;
        let mut selected: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let readable: BTreeSet<_> = self
            .d
            .auth
            .namespaces()
            .iter()
            .filter(|ns| {
                self.scope
                    .as_ref()
                    .is_none_or(|scope| scope.contains(ns.as_str()))
                    && self
                        .authorize(ns, crate::v05::terms::Access::Read)
                        .is_none()
            })
            .map(String::as_str)
            .collect();
        for record in &self.d.judgement.records {
            if record
                .namespace
                .as_deref()
                .is_some_and(|ns| readable.contains(ns))
                && matches!(record.outcome, Outcome::Held(_) | Outcome::NewerFormat)
                && !self.d.auth.stands_alone(record)
            {
                return Err(Failure::Unavailable(
                    "Some records in this library still need to be verified.".into(),
                ));
            }
            let (Some(plain), Some(ns), Some(digest)) =
                (&record.plaintext, &record.namespace, &record.digest)
            else {
                continue;
            };
            let batch = &plain["payload"];
            if record.outcome != Outcome::Admitted
                || !record.folded
                || plain["kind"] != crate::imports::BATCH_KIND
                || batch["evidence"]["sourceLibrary"] != source
                || self.d.removals.covers(&self.d.auth, record)
            {
                continue;
            }
            let Some(fold) = self.d.folded.get(ns) else {
                continue;
            };
            let Some(key) = batch["key"].as_str() else {
                continue;
            };
            let Some(bound) = fold.fold.state.publication_digest(key) else {
                continue;
            };
            let bytes =
                crate::records::canonical(batch).map_err(|error| crate::v05::malformed(error.0))?;
            if bound != crate::records::digest(&bytes) {
                continue;
            }
            let seq = self.d.auth.authority_seq();
            if self
                .authorize(ns, crate::v05::terms::Access::Write)
                .is_some()
                || !may_remove(
                    &self.d.auth,
                    self.identity().id(),
                    record.author.as_deref() == Some(self.identity().id()),
                    (seq, self.d.auth.state().member_is_controller_at(self.identity().id(), seq)),
                    ns,
                    batch,
                )
            {
                return Err(Failure::Refused(Reason::NotGranted));
            }
            selected
                .entry(ns.clone())
                .or_default()
                .insert(digest.clone());
        }
        // A preview also checks the marker itself. Some keys may write the child kind but
        // their signed write rules exclude this operation or require different payload fields.
        if !selected.is_empty() {
            let member = self
                .d
                .auth
                .member(self.identity().id())
                .ok_or(Failure::Refused(Reason::NotGranted))?;
            for (ns, digests) in &selected {
                let scope = member
                    .record_entry_at(ns, self.d.auth.authority_seq())
                    .ok_or(Failure::Refused(Reason::NotGranted))?;
                self.d.check_take_back(ns, digests)?;
                let ordered: Vec<_> = digests.iter().collect();
                for group in ordered.chunks(TAKE_BACK_LIMIT) {
                    let marker = json!({"kind": KIND, "payload": removal_payload(source, group)});
                    if admit_opened(&marker, scope, &member.terms) != Admission::Admitted {
                        return Err(Failure::Refused(Reason::NotGranted));
                    }
                }
            }
        }
        Ok(selected)
    }

    /// The number of verified import publications to retract in each readable collection.
    pub fn take_back_plan(&self, source_library: &str) -> Result<BTreeMap<String, usize>> {
        Ok(self.take_back_review(source_library)?.0)
    }

    /// Counts and a review token for this signer, verified history and exact publications.
    /// Compare the token again before the first write, even when the counts match.
    pub fn take_back_review(
        &self,
        source_library: &str,
    ) -> Result<(BTreeMap<String, usize>, String)> {
        let selected = self.imported_publications(source_library)?;
        let revisions: BTreeMap<_, _> = selected.keys().map(|ns| (ns, self.revision(ns))).collect();
        let review = digest(&canonical(&json!({
            "kind": KIND, "sourceLibrary": source_library, "keptLibrary": self.id().as_str(),
            "identity": self.identity(), "head": self.head(), "revisions": revisions,
            "publications": selected,
        }))?);
        let counts = selected
            .into_iter()
            .map(|(ns, set)| (ns, set.len()))
            .collect();
        Ok((counts, review))
    }

    pub(crate) fn take_back_payload(&self, namespace: &str, source_library: &str) -> Result<Value> {
        let mut matches = self.imported_publications(source_library)?;
        let digests = matches.remove(namespace).unwrap_or_default();
        require(
            !digests.is_empty(),
            "No records from this library remain here.",
        )?;
        let digests: Vec<_> = digests.iter().take(TAKE_BACK_LIMIT).collect();
        Ok(removal_payload(source_library, &digests))
    }
}

fn removal_payload(source: &str, digests: &[&String]) -> Value {
    json!({"sourceLibrary": source, "publications": digests})
}
