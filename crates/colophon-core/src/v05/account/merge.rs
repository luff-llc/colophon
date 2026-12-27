//! What comes in after another library's records, so that the newest change stands wherever both say something about one
//! thing ([`crate::merge`] has the rule). It is worked out from the kept library alone: a run that was cut short goes on,
//! and one that is done finds nothing.
use super::imports::{evidence_key, output_id, ImportBatch, ImportChild, PreparedImports, Written};
use super::unsent::LibraryWrite;
use super::{model_kind, Account};
use crate::domain::ProjectionState;
use crate::merge::{Change, Difference, Merge, Place, Says, Side, Summary, Word};
use crate::v05::encoding::{canonical, digest, parse_date};
use crate::v05::kinds::{KindState, Kinds, Merge as Rule};
use crate::v05::Result;
use serde_json::{json, Map, Value};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// How many differences a preview names.
const SHOWN: usize = 50;
/// How many times to ask [`Account::to_settle`] at most: what it still answers then can't be settled by a write.
pub const ROUNDS: usize = 8;
/// The one field of a record whose kind replaces it whole.
const WHOLE: &str = "";

/// What a change of a declared kind says: each field for itself, or the whole record where its kind replaces.
fn says(kinds: &Kinds, change: &Change<'_>) -> Option<Says> {
    let kind = kinds.get(change.kind)?;
    let fields = change.payload.as_object()?;
    let id = fields.get("id")?.as_str()?;
    let place: Place = (id.to_owned(), Cow::Owned(kind.name.clone()));
    let said = fields.iter().filter(|(name, _)| *name != "id" && Some(name.as_str()) != kind.basis());
    let sets = match kind.merge {
        Rule::Append => return None,
        Rule::Replace => {
            let whole: Map<_, _> = said.map(|(name, value)| (name.clone(), value.clone())).collect();
            vec![(place, Cow::Borrowed(WHOLE), Value::Object(whole))]
        }
        Rule::Fields => said.map(|(name, value)| (place.clone(), Cow::Owned(name.clone()), value.clone())).collect(),
    };
    Some(Says { sets, ..Says::default() })
}

/// The write of a declared kind that makes `words` stand, unless they do.
fn settle_record(kinds: &Kinds, state: &KindState, (id, name): &Place, words: &[Word]) -> Option<(String, Value)> {
    let kind = kinds.get(name)?;
    let stands = state.stands(name, id).map(|(fields, _)| fields).unwrap_or_default();
    let says_now = |field: &str| stands.get(field).cloned().unwrap_or(Value::Null);
    let mut payload = Map::new();
    if kind.merge == Rule::Replace {
        let whole = words.first()?.newest.as_object()?;
        let names: BTreeSet<_> = whole.keys().chain(stands.keys()).filter(|n| Some(n.as_str()) != kind.basis()).collect();
        if names.into_iter().all(|n| whole.get(n).unwrap_or(&Value::Null) == &says_now(n)) {
            return None;
        }
        payload.clone_from(whole);
    } else {
        payload.extend(words.iter()
            .filter(|word| says_now(&word.field) != word.newest)
            .map(|word| (word.field.to_string(), word.newest.clone())));
        if payload.is_empty() {
            return None;
        }
    }
    if let Some(basis) = kind.basis().filter(|_| kind.needs_basis(payload.keys().map(String::as_str))) {
        payload.insert(basis.to_owned(), state.latest(name, id)?.into());
    }
    payload.insert("id".into(), id.as_str().into());
    Some((name.to_string(), Value::Object(payload)))
}

/// How the import of a newest word names itself, beside the other library's change that it settles: this, then which
/// place and kind it is of.
const NEWEST: &str = "newest ";

/// Which library a write is a word of, and when it was made. A newest word said again is this library's.
fn whose(write: &LibraryWrite) -> (Option<&str>, Option<i64>) {
    let Some(evidence) = &write.from else { return (None, parse_date(&write.op.created)) };
    let again = evidence["sourceOutput"].as_str().is_some_and(|output| output.starts_with(NEWEST));
    // An import from before writers were carried has the date it came in on.
    let made = evidence["written"]["created"].as_str().unwrap_or(&write.op.created);
    (evidence["sourceLibrary"].as_str().filter(|_| !again), parse_date(made))
}

impl Account {
    fn says(&self, ns: &str, change: &Change<'_>, side: &Side) -> Option<Says> {
        match self.d.auth.kinds(ns) {
            Some(kinds) => says(&kinds, change),
            None => self.modules().module(ns)?.says(change, side),
        }
    }

    /// Everything this library shows of `ns`, read as the words of the libraries it came from.
    fn words(&self, ns: &str, writes: &[LibraryWrite]) -> Merge {
        let mut merge = Merge::default();
        for write in writes {
            let (library, made_ms) = whose(write);
            let change = Change { id: &write.op.id, kind: &write.op.kind, payload: &write.op.payload, made_ms, library };
            merge.read(&change, |side| self.says(ns, &change, side));
        }
        merge
    }

    /// The things in `spaces` that this library holds other than from `source`, by namespace and ID, but for those it
    /// removed itself.
    pub(super) fn used_here(&self, source: &str, spaces: BTreeSet<&str>) -> BTreeSet<(String, String)> {
        let mut used = BTreeSet::new();
        for ns in spaces {
            let module = self.modules().module(ns);
            for write in self.library_writes(ns).iter().filter(|write| whose(write).0 != Some(source)) {
                let Some(id) = write.op.payload["id"].as_str() else { continue };
                let thing = (ns.to_owned(), id.to_owned());
                if module.is_some_and(|m| m.removes(&write.op.kind)) {
                    used.remove(&thing);
                } else {
                    used.insert(thing);
                }
            }
        }
        used
    }

    /// What to bring in after the records of the library `source`, so that the newest change stands wherever both say
    /// something about one thing, whichever of the two it was made in. Each is the newest word said again, with its own
    /// date and writer, on top of the other library's change that came after it here. Publish them like the records
    /// themselves, and ask again until none is left, [`ROUNDS`] times at most: some wait for another. What this key may
    /// not bring in is left out. Taking back what `source` brought takes these back too.
    pub fn to_settle(&self, source: &str) -> Result<Vec<(String, ImportBatch)>> {
        let mut out = Vec::new();
        for ns in self.d.auth.namespaces() {
            let Some(folded) = self.d.folded.get(ns).filter(|_| self.access(ns).is_none()) else { continue };
            let writes = self.library_writes(ns);
            if !writes.iter().any(|write| whose(write).0 == Some(source)) {
                continue;
            }
            let by_id: HashMap<&str, &LibraryWrite> = writes.iter().map(|write| (write.op.id.as_str(), write)).collect();
            let (mut places, before) = (self.words(ns, &writes).since(source), out.len());
            // What a queue takes from the other one goes by what is finished, so that is settled first.
            places.sort_by_key(|((_, component), _)| component == "queue");
            for (place, words) in places {
                if place.1 == "queue" && out.len() > before {
                    break;
                }
                let state = &folded.fold.state;
                let write = match &state.projection {
                    ProjectionState::Kinds { state, .. } => settle_record(state.kinds(), state, &place, &words),
                    ProjectionState::Module(state) => state.settle(&place, &words),
                    ProjectionState::Unknown => None,
                };
                let newest = words.iter().max_by_key(|word| word.made_ms);
                let (Some((kind, payload)), Some(word)) = (write, newest) else { continue };
                let (Some(said), Some(over)) = (by_id.get(word.said_by.as_str()), by_id.get(word.theirs.as_str())) else { continue };
                let Some(batch) = self.said_again(ns, &place, kind, payload, said, over)? else { continue };
                let declared = self.d.auth.kinds(ns);
                let document = declared.as_ref().and_then(|kinds| kinds.get(&batch.children[0].kind));
                if state.publication_digest(&batch.key).is_none()
                    && self.permits_bring_in_batch(ns, &batch)
                    && state.validate_import(&batch, document).is_ok()
                {
                    out.push((ns.clone(), batch));
                }
            }
        }
        Ok(out)
    }

    /// The import that says again what `said` said, on top of `over`: named after that one, so that two devices that
    /// settle at once write the same.
    fn said_again(
        &self,
        ns: &str,
        place: &Place,
        kind: String,
        payload: Value,
        said: &LibraryWrite,
        over: &LibraryWrite,
    ) -> Result<Option<ImportBatch>> {
        let written = match said.from.as_ref().map(|evidence| &evidence["written"]).filter(|written| written.is_object()) {
            Some(written) => written.clone(),
            None => json!(Written {
                author: said.op.author.clone(),
                label: crate::v05::names::shown(&said.op.author_label),
                kind: self.d.auth.member(&said.op.author)
                    .map_or(crate::model::MemberKind::Device, |member| model_kind(&member.request.kind)),
                created: said.op.created.clone(),
            }),
        };
        let Some(mut evidence) = over.from.clone() else { return Ok(None) };
        let of = digest(&canonical(&json!([place.0, place.1, kind, evidence["sourceOutput"]]))?);
        evidence["sourceOutput"] = format!("{NEWEST}{}", &of[..32]).into();
        evidence["kind"] = kind.as_str().into();
        evidence["written"] = written;
        let Some(key) = evidence_key(&evidence, ns) else { return Ok(None) };
        Ok(Some(ImportBatch {
            key,
            evidence,
            children: vec![ImportChild { key: "0".into(), kind, payload, baseline: false }],
            alternatives: Vec::new(),
            identities: BTreeMap::new(),
            blobs: Vec::new(),
        }))
    }

    /// How the things that both libraries hold come together, if `prepared` comes in from `source`.
    pub(super) fn merge_plan(&self, source: &str, prepared: &PreparedImports) -> (Summary, Vec<Difference>) {
        let (mut summary, mut shown) = (Summary::default(), Vec::new());
        let spaces: BTreeSet<_> = prepared.writes.iter().map(|(ns, _)| ns.as_str()).collect();
        let used = self.used_here(source, spaces.clone());
        for ns in spaces {
            let mut merge = self.words(ns, &self.library_writes(ns));
            for (_, batch) in prepared.writes.iter().filter(|(space, _)| space == ns) {
                let created = batch.evidence["written"]["created"].as_str().unwrap_or_default();
                for child in &batch.children {
                    let id = output_id(self.id().projection_id(), ns, &batch.key, &child.key).unwrap_or_default();
                    let change = Change {
                        id: &id,
                        kind: &child.kind,
                        payload: &child.payload,
                        made_ms: parse_date(created),
                        library: Some(source),
                    };
                    merge.read(&change, |side| self.says(ns, &change, side));
                }
            }
            let both = prepared.shared.iter()
                .filter(|(space, _, id)| space == ns && used.contains(&(space.clone(), id.clone())))
                .map(|(_, _, id)| id.clone());
            summary.add(ns, &merge.since(source), both, &mut shown, SHOWN);
        }
        summary.to_pick = prepared.choices_expected;
        (summary, shown)
    }
}
