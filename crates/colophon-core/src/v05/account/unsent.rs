//! What this device wrote under an earlier key of its own and the library never took (§9.5). A device that was
//! removed goes on with a new key, and what it had not sent when it was removed stays with it: no home takes the old
//! signatures, and nobody is shown them. The person is shown each such change and picks. The new key then writes the
//! picked ones as changes of its own, with today's date, in their old order. One that names another that was written
//! again names the new one. One that no longer fits is left as it is, with the reason.
//!
//! The host says which earlier keys were this device's own ([`Unsent::earlier`]), from its own store. A name or the
//! library's history is no proof of that.
use super::{Account, PendingAction};
use crate::blobs::BlobManifest;
use crate::domain::{ProjectionState, State};
use crate::model::OperationView;
use crate::v05::encoding::{from_signed, parse_date};
use crate::v05::records::{
    admit_opened, kept_of_section, Admission, HeldRecord, KeptSet, Level, OperationHeader, Outcome, Walk,
};
use crate::v05::write::format_date;
use crate::v05::{suggest, Failure, Reason, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// What the host knows that the library doesn't say.
#[derive(Clone, Copy, Debug)]
pub struct Unsent<'a> {
    /// The earlier keys this device noted as its own. One that is still let in is passed over.
    pub earlier: &'a [String],
    /// Records of this library kept in another folder, as they are stored.
    pub apart: &'a [HeldRecord],
    /// What was written again so far: the old ID and the new one, noted before the new record is stored. A note whose
    /// record is held nowhere is of a run that was cut short, and counts for nothing. So does one that names a record this
    /// device didn't write.
    pub again: &'a BTreeMap<String, String>,
}

/// Why a change can't be written again as things stand.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnsentRefusal {
    /// `notAllowed`: this device may not write it. `outdated`: the record is another one now. `rule`: a rule of its
    /// kind. `needs`: a change it builds on isn't there. `fileMissing`: its file isn't whole here. `newer`: something
    /// newer was written than the person was shown. `libraryAct`: an answer or an import, which is made anew.
    /// `invalid`: the section has no such record.
    pub code: String,
    /// More, for whoever looks into it.
    pub detail: String,
}

/// What someone wrote in the library to the record a change is of, after what the change was made on.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewerWrite {
    /// The operation. The newest, where there are more.
    pub operation: String,
    /// Who wrote it.
    pub author: String,
    /// Their name in the library.
    pub author_label: String,
    /// When.
    pub created: String,
    /// The fields the change would put something else into, with what each says now.
    pub replaces: Map<String, Value>,
    /// Names every such write, not only the newest: a yes is to go over these and no others.
    pub mark: String,
}

/// One change the library never took.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnsentChange {
    /// Its ID: what the person picks it by.
    pub id: String,
    /// Its section.
    pub namespace: String,
    /// Its kind.
    pub kind: String,
    /// What it says.
    pub payload: Value,
    /// Whether it was a suggestion, and will be one again.
    pub suggestion: bool,
    /// When it was first written. What is written again carries the date it is written on.
    pub created: String,
    /// The changes in this list that have to go with it: what it names, its file, what made its record.
    pub needs: Vec<String>,
    /// What it would go over. The person has to be shown this before they say yes.
    pub newer: Option<NewerWrite>,
    /// Why it can't be written again, if everything it needs were.
    pub refused: Option<UnsentRefusal>,
    /// Something this device wrote since is measured from its clock, and has no effect for others until this one is picked
    /// or the clocks at the home have caught up.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub holds_back: bool,
}

/// What an earlier key of this device wrote and the library never took.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnsentChanges {
    /// Oldest first.
    pub changes: Vec<UnsentChange>,
    /// How many more there are in each section that this device may not read now, or can't open.
    pub unreadable: BTreeMap<String, u64>,
    /// How many more there are in each section that this device can't call its own unsent ones: a home has them and
    /// the removal didn't keep them, or it isn't known yet whether it did.
    pub unsettled: BTreeMap<String, u64>,
    /// How many changes no home has, by the earlier key that wrote them, where the library still lets that key in. They
    /// aren't listed, because whoever has the key may still send them. Once the key is removed they are. Empty while no
    /// home has said what it holds, too high while one has not said all of it, and without those of sections this device
    /// may not read.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub waiting: BTreeMap<String, u64>,
}

/// The next change to write again.
pub struct UnsentStep {
    /// The picked changes that were passed over, and why. They stay in the list.
    pub refused: Vec<(String, UnsentRefusal)>,
    /// The write. The host notes both its IDs ([`super::ActionInfo::again`], for [`Unsent::again`]) before it stores it.
    pub next: Option<PendingAction>,
}

/// Whether a file is whole here, or why it can't be published.
pub(crate) type FileCheck<'a> = dyn Fn(&str, &BlobManifest) -> Result<Option<UnsentRefusal>> + 'a;

struct Found {
    header: OperationHeader,
    kind: String,
    payload: Value,
}

/// What an earlier key can have seen of a section before it wrote what it never sent.
#[derive(Clone, Copy)]
struct Floor {
    /// A write by someone else with this clock or a later one can be news to it.
    clock: u64,
    /// So can one with this date or a later one, whatever its clock.
    created_ms: i64,
}

/// A write the library shows, with where it stands in the section's order and the clock it took effect at: for a
/// suggestion that is when it was accepted.
struct LibraryWrite {
    op: OperationView,
    at: usize,
    clock: u64,
}

struct Gathered {
    /// By section and earlier key.
    floors: BTreeMap<(String, String), Floor>,
    unsettled: BTreeMap<String, u64>,
    /// By section, in the order they were written.
    left: Vec<Found>,
    /// The IDs of what was written again, and of the records of a suggestion, with the new ones.
    renamed: BTreeMap<String, String>,
    /// The paths of those written again.
    written: BTreeSet<String>,
    unreadable: BTreeMap<String, u64>,
}

pub(crate) fn refusal(code: &str, detail: impl Into<String>) -> UnsentRefusal {
    UnsentRefusal { code: code.into(), detail: detail.into() }
}

/// What a failed check says to the person, or the failure where it says nothing about the change.
fn refused(why: Failure) -> Result<UnsentRefusal> {
    match why {
        Failure::Refused(Reason::Outdated) => Ok(refusal("outdated", "the record was written since")),
        Failure::Refused(reason) if [Reason::OutOfScope, Reason::NotGranted].contains(&reason) => {
            Ok(refusal("notAllowed", reason.as_str()))
        }
        Failure::Rule(detail) => Ok(refusal("rule", detail)),
        Failure::Malformed(detail) => Ok(refusal("invalid", detail)),
        other => Err(other),
    }
}

impl Account {
    /// What an earlier key of this device wrote, that the library never took and this device may read today. Only
    /// after a pass in which a home gave everything it holds: a record that only didn't arrive yet looks the same.
    pub(crate) fn unsent_changes(
        &self,
        of: Unsent<'_>,
        file: &FileCheck<'_>,
        at_a_home: &dyn Fn(&str) -> bool,
    ) -> Result<UnsentChanges> {
        let gathered = self.gather_unsent(of, at_a_home)?;
        let ours: BTreeSet<&str> = gathered.renamed.values().map(String::as_str).collect();
        let mut trials: BTreeMap<String, (State, u64)> = BTreeMap::new();
        let mut stopped: BTreeSet<String> = BTreeSet::new();
        let mut changes = Vec::new();
        for (at, found) in gathered.left.iter().enumerate() {
            let needs = self.needs_of(found, &gathered.left[..at]);
            let ns = &found.header.namespace;
            if !trials.contains_key(ns) {
                let clock = self.d.windex.highest.get(ns).copied().unwrap_or(0);
                trials.insert(ns.clone(), (self.d.trial(ns)?, clock));
            }
            let (state, clock) = trials.get_mut(ns).ok_or_else(|| Failure::Unavailable("section".into()))?;
            let mut payload = found.payload.clone();
            super::lost::rename(&mut payload, &gathered.renamed);
            self.on_what_stands(ns, &found.kind, &mut payload, state);
            let refused = if let Some(first) = needs.iter().find(|id| stopped.contains(*id)) {
                Some(refusal("needs", first.clone()))
            } else if let Some(why) = found.file_refusal(file)? {
                Some(why)
            } else {
                *clock += 1;
                self.try_unsent(found, &payload, state, *clock)?
            };
            if refused.is_some() {
                stopped.extend(super::lost::ids(&found.header.id, &found.operation()));
            }
            changes.push(UnsentChange {
                id: found.header.id.clone(),
                namespace: ns.clone(),
                kind: found.kind.clone(),
                payload: found.payload.clone(),
                suggestion: found.header.level == Level::Propose,
                created: found.header.created.0.clone(),
                needs,
                newer: self.newer_write(found, &gathered, &ours),
                refused,
                holds_back: false,
            });
        }
        Ok(UnsentChanges { changes, unreadable: gathered.unreadable, unsettled: gathered.unsettled, waiting: BTreeMap::new() })
    }

    /// [`UnsentChanges::waiting`], once a home said what it holds. `at_a_home` as for [`Self::unsent_changes`].
    pub(crate) fn waits_on_let_in(&self, of: Unsent<'_>, at_a_home: &dyn Fn(&str) -> bool) -> BTreeMap<String, u64> {
        let earlier: BTreeMap<&str, &[u8]> = of.earlier.iter().filter(|id| *id != self.me.id()).filter_map(|id| {
            let member = self.d.auth.member(id).filter(|m| m.revoked_seq.is_none())?;
            Some((id.as_str(), member.request.signing.as_slice()))
        }).collect();
        let mut out: BTreeMap<String, u64> = BTreeMap::new();
        if earlier.is_empty() {
            return out;
        }
        let mut held: BTreeSet<&str> = BTreeSet::new();
        for judged in &self.d.judgement.records {
            held.extend(judged.id.as_deref());
            let author = judged.author.as_deref().filter(|author| earlier.contains_key(author));
            let (Some(author), Some(ns)) = (author, &judged.namespace) else { continue };
            // One that is refused has no effect wherever it goes.
            let counts = !judged.live && matches!(judged.outcome, Outcome::Admitted | Outcome::Held(_));
            if counts && !at_a_home(&judged.path) && self.access(ns).is_none() {
                *out.entry(author.to_owned()).or_default() += 1;
            }
        }
        for record in of.apart {
            let Ok((header, envelope)) = OperationHeader::parse(&record.bytes) else { continue };
            let Some(signing) = earlier.get(header.author.as_str()) else { continue };
            if header.live.is_none()
                && header.account == *self.id()
                && header.check_path(&record.path).is_ok()
                && OperationHeader::verify(&envelope, signing).is_ok()
                && !at_a_home(&record.path)
                && self.access(&header.namespace).is_none()
                && !held.contains(header.id.as_str())
            {
                *out.entry(header.author).or_default() += 1;
            }
        }
        out
    }

    /// The paths of those that `of.again` says were written again, where the new record says the same. The host's note
    /// alone is not enough to let a record go.
    pub(crate) fn written_again(&self, of: Unsent<'_>, at_a_home: &dyn Fn(&str) -> bool) -> Result<BTreeSet<String>> {
        Ok(if of.again.is_empty() { BTreeSet::new() } else { self.gather_unsent(of, at_a_home)?.written })
    }

    /// Whether the record `new` of `ns` says what `old` said, but for what it was based on and the IDs that are new.
    fn says_the_same(&self, old: &Found, new: &str, renamed: &BTreeMap<String, String>) -> bool {
        let ns = &old.header.namespace;
        let v1 = self.d.auth.state().is_v1();
        let of_ns = self.d.judgement.records.iter().zip(&self.records).filter(|(j, _)| j.namespace.as_ref() == Some(ns));
        of_ns.filter(|(j, _)| j.id.as_deref() == Some(new)).any(|(_, record)| {
            let Ok((header, _)) = OperationHeader::parse(&record.bytes) else { return false };
            let said = self.d.keys.get(&header.account, ns, header.epoch).and_then(|key| key.open(&header, v1).ok());
            let Some(mut said) = said.filter(|_| header.level == old.header.level) else { return false };
            let (mut now, mut before) = (said["payload"].take(), old.payload.clone());
            super::lost::rename(&mut before, renamed);
            super::lost::rename(&mut now, renamed);
            for payload in [&mut now, &mut before] {
                self.each_record(ns, &old.kind, payload, &mut |kind, fields| {
                    if let Some(basis) = self.d.auth.kinds(ns).and_then(|kinds| kinds.get(kind)).and_then(|kind| kind.basis()) {
                        fields.remove(basis);
                    }
                });
            }
            said["kind"] == old.kind.as_str() && now == before
        })
    }

    /// Write again the oldest of `picked` that is left and still fits. Only when the person asks: `picked` has the ID
    /// of each change they picked, with the mark of what they were shown it goes over ([`NewerWrite::mark`]). Call it
    /// again after each, with the new ID noted, until there is no next.
    pub(crate) fn begin_unsent(
        &self,
        of: Unsent<'_>,
        file: &FileCheck<'_>,
        at_a_home: &dyn Fn(&str) -> bool,
        picked: &BTreeMap<String, Option<String>>,
        seed: [u8; 32],
    ) -> Result<UnsentStep> {
        self.require_writable()?;
        let gathered = self.gather_unsent(of, at_a_home)?;
        let ours: BTreeSet<&str> = gathered.renamed.values().map(String::as_str).collect();
        let mut out = UnsentStep { refused: Vec::new(), next: None };
        for (at, found) in gathered.left.iter().enumerate() {
            let id = &found.header.id;
            let Some(shown) = picked.get(id) else { continue };
            // What is still in the list was not written again.
            if let Some(first) = self.needs_of(found, &gathered.left[..at]).into_iter().next() {
                out.refused.push((id.clone(), refusal("needs", first)));
                continue;
            }
            if let Some(newer) = self.newer_write(found, &gathered, &ours).filter(|n| Some(&n.mark) != shown.as_ref()) {
                out.refused.push((id.clone(), refusal("newer", newer.operation)));
                continue;
            }
            if let Some(why) = library_act(&found.kind).map_or_else(|| found.file_refusal(file), |why| Ok(Some(why)))? {
                out.refused.push((id.clone(), why));
                continue;
            }
            let (ns, mut payload) = (&found.header.namespace, found.payload.clone());
            super::lost::rename(&mut payload, &gathered.renamed);
            self.on_what_stands(ns, &found.kind, &mut payload, &self.d.trial(ns)?);
            match self.prepare_record(ns, &found.kind, payload, found.header.level, None, seed) {
                Ok(Ok(mut action)) => {
                    action.writes_again(id, found.header.path())?;
                    out.next = Some(action);
                    return Ok(out);
                }
                Ok(Err(denial)) => out.refused.push((id.clone(), refusal("notAllowed", denial.detail))),
                Err(why) => out.refused.push((id.clone(), refused(why)?)),
            }
        }
        Ok(out)
    }

    /// `at_a_home`: whether a home is known to have the record at a path. One that got there was sent, by this device or
    /// by whoever else had its key, and is not this device's to bring back.
    fn gather_unsent(&self, of: Unsent<'_>, at_a_home: &dyn Fn(&str) -> bool) -> Result<Gathered> {
        let me = self.me_member()?;
        // An earlier key that is still let in sends what it wrote itself.
        let earlier: BTreeMap<&str, &[u8]> = of.earlier.iter().filter(|id| **id != me).filter_map(|id| {
            let member = self.d.auth.member(id).filter(|m| m.revoked_seq.is_some())?;
            Some((id.as_str(), member.request.signing.as_slice()))
        }).collect();
        let mut held: BTreeSet<&str> = BTreeSet::new();
        // What this device wrote, by its keys now and before, and in which section. A note that names another's record, or
        // one elsewhere, is no note of what it wrote again.
        let mut own: BTreeMap<String, String> = BTreeMap::new();
        let ours = |author: &str| author == me || of.earlier.iter().any(|id| id == author);
        // Each one that isn't in effect, and whether it is still open what becomes of it.
        let mut found: BTreeMap<(u64, String, String), (OperationHeader, bool)> = BTreeMap::new();
        let mut keep = |header: OperationHeader, open: bool| {
            found.insert((header.clock, header.author.clone(), header.id.clone()), (header, open));
        };
        let mut chains: BTreeMap<String, Walk> = BTreeMap::new();
        let mut taken: BTreeSet<(String, String, u64)> = BTreeSet::new();
        for (judged, record) in self.d.judgement.records.iter().zip(&self.records) {
            let Some(id) = judged.id.as_deref() else { continue };
            held.insert(id);
            if let (Some(_), Some(ns)) = (judged.author.as_deref().filter(|author| ours(author)), &judged.namespace) {
                own.insert(id.to_owned(), ns.clone());
            }
            let author = judged.author.as_deref().filter(|author| earlier.contains_key(author));
            let (Some(author), Some(ns), Some(digest)) = (author, &judged.namespace, &judged.digest) else { continue };
            chains.insert(digest.clone(), Walk {
                author: author.to_owned(),
                namespace: ns.clone(),
                previous: judged.previous.clone(),
                live: judged.live,
            });
            match judged.outcome {
                _ if judged.live => {}
                Outcome::Admitted => {
                    taken.insert((ns.clone(), author.to_owned(), judged.clock));
                }
                Outcome::Held("revokedBackdated") | Outcome::Refused("revoked" | "expired") => {
                    keep(OperationHeader::parse(&record.bytes)?.0, at_a_home(&record.path));
                }
                Outcome::Held("unavailable") => keep(OperationHeader::parse(&record.bytes)?.0, true),
                _ => {}
            }
        }
        let mut apart = Vec::new();
        for record in of.apart {
            let Ok((header, envelope)) = OperationHeader::parse(&record.bytes) else { continue };
            let Some(signing) = earlier.get(header.author.as_str()) else { continue };
            if header.live.is_none()
                && header.account == *self.id()
                && header.check_path(&record.path).is_ok()
                && OperationHeader::verify(&envelope, signing).is_ok()
            {
                chains.insert(header.digest(), Walk {
                    author: header.author.clone(),
                    namespace: header.namespace.clone(),
                    previous: header.previous.clone(),
                    live: false,
                });
                if !held.contains(header.id.as_str()) {
                    apart.push((header, &record.path));
                }
            }
        }
        // What the removal kept was taken, also where no home gives it to this device: this device may not read the
        // section any more, or a home stopped serving it one by one.
        let mut removals: BTreeMap<(String, String), Option<KeptSet>> = BTreeMap::new();
        for (header, path) in apart {
            let removal = removals.entry((header.namespace.clone(), header.author.clone())).or_insert_with(|| {
                kept_of_section(&self.d.auth, &header.author, &header.namespace, &chains)
            });
            let open = removal.as_ref().is_none_or(|removal| removal.incomplete);
            if removal.as_ref().is_some_and(|removal| removal.digests.contains(&header.digest())) {
                taken.insert((header.namespace.clone(), header.author.clone(), header.clock));
            } else {
                let open = open || at_a_home(path);
                keep(header, open);
            }
        }
        let mut floors: BTreeMap<(String, String), Floor> = BTreeMap::new();
        for (header, _) in found.values() {
            let of = (header.namespace.clone(), header.author.clone());
            let floor = floors.entry(of).or_insert(Floor { clock: header.clock, created_ms: header.created.1 });
            floor.clock = floor.clock.min(header.clock);
            floor.created_ms = floor.created_ms.min(header.created.1);
        }
        // A clock is one above the highest the key had seen. Where that was its own write, it says nothing of others.
        for ((ns, author), floor) in &mut floors {
            while floor.clock > 1 && taken.contains(&(ns.clone(), author.clone(), floor.clock - 1)) {
                floor.clock -= 1;
            }
        }
        own.extend(found.values().map(|(h, _)| (h.id.clone(), h.namespace.clone())));
        let mut out = Gathered {
            floors,
            unsettled: BTreeMap::new(),
            left: Vec::new(),
            renamed: BTreeMap::new(),
            written: BTreeSet::new(),
            unreadable: BTreeMap::new(),
        };
        let mut again = Vec::new();
        for (header, open) in found.into_values() {
            let ns = &header.namespace;
            let written = of.again.get(&header.id).filter(|new| **new != header.id && own.get(*new) == Some(ns));
            if open && written.is_none() {
                *out.unsettled.entry(ns.clone()).or_default() += 1;
                continue;
            }
            let key = self.d.keys.get(&header.account, ns, header.epoch).filter(|_| self.access(ns).is_none());
            let Some(mut said) = key.and_then(|key| key.open(&header, self.d.auth.state().is_v1()).ok()) else {
                if written.is_none() {
                    *out.unreadable.entry(ns.clone()).or_default() += 1;
                }
                continue;
            };
            let kind = said["kind"].as_str().unwrap_or_default().to_owned();
            let one = Found { kind, payload: said["payload"].take(), header };
            if let Some(new) = written {
                let operation = one.operation();
                let olds = super::lost::ids(&one.header.id, &operation);
                out.renamed.extend(olds.into_iter().zip(super::lost::ids(new, &operation)));
                again.push((one, new));
                continue;
            }
            // The library has the file already.
            let file = one.manifest().map(|m| m.descriptor.digest);
            if file.is_some_and(|digest| self.published_files(&one.header.namespace).any(|(had, _)| *had == digest)) {
                continue;
            }
            out.left.push(one);
        }
        // What was written again under a key that was removed too has a third ID by now.
        let steps = out.renamed.clone();
        for new in out.renamed.values_mut() {
            let mut left = steps.len();
            while let Some(next) = steps.get(new).filter(|_| left > 0) {
                new.clone_from(next);
                left -= 1;
            }
        }
        for (one, new) in again {
            if self.says_the_same(&one, new, &out.renamed) {
                out.written.insert(one.header.path());
            }
        }
        Ok(out)
    }

    /// Which of `before` have to be written again first.
    fn needs_of(&self, found: &Found, before: &[Found]) -> Vec<String> {
        let ns = &found.header.namespace;
        let mut rest = found.payload.clone();
        // What stands today takes the place of the write it was based on.
        self.each_record(ns, &found.kind, &mut rest, &mut |kind, fields| {
            if let Some(basis) = self.d.auth.kinds(ns).and_then(|kinds| kinds.get(kind)).and_then(|kind| kind.basis()) {
                fields.remove(basis);
            }
        });
        let rest = serde_json::json!({ "payload": rest });
        let record = record_of(&found.payload);
        let made = |other: &Found| {
            other.header.namespace == *ns
                && record.is_some()
                && record_of(&other.payload) == record
                && self.library_writes(ns).iter().all(|write| record_of(&write.op.payload) != record)
        };
        let first = before.iter().find(|other| made(other)).map(|other| other.header.id.clone());
        let mut out: Vec<String> = Vec::new();
        for other in before {
            let mut names: BTreeSet<String> =
                super::lost::ids(&other.header.id, &other.operation()).into_iter().collect();
            names.extend(other.manifest().map(|m| m.descriptor.digest));
            if first.as_ref() == Some(&other.header.id) || super::lost::names(&rest, &names) {
                out.push(other.header.id.clone());
            }
        }
        out
    }

    /// Run `f` on each record of a declared kind in `payload`: itself, or each one a suggestion holds.
    fn each_record(&self, ns: &str, kind: &str, payload: &mut Value, f: &mut impl FnMut(&str, &mut Map<String, Value>)) {
        if self.d.auth.kinds(ns).is_none() {
            return;
        }
        if kind != suggest::KIND {
            if let Some(fields) = payload.as_object_mut() {
                f(kind, fields);
            }
            return;
        }
        for child in payload["children"].as_array_mut().into_iter().flatten() {
            let kind = child["kind"].as_str().unwrap_or_default().to_owned();
            if let Some(fields) = child["payload"].as_object_mut() {
                f(&kind, fields);
            }
        }
    }

    /// The person was shown the record as it stands, so that is what the change is based on now.
    fn on_what_stands(&self, ns: &str, kind: &str, payload: &mut Value, state: &State) {
        let ProjectionState::Kinds { state, .. } = &state.projection else { return };
        self.each_record(ns, kind, payload, &mut |kind, fields| {
            let Some(document) = self.d.auth.kinds(ns).and_then(|kinds| kinds.get(kind)) else { return };
            let Some(basis) = document.basis() else { return };
            let names = fields.keys().map(String::as_str).filter(|f| *f != basis);
            let asked = fields.contains_key(basis) || document.needs_basis(names);
            let latest = fields.get("id").and_then(Value::as_str).and_then(|id| state.latest(kind, id));
            match latest.filter(|_| asked) {
                Some(latest) => fields.insert(basis.to_owned(), latest.into()),
                None => fields.remove(basis),
            };
        });
    }

    /// Everything the library shows of `ns`, in its order, each record of a suggestion or an import by itself.
    fn library_writes(&self, ns: &str) -> Vec<LibraryWrite> {
        let Some(folded) = self.d.folded.get(ns) else { return Vec::new() };
        let refused = folded.fold.state.refused();
        let mut out = Vec::new();
        for (at, op) in folded.admitted.iter().enumerate().filter(|(_, op)| !refused.contains(&op.id)) {
            let clock = folded.keys.get(at).map_or(op.clock, |key| key.0.max(op.clock));
            if op.kind != suggest::KIND && op.kind != crate::imports::BATCH_KIND {
                out.push(LibraryWrite { op: op.clone(), at, clock });
                continue;
            }
            for (nth, child) in op.payload["children"].as_array().into_iter().flatten().enumerate() {
                let mut one = op.clone();
                if op.kind == suggest::KIND {
                    one.id = suggest::child_id(&op.id, nth);
                } else if let (Some(batch), Some(key)) = (op.payload["key"].as_str(), child["key"].as_str()) {
                    one.id = crate::imports::output_id(self.id().projection_id(), ns, batch, key).unwrap_or_default();
                }
                one.kind = child["kind"].as_str().unwrap_or_default().into();
                one.payload = child["payload"].clone();
                out.push(LibraryWrite { op: one, at, clock });
            }
        }
        out
    }

    /// What the library holds that `found` would go over and its writer can't have seen, apart from what was written again
    /// (`ours`).
    fn newer_write(&self, found: &Found, gathered: &Gathered, ours: &BTreeSet<&str>) -> Option<NewerWrite> {
        let ns = &found.header.namespace;
        if found.kind.starts_with("colophon.") && found.kind != suggest::KIND {
            return None;
        }
        let library = self.library_writes(ns);
        let mut parts: Vec<(String, Value)> = Vec::new();
        if found.kind == suggest::KIND {
            parts.extend(suggest::children(&found.payload).iter().map(|c| (c.kind.to_owned(), c.payload.clone())));
        } else {
            parts.push((found.kind.clone(), found.payload.clone()));
        }
        let mut all: BTreeSet<String> = BTreeSet::new();
        let mut newest: Option<(usize, NewerWrite)> = None;
        for (kind, payload) in &parts {
            let document = self.d.auth.kinds(ns).and_then(|kinds| kinds.get(kind));
            if document.is_some_and(|kind| !kind.keyed()) {
                continue;
            }
            let basis = document.and_then(|kind| kind.basis());
            let over = match (basis, basis.and_then(|field| seen(payload, field, gathered))) {
                // It says which write its writer had seen, so what the record stands on now tells.
                (Some(field), Some(seen)) => self.since(ns, kind, payload, field, &seen, &library, ours),
                _ => {
                    let author = &found.header.author;
                    let floor = gathered.floors.get(&(ns.clone(), author.clone()));
                    let record = record_of(payload);
                    let new = |write: &&LibraryWrite| {
                        let op = &write.op;
                        // A module's kinds are the things done to a record: any of them can be what this goes over.
                        let same = record_of(&op.payload) == record
                            && (op.kind == *kind || (document.is_none() && record.is_some()));
                        let theirs = op.author != *author || op.clock > found.header.clock;
                        same && theirs
                            && !op.kind.starts_with("colophon.")
                            && !ours.contains(op.id.as_str())
                            && floor.is_none_or(|floor| {
                                write.clock >= floor.clock
                                    || parse_date(&op.created).is_some_and(|ms| ms >= floor.created_ms)
                            })
                    };
                    library.iter().filter(new).map(|write| (write.at, write.op.clone())).collect()
                }
            };
            all.extend(over.iter().map(|(_, op)| op.id.clone()));
            let Some((at, op)) = over.into_iter().max_by_key(|(at, _)| *at) else { continue };
            if newest.as_ref().is_some_and(|(had, _)| *had > at) {
                continue;
            }
            newest = Some((at, NewerWrite {
                operation: op.id,
                author: op.author,
                author_label: op.author_label,
                created: op.created,
                replaces: self.replaced(ns, kind, payload, basis, &library),
                mark: String::new(),
            }));
        }
        let (_, mut newer) = newest?;
        newer.mark = crate::v05::encoding::digest(all.into_iter().collect::<Vec<_>>().join(" ").as_bytes());
        Some(newer)
    }

    /// The write the record stands on, where that is neither the one its writer had seen nor made of it by what was
    /// written again (`ours`).
    #[allow(clippy::too_many_arguments)]
    fn since(
        &self,
        ns: &str,
        kind: &str,
        payload: &Value,
        basis: &str,
        seen: &str,
        library: &[LibraryWrite],
        ours: &BTreeSet<&str>,
    ) -> Vec<(usize, OperationView)> {
        let state = self.d.folded.get(ns).map(|folded| &folded.fold.state.projection);
        let Some(ProjectionState::Kinds { state, .. }) = state else { return Vec::new() };
        let mut stands = record_of(payload).and_then(|id| state.latest(kind, id)).map(str::to_owned);
        let mut left = library.len();
        while let Some(id) = stands.take().filter(|id| id != seen) {
            let write = library.iter().find(|write| write.op.id == id);
            if ours.contains(id.as_str()) && left > 0 {
                left -= 1;
                stands = write.and_then(|write| write.op.payload[basis].as_str()).map(str::to_owned);
                continue;
            }
            return vec![write.map_or_else(
                // It stands there, whatever else is known of it.
                || (usize::MAX, OperationView {
                    id: id.clone(),
                    kind: kind.to_owned(),
                    author: String::new(),
                    author_label: String::new(),
                    origin: String::new(),
                    clock: 0,
                    authority: None,
                    created: String::new(),
                    payload: Value::Null,
                }),
                |write| (write.at, write.op.clone()),
            )];
        }
        Vec::new()
    }

    /// The fields `payload` would put something else into, with what the record says there now.
    fn replaced(
        &self,
        ns: &str,
        kind: &str,
        payload: &Value,
        basis: Option<&str>,
        library: &[LibraryWrite],
    ) -> Map<String, Value> {
        let record = record_of(payload);
        let stands = match self.d.folded.get(ns).map(|folded| &folded.fold.state.projection) {
            Some(ProjectionState::Kinds { state, .. }) => record.and_then(|id| state.stands(kind, id)),
            _ => None,
        };
        let (mut now, whole) = stands.unwrap_or_else(|| {
            let mut now: Map<String, Value> = Map::new();
            for write in library.iter().filter(|w| {
                // A module's kinds are the things done to a record.
                record_of(&w.op.payload) == record
                    && (w.op.kind == kind || record.is_some())
                    && !w.op.kind.starts_with("colophon.")
            }) {
                now.extend(write.op.payload.as_object().cloned().unwrap_or_default());
            }
            (now, false)
        });
        now.retain(|field, value| {
            field != "id"
                && Some(field.as_str()) != basis
                && payload.get(field).map_or(whole, |new| new != value)
        });
        now
    }

    /// Why the library would not take `payload` after what `state` holds, or `None`: `state` holds it then.
    fn try_unsent(&self, found: &Found, payload: &Value, state: &mut State, clock: u64) -> Result<Option<UnsentRefusal>> {
        if let Some(why) = library_act(&found.kind) {
            return Ok(Some(why));
        }
        let (ns, level, me) = (&found.header.namespace, found.header.level, self.me_member()?);
        if let Some(denial) = self.authorize_level(ns, level) {
            return Ok(Some(refusal("notAllowed", denial.detail)));
        }
        let seq = self.d.auth.authority_seq();
        let member = self.d.auth.member(&me).ok_or(Failure::Refused(Reason::NotGranted))?;
        let said = serde_json::json!({"kind": found.kind, "payload": payload});
        let entry = member.record_entry_at(ns, seq);
        if entry.map(|entry| admit_opened(&said, entry, &member.terms)) != Some(Admission::Admitted) {
            return Ok(Some(refusal("notAllowed", Reason::OutOfScope.as_str())));
        }
        if !found.kind.starts_with("colophon.") {
            let role = super::derived::model_kind(&member.request.kind);
            if !self.modules().role_allows(ns, &found.kind, role) {
                return Ok(Some(refusal("notAllowed", "this kind is not this device's to write")));
            }
            if let Err(why) = self.check_module_form(ns, &found.kind, payload) {
                return refused(why).map(Some);
            }
        }
        let op = OperationView {
            id: found.header.id.clone(),
            kind: found.kind.clone(),
            author: me,
            author_label: member.request.label.clone(),
            origin: String::new(),
            clock,
            authority: Some(seq),
            created: format_date(self.now_ms),
            payload: payload.clone(),
        };
        match self.d.try_write(ns, state, &op, level) {
            Ok(()) => Ok(None),
            Err(why) => refused(why).map(Some),
        }
    }
}

impl Found {
    fn operation(&self) -> Value {
        serde_json::json!({"kind": self.kind, "payload": self.payload})
    }

    fn file_refusal(&self, file: &FileCheck<'_>) -> Result<Option<UnsentRefusal>> {
        self.manifest().map_or(Ok(None), |manifest| file(&self.header.namespace, &manifest))
    }

    fn manifest(&self) -> Option<BlobManifest> {
        (self.kind == "colophon.blobPublish").then(|| from_signed(&self.payload["manifest"]).ok()).flatten()
    }
}

/// The library's last write the person saw when they made a change with this `payload`: past the writes of their own that
/// never got there, or the new one where such a write was written again.
fn seen(payload: &Value, basis: &str, gathered: &Gathered) -> Option<String> {
    let mut seen = payload[basis].as_str().map(str::to_owned);
    for _ in 0..=gathered.left.len() {
        let id = seen.as_ref()?;
        if let Some(new) = gathered.renamed.get(id) {
            return Some(new.clone());
        }
        let Some(own) = gathered.left.iter().find(|own| own.header.id == *id) else { return seen };
        seen = own.payload[basis].as_str().map(str::to_owned);
    }
    None
}

/// The record a payload is of, where it names one.
fn record_of(payload: &Value) -> Option<&str> {
    payload["id"].as_str()
}

/// An answer to a suggestion, an import and what takes one back are acts on the library as it was.
fn library_act(kind: &str) -> Option<UnsentRefusal> {
    let ours = !kind.starts_with("colophon.") || kind == suggest::KIND || crate::imports::blob_kind(kind);
    (!ours).then(|| refusal("libraryAct", kind))
}
