//! Moving a whole library into a newly founded one, and the proof that it arrived.
//!
//! The move reuses the combine's readers and import publications. What is added is the
//! comparison: after the imports, every namespace of the new library must hold the same state
//! as the old one. The two are folded independently, so the comparison allows only what a new
//! library must change: operation IDs and the clocks that order them.
use super::imports::{output_id, require_in_order, CopyPlan, ImportBatch, Revisions, VerifiedOperation};
use super::Account;
use crate::v05::account::imports::{ImportMode, ImportReport};
use crate::v05::descriptor::{HistoryAccess, MemberRule};
use crate::v05::{malformed, require, Failure, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Differences listed for one namespace; the count is always complete.
const SHOWN: usize = 20;

/// One namespace of the old library against the new one.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NamespaceCheck {
    /// Operations of the old library that carry an effect.
    pub operations: usize,
    /// Of those, the ones the new library does not hold.
    pub missing: usize,
    /// Places where the two states differ.
    pub differences: usize,
    /// Changes the new library holds and refused to apply, counted as differences too.
    #[serde(skip_serializing_if = "is_zero")]
    pub refused: usize,
    /// The first of the differences, as paths. A path names no title or text.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub first_differences: Vec<String>,
    #[serde(skip)]
    places: BTreeSet<String>,
}
impl NamespaceCheck {
    fn differs(&mut self, path: &[String], why: &str) {
        self.differences += 1;
        let place = format!("{}: {why}", path.join("."));
        if self.first_differences.len() < SHOWN {
            self.first_differences.push(place.clone());
        }
        self.places.insert(place);
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// One namespace as it was before another library's records came in.
pub struct NamespaceBefore {
    state: Value,
    /// The operations that have no effect in it.
    idle: BTreeSet<String>,
}

/// What another library's records did to a library that was in use, by namespace. Nothing is lost
/// and nothing is hidden when all of it is empty.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MergeCheck {
    /// Differences in what the kept library held.
    pub changed_records: BTreeMap<String, usize>,
    /// Differences in what the other library held: its records that lost to one here, or are in
    /// another order.
    pub differs_from_source: BTreeMap<String, usize>,
    /// Conflicts that neither library had.
    pub new_conflicts: BTreeMap<String, usize>,
    /// Changes that arrived and are refused or have no effect here, and did where they came from.
    pub refused: BTreeMap<String, usize>,
    /// Which those are, by namespace and their ID in the library they came from.
    #[serde(skip)]
    pub refused_operations: BTreeSet<(String, String)>,
    /// Settings that only one of the two had made, which now hold for the records of both.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub shared_settings: BTreeMap<String, Vec<String>>,
    /// Where the first differences are.
    pub first_differences: Vec<String>,
    /// Every place that differs, to tell two checks apart.
    #[serde(skip)]
    places: BTreeSet<String>,
}
impl MergeCheck {
    /// Whether the kept library reads as before, with no new conflict and nothing refused.
    pub fn kept_whole(&self) -> bool {
        self.changed_records.is_empty() && self.new_conflicts.is_empty() && self.refused.is_empty()
    }
}

/// What a library holds that one of its keys does not bring along, by name.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeftBehind {
    /// Parts it can't read, or not whole.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unread: Vec<String>,
    /// Changes of a kind it can't read, in the parts it does read.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub unread_kinds: BTreeMap<String, BTreeMap<String, usize>>,
    /// Records stored here and not in effect, by why ([`Account::held_back`]).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub held: BTreeMap<String, usize>,
    /// Suggestions nobody has answered.
    #[serde(skip_serializing_if = "is_zero")]
    pub unanswered_suggestions: usize,
}

/// The whole comparison.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpgradeCheck {
    /// Nothing is missing and nothing differs.
    pub same: bool,
    /// Every namespace the old library declares, except each device's own decisions.
    pub namespaces: BTreeMap<String, NamespaceCheck>,
}

impl Account {
    /// The namespaces no reader here can read whole at this replica's head, except each
    /// device's own decisions.
    pub fn unread(&self, readers: &[&Account]) -> Vec<String> {
        self.d.auth.namespaces().iter()
            .filter(|ns| ns.as_str() != crate::catalog::DEVICE_DECISIONS.namespace
                && !readers.iter().any(|reader| self.reads_all(reader, ns)))
            .cloned()
            .collect()
    }

    /// The whole library as the records to move, read through `readers`. Every namespace must be
    /// readable except those in `without`, which a rehearsal leaves out. Signs nothing.
    pub fn upgrade_plan(&self, readers: &[&Account], without: &[String]) -> Result<CopyPlan> {
        require(
            self.combined_into().is_none(),
            "this library already names the library that replaced it",
        )?;
        let mut plan = self.fresh_library_plan(readers, without)?;
        plan.founded_with = json!([self.declared_namespaces(), self.policy_to_carry()]);
        Ok(plan)
    }

    /// The policy a new library of the same person starts with: this one's, without the home it
    /// names, which the new library appoints itself.
    pub fn policy_to_carry(&self) -> Value {
        let k = self.d.auth.state().keyring();
        let p = &k.policy;
        json!({
            "callWindow": p.call_window(), "headMaxAge": p.head_max_age(), "headQuorum": 1,
            "history": match p.history() {
                HistoryAccess::Members => "members",
                HistoryAccess::Public => "public",
            },
            "linkMaxAge": p.link_max_age(),
            "memberRule": match p.member_rule() {
                MemberRule::Single => "single",
                MemberRule::Control => "control",
            },
            "rate": {
                "account": {"bytes": p.rate_account().bytes(), "entries": p.rate_account().entries()},
                "signer": {"bytes": p.rate_signer().bytes(), "entries": p.rate_signer().entries()},
            },
            "recoveryDelay": p.recovery_delay(),
        })
    }

    /// The label signed at creation, and the encrypted display name when one was given since.
    /// They are kept apart so a private name is never moved into the public first entry.
    pub fn names_to_carry(&self) -> (Option<String>, Option<String>) {
        (self.genesis_label(), self.library_display_label())
    }

    /// Accounts of apps and machines this library owns. Each one's ID is derived from the library
    /// that owns it, so the new library founds them again.
    pub fn owned_accounts(&self) -> Vec<String> {
        self.d.auth.state().owned_laws_in_force().into_keys().collect()
    }

    /// Suggestions nobody has answered. They have no result to move, so they are answered first.
    /// Each part is asked of the reader that a move reads it through.
    pub fn unanswered_proposals(&self, readers: &[&Account]) -> usize {
        self.d.auth.namespaces().iter()
            .flat_map(|ns| readers.iter().find(|r| self.reads_all(r, ns)).copied().unwrap_or(self).proposals(ns))
            .filter(|p| p.state == "pending")
            .count()
    }

    /// Podcast requests that nobody has answered or cancelled. Each names its worker by an ID that no
    /// member of a new library has.
    pub fn waiting_jobs(&self, readers: &[&Account]) -> Result<Vec<Value>> {
        let ns = "listening.podcasts";
        let reader = readers.iter().find(|r| self.reads_all(r, ns)).copied().unwrap_or(self);
        let state = reader.namespace_state(ns)?;
        let jobs = state["projection"]["Module"]["state"]["jobs"].as_object();
        Ok(jobs.into_iter().flatten().map(|(_, job)| job)
            .filter(|job| job["worker"].is_string() && job["responseRevision"].is_null() && job["status"] != "cancelled")
            .map(|job| json!({"kind": job["kind"], "id": job["id"]}))
            .collect())
    }

    /// Records of this library that are stored in any copy here and that a move leaves out, by why.
    /// `held:revokedBackdated` is for good, and the library shows none of them either; anything else
    /// may still take effect once this computer has what it lacks. `otherCopy` are stored in one of
    /// `copies` and not in the one the move reads, as what a key never sent.
    pub fn held_back(&self, readers: &[&Account], copies: &[&Account], without: &[String]) -> BTreeMap<String, usize> {
        use crate::v05::{live::LiveVerdict, records::Outcome};
        let mut out = BTreeMap::<String, usize>::new();
        // What each removal kept takes effect as before, whoever has it here.
        let mut removals = HashMap::new();
        let mut kept = |member: &str, digest: Option<&String>| {
            let set = removals.entry(member.to_owned()).or_insert_with(|| {
                let held = copies.iter().chain(readers).flat_map(|copy| &copy.d.judgement.records);
                crate::v05::records::kept_by_removal(&self.d.auth, member, held.map(AsRef::as_ref))
            });
            set.as_ref().is_none_or(|set| set.incomplete || digest.is_some_and(|digest| set.digests.contains(digest)))
        };
        for ns in self.d.auth.namespaces().iter()
            .filter(|ns| *ns != crate::catalog::DEVICE_DECISIONS.namespace && !without.contains(ns))
        {
            let Some(chosen) = readers.iter().find(|r| self.reads_all(r, ns)) else { continue };
            let records = |of: &Account| -> Vec<_> {
                of.d.judgement.records.iter().filter(|r| r.namespace.as_ref() == Some(ns)).cloned().collect()
            };
            let mut here = HashSet::new();
            for record in records(chosen) {
                here.insert((record.path.clone(), record.digest.clone()));
                if matches!(record.outcome, Outcome::Held(_) | Outcome::NewerFormat) {
                    *out.entry(record.outcome.code()).or_default() += 1;
                }
                if self.refuses_import(&record) {
                    *out.entry(record.outcome.code()).or_default() += 1;
                }
            }
            // The newest value of each slot, and what the chosen copy can't judge of the rest.
            let slot = |path: &str| path.split('/').nth(2) == Some(ns);
            let newest: HashMap<&str, u64> = chosen.live_heads().iter()
                .map(|head| (head.path.as_str(), head.generation))
                .collect();
            let generation = |bytes: &[u8]| {
                crate::v05::records::OperationHeader::parse(bytes).ok().map(|(header, _)| header.clock)
            };
            let mut live = BTreeSet::new();
            for (candidate, (path, verdict)) in chosen.live_held().iter().zip(chosen.live_verdicts()) {
                here.insert((path.clone(), Some(crate::records::digest(&candidate.bytes))));
                // Two values at one place stop counting once a newer one took it.
                let past = matches!(verdict, LiveVerdict::Equivocation) && generation(&candidate.bytes)
                    .zip(newest.get(path.as_str())).is_some_and(|(this, newest)| this < *newest);
                if slot(path) && !past && matches!(verdict, LiveVerdict::Equivocation | LiveVerdict::Quarantined(_)) {
                    live.insert((path.clone(), crate::records::digest(&candidate.bytes)));
                }
            }
            let (mut elsewhere, mut too_late) = (BTreeSet::new(), BTreeSet::new());
            for copy in copies.iter().chain(readers) {
                for record in records(copy) {
                    // What a copy refuses is not in effect anywhere, unless it was an import once.
                    let refused = matches!(record.outcome, Outcome::Refused(_) | Outcome::Invalid(_))
                        && !self.refuses_import(&record);
                    if refused || here.contains(&(record.path.clone(), record.digest.clone())) {
                        continue;
                    }
                    // What a removed member never sent can't be sent any more.
                    let gone = record.author.as_ref().is_some_and(|author| !kept(author, record.digest.as_ref()));
                    if gone {
                        too_late.insert((record.path.clone(), record.digest.clone()));
                    } else {
                        elsewhere.insert((record.path.clone(), record.digest.clone()));
                    }
                }
                for (candidate, (path, verdict)) in copy.live_held().iter().zip(copy.live_verdicts()) {
                    let gone = matches!(verdict,
                        LiveVerdict::Refused(_) | LiveVerdict::Invalid(_) | LiveVerdict::Superseded | LiveVerdict::Retained);
                    let digest = crate::records::digest(&candidate.bytes);
                    if !slot(path) || gone || here.contains(&(path.clone(), Some(digest.clone()))) {
                        continue;
                    }
                    let generation = generation(&candidate.bytes).unwrap_or(u64::MAX);
                    if newest.get(path.as_str()).is_none_or(|newest| generation >= *newest) {
                        live.insert((path.clone(), digest));
                    }
                }
            }
            for (why, n) in [("otherCopy", elsewhere.len()), ("live", live.len()), ("held:revokedBackdated", too_late.len())] {
                if n != 0 {
                    *out.entry(why.into()).or_default() += n;
                }
            }
        }
        out
    }

    /// What this key does not bring along when it alone is read. `copies` are the other copies of its
    /// library kept here.
    pub fn left_behind(&self, copies: &[&Account]) -> Result<LeftBehind> {
        let unread = self.unread(&[self]);
        Ok(LeftBehind {
            unread_kinds: self.unread_kinds()?,
            held: self.held_back(&[self], copies, &unread),
            unanswered_suggestions: self.unanswered_proposals(&[self]),
            unread,
        })
    }

    /// Whether `into` still has the parts, kinds and policy that a new library made now would have.
    pub fn founds_alike(&self, into: &Account) -> bool {
        let parts = |account: &Account| account.d.auth.namespaces().iter()
            .map(|ns| (ns.clone(), account.d.auth.kinds(ns).map(|kinds| kinds.documents())))
            .collect::<BTreeMap<_, _>>();
        let mut made_now = parts(self);
        for (ns, kinds) in &mut made_now {
            *kinds = kinds.take().map(|kinds| crate::catalog::caught_up(ns, &kinds));
        }
        made_now == parts(into) && self.policy_to_carry() == into.policy_to_carry()
    }

    /// Every namespace this replica reads, to compare with [`Self::check_merge`] later.
    pub fn before_merge(&self) -> Result<BTreeMap<String, NamespaceBefore>> {
        self.d.auth.namespaces().iter()
            .filter(|ns| self.access(ns).is_none())
            .map(|ns| {
                Ok((ns.clone(), NamespaceBefore { state: self.namespace_state(ns)?, idle: self.idle(ns)? }))
            })
            .collect()
    }

    /// The operations of a namespace that it refuses, or holds without an effect.
    pub(super) fn idle(&self, ns: &str) -> Result<BTreeSet<String>> {
        Ok(self.ask_state(ns, |state| {
            let mut idle = state.refused();
            idle.extend(state.without_effect());
            Ok(idle)
        })?.unwrap_or_default())
    }

    /// Compare this library, after `from`'s records came in, with what each of the two held: all of
    /// both must still be there. `absent` names the files that were left out.
    pub fn check_merge(
        &self,
        before: &BTreeMap<String, NamespaceBefore>,
        from: &Account,
        spaces: &[String],
        absent: &BTreeSet<(String, String)>,
    ) -> Result<MergeCheck> {
        let mut out = MergeCheck::default();
        let mut note = |ns: &str, whose: &str, check: NamespaceCheck, counts: &mut BTreeMap<String, usize>| {
            if check.differences != 0 {
                counts.insert(ns.to_owned(), check.differences);
                out.places.extend(check.places.iter().map(|d| format!("{ns}, {whose}: {d}")));
                let room = SHOWN.saturating_sub(out.first_differences.len());
                out.first_differences.extend(check.first_differences.iter().take(room).map(|d| format!("{ns}, {whose}: {d}")));
            }
        };
        let source = from.operations_to_bring()?;
        let revisions = self.revisions(&source, false)?;
        for (ns, before) in before {
            let after = self.namespace_state(ns)?;
            let brought = spaces.contains(ns) && from.d.auth.namespaces().contains(ns) && from.access(ns).is_none();
            let fresh = crate::domain::State::new(ns, self.d.auth.kinds(ns), self.modules());
            let fresh: Value = fresh.checkpoint().and_then(|text| Ok(serde_json::from_str(text.get())?))
                .map_err(|e| malformed(e.to_string()))?;
            let kept = Same { within: true, ..Same::default() };
            let mut check = NamespaceCheck::default();
            kept.compare_states(ns, before.state.clone(), after.clone(), &fresh, &BTreeSet::new(), &mut check);
            note(ns, "kept", check, &mut out.changed_records);

            let mut theirs = Same { within: true, ..Same::default() };
            let (mut state, mut idle) = (Value::Null, BTreeSet::new());
            if brought {
                (state, idle) = (from.namespace_state(ns)?, from.idle(ns)?);
                theirs.ids.extend(revisions.pairs().map(|(old, new)| (new.clone(), old.clone())));
                theirs.ids.insert(self.id().as_str().into(), from.id().as_str().into());
                theirs.ids.insert(self.id().projection_id().into(), from.id().projection_id().into());
            }
            // Each by what it is, so one that both had is not taken for two.
            let had: HashSet<_> = conflicts(&before.state).map(|c| kept.sort_key(c, false))
                .chain(conflicts(&state).map(|c| theirs.sort_key(c, false)))
                .collect();
            let new = conflicts(&after)
                .filter(|c| !had.contains(&kept.sort_key(c, false)) && !had.contains(&theirs.sort_key(c, true)))
                .count();
            let refused: Vec<_> = self.idle(ns)?.iter()
                .filter(|id| !before.idle.contains(*id))
                .map(|id| (ns.clone(), theirs.old_text(id)))
                .filter(|(_, id)| !idle.contains(id))
                .collect();
            for (n, counts) in [(new, &mut out.new_conflicts), (refused.len(), &mut out.refused)] {
                if n != 0 {
                    counts.insert(ns.clone(), n);
                }
            }
            out.refused_operations.extend(refused);
            if !brought {
                continue;
            }
            let settings = [(&before.state, &state), (&state, &before.state)].into_iter()
                .flat_map(|(unset, made)| settings_made(made, unset, &fresh))
                .collect::<BTreeSet<_>>();
            if !settings.is_empty() {
                out.shared_settings.insert(ns.clone(), settings.into_iter().collect());
            }
            let clocks: HashMap<String, u64> = self.imported_clocks(ns)?.into_iter().collect();
            for op in source.iter().filter(|op| op.namespace == *ns && op.omission.is_none()) {
                let clock = revisions.own_clock(ns, &op.operation_id)
                    .or_else(|| clocks.get(revisions.new_id(ns, &op.operation_id)?).copied());
                if let Some(clock) = clock {
                    theirs.clocks.extend([(op.clock, clock), (op.position().0, clock)]);
                }
            }
            let mut check = NamespaceCheck::default();
            theirs.compare_states(ns, state, after, &fresh, absent, &mut check);
            note(ns, "brought in", check, &mut out.differs_from_source);
        }
        Ok(out)
    }

    /// The publications this new library still lacks from `plan`. Run again after an
    /// interruption, it returns only the rest.
    pub fn upgrade_batches(&self, plan: &CopyPlan) -> Result<Vec<(String, ImportBatch)>> {
        require(self.id().as_str() != plan.source(), "choose two different libraries")?;
        plan.imports.require_clear()?;
        let mut report = ImportReport::default();
        let revisions = self.revisions(plan.operations(), false)?;
        let writes = self.plan_writes(plan.operations(), &revisions, ImportMode::Combine, &mut report);
        report.require_clear()?;
        require_in_order(&writes)?;
        Ok(writes.writes)
    }

    /// Compare every namespace of this library, read through `readers`, with `into`.
    /// `absent` holds file digests a rehearsal could not read here, by namespace.
    pub fn upgrade_check(
        &self,
        readers: &[&Account],
        into: &Account,
        absent: &BTreeSet<(String, String)>,
        without: &[String],
    ) -> Result<UpgradeCheck> {
        require(into.status().is_clean(), "the new library still has records to verify")?;
        let (report, operations) = self.combine_operations_without(readers, without)?;
        report.require_clear()?;
        let revisions = into.revisions(&operations, false)?;
        let mut by_space = BTreeMap::<&str, Vec<&VerifiedOperation>>::new();
        for op in &operations {
            by_space.entry(op.namespace()).or_default().push(op);
        }
        let mut namespaces = BTreeMap::new();
        for ns in self.d.auth.namespaces() {
            if ns == crate::catalog::DEVICE_DECISIONS.namespace || without.contains(ns) {
                continue;
            }
            let reader = readers.iter().copied()
                .find(|r| self.reads_all(r, ns))
                .ok_or_else(|| Failure::Unavailable(format!("no source member can read {ns}")))?;
            let ops = by_space.get(ns.as_str()).map_or(&[][..], Vec::as_slice);
            namespaces.insert(ns.clone(), check_namespace(reader, into, ns, ops, &revisions, absent)?);
        }
        Ok(UpgradeCheck {
            same: namespaces.values().all(|c: &NamespaceCheck| c.missing == 0 && c.differences == 0),
            namespaces,
        })
    }

    /// Ask the state a read of `ns` answers from, live heads included; none when it holds nothing.
    fn ask_state<T>(&self, ns: &str, ask: impl FnOnce(&crate::domain::State) -> crate::Result<T>) -> Result<Option<T>> {
        let overlay = self.d.overlaid(ns);
        overlay.as_ref().map(|overlay| &overlay.fold.state)
            .or_else(|| self.d.folded.get(ns).map(|folded| &folded.fold.state))
            .map(|state| ask(state).map_err(|e| malformed(e.to_string())))
            .transpose()
    }

    fn namespace_state(&self, ns: &str) -> Result<Value> {
        Ok(self.ask_state(ns, |state| Ok(serde_json::from_str(state.checkpoint()?.get())?))?.unwrap_or_default())
    }
}

fn check_namespace(
    from: &Account,
    into: &Account,
    ns: &str,
    ops: &[&VerifiedOperation],
    revisions: &Revisions,
    absent: &BTreeSet<(String, String)>,
) -> Result<NamespaceCheck> {
    let mut check = NamespaceCheck::default();
    let clocks: HashMap<String, u64> = into
        .imported_clocks(ns)?
        .into_iter()
        .collect();
    let mut same = Same::default();
    // A link may name a record of any other namespace. That each payload arrived exactly as the
    // move should write it, links included, is checked by `import_operation` below.
    same.ids.extend(revisions.pairs().map(|(old, new)| (new.clone(), old.clone())));
    for op in ops.iter().filter(|op| op.omission.is_none()) {
        if op.blob_digest().is_some_and(|d| absent.contains(&(ns.to_owned(), d.to_owned()))) {
            continue;
        }
        check.operations += 1;
        if into.import_operation(op, revisions)?.is_some() {
            check.missing += 1;
            continue;
        }
        let new = output_id(into.id().projection_id(), ns, &op.import_key(), "0")
            .map_err(|e| malformed(e.to_string()))?;
        if let Some(clock) = clocks.get(&new) {
            same.clocks.extend([(op.clock, *clock), (op.position().0, *clock)]);
        }
    }
    same.ids.insert(into.id().as_str().into(), from.id().as_str().into());
    same.ids.insert(into.id().projection_id().into(), from.id().projection_id().into());
    same.compare_states(ns, from.namespace_state(ns)?, into.namespace_state(ns)?, &json!({}), absent, &mut check);
    // What the old library refused was not moved, and what had no effect there has none here.
    let idle = from.idle(ns)?;
    check.refused = into.idle(ns)?.iter().filter(|id| !idle.contains(&same.old_text(id))).count();
    check.differences += check.refused;
    Ok(check)
}

/// The files a namespace keeps, but `absent` ones: what each is, who keeps it and whether every
/// device fetches it. The rest of the import bookkeeping differs by design.
fn files(ns: &str, state: &Value, absent: &BTreeSet<(String, String)>) -> Value {
    let sidecar = &state["sidecar"];
    sidecar["blobs"].as_object().into_iter().flatten()
        .filter(|(digest, _)| !absent.contains(&(ns.to_owned(), (*digest).clone())))
        .map(|(digest, m)| {
            let required = sidecar["required"].as_array().is_some_and(|all| all.iter().any(|d| d == digest));
            let mut file = json!({"descriptor": m["descriptor"], "references": {}, "required": required});
            for by in sidecar["references"][digest].as_array().into_iter().flatten().filter_map(Value::as_str) {
                file["references"][by] = json!(true);
            }
            (digest.clone(), file)
        })
        .collect::<serde_json::Map<_, _>>()
        .into()
}

/// Whether a value only counts or numbers what is kept elsewhere, as an index does. Beside other
/// records it is another one.
fn is_tally(value: &Value) -> bool {
    match value {
        Value::Number(_) => true,
        Value::Array(rows) => !rows.is_empty() && rows.iter().all(Value::is_number),
        Value::Object(map) => !map.is_empty() && map.values().all(is_tally),
        _ => false,
    }
}

/// Drop what identifies a fold rather than its content: a module's running digest of the exact
/// operations and its receipts' digests, and the place among all operations at which a kinds
/// value was folded. The values that order chose stay, and each operation's content is checked
/// on its own by `import_operation`.
///
/// The new library also spells each number its one way, and a writer's label without what could
/// restyle the words beside it: both are read so on either side.
fn comparable(projection: &mut Value) {
    fn with_shown_labels(value: &mut Value) {
        match value {
            Value::Object(map) => {
                for (field, value) in map {
                    match value {
                        Value::String(label) if ["authorLabel", "reviewerLabel"].contains(&field.as_str()) => {
                            *label = crate::v05::names::shown(label);
                        }
                        _ => with_shown_labels(value),
                    }
                }
            }
            Value::Array(rows) => rows.iter_mut().for_each(with_shown_labels),
            _ => {}
        }
    }
    fn without_places(value: &mut Value) {
        match value {
            Value::Object(map) => {
                if let Some(stamp) = map.get_mut("stamp").and_then(Value::as_object_mut) {
                    stamp.remove("tie");
                    map.remove("order");
                }
                map.values_mut().for_each(without_places);
            }
            Value::Array(rows) => rows.iter_mut().for_each(without_places),
            _ => {}
        }
    }
    if let Some(state) = projection.pointer_mut("/Module/state").and_then(Value::as_object_mut) {
        // What the old library refused was left behind; `refused` watches the new one.
        state.remove("invalid");
        state.remove("prefix");
        state.remove("revision");
        if let Some(shelf) = state.get_mut("shelf") {
            if let Some(order) = shelf.get_mut("item_order") {
                *order = spelled_out(order);
            }
            // A bucket whose last item left stays behind, empty, until the shelf is built anew.
            fn empty(value: &Value) -> bool {
                match value {
                    Value::Array(rows) => rows.is_empty(),
                    Value::Object(map) => map.values().all(empty),
                    other => *other == 0,
                }
            }
            for buckets in ["item_order", "bucket_counts"] {
                if let Some(buckets) = shelf.get_mut(buckets).and_then(Value::as_object_mut) {
                    buckets.retain(|_, bucket| !empty(bucket));
                }
            }
        }
        if let Some(items) = state.get_mut("items").filter(|items| items[0].is_array()) {
            *items = by_column(items);
        }
        for receipt in state.get_mut("receipts").and_then(Value::as_object_mut).into_iter()
            .flat_map(|receipts| receipts.values_mut())
        {
            receipt.as_object_mut().map(|r| r.remove("bodyDigest"));
        }
    }
    if let Some(kinds) = projection.get_mut("Kinds") {
        if let Some(kinds) = kinds.as_object_mut() {
            kinds.remove("invalid_operations");
        }
        if let Some(state) = kinds.get_mut("state").and_then(Value::as_object_mut) {
            state.remove("invalid");
        }
        without_places(kinds);
    }
    with_shown_labels(projection);
    *projection = crate::v05::encoding::with_record_numbers(projection);
}

/// Drop what one library's change alone moves in a state that two libraries share: the latest review of
/// all, when a notebook was last touched, and the numbers that place its cells. The order of the cells
/// stays, as their IDs.
fn side_by_side(projection: &mut Value) {
    let Some(state) = projection.pointer_mut("/Module/state").and_then(Value::as_object_mut) else { return };
    state.remove("review_revision");
    // Only notebooks have this index, of when each was touched.
    if state.remove("book_index").is_none() {
        return;
    }
    for (records, fields) in [("books", &["touched", "orderRevision"][..]), ("cells", &["position"])] {
        for record in state.get_mut(records).and_then(Value::as_object_mut).into_iter().flat_map(|all| all.values_mut()) {
            if let Some(record) = record.as_object_mut() {
                record.retain(|field, _| !fields.contains(&field.as_str()));
            }
        }
    }
    for lists in ["order", "entry_cells"] {
        for list in state.get_mut(lists).and_then(Value::as_object_mut).into_iter().flat_map(|all| all.values_mut()) {
            for row in list.as_array_mut().into_iter().flatten() {
                *row = row[1].take();
            }
        }
    }
}

/// The saved items, `[columns, rows]`, as each item with its values by name: the columns are those
/// that any item has.
fn by_column(items: &Value) -> Value {
    let columns = items[0].as_array().map(Vec::as_slice).unwrap_or_default();
    items[1].as_array().into_iter().flatten().map(|row| {
        let has = |at: usize| row[1].as_array().is_none_or(|present| present.get(at) == Some(&json!(true)));
        let values = row[2].as_array().into_iter().flatten();
        let fields: serde_json::Map<_, _> = columns.iter().enumerate()
            .filter(|(at, _)| has(*at))
            .zip(values)
            .map(|((_, name), value)| (name.as_str().unwrap_or_default().to_owned(), value.clone()))
            .collect();
        let rest = row.as_array().and_then(|row| row.get(3..)).unwrap_or_default();
        (row[0].as_str().unwrap_or_default().to_owned(), json!({"id": row[0], "value": fields, "rest": rest}))
    }).collect::<serde_json::Map<_, _>>().into()
}

/// The saved shelf's `[keys, sets, buckets]`, with each bucket holding its keys instead of their
/// numbers: the numbers follow the sort of keys that contain operation IDs.
fn spelled_out(order: &Value) -> Value {
    let row = |rows: &Value, at: &Value| {
        at.as_u64().and_then(|at| rows.get(usize::try_from(at).ok()?).cloned()).unwrap_or(Value::Null)
    };
    let buckets = order[2].as_object().into_iter().flatten().map(|(bucket, sorts)| {
        let sorts = sorts.as_object().into_iter().flatten().map(|(sort, set)| {
            let set = row(&order[1], set);
            let keys = set.as_array().into_iter().flatten().map(|key| row(&order[0], key)).collect();
            (sort.clone(), Value::Array(keys))
        });
        (bucket.clone(), Value::Object(sorts.collect()))
    });
    Value::Object(buckets.collect())
}

/// Equality of two folds of the same operations under new IDs and clocks.
#[derive(Default)]
struct Same {
    /// New operation ID to old.
    ids: HashMap<String, String>,
    /// The old and new clock of one operation.
    clocks: HashSet<(u64, u64)>,
    /// The new one may hold more: all of the old one must be in it.
    within: bool,
}

/// A sort key with an operation's clock in it, as what comes before, the clock and what follows. It is
/// twenty digits and a NUL at the start, or sixteen hex digits between colons and before the writer's
/// ID, which count down from the top where the newest is listed first.
fn clocked(text: &str) -> Option<(&str, u64, &str)> {
    use crate::v05::encoding::is_lower_hex;
    if let Some((clock, rest)) = text.split_once('\0') {
        return (clock.len() == 20).then(|| clock.parse().ok()).flatten().map(|clock| ("", clock, rest));
    }
    let mut at = 0;
    for part in text.split(':') {
        let rest = text.get(at + part.len() + 1..)?;
        if is_lower_hex(part, 16) && rest.split(':').next().is_some_and(|author| is_lower_hex(author, 32)) {
            let clock = u64::from_str_radix(part, 16).ok()?;
            return Some((&text[..at], clock.min(u64::MAX - clock), rest));
        }
        at += part.len() + 1;
    }
    None
}

/// The conflicts a namespace's state holds.
fn conflicts(state: &Value) -> impl Iterator<Item = &Value> {
    let rows = &state["projection"]["Module"]["state"]["conflicts"];
    rows.as_array().into_iter().flatten()
        .chain(rows.as_object().into_iter().flatten().flat_map(|(_, rows)| rows.as_array().into_iter().flatten()))
}

/// The settings of a namespace that `made` has and `unset` leaves as they are in `fresh`: single
/// values of the whole part, not its records, and preferences for something that `unset` has too.
fn settings_made(made: &Value, unset: &Value, fresh: &Value) -> Vec<String> {
    let [made, unset, fresh] = [made, unset, fresh].map(|state| &state["projection"]["Module"]["state"]);
    let preferences = made["preferences"].as_object().into_iter().flatten()
        .filter(|(name, _)| {
            let target = name.split_once(':').and_then(|(_, rest)| rest.rsplit_once(':')).map_or("", |(target, _)| target);
            unset["preferences"].get(name).is_none()
                && (target.is_empty() || ["shows", "episodes"].iter().any(|all| unset[all].get(target).is_some())
                    // An episode names its show also where that show is no record.
                    || unset["episodes"].as_object().is_some_and(|all| all.values().any(|episode| episode["show"] == target)))
        })
        .map(|(name, _)| format!("preferences.{name}"));
    made.as_object().into_iter().flatten()
        .filter(|(field, value)| !["prefix", "revision", "review_revision"].contains(&field.as_str())
            && matches!(value, Value::Bool(_) | Value::String(_))
            && **value != fresh[field.as_str()] && unset[field.as_str()] == fresh[field.as_str()])
        .map(|(field, _)| field.clone())
        .chain(preferences)
        .collect()
}

/// Whether an object is one record and not a collection of them by ID: it says which it is or when it
/// was written. A field more is another record.
fn is_record(path: &[String], value: &serde_json::Map<String, Value>) -> bool {
    (path.len() > 4 && path[..3] == ["Kinds", "state", "records"])
        || ["id", "revision", "clock"].iter().any(|field| value.get(*field).is_some_and(|v| v.is_string() || v.is_number()))
        // What a module keeps around one: a book with its readings, a cell with its other versions, an
        // annotation's thread, a feed.
        || ["readings", "alternatives", "nodes", "responses"].iter().any(|field| value.get(*field).is_some_and(|v| v.is_object() || v.is_array()))
}

/// Whether a list is sorted by what its entries say, as a set is, not by when they were written.
fn in_text_order(rows: &[Value]) -> bool {
    fn order(a: &Value, b: &Value) -> std::cmp::Ordering {
        match (a, b) {
            (Value::String(a), Value::String(b)) => a.cmp(b),
            (Value::Array(a), Value::Array(b)) => a.iter().zip(b)
                .map(|(a, b)| order(a, b))
                .find(|o| o.is_ne())
                .unwrap_or_else(|| a.len().cmp(&b.len())),
            _ => a.to_string().cmp(&b.to_string()),
        }
    }
    rows.windows(2).all(|w| order(&w[0], &w[1]).is_le())
}

/// The clock of an entry in a list with the newest first. Such a list has what was written at one clock
/// in the order of the writers, and not newest first, so under other clocks those change places.
fn counted_down(entry: &Value) -> Option<u64> {
    let key = entry.as_array()?.first()?.as_str()?;
    let (before, clock, _) = clocked(key).filter(|_| !key.contains('\0'))?;
    let written = u64::from_str_radix(key.get(before.len()..before.len() + 16)?, 16).ok()?;
    (written != clock).then_some(clock)
}

/// Whether entries, each with its place in the old and the new list, changed their order.
fn out_of_order(mut places: Vec<(usize, usize, Option<u64>)>) -> bool {
    places.sort_unstable();
    for tied in places.chunk_by_mut(|a, b| a.2.is_some() && a.2 == b.2) {
        tied.sort_unstable_by_key(|place| place.1);
    }
    places.windows(2).any(|w| w[0].1 > w[1].1)
}

/// Whether a list's entry says when it was written: a shelf entry, `[sort key, item]`, or a row with
/// a clock in it. A list of those is in an order that counts.
fn has_a_clock(entry: &Value) -> bool {
    match entry {
        Value::Array(rows) => rows.first().and_then(Value::as_str).is_some_and(|key| clocked(key).is_some()),
        Value::Object(map) => map.get("clock").is_some_and(Value::is_number) || map.values().any(has_a_clock),
        _ => false,
    }
}

impl Same {
    fn same_clock(&self, old: u64, new: u64) -> bool {
        old == new || self.clocks.contains(&(old, new))
    }

    fn same_text(&self, old: &str, new: &str) -> bool {
        match (clocked(old), clocked(new)) {
            (Some((of, a, old)), Some((what, b, new))) => of == self.old_text(what) && self.same_clock(a, b) && old == self.old_text(new),
            _ => old == new || old == self.old_text(new),
        }
    }

    /// `text` with every new ID in it, alone or inside a composite key, replaced by the old one.
    fn old_text(&self, text: &str) -> String {
        if let Some(old) = self.ids.get(text) {
            return old.clone();
        }
        if text.len() <= 32 {
            return text.to_owned();
        }
        // IDs are runs of lowercase hex, so only whole runs can name one.
        let mut out = String::with_capacity(text.len());
        let mut run = String::new();
        for c in text.chars().map(Some).chain([None]) {
            match c {
                Some(c @ ('0'..='9' | 'a'..='f')) => run.push(c),
                other => {
                    out.push_str(self.ids.get(&run).unwrap_or(&run));
                    run.clear();
                    out.extend(other);
                }
            }
        }
        out
    }

    /// A stable text of `value` without numbers, under the old IDs: what orders set-like lists.
    fn sort_key(&self, value: &Value, translate: bool) -> String {
        match value {
            Value::Number(_) => "#".into(),
            Value::String(s) => {
                let s = clocked(s).map_or_else(|| s.clone(), |(before, _, rest)| format!("{before}{rest}"));
                if translate { self.old_text(&s) } else { s }
            }
            Value::Array(rows) => {
                let mut keys: Vec<_> = rows.iter().map(|v| self.sort_key(v, translate)).collect();
                keys.sort();
                format!("[{}]", keys.join(","))
            }
            Value::Object(map) => {
                let mut keys: Vec<_> = map.iter().map(|(k, v)| format!(
                    "{}:{}",
                    if translate { self.old_text(k) } else { k.clone() },
                    self.sort_key(v, translate)
                )).collect();
                keys.sort();
                format!("{{{}}}", keys.join(","))
            }
            other => other.to_string(),
        }
    }

    /// Compare two checkpoints of the namespace `ns`. A field of the old one that is as in `fresh`, a
    /// state nothing was ever written to, says nothing.
    fn compare_states(
        &self,
        ns: &str,
        old: Value,
        new: Value,
        fresh: &Value,
        absent: &BTreeSet<(String, String)>,
        check: &mut NamespaceCheck,
    ) {
        // Who keeps a file is a text of the app's own, which a move leaves as it is.
        let as_written = Self { within: self.within, ..Self::default() };
        as_written.compare(&files(ns, &old, absent), &files(ns, &new, absent), &mut vec!["files".into()], check);
        let [mut old, mut new] = [old, new].map(|mut state| state["projection"].take());
        comparable(&mut old);
        comparable(&mut new);
        // The new library declares a shared kind as it is now.
        if let Some(kinds) = old.pointer_mut("/Kinds/state/kinds").and_then(Value::as_array_mut) {
            *kinds = crate::catalog::caught_up(ns, kinds);
        }
        if self.within {
            self.review_additions(&old, &new, check);
            side_by_side(&mut old);
            side_by_side(&mut new);
            for part in ["/Module/state", "/Module/state/shelf", "/Kinds/state"] {
                let empty = fresh["projection"].pointer(part);
                let (Some(old), Some(new)) = (
                    old.pointer_mut(part).and_then(Value::as_object_mut),
                    new.pointer(part).and_then(Value::as_object),
                ) else { continue };
                // The kinds themselves are compared before an operation is brought in.
                old.retain(|field, value| !is_tally(value) && !new.get(field).is_some_and(is_tally)
                    && !(part == "/Kinds/state" && field == "kinds")
                    && empty.is_none_or(|empty| empty[field] != *value));
            }
        }
        self.compare(&old, &new, &mut vec![], check);
    }

    /// Name a review choice or an exclusion that the new state has for a thread of the old one, which
    /// had none for it.
    fn review_additions(&self, old: &Value, new: &Value, check: &mut NamespaceCheck) {
        let [old, new] = [old, new].map(|projection| &projection["Module"]["state"]);
        for field in ["review_choices", "review_excluded"] {
            let threads = |state: &Value| -> Vec<String> {
                match &state[field] {
                    Value::Object(choices) => choices.keys().cloned().collect(),
                    Value::Array(excluded) => excluded.iter().filter_map(Value::as_str).map(str::to_owned).collect(),
                    _ => vec![],
                }
            };
            let had = threads(old);
            for thread in threads(new).iter().map(|thread| self.old_text(thread)) {
                if old["annotations"].get(&thread).is_some() && !had.contains(&thread) {
                    check.differs(&["Module".into(), "state".into(), field.into(), thread], "added");
                }
            }
        }
    }

    /// Whether every entry of `old` has its own equal in `new`, in the same order unless both are
    /// kept in the order of what they say.
    fn holds(&self, old: &[Value], new: &[Value]) -> Option<usize> {
        if !(in_text_order(old) && in_text_order(new)) {
            let mut rest = new.iter();
            return old.iter().position(|x| !rest.any(|y| self.equal(x, y)));
        }
        let mut places = HashMap::<String, Vec<usize>>::new();
        for (at, y) in new.iter().enumerate() {
            places.entry(self.sort_key(y, true)).or_default().push(at);
        }
        let mut found = Vec::new();
        for (i, x) in old.iter().enumerate() {
            let Some(at) = places.get_mut(&self.sort_key(x, false))
                .and_then(|all| all.iter().position(|at| self.equal(x, &new[*at])).map(|n| all.remove(n)))
            else { return Some(i) };
            if has_a_clock(x) {
                found.push((i, at, counted_down(x)));
            }
        }
        out_of_order(found).then_some(0)
    }

    fn equal(&self, old: &Value, new: &Value) -> bool {
        self.equal_in(old, new, !self.within)
    }

    fn equal_in(&self, old: &Value, new: &Value, whole: bool) -> bool {
        let mut probe = NamespaceCheck::default();
        self.compare_in(old, new, whole, &mut vec![], &mut probe);
        probe.differences == 0
    }

    fn compare(&self, old: &Value, new: &Value, path: &mut Vec<String>, out: &mut NamespaceCheck) {
        self.compare_in(old, new, !self.within, path, out);
    }

    /// `whole` where nothing may be added either: everywhere inside one record.
    fn compare_in(&self, old: &Value, new: &Value, whole: bool, path: &mut Vec<String>, out: &mut NamespaceCheck) {
        match (old, new) {
            (Value::String(a), Value::String(b)) => {
                if !self.same_text(a, b) {
                    out.differs(path, "changed");
                }
            }
            (Value::Number(a), Value::Number(b)) => {
                let clocks = a.as_u64().zip(b.as_u64()).is_some_and(|(a, b)| self.same_clock(a, b));
                if a != b && !clocks {
                    out.differs(path, "changed");
                }
            }
            (Value::Object(a), Value::Object(b)) => {
                let whole = whole || is_record(path, a);
                let mut b: BTreeMap<String, &Value> = b.iter().map(|(k, v)| (self.old_text(k), v)).collect();
                for (key, value) in a {
                    path.push(key.clone());
                    match b.remove(key) {
                        Some(other) => self.compare_in(value, other, whole, path, out),
                        None => out.differs(path, "missing"),
                    }
                    path.pop();
                }
                for key in b.keys().filter(|_| whole) {
                    path.push(key.clone());
                    out.differs(path, "added");
                    path.pop();
                }
            }
            (Value::Array(a), Value::Array(b)) if !whole => {
                if let Some(at) = self.holds(a, b) {
                    path.push(at.to_string());
                    out.differs(path, "gone, changed or in another order");
                    path.pop();
                }
            }
            (Value::Array(a), Value::Array(b)) => {
                if a.len() != b.len() {
                    return out.differs(path, "a different number of entries");
                }
                // A list kept in ID order reorders under new IDs, so an unequal pair is compared
                // again in an order both sides share. Any other list must keep its order.
                if a.iter().zip(b).all(|(x, y)| self.equal_in(x, y, true)) {
                    return;
                }
                let sorted = |rows: &[Value], translate| {
                    let mut rows: Vec<_> = rows.iter().enumerate()
                        .map(|(at, v)| (self.sort_key(v, translate), at, v.clone()))
                        .collect();
                    rows.sort_by(|x, y| x.0.cmp(&y.0));
                    rows
                };
                if !(in_text_order(a) && in_text_order(b)) {
                    return out.differs(path, "in another order, or changed");
                }
                let mut places = Vec::new();
                for (i, (x, y)) in sorted(a, false).iter().zip(&sorted(b, true)).enumerate() {
                    path.push(i.to_string());
                    self.compare_in(&x.2, &y.2, true, path, out);
                    path.pop();
                    if has_a_clock(&x.2) {
                        places.push((x.1, y.1, counted_down(&x.2)));
                    }
                }
                // New clocks are fine, another order of what was added is not, not even of what
                // was added at one clock, but where the newest is first.
                if out_of_order(places) {
                    out.differs(path, "in another order");
                }
            }
            (a, b) if a == b => {}
            _ => out.differs(path, "changed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The saved shelf after a move: IDs and clocks are new, and IDs order what shares a clock.
    #[test]
    fn a_shelf_under_new_ids_and_clocks_is_the_same_until_an_item_changes_place() {
        let id = |c: &str| c.repeat(64);
        // Each item: the clock and ID of the operation that added it. The first two share a clock.
        let shelf = |items: [(u64, String); 3], tagged: &str| {
            let mut keys: Vec<_> = items.iter().zip(["one", "two", "three"])
                .map(|((clock, id), item)| json!([format!("{clock:020}\0me\0{id}"), item]))
                .collect();
            keys.sort_by_key(Value::to_string);
            let at = |item: &str| keys.iter().position(|k| k[1] == item).expect("a listed item");
            let mut projection = json!({"Module": {"state": {"shelf": {"item_order": [
                keys, [[0, 1, 2], [at(tagged)]], {"all": {"added": 0}, "tag": {"added": 1}},
            ]}}}});
            comparable(&mut projection);
            projection
        };
        let mut same = Same::default();
        same.ids.extend([(id("b"), id("a")), (id("a"), id("b")), (id("d"), id("c"))]);
        same.clocks.extend([(7, 20), (7, 21), (9, 22), (9, 5)]);
        let old = shelf([(7, id("a")), (7, id("b")), (9, id("c"))], "one");
        let new = |third: u64, tagged: &str| shelf([(20, id("b")), (21, id("a")), (third, id("d"))], tagged);
        assert!(same.equal(&old, &new(22, "one")));
        assert!(!same.equal(&old, &new(22, "two")), "another item in the bucket");
        assert!(!same.equal(&old, &new(23, "one")), "a clock of no moved operation");
        let turned = shelf([(21, id("b")), (20, id("a")), (22, id("d"))], "one");
        assert!(!same.equal(&old, &turned), "two items of one clock the other way round");
        assert!(!same.equal(&old, &new(5, "one")), "an item before those it followed");
    }

    /// Sort keys that count up and down, and the saved items beside an item with a field of its own.
    #[test]
    fn clocks_in_sort_keys_and_items_in_columns_are_read_as_what_they_say() {
        let (author, id, new) = ("a".repeat(32), "1".repeat(64), "2".repeat(64));
        let mut same = Same { within: true, ..Same::default() };
        same.ids.insert(new.clone(), id.clone());
        same.clocks.insert((7, 20));
        let up = |clock: u64, id: &str| json!([[format!("{clock:016x}:{author}:{id}"), "x"]]);
        let down = |clock: u64, id: &str| json!([[format!("{:016x}:{author}:{id}", u64::MAX - clock), "x"]]);
        for keys in [&up as &dyn Fn(u64, &str) -> Value, &down] {
            assert!(same.equal(&keys(7, &id), &keys(20, &new)));
            assert!(!same.equal(&keys(7, &id), &keys(21, &new)));
        }
        // Two written at one clock are listed by writer also where the newest is first, so they change
        // places; two written at different clocks do not.
        let row = |clock: u64, id: &str| down(clock, id)[0].clone();
        let (more, moved) = ("e".repeat(32), "f".repeat(32));
        same.ids.insert(moved.clone(), more.clone());
        same.clocks.extend([(17, 31), (17, 30), (18, 30)]);
        assert!(same.equal(&json!([row(17, &id), row(17, &more)]), &json!([row(31, &moved), row(30, &new)])));
        assert!(!same.equal(&json!([row(18, &more), row(17, &id)]), &json!([row(31, &new), row(30, &moved)])));
        // A podcast note is listed by its second first, then as the others.
        let at = |second: u64, clock: u64, id: &str| json!([[format!("{second:016x}:{clock:016x}:{author}:{id}"), "x"]]);
        assert!(same.equal(&at(61, 7, &id), &at(61, 20, &new)));
        assert!(!same.equal(&at(61, 7, &id), &at(62, 20, &new)) && !same.equal(&at(61, 7, &id), &at(61, 21, &new)));
        let mut one = json!({"Module": {"state": {"items": [["title"], [["a", null, ["A"], {}, 7]]]}}});
        let mut two = json!({"Module": {"state": {"items": [["note", "title"],
            [["a", [false, true], ["A"], {}, 20], ["b", null, ["N", "B"], {}, 21]]]}}});
        comparable(&mut one);
        comparable(&mut two);
        assert!(same.equal(&one, &two));
        two["Module"]["state"]["items"]["a"]["value"]["title"] = json!("B");
        assert!(!same.equal(&one, &two));
    }

    /// A preference that one library has holds for the shows and episodes of both.
    #[test]
    fn a_preference_for_something_both_have_is_named() {
        let state = |state: Value| json!({"projection": {"Module": {"state": state}}});
        let made = state(json!({"preferences": {"global::speed": {}, "show:s:speed": {}, "episode:mine:speed": {}, "show:both:speed": {}}}));
        let unset = state(json!({"preferences": {"show:both:speed": {}}, "shows": {"s": {}, "both": {}}, "episodes": {}}));
        let named = ["preferences.global::speed", "preferences.show:s:speed"];
        assert_eq!(settings_made(&made, &unset, &state(json!({}))), named);
        let unset = state(json!({"preferences": {"show:both:speed": {}}, "episodes": {"e": {"show": "s"}}}));
        assert_eq!(settings_made(&made, &unset, &state(json!({}))), named);
    }

    /// The saved shelf keeps a bucket whose last item left, and one built anew has none.
    #[test]
    fn an_empty_shelf_bucket_says_nothing() {
        let state = |order: Value, counts: Value| {
            let mut state = json!({"Module": {"state": {"shelf": {"item_order": order, "bucket_counts": counts}}}});
            comparable(&mut state);
            state
        };
        let old = state(json!([["k"], [[0], []], {"live": {"added": 0}, "reading": {"added": 1}}]),
            json!({"live": {"total": 1}, "reading": {"total": 0}}));
        let new = state(json!([["k"], [[0]], {"live": {"added": 0}}]), json!({"live": {"total": 1}}));
        assert_eq!(old, new);
        assert_ne!(old, state(json!([[], [], {}]), json!({"live": {"total": 1}})));
    }

    /// The state a module makes of `ops`, each its clock, kind and payload.
    fn folded(module: &dyn colophon_core::domain::DomainModule, ops: &[(u64, &str, Value)]) -> Value {
        let mut ops = ops.to_vec();
        ops.sort_by_key(|op| op.0);
        let mut state = module.new_state();
        let author = colophon_core::domain::AuthorContext {
            kind: colophon_core::model::MemberKind::Device, library: String::new(), grant: None,
        };
        for (clock, kind, payload) in ops {
            state.apply(&colophon_core::model::OperationView {
                id: format!("op{clock}"), kind: kind.into(), author: "me".into(), author_label: "Me".into(),
                origin: "person".into(), clock, authority: None, created: "2026-11-06T00:00:00Z".into(), payload,
            }, &author, false);
        }
        let state: Value = serde_json::from_str(state.checkpoint().expect("a state").get()).expect("JSON");
        assert!(state["invalid"].as_array().is_some_and(Vec::is_empty), "{}", state["diagnostics"]);
        json!({"projection": {"Module": {"state": state}}})
    }

    /// What one library's state lost or changed inside that of both.
    fn beside(module: &dyn colophon_core::domain::DomainModule, one: &Value, both: &Value) -> Vec<String> {
        let mut check = NamespaceCheck::default();
        let same = Same { within: true, ..Same::default() };
        same.compare_states("n", one.clone(), both.clone(), &folded(module, &[]), &BTreeSet::new(), &mut check);
        assert_eq!(check.differences, check.first_differences.len());
        check.first_differences
    }

    /// Both libraries had two articles with a note on each, and each reviewed since.
    #[test]
    fn reviews_of_two_libraries_differ_only_where_they_are_about_one_thread() {
        let module = &colophon_saved::ReadingSaved;
        let blob = |n: u64| json!({"digest": format!("{n:064x}"), "size": 128, "mediaType": "text/plain"});
        // An article and a note on it, both under one name.
        let noted = |clock: u64, name: &str| {
            let mut source = json!({"id": "pending", "metadata": blob(clock), "original": blob(clock + 1), "mediaType": "text/plain",
                "origin": {"kind": "file"}, "capturedAt": "2026-11-06T00:00:00Z", "extractionVersion": 1, "coverage": "complete"});
            source["id"] = json!(colophon_saved::source_id(&source).expect("an ID"));
            let id = source["id"].clone();
            vec![
                (clock, "capture", json!({"id": name, "title": "Article"})),
                (clock + 1, "retainSource", json!({"id": id, "item": name, "manifest": source, "select": true, "expect": null})),
                (clock + 2, "reviseAnnotation", json!({"id": format!("on-{name}"), "thread": name, "item": name,
                    "source": id, "parents": [], "action": "create", "text": "A note",
                    "anchor": {"kind": "text", "passageID": "p", "startUTF16": 0, "lengthUTF16": 4, "quote": "text"}})),
            ]
        };
        let review = |clock: u64, action: &str, thread: &str| {
            let mut payload = json!({"id": format!("r{clock}"), "action": action});
            if !thread.is_empty() {
                payload["thread"] = json!(thread);
            }
            if action == "passed" {
                payload["annotation"] = json!(format!("on-{thread}"));
            }
            (clock, "changeReview", payload)
        };
        let state = |parts: &[&[(u64, &str, Value)]]| folded(module, &parts.concat());
        let shared = [noted(10, "both"), noted(20, "also")].concat();
        let mine = [noted(30, "mine"), vec![review(50, "enable", ""), review(52, "passed", "mine")]].concat();
        let yours = [noted(40, "yours"), vec![review(51, "enable", ""), review(53, "exclude", "yours")]].concat();
        let both = state(&[&shared, &mine, &yours]);
        for one in [&mine, &yours] {
            assert_eq!(beside(module, &state(&[&shared, one]), &both), [""; 0]);
        }
        // What the other library decided about a thread that this one has too.
        let decided = [review(60, "exclude", "both"), review(61, "passed", "also")];
        let both = state(&[&shared, &mine, &yours, &decided]);
        assert_eq!(beside(module, &state(&[&shared, &mine]), &both),
            ["Module.state.review_choices.also: added", "Module.state.review_excluded.both: added"]);
        assert_eq!(beside(module, &state(&[&shared, &yours, &decided]), &both), [""; 0]);
    }

    /// Both libraries had a notebook, and each added cells after the same one.
    #[test]
    fn cells_added_in_two_libraries_keep_their_order_without_their_numbers() {
        let module = &colophon_notes::Notes;
        let put = |clock: u64, id: &str, after: Value| (clock, "putCell", json!({"id": id, "notebook": "b",
            "kind": "markdown", "source": id, "after": after, "expect": null}));
        let shared = vec![
            (1, "createNotebook", json!({"id": "b", "title": "Book"})),
            put(2, "one", Value::Null), put(3, "two", json!("one")),
        ];
        let mine = [put(4, "z", json!("one")), put(6, "a", json!("z"))];
        let yours = [put(5, "y", json!("one")), put(7, "c", json!("y"))];
        let state = |parts: &[&[(u64, &str, Value)]]| folded(module, &parts.concat());
        let both = state(&[&shared, &mine, &yours]);
        for one in [&mine, &yours] {
            let one = state(&[&shared, one]);
            assert_ne!(one.pointer("/projection/Module/state/order"), both.pointer("/projection/Module/state/order"));
            assert_eq!(beside(module, &one, &both), [""; 0]);
        }
        // A cell that the other library moved stands elsewhere among this one's own.
        let moved = [(8, "moveCell", json!({"id": "one", "notebook": "b", "after": "two"}))];
        let both = state(&[&shared, &mine, &yours, &moved]);
        let named = beside(module, &state(&[&shared, &mine]), &both);
        assert!(named.len() == 2 && named.iter().any(|at| at.starts_with("Module.state.order.b.")), "{named:?}");
        assert_eq!(beside(module, &state(&[&shared, &yours, &moved]), &both), [""; 0]);
        // And one that it wrote anew reads differently.
        let revised = [(9, "putCell", json!({"id": "two", "notebook": "b", "kind": "markdown", "source": "Other", "expect": "op3"}))];
        let named = beside(module, &state(&[&shared, &mine]), &state(&[&shared, &mine, &revised]));
        assert!(named.iter().any(|at| at.starts_with("Module.state.cells.two.")), "{named:?}");
    }

    #[test]
    fn a_list_in_another_order_is_not_the_same() {
        let (old_a, old_b, new_a, new_b) = ("1".repeat(64), "2".repeat(64), "4".repeat(64), "3".repeat(64));
        let mut same = Same::default();
        same.ids.extend([(new_a.clone(), old_a.clone()), (new_b.clone(), old_b.clone())]);
        // A set is kept in the order of its IDs, so new IDs order it anew.
        assert!(same.equal(&json!({"heads": [old_a, old_b]}), &json!({"heads": [new_b, new_a]})));
        // What was written in an order is not a set.
        let list = |rows: [&str; 3]| json!({"rows": rows});
        assert!(same.equal(&list(["b", "a", "c"]), &list(["b", "a", "c"])));
        assert!(!same.equal(&list(["b", "a", "c"]), &list(["a", "b", "c"])));
        // An ID in a reference moved with its operation.
        assert!(same.equal(&json!({"revision": old_a}), &json!({"revision": new_a})));
    }

    #[test]
    fn a_library_is_whole_inside_another_only_with_all_it_held() {
        let state = |title: &str, picked: &str, clock: u64| json!({"projection": {"Module": {"state": {
            "books": {"b": {"title": title, "clock": clock}}, "selected": {"b": picked},
            "queue": {"episodes": [picked]}, "byStatus": {"read": clock}, "count": clock,
        }}}, "sidecar": {"blobs": {"f": {"descriptor": 1}}, "references": {"f": [picked]}, "required": []}});
        let mut more = state("One", "a", 1);
        more["projection"]["Module"]["state"]["books"]["new"] = json!({"title": "New"});
        more["projection"]["Module"]["state"]["queue"]["episodes"] = json!(["z", "a", "b"]);
        more["projection"]["Module"]["state"]["count"] = json!(9);
        more["sidecar"]["references"]["f"] = json!(["a", "z"]);
        let same = Same { within: true, ..Same::default() };
        let differences = |old: &Value, new: &Value, fresh: &Value| {
            let mut check = NamespaceCheck::default();
            same.compare_states("n", old.clone(), new.clone(), fresh, &BTreeSet::new(), &mut check);
            check.differences
        };
        let one = state("One", "a", 1);
        assert_eq!(differences(&one, &more, &json!({})), 0);
        assert_eq!(differences(&more, &one, &json!({})), 3, "a book, the queue and a file's reference are gone");
        assert_eq!(differences(&one, &state("One", "b", 1), &json!({})), 3, "a choice, the queue and a reference");
        assert_eq!(differences(&one, &state("One", "a", 2), &json!({})), 1, "a record's own number counts");
        assert_eq!(differences(&one, &state("One", "b", 1), &one), 1, "what was never written says nothing");
        // A thread that both have says so when it has another version, though it has no ID of its own.
        let thread = |nodes: Value| json!({"projection": {"Module": {"state": {"graphs": {"t": {"nodes": nodes}}}}}});
        let (short, long) = (thread(json!({"r1": {"text": "a"}})), thread(json!({"r1": {"text": "a"}, "r2": {"text": "b"}})));
        assert_eq!(differences(&short, &long, &json!({})), 1, "another version in one thread");
    }
}
