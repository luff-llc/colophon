//! Moving a whole library into a newly founded one, and the proof that it arrived.
//!
//! The move reuses the combine's readers and import publications. What is added is the
//! comparison: after the imports, every namespace of the new library must hold the same state
//! as the old one. The two are folded independently, so the comparison allows only what a new
//! library must change: operation IDs and the clocks that order them.
use super::imports::{blob_kind, output_id, CopyPlan, ImportBatch, Revisions, VerifiedOperation, BATCH_KIND};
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
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// The records of a namespace's `read`, by the field that lists them and their ID: an entry of a
/// map or of a list, or the field itself when it is one record, as a queue is. Counters beside
/// them are no records.
fn records_of(read: &Value) -> BTreeMap<(String, String), &Value> {
    fn id(row: &Value) -> Option<&str> {
        ["id", "operation"].iter().find_map(|key| row[*key].as_str())
    }
    fn rows<'a>(field: &str, list: &'a [Value], out: &mut BTreeMap<(String, String), &'a Value>) {
        for row in list {
            // A row without an ID is what it says, wherever it stands.
            let id = id(row).map_or_else(|| row.to_string(), str::to_owned);
            out.insert((field.to_owned(), id), row);
        }
    }
    let mut out = BTreeMap::new();
    for (field, value) in read.as_object().into_iter().flatten() {
        match value {
            Value::Array(list) => rows(field, list, &mut out),
            Value::Object(map) if map.values().all(|v| v.is_object() || v.is_array()) => {
                for (key, value) in map {
                    match value {
                        // Declared kinds: the rows of each.
                        Value::Array(list) if list.iter().all(|row| id(row).is_some()) => {
                            rows(&format!("{field}/{key}"), list, &mut out);
                        }
                        value => { out.insert((field.clone(), key.clone()), value); }
                    }
                }
            }
            Value::Object(_) => { out.insert((field.clone(), String::new()), value); }
            _ => {}
        }
    }
    out
}

/// How many of the records in `before` read differently in `after`, are gone, or have a conflict or
/// a refused change since. Both are a namespace's `read`, before and after another library's
/// records came in.
pub fn changed_records(before: &Value, after: &Value) -> usize {
    let (before, after) = (records_of(before), records_of(after));
    let set_aside = |field: &str| field == "invalid" || field.split('/').next() == Some("conflicts");
    let added = after.iter()
        .filter(|(key, _)| set_aside(&key.0) && !before.contains_key(key))
        .map(|(key, value)| (key.clone(), *value));
    before.iter()
        .filter(|(key, value)| after.get(key) != Some(value))
        .map(|(key, value)| (key.clone(), *value))
        .chain(added)
        .map(|((field, id), _)| if id.is_empty() { field } else { id })
        .collect::<BTreeSet<_>>()
        .len()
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
        self.fresh_library_plan(readers, without)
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
    pub fn unanswered_proposals(&self) -> usize {
        self.d.auth.namespaces().iter()
            .flat_map(|ns| self.proposals(ns))
            .filter(|p| p.state == "pending")
            .count()
    }

    /// Records of this library that are stored in any copy here and are not in effect, by why: a
    /// move leaves them out. `held:revokedBackdated` is for good, and the library shows none of
    /// them either; anything else may still take effect once this computer has what it lacks.
    /// `otherCopy` are in effect in one copy and not in the one the move reads.
    pub fn held_back(&self, readers: &[&Account], without: &[String]) -> BTreeMap<String, usize> {
        use crate::v05::{live::LiveVerdict, records::Outcome};
        let counts = |ns: &str| ns != crate::catalog::DEVICE_DECISIONS.namespace
            && !without.iter().any(|w| w == ns);
        // What each place holds, once: another copy that is up to date may know better.
        let mut held = BTreeMap::<&str, String>::new();
        let mut settled = BTreeSet::<&str>::new();
        let mut admitted = BTreeMap::<&str, &str>::new();
        for reader in readers {
            let current = reader.head() == self.head();
            for record in &reader.d.judgement.records {
                let ns = record.namespace.as_deref();
                if ns.is_some_and(|ns| !counts(ns)) {
                    continue;
                }
                match (&record.outcome, ns) {
                    (Outcome::Held(_) | Outcome::NewerFormat, _) => {
                        held.insert(&record.path, record.outcome.code());
                    }
                    (Outcome::Admitted, Some(ns)) if current => {
                        settled.insert(&record.path);
                        admitted.insert(&record.path, ns);
                    }
                    _ if current => { settled.insert(&record.path); }
                    _ => {}
                }
            }
            for (path, verdict) in reader.live_verdicts() {
                if path.split('/').nth(2).is_some_and(|ns| !counts(ns)) {
                    continue;
                }
                match verdict {
                    LiveVerdict::Equivocation | LiveVerdict::Quarantined(_) => {
                        held.insert(path, "live".into());
                    }
                    _ if current => { settled.insert(path); }
                    _ => {}
                }
            }
        }
        for ns in self.d.auth.namespaces().iter().filter(|ns| counts(ns)) {
            let Some(chosen) = readers.iter().find(|r| self.reads_all(r, ns)) else { continue };
            let here: HashSet<&str> = chosen.d.judgement.records.iter().map(|r| r.path.as_str()).collect();
            for (path, _) in admitted.iter().filter(|(path, of)| *of == ns && !here.contains(*path)) {
                held.insert(path, "otherCopy".into());
                settled.remove(path);
            }
        }
        let mut out = BTreeMap::new();
        for (_, why) in held.into_iter().filter(|(path, _)| !settled.contains(path)) {
            *out.entry(why).or_default() += 1;
        }
        out
    }

    /// Changes of the old library that this one lacks and that belong before something it
    /// already has for the same record, by namespace. Imported now, they would count as the
    /// newest and undo it. What this library has includes what came from any other library.
    pub fn upgrade_late(&self, plan: &CopyPlan) -> Result<BTreeMap<String, usize>> {
        /// What an operation changes: a record by its ID, or without one all of its category, as
        /// the one queue is.
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
        enum Target { Record(String), Category(String) }
        // Nothing, for an item of an append kind: it stands beside the others.
        let targets = |op: &VerifiedOperation| -> Vec<Target> {
            let record = op.payload["id"].as_str().map(|id| Target::Record(id.to_owned()));
            if op.declared {
                return record.into_iter().collect();
            }
            let category = self.modules().module(&op.namespace)
                .map_or("object", |module| module.identity_category(&op.kind)).to_owned();
            match record {
                Some(record) => vec![record, Target::Category(format!("{category}/record"))],
                None => vec![Target::Category(category)],
            }
        };
        let touches = |later: &BTreeSet<Target>, op: &VerifiedOperation| targets(op).iter().any(|t| match t {
            Target::Record(_) => later.contains(t),
            // A change of a whole category meets every change in it; one record's only those.
            Target::Category(c) => match c.strip_suffix("/record") {
                Some(category) => later.contains(&Target::Category(category.to_owned())),
                None => later.contains(t) || later.contains(&Target::Category(format!("{c}/record"))),
            },
        });
        // The names record is kept right by the host: it names libraries by ID.
        let kept = |op: &VerifiedOperation| op.omission.is_none() && !blob_kind(&op.kind)
            && op.namespace != crate::v05::names::NAMESPACE;

        let revisions = self.revisions(plan.operations(), false)?;
        let moved: HashSet<&String> = revisions.pairs().map(|(_, new)| new).collect();
        // What was written in this library itself since, or came from a third one.
        let mut later = BTreeMap::<String, BTreeSet<Target>>::new();
        for op in self.scoped_operations()? {
            for op in self.imported_children(&op)? {
                if kept(&op) && op.kind != BATCH_KIND && !moved.contains(&op.operation_id) {
                    later.entry(op.namespace.clone()).or_default().extend(targets(&op));
                }
            }
        }
        // Newest first, so each is met by what followed it.
        let mut late = BTreeMap::new();
        for op in plan.operations().iter().rev().filter(|op| kept(op)) {
            let here = self.import_operation(op, &revisions)?.is_none();
            let later = later.entry(op.namespace.clone()).or_default();
            if here {
                later.extend(targets(op));
            } else if touches(later, op) {
                *late.entry(op.namespace.clone()).or_default() += 1;
            }
        }
        Ok(late)
    }

    /// What a `read` of every namespace this replica reads answers, live heads included.
    pub fn readable_states(&self) -> Result<BTreeMap<String, Value>> {
        self.d.auth.namespaces().iter()
            .filter(|ns| self.access(ns).is_none())
            .map(|ns| {
                let read = self.ask_state(ns, |state| state.read())?;
                Ok((ns.clone(), read.unwrap_or_default()))
            })
            .collect()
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
            same.clocks.insert((op.clock, *clock));
        }
    }
    same.ids.insert(into.id().as_str().into(), from.id().as_str().into());
    same.ids.insert(into.id().projection_id().into(), from.id().projection_id().into());
    let (mut old, mut new) = (from.namespace_state(ns)?, into.namespace_state(ns)?);
    comparable(&mut old["projection"]);
    comparable(&mut new["projection"]);
    same.compare(&old["projection"], &new["projection"], &mut vec![], &mut check);
    // The import bookkeeping differs by design. What it indexes for a reader is the files.
    // Nothing the old library refused was moved, so the new one has nothing to refuse.
    if let Some(folded) = into.d.folded.get(ns) {
        check.refused = folded.fold.state.refused().len();
        check.differences += check.refused;
    }
    let files = |state: &Value| -> Value {
        let blobs = state["sidecar"]["blobs"].as_object().into_iter().flatten()
            .filter(|(digest, _)| !absent.contains(&(ns.to_owned(), (*digest).clone())))
            .map(|(digest, m)| (digest.clone(), json!({
                "descriptor": m["descriptor"],
                "references": state["sidecar"]["references"][digest].as_array().map(Vec::len),
            })))
            .collect::<serde_json::Map<_, _>>();
        json!({"files": blobs})
    };
    same.compare(&files(&old), &files(&new), &mut vec![], &mut check);
    Ok(check)
}

/// Drop what identifies a fold rather than its content: a module's running digest of the exact
/// operations and its receipts' digests, and the place among all operations at which a kinds
/// value was folded. The values that order chose stay, and each operation's content is checked
/// on its own by `import_operation`.
fn comparable(projection: &mut Value) {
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
        if let Some(order) = state.get_mut("shelf").and_then(|shelf| shelf.get_mut("item_order")) {
            *order = spelled_out(order);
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
}

/// A sort key that starts with an operation's clock, as twenty digits and a NUL: the clock and the rest.
fn clocked(text: &str) -> Option<(u64, &str)> {
    let (clock, rest) = text.split_once('\0')?;
    (clock.len() == 20).then(|| clock.parse().ok()).flatten().map(|clock| (clock, rest))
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

/// The clock of a shelf entry, `[sort key, item]`.
fn entry_clock(entry: &Value) -> Option<u64> {
    clocked(entry.get(0)?.as_str()?).map(|(clock, _)| clock)
}

impl Same {
    fn same_clock(&self, old: u64, new: u64) -> bool {
        old == new || self.clocks.contains(&(old, new))
    }

    fn same_text(&self, old: &str, new: &str) -> bool {
        match (clocked(old), clocked(new)) {
            (Some((a, old)), Some((b, new))) => self.same_clock(a, b) && old == self.old_text(new),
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
                let s = clocked(s).map_or(s.as_str(), |(_, rest)| rest);
                if translate { self.old_text(s) } else { s.to_owned() }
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

    fn equal(&self, old: &Value, new: &Value) -> bool {
        let mut probe = NamespaceCheck::default();
        self.compare(old, new, &mut vec![], &mut probe);
        probe.differences == 0
    }

    fn compare(&self, old: &Value, new: &Value, path: &mut Vec<String>, out: &mut NamespaceCheck) {
        let differs = |out: &mut NamespaceCheck, path: &[String], why: &str| {
            out.differences += 1;
            if out.first_differences.len() < SHOWN {
                out.first_differences.push(format!("{}: {why}", path.join(".")));
            }
        };
        match (old, new) {
            (Value::String(a), Value::String(b)) => {
                if !self.same_text(a, b) {
                    differs(out, path, "changed");
                }
            }
            (Value::Number(a), Value::Number(b)) => {
                let clocks = a.as_u64().zip(b.as_u64()).is_some_and(|(a, b)| self.same_clock(a, b));
                if a != b && !clocks {
                    differs(out, path, "changed");
                }
            }
            (Value::Object(a), Value::Object(b)) => {
                let mut b: BTreeMap<String, &Value> = b.iter().map(|(k, v)| (self.old_text(k), v)).collect();
                for (key, value) in a {
                    path.push(key.clone());
                    match b.remove(key) {
                        Some(other) => self.compare(value, other, path, out),
                        None => differs(out, path, "missing"),
                    }
                    path.pop();
                }
                for key in b.keys() {
                    path.push(key.clone());
                    differs(out, path, "added");
                    path.pop();
                }
            }
            (Value::Array(a), Value::Array(b)) => {
                if a.len() != b.len() {
                    return differs(out, path, "a different number of entries");
                }
                // A list kept in ID order reorders under new IDs, so an unequal pair is compared
                // again in an order both sides share. Any other list must keep its order.
                if a.iter().zip(b).all(|(x, y)| self.equal(x, y)) {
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
                    return differs(out, path, "in another order, or changed");
                }
                let mut places = Vec::new();
                for (i, (x, y)) in sorted(a, false).iter().zip(&sorted(b, true)).enumerate() {
                    path.push(i.to_string());
                    self.compare(&x.2, &y.2, path, out);
                    path.pop();
                    if entry_clock(&x.2).is_some() {
                        places.push((x.1, y.1));
                    }
                }
                // New clocks are fine, another order of what was added is not, not even of what
                // was added at one clock.
                places.sort_unstable();
                if places.windows(2).any(|w| w[0].1 > w[1].1) {
                    differs(out, path, "in another order");
                }
            }
            (a, b) if a == b => {}
            _ => differs(out, path, "changed"),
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
    fn every_record_is_compared_wherever_a_read_keeps_it() {
        // A map of records, a list of them, one record alone, declared kinds and a counter.
        let state = |title: &str, queue: &str| json!({
            "books": {"records": {"title": title}}, "notes": [{"id": "n", "text": title}],
            "queue": {"episodes": [queue], "revision": queue},
            "records": {"todo": [{"id": "records", "fields": {"text": title}}]}, "count": queue,
        });
        let mut more = state("One", "a");
        more["books"]["new"] = json!({"title": "New"});
        more["count"] = json!("b");
        assert_eq!(changed_records(&state("One", "a"), &more), 0);
        assert_eq!(changed_records(&state("One", "a"), &state("One", "b")), 1);
        assert_eq!(changed_records(&state("One", "a"), &state("Two", "a")), 2);
        assert_eq!(changed_records(&state("One", "a"), &json!({})), 3);
        more["conflicts"] = json!({"n": [{"id": "n", "candidate": "Two"}]});
        assert_eq!(changed_records(&state("One", "a"), &more), 1);
    }
}
