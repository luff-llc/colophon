//! Moving a whole library into a newly founded one, and the proof that it arrived.
//!
//! The move reuses the combine's readers and import publications. What is added is the
//! comparison: after the imports, every namespace of the new library must hold the same state
//! as the old one. The two are folded independently, so the comparison allows only what a new
//! library must change: operation IDs and the clocks that order them.
use super::imports::{output_id, CopyPlan, ImportBatch, VerifiedOperation};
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
    /// The first of them, as paths. A path names no title or text.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub first_differences: Vec<String>,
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

    /// The publications this new library still lacks from `plan`. Run again after an
    /// interruption, it returns only the rest.
    pub fn upgrade_batches(&self, plan: &CopyPlan) -> Result<Vec<(String, ImportBatch)>> {
        require(self.id().as_str() != plan.source(), "choose two different libraries")?;
        plan.imports.require_clear()?;
        let mut report = ImportReport::default();
        let writes = self.plan_writes(plan.operations(), ImportMode::Combine, &mut report);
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
                .find(|r| r.head() == self.head() && r.access(ns).is_none()
                    && r.scope.as_ref().is_none_or(|scope| scope.contains(ns)))
                .ok_or_else(|| Failure::Unavailable(format!("no source member can read {ns}")))?;
            let ops = by_space.get(ns.as_str()).map_or(&[][..], Vec::as_slice);
            namespaces.insert(ns.clone(), check_namespace(reader, into, ns, ops, absent)?);
        }
        Ok(UpgradeCheck {
            same: namespaces.values().all(|c: &NamespaceCheck| c.missing == 0 && c.differences == 0),
            namespaces,
        })
    }

    /// The state a read of `ns` answers from, live heads included.
    fn namespace_state(&self, ns: &str) -> Result<Value> {
        let overlay = self.d.overlaid(ns);
        let state = match (&overlay, self.d.folded.get(ns)) {
            (Some(overlay), _) => &overlay.fold.state,
            (None, Some(folded)) => &folded.fold.state,
            (None, None) => return Ok(Value::Null),
        };
        let text = state.checkpoint().map_err(|e| malformed(e.to_string()))?;
        // Two lines when a module holds the state: its own JSON is the second.
        let (head, own) = text.split_once('\n').map_or((text.as_str(), None), |(head, own)| (head, Some(own)));
        let parse = |json: &str| serde_json::from_str::<Value>(json).map_err(|e| malformed(e.to_string()));
        let mut value = parse(head)?;
        if let Some(own) = own {
            value["projection"]["Module"]["state"] = parse(own)?;
        }
        Ok(value)
    }
}

fn check_namespace(
    from: &Account,
    into: &Account,
    ns: &str,
    ops: &[&VerifiedOperation],
    absent: &BTreeSet<(String, String)>,
) -> Result<NamespaceCheck> {
    let mut check = NamespaceCheck::default();
    let clocks: HashMap<String, u64> = into
        .imported_clocks(ns)?
        .into_iter()
        .collect();
    let mut same = Same::default();
    let mut revisions = BTreeMap::new();
    for op in ops.iter().filter(|op| op.omission.is_none()) {
        if op.blob_digest().is_some_and(|d| absent.contains(&(ns.to_owned(), d.to_owned()))) {
            continue;
        }
        check.operations += 1;
        if into.import_operation(op, &mut revisions)?.is_some() {
            check.missing += 1;
            continue;
        }
        let new = output_id(into.id().projection_id(), ns, &op.import_key(), "0")
            .map_err(|e| malformed(e.to_string()))?;
        if let Some(clock) = clocks.get(&new) {
            same.clocks.insert((op.clock, *clock));
        }
        same.ids.insert(new, op.operation_id.clone());
    }
    same.ids.insert(into.id().as_str().into(), from.id().as_str().into());
    same.ids.insert(into.id().projection_id().into(), from.id().projection_id().into());
    let (mut old, mut new) = (from.namespace_state(ns)?, into.namespace_state(ns)?);
    comparable(&mut old["projection"]);
    comparable(&mut new["projection"]);
    same.compare(&old["projection"], &new["projection"], &mut vec![], &mut check);
    // The import bookkeeping differs by design. What it indexes for a reader is the files.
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
                // again in an order both sides share.
                if a.iter().zip(b).all(|(x, y)| self.equal(x, y)) {
                    return;
                }
                let sorted = |rows: &[Value], translate| {
                    let mut rows: Vec<_> = rows.iter().map(|v| (self.sort_key(v, translate), v.clone())).collect();
                    rows.sort_by(|x, y| x.0.cmp(&y.0));
                    rows
                };
                let mut clocks = Vec::new();
                for (i, (x, y)) in sorted(a, false).iter().zip(&sorted(b, true)).enumerate() {
                    path.push(i.to_string());
                    self.compare(&x.1, &y.1, path, out);
                    path.pop();
                    clocks.extend(entry_clock(&x.1).zip(entry_clock(&y.1)));
                }
                // New clocks are fine, another order of what was written one after the other is not.
                clocks.sort_unstable();
                if clocks.windows(2).any(|w| w[0].0 < w[1].0 && w[0].1 > w[1].1) {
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
        same.clocks.extend([(7, 20), (9, 21), (9, 5)]);
        let old = shelf([(7, id("a")), (7, id("b")), (9, id("c"))], "one");
        let new = |third: u64, tagged: &str| shelf([(20, id("b")), (20, id("a")), (third, id("d"))], tagged);
        assert!(same.equal(&old, &new(21, "one")));
        assert!(!same.equal(&old, &new(21, "two")), "another item in the bucket");
        assert!(!same.equal(&old, &new(22, "one")), "a clock of no moved operation");
        assert!(!same.equal(&old, &new(5, "one")), "an item before those it followed");
    }
}
