//! A member may keep reading after its permission to write or propose has ended.
//! Each loss closes one interval with the exact headers the owner approved.

use super::{state::WriteChange, Access, Law, Obj, State};
use crate::v05::{
    encoding::is_digest, malformed, records::KeptSet, require, write::records::MAX_KEPT_DIGESTS,
    Result,
};
use serde_json::Value;
use std::collections::BTreeMap;

// Member, namespace, proposal. Writes sort before proposals.
type Scope = (String, String, bool);

/// The most chain heads one lost permission names, as for a removed member (§9.5).
pub const MAX_RETAINED_HEADS: usize = 16;

/// What a closed permission says of one record written before it closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retained {
    Kept,
    Lost,
    /// A header between a named head and this record is not held yet.
    Unavailable,
}

/// The namespace and digest of the newest record of one chain.
pub(crate) type ChainHead = (String, String);

/// Sorted, distinct digests.
fn digests_in(values: Vec<Value>) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::with_capacity(values.len());
    for value in values {
        let Value::String(digest) = value else {
            return Err(malformed("expected a retained digest"));
        };
        require(
            is_digest(&digest) && out.last().is_none_or(|last| last < &digest),
            "retained digests must be sorted and distinct SHA-256 digests",
        )?;
        out.push(digest);
    }
    Ok(out)
}

/// Whether a `retained` row is about this permission.
fn row_is(row: &Value, member: &str, namespace: &str, proposal: bool) -> bool {
    row["member"] == member
        && row["namespace"] == namespace
        && row["level"] == if proposal { "propose" } else { "write" }
}

impl State {
    /// Whether the permission a `retained` row is about closed after entry `signed`.
    fn closed_since(&self, row: &Value, signed: u64) -> bool {
        self.members.iter().filter(|m| row["member"] == m.request.member_id()).any(|m| {
            m.revoked_seq.is_some_and(|seq| seq > signed)
                || m.writing.iter().any(|c| {
                    c.seq > signed
                        && c.digests.is_some()
                        && row_is(row, &m.request.member_id(), &c.namespace, c.proposal)
                })
        })
    }

    /// The rows of a waiting change about writing that is still open.
    pub(crate) fn still_to_close(&self, proposal: &str, rows: Vec<Value>) -> Result<Vec<Value>> {
        let signed = self.waiting_proposal(proposal)?.seq;
        Ok(rows.into_iter().filter(|row| !self.closed_since(row, signed)).collect())
    }

    /// The permissions that need an approved snapshot, in signed row order.
    pub fn writing_lost(
        &self,
        law: &Law,
        founded: &BTreeMap<String, Law>,
        at_ms: i64,
    ) -> Vec<(String, String, bool)> {
        self.writing_lost_in(&self.preview_law(law, founded), at_ms)
    }

    pub(super) fn writing_lost_in(&self, next: &Self, at_ms: i64) -> Vec<(String, String, bool)> {
        self.writing_changes(next, at_ms)
            .into_iter()
            .filter_map(|(scope, (_, opens))| (!opens).then_some(scope))
            .collect()
    }

    /// Compare effective permissions across all accounts the key runs. Terms are an
    /// independent ceiling. Widening them has its own history at the cited sequence.
    fn writing_changes(&self, next: &Self, at_ms: i64) -> BTreeMap<Scope, (usize, bool)> {
        let mut changes = BTreeMap::new();
        let next_law = next.standing_law();
        for (index, member) in self.members.iter().enumerate() {
            if member.revoked_seq.is_some() || member.home != super::state::HomeStatus::NotHome {
                continue;
            }
            let id = member.request.member_id();
            // A member whose grant ends uses the separate removal rule.
            if !next_law.grants.iter().any(|g| g.id == id) {
                continue;
            }
            let was = self.member_has_law_grant_at(&id, false, at_ms);
            let is = next.member_has_law_grant_at(&id, false, at_ms);
            for entry in member.terms.records().unwrap_or_default() {
                let ns = &entry.namespace;
                for need in [Access::Write, Access::Propose] {
                    if entry.access < need {
                        continue;
                    }
                    let before = was && self.law_allows_records_at(&id, ns, need, at_ms);
                    let after = is && next.law_allows_records_at(&id, ns, need, at_ms);
                    if before != after {
                        changes.insert(
                            (id.clone(), ns.clone(), need == Access::Propose),
                            (index, after),
                        );
                    }
                }
            }
        }
        changes
    }

    /// Whether the member's terms came to allow this writing after entry `signed`.
    fn gained_since(&self, index: usize, ns: &str, proposal: bool, signed: u64) -> bool {
        let need = if proposal { Access::Propose } else { Access::Write };
        self.members[index].record_entry_at(ns, signed).is_none_or(|entry| entry.access < need)
    }

    pub(super) fn check_writing(
        &self,
        next: &Self,
        at_ms: i64,
        seq: u64,
        signed: u64,
        retained: Option<Value>,
    ) -> Result<Vec<(usize, WriteChange)>> {
        let mut items = match retained {
            None => Vec::new(),
            Some(Value::Array(rows)) if !rows.is_empty() => rows,
            _ => return Err(malformed("expected a nonempty retained list")),
        };
        // What closed while the change waited is settled: its own entry said what is kept.
        items.retain(|row| !self.closed_since(row, signed));
        let mut items = items.into_iter().peekable();
        let mut remaining = MAX_KEPT_DIGESTS;
        let mut changes = Vec::new();
        for ((id, namespace, proposal), (index, opens)) in self.writing_changes(next, at_ms) {
            let (digests, heads) = if opens {
                (None, Vec::new())
            } else if self.gained_since(index, &namespace, proposal, signed) {
                // Given while the change waited, so nobody who signed it could name it.
                (Some(Vec::new()), Vec::new())
            } else if self.ended_since(signed)
                && !items.peek().is_some_and(|row| row_is(row, &id, &namespace, proposal))
            {
                // Lost only because a grant ended while the change waited: as above.
                (Some(Vec::new()), Vec::new())
            } else {
                let item = items
                    .next()
                    .ok_or_else(|| malformed("missing retained permission"))?;
                let mut row = Obj::new(item, "retained[]")?;
                let level = if proposal { "propose" } else { "write" };
                require(
                    row.key_id("member")? == id
                        && row.string("namespace")? == namespace
                        && row.string("level")? == level,
                    "retained must name exactly the lost permissions in order",
                )?;
                let values = row.array("digests")?;
                // Libraries founded before 1.0 listed every record.
                let heads = if self.is_v1() { row.array("heads")? } else { Vec::new() };
                row.finish_closed()?;
                require(heads.len() <= MAX_RETAINED_HEADS, "too many retained heads")?;
                require(values.len() <= remaining, "too many retained digests")?;
                remaining -= values.len();
                (Some(digests_in(values)?), digests_in(heads)?)
            };
            changes.push((
                index,
                WriteChange {
                    seq,
                    issued_ms: at_ms,
                    namespace,
                    proposal,
                    digests,
                    heads,
                },
            ));
        }
        require(items.next().is_none(), "unexpected retained permission")?;
        Ok(changes)
    }

    /// The first boundary after a record's cited sequence decides its interval. A
    /// reopening follows a denied interval. Only a still-open interval uses today's law.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn retained_write<'a>(
        &self,
        id: &str,
        ns: &str,
        proposal: bool,
        seq: u64,
        created_ms: i64,
        digest: &str,
        reached: impl Fn(usize) -> Option<&'a KeptSet>,
    ) -> Option<Retained> {
        let member = self.members.iter().find(|m| m.request.member_id() == id)?;
        let need = if proposal {
            Access::Propose
        } else {
            Access::Write
        };
        let mut closed = false;
        for (index, change) in member.writing.iter().enumerate() {
            if change.namespace != ns || change.proposal != proposal {
                continue;
            }
            if change.seq > seq {
                // Only the verifier can create a close, and only after checking
                // membership AND the old law at issue time. A prior reopen is
                // required after any denial. Also require the original terms at
                // the cited sequence and an exact signed header no later than
                // the checked grant. Revocation has its own additional kept set.
                let allowed = !closed
                    && created_ms <= change.issued_ms
                    && member
                        .record_entry_at(ns, seq)
                        .is_some_and(|entry| entry.access >= need);
                let listed = |digests: &Vec<String>| {
                    digests.binary_search_by(|d| d.as_str().cmp(digest)).is_ok()
                };
                return Some(match (allowed, reached(index)) {
                    (false, _) => Retained::Lost,
                    _ if change.digests.as_ref().is_some_and(listed) => Retained::Kept,
                    (_, Some(set)) if set.digests.contains(digest) => Retained::Kept,
                    (_, Some(set)) if set.incomplete => Retained::Unavailable,
                    _ => Retained::Lost,
                });
            }
            closed = change.digests.is_some();
        }
        closed.then_some(Retained::Lost)
    }

    /// Every closed permission that names chain heads: the member, its place in the member's
    /// history, and the heads with their namespace.
    pub(crate) fn retained_heads(&self) -> Vec<(String, usize, Vec<ChainHead>)> {
        let mut out = Vec::new();
        for member in &self.members {
            for (index, change) in member.writing.iter().enumerate() {
                if !change.heads.is_empty() {
                    let heads =
                        change.heads.iter().map(|d| (change.namespace.clone(), d.clone())).collect();
                    out.push((member.request.member_id(), index, heads));
                }
            }
        }
        out
    }
}
