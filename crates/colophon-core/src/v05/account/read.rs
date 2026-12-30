//! Reading an account: views and queries through the unchanged domain modules, members,
//! controllers, homes, policy, the ledger, and what is pending and what the person must be
//! shown (§17.5).
use super::derived::{grant_of, model_kind, readable};
use super::{Account, Identity};
use crate::domain::{AgentPolicy, Effect, Spec};
use crate::model::{Denial, LedgerEntry, Member, NamespaceView, Outcome, Rejection};
use crate::v05::descriptor::{KeyForm, Role};
use crate::v05::encoding::{bounds, decode_base64};
use crate::v05::history::envelope::AuthEnvelope;
use crate::v05::history::law::{Carried, Writing};
use crate::v05::history::{transition_timing, HomeStatus, Objects, State};
use colophon_law::rules::Answer;
use crate::v05::names::shown;
use crate::v05::records::{Level, Outcome as Admission, OwedShare, ProposalState};
use crate::v05::slots::Slot;
use crate::v05::terms::{Access, RecordsEntry};
use crate::v05::write::authority::choose_transition_receipts;
use crate::v05::write::format_date;
use crate::v05::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// How long one owner's device has for what the library owes, before the next ([`Account::upkeep_turn_ms`]).
pub const UPKEEP_TURN_MS: i64 = 300_000;
/// The end of a turn in which no device starts anything.
const UPKEEP_GAP_MS: i64 = 60_000;
/// How far ahead a device's next turn is looked for: about a month.
const MAX_TURNS_AHEAD: i64 = 10_000;

/// Which of `all` devices has turn number `turn`: drawn from the number alone (SplitMix64), the same
/// on every device and in no pattern that a regular sync could stay out of step with.
fn whose_turn(turn: i64, all: usize) -> usize {
    let mut x = turn.unsigned_abs().wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    usize::try_from(x % (all as u64)).unwrap_or(0)
}

/// A controller, as the keyring holds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerInfo {
    /// The controller ID.
    pub id: String,
    /// The key descriptor: form, signing point, agreement or WebAuthn `rp` and credential.
    pub key: crate::v05::descriptor::KeyDescriptor,
    /// The label.
    pub label: String,
    /// Roles, as the protocol spells them.
    pub roles: Vec<String>,
    /// `raw` or `webauthn`.
    pub form: String,
    /// UV is required on its signatures.
    pub verification: bool,
    /// The holder it counts for under `countBy: holders`.
    pub holder: Option<String>,
    /// Some slot of the current vault names it.
    pub has_slot: bool,
    /// Added by an activation that is not final yet (§8.7).
    pub provisional: bool,
    /// Suspended by a pending transition at the account's clock.
    pub suspended: bool,
    /// The seq of the entry that added it (1 for the genesis, the activation's for a transition).
    pub added_seq: u64,
    /// The controllers that signed that entry, sorted: the signers of an immediate `keyring`
    /// entry; empty for the genesis and for a recording entry (spec §17.5 "Removal follow-up":
    /// what a removed controller added by immediate entries).
    pub added_by: Vec<String>,
}

/// The last moment a date can name (9999-12-31T23:59:59Z): an expiry there is no end.
pub const NO_END_MS: i64 = 253_402_300_799_000;

/// A member, with the 0.4 shape and what 0.5 adds.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MemberInfo {
    /// The 0.4-shaped member: ID, label, kind, grant (the `records` entries as namespaces and
    /// access), admission seq, revocation seq and the count of admitted records.
    pub member: Member,
    /// Writes in the signed terms, before a stop, expiry or later law can narrow them.
    pub declared_writable: Vec<String>,
    /// A record ceiling imposed by the current law, even if it still covers every existing namespace.
    pub limited: bool,
    /// Namespaces this member may read under its terms and the current law, regardless of key custody.
    pub readable: Vec<String>,
    /// Namespaces this member may write under its terms and the current law. Proposing alone is insufficient.
    pub writable: Vec<String>,
    /// Namespaces where the current terms and law allow proposals but no direct writes.
    pub proposal_only: Vec<String>,
    /// The current expiry, ms.
    pub expires_ms: Option<i64>,
    /// The last millisecond it is in. The law counts whole seconds and holds through the last, so where the law
    /// ends it this is up to 999 ms after `expires_ms`.
    pub last_ms: Option<i64>,
    /// Added by an activation that is not final yet.
    pub provisional: bool,
    /// A home of the account.
    pub home: bool,
    /// How many times its sessions were ended (the current session number, §9.6).
    pub session: u64,
    /// The controllers that signed the entry that granted it (seq `member.since`), sorted;
    /// empty when a recording entry admitted it (a home appointed by a transition). Spec §17.5
    /// "Removal follow-up": every member whose grant a removed controller signed.
    pub granted_by: Vec<String>,
}

/// Whether `home` is the one of `homes` whose answer settles what the library took: its first home, or its only one.
pub(crate) fn decides(homes: &[HomeInfo], home: &str) -> bool {
    match homes.iter().find(|h| h.primary) {
        Some(first) => first.id == home,
        None => homes.len() == 1 && homes[0].id == home,
    }
}

/// A home (§13.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HomeInfo {
    /// The member ID.
    pub id: String,
    /// The label.
    pub label: String,
    /// `home`, or `revocationPending` (its removal has not activated finally).
    pub status: String,
    /// Its endpoints.
    pub endpoints: Vec<String>,
    /// It is the one that orders the library's changes ([`Account::main_home`]). In a library from before 1.0, the
    /// one its policy names, if any.
    pub primary: bool,
}

/// The account policy (§6.3), as the verified keyring holds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyInfo {
    /// `threshold`.
    pub threshold: u64,
    /// `recoverThreshold`.
    pub recover_threshold: u64,
    /// `addThreshold`.
    pub add_threshold: u64,
    /// `countBy: holders`.
    pub count_by_holders: bool,
    /// Seconds a call's `created` may differ from the clock.
    pub call_window: u64,
    /// Seconds a head stays fresh.
    pub head_max_age: u64,
    /// Homes whose heads count.
    pub head_quorum: u64,
    /// Seconds a link may live.
    pub link_max_age: u64,
    /// `single` or `control`.
    pub member_rule: String,
    /// Seconds a pending transition waits.
    pub recovery_delay: u64,
    /// The primary home.
    pub primary_home: Option<String>,
}
pub use PolicyInfo as Policy;

/// One change of law on the verified branch.
struct LawStep {
    /// The seq of the entry that put it in force.
    seq: u64,
    /// The signed change: the entry's digest, or the waiting proposal's.
    digest: String,
    signers: Vec<String>,
    before: colophon_law::Law,
    after: colophon_law::Law,
}

/// The library's own keys: whoever may use, approve, change or recover it.
fn own_keys(law: &colophon_law::Law) -> BTreeSet<String> {
    [&law.use_, &law.sensitive, &law.amend, &law.recovery]
        .iter()
        .flat_map(|rule| rule.keys())
        .collect()
}

/// Whether two laws keep the library at different homes, or let another one order it.
fn moves_homes(before: &colophon_law::Law, after: &colophon_law::Law) -> bool {
    use colophon_law::modules::places;
    places::homes(before) != places::homes(after)
        || places::main_home(before) != places::main_home(after)
}

/// A signed change of law waiting out the law's delay. `law enact <id>` records it once
/// `due_ms` has passed; until then whoever may cancel a waiting change can (`law cancel`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WaitingLaw {
    /// The proposal's ID (`law enact <id>`).
    pub id: String,
    /// The key that signed it.
    pub by: String,
    /// When it was signed, ms.
    pub issued_ms: i64,
    /// When it can take effect, ms: the ordering home's recording plus the law's delay. Until
    /// this device holds that recording (`recorded`) it counts from signing, the earliest it can be.
    pub due_ms: i64,
    /// Whether this device holds the home's recording.
    pub recorded: bool,
    /// A recovery (it waits the recovery delay).
    pub recovery: bool,
    /// The keys it lets in: `(ID, label)`.
    pub admits: Vec<(String, String)>,
    /// The request of the one it lets in, as `member.add` of it would now and with nothing beside it (base64).
    pub lets_in_only: Option<String>,
    /// The keys whose access it ends.
    pub removes: Vec<String>,
    /// It ends someone's writing, and names what is kept of it. What they wrote since is lost
    /// unless the device that enacts it takes the last records in first. Also when it would
    /// take away access given since it was signed.
    pub ends_writing: bool,
    /// The keys it gives more record access.
    pub widens: Vec<String>,
    /// The library's own keys it adds: `(ID, label)`.
    pub adds_keys: Vec<(String, String)>,
    /// Those of `adds_keys` that may change the law; the others only let someone in.
    pub adds_owners: Vec<String>,
    /// Those of `adds_keys` that may let others in only within limits of their own.
    pub adds_limited: Vec<String>,
    /// The library's own keys it removes.
    pub drops_keys: Vec<String>,
    /// It takes that one key out as `key.remove` would now, and does nothing beside it: it ends or narrows no one,
    /// and the keys left can still change the rules, or `key.remove` would be refused.
    pub removes_key_only: bool,
    /// It changes which homes keep the library, or which one orders it.
    pub homes: bool,
    /// The addresses of the homes it lets in.
    pub home_endpoints: Vec<String>,
    /// What else it does to the rules, each in words: how long changes wait, who may change the rules, cancel or
    /// recover, what an act needs, and what a grant that stays may do from then on.
    pub rules: Vec<String>,
}

/// A pending transition, as §17.5 says it must be shown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingTransition {
    /// The transition's body digest.
    pub digest: String,
    /// Who proposed it.
    pub by: String,
    /// Its signers, with labels: `(ID, label)`.
    pub signers: Vec<(String, String)>,
    /// `issued`, ms.
    pub issued_ms: i64,
    /// The seq of the entry it is anchored on.
    pub anchor_seq: u64,
    /// The verified seq at which this account first held it (local memory, §17.5).
    pub first_seen_seq: Option<u64>,
    /// Its due time, when the held receipts decide it.
    pub due_ms: Option<i64>,
    /// Its veto deadline, when the held receipts decide it.
    pub veto_deadline_ms: Option<i64>,
    /// Not vetoable: every control key signed.
    pub full_set: Option<bool>,
    /// The components of the change, by name.
    pub components: Vec<String>,
    /// Controllers it removes.
    pub removes: Vec<String>,
    /// Controllers it adds.
    pub adds: Vec<String>,
    /// Digests of held vetoes naming it.
    pub vetoes: Vec<String>,
    /// Some key on this device may veto it (it holds `control` or `recover`) and the deadline
    /// has not passed.
    pub vetoable: bool,
}

/// An activation the person has not seen (§17.5 "Missed notices are visible afterwards").
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeenActivation {
    /// The seq of the entry that put it in force.
    pub seq: u64,
    /// The digest of the signed change: the transition, the waiting proposal or the entry.
    pub transition: String,
    /// Who signed it.
    pub signers: Vec<String>,
    /// What it changed: a transition's components, or for a change of law those of `keyring`
    /// (the library's own keys), `homes` and `recovery` it touched.
    pub components: Vec<String>,
    /// When each home receipted a transition: `(home ID, received ms)`.
    pub receipted: Vec<(String, i64)>,
}

/// The removal follow-up of one activation that removed controllers (§17.5): what the removed
/// keys admitted since that transition's anchor and the removal did not already remove.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovalFollowUp {
    /// The `activate` entry's seq.
    pub seq: u64,
    /// The transition's anchor seq.
    pub anchor_seq: u64,
    /// The controllers it removed.
    pub removed: Vec<String>,
    /// Current members whose grant a removed key signed after the anchor.
    pub members: Vec<String>,
    /// Current `approve` or `sign` controllers a removed key added by an immediate entry after
    /// the anchor.
    pub controllers: Vec<String>,
}

/// What the person must be shown (§17.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notices {
    /// Pending transitions the host has not shown.
    pub pending: Vec<PendingTransition>,
    /// Changes to the library's keys, homes and recovery since the host last showed the history
    /// that no key on this device signed.
    pub activations: Vec<SeenActivation>,
    /// Members and namespaces owed shares (a `renew` carries them, §9.4).
    pub owed: Vec<OwedInfo>,
    /// Non-`sign` controllers no slot of the current vault names (§6.4, §8.3): they need the
    /// seed by §7.4 and a self-slot.
    pub controllers_without_slot: Vec<String>,
    /// The vault is retiring: a `vault` entry is owed (§8.3).
    pub vault_retiring: bool,
    /// The account has no home: no witness of time or order (§13.1).
    pub no_home: bool,
    /// Changes made here that lost to another device's, and what this member wrote since.
    pub came_second: Option<super::CameSecond>,
    /// Sections where something this device wrote waits for older changes. The engine fills it (`Engine::notices`).
    #[serde(default)]
    pub held_back: Vec<HeldBack>,
    /// Semantic warning codes for the law in force.
    pub law_warnings: Vec<String>,
}

/// Changes this device made on top of records that no home has and that go nowhere unasked: the writer is out and the
/// removal didn't keep them. They have no effect, here or elsewhere, until those are there or the others have written enough.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeldBack {
    /// The section.
    pub namespace: String,
    /// How many changes of this device wait.
    pub changes: u64,
    /// The operation IDs they wait for, by who wrote them. One of an earlier key of this device is in
    /// [`super::UnsentChanges`], where the person can pick it. For another's only an owner's device that has it can help.
    pub waits_for: Vec<(String, String)>,
}

/// A share a member is owed (§9.4): an epoch of a namespace in its scope that no epoch object
/// sealed to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwedInfo {
    /// The member ID.
    pub member: String,
    /// The namespace.
    pub namespace: String,
    /// The epoch.
    pub epoch: u64,
    /// The member's admission is not final yet.
    pub provisional: bool,
    /// This device holds the epoch's key, and so can pass it on.
    pub held: bool,
}

/// A proposal and its standing (§11.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalInfo {
    /// The namespace.
    pub namespace: String,
    /// The proposal's operation ID.
    pub id: String,
    /// The proposer.
    pub proposer: String,
    /// The proposal's kind.
    pub kind: String,
    /// What it proposes: the operation's payload, as signed. A person sees it before accepting.
    pub payload: serde_json::Value,
    /// `pending`, `accepted` or `declined`.
    pub state: String,
    /// Who resolved it.
    pub by: Option<String>,
    /// An acceptance is never final (§11.6): an earlier-sorting resolution can still arrive.
    pub final_: bool,
}

pub use crate::model::LedgerEntry as LedgerLine;

/// The pending transitions held, not yet recorded on the branch, at `state`.
pub(super) fn pending_transitions(objects: &Objects, state: &State) -> Vec<PendingTransition> {
    if objects.pending.is_empty() {
        return Vec::new();
    }
    let (_, verified) = super::derived::effective_objects(objects, state);
    verified_pending_transitions(objects, state, &verified)
}

pub(super) fn verified_pending_transitions(
    objects: &Objects,
    state: &State,
    verified: &BTreeSet<Vec<u8>>,
) -> Vec<PendingTransition> {
    let mut vetoes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut found: Vec<(AuthEnvelope, Vec<u8>)> = Vec::new();
    for b in verified {
        let Ok(env) = AuthEnvelope::parse(
            b,
            bounds::TRANSITION_ENVELOPE,
            bounds::TRANSITION_ENVELOPE,
            true,
        ) else {
            continue;
        };
        match env.value.get("protocol").and_then(Value::as_str) {
            // One body under several envelopes is one object (§2.2): listed once.
            Some("colophon/transition/5") => {
                if !found.iter().any(|(f, _)| f.digest == env.digest) {
                    found.push((env, b.clone()))
                }
            }
            Some("colophon/veto/5") => {
                if let Some(t) = env.value.get("transition").and_then(Value::as_str) {
                    let list = vetoes.entry(t.to_string()).or_default();
                    if !list.contains(&env.digest) {
                        list.push(env.digest);
                    }
                }
            }
            _ => {}
        }
    }
    let label = |id: &str| -> String {
        state
            .signer_directory()
            .get(id)
            .map(|c| c.label().to_string())
            .or_else(|| {
                state
                    .members()
                    .iter()
                    .find(|m| m.request.member_id() == id)
                    .map(|m| m.request.label.clone())
            })
            .unwrap_or_default()
    };
    let mut out = Vec::new();
    for (env, bytes) in found {
        if state.recorded.contains(&env.digest) {
            continue;
        }
        let v = &env.value;
        let issued = v
            .get("issued")
            .and_then(Value::as_str)
            .and_then(crate::v05::encoding::parse_date)
            .unwrap_or(0);
        let signers: Vec<String> = v
            .get("signers")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let change = v.get("change").and_then(Value::as_object);
        let ids = |comp: &str, field: &str| -> Vec<String> {
            change
                .and_then(|c| c.get(comp))
                .and_then(|k| k.get(field))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| {
                            x.as_str().map(str::to_string).or_else(|| {
                                // An `add` entry is a controller object: its ID is the key ID.
                                crate::v05::descriptor::Controller::parse(x.clone(), "add")
                                    .ok()
                                    .map(|c| c.id())
                            })
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let receipts = choose_transition_receipts(state, &objects.pending, &bytes).ok();
        let timing = receipts
            .as_ref()
            .and_then(|r| transition_timing(state, &bytes, r).ok());
        out.push(PendingTransition {
            digest: env.digest.clone(),
            by: v
                .get("by")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            signers: signers.iter().map(|s| (s.clone(), label(s))).collect(),
            issued_ms: issued,
            anchor_seq: v
                .get("anchor")
                .and_then(|a| a.get("seq"))
                .and_then(Value::as_u64)
                .unwrap_or(0),
            first_seen_seq: None,
            due_ms: timing.as_ref().map(|t| t.due_ms),
            veto_deadline_ms: timing.as_ref().map(|t| t.deadline_ms),
            full_set: timing.as_ref().map(|t| t.full_set),
            components: change
                .map(|c| c.keys().cloned().collect())
                .unwrap_or_default(),
            removes: ids("keyring", "remove"),
            adds: ids("keyring", "add"),
            vetoes: vetoes.remove(&env.digest).unwrap_or_default(),
            vetoable: false,
        });
    }
    out.sort_by(|a, b| a.digest.cmp(&b.digest));
    out
}

/// The `kind` of each branch entry, by body digest.
pub(super) fn entry_kinds(objects: &Objects, branch: &[String]) -> BTreeMap<String, String> {
    let on: BTreeSet<&String> = branch.iter().collect();
    let mut out = BTreeMap::new();
    for b in &objects.entries {
        let Ok(env) = AuthEnvelope::parse(
            b,
            bounds::AUTHORITY_BODY,
            bounds::AUTHORITY_BODY.saturating_mul(2),
            false,
        ) else {
            continue;
        };
        if on.contains(&env.digest) {
            let kind = env
                .value
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            out.insert(env.digest, kind);
        }
    }
    out
}

fn english_access(entries: &[crate::v05::terms::RecordsEntry]) -> String {
    let parts: Vec<String> = entries
        .iter()
        .map(|e| {
            format!(
                "{} {}",
                match e.access {
                    Access::Read => "read",
                    Access::Propose => "propose to",
                    Access::Write => "write",
                },
                e.namespace
            )
        })
        .collect();
    if parts.is_empty() {
        "no records".into()
    } else {
        parts.join(", ")
    }
}

impl Account {
    /// Whether the library was founded in 1.0. One from before may have apps of that time.
    pub fn founded_in_1_0(&self) -> bool {
        self.d.auth.state().is_v1()
    }

    // -----------------------------------------------------------------------------------------
    // Standing.

    /// The controllers of the verified keyring.
    pub fn controllers(&self) -> Vec<ControllerInfo> {
        let st = self.d.auth.state();
        let k = st.keyring();
        let slotted: BTreeSet<String> = k
            .slots
            .iter()
            .filter_map(|v| Slot::from_value(v).ok())
            .flat_map(|s| s.controllers().to_vec())
            .collect();
        let added: BTreeSet<u64> = k
            .controllers
            .keys()
            .filter_map(|id| st.controller_added_seq(id))
            .filter(|s| *s > 1)
            .collect();
        let signers = self.entry_signers(&added);
        st.signer_directory()
            .values()
            .filter(|c| st.controller_in_law(&c.id()) || st.recovery_key(&c.id()))
            .map(|c| ControllerInfo {
                id: c.id(),
                key: c.key().clone(),
                label: shown(c.label()),
                roles: c
                    .roles()
                    .iter()
                    .map(|r| match r {
                        Role::Approve => "approve".to_string(),
                        Role::Control => "control".into(),
                        Role::Recover => "recover".into(),
                        Role::Sign => "sign".into(),
                        Role::Unknown(s) => s.clone(),
                    })
                    .collect(),
                form: if c.key().webauthn().is_some() {
                    "webauthn"
                } else {
                    "raw"
                }
                .into(),
                verification: c.verification(),
                holder: c.holder().map(str::to_string),
                has_slot: slotted.contains(&c.id()),
                provisional: st.controller_provisional(&c.id()).is_some(),
                suspended: st
                    .active_suspensions(self.now_ms)
                    .iter()
                    .any(|s| s.key == c.id()),
                added_seq: st.controller_added_seq(&c.id()).unwrap_or(1),
                added_by: st
                    .controller_added_seq(&c.id())
                    .and_then(|seq| signers.get(&seq).cloned())
                    .unwrap_or_default(),
            })
            .collect()
    }

    /// When the device of `key` may next do in the background what the library owes
    /// ([`Account::begin_upkeep`]): now, or the start of its next turn. The owners' devices take
    /// turns by the clock, each for [`UPKEEP_TURN_MS`]. Devices that hold the same entries so never
    /// record the same thing at once, and one that is gone, or can't, costs the others only its
    /// turns. Turns are drawn, not dealt in order, so a device that syncs at a fixed interval meets
    /// its turn sooner or later, with no bound: one of two that syncs every ten minutes waits about
    /// 25 minutes on average, and past two hours about once in 500 times.
    ///
    /// Only a key that changes the library and asks nobody has turns: `None` for a passkey and a
    /// recovery kit. Nor does one that can't open the library alone, unless none can.
    pub fn upkeep_turn_ms(&self, key: &str) -> Option<i64> {
        let (st, at, now) = (self.d.auth.state(), self.issue_ms(), self.now_ms);
        let alone: BTreeSet<Vec<String>> = st
            .keyring()
            .slots
            .iter()
            .filter_map(|slot| Slot::from_value(slot).ok())
            .map(|slot| slot.controllers().to_vec())
            .collect();
        let able: Vec<&String> = st
            .signer_directory()
            .iter()
            .filter(|(id, c)| {
                c.has(&Role::Control)
                    && matches!(c.key().form(), KeyForm::Raw { .. })
                    && st.permits_at(std::slice::from_ref(*id), "rekey", at)
            })
            .map(|(id, _)| id)
            .collect();
        let opens = |id: &String| alone.contains(std::slice::from_ref(id));
        let some = able.iter().any(|&id| opens(id));
        let turns: Vec<&String> = able.into_iter().filter(|&id| !some || opens(id)).collect();
        let mine = turns.iter().position(|id| *id == key)?;
        let turn = now.div_euclid(UPKEEP_TURN_MS);
        // The end of a turn is left free, for a clock that is behind and a write under way.
        let open = now.rem_euclid(UPKEEP_TURN_MS) < UPKEEP_TURN_MS - UPKEEP_GAP_MS;
        if turns.len() == 1 || (open && whose_turn(turn, turns.len()) == mine) {
            return Some(now);
        }
        (1..=MAX_TURNS_AHEAD)
            .map(|ahead| turn.saturating_add(ahead))
            .find(|turn| whose_turn(*turn, turns.len()) == mine)
            .map(|turn| turn.saturating_mul(UPKEEP_TURN_MS))
    }

    /// The changes of law on the verified branch, in order.
    fn law_steps(&self) -> Vec<LawStep> {
        let verified: BTreeMap<&String, u64> = self
            .d
            .verdict
            .branch
            .iter()
            .enumerate()
            .map(|(i, d)| (d, i as u64 + 1))
            .collect();
        let mut entries: BTreeMap<u64, AuthEnvelope> = BTreeMap::new();
        for b in &self.objects.entries {
            let parsed = AuthEnvelope::parse(
                b,
                bounds::AUTHORITY_BODY,
                bounds::AUTHORITY_BODY.saturating_mul(2),
                false,
            );
            let Ok(env) = parsed else { continue };
            if let Some(&seq) = verified.get(&env.digest) {
                if seq == 1 || env.value["kind"] == "law" {
                    entries.insert(seq, env);
                }
            }
        }
        let st = self.d.auth.state();
        // A library from before 1.0 took its first law from the keyring of that day, which the
        // entries do not say: its steps start at the second one.
        let mut law = entries
            .get(&1)
            .filter(|_| st.is_v1())
            .and_then(|genesis| {
                crate::v05::history::keyring::Keyring::parse(genesis.value["keyring"].clone(), 1)
                    .ok()
            })
            .map(|keyring| crate::v05::history::law::derived_law(&keyring, true));
        let mut out = Vec::new();
        for (&seq, entry) in &entries {
            let signed = match entry.value["operation"].as_str() {
                None | Some("propose" | "proposeRecovery" | "cancel" | "settle") => continue,
                Some("enact") => {
                    let id = entry.value["proposal"].as_str().unwrap_or_default();
                    entries.values().find(|e| e.digest == id)
                }
                Some(_) => Some(entry),
            };
            let Some(signed) = signed else { continue };
            let Ok(after) = colophon_law::file::parse_law(&signed.value["law"]) else {
                continue;
            };
            if let Some(before) = law.replace(after.clone()) {
                out.push(LawStep {
                    seq,
                    digest: signed.digest.clone(),
                    signers: signed.signer_ids(),
                    before,
                    after,
                });
            }
        }
        out
    }

    /// The removal follow-up (§17.5 "Removal follow-up"): for each activation on the verified
    /// branch that removed controllers, every current member whose grant a removed key signed and
    /// every current `approve` or `sign` controller a removed key added by an immediate entry,
    /// since that transition's anchor. Activations with nothing left to follow up are omitted;
    /// the host offers to remove what is listed in one action and remembers what it showed.
    pub fn removal_follow_up(&self) -> Vec<RemovalFollowUp> {
        let branch: BTreeMap<&String, u64> = self
            .d
            .verdict
            .branch
            .iter()
            .enumerate()
            .map(|(i, d)| (d, i as u64 + 1))
            .collect();
        let mut removals: Vec<(u64, u64, Vec<String>)> = Vec::new();
        for b in &self.objects.entries {
            let Ok(env) = AuthEnvelope::parse(
                b,
                bounds::AUTHORITY_BODY,
                bounds::AUTHORITY_BODY.saturating_mul(2),
                false,
            ) else {
                continue;
            };
            let Some(&seq) = branch.get(&env.digest) else {
                continue;
            };
            if env.value.get("kind").and_then(Value::as_str) != Some("activate") {
                continue;
            }
            let Some(t) = env
                .value
                .get("transition")
                .and_then(Value::as_str)
                .and_then(|t| decode_base64(t, bounds::TRANSITION_ENVELOPE * 2).ok())
                .and_then(|raw| {
                    AuthEnvelope::parse(
                        &raw,
                        bounds::TRANSITION_ENVELOPE,
                        bounds::TRANSITION_ENVELOPE,
                        true,
                    )
                    .ok()
                })
            else {
                continue;
            };
            let removed: Vec<String> = t
                .value
                .get("change")
                .and_then(|c| c.get("keyring"))
                .and_then(|k| k.get("remove"))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let Some(anchor) = t
                .value
                .get("anchor")
                .and_then(|a| a.get("seq"))
                .and_then(Value::as_u64)
            else {
                continue;
            };
            if !removed.is_empty() {
                removals.push((seq, anchor, removed));
            }
        }
        if removals.is_empty() {
            return Vec::new();
        }
        removals.sort();
        let members = self.members();
        let controllers = self.controllers();
        removals
            .into_iter()
            .filter_map(|(seq, anchor_seq, removed)| {
                let by_removed = |signers: &[String]| signers.iter().any(|s| removed.contains(s));
                let m: Vec<String> = members
                    .iter()
                    .filter(|m| {
                        m.member.revoked_at.is_none()
                            && !m.home
                            && m.member.since > anchor_seq
                            && by_removed(&m.granted_by)
                    })
                    .map(|m| m.member.id.clone())
                    .collect();
                let c: Vec<String> = controllers
                    .iter()
                    .filter(|c| {
                        c.added_seq > anchor_seq
                            && by_removed(&c.added_by)
                            && c.roles.iter().any(|r| r == "approve" || r == "sign")
                    })
                    .map(|c| c.id.clone())
                    .collect();
                (!m.is_empty() || !c.is_empty()).then_some(RemovalFollowUp {
                    seq,
                    anchor_seq,
                    removed,
                    members: m,
                    controllers: c,
                })
            })
            .collect()
    }

    /// The controllers that signed each entry at `seqs` of the verified branch, sorted (absent
    /// for an entry not held; empty for a recording entry). One pass over the held entries.
    fn entry_signers(&self, seqs: &BTreeSet<u64>) -> BTreeMap<u64, Vec<String>> {
        let wanted: BTreeMap<&String, u64> = seqs
            .iter()
            .filter_map(|seq| {
                let i = usize::try_from(*seq).ok()?.checked_sub(1)?;
                Some((self.d.verdict.branch.get(i)?, *seq))
            })
            .collect();
        let mut out = BTreeMap::new();
        if wanted.is_empty() {
            return out;
        }
        for b in &self.objects.entries {
            let Ok(e) = crate::v05::history::envelope::AuthEnvelope::parse(
                b,
                crate::v05::encoding::bounds::AUTHORITY_BODY,
                crate::v05::encoding::bounds::AUTHORITY_BODY.saturating_mul(2),
                false,
            ) else {
                continue;
            };
            if let Some(seq) = wanted.get(&e.digest) {
                // A recorded change carries no signature of its own: who asked for it did it.
                let signers = match e.value["operation"].as_str() {
                    Some("enact") => e.value["by"]
                        .as_str()
                        .map(str::to_owned)
                        .into_iter()
                        .collect(),
                    _ => e.signer_ids(),
                };
                out.insert(*seq, signers);
            }
        }
        out
    }

    /// When each of `seqs` was signed: the `issued` time of the authority entry at that seq on
    /// the verified branch, in milliseconds. A seq the branch doesn't hold is left out. For a
    /// host to date a key (`ControllerInfo::added_seq`) or a member (`since`, `revoked_at`).
    pub fn entry_issued_ms(&self, seqs: &BTreeSet<u64>) -> BTreeMap<u64, i64> {
        let wanted: BTreeMap<&String, u64> = seqs
            .iter()
            .filter_map(|seq| {
                let i = usize::try_from(*seq).ok()?.checked_sub(1)?;
                Some((self.d.verdict.branch.get(i)?, *seq))
            })
            .collect();
        let mut out = BTreeMap::new();
        if wanted.is_empty() {
            return out;
        }
        for b in &self.objects.entries {
            let Ok(e) = crate::v05::history::envelope::AuthEnvelope::parse(
                b,
                crate::v05::encoding::bounds::AUTHORITY_BODY,
                crate::v05::encoding::bounds::AUTHORITY_BODY.saturating_mul(2),
                false,
            ) else {
                continue;
            };
            let Some(seq) = wanted.get(&e.digest) else {
                continue;
            };
            if let Some(ms) = e
                .value
                .get("issued")
                .and_then(serde_json::Value::as_str)
                .and_then(crate::v05::encoding::parse_date)
            {
                out.insert(*seq, ms);
            }
        }
        out
    }

    /// Whether a current member's grant carries a write budget, which is counted across every
    /// namespace it names (so widening it changes what the budget spans).
    pub fn has_write_budget(&self, member: &str) -> bool {
        self.d.auth.state().members().iter().any(|m| {
            m.revoked_seq.is_none() && m.request.member_id() == member && m.terms.writes().is_some()
        })
    }

    /// Highest record level allowed by the signed grant and current library rules.
    /// The caller separately decides whether the member's term is active.
    fn record_level(&self, id: &str, entry: &RecordsEntry) -> Option<Access> {
        [Access::Write, Access::Propose, Access::Read]
            .into_iter()
            .find(|level| self.record_allowed(id, entry, *level))
    }

    /// Whether the law lets a member in, or did until its time limit there ran out.
    fn granted_or_ran_out(&self, id: &str) -> bool {
        let st = self.d.auth.state();
        let granted = |at| st.member_granted_at(id, false, at);
        granted(self.now_ms)
            || self.member_law_end_ms(id).is_some_and(|end| end < self.now_ms && granted(end))
    }

    /// Preview a date-only renewal. Keep the signed restrictions, including kind lists,
    /// but show only declared records allowed by the current law. The old expiry is
    /// unchanged. This is never a check of current access.
    pub fn renewal_scope(&self, id: &str) -> Option<crate::v05::terms::Terms> {
        let st = self.d.auth.state();
        let m = st
            .members()
            .iter()
            .rev()
            .find(|m| m.request.member_id() == id)?;
        if m.revoked_seq.is_some()
            || m.provisional.is_some()
            || m.terms.import()
            || !self.granted_or_ran_out(id)
        {
            return None;
        }
        let mut scope = m.terms.clone();
        if let Some(records) = m.terms.records() {
            let declared = self.d.auth.namespaces();
            let allowed = records
                .iter()
                .filter(|e| declared.contains(&e.namespace))
                .filter_map(|entry| {
                    let access = self.record_level(id, entry)?;
                    Some(RecordsEntry {
                        access,
                        ..entry.clone()
                    })
                })
                .collect();
            scope.replace_records(allowed);
        }
        Some(scope)
    }

    /// The records a current member asked for when it was let in, whatever it was granted.
    pub fn asked_records(&self, id: &str) -> Vec<RecordsEntry> {
        self.d
            .auth
            .state()
            .members()
            .iter()
            .rev()
            .find(|m| m.request.member_id() == id && m.revoked_seq.is_none())
            .and_then(|m| m.request.terms.records())
            .unwrap_or_default()
            .to_vec()
    }

    /// The members: 0.4's counts of admitted writes are derived from admission, not counters.
    pub fn members(&self) -> Vec<MemberInfo> {
        let st = self.d.auth.state();
        let granted: BTreeSet<u64> = st.members().iter().map(|m| m.granted_seq).collect();
        let signers = self.entry_signers(&granted);
        let declared: BTreeSet<_> = self.d.auth.namespaces().iter().collect();
        st.members()
            .iter()
            .filter_map(|m| {
                let id = m.request.member_id();
                let revoked = m.revoked_seq.is_some();
                if !revoked && !self.granted_or_ran_out(&id) {
                    return None;
                }
                // It ends when its terms or the law say so, whichever is first.
                let law_end = self.member_law_end_ms(&id).filter(|_| !revoked);
                let ends_ms = m.expires_ms.into_iter().chain(law_end).min();
                let last_ms = m.expires_ms.into_iter().chain(law_end.map(|end| end.saturating_add(999))).min();
                // A revoked row keeps its own terms, never a later grant to the same ID.
                let active = !revoked
                    && m.provisional.is_none()
                    && m.expires_ms.is_none_or(|end| self.now_ms <= end)
                    && st.member_granted_at(&id, false, self.now_ms);
                let mut declared_writable = Vec::new();
                let mut readable = Vec::new();
                let mut writable = Vec::new();
                let mut proposal_only = Vec::new();
                for entry in m.terms.records().unwrap_or_default() {
                    if entry.access >= Access::Write {
                        declared_writable.push(entry.namespace.clone());
                    }
                    if !active || !declared.contains(&entry.namespace) {
                        continue;
                    }
                    if self.record_allowed(&id, entry, Access::Read) {
                        readable.push(entry.namespace.clone());
                    }
                    match self.record_level(&id, entry) {
                        Some(Access::Write) => writable.push(entry.namespace.clone()),
                        Some(Access::Propose) => proposal_only.push(entry.namespace.clone()),
                        _ => {}
                    }
                }
                declared_writable.sort_unstable();
                readable.sort_unstable();
                writable.sort_unstable();
                proposal_only.sort_unstable();
                Some(MemberInfo {
                    member: Member {
                        id: id.clone(),
                        label: shown(&m.request.label),
                        kind: model_kind(&m.request.kind),
                        grant: Some(grant_of(m)),
                        since: m.granted_seq,
                        revoked_at: m.revoked_seq,
                        writes: self.d.durable.writes_of(&id),
                    },
                    declared_writable,
                    limited: m.revoked_seq.is_none()
                        && colophon_law::modules::grants::member_grant(&st.standing_law(), &id)
                            .is_some_and(colophon_law::modules::grants::limited),
                    readable,
                    writable,
                    proposal_only,
                    // A renew to the last date there is (9999-12-31T23:59:59Z) is how a member is
                    // given no end after it had one: shown as none, like a member that never had one.
                    expires_ms: ends_ms.filter(|at| *at < NO_END_MS),
                    last_ms: last_ms.filter(|at| *at < NO_END_MS),
                    provisional: m.provisional.is_some(),
                    home: m.home != HomeStatus::NotHome,
                    session: m.end_sessions.len() as u64,
                    granted_by: signers.get(&m.granted_seq).cloned().unwrap_or_default(),
                })
            })
            .collect()
    }

    /// What this session is: its standing in the verified history, or an ungranted
    /// placeholder for a prospective identity (as 0.4 does).
    pub fn me(&self) -> Standing {
        let id = self.me.id().to_string();
        match &self.me {
            Identity::Controller(_) => match self.controllers().into_iter().find(|c| c.id == id) {
                Some(c) => Standing::Controller(c),
                None => Standing::Unknown(id),
            },
            Identity::Member(_) => match self.members().into_iter().find(|m| m.member.id == id) {
                Some(m) => Standing::Member(Box::new(m)),
                None => Standing::Unknown(id),
            },
        }
    }

    /// Operation lists the level editor can offer an agent. An existing record is
    /// replaced as a whole on widening. Never drop its limit, or silently turn a
    /// proposal-only operation into a direct write. Only a new collection gets defaults.
    pub fn agent_edit_options(&self, id: &str) -> Vec<RecordsEntry> {
        let Some(m) = self
            .d
            .auth
            .state()
            .members()
            .iter()
            .rev()
            .find(|m| m.request.member_id() == id)
        else {
            return Vec::new();
        };
        if model_kind(&m.request.kind) != crate::model::MemberKind::Agent
            || m.revoked_seq.is_some()
            || m.provisional.is_some()
            || m.terms.import()
        {
            return Vec::new();
        }
        let mut options = Vec::new();
        for ns in self.d.auth.namespaces() {
            let prior = m.record_entry_at(ns, u64::MAX);
            for (access, name) in [(Access::Propose, "propose"), (Access::Write, "write")] {
                let allowed = self.modules().default_agent_kinds(ns, name);
                let kinds = match prior {
                    None => allowed,
                    Some(entry) => {
                        let Some(kinds) = &entry.kinds else { continue };
                        if !kinds.iter().all(|k| allowed.contains(k)) {
                            continue;
                        }
                        kinds.clone()
                    }
                };
                if !kinds.is_empty() {
                    options.push(RecordsEntry {
                        namespace: ns.clone(),
                        access,
                        kinds: Some(kinds),
                    });
                }
            }
        }
        options
    }

    /// The members in now that came in through the law's grant `id` (a limited approver's), and
    /// go when it does.
    pub fn members_through(&self, id: &str) -> Vec<String> {
        let state = self.d.auth.state();
        state
            .members()
            .iter()
            .filter(|m| state.member_granted_at(&m.request.member_id(), false, self.now_ms))
            .filter(|m| m.revoked_seq.is_none() && m.expires_ms.is_none_or(|end| self.now_ms <= end))
            .filter(|m| m.via.as_ref().is_some_and(|via| via.grant == id))
            .map(|m| m.request.member_id())
            .collect()
    }

    /// The services a member was let in to: each audience and its purposes (`*` is any), as its
    /// signed terms list them.
    pub fn member_services(&self, id: &str) -> Vec<(String, Vec<String>)> {
        self.d
            .auth
            .state()
            .members()
            .iter()
            .rev()
            .find(|m| m.request.member_id() == id)
            .and_then(|m| m.terms.services())
            .unwrap_or_default()
            .iter()
            .map(|s| {
                let purposes = s.purposes.clone().unwrap_or_else(|| vec!["*".into()]);
                (s.audience.clone(), purposes)
            })
            .collect()
    }

    /// A member's signed record terms: each namespace and the most it was given there (0 read,
    /// 1 propose, 2 write), before any law holds it to less.
    pub fn member_terms(&self, id: &str) -> Vec<(String, u8)> {
        use crate::v05::terms::Access;
        self.d
            .auth
            .state()
            .members()
            .iter()
            .rev()
            .find(|m| m.request.member_id() == id)
            .and_then(|m| m.terms.records().map(<[_]>::to_vec))
            .unwrap_or_default()
            .into_iter()
            .map(|e| {
                let rank = match e.access {
                    Access::Read => 0,
                    Access::Propose => 1,
                    Access::Write => 2,
                };
                (e.namespace, rank)
            })
            .collect()
    }

    /// When the law ends a member's membership (`member.limit` with an end), ms; none when
    /// only its terms end it.
    pub fn member_law_end_ms(&self, id: &str) -> Option<i64> {
        self.d.auth.state().member_law_end_ms(id)
    }

    /// The home that orders this library's changes: the law's main home while it is current,
    /// else the policy's `primaryHome`, else the first current home.
    pub fn main_home(&self) -> Option<String> {
        self.d.auth.state().main_home()
    }

    /// Whether the law in force names the library's homes (`home.add`): its homes then change
    /// by the law's `home.main` and `home.remove`, not by a change of the keyring's homes.
    pub fn law_names_homes(&self) -> bool {
        !colophon_law::modules::places::homes(self.d.auth.state().law_in_force()).is_empty()
    }

    /// The homes (§13.1), current and pending removal.
    pub fn homes(&self) -> Vec<HomeInfo> {
        self.homes_at(self.d.auth.state())
    }

    pub(crate) fn authority_exchange_homes(&self) -> Vec<HomeInfo> {
        if self.is_combined_frozen() {
            if let Some(before) = self.authority_prefix(self.head().0.saturating_sub(1)) {
                return self.homes_at(&before);
            }
        }
        self.homes()
    }

    fn homes_at(&self, st: &crate::v05::history::State) -> Vec<HomeInfo> {
        // A library from before 1.0 shows only the one its policy names, as it always did.
        let primary = if st.is_v1() { st.main_home() } else { st.keyring().policy.primary_home().map(str::to_string) };
        st.members()
            .iter()
            .filter(|m| {
                m.home != HomeStatus::NotHome
                    && m.revoked_seq.is_none()
                    && st.member_granted_at(&m.request.member_id(), false, self.now_ms)
            })
            .map(|m| HomeInfo {
                id: m.request.member_id(),
                label: shown(&m.request.label),
                status: match m.home {
                    HomeStatus::RevocationPending(_) => "revocationPending".into(),
                    _ => "home".into(),
                },
                endpoints: m.request.endpoints.clone().unwrap_or_default(),
                primary: primary.as_deref() == Some(m.request.member_id().as_str()),
            })
            .collect()
    }

    /// The account policy and thresholds.
    pub fn policy(&self) -> PolicyInfo {
        let k = self.d.auth.state().keyring();
        let p = &k.policy;
        PolicyInfo {
            threshold: k.threshold,
            recover_threshold: k.recover_threshold,
            add_threshold: k.add_threshold,
            count_by_holders: k.holders,
            call_window: p.call_window(),
            head_max_age: p.head_max_age(),
            head_quorum: p.head_quorum(),
            link_max_age: p.link_max_age(),
            member_rule: match p.member_rule() {
                crate::v05::descriptor::MemberRule::Control => "control",
                _ => "single",
            }
            .into(),
            recovery_delay: p.recovery_delay(),
            primary_home: p.primary_home().map(str::to_string),
        }
    }

    /// Members owed shares (§9.4): each needs a `renew`.
    pub fn owed_shares(&self) -> Vec<OwedInfo> {
        self.d
            .auth
            .owed_shares(self.now_ms)
            .into_iter()
            .map(|o: OwedShare| OwedInfo {
                held: self.d.keys.get(self.d.auth.account(), &o.namespace, o.epoch).is_some(),
                member: o.member,
                namespace: o.namespace,
                epoch: o.epoch,
                provisional: o.provisional,
            })
            .collect()
    }

    /// The namespaces owed a new epoch ([`Account::begin_rekey`]), because the latest one is still
    /// open to someone who may no longer read: whoever ended, expired, left or was held to less.
    pub fn namespaces_to_rekey(&self) -> Vec<String> {
        self.d.auth.stale_epochs(self.now_ms)
    }

    /// The pending transitions, each as §17.5 requires it to be shown: signers with labels and
    /// key IDs, the verified seq at which this account first held it, and the veto deadline.
    pub fn pending(&self) -> Vec<PendingTransition> {
        let st = self.d.auth.state();
        let mine: Vec<&str> = match &self.me {
            Identity::Controller(id) => vec![id.as_str()],
            Identity::Member(_) => Vec::new(),
        };
        let may_veto = mine.iter().any(|id| {
            st.signer_directory()
                .get(*id)
                .is_some_and(|c| c.has(&Role::Control) || c.has(&Role::Recover))
        });
        verified_pending_transitions(&self.d.effective, st, &self.d.verified_pending)
            .into_iter()
            .map(|mut t| {
                t.first_seen_seq = self.first_seen.get(&t.digest).copied();
                t.vetoable = may_veto && t.veto_deadline_ms.is_some_and(|d| self.now_ms <= d);
                t
            })
            .collect()
    }

    /// Everything §17.5 says a host MUST show: each pending transition not yet shown, and every
    /// change to the library's keys, homes or recovery after `shown_seq` that no key in
    /// `local_keys` signed. `shown_transitions` are
    /// the transitions the host already showed. The host keeps both markers.
    pub fn notices(
        &self,
        shown_seq: u64,
        shown_transitions: &BTreeSet<String>,
        local_keys: &[String],
    ) -> Notices {
        let st = self.d.auth.state();
        let pending: Vec<PendingTransition> = self
            .pending()
            .into_iter()
            .filter(|t| !shown_transitions.contains(&t.digest))
            .collect();
        let mut activations = Vec::new();
        // A member sees only what happened after it joined: the library's setup before its
        // grant is not news to it (a device that joins an existing library).
        let joined = match &self.me {
            super::Identity::Member(id) => st
                .members()
                .iter()
                .filter(|m| &m.request.member_id() == id)
                .map(|m| m.granted_seq)
                .max()
                .unwrap_or(0),
            super::Identity::Controller(_) => 0,
        };
        let shown_seq = shown_seq.max(joined);
        let branch: BTreeMap<&String, u64> = self
            .d
            .verdict
            .branch
            .iter()
            .enumerate()
            .map(|(i, d)| (d, i as u64 + 1))
            .collect();
        for b in &self.objects.entries {
            let Ok(env) = AuthEnvelope::parse(
                b,
                bounds::AUTHORITY_BODY,
                bounds::AUTHORITY_BODY.saturating_mul(2),
                false,
            ) else {
                continue;
            };
            let Some(&seq) = branch.get(&env.digest) else {
                continue;
            };
            if seq <= shown_seq || env.value.get("kind").and_then(Value::as_str) != Some("activate")
            {
                continue;
            }
            let Some(t) = env
                .value
                .get("transition")
                .and_then(Value::as_str)
                .and_then(|t| decode_base64(t, bounds::TRANSITION_ENVELOPE * 2).ok())
                .and_then(|raw| {
                    AuthEnvelope::parse(
                        &raw,
                        bounds::TRANSITION_ENVELOPE,
                        bounds::TRANSITION_ENVELOPE,
                        true,
                    )
                    .ok()
                })
            else {
                continue;
            };
            let signers: Vec<String> = t
                .value
                .get("signers")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if signers.iter().any(|s| local_keys.contains(s)) {
                continue;
            }
            let receipted = env
                .value
                .get("receipts")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|r| {
                            let raw =
                                decode_base64(r.as_str()?, bounds::RECEIPT_ENVELOPE * 2).ok()?;
                            let re = crate::v05::signature::RawEnvelope::parse_bounded(
                                &raw,
                                bounds::RECEIPT_BODY,
                                bounds::RECEIPT_ENVELOPE,
                                true,
                            )
                            .ok()?;
                            Some((
                                re.value.get("by")?.as_str()?.to_string(),
                                crate::v05::encoding::parse_date(
                                    re.value.get("received")?.as_str()?,
                                )?,
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            activations.push(SeenActivation {
                seq,
                transition: t.digest.clone(),
                signers,
                components: t
                    .value
                    .get("change")
                    .and_then(Value::as_object)
                    .map(|c| c.keys().cloned().collect())
                    .unwrap_or_default(),
                receipted,
            });
        }
        for step in self.law_steps() {
            if step.seq <= shown_seq || step.signers.iter().any(|s| local_keys.contains(s)) {
                continue;
            }
            let (before, after) = (&step.before, &step.after);
            let components: Vec<String> = [
                ("keyring", own_keys(before) != own_keys(after)),
                ("homes", moves_homes(before, after)),
                (
                    "recovery",
                    before.recovery != after.recovery
                        || before.recovery_delay != after.recovery_delay,
                ),
            ]
            .into_iter()
            .filter(|(_, changed)| *changed)
            .map(|(name, _)| name.to_owned())
            .collect();
            if !components.is_empty() {
                activations.push(SeenActivation {
                    seq: step.seq,
                    transition: step.digest,
                    signers: step.signers,
                    components,
                    receipted: Vec::new(),
                });
            }
        }
        activations.sort_by_key(|a| a.seq);
        Notices {
            pending,
            activations,
            owed: self.owed_shares(),
            controllers_without_slot: self
                .controllers()
                .into_iter()
                .filter(|c| !c.has_slot && !c.roles.iter().any(|r| r == "sign"))
                .map(|c| c.id)
                .collect(),
            vault_retiring: st.vault_retiring(),
            no_home: st.current_homes().is_empty(),
            came_second: self.came_second(),
            held_back: Vec::new(),
            law_warnings: st
                .law_warning_codes()
                .into_iter()
                .map(str::to_owned)
                .collect(),
        }
    }

    // -----------------------------------------------------------------------------------------
    // Namespaces.

    fn record_allowed(&self, id: &str, entry: &RecordsEntry, need: Access) -> bool {
        entry.access >= need
            && self
                .d
                .auth
                .state()
                .law_allows_records_at(id, &entry.namespace, need, self.now_ms)
    }

    /// Why `namespace` may not be read or written now, as 0.4's `authorize` says it.
    pub(super) fn authorize(&self, namespace: &str, need: Access) -> Option<Denial> {
        let deny = |r: &str, d: &str| Some(Denial::new(r, d));
        if !self.d.auth.namespaces().iter().any(|n| n == namespace) {
            return deny("notGranted", "The account declares no such namespace");
        }
        match &self.me {
            Identity::Controller(id) => {
                if !self.d.auth.state().controller_may_read(id, self.now_ms) {
                    return deny("notGranted", "This key is not a controller of the account");
                }
                if need == Access::Read {
                    None
                } else {
                    deny("notGranted", "A controller does not write records")
                }
            }
            Identity::Member(id) => {
                let Some(m) = self.d.auth.member(id) else {
                    return deny("notGranted", "This key is not a member of the account");
                };
                if m.revoked_seq.is_some()
                    || !self
                        .d
                        .auth
                        .state()
                        .member_granted_at(id, false, self.now_ms)
                {
                    return deny("revoked", "This member's access was ended");
                }
                if m.expires_ms.is_some_and(|e| self.now_ms > e) {
                    return deny("expired", "This member's access has expired");
                }
                if m.provisional.is_some() {
                    return deny("notGranted", "This member's admission is not final yet");
                }
                let state = self.d.auth.state();
                let answers: Vec<Answer> = m
                    .terms
                    .records()
                    .unwrap_or_default()
                    .iter()
                    .filter(|e| e.namespace == namespace && e.access >= need)
                    .map(|e| state.law_answers_records_at(id, &e.namespace, need, self.now_ms))
                    .collect();
                if answers.contains(&Answer::Yes) {
                    None
                } else if answers.contains(&Answer::Unknown) {
                    deny("newerFormat", "This access turns on an installed rule this version cannot run")
                } else {
                    deny("notGranted", "The grant does not include this access")
                }
            }
        }
    }

    /// Why `namespace` is not readable now, or `None` when it is: the grant check, then whether
    /// the latest epoch's key is held (0.4's `access`).
    pub fn access(&self, namespace: &str) -> Option<Denial> {
        self.authorize(namespace, Access::Read)
            .or_else(|| self.notreadable(namespace))
    }
    /// Why this session may not write `namespace` now, or `None` when it may.
    pub fn write_denial(&self, namespace: &str) -> Option<Denial> {
        self.closing_denial().or_else(|| self.authorize(namespace, Access::Write))
    }

    /// What to say when this member can't open `namespace` because of the share it was given.
    pub(super) fn wrong_share(&self, namespace: &str) -> Option<&'static str> {
        self.bad_shares().iter().any(|(ns, _)| ns == namespace).then_some(
            "The key shared with this member is not this part's key: an owner needs to share it again",
        )
    }

    /// A part with an epoch this member was given the wrong key for is not read at all: what is
    /// left would look whole, and leave out everything that epoch holds.
    fn notreadable(&self, namespace: &str) -> Option<Denial> {
        let why = self.wrong_share(namespace).or_else(|| {
            let folded = self.d.folded.contains_key(namespace);
            (!folded).then_some("The namespace key has not been unlocked")
        });
        why.map(|why| Denial::new("notReadable", why))
    }

    /// The folded namespace and the evidence for it: admitted operations in fold order, held
    /// and refused records with their reasons (§11.5), the domain state.
    pub fn view(&self, namespace: &str) -> Result<Outcome<NamespaceView>> {
        if let Some(d) = self.authorize(namespace, Access::Read) {
            return Ok(Outcome::failure(d));
        }
        if let Some(d) = self.notreadable(namespace) {
            return Ok(Outcome::failure(d));
        }
        let folded = &self.d.folded[namespace];
        // The durable fold, with the live heads applied at their positions when there are any.
        let (admitted, state) = match self.d.overlaid(namespace) {
            None => (
                folded.admitted.clone(),
                folded.fold.query("read", &json!({})),
            ),
            Some(o) => {
                // Durable operations from the split on are in the overlay's tail.
                let mut all: Vec<_> =
                    folded.admitted[..o.split.min(folded.admitted.len())].to_vec();
                all.extend(o.admitted.iter().cloned());
                (all, o.fold.query("read", &json!({})))
            }
        };
        let mut view = NamespaceView {
            namespace: namespace.into(),
            admitted,
            held: Vec::new(),
            refused: Vec::new(),
            state: state.map_err(|e| crate::v05::malformed(e.to_string()))?,
        };
        for j in &self.d.judgement.records {
            let ns_ok = j.namespace.as_deref() == Some(namespace);
            let rej = |reason: String| Rejection {
                id: j.id.clone().unwrap_or_else(|| j.path.clone()),
                author: j.author.clone().unwrap_or_default(),
                reason,
            };
            match &j.outcome {
                Admission::Admitted => {}
                Admission::Held(w) if ns_ok => view.held.push(rej((*w).to_string())),
                Admission::Refused(r) if ns_ok => view.refused.push(rej((*r).to_string())),
                Admission::NewerFormat if ns_ok => view.held.push(rej("newerFormat".into())),
                Admission::Invalid(c)
                    if j.namespace.is_none() && j.path.contains(&format!("/{namespace}/")) =>
                {
                    view.refused.push(rej(c.clone()))
                }
                _ => {}
            }
        }
        for path in &self.foreign_records {
            if path.split('/').nth(2) == Some(namespace) {
                view.refused.push(Rejection {
                    id: path.clone(),
                    author: String::new(),
                    reason: "malformed".into(),
                });
            }
        }
        Ok(Outcome::success(view))
    }

    /// The saved fold of `namespace` when this member may read it now: the checks [`Account::query`] makes.
    pub(crate) fn readable_saved_fold(&self, namespace: &str) -> Option<&crate::engine::Namespace> {
        if self.authorize(namespace, Access::Read).is_some()
            || self.notreadable(namespace).is_some()
        {
            return None;
        }
        self.saved_fold(namespace)
    }

    /// [`Account::query`] over the fold a saved state restored, before the records are loaded: the same access
    /// checks, answered from what this device folded when it saved. `None` when no saved fold was made under the
    /// standing the account holds now (then only a load answers).
    pub fn query_saved(
        &self,
        namespace: &str,
        name: &str,
        args: Value,
    ) -> Result<Option<Outcome<Value>>> {
        if !args.is_object() {
            return Err(crate::v05::malformed("query arguments must be an object"));
        }
        if let Some(d) = self.authorize(namespace, Access::Read) {
            return Ok(Some(Outcome::failure(d)));
        }
        if let Some(d) = self.notreadable(namespace) {
            return Ok(Some(Outcome::failure(d)));
        }
        let Some(fold) = self.saved_fold(namespace) else {
            return Ok(None);
        };
        match fold.query(name, &args) {
            Ok(v) => Ok(Some(Outcome::success(v))),
            Err(e) => Err(crate::v05::malformed(e.to_string())),
        }
    }

    /// A bounded projection of a namespace by a domain query (docs/engine.md).
    pub fn query(&self, namespace: &str, name: &str, args: Value) -> Result<Outcome<Value>> {
        if !args.is_object() {
            return Err(crate::v05::malformed("query arguments must be an object"));
        }
        if let Some(d) = self.authorize(namespace, Access::Read) {
            return Ok(Outcome::failure(d));
        }
        if let Some(d) = self.notreadable(namespace) {
            return Ok(Outcome::failure(d));
        }
        let overlay = self.d.overlaid(namespace);
        let fold = match &overlay {
            Some(o) => &o.fold,
            None => &self.d.folded[namespace].fold,
        };
        if namespace == crate::v05::names::NAMESPACE && name == "displayName" {
            let id = args["id"]
                .as_str()
                .filter(|_| args.as_object().is_some_and(|m| m.len() == 1))
                .ok_or_else(|| crate::v05::malformed("displayName needs an id"))?;
            let record = fold
                .query("get", &crate::v05::names::record_args())
                .map_err(|e| crate::v05::malformed(e.to_string()))?;
            return Ok(Outcome::success(
                json!({"name": crate::v05::names::label(&record, id)}),
            ));
        }
        let answered = fold.query(name, &args);
        match answered {
            Ok(v) => Ok(Outcome::success(v)),
            Err(e) => Err(crate::v05::malformed(e.to_string())),
        }
    }

    /// Every declared namespace in name order: `{namespace, epoch, kinds}`, where `kinds` holds
    /// the kind documents a `namespace.add` declared it with (empty for a namespace the reader
    /// knows by name). Signed history only: the same for every member and home.
    pub fn declared_namespaces(&self) -> Value {
        let auth = &self.d.auth;
        Value::Array(
            auth.namespaces()
                .iter()
                .map(|ns| {
                    json!({
                        "namespace": ns,
                        "epoch": auth.latest_epoch(ns),
                        "kinds": auth.kinds(ns).map(|k| k.documents()).unwrap_or_default(),
                    })
                })
                .collect(),
        )
    }

    /// The tools this session's terms allow, from the domain modules' specs (0.4's `tools`),
    /// each with its [`Effect`]: queries read; an operation writes under `write` access and
    /// proposes under `propose` access or a kind the domain keeps [`AgentPolicy::ProposeOnly`]
    /// for agents. A kind the grant's `kinds` excludes, or one the domain withholds from this
    /// member's role, is not listed.
    pub fn tools(&self) -> Vec<Spec> {
        let mut tools = Vec::new();
        for ns in self.modules().namespaces() {
            if self.d.auth.kinds(ns).is_some() {
                continue;
            }
            let Some(module) = self.modules().module(ns) else {
                continue;
            };
            let queries = super::tool_call::query_specs(module);
            let query_names: BTreeSet<String> = queries.iter().map(|s| s.name.clone()).collect();
            if self.authorize(ns, Access::Read).is_none() {
                for mut spec in queries {
                    spec.name = format!("{ns}__{}", spec.name);
                    spec.effect = Some(Effect::Read);
                    tools.push(spec);
                }
            }
            for mut spec in super::tool_call::operation_specs(module) {
                // A name a query also uses is the query's (the dispatcher resolves it so).
                if query_names.contains(&spec.name) {
                    continue;
                }
                let Some(effect) = self.operation_effect(ns, &spec.name) else {
                    continue;
                };
                spec.name = format!("{ns}__{}", spec.name);
                spec.effect = Some(effect);
                tools.push(spec);
            }
        }
        // Namespaces declared with kind documents: the generic queries where the grant reads,
        // and one write tool per kind where it writes or proposes.
        for ns in self.d.auth.namespaces() {
            let Some(kinds) = self.d.auth.kinds(ns) else {
                continue;
            };
            if self.authorize(ns, Access::Read).is_none() {
                for mut spec in crate::v05::kinds::query_specs() {
                    spec.name = format!("{ns}__{}", spec.name);
                    spec.effect = Some(Effect::Read);
                    tools.push(spec);
                }
            }
            for mut spec in super::tool_call::kind_operation_specs(kinds) {
                if matches!(
                    spec.name.as_str(),
                    "kinds" | "list" | "get" | "search" | "read"
                ) {
                    continue;
                }
                let Some(effect) = self.operation_effect(ns, &spec.name) else {
                    continue;
                };
                spec.name = format!("{ns}__{}", spec.name);
                spec.effect = Some(effect);
                tools.push(spec);
            }
        }
        tools
    }

    /// What signing `kind` in `namespace` would be for this session on the tool surface, or
    /// `None` when the tool is not offered: the grant's access and `kinds`, the role fence,
    /// then the domain's agent policy.
    pub(super) fn operation_effect(&self, namespace: &str, kind: &str) -> Option<Effect> {
        let access = if self.authorize(namespace, Access::Write).is_none() {
            Access::Write
        } else if self.authorize(namespace, Access::Propose).is_none() {
            Access::Propose
        } else {
            return None;
        };
        let Identity::Member(id) = &self.me else {
            return None;
        };
        let member = self.d.auth.member(id)?;
        let entry = member
            .terms
            .records()?
            .iter()
            .find(|e| e.namespace == namespace)?;
        if entry
            .kinds
            .as_ref()
            .is_some_and(|k| !k.iter().any(|x| x == kind))
        {
            return None;
        }
        // A kind-document namespace has no role fence or agent policy: its kinds' own rules
        // are checked by every reader, and the grant's access is the whole answer.
        if self.d.auth.kinds(namespace).is_some() {
            return Some(if access == Access::Write {
                Effect::Write
            } else {
                Effect::Propose
            });
        }
        let role = model_kind(&member.request.kind);
        if !self.modules().role_allows(namespace, kind, role) {
            return None;
        }
        match self.modules().agent_policy(namespace, kind, role) {
            AgentPolicy::Withheld => None,
            AgentPolicy::ProposeOnly => Some(Effect::Propose),
            AgentPolicy::Allowed if access == Access::Write => Some(Effect::Write),
            AgentPolicy::Allowed => Some(Effect::Propose),
        }
    }

    /// Proposals and their standing in `namespace` (§11.6).
    pub fn proposals(&self, namespace: &str) -> Vec<ProposalInfo> {
        let mut all: Vec<_> = self.d.judgement.proposals.iter().filter(|p| p.namespace == namespace).collect();
        // As they were made: a list keeps its order.
        all.sort_by_key(|p| p.clock);
        all.into_iter()
            .map(|p| {
                let (state, by) = match &p.state {
                    ProposalState::Pending => ("pending", None),
                    ProposalState::Accepted { by, .. } => ("accepted", Some(by.clone())),
                    ProposalState::Declined { by, .. } => ("declined", Some(by.clone())),
                };
                ProposalInfo {
                    namespace: p.namespace.clone(),
                    id: p.id.clone(),
                    proposer: p.proposer.clone(),
                    kind: p.kind.clone(),
                    payload: p.payload.clone(),
                    state: state.into(),
                    by,
                    final_: false,
                }
            })
            .collect()
    }

    /// Whether the library runs under a law it installed, not the one read from its first
    /// keys: from then on a key is added by a change of law.
    pub fn law_installed(&self) -> bool {
        self.d.auth.state().adopted()
    }

    /// Every change of law signed and waiting out the law's delay (see [`WaitingLaw`]).
    pub fn law_waiting(&self) -> Vec<WaitingLaw> {
        let st = self.d.auth.state();
        let law = st.law_in_force();
        let waiting = st.waiting_proposals();
        if waiting.is_empty() {
            return Vec::new();
        }
        let recorded = st.proposals_recorded(&self.d.effective);
        waiting
            .into_iter()
            .map(|(id, by, issued_ms, v)| {
                let recovery = v["operation"] == "proposeRecovery";
                let delay = if recovery {
                    law.recovery_delay
                } else {
                    law.amend_delay
                };
                let v1 = self.d.auth.state().is_v1();
                let list = |name: &str| v[name].as_array().cloned().unwrap_or_default();
                let requests: Vec<_> = list("members")
                    .iter()
                    .filter_map(|m| {
                        let raw =
                            decode_base64(m["request"].as_str()?, bounds::REQUEST_BODY * 2 + 4_096)
                                .ok()?;
                        crate::v05::members::Request::parse_recorded(&raw, false, v1).ok()
                    })
                    .collect();
                let admits = requests
                    .iter()
                    .map(|r| (r.member_id(), r.label.clone()))
                    .collect();
                let ids = |name: &str| {
                    list(name)
                        .iter()
                        .filter_map(|m| m["member"].as_str().map(str::to_string))
                        .collect()
                };
                let (proposed, brings) = st
                    .proposed_law(&id)
                    .map_or_else(|_| (None, Carried::default()), |(law, with)| (Some(law), with));
                let adds_keys: Vec<(String, String)> = list("keys")
                    .iter()
                    .filter_map(|key| {
                        let mut key = key.clone();
                        key.as_object_mut()?.remove("proof");
                        let key = crate::v05::descriptor::Controller::parse(key, "keys").ok()?;
                        Some((key.id(), key.label().to_owned()))
                    })
                    .collect();
                let adds_owners = proposed.as_ref().map_or_else(Vec::new, |next| {
                    let owners = next.amend.keys();
                    let added = adds_keys.iter().map(|(id, _)| id.clone());
                    added.filter(|id| owners.contains(id)).collect()
                });
                let adds_limited = proposed.as_ref().map_or_else(Vec::new, |next| {
                    use colophon_law::modules::approvers::approver_id;
                    let added = adds_keys.iter().map(|(id, _)| id.clone());
                    added.filter(|id| next.grants.iter().any(|g| g.id == approver_id(id))).collect()
                });
                let drops_keys = proposed.as_ref().map_or_else(Vec::new, |next| {
                    own_keys(law).difference(&own_keys(next)).cloned().collect()
                });
                // Who confirms the removal of the key again confirms all this does.
                let removes_key_only = match drops_keys.as_slice() {
                    [key] => self
                        .begin_act("key.remove", &serde_json::json!({ "key": key }), Vec::new(), std::slice::from_ref(&by), None)
                        .is_ok_and(|would| self.waiting_is(&id, &would, None)),
                    _ => false,
                };
                let next_law = proposed.map(|next| *next);
                let homes = next_law.as_ref().is_some_and(|next| moves_homes(law, next));
                // Also what it takes from someone let in, or given more, since it was signed.
                let ends_writing = !list("removed").is_empty()
                    || next_law.as_ref().map_or_else(|| list("retained"), |next| self.closed_rows(next, &brings.accounts, list("retained")))
                        .iter()
                        .any(|row| row["level"] != Writing::Owner.as_str())
                    || st.newer_access_cut(&id, self.now_ms).is_ok_and(|cut| !cut.is_empty())
                    || next_law.as_ref().is_some_and(|next| !self.taken_away(&self.writing_scopes(next, &brings)).is_empty());
                // Given more by the entry, or let up by the law to what its terms already give.
                let mut widens: Vec<String> = ids("access");
                widens.extend(st.members_let_up(next_law.as_ref().unwrap_or(law)));
                widens.sort_unstable();
                widens.dedup();
                let recorded_ms = recorded.get(&id).copied();
                let lets_in_only = if ends_writing || recovery { None } else { self.waiting_lets_in(&id) };
                let mut change = WaitingLaw {
                    lets_in_only,
                    id,
                    by,
                    issued_ms,
                    recorded: recorded_ms.is_some(),
                    due_ms: recorded_ms.unwrap_or(issued_ms).saturating_add(
                        i64::try_from(delay.saturating_mul(1000)).unwrap_or(i64::MAX),
                    ),
                    recovery,
                    admits,
                    removes: ids("removed"),
                    ends_writing,
                    widens,
                    adds_keys,
                    adds_owners,
                    adds_limited,
                    drops_keys,
                    removes_key_only: removes_key_only && !ends_writing && list("removed").is_empty(),
                    homes,
                    home_endpoints: requests
                        .iter()
                        .filter_map(|r| r.endpoints.clone())
                        .flatten()
                        .collect(),
                    rules: Vec::new(),
                };
                if let Some(next) = &next_law {
                    change.rules = self.waiting_rules(next, &brings, &change);
                }
                change
            })
            .collect()
    }

    /// The namespaces this session's key writes as an everyday act of an app or machine the
    /// library granted them to (see `State::everyday_writes`). A host may leave those open
    /// while it locks everything else: nothing there asks for a person.
    pub fn everyday_writes(&self) -> Vec<String> {
        self.d
            .auth
            .state()
            .everyday_writes(self.me.id(), self.now_ms)
    }

    /// The revision of the law in force: a law entry's statement names it.
    pub fn law_revision(&self) -> u64 {
        self.d.auth.state().law_revision()
    }

    /// The constitution's world as this account sees it: its own law in force (with its id)
    /// and the verified laws of the libraries it relies on. For drafting tools: `colophon law`
    /// previews, checks and draws from it; nothing here signs or changes anything.
    pub fn law_world(&self) -> (String, colophon_law::World) {
        let st = self.d.auth.state();
        (st.account().as_str().to_owned(), st.world())
    }

    /// A person's label for each key this account knows (controllers and members), by key ID,
    /// for showing a law in words.
    pub fn key_labels(&self) -> BTreeMap<String, String> {
        let st = self.d.auth.state();
        let mut out: BTreeMap<String, String> = st
            .members()
            .iter()
            .map(|m| (m.request.member_id(), shown(&m.request.label)))
            .collect();
        // Approvers too, which are keys of the law and not of the keyring.
        for (id, c) in st.signer_directory() {
            out.insert(id.clone(), shown(c.label()));
        }
        out
    }

    /// The descriptor of any key the law names, one that only holds a grant included.
    pub fn law_key(&self, id: &str) -> Option<&crate::v05::descriptor::KeyDescriptor> {
        self.d.auth.state().signer_directory().get(id).map(crate::v05::descriptor::Controller::key)
    }

    /// [`Self::key_labels`] with the id beside a label more than one key has: what a person signs names one key.
    pub fn key_names(&self) -> BTreeMap<String, String> {
        distinct(self.key_labels())
    }

    /// One change of law in the story: what it did to people and keys, or that the rules changed.
    fn law_line(
        &self,
        v: &Value,
        who: &str,
        label_of: &impl Fn(&str) -> String,
    ) -> (&'static str, String) {
        let v1 = self.d.auth.state().is_v1();
        let list = |name: &str| v[name].as_array().map(Vec::as_slice).unwrap_or_default();
        let members = |name: &str| -> Vec<String> {
            list(name)
                .iter()
                .filter_map(|m| m["member"].as_str().map(label_of))
                .collect()
        };
        let admitted: Vec<String> = list("members")
            .iter()
            .filter_map(|m| {
                let raw = decode_base64(m["request"].as_str()?, bounds::REQUEST_BODY * 2).ok()?;
                let request = crate::v05::members::Request::parse_recorded(&raw, true, v1).ok()?;
                let terms = crate::v05::terms::Terms::parse(
                    m["terms"].clone(),
                    crate::v05::terms::TermsKind::Member,
                )
                .ok()?;
                Some(if terms.serves_home() {
                    format!("{} keep the library", shown(&request.label))
                } else {
                    let records = terms.records().unwrap_or_default();
                    format!("{} {}", shown(&request.label), english_access(records))
                })
            })
            .collect();
        let added: Vec<String> = list("keys")
            .iter()
            .filter_map(|k| k["label"].as_str().map(str::to_owned))
            .collect();
        let (removed, given) = (members("removed"), members("access"));
        let mut did = Vec::new();
        if !admitted.is_empty() {
            did.push(("granted", format!("let {}", admitted.join(" and "))));
        }
        if !added.is_empty() {
            did.push(("keyAdded", format!("added the key {}", added.join(" and "))));
        }
        if !given.is_empty() {
            did.push((
                "widened",
                format!("gave {} more access", given.join(" and ")),
            ));
        }
        if !removed.is_empty() {
            did.push((
                "revoked",
                format!("ended the access of {}", removed.join(" and ")),
            ));
        }
        if !list("links").is_empty() {
            did.push(("linked", "linked a member to a person".to_owned()));
        }
        match v["operation"].as_str() {
            Some("cancel") => return ("lawCancelled", format!("{who} cancelled the waiting changes.")),
            Some("settle") => return ("forkSettled", format!("{who} chose which side of a fork the library goes on with.")),
            Some("enact") => return ("lawEnacted", "A waiting change of the rules took effect.".into()),
            Some("leave") => return ("left", format!("{who} gave up access.")),
            Some("act") => return ("acted", format!("{who} recorded an act.")),
            _ => {}
        }
        let waits = matches!(v["operation"].as_str(), Some("propose" | "proposeRecovery"));
        if did.is_empty() {
            let verb = if waits { "asked to change" } else { "changed" };
            return ("law", format!("{who} {verb} the library's rules."));
        }
        let event = if waits { "proposed" } else { did[0].0 };
        let text: Vec<String> = did.into_iter().map(|(_, text)| text).collect();
        let asked = if waits { " (waiting)" } else { "" };
        (event, format!("{who} {}{asked}.", text.join(", ")))
    }

    fn label_of(&self, id: &str) -> String {
        let st = self.d.auth.state();
        st.signer_directory()
            .get(id)
            .map(|c| shown(c.label()))
            .or_else(|| {
                st.members()
                    .iter()
                    .find(|m| m.request.member_id() == id)
                    .map(|m| shown(&m.request.label))
            })
            .unwrap_or_else(|| id.to_string())
    }

    /// One authority entry in the story: what it did, as a code and in words.
    pub(super) fn entry_line(&self, v: &Value) -> (&'static str, String) {
        let v1 = self.d.auth.state().is_v1();
        let label_of = |id: &str| self.label_of(id);
        let who = label_of(v["by"].as_str().unwrap_or_default());
        let kind = v["kind"].as_str().unwrap_or("unknown");
        let subject = v["member"].as_str();
        match kind {
            "genesis" => (
                "created",
                format!("{who} created this account. Its namespaces are sealed with keys only its members hold."),
            ),
            "rekey" => ("rekeyed", format!("{who} introduced new namespace keys.")),
            "grant" => {
                let granted = v
                    .get("request")
                    .and_then(Value::as_str)
                    .and_then(|r| decode_base64(r, bounds::REQUEST_BODY * 2).ok())
                    .and_then(|r| crate::v05::members::Request::parse_recorded(&r, true, v1).ok());
                match granted {
                    Some(r) => (
                        "granted",
                        format!(
                            "{who} let {} {}.",
                            shown(&r.label),
                            english_access(r.terms.records().unwrap_or_default())
                        ),
                    ),
                    None => ("granted", format!("{who} admitted a member.")),
                }
            }
            "widen" => ("widened", format!("{who} gave a key access to more of the library.")),
            "renew" => ("renewed", format!("{who} extended a member's access.")),
            "revoke" => (
                "revoked",
                format!(
                    "{who} ended {}'s access.",
                    subject.map(label_of).unwrap_or_default()
                ),
            ),
            "law" => self.law_line(v, &who, &label_of),
            "endSessions" => ("sessionsEnded", format!("{who} ended a member's sessions.")),
            "keyring" => ("keyring", format!("{who} changed the keyring.")),
            "vault" => ("vault", format!("{who} rotated the vault.")),
            "suspend" => ("suspended", format!("{who} suspended a key while a change is pending.")),
            "activate" => ("activated", format!("A pending change proposed by {who} took effect.")),
            "vetoed" => ("vetoed", format!("A pending change proposed by {who} was vetoed.")),
            "final" => ("final", "An activation became final.".to_string()),
            "namespace.add" | "namespace.add.v2" => {
                let declared = v["namespaces"].as_array().map(Vec::as_slice).unwrap_or_default();
                let named: Vec<String> = declared.iter().filter_map(|n| n["namespace"].as_str().map(shown)).collect();
                if named.is_empty() {
                    return ("entry", format!("{who} recorded a {kind} entry."));
                }
                ("entry", format!("{who} set up {} in the library.", named.join(" and ")))
            }
            other => ("entry", format!("{who} recorded a {other} entry.")),
        }
    }

    /// The plain-language story: authority entries in order, then what each member wrote,
    /// with held and refused records marked.
    pub fn ledger(&self) -> Vec<LedgerEntry> {
        let label_of = |id: &str| self.label_of(id);
        let mut by_digest: BTreeMap<String, AuthEnvelope> = BTreeMap::new();
        for b in &self.objects.entries {
            if let Ok(e) = AuthEnvelope::parse(
                b,
                bounds::AUTHORITY_BODY,
                bounds::AUTHORITY_BODY.saturating_mul(2),
                false,
            ) {
                by_digest.insert(e.digest.clone(), e);
            }
        }
        // (cited seq, phase, tie-break) with the line.
        let mut lines: Vec<((u64, u8, String), LedgerEntry)> = Vec::new();
        for (i, d) in self.d.verdict.branch.iter().enumerate() {
            let seq = i as u64 + 1;
            let Some(e) = by_digest.get(d) else { continue };
            let v = &e.value;
            let actor = v
                .get("by")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let who = label_of(&actor);
            let at = v
                .get("issued")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let subject = v.get("member").and_then(Value::as_str).map(str::to_string);
            let (event, text) = self.entry_line(v);
            lines.push((
                (seq, 0, String::new()),
                LedgerEntry {
                    sequence: 0,
                    at,
                    actor,
                    actor_label: who,
                    event: event.into(),
                    subject,
                    namespace: None,
                    kind: None,
                    origin: None,
                    text,
                },
            ));
        }
        for j in &self.d.judgement.records {
            let (Some(author), Some(ns), Some(id)) = (&j.author, &j.namespace, &j.id) else {
                continue;
            };
            let cited = j
                .plaintext
                .as_ref()
                .and_then(|p| p.get("authority"))
                .and_then(Value::as_u64)
                .unwrap_or(u64::MAX);
            let who = label_of(author);
            let origin = self
                .d
                .auth
                .member(author)
                .map(|m| {
                    if m.request.kind == crate::v05::members::MemberKind::Agent {
                        "ai"
                    } else {
                        "person"
                    }
                })
                .unwrap_or("person");
            let kind = j
                .plaintext
                .as_ref()
                .and_then(|p| p.get("kind"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let (event, text) = match &j.outcome {
                Admission::Admitted => {
                    let phrase = kind
                        .as_deref()
                        .and_then(|k| self.modules().module(ns).and_then(|m| m.write_phrase(k)))
                        .unwrap_or("wrote a record");
                    ("wrote", format!("{who} {phrase}."))
                }
                Admission::Held(w) => ("held", format!("A record by {who} is held: {w}.")),
                Admission::Refused(r) => {
                    ("refused", format!("A record by {who} was refused: {r}."))
                }
                _ => continue,
            };
            lines.push((
                (cited, 1, format!("{:012}-{author}-{id}", j.clock)),
                LedgerEntry {
                    sequence: 0,
                    at: j
                        .plaintext
                        .as_ref()
                        .and_then(|p| p.get("created"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    actor: author.clone(),
                    actor_label: who,
                    event: event.into(),
                    subject: Some(id.clone()),
                    namespace: Some(ns.clone()),
                    kind,
                    origin: Some(origin.into()),
                    text,
                },
            ));
        }
        lines.sort_by(|a, b| a.0.cmp(&b.0));
        lines
            .into_iter()
            .enumerate()
            .map(|(i, (_, mut l))| {
                l.sequence = i as u64 + 1;
                l
            })
            .collect()
    }

    /// Whether the epoch keys for `namespace`'s latest epoch are held (an unlock is done).
    pub fn is_namespace_open(&self, namespace: &str) -> bool {
        self.d.folded.contains_key(namespace)
    }

    /// Whether this session's identity may read `namespace` at all (not whether it holds keys).
    pub fn may_read(&self, namespace: &str) -> bool {
        readable(&self.d.auth, &self.me, namespace, self.now_ms)
            && self.authorize(namespace, Access::Read).is_none()
    }

    /// The write access a member needs for `level` of `namespace`.
    pub(super) fn authorize_level(&self, namespace: &str, level: Level) -> Option<Denial> {
        self.closing_denial().or_else(|| self.authorize(
            namespace,
            match level {
                Level::Write => Access::Write,
                Level::Propose => Access::Propose,
            },
        ))
    }

    /// A record made in a closing library would stay on this device: its homes take none, and the
    /// close may already have read the last.
    pub(super) fn closing_denial(&self) -> Option<Denial> {
        self.is_closing().then(|| Denial {
            reason: crate::v05::Reason::NotGranted.as_str().into(),
            detail: "This library is closing and takes no more changes".into(),
        })
    }

    /// The epoch the head of the history is at for `namespace`, for display.
    pub fn latest_epoch(&self, namespace: &str) -> u64 {
        self.d.auth.latest_epoch(namespace)
    }

    /// The first epoch time field formatted for display: the account's clock as a §2.2 date.
    pub fn now_text(&self) -> String {
        format_date(self.now_ms)
    }
}

/// What a session's identity is in the verified history.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum Standing {
    /// A controller.
    Controller(ControllerInfo),
    /// A member.
    Member(Box<MemberInfo>),
    /// Not in the verified history (a prospective identity).
    Unknown(String),
}

pub(super) fn distinct(mut names: BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut times: BTreeMap<String, usize> = BTreeMap::new();
    for label in names.values() {
        *times.entry(label.clone()).or_default() += 1;
    }
    for (id, label) in &mut names {
        if times[label.as_str()] > 1 {
            *label = format!("{label} ({id})");
        }
    }
    names
}
