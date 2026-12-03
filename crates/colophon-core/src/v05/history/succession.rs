//! Succession claims, handover, witnessed windows and terminal predecessors (§15).
use super::{
    envelope::{embedded_bytes, AuthEnvelope},
    swift, Entry, Objects, State,
};
use crate::v05::descriptor::{Controller, Role};
use crate::v05::encoding::{bounds, Obj};
use crate::v05::signature::{verify_authority_signature, AuthorityRule, Checked, RawEnvelope};
use crate::v05::{bad_signature, malformed, require, Failure, Result};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Succession {
    pub claim: Value,
    pub genesis: Vec<u8>,
    pub genesis_digest: String,
    pub genesis_issued: i64,
    pub swift: Option<swift::History>,
    pub head_seq: u64,
    pub carried_keys: BTreeMap<String, Controller>,
    pub handover_count: usize,
    pub authorized: bool,
    /// The succession is not decided yet: for `/5`, F is absent or provisional, so a genesis that
    /// leans on the carried-key exemption is held, not refused (§8.4 Possession).
    #[serde(default)]
    pub undecided: bool,
    pub window: Option<Window>,
    pub vetoed: bool,
    pub verified: Option<(u64, String)>,
    /// `issued` of F, for a `/5` predecessor whose F is final (a Swift F is read from `swift`).
    #[serde(default)]
    pub f_issued_ms: Option<i64>,
    pub evidence_after_final: Vec<u64>,
}
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Window {
    pub start: i64,
    pub delay: u64,
    pub quorum: usize,
    pub homes: BTreeMap<String, Vec<u8>>,
}
impl Succession {
    pub fn carried(&self, id: &str, c: &Controller) -> bool {
        self.carried_keys.get(id).is_some_and(|old| {
            if self.claim["format"] == "colophon/authority/5" {
                return old.key() == c.key();
            }
            same_swift_key(old, c)
        })
    }
}

/// A Swift predecessor controller and a controller of the genesis are the same key (§8.4
/// "Possession", §16.2): the same signing point and, for WebAuthn, the same `rp` and credential.
/// Origins and the agreement point may differ (a successor adds `authorityOrigins`).
pub(crate) fn same_swift_key(old: &Controller, c: &Controller) -> bool {
    old.key().signing() == c.key().signing()
        && match (old.key().webauthn(), c.key().webauthn()) {
            (Some(a), Some(b)) => a.rp() == b.rp() && a.credential() == b.credential(),
            (None, None) => true,
            _ => false,
        }
}

/// Most accounts a verifier follows along `predecessor` references from the claimed account: the
/// chain A to B to C to ... of §15.1 "Chain bound" and §2.4. A longer chain is `malformed`.
/// Objects in the set that no step of the chain reaches are ignored, never counted.
pub(super) const MAX_PREDECESSOR_ACCOUNTS: usize = 16;

/// How many accounts the chain from `account` holds in `entries`: each `/5` genesis held whose
/// digest the previous step names counts one, and the walk stops at a missing genesis or a
/// predecessor of another format.
fn chain_length(entries: &[&Entry], account: &str) -> usize {
    let mut length = 0;
    let mut seen = BTreeSet::new();
    let mut current = account.to_string();
    while seen.insert(current.clone()) {
        let Some(g) = entries.iter().find(|e| {
            e.kind == "genesis" && e.seq == 1 && e.previous.is_none() && e.env.digest == current
        }) else {
            break;
        };
        length += 1;
        let claim = g.env.value.get("predecessor");
        match (
            claim.and_then(|c| c.get("format")).and_then(Value::as_str),
            claim.and_then(|c| c.get("account")).and_then(Value::as_str),
        ) {
            (Some("colophon/authority/5"), Some(next)) => current = next.to_string(),
            _ => break,
        }
    }
    length
}

/// An account's own entries, and the rest of the predecessor set.
type ChainSplit = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// Split a `/5` predecessor object set for the account `account` (§15.1): the entries that
/// descend from its genesis, and everything else, which is that account's own predecessor
/// history when it is itself a successor. Unparseable bytes go to both halves, as evidence for
/// the first and as possible foreign-format history for the second. `None` when no genesis of
/// `account` is held; the whole set is then verified as before.
fn split_chain(predecessor: &[Vec<u8>], account: &str) -> Result<Option<ChainSplit>> {
    let parsed: Vec<(&Vec<u8>, Option<Entry>)> = predecessor
        .iter()
        .map(|b| (b, super::parse_entry(b).ok()))
        .collect();
    let entries: Vec<&Entry> = parsed.iter().filter_map(|(_, e)| e.as_ref()).collect();
    let genesis_accounts: BTreeSet<&str> = entries
        .iter()
        .filter(|e| e.kind == "genesis" && e.seq == 1 && e.previous.is_none())
        .map(|e| e.env.digest.as_str())
        .collect();
    require(
        chain_length(&entries, account) <= MAX_PREDECESSOR_ACCOUNTS,
        "predecessor chain longer than 16 accounts",
    )?;
    if !genesis_accounts.contains(account) {
        return Ok(None);
    }
    let own = super::state::descendants(&entries, account);
    let mut mine = Vec::new();
    let mut rest = Vec::new();
    for (bytes, e) in parsed {
        match e {
            Some(e) if own.contains(&e.env.digest) => mine.push(bytes.clone()),
            Some(_) => rest.push(bytes.clone()),
            None => {
                mine.push(bytes.clone());
                rest.push(bytes.clone());
            }
        }
    }
    Ok(Some((mine, rest)))
}

/// Whether the handover signers `ids` (current Swift controller IDs at `head`) are the keys that
/// may write F at `head` under §16.3, for a genesis with keyring `k` (§15.1 step 1): for a root
/// library the current root; for a keyring library the control threshold, plus `recoverThreshold`
/// recover signers when the genesis changes the recover set or lowers that threshold. The one
/// definition: [`prepare`] applies it to a genesis's verified handover and the write side applies
/// it before it asks a host to sign.
pub(crate) fn handover_authorized(
    s: &swift::Snapshot,
    k: &super::keyring::Keyring,
    ids: &BTreeSet<String>,
) -> bool {
    let recover_set: BTreeSet<String> = s
        .controllers
        .iter()
        .filter(|(_, c)| c.has(&Role::Recover))
        .map(|(id, _)| id.clone())
        .collect();
    let new_set: BTreeSet<String> = k
        .controllers
        .iter()
        .filter(|(_, c)| c.has(&Role::Recover))
        .map(|(id, _)| id.clone())
        .collect();
    let consent = recover_set == new_set && k.recover_threshold >= s.recover_threshold
        || ids.intersection(&recover_set).count() as u64 >= s.recover_threshold;
    if s.adopted {
        ids.iter()
            .filter(|id| {
                s.controllers
                    .get(*id)
                    .is_some_and(|c| c.has(&Role::Control))
            })
            .count() as u64
            >= s.threshold
            && consent
    } else {
        ids.contains(&s.root)
    }
}

/// The Swift history already checked against this successor's claim.
pub(crate) fn swift_history(state: &State) -> Option<&swift::History> {
    state.succession.as_ref()?.swift.as_ref()
}

pub(super) fn prepare(e: &Entry, predecessor: &[Vec<u8>], now: i64) -> Result<Option<Succession>> {
    let Some(claim) = e.env.value.get("predecessor") else {
        require(e.env.handover.is_empty(), "handover without predecessor")?;
        return Ok(None);
    };
    let mut o = Obj::new(claim.clone(), "predecessor")?;
    let format = o.string("format")?;
    let account = o.string("account")?;
    let mut h = o.obj("head")?;
    let seq = h.uint("seq")?;
    let head = h.digest("digest")?;
    require(seq >= 1, "predecessor head sequence")?;
    h.finish_closed()?;
    o.finish_closed()?;
    let mut p = Succession {
        claim: claim.clone(),
        genesis: e.env.body.clone(),
        genesis_digest: e.env.digest.clone(),
        genesis_issued: e.issued,
        swift: None,
        head_seq: seq,
        carried_keys: Default::default(),
        handover_count: e.env.handover.len(),
        authorized: false,
        undecided: false,
        window: None,
        vetoed: false,
        verified: None,
        f_issued_ms: None,
        evidence_after_final: Vec::new(),
    };
    if predecessor.is_empty() {
        return Err(Failure::Unavailable("predecessor history required".into()));
    }
    match format.as_str() {
        "colophon/swift-keyring/2" => {
            let mut prefix: Vec<Vec<u8>> = predecessor
                .iter()
                .filter(|b| super::state::raw_seq(b).is_some_and(|n| n <= seq.saturating_add(1)))
                .cloned()
                .collect();
            let history = swift::verify(&prefix).or_else(|failure| {
                let len = prefix.len();
                prefix.retain(|b| super::state::raw_seq(b).is_some_and(|n| n <= seq));
                if prefix.len() == len {
                    return Err(failure);
                }
                swift::verify(&prefix)
            })?;
            p.evidence_after_final = predecessor
                .iter()
                .filter_map(|b| super::state::raw_seq(b))
                .filter(|n| *n > seq.saturating_add(1))
                .collect();
            p.evidence_after_final.sort_unstable();
            p.evidence_after_final.dedup();
            require(history.account == account, "Swift predecessor account")?;
            let idx = usize::try_from(seq - 1).map_err(|_| malformed("predecessor sequence"))?;
            let r = history
                .entries
                .get(idx)
                .ok_or_else(|| Failure::Unavailable("predecessor head missing".into()))?;
            require(r.digest == head, "predecessor head digest")?;
            require(e.issued >= r.issued_ms, "genesis before predecessor head")?;
            let s = &history.states[idx];
            p.carried_keys = s.controllers.clone();
            let k = super::keyring::Keyring::parse(e.env.value["keyring"].clone(), 1)?;
            let mut ids = BTreeSet::new();
            for item in &e.env.handover {
                let old = s
                    .controllers
                    .get(&item.signer)
                    .ok_or_else(|| bad_signature("foreign handover key"))?;
                let c = k.controllers.get(&item.signer).unwrap_or(old);
                if !p.carried(&item.signer, c) {
                    return Err(bad_signature("handover descriptor binding"));
                }
                if verify_authority_signature(
                    c,
                    &e.env.body,
                    &item.signature,
                    item.assertion_bytes(),
                    AuthorityRule::Handover,
                )? != Checked::Verified
                {
                    return Err(Failure::NewerFormat("handover key form".into()));
                }
                let _ = old;
                ids.insert(item.signer.clone());
            }
            p.authorized = handover_authorized(s, &k, &ids);
            p.swift = Some(history);
        }
        "colophon/authority/5" => {
            // The predecessor may itself be a successor: its own predecessor's history is the
            // rest of the set, and its verification follows it through its genesis. Each level
            // takes at least its own genesis out of the set, so the walk ends, and a cycle
            // can't recur; the number of accounts is bounded by MAX_PREDECESSOR_ACCOUNTS.
            let (entries, older) = match split_chain(predecessor, &account)? {
                Some(split) => split,
                None => (predecessor.to_vec(), Vec::new()),
            };
            let objects = Objects {
                entries,
                predecessor: older,
                ..Default::default()
            };
            let v = super::verify_history(&objects, &Default::default(), now);
            let Some(s) = v.state else {
                return Err(Failure::Unavailable("predecessor not verified".into()));
            };
            require(
                s.account().as_str() == account
                    && s.history().get((seq - 1) as usize) == Some(&head),
                "predecessor binding",
            )?;
            if matches!(v.stop,Some(super::Stop::Fork {seq:n}) if n<=seq+1) {
                return Err(Failure::Refused(crate::v05::Reason::Fork));
            }
            p.carried_keys = s
                .ever
                .iter()
                .filter_map(|(id, cs)| {
                    cs.iter()
                        .rev()
                        .find(|(n, _)| *n <= seq)
                        .and_then(|(_, c)| c.as_ref().map(|c| (id.clone(), c.clone())))
                })
                .collect();
            // F is the `successor` activation at head + 1 naming this account. The succession
            // is verified only when F is final (§15.1), and only a verified succession exempts
            // carried keys from possession (§8.4). While F is absent or provisional the genesis
            // is undecided; once the predecessor has another entry at F's seq it is refused.
            let names_us = s.successor.as_deref()
                == Some(crate::v05::ids::AccountId::of_genesis(&e.env.body).as_str())
                && s.successor_seq == Some(seq + 1);
            if names_us && s.successor_final() {
                p.verified = s.history().get(seq as usize).map(|d| (seq + 1, d.clone()));
            }
            if let Some((_, d)) = &p.verified {
                p.f_issued_ms = objects
                    .entries
                    .iter()
                    .filter_map(|b| super::parse_entry(b).ok())
                    .find(|x| &x.env.digest == d)
                    .map(|x| x.issued);
            }
            p.authorized = p.verified.is_some();
            p.undecided = !p.authorized && (names_us || (s.history().len() as u64) <= seq);
            require(
                e.env.handover.is_empty(),
                "handover only for Swift predecessor",
            )?;
        }
        f => return Err(Failure::NewerFormat(format!("predecessor format {f}"))),
    }
    Ok(Some(p))
}
pub(super) fn observe_window(s: &mut State, e: &Entry) {
    let Some(p) = &s.succession else { return };
    if p.swift.is_none() || p.window.is_some() {
        return;
    }
    let quorum = s.keyring.policy.head_quorum() as usize;
    let homes: BTreeMap<String, Vec<u8>> = s
        .current_homes()
        .iter()
        .map(|m| (m.request.member_id(), m.request.signing.clone()))
        .collect();
    if homes.len() >= quorum && quorum > 0 {
        let w = Window {
            start: e.issued,
            delay: s.keyring.policy.recovery_delay(),
            quorum,
            homes,
        };
        if let Some(p) = &mut s.succession {
            p.window = Some(w);
        }
    }
}
fn receipts(
    s: &State,
    w: &Window,
    list: &[Value],
    object: &str,
    issued: i64,
    deadline: i64,
) -> Result<i64> {
    require(list.len() == w.quorum, "succession receipt quorum")?;
    let mut last = String::new();
    let mut latest = issued;
    for value in list {
        let bytes = embedded_bytes(value, "receipt", bounds::RECEIPT_ENVELOPE)?;
        let env = RawEnvelope::parse_bounded(
            &bytes,
            bounds::RECEIPT_BODY,
            bounds::RECEIPT_ENVELOPE,
            true,
        )?;
        let mut o = Obj::new(env.value.clone(), "receipt")?;
        require(
            o.string("protocol")? == "colophon/receipt/5"
                && o.string("account")? == s.account().as_str(),
            "succession receipt binding",
        )?;
        require(o.digest("object")? == object, "succession receipt object")?;
        let (_, at) = o.date("received")?;
        let by = o.key_id("by")?;
        o.finish_closed()?;
        let key = w
            .homes
            .get(&by)
            .ok_or_else(|| malformed("succession receipt home"))?;
        env.verify(key).map_err(|e| bad_signature(e.to_string()))?;
        require(
            by > last && at >= issued && at <= issued.saturating_add(300_000) && at < deadline,
            "succession receipt window or order",
        )?;
        last = by;
        latest = latest.max(at);
    }
    Ok(latest)
}
fn eligible(p: &Succession, w: &Window) -> BTreeMap<String, Vec<Controller>> {
    let mut out: BTreeMap<String, Vec<Controller>> = BTreeMap::new();
    let Some(h) = &p.swift else { return out };
    let end = (p.head_seq as usize).min(h.states.len());
    let cutoff = w
        .start
        .saturating_sub((w.delay as i64).saturating_mul(1000));
    let mut effective = i64::MIN;
    let mut last_removal = None;
    for i in 0..end {
        effective = effective.max(h.entries[i].issued_ms);
        // An entry dated exactly at the cutoff gives the state after it only (§15.1 step 3).
        if effective > cutoff {
            for state in h.states[i.saturating_sub(1)..=i].iter() {
                for (id, c) in &state.controllers {
                    out.entry(id.clone()).or_default().push(c.clone());
                }
            }
        }
        if i > 0
            && h.states[i - 1]
                .controllers
                .keys()
                .any(|id| !h.states[i].controllers.contains_key(id))
        {
            last_removal = Some(i - 1);
        }
    }
    if end > 0 {
        // State at cutoff includes the last entry before it, and all keys at head.
        let at = (0..end)
            .rev()
            .find(|i| {
                h.entries[..=*i]
                    .iter()
                    .map(|e| e.issued_ms)
                    .max()
                    .unwrap_or(i64::MIN)
                    <= cutoff
            })
            .unwrap_or(0);
        for i in [Some(at), Some(end - 1), last_removal]
            .into_iter()
            .flatten()
        {
            for (id, c) in &h.states[i].controllers {
                out.entry(id.clone()).or_default().push(c.clone());
            }
        }
    }
    out
}
pub(super) fn vetoed(s: &State, e: &Entry) -> Result<State> {
    require(e.env.primary.is_none(), "successionVetoed unsigned")?;
    let p = s
        .succession
        .as_ref()
        .ok_or_else(|| malformed("successionVetoed without predecessor"))?;
    require(
        !p.vetoed && p.swift.is_some(),
        "successionVetoed once and only for Swift",
    )?;
    let w = p
        .window
        .as_ref()
        .ok_or_else(|| malformed("succession window absent"))?;
    require(p.genesis_issued <= w.start, "genesis after window")?;
    let deadline = w
        .start
        .saturating_add((w.delay as i64).saturating_mul(1000));
    let due = deadline.saturating_add(300_000);
    let mut o = super::super::members::AuthorityHeader::split(e.env.value.clone())?.1;
    let bytes = embedded_bytes(&o.value("veto")?, "veto", bounds::VETO_ENVELOPE)?;
    let rs = o.array("receipts")?;
    let gs = o.array("genesisReceipts")?;
    o.finish_closed()?;
    receipts(s, w, &gs, &p.genesis_digest, w.start, i64::MAX)?;
    let v = AuthEnvelope::parse(&bytes, bounds::VETO_BODY, bounds::VETO_ENVELOPE, true)?;
    let mut vo = Obj::new(v.value.clone(), "succession veto")?;
    require(
        vo.string("protocol")? == "colophon/veto/5"
            && vo.string("account")? == s.account().as_str()
            && vo.digest("transition")? == p.genesis_digest,
        "succession veto binding",
    )?;
    let (_, issued) = vo.date("issued")?;
    let by = vo.key_id("by")?;
    let ids = vo.array("signers")?;
    vo.finish_closed()?;
    let signers = v.signer_ids();
    require(
        ids == signers
            .iter()
            .map(|s| Value::String(s.clone()))
            .collect::<Vec<_>>(),
        "succession veto signers",
    )?;
    require(
        e.by == by && signers.len() >= p.handover_count && p.handover_count > 0,
        "succession veto count or by",
    )?;
    require(
        issued >= w.start && issued < deadline,
        "succession veto deadline",
    )?;
    let keys = eligible(p, w);
    for sig in v.primary.iter().chain(&v.cosignatures) {
        let cs = keys
            .get(&sig.signer)
            .ok_or_else(|| malformed("ineligible succession vetoer"))?;
        if !cs
            .iter()
            .any(|c| swift::check(c, &v.body, sig, true).is_ok())
        {
            return Err(bad_signature("succession veto signature"));
        }
    }
    require(
        v.additions.is_empty() && v.handover.is_empty(),
        "succession veto envelope",
    )?;
    let latest = receipts(s, w, &rs, &v.digest, issued, deadline)?;
    require(
        e.issued == s.last_issued().max(latest) && e.issued <= due.saturating_add(604_800_000),
        "successionVetoed determined issued",
    )?;
    let mut n = s.clone();
    if let Some(p) = &mut n.succession {
        p.vetoed = true;
        p.verified = None;
    }
    Ok(n)
}

/// Whether `bytes` is a valid veto of this account's Swift succession as far as a holder can
/// tell before any home has receipted it (§15.1 step 3): it binds to this account and the
/// successor's genesis, carries at least `handover` signers, was issued inside the window and
/// before the veto deadline, and every signature verifies under a key eligible at some instant
/// of the window (UV included). The receipts are not required here; a home issues them.
pub(crate) fn veto_is_valid(s: &State, bytes: &[u8]) -> bool {
    veto_check(s, bytes).is_ok()
}
fn veto_check(s: &State, bytes: &[u8]) -> Result<()> {
    let p = s
        .succession
        .as_ref()
        .ok_or_else(|| malformed("no succession"))?;
    require(
        !p.vetoed && p.swift.is_some(),
        "a Swift succession not yet vetoed",
    )?;
    let w = p
        .window
        .as_ref()
        .ok_or_else(|| malformed("succession window absent"))?;
    let deadline = w
        .start
        .saturating_add((w.delay as i64).saturating_mul(1000));
    let v = AuthEnvelope::parse(bytes, bounds::VETO_BODY, bounds::VETO_ENVELOPE, true)?;
    let mut vo = Obj::new(v.value.clone(), "succession veto")?;
    require(
        vo.string("protocol")? == "colophon/veto/5"
            && vo.string("account")? == s.account().as_str()
            && vo.digest("transition")? == p.genesis_digest,
        "succession veto binding",
    )?;
    let (_, issued) = vo.date("issued")?;
    let _by = vo.key_id("by")?;
    let ids = vo.array("signers")?;
    vo.finish_closed()?;
    let signers = v.signer_ids();
    require(
        ids == signers
            .iter()
            .map(|s| Value::String(s.clone()))
            .collect::<Vec<_>>(),
        "succession veto signers",
    )?;
    require(
        signers.len() >= p.handover_count && p.handover_count > 0,
        "succession veto count",
    )?;
    require(
        issued >= w.start && issued < deadline,
        "succession veto deadline",
    )?;
    let keys = eligible(p, w);
    for sig in v.primary.iter().chain(&v.cosignatures) {
        let cs = keys
            .get(&sig.signer)
            .ok_or_else(|| malformed("ineligible succession vetoer"))?;
        if !cs
            .iter()
            .any(|c| swift::check(c, &v.body, sig, true).is_ok())
        {
            return Err(bad_signature("succession veto signature"));
        }
    }
    require(
        v.additions.is_empty() && v.handover.is_empty(),
        "succession veto envelope",
    )
}

pub(super) fn finish(s: &mut State, objects: &Objects, now: i64) {
    let Some(mut p) = s.succession.clone() else {
        return;
    };
    if p.verified.is_some() || p.swift.is_none() {
        return;
    }
    let Some(w) = &p.window else { return };
    if !p.authorized || p.vetoed || p.genesis_issued > w.start {
        return;
    }
    let due = w
        .start
        .saturating_add(300_000)
        .saturating_add((w.delay as i64).saturating_mul(1000));
    if now < due {
        return;
    }
    // Genesis receipts may be external objects or embedded in a veto recording.
    let rs: BTreeMap<String, Value> = objects
        .pending
        .iter()
        .filter_map(|b| {
            let env = RawEnvelope::parse(b, bounds::RECEIPT_BODY, false).ok()?;
            if env.value["object"] != p.genesis_digest {
                return None;
            }
            let by = env.value["by"].as_str()?.to_string();
            let canonical =
                crate::v05::encoding::canonical(&serde_json::from_slice::<Value>(b).ok()?).ok()?;
            Some((
                by,
                Value::String(crate::v05::encoding::encode_base64(&canonical)),
            ))
        })
        .collect();
    let chosen: Vec<Value> = rs
        .values()
        .filter(|r| {
            receipts(
                s,
                &Window {
                    quorum: 1,
                    ..w.clone()
                },
                std::slice::from_ref(r),
                &p.genesis_digest,
                w.start,
                i64::MAX,
            )
            .is_ok()
        })
        .take(w.quorum)
        .cloned()
        .collect();
    if receipts(s, w, &chosen, &p.genesis_digest, w.start, i64::MAX).is_err() {
        return;
    }
    let h = match &p.swift {
        Some(h) => h,
        None => return,
    };
    let Some(f) = h.entries.get(p.head_seq as usize) else {
        return;
    };
    if f.value["kind"] != "layout"
        || f.value["layout"].as_u64().unwrap_or(0) <= 2
        || f.value["successor"] != s.account().as_str()
        || f.issued_ms <= due
    {
        return;
    }
    for (id, key) in &w.homes {
        let covered = objects.heads.iter().any(|bytes| {
            let Ok(env) = RawEnvelope::parse(bytes, bounds::HEAD_BODY, false) else {
                return false;
            };
            let v = &env.value;
            let Some(at) = v["issued"]
                .as_str()
                .and_then(crate::v05::encoding::parse_date)
            else {
                return false;
            };
            let Some(n) = v["authority"]["seq"].as_u64() else {
                return false;
            };
            v["protocol"] == "colophon/head/5"
                && v["account"] == s.account().as_str()
                && v["by"] == *id
                && at > due
                && at <= now.saturating_add(60_000)
                && at >= now.saturating_sub((s.keyring.policy.head_max_age() as i64) * 1000)
                && n >= 2
                && s.history()
                    .get(n.saturating_sub(1) as usize)
                    .is_some_and(|d| v["authority"]["digest"] == *d)
                && env.verify(key).is_ok()
        });
        if !covered {
            return;
        }
    }
    p.verified = Some((p.head_seq + 1, f.digest.clone()));
    s.succession = Some(p);
}

pub(super) fn migration(s: &mut State, value: &Value, issued_ms: i64) -> Result<()> {
    require(
        s.succession.is_some() && s.migration.is_none(),
        "migration needs predecessor and occurs once",
    )?;
    let p = s
        .succession
        .as_ref()
        .ok_or_else(|| malformed("migration predecessor"))?;
    require(!p.vetoed, "migration after succession veto")?;
    // The succession is verified (§15.1), apart from the evidence that is not in the history: a
    // Swift predecessor's genesis receipts and fresh heads depend on the objects held and the
    // clock, so they are not part of whether this entry is valid. What is: for `/5`, F is final;
    // for Swift, the handover meets the rule that may write F, the window is open, and F is the
    // entry after `head`, a `layout` above 2 naming this account, issued after the due time.
    let (f_digest, f_issued) = match &p.swift {
        Some(h) => {
            require(
                p.authorized && p.window.is_some(),
                "migration needs a verified succession",
            )?;
            let f = h
                .entries
                .get(p.head_seq as usize)
                .ok_or_else(|| malformed("migration: the predecessor holds no F"))?;
            let w = p
                .window
                .as_ref()
                .ok_or_else(|| malformed("migration needs a verified succession"))?;
            let due = w
                .start
                .saturating_add(300_000)
                .saturating_add((w.delay as i64).saturating_mul(1000));
            require(
                f.value["kind"] == "layout"
                    && f.value["layout"].as_u64().unwrap_or(0) > 2
                    && f.value["successor"] == s.account().as_str()
                    && f.issued_ms > due,
                "migration needs a verified succession",
            )?;
            (f.digest.clone(), f.issued_ms)
        }
        None => {
            let (_, d) = p
                .verified
                .clone()
                .ok_or_else(|| malformed("migration needs a verified succession"))?;
            let at = p
                .f_issued_ms
                .ok_or_else(|| malformed("migration: F's issued is unknown"))?;
            (d, at)
        }
    };
    let mut o = Obj::new(value.clone(), "migration")?;
    let mut pred = o.obj("predecessor")?;
    require(
        pred.string("format")? == p.claim["format"]
            && pred.string("account")? == p.claim["account"],
        "migration predecessor binding",
    )?;
    let mut final_ = pred.obj("final")?;
    require(final_.uint("seq")? == p.head_seq + 1, "migration final seq")?;
    require(
        final_.digest("digest")? == f_digest,
        "migration final is not F",
    )?;
    final_.finish_closed()?;
    pred.finish_closed()?;
    let mut drain = o.obj("drain")?;
    let (_, from) = drain.date("from")?;
    let (_, until) = drain.date("until")?;
    drain.finish_closed()?;
    require(from >= f_issued, "migration drain starts before F")?;
    require(
        issued_ms >= until,
        "migration is issued before the drain window ends",
    )?;
    require(
        until >= from && until.saturating_sub(from) <= 2_592_000_000,
        "migration drain window",
    )?;
    let mut namespaces = BTreeSet::new();
    for n in o.array("namespaces")? {
        let mut n = Obj::new(n, "migration namespace")?;
        let ns = n.string("namespace")?;
        require(
            crate::v05::terms::valid_namespace(&ns) && namespaces.insert(ns),
            "migration namespace",
        )?;
        let source = n.uint("source")?;
        let copied = n.uint("copied")?;
        let omitted = n.uint("omitted")?;
        require(
            copied.checked_add(omitted) == Some(source),
            "migration counts",
        )?;
        n.digest("view")?;
        n.finish_closed()?;
    }
    let omitted = o.array("omitted")?;
    require(omitted.len() <= 4096, "migration omitted bound")?;
    for x in omitted {
        let mut x = Obj::new(x, "migration omission")?;
        x.digest("ref")?;
        require(!x.string("reason")?.is_empty(), "migration omission reason")?;
        x.finish_closed()?;
    }
    let mut ids = BTreeSet::new();
    for c in o.array("controllers")? {
        let mut c = Obj::new(c, "migration controller")?;
        require(
            ids.insert(c.key_id("id")?),
            "migration duplicate controller",
        )?;
        require(c.value("slot")?.is_boolean(), "migration slot flag")?;
        c.finish_closed()?;
    }
    ids.clear();
    for m in o.array("members")? {
        let mut m = Obj::new(m, "migration member")?;
        require(ids.insert(m.key_id("id")?), "migration duplicate member")?;
        require(
            (1..=200).contains(&m.string("label")?.len()),
            "migration member label",
        )?;
        require(
            ["device", "app", "agent", "server"].contains(&m.string("kind")?.as_str()),
            "migration member kind",
        )?;
        match m.string("outcome")?.as_str() {
            "rejoin" => {}
            "dropped" => {
                require(!m.string("reason")?.is_empty(), "migration drop reason")?;
            }
            _ => return Err(malformed("migration member outcome")),
        }
        m.finish_closed()?;
    }
    o.finish_closed()?;

    s.migration = Some(value.clone());
    Ok(())
}

/// What a verified state says about the succession its genesis claims (§15.1), for a host that
/// tells the person when the succession is due and who may still veto it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuccessionStatus {
    /// `colophon/swift-keyring/2` or `colophon/authority/5`.
    pub format: String,
    /// The predecessor's account (the 32-hex Swift library ID, or the 64-hex `/5` account).
    pub predecessor: String,
    /// The predecessor's `head.seq`: F is the entry at this seq plus one.
    pub head_seq: u64,
    /// The predecessor's `head.digest`.
    pub head_digest: String,
    /// The genesis body digest: the object the homes receipt and a veto names.
    pub genesis_digest: String,
    /// How many keys signed `handover`.
    pub handover_count: usize,
    /// For Swift, the handover meets the rule that may write F; for `/5`, F is final.
    pub authorized: bool,
    /// The state holds a valid `successionVetoed`.
    pub vetoed: bool,
    /// `(seq of F, digest of F)` when the succession is verified.
    pub verified: Option<(u64, String)>,
    /// The window and the times derived from it; `None` until a successor entry leaves the
    /// account with `headQuorum` current homes (Swift only).
    pub timing: Option<SuccessionTiming>,
}

/// §15.1 steps 2 and 3: the succession window, the due time, the veto deadline and the keys
/// that may veto.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuccessionTiming {
    /// W0: the `issued` of the entry that opened the window, in ms.
    pub window_start_ms: i64,
    /// The window's end: W0 plus 300 s. The homes receipt the genesis before it.
    pub window_end_ms: i64,
    /// The `recoveryDelay` in force at that entry, in seconds.
    pub recovery_delay_s: u64,
    /// The last instant a veto may be issued before: W0 plus the delay (300 s before due).
    pub veto_deadline_ms: i64,
    /// The succession is due at the window's end plus the delay.
    pub due_ms: i64,
    /// How many homes must receipt the genesis.
    pub quorum: usize,
    /// The homes current at the window's entry (member IDs).
    pub homes: Vec<String>,
    /// The Swift controller IDs that may veto (§15.1 step 3).
    pub vetoers: BTreeSet<String>,
    /// How many distinct keys a veto needs: as many as `handover` has signers.
    pub keys_needed: usize,
}

/// The predecessor keys that may veto a Swift succession (§15.1 step 3), with every descriptor
/// each had in the states the rule names: the verifier's own `eligible`, for the write side to
/// build a veto's signing steps from. `None` until the succession window has opened.
pub(crate) fn eligible_veto_keys(s: &State) -> Option<BTreeMap<String, Vec<Controller>>> {
    let p = s.succession.as_ref()?;
    let w = p.window.as_ref()?;
    p.swift.as_ref()?;
    Some(eligible(p, w))
}

/// The succession a verified state claims, with its timing; `None` when the account has no
/// predecessor.
pub fn succession_status(s: &State) -> Option<SuccessionStatus> {
    let p = s.succession.as_ref()?;
    let timing = p.window.as_ref().filter(|_| p.swift.is_some()).map(|w| {
        let veto_deadline_ms = w
            .start
            .saturating_add((w.delay as i64).saturating_mul(1000));
        SuccessionTiming {
            window_start_ms: w.start,
            window_end_ms: w.start.saturating_add(300_000),
            recovery_delay_s: w.delay,
            veto_deadline_ms,
            due_ms: veto_deadline_ms.saturating_add(300_000),
            quorum: w.quorum,
            homes: w.homes.keys().cloned().collect(),
            vetoers: eligible(p, w).into_keys().collect(),
            keys_needed: p.handover_count,
        }
    });
    Some(SuccessionStatus {
        format: p.claim["format"].as_str().unwrap_or_default().to_string(),
        predecessor: p.claim["account"].as_str().unwrap_or_default().to_string(),
        head_seq: p.head_seq,
        head_digest: p.claim["head"]["digest"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        genesis_digest: p.genesis_digest.clone(),
        handover_count: p.handover_count,
        authorized: p.authorized,
        vetoed: p.vetoed,
        verified: p.verified.clone(),
        timing,
    })
}

/// Choose the receipts a succession object carries (§15.1 step 4): exactly the window's
/// `headQuorum`, from the homes with the lowest member IDs that hold a valid receipt, taking each
/// home's receipt with the lowest body digest. Validity is the verifier's own check
/// (`receipts`, with a quorum of one): a window home, signed by its key, naming `object`,
/// received within 300 s of `issued` and before `deadline_ms` (exclusive). Too few: `unavailable`.
pub(crate) fn choose_succession_receipts(
    s: &State,
    held: &[Vec<u8>],
    object: &str,
    issued_ms: i64,
    deadline_ms: i64,
) -> Result<Vec<Vec<u8>>> {
    let w = s
        .succession
        .as_ref()
        .and_then(|p| p.window.as_ref())
        .ok_or_else(|| Failure::Unavailable("the succession window has not opened".into()))?;
    let one = Window {
        quorum: 1,
        ..w.clone()
    };
    let mut best: BTreeMap<String, (String, Vec<u8>)> = BTreeMap::new();
    for bytes in held {
        let Ok(parsed) = crate::v05::encoding::strict_parse(bytes) else {
            continue;
        };
        let Ok(canon) = crate::v05::encoding::canonical(&parsed) else {
            continue;
        };
        let item = Value::String(crate::v05::encoding::encode_base64(&canon));
        if receipts(
            s,
            &one,
            std::slice::from_ref(&item),
            object,
            issued_ms,
            deadline_ms,
        )
        .is_err()
        {
            continue;
        }
        let Ok(env) = RawEnvelope::parse(&canon, bounds::RECEIPT_BODY, false) else {
            continue;
        };
        let Some(by) = env.value["by"].as_str().map(str::to_string) else {
            continue;
        };
        let d = crate::v05::encoding::digest(&env.body);
        match best.get(&by) {
            Some((old, _)) if *old <= d => {}
            _ => {
                best.insert(by, (d, canon));
            }
        }
    }
    if best.len() < w.quorum {
        return Err(Failure::Unavailable(
            "fewer succession homes have receipted the object than headQuorum".into(),
        ));
    }
    Ok(best.into_values().take(w.quorum).map(|(_, b)| b).collect())
}

/// Whether one receipt is valid for `object` under the succession window (§15.1, §13.5): the
/// verifier's `receipts` check with a quorum of one.
pub(crate) fn receipt_is_valid(
    s: &State,
    held: &[u8],
    object: &str,
    issued_ms: i64,
    deadline_ms: i64,
) -> bool {
    let Some(w) = s.succession.as_ref().and_then(|p| p.window.as_ref()) else {
        return false;
    };
    let one = Window {
        quorum: 1,
        ..w.clone()
    };
    let item = Value::String(crate::v05::encoding::encode_base64(held));
    receipts(
        s,
        &one,
        std::slice::from_ref(&item),
        object,
        issued_ms,
        deadline_ms,
    )
    .is_ok()
}
