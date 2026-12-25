//! Record-side builders (§9.2, §9.4, §9.5, §11): epochs and their seals, the `/5` operation
//! (prepare, then finish), the record fields of `rekey`, `grant`, `renew` and `revoke`
//! entries, and proposals' resolutions.
//!
//! **What the host is trusted with, exactly.** Every secret here is an [`EpochKey`]: an opaque
//! handle bound to an account, a namespace and an epoch (see `v05::records` for the guarantees
//! and the trust boundary). The core never returns epoch key bytes through its interface; a new
//! epoch is sealed only to the recipients the verified authority state names (the current vault
//! and the members §7.1 names); a handle opens only headers of its own account, namespace and
//! epoch, and encrypts only the one operation a [`PreparedOperation`] describes.
//!
//! **Holding [`EpochKeys`] is as trusted as holding the keys.** A grant's `shares` are part of
//! the body a controller signs, so they are sealed before signing: a host that holds handles can
//! have them sealed to a member it is preparing to admit, and that member can read the raw key.
//! A new epoch key is made from the seed the host passes in, so a host that remembers the seed
//! can recompute the key. Hosts MUST pass a fresh seed per action; a repeated seed repeats the
//! key and the nonce, and prepare refuses a nonce already used under the same key by a header
//! it can see.
//!
//! **While the vault is retiring (§8.3)** no epoch is introduced: [`build_epochs`] and
//! [`prepare_rekey`] refuse, and [`prepare_revoke`] carries empty `epochs` and says a `rekey`
//! is owed ([`PreparedRevoke::rekey_owed`]) once the new vault is in place.
//!
//! **Prepare, then finish.** Prepared state has private fields and read-only accessors. The
//! only thing a host can change between the two calls is the signature, and `finish` judges
//! the exact envelope it is about to return (parse, signature, binding, path, admission steps
//! 1–8 and opening) through the verifier's own code in `v05::records`. It returns nothing
//! unless the header is admitted and authenticates under the key. `prepare` runs the same
//! judgement on the unsigned header so a host is not asked to sign what `finish` will refuse.
//!
//! No RNG and no clock: seeds and the time are arguments.
use super::authority::{prepare_signed, PendingBatch};
use super::{format_date, KeptHead, Kind, SignatureResult, SigningStep};
use crate::crypto::Entropy;
use crate::v05::encoding::{bounds, canonical, encode_base64};
use crate::v05::history::law::Carried;
use crate::v05::history::Objects;
use crate::v05::ids::AccountId;
use crate::v05::members::Request;
use crate::v05::records::{
    admit, admit_opened, chain_heads, epoch_info, judge_core, may_settle, operation_id, plaintext_bytes, revocation_reach,
    verified_headers, Admission, AuthorView, EpochKey, EpochKeys, HeaderInfo, HeldRecord, Judgement, Kept,
    Level, NamespaceView, OperationHeader, RecordAuthority,
};
use crate::v05::terms::{Access, Terms, TermsKind};
use crate::v05::vault::SealedBox;
use crate::v05::{malformed, require, Failure, Reason, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

fn seal_json(
    account: &AccountId,
    key: &EpochKey,
    recipient_id: &str,
    agreement: &[u8],
    entropy: &mut Entropy,
) -> Result<Value> {
    let info = epoch_info(account, key.namespace(), key.epoch(), recipient_id);
    let sealed = SealedBox::seal_public(agreement, key.expose(), &info, entropy)?;
    serde_json::to_value(&sealed).map_err(|e| malformed(e.to_string()))
}

/// The epoch object that introduces `key`. In a 1.0 library it says which key it is.
fn epoch_json(auth: &RecordAuthority, key: &EpochKey, seals: serde_json::Map<String, Value>) -> Value {
    let mut epoch = json!({"namespace": key.namespace(), "epoch": key.epoch(), "seals": seals});
    if auth.state().is_v1() {
        epoch["check"] = json!(key.check());
    }
    epoch
}

fn entropy_error(e: crate::Error) -> Failure {
    malformed(format!("entropy: {e}"))
}

fn sorted_distinct(namespaces: &[String]) -> Result<Vec<String>> {
    let mut v = namespaces.to_vec();
    v.sort();
    v.dedup();
    require(v.len() == namespaces.len(), "namespaces must be distinct")?;
    Ok(v)
}

/// Build one new epoch for each of `namespaces` (§11.1), introduced by an entry issued at
/// `issued_ms`: epoch `latest + 1`, sealed to exactly the recipients the verified state names
/// (§7.1), `exclude` left out. Returns the epoch objects (sorted by namespace) for the entry
/// and the new keys.
pub fn build_epochs(
    auth: &RecordAuthority,
    namespaces: &[String],
    issued_ms: i64,
    exclude: Option<&str>,
    seed: [u8; 32],
) -> Result<(Vec<Value>, EpochKeys)> {
    if auth.vault_retiring() {
        return Err(Failure::Unavailable(
            "the vault is retiring (§8.3): hosts MUST NOT introduce epochs; complete the `vault` entry first".into(),
        ));
    }
    let namespaces = sorted_distinct(namespaces)?;
    let mut entropy = Entropy::new(seed);
    let mut epochs = Vec::new();
    let mut keys = EpochKeys::new();
    for ns in namespaces {
        require(
            auth.namespaces().contains(&ns),
            "a namespace the account does not declare",
        )?;
        let epoch = auth
            .latest_epoch(&ns)
            .checked_add(1)
            .ok_or_else(|| malformed("epoch overflow"))?;
        require(epoch <= bounds::MAX_INTEGER, "epoch too large")?;
        let mut bytes = entropy.take::<32>().map_err(entropy_error)?;
        let key = EpochKey::from_secret(auth.account(), &ns, epoch, bytes);
        bytes = [0; 32];
        std::hint::black_box(&bytes);
        let mut seals = serde_json::Map::new();
        for r in auth.recipients(&ns, issued_ms, exclude) {
            seals.insert(
                r.id.clone(),
                seal_json(auth.account(), &key, &r.id, &r.agreement, &mut entropy)?,
            );
        }
        epochs.push(epoch_json(auth, &key, seals));
        keys.insert(key)?;
    }
    Ok((epochs, keys))
}

/// Seal the held keys for `(namespace, epoch)` pairs to one member (§9.2 `shares`, §9.4).
fn shares_for(
    auth: &RecordAuthority,
    keys: &EpochKeys,
    member_id: &str,
    agreement: &[u8],
    wanted: &BTreeSet<(String, u64)>,
    seed: [u8; 32],
) -> Result<Vec<Value>> {
    let mut entropy = Entropy::new(seed);
    let mut by_ns: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for (ns, e) in wanted {
        by_ns.entry(ns.clone()).or_default().push(*e);
    }
    let mut out = Vec::new();
    for (ns, epochs) in by_ns {
        for epoch in epochs {
            let key = keys.get(auth.account(), &ns, epoch).ok_or_else(|| {
                Failure::Unavailable(format!("the epoch key for {ns} epoch {epoch} is not held"))
            })?;
            require(
                auth.is_epoch_key(key),
                &format!("the key held for {ns} epoch {epoch} is not that epoch's key"),
            )?;
            let seal = seal_json(auth.account(), key, member_id, agreement, &mut entropy)?;
            out.push(json!({"namespace": ns, "epoch": epoch, "seals": {member_id: seal}}));
        }
    }
    Ok(out)
}

/// `rekey` (§8.2, §11.1): new epochs for `namespaces`, sealed to the vault and the active
/// members with access. Returns the batch to sign and the new epoch keys. The first `rekey`
/// (seq 2) must introduce epoch 1 in every declared namespace; prepare refuses anything else.
pub fn prepare_rekey(
    objects: &Objects,
    now_ms: i64,
    signers: &[String],
    issued_ms: i64,
    namespaces: &[String],
    seed: [u8; 32],
) -> Result<(PendingBatch, EpochKeys)> {
    let auth = RecordAuthority::from_objects(objects, now_ms)?;
    auth.require_clean()?;
    if auth.authority_seq() == 1 {
        let all: BTreeSet<&String> = auth.namespaces().iter().collect();
        let asked: BTreeSet<&String> = namespaces.iter().collect();
        require(
            all == asked,
            "the first rekey must introduce epoch 1 in every declared namespace",
        )?;
    }
    let (epochs, keys) = build_epochs(&auth, namespaces, issued_ms, None, seed)?;
    let batch = prepare_signed(objects, now_ms, Kind::Rekey { epochs }, issued_ms, signers)?;
    Ok((batch, keys))
}

/// One namespace to declare with [`prepare_add_namespaces`].
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceDeclaration {
    /// The new namespace's name.
    pub namespace: String,
    /// Its kind documents, sorted by name. Empty for a namespace the reader knows by name.
    pub kinds: Vec<Value>,
    /// Existing, current members who receive epoch 1 and a grant on the new namespace. Apps
    /// leave it empty: `Account::begin_add_namespaces` refuses it, and a new namespace opens to
    /// a member with `widen` afterwards. Readers still accept entries that carry it.
    #[serde(default)]
    pub members: Vec<NamespaceGrant>,
}

/// Access granted to an existing member within a namespace declaration.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceGrant {
    /// The member key ID.
    pub member: String,
    /// Read, propose, or write.
    pub access: String,
}

/// `namespace.add`: declare namespaces after the genesis. Each carries its kind documents and
/// starts its key line at epoch 1, sealed to the current vault and to no member: a member reads
/// or writes a new namespace only under a grant made after it. The signers must meet the
/// control rule. Returns the batch to sign and the new epoch keys.
pub fn prepare_add_namespaces(
    objects: &Objects,
    now_ms: i64,
    signers: &[String],
    issued_ms: i64,
    declarations: &[NamespaceDeclaration],
    seed: [u8; 32],
) -> Result<(PendingBatch, EpochKeys)> {
    let auth = RecordAuthority::from_objects(objects, now_ms)?;
    auth.require_clean()?;
    if auth.vault_retiring() {
        return Err(Failure::Unavailable(
            "the vault is retiring (§8.3): hosts MUST NOT introduce epochs; complete the `vault` entry first".into(),
        ));
    }
    let mut declarations = declarations.to_vec();
    declarations.sort_by(|a, b| a.namespace.cmp(&b.namespace));
    let vault = auth.vault();
    let mut entropy = Entropy::new(seed);
    let mut namespaces = Vec::new();
    let mut epochs = Vec::new();
    let mut keys = EpochKeys::new();
    // Before 1.0 the newer forms had an entry kind of their own.
    let mut v2 = false;
    let before_v1 = !auth.state().is_v1();
    for d in &declarations {
        let mut bytes = entropy.take::<32>().map_err(entropy_error)?;
        let key = EpochKey::from_secret(auth.account(), &d.namespace, 1, bytes);
        bytes = [0; 32];
        std::hint::black_box(&bytes);
        let seal = seal_json(
            auth.account(),
            &key,
            &vault.id(),
            &vault.agreement,
            &mut entropy,
        )?;
        // Documents go in by name, as the verifier requires.
        let mut kinds = d.kinds.clone();
        kinds.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        v2 |= before_v1
            && kinds
                .iter()
                .any(|kind| kind["version"].as_u64().is_some_and(|v| v >= 2));
        let mut declaration = json!({"namespace": d.namespace, "kinds": kinds});
        let mut seals = serde_json::Map::new();
        seals.insert(vault.id(), seal);
        if !d.members.is_empty() {
            v2 = true;
            let mut members = d.members.clone();
            members.sort_by(|a, b| a.member.cmp(&b.member));
            for grant in &members {
                let member = auth
                    .member(&grant.member)
                    .ok_or_else(|| malformed("namespace.add: unknown member"))?;
                let seal = seal_json(
                    auth.account(),
                    &key,
                    &grant.member,
                    &member.request.agreement,
                    &mut entropy,
                )?;
                seals.insert(grant.member.clone(), seal);
            }
            declaration["members"] = json!(members);
        }
        namespaces.push(declaration);
        epochs.push(epoch_json(&auth, &key, seals));
        keys.insert(key)?;
    }
    let kind = if v2 {
        Kind::AddNamespacesV2 { namespaces, epochs }
    } else {
        Kind::AddNamespaces { namespaces, epochs }
    };
    let batch = prepare_signed(objects, now_ms, kind, issued_ms, signers)?;
    Ok((batch, keys))
}

/// The member a grant or a `member.add` change of law admits, checked against the account as
/// it stands: its request, the terms it is given, and the historical epochs of the granted
/// namespaces sealed to its agreement key: the newest, as many as an entry holds, and the member
/// is owed the rest. `seed` of `None` seals nothing (a draft to sign a
/// statement over); the member is then owed those epochs.
pub fn admitted_member(
    objects: &Objects,
    now_ms: i64,
    request: &[u8],
    terms: Value,
    keys: &EpochKeys,
    seed: Option<[u8; 32]>,
) -> Result<(String, Terms, Value)> {
    let auth = RecordAuthority::from_objects(objects, now_ms)?;
    auth.require_clean()?;
    let req = Request::parse(request, true)?;
    require(
        &req.account == auth.account(),
        "the request names another account",
    )?;
    req.unknown.check()?;
    require(
        auth.member(&req.member_id()).is_none(),
        "the member key is already in the account",
    )?;
    let parsed = Terms::parse(terms.clone(), TermsKind::Member)?;
    parsed.unknown().check()?;
    require(
        parsed.covered_by(&req.terms),
        "the granted terms are not covered by the request",
    )?;
    for entry in parsed.records().unwrap_or_default() {
        require(
            auth.namespaces().contains(&entry.namespace),
            "a granted namespace the account does not declare",
        )?;
    }
    let wanted = newest(
        &auth,
        parsed.records().unwrap_or_default().iter().flat_map(|entry| {
            (1..=auth.latest_epoch(&entry.namespace)).map(|e| (entry.namespace.clone(), e))
        }),
        SHARES_IN_AN_ENTRY,
    );
    let shares = match seed {
        Some(seed) => shares_for(&auth, keys, &req.member_id(), &req.agreement, &wanted, seed)?,
        None => Vec::new(),
    };
    Ok((
        req.member_id(),
        parsed,
        json!({"request": crate::v05::encoding::encode_base64(request), "terms": terms, "shares": shares}),
    ))
}

/// `grant` (§9.2): `shares` seal every historical epoch of every granted namespace to the
/// member's agreement key, taken from the verified request. `keys` must hold each of those
/// epoch keys (opened with [`RecordAuthority::open_epoch`] or made by this account's builders).
#[allow(clippy::too_many_arguments)]
pub fn prepare_grant(
    objects: &Objects,
    now_ms: i64,
    signers: &[String],
    issued_ms: i64,
    request: &[u8],
    terms: Value,
    keys: &EpochKeys,
    seed: [u8; 32],
) -> Result<PendingBatch> {
    let auth = RecordAuthority::from_objects(objects, now_ms)?;
    auth.require_clean()?;
    let req = Request::parse(request, true)?;
    require(
        &req.account == auth.account(),
        "the request names another account",
    )?;
    req.unknown.check()?;
    require(
        auth.member(&req.member_id()).is_none(),
        "the member key is already in the account",
    )?;
    let parsed = Terms::parse(terms.clone(), TermsKind::Member)?;
    parsed.unknown().check()?;
    require(
        parsed.covered_by(&req.terms),
        "the granted terms are not covered by the request",
    )?;
    for entry in parsed.records().unwrap_or_default() {
        require(
            auth.namespaces().contains(&entry.namespace),
            "a granted namespace the account does not declare",
        )?;
    }
    let mut wanted = BTreeSet::new();
    for entry in parsed.records().unwrap_or_default() {
        for e in 1..=auth.latest_epoch(&entry.namespace) {
            wanted.insert((entry.namespace.clone(), e));
        }
    }
    let shares = shares_for(&auth, keys, &req.member_id(), &req.agreement, &wanted, seed)?;
    prepare_signed(
        objects,
        now_ms,
        Kind::Grant {
            request: request.to_vec(),
            terms,
            shares,
        },
        issued_ms,
        signers,
    )
}

/// Most keys one entry seals to members, so that it stays within an entry's size.
pub(crate) const SHARES_IN_AN_ENTRY: usize = 2_000;

/// Most bytes one of them takes there: some 270 with everything around the name of its
/// namespace, and that name at most 128.
pub(crate) const SHARE_BYTES: usize = 400;

/// The latest epoch of each namespace.
fn latest_epochs(auth: &RecordAuthority) -> BTreeMap<&str, u64> {
    auth.namespaces()
        .iter()
        .map(|ns| (ns.as_str(), auth.latest_epoch(ns)))
        .collect()
}

/// The `most` epochs among `epochs` that are nearest their namespace's latest, which a member
/// needs first. It is owed the others, and upkeep brings them.
fn newest(
    auth: &RecordAuthority,
    epochs: impl IntoIterator<Item = (String, u64)>,
    most: usize,
) -> BTreeSet<(String, u64)> {
    let latest = latest_epochs(auth);
    let mut epochs: Vec<_> = epochs.into_iter().collect();
    epochs.sort_by_cached_key(|(ns, e)| age(&latest, ns, *e));
    epochs.truncate(most);
    epochs.into_iter().collect()
}

/// How many epochs of its namespace came after this one.
fn age(latest: &BTreeMap<&str, u64>, namespace: &str, epoch: u64) -> u64 {
    latest.get(namespace).map_or(0, |last| last.saturating_sub(epoch))
}

/// Leave in a change no more shares than one entry holds, over all it lets in or gives more: the
/// oldest epochs go first, and the members are owed them. What the entry lists of the writing it
/// keeps, and the `rest` of it in bytes, take the place of shares.
pub(crate) fn trim_shares(auth: &RecordAuthority, carried: &mut Carried, rest: usize) {
    let bare = |item: &Value| item.as_object().map_or(0, |fields| {
        fields.iter().filter(|(name, _)| *name != "shares").map(|(_, v)| v.to_string().len()).sum::<usize>()
    });
    let listed = json!([carried.removed, carried.retained, carried.links]).to_string().len()
        + carried.members.iter().chain(&carried.access).map(bare).sum::<usize>();
    let room = CARRIED_BYTES.saturating_sub(listed + rest);
    let most = SHARES_IN_AN_ENTRY.min(room / SHARE_BYTES);
    let latest = latest_epochs(auth);
    let mut order = Vec::new();
    for (i, item) in carried.members.iter().chain(&carried.access).enumerate() {
        for (j, share) in item["shares"].as_array().into_iter().flatten().enumerate() {
            let namespace = share["namespace"].as_str().unwrap_or_default();
            let epoch = share["epoch"].as_u64().unwrap_or_default();
            order.push((age(&latest, namespace, epoch), i, j));
        }
    }
    if order.len() <= most {
        return;
    }
    order.sort_unstable();
    order.truncate(most);
    let stays: BTreeSet<(usize, usize)> = order.into_iter().map(|(_, i, j)| (i, j)).collect();
    for (i, item) in carried.members.iter_mut().chain(&mut carried.access).enumerate() {
        if let Some(shares) = item.get_mut("shares").and_then(Value::as_array_mut) {
            let mut at = 0..;
            shares.retain(|_| at.next().is_some_and(|j| stays.contains(&(i, j))));
        }
    }
}

// Both forms of renewal share only epochs the library permits at the time of the
// new entry. A later member.limit can narrow the original signed terms.
fn renewal_shares(
    auth: &RecordAuthority,
    member: &str,
    issued_ms: i64,
    keys: &EpochKeys,
    seed: [u8; 32],
    most: usize,
) -> Result<Vec<Value>> {
    let m = auth
        .member(member)
        .ok_or_else(|| malformed("the member does not exist"))?;
    let mut wanted = BTreeSet::new();
    for entry in m.terms.records().unwrap_or_default() {
        if !auth
            .state()
            .law_allows_records_at(member, &entry.namespace, Access::Read, issued_ms)
        {
            continue;
        }
        for e in 1..=auth.latest_epoch(&entry.namespace) {
            if !auth.sealed_to(&entry.namespace, e).contains(member) {
                wanted.insert((entry.namespace.clone(), e));
            }
        }
    }
    let wanted = newest(auth, wanted, most);
    shares_for(auth, keys, member, &m.request.agreement, &wanted, seed)
}

/// `renew` (§9.4): `shares` seal every epoch in the member's `records` scope that no earlier
/// epoch object sealed to it, including epochs introduced while it was expired.
#[allow(clippy::too_many_arguments)]
pub fn prepare_renew(
    objects: &Objects,
    now_ms: i64,
    signers: &[String],
    issued_ms: i64,
    member: &str,
    expires: &str,
    keys: &EpochKeys,
    seed: [u8; 32],
) -> Result<PendingBatch> {
    let auth = RecordAuthority::from_objects(objects, now_ms)?;
    auth.require_clean()?;
    let shares = renewal_shares(&auth, member, issued_ms, keys, seed, usize::MAX)?;
    prepare_signed(
        objects,
        now_ms,
        Kind::Renew {
            member: member.to_string(),
            expires: Some(expires.to_string()),
            shares,
        },
        issued_ms,
        signers,
    )
}

/// The shares-only `renew` (§9.4): no `expires`, so the member's expiry stays exactly as it is
/// (none included), and `shares` seal the epochs in its `records` scope that no earlier epoch
/// object sealed to it: the newest, as many as an entry holds, so it is made again while any is owed. The member must be current (not revoked, not expired, not provisional)
/// and must be owed at least one epoch; the history verifier refuses the entry otherwise.
pub fn prepare_renew_shares(
    objects: &Objects,
    now_ms: i64,
    signers: &[String],
    issued_ms: i64,
    member: &str,
    keys: &EpochKeys,
    seed: [u8; 32],
) -> Result<PendingBatch> {
    let most = SHARES_IN_AN_ENTRY;
    prepare_some_shares(objects, now_ms, signers, issued_ms, member, keys, seed, most)
}

/// [`prepare_renew_shares`] with at most `most` shares.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_some_shares(
    objects: &Objects,
    now_ms: i64,
    signers: &[String],
    issued_ms: i64,
    member: &str,
    keys: &EpochKeys,
    seed: [u8; 32],
    most: usize,
) -> Result<PendingBatch> {
    let auth = RecordAuthority::from_objects(objects, now_ms)?;
    auth.require_clean()?;
    let shares = renewal_shares(&auth, member, issued_ms, keys, seed, most)?;
    require(!shares.is_empty(), "the member is owed no share")?;
    prepare_signed(
        objects,
        now_ms,
        Kind::Renew {
            member: member.to_string(),
            expires: None,
            shares,
        },
        issued_ms,
        signers,
    )
}

/// Seal `epochs` to a member once more, where the share it was given does not hold the epoch's
/// key. It keeps the shares it has and uses whichever holds the right one.
#[allow(clippy::too_many_arguments)]
pub fn prepare_share_again(
    objects: &Objects,
    now_ms: i64,
    signers: &[String],
    issued_ms: i64,
    member: &str,
    epochs: &[(String, u64)],
    keys: &EpochKeys,
    seed: [u8; 32],
) -> Result<PendingBatch> {
    let auth = RecordAuthority::from_objects(objects, now_ms)?;
    auth.require_clean()?;
    let m = auth.member(member).ok_or_else(|| malformed("the member does not exist"))?;
    let wanted: BTreeSet<_> = epochs.iter().cloned().collect();
    require(
        wanted.iter().all(|(ns, _)| {
            auth.state().law_allows_records_at(member, ns, Access::Read, issued_ms)
        }),
        "the member may not read that part",
    )?;
    let shares = shares_for(&auth, keys, member, &m.request.agreement, &wanted, seed)?;
    let kind = Kind::Renew { member: member.to_string(), expires: None, shares };
    prepare_signed(objects, now_ms, kind, issued_ms, signers)
}

/// What `member.access` gives a member already in: `{"member", "shares"}` with wider `records`,
/// a later end (`expires`), or both. With `seed`, the epochs of the newly readable namespaces are
/// sealed to it, and with a later end those it missed while it had ended: the newest, as many as
/// an entry holds. It is owed the rest. Records its terms already give, as asked or more, are left
/// out; `None` when nothing is left. `expires` comes with the end its terms have already.
pub fn member_access(
    objects: &Objects,
    now_ms: i64,
    member: &str,
    records: &[Value],
    expires: Option<(&str, i64)>,
    keys: &EpochKeys,
    seed: Option<[u8; 32]>,
) -> Result<Option<Value>> {
    let auth = RecordAuthority::from_objects(objects, now_ms)?;
    auth.require_clean()?;
    let mut m = auth
        .member(member)
        .ok_or_else(|| malformed("the member does not exist"))?
        .clone();
    let mut change = json!({ "member": member });
    let mut renewed = None;
    if let Some((expires, ends_now)) = expires {
        let ends = crate::v05::encoding::date(expires, "expires")?;
        require(ends > now_ms, "the later end must be after issued")?;
        renewed = m.expires_ms.is_some_and(|_| ends > ends_now).then_some((expires, ends));
    }
    if let Some((expires, ends)) = renewed {
        m.check_later_end(now_ms, ends)?;
        m.expires_ms = Some(ends);
        change["expires"] = json!(expires);
    }
    let mut wanted = BTreeSet::new();
    let mut records = records.to_vec();
    if !records.is_empty() {
        let all = crate::v05::members::Widen::parse_records(json!(records))?;
        let (parsed, asked): (Vec<_>, Vec<Value>) = all
            .into_iter()
            .zip(records)
            .filter(|(entry, _)| {
                m.record_entry_at(&entry.namespace, u64::MAX).is_none_or(|prior| {
                    // Kinds limit what is written: they say nothing of reading.
                    entry.access > prior.access
                        || (entry.access > Access::Read && entry.kinds != prior.kinds)
                })
            })
            .unzip();
        records = asked;
        let opened = m
            .check_widen(now_ms, auth.namespaces(), &parsed)?
            .into_iter()
            .flat_map(|ns| (1..=auth.latest_epoch(ns)).map(move |epoch| (ns.to_string(), epoch)));
        wanted = newest(&auth, opened, SHARES_IN_AN_ENTRY);
    }
    if records.is_empty() && renewed.is_none() {
        return Ok(None);
    }
    if !records.is_empty() {
        change["records"] = json!(records);
    }
    let mut shares = Vec::new();
    if let Some(seed) = seed {
        let mut entropy = Entropy::new(seed);
        let (missed, opened) = (
            entropy.take::<32>().map_err(entropy_error)?,
            entropy.take::<32>().map_err(entropy_error)?,
        );
        if renewed.is_some() {
            // What the change opens comes before what an ended member missed.
            let room = SHARES_IN_AN_ENTRY - wanted.len();
            shares = renewal_shares(&auth, member, now_ms, keys, missed, room)?;
        }
        shares.extend(shares_for(&auth, keys, member, &m.request.agreement, &wanted, opened)?);
    }
    change["shares"] = json!(shares);
    Ok(Some(change))
}

/// Prepare a controller-signed widen and seal every epoch of newly readable namespaces.
pub fn prepare_widen(
    objects: &Objects,
    now_ms: i64,
    signers: &[String],
    member: &str,
    records: &[Value],
    keys: &EpochKeys,
    seed: [u8; 32],
) -> Result<PendingBatch> {
    let auth = RecordAuthority::from_objects(objects, now_ms)?;
    auth.require_clean()?;
    let m = auth
        .member(member)
        .ok_or_else(|| malformed("the member does not exist"))?;
    let all = crate::v05::members::Widen::parse_records(json!(records))?;
    // Entries the member already holds as asked are left out, so giving a member one more
    // namespace with its current ones listed changes only the new one. Nothing left is no change.
    let (parsed, records): (Vec<_>, Vec<Value>) = all
        .into_iter()
        .zip(records.iter().cloned())
        .filter(|(entry, _)| {
            m.record_entry_at(&entry.namespace, u64::MAX)
                .is_none_or(|prior| entry.access != prior.access || entry.kinds != prior.kinds)
        })
        .unzip();
    if parsed.is_empty() {
        return Err(malformed("widen: no change"));
    }
    let added = m.check_widen(now_ms, auth.namespaces(), &parsed)?;
    let wanted = added
        .into_iter()
        .flat_map(|ns| (1..=auth.latest_epoch(ns)).map(move |epoch| (ns.to_string(), epoch)))
        .collect();
    let shares = shares_for(&auth, keys, member, &m.request.agreement, &wanted, seed)?;
    prepare_signed(
        objects,
        now_ms,
        Kind::Widen {
            member: member.to_string(),
            records,
            shares,
        },
        now_ms,
        signers,
    )
}

/// Which of a revoked member's records the revocation keeps (§9.5).
#[derive(Clone, Debug)]
pub enum Keep {
    /// Every header the host holds: each namespace's maximal `/5` heads (every fork head, at
    /// most 16 per namespace) go in `heads`.
    /// More than 16 maximal heads in a namespace is refused: say what to keep with
    /// [`Keep::Explicit`].
    Everything,
    /// Exactly these `kept` digests and `heads`. Each head must name a held header of the
    /// member in that namespace.
    Explicit {
        /// Digests kept by name.
        kept: Vec<String>,
        /// Walk starting points.
        heads: Vec<KeptHead>,
    },
    /// Nothing is kept.
    Nothing,
}

/// A prepared `revoke` with the record-side fields it computed.
#[derive(Debug)]
pub struct PreparedRevoke {
    batch: PendingBatch,
    keys: EpochKeys,
    kept: Vec<String>,
    heads: Vec<KeptHead>,
    walk_incomplete: bool,
    owed: Vec<String>,
}
impl PreparedRevoke {
    /// True when the vault is retiring (§8.3) and the member could read a namespace: the entry
    /// carries empty `epochs` and a `rekey` of [`PreparedRevoke::owed_namespaces`] is owed as
    /// soon as the new vault is in place, or the removed member's key keeps reading new records.
    pub fn rekey_owed(&self) -> bool {
        !self.owed.is_empty()
    }
    /// The namespaces a `rekey` is owed for (empty unless [`PreparedRevoke::rekey_owed`]).
    pub fn owed_namespaces(&self) -> &[String] {
        &self.owed
    }
    /// The batch to sign.
    pub fn batch(&self) -> &PendingBatch {
        &self.batch
    }
    /// Take the batch (to `finish` it) and the new epoch keys.
    pub fn into_parts(self) -> (PendingBatch, EpochKeys) {
        (self.batch, self.keys)
    }
    /// The `kept` digests in the entry.
    pub fn kept(&self) -> &[String] {
        &self.kept
    }
    /// The `heads` in the entry.
    pub fn heads(&self) -> &[KeptHead] {
        &self.heads
    }
    /// True when a walk from a head meets a header this host does not hold: readers will hold
    /// the member's other records as `unavailable` until it is found (§9.5).
    pub fn walk_incomplete(&self) -> bool {
        self.walk_incomplete
    }
}

/// Most digests a `revoke` entry can list in `kept`: (1,048,576 − 16,384) / 67 = 15,405. Each
/// digest costs 67 bytes of canonical JSON (64 hex, quotes and a comma) and the entry body is
/// bounded at [`bounds::AUTHORITY_BODY`]; 16,384 bytes are left for the rest of the entry. That
/// margin is a choice: a revocation that also seals epochs to very many members can need more,
/// and the verifier's own bound on the finished entry still applies.
pub const MAX_KEPT_DIGESTS: usize = (bounds::AUTHORITY_BODY - 16_384) / DIGEST_BYTES;
/// One digest in a list: 64 hex, quotes and a comma.
const DIGEST_BYTES: usize = 67;
/// What a change of law may carry beside its header, statement and signatures.
pub(crate) const CARRIED_BYTES: usize = bounds::AUTHORITY_BODY - 32_768;

/// The `most` heads whose chains are longest, with how many records each chain has.
fn longest_chains(headers: &[HeaderInfo], tips: Vec<String>, most: usize) -> Vec<(usize, String)> {
    let by_digest: BTreeMap<&str, &HeaderInfo> =
        headers.iter().filter(|h| !h.live).map(|h| (h.digest.as_str(), h)).collect();
    let mut lengths: BTreeMap<&str, usize> = BTreeMap::new();
    for tip in &tips {
        let mut walked = Vec::new();
        let mut at = by_digest.get(tip.as_str()).copied();
        let mut length = 0;
        while let Some(h) = at {
            if let Some(known) = lengths.get(h.digest.as_str()) {
                length = *known;
                break;
            }
            walked.push(h.digest.as_str());
            at = h.previous.as_deref().and_then(|p| by_digest.get(p).copied());
        }
        for digest in walked.into_iter().rev() {
            length += 1;
            lengths.insert(digest, length);
        }
    }
    let mut chains: Vec<_> =
        tips.iter().map(|tip| (lengths.get(tip.as_str()).copied().unwrap_or(0), tip.clone())).collect();
    chains.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    chains.truncate(most);
    chains
}

/// A `kept` list that cannot fit in one entry is refused at prepare, naming the bound, instead
/// of building an entry the verifier will refuse.
fn check_kept_fits(n: usize) -> Result<()> {
    require(
        n <= MAX_KEPT_DIGESTS,
        &format!(
            "the revocation would list {n} kept records, and one entry holds at most {MAX_KEPT_DIGESTS} (its body is bounded at {} bytes): choose what to keep explicitly",
            bounds::AUTHORITY_BODY
        ),
    )
}

/// What a change of law that ends `member`'s membership keeps of what it wrote: everything
/// this device holds from it, as a keep-everything `revoke` names it (§9.5). The entry
/// carries it as `{"member", "kept", "heads"}`. No member can make its own end impossible by
/// what it writes. The row takes no more than `room` bytes of the entry: the longest chains are
/// named first, up to sixteen in a namespace, the records of the others are listed one by one, and
/// the latest that do not fit are left out. The second answer is how many were.
pub fn removed_member(
    objects: &Objects,
    held: &[HeldRecord],
    now_ms: i64,
    member: &str,
    room: usize,
) -> Result<(Value, usize)> {
    let auth = RecordAuthority::from_objects(objects, now_ms)?;
    auth.require_clean()?;
    let headers: Vec<_> = verified_headers(&auth, held)
        .into_iter()
        .filter(|h| h.author == member)
        .collect();
    let mut namespaces: BTreeSet<&str> = BTreeSet::new();
    for h in &headers {
        namespaces.insert(&h.namespace);
    }
    let mut chains = Vec::new();
    for ns in namespaces {
        let longest = longest_chains(&headers, chain_heads(&headers, member, ns), 16);
        chains.extend(longest.into_iter().map(|(length, digest)| (length, ns.to_string(), digest)));
    }
    chains.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| (&a.1, &a.2).cmp(&(&b.1, &b.2))));
    let named = |namespace: &str, digest: &str| json!({"namespace": namespace, "digest": digest});
    let empty = json!({"member": member, "kept": [], "heads": []}).to_string().len();
    let mut room = room.saturating_sub(empty);
    let mut heads = Vec::new();
    for (_, namespace, digest) in chains {
        let size = named(&namespace, &digest).to_string().len() + 1;
        if size <= room {
            room -= size;
            heads.push((namespace, digest));
        }
    }
    let most = room / DIGEST_BYTES;
    let (reached, _) = revocation_reach(&headers, member, &[], &heads, auth.state().is_v1());
    let mut listed: Vec<&HeaderInfo> =
        headers.iter().filter(|h| !reached.contains(&h.digest)).collect();
    listed.sort_by(|a, b| (a.clock, &a.digest).cmp(&(b.clock, &b.digest)));
    listed.dedup_by(|a, b| a.digest == b.digest);
    let left_out = listed.len().saturating_sub(most);
    listed.truncate(most);
    let mut kept: Vec<&str> = listed.iter().map(|h| h.digest.as_str()).collect();
    kept.sort_unstable();
    heads.sort();
    heads.dedup();
    let heads: Vec<Value> = heads
        .iter()
        .map(|(namespace, digest)| named(namespace, digest))
        .collect();
    Ok((json!({"member": member, "kept": kept, "heads": heads}), left_out))
}

/// `revoke` (§9.5): the member's readable namespaces get a new epoch sealed without it, and
/// `kept` and `heads` are computed from `held` under `keep`.
#[allow(clippy::too_many_arguments)]
pub fn prepare_revoke(
    objects: &Objects,
    held: &[HeldRecord],
    now_ms: i64,
    signers: &[String],
    issued_ms: i64,
    member: &str,
    keep: &Keep,
    seed: [u8; 32],
) -> Result<PreparedRevoke> {
    let auth = RecordAuthority::from_objects(objects, now_ms)?;
    auth.require_clean()?;
    let m = auth
        .member(member)
        .ok_or_else(|| malformed("the member does not exist"))?;
    let headers: Vec<_> = verified_headers(&auth, held)
        .into_iter()
        .filter(|h| h.author == member)
        .collect();
    let (kept, heads) = match keep {
        Keep::Nothing => (Vec::new(), Vec::new()),
        Keep::Everything => {
            let mut namespaces: BTreeSet<&str> = BTreeSet::new();
            for h in &headers {
                namespaces.insert(&h.namespace);
            }
            let mut heads = Vec::new();
            for ns in namespaces {
                let tips = chain_heads(&headers, member, ns);
                require(
                    tips.len() <= 16,
                    "more than 16 maximal heads in a namespace: choose what to keep explicitly",
                )?;
                heads.extend(tips.into_iter().map(|digest| KeptHead {
                    namespace: ns.to_string(),
                    digest,
                }));
            }
            // Retained live-stamped copies are outside the author chain (they are `previous:
            // null` by rule), so the walk from `heads` does not reach them: the entry names
            // them, or a keep-everything revocation would lose them (§9.5).
            let pairs0: Vec<(String, String)> = heads
                .iter()
                .map(|h| (h.namespace.clone(), h.digest.clone()))
                .collect();
            let (reached, _) = revocation_reach(&headers, member, &[], &pairs0, auth.state().is_v1());
            let mut kept: Vec<String> = headers
                .iter()
                .filter(|h| h.live && !reached.contains(&h.digest))
                .map(|h| h.digest.clone())
                .collect();
            kept.sort();
            kept.dedup();
            check_kept_fits(kept.len())?;
            (kept, heads)
        }
        Keep::Explicit { kept, heads } => {
            let mut kept = kept.clone();
            kept.sort();
            kept.dedup();
            require(
                kept.iter().all(|d| crate::v05::encoding::is_digest(d)),
                "kept entries must be digests",
            )?;
            let mut heads = heads.clone();
            heads.sort_by(|a, b| (&a.namespace, &a.digest).cmp(&(&b.namespace, &b.digest)));
            heads.dedup();
            let mut per: BTreeMap<&str, usize> = BTreeMap::new();
            for h in &heads {
                *per.entry(&h.namespace).or_default() += 1;
                require(
                    headers
                        .iter()
                        .any(|x| x.digest == h.digest && x.namespace == h.namespace),
                    "a head must name a held header of the member in its namespace",
                )?;
            }
            require(
                per.values().all(|n| *n <= 16),
                "more than 16 heads in a namespace",
            )?;
            check_kept_fits(kept.len())?;
            (kept, heads)
        }
    };
    let pairs: Vec<(String, String)> = heads
        .iter()
        .map(|h| (h.namespace.clone(), h.digest.clone()))
        .collect();
    let (_, walk_incomplete) = revocation_reach(&headers, member, &kept, &pairs, auth.state().is_v1());
    let readable: Vec<String> = m
        .terms
        .records()
        .unwrap_or_default()
        .iter()
        .map(|e| e.namespace.clone())
        .collect();
    // While the vault is retiring §8.3 allows empty `epochs`, and forbids introducing any.
    let (epochs, keys, owed) = if auth.vault_retiring() {
        (Vec::new(), EpochKeys::new(), readable.clone())
    } else {
        let (e, k) = build_epochs(&auth, &readable, issued_ms, Some(member), seed)?;
        (e, k, Vec::new())
    };
    let batch = prepare_signed(
        objects,
        now_ms,
        Kind::Revoke {
            member: member.to_string(),
            kept: kept.clone(),
            heads: heads.clone(),
            epochs,
        },
        issued_ms,
        signers,
    )?;
    Ok(PreparedRevoke {
        batch,
        keys,
        kept,
        heads,
        walk_incomplete,
        owed,
    })
}

// ---------------------------------------------------------------------------------------------
// The `/5` operation.

/// What to write (§11.2, §11.3).
#[derive(Clone, Debug)]
pub struct OperationSpec<'a> {
    /// The namespace.
    pub namespace: &'a str,
    /// The author's member ID: the signer.
    pub author: &'a str,
    /// `write` or `propose`.
    pub level: Level,
    /// The operation kind.
    pub kind: &'a str,
    /// The payload.
    pub payload: Value,
    /// An explicit clock: it must exceed the highest admitted clock in the namespace and be at
    /// most 1,024 above it. `None`: one past the highest admitted clock (§11.4).
    pub clock: Option<u64>,
}

/// A prepared `/5` header, to sign `raw` by the author's member key. Fields are private;
/// `finish` judges the exact bytes it returns.
#[derive(Debug)]
pub struct PreparedOperation {
    step: SigningStep,
    /// The exact author-chain predecessor in the prepared header.
    pub(crate) previous: Option<String>,
    auth: RecordAuthority,
    held: Vec<HeldRecord>,
    /// A fast write: the author's signing key, for the one signature check at finish.
    fast: Option<Vec<u8>>,
    key: EpochKey,
    body: Vec<u8>,
    path: String,
}
/// A finished operation: admitted, and authenticated under its epoch key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinishedOperation {
    /// Where it is stored.
    pub path: String,
    /// The envelope bytes.
    pub envelope: Vec<u8>,
    /// The header body digest (the next header's `previous`).
    pub digest: String,
}

fn level_name(level: Level) -> &'static str {
    match level {
        Level::Write => "write",
        Level::Propose => "propose",
    }
}

fn unsigned_envelope(body: &[u8]) -> Result<Vec<u8>> {
    canonical(&json!({"body": encode_base64(body), "signature": encode_base64(&[0u8; 64])}))
}

fn judged_ok(judgement: &Judgement, body_digest: &str) -> Result<()> {
    // The header is found by the digest of its body, never by path.
    let j = judgement
        .records
        .iter()
        .find(|j| j.digest.as_deref() == Some(body_digest))
        .ok_or_else(|| malformed("the header was not judged"))?;
    match j.outcome.failure() {
        Some(f) => Err(f),
        None if j.plaintext.is_some() => Ok(()),
        None => Err(malformed("the header did not authenticate")),
    }
}

/// Prepare a `/5` operation (§11.2): the header with its AAD, the nonce from `seed`, the
/// ciphertext, and the exact bytes the author's member key signs. `held` is every header the
/// host holds (the author chain, the highest admitted clock, the budget and the nonces are
/// read from it). Refused here, not at finish: a forked author chain (more than one maximal
/// head: the writer MUST stop, §11.2), a missing epoch key, a header the verifier would refuse.
pub fn prepare_operation(
    objects: &Objects,
    held: &[HeldRecord],
    keys: &EpochKeys,
    now_ms: i64,
    spec: &OperationSpec<'_>,
    seed: [u8; 32],
) -> Result<PreparedOperation> {
    let auth = RecordAuthority::from_objects(objects, now_ms)?;
    auth.require_clean()?;
    let account = auth.account().clone();
    let member = auth
        .member(spec.author)
        .ok_or(Failure::Refused(Reason::NotGranted))?;
    let needed = match spec.level {
        Level::Write => Access::Write,
        Level::Propose => Access::Propose,
    };
    if member.revoked_seq.is_none()
        && !(auth.state().member_granted_at(spec.author, false, now_ms)
            && auth
                .state()
                .law_allows_records_at(spec.author, spec.namespace, needed, now_ms))
    {
        return Err(Failure::Refused(Reason::NotGranted));
    }
    let signing = member.request.signing.clone();
    require(
        crate::v05::terms::valid_namespace(spec.namespace),
        "invalid namespace",
    )?;
    let authority = auth.authority_seq();
    let epoch = auth
        .epoch_at(spec.namespace, authority)
        .ok_or_else(|| malformed("the namespace has no epoch yet"))?;
    let key = keys
        .get(&account, spec.namespace, epoch)
        .ok_or_else(|| Failure::Unavailable("the epoch key is not held".into()))?
        .clone();
    // What the host holds: the clock, the chain, the nonces.
    let before = judge_core(&auth, keys, held, None);
    let highest = before
        .records
        .iter()
        .filter(|j| j.reserved && j.namespace.as_deref() == Some(spec.namespace))
        .map(|j| j.clock)
        .max()
        .unwrap_or(0);
    let clock = match spec.clock {
        None => highest
            .checked_add(1)
            .ok_or_else(|| malformed("clock overflow"))?,
        Some(c) => {
            require(
                c > highest,
                "an explicit clock must exceed the highest admitted",
            )?;
            require(
                c - highest <= 1_024,
                "an explicit clock more than 1,024 above the highest admitted is refused (clockJump)",
            )?;
            c
        }
    };
    require(
        (1..=bounds::MAX_INTEGER).contains(&clock),
        "clock out of range",
    )?;
    let headers = verified_headers(&auth, held);
    let tips = chain_heads(&headers, spec.author, spec.namespace);
    if tips.len() > 1 {
        return Err(Failure::Refused(Reason::Fork));
    }
    let previous = tips.into_iter().next();
    let nonce = Entropy::new(seed).take::<12>().map_err(entropy_error)?;
    require(
        !headers
            .iter()
            .any(|h| h.namespace == spec.namespace && h.epoch == epoch && h.nonce == nonce),
        "that nonce is already used under this epoch key: pass a fresh seed",
    )?;
    // Not before the entry it cites, though this clock may be behind who made that.
    let now_ms = if auth.state().is_v1() { now_ms.max(auth.state().last_issued_ms()) } else { now_ms };
    let created = format_date(now_ms);
    let v1 = auth.state().is_v1();
    let mut plain = json!({
        "id": "", "kind": spec.kind, "v": 1, "clock": clock,
        "authority": authority, "created": created, "payload": spec.payload,
    });
    let id = operation_id(v1, spec.namespace, spec.author, epoch, &nonce, &plain)?;
    plain["id"] = json!(id);
    let plain_bytes = plaintext_bytes(v1, &plain)?;
    // The AAD is the verifier's own: build the header without its ciphertext.
    let level = spec.level;
    let sketch = crate::v05::records::OperationHeader {
        body: Vec::new(),
        account: account.clone(),
        namespace: spec.namespace.to_string(),
        author: spec.author.to_string(),
        epoch,
        id: id.clone(),
        clock,
        authority,
        created: (created.clone(), now_ms),
        level,
        previous: previous.clone(),
        nonce: nonce.to_vec(),
        ciphertext: Vec::new(),
        live: None,
        unknown: Default::default(),
    };
    let aad = sketch.aad()?;
    let ciphertext = seal_operation(&key, &nonce, &plain_bytes, &aad)?;
    let body = canonical(&json!({
        "protocol": "colophon/operation/5",
        "account": account.as_str(),
        "namespace": spec.namespace,
        "author": spec.author,
        "epoch": epoch,
        "id": id,
        "clock": clock,
        "authority": authority,
        "created": created,
        "level": level_name(level),
        "previous": previous,
        "nonce": encode_base64(&nonce),
        "ciphertext": encode_base64(&ciphertext),
    }))?;
    require(
        body.len() <= bounds::OPERATION_HEADER_BODY,
        "operation header exceeds its bound",
    )?;
    let path = crate::v05::records::operation_path(spec.author, spec.namespace, clock, &id);
    // Judge the unsigned header exactly as finish will judge the signed one.
    let mut with = held.to_vec();
    with.push(HeldRecord {
        path: path.clone(),
        bytes: unsigned_envelope(&body)?,
    });
    let mut only = EpochKeys::new();
    only.insert(key.clone())?;
    judged_ok(
        &judge_core(&auth, &only, &with, Some(with.len() - 1)),
        &crate::v05::encoding::digest(&body),
    )?;
    let step = SigningStep::for_call(
        path.clone(),
        body.clone(),
        spec.author.to_string(),
        signing,
        None,
    );
    Ok(PreparedOperation {
        step,
        previous,
        auth,
        held: held.to_vec(),
        fast: None,
        key,
        body,
        path,
    })
}

/// What a fast write reads of the account's judgement.
pub struct WriteBasis<'a> {
    /// The highest clock among records that reserved a slot in the namespace.
    pub highest: u64,
    /// The author's maximal chain heads in the namespace.
    pub tips: &'a [String],
    /// Distinct `(author, id)` pairs the author has reserved.
    pub reserved: u64,
    /// Whether a nonce is already used under `(namespace, epoch)`.
    pub nonce_used: &'a dyn Fn(&str, u64, &[u8]) -> bool,
}

/// [`prepare_operation`] over a verified account's own state: the clock, the chain tip, the
/// budget and the nonces come from the account's judgement index, and no held record is passed
/// over or re-judged. The header is checked against the same admission rules (§11.5) from the
/// verified state; the one signature is checked at finish.
pub fn prepare_operation_fast(
    auth: &RecordAuthority,
    keys: &EpochKeys,
    now_ms: i64,
    spec: &OperationSpec<'_>,
    seed: [u8; 32],
    basis: &WriteBasis<'_>,
) -> Result<PreparedOperation> {
    prepare_operation_fast_claimed(auth, keys, now_ms, None, spec, seed, basis)
}

/// [`prepare_operation_fast`] with an optional claimed `created` (§11.2, §11.3): the signer's
/// date for the operation, for an app that writes old data (an imported note keeps its
/// original date). `created` is display metadata: fold order is `(clock, author, id)` and never
/// `created` (§11.4). Everything else is judged at the real time `now_ms`: a claimed date later
/// than `now_ms` is refused, and so is a write by a member whose grant has expired by `now_ms`,
/// even when the claimed date is before the expiry (§11.5 step 2 compares the signed `created`,
/// so the writer keeps the real-time check here).
pub(crate) fn prepare_operation_fast_claimed(
    auth: &RecordAuthority,
    keys: &EpochKeys,
    now_ms: i64,
    claimed_ms: Option<i64>,
    spec: &OperationSpec<'_>,
    seed: [u8; 32],
    basis: &WriteBasis<'_>,
) -> Result<PreparedOperation> {
    let auth = auth.clone();
    auth.require_clean()?;
    let account = auth.account().clone();
    let member = auth
        .member(spec.author)
        .ok_or(Failure::Refused(Reason::NotGranted))?;
    // Not before the entry it cites, though this clock may be behind who made that.
    let now_ms = if auth.state().is_v1() { now_ms.max(auth.state().last_issued_ms()) } else { now_ms };
    let created_ms = match claimed_ms {
        None => now_ms,
        Some(ms) => {
            require(ms <= now_ms, "a claimed date later than now is refused")?;
            // Years 0001-9999 (§2.2): checked before formatting, so no arithmetic sees an
            // extreme value.
            require(
                (-62_135_596_800_000..253_402_300_800_000).contains(&ms),
                "a claimed date must be a date in the years 0001-9999",
            )?;
            require(
                crate::v05::encoding::parse_date(&format_date(ms)) == Some(ms),
                "a claimed date must be a date in the years 0001-9999",
            )?;
            if member.expires_ms.is_some_and(|e| now_ms > e) {
                return Err(Failure::Refused(Reason::Expired));
            }
            require(
                !auth.state().is_older_than_cited(auth.authority_seq(), ms),
                "a claimed date is not before the library's last change: a record is not older than the entry it cites",
            )?;
            ms
        }
    };
    let needed = match spec.level {
        Level::Write => Access::Write,
        Level::Propose => Access::Propose,
    };
    if member.revoked_seq.is_none()
        && !(auth.state().member_granted_at(spec.author, false, now_ms)
            && auth
                .state()
                .law_allows_records_at(spec.author, spec.namespace, needed, now_ms))
    {
        return Err(Failure::Refused(Reason::NotGranted));
    }
    let signing = member.request.signing.clone();
    let member_signing = signing.clone();
    require(
        crate::v05::terms::valid_namespace(spec.namespace),
        "invalid namespace",
    )?;
    let authority = auth.authority_seq();
    let epoch = auth
        .epoch_at(spec.namespace, authority)
        .ok_or_else(|| malformed("the namespace has no epoch yet"))?;
    let key = keys
        .get(&account, spec.namespace, epoch)
        .ok_or_else(|| Failure::Unavailable("the epoch key is not held".into()))?
        .clone();
    let highest = basis.highest;
    let clock = match spec.clock {
        None => highest
            .checked_add(1)
            .ok_or_else(|| malformed("clock overflow"))?,
        Some(c) => {
            require(
                c > highest,
                "an explicit clock must exceed the highest admitted",
            )?;
            require(
                c - highest <= 1_024,
                "an explicit clock more than 1,024 above the highest admitted is refused (clockJump)",
            )?;
            c
        }
    };
    require(
        (1..=bounds::MAX_INTEGER).contains(&clock),
        "clock out of range",
    )?;
    if basis.tips.len() > 1 {
        return Err(Failure::Refused(Reason::Fork));
    }
    let previous = basis.tips.first().cloned();
    let nonce = Entropy::new(seed).take::<12>().map_err(entropy_error)?;
    require(
        !(basis.nonce_used)(spec.namespace, epoch, &nonce),
        "that nonce is already used under this epoch key: pass a fresh seed",
    )?;
    let created = format_date(created_ms);
    let v1 = auth.state().is_v1();
    let mut plain = json!({
        "id": "", "kind": spec.kind, "v": 1, "clock": clock,
        "authority": authority, "created": created, "payload": spec.payload,
    });
    let id = operation_id(v1, spec.namespace, spec.author, epoch, &nonce, &plain)?;
    plain["id"] = json!(id);
    let plain_bytes = plaintext_bytes(v1, &plain)?;
    // The AAD is the verifier's own: build the header without its ciphertext.
    let level = spec.level;
    let sketch = crate::v05::records::OperationHeader {
        body: Vec::new(),
        account: account.clone(),
        namespace: spec.namespace.to_string(),
        author: spec.author.to_string(),
        epoch,
        id: id.clone(),
        clock,
        authority,
        created: (created.clone(), created_ms),
        level,
        previous: previous.clone(),
        nonce: nonce.to_vec(),
        ciphertext: Vec::new(),
        live: None,
        unknown: Default::default(),
    };
    let aad = sketch.aad()?;
    let ciphertext = seal_operation(&key, &nonce, &plain_bytes, &aad)?;
    let body = canonical(&json!({
        "protocol": "colophon/operation/5",
        "account": account.as_str(),
        "namespace": spec.namespace,
        "author": spec.author,
        "epoch": epoch,
        "id": id,
        "clock": clock,
        "authority": authority,
        "created": created,
        "level": level_name(level),
        "previous": previous,
        "nonce": encode_base64(&nonce),
        "ciphertext": encode_base64(&ciphertext),
    }))?;
    require(
        body.len() <= bounds::OPERATION_HEADER_BODY,
        "operation header exceeds its bound",
    )?;
    let path = crate::v05::records::operation_path(spec.author, spec.namespace, clock, &id);
    // Judge the header against the verified state the way the walk does at its place (§11.5
    // steps 1–8 and the checks after opening), without touching the held records: what finish
    // will refuse is refused here. A signature is checked at finish.
    let entry = member
        .terms
        .records()
        .and_then(|r| r.iter().find(|e| e.namespace == spec.namespace));
    let author_view = AuthorView {
        access: if authority >= member.granted_seq {
            entry.map(|e| e.access)
        } else {
            None
        },
        expires_ms: member.expires_ms,
        revoked_seq: member.revoked_seq,
        kept: Kept::NotKept,
        writes_left: member
            .terms
            .writes()
            .map(|b| b.saturating_sub(basis.reserved)),
        provisional: member.provisional.is_some(),
    };
    let ns_view = NamespaceView {
        authority_seq: auth.authority_seq(),
        fork_seq: auth.fork_seq(),
        epoch_at_cited: auth.epoch_at(spec.namespace, authority).unwrap_or(0),
        highest_clock: highest,
    };
    let sketch = OperationHeader {
        ciphertext: ciphertext.clone(),
        ..sketch
    };
    match admit(&sketch, &author_view, &ns_view) {
        Admission::Admitted => {}
        Admission::Refused(r) => return Err(Failure::Refused(r)),
        Admission::Held(w) => return Err(Failure::Unavailable(format!("held: {w}"))),
        Admission::NewerFormat => {
            return Err(Failure::NewerFormat("something this version does not know".into()))
        }
    }
    match entry.map(|e| admit_opened(&plain, e, &member.terms)) {
        Some(Admission::Admitted) => {}
        Some(Admission::Refused(r)) => return Err(Failure::Refused(r)),
        Some(_) | None => return Err(Failure::Refused(Reason::NotGranted)),
    }
    let step = SigningStep::for_call(
        path.clone(),
        body.clone(),
        spec.author.to_string(),
        signing,
        None,
    );
    Ok(PreparedOperation {
        step,
        previous,
        auth,
        held: Vec::new(),
        fast: Some(member_signing),
        key,
        body,
        path,
    })
}

fn seal_operation(key: &EpochKey, nonce: &[u8; 12], plain: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    aes_gcm::Aes256Gcm::new_from_slice(key.expose())
        .map_err(|_| malformed("epoch key"))?
        .encrypt(
            aes_gcm::Nonce::from_slice(nonce),
            Payload { msg: plain, aad },
        )
        .map_err(|_| malformed("encryption failed"))
}

impl PreparedOperation {
    pub(crate) fn chain(&self) -> (String, String) {
        (
            self.step.signer().to_owned(),
            self.key.namespace().to_owned(),
        )
    }

    /// The signing step: the header body, the author as signer.
    pub fn step(&self) -> &SigningStep {
        &self.step
    }
    /// Where the finished header is stored.
    pub fn path(&self) -> &str {
        &self.path
    }
    /// Assemble the envelope from the host's signature, judge it as a reader would (parse,
    /// signature under the author's key, binding, path, admission, opening) and return it
    /// only when it is admitted and authenticates under the epoch key.
    pub fn finish(self, signature: SignatureResult) -> Result<FinishedOperation> {
        if signature.assertion.is_some() {
            return Err(malformed("an operation header is signed raw"));
        }
        require(
            signature.signature.len() == 64,
            "a raw signature is 64 bytes",
        )?;
        let envelope = canonical(
            &json!({"body": encode_base64(&self.body), "signature": encode_base64(&signature.signature)}),
        )?;
        if let Some(signing) = &self.fast {
            // A fast write was judged against the verified state at prepare; what remains is
            // the signature, over the exact bytes returned.
            let raw = crate::v05::signature::RawEnvelope::parse(
                &envelope,
                bounds::OPERATION_HEADER_BODY,
                false,
            )?;
            OperationHeader::verify(&raw, signing)?;
            let digest = crate::v05::encoding::digest(&self.body);
            return Ok(FinishedOperation {
                path: self.path,
                envelope,
                digest,
            });
        }
        let mut with = self.held.clone();
        with.push(HeldRecord {
            path: self.path.clone(),
            bytes: envelope.clone(),
        });
        let mut only = EpochKeys::new();
        only.insert(self.key.clone())?;
        let judgement = judge_core(&self.auth, &only, &with, None);
        judged_ok(&judgement, &crate::v05::encoding::digest(&self.body))?;
        let digest = crate::v05::encoding::digest(&self.body);
        Ok(FinishedOperation {
            path: self.path,
            envelope,
            digest,
        })
    }
}

/// `colophon.accept` / `colophon.decline` (§11.6): a `write` record in the proposals'
/// namespace naming 1–64 proposals. Prepare refuses what the fold would not count: a proposal
/// the host does not hold (admitted and authenticated), a kind the author may not `write`,
/// and a clock that does not exceed every named proposal's.
#[allow(clippy::too_many_arguments)]
pub fn prepare_resolution(
    objects: &Objects,
    held: &[HeldRecord],
    keys: &EpochKeys,
    now_ms: i64,
    author: &str,
    namespace: &str,
    accept: bool,
    proposals: &[String],
    clock: Option<u64>,
    seed: [u8; 32],
) -> Result<PreparedOperation> {
    require(
        (1..=64).contains(&proposals.len()),
        "a resolution names 1 to 64 proposals",
    )?;
    let ids: BTreeSet<&String> = proposals.iter().collect();
    require(ids.len() == proposals.len(), "proposals must be distinct")?;
    let auth = RecordAuthority::from_objects(objects, now_ms)?;
    auth.require_clean()?;
    let judgement = judge_core(&auth, keys, held, None);
    let member = auth
        .member(author)
        .ok_or(Failure::Refused(Reason::NotGranted))?;
    let mut highest_named = 0;
    for id in proposals {
        let p = judgement
            .proposals
            .iter()
            .find(|p| p.namespace == namespace && &p.id == id)
            .ok_or_else(|| Failure::Unavailable("a named proposal is not held".into()))?;
        let may = member.terms.records().is_some_and(|rs| {
            rs.iter().any(|e| {
                e.namespace == namespace
                    && e.access >= Access::Write
                    && e.kinds
                        .as_ref()
                        .is_none_or(|k| p.records().iter().all(|(kind, _)| k.iter().any(|x| x == kind)))
            })
        });
        require_ok(may, Failure::Refused(Reason::NotGranted))?;
        let seq = auth.authority_seq();
        require_ok(
            (!accept && p.proposer == author)
                || may_settle(&auth, p, author, accept, seq, auth.state().member_is_controller_at(author, seq)),
            Failure::Rule("writers: this member may not answer a proposal for what others write".into()),
        )?;
        highest_named = highest_named.max(p.clock);
    }
    if let Some(c) = clock {
        require(
            c > highest_named,
            "the resolution's clock must exceed every named proposal's",
        )?;
    }
    prepare_operation(
        objects,
        held,
        keys,
        now_ms,
        &OperationSpec {
            namespace,
            author,
            level: Level::Write,
            kind: if accept {
                "colophon.accept"
            } else {
                "colophon.decline"
            },
            payload: json!({"proposals": proposals}),
            clock,
        },
        seed,
    )
}

fn require_ok(ok: bool, failure: Failure) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(failure)
    }
}
