//! Who still follows the library, and who a change would leave behind.
//!
//! A library's history grows by entries every key and member has to read. A build that meets an
//! entry it doesn't know stops there, and nobody else hears of it. Three things close that gap:
//!
//! - **What a build reads.** [`READS`] is one number for this build. [`needs`] is the number an
//!   entry asks of its reader. Whoever adds an entry older builds can't read raises both, here.
//! - **Who follows.** A signed call already names how far its signer has read (`asOf`). A home
//!   that keeps readers notes that place per key and app, with what the app says of itself in the
//!   [`HEADER`] of its requests, and lists it to the library's keys and devices (`GET /readers`).
//!   It is a home's word about what an app said of itself in a header nobody signed. Either may
//!   be wrong or lie, so it is shown to people and used to ask them, and never decides who has
//!   access: a change that only takes access away is not held up by it.
//! - **Who a change would leave behind.** [`left_behind`] names every current member that could
//!   read the library until now and couldn't read this entry. The engine refuses to finish such
//!   an action until the host says a person chose it (`PendingAction::leave_behind`).
use super::account::{Account, Identity, MemberInfo};
use super::history::{law, parse_entry, CombinedLibrary};
use crate::v05::encoding::{bounds, decode_base64};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// What this build reads. 0 is 0.7.0, and what every build that doesn't say counts as: it reads the
/// history of a library made before 1.0 and its law. 1 is the development builds after it, which
/// say nothing either but show by the entries they followed that they read the fields law entries
/// gained since. 2 reads the 1.0 marker, and 3 its endings and its changes several accounts make. 4 reads kinds
/// with the rules `basis`, `basisFree`, `once` and `maker` or in a later language, laws that ask a
/// rule, and links that name no home. 5 shows suggestions of several records ([`GROUPS`]). 6 reads the
/// settlement of a fork: test builds that said 5 were made before that operation. 7 reads an address with a
/// port ([`PORTS`]). 8 shows the listening queue of saved articles ([`QUEUES`]). 9 judges
/// entries and records of a 1.0 library by rules that changed under entries that look the same: a new vault takes as many
/// signers as the law asks, a keyring has up to 256 ways into the vault, and how far ahead a record's clock may be is measured
/// from the signed records before it. 10 lets a key that may only let members in end those it let in.
pub const READS: u32 = 10;
/// What the 1.0 format asks of every reader of a 1.0 library, whatever is in it (`reads` in
/// `conformance/1.0/format.json`). Until that format is frozen it is raised with [`READS`] when a
/// rule changes under entries that look the same. Once it is frozen it stays, while [`READS`] goes on.
pub const V1_ASKS: u32 = 10;
const _: () = assert!(READS >= V1_ASKS, "a build reads the format it writes");
/// What a reader has to say to read an entry that names an https address with a port. An earlier build refuses such an
/// address, stops at the entry, and mostly doesn't say so.
const PORTS: u32 = 7;
/// What a reader has to say to show what an accepted suggestion of several records
/// (`colophon.suggest`) wrote. An earlier build follows the library past it and shows its records
/// as if nobody had accepted anything, so no entry asks for this: the answer that accepts the
/// first one in a section does (`Engine::left_behind`), of whoever reads that section.
pub const GROUPS: u32 = 5;
/// What a reader says that shows the listening queue of saved articles (`setQueue`). An earlier build keeps the record and
/// follows the library past it, but shows no queue and counts the section as holding something it doesn't know. No person is
/// asked to leave it behind: the queue is written only where every app is known to read it (`Engine::every_app_reads`).
/// From this level on a reader counts neither an agent's or a server's record of a kind it may only suggest nor its yes to
/// one ([`crate::domain::DomainModule::suggested_only`]); an earlier one counts both. All of them store the same records.
pub const QUEUES: u32 = 8;
/// Why a record of a kind some app on the library may not know was not written: the reason of a refused start, and the
/// start of the detail of a refused finish.
pub const NOT_READ_BY_ALL: &str = "notReadByAll: some app or device on this library is too old for this change, or hasn't \
said that it can read it. Open and update each of them, then try again";
/// The same where the library has no home, so that nobody can say which other apps there are.
pub const NO_HOME_TO_SAY: &str = "noHomeToSay: this library has no home, so nothing can tell whether another app here is too old \
for this change. Give the library a home, then try again";
/// The same where a home hasn't said who follows the library, or not for a day.
pub const NO_LIST: &str = "noListYet: the library's home hasn't said today which apps follow the library. Sync, and if that \
doesn't help, update the home, then try again";
/// Why it isn't known that every app on the library reads a record ([`super::engine::Engine::why_not_every_app_reads`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unread {
    /// An app is too old, hasn't called, or could be there unseen.
    TooOld,
    /// A home hasn't said who follows the library, or not for a day.
    NoList,
    /// The library has no home to say so.
    NoHome,
}
impl Unread {
    /// `code: words`.
    pub fn why(self) -> &'static str {
        match self {
            Self::TooOld => NOT_READ_BY_ALL,
            Self::NoList => NO_LIST,
            Self::NoHome => NO_HOME_TO_SAY,
        }
    }
}
/// Why an agent's or a server's record of a kind it may only suggest is refused as a fact.
pub const ONLY_SUGGESTED: &str = "an agent or a server can only suggest this: somebody who keeps the library says yes to it";
/// Why a first record of such a kind is not taken as a suggestion.
pub const NOT_SUGGESTED_FIRST: &str = "the first one is the person's own to make, in an app that can tell whether every other \
app here reads it. After that one can be suggested";
/// What a reader of the packed storage format says at least: every build that says anything reads it.
pub const PACKS: u32 = 2;
/// The request header a build says this in: `<reads>; <app>/<version>`, or `<reads>` alone. A home
/// that keeps readers answers with its own `<reads>` under the same name, and only then is it sent.
pub const HEADER: &str = "Colophon-Reads";
/// The most readers a home lists, and an engine takes.
pub const MAX_READERS: usize = 512;
/// The most apps listed under one key, so that no member can push the others off the list.
const MAX_APPS: usize = 16;
/// The longest a reader may keep calling from the same earlier place before it counts as stuck.
pub const STUCK_MS: i64 = 3_600_000;
/// A reader that never named itself is taken for an earlier version of a named one with the same
/// key once it has been silent this much longer.
const REPLACED_MS: i64 = 7 * 86_400_000;
/// How long a version counts as in use after its last call.
pub const IN_USE_MS: i64 = 30 * 86_400_000;
/// How long after a library was made its homes may be let in and begin to keep readers, and still have met every app on it.
const FOUNDING_MS: i64 = 3_600_000;
/// How old a home's list may be for a host to write a storage format by it ([`devices_read`]).
pub const LIST_FRESH_MS: i64 = 86_400_000;
/// How far ahead of this device's clock a call may be dated and still count: clocks differ a little.
/// What a list dates later than this says nothing of when: it neither holds up nor lets through.
const AHEAD_MS: i64 = 300_000;

/// What an entry of the history asks of its reader: the least [`READS`] that follows it.
/// `body` is the entry's body. What this build doesn't know itself asks for more than it reads;
/// what it folds never does (`history::state` asserts that in debug builds).
///
/// This is what is known to be needed, entry by entry. A 1.0 library as a whole asks for
/// [`V1_ASKS`] ([`library_needs`]), and only an entry that uses something newer asks for more, here. So the
/// receipts that every entry of a 1.0 library may carry (`recorded`, and `receipt` of an `enact`)
/// ask for nothing of their own: no change could spare anyone them.
pub fn needs(body: &Value) -> u32 {
    // Looked for only where it could still raise the answer.
    let known = known_needs(body);
    if known < PORTS && names_a_port(body) { PORTS } else { known }
}

/// What the entry asks by its kind, its operation and its fields.
fn known_needs(body: &Value) -> u32 {
    /// What a law entry may carry that 0.7.0 refuses, and what the builds before 1.0 refuse.
    const SINCE_0_7: [&str; 5] = ["accounts", "members", "access", "removed", "retained"];
    const SINCE_1_0: [&str; 3] = ["links", "founded", "proofs"];
    let carries = |fields: &[&str]| fields.iter().any(|f| body.get(f).is_some());
    // A kind that 3 refuses, and the entry with it. The least any entry asks that brings one.
    if declares_since_4(body) {
        return 4;
    }
    let marker = body["protocol"].as_str().unwrap_or_default();
    match body["kind"].as_str().unwrap_or_default() {
        "law" => match body["operation"].as_str().unwrap_or_default() {
            "admit" => 2,
            // Several accounts together, or an ending no change of law made.
            "end" | "leave" => 3,
            "act" if body["statement"].get("parts").is_some() => 3,
            "settle" => 6,
            "amend" | "propose" | "proposeRecovery" | "cancel" | "act" | "enact" => {
                // A passkey's or security key's vote; 0.7.0 reads only a raw key's.
                let passkey_vote = || {
                    let votes = body["evidence"].as_object();
                    votes.is_some_and(|v| v.values().any(Value::is_object))
                };
                // A library links its own member without a home's address.
                let links_without_home = || {
                    let proofs = body["links"].as_array();
                    proofs.is_some_and(|p| p.iter().any(|proof| signed_home(proof).as_deref() == Some("")))
                };
                // More for a member already in was wider record access and nothing else before 1.0.
                let later_end = || {
                    let given = body["access"].as_array();
                    given.is_some_and(|items| {
                        items.iter().any(|i| i.get("expires").is_some() || i.get("records").is_none())
                    })
                };
                if carries(&["rules"]) || links_without_home() {
                    4
                } else if carries(&SINCE_1_0) || body["law"].get("proveNewKeys").is_some() || later_end() {
                    2
                } else {
                    u32::from(carries(&SINCE_0_7) || passkey_vote())
                }
            }
            _ => READS + 1,
        },
        "genesis" | "grant" | "renew" | "widen" | "revoke" | "endSessions" | "rekey"
        | "member.link" | "kind.update" | "namespace.add" | "namespace.add.v2" | "keyring"
        | "vault" | "activate" | "vetoed" | "final" | "suspend" | CombinedLibrary::KIND => {
            2 * u32::from(marker == law::PROTOCOL)
        }
        _ => READS + 1,
    }
}

/// Whether an entry (`namespace.add`, `kind.update`) brings a kind that reads differently since 4:
/// one with a rule that is new there, or in a language that is not the first.
fn declares_since_4(body: &Value) -> bool {
    let newer = |kind: &Value| {
        let rules = &kind["rules"];
        kind.get("language").is_some()
            || ["basis", "basisFree", "once"].iter().any(|r| rules.get(r).is_some())
            || rules["writers"].as_object().is_some_and(|fields| {
                fields.values().filter_map(Value::as_array).flatten().any(|w| w == "maker")
            })
    };
    let added = body["namespaces"].as_array().into_iter().flatten();
    newer(&body["document"]) || added.filter_map(|n| n["kinds"].as_array()).flatten().any(newer)
}

/// Whether an https address with a port stands anywhere in `body`, also inside what it carries signed: a member's
/// request and terms, a key's description, a link, a transition. Those are JSON in base64, one in the other, so every
/// text is looked at and opened where it can be. A name that only looks like such an address counts too: asking a
/// reader for too much is said to a person, asking for too little leaves it behind without a word. What stands outside
/// the body names none: a passkey signs only on a page without a port (`descriptor::is_web_origin`), in every build.
fn names_a_port(body: &Value) -> bool {
    /// `https://host:8443/path`, up to the colon after the host.
    fn ported(text: &str) -> bool {
        text.strip_prefix("https://").and_then(|rest| rest.split('/').next()).is_some_and(|host| host.contains(':'))
    }
    /// The JSON object or list that `text` holds, as it is or in base64, where `{` begins with `e` and `[` with `W`.
    fn opened(text: &str) -> Option<Value> {
        if text.starts_with(['{', '[']) {
            return serde_json::from_str(text).ok();
        }
        if !text.starts_with(['e', 'W']) {
            return None;
        }
        serde_json::from_slice(&decode_base64(text, bounds::AUTHORITY_BODY).ok()?).ok()
    }
    /// Notes what `value`'s texts hold in `more`; true at the first address with a port.
    fn look(value: &Value, more: &mut Vec<Value>) -> bool {
        match value {
            Value::String(text) => {
                more.extend(opened(text));
                ported(text)
            }
            Value::Array(items) => items.iter().any(|v| look(v, more)),
            Value::Object(fields) => fields.iter().any(|(name, v)| ported(name) || look(v, more)),
            _ => false,
        }
    }
    let mut more = Vec::new();
    if look(body, &mut more) {
        return true;
    }
    while let Some(held) = more.pop() {
        if look(&held, &mut more) {
            return true;
        }
    }
    false
}

/// The home a member's link names; empty when it names none.
fn signed_home(proof: &Value) -> Option<String> {
    let body = decode_base64(proof["body"].as_str()?, 1 << 16).ok()?;
    let body: Value = serde_json::from_slice(&body).ok()?;
    body["home"].as_str().map(str::to_owned)
}

/// What the library asks of a reader who meets it for the first time: a home about to keep it, or
/// a device about to be let in. A 1.0 library asks for [`V1_ASKS`], or more once it holds an entry
/// that does.
pub fn library_needs(account: &Account) -> u32 {
    let format = if account.record_authority().state().is_v1() { V1_ASKS } else { 0 };
    Asked::of(account).through(account.head().0).max(format)
}

/// Whether a home reads an entry that asks for `need`: it says so in its [`HEADER`] (`says`), or it
/// already keeps the first `held` entries of this library, one of which asks as much.
pub(crate) fn home_reads(account: &Account, says: u32, held: u64, need: u32) -> bool {
    says >= need || Asked::of(account).through(held) >= need
}

/// One line of a home's list: the last place one app under one key said it had read to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Row {
    /// `member:<ID>` or `controller:<ID>`.
    pub signer: String,
    /// The app's name; empty when it didn't say.
    #[serde(default)]
    pub app: String,
    /// The app's version; empty when it didn't say.
    #[serde(default)]
    pub version: String,
    /// What it reads; 0 when it didn't say.
    #[serde(default)]
    pub reads: u32,
    /// The entry it had read to.
    pub seq: u64,
    /// Its last call.
    pub at: i64,
    /// Since when it has called from `seq` while the home held more; absent when it was up to date.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behind_since: Option<i64>,
}

/// A home's answer to `GET /readers`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listed {
    /// Since when the home keeps readers of this library.
    pub since: i64,
    /// Its rows.
    pub readers: Vec<Row>,
}

/// A name as [`HEADER`] carries it, and so as a home's list gives it back.
pub(crate) fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || " .-_()+".contains(*c))
        .take(40)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// The value of [`HEADER`] for an app: letters, digits, spaces and `.-_()+` of its name and
/// version, each at most 40 characters.
pub fn header_value(app: &str, version: &str) -> String {
    let (app, version) = (clean(app), clean(version));
    if app.is_empty() {
        READS.to_string()
    } else {
        format!("{READS}; {app}/{version}")
    }
}

/// A [`HEADER`]'s value read back: `(reads, app, version)`. Anything unreadable says nothing.
pub fn parse_header(value: &str) -> (u32, String, String) {
    let mut parts = value.splitn(2, ';');
    let Some(reads) = parts
        .next()
        .and_then(|n| n.trim().parse::<u32>().ok())
        .filter(|_| value.len() <= 128)
    else {
        return (0, String::new(), String::new());
    };
    let (app, version) = parts
        .next()
        .and_then(|who| who.trim().split_once('/'))
        .unwrap_or_default();
    let plain = |s: &str| {
        if s.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
            s.to_owned()
        } else {
            String::new()
        }
    };
    (reads, plain(app), plain(version))
}

/// The rows after a call: `row` as its signer now stands (`at` the call, `behind_since` unset),
/// `head` what the home holds. A home keeps what this returns.
pub fn note(rows: &mut Vec<Row>, mut row: Row, head: u64) {
    let same = |r: &Row| r.signer == row.signer && r.app == row.app;
    let earlier = rows.iter().position(same).map(|i| rows.remove(i));
    if let Some(e) = &earlier {
        // Calls of one pass can arrive out of order: a place read stays read.
        if e.version == row.version && e.reads == row.reads {
            row.seq = row.seq.max(e.seq);
        }
        row.at = row.at.max(e.at);
    }
    row.behind_since = (row.seq < head).then(|| {
        earlier
            .filter(|e| e.seq == row.seq)
            .and_then(|e| e.behind_since)
            .unwrap_or(row.at)
    });
    let signer = row.signer.clone();
    rows.push(row);
    let mut drop_oldest = |most: usize, of: &dyn Fn(&Row) -> bool| {
        let among: Vec<usize> = (0..rows.len()).filter(|&i| of(&rows[i])).collect();
        if among.len() > most {
            if let Some(i) = among.into_iter().min_by_key(|&i| rows[i].at) {
                rows.remove(i);
            }
        }
    };
    drop_oldest(MAX_APPS, &|r| r.signer == signer);
    drop_oldest(MAX_READERS, &|_| true);
}

/// What a change asks of whoever reads the library, and what kind of change it is.
#[derive(Clone, Debug, Default)]
pub(crate) struct Asks {
    /// The least [`READS`] that follows it ([`needs`]).
    pub need: u32,
    /// It only takes: someone's access or a key ends, or new keys are made after that, and nobody
    /// is given anything. Whoever can't read it doesn't hold it up.
    pub takes: bool,
    /// The members and homes it ends: they are not left behind, they are put out.
    pub ends: BTreeSet<String>,
    /// Nobody asked for it just now ([`Account::begin_upkeep`]).
    pub unasked: bool,
}

/// How a reader stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Follows {
    /// It has read everything.
    Current,
    /// It hasn't called since the library changed: nothing wrong is known.
    Away,
    /// It keeps calling and gets no further.
    Stuck,
    /// What came after its place asks for a newer version than it has.
    NeedsUpdate,
}

/// One app under one key, as the owner is shown it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reader {
    /// The member or key ID.
    pub id: String,
    /// A key of the library rather than a member.
    pub key: bool,
    /// Its name in the library.
    pub label: String,
    /// The app's name; empty when it didn't say.
    pub app: String,
    /// The app's version; empty when it didn't say.
    pub version: String,
    /// Its last call.
    pub last_ms: i64,
    /// How many changes of the library it hasn't read.
    pub behind: u64,
    /// When it last stood at the library's newest change, as far as is known: the time of the
    /// first change it hasn't read, when it is behind.
    pub since_ms: Option<i64>,
    /// How it stands.
    pub follows: Follows,
}

/// A member a change would leave behind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeftBehind {
    /// The member or key ID.
    pub id: String,
    /// Its name in the library.
    pub label: String,
    /// The app's name; empty when it didn't say.
    pub app: String,
    /// The app's version; empty when it didn't say.
    pub version: String,
    /// Its last call; none when no home has noted one.
    pub last_ms: Option<i64>,
    /// It goes on following the library, and only doesn't show what the change wrote ([`GROUPS`]).
    pub follows: bool,
    /// It is a home of the library, not a member. Named only for a change that only takes: any
    /// other is refused until the home is updated.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub home: bool,
    /// When it was let in, for one no home has noted.
    #[serde(skip)]
    joined_ms: Option<i64>,
}

impl LeftBehind {
    /// A home that can't read a change that only takes.
    pub(crate) fn home(id: String, label: String) -> Self {
        Self {
            id,
            label,
            app: String::new(),
            version: String::new(),
            last_ms: None,
            follows: false,
            home: true,
            joined_ms: None,
        }
    }
}

/// What each entry of the verified history asks, and when it was issued, in order.
struct Asked(Vec<(u32, Option<i64>)>);
impl Asked {
    fn of(account: &Account) -> Self {
        let held: BTreeMap<_, _> = account
            .objects()
            .entries
            .iter()
            .filter_map(|b| parse_entry(b).ok())
            .map(|e| (e.env.digest.clone(), (needs(&e.env.value), Some(e.issued))))
            .collect();
        Self(
            account
                .branch_digests()
                .iter()
                .map(|d| held.get(d).copied().unwrap_or((0, None)))
                .collect(),
        )
    }
    /// The most any of the first `seq` entries asks: whoever read them reads at least this.
    fn through(&self, seq: u64) -> u32 {
        self.0
            .iter()
            .take(usize::try_from(seq).unwrap_or(usize::MAX))
            .map(|(n, _)| *n)
            .max()
            .unwrap_or(0)
    }
    fn after(&self, seq: u64) -> u32 {
        self.0
            .iter()
            .skip(usize::try_from(seq).unwrap_or(usize::MAX))
            .map(|(n, _)| *n)
            .max()
            .unwrap_or(0)
    }
    fn issued(&self, seq: u64) -> Option<i64> {
        let i = usize::try_from(seq.checked_sub(1)?).ok()?;
        self.0.get(i).and_then(|(_, ms)| *ms)
    }
}

/// When a row's last call was, as far as this device can tell: none for one dated ahead of its clock.
pub(crate) fn noted_at(r: &Row, now: i64) -> Option<i64> {
    (r.at <= now.saturating_add(AHEAD_MS)).then_some(r.at.min(now))
}

/// The rows of one signer that still stand for something in use: a row that never named itself is
/// dropped once a named one with the same key called well after it.
fn standing<'a>(rows: &'a [Row], signer: &str, now: i64) -> Vec<&'a Row> {
    let mine: Vec<&Row> = rows.iter().filter(|r| r.signer == signer).collect();
    let named = mine
        .iter()
        .filter(|r| !r.app.is_empty())
        .filter_map(|r| noted_at(r, now))
        .max();
    mine.into_iter()
        .filter(|r| {
            !r.app.is_empty() || named.is_none_or(|at| at.saturating_sub(r.at) < REPLACED_MS)
        })
        .collect()
}

/// The current members, homes left out.
fn current(account: &Account) -> Vec<MemberInfo> {
    let now = account.now_ms();
    account
        .members()
        .into_iter()
        .filter(|m| {
            m.member.revoked_at.is_none()
                && !m.home
                && !m.provisional
                && m.expires_ms.is_none_or(|e| now <= e)
        })
        .collect()
}

/// Whether a call `at` is from after its member was let in, at `joined`. No history lets one key in
/// twice, so an earlier one is a home's mistake, or its clock's. When it was let in isn't known, no call
/// counts. Two clocks are compared here, the home's and that of the device that let it in: where the
/// home's is behind, a member stays unlisted until a call that much later.
fn since_joined(joined: Option<i64>, at: i64) -> bool {
    joined.is_some_and(|joined| at >= joined)
}

/// Whether a member let in after `since_ms` has no row since then ([`since_joined`]).
pub(crate) fn unlisted_since(account: &Account, rows: &[Row], since_ms: i64) -> bool {
    let mut others = current(account);
    others.retain(|m| m.member.id != account.identity().id());
    if others.is_empty() {
        return false;
    }
    let asked = Asked::of(account);
    let listed = |id: &str, joined: Option<i64>| {
        rows.iter().any(|r| r.signer.strip_prefix("member:") == Some(id) && since_joined(joined, r.at))
    };
    let joined = |m: &MemberInfo| asked.issued(m.member.since);
    others.iter().any(|m| {
        let joined = joined(m);
        joined.unwrap_or(i64::MAX) > since_ms && !listed(&m.member.id, joined)
    })
}

/// The keys that call for themselves (never a passkey), by ID with their label.
fn keys(account: &Account) -> Vec<(String, String)> {
    account
        .controllers()
        .into_iter()
        .map(|c| (c.id, c.label))
        .collect()
}

/// Everyone in the library a home has noted, newest call first.
pub fn readers(account: &Account, rows: &[Row]) -> Vec<Reader> {
    let asked = Asked::of(account);
    let head = account.head().0;
    let members = current(account).into_iter().map(|m| {
        (
            format!("member:{}", m.member.id),
            m.member.id,
            m.member.label,
            false,
        )
    });
    let keys = keys(account)
        .into_iter()
        .map(|(id, label)| (format!("controller:{id}"), id, label, true));
    let mut out = Vec::new();
    for (signer, id, label, key) in members.chain(keys) {
        for r in standing(rows, &signer, account.now_ms()) {
            let seq = r.seq.min(head);
            let follows = if seq == head {
                Follows::Current
            } else if asked.after(seq) > r.reads.max(asked.through(seq)) {
                Follows::NeedsUpdate
            } else if r
                .behind_since
                .is_some_and(|s| r.at.saturating_sub(s) >= STUCK_MS)
            {
                Follows::Stuck
            } else {
                Follows::Away
            };
            out.push(Reader {
                id: id.clone(),
                key,
                label: label.clone(),
                app: r.app.clone(),
                version: r.version.clone(),
                last_ms: r.at,
                behind: head - seq,
                since_ms: asked.issued(seq + 1),
                follows,
            });
        }
    }
    out.sort_by(|a, b| b.last_ms.cmp(&a.last_ms).then_with(|| a.id.cmp(&b.id)));
    out
}

/// Who reads the library now and couldn't read an entry that asks for `need`. `me` is this app's
/// own name: another app under this device's key counts, this one doesn't. Nobody is named twice for
/// what already left them behind.
pub fn left_behind(account: &Account, rows: &[Row], me: &str, need: u32) -> Vec<LeftBehind> {
    if need == 0 {
        return Vec::new();
    }
    let asked = Asked::of(account);
    let head = account.head().0;
    let whole = asked.through(head);
    if need <= whole {
        return Vec::new();
    }
    let own = account.identity().id().to_owned();
    let now = account.now_ms();
    let mut out = Vec::new();
    let mut judge = |signer: String, id: String, label: String, joined: Option<u64>| {
        let rows = standing(rows, &signer, now);
        if rows.is_empty() {
            // Never noted: it read the library as it was when it was let in, and no more is known.
            if let Some(joined) = joined.filter(|_| id != own) {
                if need > asked.through(joined) {
                    out.push(LeftBehind {
                        id,
                        label,
                        app: String::new(),
                        version: String::new(),
                        last_ms: None,
                        follows: false,
                        home: false,
                        joined_ms: asked.issued(joined),
                    });
                }
            }
            return;
        }
        for r in rows {
            let at = noted_at(r, now);
            let reads = r.reads.max(asked.through(r.seq.min(head)));
            if (id == own && r.app == me) || reads >= need || reads < whole {
                continue;
            }
            out.push(LeftBehind {
                id: id.clone(),
                label: label.clone(),
                app: r.app.clone(),
                version: r.version.clone(),
                last_ms: at,
                follows: false,
                home: false,
                // A key has no such time: long ago.
                joined_ms: joined.map_or(Some(0), |seq| asked.issued(seq)).filter(|_| at.is_none()),
            });
        }
    };
    for m in current(account) {
        let id = m.member.id;
        judge(
            format!("member:{id}"),
            id,
            m.member.label,
            Some(m.member.since),
        );
    }
    for (id, label) in keys(account) {
        judge(format!("controller:{id}"), id, label, None);
    }
    out
}

/// The time to measure silence at: the newest call the homes noted, never later than `now`. A
/// device whose clock is ahead, or that was away itself and still has an old list, would
/// otherwise take everybody for silent.
fn noted_until(listed: &Listed, now: i64) -> i64 {
    listed.readers.iter().filter_map(|r| noted_at(r, now)).max().unwrap_or(now)
}

/// Whether somebody `left` names was here within [`IN_USE_MS`], or may have been: what no person
/// chose is refused for them only. A device silent for longer is still named to a person, but
/// can't hold up for ever what an app writes by itself.
pub fn any_in_use(left: &[LeftBehind], listed: Option<&Listed>, now: i64) -> bool {
    let Some(listed) = listed else {
        return !left.is_empty();
    };
    let until = noted_until(listed, now);
    let recent = |at: i64| until.saturating_sub(at) < IN_USE_MS;
    left.iter().any(|l| match l.last_ms {
        Some(at) => recent(at),
        None => recent(listed.since) || l.joined_ms.is_none_or(recent),
    })
}

/// Whether every version in use by the library's members and keys says it reads at least `level`:
/// false while a home has kept readers for less than [`IN_USE_MS`], since one it hasn't met may be
/// there, and while a current member, device or agent, hasn't called since it was let in. That compares
/// the home's clock with the one of the device that let the member in ([`since_joined`]). `listed` is a list no
/// older than [`LIST_FRESH_MS`]: a member let in since may be missing here too.
pub fn devices_read(account: &Account, listed: &Listed, level: u32) -> bool {
    all_read(account, listed, level, |_| false, false)
}

/// [`devices_read`], where a member that `known` answers for need not have called. What it said still counts. A home that has
/// been the library's and kept readers since it was made has met every app of one that nobody but `known` is a member of. The
/// history says when it was let in, not the home.
pub(crate) fn apps_read(account: &Account, listed: &Listed, level: u32, known: impl Fn(&MemberInfo) -> bool) -> bool {
    let asked = Asked::of(account);
    let state = account.record_authority().state();
    // The home let in last: before that it met nobody of this library, whatever it says. One the history doesn't know, or
    // no home at all, has met nobody.
    let let_in: Option<Vec<i64>> =
        account.homes().iter().map(|h| asked.issued(state.latest_member(&h.id)?.granted_seq)).collect();
    let Some(met) = let_in.and_then(|at| at.into_iter().max()) else { return false };
    // It begins to keep them when it first opens this library, by its own clock. That may run behind, so an earlier time is
    // no fault: it counts from when the home was let in.
    let since_founded = only(account, &known) && asked.issued(1).is_some_and(|founded| {
        let soon = founded.saturating_add(FOUNDING_MS);
        listed.since <= soon && met <= soon
    });
    let listed = Listed { since: listed.since.max(met), ..listed.clone() };
    all_read(account, &listed, level, known, since_founded)
}

/// `complete`: the list has everyone there ever was, however short it was kept.
fn all_read(account: &Account, listed: &Listed, level: u32, known: impl Fn(&MemberInfo) -> bool, complete: bool) -> bool {
    let now = account.now_ms();
    let until = noted_until(listed, now);
    if !complete && until.saturating_sub(listed.since) < IN_USE_MS {
        return false;
    }
    let calls: Vec<(&Row, i64)> =
        listed.readers.iter().filter_map(|r| Some((r, noted_at(r, now)?))).collect();
    let asked = Asked::of(account);
    let members = current(account).into_iter().map(|m| {
        let joined = (!known(&m)).then(|| asked.issued(m.member.since));
        (format!("member:{}", m.member.id), joined)
    });
    // A device that founded a library may call with its key, and no key has to.
    let keys = keys(account).into_iter().map(|(id, _)| (format!("controller:{id}"), None));
    members.chain(keys).all(|(signer, joined)| {
        let mut mine = calls.iter().filter(|(r, _)| r.signer == signer);
        joined.is_none_or(|joined| mine.clone().any(|(_, at)| since_joined(joined, *at)))
            && mine.all(|(r, at)| until.saturating_sub(*at) >= IN_USE_MS || r.reads >= level)
    })
}

/// Whether nobody but `known` is a member of the library.
pub(crate) fn only(account: &Account, known: impl Fn(&MemberInfo) -> bool) -> bool {
    current(account).iter().all(known)
}

/// Whether `me` may read a home's list ([`super::inbox::may_answer_requests`]: the library's keys
/// and devices).
pub(crate) fn may_list(account: &Account) -> bool {
    let signer = match account.identity() {
        Identity::Member(id) => format!("member:{id}"),
        Identity::Controller(id) => format!("controller:{id}"),
    };
    super::inbox::may_answer_requests(
        account.record_authority().state(),
        &signer,
        account.now_ms(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(app: &str, seq: u64, at: i64) -> Row {
        Row {
            signer: "member:a".into(),
            app: app.into(),
            version: String::new(),
            reads: 0,
            seq,
            at,
            behind_since: None,
        }
    }

    #[test]
    fn a_header_reads_back_and_junk_says_nothing() {
        assert_eq!(
            parse_header(&header_value("Taupe", "1.3.0 (76)")),
            (READS, "Taupe".into(), "1.3.0 (76)".into())
        );
        assert_eq!(
            parse_header(&header_value("", "1")),
            (READS, "".into(), "".into())
        );
        assert_eq!(header_value("a/b;c\n", "1"), format!("{READS}; abc/1"));
        for junk in ["", "x", "-1", "; a/b", "99999999999"] {
            assert_eq!(parse_header(junk).0, 0, "{junk}");
        }
    }

    #[test]
    fn no_call_counts_for_a_member_let_in_at_an_unknown_time() {
        let asked = Asked(vec![(0, Some(5)), (0, None)]);
        assert_eq!((asked.issued(1), asked.issued(2), asked.issued(3)), (Some(5), None, None));
        assert!(since_joined(asked.issued(1), 5) && !since_joined(asked.issued(1), 4));
        assert!(!since_joined(asked.issued(2), i64::MAX));
    }

    #[test]
    fn a_reader_is_behind_only_while_it_stays_at_one_place() {
        let mut rows = Vec::new();
        note(&mut rows, row("", 5, 10), 5);
        assert_eq!(rows[0].behind_since, None);
        note(&mut rows, row("", 5, 20), 6);
        note(&mut rows, row("", 5, 90), 7);
        assert_eq!((rows[0].behind_since, rows[0].at), (Some(20), 90));
        note(&mut rows, row("", 6, 95), 7);
        assert_eq!(rows[0].behind_since, Some(95));
        note(&mut rows, row("", 7, 99), 7);
        assert_eq!((rows.len(), rows[0].behind_since), (1, None));
    }

    #[test]
    fn a_row_without_a_name_gives_way_to_the_named_one_after_a_week() {
        let old = row("", 1, 0);
        let near = [old.clone(), row("Taupe", 1, REPLACED_MS - 1)];
        let far = [old, row("Taupe", 1, REPLACED_MS)];
        assert_eq!(standing(&near, "member:a", REPLACED_MS).len(), 2);
        assert_eq!(standing(&far, "member:a", REPLACED_MS).len(), 1);
    }

    #[test]
    fn entries_ask_for_what_reads_them() {
        let old = "colophon/authority/5";
        assert_eq!(needs(&json!({"protocol": old, "kind": "grant"})), 0);
        assert_eq!(
            needs(&json!({"protocol": law::PROTOCOL, "kind": "law", "operation": "act"})),
            0
        );
        assert_eq!(
            needs(&json!({"protocol": law::PROTOCOL, "kind": "law", "operation": "admit"})),
            2
        );
        assert_eq!(
            needs(
                &json!({"protocol": law::PROTOCOL, "kind": "law", "operation": "amend", "proofs": []})
            ),
            2
        );
        assert_eq!(
            needs(&json!({"protocol": law::PROTOCOL, "kind": "genesis"})),
            2
        );
        assert_eq!(needs(&json!({"protocol": old, "kind": "library.combined"})), 0);
        for since in [
            json!({"operation": "end"}),
            json!({"operation": "leave"}),
            json!({"operation": "act", "statement": {"parts": []}}),
        ] {
            let mut body = since.clone();
            (body["protocol"], body["kind"]) = (json!(law::PROTOCOL), json!("law"));
            assert_eq!(needs(&body), 3, "{since}");
        }
        assert_eq!(needs(&json!({"protocol": law::PROTOCOL, "kind": "law", "operation": "settle"})), 6);
        // The receipts every entry of a 1.0 library may carry ask for nothing of their own.
        for carried in [
            json!({"kind": "law", "operation": "enact", "receipt": ""}),
            json!({"kind": "law", "operation": "amend", "recorded": ""}),
        ] {
            let mut body = carried.clone();
            body["protocol"] = json!(law::PROTOCOL);
            assert_eq!(needs(&body), 0, "{carried}");
        }
        for later in [
            json!({"protocol": old, "kind": "later"}),
            json!({"protocol": law::PROTOCOL, "kind": "law", "operation": "later"}),
            json!({"protocol": "later", "kind": 1}),
        ] {
            assert_eq!(needs(&later), READS + 1, "{later}");
        }
    }

    /// Each place an address can stand in an entry, plain or signed inside it: with a port it asks for 7, without one
    /// what it asked before.
    #[test]
    fn an_address_with_a_port_asks_for_7_wherever_it_stands() {
        let sealed = |v: &Value| crate::v05::encoding::encode_base64(v.to_string().as_bytes());
        let signed = |body: &Value| sealed(&json!({"body": sealed(body), "signature": "AAAA"}));
        let places = |address: &str| {
            let key = json!({"key": {"signing": "BA=="}, "audiences": [address], "roles": ["control"]});
            let terms = json!({"services": [{"audience": address, "purposes": ["task.read"]}]});
            let home = signed(&json!({"label": "Kept", "service": {"endpoints": [address]}}));
            let member = json!({"request": home, "terms": {"records": []}, "shares": []});
            let transition = sealed(&json!({"body": sealed(&json!({"kind": "grant", "request": home})), "signatures": []}));
            [
                ("a home's request in members", json!({"kind": "law", "operation": "amend", "members": [member]}), 1),
                ("terms in members", json!({"kind": "law", "operation": "amend", "members": [{"request": "AAAA", "terms": terms}]}), 1),
                ("a home's request in a grant", json!({"kind": "grant", "request": home, "terms": {}}), 2),
                ("terms in a grant", json!({"kind": "grant", "request": "AAAA", "terms": terms}), 2),
                ("a transition carried", json!({"kind": "law", "operation": "act", "statement": {"change": transition}}), 0),
                ("a key of genesis", json!({"kind": "genesis", "keyring": {"controllers": [key]}}), 2),
                ("a key of a keyring", json!({"kind": "keyring", "keyring": {"controllers": [key]}}), 2),
                ("a new key", json!({"kind": "law", "operation": "amend", "keys": [key]}), 0),
                ("a new key, signed", json!({"kind": "law", "operation": "amend", "proofs": [signed(&key)]}), 2),
                ("a member's link", json!({"kind": "law", "operation": "amend", "links": [{"body": sealed(&json!({"home": address})), "signature": "AAAA"}]}), 2),
                ("a link of its own", json!({"kind": "member.link", "home": address}), 2),
                ("a combined library", json!({"kind": "library.combined", "address": address}), 2),
            ]
        };
        let asked = |mut body: Value| {
            body["protocol"] = json!(law::PROTOCOL);
            needs(&body)
        };
        for (place, body, _) in places("https://home.example:8443/kept") {
            assert_eq!(asked(body), 7, "{place}");
        }
        for plain in ["https://home.example/kept", "https://home.example", "https://home.example/a:1", "urn:home:8443"] {
            for (place, body, before) in places(plain) {
                assert_eq!(asked(body), before, "{place}: {plain}");
            }
        }
        // Held as the text of an object or a list, in base64 or as it is, and as a field's name.
        let address = "https://home.example:8443";
        let [object, list] = [json!({"a": address}), json!([address])];
        for held in [json!(object.to_string()), json!(list.to_string()), json!(sealed(&list)), json!([sealed(&json!([sealed(&object)]))]), json!({address: 1})] {
            assert_eq!(asked(json!({"kind": "vault", "held": held})), 7, "{held}");
        }
        // Text that only begins as such a one does.
        for held in ["e", "eyJ", "every", "WyJ", "{", "[1", "https://"] {
            assert_eq!(asked(json!({"kind": "vault", "held": held})), 2, "{held}");
        }
        // What this build doesn't know at all still asks for more than it reads.
        assert_eq!(asked(json!({"kind": "later", "home": "https://home.example:8443"})), READS + 1);
    }

    #[test]
    fn a_kind_with_a_rule_since_4_asks_for_it_wherever_it_is_brought() {
        let kind = |more: Value| {
            let mut kind = json!({"name": "request", "version": 1, "merge": "fields", "maxBytes": 400,
                "required": [], "fields": {"text": {"type": "string"}, "seen": {"type": "id"}},
                "rules": {"writers": {"text": ["controllers"]}}});
            for (k, v) in more.as_object().into_iter().flatten() {
                kind[k] = v.clone();
            }
            kind
        };
        let asked = |kind: &Value| {
            let plain = json!({"name": "a", "kinds": [{"name": "plain", "version": 1}]});
            let brought = [
                json!({"kind": "kind.update", "namespace": "work", "document": kind}),
                json!({"kind": "namespace.add", "namespaces": [plain.clone(), {"name": "b", "kinds": [kind]}]}),
                json!({"kind": "namespace.add.v2", "namespaces": [plain, {"name": "b", "kinds": [kind]}]}),
            ];
            brought.map(|mut entry| {
                entry["protocol"] = json!(law::PROTOCOL);
                needs(&entry)
            })
        };
        assert_eq!(asked(&kind(json!({}))), [2, 2, 2]);
        for newer in [
            json!({"rules": {"basis": "seen"}}),
            json!({"rules": {"basisFree": ["text"]}}),
            json!({"rules": {"once": ["text"]}}),
            json!({"rules": {"writers": {"seen": ["any"], "text": ["controllers", "maker"]}}}),
            json!({"language": 2}),
        ] {
            assert_eq!(asked(&kind(newer.clone())), [4, 4, 4], "{newer}");
        }
        // A field may have such a name, and a type without kinds asks nothing.
        assert_eq!(asked(&kind(json!({"fields": {"basis": {"type": "id"}, "once": {"type": "id"}}}))), [2, 2, 2]);
        assert_eq!(needs(&json!({"kind": "namespace.add", "namespaces": [{"name": "a"}]})), 0);
    }

    #[test]
    fn a_law_entry_0_7_0_refuses_asks_for_more() {
        let law = |more: Value| {
            let mut body = json!({"protocol": law::PROTOCOL, "kind": "law", "operation": "amend",
                "law": {"use": "x"}, "evidence": {"key": "c2ln"}});
            for (k, v) in more.as_object().into_iter().flatten() {
                body[k] = v.clone();
            }
            needs(&body)
        };
        assert_eq!(law(json!({})), 0);
        for field in ["accounts", "members", "access", "removed", "retained"] {
            assert_eq!(law(json!({field: []})), 1, "{field}");
        }
        for field in ["links", "founded", "proofs"] {
            assert_eq!(law(json!({field: [], "access": []})), 2, "{field}");
        }
        assert_eq!(law(json!({"law": {"use": "x", "proveNewKeys": false}})), 2);
        assert_eq!(law(json!({"evidence": {"key": {"signature": "c2ln"}}})), 1);
        assert_eq!(law(json!({"rules": []})), 4);
        let link = |home: &str| {
            let body = crate::v05::encoding::encode_base64(json!({"home": home}).to_string().as_bytes());
            json!({"links": [{"body": body}]})
        };
        assert_eq!(law(link("https://home.example/a")), 2);
        assert_eq!(law(link("")), 4);
        // Wider access is as old as `access`; a later end, alone or beside it, is not.
        let wider = json!({"member": "a", "records": [], "shares": []});
        let longer = json!({"member": "a", "expires": "2027-01-01T00:00:00.000Z", "shares": []});
        let both = json!({"member": "a", "expires": "2027-01-01T00:00:00.000Z", "records": [], "shares": []});
        assert_eq!(law(json!({"access": [wider]})), 1);
        assert_eq!(law(json!({"access": [wider, longer]})), 2);
        assert_eq!(law(json!({"access": [both]})), 2);
    }

    #[test]
    fn one_key_cannot_push_the_others_off_the_list() {
        let mut rows = Vec::new();
        let other = Row { signer: "member:b".into(), ..row("Taupe", 1, 0) };
        note(&mut rows, other.clone(), 1);
        for i in 0..2 * MAX_READERS as i64 {
            note(&mut rows, row(&format!("app{i}"), 1, i + 1), 1);
        }
        assert_eq!((rows.len(), &rows[0]), (MAX_APPS + 1, &other));
        for i in 0..2 * MAX_READERS as i64 {
            let signer = format!("member:{i}");
            note(&mut rows, Row { signer, ..row("", 1, 5_000 + i) }, 1);
        }
        assert_eq!(rows.len(), MAX_READERS);
    }

    #[test]
    fn only_who_was_here_lately_holds_up_what_nobody_chose() {
        let left = |last_ms, joined_ms| {
            [LeftBehind {
                id: "a".into(),
                label: String::new(),
                app: String::new(),
                version: String::new(),
                last_ms,
                follows: false,
                home: false,
                joined_ms,
            }]
        };
        let day = 86_400_000;
        let listed = |since: i64| Listed { since, readers: vec![row("Taupe", 1, 100 * day)] };
        let old = listed(0);
        let held = |l: &[LeftBehind], listed: &Listed| any_in_use(l, Some(listed), 100 * day);
        assert!(held(&left(Some(71 * day), None), &old));
        assert!(!held(&left(Some(70 * day), None), &old));
        // Never noted: only once the home would have, and only when it was let in long ago.
        assert!(!held(&left(None, Some(10 * day)), &old));
        assert!(held(&left(None, Some(90 * day)), &old));
        assert!(held(&left(None, Some(10 * day)), &listed(90 * day)));
        // No home has said, or this device's clock is a year ahead.
        assert!(any_in_use(&left(None, Some(0)), None, 100 * day));
        assert!(any_in_use(&left(Some(99 * day), None), Some(&old), 465 * day));
        assert!(!any_in_use(&[], None, 0));
    }
}
