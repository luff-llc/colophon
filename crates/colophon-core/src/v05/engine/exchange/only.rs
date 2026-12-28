//! A pass that sends the home only the records it is given.
//!
//! An ordinary pass hands a home everything it lacks. After [`Engine::exchange_only`] the passes with that home read as
//! they always do, and send the listed records and nothing else: no library change, no waiting approval, no file, no live
//! value and no other record. [`Engine::exchange_only_sent`] says of each what became of it. That lasts until
//! [`Engine::exchange_everything`], is never saved, and changes nothing that is stored, signed or asked of a home.
//!
//! **All or none.** Should one of the listed records not be able to go, none goes, and it says why. A home that refuses
//! one keeps those after it in the same section here too.
//!
//! **No gaps.** A record names the one its author wrote before it in the section, and a removal keeps what it reaches over
//! those names (§9.5). With a later one at a home and an earlier one not, a removal made meanwhile is incomplete, and stays
//! open for the earlier one: that would count once it came, though nobody but its author had seen it. So a record doesn't
//! go while an earlier one of this device's waits, unless that one is listed too. Nor does it go while a record by someone
//! else waits that its clock is measured from, for it would have no effect without that.
use super::*;

/// The most records one list may name.
pub const MAX_ONLY: usize = 1_000;
/// The most of a home's own words that are passed on.
const MAX_WHY: usize = 300;

/// What became of a listed record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendState {
    /// No pass got as far as deciding, or another listed record kept it here.
    Waiting,
    /// It can't go as things stand; [`RecordSend::code`] says why.
    NotSent,
    /// It was sent and no answer came: the home may have it. Sending it again does no harm.
    NoAnswer,
    /// The home took it.
    Sent,
    /// The home keeps it, and the library's rules give it no effect.
    SentWithoutEffect,
    /// The home had it already.
    AlreadyThere,
    /// The home didn't take it.
    Refused,
}
impl SendState {
    /// Its name for a host.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::NotSent => "notSent",
            Self::NoAnswer => "noAnswer",
            Self::Sent => "sent",
            Self::SentWithoutEffect => "sentWithoutEffect",
            Self::AlreadyThere => "alreadyThere",
            Self::Refused => "refused",
        }
    }
    /// Whether the home said what it does with the record. It isn't sent again under the same list.
    fn answered(self) -> bool {
        matches!(self, Self::Sent | Self::SentWithoutEffect | Self::AlreadyThere | Self::Refused)
    }
}

/// One listed record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordSend {
    /// Its operation ID.
    pub id: String,
    /// What became of it.
    pub state: SendState,
    /// For `NotSent`: `earlier` (records of this device in the section that wait, in `needs`), `clock` (records by others
    /// that only this device has, in `needs`), `libraryChange` (it stands on a change of the library that the home
    /// lacks), `cameSecond` (it waits for the person's answer to such a change), `file` (the home may lack its file),
    /// `notAllowed`, `noEffect` (the library's rules give it none here), `conflict` (the home has other bytes in its place), `homeFull`
    /// (the home takes no more of this writer's today) or `unreadable`. For `Refused` and
    /// `SentWithoutEffect` the home's code, or its HTTP status.
    pub code: Option<String>,
    /// The home's own words, not checked.
    pub why: Option<String>,
    /// The operation IDs of the records it can't go without.
    pub needs: Vec<String>,
    /// The operation IDs of records it names that wait here and aren't listed: others may see no effect until those come.
    pub names: Vec<String>,
    /// When the home said to ask again.
    pub retry_after_s: Option<i64>,
}

/// The list of one home.
#[derive(Debug)]
pub(super) struct Only {
    /// By path.
    records: BTreeMap<String, RecordSend>,
}
impl Only {
    fn set(&mut self, path: &str, state: SendState, code: Option<String>) {
        if let Some(r) = self.records.get_mut(path) {
            (r.state, r.code) = (state, code);
        }
    }
}

/// Why a record doesn't go: the code, and what it needs.
type Stays = (&'static str, Vec<String>);
/// The operation IDs that a record (by path) or a section can't go without.
type Needs = BTreeMap<String, Vec<String>>;

/// Whether `payload` holds one of `ids` as a text anywhere; those it holds go to `out`.
fn named_in(payload: &Value, ids: &BTreeSet<String>, out: &mut BTreeSet<String>) {
    match payload {
        Value::String(s) if ids.contains(s) => {
            out.insert(s.clone());
        }
        Value::Array(all) => all.iter().for_each(|v| named_in(v, ids, out)),
        Value::Object(all) => all.values().for_each(|v| named_in(v, ids, out)),
        _ => {}
    }
}

/// The parts of files that `payload` lists, at any depth.
fn parts_in(payload: &Value, out: &mut BTreeSet<String>) {
    match payload {
        Value::String(s) if matches!(paths::classify(s), Some(paths::Kind::Blob(_))) => {
            out.insert(s.clone());
        }
        Value::Array(all) => all.iter().for_each(|v| parts_in(v, out)),
        Value::Object(all) => all.values().for_each(|v| parts_in(v, out)),
        _ => {}
    }
}

impl<S: RecordSource> Engine<S> {
    /// From here on send `home` only these records, by operation ID, until [`Engine::exchange_everything`]. Each is a
    /// record that this device wrote and holds, in a section it has open. Refused while a pass with the home is under way.
    pub fn exchange_only(&mut self, home: &str, ids: &[String]) -> Result<()> {
        self.check_ready()?;
        let Identity::Member(me) = self.account.identity().clone() else {
            return Err(malformed("only a member sends records of its own"));
        };
        require(!ids.is_empty() && ids.len() <= MAX_ONLY, "a list of 1 to 1,000 records")?;
        require(self.exchange_homes().iter().any(|h| h.id == home), "not a home of this account")?;
        let mut mine: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for path in self.local_paths(false) {
            if let Some((_, (_, author, id))) = clock_key(&path) {
                if author == me {
                    mine.entry(id).or_default().push(path);
                }
            }
        }
        let mut records = BTreeMap::new();
        for id in ids {
            let [path] = mine.get(id).map_or(&[][..], Vec::as_slice) else {
                return Err(malformed("a listed record is not one that this device wrote and holds"));
            };
            let r = RecordSend {
                id: id.clone(), state: SendState::Waiting, code: None, why: None, needs: Vec::new(), names: Vec::new(), retry_after_s: None,
            };
            require(records.insert(path.clone(), r).is_none(), "a record is listed twice")?;
        }
        let h = self.home_mut(home);
        require(
            h.phase == Phase::Head && h.queue.is_empty() && h.inflight.is_none() && h.awaiting.is_none(),
            "a pass with this home is under way",
        )?;
        h.only = Some(Only { records });
        Ok(())
    }

    /// The passes with `home` send everything again, one that is under way included. Taking the list off never fails for
    /// want of a better moment: a list left behind would keep everything else here without a word.
    pub fn exchange_everything(&mut self, home: &str) -> Result<()> {
        self.check_ready()?;
        if let Some(h) = self.exchange.homes.get_mut(home) {
            h.only = None;
        }
        Ok(())
    }

    /// What became of each record of the list that `home` has now, in the order of their paths. Empty without a list.
    pub fn exchange_only_sent(&self, home: &str) -> Vec<RecordSend> {
        let only = self.exchange.homes.get(home).and_then(|h| h.only.as_ref());
        only.map(|o| o.records.values().cloned().collect()).unwrap_or_default()
    }

    pub(super) fn sends_only(&self, home: &str) -> bool {
        self.exchange.homes.get(home).is_some_and(|h| h.only.is_some())
    }

    /// Whether a request may be made while `home` has a list: every read, and the upload of a listed record.
    pub(super) fn may_queue(&self, home: &str, tag: &Tag) -> bool {
        let Some(only) = self.exchange.homes.get(home).and_then(|h| h.only.as_ref()) else {
            return true;
        };
        match tag {
            Tag::PutRecord { path, .. } => only.records.contains_key(path),
            Tag::PushAuthority { .. } | Tag::PushPending { .. } | Tag::PutBlob { .. } | Tag::PutLive { .. } => false,
            Tag::Head | Tag::RefreshHead | Tag::PeerHead { .. } | Tag::PullAuthority | Tag::PullSplit | Tag::PullPending
            | Tag::Changes | Tag::Readers | Tag::PullRecord { .. } | Tag::PullBatch { .. } | Tag::PullBlob { .. }
            | Tag::CheckBlob { .. } | Tag::PullLive { .. } | Tag::GenesisCheck { .. } => true,
        }
    }

    /// Queue the listed records the home lacks, all of them or none.
    pub(super) fn plan_only(&mut self, home: &str, endpoint: &str) -> Result<()> {
        let remote = self.home_mut(home).remote.clone();
        let Some(mut only) = self.home_mut(home).only.take() else {
            return Ok(());
        };
        let planned = self.judge_only(home, endpoint, &remote, &mut only);
        self.home_mut(home).only = Some(only);
        let go = planned?;
        let prefix = self.refused_authority_prefix(home);
        let held = self.account.held_records();
        for path in &go {
            if !self.plan_push_path(home, endpoint, path.clone(), false, (prefix.as_ref(), &held, &BTreeSet::new())) {
                // Judged a moment ago, so this is a store that no longer gives the same bytes.
                let h = self.home_mut(home);
                h.queue.retain(|(tag, ..)| !matches!(tag, Tag::PutRecord { .. }));
                if let Some(only) = h.only.as_mut() {
                    only.set(path, SendState::NotSent, Some("unreadable".into()));
                }
                break;
            }
        }
        Ok(())
    }

    /// The paths to send, in the order they were written. Empty when one of the list can't go.
    fn judge_only(&mut self, home: &str, endpoint: &str, remote: &BTreeMap<String, String>, only: &mut Only) -> Result<Vec<String>> {
        for (path, r) in only.records.iter_mut().filter(|(_, r)| !r.state.answered()) {
            let same = |sha: &String| self.ix.have.get(path).is_none_or(|h| crate::v05::engine::hex(&h.sha) == *sha);
            let there = remote.get(path).is_some_and(same);
            r.state = if there { SendState::AlreadyThere } else { SendState::Waiting };
            (r.code, r.needs, r.names) = (None, Vec::new(), Vec::new());
        }
        let go: Vec<String> = only.records.iter().filter(|(_, r)| r.state == SendState::Waiting).map(|(p, _)| p.clone()).collect();
        if go.is_empty() {
            return Ok(go);
        }
        let mut waits = self.local_paths(false);
        waits.retain(|p| clock_key(p).is_some() && !remote.contains_key(p) && !go.contains(p));
        let earlier = self.earlier_ones(endpoint, &go, &waits);
        let clocks = self.clocks_of_others(home, endpoint, &go, &waits);
        let held = self.account.held_records();
        let prefix = self.refused_authority_prefix(home);
        let said = self.said(&go)?;
        let waiting: BTreeSet<String> = waits.iter().filter_map(|p| id_of(p)).collect();
        let mut stays = false;
        for path in &go {
            let why = self.why_not(home, endpoint, path, (&held, prefix.as_ref()), (&earlier, &clocks), &said)?;
            if let (Some((code, needs)), Some(r)) = (why, only.records.get_mut(path)) {
                (r.state, r.code, r.needs) = (SendState::NotSent, Some(code.into()), needs);
                stays = true;
            }
            if let (Some((_, payload)), Some(r)) = (said.get(path), only.records.get_mut(path)) {
                let mut names = BTreeSet::new();
                named_in(payload, &waiting, &mut names);
                r.names = names.into_iter().collect();
            }
        }
        Ok(if stays { Vec::new() } else { go })
    }

    fn why_not(
        &mut self,
        home: &str,
        endpoint: &str,
        path: &str,
        (held, prefix): (&HeldRecords, Option<&crate::v05::history::State>),
        (earlier, clocks): (&Needs, &Needs),
        said: &BTreeMap<String, (String, Value)>,
    ) -> Result<Option<Stays>> {
        let stays = |code| Ok(Some((code, Vec::new())));
        if !self.can_push_path(endpoint, &format!("/records/{path}")) {
            return stays("notAllowed");
        }
        if self.exchange.homes[home].remote.contains_key(path) {
            return stays("conflict");
        }
        let Some((bytes, _)) = self.exchange_record(path) else {
            return stays("unreadable");
        };
        if held.holds(&bytes) {
            return stays("cameSecond");
        }
        if self.account.verdict_of(path, &bytes).as_deref() != Some("admitted") {
            return stays("noEffect");
        }
        let Ok((header, _)) = OperationHeader::parse(&bytes) else {
            return stays("unreadable");
        };
        if header.authority > self.exchange.homes[home].acked || self.record_waits_for_authority(home, &bytes, prefix) {
            return stays("libraryChange");
        }
        if let Some(needs) = earlier.get(path).filter(|n| !n.is_empty()) {
            return Ok(Some(("earlier", needs.clone())));
        }
        if let Some(needs) = clocks.get(&header.namespace).filter(|n| !n.is_empty()) {
            return Ok(Some(("clock", needs.clone())));
        }
        if self.spares(home, path, &bytes) {
            return stays("homeFull");
        }
        // What it says can't be opened here now, so whether it names a file isn't known.
        let Some(it) = said.get(path) else {
            return stays("unreadable");
        };
        if self.lacks_file(home, &header.namespace, it)? {
            return stays("file");
        }
        Ok(None)
    }

    /// For each path of `go`, this device's own records in the section that wait, aren't listed and come before it: those
    /// with a lower clock, and the one it names as the one before, whose clock can be as high where it stopped counting
    /// since. One that stays here for good ([`Engine::stays_here`]) only where it is named. Not by following those names
    /// further: they lead nowhere past a record that the home has already, or that can't be read just now. A retained live copy is no part of the chain (§9.5).
    fn earlier_ones(&mut self, endpoint: &str, go: &[String], waits: &[String]) -> Needs {
        let me = self.account.identity().id().to_string();
        let sections: BTreeSet<String> = go.iter().filter_map(|p| clock_key(p)).map(|(ns, _)| ns).collect();
        // The clock, the ID, the digest that a record after it names, and whether it stays here.
        type Waiting = (u64, String, Option<String>, bool);
        let mut mine: BTreeMap<String, Vec<Waiting>> = BTreeMap::new();
        for path in waits {
            let Some((ns, (clock, author, id))) = clock_key(path) else { continue };
            if author != me || !sections.contains(&ns) {
                continue;
            }
            let stays = self.exchange_record(path).is_some_and(|(bytes, _)| self.stays_here(endpoint, path, &bytes));
            let header = self.header_here(path);
            if header.as_ref().is_none_or(|h| h.live.is_none()) {
                mine.entry(ns).or_default().push((clock, id, header.map(|h| crate::v05::encoding::digest(&h.body)), stays));
            }
        }
        mine.values_mut().for_each(|all| all.sort_unstable());
        let mut out = Needs::new();
        for path in go {
            let Some((ns, (clock, ..))) = clock_key(path) else { continue };
            let Some(waiting) = mine.get(&ns) else { continue };
            let before = self.header_here(path).and_then(|h| h.previous);
            let named = |digest: &Option<String>| before.is_some() && *digest == before;
            let first = waiting.iter().filter(|(c, _, digest, stays)| (!stays && *c < clock) || named(digest));
            out.insert(path.clone(), first.map(|(_, id, ..)| id.clone()).collect());
        }
        out
    }

    fn header_here(&mut self, path: &str) -> Option<OperationHeader> {
        let (bytes, _) = self.exchange_record(path)?;
        OperationHeader::parse(&bytes).ok().map(|(h, _)| h)
    }

    /// For each section of `go`, the records by others that wait here and that this device's own there are measured from.
    /// An ordinary pass sends those too ([`Engine::built_on`]).
    fn clocks_of_others(&self, home: &str, endpoint: &str, go: &[String], waits: &[String]) -> BTreeMap<String, Vec<String>> {
        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        if !self.account.record_authority().state().is_v1() {
            return out;
        }
        let me = self.account.identity().id();
        let mut sections: BTreeMap<String, AtHome> = go.iter().filter_map(|p| clock_key(p)).map(|(ns, _)| (ns, AtHome::default())).collect();
        let mut stays = Vec::new();
        for path in waits {
            match clock_key(path) {
                Some((_, key)) if key.1 == me => stays.push(path.clone()),
                Some((ns, key)) => {
                    if let Some(section) = sections.get_mut(&ns) {
                        section.lacks.insert(key);
                    }
                }
                None => {}
            }
        }
        self.note_at_home(home, endpoint, &mut sections, &stays);
        for (ns, (_, _, id)) in self.built_on(&sections) {
            out.entry(ns).or_default().push(id);
        }
        out
    }

    /// The kind and the content of each path of `go` that this device can open.
    fn said(&self, go: &[String]) -> Result<BTreeMap<String, (String, Value)>> {
        let me = self.account.identity().id();
        let go: BTreeSet<&String> = go.iter().collect();
        let sections: BTreeSet<String> = go.iter().filter_map(|p| clock_key(p)).map(|(ns, _)| ns).collect();
        let mut out = BTreeMap::new();
        for ns in sections {
            let crate::model::Outcome::Success { value, .. } = self.view(&ns)? else { continue };
            for op in value.admitted.into_iter().filter(|op| op.author == me) {
                let path = crate::v05::records::operation_path(me, &ns, op.clock, &op.id);
                if go.contains(&path) {
                    out.insert(path, (op.kind, op.payload));
                }
            }
        }
        Ok(out)
    }

    /// Whether a record that says this is of a file with a part that the home isn't known to have.
    fn lacks_file(&self, home: &str, namespace: &str, (kind, payload): &(String, Value)) -> Result<bool> {
        let remote = &self.exchange.homes[home].remote;
        let mut parts = BTreeSet::new();
        parts_in(payload, &mut parts);
        if let Some(digest) = payload.get("digest").and_then(Value::as_str).filter(|_| kind == "colophon.blobReference") {
            let crate::model::Outcome::Success { value: file, .. } = self.blob_manifest(namespace, digest)? else {
                return Ok(true);
            };
            parts.extend(file.chunks.into_iter().map(|c| c.path));
        }
        Ok(parts.iter().any(|path| !remote.contains_key(path)))
    }

    /// The request for `tag` leaves for the home.
    pub(super) fn note_asked(&mut self, home: &str, tag: &Tag) {
        if let (Tag::PutRecord { path, .. }, Some(only)) = (tag, self.home_mut(home).only.as_mut()) {
            only.set(path, SendState::NoAnswer, None);
        }
    }

    /// The home answered it.
    pub(super) fn note_answered(&mut self, home: &str, tag: &Tag, response: &Response) {
        let h = self.home_mut(home);
        let (Tag::PutRecord { path, .. }, Some(only)) = (tag, h.only.as_mut()) else {
            return;
        };
        let code = refusal_result(&response.body);
        let state = match (response.status, &code) {
            (200 | 201, Some(_)) => SendState::SentWithoutEffect,
            (201, None) => SendState::Sent,
            (200, None) => SendState::AlreadyThere,
            _ => SendState::Refused,
        };
        let status = || match response.status {
            412 => "conflict".to_owned(),
            s => s.to_string(),
        };
        let code = if state == SendState::Refused { Some(code.unwrap_or_else(status)) } else { code };
        only.set(path, state, code);
        if let Some(r) = only.records.get_mut(path) {
            r.why = why_of(&response.body);
            let wait = authority_retry_after(response);
            r.retry_after_s = (state == SendState::Refused && wait > 0).then_some(wait);
        }
        if state != SendState::Refused {
            return;
        }
        // What this device wrote after it in the section names it, directly or not.
        let Some((section, _)) = clock_key(path) else { return };
        let refused = id_of(path);
        let queue = std::mem::take(&mut h.queue);
        for item in queue {
            let later = match &item.0 {
                Tag::PutRecord { path, .. } if clock_key(path).is_some_and(|(ns, _)| ns == section) => Some(path.clone()),
                _ => None,
            };
            match later {
                Some(later) => {
                    only.set(&later, SendState::NotSent, Some("earlier".into()));
                    if let Some(r) = only.records.get_mut(&later) {
                        r.needs = refused.iter().cloned().collect();
                    }
                }
                None => h.queue.push_back(item),
            }
        }
    }
}

fn why_of(body: &[u8]) -> Option<String> {
    if body.len() > 64 * 1024 {
        return None;
    }
    let v: Value = serde_json::from_slice(body).ok()?;
    let why = v.get("why")?.as_str()?;
    Some(why.chars().filter(|c| !c.is_control()).take(MAX_WHY).collect())
}
