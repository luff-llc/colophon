//! Several suggestions from one request of a chat app: a list of groups, each one a `colophon.suggest`
//! ([`crate::v05::suggest`]) that the person answers by itself.
//!
//! [`Account::plan_list`] reads the request, checks every group and finds what is there already; it signs nothing.
//! The host then signs the groups that are missing, one by one, stores each, and publishes once at the end.
//! Nothing about a list is kept beside the records. Its ID comes from who asks and the request's own ID, and so do the
//! IDs of the records it makes, so the same request again finds the groups it made before, also on a computer that
//! lost its notes.
use super::tool_call::MAX_TOOL_INPUT_DEPTH;
use super::Account;
use crate::domain::{Effect, Spec};
use crate::v05::encoding::{canonical, canonical_bounded_at, digest};
use crate::v05::names;
use crate::v05::records::Level;
use crate::v05::suggest::{self, ChatApp};
use crate::v05::{Failure, Reason, Result};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// The most groups in one request.
pub const MAX_GROUPS: usize = 64;
/// The most calls in one request.
pub const MAX_CALLS: usize = 200;
/// The most faults that are named at once.
const MAX_WRONG: usize = 50;

/// One group: what the person says one yes or no to.
#[derive(Clone, Debug)]
pub struct ListGroup {
    /// The section it is in.
    pub namespace: String,
    /// The suggestion's payload.
    pub payload: Value,
    /// The records' IDs, in the order of the calls (null for an item that has none).
    pub ids: Vec<Option<String>>,
    /// The suggestion's ID where it is there already.
    pub proposal: Option<String>,
    /// Another open list of the same chat app that holds the same calls.
    pub alike: Option<String>,
}

impl ListGroup {
    /// This group in the answer to the request.
    pub fn said(&self) -> Value {
        let mut v = json!({"proposal": self.proposal, "ids": self.ids});
        if let Some(alike) = &self.alike {
            v["alike"] = json!(alike);
        }
        v
    }
}

/// A list that can be suggested, or finished.
#[derive(Clone, Debug)]
pub struct SuggestList {
    /// Its ID.
    pub id: String,
    /// Its groups, in the order of the request.
    pub groups: Vec<ListGroup>,
}

impl SuggestList {
    /// The answer to the request, once every group that is there has its `proposal`. `stopped` says why the others were
    /// not made (reason and detail). None where that left nothing: the answer is the reason alone.
    pub fn said(&self, stopped: Option<(&str, &str)>) -> Option<Value> {
        let groups: Vec<Value> = self.groups.iter().map(ListGroup::said).collect();
        let mut answer = json!({"ok": stopped.is_none(), "list": self.id, "groups": groups});
        if let Some((reason, detail)) = stopped {
            if self.groups.iter().all(|g| g.proposal.is_none()) {
                return None;
            }
            answer["reason"] = json!(reason);
            answer["detail"] = json!(format!("{detail}. Ask again with the same `requestId`: only what has no `proposal` is made then"));
        }
        Some(answer)
    }
}

/// The ID of the list that `request` names, for this member and chat app.
pub fn list_id(proposer: &str, pairing: &str, request: &str) -> Result<String> {
    let named = json!({"purpose": "colophon/suggest-list/1", "proposer": proposer, "pairing": pairing, "requestId": request});
    Ok(digest(&canonical(&named)?)[..32].to_owned())
}

fn no(reason: &str, detail: impl Into<String>) -> Value {
    json!({"ok": false, "reason": reason, "detail": detail.into()})
}

/// `map` has no other fields than these.
fn only(map: &Map<String, Value>, known: &[&str]) -> std::result::Result<(), String> {
    match map.keys().find(|k| !known.contains(&k.as_str())) {
        Some(other) => Err(format!("there is no field {:?} here", other.chars().take(40).collect::<String>())),
        None => Ok(()),
    }
}

/// The children without the IDs that were made for them: what was asked for.
fn asked(children: &Value, made: &[bool]) -> Vec<Value> {
    let mut all = children.as_array().cloned().unwrap_or_default();
    for (child, _) in all.iter_mut().zip(made).filter(|(_, made)| **made) {
        if let Some(payload) = child["payload"].as_object_mut() {
            payload.remove("id");
        }
    }
    all
}

/// A group that was read, with which of its records got an ID here.
struct Read {
    group: ListGroup,
    made: Vec<bool>,
}

/// A call that can't be, by its place in the group.
type Wrong = (Option<usize>, String, String);

impl Account {
    /// Reads a request for several suggestions, `{"requestId", "title"?, "groups": [{"calls": [{"tool", "input", "was"?,
    /// "ifThere"?}]}]}`, for a chat app that may suggest with the tools `offered`. Everything is checked before anything
    /// is signed. The refusal is the answer to give: `invalidList` names all that is wrong, `conflict` the groups an
    /// earlier list of the same request ID has.
    pub fn plan_list(&self, from: &ChatApp<'_>, asked_for: &Value, offered: &[Spec]) -> Result<std::result::Result<SuggestList, Value>> {
        let shape = |why: &str| Ok(Err(no("invalidList", why)));
        let Some(fields) = asked_for.as_object() else { return shape("the list is an object") };
        if let Err(why) = only(fields, &["requestId", "title", "groups"]) {
            return shape(&why);
        }
        let Some(request) = fields.get("requestId").and_then(Value::as_str).filter(|id| super::tool_call::valid_request_id(id)) else {
            return shape("`requestId` is needed, 1 to 128 printable characters: with the same one the list is never suggested twice");
        };
        let title = fields.get("title").filter(|t| !t.is_null());
        let plain = |t: &str| (1..=suggest::MAX_TEXT).contains(&t.chars().count()) && !t.chars().any(names::restyles) && !names::is_blank(t);
        if title.is_some_and(|t| !t.as_str().is_some_and(plain)) {
            return shape("`title` is 1 to 80 characters that can be seen, on one line, with no marks that turn the writing direction");
        }
        let groups = fields.get("groups").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
        if !(1..=MAX_GROUPS).contains(&groups.len()) {
            return shape("a list has 1 to 64 `groups`");
        }
        let calls: usize = groups.iter().map(|g| g["calls"].as_array().map_or(0, Vec::len)).sum();
        if calls > MAX_CALLS {
            return shape(&format!("a list has at most {MAX_CALLS} calls, and this one has {calls}"));
        }
        if !self.d.auth.state().is_v1() {
            return Ok(Err(no("cannotGroup", "a list needs a 1.0 library: suggest these one by one")));
        }
        let Some(said) = from.said() else { return shape("a list says which chat app asked") };
        let me = self.me_member()?;
        let id = list_id(&me, said["pairing"].as_str().unwrap_or_default(), request)?;
        let mut head = json!({"id": id});
        if let Some(title) = title {
            head["title"] = title.clone();
        }

        let mut wrong = Vec::new();
        let mut read = Vec::new();
        for (at, group) in groups.iter().enumerate() {
            match self.read_group(group, &said, &head, at, offered) {
                Ok(group) => read.push(group),
                Err(all) => wrong.extend(all.into_iter().map(|w| (at, w))),
            }
        }
        if wrong.is_empty() {
            if let Some(refused) = self.find_list(&id, &said, &me, &mut read)? {
                return Ok(Err(refused));
            }
            let missing: Vec<usize> = (0..read.len()).filter(|at| read[*at].group.proposal.is_none()).collect();
            for at in &missing {
                if let Some(why) = self.try_group(&read[*at].group, &me)? {
                    wrong.push((*at, why));
                }
            }
            let left = self.writes_left(&me);
            if wrong.is_empty() && left.is_some_and(|left| left < missing.len() as u64) {
                let mut v = no(Reason::BudgetSpent.as_str(), "this key may not make that many more suggestions, so none was made");
                (v["left"], v["needed"]) = (json!(left), json!(missing.len()));
                return Ok(Err(v));
            }
        }
        if !wrong.is_empty() {
            let mut v = no("invalidList", "nothing was suggested: `wrong` names what can't be");
            let rows = wrong.iter().take(MAX_WRONG).map(|(group, (call, reason, detail))| {
                let mut row = json!({"group": group, "reason": reason, "detail": detail});
                if let Some(call) = call {
                    row["call"] = json!(call);
                }
                row
            });
            v["wrong"] = rows.collect();
            return Ok(Err(v));
        }
        Ok(Ok(SuggestList { id, groups: read.into_iter().map(|r| r.group).collect() }))
    }

    fn read_group(&self, group: &Value, said: &Value, head: &Value, at: usize, offered: &[Spec]) -> std::result::Result<Read, Vec<Wrong>> {
        let whole = |why: &str| vec![(None, "invalidPayload".to_owned(), why.to_owned())];
        let fields = group.as_object().ok_or_else(|| whole("a group is an object with `calls`"))?;
        only(fields, &["calls"]).map_err(|why| whole(&why))?;
        let calls = fields.get("calls").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
        if !(1..=suggest::MAX_CHILDREN).contains(&calls.len()) {
            return Err(whole("a group has 1 to 64 `calls`"));
        }
        let (mut wrong, mut children, mut ids, mut made) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut section: Option<String> = None;
        for (n, call) in calls.iter().enumerate() {
            let place = format!("{}\n{at}\n{n}", head["id"].as_str().unwrap_or_default());
            match self.read_call(call, &place, offered) {
                Ok((ns, child, id, own)) => {
                    if section.get_or_insert_with(|| ns.clone()) != &ns {
                        wrong.push((Some(n), "invalidPayload".into(), "the calls of a group are in one section: make two groups".into()));
                    }
                    children.push(child);
                    ids.push(id);
                    made.push(own);
                }
                Err((reason, detail)) => wrong.push((Some(n), reason, detail)),
            }
        }
        if !wrong.is_empty() {
            return Err(wrong);
        }
        let namespace = section.unwrap_or_default();
        let payload = json!({"from": said, "list": head, "children": children});
        suggest::read(&payload, self.d.auth.kinds(&namespace).is_some()).map_err(|why| whole(why.detail()))?;
        Ok(Read { group: ListGroup { namespace, payload, ids, proposal: None, alike: None }, made })
    }

    /// A call as a child of its group: its section, the child, its record's ID and whether that was made here.
    #[allow(clippy::type_complexity)]
    fn read_call(&self, call: &Value, place: &str, offered: &[Spec]) -> std::result::Result<(String, Value, Option<String>, bool), (String, String)> {
        let bad = |why: &str| ("invalidPayload".to_owned(), why.to_owned());
        let fields = call.as_object().ok_or_else(|| bad("a call is an object"))?;
        only(fields, &["tool", "input", "was", "ifThere"]).map_err(|why| bad(&why))?;
        let tool = fields.get("tool").and_then(Value::as_str).ok_or_else(|| bad("a call names its `tool`"))?;
        let spec = offered.iter().find(|s| s.name == tool);
        let Some((ns, name)) = spec.filter(|s| s.effect == Some(Effect::Propose)).and_then(|s| s.name.split_once("__")) else {
            return Err(match spec {
                Some(_) => bad("a list only suggests: this tool reads"),
                None => ("outOfScope".into(), "this chat app may not suggest with that tool, or there is none".into()),
            });
        };
        let mut input = fields.get("input").cloned().unwrap_or_else(|| json!({}));
        if !input.is_object() {
            return Err(bad("`input` is an object"));
        }
        if canonical_bounded_at(&input, suggest::MAX_BYTES, MAX_TOOL_INPUT_DEPTH).is_err() {
            return Err(bad("the input is too large or nests too deep"));
        }
        let seed = Sha256::digest(format!("colophon/suggest-record/1\n{place}").as_bytes()).into();
        let (id, made) = self.payload_of(ns, name, &mut input, seed).map_err(|why| bad(&why))?;
        if ns == names::NAMESPACE {
            names::normalize_payload(&mut input).map_err(|why| bad(why.detail()))?;
        }
        let mut child = json!({"kind": name, "payload": input});
        for field in ["was", "ifThere"] {
            if let Some(v) = fields.get(field) {
                child[field] = v.clone();
            }
        }
        let alone = json!({"children": [&child]});
        suggest::read(&alone, self.d.auth.kinds(ns).is_some()).map_err(|why| bad(why.detail()))?;
        Ok((ns.to_owned(), child, id, made))
    }

    /// Finds the groups that are there already. A refusal if the list was made with others.
    fn find_list(&self, id: &str, said: &Value, me: &str, read: &mut [Read]) -> Result<Option<Value>> {
        use crate::v05::records::ProposalState;
        let mine = |p: &&crate::v05::records::ProposalStatus| p.kind == suggest::KIND && p.proposer == me && p.payload["from"]["pairing"] == said["pairing"];
        let (mut there, mut other) = (Vec::new(), false);
        for p in self.d.judgement.proposals.iter().filter(mine) {
            let state = match &p.state {
                ProposalState::Pending => "pending",
                ProposalState::Accepted { .. } => "accepted",
                ProposalState::Declined { .. } => "declined",
            };
            let list = p.payload["list"]["id"].as_str();
            if list == Some(id) {
                there.push(json!({"proposal": p.id, "state": state}));
                // The chat app may have another name by now, and a list another title.
                let same = |r: &Read| r.group.namespace == p.namespace && r.group.payload["children"] == p.payload["children"];
                match read.iter_mut().find(|r| r.group.proposal.is_none() && same(r)) {
                    Some(r) => r.group.proposal = Some(p.id.clone()),
                    // One more copy of a group that is there is no other list.
                    None => other |= !read.iter().any(same),
                }
            } else if let (Some(list), "pending") = (list, state) {
                for r in read.iter_mut().filter(|r| r.group.alike.is_none() && r.group.namespace == p.namespace) {
                    if asked(&r.group.payload["children"], &r.made) == asked(&p.payload["children"], &r.made) {
                        r.group.alike = Some(list.to_owned());
                    }
                }
            }
        }
        Ok(other.then(|| {
            let mut v = no("conflict", "this request ID was used for another list. Nothing new was suggested: take a new one for what is left");
            (v["list"], v["groups"]) = (json!(id), json!(there));
            v
        }))
    }

    /// Why a group can't be suggested now, if it can't.
    fn try_group(&self, group: &ListGroup, me: &str) -> Result<Option<Wrong>> {
        let detail = match self.begin_write(&group.namespace, suggest::KIND, group.payload.clone(), Level::Propose, [0; 32]) {
            Ok(Ok(_)) => return Ok(None),
            Ok(Err(denied)) => return Ok(Some((None, denied.reason, denied.detail))),
            Err(Failure::Refused(reason)) if reason != Reason::Outdated => {
                return Ok(Some((None, reason.as_str().into(), "refused before signing, as the library would".into())))
            }
            Err(Failure::Refused(_)) => String::new(),
            Err(Failure::Malformed(why)) => why,
            Err(other) => return Err(other),
        };
        // Which call it is.
        let rows = self.d.suggestion_rows(&group.namespace, &group.payload, me)?;
        let row = rows.iter().position(|row| !row["refused"].is_null());
        Ok(Some(match row {
            Some(at) => {
                let why = &rows[at]["refused"];
                let reason = why["code"].as_str().filter(|code| ["outdated", "rule"].contains(code)).unwrap_or("invalidPayload");
                (Some(at), reason.into(), why["detail"].as_str().unwrap_or("the section has no such kind").into())
            }
            None => (None, "invalidPayload".into(), detail),
        }))
    }

    /// How many more records this member may sign, where its access has such a limit.
    fn writes_left(&self, me: &str) -> Option<u64> {
        let budget = self.d.auth.member(me)?.terms.writes()?;
        Some(budget.saturating_sub(self.d.windex.reserved.get(me).copied().unwrap_or(0)))
    }
}
