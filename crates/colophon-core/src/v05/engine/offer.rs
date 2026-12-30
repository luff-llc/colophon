//! A change of the library goes to its homes before the host keeps it (§17.5 "Homes first"). Every
//! later change goes on from the one before, so one that is kept and that no home takes would stop
//! them all.
//!
//! The host asks [`Offer::next`] for one request after another, sends each, and gives its answer to
//! [`Offer::answered`]. [`Offer::end`] then says what to store.
use super::exchange::{Method, Request, Response, PAGE};
use super::{paths, Engine, RecordSource};
use crate::v05::account::LostChange;
use crate::v05::encoding::{bounds, decode_base64, digest};
use crate::v05::history::envelope::AuthEnvelope;
use crate::v05::records::OperationHeader;
use crate::v05::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;

/// Files an action makes: the path and the bytes of each.
pub type Stores = Vec<(String, Vec<u8>)>;

/// An authority entry signed here that no home took, so that nothing here kept it. A home can have
/// one it said it refused, so the host remembers these and tells the person when one stands
/// ([`Engine::refused_stands`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusedChange {
    /// Its place in the library's history.
    pub seq: u64,
    /// Its body digest.
    pub digest: String,
}

/// A home, and the seq up to which it is known to hold the library's history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeHolds {
    /// The home's member ID.
    pub home: String,
    /// The newest entry of this device's history it has.
    pub seq: u64,
}

/// What became of an [`Offer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfferEnd {
    /// Store all of it. A home has it, or may have it, or the next exchange sends it.
    Keep(Stores),
    /// Every home that was asked answered, and none took it.
    Refused {
        /// `fork` where another device's change came first, and otherwise the home's code.
        code: String,
        /// Store these: a home took the entries before the one it refused.
        keep: Stores,
        /// What is not stored. The engine holds it, so the host opens it again without them.
        dropped: Vec<RefusedChange>,
    },
}

/// New entries on their way to the homes that have all before them.
#[derive(Debug)]
pub struct Offer {
    stores: Stores,
    /// Oldest first.
    entries: Vec<(u64, AuthEnvelope)>,
    next: VecDeque<Request>,
    /// The request whose answer is due.
    asked: Option<Request>,
    refused: Option<String>,
    took: bool,
    /// An answer was lost, or says neither: that home may have the entries.
    unclear: bool,
    /// The newest a home has. A refusing home may have taken the entries before the one it refused.
    taken: u64,
}

impl<S: RecordSource> Engine<S> {
    /// Offer the homes the entries in `stores`, which the account took in and the host has not
    /// stored. Without any, or with no home to ask, [`Offer::next`] has nothing and all is kept.
    ///
    /// A longer change than one upload holds is offered up to there, and the exchange that follows
    /// sends the rest.
    pub fn offer(&self, stores: Stores) -> Result<Offer> {
        self.offer_from(stores, &[])
    }

    /// [`Engine::offer`] for an engine that is opened for one change and so has met no home: `known`
    /// is what another engine on this device learned ([`Engine::homes_hold`]).
    pub fn offer_from(&self, stores: Stores, known: &[HomeHolds]) -> Result<Offer> {
        self.check_ready()?;
        let mut entries = Vec::new();
        let mut uploads = Vec::new();
        for (path, bytes) in &stores {
            if let Some(seq) = authority_seq(path) {
                let limit = bounds::AUTHORITY_BODY;
                entries.push((seq, AuthEnvelope::parse(bytes, limit, limit.saturating_mul(2), false)?));
                uploads.push((seq, bytes));
            }
        }
        entries.sort_by_key(|(seq, _)| *seq);
        uploads.sort();
        uploads.truncate(PAGE);
        let uploads: Vec<&Vec<u8>> = uploads.into_iter().map(|(_, bytes)| bytes).collect();
        let next = if uploads.is_empty() { Vec::new() } else { self.offers(&uploads, known)? };
        // The library's first home decides, so where it isn't asked no other home's refusal is the last word.
        let first = self.exchange_homes().into_iter().find(|home| home.primary);
        let unclear = first.is_some_and(|first| next.iter().all(|request| request.home != first.id));
        Ok(Offer {
            stores,
            entries,
            next: next.into(),
            asked: None,
            refused: None,
            took: false,
            unclear,
            taken: 0,
        })
    }

    /// The change that no home took, where it stands in the library after all.
    pub fn refused_stands(&self, change: &RefusedChange) -> Option<LostChange> {
        let branch = self.account.branch_digests();
        let at = change.seq.checked_sub(1).and_then(|at| usize::try_from(at).ok())?;
        (branch.get(at)? == &change.digest).then(|| {
            self.account.change_told(&change.digest).unwrap_or_else(|| LostChange {
                id: change.digest.clone(),
                event: "entry".into(),
                text: "This device doesn't hold what it was.".into(),
                too_late: false,
            })
        })
    }
}

impl Offer {
    /// The changes it offers. A host that notes them before it sends the first request can still say what became of one
    /// ([`Engine::refused_stands`]) if it stops before the answer is stored.
    pub fn changes(&self) -> Vec<RefusedChange> {
        self.entries.iter().map(|(seq, e)| RefusedChange { seq: *seq, digest: e.digest.clone() }).collect()
    }

    /// The next request to send, until none is left.
    #[allow(clippy::should_implement_trait)] // the answer comes in between
    pub fn next(&mut self) -> Option<Request> {
        if self.took {
            return None;
        }
        // One that was asked for and never answered may have arrived.
        self.unclear |= self.asked.is_some();
        self.asked = self.next.pop_front();
        self.asked.clone()
    }

    /// The answer to the request [`Offer::next`] gave last, or `None` where it was lost.
    pub fn answered(&mut self, answer: Option<&Response>) {
        let Some(asked) = self.asked.take() else { return };
        let Some(answer) = answer else {
            self.unclear = true;
            return;
        };
        if asked.method == Method::Get {
            match head_seq(&answer.body).filter(|_| answer.status == 200) {
                Some(seq) => self.taken = self.taken.max(seq),
                None => self.unclear = true,
            }
            return;
        }
        let code = result_of(answer);
        match answer.status {
            200 => {
                self.took = true;
                return;
            }
            // Its head then stands on the other change, so it doesn't say how many of these it took.
            409 => {
                self.refused = Some("fork".into());
                return;
            }
            // It takes the change only after the library's first home.
            421 => {}
            403 | 422 if code.as_deref().is_some_and(may_pass) => {}
            403 | 422 => self.refused = Some(code.unwrap_or_else(|| "refused".into())),
            _ => {
                self.unclear = true;
                return;
            }
        }
        if self.entries.len() > 1 {
            let base = asked.url.trim_end_matches("/authority");
            let head = Request {
                url: format!("{base}/head"),
                method: Method::Get,
                headers: Vec::new(),
                body: Vec::new(),
                ..asked
            };
            self.next.push_front(head);
        }
    }

    /// What to store now. A refusal counts only where every home answered.
    pub fn end(self) -> OfferEnd {
        let unanswered = self.asked.is_some() || !self.next.is_empty();
        let clear = !self.took && !self.unclear && !unanswered;
        let Some(code) = self.refused.filter(|_| clear) else {
            return OfferEnd::Keep(self.stores);
        };
        let taken = self.taken;
        let (kept, gone): (Vec<_>, Vec<_>) = self.entries.iter().partition(|(seq, _)| *seq <= taken);
        if gone.is_empty() {
            return OfferEnd::Keep(self.stores); // The home has them all, whatever it answered.
        }
        let dropped = gone.iter().map(|(seq, e)| RefusedChange { seq: *seq, digest: e.digest.clone() }).collect();
        if kept.is_empty() {
            return OfferEnd::Refused { code, keep: Vec::new(), dropped };
        }
        let bodies = |entries: &[&(u64, AuthEnvelope)]| entries.iter().map(|(_, e)| e.value.to_string()).collect::<String>();
        let (kept, gone) = (bodies(&kept), bodies(&gone));
        let keep = |(path, bytes): &(String, Vec<u8>)| match paths::classify(path) {
            Some(paths::Kind::Authority(seq)) => seq <= taken,
            // A record made permanent for an entry goes with it.
            Some(paths::Kind::Op { .. }) => OperationHeader::parse(bytes)
                .map(|(_, record)| digest(&record.body))
                .map_or(true, |digest| kept.contains(&digest) || !gone.contains(&digest)),
            _ => true,
        };
        OfferEnd::Refused { code, keep: self.stores.into_iter().filter(keep).collect(), dropped }
    }
}

fn authority_seq(path: &str) -> Option<u64> {
    match paths::classify(path) {
        Some(paths::Kind::Authority(seq)) => Some(seq),
        _ => None,
    }
}

/// The `result` a home answered, where it is a name.
pub(super) fn result_of(answer: &Response) -> Option<String> {
    let body = Some(&answer.body).filter(|body| body.len() <= 65_536)?;
    let value: Value = serde_json::from_slice(body).ok()?;
    let result = value.get("result")?.as_str()?;
    let name = result.strip_prefix("refused:").unwrap_or(result);
    let named = (1..=48).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric());
    named.then(|| result.to_owned())
}

/// Whether a home that refuses a change for this may take the same change later.
fn may_pass(code: &str) -> bool {
    matches!(
        code.strip_prefix("refused:").unwrap_or(code),
        "newerFormat" | "early" | "window" | "overQuota" | "historyQuota" | "diskFull" | "pendingFull" | "proposerFull" | "vetoFull"
            | "subscriptionLapsed"
    )
}

/// The seq a home's signed head names. The signature is not checked on purpose: it only decides how
/// much of a change is kept, and the next exchange finds out a home that says too much.
fn head_seq(head: &[u8]) -> Option<u64> {
    let head: Value = serde_json::from_slice(head).ok()?;
    let body = decode_base64(head.get("body")?.as_str()?, 4_096).ok()?;
    serde_json::from_slice::<Value>(&body).ok()?["authority"]["seq"].as_u64()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::v05::encoding::encode_base64;
    use serde_json::json;

    fn entry(seq: u64, names: &str) -> (u64, AuthEnvelope) {
        let value = json!({"seq": seq, "retained": [names]});
        let body = value.to_string().into_bytes();
        let digest = digest(&body);
        (seq, AuthEnvelope { body, value, digest, primary: None, cosignatures: vec![], additions: vec![] })
    }
    fn path(seq: u64) -> String {
        format!("authority/{seq:08}.json")
    }
    fn offer(entries: Vec<(u64, AuthEnvelope)>, homes: usize) -> Offer {
        let stores = entries.iter().map(|(seq, _)| (path(*seq), vec![])).collect();
        let to = |n| Request {
            ticket: 0,
            home: format!("home {n}"),
            method: Method::Post,
            url: format!("https://home-{n}.example/authority"),
            headers: vec![],
            body: vec![],
        };
        Offer {
            stores,
            entries,
            next: (0..homes).map(to).collect(),
            asked: None,
            refused: None,
            took: false,
            unclear: false,
            taken: 0,
        }
    }
    fn says(status: u16, result: &str) -> Option<Response> {
        Some(Response { status, headers: vec![], body: json!({ "result": result }).to_string().into_bytes() })
    }
    fn covers(seq: u64) -> Option<Response> {
        let body = encode_base64(json!({"authority": {"seq": seq}}).to_string().as_bytes());
        Some(Response { status: 200, headers: vec![], body: json!({ "body": body }).to_string().into_bytes() })
    }
    /// The code and what is dropped, or none where all is kept.
    fn end(mut offer: Offer, answers: Vec<Option<Response>>) -> Option<(String, Vec<u64>, Vec<String>)> {
        for answer in answers {
            offer.next().unwrap();
            offer.answered(answer.as_ref());
        }
        assert!(offer.next().is_none());
        match offer.end() {
            OfferEnd::Keep(_) => None,
            OfferEnd::Refused { code, keep, dropped } => {
                Some((code, dropped.iter().map(|d| d.seq).collect(), keep.into_iter().map(|(path, _)| path).collect()))
            }
        }
    }

    #[test]
    fn a_refusal_counts_only_where_every_home_answered() {
        let one = |answers: Vec<Option<Response>>| end(offer(vec![entry(5, "")], answers.len()), answers);
        let refused = |code: &str| Some((code.to_string(), vec![5], vec![]));
        assert_eq!(one(vec![]), None);
        assert_eq!(one(vec![says(422, "malformed")]), refused("malformed"));
        assert_eq!(one(vec![says(403, "refused:notGranted"), says(421, "primaryRequired")]), refused("refused:notGranted"));
        assert_eq!(one(vec![says(409, "conflict")]), refused("fork"));
        // One that may have it, or may take it later, or that nobody refused.
        assert_eq!(one(vec![None, says(422, "malformed")]), None);
        assert_eq!(one(vec![says(422, "malformed"), None]), None);
        assert_eq!(one(vec![says(500, "broken"), says(409, "conflict")]), None);
        assert_eq!(one(vec![says(403, "refused:window")]), None);
        assert_eq!(one(vec![says(421, "primaryRequired")]), None);
        assert_eq!(one(vec![says(422, "malformed"), says(200, "ok")]), None);
        // A host that stops half way doesn't know.
        let mut half = offer(vec![entry(5, "")], 2);
        half.next();
        half.answered(says(422, "malformed").as_ref());
        assert!(matches!(half.end(), OfferEnd::Keep(_)));
    }

    #[test]
    fn what_a_home_took_before_it_refused_is_kept() {
        let two = |answers| end(offer(vec![entry(5, "a"), entry(6, "b")], 1), answers);
        let refuses = || says(422, "malformed");
        assert_eq!(two(vec![refuses(), covers(5)]), Some(("malformed".into(), vec![6], vec![path(5)])));
        assert_eq!(two(vec![refuses(), covers(4)]), Some(("malformed".into(), vec![5, 6], vec![])));
        assert_eq!(two(vec![refuses(), covers(6)]), None);
        assert_eq!(two(vec![refuses(), None]), None);
    }
}
