//! Rules an account installs. Lean `Rules.lean`.
//!
//! A rule is a small program that a law asks wherever it may name a key. It is named by the digest
//! of its document and the settings it is used under, so other code or other settings are other
//! words in the law, and a new grant. It is asked about the act, the account and the time, never
//! about who asks.
//!
//! A reader that cannot run a rule does not guess: [`settle`] answers yes or no only where that
//! rule cannot matter, and otherwise [`Answer::Unknown`]. So two readers with different engines
//! never say opposite things.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::file::{canonical, err, FileError};
use crate::leaving::{may_leave, Departure, LeaveStatement};
use crate::model::{permits_at, permits_via, speaks, KeyId, Law, Level, Link, Validator, World};

/// What the names of rules begin with. No key may have such a name. Lean: `rulePrefix`.
pub const RULE_PREFIX: &str = "rule:";
/// The form of document this crate reads.
pub const RULE_FORMAT: &str = "colophon/rule/1";
/// The engine this crate knows by name: the Cedar policy language, version 4. It runs only when
/// the crate is built with the feature `cedar`.
pub const CEDAR: &str = "cedar/4";
/// The most bytes a rule's document may take, as canonical text.
pub const MAX_DOCUMENT: usize = 65_536;

const MAX_NUMBER: u64 = 9_007_199_254_740_991;

fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// How many objects and lists may stand inside one another, the outermost counted.
const MAX_NESTING: usize = 16;

/// Settings and documents are plain JSON that every reader reads alike: whole numbers, and no
/// nesting that would be too deep for one reader and not for another. Lean: `LawFile.plain`.
fn plain(v: &Value) -> bool {
    fn within(v: &Value, left: usize) -> bool {
        match v {
            Value::Number(n) => n.as_u64().is_some_and(|n| n <= MAX_NUMBER),
            Value::Array(vs) => left > 0 && vs.iter().all(|v| within(v, left - 1)),
            Value::Object(m) => left > 0 && m.values().all(|v| within(v, left - 1)),
            _ => true,
        }
    }
    within(v, MAX_NESTING)
}

/// One use of a rule in a law. Lean: `RuleUse`.
#[derive(Clone, PartialEq, Eq)]
pub struct RuleUse {
    digest: String,
    settings: Value,
    voice: KeyId,
}

impl std::fmt::Debug for RuleUse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.voice)
    }
}

impl RuleUse {
    pub fn new(digest: &str, settings: &Value) -> Result<RuleUse, FileError> {
        if !is_digest(digest) {
            return err("a rule is named by the SHA-256 of its document, in lowercase hex");
        }
        if !settings.is_object() || !plain(settings) {
            return err(format!(
                "\"with\" must be an object of plain JSON, its numbers whole, at most {MAX_NESTING} deep"
            ));
        }
        let text = canonical(&json!({ "rule": digest, "with": settings }));
        Ok(RuleUse {
            digest: digest.to_owned(),
            settings: settings.clone(),
            voice: format!("{RULE_PREFIX}{text}"),
        })
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn settings(&self) -> &Value {
        &self.settings
    }

    /// The name it speaks under, beside the keys. Lean: `RuleUse.voice`.
    pub fn voice(&self) -> &str {
        &self.voice
    }

    /// As it stands in a law file.
    pub fn to_json(&self) -> Value {
        json!({ "rule": self.digest, "with": self.settings })
    }
}

/// A rule's document. Only what every place can check decides whether it is one: its size, and
/// that it says its format and its engine. What the engine makes of it is asked later, so a place
/// without the engine takes the same documents as one that has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleDocument {
    fields: Map<String, Value>,
    digest: String,
}

impl RuleDocument {
    pub fn read(j: &Value) -> Result<RuleDocument, FileError> {
        let Some(fields) = j.as_object() else {
            return err("a rule's document must be an object");
        };
        if !["format", "engine"]
            .iter()
            .all(|k| fields.get(*k).is_some_and(Value::is_string))
        {
            return err("a rule's document says its \"format\" and its \"engine\"");
        }
        if !plain(j) {
            return err(format!(
                "a rule's document is plain JSON, its numbers whole, at most {MAX_NESTING} deep"
            ));
        }
        let text = canonical(j);
        if text.len() > MAX_DOCUMENT {
            return err(format!(
                "a rule's document takes at most {MAX_DOCUMENT} bytes"
            ));
        }
        Ok(RuleDocument {
            fields: fields.clone(),
            digest: crate::evidence::digest(text.as_bytes()),
        })
    }

    /// A document for the Cedar engine.
    pub fn cedar(source: &str) -> Result<RuleDocument, FileError> {
        Self::read(&json!({ "format": RULE_FORMAT, "engine": CEDAR, "source": source }))
    }

    /// The name a law gives it.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn to_json(&self) -> Value {
        Value::Object(self.fields.clone())
    }

    /// Its source, if it is a Cedar rule in the one form this crate reads.
    #[cfg(feature = "cedar")]
    fn cedar_source(&self) -> Option<&str> {
        let ours = self.fields.len() == 3
            && self.fields.get("format")? == RULE_FORMAT
            && self.fields.get("engine")? == CEDAR;
        self.fields.get("source")?.as_str().filter(|_| ours)
    }

    /// Could it ever say yes in this build, and if not, why? For whoever writes a rule.
    #[cfg(feature = "cedar")]
    pub fn check(&self) -> Result<(), FileError> {
        match self.cedar_source() {
            Some(source) => colophon_rules::check(source).map_err(FileError),
            None => err("this build has no engine for this rule"),
        }
    }

    /// What it says to this question.
    pub fn says(&self, settings: &Value, question: &Question) -> Answer {
        #[cfg(feature = "cedar")]
        if let Some(source) = self.cedar_source() {
            let q = colophon_rules::Question {
                act: &question.act,
                account: &question.account,
                at: question.at,
            };
            return match colophon_rules::allows(source, settings, &q) {
                Some(true) => Answer::Yes,
                Some(false) => Answer::No,
                None => Answer::Unknown,
            };
        }
        let _ = (settings, question);
        Answer::Unknown
    }
}

/// What a rule is asked: may this act be done, on this account, now? `at` is in seconds since 1970.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    pub act: String,
    pub account: String,
    pub at: u64,
}

/// Lean: `Answer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Yes,
    No,
    /// this reader cannot tell
    Unknown,
}

/// What each rule says to one question, by the name it speaks under. A rule that is not listed is
/// unknown, the same as one listed as [`Answer::Unknown`].
pub type Says = Vec<(KeyId, Answer)>;

/// Put one question to these rules. A rule whose document this reader does not have is unknown.
pub fn ask(
    rules: impl IntoIterator<Item = RuleUse>,
    document: impl Fn(&str) -> Option<RuleDocument>,
    question: &Question,
) -> Says {
    rules
        .into_iter()
        .map(|r| {
            let answer =
                document(r.digest()).map_or(Answer::Unknown, |d| d.says(r.settings(), question));
            (r.voice, answer)
        })
        .collect()
}

/// The answer to a question that depends on which rules say yes. It is asked twice: counting only
/// the rules that say yes, then counting every rule that might. Right as long as more voices never
/// turn a yes into a no, which holds of every question in this crate. `named` is every rule the
/// question may meet, so that one `says` leaves out is not taken for a no. Lean: `settle`.
pub fn settle(
    named: impl IntoIterator<Item = RuleUse>,
    says: &Says,
    holds: impl Fn(&[KeyId]) -> bool,
) -> Answer {
    let mut rules: BTreeMap<KeyId, Answer> = named
        .into_iter()
        .map(|r| (r.voice, Answer::Unknown))
        .collect();
    rules.extend(says.iter().cloned());
    let counting = |might: bool| -> Vec<KeyId> {
        rules
            .iter()
            .filter(|(_, a)| **a == Answer::Yes || (might && **a == Answer::Unknown))
            .map(|(r, _)| r.clone())
            .collect()
    };
    if holds(&counting(false)) {
        Answer::Yes
    } else if rules.values().any(|a| *a == Answer::Unknown) && holds(&counting(true)) {
        Answer::Unknown
    } else {
        Answer::No
    }
}

/// "Is it allowed, now?" in a law that uses rules. Lean: `ruledAt`.
pub fn ruled_at(
    w: &World,
    now: u64,
    says: &Says,
    keys: &[KeyId],
    target: &str,
    act: &str,
) -> Answer {
    settle(w.rules(), says, |rules| {
        permits_at(w, now, &[keys, rules].concat(), target, act)
    })
}

/// The same through a link, which must not have ended. The rules of its grant are asked about this act too, so whoever is
/// held to a rule cannot hand on a way around it. Lean: `ruledVia`.
pub fn ruled_via(
    w: &World,
    now: u64,
    says: &Says,
    keys: &[KeyId],
    link: &Link,
    target: &str,
    act: &str,
) -> Answer {
    let live = w.at(now);
    let ended = link.expires.is_some_and(|e| now > e);
    settle(live.rules(), says, |rules| {
        let mut link = link.clone();
        link.issuer.extend_from_slice(rules);
        !ended && permits_via(&live, keys, &link, target, act)
    })
}

/// "Do they speak?" in a law that uses rules: what is asked before it is changed.
/// Lean: `ruledSpeaks`.
pub fn ruled_speaks(w: &World, says: &Says, keys: &[KeyId], v: &Validator) -> Answer {
    let named = w.rules().into_iter().chain(v.rules());
    settle(named, says, |rules| speaks(w, &[keys, rules].concat(), v))
}

/// May these keys leave a grant that is held through rules? Whoever would pass if every rule said
/// yes may go. No rule is run, so none can keep anyone in and every reader agrees. One grant is
/// different: if its rules together would hold it with no key at all, it is as good as anyone's, so
/// only keys that hold it without any rule may leave it. Lean: `ruledLeave`.
pub fn ruled_leave(
    w: &World,
    left: &[Departure],
    domain: &str,
    keys: &[KeyId],
    s: &LeaveStatement,
) -> bool {
    let rules: Vec<KeyId> = w.rules().into_iter().map(|r| r.voice).collect();
    let may = |voices: &[KeyId]| may_leave(w, left, domain, voices, s);
    may(&[keys, &rules].concat()) && (may(keys) || !may(&rules))
}

/// What is decided by other rules under `next` than under `old`: another rule, other settings, or
/// the same one standing somewhere else. In words, for a preview: no reader can say from the laws
/// alone what this changes.
pub fn rules_moved(old: &Law, next: &Law) -> Vec<String> {
    type Door = fn(&Law) -> &Validator;
    type Ways<'a> = Vec<(&'a Validator, Option<u64>)>;
    fn ways<'a>(law: &'a Law, act: &str) -> Ways<'a> {
        let level = law.level_of(act);
        let mut out = vec![(law.validator(level), None)];
        if level != Level::Amend {
            let reaching = law.grants.iter().filter(|g| g.covers(level, act));
            out.extend(reaching.map(|g| (&g.holder, g.expires)));
        }
        out
    }
    let moved = |of: &dyn Fn(&Law) -> Vec<String>| of(old) != of(next);
    let asked = |ways: Ways| {
        let ruled = ways.into_iter().filter(|(v, _)| !v.rules().is_empty());
        let mut out: Vec<String> = ruled
            .map(|(v, until)| format!("{} {until:?}", canonical(&crate::file::validator_json(v))))
            .collect();
        out.sort();
        out
    };
    let mut acts = old.named_acts();
    acts.extend(next.named_acts());
    let mut seen = std::collections::BTreeSet::new();
    acts.retain(|a| seen.insert(a.clone()));
    let mut out: Vec<String> = acts
        .into_iter()
        .filter(|act| moved(&|law| asked(ways(law, act))))
        .collect();
    let doors: [(&str, Door); 4] = [
        ("any act not listed", |law| law.validator(law.default_level)),
        ("changing this law", |law| &law.amend),
        ("cancelling a change", |law| &law.veto),
        ("recovery", |law| &law.recovery),
    ];
    for (name, door) in doors {
        if moved(&|law| asked(vec![(door(law), None)])) {
            out.push(name.into());
        }
    }
    out
}

impl World {
    /// Every rule any law here names, each use once.
    pub fn rules(&self) -> Vec<RuleUse> {
        let mut out: Vec<RuleUse> = vec![];
        for r in self.accounts.values().flat_map(Law::rules) {
            if !out.contains(&r) {
                out.push(r);
            }
        }
        out
    }
}
