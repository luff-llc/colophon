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

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::evidence::canonical;
use crate::file::{err, grant_json, written_as_is, FileError, LARGEST};
use crate::leaving::{may_leave, Departure, LeaveStatement};
use crate::model::{
    permits, permits_at, permits_via, speaks, AccountId, Grant, KeyId, Law, Level, Link, Validator,
    World,
};

/// What the names of rules begin with. No key may have such a name. Lean: `rulePrefix`.
pub const RULE_PREFIX: &str = "rule:";
/// The form of document this crate reads.
pub const RULE_FORMAT: &str = "colophon/rule/1";
/// The engine this crate knows by name: the Cedar policy language, version 4. It runs only when
/// the crate is built with the feature `cedar`.
pub const CEDAR: &str = "cedar/4";
/// The most bytes a rule's document may take, as canonical text.
pub const MAX_DOCUMENT: usize = 65_536;

fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// How many objects and lists may stand inside one another, the outermost counted.
const MAX_NESTING: usize = 16;

/// Settings and documents are plain JSON that every reader reads alike: whole numbers, no field name
/// that needs an escape, and no nesting that would be too deep for one reader and not for another.
/// Lean: `LawFile.plain`.
fn plain(v: &Value, left: usize) -> bool {
    match v {
        Value::Number(n) => n.as_u64().is_some_and(|n| n <= LARGEST),
        Value::Array(vs) => left > 0 && vs.iter().all(|v| plain(v, left - 1)),
        Value::Object(m) => {
            left > 0
                && m.iter()
                    .all(|(name, v)| written_as_is(name) && plain(v, left - 1))
        }
        _ => true,
    }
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
        Self::within(digest, settings, MAX_NESTING)
    }

    /// The same where the law around it leaves only so much room for the settings.
    pub(crate) fn within(
        digest: &str,
        settings: &Value,
        left: usize,
    ) -> Result<RuleUse, FileError> {
        if !is_digest(digest) {
            return err("a rule is named by the SHA-256 of its document, in lowercase hex");
        }
        if !settings.is_object() || !plain(settings, left.min(MAX_NESTING)) {
            return err(format!(
                "\"with\" must be an object of plain JSON: whole numbers, no field name that needs an escape, at most {MAX_NESTING} deep and 64 with the law around it"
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
        if !plain(j, MAX_NESTING) {
            return err(format!(
                "a rule's document is plain JSON: whole numbers, no field name that needs an escape, at most {MAX_NESTING} deep"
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

/// Put one question to these rules, each once. A rule whose document this reader does not have is unknown.
pub fn ask(
    rules: impl IntoIterator<Item = RuleUse>,
    document: impl Fn(&str) -> Option<RuleDocument>,
    question: &Question,
) -> Says {
    let once: BTreeMap<KeyId, RuleUse> = rules.into_iter().map(|r| (r.voice.clone(), r)).collect();
    once.into_iter()
        .map(|(voice, r)| {
            let answer =
                document(r.digest()).map_or(Answer::Unknown, |d| d.says(r.settings(), question));
            (voice, answer)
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
    let rules = answered(named, says);
    if holds(&counting(&rules, false)) {
        Answer::Yes
    } else if rules.values().any(|a| *a == Answer::Unknown) && holds(&counting(&rules, true)) {
        Answer::Unknown
    } else {
        Answer::No
    }
}

/// What each of these rules says. One that `says` leaves out, or lists twice, is unknown.
fn answered(named: impl IntoIterator<Item = RuleUse>, says: &Says) -> BTreeMap<KeyId, Answer> {
    let mut rules: BTreeMap<KeyId, Answer> = BTreeMap::new();
    for (voice, answer) in says {
        rules
            .entry(voice.clone())
            .and_modify(|said| *said = Answer::Unknown)
            .or_insert(*answer);
    }
    for r in named {
        rules.entry(r.voice).or_insert(Answer::Unknown);
    }
    rules
}

/// Nobody's key is named like a rule: a name like that is a rule's, whoever hands it over.
pub(crate) fn is_key(name: &str) -> bool {
    !name.starts_with(RULE_PREFIX)
}

/// These keys with these rules beside them. Whatever was handed over as a key under the name of a
/// rule is left out. Lean: `keysAmong`.
fn beside(keys: &[KeyId], rules: &[KeyId]) -> Vec<KeyId> {
    let keys = keys.iter().filter(|k| is_key(k));
    keys.chain(rules).cloned().collect()
}

/// The rules that say yes, and those that might.
fn counting(rules: &BTreeMap<KeyId, Answer>, might: bool) -> Vec<KeyId> {
    rules
        .iter()
        .filter(|(_, a)| **a == Answer::Yes || (might && **a == Answer::Unknown))
        .map(|(r, _)| r.clone())
        .collect()
}

/// Why the answer is [`Answer::Unknown`]: unknown rules that would make it a yes together, none of
/// them for nothing. Another set may do as well.
pub fn turns_on(
    named: impl IntoIterator<Item = RuleUse>,
    says: &Says,
    holds: impl Fn(&[KeyId]) -> bool,
) -> Vec<KeyId> {
    let mut rules = answered(named, says);
    let unknown: Vec<KeyId> = rules
        .iter()
        .filter(|(_, a)| **a == Answer::Unknown)
        .map(|(r, _)| r.clone())
        .collect();
    for rule in &unknown {
        rules.insert(rule.clone(), Answer::No);
        if !holds(&counting(&rules, true)) {
            rules.insert(rule.clone(), Answer::Unknown);
        }
    }
    rules.retain(|_, a| *a == Answer::Unknown);
    rules.into_keys().collect()
}

/// "Is it allowed, now?" in a law that uses rules. Of a time that no file can hold, nobody can tell.
/// Lean: `ruledAt`.
pub fn ruled_at(
    w: &World,
    now: u64,
    says: &Says,
    keys: &[KeyId],
    target: &str,
    act: &str,
) -> Answer {
    if now > LARGEST {
        return Answer::Unknown;
    }
    settle(w.rules(), says, |rules| {
        permits_at(w, now, &beside(keys, rules), target, act)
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
    if now > LARGEST {
        return Answer::Unknown;
    }
    let live = w.at(now);
    let ended = link.expires.is_some_and(|e| now > e);
    settle(live.rules(), says, |rules| {
        let mut link = link.clone();
        link.issuer = beside(&link.issuer, rules);
        !ended && permits_via(&live, keys, &link, target, act)
    })
}

/// "Do they speak?" in a law that uses rules: what is asked before it is changed.
/// Lean: `ruledSpeaks`.
pub fn ruled_speaks(w: &World, says: &Says, keys: &[KeyId], v: &Validator) -> Answer {
    let named = w.rules().into_iter().chain(v.rules());
    settle(named, says, |rules| speaks(w, &beside(keys, rules), v))
}

/// May these keys leave a grant that is held through rules? Whoever would pass if every rule said
/// yes may go. No rule is run, so none can keep anyone in and every reader agrees. One grant is
/// different: if its rules together would hold it with no key at all, it is as good as anyone's, so
/// only keys that hold it without any rule may leave it. Whether it is one is looked up in all the
/// laws in force, whatever the statement lists. Lean: `ruledLeave`.
pub fn ruled_leave(
    w: &World,
    left: &[Departure],
    domain: &str,
    keys: &[KeyId],
    s: &LeaveStatement,
) -> bool {
    let rules: Vec<KeyId> = w.rules().into_iter().map(|r| r.voice).collect();
    let may = |voices: &[KeyId]| may_leave(w, left, domain, voices, s);
    if !may(&beside(keys, &rules)) {
        return false;
    }
    let now = w.after(left);
    let held = now.law(&s.target).and_then(|law| {
        let same = |g: &&Grant| g.id == s.grant && g.since == s.since;
        law.grants.iter().find(same)
    });
    may(&beside(keys, &[])) || held.is_some_and(|g| !speaks(&now, &rules, &g.holder))
}

/// A way to do something: who must hold it, and the terms of the grant if it is one. A link or an
/// amount asks for those too.
type Way<'a> = (&'a Validator, String);

/// These ways as text with every level of every account they lead to, or, if only rules are
/// asked about, nothing where none stands anywhere in it.
fn written(w: &World, ways: Vec<Way>, only_rules: bool) -> String {
    let mut todo: Vec<&Validator> = ways.iter().map(|(v, _)| *v).collect();
    let mut ruled = false;
    let mut reached = BTreeMap::new();
    while let Some(v) = todo.pop() {
        ruled = ruled || !v.rules().is_empty();
        for (account, level) in v.accounts() {
            if let Some(law) = w.law(&account) {
                reached
                    .entry((account, level))
                    .or_insert_with(|| todo.push(law.validator(level)));
            }
        }
    }
    if only_rules && !ruled {
        return String::new();
    }
    let text = |v: &Validator| canonical(&crate::file::validator_json(v));
    let mut ways: Vec<String> = ways
        .into_iter()
        .map(|(v, terms)| format!("{} {terms}", text(v)))
        .collect();
    for (account, level) in reached.into_keys() {
        let door = w.accounts[&account].validator(level);
        ways.push(format!("{account:?} {} {}", level.name(), text(door)));
    }
    ways.join("\n")
}

pub(crate) const UNLISTED: &str = "any act not listed";
pub(crate) const LEAVING: &str = "leaving a grant";
pub(crate) const DOORS: [&str; 3] = ["changing its law", "cancelling a change", "recovery"];

/// The ways to change a law, in words, and who holds each. A rule is told which one it is asked
/// for, so each has its name. A law at its last revision has none.
fn doors(law: &Law) -> Vec<(&'static str, Vec<Way<'_>>)> {
    if !law.can_change() {
        return vec![];
    }
    let way = |v, name: &str| (v, name.to_owned());
    // whether a new key must prove that it is held, and which keys are not new
    let proves = if law.prove_new_keys {
        format!("{:?}", BTreeSet::from_iter(crate::signed::door_keys(law)))
    } else {
        String::new()
    };
    let waits = |v, delay| (v, format!("{delay} {proves}"));
    vec![
        (DOORS[0], vec![waits(&law.amend, law.amend_delay)]),
        (
            DOORS[1],
            vec![way(&law.amend, "law.amend"), way(&law.veto, "law.veto")],
        ),
        (DOORS[2], vec![waits(&law.recovery, law.recovery_delay)]),
    ]
}

/// What these keys, held together, come to be able to do from one world to the other, or no longer
/// can: on which account, what, and the answer in `after` with no rule asked. It looks at every act
/// a law names, at one that none does, and at the ways to change a law.
pub fn turned(before: &World, after: &World, keys: &[KeyId]) -> Vec<(AccountId, String, Answer)> {
    let laws = || before.accounts.values().chain(after.accounts.values());
    let acts: BTreeSet<String> = laws().flat_map(Law::named_acts).collect();
    let mut other = UNLISTED.to_owned();
    while acts.contains(&other) {
        other.push('!');
    }
    let asked = |w: &World, account: &str| -> Vec<Answer> {
        let act = |act: &String| {
            settle(w.rules(), &vec![], |rules| {
                permits(w, &[keys, rules].concat(), account, act)
            })
        };
        let named = w.law(account).map(doors).unwrap_or_default();
        let door = |what: &&str| {
            let mut answer = Answer::No;
            for (v, _) in named
                .iter()
                .filter(|(x, _)| x == what)
                .flat_map(|(_, ways)| ways)
            {
                answer = match (answer, ruled_speaks(w, &vec![], keys, v)) {
                    (Answer::Yes, _) | (_, Answer::Yes) => Answer::Yes,
                    (Answer::Unknown, _) | (_, Answer::Unknown) => Answer::Unknown,
                    _ => Answer::No,
                };
            }
            answer
        };
        let doors = DOORS.iter().map(door);
        acts.iter().chain([&other]).map(act).chain(doors).collect()
    };
    let what: Vec<&str> = acts
        .iter()
        .map(String::as_str)
        .chain([UNLISTED])
        .chain(DOORS)
        .collect();
    let accounts: BTreeSet<&AccountId> = before
        .accounts
        .keys()
        .chain(after.accounts.keys())
        .collect();
    let mut out = vec![];
    for account in accounts {
        let answers = asked(before, account)
            .into_iter()
            .zip(asked(after, account));
        for (what, (was, is)) in what.iter().zip(answers) {
            if was != is {
                out.push((account.clone(), (*what).to_owned(), is));
            }
        }
    }
    out
}

/// What may be decided by other rules in `after` than in `before`: another rule, other settings, or
/// the same one standing somewhere else, here or in an account this one leans on. For each, the
/// account and what, in words, for a preview: no reader can say from the laws alone what this
/// changes. It looks at how the laws are written, so it may name an act for which nothing changes; it
/// leaves none out.
pub fn rules_moved(before: &World, after: &World) -> Vec<(AccountId, String)> {
    moved(before, after, true)
}

/// Everything this change may decide otherwise, with a rule or without: also what no question about
/// who may do an act shows, as an amount, a link, a wait, a budget begun anew or a statement that has
/// to be fresh. On which account and what, as in [`rules_moved`].
pub fn decided_anew(before: &World, after: &World) -> Vec<(AccountId, String)> {
    moved(before, after, false)
}

fn covering<'a>(law: &'a Law, act: &'a str) -> impl Iterator<Item = &'a Grant> {
    let level = law.level_of(act);
    let grants = law.grants.iter();
    grants.filter(move |g| level != Level::Amend && g.covers(level, act))
}

fn moved(before: &World, after: &World, only_rules: bool) -> Vec<(AccountId, String)> {
    let written = |w: &World, ways: Vec<Way>| written(w, ways, only_rules);
    // A grant counts with all it says and its place: any edit makes it a new grant and ends its
    // links, and the first that fits is the one that pays.
    let terms = |g: &Grant| {
        let mut j = grant_json(g);
        if let Some(fields) = j.as_object_mut() {
            fields.retain(|k, _| k != "holder");
        }
        canonical(&j)
    };
    let by_act = |w: &World, account: &str, act: &str| {
        w.law(account).map_or(String::new(), |law| {
            // what else is paid from the same budgets counts too: it decides what is left of them
            let mut paid = vec![act];
            let mut known = BTreeSet::from([act]);
            let mut pays = BTreeSet::new();
            let mut next = 0;
            while let Some(act) = paid.get(next).copied() {
                next += 1;
                for g in covering(law, act).filter(|g| pays.insert(g.id.as_str())) {
                    for other in g.acts.iter().filter(|_| g.budget.is_some()) {
                        if known.insert(other) {
                            paid.push(other);
                        }
                    }
                }
            }
            let mut ways: Vec<Way> = vec![];
            for act in paid {
                let level = law.level_of(act);
                ways.push((law.validator(level), format!("{act:?} {}", level.name())));
            }
            let held = law.grants.iter().filter(|g| pays.contains(g.id.as_str()));
            ways.extend(held.map(|g| (&g.holder, terms(g))));
            written(w, ways)
        })
    };
    // who holds a grant may leave it, whether or not it reaches anything
    let by_leaving = |w: &World, account: &str| {
        w.law(account).map_or(String::new(), |law| {
            let mut held: Vec<&Grant> = law.grants.iter().collect();
            held.sort_by(|a, b| a.id.cmp(&b.id));
            let ways = held.into_iter();
            written(
                w,
                ways.map(|g| (&g.holder, format!("{:?} {}", g.id, g.since)))
                    .collect(),
            )
        })
    };
    let by_door = |w: &World, account: &str, what: &str| {
        let doors = w.law(account).map(doors).unwrap_or_default();
        let door = doors.into_iter().find(|(x, _)| *x == what);
        door.map_or(String::new(), |(_, ways)| written(w, ways))
    };
    let unlisted = |w: &World, account: &str| {
        w.law(account).map_or(String::new(), |law| {
            let level = law.default_level;
            written(w, vec![(law.validator(level), level.name().to_owned())])
        })
    };
    let laws = || before.accounts.iter().chain(&after.accounts);
    let acts: BTreeSet<String> = laws().flat_map(|(_, law)| law.named_acts()).collect();
    let accounts: BTreeSet<&AccountId> = laws().map(|(id, _)| id).collect();
    let mut out = vec![];
    for account in accounts {
        for act in &acts {
            if by_act(before, account, act) != by_act(after, account, act) {
                out.push((account.clone(), act.clone()));
            }
        }
        if unlisted(before, account) != unlisted(after, account) {
            out.push((account.clone(), UNLISTED.to_owned()));
        }
        for what in DOORS {
            if by_door(before, account, what) != by_door(after, account, what) {
                out.push((account.clone(), what.to_owned()));
            }
        }
        if by_leaving(before, account) != by_leaving(after, account) {
            out.push((account.clone(), LEAVING.to_owned()));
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
