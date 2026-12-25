//! What the rules an account installed say, and what is decided with them.
//!
//! A law names a rule by the digest of its document. The entry that first brings a law naming it
//! carries the document (`rules`), and the history keeps it, so every reader has it. A reader that
//! cannot run a rule answers only where the rule cannot matter: an entry that turns on it is from
//! a newer format, and a record that turns on it is held alone.
//!
//! A rule never makes a key a reader. Who holds a namespace's keys cannot depend on the hour, so
//! wherever that is asked a rule counts as no.

use super::{asking, model_time, State};
use crate::v05::{bad_signature, malformed, require, Failure, Result};
use colophon_law::evidence;
use colophon_law::leaving::{permits_joint, JointStatement};
use colophon_law::model::{self, KeyId, Signed, Statement};
use colophon_law::rules::{Answer, RuleDocument, RuleUse, Says};
use colophon_law::{Law, Level, Validator, World};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// How many rules one law may ask, each with its settings.
pub const RULES: usize = 64;

/// What a rule in the law's `amend` is asked: about a change made at once, proposed or enacted,
/// and about taking one back.
pub const LAW_AMEND: &str = "law.amend";
/// The same of `recovery`.
pub const LAW_RECOVER: &str = "law.recover";
/// The same of `veto`.
pub const LAW_VETO: &str = "law.veto";

/// What the law is asked about a set of signers, and with what in view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asked {
    /// Whether they may at this time: by the grants live then, and by what its rules say of it.
    At(i64),
    /// Whether they may at any time: by no grant that has an end and without a rule. The time is
    /// the entry's own, for what it says of others.
    AtAnyTime(i64),
    /// Whether they might from this time on: by the grants live now, if every rule said yes.
    MightFrom(i64),
}

impl From<i64> for Asked {
    fn from(ms: i64) -> Self {
        Self::At(ms)
    }
}

impl Asked {
    pub(in crate::v05::history) fn ms(self) -> i64 {
        match self {
            Self::At(ms) | Self::AtAnyTime(ms) | Self::MightFrom(ms) => ms,
        }
    }

    /// The second at which a grant has to be live to count.
    pub(super) fn grants(self) -> u64 {
        match self {
            Self::AtAnyTime(_) => u64::MAX,
            Self::At(ms) | Self::MightFrom(ms) => model_time(ms),
        }
    }
}

/// The rules a history carried, by digest. Stored as their documents alone.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Rules(Arc<BTreeMap<String, RuleDocument>>);

impl Rules {
    fn of(documents: impl IntoIterator<Item = RuleDocument>) -> Self {
        Self(Arc::new(documents.into_iter().map(|d| (d.digest().to_owned(), d)).collect()))
    }

    pub(super) fn extend(&mut self, more: &Self) {
        if more.0.keys().any(|digest| !self.0.contains_key(digest)) {
            let more = more.0.iter().map(|(digest, d)| (digest.clone(), d.clone()));
            Arc::make_mut(&mut self.0).extend(more);
        }
    }
}

impl Serialize for Rules {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_seq(self.0.values().map(RuleDocument::to_json))
    }
}

impl<'de> Deserialize<'de> for Rules {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let documents: std::result::Result<Vec<_>, _> =
            Vec::<Value>::deserialize(d)?.iter().map(RuleDocument::read).collect();
        documents.map(Self::of).map_err(serde::de::Error::custom)
    }
}

/// The digests these laws name rules by.
fn named<'a>(laws: impl IntoIterator<Item = &'a Law>) -> BTreeSet<String> {
    laws.into_iter()
        .flat_map(Law::rules)
        .map(|rule| rule.digest().to_owned())
        .collect()
}

/// These rules as if each said yes: what the law could allow at some hour.
pub(crate) fn willing(rules: impl IntoIterator<Item = RuleUse>) -> Vec<KeyId> {
    rules.into_iter().map(|rule| rule.voice().to_owned()).collect()
}

/// Why a reader cannot tell, for whoever is refused.
pub const RULE_NOT_RUN: &str = "it turns on an installed rule this version cannot run";

pub(crate) fn cannot_tell() -> Failure {
    Failure::NewerFormat(RULE_NOT_RUN.into())
}

/// Yes or no, or a failure where a rule this reader cannot run decides.
pub(crate) fn decided(answer: Answer) -> Result<bool> {
    match answer {
        Answer::Yes => Ok(true),
        Answer::No => Ok(false),
        Answer::Unknown => Err(cannot_tell()),
    }
}

fn saying(says: &Says, which: impl Fn(Answer) -> bool) -> Vec<KeyId> {
    says.iter()
        .filter(|(_, answer)| which(*answer))
        .map(|(voice, _)| voice.clone())
        .collect()
}

impl State {
    fn rule(&self, digest: &str) -> Option<RuleDocument> {
        let kept = [&self.constitution.rules, &self.libraries.rules];
        kept.into_iter().find_map(|rules| rules.0.get(digest)).cloned()
    }

    /// The answer about an ordinary act on `account`, asking only the rules that could turn it.
    fn settled(
        &self,
        world: &World,
        ways: Vec<&Validator>,
        keys: &[String],
        (account, act, asked): (&str, &str, Asked),
        holds: impl Fn(&[KeyId]) -> bool,
    ) -> Answer {
        match asked {
            Asked::AtAnyTime(_) if holds(&[]) => Answer::Yes,
            Asked::MightFrom(_) if holds(&willing(world.rules())) => Answer::Yes,
            Asked::AtAnyTime(_) | Asked::MightFrom(_) => Answer::No,
            Asked::At(at_ms) => {
                asking::Asking { world, keys, ways, account, act, at_ms }.answer(|digest| self.rule(digest), holds)
            }
        }
    }

    /// Whether these keys may do `act` in this library, as far as this reader can tell.
    pub fn answer_at(&self, keys: &[String], act: &str, asked: impl Into<Asked>) -> Answer {
        self.answer_in(self.account().as_str(), keys, act, asked)
    }

    /// The same in the library or an account it owns.
    pub(crate) fn answer_in(&self, account: &str, keys: &[String], act: &str, asked: impl Into<Asked>) -> Answer {
        let (world, asked) = (self.world(), asked.into());
        self.settled(&world, asking::ways(&world, account, act), keys, (account, act, asked), |rules| {
            model::permits_at(&world, asked.grants(), &[keys, rules].concat(), account, act)
        })
    }

    /// As [`State::permits_at`], for an entry: one that turns on a rule this version cannot run
    /// is from a newer format.
    pub(crate) fn decides_at(&self, keys: &[String], act: &str, asked: impl Into<Asked>) -> Result<bool> {
        decided(self.answer_at(keys, act, asked))
    }

    /// Whether the keys may by themselves, whatever a rule says: what makes a reader.
    pub(crate) fn permits_by_keys(&self, keys: &[String], act: &str, asked: impl Into<Asked>) -> bool {
        let me = self.account().as_str();
        model::permits_at(&self.world(), asked.into().grants(), keys, me, act)
    }

    /// Whether the keys might at some hour: with every rule saying yes.
    pub(super) fn permits_at_some_hour(&self, keys: &[String], act: &str, at_ms: i64) -> bool {
        let world = self.world();
        let all = [keys, &willing(world.rules())].concat();
        model::permits_at(&world, model_time(at_ms), &all, self.account().as_str(), act)
    }

    /// Whether the keys speak for the law's `amend`, `recovery` or `veto`, asked as
    /// [`LAW_AMEND`], [`LAW_RECOVER`] or [`LAW_VETO`]. `world` is this library's, or as much of
    /// it as a statement saw.
    pub(super) fn speaks_in(&self, world: &World, keys: &[String], act: &str, asked: Asked) -> Answer {
        let law = self.law_in_force();
        let door: &Validator = match act {
            LAW_RECOVER => &law.recovery,
            LAW_VETO => &law.veto,
            _ => &law.amend,
        };
        self.settled(world, vec![door], keys, (self.account().as_str(), act, asked), |rules| {
            model::speaks(world, &[keys, rules].concat(), door)
        })
    }

    /// Whether the keys may take a waiting change back.
    pub(super) fn cancels_in(&self, world: &World, keys: &[String], asked: Asked) -> Answer {
        let answers = [LAW_AMEND, LAW_VETO].map(|act| self.speaks_in(world, keys, act, asked));
        [Answer::Yes, Answer::Unknown]
            .into_iter()
            .find(|answer| answers.contains(answer))
            .unwrap_or(Answer::No)
    }

    /// Whether the keys may change the law, recover it or take a waiting change back.
    pub(crate) fn speaks_at(&self, keys: &[String], act: &str, asked: impl Into<Asked>) -> Answer {
        if act == LAW_VETO {
            return self.cancels_in(&self.world(), keys, asked.into());
        }
        self.speaks_in(&self.world(), keys, act, asked.into())
    }

    /// Whether the keys may give this library's place to a successor, as its `amend` says.
    pub(crate) fn may_combine(&self, keys: &[String], asked: impl Into<Asked>) -> Result<bool> {
        decided(self.speaks_at(keys, LAW_AMEND, asked))
    }

    /// Whether what `signed` states is allowed: an ordinary act, by those who signed exactly that.
    pub(super) fn answer_statement(&self, signed: &[Signed], s: &Statement, asked: impl Into<Asked>) -> Answer {
        let model::What::Act(act) = &s.what else {
            return Answer::No;
        };
        let (world, asked) = (self.world(), asked.into());
        let keys: Vec<KeyId> = signed.iter().map(|one| one.key.clone()).collect();
        self.settled(&world, asking::ways(&world, &s.target, act), &keys, (&s.target, act, asked), |rules| {
            let voices = rules.iter().map(|rule| Signed { key: rule.clone(), statement: s.clone() });
            let all: Vec<Signed> = signed.iter().cloned().chain(voices).collect();
            model::permits_statement(&world, asked.grants(), evidence::DOMAIN, &all, s)
        })
    }

    /// Whether every part of a joint act is allowed, each part's rules asked about that part.
    pub(super) fn answer_joint(&self, keys: &[String], s: &JointStatement, at_ms: i64) -> Answer {
        let world = self.world();
        if s.parts.is_empty() || !s.parts.windows(2).all(|two| two[0].0 < two[1].0) {
            return Answer::No;
        }
        let mut all = Answer::Yes;
        for (account, act) in &s.parts {
            let part = JointStatement { parts: vec![(account.clone(), act.clone())], ..s.clone() };
            let ways = asking::ways(&world, account, act);
            let answer = self.settled(&world, ways, keys, (account, act, at_ms.into()), |rules| {
                let keys = [keys, rules].concat();
                permits_joint(&world, model_time(at_ms), evidence::DOMAIN, &keys, &part)
            });
            match answer {
                Answer::Yes => {}
                Answer::No => return Answer::No,
                Answer::Unknown => all = Answer::Unknown,
            }
        }
        all
    }

    /// What `found` gives for these signers with the rules that say yes beside them, if the rules
    /// this reader cannot run would not change it.
    pub(super) fn with_rules<T: PartialEq>(
        &self,
        signers: &[String],
        act: &str,
        asked: Asked,
        found: impl Fn(&[String]) -> Result<T>,
    ) -> Result<T> {
        let world = self.world();
        let with = |voices: Vec<KeyId>| found(&[signers, &voices].concat());
        let alone = with(vec![]);
        let rules = world.rules();
        if rules.is_empty() || matches!(asked, Asked::AtAnyTime(_)) {
            return alone;
        }
        let willing = with(willing(rules));
        if alone.as_ref().ok() == willing.as_ref().ok() || matches!(asked, Asked::MightFrom(_)) {
            return willing;
        }
        let account = self.account().as_str();
        let ways = asking::ways(&world, account, act);
        let asking = asking::Asking { world: &world, keys: signers, ways, account, act, at_ms: asked.ms() };
        let says = asking.says(|digest| self.rule(digest));
        let sure = with(saying(&says, |a| a == Answer::Yes));
        if says.iter().any(|(_, a)| *a == Answer::Unknown) {
            let might = with(saying(&says, |a| a != Answer::No));
            if sure.as_ref().ok() != might.as_ref().ok() {
                return Err(cannot_tell());
            }
        }
        sure
    }

    /// The rules an entry brings (`rules`, by digest): exactly documents its laws name, and every
    /// one of those the history has not carried yet.
    pub(super) fn carried_rules<'a>(
        &self,
        value: Option<&Value>,
        laws: impl IntoIterator<Item = &'a Law>,
    ) -> Result<Rules> {
        let mut carried = Vec::new();
        let laws: Vec<&Law> = laws.into_iter().collect();
        // A question may ask every rule of every law it meets, so no law makes that costly.
        require(
            laws.iter().all(|law| {
                let uses: BTreeSet<_> = law.rules().iter().map(|r| r.voice().to_owned()).collect();
                uses.len() <= RULES
            }),
            "a law asks at most 64 rules",
        )?;
        let named = named(laws);
        if let Some(value) = value {
            let documents = value.as_object().filter(|documents| !documents.is_empty());
            let documents = documents.ok_or_else(|| malformed("expected rules by digest"))?;
            for (digest, document) in documents {
                let document = RuleDocument::read(document).map_err(|e| malformed(e.0))?;
                require(document.digest() == digest, "a rule under another digest")?;
                require(named.contains(digest), "a rule no law here names")?;
                carried.push(document);
            }
        }
        let carried = Rules::of(carried);
        require(
            named
                .iter()
                .all(|rule| carried.0.contains_key(rule) || self.constitution.rules.0.contains_key(rule)),
            "the entry names a rule and does not carry its document",
        )?;
        Ok(carried)
    }

    /// The `rules` field for an entry with these laws: of `documents`, those it has to carry.
    pub(super) fn rules_to_carry<'a>(
        &self,
        documents: &[Value],
        laws: impl IntoIterator<Item = &'a Law>,
    ) -> Result<Option<Value>> {
        let offered: std::result::Result<Vec<_>, _> =
            documents.iter().map(RuleDocument::read).collect();
        let offered = Rules::of(offered.map_err(|e| malformed(e.0))?);
        let mut fields = serde_json::Map::new();
        for digest in named(laws) {
            if self.constitution.rules.0.contains_key(&digest) {
                continue;
            }
            let document = offered.0.get(&digest).ok_or_else(|| {
                malformed("the rules name a program this library does not have yet: bring its document")
            })?;
            fields.insert(digest, document.to_json());
        }
        crate::v05::require(
            self.is_v1() || fields.is_empty(),
            "apps from before 1.0 can't read a law that asks a rule, and would stop syncing this whole library: \
             move the library to 1.0 first (colophon upgrade)",
        )?;
        Ok((!fields.is_empty()).then_some(Value::Object(fields)))
    }

    /// The documents of the rules this history carried, by digest.
    pub fn rule_documents(&self) -> impl Iterator<Item = &RuleDocument> {
        self.constitution.rules.0.values()
    }
}

/// Whether nobody but these rules is needed to speak for `v`.
pub(super) fn ruled_open(v: &Validator) -> bool {
    v.speaks_with(&willing(v.rules()), &|_: &str, _: Level| false)
}

/// `yes`, or the refusal, or that this reader cannot tell.
pub(in crate::v05::history) fn permitted(answer: Answer, refusal: &str) -> Result<()> {
    if decided(answer)? {
        return Ok(());
    }
    Err(bad_signature(refusal))
}
