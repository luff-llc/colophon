//! Which installed rules one question asks, and how many it may.
//!
//! A law may name thousands of rules, and whoever wrote it chose how long each takes. So a rule is
//! run only where it could turn the answer: it stands in a way to do the act that these keys would
//! pass if every rule said yes. Of those a reader runs [`MOST_ASKED`]; past that it cannot tell, as
//! with a rule it has no engine for. Homes and devices count alike, so they give the same answer.

use super::model_time;
use colophon_law::model::{self, KeyId};
use colophon_law::rules::{ask, settle, Answer, Question, RuleDocument, RuleUse, Says};
use colophon_law::{Validator, World};
use std::collections::{BTreeMap, BTreeSet};

/// The most rules run for one question. Each takes at most a few milliseconds.
pub(super) const MOST_ASKED: usize = 64;

/// The rules that stand in `v` or in anything it leans on, by the name each speaks under.
fn leaned_on(world: &World, v: &Validator) -> BTreeMap<KeyId, RuleUse> {
    let mut found = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut todo = vec![v];
    while let Some(v) = todo.pop() {
        found.extend(v.rules().into_iter().map(|rule| (rule.voice().to_owned(), rule)));
        for (account, level) in v.accounts() {
            if let Some(law) = world.law(&account) {
                if seen.insert((account, level)) {
                    todo.push(law.validator(level));
                }
            }
        }
    }
    found
}

/// Whether the keys would pass `v` with every rule it leans on saying yes.
pub(super) fn might_speak(world: &World, keys: &[KeyId], v: &Validator) -> bool {
    let voices = leaned_on(world, v).into_keys();
    model::speaks(world, &keys.iter().cloned().chain(voices).collect::<Vec<_>>(), v)
}

/// The ways to do `act` on `account`: whoever speaks at its level, and the grants that reach it.
pub(super) fn ways<'a>(world: &'a World, account: &str, act: &str) -> Vec<&'a Validator> {
    let Some(law) = world.law(account) else {
        return Vec::new();
    };
    let grants = law.grants.iter().filter(|g| g.reaches(law, act));
    std::iter::once(law.validator(law.level_of(act))).chain(grants.map(|g| &g.holder)).collect()
}

/// One question about what keys may do.
pub(super) struct Asking<'a> {
    pub world: &'a World,
    pub keys: &'a [KeyId],
    /// Every validator that could let them.
    pub ways: Vec<&'a Validator>,
    pub account: &'a str,
    pub act: &'a str,
    pub at_ms: i64,
}

impl Asking<'_> {
    /// The rules that could turn the answer.
    fn that_matter(&self) -> Vec<RuleUse> {
        let mut found = BTreeMap::new();
        for way in &self.ways {
            let rules = leaned_on(self.world, way);
            if !rules.is_empty()
                && !model::speaks(self.world, self.keys, way)
                && might_speak(self.world, self.keys, way)
            {
                found.extend(rules);
            }
        }
        found.into_values().collect()
    }

    /// What the rules that could turn the answer say. One that is not listed cannot turn it.
    pub(super) fn says(&self, document: impl Fn(&str) -> Option<RuleDocument>) -> Says {
        let rules = self.that_matter();
        if rules.len() > MOST_ASKED {
            return rules.iter().map(|rule| (rule.voice().to_owned(), Answer::Unknown)).collect();
        }
        let question = Question {
            act: self.act.to_owned(),
            account: self.account.to_owned(),
            at: model_time(self.at_ms),
        };
        ask(rules, document, &question)
    }

    /// The answer, where `holds` gives it for these voices beside the keys. No rule is run where
    /// the keys pass without one, or would not with all of them.
    pub(super) fn answer(
        &self,
        document: impl Fn(&str) -> Option<RuleDocument>,
        holds: impl Fn(&[KeyId]) -> bool,
    ) -> Answer {
        if holds(&[]) {
            return Answer::Yes;
        }
        settle([], &self.says(document), holds)
    }
}
