//! What an account installs. Lean `Modules.lean`.
//!
//! A module is a document. It may bring any of these:
//!
//! * `kinds`: the records it keeps, by namespace. They belong to the account and stay when the
//!   module goes.
//! * `translations`: how records of one kind read as records of another, each by its name. They are
//!   documents of `conformance/translation`, kept in the library like its other records.
//! * `agent`: what an agent that works for it is told and may touch.
//! * `rules`: programs its grants are held to, each a [`RuleDocument`], by a name used only here.
//! * `asks`: what it wants to do. Whoever installs it says which key or account does it.
//!
//! ```json
//! { "format": "colophon/module/1", "name": "scribe", "about": "Tidies notes in office hours",
//!   "kinds": { "notes.tidy": [ ... ] },
//!   "rules": { "hours": { "format": "colophon/rule/1", "engine": "cedar/4", "source": "..." } },
//!   "asks": [
//!     { "id": "read", "acts": ["notes.read"] },
//!     { "id": "write", "acts": ["notes.write"], "rules": { "hours": { "from": 9, "to": 17 } } } ] }
//! ```
//!
//! A module that fits more than one app does not name the section it works in: `@` where a namespace
//! or an act begins is the section it is put into (`@`, `@.tidy`, `@.write`),
//! in translations too, also in the kind a rule makes a `ref` to. A `ref` written out
//! as a value names its namespace in full. The document and its
//! digest are the same everywhere, and its mark says where it went (`module:scribe@stock/`).
//!
//! A translation and an agent are kept here as they are written. Their own readers judge them, and
//! whoever installs the module asks those before anything is signed.
//!
//! Only the asks and the rules touch the law, as grants whose ids begin with the module's mark
//! (`module:scribe/`). So putting a module in, upgrading it and taking it out are ordinary changes
//! of law. None of its code runs at that moment, so it cannot refuse to leave.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::{refuse, Refused};
use crate::evidence::canonical;
use crate::file::{act_names, check_law, name, only_fields, parse_level, FileError};
use crate::model::{Act, Grant, Law, Level, Validator};
use crate::rules::{RuleDocument, RuleUse};

pub const MODULE_FORMAT: &str = "colophon/module/1";

/// One thing a module wants to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    pub id: String,
    pub acts: Vec<Act>,
    pub pass_on: bool,
    pub reach: Level,
    /// The rules it holds itself to, by their name in the module, and the settings it suggests.
    pub rules: BTreeMap<String, Value>,
}

/// A module's document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    pub name: String,
    pub about: String,
    pub kinds: Map<String, Value>,
    pub translations: Map<String, Value>,
    pub agent: Option<Map<String, Value>>,
    pub rules: BTreeMap<String, RuleDocument>,
    pub asks: Vec<Ask>,
    /// The section it was put into, if it leaves that open.
    pub section: Option<String>,
    /// The SHA-256 of its canonical text: which module this is, whatever it calls itself.
    pub digest: String,
}

/// Whether an act on the library itself begins as `section` does: there `@.amend` would be one (`law.amend`).
fn is_the_librarys(section: &str) -> bool {
    let first = |act: &'static str| act.split('.').next();
    let acts = super::named::ACTS.into_iter().chain(super::validators::UPKEEP_ACTS);
    acts.chain(["law", "colophon"]).any(|act| section.split('.').next() == first(act))
}

/// A name that can stand in a grant's id and on a command line.
fn plain_name(s: &str) -> Result<(), FileError> {
    let ok = s.len() <= 64
        && s.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'.'));
    if ok {
        Ok(())
    } else {
        Err(FileError(format!(
            "\"{s}\" is not a usable name: lowercase letters, digits, '-' and '.', starting with a letter or digit, at most 64"
        )))
    }
}

fn object<'a>(j: Option<&'a Value>, what: &str) -> Result<Vec<(&'a String, &'a Value)>, FileError> {
    match j {
        None => Ok(vec![]),
        Some(j) => Ok(crate::file::obj(j, what)?.iter().collect()),
    }
}

fn ask(j: &Value, rules: &BTreeMap<String, RuleDocument>) -> Result<Ask, FileError> {
    let m = crate::file::obj(j, "an ask")?;
    only_fields(m, &["id", "acts", "passOn", "reach", "rules"], "an ask")?;
    let id = name(m.get("id").unwrap_or(&Value::Null), "an ask's \"id\"")?;
    plain_name(&id)?;
    let acts = act_names(m.get("acts"))?;
    let pass_on = match m.get("passOn") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(other) => {
            return Err(FileError(format!(
                "\"passOn\" must be true or false, got {other}"
            )))
        }
    };
    let mut held_to = BTreeMap::new();
    for (rule, with) in object(m.get("rules"), "an ask's \"rules\"")? {
        let Some(document) = rules.get(rule) else {
            return Err(FileError(format!(
                "ask {id} names a rule \"{rule}\" the module does not bring"
            )));
        };
        RuleUse::new(document.digest(), with)?;
        held_to.insert(rule.clone(), with.clone());
    }
    Ok(Ask {
        id,
        acts,
        pass_on,
        reach: m.get("reach").map_or(Ok(Level::Use), parse_level)?,
        rules: held_to,
    })
}

impl Module {
    pub fn read(j: &Value) -> Result<Module, FileError> {
        let m = crate::file::obj(j, "a module")?;
        only_fields(
            m,
            &[
                "format",
                "name",
                "about",
                "kinds",
                "translations",
                "agent",
                "rules",
                "asks",
            ],
            "a module",
        )?;
        if m.get("format").and_then(Value::as_str) != Some(MODULE_FORMAT) {
            return Err(FileError(format!(
                "not a module this reader knows: \"format\" must be \"{MODULE_FORMAT}\""
            )));
        }
        let own = name(m.get("name").unwrap_or(&Value::Null), "a module's \"name\"")?;
        plain_name(&own)?;
        let mut kinds = Map::new();
        for (ns, documents) in object(m.get("kinds"), "\"kinds\"")? {
            if !documents.is_array() {
                return Err(FileError(format!("the kinds of {ns} must be a list")));
            }
            kinds.insert(ns.clone(), documents.clone());
        }
        let mut translations = Map::new();
        for (called, document) in object(m.get("translations"), "\"translations\"")? {
            if document.get("name").and_then(Value::as_str) != Some(called) {
                return Err(FileError(format!(
                    "the translation {called} calls itself something else"
                )));
            }
            translations.insert(called.clone(), document.clone());
        }
        let agent = match m.get("agent") {
            None => None,
            Some(agent) => Some(crate::file::obj(agent, "\"agent\"")?.clone()),
        };
        let mut rules = BTreeMap::new();
        for (rule, document) in object(m.get("rules"), "\"rules\"")? {
            plain_name(rule)?;
            rules.insert(rule.clone(), RuleDocument::read(document)?);
        }
        let mut asks: Vec<Ask> = vec![];
        for a in m
            .get("asks")
            .map_or(Some(&[][..]), |a| a.as_array().map(Vec::as_slice))
            .ok_or_else(|| FileError("\"asks\" must be a list".into()))?
        {
            let a = ask(a, &rules)?;
            if asks.iter().any(|b| b.id == a.id) {
                return Err(FileError(format!("two asks are called {}", a.id)));
            }
            asks.push(a);
        }
        Ok(Module {
            name: own,
            about: m
                .get("about")
                .map_or(Ok(String::new()), |a| name(a, "\"about\""))?,
            kinds,
            translations,
            agent,
            rules,
            asks,
            section: None,
            digest: crate::evidence::digest(canonical(j).as_bytes()),
        })
    }

    /// The module an act's arguments name: the document, `module`, in the section `into` where it
    /// leaves that open.
    pub fn of(args: &Value) -> Result<Module, Refused> {
        let module = Module::read(&args["module"]).map_err(|e| Refused(e.0))?;
        match args.get("into") {
            None => Ok(module),
            Some(Value::String(section)) => module.put_into(section),
            Some(_) => refuse("\"into\" is a section's name"),
        }
    }

    /// Whether it leaves open which section it works in.
    pub fn is_open(&self) -> bool {
        let ends = self.translations.values().flat_map(|t| {
            let rules = t["fields"].as_object().into_iter().flatten();
            let refs = rules.map(|(_, rule)| &rule["ref"]);
            [&t["from"], &t["to"]].into_iter().chain(refs)
        });
        let sections = ends.filter_map(|end| end["namespace"].as_str());
        let acts = self.asks.iter().flat_map(|a| &a.acts);
        (self
            .kinds
            .keys()
            .chain(acts)
            .map(String::as_str)
            .chain(sections))
        .any(|s| s.starts_with('@'))
    }

    /// The module as it is in this section.
    pub fn put_into(mut self, section: &str) -> Result<Module, Refused> {
        if !is_section(section) {
            return refuse(format!("{section:?} is not a section a module can go into"));
        }
        if is_the_librarys(section) {
            return refuse(format!(
                "{section:?} begins like the library's own acts, so what a module asks for there could \
                 be read as one: choose another section"
            ));
        }
        if !self.is_open() {
            return refuse(format!("{} names the sections it works in", self.name));
        }
        let mut kinds = Map::new();
        for (ns, documents) in std::mem::take(&mut self.kinds) {
            let ns = placed(&ns, section)?;
            if kinds.contains_key(&ns) {
                return refuse(format!("{} brings the kinds of {ns} twice", self.name));
            }
            kinds.insert(ns, documents);
        }
        self.kinds = kinds;
        for act in self.asks.iter_mut().flat_map(|a| &mut a.acts) {
            *act = placed(act, section)?;
        }
        for t in self.translations.values_mut() {
            let Some(t) = t.as_object_mut() else { continue };
            for (part, v) in t {
                // Both ends, and the kinds that rules make refs to.
                let kinds: Vec<&mut Value> = match (part.as_str(), v) {
                    ("from" | "to", end) => vec![end],
                    ("fields", Value::Object(rules)) => rules
                        .values_mut()
                        .filter_map(|rule| rule.get_mut("ref"))
                        .collect(),
                    _ => vec![],
                };
                for kind in kinds {
                    if let Some(Value::String(ns)) = kind.get_mut("namespace") {
                        *ns = placed(ns, section)?;
                    }
                }
            }
        }
        self.section = Some(section.to_owned());
        Ok(self)
    }

    /// What an account calls it: its name, and the section it was put into.
    pub fn called(&self) -> String {
        match &self.section {
            Some(section) => format!("{}@{section}", self.name),
            None => self.name.clone(),
        }
    }

    /// What its grants' ids begin with. Two versions of one module share it, so putting the later
    /// one in replaces the earlier.
    pub fn mark(&self) -> String {
        mark(&self.called())
    }

    /// The grants it gets when `actor` does its asks. `settings` replaces what the module suggests,
    /// field by field, for each of its rules.
    pub fn grants(
        &self,
        actor: &Validator,
        settings: &BTreeMap<String, Map<String, Value>>,
    ) -> Result<Vec<Grant>, Refused> {
        self.grants_over(actor, settings, &[])
    }

    /// [`Self::grants`] for a later version of what `law` has: what a rule of an ask was set to
    /// stays, for each setting the new version still has, unless `settings` says otherwise.
    pub fn upgraded_grants(
        &self,
        law: &Law,
        actor: &Validator,
        settings: &BTreeMap<String, Map<String, Value>>,
    ) -> Result<Vec<Grant>, Refused> {
        self.grants_over(actor, settings, &law.grants)
    }

    fn grants_over(
        &self,
        actor: &Validator,
        settings: &BTreeMap<String, Map<String, Value>>,
        had: &[Grant],
    ) -> Result<Vec<Grant>, Refused> {
        if self.is_open() {
            return refuse(format!("{} has to be put into a section", self.name));
        }
        if let Some(rule) = settings.keys().find(|r| !self.rules.contains_key(*r)) {
            return refuse(format!("{} brings no rule called {rule}", self.name));
        }
        if let Some(rule) = settings
            .keys()
            .find(|r| self.asks.iter().all(|a| !a.rules.contains_key(*r)))
        {
            return refuse(format!(
                "nothing {} asks for is held to its rule {rule}, so there is nothing to set",
                self.name
            ));
        }
        let mut out = vec![];
        for a in &self.asks {
            let mut holder = actor.clone();
            let id = format!("{}{}", self.mark(), a.id);
            let used: Vec<RuleUse> =
                had.iter().filter(|g| g.id == id).flat_map(|g| g.holder.rules()).collect();
            for (rule, suggested) in &a.rules {
                let mut with = suggested.as_object().cloned().unwrap_or_default();
                // The law names a rule by its code, so other code is the same rule only where
                // there is one before and one after.
                let digest = self.rules[rule].digest();
                let same: Vec<&RuleUse> = used.iter().filter(|u| u.digest() == digest).collect();
                let before = match (same.as_slice(), used.as_slice()) {
                    ([one], _) => Some(*one),
                    ([], [one]) if a.rules.len() == 1 => Some(one),
                    _ => None,
                };
                for (field, value) in before.and_then(|u| u.settings().as_object()).into_iter().flatten() {
                    if let Some(kept) = with.get_mut(field) {
                        *kept = value.clone();
                    }
                }
                with.extend(settings.get(rule).cloned().unwrap_or_default());
                let used = RuleUse::new(self.rules[rule].digest(), &Value::Object(with))
                    .map_err(|e| Refused(e.0))?;
                holder = Validator::both(holder, Validator::Rule(used));
            }
            out.push(Grant {
                id,
                holder,
                acts: a.acts.clone(),
                pass_on: a.pass_on,
                expires: None,
                reach: a.reach,
                since: 0,
                cap: None,
                budget: None,
            });
        }
        Ok(out)
    }
}

/// Words of lowercase letters, digits and `_`, with a dot between them, and none of Colophon's own.
fn is_section(s: &str) -> bool {
    let word = |w: &str| {
        !w.is_empty()
            && w.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
    };
    s.len() <= 128 && s.split('.').all(word) && s.split('.').next() != Some("colophon")
}

/// A namespace or an act in the section it is put into: `@` where it begins is the section.
pub fn placed(name: &str, section: &str) -> Result<String, Refused> {
    match name.strip_prefix('@') {
        None => Ok(name.to_owned()),
        Some(rest) if rest.is_empty() || rest.starts_with('.') => Ok(format!("{section}{rest}")),
        Some(_) => refuse(format!(
            "{name:?} names no section: '@' stands alone or before a dot"
        )),
    }
}

/// `RULE.FIELD=VALUE`, by rule. A value that reads as JSON is that; anything else is text.
/// A rule's name may have dots in it, so the longest one the module brings is meant.
pub fn settings_given<S: AsRef<str>>(
    module: &Module,
    given: impl IntoIterator<Item = S>,
) -> Result<BTreeMap<String, Map<String, Value>>, FileError> {
    let mut out: BTreeMap<String, Map<_, _>> = BTreeMap::new();
    for given in given {
        let given = given.as_ref();
        let (name, value) = given
            .split_once('=')
            .ok_or_else(|| FileError(format!("--set takes RULE.FIELD=VALUE, got {given}")))?;
        let (rule, field) = module
            .rules
            .keys()
            .filter_map(|rule| Some((rule, name.strip_prefix(rule.as_str())?.strip_prefix('.')?)))
            .max_by_key(|(rule, _)| rule.len())
            .ok_or_else(|| {
                FileError(format!("{} brings no rule that {name} is a setting of", module.name))
            })?;
        let value = crate::file::parse_json(value).unwrap_or_else(|_| value.into());
        out.entry(rule.clone())
            .or_default()
            .insert(field.to_owned(), value);
    }
    Ok(out)
}

/// The grants a module has in this law.
pub fn grants_of<'a>(law: &'a Law, name: &str) -> impl Iterator<Item = &'a Grant> {
    let mark = mark(name);
    law.grants.iter().filter(move |g| g.id.starts_with(&mark))
}

/// `v` without the rules set beside it by [`Module::grants`].
fn without_rules(v: &Validator) -> &Validator {
    match v {
        Validator::Both(who, rule) if matches!(**rule, Validator::Rule(_)) => without_rules(who),
        v => v,
    }
}

/// Who does what an installed module asks for. Refused if the law does not have the module, or its
/// grants, edited since, name more than one.
pub fn actor(law: &Law, name: &str) -> Result<Validator, Refused> {
    let mut who = grants_of(law, name).map(|g| without_rules(&g.holder));
    let Some(first) = who.next() else {
        return refuse(format!("no module {name} is installed here"));
    };
    if who.any(|other| other != first) {
        return refuse(format!("the grants of {name} name more than one holder: say who does what it asks for"));
    }
    Ok(first.clone())
}

/// `module:NAME/`, where `NAME` is what [`Module::called`] says.
pub fn mark(name: &str) -> String {
    format!("module:{name}/")
}

/// The name in `module:NAME/`. No mark is the beginning of another and none is empty, so taking one
/// module out never takes a grant of another with it. Lean: `isMark`.
fn marked(mark: &str) -> Option<&str> {
    let name = mark.strip_prefix("module:")?.strip_suffix('/')?;
    (!name.is_empty() && !name.contains('/')).then_some(name)
}

/// Which modules have grants in this law, by name.
pub fn installed(law: &Law) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for g in &law.grants {
        let name = g.id.find('/').and_then(|end| marked(&g.id[..=end]));
        if let Some(name) = name {
            if !out.iter().any(|n| n == name) {
                out.push(name.to_owned());
            }
        }
    }
    out
}

/// The law with these grants in place of whatever carried this mark: putting a module in, or
/// upgrading it. The first grant that fits is the one that pays, so a grant the module had keeps its
/// place and what is new comes last. Refused if the mark is not one, a grant does not carry it, two
/// share an id, or no law file could hold the result.
/// Lean: `Law.putIn`.
pub fn with_module(law: &Law, mark: &str, grants: Vec<Grant>) -> Result<Law, Refused> {
    let rest = without_module(law, mark)?;
    if let Some(g) = grants.iter().find(|g| !g.id.starts_with(mark)) {
        return refuse(format!("grant {} does not carry the mark {mark}", g.id));
    }
    let mut ids: Vec<&str> = grants.iter().map(|g| g.id.as_str()).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|two| two[0] == two[1]) {
        return refuse("two of the module's grants share an id");
    }
    // a grant copied from a later law says when it began there, which means nothing here
    let begun = |g: Grant| Grant {
        since: if g.since > law.revision { 0 } else { g.since },
        ..g
    };
    let mut brought: Vec<Grant> = grants.into_iter().map(begun).collect();
    let mut placed = vec![];
    for g in &law.grants {
        if !g.id.starts_with(mark) {
            placed.push(g.clone());
        } else if let Some(i) = brought.iter().position(|n| n.id == g.id) {
            placed.push(brought.remove(i));
        }
    }
    placed.extend(brought);
    let next = Law {
        grants: placed,
        ..rest
    };
    check_law(&next).map_err(|e| Refused(e.0))?;
    Ok(next)
}

/// The law with the module taken out. It needs only the mark, not the module. Refused if the mark
/// is not one. Lean: `Law.takeOut`.
pub fn without_module(law: &Law, mark: &str) -> Result<Law, Refused> {
    if marked(mark).is_none() {
        return refuse(format!("{mark} is not a module's mark: module:NAME/"));
    }
    let mut next = law.clone();
    next.grants.retain(|g| !g.id.starts_with(mark));
    Ok(next)
}
