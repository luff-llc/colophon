//! The law in force, in words and as data, for the drafting tools: the CLI's `colophon law` and
//! the apps' Access page show the same thing. Nothing here signs or changes the account.
use super::Account;
use colophon_law::file::law_json;
use colophon_law::show::{mermaid, validator_text, Names};
use colophon_law::{law_keys, preview_all, warnings, Grant, Law, Level, Validator, Warning, World};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// A view of the law: data for an app and the same thing in words for a person.
#[derive(Clone, Debug, PartialEq)]
pub struct LawView {
    /// The data (JSON).
    pub value: Value,
    /// The same, in words.
    pub text: String,
}

fn ok(value: Value, text: String) -> LawView {
    LawView { value, text }
}

/// Labels for keys (the people's names for devices, passkeys and agents) and this library.
struct Labels {
    keys: BTreeMap<String, String>,
    me: String,
}

impl Names for Labels {
    fn account(&self, a: &str) -> String {
        if a == self.me {
            "this library".into()
        } else {
            a.to_owned()
        }
    }
    fn key(&self, k: &str) -> String {
        self.keys.get(k).cloned().unwrap_or_else(|| k.to_owned())
    }
}

impl Account {
    fn law_parts(&self) -> crate::v05::Result<(String, World, Law, Labels)> {
        let (me, world) = self.law_world();
        let names = Labels {
            keys: self.key_names(),
            me: me.clone(),
        };
        let law = world
            .law(&me)
            .cloned()
            .ok_or_else(|| crate::v05::malformed("this library has no law yet"))?;
        Ok((me, world, law, names))
    }

    /// The law in force: `{"law"}` and its rules in words.
    pub fn law_show(&self) -> crate::v05::Result<LawView> {
        let (_, _, law, n) = self.law_parts()?;
        let mut view = show(&law, &n);
        // What this key writes without anyone being asked: a host may leave those open.
        view.value["everyday"] = json!(self.everyday_writes());
        // Under a law the library installed, a key comes in by a change of law.
        view.value["installed"] = json!(self.law_installed());
        // The changes of law signed and waiting out its delay, so a device can say what it waits for and until when
        // (a key it asked to become, before it can let a device in).
        view.value["waiting"] = json!(self
            .law_waiting()
            .iter()
            .map(|w| json!({"id": w.id, "dueMs": w.due_ms}))
            .collect::<Vec<_>>());
        if let Some(successor) = self.combined_into() {
            view.value["combinedInto"] = json!(successor);
            view.value["combinedFrozen"] = json!(self.is_combined_frozen());
            view.text.push_str(&format!(
                "Combined into {}\n",
                successor.label.as_deref().unwrap_or("another library"),
            ));
        }
        Ok(view)
    }

    /// The graph of the libraries and keys the law names: `{"mermaid"}`, and the same text.
    pub fn law_graph(&self) -> crate::v05::Result<LawView> {
        let (_, world, _, n) = self.law_parts()?;
        let m = mermaid(&world, &n);
        Ok(ok(json!({"mermaid": m}), m))
    }

    /// The warnings a draft would raise: `{"warnings"}` in words.
    pub fn law_check(&self, draft: &Law) -> crate::v05::Result<LawView> {
        let (me, world, _, n) = self.law_parts()?;
        let mut after = world;
        after.accounts.insert(me.clone(), draft.clone());
        Ok(check(&after, &me, &n))
    }

    pub(super) fn writing_scopes(
        &self,
        law: &Law,
        founded: &BTreeMap<String, Law>,
    ) -> Vec<(String, String, bool)> {
        let st = self.d.auth.state();
        st.writing_lost(law, founded, self.now_ms.max(st.last_issued_ms()))
    }

    pub(super) fn writing_scope(id: &str, ns: &str, proposal: bool) -> Value {
        json!({"member": id, "namespace": ns, "level": if proposal { "propose" } else { "write" }})
    }

    fn ends_writing(&self, law: &Law, founded: &BTreeMap<String, Law>) -> Value {
        Value::Array(
            self.writing_scopes(law, founded)
                .into_iter()
                .map(|(id, ns, proposal)| Self::writing_scope(&id, &ns, proposal))
                .collect(),
        )
    }

    /// `world` once `draft` is in force with the accounts it founds. A law still writes the grants that ended without a
    /// change of it (someone an owner put out, or who left): installed again as they were they stay ended, so nobody
    /// is told that they come back.
    fn world_after(&self, world: &World, draft: &Law, founded: &BTreeMap<String, Law>) -> World {
        let mut after = world.clone();
        after.accounts.extend(self.d.auth.state().preview_law(draft, founded).world().accounts);
        after
    }

    /// What a draft would newly allow and refuse for every key, what adopting it needs, and its
    /// warnings: `{"changes", "adoptionNeeds", "warnings"}`.
    pub fn law_preview(&self, draft: &Law) -> crate::v05::Result<LawView> {
        let (me, world, law, n) = self.law_parts()?;
        let after = self.world_after(&world, draft, &BTreeMap::new());
        let mut view = preview(&world, &after, &law, &after.accounts[&me], &me, &n);
        view.value["endsWriting"] = self.ends_writing(draft, &BTreeMap::new());
        Ok(view)
    }

    /// [`Self::law_preview`] for a change another key made and asks this one to sign.
    pub fn law_change_preview(&self, evidence: &super::LawEvidence) -> crate::v05::Result<LawView> {
        use super::LawChange;
        let (LawChange::Amend(draft) | LawChange::Propose(draft) | LawChange::ProposeRecovery(draft)) =
            evidence.change()
        else {
            return Ok(ok(json!({"cancels": true}), "Calls off every change that is waiting.\n".into()));
        };
        let (me, world, law, n) = self.law_parts()?;
        let after = self.world_after(&world, draft, evidence.founded());
        let mut view = preview(&world, &after, &law, &after.accounts[&me], &me, &n);
        view.value["endsWriting"] = self.ends_writing(draft, evidence.founded());
        view.value["endsReading"] = json!(self.law_change_ends_reading(evidence));
        Ok(view)
    }

    /// [`Self::law_preview`] for one named act with its arguments, the accounts it founds
    /// (an app, a machine) included, so the preview shows what their keys gain.
    pub fn act_preview(&self, act: &str, args: &serde_json::Value) -> crate::v05::Result<LawView> {
        self.acts_preview(&[(act.to_owned(), args.clone())])
    }

    /// [`Self::act_preview`] for several acts signed as one change.
    pub fn acts_preview(
        &self,
        acts: &[(String, serde_json::Value)],
    ) -> crate::v05::Result<LawView> {
        let (me, world, law, n) = self.law_parts()?;
        let built = self.build_acts(acts, None)?;
        let created = &built.carried.accounts;
        let writing = self.ends_writing(&built.law, created);
        let after = self.world_after(&world, &built.law, created);
        let mut view = preview(&world, &after, &law, &after.accounts[&me], &me, &n);
        // The namespaces a reader leaves: the host starts a new key there once the act is in.
        // Whether the law holds the act for its delay: nothing follows it until it is enacted.
        // Use the same membership decision as begin_act. A host must collect the
        // departing members' published work before the owner signs their last heads.
        view.value["endsMembership"] = json!(!self
            .d
            .auth
            .state()
            .members_ended(&built.law, &built.carried.accounts)
            .is_empty());
        view.value["endsWriting"] = writing;
        view.value["held"] = json!(law.amend_delay > 0);
        view.value["endsReading"] = json!(self.ended_readers(&built.law, created));
        Ok(view)
    }
}

fn show(law: &Law, n: &Labels) -> LawView {
    let mut text = format!("Law at revision {}\n", law.revision);
    for l in Level::ALL {
        text.push_str(&format!(
            "  {:<9} {}\n",
            l.name(),
            validator_text(law.validator(l), n)
        ));
    }
    for g in &law.grants {
        text.push_str(&format!(
            "  grant {}: {} may {}{}\n",
            g.id,
            validator_text(&g.holder, n),
            g.acts.join(", "),
            if g.pass_on { " (may pass it on)" } else { "" }
        ));
    }
    if law.amend_delay > 0 {
        text.push_str(&format!(
            "  changes wait {}s; cancel: {}\n",
            law.amend_delay,
            validator_text(&law.veto, n)
        ));
    }
    ok(json!({"law": law_json(law)}), text.trim_end().to_owned())
}

fn warning_text(w: &Warning, n: &Labels) -> String {
    match w {
        Warning::GrantToBareKey { grant, key } => {
            format!("grant {grant} is held by the key {} alone: if it is lost, only a change of the rules replaces it", n.key(key))
        }
        Warning::LawFrozen => "nobody could ever change these rules again".into(),
        Warning::LawOpen => "anyone at all could change these rules".into(),
        Warning::NamesMissingAccount(a) => {
            format!("it names {a}, which this library does not know")
        }
        Warning::ChangeWaitsOnRule => {
            "these rules could change only when an installed rule says yes; if it cannot be run, never".into()
        }
        Warning::VetoOpen => "anyone at all could cancel a waiting change".into(),
        Warning::LockedOut => {
            "no key anywhere could change or recover these rules: you would be locked out".into()
        }
    }
}

fn check(after: &World, me: &str, n: &Labels) -> LawView {
    let found: Vec<String> = warnings(after, me)
        .iter()
        .map(|w| warning_text(w, n))
        .collect();
    let text = if found.is_empty() {
        "No warnings.".to_owned()
    } else {
        found
            .iter()
            .map(|w| format!("- {w}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    ok(json!({"warnings": found}), text)
}

/// A length of time in the largest unit that says it exactly.
fn wait_text(seconds: u64) -> String {
    let (count, unit) = match seconds {
        0 => return "no wait".into(),
        s if s % 86_400 == 0 => (s / 86_400, "day"),
        s if s % 3_600 == 0 => (s / 3_600, "hour"),
        s if s % 60 == 0 => (s / 60, "minute"),
        s => (s, "second"),
    };
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

fn list_text(names: &[String]) -> String {
    if names.is_empty() { "none".into() } else { names.join(", ") }
}

fn grant_text(g: &Grant, n: &Labels) -> String {
    // Every field but the revision it dates from: a new one doesn't compile until it is said here.
    let Grant { id, holder, acts, pass_on, expires, reach, since: _, cap, budget } = g;
    let mut text = format!(
        "{} may {}, up to the {} level",
        validator_text(holder, n),
        if acts.is_empty() { "do nothing".into() } else { acts.join(", ") },
        reach.name()
    );
    if *pass_on {
        text.push_str(", and may pass it on");
    }
    match expires {
        Some(at) => text.push_str(&format!(
            ", until {}",
            crate::v05::write::format_date(i64::try_from(at.saturating_mul(1000)).unwrap_or(i64::MAX))
        )),
        None => text.push_str(", with no end"),
    }
    if let Some(cap) = cap {
        // An approver's is how long the access it hands out may last.
        let most = if id.starts_with(&colophon_law::modules::approvers::approver_id("")) { wait_text(*cap) } else { cap.to_string() };
        text.push_str(&format!(", at most {most} at a time"));
    }
    if let Some(budget) = budget {
        text.push_str(&format!(", at most {budget} in all"));
    }
    text
}

/// Each rule of an account that differs, as `<rule>: <before> becomes <after>`. An account the
/// library did not know has every rule said.
fn rules_changed(before: Option<&Law>, after: &Law, n: &Labels) -> Vec<String> {
    // Every field but the count of changes: a new one doesn't compile until it is said here.
    let Law {
        use_,
        sensitive,
        amend,
        default_level,
        levels,
        grants,
        revision: _,
        amend_delay,
        veto,
        recovery,
        recovery_delay,
        prove_new_keys,
    } = after;
    // Where the words of two rules come out the same, keys are said by their ids.
    let bare = Labels { keys: BTreeMap::new(), me: n.me.clone() };
    let mut out = Vec::new();
    let mut say = |rule: &str, was: Option<String>, is: String| match was {
        Some(was) if was == is => {}
        Some(was) => out.push(format!("{rule}: {was} becomes {is}")),
        None => out.push(format!("{rule}: {is}")),
    };
    let mut who = |rule: &str, was: Option<&Validator>, is: &Validator| {
        if was == Some(is) {
            return;
        }
        let said = |n: &Labels| (was.map(|v| validator_text(v, n)), validator_text(is, n));
        let (mut was_text, mut is_text) = said(n);
        if was_text.as_ref() == Some(&is_text) {
            (was_text, is_text) = said(&bare);
        }
        say(rule, was_text, is_text);
    };
    who("who may use it", before.map(|l| &l.use_), use_);
    who("who may do sensitive things", before.map(|l| &l.sensitive), sensitive);
    who("who may change the rules", before.map(|l| &l.amend), amend);
    who("who may cancel a waiting change, beside those who may change the rules", before.map(|l| &l.veto), veto);
    who("who may recover it", before.map(|l| &l.recovery), recovery);
    say("a change of the rules waits", before.map(|l| wait_text(l.amend_delay)), wait_text(*amend_delay));
    say("a recovery waits", before.map(|l| wait_text(l.recovery_delay)), wait_text(*recovery_delay));
    let proves = |yes: bool| if yes { "yes" } else { "no" }.to_owned();
    say("a new key must prove it is held", before.map(|l| proves(l.prove_new_keys)), proves(*prove_new_keys));
    let level = |l: Level| format!("the {} level", l.name());
    say("an act no rule names needs", before.map(|l| level(l.default_level)), level(*default_level));
    let mut acts: Vec<&String> = levels.keys().chain(before.into_iter().flat_map(|l| l.levels.keys())).collect();
    acts.sort();
    acts.dedup();
    for act in acts {
        // An act with no level of its own can be handed out with the whole service it is part of,
        // so losing one says something even where the level comes out the same.
        let at = |l: &Law| match l.levels.get(act) {
            Some(own) => level(*own),
            None => format!("no level of its own ({})", level(l.default_level)),
        };
        if before.map(|l| l.levels.get(act)) != Some(levels.get(act)) {
            say(&format!("\"{act}\" needs"), before.map(at), at(after));
        }
    }
    let old: &[Grant] = before.map_or(&[], |l| &l.grants);
    let ungrant = |g: &Grant| Grant { since: 0, ..g.clone() };
    for g in grants {
        match old.iter().find(|o| o.id == g.id) {
            Some(o) if ungrant(o) == ungrant(g) => {}
            Some(o) => {
                let (was, is) = (grant_text(o, n), grant_text(g, n));
                let n = if was == is { &bare } else { n };
                out.push(format!("grant {}: {} becomes {}", g.id, grant_text(o, n), grant_text(g, n)));
            }
            None => out.push(format!("new grant {}: {}", g.id, grant_text(g, n))),
        }
    }
    // The first home that may order changes is the main one.
    let main = |l: &Law| colophon_law::modules::places::ordering(l).map(|h| n.key(h)).collect::<Vec<_>>();
    if let Some(l) = before {
        let (was, is) = (main(l), main(after));
        if was != is {
            out.push(format!("the homes that order changes, main one first: {} becomes {}", list_text(&was), list_text(&is)));
        }
    }
    for o in old.iter().filter(|o| !grants.iter().any(|g| g.id == o.id)) {
        out.push(format!("grant {} ends: {}", o.id, grant_text(o, n)));
    }
    out
}

fn preview(before: &World, after: &World, law: &Law, draft: &Law, me: &str, n: &Labels) -> LawView {
    let mut acts = law.named_acts();
    for a in draft.named_acts() {
        if !acts.contains(&a) {
            acts.push(a);
        }
    }
    let mut keys: Vec<String> = before
        .accounts
        .values()
        .chain(after.accounts.values())
        .flat_map(law_keys)
        .collect();
    keys.sort();
    keys.dedup();
    // Asked twice, as an entry is: by the key alone, and with every installed rule saying yes.
    let rules: Vec<String> = [before, after]
        .iter()
        .flat_map(|world| world.rules())
        .map(|rule| rule.voice().to_owned())
        .collect();
    let mut changes = Vec::new();
    let mut text = String::new();
    for k in &keys {
        let alone = preview_all(before, after, std::slice::from_ref(k), &acts);
        let with_rules = [std::slice::from_ref(k), &rules].concat();
        let helped = preview_all(before, after, &with_rules, &acts);
        let of = |found: &[(String, Vec<String>, Vec<String>)], account: &str| {
            let one = found.iter().find(|(a, ..)| a == account);
            one.map_or_else(Default::default, |(_, may, no)| (may.clone(), no.clone()))
        };
        let accounts: BTreeSet<&String> = alone.iter().chain(&helped).map(|(a, ..)| a).collect();
        for account in accounts {
            let (allowed, lost): (Vec<String>, Vec<String>) = of(&alone, account);
            let (might, refused): (Vec<String>, Vec<String>) = of(&helped, account);
            let gained = might.into_iter().filter(|act| !allowed.contains(act));
            let narrowed = lost.into_iter().filter(|act| !refused.contains(act));
            let on_rule: Vec<String> = gained.chain(narrowed).collect();
            text.push_str(&format!("{} in {}:", n.key(k), n.account(account)));
            if !allowed.is_empty() {
                text.push_str(&format!(" newly may {}.", allowed.join(", ")));
            }
            if !on_rule.is_empty() {
                let acts = on_rule.join(", ");
                text.push_str(&format!(" may {acts} only when an installed rule says yes."));
            }
            if !refused.is_empty() {
                text.push_str(&format!(" may no longer {}.", refused.join(", ")));
            }
            text.push('\n');
            changes.push(json!({"key": k, "label": n.key(k), "account": account, "allowed": allowed, "onRule": on_rule, "refused": refused}));
        }
    }
    // Who may do what today is not all a change can do: every rule that differs is named, so
    // nobody signs one the lines above can't show.
    let mut rules = Vec::new();
    for (account, next) in &after.accounts {
        for rule in rules_changed(before.accounts.get(account), next, n) {
            text.push_str(&format!("{}: {rule}\n", n.account(account)));
            rules.push(json!({"account": account, "rule": rule}));
        }
    }
    let asks = validator_text(&law.amend, n);
    text.push_str(&format!("Adopting it needs {asks}."));
    let warned: Vec<String> = warnings(after, me)
        .iter()
        .map(|w| warning_text(w, n))
        .collect();
    for w in &warned {
        text.push_str(&format!("\nWarning: {w}"));
    }
    ok(
        json!({"changes": changes, "rules": rules, "adoptionNeeds": asks, "warnings": warned}),
        text,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn key(k: &str) -> Validator {
        Validator::Key(k.into())
    }

    /// Each rule changed by itself is said, and what is left out here is no rule: a co-signer signs
    /// what these words say.
    #[test]
    fn every_rule_a_change_makes_different_is_named() {
        let twins = BTreeMap::from([("b".to_owned(), "Ben".to_owned()), ("b2".into(), "Ben".into())]);
        assert_eq!(super::super::read::distinct(twins)["b2"], "Ben (b2)");
        let names = Labels {
            keys: BTreeMap::from([("a".into(), "Ada".into()), ("b".into(), "Ben".into()), ("b2".into(), "Ben".into())]),
            me: "lib".into(),
        };
        let grant = Grant {
            id: "g".into(),
            holder: key("a"),
            acts: vec!["read".into()],
            pass_on: false,
            expires: None,
            reach: Level::Use,
            since: 0,
            cap: None,
            budget: None,
        };
        let mut law = Law::single(Validator::both(key("a"), key("b")));
        law.grants = vec![grant.clone()];
        law.levels.insert("shop#pay".into(), Level::Use);
        type Edit = fn(&mut Law);
        let edits: [(&str, Edit); 22] = [
            ("who may use it: both(Ada, Ben) becomes Ada", |l| l.use_ = key("a")),
            ("who may do sensitive things: both(Ada, Ben) becomes Ada", |l| l.sensitive = key("a")),
            ("who may change the rules: both(Ada, Ben) becomes Ada", |l| l.amend = key("a")),
            ("who may cancel a waiting change, beside those who may change the rules: nobody becomes Ada", |l| l.veto = key("a")),
            ("who may recover it: nobody becomes Ada", |l| l.recovery = key("a")),
            ("a change of the rules waits: no wait becomes 1 day", |l| l.amend_delay = 86_400),
            ("a recovery waits: no wait becomes 90 seconds", |l| l.recovery_delay = 90),
            ("a new key must prove it is held: yes becomes no", |l| l.prove_new_keys = false),
            ("an act no rule names needs: the use level becomes the amend level", |l| l.default_level = Level::Amend),
            ("\"wipe\" needs: no level of its own (the use level) becomes the sensitive level", |l| {
                l.levels.insert("wipe".into(), Level::Sensitive);
            }),
            ("\"shop#pay\" needs: the use level becomes no level of its own (the use level)", |l| l.levels.clear()),
            ("grant g: Ada may read, up to the use level, with no end becomes Ben may", |l| l.grants[0].holder = key("b")),
            ("may read, write", |l| l.grants[0].acts.push("write".into())),
            ("may pass it on", |l| l.grants[0].pass_on = true),
            ("until 1970-01-02T00:00:00Z", |l| l.grants[0].expires = Some(86_400)),
            ("up to the sensitive level", |l| l.grants[0].reach = Level::Sensitive),
            ("at most 5 at a time", |l| l.grants[0].cap = Some(5)),
            ("at most 7 in all", |l| l.grants[0].budget = Some(7)),
            ("grant g ends", |l| l.grants.clear()),
            ("new grant h: Ada may read", |l| {
                let mut h = l.grants[0].clone();
                h.id = "h".into();
                l.grants.push(h);
            }),
            // Two keys of one name: the change is still said, with the key's own id.
            ("who may change the rules: both(a, b) becomes both(a, b2)", |l| {
                l.amend = Validator::both(key("a"), key("b2"));
            }),
            ("grant g:", |l| l.grants[0].expires = Some(u64::MAX)),
        ];
        for (words, edit) in edits {
            let mut after = law.clone();
            edit(&mut after);
            after.revision += 1;
            let said = rules_changed(Some(&law), &after, &names);
            assert_eq!(said.len(), 1, "{words}: {said:?}");
            assert!(said[0].contains(words), "{words}: {said:?}");
        }
        let (mut two, mut turned) = (law.clone(), law.clone());
        two.grants = ["home:a", "home:b"]
            .map(|id| Grant { id: id.into(), acts: vec!["home.carry".into(), "home.order".into()], ..grant.clone() })
            .to_vec();
        turned.grants = two.grants.iter().rev().cloned().collect();
        let said = rules_changed(Some(&two), &turned, &names);
        assert_eq!(said, ["the homes that order changes, main one first: Ada, Ben becomes Ben, Ada"]);
        let mut same = law.clone();
        same.revision += 1;
        assert_eq!(rules_changed(Some(&law), &same, &names), Vec::<String>::new());
        assert!(rules_changed(None, &law, &names).len() > 8, "every rule of a new account is said");
    }

    fn world(holder: &Value) -> World {
        let owner = json!({"key": "owner"});
        let law = json!({
            "version": 1, "revision": 0, "defaultLevel": "use",
            "use": owner, "sensitive": owner, "amend": owner, "levels": {},
            "amendDelay": 0, "veto": "nobody", "recovery": "nobody", "recoveryDelay": 0,
            "grants": [{"id": "desk", "holder": holder, "acts": ["notes.write"], "passOn": false, "reach": "use", "since": 0}],
        });
        let law = colophon_law::file::parse_law(&law).unwrap();
        World { accounts: BTreeMap::from([("library".to_owned(), law)]) }
    }

    #[test]
    fn a_preview_tells_what_depends_on_an_installed_rule() {
        let names = Labels { keys: BTreeMap::new(), me: "library".into() };
        let ruled = json!({"atLeast": 2, "of": [{"key": "agent"}, {"rule": "ab".repeat(32), "with": {}}]});
        let holders = [json!("nobody"), ruled, json!({"key": "agent"})].map(|h| world(&h));
        // From one holder to another: what the agent may at once, by a rule, and no longer.
        for (from, to, expect) in [
            (0, 1, [0, 1, 0]),
            (1, 2, [1, 0, 0]),
            (2, 1, [0, 1, 0]),
            (1, 0, [0, 0, 1]),
            (0, 2, [1, 0, 0]),
            (2, 0, [0, 0, 1]),
        ] {
            let (before, after) = (&holders[from], &holders[to]);
            let (law, draft) = (&before.accounts["library"], &after.accounts["library"]);
            let view = preview(before, after, law, draft, "library", &names);
            let changes = view.value["changes"].as_array().unwrap();
            assert_eq!(changes.len(), 1, "{from} to {to}: {changes:?}");
            assert_eq!(changes[0]["key"], "agent");
            let found = ["allowed", "onRule", "refused"].map(|k| changes[0][k].as_array().unwrap().len());
            assert_eq!(found, expect, "{from} to {to}: {}", view.text);
        }
    }
}
