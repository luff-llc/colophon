//! The law in force, in words and as data, for the drafting tools: the CLI's `colophon law` and
//! the apps' Access page show the same thing. Nothing here signs or changes the account.
use super::Account;
use crate::v05::history::law::willing;
use colophon_law::file::law_json;
use colophon_law::show::{mermaid, validator_text, Names};
use colophon_law::model::speaks;
use colophon_law::{law_keys, preview_all, warnings, Law, Level, Validator, Warning, World};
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
            keys: self.key_labels(),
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

    /// What a draft would newly allow and refuse for every key, what adopting it needs, and its
    /// warnings: `{"changes", "adoptionNeeds", "warnings"}`.
    pub fn law_preview(&self, draft: &Law) -> crate::v05::Result<LawView> {
        let (me, world, law, n) = self.law_parts()?;
        let mut after = world.clone();
        after.accounts.insert(me.clone(), draft.clone());
        let mut view = preview(&world, &after, &law, draft, &me, &n);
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
        let mut after = world.clone();
        after.accounts.extend(evidence.founded().clone());
        after.accounts.insert(me.clone(), draft.clone());
        let mut view = preview(&world, &after, &law, draft, &me, &n);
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
        let mut after = world.clone();
        let writing = self.ends_writing(&built.law, created);
        after.accounts.extend(created.clone());
        after.accounts.insert(me.clone(), built.law.clone());
        let mut view = preview(&world, &after, &law, &built.law, &me, &n);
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

/// The accounts a change is about: the library, and each other one whose law it brings or changes.
fn touched<'a>(before: &World, after: &'a World, me: &'a str) -> Vec<&'a str> {
    let others = after.accounts.iter().filter(|(id, law)| *id != me && before.law(id) != Some(*law));
    std::iter::once(me).chain(others.map(|(id, _)| id.as_str())).collect()
}

/// A law's doors, by name and by what they are for.
fn doors(law: &Law) -> [(&'static str, &'static str, &Validator); 5] {
    [
        ("use", "do what the rules ask \"use\" for", &law.use_),
        ("sensitive", "do what the rules ask \"sensitive\" for", &law.sensitive),
        ("amend", "change these rules", &law.amend),
        ("veto", "cancel a waiting change", &law.veto),
        ("recovery", "recover these rules", &law.recovery),
    ]
}

/// The model's warnings, and what it does not count as open: a door of these accounts that installed
/// rules open to anyone whenever they say yes, by themselves or through an account the door names.
fn warned(after: &World, me: &str, touched: &[&str], n: &Labels) -> Vec<String> {
    let mut found: Vec<String> = warnings(after, me).iter().map(|w| warning_text(w, n)).collect();
    let rules = willing(after.rules());
    for (account, law) in touched.iter().filter_map(|id| Some((*id, after.law(id)?))) {
        let grants = law.grants.iter().map(|g| (format!("use grant {} ({})", g.id, g.acts.join(", ")), &g.holder));
        let doors = doors(law).into_iter().map(|(_, what, door)| (what.to_owned(), door));
        for (what, door) in doors.chain(grants) {
            if !door.open() && speaks(after, &rules, door) {
                let of = if account == me { String::new() } else { format!(" of {}", n.account(account)) };
                let when = if speaks(after, &[], door) { "" } else { " whenever an installed rule says yes" };
                found.push(format!("anyone at all could {what}{of}{when}"));
            }
        }
    }
    found
}

/// What each door of these accounts asks for, where the change has it ask for something else. An
/// account the change brings had none.
fn doors_moved(before: &World, after: &World, me: &str, touched: &[&str], n: &Labels) -> Vec<Value> {
    let mut moved = Vec::new();
    for (account, law) in touched.iter().filter_map(|id| Some((*id, after.law(id)?))) {
        let had = before.law(account).map(doors);
        for (i, (door, _, now)) in doors(law).into_iter().enumerate() {
            let was = had.as_ref().map(|had| had[i].2);
            if was == Some(now) {
                continue;
            }
            let was = was.map(|was| validator_text(was, n));
            let mut row = json!({"door": door, "was": was, "now": validator_text(now, n)});
            if account != me {
                row["account"] = json!(account);
            }
            moved.push(row);
        }
    }
    moved
}

fn check(after: &World, me: &str, n: &Labels) -> LawView {
    let found = warned(after, me, &[me], n);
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
    let touched = touched(before, after, me);
    let doors = doors_moved(before, after, me, &touched, n);
    for door in &doors {
        let of = |field: &str| door[field].as_str().unwrap_or_default().to_owned();
        let whose = door["account"].as_str().map_or_else(String::new, |id| format!(" of {}", n.account(id)));
        text.push_str(&if door["was"].is_null() {
            format!("{}{whose}, which is new, will ask for {}.\n", of("door"), of("now"))
        } else {
            format!("{}{whose} asked for {}, and will ask for {}.\n", of("door"), of("was"), of("now"))
        });
    }
    let asks = validator_text(&law.amend, n);
    text.push_str(&format!("Adopting it needs {asks}."));
    let warned = warned(after, me, &touched, n);
    for w in &warned {
        text.push_str(&format!("\nWarning: {w}"));
    }
    ok(
        json!({"changes": changes, "doors": doors, "adoptionNeeds": asks, "warnings": warned}),
        text,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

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

    #[test]
    fn a_door_that_a_rule_opens_by_itself_is_warned_about() {
        let names = Labels { keys: BTreeMap::new(), me: "library".into() };
        let rule = json!({"rule": "ab".repeat(32), "with": {}});
        let warned = |holder: Value| {
            let found = check(&world(&holder), "library", &names).value["warnings"].clone();
            found.as_array().unwrap().iter().filter(|w| w.as_str().unwrap().contains("installed rule")).count()
        };
        assert_eq!(warned(rule.clone()), 1);
        assert_eq!(warned(json!({"either": [{"key": "agent"}, rule]})), 1);
        assert_eq!(warned(json!({"both": [{"key": "agent"}, rule]})), 0);
        assert_eq!(warned(json!({"key": "agent"})), 0);

        // Nobody gains anything by name, and the preview still says who may change the rules.
        let before = world(&json!("nobody"));
        let mut after = before.clone();
        let amend = &mut after.accounts.get_mut("library").unwrap().amend;
        *amend = world(&json!({"either": [{"key": "owner"}, rule]})).accounts["library"].grants[0].holder.clone();
        let (law, draft) = (&before.accounts["library"], &after.accounts["library"]);
        let view = preview(&before, &after, law, draft, "library", &names);
        assert_eq!(view.value["doors"][0]["door"], "amend");
        assert_eq!(view.value["doors"].as_array().unwrap().len(), 1);
        let warnings = view.value["warnings"].to_string();
        assert!(warnings.contains("anyone at all could change these rules whenever"), "{warnings}");

        // Nor does it matter which account names the rule: a new one, or one whose rules change.
        let holder = |v: Value| world(&v).accounts["library"].grants[0].holder.clone();
        let mut through = before.clone();
        through.accounts.get_mut("library").unwrap().sensitive =
            holder(json!({"either": [{"key": "owner"}, {"account": "desk", "level": "use"}]}));
        let mut desk = before.accounts["library"].clone();
        desk.grants.clear();
        let mut kept = through.clone();
        kept.accounts.insert("desk".into(), desk.clone());
        desk.use_ = holder(rule.clone());
        through.accounts.insert("desk".into(), desk);
        for (before, rows) in [(&before, 6), (&kept, 1)] {
            let (law, draft) = (&before.accounts["library"], &through.accounts["library"]);
            let view = preview(before, &through, law, draft, "library", &names);
            let desks: Vec<_> = view.value["doors"].as_array().unwrap().iter().filter(|d| d["account"] == "desk").collect();
            assert_eq!(view.value["doors"].as_array().unwrap().len(), rows, "{}", view.text);
            assert_eq!((&desks[0]["door"], desks[0]["was"].is_null()), (&json!("use"), rows == 6));
            let warnings = view.value["warnings"].to_string();
            for what in ["ask \\\"sensitive\\\" for whenever", "ask \\\"use\\\" for of desk whenever"] {
                assert!(warnings.contains(what), "{what}: {warnings}");
            }
        }
        // One account further, and round in a circle.
        let through_two = |last: Value| {
            let mut far = through.clone();
            let mut table = far.accounts["desk"].clone();
            table.use_ = holder(last);
            far.accounts.insert("table".into(), table);
            far.accounts.get_mut("desk").unwrap().use_ = holder(json!({"account": "table", "level": "use"}));
            let (law, draft) = (&before.accounts["library"], &far.accounts["library"]);
            preview(&before, &far, law, draft, "library", &names).value["warnings"].to_string()
        };
        assert!(through_two(rule.clone()).contains("sensitive"));
        assert!(!through_two(json!({"account": "desk", "level": "use"})).contains("installed rule"));
    }
}
