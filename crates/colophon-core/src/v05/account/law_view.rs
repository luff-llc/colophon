//! The law in force, in words and as data, for the drafting tools: the CLI's `colophon law` and
//! the apps' Access page show the same thing. Nothing here signs or changes the account.
use super::Account;
use crate::v05::history::parse_entry;
use crate::v05::history::law::{willing, Brought, Carried, Scope, Writing};
use colophon_law::file::{law_json, open_law_value, Reading};
use colophon_law::modules::actors::{grant_id, owned_law};
use colophon_law::modules::grant;
use colophon_law::modules::grants::{self, scope_of};
use colophon_law::show::{mermaid, validator_text, Names};
use colophon_law::store::account_id;
use colophon_law::{law_keys, preview_all, speaks, warnings, Grant, Law, Level, Validator, Warning, World};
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
    /// The rules a module brings, by digest.
    rules: BTreeMap<String, String>,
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
    fn rule(&self, digest: &str) -> String {
        self.rules.get(digest).cloned().unwrap_or_else(|| digest.to_owned())
    }
}

impl Account {
    fn law_parts(&self) -> crate::v05::Result<(String, World, Law, Labels)> {
        let (me, world) = self.law_world();
        let names = Labels {
            keys: self.key_names(),
            me: me.clone(),
            rules: BTreeMap::new(),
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

    /// What a change of law has to say of writing it closes, a row for each.
    pub(super) fn writing_scopes(&self, law: &Law, carried: &Carried) -> Vec<Scope> {
        self.writing_scopes_at(law, carried, self.issue_ms())
    }

    /// [`Self::writing_scopes`] of a change dated `issued_ms`.
    pub(super) fn writing_scopes_at(&self, law: &Law, carried: &Carried, issued_ms: i64) -> Vec<Scope> {
        let access = carried.later_ends();
        let brought = Brought { law: true, links: &carried.links, access: &access };
        self.d.auth.state().writing_lost(law, &carried.accounts, brought, issued_ms)
    }

    pub(super) fn writing_scope(id: &str, ns: &str, level: Writing) -> Value {
        json!({"member": id, "namespace": ns, "level": level.as_str()})
    }

    /// The permissions among these that a member has until the change: not one that ran out before,
    /// and not that its device is one of the owner's.
    pub(super) fn taken_away(&self, scopes: &[Scope]) -> Vec<Value> {
        let st = self.d.auth.state();
        let taken = scopes.iter().filter(|scope| st.may_still_write(scope, self.issue_ms()));
        taken.map(|(id, ns, level)| Self::writing_scope(id, ns, *level)).collect()
    }

    fn ends_writing(&self, law: &Law, carried: &Carried) -> Value {
        Value::Array(self.taken_away(&self.writing_scopes(law, carried)))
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
        view.value["endsWriting"] = self.ends_writing(draft, &Carried::default());
        Ok(view)
    }

    /// [`Self::law_preview`] for a change another key made and asks this one to sign.
    pub fn law_change_preview(&self, evidence: &super::LawEvidence) -> crate::v05::Result<LawView> {
        use super::LawChange;
        let (LawChange::Amend(draft) | LawChange::Propose(draft) | LawChange::ProposeRecovery(draft)) =
            evidence.change()
        else {
            return match evidence.change() {
                LawChange::Cancel => Ok(ok(json!({"cancels": true}), "Calls off every change that is waiting.\n".into())),
                LawChange::Settle { seq, digest } => self.settle_preview(*seq, digest),
                _ => Err(crate::v05::malformed("a named act is signed by itself")),
            };
        };
        let (me, world, law, n) = self.law_parts()?;
        let after = self.world_after(&world, draft, &evidence.carried().accounts);
        let mut view = preview(&world, &after, &law, &after.accounts[&me], &me, &n);
        view.value["endsWriting"] = self.ends_writing(draft, evidence.carried());
        view.value["endsReading"] = json!(self.law_change_ends_reading(evidence));
        Ok(view)
    }

    /// What going on with one side of a fork keeps and drops, each entry in words.
    fn settle_preview(&self, seq: u64, digest: &str) -> crate::v05::Result<LawView> {
        let sides = self.fork_candidates();
        crate::v05::require(
            sides.iter().any(|(at, id, _)| *at == seq && id == digest),
            "the history does not fork at that entry",
        )?;
        let told = |id: &str| self.side_told(id);
        let kept = told(digest);
        let dropped: Vec<_> = sides.iter().filter(|(_, id, _)| id != digest).flat_map(|(_, id, _)| told(id)).collect();
        let rows = |of: &[super::LostChange]| -> Vec<Value> {
            of.iter().map(|c| json!({"id": c.id, "event": c.event, "text": c.text})).collect()
        };
        let lines = |of: &[super::LostChange]| of.iter().map(|c| format!("  - {}\n", c.text)).collect::<String>();
        let text = format!(
            "The library's history split: changes were made at the same place. This goes on with one side for good.\n\
             Kept:\n{}Dropped, as if they had never been made:\n{}\
             What someone wrote under a dropped change is lost with it. A side that this device hasn't received isn't \
             listed.\nAny change that is waiting is called off too.\n",
            lines(&kept),
            lines(&dropped)
        );
        Ok(ok(json!({"settles": {"seq": seq, "kept": rows(&kept), "dropped": rows(&dropped)}}), text))
    }

    /// What a waiting change does to the rules, in words, beside the keys and members it names in `change`: the
    /// waits, who may change, cancel and recover, what an act needs, and grants that stay with other limits.
    pub(super) fn waiting_rules(&self, next: &Law, with: &Carried, change: &super::WaitingLaw) -> Vec<String> {
        let Ok((me, world, law, n)) = self.law_parts() else { return Vec::new() };
        let approver = |id: &String| colophon_law::modules::approvers::approver_id(id);
        let came: BTreeSet<String> =
            change.admits.iter().chain(&change.adds_keys).flat_map(|(id, _)| [id.clone(), approver(id)]).collect();
        let went: BTreeSet<String> =
            change.removes.iter().chain(&change.drops_keys).flat_map(|id| [id.clone(), approver(id)]).collect();
        let (mut before, mut after) = (law, next.clone());
        before.grants.retain(|g| !went.contains(&g.id));
        after.grants.retain(|g| !came.contains(&g.id));
        // That an owner comes says nothing yet of who may cancel a change, or recover the library.
        for (was, is, says_owners) in [
            (&before.use_, &mut after.use_, true),
            (&before.sensitive, &mut after.sensitive, true),
            (&before.amend, &mut after.amend, true),
            (&before.veto, &mut after.veto, false),
            (&before.recovery, &mut after.recovery, false),
        ] {
            if let (Some(had), Some(has)) = (any_one_of(was), any_one_of(is)) {
                // An owner's key that comes, or a key that goes, is said by its name.
                let stay: BTreeSet<_> = had.into_iter().filter(|key| !change.drops_keys.contains(*key)).collect();
                if stay == has.into_iter().filter(|key| !says_owners || !change.adds_owners.contains(*key)).collect() {
                    *is = was.clone();
                }
            }
        }
        let mut rules = rules_changed(Some(&before), &after, &n);
        for (account, law) in with.accounts.iter().filter(|(account, _)| **account != me) {
            let changed = rules_changed(world.accounts.get(account), law, &n);
            rules.extend(changed.into_iter().map(|rule| format!("{}: {rule}", n.account(account))));
        }
        rules
    }

    /// This key's own entry for one app: the app account `app.add` founds for this key with
    /// `nonce` (`{"account", "scope"}`, the scope by namespace as `read`, `propose` or `write`),
    /// or `None` while the law has no such entry. An app reads it to keep its entry in step
    /// with the key's access (`app.access`), since a second `app.add` is refused.
    ///
    /// `widen`, when there is one, is the scope the entry should hold from now on: the one it has,
    /// and what the key was given after the entry was last written. What the key already had then
    /// is not in it: whoever wrote the entry chose to leave that out, and an app doesn't undo it.
    pub fn law_app(&self, nonce: &str) -> crate::v05::Result<Option<Value>> {
        let (me, _, law, _) = self.law_parts()?;
        let founding =
            owned_law(&me, &[self.me.id().to_owned()]).map_err(|e| crate::v05::malformed(e.0))?;
        let account = account_id(&founding, nonce);
        let id = grant_id("app", &account);
        let Some(g) = grant(&law, &id) else { return Ok(None) };
        let named = |scope: &grants::Scope| -> Value {
            scope.iter().map(|(ns, access)| (ns.clone(), json!(access.name()))).collect::<serde_json::Map<_, _>>().into()
        };
        let held = scope_of(g);
        let mut wider = held.clone();
        // Only what the key has beyond the grant can be new to it, and mostly there is none: then the
        // history isn't read for when the grant was written.
        let st = self.d.auth.state();
        let mut beyond = st.key_scope_at(self.me.id(), &law, u64::MAX);
        beyond.retain(|ns, access| held.get(ns) < Some(access));
        if let Some((seq, then)) = (!beyond.is_empty()).then(|| self.grant_written(g)).flatten() {
            let had = st.key_scope_at(self.me.id(), &then, seq);
            beyond.retain(|ns, access| had.get(ns) < Some(access));
            wider.extend(beyond);
        }
        let mut entry = json!({"account": account, "scope": named(&held)});
        if wider != held {
            entry["widen"] = named(&wider);
        }
        Ok(Some(entry))
    }

    /// The entry that gave a grant of the law in force what it says now, and the law that entry
    /// put in force.
    fn grant_written(&self, now: &Grant) -> Option<(u64, Law)> {
        let entries: BTreeMap<String, Value> = self
            .objects()
            .entries
            .iter()
            .filter_map(|bytes| parse_entry(bytes).ok())
            .filter(|e| e.kind == "law")
            .map(|e| (e.env.digest, e.env.value))
            .collect();
        let mut written = None;
        for (seq, digest) in (1..).zip(self.branch_digests()).collect::<Vec<_>>().into_iter().rev() {
            // A change that waited takes effect with the entry that enacts it.
            let Some(entry) = entries.get(digest) else { continue };
            let law = match entry["operation"].as_str() {
                Some("amend") => &entry["law"],
                Some("enact") => match entry["proposal"].as_str().and_then(|id| entries.get(id)) {
                    Some(proposal) => &proposal["law"],
                    None => continue,
                },
                _ => continue,
            };
            let Reading::Law(law) = open_law_value(law) else { break };
            // An entry's own `since` says nothing: installing the law sets it.
            if grant(&law, &now.id).is_none_or(|g| Grant { since: now.since, ..g.clone() } != *now) {
                break;
            }
            written = Some((seq, *law));
        }
        written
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
        let (me, world, law, mut n) = self.law_parts()?;
        let built = self.build_acts(acts, None)?;
        n.rules = super::modules::rule_names(acts);
        let created = &built.carried.accounts;
        let writing = self.ends_writing(&built.law, &built.carried);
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
        super::modules::say_asked(&mut view, &built, &n.keys);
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

/// The keys any one of which is enough here, or none where more is asked.
fn any_one_of(v: &Validator) -> Option<BTreeSet<&String>> {
    match v {
        Validator::Key(key) => Some([key].into()),
        Validator::Either(a, b) => Some(any_one_of(a)?.into_iter().chain(any_one_of(b)?).collect()),
        Validator::AtLeast(1, of) => of.iter().map(any_one_of).collect::<Option<Vec<_>>>().map(|keys| keys.into_iter().flatten().collect()),
        _ => None,
    }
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
    let bare = Labels { keys: BTreeMap::new(), me: n.me.clone(), rules: BTreeMap::new() };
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
            None => format!("no level of its own ({})", level(l.unnamed_level(act))),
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
    // The first grant that covers an act is the one whose limits it is held to.
    // The order of the homes is said below, by their names.
    let order = |of: &[Grant], other: &[Grant]| -> Vec<String> {
        let others = of.iter().filter(|g| !g.acts.iter().any(|act| act == "home.order"));
        others.filter(|g| other.iter().any(|o| o.id == g.id)).map(|g| g.id.clone()).collect()
    };
    let (was, is) = (order(old, grants), order(grants, old));
    if was != is {
        out.push(format!("the order in which grants are tried: {} becomes {}", list_text(&was), list_text(&is)));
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
    let found = warnings(after, me);
    let warned = warned(after, me, &touched, n);
    // Said as data too: a host asks before either is signed.
    let nobody = |found: &[Warning]| found.iter().any(|w| matches!(w, Warning::LawFrozen | Warning::LockedOut));
    let frozen = nobody(&found) && !nobody(&warnings(before, me));
    // Alone, or as one of several who decide together.
    let alone = |world: &World, law: &Law, key: &String| speaks(world, std::slice::from_ref(key), &law.amend);
    let (named, still) = (law.amend.keys(), draft.amend.keys());
    let loses: Vec<&String> = keys
        .iter()
        .filter(|key| {
            alone(before, law, key) && !alone(after, draft, key) || named.contains(key) && !still.contains(key)
        })
        .collect();
    for w in &warned {
        text.push_str(&format!("\nWarning: {w}"));
    }
    ok(
        json!({"changes": changes, "rules": rules, "doors": doors, "adoptionNeeds": asks, "warnings": warned,
               "losesControl": loses, "nobodyControls": frozen}),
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
        let names = Labels { keys: BTreeMap::new(), me: "library".into(), rules: BTreeMap::new() };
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
            rules: BTreeMap::new(),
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
            ("who may use it: both(key Ada, key Ben) becomes key Ada", |l| l.use_ = key("a")),
            ("who may do sensitive things: both(key Ada, key Ben) becomes key Ada", |l| l.sensitive = key("a")),
            ("who may change the rules: both(key Ada, key Ben) becomes key Ada", |l| l.amend = key("a")),
            ("who may cancel a waiting change, beside those who may change the rules: nobody becomes key Ada", |l| l.veto = key("a")),
            ("who may recover it: nobody becomes key Ada", |l| l.recovery = key("a")),
            ("a change of the rules waits: no wait becomes 1 day", |l| l.amend_delay = 86_400),
            ("a recovery waits: no wait becomes 90 seconds", |l| l.recovery_delay = 90),
            ("a new key must prove it is held: yes becomes no", |l| l.prove_new_keys = false),
            ("an act no rule names needs: the use level becomes the amend level", |l| l.default_level = Level::Amend),
            ("\"wipe\" needs: no level of its own (the use level) becomes the sensitive level", |l| {
                l.levels.insert("wipe".into(), Level::Sensitive);
            }),
            ("\"shop#pay\" needs: the use level becomes no level of its own (the use level)", |l| l.levels.clear()),
            ("grant g: key Ada may read, up to the use level, with no end becomes key Ben may", |l| l.grants[0].holder = key("b")),
            ("may read, write", |l| l.grants[0].acts.push("write".into())),
            ("may pass it on", |l| l.grants[0].pass_on = true),
            ("until 1970-01-02T00:00:00Z", |l| l.grants[0].expires = Some(86_400)),
            ("up to the sensitive level", |l| l.grants[0].reach = Level::Sensitive),
            ("at most 5 at a time", |l| l.grants[0].cap = Some(5)),
            ("at most 7 in all", |l| l.grants[0].budget = Some(7)),
            ("grant g ends", |l| l.grants.clear()),
            ("new grant h: key Ada may read", |l| {
                let mut h = l.grants[0].clone();
                h.id = "h".into();
                l.grants.push(h);
            }),
            // Two keys of one name: the change is still said, with the key's own id.
            ("who may change the rules: both(key a, key b) becomes both(key a, key b2)", |l| {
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

    #[test]
    fn a_door_that_a_rule_opens_by_itself_is_warned_about() {
        let names = Labels { keys: BTreeMap::new(), me: "library".into(), rules: BTreeMap::new() };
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
