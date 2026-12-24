//! The law in force, in words and as data, for the drafting tools: the CLI's `colophon law` and
//! the apps' Access page show the same thing. Nothing here signs or changes the account.
use super::Account;
use colophon_law::file::law_json;
use colophon_law::modules::actors::{grant_id, owned_law};
use colophon_law::modules::grant;
use colophon_law::modules::grants::scope_of;
use colophon_law::show::{mermaid, validator_text, Names};
use colophon_law::store::account_id;
use colophon_law::{law_keys, preview_all, warnings, Law, Level, Warning, World};
use serde_json::{json, Value};
use std::collections::BTreeMap;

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

    /// This key's own entry for one app: the app account `app.add` founds for this key with
    /// `nonce` (`{"account", "scope"}`, the scope by namespace as `read`, `propose` or `write`),
    /// or `None` while the law has no such entry. An app reads it to keep its entry in step
    /// with the key's access (`app.access`), since a second `app.add` is refused.
    pub fn law_app(&self, nonce: &str) -> crate::v05::Result<Option<Value>> {
        let (me, _, law, _) = self.law_parts()?;
        let founding =
            owned_law(&me, &[self.me.id().to_owned()]).map_err(|e| crate::v05::malformed(e.0))?;
        let account = account_id(&founding, nonce);
        Ok(grant(&law, &grant_id("app", &account)).map(|g| {
            let scope: serde_json::Map<String, Value> = scope_of(g)
                .into_iter()
                .map(|(ns, access)| (ns, json!(access.name())))
                .collect();
            json!({"account": account, "scope": scope})
        }))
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
    let mut changes = Vec::new();
    let mut text = String::new();
    for k in &keys {
        for (account, allowed, refused) in
            preview_all(before, after, std::slice::from_ref(k), &acts)
        {
            text.push_str(&format!("{} in {}:", n.key(k), n.account(&account)));
            if !allowed.is_empty() {
                text.push_str(&format!(" newly may {}.", allowed.join(", ")));
            }
            if !refused.is_empty() {
                text.push_str(&format!(" may no longer {}.", refused.join(", ")));
            }
            text.push('\n');
            changes.push(json!({"key": k, "label": n.key(k), "account": account, "allowed": allowed, "refused": refused}));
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
        json!({"changes": changes, "adoptionNeeds": asks, "warnings": warned}),
        text,
    )
}
