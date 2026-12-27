//! Modules a library installs (`colophon-law`'s `modules::installed`): what a document brings, what
//! putting it in, upgrading it or taking it out would change, and which are in.
//!
//! The grants are one named act (`module.install`, `module.upgrade`, `module.remove`), signed,
//! held and co-signed as every change of law is. Kinds of record are entries of their own and go
//! first ([`Account::begin_module_kinds`]): a key can only be given access to what the library
//! keeps. None of a module runs here.
use super::action::{Asked, Built};
use super::law_view::LawView;
use super::{Account, PendingAction};
use crate::catalog::TRANSLATIONS;
use crate::model::Outcome;
use crate::v05::kinds::{Kind as KindDocument, Kinds};
use crate::v05::terms::valid_namespace;
use crate::v05::write::records::NamespaceDeclaration;
use crate::v05::{malformed, require, Result};
use colophon_law::modules::grants::{parse_record_act, RecordAct};
use colophon_law::modules::installed::{actor, grants_of, installed, Module};
use colophon_law::show::module_text;
use colophon_law::{Level, Validator};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const INSTALL: &str = "module.install";
const UPGRADE: &str = "module.upgrade";

/// Said wherever a rule is to hold what a key writes: nobody but the writer knows when that was.
const DATED: &str = "A rule goes by the date a record carries, and the key that writes it sets that date: it holds a key you trust to date its records truthfully. Calls to the home and changes of the library's rules go by a clock the key does not set.\n";

fn changes_records_by_rule(ask: &colophon_law::modules::installed::Ask) -> bool {
    !ask.rules.is_empty() && ask.acts.iter().filter_map(|a| parse_record_act(a)).any(|(_, act)| act != RecordAct::Read)
}

/// What is still to be written of a module's translations.
#[derive(Default)]
struct Translating {
    /// Records of `library.translations`, whole.
    write: Vec<Value>,
    /// Those the library has in another form, which stays: someone changed them, or took them out by hand.
    kept: Vec<String>,
    /// Each that goes in where the library has another way between the same kinds, and that one.
    beside: Vec<(String, String)>,
    /// This device can't read the translations, so what the module brought is not known.
    unread: bool,
}

/// What the library still lacks of a module's kinds.
#[derive(Default)]
struct Lacking {
    declare: Vec<NamespaceDeclaration>,
    update: Vec<(String, Value)>,
}

/// The module an act puts in: one with a section for everything it leaves open.
pub(super) fn putting_in(args: &Value) -> Result<Module> {
    let module = read(args)?;
    require(!module.is_open(), &format!("{} fits any part of the library: say which one it goes into", module.name))?;
    Ok(module)
}

/// The module an act's arguments name (`module`, and `into` where it leaves its section open).
fn read(args: &Value) -> Result<Module> {
    let module = Module::of(args).map_err(|e| malformed(e.0))?;
    // One that is only looked at may be in no section yet; its names are checked in some section.
    let placed = if module.is_open() { module.clone().put_into("section").map_err(|e| malformed(e.0))? } else { module.clone() };
    for (namespace, documents) in &placed.kinds {
        require(valid_namespace(namespace), &format!("`{namespace}` is not a namespace"))?;
        Kinds::parse(sorted(documents))?;
    }
    Ok(module)
}

/// The preview of a change that leaves the library's law as it is.
fn unchanged_law() -> LawView {
    LawView {
        value: json!({"changes": [], "rules": [], "warnings": [], "held": false,
            "endsMembership": false, "endsReading": [], "endsWriting": []}),
        text: String::new(),
    }
}

fn sorted(documents: &Value) -> Vec<Value> {
    let mut documents = documents.as_array().cloned().unwrap_or_default();
    documents.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    documents
}

fn kind_names(documents: &[Value]) -> Vec<&str> {
    documents.iter().filter_map(|d| d["name"].as_str()).collect()
}

/// Whoever writes also reads, and no rule makes a reader.
fn unreadable(module: &Module) -> Vec<String> {
    let acts = |ruled: bool| {
        module.asks.iter().filter(move |a| ruled || a.rules.is_empty()).flat_map(|a| &a.acts).filter_map(|a| parse_record_act(a))
    };
    let mut out: Vec<String> = acts(true)
        .filter(|(ns, act)| *act != RecordAct::Read && !acts(false).any(|read| read == (*ns, RecordAct::Read)))
        .map(|(ns, _)| {
            format!("It asks to change {ns} and not, without a rule, to read it: whoever can't read a part can't write there.")
        })
        .collect();
    out.dedup();
    out
}

/// The names of the rules the modules in these acts bring, by digest.
pub(super) fn rule_names(acts: &[(String, Value)]) -> BTreeMap<String, String> {
    acts.iter()
        .filter(|(act, _)| act == INSTALL || act == UPGRADE)
        .filter_map(|(_, args)| Module::of(args).ok())
        .flat_map(|m| {
            let name = m.called();
            m.rules.into_iter().map(move |(rule, d)| (d.digest().to_owned(), format!("{name}/{rule}")))
        })
        .collect()
}

/// Says in a preview what an installed module's keys are given beside its grants.
pub(super) fn say_asked(view: &mut LawView, built: &Built, names: &BTreeMap<String, String>) {
    if built.asked.is_empty() {
        return;
    }
    let given = built.asked.iter().filter(|a| a.given);
    let said: String = given.map(|a| a.text(names)).collect();
    view.value["access"] = Value::Array(built.asked.iter().map(Asked::to_json).collect());
    view.text.insert_str(0, &said);
}

impl Account {
    /// What a module's document brings and asks for, before anything of it is installed:
    /// `{"name", "about", "digest", "section", "anySection", "kinds", "rules", "asks", "warnings"}`.
    /// `args` is `{"module": document}`, with `into` for one that leaves its section open.
    pub fn module_read(args: &Value) -> Result<LawView> {
        let module = read(args)?;
        let warnings = unreadable(&module);
        let kinds: serde_json::Map<String, Value> =
            module.kinds.iter().map(|(ns, d)| (ns.clone(), json!(kind_names(&sorted(d))))).collect();
        let rules: serde_json::Map<String, Value> = module
            .rules
            .iter()
            .map(|(name, d)| (name.clone(), json!({"digest": d.digest(), "document": d.to_json()})))
            .collect();
        let asks: Vec<Value> = module
            .asks
            .iter()
            .map(|a| json!({"id": a.id, "acts": a.acts, "passOn": a.pass_on, "reach": a.reach.name(), "rules": a.rules}))
            .collect();
        let mut text = module_text(&module);
        if module.asks.iter().any(changes_records_by_rule) {
            text.push_str(DATED);
        }
        for warning in &warnings {
            text.push_str(&format!("Warning: {warning}\n"));
        }
        Ok(LawView {
            value: json!({"name": module.name, "about": module.about, "digest": module.digest,
                "section": module.section, "anySection": module.is_open(), "kinds": kinds, "rules": rules, "asks": asks, "warnings": warnings}),
            text,
        })
    }

    /// The modules installed here, from the law in force: `{"modules": [{"name", "account",
    /// "keys", "grants"}]}`. The law names a rule by the digest of its document.
    pub fn module_list(&self) -> LawView {
        let st = self.d.auth.state();
        let (law, standing) = (st.law_in_force(), st.standing_law());
        let names = self.key_names();
        let (mut rows, mut text) = (Vec::new(), String::new());
        for name in installed(law) {
            let account = match actor(law, &name) {
                Ok(Validator::Account(account, Level::Use)) => Some(account),
                _ => None,
            };
            let keys: Vec<(String, String)> = account
                .as_ref()
                .and_then(|a| st.owned_keys(a))
                .unwrap_or_default()
                .into_iter()
                .map(|id| (names.get(&id).cloned().unwrap_or_else(|| id.clone()), id))
                .collect();
            let who: Vec<&str> = keys.iter().map(|(label, _)| label.as_str()).collect();
            let who = if who.is_empty() { String::new() } else { format!(", done by {}", who.join(" and ")) };
            text.push_str(&format!("{name}{who}\n"));
            let mut grants = Vec::new();
            for g in grants_of(law, &name) {
                let rules: Vec<Value> = g.holder.rules().iter().map(colophon_law::rules::RuleUse::to_json).collect();
                let held: Vec<String> = g
                    .holder
                    .rules()
                    .iter()
                    .map(|r| colophon_law::show::set_text(&colophon_law::store::short(r.digest()), r.settings()))
                    .collect();
                let held = if held.is_empty() { String::new() } else { format!(", when the rule {} says yes", held.join(" and ")) };
                // Whoever did its work gave it up, or was put out.
                let ended = !standing.grants.iter().any(|now| now.id == g.id);
                text.push_str(&format!(
                    "  {} {}{}{held}\n",
                    if ended { "no longer may" } else { "may" },
                    colophon_law::show::acts_text(&g.acts),
                    colophon_law::show::powers(g.reach, g.pass_on)
                ));
                grants.push(json!({"id": g.id, "acts": g.acts, "reach": g.reach.name(), "passOn": g.pass_on, "rules": rules, "ended": ended}));
            }
            let keys: Vec<Value> = keys.iter().map(|(label, id)| json!({"id": id, "label": label})).collect();
            rows.push(json!({"name": name, "account": account, "keys": keys, "grants": grants}));
        }
        if rows.is_empty() {
            text.push_str("No modules are installed.\n");
        }
        LawView { value: json!({"modules": rows}), text: text.trim_end().to_owned() }
    }

    /// What `module.install`, `module.upgrade` or `module.remove` would change, as
    /// [`Account::act_preview`] says it, and before it what the document brings (in the section `into`, where it leaves that open): `kinds` lists what
    /// is still to be added first ([`Account::begin_module_kinds`]), and `changesLaw` is false when
    /// nothing is left for the act itself.
    pub fn module_preview(&self, act: &str, args: &Value) -> Result<LawView> {
        require([INSTALL, UPGRADE, "module.remove"].contains(&act), "that is not an act on a module")?;
        let translating = self.translating(act, args)?;
        let mut translations = Vec::new();
        let mut translated = String::new();
        for record in &translating.write {
            let (name, removed) = (record["id"].as_str().unwrap_or("?"), record["removed"] == true);
            let document = &record["document"];
            let end = |side: &str| {
                let part = |name: &str| document[side][name].as_str().unwrap_or("?").to_owned();
                (part("namespace"), part("kind"))
            };
            let ends = [end("from"), end("to")];
            let [from, to] = ends.each_ref().map(|(namespace, kind)| format!("{namespace}/{kind}"));
            translated.push_str(&match removed {
                true => format!("The translation {name} of {from} to {to} is taken out.\n"),
                false => format!("The translation {name} is put into {}: every member may then read {from} as {to}.\n", TRANSLATIONS.namespace),
            });
            if !removed {
                let module = putting_in(args)?;
                let brought = |(namespace, kind): &(String, String)| {
                    let own = module.kinds.get(namespace).and_then(Value::as_array);
                    own.is_some_and(|kinds| kinds.iter().any(|k| k["name"] == kind.as_str()))
                        || self.modules().module(namespace).is_some()
                        || crate::catalog::namespace(namespace).is_some()
                };
                for (end, kind) in ends.iter().zip([&from, &to]).filter(|(end, _)| !brought(end)) {
                    let have = self.d.auth.state().kinds(&end.0).is_some_and(|kinds| kinds.get(&end.1).is_some());
                    translated.push_str(&format!(
                        "  {kind} is not this module's own{}.\n",
                        if have { ": another part of the library keeps it" } else { ", and the library does not keep it" }
                    ));
                }
            }
            for (_, other) in translating.beside.iter().filter(|(id, _)| id == name) {
                translated.push_str(&format!("  The library has a translation between these two already ({other}), so apps no longer know which to use.\n"));
            }
            translations.push(json!({"name": name, "removed": removed, "from": from, "to": to}));
        }
        for name in &translating.kept {
            translated.push_str(&format!("The translation {name} was changed or taken out here by hand, so it stays as it is.\n"));
        }
        if translating.unread {
            translated.push_str(&format!("This device can't read {}, so any translation the module brought stays.\n", TRANSLATIONS.namespace));
        }
        if act == "module.remove" {
            // One that only brought translations has no place in the law, and neither has one whose act is done already.
            let name = args["name"].as_str().unwrap_or_default();
            let nothing = translations.is_empty() && translating.kept.is_empty();
            let lawful = nothing || installed(self.d.auth.state().law_in_force()).iter().any(|m| m == name);
            let mut view = if lawful { self.act_preview(act, args)? } else { unchanged_law() };
            view.value["kinds"] = json!([]);
            view.value["translations"] = json!(translations);
            view.value["changesLaw"] = json!(lawful);
            view.text.insert_str(0, &format!("What it recorded stays, and so do its kinds of record.\n{translated}"));
            view.text.truncate(view.text.trim_end().len());
            return Ok(view);
        }
        let module = putting_in(args)?;
        let lacking = self.lacking_kinds(&module)?;
        let mut said = Self::module_read(args)?.text;
        let mut kinds = Vec::new();
        for d in &lacking.declare {
            let names = kind_names(&d.kinds);
            said.push_str(&format!("The library starts to keep {} ({}).\n", d.namespace, names.join(", ")));
            kinds.push(json!({"namespace": d.namespace, "kinds": names, "new": true}));
        }
        for (namespace, document) in &lacking.update {
            let name = document["name"].as_str().unwrap_or("?");
            said.push_str(&format!("The kind {name} in {namespace} is added or made wider.\n"));
            kinds.push(json!({"namespace": namespace, "kinds": [name], "new": false}));
        }
        said.push_str(&translated);
        // A module that asks for nothing has no place in the law.
        let in_law = installed(self.d.auth.state().law_in_force()).contains(&module.called());
        let none = module.asks.is_empty() && (act == INSTALL || !in_law);
        let mut view = if none {
            said.push_str("It asks for nothing, so the library's rules stay as they are");
            said.push_str(if module.translations.is_empty() { ", and there is nothing of it to upgrade or remove.\n" } else { ".\n" });
            unchanged_law()
        } else {
            self.act_preview(act, args)?
        };
        let law = self.d.auth.state().law_in_force();
        let changes = !none
            && (!law.stays(&self.act_draft(act, args)?)
                || view.value["access"].as_array().is_some_and(|rows| rows.iter().any(|a| a["given"] == true)));
        view.value["module"] = json!({"name": module.called(), "digest": module.digest});
        view.value["kinds"] = json!(kinds);
        view.value["translations"] = json!(translations);
        view.value["changesLaw"] = json!(changes);
        view.text = format!("{said}{}", view.text).trim_end().to_owned();
        Ok(view)
    }

    /// The next entry that adds kinds of record a module brings and the library lacks, or none:
    /// every new namespace at once, then each kind that is new or made wider. Do them until there
    /// is none, then the act.
    pub fn begin_module_kinds(&self, args: &Value, signers: &[String], seed: [u8; 32]) -> Result<Option<PendingAction>> {
        let lacking = self.lacking_kinds(&putting_in(args)?)?;
        if !lacking.declare.is_empty() {
            return self.begin_add_namespaces(&lacking.declare, signers, seed).map(Some);
        }
        let next = lacking.update.into_iter().next();
        next.map(|(namespace, document)| self.begin_update_kind(&namespace, document, signers)).transpose()
    }

    /// The act [`Self::begin_module_kinds`] needs its signers to be allowed next, if any.
    pub fn module_kinds_act(&self, args: &Value) -> Result<Option<&'static str>> {
        let lacking = self.lacking_kinds(&putting_in(args)?)?;
        Ok(match (lacking.declare.is_empty(), lacking.update.is_empty()) {
            (false, _) => Some("namespace.add"),
            (true, false) => Some("kind.update"),
            (true, true) => None,
        })
    }

    /// The records of `library.translations` still to be written for this act, once the library's law
    /// has the change: what the module brings, and those it brought and brings no longer, marked
    /// removed. A device of the owner's writes them. None is left when all of it is done.
    pub fn module_translations(&self, act: &str, args: &Value) -> Result<Vec<Value>> {
        Ok(self.translating(act, args)?.write)
    }

    fn translating(&self, act: &str, args: &Value) -> Result<Translating> {
        let namespace = TRANSLATIONS.namespace;
        let (called, section, brings) = if act == "module.remove" {
            let name = args["name"].as_str().ok_or_else(|| malformed("`name` is the module's name"))?;
            (name.to_owned(), None, Default::default())
        } else {
            let module = putting_in(args)?;
            (module.called(), module.section.clone(), module.translations)
        };
        let mut have = BTreeMap::new();
        if self.d.auth.state().namespaces().iter().any(|n| n == namespace) {
            let answer = self.query(namespace, "read", json!({}))?;
            let Outcome::Success { value, .. } = answer else {
                require(brings.is_empty(), &format!("this device can't read {namespace}, where the module's translations go"))?;
                return Ok(Translating { unread: true, ..Translating::default() });
            };
            for record in value["records"]["translation"].as_array().into_iter().flatten() {
                have.insert(record["id"].as_str().unwrap_or_default().to_owned(), record["value"].clone());
            }
        }
        let digest = |document: &Value| Ok::<_, crate::v05::Failure>(crate::v05::encoding::digest(&crate::v05::encoding::canonical(document)?));
        let mut out = Translating::default();
        let mut ids = BTreeSet::new();
        for (name, document) in &brings {
            // One module may be in several sections, each with its own.
            let id = section.as_ref().map_or_else(|| name.clone(), |section| format!("{name}@{section}"));
            ids.insert(id.clone());
            let brought = digest(document)?;
            if let Some(old) = have.get(&id) {
                let (now, removed) = (digest(&old["document"])?, old["removed"] == true);
                if now == brought && !removed {
                    continue;
                }
                let ours = old["module"] == called.as_str();
                let as_brought = ours && old["brought"] == now.as_str();
                // The library's own word on it stands: changed, or taken out by hand.
                if !as_brought && (ours || act == UPGRADE) {
                    out.kept.push(id);
                    continue;
                }
                require(
                    now == brought || as_brought,
                    &format!("the library has another translation called {id}, which this module did not bring. Nothing changed"),
                )?;
            }
            let same = |other: &&String| {
                let old = &have[*other];
                **other != id && old["removed"] != true && ["from", "to"].iter().all(|end| old["document"][end] == document[end])
            };
            out.beside.extend(have.keys().find(same).map(|other| (id.clone(), other.clone())));
            out.write.push(json!({"id": id, "document": document, "module": called, "brought": brought}));
        }
        if act == INSTALL {
            return Ok(out);
        }
        for (name, old) in have {
            if old["module"] != called.as_str() || old["removed"] == true || ids.contains(&name) {
                continue;
            }
            if old["brought"] != digest(&old["document"])?.as_str() {
                out.kept.push(name);
                continue;
            }
            out.write.push(json!({"id": name, "document": old["document"], "module": called, "brought": old["brought"], "removed": true}));
        }
        Ok(out)
    }

    fn lacking_kinds(&self, module: &Module) -> Result<Lacking> {
        let st = self.d.auth.state();
        let mut out = Lacking::default();
        if !module.translations.is_empty() && !st.namespaces().iter().any(|n| n == TRANSLATIONS.namespace) {
            out.declare.push(TRANSLATIONS.declaration());
        }
        for (namespace, documents) in &module.kinds {
            let documents = sorted(documents);
            let own = || malformed(format!("{namespace} is kept with kinds of its own, which no module changes"));
            let shared = crate::catalog::namespace(namespace).map(|n| n.kinds());
            if self.modules().module(namespace).is_some() || shared.is_some_and(|kinds| kinds != documents) {
                return Err(own());
            }
            if !st.namespaces().contains(namespace) {
                out.declare.push(NamespaceDeclaration { namespace: namespace.clone(), kinds: documents, members: Vec::new() });
                continue;
            }
            let mut kinds = st.kinds(namespace).ok_or_else(own)?.as_ref().clone();
            for document in documents {
                let kind = KindDocument::parse(document.clone())?;
                let have = kinds.iter().find(|k| k.name == kind.name);
                // The same, or a later version that only added to this one.
                if have.is_some_and(|k| *k == kind || k.version > kind.version) {
                    continue;
                }
                let name = kind.name.clone();
                kinds = kinds.update(kind).map_err(|_| {
                    malformed(format!("{namespace} has another kind called {name}: a module can only add to a kind, under a higher version"))
                })?;
                out.update.push((namespace.clone(), document));
            }
        }
        Ok(out)
    }
}
