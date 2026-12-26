//! `colophon module`: read a module's document, install it, upgrade it, take it out, and list what
//! is in. Reading checks everything a document brings as a library would; `law module read` cannot
//! do that, because the core that knows kinds is built on it. Putting one in or out is a change of
//! the library's law, so it is shown, signed, held and co-signed as `law do` is. The kinds of record
//! it brings go in first, as `namespace add` adds them. Nothing a module brings runs here.
use crate::commands::{ok, publish_write, Reply};
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, Env, Session};
use crate::owners::{catch_up, OwnersDevice, Waits};
use colophon_agent::{Brief, BRIEF_FORMAT, OWN_KINDS};
use colophon_core::catalog::TRANSLATIONS;
use colophon_core::v05::account::Account;
use colophon_core::v05::kinds::{Kind, Kinds};
use colophon_core::v05::records::Level;
use colophon_core::v05::terms::valid_namespace;
use colophon_law::modules::installed::{settings_given, Module};
use colophon_translate::check_brought;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Where a module that leaves its section open is put to be read, when nobody says.
const ANYWHERE: &str = "section";

/// What a module brings, and everything wrong with it.
pub struct Checked {
    /// The module, in the section it was put into.
    pub module: Module,
    /// What a library, or whoever installs it, would refuse. Empty if nothing.
    pub wrong: Vec<String>,
    /// What this cannot say from the document alone.
    pub unknown: Vec<String>,
}

/// Check a module's document. An error means it is not a module at all, or not one for `into`.
pub fn check(document: &Value, into: Option<&str>) -> Result<Checked, String> {
    let mut module = Module::read(document).map_err(|e| e.0)?;
    let mut unknown = vec![];
    if into.is_some() || module.is_open() {
        module = module.put_into(into.unwrap_or(ANYWHERE)).map_err(|e| e.0)?;
    }
    let mut wrong = vec![];
    let mut kinds: BTreeMap<&str, Kinds> = BTreeMap::new();
    for (ns, documents) in &module.kinds {
        if !valid_namespace(ns) {
            wrong.push(format!("kinds: {ns:?} is not a namespace"));
        }
        match Kinds::parse(documents.as_array().cloned().unwrap_or_default()) {
            Ok(parsed) => {
                for kind in parsed.iter().filter(|k| !k.readable()) {
                    unknown.push(format!("{ns}/{} is written in a later language", kind.name));
                }
                kinds.insert(ns, parsed);
            }
            Err(e) => {
                let alone = documents.as_array().into_iter().flatten();
                let named: Vec<String> = alone
                    .filter_map(|d| Kind::parse(d.clone()).err().map(|e| (d, e)))
                    .map(|(d, e)| format!("the kinds of {ns}, {}: {e}", d["name"]))
                    .collect();
                match named.is_empty() {
                    true => wrong.push(format!("the kinds of {ns}: {e}")),
                    false => wrong.extend(named),
                }
            }
        }
    }
    for (name, document) in &module.translations {
        match check_brought(document, &kinds) {
            Ok(None) => {}
            Ok(Some(open)) => unknown.push(format!("translation {name}: {open}")),
            Err(e) => wrong.push(format!("translation {name}: {e}")),
        }
    }
    for (name, rule) in &module.rules {
        let rule = rule.to_json();
        match (rule["engine"].as_str(), rule["source"].as_str()) {
            (Some(colophon_law::rules::CEDAR), Some(source)) => {
                if let Err(e) = colophon_rules::check(source) {
                    wrong.push(format!("rule {name}: {e}"));
                }
            }
            _ => unknown.push(format!("rule {name} is for an engine this version lacks")),
        }
    }
    match told(&module) {
        None => {}
        Some(Ok(None)) => unknown.push("its agent is checked by what runs it".into()),
        Some(Ok(Some((_, brief)))) => {
            let brought = |kind: &str| kinds.get(brief.namespace.as_str()).is_some_and(|k| k.get(kind).is_some());
            let lacks: Vec<&str> =
                brief.see.iter().map(String::as_str).chain(OWN_KINDS).filter(|k| !brought(k)).collect();
            if !lacks.is_empty() {
                unknown.push(format!("its agent needs {} in {}, which the module does not bring", lacks.join(", "), brief.namespace));
            }
        }
        Some(Err(e)) => wrong.push(format!("its agent: {e}")),
    }
    Ok(Checked {
        module,
        wrong,
        unknown,
    })
}

/// What a module's agent is told, in the section the module was put into, when that is a brief for
/// `colophon agent`. `Ok(None)` for another program's agent.
fn told(module: &Module) -> Option<Result<Option<(Value, Brief)>, String>> {
    let mut told = Value::Object(module.agent.clone()?);
    if told["format"] != BRIEF_FORMAT {
        return Some(Ok(None));
    }
    // `@` is the section here too.
    let open = told["namespace"].as_str().and_then(|ns| ns.strip_prefix('@')).map(str::to_owned);
    if let (Some(rest), Some(section)) = (open, &module.section) {
        told["namespace"] = json!(format!("{section}{rest}"));
    }
    Some(Brief::read(&told).and_then(|brief| match valid_namespace(&brief.namespace) {
        true => Ok(Some((told, brief))),
        false => Err(format!("{:?} is not a namespace", brief.namespace)),
    }))
}

/// The brief a module brings, for `agent run --brief`, in the section it works in.
pub(crate) fn brief_in(path: &str, into: Option<&str>) -> CliResult<Value> {
    let module = checked(path, &document(path)?, into)?.module;
    if into.is_none() && module.section.is_some() {
        return Err(usage(format!("{} fits any part of the library: say which one it is in with --into", module.name)));
    }
    match told(&module) {
        Some(Ok(Some((brief, _)))) => Ok(brief),
        Some(Err(e)) => Err(CliError::local(format!("{path}: its agent: {e}"))),
        None | Some(Ok(None)) => Err(CliError::local(format!("{path} brings no brief for `colophon agent`"))),
    }
}

const DOING: &str = "change translations";
const USE: &str = "module read <file> [--into <part>] | module list | module install <file> --for <key> [--into <part>] [--set <rule>.<field>=<value>]... \
                   [--yes | --dry-run] | module upgrade <file> [--for <key>] [--into <part>] [--set <rule>.<field>=<value>]... \
                   [--yes | --dry-run] | module remove <name> [--yes | --dry-run]";

/// Whether the command signs anything.
pub fn changes(rest: &[String]) -> bool {
    matches!(rest.first().map(String::as_str), Some("install" | "upgrade" | "remove"))
        && !rest.iter().any(|a| a == "--dry-run")
}

#[derive(Default)]
struct Given {
    names: Vec<String>,
    who: Option<String>,
    into: Option<String>,
    set: Vec<String>,
    yes: bool,
    dry: bool,
}

fn given(rest: &[String]) -> CliResult<Given> {
    let mut out = Given::default();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().cloned().ok_or_else(|| usage(format!("{a} needs a value")));
        match a.as_str() {
            "--for" if out.who.is_some() => return Err(usage("--for is given twice")),
            "--for" => out.who = Some(value()?),
            "--into" if out.into.is_some() => return Err(usage("--into is given twice")),
            "--into" => out.into = Some(value()?),
            "--set" => out.set.push(value()?),
            "--yes" | "-y" => out.yes = true,
            "--dry-run" => out.dry = true,
            a if a.starts_with("--") => return Err(usage(format!("unknown option `{a}`"))),
            _ => out.names.push(a.clone()),
        }
    }
    if out.yes && out.dry {
        return Err(usage("--yes or --dry-run, not both"));
    }
    Ok(out)
}

fn document(path: &str) -> CliResult<Value> {
    let file = std::fs::File::open(path).map_err(|e| CliError::local(format!("cannot read {path}: {e}")))?;
    let text = crate::args::read_limited(file, 1 << 20)?;
    colophon_law::file::parse_json(&text).map_err(|e| usage(format!("{path} is not a module: {}", e.0)))
}

/// The document, checked as a library would check it, in the section it goes into.
fn checked(path: &str, document: &Value, into: Option<&str>) -> CliResult<Checked> {
    let found = check(document, into).map_err(|e| usage(format!("{path}: {e}")))?;
    if !found.wrong.is_empty() {
        return Err(CliError::local(format!("{path}: {}", found.wrong.join("\n  "))));
    }
    Ok(found)
}

/// The arguments of an act on this module.
fn placed(document: Value, into: Option<&str>) -> Value {
    let mut args = json!({ "module": document });
    if let Some(section) = into {
        args["into"] = json!(section);
    }
    args
}

pub(crate) fn cli(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let (verb, rest) = rest.split_first().ok_or_else(|| usage(USE))?;
    let g = given(rest)?;
    let plain = g.who.is_none() && (g.into.is_none() || verb == "read") && g.set.is_empty() && !g.yes && !g.dry;
    match (verb.as_str(), g.names.as_slice()) {
        ("read", [path]) if plain => {
            let document = document(path)?;
            let unknown = checked(path, &document, g.into.as_deref())?.unknown;
            let view = Account::module_read(&placed(document, g.into.as_deref()))?;
            let mut text = view.text;
            if view.value["anySection"] == true {
                text.push_str("It fits any part of a library: say which with --into.\n");
            }
            for what in &unknown {
                text.push_str(&format!("Not checked: {what}\n"));
            }
            let mut value = view.value;
            value["ok"] = json!(true);
            value["notChecked"] = json!(unknown);
            Ok(ok(value, text.trim_end().to_owned()))
        }
        ("list", []) if plain => {
            let s = crate::owner::acting(env, wanted)?;
            let view = s.engine.account().module_list();
            Ok(ok(view.value, view.text))
        }
        ("install" | "upgrade", [path]) => {
            let document = document(path)?;
            let module = checked(path, &document, g.into.as_deref())?.module;
            if g.into.is_none() && module.section.is_some() {
                return Err(usage(format!("{} fits any part of the library: say which one it goes into with --into", module.name)));
            }
            if verb == "install" && g.who.is_none() && !module.asks.is_empty() {
                return Err(usage(format!(
                    "say who does what {} asks for with --for: an app, agent or device let in to the library (`colophon members`)",
                    module.name
                )));
            }
            let settings = settings_given(&module, &g.set).map_err(|e| usage(e.0))?;
            let mut args = placed(document, g.into.as_deref());
            if !settings.is_empty() {
                args["settings"] = json!(settings);
            }
            change(env, wanted, &g, &format!("module.{verb}"), &module.called(), args)
        }
        ("remove", [name]) if g.who.is_none() && g.into.is_none() && g.set.is_empty() => {
            change(env, wanted, &g, "module.remove", name, json!({ "name": name }))
        }
        _ => Err(usage(USE)),
    }
}

/// Who does a module's work: a key let in, or an account the library's law knows already.
fn name_actor(s: &Session, args: &mut Value, who: &str) -> CliResult<()> {
    let (me, world) = s.engine.account().law_world();
    if who != me && world.accounts.contains_key(who) {
        args["holder"] = json!({ "account": who, "level": "use" });
    } else {
        args["keys"] = json!([crate::owner::member_with_access(s, who)?.member.id]);
    }
    Ok(())
}

/// Writes what an act leaves to be written of a module's translations, once the library's law has the
/// change. Whatever is left is done by the same command again.
fn translate(env: &mut Env, wanted: Option<&str>, act: &str, args: &Value) -> CliResult<Reply> {
    let (owner_dir, device_dir) = crate::owner::dirs(env, wanted)?;
    let mut owner = Session::open(env, owner_dir.clone())?;
    catch_up(&mut owner, env)?;
    let device = OwnersDevice::look(&owner, &device_dir, TRANSLATIONS.namespace, DOING)?;
    drop(owner);
    if let Some(Waits::ForPart(mut reply) | Waits::ForLink(mut reply)) = device.make_ready(env, wanted, &owner_dir, DOING)? {
        reply.text = reply.text.map(|text| format!("{text}\nThe module's translations are not changed yet. Once that is done, run this again (with `upgrade`, if this was `install`)."));
        return Ok(reply);
    }
    let mut s = Session::open(env, device_dir)?;
    catch_up(&mut s, env)?;
    let mut names = Vec::new();
    for record in s.engine.account().module_translations(act, args)? {
        names.push(record["id"].clone());
        match s.engine.begin_write(TRANSLATIONS.namespace, "translation", record, Level::Write, fresh()?)? {
            Ok(action) => s.act(action)?,
            Err(denial) => return Err(CliError::refused(&denial.reason, &denial.detail)),
        };
    }
    Ok(publish_write(env, &mut s, json!({"ok": true, "translations": names})))
}

/// The answer to a change that is made, with its translations.
fn translated(env: &mut Env, wanted: Option<&str>, act: &str, args: &Value, mut value: Value, text: String) -> CliResult<Reply> {
    let again = if act == "module.install" { "Run this with `upgrade` in place of `install` to finish" } else { "Run this again to finish" };
    let done = translate(env, wanted, act, args)
        .map_err(|e| CliError::refused(e.reason(), &format!("{text}\nIts translations are not all changed: {}. {again}", e.detail().trim_end_matches('.'))))?;
    let waits = done.value["held"] == true;
    for (key, given) in done.value.as_object().into_iter().flatten().filter(|(key, _)| *key != "ok") {
        value[key] = given.clone();
    }
    let more = done.text.filter(|_| waits || done.exit != 0).map(|t| format!("\n{t}")).unwrap_or_default();
    Ok(Reply { value, text: Some(format!("{text}{more}")), ..done })
}

fn change(env: &mut Env, wanted: Option<&str>, g: &Given, act: &str, name: &str, mut args: Value) -> CliResult<Reply> {
    let (owner, device) = crate::owner::dirs(env, wanted)?;
    // A preview sends nothing, not even what waits here to be published.
    let mut s = if g.dry { Session::open_snapshot(env, owner)? } else { Session::open(env, owner)? };
    if !g.dry {
        s.sync_required(env)?;
    }
    if let Some(who) = &g.who {
        name_actor(&s, &mut args, who)?;
    }
    let account = s.engine.account();
    let seen = account.head();
    let mut plan = account.module_preview(act, &args)?;
    if g.dry {
        let mut value = plan.value;
        value["ok"] = json!(true);
        value["dryRun"] = json!(true);
        return Ok(ok(value, format!("{}\nNothing changed (dry run).", plan.text)));
    }
    let (law, kinds) = (plan.value["changesLaw"] == true, plan.value["kinds"].clone());
    let (ask, done, doing) = match act {
        "module.install" => ("Install", "Installed", "installing"),
        "module.upgrade" => ("Upgrade", "Upgraded", "upgrading"),
        _ => ("Remove", "Removed", "removing"),
    };
    let translates = plan.value["translations"].as_array().is_some_and(|t| !t.is_empty());
    if translates {
        // Refused before anything is signed, where this computer's device can't write them.
        let device = OwnersDevice::look(&s, &device, TRANSLATIONS.namespace, DOING)?;
        if device.links {
            plan.text.push_str(
                "\nThis computer's device is not marked as yours yet, and only an owner's device may write \
                 a translation. This marks it, once. An owner's device can also set access tiers.",
            );
        }
    }
    if !law && !translates && kinds == json!([]) {
        let text = format!("{}\nNothing to change: the library has {name} like this already.", plan.text);
        return Ok(ok(json!({"ok": true, "module": name, "changed": false}), text));
    }
    // Where it ends someone's writing, the same words are shown and asked about before the last sync.
    if plan.value["endsWriting"].as_array().is_none_or(Vec::is_empty) {
        env.say(&plan.text);
        let question = format!("{ask} {name}? [y/N] ");
        crate::owner::agree(env, &mut s, g.yes, &question, "nothing changed")?;
    }
    let sync = crate::law::sync_before_change(env, &mut s, device, g.yes, plan)?;
    if s.engine.account().head() != seen {
        return Err(CliError::refused(
            "conflict",
            "the library changed while this was prepared. Nothing was signed: look at it again, then repeat this",
        ));
    }
    if kinds != json!([]) {
        while let Some(needs) = s.engine.account().module_kinds_act(&args)? {
            let me = [s.id().to_owned()];
            if !s.engine.account().keys_may(needs, &me)? {
                return Err(crate::cosign::ask_kinds(&s, needs, &args)?);
            }
            let action = s.engine.account().begin_module_kinds(&args, &me, fresh()?)?;
            s.change(env, action.ok_or_else(|| CliError::local("the module's kinds are in place already"))?)?;
        }
        // The library's key opens the new parts with this sync, or with the next one if it stops here.
        s.sync_required(env)?;
    }
    let new: Vec<&str> = kinds
        .as_array()
        .into_iter()
        .flatten()
        .filter(|k| k["new"] == true)
        .filter_map(|k| k["namespace"].as_str())
        // This computer's device gets it with the translations.
        .filter(|part| *part != TRANSLATIONS.namespace)
        .collect();
    let mut more = String::new();
    for part in &new {
        more.push_str(&format!("\nTo use {part} on this computer too: `colophon namespace add {part}`"));
    }
    let mut value = json!({"ok": true, "module": name, "changed": true, "kinds": kinds, "held": false});
    if !law {
        value["revision"] = json!(s.engine.account().law_revision());
        let text = format!("{done} {name}. The library's rules stay as they are.{more}");
        drop((s, sync));
        return if translates { translated(env, wanted, act, &args, value, text) } else { Ok(ok(value, text)) };
    }
    let seen = s.engine.account().head();
    let result = crate::law::named(env, &mut s, act, &args, &seen, Some(&sync))?;
    value["revision"] = json!(result.revision);
    value["endsReading"] = json!(result.ends);
    value["rekeyed"] = json!(result.rekeyed);
    if let Some(id) = result.proposal {
        let mut reply = crate::owner::held(&s, value, &format!("{doing} the module {name}"), &id);
        let later = if translates { "\nIts translations are changed once that is done: then run this again (with `upgrade`, if this was `install`)." } else { "" };
        reply.text = reply.text.map(|text| format!("{text}{later}{more}"));
        return Ok(reply);
    }
    let after = if act == "module.remove" { "What it recorded stays." } else { "`colophon module list` shows what it may do." };
    let text = format!("{done} {name}. The library's rules are at revision {}. {after}{more}", result.revision);
    drop((s, sync));
    if translates { translated(env, wanted, act, &args, value, text) } else { Ok(ok(value, text)) }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    type Change = &'static dyn Fn(&mut Value);

    fn module() -> Value {
        json!({
            "format": "colophon/module/1", "name": "tidy", "about": "Tidies.",
            "kinds": {"@.tidy": [
                {"name": "answer", "version": 2, "merge": "fields", "required": [], "maxBytes": 1024,
                    "fields": {"text": {"type": "string", "max": 100}, "done": {"type": "boolean"}},
                    "rules": {"writers": {"text": ["maker"]}}},
                {"name": "ask", "version": 2, "merge": "fields", "required": [], "maxBytes": 1024,
                    "fields": {"title": {"type": "string", "max": 100}}}
            ]},
            "translations": {"ask-as-answer": {
                "format": "colophon/translation/1", "engine": "fields/1", "name": "ask-as-answer",
                "about": "An ask, read as an answer.",
                "from": {"namespace": "@.tidy", "kind": "ask"},
                "to": {"namespace": "@.tidy", "kind": "answer"},
                "fields": {"text": {"from": "title"}}
            }},
            "asks": [{"id": "work", "acts": ["@.read", "@.tidy.write"]}]
        })
    }

    #[test]
    fn a_whole_module_is_read_in_any_section() {
        for into in [None, Some("stock"), Some("a.b_c")] {
            let read = check(&module(), into).unwrap();
            assert_eq!((read.wrong, read.unknown), (vec![], vec![]), "{into:?}");
            let there = into.unwrap_or(ANYWHERE);
            assert!(read.module.kinds.contains_key(&format!("{there}.tidy")));
            assert_eq!(read.module.asks[0].acts[1], format!("{there}.tidy.write"));
            assert_eq!(read.module.digest, Module::read(&module()).unwrap().digest);
        }
        assert!(check(&module(), Some("Stock")).is_err());
        assert!(check(&module(), Some("")).is_err());
    }

    #[test]
    fn what_a_library_would_refuse_is_named() {
        let wrong = |change: Change| {
            let mut m = module();
            change(&mut m);
            check(&m, None).unwrap().wrong.join("; ")
        };
        let named: [(&str, Change); 7] = [
            ("the kinds of section.tidy", &|m| {
                m["kinds"]["@.tidy"][0]["fields"]["text"]["type"] = "word".into()
            }),
            ("the kinds of section.tidy", &|m| {
                m["kinds"]["@.tidy"].as_array_mut().unwrap().reverse()
            }),
            ("the kinds of section.tidy", &|m| {
                m["kinds"]["@.tidy"][0]["rules"]["writers"]["text"] = json!(["whoever"])
            }),
            ("translation ask-as-answer", &|m| {
                m["translations"]["ask-as-answer"]["fields"]["text"]["from"] = "name".into()
            }),
            ("has no asks", &|m| {
                m["translations"]["ask-as-answer"]["from"]["kind"] = "asks".into()
            }),
            ("needs \"back\": false", &|m| {
                let t = &mut m["translations"]["ask-as-answer"];
                t["from"] = json!({"namespace": "reading.saved", "kind": "item"});
            }),
            (
                "rule hours",
                &|m| m["rules"] = json!({"hours": {"format": "colophon/rule/1", "engine": "cedar/4", "source": "permit("}}),
            ),
        ];
        for (says, change) in named {
            let out = wrong(change);
            assert!(out.contains(says), "{says}: {out:?}");
        }
    }

    #[test]
    fn an_at_sign_that_names_no_section_is_refused() {
        let mut m = module();
        m["asks"][0]["acts"][0] = "@read".into();
        for into in [None, Some("stock")] {
            let refused = check(&m, into).err().unwrap();
            assert!(refused.contains("names no section"), "{refused}");
        }
    }

    #[test]
    fn a_modules_agent_is_read_with_it() {
        let mut m = module();
        let read = |m: &Value| check(m, Some("stock")).unwrap();
        m["agent"] = json!({"format": "another/1"});
        assert_eq!(read(&m).unknown, ["its agent is checked by what runs it"]);
        m["agent"] = json!({"format": "colophon/agent/1", "name": "Helper", "about": "Helps", "namespace": "@.tidy",
            "instructions": "Tidy.", "see": ["ask"], "touch": {"ask": ["title"]}});
        let checked = read(&m);
        assert_eq!(told(&checked.module).unwrap().unwrap().unwrap().1.namespace, "stock.tidy");
        assert_eq!(checked.unknown, ["its agent needs agent, allow, request in stock.tidy, which the module does not bring"]);
        // The section's name goes on with a dot, or not at all.
        m["agent"]["namespace"] = "@/x".into();
        assert!(read(&m).wrong[0].contains("is not a namespace"));
        m["agent"]["namespace"] = "@".into();
        m["agent"]["model"] = "any".into();
        assert!(read(&m).wrong[0].contains("a brief has no \"model\""));
    }

    #[test]
    fn a_built_in_part_is_read_from() {
        let mut m = module();
        let t = &mut m["translations"]["ask-as-answer"];
        t["from"] = json!({"namespace": "reading.saved", "kind": "item"});
        t["back"] = json!(false);
        let read = check(&m, None).unwrap();
        assert_eq!((read.wrong, read.unknown), (vec![], vec![]));
    }

    #[test]
    fn a_kind_the_library_brings_is_left_open() {
        let mut m = module();
        m["translations"]["ask-as-answer"]["to"]["namespace"] = "board".into();
        let read = check(&m, Some("stock")).unwrap();
        assert!(read.wrong.is_empty());
        assert!(
            read.unknown[0].contains("board/answer"),
            "{:?}",
            read.unknown
        );
    }
}
