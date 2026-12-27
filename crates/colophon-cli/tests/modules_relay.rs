//! `colophon module` against the reference relay: the scribe example is read, tried, installed for
//! an agent, used, held to its rule, upgraded and taken out, and what it recorded stays. Then the
//! same under rules that wait, and with two owners who decide together.
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked:
//!
//! ```text
//! cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm
//! COLOPHON_HOME_WASM=<target>/wasm32-unknown-unknown/release/colophon_home_wasm.wasm \
//!   cargo test -p colophon-cli --test modules_relay -- --ignored
//! ```
#![allow(clippy::unwrap_used)]

mod relay_support;
use relay_support::{env, start, strs, Relay, ORIGIN, TOKEN};

use colophon_cli::args;
use colophon_cli::error::{CliError, CliResult};
use colophon_cli::transport::{HttpRequest, Transport};
use colophon_core::v05::engine::exchange::{Method, Response};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Once;

const SCRIBE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../colophon-law/examples/modules/scribe.json");
const ALL_DAY: [&str; 4] = ["--set", "hours.from=0h", "--set", "hours.to=24h"];

fn try_run(root: &Path, port: u16, argv: &[&str]) -> CliResult<Value> {
    for _ in 0..10 {
        match colophon_cli::commands::run(&mut env(root, port), &args::parse(&strs(argv))?) {
            Err(CliError::Transport { retry_after: Some(s), .. }) => {
                std::thread::sleep(std::time::Duration::from_secs(s))
            }
            r => return r.map(|r| r.value),
        }
    }
    panic!("{argv:?}: the home kept asking to wait");
}

fn run(root: &Path, port: u16, argv: &[&str]) -> Value {
    try_run(root, port, argv).unwrap_or_else(|e| panic!("{argv:?}: {e:?}"))
}

fn refused(root: &Path, port: u16, argv: &[&str]) -> String {
    match try_run(root, port, argv) {
        Ok(v) => panic!("{argv:?} was let through: {v}"),
        Err(e) => format!("{}: {}", e.reason(), e.detail()),
    }
}

/// A library that keeps notes, and an agent let in to write them.
fn library(name: &str) -> (Relay, PathBuf, String) {
    static TOKEN_SET: Once = Once::new();
    TOKEN_SET.call_once(|| std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN));
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-{name}-{tag}"));
    let relay = start(&tmp.join("relay"));
    let p = relay.port;
    let made = run(&tmp.join("owner"), p, &["create", "--home", ORIGIN, "--namespaces", "notes"]);
    let account = made["account"].as_str().unwrap().to_string();
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    let asked = run(&tmp.join("agent"), p, &[
        "request", "--account", &account, "--home", &home, "--label", "Notes agent", "--write", "notes",
    ]);
    run(&tmp.join("owner"), p, &["approve", asked["request"].as_str().unwrap(), "--yes"]);
    run(&tmp.join("agent"), p, &["write", "notes", "createNotebook", r#"{"id":"b","title":"Field notes"}"#]);
    (relay, tmp, account)
}

fn install<'a>(more: &[&'a str]) -> Vec<&'a str> {
    [&["module", "install", SCRIBE, "--for", "Notes agent"][..], &ALL_DAY, more].concat()
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_module_is_installed_used_upgraded_and_taken_out() {
    let (relay, tmp, _) = library("modules");
    let p = relay.port;
    let (owner, agent) = (tmp.join("owner"), tmp.join("agent"));
    let revision = || run(&owner, p, &["law", "show"])["law"]["revision"].clone();
    let tidied = |id: &str| format!(r#"{{"id":"{id}","note":{{"namespace":"notes","kind":"notebook","id":"b"}},"how":"sorted"}}"#);

    let read = run(&owner, p, &["module", "read", SCRIBE]);
    assert_eq!(read["kinds"], json!({"notes.tidy": ["tidied"]}), "{read}");
    assert_eq!(run(&owner, p, &["module", "list"])["modules"], json!([]));

    // A dry run says what would come in and signs nothing.
    let before = revision();
    let dry = run(&owner, p, &install(&["--dry-run"]));
    assert_eq!(dry["kinds"], json!([{"namespace": "notes.tidy", "kinds": ["tidied"], "new": true}]), "{dry}");
    assert_eq!((dry["dryRun"].clone(), dry["changesLaw"].clone()), (json!(true), json!(true)), "{dry}");
    assert_eq!(revision(), before);
    assert!(!run(&owner, p, &["namespaces"]).to_string().contains("notes.tidy"));
    assert!(refused(&agent, p, &install(&["--yes"])).len() > 1);

    let done = run(&owner, p, &install(&["--yes"]));
    assert_eq!((done["changed"].clone(), done["held"].clone()), (json!(true), json!(false)), "{done}");
    let list = run(&owner, p, &["module", "list"]);
    assert_eq!(list["modules"][0]["name"], "scribe", "{list}");
    assert_eq!(list["modules"][0]["keys"][0]["label"], "Notes agent", "{list}");
    assert_eq!(run(&owner, p, &install(&["--dry-run"]).iter().map(|a| if *a == "install" { "upgrade" } else { a }).collect::<Vec<_>>())["changesLaw"], false);

    // The agent uses what it was granted, in the part the module brought and beside it.
    run(&agent, p, &["write", "notes.tidy", "tidied", &tidied("t1")]);
    run(&agent, p, &["write", "notes", "createNotebook", r#"{"id":"c","title":"Tidy"}"#]);
    run(&owner, p, &["namespace", "add", "notes.tidy"]);
    let seen = |ns: &str| run(&owner, p, &["read", ns]).to_string();
    assert!(seen("notes.tidy").contains("t1") && seen("notes").contains("Tidy"));

    // Hours that never come: the rule says no, and reading goes on.
    run(&owner, p, &["module", "upgrade", SCRIBE, "--set", "hours.to=0h", "--yes"]);
    refused(&agent, p, &["write", "notes.tidy", "tidied", &tidied("t2")]);
    run(&agent, p, &["read", "notes"]);
    // What was written while it said yes stays, on every device.
    assert!(seen("notes.tidy").contains("t1") && seen("notes").contains("Tidy"));
    assert!(run(&agent, p, &["read", "notes"]).to_string().contains("Tidy"));

    // The next version keeps the settings it finds and widens its kind.
    let mut next: Value = serde_json::from_str(&std::fs::read_to_string(SCRIBE).unwrap()).unwrap();
    next["about"] = json!("Tidies notes and says why");
    let kind = &mut next["kinds"]["notes.tidy"][0];
    kind["version"] = json!(2);
    kind["fields"]["why"] = json!({"type": "string", "max": 200});
    let v2 = tmp.join("scribe-2.json");
    std::fs::write(&v2, next.to_string()).unwrap();
    let v2 = v2.to_str().unwrap();
    run(&owner, p, &["module", "upgrade", v2, "--yes"]);
    refused(&agent, p, &["write", "notes.tidy", "tidied", &tidied("t2")]);
    run(&owner, p, &["module", "upgrade", v2, "--set", "hours.to=24h", "--yes"]);
    run(&agent, p, &["write", "notes.tidy", "tidied", r#"{"id":"t3","note":{"namespace":"notes","kind":"notebook","id":"c"},"why":"it was late"}"#]);
    assert!(seen("notes.tidy").contains("it was late"));

    // Taken out, its agent does nothing more and its records stay.
    let gone = run(&owner, p, &["module", "remove", "scribe", "--yes"]);
    assert_eq!(gone["held"], false, "{gone}");
    assert_eq!(run(&owner, p, &["module", "list"])["modules"], json!([]));
    refused(&agent, p, &["write", "notes.tidy", "tidied", &tidied("t4")]);
    // The key did the module's work and nothing else, so it is no member any more.
    let members = run(&owner, p, &["members"]);
    let row = members["members"].as_array().and_then(|m| m.iter().find(|m| m["label"] == "Notes agent"));
    assert!(row.is_none_or(|m| !m["revokedAt"].is_null()), "{members}");
    let left = seen("notes.tidy");
    assert!(left.contains("t1") && left.contains("t3") && !left.contains("t4"), "{left}");
    assert!(seen("notes").contains("Tidy"));
    assert!(refused(&owner, p, &["module", "remove", "scribe", "--yes"]).contains("scribe"));
    drop(relay);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_module_that_fits_any_part_goes_where_it_is_told() {
    let (relay, tmp, _) = library("modules-into");
    let p = relay.port;
    let (owner, agent) = (tmp.join("owner"), tmp.join("agent"));
    let open = std::fs::read_to_string(SCRIBE).unwrap().replace("\"notes.", "\"@.");
    let file = tmp.join("open.json");
    std::fs::write(&file, open).unwrap();
    let file = file.to_str().unwrap();

    assert_eq!(run(&owner, p, &["module", "read", file])["anySection"], true);
    let read = run(&owner, p, &["module", "read", file, "--into", "notes"]);
    assert_eq!((read["section"].clone(), read["kinds"].clone()), (json!("notes"), json!({"notes.tidy": ["tidied"]})), "{read}");
    let put = |verb: &str, more: &[&str]| -> Vec<String> {
        [&["module", verb, file][..], more].concat().iter().map(|a| a.to_string()).collect()
    };
    let install = |more: &[&str]| put("install", &[&["--for", "Notes agent", "--yes"][..], &ALL_DAY, more].concat());
    fn all(v: &[String]) -> Vec<&str> {
        v.iter().map(String::as_str).collect()
    }
    assert!(refused(&owner, p, &all(&install(&[]))).contains("--into"));
    // A name no namespace has, or one that would turn an ask about records into an act on the library.
    for (section, why) in [
        (".", "is not a section a module can go into"),
        ("a..b", "is not a section a module can go into"),
        ("colophon", "is not a section a module can go into"),
        ("law", "the library's own acts"),
        ("member.notes", "the library's own acts"),
    ] {
        assert!(refused(&owner, p, &all(&install(&["--into", section]))).contains(why), "{section}");
    }
    run(&owner, p, &all(&install(&["--into", "notes"])));
    assert_eq!(run(&owner, p, &["module", "list"])["modules"][0]["name"], "scribe@notes");
    let tidied = r#"{"id":"t1","note":{"namespace":"notes","kind":"notebook","id":"b"}}"#;
    run(&agent, p, &["write", "notes.tidy", "tidied", tidied]);

    // An upgrade finds who does its work and what its rules were set to, there and nowhere else.
    let again = run(&owner, p, &all(&put("upgrade", &["--into", "notes", "--dry-run"])));
    assert_eq!(again["changesLaw"], false, "{again}");
    assert!(refused(&owner, p, &all(&put("upgrade", &["--into", "reading", "--yes"]))).contains("scribe@reading"));

    run(&owner, p, &["module", "remove", "scribe@notes", "--yes"]);
    assert_eq!(run(&owner, p, &["module", "list"])["modules"], json!([]));
    drop(relay);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// A module that keeps asks and answers in any part, with these translations of one to the other.
fn tidy(names: &[(&str, &str)], asks: Value) -> String {
    let field = json!({"type": "string", "max": 100});
    let kind = |name: &str, fields: Value| json!({"name": name, "version": 2, "merge": "fields", "required": [], "maxBytes": 1024, "fields": fields});
    let translations: serde_json::Map<String, Value> = names
        .iter()
        .map(|(name, about)| {
            (name.to_string(), json!({
                "format": "colophon/translation/1", "engine": "fields/1", "name": name, "about": about,
                "from": {"namespace": "@.tidy", "kind": "ask"}, "to": {"namespace": "@.tidy", "kind": "answer"},
                "fields": {"text": {"from": "title"}},
            }))
        })
        .collect();
    json!({
        "format": "colophon/module/1", "name": "tidy", "about": "Tidies.",
        "kinds": {"@.tidy": [kind("answer", json!({"text": field})), kind("ask", json!({"title": field}))]},
        "translations": translations, "asks": asks,
    })
    .to_string()
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_modules_translations_go_in_with_it_and_only_its_own_come_out() {
    let (relay, tmp, _) = library("modules-translate");
    let p = relay.port;
    let owner = tmp.join("owner");
    let file = |name: &str, text: String| {
        let path = tmp.join(name);
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_owned()
    };
    // It may use the translations too, which the library starts to keep with this module.
    let work = json!([{"id": "work", "acts": ["@.tidy.read", "@.tidy.write", "library.translations.read", "library.translations.write"]}]);
    let first = file("first.json", tidy(&[("a", "First."), ("b", "Second.")], work.clone()));
    let next = file("next.json", tidy(&[("b", "Second, better."), ("c", "Third."), ("d", "Fourth.")], work));
    let named = |name: &str| run(&owner, p, &["read", "library.translations", "get", &json!({"kind": "translation", "id": format!("{name}@notes")}).to_string()])["value"].clone();
    let install = |verb: &str, path: &str, into: &str, last: &str| {
        run(&owner, p, &["module", verb, path, "--for", "Notes agent", "--into", into, last])
    };

    let shown = install("install", &first, "notes", "--dry-run");
    assert_eq!(shown["translations"], json!(["a", "b"].map(|name| {
        json!({"name": format!("{name}@notes"), "removed": false, "from": "notes.tidy/ask", "to": "notes.tidy/answer"})
    })), "{shown}");
    let done = install("install", &first, "notes", "--yes");
    assert_eq!((&done["translations"], &done["held"]), (&json!(["a@notes", "b@notes"]), &json!(false)), "{done}");
    let a = named("a")["value"].clone();
    assert!(run(&tmp.join("agent"), p, &["read", "library.translations"]).to_string().contains("a@notes"));
    // Whatever it was given there, only a device of the owner's says what a translation is.
    let own = json!({"id": "z", "document": a["document"]}).to_string();
    let not = refused(&tmp.join("agent"), p, &["write", "library.translations", "translation", &own]);
    assert!(not.contains("document"), "{not}");
    assert_eq!((&a["module"], &a["document"]["from"]["namespace"]), (&json!("tidy@notes"), &json!("notes.tidy")), "{a}");
    assert_eq!(a["brought"].as_str().unwrap().len(), 64);
    assert_eq!(install("upgrade", &first, "notes", "--yes")["changed"], false, "all of it is in");

    // The same document goes into another section too, and comes out of that one alone.
    assert_eq!(install("install", &first, "other", "--yes")["translations"], json!(["a@other", "b@other"]));
    assert_eq!(run(&owner, p, &["module", "remove", "tidy@other", "--yes"])["translations"], json!(["a@other", "b@other"]));
    assert_eq!(named("a")["value"]["removed"], Value::Null);

    // Someone else's translation of the same name is not written over, and nothing is signed for it.
    let theirs = json!({"id": "a@third", "document": {"about": "Theirs."}}).to_string();
    run(&owner, p, &["write", "library.translations", "translation", &theirs]);
    let clash = refused(&owner, p, &["module", "install", &first, "--for", "Notes agent", "--into", "third", "--yes"]);
    assert!(clash.contains("another translation called a@third"), "{clash}");
    assert_eq!(run(&owner, p, &["module", "list"])["modules"].as_array().unwrap().len(), 1);

    // An upgrade puts in what is new, in place of what is still as it was brought.
    assert_eq!(install("upgrade", &next, "notes", "--yes")["translations"], json!(["b@notes", "c@notes", "d@notes", "a@notes"]));
    assert_eq!(named("a")["value"]["removed"], true);
    assert_eq!(named("b")["value"]["document"]["about"], "Second, better.");
    install("upgrade", &first, "notes", "--yes");
    assert_eq!((&named("a")["value"]["removed"], &named("c")["value"]["removed"]), (&Value::Null, &json!(true)));
    install("upgrade", &next, "notes", "--yes");

    // One the owner changed since is the owner's: it stays when the module is upgraded, goes and comes again.
    let mut own = named("c")["value"].clone();
    own["id"] = json!("c@notes");
    own["document"]["about"] = json!("Ours.");
    run(&owner, p, &["write", "library.translations", "translation", &own.to_string()]);
    // And one the owner takes out for good stays out.
    let out = json!({"id": "d@notes", "document": named("d")["value"]["document"], "removed": true}).to_string();
    run(&owner, p, &["write", "library.translations", "translation", &out]);
    assert_eq!(install("upgrade", &next, "notes", "--yes")["changed"], false);
    let gone = run(&owner, p, &["module", "remove", "tidy@notes", "--yes"]);
    assert_eq!(gone["translations"], json!(["b@notes"]), "{gone}");
    let alone = file("alone.json", tidy(&[("b", "Second, better."), ("c", "Third."), ("d", "Fourth.")], json!([])));
    let again = run(&owner, p, &["module", "install", &alone, "--into", "notes", "--yes"]);
    assert_eq!(again["translations"], json!(["b@notes", "d@notes"]), "installing asks for all of it again");
    assert_eq!(named("c")["value"]["document"]["about"], "Ours.");
    run(&owner, p, &["module", "remove", "tidy@notes", "--yes"]);

    // One that asks for nothing goes in, changes and comes out too.
    let quiet = file("quiet.json", tidy(&[("e", "Fifth.")], json!([])));
    let quiet_in = |verb: &str| run(&owner, p, &["module", verb, &quiet, "--into", "notes", "--yes"]);
    assert_eq!(quiet_in("install")["translations"], json!(["e@notes"]));
    assert_eq!(quiet_in("upgrade")["changed"], false);
    assert_eq!(run(&owner, p, &["module", "remove", "tidy@notes", "--yes"])["translations"], json!(["e@notes"]));
    assert_eq!(run(&owner, p, &["module", "remove", "tidy@notes", "--yes"])["changed"], false, "only the owner's own is left");
    assert!(refused(&owner, p, &["module", "remove", "tidy@other", "--yes"]).contains("tidy@other"), "nothing of it ever stayed");
    drop(relay);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_module_waits_and_takes_effect_after_the_delay() {
    let (relay, tmp, _) = library("modules-wait");
    let p = relay.port;
    let (owner, agent) = (tmp.join("owner"), tmp.join("agent"));
    let keys = run(&owner, p, &["keys"]);
    let delay = json!({"seconds": 5, "veto": {"key": keys["keys"][0]["key"]}}).to_string();
    run(&owner, p, &["law", "do", "delay.set", &delay, "--yes"]);
    // The kinds go in; then the home's answer to the change that waits never comes, so its receipt, which lets the change stand, is found in the home's list.
    let listed = std::rc::Rc::new(std::cell::Cell::new(false));
    let mut lost = env(&owner, p);
    let net = std::mem::replace(&mut lost.transport, Box::new(GoneAfterChange { net: None }));
    lost.transport = Box::new(LosesAnswer { net, sent: 0, listed: listed.clone() });
    let half = colophon_cli::commands::run(&mut lost, &args::parse(&strs(&install(&["--yes"]))).unwrap()).unwrap().value;
    assert_eq!((&half["held"], listed.get()), (&json!(true), true), "{half}");
    assert_eq!(run(&owner, p, &["module", "list"])["modules"], json!([]), "not yet");
    let id = run(&owner, p, &["changes"])["rules"][0]["proposal"].as_str().unwrap().to_string();
    std::thread::sleep(std::time::Duration::from_secs(8));
    run(&owner, p, &["law", "enact", &id, "--yes"]);
    assert_eq!(run(&owner, p, &["module", "list"])["modules"][0]["name"], "scribe");
    run(&agent, p, &["write", "notes.tidy", "tidied", r#"{"id":"t1","note":{"namespace":"notes","kind":"notebook","id":"b"}}"#]);

    // Translations wait for the module, and then for this computer to be the owner's to write them.
    let path = tmp.join("tidy.json");
    std::fs::write(&path, tidy(&[("a", "First.")], json!([{"id": "work", "acts": ["@.tidy.read", "@.tidy.write"]}]))).unwrap();
    let put = |verb: &str| {
        let mut argv = vec!["module", verb, path.to_str().unwrap(), "--into", "notes", "--yes"];
        argv.extend(if verb == "install" { &["--for", "Notes agent"][..] } else { &[] });
        run(&owner, p, &argv)
    };
    let stands = || {
        let id = run(&owner, p, &["changes"])["rules"][0]["proposal"].as_str().unwrap().to_string();
        std::thread::sleep(std::time::Duration::from_secs(8));
        run(&owner, p, &["law", "enact", &id, "--yes"]);
    };
    let half = put("install");
    assert_eq!((&half["held"], &half["translations"]), (&json!(true), &Value::Null), "{half}");
    stands();
    // First its access to the translations, then the mark.
    for _ in 0..2 {
        let half = put("upgrade");
        assert_eq!((&half["held"], &half["translations"]), (&json!(true), &Value::Null), "{half}");
        stands();
    }
    assert_eq!(put("upgrade")["translations"], json!(["a@notes"]));
    assert_eq!(put("upgrade")["changed"], false);

    // Hours that never come wait too. They keep what was written before they were proposed, and don't
    // come into force over what was written since, unless someone says so.
    let never = || run(&owner, p, &["module", "upgrade", SCRIBE, "--set", "hours.to=0h", "--yes"]);
    let book = |id: &str| format!(r#"{{"id":"{id}","title":"Book {id}"}}"#);
    run(&agent, p, &["write", "notes", "createNotebook", &book("early")]);
    assert_eq!(never()["held"], true);
    run(&agent, p, &["write", "notes", "createNotebook", &book("late")]);
    let id = run(&owner, p, &["changes"])["rules"][0]["proposal"].as_str().unwrap().to_string();
    std::thread::sleep(std::time::Duration::from_secs(8));
    let why = refused(&owner, p, &["law", "enact", &id, "--yes"]);
    assert!(why.contains("propose again to keep that"), "{why}");
    run(&owner, p, &["law", "cancel"]);
    assert_eq!(never()["held"], true);
    stands();
    refused(&agent, p, &["write", "notes", "createNotebook", &book("no")]);
    let seen = run(&owner, p, &["read", "notes"]).to_string();
    assert!(seen.contains("Book early") && seen.contains("Book late"), "{seen}");
    drop(relay);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn two_owners_install_a_module_together() {
    let (relay, tmp, account) = library("modules-two");
    let p = relay.port;
    let (one, two, agent) = (tmp.join("owner"), tmp.join("second"), tmp.join("agent"));
    let line = |v: &Value, name: &str| v[name].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
    // The other owner reads and signs a change, and the first completes it.
    let both = |change: &str, first: &Path, second: &Path| {
        let answer = run(second, p, &["cosign", change, "--yes"]);
        run(first, p, &["cosign", &line(&answer, "answer")])
    };
    let asked = run(&two, p, &["keys", "request", &format!("{account} {ORIGIN}"), "--label", "Robin", "--owner"]);
    run(&one, p, &["keys", "add", &line(&asked, "request"), "--yes"]);
    run(&two, p, &["sync"]);
    let device = line(&run(&two, p, &["cosign"])["waiting"][0], "cosign");
    both(&device, &two, &one);
    run(&two, p, &["sync"]); // Until it calls the home, nobody knows whether Robin's device is up to date.

    // The kinds need both owners, then the grants do.
    let half = run(&one, p, &install(&["--yes"]));
    assert_eq!(half["waiting"], true, "{half}");
    // The one who asked may think again: then nothing waits, and the same command asks anew.
    assert_eq!(run(&one, p, &["cosign", &line(&half, "cosign"), "--call-off"])["ok"], true);
    assert_eq!(run(&one, p, &["cosign"])["waiting"], json!([]));
    let kinds = line(&run(&one, p, &install(&["--yes"])), "cosign");
    let shown = run(&two, p, &["cosign", &kinds, "--dry-run"]).to_string();
    assert!(shown.contains("notes.tidy") && shown.contains("tidied"), "{shown}");
    // The connection goes once the home has them. They are made, so nothing waits here and the next command goes on.
    let answer = run(&two, p, &["cosign", &kinds, "--yes"]);
    let mut cut = env(&one, p);
    let net = std::mem::replace(&mut cut.transport, Box::new(GoneAfterChange { net: None }));
    cut.transport = Box::new(GoneAfterChange { net: Some(net) });
    let done = colophon_cli::commands::run(&mut cut, &args::parse(&strs(&["cosign", &line(&answer, "answer")])).unwrap());
    assert_eq!(done.unwrap_err().reason(), "transport");
    assert_eq!(run(&one, p, &["cosign"])["waiting"], json!([]));
    let half = run(&one, p, &install(&["--yes"]));
    let grants = line(&half, "cosign");
    // A dry run doesn't sync, and says so where it needs to.
    assert!(refused(&two, p, &["cosign", &grants, "--dry-run"]).contains("colophon sync"));
    run(&two, p, &["sync"]);
    let shown = run(&two, p, &["cosign", &grants, "--dry-run"]);
    assert!(shown["shows"].to_string().contains("scribe"), "{shown}");
    assert_eq!(run(&one, p, &["module", "list"])["modules"], json!([]), "one owner alone installs nothing");
    assert_eq!(both(&grants, &one, &two)["done"], true);
    assert_eq!(run(&two, p, &["module", "list"])["modules"][0]["name"], "scribe");
    run(&agent, p, &["write", "notes.tidy", "tidied", r#"{"id":"t1","note":{"namespace":"notes","kind":"notebook","id":"b"}}"#]);
    drop(relay);
    let _ = std::fs::remove_dir_all(&tmp);
}

/// Loses the connection for good once a change of the library is at the home.
struct GoneAfterChange {
    net: Option<Box<dyn Transport>>,
}
impl Transport for GoneAfterChange {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        let answer = self.net.as_mut().ok_or("no connection")?.send(req);
        if req.method == Method::Post && req.url.ends_with("/authority") {
            self.net = None;
        }
        answer
    }
}

/// Loses the answer to the second upload of a change, and notes when the home lists a receipt after it.
struct LosesAnswer {
    net: Box<dyn Transport>,
    sent: usize,
    listed: std::rc::Rc<std::cell::Cell<bool>>,
}
impl Transport for LosesAnswer {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        let answer = self.net.send(req)?;
        if req.method == Method::Post && req.url.ends_with("/authority") {
            self.sent += 1;
            if self.sent == 2 {
                return Err("no connection".into());
            }
        }
        if self.sent >= 2 && req.method == Method::Get && req.url.contains("/pending") {
            let v: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
            let receipt = v["objects"].as_array().into_iter().flatten().any(|o| o["kind"] == "receipt");
            self.listed.set(self.listed.get() || receipt);
        }
        Ok(answer)
    }
}
