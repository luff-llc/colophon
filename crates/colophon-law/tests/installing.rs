//! One module through its whole life with the `law` command: read, install, act under its rule,
//! hand on to a session, upgrade, remove.
#![cfg(feature = "cedar")]

use std::path::{Path, PathBuf};
use std::process::Command;

struct World(PathBuf);

impl World {
    fn new(name: &str) -> World {
        let dir = std::env::temp_dir().join(format!("law-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let w = World(dir);
        w.ok(&["init"]);
        w.ok(&["account", "new", "ada"]);
        w.ok(&["account", "new", "helper", "--kind", "agent"]);
        w
    }
    fn run(&self, args: &[&str]) -> (bool, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_law"))
            .env("LAW_HOME", &self.0)
            .args(args)
            .output()
            .expect("law runs");
        let text = [out.stdout, out.stderr].concat();
        (
            out.status.success(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    }
    fn ok(&self, args: &[&str]) -> String {
        let (ok, out) = self.run(args);
        assert!(ok, "law {args:?} failed:\n{out}");
        out
    }
    fn no(&self, args: &[&str]) -> String {
        let (ok, out) = self.run(args);
        assert!(!ok, "law {args:?} should have been refused:\n{out}");
        out
    }
    fn law(&self) -> serde_json::Value {
        serde_json::from_str(&self.ok(&["draft", "ada"])).expect("a law")
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SCRIBE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/modules/scribe.json");
/// 24 December 2026, 08:00 and 12:00 UTC.
const EARLY: &str = "1798099200";
const NOON: &str = "1798113600";

fn install<'a>(file: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec![
        "module", "install", "ada", file, "--for", "helper", "--as", "ada",
    ];
    args.extend(more);
    args
}

#[test]
fn a_module_goes_in_is_held_to_its_rule_is_upgraded_and_leaves_nothing() {
    let w = World::new("scribe");
    let brings = w.ok(&["module", "read", SCRIBE]);
    for part in ["notes.tidy", "brings the rule hours", "held to hours"] {
        assert!(brings.contains(part), "{brings}");
    }
    let before = w.law();

    // The helper cannot let itself in. What decides is the law in force, not the module.
    w.no(&[
        "module", "install", "ada", SCRIBE, "--for", "helper", "--as", "helper",
    ]);
    assert_eq!(w.ok(&["module", "list", "ada"]), "");
    assert_eq!(w.law(), before);
    let shown = w.ok(&install(SCRIBE, &[]));
    assert!(
        shown.contains("grant module:scribe/write is held to rule scribe/hours"),
        "{shown}"
    );

    let listed = w.ok(&["module", "list", "ada"]);
    assert!(
        listed.starts_with("scribe (") && !listed.contains("unknown"),
        "{listed}"
    );

    let write = ["check", "ada", "notes.write", "--as", "helper", "--at"];
    let at = |time| [&write[..], &[time]].concat();
    w.ok(&at(NOON));
    w.no(&at(EARLY));
    w.ok(&[
        "check",
        "ada",
        "notes.read",
        "--as",
        "helper",
        "--at",
        EARLY,
    ]);
    // The owner is not held to a rule set beside the helper.
    w.ok(&["check", "ada", "notes.write", "--as", "ada", "--at", EARLY]);

    // Other settings are a new grant for writing. Reading was not touched and stays the same one.
    let since = |law: &serde_json::Value, id: &str| {
        let grants = law["grants"].as_array().expect("grants");
        let found = grants.iter().find(|g| g["id"] == id).expect("the grant");
        found["since"].as_u64().expect("since")
    };
    let first = w.law();
    let shown = w.ok(&install(SCRIBE, &["--set", "hours.from=7h"]));
    assert!(
        shown.contains("module:scribe/write becomes a new grant")
            && shown.contains(", was rule scribe/hours")
            && !shown.contains("nothing changes"),
        "{shown}"
    );
    let second = w.law();
    assert!(since(&second, "module:scribe/write") > since(&first, "module:scribe/write"));
    assert_eq!(
        since(&second, "module:scribe/read"),
        since(&first, "module:scribe/read")
    );
    w.ok(&at(EARLY));

    // New code under the same name replaces the old, and what it no longer asks for is gone.
    let next = w.0.join("scribe-2.json");
    let mut module: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(SCRIBE).expect("sample")).expect("JSON");
    module["rules"]["hours"]["source"] = "forbid(principal, action, resource);".into();
    module["asks"].as_array_mut().expect("asks").remove(0);
    std::fs::write(&next, module.to_string()).expect("written");
    w.ok(&install(next.to_str().expect("path"), &[]));
    w.no(&at(NOON));
    w.no(&["check", "ada", "notes.read", "--as", "helper"]);
    assert_eq!(w.law()["grants"].as_array().expect("grants").len(), 1);

    w.ok(&["module", "remove", "ada", "scribe", "--as", "ada"]);
    let mut after = w.law();
    after["revision"] = before["revision"].clone();
    assert_eq!(after, before, "the law is as if it had never been there");
    w.no(&["module", "remove", "ada", "scribe", "--as", "ada"]);
    w.ok(&["evidence", "--verify"]);
}

#[test]
fn acts_are_recorded_as_done_only_when_the_rule_says_yes() {
    let w = World::new("acts");
    w.ok(&install(
        SCRIBE,
        &["--set", "hours.from=0h", "--set", "hours.to=24h"],
    ));
    w.ok(&["do", "ada", "notes.write", "--as", "helper"]);
    w.ok(&install(
        SCRIBE,
        &["--set", "hours.from=0h", "--set", "hours.to=0h"],
    ));
    w.no(&["do", "ada", "notes.write", "--as", "helper"]);
    w.ok(&["do", "ada", "notes.read", "--as", "helper"]);
    w.ok(&["evidence", "--verify"]);
    let acts: Vec<(String, bool)> = std::fs::read_to_string(w.0.join("evidence.jsonl"))
        .expect("a log")
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("an entry"))
        .filter_map(|e| {
            let act = e["statement"]["act"].as_str()?.to_owned();
            Some((act, e["permitted"].as_bool().expect("a decision")))
        })
        .collect();
    let write = |done| ("notes.write".to_owned(), done);
    assert_eq!(
        acts,
        [write(true), write(false), ("notes.read".to_owned(), true)]
    );
}

/// The sample module, changed and written to a file.
fn changed(w: &World, change: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut module: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(SCRIBE).expect("sample")).expect("JSON");
    change(&mut module);
    let file = w.0.join("changed.json");
    std::fs::write(&file, module.to_string()).expect("written");
    file.to_str().expect("path").to_owned()
}

#[test]
fn a_module_that_asks_for_nothing_is_listed_and_can_leave() {
    let w = World::new("kinds");
    let file = changed(&w, |m| {
        let m = m.as_object_mut().expect("a module");
        m.remove("asks");
        m.remove("rules");
    });
    w.ok(&install(&file, &[]));
    assert!(w.ok(&["module", "list", "ada"]).starts_with("scribe ("));
    w.no(&["module", "remove", "ada", "scribe", "--as", "helper"]);
    assert!(w.ok(&["module", "list", "ada"]).starts_with("scribe ("));
    w.ok(&["module", "remove", "ada", "scribe", "--as", "ada"]);
    assert_eq!(w.ok(&["module", "list", "ada"]), "");
}

#[test]
fn a_setting_is_found_under_a_rule_with_dots_in_its_name() {
    let w = World::new("dots");
    let file = changed(&w, |m| {
        let rule = m["rules"].as_object_mut().expect("rules").remove("hours");
        m["rules"]["office.hours"] = rule.expect("the rule");
        for ask in m["asks"].as_array_mut().expect("asks") {
            if let Some(used) = ask.get_mut("rules").and_then(|r| r.as_object_mut()) {
                let with = used.remove("hours").expect("its settings");
                used.insert("office.hours".into(), with);
            }
        }
    });
    w.ok(&install(&file, &["--set", "office.hours.from=7h"]));
    assert!(w.law().to_string().contains(r#""from":"7h""#));
    let out = w.no(&install(&file, &["--set", "office.from=7h"]));
    assert!(out.contains("brings no rule"), "{out}");
}

/// Write `ada`'s law with this rule beside her key for changes, and return the file.
fn ruled_law(w: &World, document: &serde_json::Value) -> PathBuf {
    let rule = colophon_law::rules::RuleDocument::read(document).expect("a rule");
    let mut law = w.law();
    law["amend"] = serde_json::json!({ "both": [law["amend"], { "rule": rule.digest() }] });
    let file = w.0.join("ruled.json");
    std::fs::write(&file, law.to_string()).expect("written");
    let shelf = w.0.join("rules");
    std::fs::create_dir_all(&shelf).expect("a shelf");
    std::fs::write(
        shelf.join(format!("{}.json", rule.digest())),
        document.to_string(),
    )
    .expect("written");
    file
}

fn adopt(file: &Path) -> [&str; 5] {
    ["adopt", "ada", file.to_str().expect("path"), "--as", "ada"]
}

#[test]
fn a_change_of_law_waits_for_its_rule_and_an_unknown_engine_is_said_aloud() {
    let cedar = |source: &str| serde_json::json!({ "format": "colophon/rule/1", "engine": "cedar/4", "source": source });
    let w = World::new("amend");
    let yes = ruled_law(
        &w,
        &cedar(r#"permit(principal, action == Action::"law.amend", resource);"#),
    );
    assert!(w.ok(&adopt(&yes)).contains("only when a rule says yes"));
    w.ok(&["level", "ada", "publish", "sensitive", "--as", "ada"]);

    let w = World::new("never");
    let never = ruled_law(&w, &cedar("forbid(principal, action, resource);"));
    w.ok(&adopt(&never));
    let out = w.no(&["level", "ada", "publish", "sensitive", "--as", "ada"]);
    assert!(out.contains("refused"), "{out}");

    let w = World::new("unknown");
    let other =
        serde_json::json!({ "format": "colophon/rule/1", "engine": "later/1", "code": "AA==" });
    w.ok(&adopt(&ruled_law(&w, &other)));
    let out = w.no(&["level", "ada", "publish", "sensitive", "--as", "ada"]);
    assert!(out.contains("cannot tell"), "{out}");
    // Everything that does not turn on it goes on.
    w.ok(&["do", "ada", "notes.write", "--as", "ada"]);
}
