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
    for part in ["notes.tidy", "brings the rule hours", "held to hours ("] {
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
    let before = w.law();
    assert!(w
        .ok(&install(&file, &[]))
        .contains("The law stays as it is"));
    assert!(w.ok(&["module", "list", "ada"]).starts_with("scribe ("));
    w.no(&["module", "remove", "ada", "scribe", "--as", "helper"]);
    assert!(w.ok(&["module", "list", "ada"]).starts_with("scribe ("));
    let out = w.ok(&["module", "remove", "ada", "scribe", "--as", "ada"]);
    assert!(out.contains("the law stays as it is"));
    assert_eq!(w.ok(&["module", "list", "ada"]), "");
    assert_eq!(w.law(), before);
}

#[test]
fn no_question_is_about_a_time_no_file_can_hold() {
    let w = World::new("last-time");
    let at = |t: &'static str| ["check", "ada", "notes.read", "--as", "ada", "--at", t];
    w.ok(&at("9007199254740991"));
    assert!(w.no(&at("9007199254740992")).contains("at most"));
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

/// Give `ada` a law whose changes wait a second.
fn make_changes_wait(w: &World) {
    let mut law = w.law();
    law["amendDelay"] = 1.into();
    let file = w.0.join("waits.json");
    std::fs::write(&file, law.to_string()).expect("written");
    w.ok(&adopt(&file));
}

/// Propose this law for `ada`, wait, and put it into effect.
fn change_after_the_wait(w: &World, law: &serde_json::Value) {
    let file = w.0.join("next.json");
    std::fs::write(&file, law.to_string()).expect("written");
    let file = file.to_str().expect("path");
    w.ok(&["propose", "ada", file, "--as", "ada"]);
    std::thread::sleep(std::time::Duration::from_millis(2100));
    w.ok(&["enact", "ada"]);
}

#[test]
fn a_module_leaves_by_a_waiting_change_too_and_no_edited_grant_is_put_down_to_it() {
    let w = World::new("waits");
    w.ok(&install(SCRIBE, &[]));
    make_changes_wait(&w);
    // An edited grant is still the module's by its mark, but not what its document asked for.
    let mut law = w.law();
    for g in law["grants"].as_array_mut().expect("grants") {
        if g["id"] == "module:scribe/read" {
            g["acts"] = serde_json::json!(["notes.search"]);
        }
    }
    change_after_the_wait(&w, &law);
    let listed = w.ok(&["module", "list", "ada"]);
    assert!(listed.contains("scribe (unknown document)"), "{listed}");
    let out = w.no(&["module", "remove", "ada", "scribe", "--as", "ada"]);
    assert!(out.contains("law propose"), "{out}");
    law["grants"] = serde_json::json!([]);
    change_after_the_wait(&w, &law);
    assert_eq!(w.ok(&["module", "list", "ada"]), "");
}

#[test]
fn a_module_without_grants_leaves_a_law_whose_changes_wait() {
    let w = World::new("waits-kinds");
    let file = changed(&w, |m| {
        let m = m.as_object_mut().expect("a module");
        m.remove("asks");
        m.remove("rules");
    });
    w.ok(&install(&file, &[]));
    make_changes_wait(&w);
    w.no(&["module", "remove", "ada", "scribe", "--as", "helper"]);
    w.ok(&["module", "remove", "ada", "scribe", "--as", "ada"]);
    assert_eq!(w.ok(&["module", "list", "ada"]), "");
}

#[test]
fn a_preview_tells_other_code_and_moved_rules_and_says_all_a_grant_gives() {
    let w = World::new("preview");
    w.ok(&install(SCRIBE, &[]));
    let file = changed(&w, |m| {
        m["rules"]["hours"]["source"] = "forbid(principal, action, resource);".into();
    });
    let shown = w.ok(&install(&file, &[]));
    assert!(
        shown.contains("other code now") && !shown.contains("nothing changes"),
        "{shown}"
    );

    // Two rules trade places: no key gains or loses anything, and still something changed.
    let file = changed(&w, |m| {
        m["rules"]["never"] = serde_json::json!({ "format": "colophon/rule/1", "engine": "cedar/4",
            "source": "forbid(principal, action, resource);" });
        m["asks"][0]["rules"] = serde_json::json!({ "never": {} });
    });
    w.ok(&install(&file, &[]));
    let mut law = w.law();
    let grants = law["grants"].as_array_mut().expect("grants");
    let first = grants[0]["acts"].take();
    grants[0]["acts"] = grants[1]["acts"].take();
    grants[1]["acts"] = first;
    let traded = w.0.join("traded.json");
    std::fs::write(&traded, law.to_string()).expect("written");
    let shown = w.ok(&["preview", "ada", traded.to_str().expect("path")]);
    assert!(
        shown.contains("may be decided by other rules, or other settings: "),
        "{shown}"
    );

    let file = changed(&w, |m| {
        m["asks"][0]["passOn"] = true.into();
        m["asks"][0]["reach"] = "sensitive".into();
    });
    let powers = "(sensitive acts too, may pass it on)";
    assert!(w.ok(&["module", "read", &file]).contains(powers));
    assert!(w.ok(&install(&file, &[])).contains(powers));
    assert!(w.ok(&["module", "list", "ada"]).contains(powers));
}

#[test]
fn a_module_brings_translations_and_an_agent_and_both_are_part_of_what_it_is() {
    let w = World::new("brings");
    let translation = serde_json::json!({"format": "colophon/translation/1", "engine": "fields/1", "name": "tidied-as-card",
        "from": {"namespace": "notes.tidy", "kind": "tidied"}, "to": {"namespace": "board", "kind": "card"},
        "fields": {"title": {"from": "how"}}});
    let plain = w.ok(&["module", "read", SCRIBE]);
    let file = changed(&w, |m| {
        m["translations"] = serde_json::json!({ "tidied-as-card": translation });
        m["agent"] = serde_json::json!({"told": "Tidy the notes."});
    });
    let read = w.ok(&["module", "read", &file]);
    assert!(
        read.contains(r#"the translation "tidied-as-card" of "notes.tidy/tidied" to "board/card""#),
        "{read}"
    );
    assert!(read.contains("what its agent is told"), "{read}");
    let digest = |text: &str| text.split(')').next().map(str::to_owned);
    assert_ne!(digest(&read), digest(&plain));
    w.ok(&install(&file, &[]));
    // `@` also stands for the section in the kind that a rule makes refs to.
    let mut open = translation.clone();
    open["fields"]["on"] =
        serde_json::json!({"from": "of", "ref": {"namespace": "@.board", "kind": "card"}});
    let file = changed(&w, |m| {
        m["translations"] = serde_json::json!({ "tidied-as-card": open })
    });
    let text = std::fs::read_to_string(&file).expect("the module");
    let read = serde_json::from_str(&text).expect("JSON");
    let module = colophon_law::modules::installed::Module::read(&read).expect("a module");
    assert!(module.is_open());
    let module = module.put_into("stock").expect("a section");
    let on = &module.translations["tidied-as-card"]["fields"]["on"]["ref"];
    assert_eq!(on["namespace"], "stock.board");
    for wrong in [
        serde_json::json!({"translations": {"other": translation}}),
        serde_json::json!({"translations": [translation]}),
        serde_json::json!({"agent": "Tidy the notes."}),
    ] {
        let file = changed(&w, |m| {
            for (name, v) in wrong.as_object().expect("an object") {
                m[name] = v.clone();
            }
        });
        w.no(&["module", "read", &file]);
    }
}

#[test]
fn a_name_that_reads_as_a_flag_is_no_name_for_a_module() {
    let w = World::new("flag");
    let file = changed(&w, |m| m["name"] = "--scribe".into());
    w.no(&install(&file, &[]));
}

#[test]
fn a_change_whose_rule_stopped_saying_yes_is_refused_and_not_told_to_wait() {
    let w = World::new("late");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("a clock")
        .as_secs();
    let source = format!(
        "permit(principal, action, resource) when {{ context.now < datetime(\"1970-01-01\").offset(duration(\"{}s\")) }};",
        now + 3
    );
    let document =
        serde_json::json!({ "format": "colophon/rule/1", "engine": "cedar/4", "source": source });
    let file = ruled_law(&w, &document);
    let mut law: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).expect("the law")).expect("JSON");
    law["amendDelay"] = 1.into();
    std::fs::write(&file, law.to_string()).expect("written");
    w.ok(&adopt(&file));
    w.ok(&[
        "propose",
        "ada",
        file.to_str().expect("path"),
        "--as",
        "ada",
    ]);
    std::thread::sleep(std::time::Duration::from_millis(4100));
    let out = w.no(&["enact", "ada"]);
    assert!(out.contains("refused") && !out.contains("not yet"), "{out}");
}

#[test]
fn revoking_who_does_a_modules_work_ends_it_though_a_rule_stands_beside_them() {
    let w = World::new("revoke");
    w.ok(&install(
        SCRIBE,
        &["--set", "hours.from=0h", "--set", "hours.to=24h"],
    ));
    w.ok(&["check", "ada", "notes.write", "--as", "helper"]);
    w.ok(&["revoke", "ada", "helper", "--as", "ada"]);
    w.no(&["check", "ada", "notes.write", "--as", "helper"]);
    w.no(&["check", "ada", "notes.read", "--as", "helper"]);
    assert_eq!(w.law()["grants"], serde_json::json!([]));
    assert!(w
        .no(&["revoke", "ada", "helper", "--as", "ada"])
        .contains("holds no grant"));
}

#[test]
fn nothing_goes_into_the_world_that_could_not_be_read_back() {
    let w = World::new("deep");
    let out = w.no(&install(SCRIBE, &["--set", r#"hours.a"b=x"#]));
    assert!(out.contains("needs an escape"), "{out}");
    // Each rule is one more `both` around the holder: 29 of them fit in a law and 30 do not.
    let held_to = |n: usize| {
        changed(&w, |m| {
            let hours = m["rules"]["hours"].take();
            let names: Vec<String> = (0..n).map(|i| format!("r{i}")).collect();
            m["rules"] = names.iter().map(|r| (r.clone(), hours.clone())).collect();
            let with = serde_json::json!({ "from": "0h", "to": "24h", "offset": "0h" });
            m["asks"] = serde_json::json!([{ "id": "write", "acts": ["notes.write"],
                "rules": names.iter().map(|r| (r.clone(), with.clone())).collect::<serde_json::Map<_, _>>() }]);
        })
    };
    let out = w.no(&install(&held_to(30), &[]));
    assert!(out.contains("no law file holds this law"), "{out}");
    assert_eq!(w.ok(&["module", "list", "ada"]), "");
    w.ok(&install(&held_to(29), &[]));
    w.ok(&["check", "ada", "notes.write", "--as", "helper"]);

    // The deepest law there is can be adopted, and the world around it still opens.
    let mut law = w.law();
    law["grants"] = serde_json::json!([]);
    let mut deep = serde_json::json!({ "key": "k" });
    for _ in 0..31 {
        deep = serde_json::json!({ "either": ["nobody", deep] });
    }
    law["veto"] = deep.clone();
    let file = w.0.join("deep.json");
    std::fs::write(&file, law.to_string()).expect("written");
    w.ok(&adopt(&file));
    w.ok(&["show", "ada"]);
    law["veto"] = serde_json::json!({ "either": ["nobody", deep] });
    std::fs::write(&file, law.to_string()).expect("written");
    w.no(&adopt(&file));
    w.ok(&["evidence", "--verify"]);
}

#[test]
fn a_module_without_grants_goes_into_a_law_whose_changes_wait() {
    let w = World::new("waits-in");
    let file = changed(&w, |m| {
        let m = m.as_object_mut().expect("a module");
        m.remove("asks");
        m.remove("rules");
    });
    make_changes_wait(&w);
    let mut as_helper = install(&file, &[]);
    *as_helper.last_mut().expect("who") = "helper";
    w.no(&as_helper);
    assert_eq!(w.ok(&["module", "list", "ada"]), "");
    w.ok(&install(&file, &[]));
    assert!(w.ok(&["module", "list", "ada"]).starts_with("scribe ("));
}

#[test]
fn a_module_without_grants_stays_when_nobody_can_tell_who_may_remove_it() {
    let w = World::new("waits-unknown");
    let file = changed(&w, |m| {
        let m = m.as_object_mut().expect("a module");
        m.remove("asks");
        m.remove("rules");
    });
    w.ok(&install(&file, &[]));
    let rule =
        serde_json::json!({ "format": "colophon/rule/1", "engine": "later/1", "code": "AA==" });
    let ruled = ruled_law(&w, &rule);
    let mut law: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&ruled).expect("the law")).expect("JSON");
    law["amendDelay"] = 1.into();
    std::fs::write(&ruled, law.to_string()).expect("written");
    w.ok(&adopt(&ruled));
    let out = w.no(&["module", "remove", "ada", "scribe", "--as", "ada"]);
    assert!(out.contains("cannot tell"), "{out}");
}

#[test]
fn a_setting_that_changes_only_its_type_is_shown_as_that() {
    let w = World::new("types");
    w.ok(&install(SCRIBE, &["--set", "hours.n=1"]));
    let out = w.ok(&install(SCRIBE, &["--set", r#"hours.n="1""#]));
    assert!(
        out.contains(r#"n "1""#) && out.contains("n 1") && !out.contains("other code"),
        "{out}"
    );
}

#[test]
fn a_name_that_begins_with_dashes_can_still_be_said() {
    let w = World::new("dashes");
    let mut law = w.law();
    law["grants"] = serde_json::json!([{ "id": "module:--scribe/read", "acts": ["notes.read"],
        "holder": "anyone" }]);
    let file = w.0.join("dashes.json");
    std::fs::write(&file, law.to_string()).expect("written");
    w.ok(&adopt(&file));
    assert!(w.ok(&["module", "list", "ada"]).starts_with("--scribe"));
    w.ok(&["module", "remove", "--as", "ada", "--", "ada", "--scribe"]);
    assert_eq!(w.ok(&["module", "list", "ada"]), "");
}

#[test]
fn a_module_that_went_in_after_a_wait_can_be_tied_to_its_document() {
    let w = World::new("tied");
    make_changes_wait(&w);
    let file = changed(&w, |m| {
        m["asks"].as_array_mut().expect("asks").remove(1);
    });
    assert!(w.no(&install(&file, &[])).contains("law propose"));
    let mut law = w.law();
    law["grants"] = serde_json::json!([{ "id": "module:scribe/read", "acts": ["notes.read", "notes.tidy.read"],
        "holder": { "account": helper(&w), "level": "use" } }]);
    change_after_the_wait(&w, &law);
    assert!(w
        .ok(&["module", "list", "ada"])
        .contains("unknown document"));
    let before = w.law();
    w.ok(&install(&file, &[]));
    assert!(!w
        .ok(&["module", "list", "ada"])
        .contains("unknown document"));
    assert_eq!(w.law(), before);
}

#[test]
fn one_module_goes_into_two_sections_of_one_account() {
    let w = World::new("sections");
    let file = changed(&w, |m| {
        m["asks"].as_array_mut().expect("asks").remove(1);
        m["asks"][0]["acts"] = serde_json::json!(["@.read", "@.tidy.write"]);
        m["kinds"] = serde_json::json!({ "@.tidy": [{ "name": "answer" }] });
    });
    assert!(w.no(&install(&file, &[])).contains("section"));
    assert!(w
        .no(&install(SCRIBE, &["--into", "stock"]))
        .contains("names the sections"));
    for bad in [
        "Stock",
        "a/b",
        "@",
        "",
        ".",
        "..",
        "a..b",
        "a.",
        "colophon",
        "colophon.x",
    ] {
        w.no(&install(&file, &["--into", bad]));
    }
    let stray = changed(&w, |m| {
        m["asks"][0]["acts"] = serde_json::json!(["@read"]);
    });
    assert!(w
        .no(&install(&stray, &["--into", "stock"]))
        .contains("names no section"));
    let file = changed(&w, |m| {
        m["asks"].as_array_mut().expect("asks").remove(1);
        m["asks"][0]["acts"] = serde_json::json!(["@.read", "@.tidy.write"]);
        m["kinds"] = serde_json::json!({ "@.tidy": [{ "name": "answer" }] });
    });
    w.ok(&install(&file, &["--into", "stock"]));
    let one = w.law();
    w.ok(&install(&file, &["--into", "notes"]));
    let ids = |law: &serde_json::Value| -> Vec<String> {
        let grants = law["grants"].as_array().expect("grants").iter();
        grants
            .map(|g| g["id"].as_str().expect("an id").to_owned())
            .collect()
    };
    let both = w.law();
    assert!(ids(&both)
        .iter()
        .any(|id| id.starts_with("module:scribe@stock/")));
    assert!(ids(&both)
        .iter()
        .any(|id| id.starts_with("module:scribe@notes/")));
    assert!(both.to_string().contains("\"stock.tidy.write\""));
    let listed = w.ok(&["module", "list", "ada"]);
    assert!(
        listed.contains("scribe@stock (") && listed.contains("scribe@notes ("),
        "{listed}"
    );
    assert!(!listed.contains("unknown document"), "{listed}");
    // each goes by itself
    w.no(&["module", "remove", "ada", "scribe", "--as", "ada"]);
    w.ok(&["module", "remove", "ada", "scribe@notes", "--as", "ada"]);
    assert_eq!(ids(&w.law()), ids(&one));
}

#[test]
fn a_section_cannot_bring_two_kinds_lists_together() {
    let w = World::new("twice");
    let file = changed(&w, |m| {
        m["kinds"] = serde_json::json!({ "@": [], "notes": [] });
    });
    assert!(w
        .no(&install(&file, &["--into", "notes"]))
        .contains("twice"));
}

/// The id of the account `helper`, as a grant to it names it.
fn helper(w: &World) -> String {
    let world = std::fs::read_to_string(w.0.join("world.json")).expect("the world");
    let world: serde_json::Value = serde_json::from_str(&world).expect("JSON");
    let accounts = world["accounts"].as_object().expect("accounts");
    let found = accounts.iter().find(|(_, a)| a["name"] == "helper");
    found.expect("helper").0.clone()
}

#[test]
fn a_setting_nothing_would_use_is_refused() {
    let w = World::new("unused");
    let file = changed(&w, |m| {
        m["asks"].as_array_mut().expect("asks").remove(1);
    });
    let out = w.no(&install(&file, &["--set", "hours.from=7h"]));
    assert!(out.contains("nothing to set"), "{out}");
}
