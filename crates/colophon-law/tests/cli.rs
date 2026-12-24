//! The `law` command end to end, on a world in a temporary directory.
// The command is built only with the engine.
#![cfg(feature = "cedar")]

use std::process::Command;

fn law(dir: &std::path::Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_law"))
        .env("LAW_HOME", dir)
        .args(args)
        .output()
        .expect("law runs");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
fn a_personal_library_an_agent_and_a_venture() {
    let dir = std::env::temp_dir().join(format!("law-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ok = |args: &[&str]| {
        let (ok, out) = law(&dir, args);
        assert!(ok, "law {args:?} failed:\n{out}");
        out
    };
    let no = |args: &[&str]| {
        let (ok, out) = law(&dir, args);
        assert!(!ok, "law {args:?} should have been refused:\n{out}");
        out
    };
    ok(&["init"]);
    ok(&["account", "new", "mike"]);
    ok(&["account", "new", "taupe", "--kind", "app"]);
    ok(&["account", "new", "player", "--kind", "app"]);
    // Taupe writes listening records with its own key: no unlock, no ceremony.
    ok(&[
        "grant",
        "mike",
        "taupe",
        "recordListening,readHistory,takeNote",
        "--as",
        "mike",
    ]);
    ok(&["grant", "mike", "player", "readHistory", "--as", "mike"]);
    ok(&["check", "mike", "recordListening", "--as", "taupe"]);
    no(&["check", "mike", "recordListening", "--as", "player"]);
    // An app cannot grant itself more.
    no(&["grant", "mike", "taupe", "publish", "--as", "taupe"]);
    // A grant never reaches the amend level.
    ok(&["level", "mike", "changeLaw", "amend", "--as", "mike"]);
    ok(&["grant", "mike", "taupe", "changeLaw", "--as", "mike"]);
    no(&["check", "mike", "changeLaw", "--as", "taupe"]);
    // Draft, preview, adopt: revoke the player.
    let draft = dir.join("mike.json");
    let (_, text) = law(&dir, &["draft", "mike"]);
    let mut j: serde_json::Value = serde_json::from_str(&text).expect("draft is JSON");
    // Account ids are derived; the player's grant is the one that lists only readHistory.
    j["grants"]
        .as_array_mut()
        .expect("grants")
        .retain(|g| g["acts"] != serde_json::json!(["readHistory"]));
    std::fs::write(&draft, j.to_string()).expect("write draft");
    let p = ok(&["preview", "mike", draft.to_str().expect("path")]);
    assert!(
        p.contains("player-device: newly refused: readHistory"),
        "{p}"
    );
    no(&[
        "adopt",
        "mike",
        draft.to_str().expect("path"),
        "--as",
        "taupe",
    ]);
    ok(&[
        "adopt",
        "mike",
        draft.to_str().expect("path"),
        "--as",
        "mike",
    ]);
    no(&["check", "mike", "readHistory", "--as", "player"]);
    // An agent Mike owns runs a project; Mike controls the agent, not the project directly.
    ok(&[
        "account", "new", "agent", "--kind", "agent", "--owner", "mike",
    ]);
    ok(&[
        "account", "new", "project", "--kind", "project", "--owner", "agent",
    ]);
    ok(&[
        "grant",
        "project",
        "agent",
        "takeNote,addMember",
        "--pass-on",
        "--as",
        "agent",
    ]);
    ok(&["check", "project", "addMember", "--as", "agent"]);
    no(&["check", "project", "addMember", "--as", "mike"]);
    // A venture of two companies: changing its law needs both.
    ok(&["account", "new", "companyA", "--kind", "company"]);
    ok(&["account", "new", "companyB", "--kind", "company"]);
    ok(&[
        "account", "new", "venture", "--kind", "project", "--owner", "companyA", "--owner",
        "companyB", "--joint",
    ]);
    no(&[
        "level",
        "venture",
        "publish",
        "sensitive",
        "--as",
        "companyA",
    ]);
    ok(&[
        "level",
        "venture",
        "publish",
        "sensitive",
        "--as",
        "companyA,companyB",
    ]);
    // Every act left evidence, and it verifies.
    ok(&["do", "mike", "takeNote", "--as", "taupe"]);
    let v = ok(&["evidence", "--verify"]);
    assert!(v.contains("every signature verifies"), "{v}");
    let g = ok(&["graph", "--mermaid"]);
    assert!(g.contains("both"), "{g}");
    // Tamper with the log: verification fails.
    let log = dir.join("evidence.jsonl");
    let text = std::fs::read_to_string(&log).expect("log");
    std::fs::write(
        &log,
        text.replacen("\"permitted\":false", "\"permitted\":true", 1),
    )
    .expect("tamper");
    no(&["evidence", "--verify"]);
    std::fs::write(&log, &text).expect("restore");
    ok(&["evidence", "--verify"]);
    // A delay: changes to Mike's law now wait, and the veto may cancel.
    let (_, text) = law(&dir, &["draft", "mike"]);
    let mut j: serde_json::Value = serde_json::from_str(&text).expect("draft is JSON");
    j["amendDelay"] = serde_json::json!(3600);
    std::fs::write(&draft, j.to_string()).expect("write draft");
    ok(&[
        "adopt",
        "mike",
        draft.to_str().expect("path"),
        "--as",
        "mike",
    ]);
    j["amendDelay"] = serde_json::json!(0);
    std::fs::write(&draft, j.to_string()).expect("write draft");
    no(&[
        "adopt",
        "mike",
        draft.to_str().expect("path"),
        "--as",
        "mike",
    ]);
    ok(&[
        "propose",
        "mike",
        draft.to_str().expect("path"),
        "--as",
        "mike",
    ]);
    no(&["enact", "mike"]);
    no(&["cancel", "mike", "--as", "taupe"]);
    ok(&["cancel", "mike", "--as", "mike"]);
    no(&["enact", "mike"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn quorum_receipts_delays_and_interrupted_acts() {
    let dir = std::env::temp_dir().join(format!("law-cli-q-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ok = |args: &[&str]| {
        let (ok, out) = law(&dir, args);
        assert!(ok, "law {args:?} failed:\n{out}");
        out
    };
    let no = |args: &[&str], why: &str| {
        let (ok, out) = law(&dir, args);
        assert!(
            !ok && out.contains(why),
            "law {args:?} should have been refused with \"{why}\":\n{out}"
        );
        out
    };
    let path = |p: &std::path::Path| p.to_str().expect("path").to_owned();
    ok(&["init"]);
    ok(&["account", "new", "mike"]);
    ok(&["account", "new", "taupe", "--kind", "app"]);
    ok(&["grant", "mike", "taupe", "takeNote", "--as", "mike"]);
    ok(&["account", "new", "companyA", "--kind", "company"]);
    ok(&["account", "new", "companyB", "--kind", "company"]);
    ok(&[
        "account", "new", "venture", "--kind", "project", "--owner", "companyA", "--owner",
        "companyB", "--joint",
    ]);
    // The venture's changes wait one second.
    let draft = dir.join("venture.json");
    let (_, text) = law(&dir, &["draft", "venture"]);
    let mut j: serde_json::Value = serde_json::from_str(&text).expect("draft is JSON");
    j["amendDelay"] = serde_json::json!(1);
    std::fs::write(&draft, j.to_string()).expect("write draft");
    ok(&[
        "adopt",
        "venture",
        &path(&draft),
        "--as",
        "companyA,companyB",
    ]);
    j["amendDelay"] = serde_json::json!(0);
    std::fs::write(&draft, j.to_string()).expect("write draft");
    ok(&[
        "propose",
        "venture",
        &path(&draft),
        "--as",
        "companyA,companyB",
    ]);

    let world_path = dir.join("world.json");
    let world: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&world_path).expect("world")).expect("json");
    let key_of = |name: &str| {
        world["keys"]
            .as_object()
            .expect("keys")
            .iter()
            .find(|(_, k)| k["name"] == name)
            .map(|(id, _)| id.clone())
            .expect("key")
    };
    let (ka, kb) = (key_of("companyA-device"), key_of("companyB-device"));
    std::thread::sleep(std::time::Duration::from_millis(2100));

    // The waiting proposal is bound to its signed entry: claiming fewer keys is caught.
    let saved = std::fs::read_to_string(&world_path).expect("world");
    let mut w2 = world.clone();
    w2["proposals"][0]["keys"] = serde_json::json!([ka]);
    std::fs::write(
        &world_path,
        serde_json::to_string_pretty(&w2).expect("json"),
    )
    .expect("tamper");
    no(&["enact", "venture"], "does not match its signed evidence");
    std::fs::write(&world_path, &saved).expect("restore");
    // A receipt never names less authority than was used: every proposer's key must sign.
    let kb_file = dir.join("keys").join(&kb);
    let kb_away = dir.join("kb-away");
    std::fs::rename(&kb_file, &kb_away).expect("move key");
    no(&["enact", "venture"], "does not hold key");
    std::fs::rename(&kb_away, &kb_file).expect("restore key");
    ok(&["enact", "venture"]);
    // A change only the quorum feels still shows in the preview.
    let (_, text) = law(&dir, &["draft", "venture"]);
    let mut q: serde_json::Value = serde_json::from_str(&text).expect("draft is JSON");
    q["use"] = serde_json::json!("nobody");
    let qpath = dir.join("q.json");
    std::fs::write(&qpath, q.to_string()).expect("write");
    let p = ok(&["preview", "venture", qpath.to_str().expect("path")]);
    assert!(p.contains("all keys together: newly refused"), "{p}");
    let v = ok(&["evidence", "--verify"]);
    assert!(v.contains("every signature verifies"), "{v}");
    let (_, list) = law(&dir, &["evidence"]);
    assert!(
        list.lines()
            .last()
            .expect("entry")
            .contains("companyA-device + companyB-device"),
        "{list}"
    );

    // An act interrupted after its evidence was written, before the world moved: undone.
    let before = std::fs::read_to_string(&world_path).expect("world");
    ok(&["do", "mike", "takeNote", "--as", "taupe"]);
    std::fs::write(&world_path, &before).expect("crash");
    no(&["evidence", "--verify"], "interrupted");
    let out = ok(&["do", "mike", "takeNote", "--as", "taupe"]);
    assert!(out.contains("never took effect"), "{out}");
    ok(&["evidence", "--verify"]);
    // Interrupted after the new world was staged: finished.
    let before = std::fs::read_to_string(&world_path).expect("world");
    ok(&["do", "mike", "takeNote", "--as", "taupe"]);
    std::fs::copy(&world_path, dir.join("world.json.next")).expect("stage");
    std::fs::write(&world_path, &before).expect("crash");
    let out = ok(&["do", "mike", "takeNote", "--as", "taupe"]);
    assert!(out.contains("finished an act"), "{out}");
    ok(&["evidence", "--verify"]);

    // A log cut short no longer verifies: world.json records its length and head.
    let log = dir.join("evidence.jsonl");
    let text = std::fs::read_to_string(&log).expect("log");
    let mut lines: Vec<&str> = text.lines().collect();
    lines.pop();
    std::fs::write(&log, lines.join("\n") + "\n").expect("cut");
    no(&["evidence", "--verify"], "world.json records");
    no(
        &["do", "mike", "takeNote", "--as", "taupe"],
        "world.json records",
    );
    // A log that cannot be read is an error, never an empty log.
    std::fs::write(&log, [0xffu8, 0xfe, b'\n']).expect("garble");
    no(&["evidence", "--verify"], "not UTF-8");
    std::fs::write(&log, &text).expect("restore");
    ok(&["evidence", "--verify"]);
    let _ = (ka, kb);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recovery_and_locked_out() {
    let dir = std::env::temp_dir().join(format!("law-cli-r-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ok = |args: &[&str]| {
        let (ok, out) = law(&dir, args);
        assert!(ok, "law {args:?} failed:\n{out}");
        out
    };
    let no = |args: &[&str], why: &str| {
        let (ok, out) = law(&dir, args);
        assert!(
            !ok && out.contains(why),
            "law {args:?} should have been refused with \"{why}\":\n{out}"
        );
        out
    };
    ok(&["init"]);
    ok(&["account", "new", "mike"]);
    ok(&["account", "new", "friend"]);
    let world: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("world.json")).expect("world"))
            .expect("json");
    let id_of = |name: &str| {
        world["accounts"]
            .as_object()
            .expect("accounts")
            .iter()
            .find(|(_, a)| a["name"] == name)
            .map(|(id, _)| id.clone())
            .expect("account")
    };
    let friend = id_of("friend");
    let draft = dir.join("mike.json");
    let path = draft.to_str().expect("path").to_owned();
    // Locked out: a law nobody can amend or recover is legal, and the preview says so.
    let (_, text) = law(&dir, &["draft", "mike"]);
    let mut j: serde_json::Value = serde_json::from_str(&text).expect("draft is JSON");
    j["amend"] = serde_json::json!("nobody");
    std::fs::write(&draft, j.to_string()).expect("write");
    let p = ok(&["preview", "mike", &path]);
    assert!(
        p.contains("locked out") && p.contains("nobody can ever amend"),
        "{p}"
    );
    // A later version of the language is "update", not a broken file.
    std::fs::write(&draft, r#"{"use":"anyone","sensitive":"anyone","amend":"anyone","defaultLevel":"use","version":2}"#).expect("write");
    no(&["preview", "mike", &path], "update");
    // The friend may recover Mike's law after a wait; Mike may cancel meanwhile.
    let (_, text) = law(&dir, &["draft", "mike"]);
    let mut j: serde_json::Value = serde_json::from_str(&text).expect("draft is JSON");
    j["recovery"] = serde_json::json!({"account": friend, "level": "amend"});
    j["recoveryDelay"] = serde_json::json!(2);
    std::fs::write(&draft, j.to_string()).expect("write");
    ok(&["adopt", "mike", &path, "--as", "mike"]);
    let shown = ok(&["show", "mike"]);
    assert!(
        shown.contains("recovery  friend at amend may replace this law after 2s"),
        "{shown}"
    );
    j["amend"] = serde_json::json!({"account": friend, "level": "amend"});
    std::fs::write(&draft, j.to_string()).expect("write");
    no(
        &["propose-recovery", "mike", &path, "--as", "mike"],
        "asks for",
    );
    ok(&["propose-recovery", "mike", &path, "--as", "friend"]);
    no(&["enact", "mike"], "not yet");
    ok(&["cancel", "mike", "--as", "mike"]);
    no(&["enact", "mike"], "nothing is waiting");
    ok(&["propose-recovery", "mike", &path, "--as", "friend"]);
    std::thread::sleep(std::time::Duration::from_millis(3100));
    let e = ok(&["enact", "mike"]);
    assert!(e.contains("Enacted"), "{e}");
    let (_, list) = law(&dir, &["evidence"]);
    assert!(list.contains("recovered after its delay"), "{list}");
    let shown = ok(&["show", "mike"]);
    assert!(shown.contains("amend     friend at amend"), "{shown}");
    ok(&["evidence", "--verify"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn restamps_and_derived_ids() {
    let dir = std::env::temp_dir().join(format!("law-cli-s-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ok = |args: &[&str]| {
        let (ok, out) = law(&dir, args);
        assert!(ok, "law {args:?} failed:\n{out}");
        out
    };
    ok(&["init"]);
    ok(&["account", "new", "mike"]);
    ok(&["account", "new", "taupe", "--kind", "app"]);
    ok(&[
        "grant",
        "mike",
        "taupe",
        "takeNote,readHistory",
        "--as",
        "mike",
    ]);
    // Reordering a grant's acts changes no answer, but the grant is new: its links end.
    let draft = dir.join("mike.json");
    let (_, text) = law(&dir, &["draft", "mike"]);
    let mut j: serde_json::Value = serde_json::from_str(&text).expect("draft is JSON");
    j["grants"][0]["acts"] = serde_json::json!(["readHistory", "takeNote"]);
    std::fs::write(&draft, j.to_string()).expect("write");
    let p = ok(&["preview", "mike", draft.to_str().expect("path")]);
    assert!(
        p.contains("nothing changes for any key, alone or all together") && p.contains("becomes a new grant"),
        "{p}"
    );
    // A stamp later than the law's revision is refused.
    j["grants"][0]["since"] = serde_json::json!(99);
    std::fs::write(&draft, j.to_string()).expect("write");
    let (okp, out) = law(&dir, &["preview", "mike", draft.to_str().expect("path")]);
    assert!(!okp && out.contains("stamped later"), "{out}");
    // A law kept under an id the store did not derive is refused.
    let wp = dir.join("world.json");
    let text = std::fs::read_to_string(&wp).expect("world");
    let mut w: serde_json::Value = serde_json::from_str(&text).expect("json");
    let id = w["accounts"]
        .as_object()
        .expect("accounts")
        .iter()
        .find(|(_, a)| a["name"] == "mike")
        .map(|(id, _)| id.clone())
        .expect("mike");
    w["accounts"][&id]["nonce"] = serde_json::json!("chosen");
    std::fs::write(&wp, serde_json::to_string_pretty(&w).expect("json")).expect("tamper");
    let (oks, out) = law(&dir, &["show", "mike"]);
    assert!(!oks && out.contains("not derived"), "{out}");
    std::fs::write(&wp, &text).expect("restore");
    ok(&["evidence", "--verify"]);
    let _ = std::fs::remove_dir_all(&dir);
}
