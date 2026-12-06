//! The `law` command end to end, on a world in a temporary directory.

use std::process::Command;

fn law(dir: &std::path::Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_law")).env("LAW_HOME", dir).args(args).output().expect("law runs");
    (out.status.success(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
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
    ok(&["grant", "mike", "taupe", "recordListening,readHistory,takeNote", "--as", "mike"]);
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
    j["grants"].as_array_mut().expect("grants").retain(|g| g["acts"] != serde_json::json!(["readHistory"]));
    std::fs::write(&draft, j.to_string()).expect("write draft");
    let p = ok(&["preview", "mike", draft.to_str().expect("path")]);
    assert!(p.contains("player-device: newly refused: readHistory"), "{p}");
    no(&["adopt", "mike", draft.to_str().expect("path"), "--as", "taupe"]);
    ok(&["adopt", "mike", draft.to_str().expect("path"), "--as", "mike"]);
    no(&["check", "mike", "readHistory", "--as", "player"]);
    // An agent Mike owns runs a project; Mike controls the agent, not the project directly.
    ok(&["account", "new", "agent", "--kind", "agent", "--owner", "mike"]);
    ok(&["account", "new", "project", "--kind", "project", "--owner", "agent"]);
    ok(&["grant", "project", "agent", "takeNote,addMember", "--pass-on", "--as", "agent"]);
    ok(&["check", "project", "addMember", "--as", "agent"]);
    no(&["check", "project", "addMember", "--as", "mike"]);
    // A venture of two companies: changing its law needs both.
    ok(&["account", "new", "companyA", "--kind", "company"]);
    ok(&["account", "new", "companyB", "--kind", "company"]);
    ok(&["account", "new", "venture", "--kind", "project", "--owner", "companyA", "--owner", "companyB", "--joint"]);
    no(&["level", "venture", "publish", "sensitive", "--as", "companyA"]);
    ok(&["level", "venture", "publish", "sensitive", "--as", "companyA,companyB"]);
    // Every act left evidence, and it verifies.
    ok(&["do", "mike", "takeNote", "--as", "taupe"]);
    let v = ok(&["evidence", "--verify"]);
    assert!(v.contains("every signature verifies"), "{v}");
    let g = ok(&["graph", "--mermaid"]);
    assert!(g.contains("both"), "{g}");
    // Tamper with the log: verification fails.
    let log = dir.join("evidence.jsonl");
    let text = std::fs::read_to_string(&log).expect("log");
    std::fs::write(&log, text.replacen("\"permitted\":false", "\"permitted\":true", 1)).expect("tamper");
    no(&["evidence", "--verify"]);
    std::fs::write(&log, &text).expect("restore");
    ok(&["evidence", "--verify"]);
    // A delay: changes to Mike's law now wait, and the veto may cancel.
    let (_, text) = law(&dir, &["draft", "mike"]);
    let mut j: serde_json::Value = serde_json::from_str(&text).expect("draft is JSON");
    j["amendDelay"] = serde_json::json!(3600);
    std::fs::write(&draft, j.to_string()).expect("write draft");
    ok(&["adopt", "mike", draft.to_str().expect("path"), "--as", "mike"]);
    j["amendDelay"] = serde_json::json!(0);
    std::fs::write(&draft, j.to_string()).expect("write draft");
    no(&["adopt", "mike", draft.to_str().expect("path"), "--as", "mike"]);
    ok(&["propose", "mike", draft.to_str().expect("path"), "--as", "mike"]);
    no(&["enact", "mike"]);
    no(&["cancel", "mike", "--as", "taupe"]);
    ok(&["cancel", "mike", "--as", "mike"]);
    no(&["enact", "mike"]);
    let _ = std::fs::remove_dir_all(&dir);
}
