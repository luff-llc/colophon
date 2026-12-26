//! An app's own entry in the law (`app.add`) as the app reads it back (`law_app`), so it can
//! keep the entry in step with its key's access through `app.access`.
#![allow(clippy::unwrap_used)]
#[path = "v05_engine_support/mod.rs"]
mod support;
use colophon_core::v05::engine::Engine;
use serde_json::{json, Value};
use support::*;

const NOW: i64 = T0 + 3 * HOUR;
const BOOKS: &str = "reading.books";
const KITCHEN: &str = "kitchen";

fn act(f: &Fixture, host: &Host, src: &MemSource, act: &str, args: Value) {
    let owner = f.d.clone();
    let mut ctl = controller_engine(f, host, src, &owner, NOW);
    let plan = ctl.account().act_preview(act, &args).unwrap();
    let evidence = ctl
        .account()
        .begin_act(act, &args, vec![], std::slice::from_ref(&owner), None)
        .unwrap()
        .approve_final_sync(plan.value["endsWriting"].as_array().unwrap())
        .unwrap();
    let sig = colophon_core::v05::write::SignatureResult {
        signature: host.ids[&owner].sign(&evidence.statement_bytes()).to_vec(),
        assertion: None,
    };
    let change = ctl.account().begin_law(evidence, vec![sig]).unwrap();
    engine_finish(&mut ctl, host, src, change);
}

fn entry(e: &Engine<MemSource>, nonce: &str) -> Option<Value> {
    e.account().law_app(nonce).unwrap()
}

#[test]
fn an_app_finds_its_own_entry_and_only_its_own() {
    let mut f = create(&[KITCHEN, BOOKS]);
    let id = f.host.identity(31);
    admit(
        &mut f,
        &id,
        "Phone",
        "device",
        terms_for(&[(BOOKS, "write"), (KITCHEN, "write")]),
        terms_for(&[(BOOKS, "write"), (KITCHEN, "write")]),
    );
    let host = std::mem::replace(&mut f.host, Host::new());
    let src = MemSource::new();
    src.store_account(&f.account);

    let phone = member_engine(&f, &host, &src, &id, NOW);
    assert!(entry(&phone, "sepia").is_none(), "no entry before app.add");

    // What the app writes at open: its entry, scoped to what the key has (here only books).
    act(
        &f,
        &host,
        &src,
        "app.add",
        json!({"keys": [id], "nonce": "sepia", "scope": {(BOOKS): "write"}}),
    );
    let phone = member_engine(&f, &host, &src, &id, NOW);
    let sepia = entry(&phone, "sepia").unwrap();
    assert_eq!(sepia["scope"], json!({(BOOKS): "write"}));
    let account = sepia["account"].as_str().unwrap().to_owned();
    assert!(
        entry(&phone, "stockpea").is_none(),
        "another app's nonce names another account"
    );

    // A second app on the same key founds its own account; the first entry is unchanged.
    act(
        &f,
        &host,
        &src,
        "app.add",
        json!({"keys": [id], "nonce": "stockpea", "scope": {(BOOKS): "write", (KITCHEN): "write"}}),
    );
    let phone = member_engine(&f, &host, &src, &id, NOW);
    let stockpea = entry(&phone, "stockpea").unwrap();
    assert_ne!(stockpea["account"], json!(account));
    assert_eq!(
        stockpea["scope"],
        json!({(BOOKS): "write", (KITCHEN): "write"})
    );
    assert_eq!(
        entry(&phone, "sepia").unwrap()["scope"],
        json!({(BOOKS): "write"})
    );

    // A second app.add for the same app is refused: app.access is how the entry grows.
    let ctl = controller_engine(&f, &host, &src, &f.d.clone(), NOW);
    assert!(ctl.account().act_preview("app.add", &json!({"keys": [id], "nonce": "sepia", "scope": {(BOOKS): "write", (KITCHEN): "write"}})).is_err());
    let widen = json!({"account": account, "scope": {(BOOKS): "write", (KITCHEN): "write"}});
    let plan = ctl.account().act_preview("app.access", &widen).unwrap();
    assert!(plan.value["endsWriting"].as_array().unwrap().is_empty());
    assert!(plan.value["endsReading"].as_array().unwrap().is_empty());
    act(&f, &host, &src, "app.access", widen);
    let phone = member_engine(&f, &host, &src, &id, NOW);
    assert_eq!(
        entry(&phone, "sepia").unwrap()["scope"],
        json!({(BOOKS): "write", (KITCHEN): "write"})
    );

    // Narrowing the entry is a change that ends something: a preview says so.
    let ctl = controller_engine(&f, &host, &src, &f.d.clone(), NOW);
    let narrow = json!({"account": account, "scope": {(BOOKS): "write"}});
    let plan = ctl.account().act_preview("app.access", &narrow).unwrap();
    assert!(
        !plan.value["endsWriting"].as_array().unwrap().is_empty()
            || !plan.value["endsReading"].as_array().unwrap().is_empty()
    );

    // The owner's own key runs no app.
    assert!(entry(&ctl, "sepia").is_none());
}
