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

/// What the key was given after its app's entry was written is what the entry is widened by. What an
/// owner left out of the entry, or took out of it, stays out at every open.
#[test]
fn an_entry_is_widened_by_what_the_key_was_given_since_and_by_nothing_else() {
    const NOTES: &str = "notes";
    const FILMS: &str = "films";
    let mut f = create(&[FILMS, KITCHEN, NOTES, BOOKS]);
    let id = f.host.identity(31);
    let first = [(BOOKS, "write"), (NOTES, "write"), (FILMS, "read")];
    admit(&mut f, &id, "Phone", "device", terms_for(&first), terms_for(&first));
    let host = std::mem::replace(&mut f.host, Host::new());
    let src = MemSource::new();
    src.store_account(&f.account);
    let own = |src: &MemSource| entry(&member_engine(&f, &host, src, &id, NOW), "sepia").unwrap();
    let give = |src: &MemSource, given: &[(&str, &str)]| {
        act(&f, &host, src, "member.access", json!({"member": id, "records": terms_for(given)["records"]}));
    };

    // In step: the entry was written with all the key has, and nothing was given since.
    let all = json!({(BOOKS): "write", (NOTES): "write", (FILMS): "read"});
    act(&f, &host, &src, "app.add", json!({"keys": [id], "nonce": "sepia", "scope": all}));
    let sepia = own(&src);
    let account = sepia["account"].as_str().unwrap().to_owned();
    assert_eq!(sepia, json!({"account": account, "scope": all}));

    // An owner narrows the app on purpose: one part taken out, one held to reading.
    let narrow = json!({(BOOKS): "read", (FILMS): "read"});
    act(&f, &host, &src, "app.access", json!({"account": account, "scope": narrow}));
    assert_eq!(own(&src), json!({"account": account, "scope": narrow}), "narrowed on purpose stays narrowed");

    // The key is then given a new part, and more of one it had: both, and only those, are added.
    give(&src, &[(FILMS, "propose"), (KITCHEN, "write")]);
    let wider = json!({(BOOKS): "read", (FILMS): "propose", (KITCHEN): "write"});
    assert_eq!(own(&src), json!({"account": account, "scope": narrow, "widen": wider}));

    // Once the entry holds it, it is in step again.
    act(&f, &host, &src, "app.access", json!({"account": account, "scope": wider}));
    assert_eq!(own(&src), json!({"account": account, "scope": wider}));

    // A change of the law that leaves the entry as it is doesn't count as writing it.
    act(&f, &host, &src, "app.add", json!({"keys": [id], "nonce": "stockpea", "scope": {(BOOKS): "write"}}));
    assert_eq!(own(&src), json!({"account": account, "scope": wider}));

    // An owner takes the new part out of the entry again: it isn't put back.
    act(&f, &host, &src, "app.access", json!({"account": account, "scope": {(BOOKS): "read"}}));
    assert_eq!(own(&src), json!({"account": account, "scope": {(BOOKS): "read"}}));
}
