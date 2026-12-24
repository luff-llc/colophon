//! Freeze package, stream W3-G: a stopped account through the exports (§1 "A stop", §20).
//!
//! The engine's status reports `stopped` with the seq of the raising activation and the layout
//! it names; reads go on; every write is `NewerFormat` and every call, link and exchange pass
//! `Unavailable`, before a signature is asked for; the stop survives a reopen from saved state.
//!
//! Only a library from before 1.0 can be raised so, and the exports found none: the core's
//! test-only writers found this one, and the raise ([`raise`] in this file) is a policy
//! transition of theirs with its `change` replaced by `{"layout":3}`, signed with the device key;
//! the account's own `record_due` then records the `activate`, final at once in an account with
//! no home.
#![allow(clippy::unwrap_used)]
mod v05_support;
use base64::{engine::general_purpose::STANDARD, Engine};
use colophon_core::v05::account::{self as old, Account};
use colophon_core::v05::encoding::{canonical, digest};
use colophon_core::v05::write::SignatureResult;
use serde_json::{json, Value};
use std::sync::Arc;
use v05_support::*;

const NOW: i64 = T0 + 3 * HOUR;

fn open(src: &MemSource, identity: &str, account: &str, saved: SavedState) -> Arc<AccountEngine> {
    AccountEngine::open(
        Box::new(src.clone()),
        src.listing(),
        ident(identity),
        account.into(),
        vec![],
        0,
        saved,
        DEVICE_KEY.to_vec(),
        NOW,
    )
    .unwrap()
}
fn empty() -> SavedState {
    SavedState {
        verifier: vec![],
        checkpoint: vec![],
        parts: vec![],
        kept: vec![],
    }
}
fn unlock(engine: &AccountEngine, host: &Host) {
    let slot = engine.slots().unwrap().remove(0);
    let inputs = engine.begin_unlock_slot(slot.index).unwrap();
    engine
        .finish_unlock_slot(slot.index, host.answer_slot(&inputs))
        .unwrap();
}

/// A library from before 1.0 with one device key, as the core's test-only writers found it.
fn found(host: &mut Host, d: &str) -> Account {
    let key =
        account_controller_json(host.raw_controller(d, "Mac", &["approve", "control"])).unwrap();
    let mut seed = || <[u8; 32]>::try_from(host.fresh(32)).unwrap();
    let params = old::CreateParams {
        label: "Stopped".into(),
        namespaces: vec!["notes".into()],
        controllers: vec![serde_json::from_str(&key).unwrap()],
        slots: vec![colophon_core::v05::slots::SlotPlan {
            controllers: vec![d.into()],
            label: "Mac".into(),
        }],
        threshold: None,
        recover_threshold: None,
        add_threshold: None,
        count_by_holders: false,
        policy: None,
        signers: vec![d.into()],
        rekey_signers: vec![d.into()],
        vault_seed: seed(),
        entropy: seed(),
        epoch_seed: seed(),
    };
    let me = old::Identity::Controller(d.into());
    let mut creation = old::Creation::begin_before_v1(params, me, T0, Default::default()).unwrap();
    loop {
        let signed = creation
            .steps()
            .iter()
            .map(|step| SignatureResult {
                signature: host.keys[step.signer()].sign(step.body()).to_vec(),
                assertion: None,
            })
            .collect();
        match creation.provide_signatures(signed).unwrap() {
            old::CreateProgress::Continue(next) => creation = *next,
            old::CreateProgress::Done(account) => return *account,
        }
    }
}

/// A `layout` raise signed by `d` (see the module comment): its path and envelope.
fn raise(account: &Account, host: &Host, d: &str) -> (String, Vec<u8>) {
    let action = account
        .begin_transition(
            &old::Change::policy(json!({"callWindow": 120})),
            &[d.to_string()],
            colophon_core::v05::write::authority::TransitionRule::Control,
        )
        .unwrap();
    let mut v: Value = serde_json::from_slice(action.steps()[0].body()).unwrap();
    v["change"] = json!({"layout": 3});
    let bytes = canonical(&v).unwrap();
    let sig = host.sign_one(&bytes, d, false).signature;
    let env = json!({"body": STANDARD.encode(&bytes), "signature": STANDARD.encode(sig)});
    (
        format!("transitions/{}.json", digest(&bytes)),
        canonical(&env).unwrap(),
    )
}

fn kind(e: &AccountError) -> &'static str {
    match e {
        AccountError::NewerFormat { .. } => "newerFormat",
        AccountError::Unavailable { .. } => "unavailable",
        _ => "other",
    }
}

#[test]
fn the_status_reports_the_stop_reads_go_on_and_nothing_is_built() {
    let mut host = Host::new();
    let d = host.identity(10);
    let founded = found(&mut host, &d);
    let account = founded.id().to_string();
    let src = MemSource::new();
    for entry in &founded.objects().entries {
        src.put(
            &format!("authority/{:08}.json", entry_seq(entry)),
            entry.clone(),
        );
    }
    let me = format!("controller:{d}");
    let e = open(&src, &me, &account, empty());
    unlock(&e, &host);
    assert_eq!(e.status().unwrap().stopped.map(|s| s.seq), None);

    // The raise, held, then recorded: final at once (no home).
    let head = e.head_seq().unwrap();
    let (path, env) = raise(&founded, &host, &d);
    src.put(&path, env);
    e.refresh(src.listing()).unwrap();
    assert!(
        e.status().unwrap().stopped.is_none(),
        "a held raise stops nothing"
    );
    let due = e.record_due().unwrap();
    assert_eq!(due.len(), 1);
    src.store(&due[0].stores);
    let status = e.status().unwrap();
    assert_eq!(status.kind, StatusKind::NewerFormat);
    let stop = status.stopped.unwrap();
    assert_eq!((stop.seq, stop.layout), (head + 1, Some(3)));
    assert!(
        e.record_due().unwrap().is_empty(),
        "nothing more is recorded"
    );

    // Reads go on.
    let view: Value = serde_json::from_str(&e.view_json("notes".into()).unwrap()).unwrap();
    assert_eq!(view["ok"], true, "{view}");
    assert_eq!(e.controllers().unwrap().len(), 1);

    // Writes are `NewerFormat`; calls, links and exchange passes `Unavailable`.
    let cancel = json!({"operation": "cancel"}).to_string();
    let err = e
        .law_statement(cancel, vec![], vec![d.clone()])
        .err()
        .unwrap();
    assert_eq!(kind(&err), "newerFormat", "{err:?}");
    let key = host.keys[&d].public().signing;
    let err = e
        .begin_call(
            key.clone(),
            vec![],
            "https://projects.example/scopes/7".into(),
            "task.read".into(),
            "{}".into(),
            CallTarget {
                audiences: vec![],
                call_origins: vec![],
                controller_purposes: vec![],
                home_endpoints: vec![],
            },
            host.fresh(32),
        )
        .err()
        .unwrap();
    assert_eq!(kind(&err), "unavailable", "{err:?}");
    let err = e.exchange_next("home".into()).err().unwrap();
    assert_eq!(kind(&err), "unavailable", "{err:?}");

    // A cold reopen from saved state, and one from the files alone, keep the stop.
    let saved = e.save(host.fresh(32)).unwrap();
    let again = open(&src, &me, &account, saved);
    assert_eq!(
        again.status().unwrap().stopped.map(|s| (s.seq, s.layout)),
        Some((head + 1, Some(3)))
    );
    let bare = open(&src, &me, &account, empty());
    assert_eq!(
        bare.status().unwrap().stopped.map(|s| s.seq),
        Some(head + 1)
    );
}

/// A library from before 1.0 with this device let in, for the hosts' own tests of a stopped account
/// (`js/test05`, `sdk/kotlin`, `swift/Tests`): its records and the keys that open it, which are test keys.
/// `COLOPHON_WRITE_HOSTS=1` writes it again.
#[test]
fn the_hosts_open_this_library_from_before_v1() {
    let mut host = Host::new();
    let (owner, member) = (host.identity(10), host.identity(11));
    let founded = found(&mut host, &owner);
    let account = founded.id().to_string();
    let src = MemSource::new();
    for entry in &founded.objects().entries {
        src.put(
            &format!("authority/{:08}.json", entry_seq(entry)),
            entry.clone(),
        );
    }
    let e = open(&src, &format!("controller:{owner}"), &account, empty());
    unlock(&e, &host);
    let terms = json!({"records": [{"namespace": "notes", "access": "write"}]});
    let public = host.keys[&member].public();
    let request = AccountRequest::prepare(RequestSpec {
        account: account.clone(),
        signing: public.signing,
        agreement: public.agreement,
        label: "Test device".into(),
        kind: AccountMemberKind::Device,
        terms_json: terms.to_string(),
        created: account_format_date(NOW).unwrap(),
        custody: None,
        operator: None,
        endpoints: vec![],
    })
    .unwrap();
    let signed = host.sign_one(&request.step().unwrap().body, &member, false);
    let raw = request.finish(signed).unwrap().raw;
    let action = approve(&e, &mut host, &raw, &terms, &owner, NOW).unwrap();
    let written = e
        .finish(action.clone(), host.sign(&action.steps().unwrap()))
        .unwrap();
    src.store(&written.stores);

    let keys = |seed: u8, id: &str| {
        let (mut signing, mut agreement) = ([0; 32], [0; 32]);
        colophon_core::v05::vault::SoftwareIdentity::write_host_seed_scalars(
            &[seed; 32],
            &mut signing,
            &mut agreement,
        )
        .unwrap();
        let public = host.keys[id].public();
        json!({
            "signing": {"private": STANDARD.encode(signing), "public": STANDARD.encode(public.signing)},
            "agreement": {"private": STANDARD.encode(agreement), "public": STANDARD.encode(public.agreement)},
        })
    };
    let records: serde_json::Map<String, Value> = src
        .listing()
        .into_iter()
        .map(|p| {
            (
                p.path.clone(),
                STANDARD.encode(src.get(&p.path).unwrap()).into(),
            )
        })
        .collect();
    let made = json!({"account": account, "owner": keys(10, &owner), "member": keys(11, &member), "records": records});
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/0.5/host-library.json"
    );
    if std::env::var_os("COLOPHON_WRITE_HOSTS").is_some() {
        std::fs::write(path, serde_json::to_string_pretty(&made).unwrap() + "\n").unwrap();
    }
    let kept: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(
        kept, made,
        "conformance/0.5/host-library.json: COLOPHON_WRITE_HOSTS=1 writes it again"
    );
}
