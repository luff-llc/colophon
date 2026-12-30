//! The 0.5 account (`v05::account`): the 0.4 library journeys ported, the attacks each security
//! property needs, and the order-independence and resume properties.
//!
//! The host's side of the interface lives here: it holds every private key (software identities
//! and a synthetic WebAuthn authenticator, `keys/testing.rs`), signs exactly the bodies the steps
//! carry, answers the slot routes the account asks for, and does the ECDH a member's shares need.
//! Nothing in this file shares encoding code with the vector generator.
#![allow(clippy::unwrap_used, clippy::cloned_ref_to_slice_refs)]
#[path = "data_modules/mod.rs"]
mod data_modules;

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use colophon_core::v05::account::*;
use colophon_core::v05::encoding::{canonical, digest};
use colophon_core::v05::history::{verify_history, Objects, Persisted};

/// The host's device-held key for stored verifier state.
const KEY: [u8; 32] = [0x5a; 32];
use colophon_core::v05::pairing::{ExistingWaiting, FailureLimiter, Joiner, TransferKey};
use colophon_core::v05::records::{HeldRecord, Level};
use colophon_core::v05::slots::{
    OpeningInput, OpeningSecret, PrfAssertion, PrfInput, PrfResult, SlotPlan,
};
use colophon_core::v05::vault::{PrfOutput, SoftwareIdentity};
use colophon_core::v05::write::authority::TransitionRule;
use colophon_core::v05::write::calls::RequestSpec;
use colophon_core::v05::write::{SignatureResult, StepRole};
use colophon_core::v05::{Failure, Reason};
use serde_json::{json, Value};
use std::collections::BTreeSet;

mod v05_account_support;
use v05_account_support::*;

fn create(namespaces: &[&str]) -> Fixture {
    create_v(namespaces, 0)
}

fn create_v(namespaces: &[&str], v: u8) -> Fixture {
    create_with_modules(namespaces, v, data_modules::registry())
}

fn terms(access: &str) -> Value {
    json!({"records": [{"namespace": "notes", "access": access}]})
}

// ---------------------------------------------------------------------------------------------
// Create and unlock.

#[test]
fn create_makes_an_unlocked_account_with_a_passkey_a_device_and_a_kit() {
    let f = create(&["notes"]);
    let a = &f.account;
    assert_eq!(a.status().code, "ok");
    assert_eq!(a.status().seq, 2, "genesis and the first rekey");
    assert!(a.is_unlocked());
    let ctl: BTreeSet<String> = a.controllers().into_iter().map(|c| c.id).collect();
    assert_eq!(
        ctl,
        [f.d.clone(), f.p.clone(), f.k.clone()]
            .into_iter()
            .collect()
    );
    assert_eq!(a.slots().unwrap().len(), 4);
    assert!(a.controllers().iter().all(|c| c.has_slot));
    assert_eq!(a.latest_epoch("notes"), 1);
    let v = a.view("notes").unwrap();
    assert!(matches!(v, colophon_core::model::Outcome::Success { .. }));
    let p = a.policy();
    assert_eq!(
        (p.threshold, p.recover_threshold, p.add_threshold),
        (1, 1, 1)
    );
}

#[test]
fn a_fresh_open_is_locked_and_each_slot_kind_unlocks_it() {
    let f = create(&["notes"]);
    let objects = f.account.objects().clone();
    let kinds: Vec<String> = f
        .account
        .slots()
        .unwrap()
        .into_iter()
        .map(|s| s.kind)
        .collect();
    assert_eq!(
        kinds,
        ["sealed", "sealed", "prf", "combined"].map(String::from)
    );
    for index in 0..4 {
        let mut a = Account::open_with_modules(
            objects.clone(),
            vec![],
            None,
            Identity::Controller(f.d.clone()),
            T0,
            &data_modules::registry(),
        )
        .unwrap();
        assert!(!a.is_unlocked());
        // Locked: the namespace is not readable.
        assert!(matches!(
            a.view("notes").unwrap(),
            colophon_core::model::Outcome::Failure { ref reason, .. } if reason == "notReadable"
        ));
        let inputs = a.begin_unlock_slot(index).unwrap();
        let secrets = f.host.answer_unlock(&inputs);
        a.finish_unlock_slot(index, &secrets).unwrap();
        assert!(a.is_unlocked(), "slot {index}");
        assert!(matches!(
            a.view("notes").unwrap(),
            colophon_core::model::Outcome::Success { .. }
        ));
    }
}

#[test]
fn a_wrong_secret_is_vault_locked_and_changes_nothing() {
    let f = create(&["notes"]);
    let mut a = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.d.clone()),
        T0,
        &data_modules::registry(),
    )
    .unwrap();
    // The prf slot with the wrong PRF output.
    let inputs = a.begin_unlock_slot(2).unwrap();
    let wrong: Vec<OpeningSecret> = inputs
        .iter()
        .map(|_| OpeningSecret::Prf(PrfOutput::from_host(&[9; 32]).unwrap()))
        .collect();
    let before = a.status();
    let e = a.finish_unlock_slot(2, &wrong).unwrap_err();
    assert_eq!(e, Failure::Refused(Reason::VaultLocked));
    assert!(!a.is_unlocked());
    assert_eq!(a.status(), before);
    // The device's slot, answered by a different identity's ECDH: also locked.
    let inputs = a.begin_unlock_slot(0).unwrap();
    let other = SoftwareIdentity::from_seed(&[77; 32]).unwrap();
    let answers: Vec<OpeningSecret> = inputs
        .iter()
        .map(|i| match i {
            OpeningInput::Ecdh { enc, .. } => OpeningSecret::Ecdh(other.agree(enc).unwrap()),
            OpeningInput::Prf { .. } => unreachable!(),
        })
        .collect();
    assert_eq!(
        a.finish_unlock_slot(0, &answers).unwrap_err(),
        Failure::Refused(Reason::VaultLocked)
    );
    assert!(!a.is_unlocked());
    // A slot index that does not exist.
    assert!(a.finish_unlock_slot(99, &[]).is_err());
}

#[test]
fn secrets_never_appear_in_debug_or_serialization() {
    let f = create(&["notes"]);
    let text = format!("{:?}", f.account);
    assert!(text.starts_with("Account("));
    assert!(!text.contains("seed:"), "{text}");
    // The persisted state and the held objects are public bytes; neither names a seed or key.
    let mut a = f.account;
    let persisted = a.export_persisted(&KEY, [3; 32]).unwrap();
    let text = String::from_utf8_lossy(&persisted).to_lowercase();
    assert!(!text.contains("\"seed\""));
    assert!(
        !text.contains("controllers"),
        "the stored state is protected, not plain"
    );
    assert!(!text.contains("epoch_key"));
    assert!(!text.contains("scalar"));
}

// ---------------------------------------------------------------------------------------------
// Members: request, approve, write, read, merge.

fn agent_terms(access: &str) -> Value {
    json!({"records": [{"namespace": "notes", "access": access}],
           "expires": colophon_core::v05::write::format_date(T0 + 7 * 24 * HOUR)})
}

fn write_note(m: &mut Account, host: &mut Host, id: &str, title: &str) -> Finished {
    let seed = host.fresh();
    let action = m
        .begin_write(
            "notes",
            "createNotebook",
            json!({"id": id, "title": title}),
            Level::Write,
            seed,
        )
        .unwrap()
        .unwrap();
    run(m, host, action)
}

#[test]
fn approve_an_agent_it_writes_and_a_reader_reads() {
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    let reader = f.host.identity(40);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    admit(
        &mut f,
        &reader,
        "Viewer",
        "app",
        terms("read"),
        terms("read"),
    );
    assert_eq!(f.account.status().seq, 4);
    // The grant carried shares: each member opens epoch 1 with its own agreement key.
    let mut a = member_session(&f, &agent);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let wrote = write_note(&mut a, &mut host, "b1", "Plans");
    f.host = host;
    assert_eq!(wrote.records.len(), 1);
    assert!(wrote.changes.namespaces.contains_key("notes"));
    let view = match a.view("notes").unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    };
    assert_eq!(view.admitted.len(), 1);
    assert_eq!(
        view.admitted[0].origin, "ai",
        "an agent's records are attributed to AI"
    );
    assert_eq!(view.admitted[0].author_label, "Claude");
    // The controller merges the agent's record and reads it; a reader reads it too.
    let ch = f
        .account
        .merge(
            Incoming {
                objects: Objects::default(),
                records: wrote.records.clone(),
            },
            f.account.now_ms(),
        )
        .unwrap();
    assert!(ch.namespaces.contains_key("notes"), "{ch:?}");
    let got = f.account.query("notes", "notebooks", json!({})).unwrap();
    assert!(format!("{got:?}").contains("Plans"), "{got:?}");
    let mut r = member_session(&f, &reader);
    assert!(format!("{:?}", r.query("notes", "notebooks", json!({})).unwrap()).contains("Plans"));
    // A reader may not write: refused before a host is asked to sign.
    let seed = f.host.fresh();
    let denied = r
        .begin_write(
            "notes",
            "createNotebook",
            json!({"id": "x", "title": "X"}),
            Level::Write,
            seed,
        )
        .unwrap();
    assert_eq!(denied.unwrap_err().reason, "notGranted");
    // The members list counts admitted writes by authority, not counters.
    let m = f.account.members();
    assert_eq!(
        m.iter()
            .find(|m| m.member.id == agent)
            .unwrap()
            .member
            .writes,
        1
    );
    let _ = &mut r;
}

#[test]
fn a_merged_record_of_another_account_does_not_mix() {
    let mut f1 = create(&["notes"]);
    let mut f2 = create_v(&["notes"], 1);
    let agent = f1.host.identity(30);
    admit(
        &mut f1,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut a = member_session(&f1, &agent);
    let mut host = std::mem::replace(&mut f1.host, Host::new());
    let wrote = write_note(&mut a, &mut host, "b1", "Plans");
    f1.host = host;
    // Account 2 is a different account (a different vault, different genesis time seeds are
    // the same fixtures, so only the ID differs).
    assert_ne!(
        f1.account.id(),
        f2.account.id(),
        "two creations, two accounts"
    );
    let before = f2.account.status();
    let ch = f2
        .account
        .merge(
            Incoming {
                objects: f1.account.objects().clone(),
                records: wrote.records.clone(),
            },
            f2.account.now_ms(),
        )
        .unwrap();
    // The other account's entries do not extend this history; its records are not admitted.
    assert_eq!(ch.foreign, 1, "the other account's genesis is ignored");
    assert_eq!(f2.account.status().seq, before.seq);
    assert!(ch.namespaces.is_empty());
    let view = match f2.account.view("notes").unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    };
    assert!(view.admitted.is_empty());
    assert!(
        !view.refused.is_empty(),
        "the foreign header is refused: {view:?}"
    );
    // And a prepared action of one account is refused by the other at finish.
    let seed = f1.host.fresh();
    let action = f1
        .account
        .begin_rekey(&["notes".to_string()], &[f1.d.clone()], seed)
        .unwrap();
    let sigs = f1.host.sign(action.steps());
    assert!(f2.account.finish(action, sigs).is_err());
}

// ---------------------------------------------------------------------------------------------
// A second device: pairing and seed transfer (§7.3, §7.4, §17.3).

/// Pair `joiner_key`'s transfer key with `existing` and move the seed.
fn pair_and_transfer(
    host: &mut Host,
    existing: &Account,
    joining: &mut Account,
    now: i64,
) -> TransferKey {
    let tk = TransferKey::new(host.fresh()).unwrap();
    let (nb, na) = (host.fresh(), host.fresh());
    let (joiner, c) = Joiner::begin(existing.id(), &tk.public(), nb).unwrap();
    let mut limiter = FailureLimiter::new();
    let waiting =
        ExistingWaiting::receive_commitment(existing.id(), c, limiter.permit(now).unwrap());
    let (awaiting, na_sent) = waiting.send_nonce(na);
    let (reveal, j_code) = joiner.reveal(na_sent).unwrap();
    let h_code = awaiting.finish(&reveal.e, &reveal.nb).unwrap();
    assert_eq!(
        h_code.digits(),
        j_code.digits(),
        "the two screens show one code"
    );
    let (hp, jp) = (h_code.confirm(), j_code.confirm());
    let sealed = existing.transfer_seed(&hp, host.fresh()).unwrap();
    joining.accept_seed_transfer(&tk, &sealed, &jp).unwrap();
    tk
}

/// Add a second device `d2` (approve and control) as a controller with a slot of its own, by
/// the ceremony of §17.3: pair, move the seed, add it at once, the new core builds its slot.
fn add_second_device(f: &mut Fixture, roles: &[&str]) -> String {
    let d2 = f.host.identity(50);
    let mut s2 = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(d2.clone()),
        f.account.now_ms(),
        &data_modules::registry(),
    )
    .unwrap();
    assert!(!s2.is_unlocked());
    assert!(
        matches!(s2.me(), Standing::Unknown(ref id) if *id == d2),
        "a prospective identity"
    );
    let now = f.account.now_ms();
    let mut host = std::mem::replace(&mut f.host, Host::new());
    pair_and_transfer(&mut host, &f.account, &mut s2, now);
    f.host = host;
    assert!(
        s2.is_unlocked(),
        "the transferred seed opens the account's vault"
    );
    // An approve and sign controller is added at once; its possession proof is a step.
    let c = f.host.raw_controller(&d2, "Studio", roles);
    let action = f.account.begin_add_controller(&AddController {
        controller: c,
        mode: AddMode::Immediate {
            signers: vec![f.d.clone()],
        },
    });
    // control and recover roles are not an immediate add (§8.4): the transition path is used.
    let action = match action {
        Ok(a) => a,
        Err(e) => panic!("{e}"),
    };
    assert!(
        action.steps().iter().any(|s| s.signer() == d2),
        "its possession proof"
    );
    let done = run(&mut f.account, &f.host, action);
    s2.merge(
        Incoming {
            objects: Objects {
                entries: done.entries.iter().map(|(_, e)| e.clone()).collect(),
                ..Default::default()
            },
            records: vec![],
        },
        now,
    )
    .unwrap();
    assert!(s2.controllers().iter().any(|c| c.id == d2));
    assert!(matches!(s2.me(), Standing::Controller(ref c) if c.id == d2 && !c.has_slot));
    // The new core builds the slot (a sealed slot: no PRF), signed by the new key.
    let entropy = f.host.fresh();
    let action = s2
        .begin_add_slot(
            &d2,
            SlotPlan {
                controllers: vec![d2.clone()],
                label: "Studio".into(),
            },
            entropy,
        )
        .unwrap();
    let done = run(&mut s2, &f.host, action);
    f.account
        .merge(
            Incoming {
                objects: Objects {
                    entries: done.entries.iter().map(|(_, e)| e.clone()).collect(),
                    ..Default::default()
                },
                records: vec![],
            },
            now,
        )
        .unwrap();
    d2
}

#[test]
fn a_second_device_joins_by_pairing_and_seed_transfer_and_unlocks_by_its_own_slot() {
    before_v1();
    let mut f = create(&["notes"]);
    let d2 = add_second_device(&mut f, &["approve"]);
    assert_eq!(f.account.status().seq, 4, "genesis, rekey, add, self-slot");
    assert!(
        f.account
            .controllers()
            .iter()
            .find(|c| c.id == d2)
            .unwrap()
            .has_slot
    );
    // A fresh session on the second device unlocks through its slot alone.
    let mut s = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(d2.clone()),
        f.account.now_ms(),
        &data_modules::registry(),
    )
    .unwrap();
    assert!(!s.is_unlocked());
    let idx = s
        .slots()
        .unwrap()
        .into_iter()
        .find(|o| o.controllers.len() == 1 && o.controllers[0].0 == d2)
        .unwrap()
        .index;
    let inputs = s.begin_unlock_slot(idx).unwrap();
    s.finish_unlock_slot(idx, &f.host.answer_unlock(&inputs))
        .unwrap();
    assert!(s.is_unlocked());
    // Its seed is the account's: it can seal the transfer for a third device in turn.
    assert!(matches!(
        s.view("notes").unwrap(),
        colophon_core::model::Outcome::Success { .. }
    ));
}

#[test]
fn a_seed_cannot_be_moved_by_a_pairing_for_another_account_or_a_wrong_key() {
    let mut f1 = create(&["notes"]);
    let f2 = create_v(&["notes"], 1);
    let tk = TransferKey::new(f1.host.fresh()).unwrap();
    // A pairing confirmed for account 2 seals nothing from account 1.
    let (nb, na) = (f1.host.fresh(), f1.host.fresh());
    let (joiner, c) = Joiner::begin(f2.account.id(), &tk.public(), nb).unwrap();
    let mut lim = FailureLimiter::new();
    let w = ExistingWaiting::receive_commitment(f2.account.id(), c, lim.permit(T0).unwrap());
    let (aw, na) = w.send_nonce(na);
    let (rev, jc) = joiner.reveal(na).unwrap();
    let hc = aw.finish(&rev.e, &rev.nb).unwrap();
    let (hp, jp) = (hc.confirm(), jc.confirm());
    let e = f1.account.transfer_seed(&hp, f1.host.fresh()).unwrap_err();
    assert_eq!(e.code(), "malformed");
    // The other way: a seal made by account 2 cannot be installed in account 1.
    let sealed = f2.account.transfer_seed(&hp, f1.host.fresh()).unwrap();
    let mut a1 = Account::open_with_modules(
        f1.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f1.d.clone()),
        T0,
        &data_modules::registry(),
    )
    .unwrap();
    assert_eq!(
        a1.accept_seed_transfer(&tk, &sealed, &jp)
            .unwrap_err()
            .code(),
        "malformed"
    );
    assert!(!a1.is_unlocked());
}

// ---------------------------------------------------------------------------------------------
// Revoke with kept records; remove a controller, rotate the vault, rekey.

fn merge_done(a: &mut Account, done: &Finished, now: i64) -> Changes {
    a.merge(
        Incoming {
            objects: Objects {
                entries: done.entries.iter().map(|(_, e)| e.clone()).collect(),
                pending: done.pending.clone(),
                ..Default::default()
            },
            records: done.records.clone(),
        },
        now,
    )
    .unwrap()
}

#[test]
fn revoke_keeps_the_records_it_names_and_the_revoked_member_cannot_read_what_follows() {
    before_v1();
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut a = member_session(&f, &agent);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let r1 = write_note(&mut a, &mut host, "b1", "Kept");
    let r2 = write_note(&mut a, &mut host, "b2", "Also kept");
    f.host = host;
    let now = f.account.now_ms();
    merge_done(&mut f.account, &r1, now);
    merge_done(&mut f.account, &r2, now);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_revoke(&agent, &RevokeKeep::Everything, &[f.d.clone()], seed)
        .unwrap();
    assert!(!action.info().rekey_owed);
    assert_eq!(
        action.info().heads.len(),
        1,
        "the author chain's one maximal head"
    );
    let done = run(&mut f.account, &f.host, action);
    assert!(done.changes.authority.members_revoked.contains(&agent));
    assert_eq!(
        f.account.latest_epoch("notes"),
        2,
        "a new epoch sealed without the member"
    );
    // The kept records are still admitted.
    let view = match f.account.view("notes").unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    };
    assert_eq!(view.admitted.len(), 2, "{view:?}");
    // The revoked agent, once it learns of the revocation, holds no share of epoch 2 and is
    // refused a read.
    merge_done(&mut a, &done, now);
    assert!(
        a.begin_unlock_epochs().is_empty(),
        "no seal of epoch 2 is addressed to it"
    );
    match a.view("notes").unwrap() {
        colophon_core::model::Outcome::Failure { reason, .. } => assert_eq!(reason, "revoked"),
        other => panic!("{other:?}"),
    }
    // A record the agent writes after the revocation is not admitted by anyone.
    let before = f
        .account
        .members()
        .iter()
        .find(|m| m.member.id == agent)
        .unwrap()
        .member
        .writes;
    assert_eq!(before, 2);
}

/// Add D2 with its slot as an approve and control device, as the removal journeys need.
fn with_removable_device() -> (Fixture, String) {
    let mut f = create(&["notes"]);
    // Control roles are a pending transition (§8.4); the immediate add is approve only.
    let d2 = add_second_device(&mut f, &["approve"]);
    (f, d2)
}

#[test]
fn removing_a_slotted_controller_rotates_the_vault_at_once_and_a_rekey_follows() {
    before_v1();
    let (mut f, d2) = with_removable_device();
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    // The removed device's session still holds the old seed and epoch 1.
    let mut s2 = Account::open_with_modules(
        f.account.objects().clone(),
        f.account.records().to_vec(),
        None,
        Identity::Controller(d2.clone()),
        f.account.now_ms(),
        &data_modules::registry(),
    )
    .unwrap();
    let idx = s2
        .slots()
        .unwrap()
        .into_iter()
        .find(|o| o.controllers.len() == 1 && o.controllers[0].0 == d2)
        .unwrap()
        .index;
    let inputs = s2.begin_unlock_slot(idx).unwrap();
    s2.finish_unlock_slot(idx, &f.host.answer_unlock(&inputs))
        .unwrap();
    // A record written under epoch 1 before the removal.
    let mut a = member_session(&f, &agent);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let old = write_note(&mut a, &mut host, "b1", "Before");
    f.host = host;
    let now = f.account.now_ms();
    merge_done(&mut f.account, &old, now);
    // Remove D2 by a pending transition that rotates the vault at once.
    let (nseed, entropy) = (f.host.fresh(), f.host.fresh());
    let action = f
        .account
        .begin_remove_controller(
            &[d2.clone()],
            &[],
            // A vault change needs the recovery set's consent (§8.4): the kit co-signs.
            &[f.d.clone(), f.k.clone()],
            TransitionRule::Control,
            Some((nseed, entropy)),
        )
        .unwrap();
    // The prf slot and the combined slot name the passkey: rebuilding them needs its PRF.
    assert_eq!(action.prf_requests().len(), 2);
    let results = f.host.answer_prf(action.prf_requests());
    let action = f.account.provide_prf(action, results).unwrap();
    let done = run(&mut f.account, &f.host, action);
    assert_eq!(done.pending.len(), 1, "a pending transition, not an entry");
    assert_eq!(f.account.pending().len(), 1);
    assert!(
        f.account.controllers().iter().any(|c| c.id == d2),
        "not removed yet"
    );
    // Time passes; the activation is determined, and records the new vault.
    f.account.advance(now + 2 * HOUR).unwrap();
    let recorded = f.account.record_due().unwrap();
    assert_eq!(recorded.len(), 1);
    assert!(!f.account.controllers().iter().any(|c| c.id == d2));
    assert!(recorded[0].changes.authority.vault_changed);
    assert!(f.account.is_unlocked(), "the new seed is the current one");
    // Then the rekey (§8.3): epoch 2, sealed to the new vault and the agent only.
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert_eq!(f.account.latest_epoch("notes"), 2);
    // A fresh session through the new slot reads epoch 1 through `previousVault` and epoch 2.
    let mut fresh = Account::open_with_modules(
        f.account.objects().clone(),
        f.account.records().to_vec(),
        None,
        Identity::Controller(f.d.clone()),
        f.account.now_ms(),
        &data_modules::registry(),
    )
    .unwrap();
    let didx = fresh
        .slots()
        .unwrap()
        .into_iter()
        .find(|o| o.controllers.len() == 1 && o.controllers[0].0 == f.d)
        .unwrap()
        .index;
    let inputs = fresh.begin_unlock_slot(didx).unwrap();
    fresh
        .finish_unlock_slot(didx, &f.host.answer_unlock(&inputs))
        .unwrap();
    let text = format!(
        "{:?}",
        fresh.query("notes", "notebooks", json!({})).unwrap()
    );
    assert!(
        text.contains("Before"),
        "the epoch 1 record opens through previousVault: {text}"
    );
    // The removed device (old seed) learns of everything and can no longer read the namespace:
    // epoch 2 is sealed to the new vault only.
    s2.merge(
        Incoming {
            objects: f.account.objects().clone(),
            records: vec![],
        },
        f.account.now_ms(),
    )
    .unwrap();
    assert!(
        !s2.controllers().iter().any(|c| c.id == d2),
        "it learns it was removed"
    );
    match s2.view("notes").unwrap() {
        colophon_core::model::Outcome::Failure { reason, .. } => assert_eq!(reason, "notGranted"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn removing_without_a_rotation_retires_the_vault_and_a_vault_entry_then_a_rekey_follow() {
    before_v1();
    let (mut f, d2) = with_removable_device();
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let now = f.account.now_ms();
    let action = f
        .account
        .begin_remove_controller(
            &[d2.clone()],
            &[],
            &[f.d.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap();
    run(&mut f.account, &f.host, action);
    f.account.advance(now + 2 * HOUR).unwrap();
    f.account.record_due().unwrap();
    assert!(f.account.notices(0, &BTreeSet::new(), &[]).vault_retiring);
    // A rekey is refused while the vault retires (§8.3); a revoke carries no epochs and says so.
    let seed = f.host.fresh();
    assert!(f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .is_err());
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_revoke(&agent, &RevokeKeep::Nothing, &[f.d.clone()], seed)
        .unwrap();
    assert!(action.info().rekey_owed);
    assert_eq!(action.info().owed_namespaces, ["notes".to_string()]);
    run(&mut f.account, &f.host, action);
    assert_eq!(
        f.account.latest_epoch("notes"),
        1,
        "no epoch while retiring"
    );
    // The vault entry: a fresh identity, the sealed slots, previousVault.
    let (nseed, entropy) = (f.host.fresh(), f.host.fresh());
    let action = f
        .account
        .begin_rotate_vault(&f.d, nseed, None, entropy)
        .unwrap();
    assert!(
        action.prf_requests().is_empty(),
        "only sealed slots are rebuilt by default"
    );
    run(&mut f.account, &f.host, action);
    assert!(!f.account.notices(0, &BTreeSet::new(), &[]).vault_retiring);
    // The passkey's slots were not rebuilt: it is reported as having none (§6.4).
    let n = f.account.notices(0, &BTreeSet::new(), &[]);
    assert!(n.controllers_without_slot.contains(&f.p), "{n:?}");
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert_eq!(
        f.account.latest_epoch("notes"),
        2,
        "the rekey after the rotation"
    );
}

// ---------------------------------------------------------------------------------------------
// A pending change vetoed; a fork resolved.

fn unlock_controller(host: &Host, a: &mut Account, id: &str) {
    let idx = a
        .slots()
        .unwrap()
        .into_iter()
        .find(|o| o.controllers.len() == 1 && o.controllers[0].0 == id)
        .unwrap()
        .index;
    let inputs = a.begin_unlock_slot(idx).unwrap();
    a.finish_unlock_slot(idx, &host.answer_unlock(&inputs))
        .unwrap();
}

/// A home's receipt (§13.5) of an object, signed raw by the home.
fn receipt(account: &str, host: &Host, home: &str, object: &str, received_ms: i64) -> Vec<u8> {
    let body = canonical(&json!({
        "protocol": "colophon/receipt/5", "account": account, "object": object,
        "received": colophon_core::v05::write::format_date(received_ms), "by": home,
    }))
    .unwrap();
    canonical(&json!({"body": b64(&body), "signature": b64(&host.ids[home].sign(&body))})).unwrap()
}
fn hold_pending(a: &mut Account, objects: Vec<Vec<u8>>) {
    let now = a.now_ms();
    a.merge(
        Incoming {
            objects: Objects {
                pending: objects,
                ..Default::default()
            },
            records: vec![],
        },
        now,
    )
    .unwrap();
}
fn pending_digest(env: &[u8]) -> String {
    digest_of(env)
}

/// Appoint a home (a transition, recorded at once because there is no home yet to witness
/// time): the account then has a witness, and every later transition needs its receipt.
fn appoint_home(f: &mut Fixture) -> String {
    let h = f.host.identity(70);
    let p = f.host.ids[&h].public();
    let created = colophon_core::v05::write::format_date(f.account.now_ms());
    let prepared = prepare_request(&RequestSpec {
        account: f.account.id(),
        signing: &p.signing,
        agreement: &p.agreement,
        label: "Home",
        kind: "server",
        terms: json!({"serves": ["home"]}),
        created: &created,
        custody: None,
        operator: None,
        endpoints: Some(vec!["https://home.example/".into()]),
    })
    .unwrap();
    let sig = SignatureResult {
        signature: f.host.ids[&h].sign(prepared.step().body()).to_vec(),
        assertion: None,
    };
    let req = finish_request(&prepared, &sig).unwrap();
    if old() {
        let change = Change::homes(
            json!({"appoint": [{"request": b64(&req.raw), "terms": {"serves": ["home"]}}]}),
        );
        let action = f
            .account
            .begin_transition(
                &change,
                &[f.d.clone(), f.k.clone()],
                TransitionRule::Control,
            )
            .unwrap();
        run(&mut f.account, &f.host, action);
        assert_eq!(f.account.record_due().unwrap().len(), 1);
        return h;
    }
    let_homes_in(f, &[("https://home.example/", &req.raw)]);
    assert_eq!(f.account.homes().len(), 1);
    h
}

#[test]
fn a_pending_removal_is_shown_and_vetoed_by_another_control_key() {
    before_v1();
    let mut f = create(&["notes"]);
    let d2 = add_second_device(&mut f, &["approve"]);
    let h = appoint_home(&mut f);
    let now = f.account.now_ms();
    let acct = f.account.id().as_str().to_string();
    // The device alone proposes removing the second device.
    let action = f
        .account
        .begin_remove_controller(
            &[d2.clone()],
            &[],
            &[f.d.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    let t_digest = pending_digest(&done.pending[0]);
    hold_pending(
        &mut f.account,
        vec![receipt(&acct, &f.host, &h, &t_digest, now + 10 * SEC)],
    );
    let pending = f.account.pending();
    assert_eq!(pending.len(), 1);
    let t = &pending[0];
    assert_eq!(t.removes, [d2.clone()]);
    assert_eq!(t.signers, [(f.d.clone(), "Mac".to_string())]);
    assert_eq!(t.first_seen_seq, Some(5), "first held at verified seq 5");
    assert_eq!(
        t.due_ms,
        Some(now + 300 * SEC + HOUR),
        "issued + 300 s + the delay"
    );
    assert_eq!(t.veto_deadline_ms, Some(now + HOUR));
    assert_eq!(t.full_set, Some(false));
    // Not due yet: nothing is recorded.
    assert!(f.account.record_due().unwrap().is_empty());
    // The passkey's own session is shown it, may veto it, and does.
    let mut p_session = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.p.clone()),
        now,
        &data_modules::registry(),
    )
    .unwrap();
    assert!(p_session.pending()[0].vetoable);
    let notices = p_session.notices(0, &BTreeSet::new(), &[f.p.clone()]);
    assert_eq!(notices.pending.len(), 1);
    // Having shown it, the host does not show it again.
    let shown: BTreeSet<String> = [t.digest.clone()].into();
    assert!(p_session
        .notices(0, &shown, &[f.p.clone()])
        .pending
        .is_empty());
    let veto = p_session.begin_veto(&t.digest, &[f.p.clone()]).unwrap();
    let vdone = run(&mut p_session, &f.host, veto);
    assert_eq!(vdone.pending.len(), 1);
    // The device merges the veto (and the home's receipt of it) and records it.
    let v_digest = pending_digest(&vdone.pending[0]);
    hold_pending(
        &mut f.account,
        vec![
            vdone.pending[0].clone(),
            receipt(&acct, &f.host, &h, &v_digest, now + 20 * SEC),
        ],
    );
    let recorded = f.account.record_due().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].entries.len(), 1);
    f.account.advance(now + 3 * HOUR).unwrap();
    assert!(f.account.record_due().unwrap().is_empty());
    assert!(
        f.account.controllers().iter().any(|c| c.id == d2),
        "the second device stays"
    );
    assert!(f.account.pending().is_empty());
    // Escalation (§8.7): the device that was vetoed now needs two units for its next proposal.
    let again = f
        .account
        .begin_remove_controller(
            &[d2.clone()],
            &[],
            &[f.d.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap_err();
    assert_eq!(again.code(), "badSignature", "{again}");
}

#[test]
fn an_unvetoed_removal_activates_when_due_and_missed_activations_are_shown() {
    before_v1();
    let mut f = create(&["notes"]);
    let h = appoint_home(&mut f);
    let now = f.account.now_ms();
    let acct = f.account.id().as_str().to_string();
    let action = f
        .account
        .begin_remove_controller(
            &[f.p.clone()],
            &[],
            &[f.d.clone(), f.k.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    let t_digest = pending_digest(&done.pending[0]);
    hold_pending(
        &mut f.account,
        vec![receipt(&acct, &f.host, &h, &t_digest, now + 10 * SEC)],
    );
    // Nothing is due yet.
    assert!(f.account.record_due().unwrap().is_empty());
    f.account.advance(now + 2 * HOUR).unwrap();
    let rec = f.account.record_due().unwrap();
    assert_eq!(rec.len(), 1);
    assert!(rec[0].changes.authority.controllers_removed.contains(&f.p));
    // §17.5: the passkey's host, next time it is used, is shown the activation no key on it
    // signed; the device's host (which signed) is not.
    let n = f.account.notices(3, &BTreeSet::new(), &[f.p.clone()]);
    assert_eq!(n.activations.len(), 1, "{n:?}");
    assert_eq!(n.activations[0].signers.len(), 2);
    assert_eq!(
        n.activations[0].receipted.len(),
        1,
        "when the home receipted it"
    );
    let n = f.account.notices(3, &BTreeSet::new(), &[f.d.clone()]);
    assert!(n.activations.is_empty());
    assert!(!n.no_home);
}

#[test]
fn a_fork_is_reported_reads_continue_and_a_resolve_chooses_a_branch() {
    before_v1();
    let f = create(&["notes"]);
    let now = f.account.now_ms();
    let (mut host, d, p, k) = (f.host, f.d.clone(), f.p.clone(), f.k.clone());
    let e1 = host.identity(60);
    let e2 = host.identity(61);
    let objects = f.account.objects().clone();
    let open = || {
        let mut a = Account::open_with_modules(
            objects.clone(),
            vec![],
            None,
            Identity::Controller(d.clone()),
            now,
            &data_modules::registry(),
        )
        .unwrap();
        unlock_controller(&host, &mut a, &d);
        a
    };
    let (mut a1, mut a2) = (open(), open());
    // Two devices each add a different key at seq 3.
    let add = |a: &Account, who: &str| {
        a.begin_add_controller(&AddController {
            controller: host.raw_controller(who, "New", &["approve"]),
            mode: AddMode::Immediate {
                signers: vec![d.clone()],
            },
        })
        .unwrap()
    };
    let x1 = {
        let act = add(&a1, &e1);
        run(&mut a1, &host, act)
    };
    let x2 = {
        let act = add(&a2, &e2);
        run(&mut a2, &host, act)
    };
    a1.merge(
        Incoming {
            objects: Objects {
                entries: vec![x2.entries[0].1.clone()],
                ..Default::default()
            },
            records: vec![],
        },
        now,
    )
    .unwrap();
    a2.merge(
        Incoming {
            objects: Objects {
                entries: vec![x1.entries[0].1.clone()],
                ..Default::default()
            },
            records: vec![],
        },
        now,
    )
    .unwrap();
    for a in [&a1, &a2] {
        assert_eq!(a.status().code, "refused:fork", "{:?}", a.status());
        assert_eq!(a.status().seq, 2, "the verified prefix before the fork");
        // Reading continues from the last good state.
        assert!(matches!(
            a.view("notes").unwrap(),
            colophon_core::model::Outcome::Success { .. }
        ));
        assert_eq!(a.fork_candidates().len(), 2);
    }
    // The same fork from either side: the object set decides, not the order it arrived in.
    assert_eq!(a1.status(), a2.status());
    // Writes are refused until the fork is resolved.
    assert_eq!(
        a1.begin_rekey(&["notes".to_string()], &[d.clone()], [9; 32])
            .unwrap_err(),
        Failure::Refused(Reason::Fork)
    );
    // Resolve: keep x1's entry. Every control unit and a recovery key sign (so it is due at once).
    let (seq, kept, _) = a1
        .fork_candidates()
        .into_iter()
        .find(|(_, dg, _)| *dg == digest_of(&x1.entries[0].1))
        .unwrap();
    let action = a1
        .begin_resolve(
            (seq, kept.clone()),
            (seq, kept.clone()),
            &[d.clone(), p.clone(), k.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    run(&mut a1, &host, action);
    assert_eq!(a1.status().code, "refused:fork", "not until it is recorded");
    let rec = a1.record_due().unwrap();
    assert_eq!(rec.len(), 1);
    assert_eq!(a1.status().code, "ok", "{:?}", a1.status());
    let ids: BTreeSet<String> = a1.controllers().into_iter().map(|c| c.id).collect();
    assert!(ids.contains(&e1) && !ids.contains(&e2));
    // The other device takes the resolution and agrees.
    a2.merge(
        Incoming {
            objects: a1.objects().clone(),
            records: vec![],
        },
        now,
    )
    .unwrap();
    assert_eq!(a2.status().code, "ok");
    assert_eq!(a2.status(), a1.status());
}

fn digest_of(env: &[u8]) -> String {
    let v: Value = serde_json::from_slice(env).unwrap();
    digest(&STANDARD.decode(v["body"].as_str().unwrap()).unwrap())
}

// ---------------------------------------------------------------------------------------------
// Links and calls (§12).

const AUDIENCE: &str = "https://svc.example/api";

fn service_terms(purposes: &[&str]) -> Value {
    json!({"services": [{"audience": AUDIENCE, "purposes": purposes}]})
}
fn agent_with_services() -> Value {
    json!({"records": [{"namespace": "notes", "access": "write"}],
           "services": [{"audience": AUDIENCE, "purposes": ["task.read", "task.write"]}],
           "expires": colophon_core::v05::write::format_date(T0 + 7 * 24 * HOUR),
           "depth": 1})
}

/// A home's head (§13.2) over the account's current head, signed raw by the home.
fn head_of(a: &Account, host: &Host, home: &str, issued_ms: i64) -> Vec<u8> {
    let (seq, dg) = a.head();
    let body = canonical(&json!({
        "protocol": "colophon/head/5", "account": a.id().as_str(),
        "authority": {"seq": seq, "digest": dg}, "by": home,
        "issued": colophon_core::v05::write::format_date(issued_ms),
    }))
    .unwrap();
    canonical(&json!({"body": b64(&body), "signature": b64(&host.ids[home].sign(&body))})).unwrap()
}
fn hold_head_at(a: &mut Account, host: &Host, home: &str, issued_ms: i64) -> Changes {
    let head = head_of(a, host, home, issued_ms);
    hold_head(a, head)
}
fn hold_head(a: &mut Account, head: Vec<u8>) -> Changes {
    let now = a.now_ms();
    a.merge(
        Incoming {
            objects: Objects {
                heads: vec![head],
                ..Default::default()
            },
            records: vec![],
        },
        now,
    )
    .unwrap()
}

#[test]
fn a_member_links_a_service_key_and_calls_and_ended_sessions_end_the_link() {
    let mut f = create(&["notes"]);
    let h = appoint_home(&mut f);
    let agent = f.host.identity(30);
    let svc = f.host.identity(80);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_with_services(),
        agent_with_services(),
    );
    let mut a = member_session(&f, &agent);
    let svc_point = f.host.ids[&svc].public().signing;
    let now = a.now_ms();
    let ch = hold_head_at(&mut a, &f.host, &h, now + SEC);
    assert_eq!(ch.heads.accepted, [h.clone()]);
    // The link: the member's key grants the service key `task.read` at the audience.
    let action = a
        .begin_link(
            &[],
            &svc_point,
            service_terms(&["task.read"]),
            now,
            now + HOUR,
        )
        .unwrap();
    let link = run(&mut a, &f.host, action).artifact.unwrap();
    // A call by the service key, with the link chain.
    let target = || CallTarget {
        audiences: vec![AUDIENCE.into()],
        ..Default::default()
    };
    let call = |a: &mut Account, host: &Host, purpose: &str, id: u8| {
        let action = a
            .begin_call(
                &svc_point,
                &[link.clone()],
                AUDIENCE,
                purpose,
                json!({"task": 7}),
                [id; 32],
                target(),
            )
            .unwrap();
        let sigs = host.sign(action.steps());
        a.finish(action, sigs)
    };
    assert!(call(&mut a, &f.host, "task.read", 1)
        .unwrap()
        .artifact
        .is_some());
    // The link grants read only: a write purpose is outside it.
    let e = call(&mut a, &f.host, "task.write", 2).unwrap_err();
    assert_eq!(e, Failure::Refused(Reason::OutOfScope));
    // The member's own call, with no link, may use its terms.
    let own_point = f.host.ids[&agent].public().signing;
    let action = a
        .begin_call(
            &own_point,
            &[],
            AUDIENCE,
            "task.write",
            json!({}),
            [3; 32],
            target(),
        )
        .unwrap();
    let sigs = f.host.sign(action.steps());
    assert!(a.finish(action, sigs).unwrap().artifact.is_some());
    // Ending the member's sessions ends the link (§9.6): the same call is now refused.
    let action = f
        .account
        .begin_end_sessions(&agent, &[f.d.clone()])
        .unwrap();
    let ended = run(&mut f.account, &f.host, action);
    merge_done(&mut a, &ended, now);
    hold_head_at(&mut a, &f.host, &h, now + 2 * SEC);
    let e = call(&mut a, &f.host, "task.read", 4).unwrap_err();
    assert_eq!(e, Failure::Refused(Reason::Ended));
    // A new link carries the new session number, from the verified history.
    let action = a
        .begin_link(
            &[],
            &svc_point,
            service_terms(&["task.read"]),
            now,
            now + HOUR,
        )
        .unwrap();
    let relink = run(&mut a, &f.host, action).artifact.unwrap();
    assert_ne!(relink, link);
    // A controller may call too, through its own key.
    let mut c = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.d.clone()),
        now,
        &data_modules::registry(),
    )
    .unwrap();
    hold_head_at(&mut c, &f.host, &h, now + 3 * SEC);
    let dpoint = f.host.ids[&f.d].public().signing;
    let purposes = ["colophon.history.read".to_string()];
    let action = c
        .begin_call(
            &dpoint,
            &[],
            AUDIENCE,
            "colophon.history.read",
            json!({}),
            [5; 32],
            CallTarget {
                audiences: vec![AUDIENCE.into()],
                controller_purposes: purposes.to_vec(),
                ..Default::default()
            },
        )
        .unwrap();
    let sigs = f.host.sign(action.steps());
    assert!(c.finish(action, sigs).unwrap().artifact.is_some());
}

// ---------------------------------------------------------------------------------------------
// Proposals (§11.6).

#[test]
fn a_proposal_folds_once_when_accepted_and_not_before() {
    let mut f = create(&["notes"]);
    let proposer = f.host.identity(31);
    let writer = f.host.identity(32);
    admit(
        &mut f,
        &proposer,
        "Claude",
        "agent",
        agent_terms("propose"),
        agent_terms("propose"),
    );
    admit(
        &mut f,
        &writer,
        "Phone",
        "device",
        terms("write"),
        terms("write"),
    );
    let mut p = member_session(&f, &proposer);
    let seed = f.host.fresh();
    let action = p
        .begin_propose(
            "notes",
            "createNotebook",
            json!({"id": "pb", "title": "Proposed"}),
            seed,
        )
        .unwrap()
        .unwrap();
    let done = run(&mut p, &f.host, action);
    let mut w = member_session(&f, &writer);
    let now = w.now_ms();
    w.merge(
        Incoming {
            objects: Objects::default(),
            records: done.records.clone(),
        },
        now,
    )
    .unwrap();
    // Held as a proposal, not folded.
    let props = w.proposals("notes");
    assert_eq!(props.len(), 1);
    assert_eq!(props[0].state, "pending");
    assert!(
        !format!("{:?}", w.query("notes", "notebooks", json!({})).unwrap()).contains("Proposed")
    );
    // The writer accepts; the proposal folds once, at its accept's position.
    let seed = f.host.fresh();
    let action = w
        .begin_resolution("notes", true, &[props[0].id.clone()], seed)
        .unwrap();
    run(&mut w, &f.host, action);
    assert_eq!(w.proposals("notes")[0].state, "accepted");
    assert!(
        !w.proposals("notes")[0].final_,
        "an acceptance is never final"
    );
    assert!(
        format!("{:?}", w.query("notes", "notebooks", json!({})).unwrap()).contains("Proposed")
    );
    let view = match w.view("notes").unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        view.admitted.len(),
        1,
        "the accept itself is not an operation"
    );
    assert_eq!(
        view.admitted[0].author, proposer,
        "attributed to the proposer"
    );
    // A second resolution of the same proposal is evidence only: the first stands.
    let seed = f.host.fresh();
    let action = w
        .begin_resolution("notes", false, &[props[0].id.clone()], seed)
        .unwrap();
    run(&mut w, &f.host, action);
    assert_eq!(w.proposals("notes")[0].state, "accepted");
}

// ---------------------------------------------------------------------------------------------
// Agent tools: the tool list with effects, and the tool-call dispatcher (docs/agent-access.md §3).

// ---------------------------------------------------------------------------------------------
// Order independence and resume.

/// Everything a long journey produced, as the bytes a store would hold.
struct Story {
    objects: Objects,
    records: Vec<HeldRecord>,
    now: i64,
    d: String,
    host: Host,
    /// The persisted state exported when the story was half told, and the objects it covered.
    mid: Vec<u8>,
    mid_entries: usize,
    mid_covered: BTreeSet<Vec<u8>>,
}

/// create, a second device, an agent admitted and writing, a revoke, a removal that rotates the
/// vault (with the passkey's PRF), a rekey, and a pending transition left open.
fn story() -> Story {
    let mut f = create(&["notes"]);
    let d2 = add_second_device(&mut f, &["approve"]);
    let agent = f.host.identity(30);
    let other = f.host.identity(31);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    admit(
        &mut f,
        &other,
        "Viewer",
        "app",
        terms("read"),
        terms("read"),
    );
    let mid = f.account.export_persisted(&KEY, [1; 32]).unwrap();
    let mid_covered: BTreeSet<Vec<u8>> = f.account.objects().entries.iter().cloned().collect();
    let mid_entries = f.account.objects().entries.len();
    let now = f.account.now_ms();
    let mut a = member_session(&f, &agent);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let w1 = write_note(&mut a, &mut host, "b1", "One");
    let w2 = write_note(&mut a, &mut host, "b2", "Two");
    f.host = host;
    merge_done(&mut f.account, &w1, now);
    merge_done(&mut f.account, &w2, now);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_revoke(&agent, &RevokeKeep::Everything, &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    let (nseed, entropy) = (f.host.fresh(), f.host.fresh());
    let action = f
        .account
        .begin_remove_controller(
            &[d2],
            &[],
            &[f.d.clone(), f.k.clone()],
            TransitionRule::Control,
            Some((nseed, entropy)),
        )
        .unwrap();
    let results = f.host.answer_prf(action.prf_requests());
    let action = f.account.provide_prf(action, results).unwrap();
    run(&mut f.account, &f.host, action);
    f.account.advance(now + 2 * HOUR).unwrap();
    f.account.record_due().unwrap();
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    // A transition left pending at the end.
    let action = f
        .account
        .begin_transition(
            &Change::policy(json!({"callWindow": 600})),
            &[f.d.clone(), f.p.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    run(&mut f.account, &f.host, action);
    Story {
        objects: f.account.objects().clone(),
        records: f.account.records().to_vec(),
        now: f.account.now_ms(),
        d: f.d.clone(),
        host: f.host,
        mid,
        mid_entries,
        mid_covered,
    }
}

/// What a session shows, as one value: no secret, no local memory (the head marks, the seq at
/// which a transition was first held).
fn fingerprint(a: &Account, host: &Host, d: &str) -> Value {
    let mut pending = serde_json::to_value(a.pending()).unwrap();
    for p in pending.as_array_mut().unwrap() {
        p["first_seen_seq"] = Value::Null;
    }
    let view = match a.view("notes").unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => {
            serde_json::to_value(value).unwrap()
        }
        colophon_core::model::Outcome::Failure { reason, .. } => json!(reason),
    };
    let _ = (host, d);
    json!({
        "status": a.status(),
        "head": a.head(),
        "controllers": a.controllers(),
        "members": a.members(),
        "policy": a.policy(),
        "homes": a.homes(),
        "pending": pending,
        "owed": a.owed_shares(),
        "view": view,
        "ledger": a.ledger(),
        "revision": a.revision("notes"),
    })
}

/// A fixed-seed shuffle (xorshift): the same order for the same seed.
fn shuffled<T: Clone>(items: &[T], mut seed: u64) -> Vec<T> {
    let mut v = items.to_vec();
    for i in (1..v.len()).rev() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        v.swap(i, (seed % (i as u64 + 1)) as usize);
    }
    v
}

fn open_unlocked(
    s: &Story,
    objects: Objects,
    records: Vec<HeldRecord>,
    p: Option<&[u8]>,
) -> Account {
    let mut a = Account::open_with_modules(
        objects,
        records,
        p.map(|b| (b, &KEY)),
        Identity::Controller(s.d.clone()),
        s.now,
        &data_modules::registry(),
    )
    .unwrap();
    unlock_controller(&s.host, &mut a, &s.d);
    a
}

#[test]
fn the_same_objects_in_any_order_give_the_same_account() {
    before_v1();
    let s = story();
    let base = open_unlocked(&s, s.objects.clone(), s.records.clone(), None);
    let want = fingerprint(&base, &s.host, &s.d);
    assert_eq!(base.status().code, "ok", "{:?}", base.status());
    assert!(
        want["view"]["admitted"].as_array().unwrap().len() == 2,
        "{}",
        want["view"]
    );
    for seed in [1u64, 2, 3, 0xdead_beef, 0x1234_5678_9abc] {
        let o = Objects {
            entries: shuffled(&s.objects.entries, seed),
            pending: shuffled(&s.objects.pending, seed + 1),
            heads: shuffled(&s.objects.heads, seed + 2),
            ..Objects::default()
        };
        let a = open_unlocked(&s, o, shuffled(&s.records, seed + 3), None);
        assert_eq!(fingerprint(&a, &s.host, &s.d), want, "open, seed {seed}");
    }
    // Merged in pieces, in shuffled order, from an account that holds only the genesis.
    let genesis = s
        .objects
        .entries
        .iter()
        .find(|e| digest_of(e) == base.objects_first())
        .unwrap()
        .clone();
    for seed in [7u64, 11, 13, 17] {
        let mut a = Account::open_with_modules(
            Objects {
                entries: vec![genesis.clone()],
                ..Default::default()
            },
            vec![],
            None,
            Identity::Controller(s.d.clone()),
            s.now,
            &data_modules::registry(),
        )
        .unwrap();
        let mut pieces: Vec<Incoming> = Vec::new();
        for (i, e) in shuffled(&s.objects.entries, seed).into_iter().enumerate() {
            let mut inc = Incoming::default();
            inc.objects.entries.push(e);
            if i % 3 == 0 {
                inc.objects
                    .pending
                    .extend(s.objects.pending.iter().cloned());
            }
            pieces.push(inc);
        }
        pieces.push(Incoming {
            objects: Objects {
                pending: shuffled(&s.objects.pending, seed),
                heads: s.objects.heads.clone(),
                ..Default::default()
            },
            records: shuffled(&s.records, seed),
        });
        for p in pieces {
            a.merge(p, s.now).unwrap();
        }
        unlock_controller(&s.host, &mut a, &s.d);
        assert_eq!(fingerprint(&a, &s.host, &s.d), want, "merge, seed {seed}");
    }
}

#[test]
fn a_resumed_account_and_a_replayed_one_agree() {
    before_v1();
    let s = story();
    let replayed = open_unlocked(&s, s.objects.clone(), s.records.clone(), None);
    let want = fingerprint(&replayed, &s.host, &s.d);
    // Open with only what came after the state exported half way through the story: the
    // authenticated state retains the earlier objects.
    assert_eq!(s.mid_covered.len(), s.mid_entries);
    let rest = Objects {
        entries: s
            .objects
            .entries
            .iter()
            .filter(|e| !s.mid_covered.contains(*e))
            .cloned()
            .collect(),
        pending: s.objects.pending.clone(),
        heads: s.objects.heads.clone(),
        ..Objects::default()
    };
    // Sensitivity: the mid-story state alone is a different account state.
    let mid_only = open_unlocked(&s, Objects::default(), vec![], Some(&s.mid));
    assert_ne!(fingerprint(&mid_only, &s.host, &s.d), want);
    assert_eq!(mid_only.status().seq as usize, s.mid_entries);
    let resumed = open_unlocked(&s, rest.clone(), s.records.clone(), Some(&s.mid));
    assert_eq!(fingerprint(&resumed, &s.host, &s.d), want);
    assert_eq!(
        serde_json::to_value(resumed.objects()).unwrap(),
        serde_json::to_value(replayed.objects()).unwrap().clone(),
        "the same held objects"
    );
    // Export from the resumed account, open a fresh one with no objects at all: the retained
    // objects come with the state.
    let mut resumed = resumed;
    let bytes = resumed.export_persisted(&KEY, [2; 32]).unwrap();
    let again = open_unlocked(&s, Objects::default(), s.records.clone(), Some(&bytes));
    assert_eq!(fingerprint(&again, &s.host, &s.d), want);
}

#[test]
fn stored_state_that_does_not_authenticate_means_a_silent_replay() {
    before_v1();
    let s = story();
    let want = fingerprint(
        &open_unlocked(&s, s.objects.clone(), s.records.clone(), None),
        &s.host,
        &s.d,
    );
    let open = |bytes: Option<(&[u8], &[u8; 32])>, me: Identity| {
        let mut a = Account::open_with_modules(
            s.objects.clone(),
            s.records.clone(),
            bytes,
            me,
            s.now,
            &data_modules::registry(),
        )
        .unwrap();
        unlock_controller(&s.host, &mut a, &s.d);
        a
    };
    let me = || Identity::Controller(s.d.clone());
    // Each of these must open and must replay: the same account as with no stored state.
    let mut tampered = s.mid.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    let mut header_tampered = s.mid.clone();
    header_tampered[20] ^= 1;
    let wrong_key = [0x5bu8; 32];
    let mut plain_json = serde_json::to_vec(&json!({"version": 4, "state": {}})).unwrap();
    plain_json.extend_from_slice(&[0; 40]);
    let cases: Vec<(&str, Vec<u8>, [u8; 32], Identity)> = vec![
        ("a flipped tag byte", tampered, KEY, me()),
        ("a flipped header byte", header_tampered, KEY, me()),
        ("a wrong key", s.mid.clone(), wrong_key, me()),
        (
            "another identity",
            s.mid.clone(),
            KEY,
            Identity::Member(s.d.clone()),
        ),
        ("bare JSON", plain_json, KEY, me()),
        ("truncated", s.mid[..30].to_vec(), KEY, me()),
        ("empty", vec![], KEY, me()),
        (
            "huge header length",
            {
                let mut b = s.mid.clone();
                b[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
                b
            },
            KEY,
            me(),
        ),
    ];
    for (name, bytes, key, who) in cases {
        let member = matches!(who, Identity::Member(_));
        let a = open(Some((&bytes, &key)), who);
        if !member {
            assert_eq!(fingerprint(&a, &s.host, &s.d), want, "{name}");
        } else {
            assert_eq!(a.status().code, "ok", "{name}");
        }
    }
    // With no key supplied the account always replays; it loses the head marks only.
    assert_eq!(fingerprint(&open(None, me()), &s.host, &s.d), want);
    // With the right key the state is used: with no objects the account still opens.
    let a = Account::open_with_modules(
        Objects::default(),
        vec![],
        Some((&s.mid, &KEY)),
        me(),
        s.now,
        &data_modules::registry(),
    )
    .unwrap();
    assert_eq!(a.status().seq as usize, s.mid_entries);
    // Without a verified state and without objects there is nothing to replay: an error.
    assert!(Account::open_with_modules(
        Objects::default(),
        vec![],
        Some((&s.mid, &wrong_key)),
        me(),
        s.now,
        &data_modules::registry(),
    )
    .is_err());
}

#[test]
fn two_envelopes_over_one_body_give_one_verdict_whichever_arrived_first() {
    // §2.2: envelopes over one body are one object, valid when any of them verifies. A
    // keyless envelope that sorts first changes nothing, in either order and one by one.
    let mut f = create(&["notes"]);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .unwrap();
    let before = f.account.objects().clone();
    let done = run(&mut f.account, &f.host, action);
    let good = done.entries[0].1.clone();
    let bad = twin_first(&good);
    for order in [[&good, &bad], [&bad, &good]] {
        let mut o = before.clone();
        o.entries.extend(order.iter().map(|e| (*e).clone()));
        let a = Account::open_with_modules(
            o,
            vec![],
            None,
            Identity::Controller(f.d.clone()),
            T0,
            &data_modules::registry(),
        )
        .unwrap();
        assert_eq!(a.status().code, "ok", "{:?}", a.status());
        assert_eq!(a.status().seq, 3);
        let mut m = Account::open_with_modules(
            before.clone(),
            vec![],
            None,
            Identity::Controller(f.d.clone()),
            T0,
            &data_modules::registry(),
        )
        .unwrap();
        for e in order {
            m.merge(
                Incoming {
                    objects: Objects {
                        entries: vec![e.clone()],
                        ..Default::default()
                    },
                    records: vec![],
                },
                T0,
            )
            .unwrap();
        }
        assert_eq!(m.status(), a.status());
    }
}

/// An envelope over the same body with a garbage signature that sorts before the real one.
fn twin_first(env: &[u8]) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(env).unwrap();
    v["signature"] = json!(b64(&[0xf8u8; 64]));
    let twin = canonical(&v).unwrap();
    assert!(twin.as_slice() < env, "the twin sorts first");
    twin
}

#[test]
fn a_keyless_twin_of_a_pending_object_changes_nothing() {
    before_v1();
    // Before the fix a twin that sorted first made `pending()` list the transition twice and
    // could be the envelope the builders embedded (and the verifier refused).
    let mut f = create(&["notes"]);
    let d2 = add_second_device(&mut f, &["approve"]);
    let h = appoint_home(&mut f);
    let now = f.account.now_ms();
    let acct = f.account.id().as_str().to_string();
    let action = f
        .account
        .begin_remove_controller(
            &[d2.clone()],
            &[],
            &[f.d.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    let t_digest = pending_digest(&done.pending[0]);
    let r = receipt(&acct, &f.host, &h, &t_digest, now + 10 * SEC);
    hold_pending(
        &mut f.account,
        vec![twin_first(&done.pending[0]), twin_first(&r), r.clone()],
    );
    assert_eq!(f.account.pending().len(), 1, "one transition, once");
    // The veto, and its receipt, each with a twin that sorts first.
    let mut p_session = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.p.clone()),
        now,
        &data_modules::registry(),
    )
    .unwrap();
    let veto = p_session.begin_veto(&t_digest, &[f.p.clone()]).unwrap();
    let vdone = run(&mut p_session, &f.host, veto);
    let v_digest = pending_digest(&vdone.pending[0]);
    let vr = receipt(&acct, &f.host, &h, &v_digest, now + 20 * SEC);
    hold_pending(
        &mut f.account,
        vec![
            twin_first(&vdone.pending[0]),
            vdone.pending[0].clone(),
            twin_first(&vr),
            vr.clone(),
        ],
    );
    assert_eq!(f.account.pending().len(), 1);
    assert_eq!(f.account.pending()[0].vetoes.len(), 1, "the veto once");
    let rec = f.account.record_due().unwrap();
    assert_eq!(rec.len(), 1, "the vetoed entry is recorded");
    assert!(f.account.controllers().iter().any(|c| c.id == d2));
    assert_eq!(f.account.status().code, "ok");
}

#[test]
fn a_keyless_twin_of_a_due_transition_does_not_stop_its_activation() {
    before_v1();
    let mut f = create(&["notes"]);
    let now = f.account.now_ms();
    let action = f
        .account
        .begin_transition(
            &Change::policy(json!({"callWindow": 600})),
            &[f.d.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    hold_pending(&mut f.account, vec![twin_first(&done.pending[0])]);
    assert_eq!(f.account.pending().len(), 1);
    f.account.advance(now + 2 * HOUR).unwrap();
    assert_eq!(f.account.record_due().unwrap().len(), 1);
}

#[test]
fn another_accounts_secrets_open_nothing_here_and_a_member_ends_its_own_sessions() {
    let f1 = create(&["notes"]);
    let f2 = create_v(&["notes"], 1);
    let mut a1 = Account::open_with_modules(
        f1.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f1.d.clone()),
        T0,
        &data_modules::registry(),
    )
    .unwrap();
    // Account 2's device answers account 1's device slot: a different key, a different vault.
    let inputs = a1.begin_unlock_slot(0).unwrap();
    let wrong: Vec<OpeningSecret> = inputs
        .iter()
        .map(|i| match i {
            OpeningInput::Ecdh { enc, .. } => {
                OpeningSecret::Ecdh(f2.host.ids[&f2.d].agree(enc).unwrap())
            }
            OpeningInput::Prf { .. } => unreachable!(),
        })
        .collect();
    assert_eq!(
        a1.finish_unlock_slot(0, &wrong).unwrap_err(),
        Failure::Refused(Reason::VaultLocked)
    );
    assert!(!a1.is_unlocked());
    // A member ends its own sessions with its own key (§8.4 "Member rule").
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut a = member_session(&f, &agent);
    let action = a.begin_end_my_sessions().unwrap();
    assert_eq!(action.steps().len(), 1);
    assert_eq!(action.steps()[0].signer(), agent);
    let done = run(&mut a, &f.host, action);
    assert_eq!(done.changes.authority.entries[0].1, "endSessions");
    assert_eq!(a.members()[0].session, 1);
    // A controller session cannot.
    assert!(f.account.begin_end_my_sessions().is_err());
    // Creation refuses more controllers than §6.2 allows, before allocating for them.
    let mut host = Host::new();
    let (d, k) = (host.identity(10), host.kit(20));
    let p = host.passkey();
    let mut params = params(&mut host, &d, &p, &k, &["notes"]);
    params.controllers = vec![params.controllers[0].clone(); 65];
    assert!(Creation::begin_with_modules(
        params,
        Identity::Controller(d),
        T0,
        data_modules::registry()
    )
    .is_err());
}

// ---------------------------------------------------------------------------------------------
// Thresholds and policy.

#[test]
fn policy_tightens_at_once_and_thresholds_change_by_a_transition() {
    before_v1();
    let mut f = create(&["notes"]);
    // Lowering a window is an immediate `keyring` entry (§8.4).
    let action = f
        .account
        .begin_keyring(
            &KeyringEdit {
                policy: Some(json!({"callWindow": 120})),
                ..Default::default()
            },
            &[f.d.clone()],
        )
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert_eq!(f.account.policy().call_window, 120);
    // Loosening it again is not: the verifier refuses at finish, and nothing changes.
    let before = f.account.status();
    let action = f.account.begin_keyring(
        &KeyringEdit {
            policy: Some(json!({"callWindow": 600})),
            ..Default::default()
        },
        &[f.d.clone()],
    );
    match action {
        Err(e) => assert_eq!(e.code(), "malformed", "{e}"),
        Ok(a) => {
            let sigs = f.host.sign(a.steps());
            assert_eq!(f.account.finish(a, sigs).unwrap_err().code(), "malformed");
        }
    }
    assert_eq!(f.account.status(), before);
    assert_eq!(f.account.policy().call_window, 120);
    // The threshold rises to 2 by a transition every control key and a recovery key sign
    // (raising needs consent, §18): a full set, due at once.
    let action = f
        .account
        .begin_transition(
            &Change::thresholds(Some(2), None, None),
            &[f.d.clone(), f.p.clone(), f.k.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert_eq!(f.account.policy().threshold, 1);
    assert_eq!(f.account.record_due().unwrap().len(), 1);
    assert_eq!(f.account.policy().threshold, 2);
    // Member actions are still one approver (memberRule single); a rekey now needs the
    // `single` rule's one approver too.
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    // The ledger tells the story in order.
    let ledger = f.account.ledger();
    assert_eq!(ledger[0].event, "created");
    assert!(ledger.iter().any(|l| l.event == "activated"));
    assert_eq!(
        ledger.iter().map(|l| l.sequence).collect::<Vec<_>>(),
        (1..=ledger.len() as u64).collect::<Vec<_>>()
    );
}

#[test]
fn a_write_prepared_before_the_member_was_revoked_is_not_returned() {
    before_v1();
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut a = member_session(&f, &agent);
    let seed = f.host.fresh();
    let action = a
        .begin_write(
            "notes",
            "createNotebook",
            json!({"id": "b", "title": "T"}),
            Level::Write,
            seed,
        )
        .unwrap()
        .unwrap();
    let sigs = f.host.sign(action.steps());
    // The revocation lands first (keeping nothing).
    let seed = f.host.fresh();
    let revoke = f
        .account
        .begin_revoke(&agent, &RevokeKeep::Nothing, &[f.d.clone()], seed)
        .unwrap();
    let done = run(&mut f.account, &f.host, revoke);
    let now = a.now_ms();
    merge_done(&mut a, &done, now);
    let before = a.records().len();
    let e = a.finish(action, sigs).unwrap_err();
    assert_eq!(e.code(), "unavailable", "{e}");
    assert!(e.detail().contains("revokedBackdated"), "{e}");
    assert_eq!(a.records().len(), before, "nothing was held");
}

/// A move names what is stored and not in effect, so that nothing stays behind unseen.
#[test]
fn records_held_for_a_newer_authority_are_named_before_a_move() {
    before_v1();
    let mut f = create(&["notes"]);
    let (agent, reader) = (f.host.identity(30), f.host.identity(40));
    for (id, access) in [(&agent, "write"), (&reader, "read")] {
        admit(&mut f, id, "Claude", "agent", agent_terms(access), agent_terms(access));
    }
    let mut behind = member_session(&f, &reader);
    let seed = f.host.fresh();
    let action = f.account.begin_rekey(&["notes".to_string()], &[f.d.clone()], seed).unwrap();
    let rekeyed = run(&mut f.account, &f.host, action);
    let mut a = member_session(&f, &agent);
    let mut written = write_note(&mut a, &mut f.host, "b", "T");
    assert!(behind.held_back(&[&behind], &[], &[]).is_empty());
    written.entries.clear();
    let now = behind.now_ms();
    merge_done(&mut behind, &written, now);
    let held = behind.held_back(&[&behind], &[], &[]);
    assert_eq!(held.values().sum::<usize>(), 1, "{held:?}");
    assert!(!held.contains_key("held:revokedBackdated"), "{held:?}");
    merge_done(&mut behind, &rekeyed, now);
    // In effect now; that it holds no key to read it with is what `unread` names.
    assert!(behind.held_back(&[&behind], &[], &behind.unread(&[&behind])).is_empty());
}

/// A reader with only the key after a change of keys opens none of what was written before it, so
/// it can't answer for the whole library.
#[test]
fn a_reader_without_an_older_key_does_not_read_a_whole_library() {
    before_v1();
    let mut f = create(&["notes"]);
    let reader = f.host.identity(30);
    admit(&mut f, &reader, "Reader", "agent", agent_terms("write"), agent_terms("write"));
    let mut first = member_session(&f, &reader);
    let written = write_note(&mut first, &mut f.host, "b", "T");
    let now = f.account.now_ms();
    merge_done(&mut f.account, &written, now);
    let seed = f.host.fresh();
    let action = f.account.begin_rekey(&["notes".to_string()], &[f.d.clone()], seed).unwrap();
    run(&mut f.account, &f.host, action);
    let whole = member_session(&f, &reader);
    let mut part = Account::open_with_modules(f.account.objects().clone(), f.account.records().to_vec(), None,
        Identity::Member(reader.clone()), now, f.account.modules()).unwrap();
    let steps = part.begin_unlock_epochs().into_iter().filter(|step| step.epoch == 2).collect();
    part.finish_unlock_epochs(f.host.answer_epochs(&reader, steps)).unwrap();
    assert!(part.access("notes").is_none(), "it reads what is new");
    assert_eq!(part.unread(&[&part]), ["notes"]);
    assert!(part.unread(&[&part, &whole]).is_empty());
    assert!(part.upgrade_plan(&[&part], &[]).is_err());
    let plan = serde_json::to_value(part.upgrade_plan(&[&part, &whole], &[]).unwrap()).unwrap();
    assert_eq!(plan["counts"]["notes"]["createNotebook"], 1, "{plan}");
}

// ---------------------------------------------------------------------------------------------
// Renew and its shares, demotion, suspension.

#[test]
fn renew_carries_the_shares_of_epochs_made_while_a_member_was_expired() {
    before_v1();
    let mut f = create(&["notes", "reading.books"]);
    let agent = f.host.identity(30);
    let t = json!({"records": [{"namespace": "notes", "access": "write"},
                                {"namespace": "reading.books", "access": "read"}],
                   "expires": colophon_core::v05::write::format_date(T0 + 2 * HOUR)});
    admit(&mut f, &agent, "Claude", "agent", t.clone(), t);
    // Its signed terms include both collections, but the library now permits only notes.
    let args = json!({"member": agent, "scope": {"notes": "write"}});
    let evidence = f
        .account
        .begin_act(
            "member.limit",
            &args,
            vec![],
            std::slice::from_ref(&f.d),
            None,
        )
        .unwrap();
    let proofs = f.host.vote(&evidence);
    let limit = f.account.begin_law(evidence, proofs).unwrap();
    run(&mut f.account, &f.host, limit);
    // After expiry the new epochs are not sealed to this member.
    f.account.advance(T0 + 3 * HOUR).unwrap();
    let preview = f.account.renewal_scope(&agent).unwrap();
    let records = preview.records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].namespace, "notes");
    assert_eq!(records[0].access, colophon_core::v05::terms::Access::Write);
    assert!(f.account.members()[0].readable.is_empty());
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(
            &["notes".to_string(), "reading.books".to_string()],
            &[f.d.clone()],
            seed,
        )
        .unwrap();
    run(&mut f.account, &f.host, action);
    // An expired member is owed nothing: only a renewal brings it the epochs it missed.
    assert!(f.account.owed_shares().is_empty());
    assert!(f.account.notices(0, &BTreeSet::new(), &[]).owed.is_empty());
    let recipients = |account: &Account| {
        colophon_core::v05::records::RecordAuthority::from_objects(
            account.objects(),
            account.now_ms(),
        )
        .unwrap()
    };
    let before = recipients(&f.account);
    assert_eq!(before.latest_epoch("reading.books"), 2);
    assert!(!before.sealed_to("reading.books", 2).contains(&agent));
    // The renewal carries the missing notes key (§9.4).
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_renew(&agent, T0 + 48 * HOUR, &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert!(f.account.owed_shares().is_empty());
    // Inspect the actual recipients. A filtered reader alone cannot prove which keys were sent.
    let authority = recipients(&f.account);
    assert!(authority.sealed_to("notes", 2).contains(&agent));
    assert!(!authority.sealed_to("reading.books", 2).contains(&agent));
    let m = f.account.members();
    assert_eq!(m[0].expires_ms, Some(T0 + 48 * HOUR));
    // The member, once it holds the renewal, opens epoch 2 with its own key.
    let mut a = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Member(agent.clone()),
        T0 + 3 * HOUR,
        &data_modules::registry(),
    )
    .unwrap();
    let steps = a.begin_unlock_epochs();
    assert_eq!(steps.len(), 2, "epochs 1 and 2");
    a.finish_unlock_epochs(f.host.answer_epochs(&agent, steps))
        .unwrap();
    assert!(matches!(
        a.view("notes").unwrap(),
        colophon_core::model::Outcome::Success { .. }
    ));

    // With no more keys owed, extending the expiry still works.
    let action = f
        .account
        .begin_renew(&agent, T0 + 72 * HOUR, &[f.d.clone()], f.host.fresh())
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert_eq!(f.account.members()[0].expires_ms, Some(T0 + 72 * HOUR));
    assert!(!recipients(&f.account)
        .sealed_to("reading.books", 2)
        .contains(&agent));
}

#[test]
fn a_demotion_drops_the_slot_and_retires_the_vault() {
    before_v1();
    let mut f = create(&["notes"]);
    // The passkey loses `control` and `recover`: the recovery set consents (the kit signs).
    let demoted = f.host.passkey_controller("Passkey", &["approve"]);
    let action = f
        .account
        .begin_transition(
            &Change::update_controllers(vec![demoted]),
            &[f.d.clone(), f.k.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    run(&mut f.account, &f.host, action);
    let rec = f.account.record_due().unwrap();
    assert_eq!(rec.len(), 1);
    let p = f
        .account
        .controllers()
        .into_iter()
        .find(|c| c.id == f.p)
        .unwrap();
    assert_eq!(p.roles, ["approve"]);
    assert!(!p.has_slot, "its slots are dropped at activation");
    let n = f.account.notices(0, &BTreeSet::new(), &[]);
    assert!(n.vault_retiring, "the demoted key may still know the seed");
}

#[test]
fn a_key_a_pending_removal_would_remove_is_suspended_by_a_signer_of_it() {
    before_v1();
    let mut f = create(&["notes"]);
    let d2 = add_second_device(&mut f, &["approve"]);
    let h = appoint_home(&mut f);
    let now = f.account.now_ms();
    let acct = f.account.id().as_str().to_string();
    let action = f
        .account
        .begin_remove_controller(
            &[d2.clone()],
            &[],
            &[f.d.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    let t = pending_digest(&done.pending[0]);
    hold_pending(
        &mut f.account,
        vec![receipt(&acct, &f.host, &h, &t, now + 10 * SEC)],
    );
    assert!(
        !f.account
            .controllers()
            .iter()
            .find(|c| c.id == d2)
            .unwrap()
            .suspended
    );
    // A suspension is by a signer of the transition, of a key the transition removes.
    let e = f.account.begin_suspend(&f.p, &t, &f.d).unwrap_err();
    assert_eq!(e.code(), "malformed", "{e}");
    let action = f.account.begin_suspend(&d2, &t, &f.d).unwrap();
    run(&mut f.account, &f.host, action);
    assert!(
        f.account
            .controllers()
            .iter()
            .find(|c| c.id == d2)
            .unwrap()
            .suspended
    );
    // A suspended key's own signature is refused by prepare.
    let seed = f.host.fresh();
    assert!(f
        .account
        .begin_keyring(
            &KeyringEdit {
                policy: Some(json!({"callWindow": 100})),
                ..Default::default()
            },
            &[d2.clone()],
        )
        .is_err());
    let _ = seed;
}

/// Where a rule this version cannot run decides who may suspend a key or stop a removal, it is not
/// told that nobody may.
#[test]
fn a_suspension_or_a_veto_that_turns_on_an_unknown_rule_needs_a_newer_reader() {
    let kept: Value = serde_json::from_str(include_str!("before_v1/unknown-rule.json")).unwrap();
    let text = |name: &str| kept[name].as_str().unwrap().to_owned();
    let bytes = |name: &str| kept[name].as_array().unwrap().iter().map(|e| canonical(e).unwrap()).collect();
    let objects = Objects { entries: bytes("entries"), pending: bytes("pending"), heads: bytes("heads"), ..Default::default() };
    let open = |key: String| {
        Account::open_with_modules(objects.clone(), vec![], None, Identity::Controller(key),
            kept["now"].as_i64().unwrap(), &data_modules::registry()).unwrap()
    };
    let (device, passkey, waiting) = (text("device"), text("passkey"), text("transition"));

    let suspend = open(device.clone()).begin_suspend(&text("removed"), &waiting, &device);
    assert_eq!(suspend.unwrap_err().code(), "newerFormat");
    let p = open(passkey.clone());
    let veto = p.begin_veto(&waiting, &[passkey.clone()]);
    assert_eq!(veto.unwrap_err().code(), "newerFormat");
    // Nor is a person told that their keys won't do.
    let signers = p.suggest_signers(&[passkey], colophon_core::v05::account::SignerChoice::Veto);
    assert_eq!(signers.unwrap_err().code(), "newerFormat");
}

/// Apps from before 1.0 stop at a law that asks a rule, and at a link without a home's address.
#[test]
fn a_rule_or_a_link_older_apps_cannot_read_is_not_written_before_1_0() {
    for old in [false, true] {
        if old {
            before_v1();
        }
        let mut f = create(&["notes"]);
        let rule = json!({"format": "colophon/rule/1", "engine": "abacus/9", "beads": 100});
        let digest = digest(&canonical(&rule).unwrap());
        let (me, world) = f.account.law_world();
        let mut law = colophon_law::file::law_json(world.law(&me).unwrap());
        let either = json!({"atLeast": 1, "of": [{"key": f.d}, {"key": f.p}]});
        law["sensitive"] = json!({"both": [either, {"rule": digest, "with": {}}]});
        let law = colophon_law::file::parse_law(&law).unwrap();
        let evidence = f
            .account
            .begin_law_evidence(LawChange::Amend(law), vec![], &[f.d.clone()])
            .unwrap()
            .with_rules([rule]);
        let votes = f.host.vote(&evidence);
        let made = f.account.begin_law(evidence, votes);
        assert_eq!(made.as_ref().is_err_and(|e| e.to_string().contains("before 1.0")), old, "{:?}", made.err());
        assert_eq!(made.is_ok(), !old);

        let member = f.host.identity(40);
        let link = f.account.begin_member_link_proof(f.account.id().as_str(), &member, "");
        assert_eq!(link.is_ok(), !old);
    }
}

#[test]
fn the_stored_state_of_another_account_is_not_mixed_into_this_one() {
    let mut f1 = create(&["notes"]);
    let mut f2 = create_v(&["notes"], 1);
    // Account 2's state, exported for account 2's identity under the same key.
    let theirs = f2.account.export_persisted(&KEY, [4; 32]).unwrap();
    let a = Account::open_with_modules(
        f1.account.objects().clone(),
        vec![],
        Some((&theirs, &KEY)),
        Identity::Controller(f1.d.clone()),
        T0,
        &data_modules::registry(),
    )
    .unwrap();
    assert_eq!(a.id(), f1.account.id());
    assert_eq!(a.status().seq, f1.account.status().seq);
    // Even for the same identity ID it is account 1's objects that stand, not account 2's.
    let b = Account::open_with_modules(
        f1.account.objects().clone(),
        vec![],
        Some((&theirs, &KEY)),
        Identity::Controller(f2.d.clone()),
        T0,
        &data_modules::registry(),
    )
    .unwrap();
    assert_eq!(
        b.id(),
        f1.account.id(),
        "the blob claims another account and is dropped"
    );
    let _ = &mut f1;
}

// ---------------------------------------------------------------------------------------------
// Ported from the independent check (2026-11-14).
fn review_entries(done: &Finished) -> Incoming {
    Incoming {
        objects: Objects {
            entries: done.entries.iter().map(|(_, e)| e.clone()).collect(),
            pending: done.pending.clone(),
            ..Default::default()
        },
        records: done.records.clone(),
    }
}

/// The verifier keeps the valid entry when another envelope for the same body sorts first.
#[test]
fn review_q1_a_garbage_envelope_over_a_real_body_truncates_the_history() {
    use colophon_core::v05::history::verify_history;
    let mut f = create(&["notes"]);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .unwrap();
    let done3 = run(&mut f.account, &f.host, action);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert_eq!(f.account.status().seq, 4);
    assert_eq!(f.account.status().code, "ok");
    let good = done3.entries[0].1.clone();
    let bad = twin_first(&good);
    // The verifier, both orders.
    let mut first_good = f.account.objects().clone();
    first_good.entries.push(bad.clone());
    let mut first_bad = f.account.objects().clone();
    first_bad.entries.insert(0, bad.clone());
    let vg = verify_history(&first_good, &Persisted::default(), f.account.now_ms());
    let vb = verify_history(&first_bad, &Persisted::default(), f.account.now_ms());
    eprintln!(
        "verifier: good first -> {} seq {}; bad first -> {} seq {}",
        vg.code(),
        vg.branch.len(),
        vb.code(),
        vb.branch.len()
    );
    // The account: an honest account at seq 4 that is sent the garbage envelope.
    let before = f.account.status();
    let ch = f
        .account
        .merge(
            Incoming {
                objects: Objects {
                    entries: vec![bad.clone()],
                    ..Default::default()
                },
                records: vec![],
            },
            f.account.now_ms(),
        )
        .unwrap();
    let after = f.account.status();
    eprintln!(
        "account before {before:?}\naccount after {after:?}\nreorganized {}",
        ch.authority.reorganized
    );
    // And it never recovers: the genuine envelope is already held.
    let again = f
        .account
        .merge(
            Incoming {
                objects: Objects {
                    entries: vec![good.clone()],
                    ..Default::default()
                },
                records: vec![],
            },
            f.account.now_ms(),
        )
        .unwrap();
    eprintln!("after re-sending the genuine envelope: {:?}", again.status);
    let seed = f.host.fresh();
    let w = f
        .account
        .begin_rekey(&["notes".to_string()], &[f.d.clone()], seed);
    eprintln!("a write: {:?}", w.as_ref().err());
    assert_eq!(
        vg.code(),
        "ok",
        "the verifier keeps the valid entry whichever arrived first"
    );
    assert_eq!(
        vb.code(),
        "ok",
        "the verifier keeps the valid entry whichever arrived first"
    );
    assert_eq!(
        after.code, "ok",
        "a keyless envelope must not truncate an honest account"
    );
    assert_eq!(after.seq, 4);
}

/// Q8 / §17.2: the stored fold is never trusted on its bare bytes. A forged blob (here any
/// tampering, since the attacker has no key) ends in a replay: the revoked member stays
/// revoked and its late record is refused.
#[test]
fn review_q8_forged_persisted_state_unrevokes_a_member_and_admits_its_records() {
    before_v1();
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut m = member_session(&f, &agent);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_revoke(&agent, &RevokeKeep::Nothing, &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    // The revoked agent, which has not seen the revocation, writes.
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let late = write_note(&mut m, &mut host, "x", "Written after revocation");
    f.host = host;
    let bytes = f.account.export_persisted(&KEY, [6; 32]).unwrap();
    let now = f.account.now_ms();
    let open = |stored: Option<(&[u8], &[u8; 32])>| {
        let mut a = Account::open_with_modules(
            f.account.objects().clone(),
            late.records.clone(),
            stored,
            Identity::Controller(f.d.clone()),
            now,
            &data_modules::registry(),
        )
        .unwrap();
        unlock_controller(&f.host, &mut a, &f.d);
        a
    };
    let honest = open(None);
    let hv = format!("{:?}", honest.view("notes").unwrap());
    assert!(!hv.contains("Written after revocation"));
    let revoked_at = |a: &Account| {
        a.members()
            .into_iter()
            .find(|x| x.member.id == agent)
            .unwrap()
            .member
            .revoked_at
    };
    assert!(revoked_at(&honest).is_some());
    // A blob edited to say otherwise (bytes changed anywhere in the ciphertext) is dropped.
    for at in [bytes.len() - 1, bytes.len() / 2, bytes.len() - 20] {
        let mut forged = bytes.clone();
        forged[at] ^= 0x40;
        let a = open(Some((&forged, &KEY)));
        let fv = format!("{:?}", a.view("notes").unwrap());
        assert!(!fv.contains("Written after revocation"), "byte {at}");
        assert_eq!(revoked_at(&a), revoked_at(&honest), "byte {at}");
    }
    // The genuine blob is used and agrees with the replay.
    let a = open(Some((&bytes, &KEY)));
    assert_eq!(revoked_at(&a), revoked_at(&honest));
    assert!(!format!("{:?}", a.view("notes").unwrap()).contains("Written after revocation"));
}

/// Q10: a `control` controller added by a transition, then its own slot by a self-slot entry.
#[test]
fn review_q10_a_control_controller_added_by_a_transition_then_its_slot() {
    before_v1();
    let mut f = create(&["notes"]);
    let d3 = f.host.identity(52);
    let mut s3 = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(d3.clone()),
        f.account.now_ms(),
        &data_modules::registry(),
    )
    .unwrap();
    let now = f.account.now_ms();
    let mut host = std::mem::replace(&mut f.host, Host::new());
    pair_and_transfer(&mut host, &f.account, &mut s3, now);
    f.host = host;
    let c = f
        .host
        .raw_controller(&d3, "Laptop", &["approve", "control"]);
    let action = f
        .account
        .begin_add_controller(&AddController {
            controller: c,
            mode: AddMode::Transition {
                signers: vec![f.d.clone()],
                rule: TransitionRule::Control,
            },
        })
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    assert_eq!(done.pending.len(), 1);
    f.account.advance(now + 2 * HOUR).unwrap();
    let rec = f.account.record_due().unwrap();
    eprintln!(
        "recorded {} entries: {:?}",
        rec.len(),
        rec.iter()
            .map(|r| r.entries.iter().map(|(s, _)| *s).collect::<Vec<_>>())
            .collect::<Vec<_>>()
    );
    assert!(f.account.controllers().iter().any(|c| c.id == d3));
    s3.merge(
        Incoming {
            objects: f.account.objects().clone(),
            records: vec![],
        },
        now + 2 * HOUR,
    )
    .unwrap();
    eprintln!("s3 standing {:?}", s3.me());
    let entropy = f.host.fresh();
    let action = s3.begin_add_slot(
        &d3,
        SlotPlan {
            controllers: vec![d3.clone()],
            label: "Laptop".into(),
        },
        entropy,
    );
    let action = match action {
        Ok(a) => a,
        Err(e) => panic!("begin_add_slot: {e}"),
    };
    let sigs = f.host.sign(action.steps());
    let r = s3.finish(action, sigs);
    eprintln!(
        "self-slot after a transition: {:?}",
        r.as_ref()
            .map(|d| d.entries.len())
            .map_err(|e| e.to_string())
    );
    let done = r.unwrap();
    f.account
        .merge(review_entries(&done), now + 2 * HOUR)
        .unwrap();
    assert!(
        f.account
            .controllers()
            .iter()
            .find(|c| c.id == d3)
            .unwrap()
            .has_slot
    );
}

/// `RevokeKeep::Explicit`: exactly the named header is kept; the other is refused.
#[test]
fn review_explicit_keep_keeps_only_what_it_names() {
    before_v1();
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut a = member_session(&f, &agent);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let r1 = write_note(&mut a, &mut host, "b1", "Kept one");
    let r2 = write_note(&mut a, &mut host, "b2", "Dropped two");
    f.host = host;
    let now = f.account.now_ms();
    merge_done(&mut f.account, &r1, now);
    merge_done(&mut f.account, &r2, now);
    let d1 = digest_of(&r1.records[0].bytes);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_revoke(
            &agent,
            &RevokeKeep::Explicit {
                kept: vec![d1.clone()],
                heads: vec![],
            },
            &[f.d.clone()],
            seed,
        )
        .unwrap();
    assert_eq!(action.info().kept, vec![d1]);
    run(&mut f.account, &f.host, action);
    let v = format!("{:?}", f.account.view("notes").unwrap());
    assert!(v.contains("Kept one"), "{v}");
    assert!(!v.contains("Dropped two") || v.contains("refused"), "{v}");
    let admitted = match f.account.view("notes").unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value.admitted.len(),
        _ => panic!(),
    };
    assert_eq!(admitted, 1);
    // A head naming a header this account does not hold is refused at prepare.
    let seed = f.host.fresh();
    let other = f.host.identity(31);
    admit(
        &mut f,
        &other,
        "Other",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let e = f.account.begin_revoke(
        &other,
        &RevokeKeep::Explicit {
            kept: vec![],
            heads: vec![("notes".into(), "0".repeat(64))],
        },
        &[f.d.clone()],
        seed,
    );
    assert!(e.is_err());
}

/// The last `control` key removed by a transition (§6.2: at least one holds `control`):
/// refused at prepare, before a host is asked to sign.
#[test]
fn review_removing_every_control_key_is_refused() {
    let f = create(&["notes"]);
    let e = f
        .account
        .begin_remove_controller(
            &[f.d.clone(), f.p.clone()],
            &[],
            &[f.d.clone(), f.p.clone(), f.k.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap_err();
    assert_eq!(e.code(), "malformed", "{e}");
    assert!(e.detail().contains("control"), "{e}");
    // Demoting the last two does the same.
    let demoted_d = f.host.raw_controller(&f.d, "Mac", &["approve"]);
    let demoted_p = f
        .host
        .passkey_controller("Passkey", &["approve", "recover"]);
    assert!(f
        .account
        .begin_transition(
            &Change::update_controllers(vec![demoted_d, demoted_p]),
            &[f.d.clone(), f.p.clone(), f.k.clone()],
            TransitionRule::Control,
        )
        .is_err());
    // Removing one of two is fine.
    assert!(f
        .account
        .begin_remove_controller(
            &[f.p.clone()],
            &[],
            &[f.d.clone(), f.k.clone()],
            TransitionRule::Control,
            None
        )
        .is_ok());
}

/// A pending transition whose only signer is removed (by an earlier-due transition) before it
/// is due: it must not activate, and `record_due` must not fail as a whole.
#[test]
fn review_a_pending_transition_whose_signer_is_removed_first() {
    before_v1();
    let mut f = create(&["notes"]);
    let now = f.account.now_ms();
    // B: remove the passkey, signed by the device and the kit.
    let b = f
        .account
        .begin_remove_controller(
            &[f.p.clone()],
            &[],
            &[f.d.clone(), f.k.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap();
    run(&mut f.account, &f.host, b);
    // A: a policy change signed by the passkey alone, issued later.
    f.account.advance(now + 10 * SEC).unwrap();
    let a = f
        .account
        .begin_transition(
            &Change::policy(json!({"callWindow": 600})),
            &[f.p.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    run(&mut f.account, &f.host, a);
    assert_eq!(f.account.pending().len(), 2);
    f.account.advance(now + 3 * HOUR).unwrap();
    let rec = f.account.record_due();
    eprintln!(
        "record_due: {:?}",
        rec.as_ref().map(|v| v.len()).map_err(|e| e.to_string())
    );
    let rec = rec.unwrap();
    for r in &rec {
        eprintln!(
            "recorded: controllers_removed {:?} policy_changed {}",
            r.changes.authority.controllers_removed, r.changes.authority.policy_changed
        );
    }
    eprintln!(
        "status {:?}; pending now {}; callWindow {}",
        f.account.status(),
        f.account.pending().len(),
        f.account.policy().call_window
    );
    assert!(!f.account.controllers().iter().any(|c| c.id == f.p));
    assert_eq!(rec.len(), 1, "only the removal activates");
    assert_eq!(f.account.status().code, "ok");
}

/// `revision` is local memory: the same objects merged in pieces give a different revision
/// than opened at once (the builder's order test only compares sessions unlocked last).
#[test]
fn review_revision_depends_on_merge_history() {
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    admit(
        &mut f,
        &agent,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut m = member_session(&f, &agent);
    let mut host = std::mem::replace(&mut f.host, Host::new());
    let w: Vec<Finished> = (0..3)
        .map(|i| write_note(&mut m, &mut host, &format!("b{i}"), "T"))
        .collect();
    f.host = host;
    let recs: Vec<HeldRecord> = w.iter().flat_map(|d| d.records.clone()).collect();
    let now = f.account.now_ms();
    let mut once = Account::open_with_modules(
        f.account.objects().clone(),
        recs.clone(),
        None,
        Identity::Controller(f.d.clone()),
        now,
        &data_modules::registry(),
    )
    .unwrap();
    unlock_controller(&f.host, &mut once, &f.d);
    let mut piecewise = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.d.clone()),
        now,
        &data_modules::registry(),
    )
    .unwrap();
    unlock_controller(&f.host, &mut piecewise, &f.d);
    for r in recs {
        piecewise
            .merge(
                Incoming {
                    objects: Objects::default(),
                    records: vec![r],
                },
                now,
            )
            .unwrap();
    }
    eprintln!(
        "revision at once {} / piecewise {}",
        once.revision("notes"),
        piecewise.revision("notes")
    );
    assert_eq!(
        fingerprint(&once, &f.host, &f.d)["view"],
        fingerprint(&piecewise, &f.host, &f.d)["view"]
    );
}

/// Hostile stored bytes must not panic and must not block opening.
#[test]
fn review_hostile_persisted_state_does_not_panic() {
    let mut f = create(&["notes"]);
    let bytes = f.account.export_persisted(&KEY, [8; 32]).unwrap();
    let now = f.account.now_ms();
    let mut cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0; 7],
        b"COLOPS05".to_vec(),
        bytes[..bytes.len() / 2].to_vec(),
    ];
    for len in [0u32, 1, 1024, 1025, u32::MAX] {
        let mut b = bytes.clone();
        b[8..12].copy_from_slice(&len.to_le_bytes());
        cases.push(b);
    }
    for (i, junk) in cases.into_iter().enumerate() {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Account::open_with_modules(
                f.account.objects().clone(),
                vec![],
                Some((&junk, &KEY)),
                Identity::Controller(f.d.clone()),
                now,
                &data_modules::registry(),
            )
            .map(|a| a.status().code)
        }));
        assert_eq!(r.unwrap().unwrap(), "ok", "case {i}");
    }
}

fn review_resign(v: &mut Value, sig: &str) {
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                if k == "signature" && x.is_string() {
                    *x = json!(sig);
                } else {
                    review_resign(x, sig);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| review_resign(x, sig)),
        _ => {}
    }
}

/// The pending side of Q1: `Pending::parse` keeps the LAST held envelope over a transition body
/// (a map insert), and the account holds pending objects in byte order. A keyless envelope over
/// a real pending transition's body that sorts last replaces it.
#[test]
fn review_q1_a_garbage_envelope_over_a_pending_transition_blocks_its_activation() {
    before_v1();
    let mut f = create(&["notes"]);
    let now = f.account.now_ms();
    let action = f
        .account
        .begin_transition(
            &Change::policy(json!({"callWindow": 600})),
            &[f.d.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    let real = done.pending[0].clone();
    let mut v: Value = serde_json::from_slice(&real).unwrap();
    eprintln!(
        "transition envelope keys: {:?}",
        v.as_object().unwrap().keys().collect::<Vec<_>>()
    );
    let zz: Vec<u8> = [0xCFu8, 0x3C, 0xF3]
        .iter()
        .cycle()
        .take(64)
        .cloned()
        .collect();
    review_resign(&mut v, &b64(&zz));
    let forged = canonical(&v).unwrap();
    assert!(forged > real, "sorts last");
    // A second account holding the same objects, and the forged one.
    let mut a = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.d.clone()),
        now,
        &data_modules::registry(),
    )
    .unwrap();
    a.merge(
        Incoming {
            objects: Objects {
                pending: vec![forged],
                ..Default::default()
            },
            records: vec![],
        },
        now,
    )
    .unwrap();
    eprintln!(
        "pending before: honest {} / attacked {}",
        f.account.pending().len(),
        a.pending().len()
    );
    f.account.advance(now + 2 * HOUR).unwrap();
    a.advance(now + 2 * HOUR).unwrap();
    let h = f.account.record_due().unwrap().len();
    let x = a.record_due();
    eprintln!(
        "honest recorded {h}; attacked: {:?}; attacked policy callWindow {}",
        x.as_ref().map(|v| v.len()).map_err(|e| e.to_string()),
        a.policy().call_window
    );
    assert_eq!(h, 1);
    assert_eq!(
        x.unwrap().len(),
        1,
        "a keyless envelope must not stop a valid transition"
    );
}

#[test]
fn a_finished_veto_of_a_transition_that_was_recorded_meanwhile_is_not_applied() {
    before_v1();
    // Without a home a transition is due when issued. A veto prepared against it is refused at
    // finish once the transition is recorded: the pending object is checked against the
    // current history, not only against the history at prepare.
    let mut f = create(&["notes"]);
    let action = f
        .account
        .begin_transition(
            &Change::policy(json!({"callWindow": 600})),
            &[f.d.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    let t = pending_digest(&done.pending[0]);
    let mut p = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.p.clone()),
        f.account.now_ms(),
        &data_modules::registry(),
    )
    .unwrap();
    let veto = p.begin_veto(&t, &[f.p.clone()]).unwrap();
    let sigs = f.host.sign(veto.steps());
    let rec = f.account.record_due().unwrap();
    assert_eq!(rec.len(), 1);
    p.merge(
        Incoming {
            objects: Objects {
                entries: rec[0].entries.iter().map(|(_, e)| e.clone()).collect(),
                ..Default::default()
            },
            records: vec![],
        },
        p.now_ms(),
    )
    .unwrap();
    let held = p.objects().pending.clone();
    let e = p.finish(veto, sigs).unwrap_err();
    assert!(e.code() == "malformed" || e.code() == "unavailable", "{e}");
    assert_eq!(p.objects().pending, held, "nothing was held");
}

#[test]
fn record_due_returns_the_bytes_of_everything_it_recorded() {
    before_v1();
    let mut f = create(&["notes"]);
    for w in [600u64, 700] {
        let action = f
            .account
            .begin_transition(
                &Change::policy(json!({"callWindow": w})),
                &[f.d.clone()],
                TransitionRule::Control,
            )
            .unwrap();
        run(&mut f.account, &f.host, action);
    }
    let before = f.account.objects().entries.len();
    let rec = f.account.record_due().unwrap();
    let returned: BTreeSet<Vec<u8>> = rec
        .iter()
        .flat_map(|r| r.entries.iter().map(|(_, e)| e.clone()))
        .collect();
    assert_eq!(rec.len(), 2, "both are due: each is recorded and returned");
    assert_eq!(f.account.objects().entries.len(), before + returned.len());
    assert!(returned
        .iter()
        .all(|e| f.account.objects().entries.contains(e)));
}

// ---------------------------------------------------------------------------------------------
// Order independence for vetoes, forks, resolves and proposals; a `control` controller added by
// a transition with a home appointed.

/// Open the objects in shuffled orders, and merge them in shuffled pieces from the genesis:
/// every account shows the same state as the one opened in stored order.
fn assert_order_independent(
    objects: &Objects,
    records: &[HeldRecord],
    now: i64,
    host: &Host,
    d: &str,
    namespace_probe: bool,
) {
    let fp = |a: &Account| {
        let mut v = fingerprint(a, host, d);
        v["proposals"] = serde_json::to_value(a.proposals("notes")).unwrap();
        v["fork"] = json!(a.fork_candidates());
        v
    };
    let opened = |o: Objects, r: Vec<HeldRecord>| {
        let mut a = Account::open_with_modules(
            o,
            r,
            None,
            Identity::Controller(d.to_string()),
            now,
            &data_modules::registry(),
        )
        .unwrap();
        if namespace_probe {
            unlock_controller(host, &mut a, d);
        }
        a
    };
    let want = fp(&opened(objects.clone(), records.to_vec()));
    for seed in [1u64, 2, 3, 0xfeed_face, 0x0bad_cafe_1234] {
        let o = Objects {
            entries: shuffled(&objects.entries, seed),
            pending: shuffled(&objects.pending, seed + 1),
            heads: shuffled(&objects.heads, seed + 2),
            ..Objects::default()
        };
        assert_eq!(
            fp(&opened(o, shuffled(records, seed + 3))),
            want,
            "open {seed}"
        );
    }
    // From one entry of the genesis seq, in pieces.
    let genesis = {
        let a = opened(objects.clone(), vec![]);
        objects
            .entries
            .iter()
            .find(|e| digest_of(e) == a.objects_first())
            .unwrap()
            .clone()
    };
    for seed in [5u64, 9, 21] {
        let mut a = Account::open_with_modules(
            Objects {
                entries: vec![genesis.clone()],
                ..Default::default()
            },
            vec![],
            None,
            Identity::Controller(d.to_string()),
            now,
            &data_modules::registry(),
        )
        .unwrap();
        if namespace_probe {
            unlock_controller(host, &mut a, d);
        }
        let mut pieces: Vec<Incoming> = shuffled(&objects.entries, seed)
            .into_iter()
            .map(|e| Incoming {
                objects: Objects {
                    entries: vec![e],
                    ..Default::default()
                },
                records: vec![],
            })
            .collect();
        pieces.extend(
            shuffled(&objects.pending, seed)
                .into_iter()
                .map(|p| Incoming {
                    objects: Objects {
                        pending: vec![p],
                        ..Default::default()
                    },
                    records: vec![],
                }),
        );
        pieces.extend(shuffled(records, seed).into_iter().map(|r| Incoming {
            objects: Objects::default(),
            records: vec![r],
        }));
        for p in shuffled(&pieces, seed + 7) {
            a.merge(p, now).unwrap();
        }
        assert_eq!(fp(&a), want, "merge {seed}");
    }
}

#[test]
fn vetoes_merged_in_any_order_give_one_state() {
    before_v1();
    let mut f = create(&["notes"]);
    let d2 = add_second_device(&mut f, &["approve"]);
    let h = appoint_home(&mut f);
    let now = f.account.now_ms();
    let acct = f.account.id().as_str().to_string();
    let action = f
        .account
        .begin_remove_controller(
            &[d2.clone()],
            &[],
            &[f.d.clone()],
            TransitionRule::Control,
            None,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    assert_eq!(
        done.record_paths(),
        [format!(
            "transitions/{}.json",
            pending_digest(&done.pending[0])
        )]
    );
    let t = pending_digest(&done.pending[0]);
    hold_pending(
        &mut f.account,
        vec![receipt(&acct, &f.host, &h, &t, now + 10 * SEC)],
    );
    let mut p = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.p.clone()),
        now,
        &data_modules::registry(),
    )
    .unwrap();
    let veto = p.begin_veto(&t, &[f.p.clone()]).unwrap();
    let vdone = run(&mut p, &f.host, veto);
    let v = pending_digest(&vdone.pending[0]);
    hold_pending(
        &mut f.account,
        vec![
            vdone.pending[0].clone(),
            receipt(&acct, &f.host, &h, &v, now + 20 * SEC),
        ],
    );
    f.account.record_due().unwrap();
    assert_eq!(f.account.status().code, "ok");
    assert_order_independent(f.account.objects(), &[], now, &f.host, &f.d, true);
}

#[test]
fn forks_and_resolves_merged_in_any_order_give_one_state() {
    before_v1();
    let f = create(&["notes"]);
    let now = f.account.now_ms();
    let (mut host, d, p, k) = (f.host, f.d.clone(), f.p.clone(), f.k.clone());
    let (e1, e2) = (host.identity(60), host.identity(61));
    let objects = f.account.objects().clone();
    let open = || {
        let mut a = Account::open_with_modules(
            objects.clone(),
            vec![],
            None,
            Identity::Controller(d.clone()),
            now,
            &data_modules::registry(),
        )
        .unwrap();
        unlock_controller(&host, &mut a, &d);
        a
    };
    let (mut a1, mut a2) = (open(), open());
    let add = |a: &Account, who: &str| {
        a.begin_add_controller(&AddController {
            controller: host.raw_controller(who, "New", &["approve"]),
            mode: AddMode::Immediate {
                signers: vec![d.clone()],
            },
        })
        .unwrap()
    };
    let x1 = {
        let act = add(&a1, &e1);
        run(&mut a1, &host, act)
    };
    let x2 = {
        let act = add(&a2, &e2);
        run(&mut a2, &host, act)
    };
    let both = Incoming {
        objects: Objects {
            entries: vec![x1.entries[0].1.clone(), x2.entries[0].1.clone()],
            ..Default::default()
        },
        records: vec![],
    };
    a1.merge(both, now).unwrap();
    assert_eq!(a1.status().code, "refused:fork");
    // The fork itself, in any order.
    assert_order_independent(a1.objects(), &[], now, &host, &d, true);
    let kept = digest_of(&x1.entries[0].1);
    let action = a1
        .begin_resolve(
            (3, kept.clone()),
            (3, kept),
            &[d.clone(), p.clone(), k.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    run(&mut a1, &host, action);
    // The fork with a held resolve (not yet recorded), and then recorded.
    assert_order_independent(a1.objects(), &[], now, &host, &d, true);
    a1.record_due().unwrap();
    assert_eq!(a1.status().code, "ok");
    assert_order_independent(a1.objects(), &[], now, &host, &d, true);
}

#[test]
fn proposals_merged_in_any_order_give_one_state() {
    let mut f = create(&["notes"]);
    let proposer = f.host.identity(31);
    let writer = f.host.identity(32);
    admit(
        &mut f,
        &proposer,
        "Claude",
        "agent",
        agent_terms("propose"),
        agent_terms("propose"),
    );
    admit(
        &mut f,
        &writer,
        "Phone",
        "device",
        terms("write"),
        terms("write"),
    );
    let mut p = member_session(&f, &proposer);
    let mut w = member_session(&f, &writer);
    let mut recs = Vec::new();
    for i in 0..2 {
        let seed = f.host.fresh();
        let a = p
            .begin_propose(
                "notes",
                "createNotebook",
                json!({"id": format!("pb{i}"), "title": format!("P{i}")}),
                seed,
            )
            .unwrap()
            .unwrap();
        recs.extend(run(&mut p, &f.host, a).records);
    }
    let now = w.now_ms();
    w.merge(
        Incoming {
            objects: Objects::default(),
            records: recs.clone(),
        },
        now,
    )
    .unwrap();
    let ids: Vec<String> = w.proposals("notes").into_iter().map(|x| x.id).collect();
    let seed = f.host.fresh();
    let a = w.begin_resolution("notes", true, &ids[..1], seed).unwrap();
    recs.extend(run(&mut w, &f.host, a).records);
    let seed = f.host.fresh();
    let a = w.begin_resolution("notes", false, &ids[1..], seed).unwrap();
    recs.extend(run(&mut w, &f.host, a).records);
    // A second, later resolution of the first: evidence only.
    let seed = f.host.fresh();
    let a = w.begin_resolution("notes", false, &ids[..1], seed).unwrap();
    recs.extend(run(&mut w, &f.host, a).records);
    assert_order_independent(f.account.objects(), &recs, now, &f.host, &f.d, true);
    let mut c = Account::open_with_modules(
        f.account.objects().clone(),
        recs.clone(),
        None,
        Identity::Controller(f.d.clone()),
        now,
        &data_modules::registry(),
    )
    .unwrap();
    unlock_controller(&f.host, &mut c, &f.d);
    let states: Vec<String> = c.proposals("notes").into_iter().map(|x| x.state).collect();
    assert_eq!(states.iter().filter(|s| *s == "accepted").count(), 1);
    assert_eq!(states.iter().filter(|s| *s == "declined").count(), 1);
}

#[test]
fn a_control_controller_added_by_a_transition_with_a_home_then_its_slot() {
    before_v1();
    let mut f = create(&["notes"]);
    let h = appoint_home(&mut f);
    let d3 = f.host.identity(52);
    let acct = f.account.id().as_str().to_string();
    let now = f.account.now_ms();
    let mut s3 = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(d3.clone()),
        now,
        &data_modules::registry(),
    )
    .unwrap();
    let mut host = std::mem::replace(&mut f.host, Host::new());
    pair_and_transfer(&mut host, &f.account, &mut s3, now);
    f.host = host;
    let c = f
        .host
        .raw_controller(&d3, "Laptop", &["approve", "control"]);
    let action = f
        .account
        .begin_add_controller(&AddController {
            controller: c,
            mode: AddMode::Transition {
                signers: vec![f.d.clone()],
                rule: TransitionRule::Control,
            },
        })
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    let t = pending_digest(&done.pending[0]);
    hold_pending(
        &mut f.account,
        vec![receipt(&acct, &f.host, &h, &t, now + 10 * SEC)],
    );
    f.account.advance(now + 2 * HOUR).unwrap();
    let rec = f.account.record_due().unwrap();
    assert_eq!(rec.len(), 1);
    assert!(
        f.account
            .controllers()
            .iter()
            .any(|c| c.id == d3 && c.provisional),
        "provisional until `final`"
    );
    // While provisional the new controller is not current: its self-slot is refused at prepare.
    s3.merge(
        Incoming {
            objects: f.account.objects().clone(),
            records: vec![],
        },
        now + 2 * HOUR,
    )
    .unwrap();
    let entropy = f.host.fresh();
    let early = s3.begin_add_slot(
        &d3,
        SlotPlan {
            controllers: vec![d3.clone()],
            label: "Laptop".into(),
        },
        entropy,
    );
    assert!(early.is_err(), "a provisional controller does not sign yet");
    // The home's head over the activation makes it final; then the self-slot is accepted.
    let (seq, dg) = f.account.head();
    let head = {
        let body = canonical(&json!({
            "protocol": "colophon/head/5", "account": acct,
            "authority": {"seq": seq, "digest": dg}, "by": h,
            "issued": colophon_core::v05::write::format_date(now + 2 * HOUR),
        }))
        .unwrap();
        canonical(&json!({"body": b64(&body), "signature": b64(&f.host.ids[&h].sign(&body))}))
            .unwrap()
    };
    hold_head(&mut f.account, head);
    let fin = f.account.record_due().unwrap();
    assert_eq!(fin.len(), 1, "the `final` entry");
    s3.merge(
        Incoming {
            objects: f.account.objects().clone(),
            records: vec![],
        },
        now + 2 * HOUR,
    )
    .unwrap();
    let entropy = f.host.fresh();
    let action = s3
        .begin_add_slot(
            &d3,
            SlotPlan {
                controllers: vec![d3.clone()],
                label: "Laptop".into(),
            },
            entropy,
        )
        .unwrap();
    let slot = run(&mut s3, &f.host, action);
    f.account
        .merge(review_entries(&slot), now + 2 * HOUR)
        .unwrap();
    assert!(
        f.account
            .controllers()
            .iter()
            .find(|c| c.id == d3)
            .unwrap()
            .has_slot
    );
    assert_eq!(f.account.status().code, "ok");
}

// ---------------------------------------------------------------------------------------------
// Appointing homes and adding a controller in one transition (the sessions' `appointHomes`).

/// An account whose only controller is a device key (`approve`, `control`, `recover`) and which
/// has no home: the shape a host creates for a folder-only library (`createWithoutHome`).
fn create_one_controller_no_home() -> Fixture {
    let mut host = Host::new();
    let d = host.identity(40);
    let p = host.passkey();
    let params = CreateParams {
        label: "Folder library".into(),
        namespaces: vec!["notes".into()],
        controllers: vec![host.raw_controller(&d, "Device", &["approve", "control", "recover"])],
        slots: vec![SlotPlan {
            controllers: vec![d.clone()],
            label: "Device".into(),
        }],
        threshold: None,
        recover_threshold: None,
        policy: Some({
            let mut p = default_policy();
            p["recoveryDelay"] = json!(3600);
            p
        }),
        signers: vec![d.clone()],
        rekey_signers: vec![d.clone()],
        vault_seed: host.fresh(),
        entropy: host.fresh(),
        epoch_seed: host.fresh(),
    };
    let creation = if old() {
        Creation::begin_before_v1
    } else {
        Creation::begin_with_modules
    }(
        params,
        Identity::Controller(d.clone()),
        T0,
        data_modules::registry(),
    )
    .unwrap();
    assert!(creation.prf_requests().is_empty());
    let sigs = host.sign(creation.steps());
    let mut progress = creation.provide_signatures(sigs).unwrap();
    loop {
        match progress {
            CreateProgress::Continue(c) => {
                let sigs = host.sign(c.steps());
                progress = c.provide_signatures(sigs).unwrap();
            }
            CreateProgress::Done(account) => {
                return Fixture {
                    host,
                    d,
                    p,
                    k: String::new(),
                    account: *account,
                }
            }
        }
    }
}

/// The combined change `{"homes":{"appoint":[…]},"keyring":{"add":[passkey]}}` in a
/// one-controller account with no home: signed by the owner under the control rule with the
/// passkey's possession proof, it passes `classify`, is due at `issued` (no receipt: there is no
/// home in the state before it to witness time), and its activation is final at once, so the
/// added passkey is current and the owner can publish a slot using the same assertion.
#[test]
fn appointing_a_home_and_adding_a_controller_in_one_transition_is_final_at_once() {
    before_v1();
    let mut f = create_one_controller_no_home();
    assert!(f.account.homes().is_empty(), "created without a home");
    assert_eq!(f.account.controllers().len(), 1);
    let h = f.host.identity(71);
    let hp = f.host.ids[&h].public();
    let created = colophon_core::v05::write::format_date(f.account.now_ms());
    let prepared = prepare_request(&RequestSpec {
        account: f.account.id(),
        signing: &hp.signing,
        agreement: &hp.agreement,
        label: "Home",
        kind: "server",
        terms: json!({"serves": ["home"]}),
        created: &created,
        custody: None,
        operator: None,
        endpoints: Some(vec!["https://home.example/".into()]),
    })
    .unwrap();
    let sig = SignatureResult {
        signature: f.host.ids[&h].sign(prepared.step().body()).to_vec(),
        assertion: None,
    };
    let req = finish_request(&prepared, &sig).unwrap();
    let passkey = f
        .host
        .passkey_controller("Passkey", &["control", "recover"]);
    let mut map = serde_json::Map::new();
    map.insert(
        "homes".into(),
        json!({"appoint": [{"request": b64(&req.raw), "terms": {"serves": ["home"]}}]}),
    );
    map.insert("keyring".into(), json!({"add": [passkey]}));
    let action = f
        .account
        .begin_transition(&Change(map), &[f.d.clone()], TransitionRule::Control)
        .unwrap();
    let signers: Vec<String> = action
        .steps()
        .iter()
        .map(|s| s.signer().to_string())
        .collect();
    assert_eq!(
        signers,
        vec![f.d.clone(), f.p.clone()],
        "the owner signs, then the passkey's possession proof"
    );
    let possession = &action.steps()[1];
    assert_eq!(possession.role(), StepRole::Possession);
    let input = PrfInput {
        salt: f.host.fresh(),
        challenge: URL_SAFE_NO_PAD
            .decode(possession.challenge().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    };
    let signatures = f.host.sign(action.steps());
    let (authenticator_data, client_data) = signatures[1].assertion.clone().unwrap();
    let proof = PrfAssertion {
        authenticator_data,
        client_data,
        signature: signatures[1].signature.clone(),
    };
    let done = f.account.finish(action, signatures).unwrap();
    assert_eq!(done.pending.len(), 1, "one transition");
    let issued = f.account.now_ms();
    let pending = f.account.pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(
        pending[0].due_ms,
        Some(issued),
        "due at `issued`: no receipt is needed"
    );
    let rec = f.account.record_due().unwrap();
    assert_eq!(rec.len(), 1, "recorded at once: due when issued");
    assert!(f.account.pending().is_empty());
    let homes = f.account.homes();
    assert_eq!(homes.len(), 1);
    assert_eq!(homes[0].id, h);
    assert_eq!(homes[0].status, "home");
    let pk = f
        .account
        .controllers()
        .into_iter()
        .find(|c| c.id == f.p)
        .expect("the passkey is a controller");
    assert!(!pk.provisional, "the activation is final at once");
    assert_eq!(pk.roles, vec!["control".to_string(), "recover".to_string()]);
    // The possession assertion must still match the requested challenge at slot build time.
    let plan = SlotPlan {
        controllers: vec![f.p.clone()],
        label: "Passkey".into(),
    };
    let signers = std::slice::from_ref(&f.d);
    let entropy = f.host.fresh();
    let mut wrong = input;
    wrong.challenge[0] ^= 1;
    let action = f
        .account
        .begin_add_slot_with_signers(signers, plan.clone(), Some(wrong), entropy)
        .unwrap();
    let answer = |host: &Host, assertion| {
        vec![PrfResult {
            assertion,
            output: host.prf(&input.salt),
        }]
    };
    assert!(f
        .account
        .provide_prf(action, answer(&f.host, proof.clone()))
        .is_err());
    let entropy = f.host.fresh();
    let action = f
        .account
        .begin_add_slot_with_signers(signers, plan, Some(input), entropy)
        .unwrap();
    assert_eq!(action.prf_requests()[0].challenge, input.challenge);
    assert_eq!(action.prf_requests()[0].salt, input.salt);
    let action = f
        .account
        .provide_prf(action, answer(&f.host, proof))
        .unwrap();
    assert_eq!(action.steps().len(), 1);
    assert_eq!(action.steps()[0].signer(), f.d);
    assert!(action.steps()[0].challenge().is_none());
    run(&mut f.account, &f.host, action);
    assert!(
        f.account
            .controllers()
            .iter()
            .find(|c| c.id == f.p)
            .unwrap()
            .has_slot
    );
    let mut reopened = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.p.clone()),
        issued,
        &data_modules::registry(),
    )
    .unwrap();
    assert_eq!(reopened.head(), f.account.head());
    assert_eq!(reopened.status().code, "ok");
    unlock_controller(&f.host, &mut reopened, &f.p);
    assert!(reopened.is_unlocked());
}

#[test]
fn pending_lists_only_verified_transition_envelopes() {
    before_v1();
    let mut f = create(&["notes"]);
    let action = f
        .account
        .begin_transition(
            &Change::policy(json!({"callWindow": 600})),
            &[f.p.clone()],
            TransitionRule::Control,
        )
        .unwrap();
    let done = run(&mut f.account, &f.host, action);
    assert_eq!(f.account.pending().len(), 1);
    let mut objects = f.account.objects().clone();
    let mut envelope: Value = serde_json::from_slice(&done.pending[0]).unwrap();
    envelope.as_object_mut().unwrap().remove("signature");
    objects.pending = vec![canonical(&envelope).unwrap()];
    let reopened = Account::open_with_modules(
        objects,
        vec![],
        None,
        Identity::Controller(f.p.clone()),
        f.account.now_ms(),
        &data_modules::registry(),
    )
    .unwrap();
    assert!(reopened.pending().is_empty());
}

#[test]
fn malformed_next_header_allows_revoke() {
    before_v1();
    let mut f = create(&["notes"]);
    let member = f.host.identity(30);
    admit(
        &mut f,
        &member,
        "Reader",
        "agent",
        agent_terms("read"),
        agent_terms("read"),
    );
    let seq = f.account.status().seq + 1;
    let incomplete = canonical(&json!({"seq":seq})).unwrap();
    let now = f.account.now_ms();
    f.account
        .merge(
            Incoming {
                objects: Objects {
                    entries: vec![canonical(&json!({"body":b64(&incomplete)})).unwrap()],
                    ..Default::default()
                },
                records: vec![],
            },
            now,
        )
        .unwrap();
    assert_eq!(f.account.status().code, "malformed");
    let action = f
        .account
        .begin_revoke(
            &member,
            &RevokeKeep::Nothing,
            &[f.d.clone()],
            f.host.fresh(),
        )
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert_eq!(f.account.status().seq, seq);
    assert_eq!(f.account.status().code, "ok");
}

// ---------------------------------------------------------------------------------------------
// Namespaces after creation, declared with kind documents (0.6 design, items 3 and 4).

use colophon_core::v05::records::{
    judge_records, EpochKeys, OperationHeader, Outcome, RecordAuthority,
};
use colophon_core::v05::write::records::{prepare_operation, NamespaceDeclaration, OperationSpec};

fn kinds_file(name: &str) -> Vec<Value> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/domains")
        .join(format!("{name}.kinds.json"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn declaration(name: &str) -> NamespaceDeclaration {
    NamespaceDeclaration {
        namespace: name.into(),
        kinds: kinds_file(name),
        members: Vec::new(),
    }
}

fn declare(f: &mut Fixture, name: &str) -> Finished {
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_add_namespaces(&[declaration(name)], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action)
}

fn ns_terms(namespace: &str, access: &str) -> Value {
    json!({"records": [{"namespace": namespace, "access": access}]})
}

fn body_of(envelope: &[u8]) -> Value {
    let v: Value = serde_json::from_slice(envelope).unwrap();
    serde_json::from_slice(&STANDARD.decode(v["body"].as_str().unwrap()).unwrap()).unwrap()
}

/// The verdict on the account's history followed by `body`, signed raw by `signer`.
fn verdict_with(f: &Fixture, body: &Value, signer: &str) -> String {
    let bytes = canonical(body).unwrap();
    let signature = f.host.ids[signer].sign(&bytes).to_vec();
    let envelope = canonical(&json!({"body": b64(&bytes), "signature": b64(&signature)})).unwrap();
    let mut objects = f.account.objects().clone();
    let id = colophon_core::v05::encoding::digest(&envelope);
    objects.entries.push(envelope);
    let verdict = verify_history(&objects, &Persisted::default(), f.account.now_ms());
    verdict.set_aside.get(&id).map_or_else(|| verdict.code(), |refused| refused.code().to_owned())
}

#[test]
fn a_declaration_that_names_members_is_refused_in_favour_of_member_access() {
    let mut f = create(&["notes"]);
    let member = f.host.identity(30);
    admit(
        &mut f,
        &member,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut d = declaration("board");
    d.members = serde_json::from_value(json!([{"member": member, "access": "write"}])).unwrap();
    let seed = f.host.fresh();
    let refused = f.account.begin_add_namespaces(&[d], &[f.d.clone()], seed);
    assert!(
        matches!(&refused, Err(Failure::Malformed(m)) if m.contains("member.access")),
        "{refused:?}"
    );
}

#[test]
fn a_namespace_is_added_by_the_control_rule_only_and_its_entry_is_a_closed_format() {
    let mut f = create(&["notes"]);
    let member = f.host.identity(30);
    admit(
        &mut f,
        &member,
        "Claude",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    // The writer refuses signers that do not meet the control rule (the kit holds `recover`).
    let seed = f.host.fresh();
    let refused = f
        .account
        .begin_add_namespaces(&[declaration("board")], &[f.k.clone()], seed);
    assert!(
        matches!(refused, Err(Failure::BadSignature(_))),
        "{refused:?}"
    );
    // The entry the device controller would sign, as the verifier sees it.
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_add_namespaces(&[declaration("board")], &[f.d.clone()], seed)
        .unwrap();
    let body: Value = serde_json::from_slice(action.steps()[0].body()).unwrap();
    assert_eq!(body["kind"], "namespace.add");
    assert_eq!(verdict_with(&f, &body, &f.d), "ok");
    // Signed by a member, or by a controller without control: the signature rule fails.
    for outsider in [&member, &f.k] {
        let mut forged = body.clone();
        forged["by"] = json!(outsider);
        assert_eq!(verdict_with(&f, &forged, outsider), "badSignature");
    }
    // Anything the format does not name is malformed, wherever it sits.
    let vault_seal = body["epochs"][0]["seals"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap()
        .clone();
    type Edit = Box<dyn Fn(&mut Value)>;
    let edits: Vec<Edit> = vec![
        Box::new(|b| b["later"] = json!(true)),
        Box::new(|b| b["namespaces"][0]["later"] = json!(true)),
        Box::new(|b| b["namespaces"][0]["kinds"][0]["later"] = json!(true)),
        Box::new(|b| b["namespaces"][0]["kinds"][0]["fields"]["title"]["later"] = json!(1)),
        Box::new(|b| b["namespaces"][0]["kinds"][0]["merge"] = json!("script")),
        Box::new(|b| b["epochs"][0]["later"] = json!(true)),
        // A seal to anyone but the vault would hand a member the key with no grant.
        Box::new({
            let (member, seal) = (member.clone(), vault_seal.clone());
            move |b| b["epochs"][0]["seals"][&member] = seal.clone()
        }),
        Box::new(|b| b["epochs"][0]["epoch"] = json!(2)),
        Box::new(|b| b["namespaces"][0]["namespace"] = json!("notes")),
        Box::new(|b| b["namespaces"][0]["namespace"] = json!("colophon.x")),
        Box::new(|b| b["namespaces"] = json!([])),
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut changed = body.clone();
        edit(&mut changed);
        assert_eq!(verdict_with(&f, &changed, &f.d), "malformed", "edit {i}");
    }
    // Signed and merged, the namespace and its documents are part of the verified account.
    let done = run(&mut f.account, &f.host, action);
    assert_eq!(done.entries.len(), 1);
    let auth = RecordAuthority::from_objects(f.account.objects(), f.account.now_ms()).unwrap();
    assert_eq!(
        auth.namespaces(),
        ["board".to_string(), "notes".to_string()]
    );
    assert_eq!(
        auth.kinds("board").unwrap().documents(),
        kinds_file("board")
    );
    assert!(auth.kinds("notes").is_none());
    // The same name cannot be declared twice.
    let seed = f.host.fresh();
    let again = f
        .account
        .begin_add_namespaces(&[declaration("board")], &[f.d.clone()], seed);
    assert!(matches!(again, Err(Failure::Malformed(_))), "{again:?}");
}

#[test]
fn an_added_namespace_is_closed_to_existing_members_until_a_new_grant() {
    let mut f = create(&["notes"]);
    let old = f.host.identity(30);
    admit(
        &mut f,
        &old,
        "Old",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let done = declare(&mut f, "board");
    // The key line starts sealed to the vault and to no member.
    let body = body_of(&done.entries[0].1);
    let seals = body["epochs"][0]["seals"].as_object().unwrap();
    let auth = RecordAuthority::from_objects(f.account.objects(), f.account.now_ms()).unwrap();
    assert_eq!(seals.keys().collect::<Vec<_>>(), [&auth.vault().id()]);
    assert_eq!(auth.latest_epoch("board"), 1);
    assert!(auth.epoch_seal_request("board", 1, &old).is_none());
    assert!(auth
        .owed_shares(f.account.now_ms())
        .iter()
        .all(|o| o.member != old));
    // The existing member holds its notes share and nothing of the new namespace.
    let m = member_session(&f, &old);
    assert!(m
        .begin_unlock_epochs()
        .iter()
        .all(|s| s.namespace != "board"));
    let seed = f.host.fresh();
    let denied = m
        .begin_write(
            "board",
            "message",
            json!({"text": "hi"}),
            Level::Write,
            seed,
        )
        .unwrap();
    assert_eq!(denied.unwrap_err().reason, "notGranted");
    assert!(format!("{:?}", m.view("board").unwrap()).contains("notGranted"));
    // A grant made after the namespace exists carries its share.
    let new = f.host.identity(40);
    admit(
        &mut f,
        &new,
        "New",
        "agent",
        ns_terms("board", "write"),
        ns_terms("board", "write"),
    );
    let mut n = member_session(&f, &new);
    let seed = f.host.fresh();
    let action = n
        .begin_write(
            "board",
            "message",
            json!({"text": "hi"}),
            Level::Write,
            seed,
        )
        .unwrap()
        .unwrap();
    let wrote = run(&mut n, &f.host, action);
    let now = f.account.now_ms();
    f.account
        .merge(
            Incoming {
                objects: Objects::default(),
                records: wrote.records,
            },
            now,
        )
        .unwrap();
    let listed = f
        .account
        .query("board", "list", json!({"kind": "message"}))
        .unwrap();
    assert!(format!("{listed:?}").contains("\"hi\""), "{listed:?}");
}

#[test]
fn a_payload_outside_its_kind_document_is_refused_and_cannot_change_the_fold() {
    let mut f = create(&["notes"]);
    declare(&mut f, "board");
    let ann = f.host.identity(30);
    let bob = f.host.identity(40);
    let reader = f.host.identity(50);
    for (id, label, access) in [
        (&ann, "Ann", "write"),
        (&bob, "Bob", "write"),
        (&reader, "Reader", "read"),
    ] {
        admit(
            &mut f,
            id,
            label,
            "agent",
            ns_terms("board", access),
            ns_terms("board", access),
        );
    }
    let mut a = member_session(&f, &ann);
    let mut b = member_session(&f, &bob);
    // The writer refuses before a signature is asked for.
    for (kind, payload) in [
        ("item", json!({"id": "x", "title": 7})),
        ("item", json!({"id": "x", "title": "T", "script": "run()"})),
        ("item", json!({"title": "no id"})),
        ("message", json!({"to": "Ann"})),
        ("ghost", json!({"id": "x"})),
    ] {
        let seed = f.host.fresh();
        let refused = a.begin_write("board", kind, payload.clone(), Level::Write, seed);
        assert!(
            matches!(refused, Err(Failure::Malformed(_))),
            "{kind} {payload}"
        );
    }
    // A member with a grant can still sign such a payload with its own tools. It is admitted as
    // a record of the namespace and counted, and the fold takes nothing from it.
    let now = f.account.now_ms();
    let auth = RecordAuthority::from_objects(f.account.objects(), now).unwrap();
    let request = auth.epoch_seal_request("board", 1, &bob).unwrap();
    let dh = f.host.ids[&bob].agree(&request.enc).unwrap();
    let mut keys = EpochKeys::new();
    keys.insert(auth.open_epoch("board", 1, &bob, &dh).unwrap())
        .unwrap();
    let seed = f.host.fresh();
    let prepared = prepare_operation(
        f.account.objects(),
        f.account.records(),
        &keys,
        now,
        &OperationSpec {
            namespace: "board",
            author: &bob,
            level: Level::Write,
            kind: "item",
            payload: json!({"id": "x", "title": 7, "owner": "Mallory"}),
            clock: Some(9),
        },
        seed,
    )
    .unwrap();
    let signature = SignatureResult {
        signature: f.host.ids[&bob].sign(prepared.step().body()).to_vec(),
        assertion: None,
    };
    let forged = prepared.finish(signature).unwrap();
    let forged = HeldRecord {
        path: forged.path,
        bytes: forged.envelope,
    };
    let mut write = |m: &mut Account, payload: Value| {
        let seed = f.host.fresh();
        let action = m
            .begin_write("board", "item", payload, Level::Write, seed)
            .unwrap()
            .unwrap();
        run(m, &f.host, action).records
    };
    let mut records = write(
        &mut a,
        json!({"id": "x", "title": "Ship 0.6", "state": "open"}),
    );
    records.extend(write(
        &mut b,
        json!({"id": "x", "state": "doing", "owner": "Bob"}),
    ));
    records.push(forged);
    assert_eq!(records.len(), 3);
    // Two readers take the same three records in opposite orders, one at a time.
    let read = |order: Vec<HeldRecord>| {
        let mut r = member_session(&f, &reader);
        for record in order {
            r.merge(
                Incoming {
                    objects: Objects::default(),
                    records: vec![record],
                },
                now,
            )
            .unwrap();
        }
        let view = match r.view("board").unwrap() {
            colophon_core::model::Outcome::Success { value, .. } => value,
            other => panic!("{other:?}"),
        };
        assert_eq!(view.admitted.len(), 3);
        view.state
    };
    let forward = read(records.clone());
    let backward = read(records.into_iter().rev().collect());
    assert_eq!(forward, backward);
    assert_eq!(forward["invalid"], 1);
    let item = &forward["records"]["item"][0];
    assert_eq!(item["value"]["title"], "Ship 0.6");
    assert_eq!(item["value"]["owner"], "Bob");
    assert!(forward["records"]["message"].as_array().unwrap().is_empty());
}

// ---------------------------------------------------------------------------------------------
// Widen: a controller gives an existing member access to more of the library, no new key.

fn catalog(name: &str) -> NamespaceDeclaration {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../kinds")
        .join(format!("{name}.kinds.json"));
    NamespaceDeclaration {
        namespace: name.into(),
        kinds: serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap(),
        members: Vec::new(),
    }
}

fn widen(f: &mut Fixture, member: &str, records: Value) -> colophon_core::v05::Result<Finished> {
    let seed = f.host.fresh();
    let records: Vec<Value> = serde_json::from_value(records).unwrap();
    let action = f
        .account
        .begin_widen(member, &records, &[f.d.clone()], seed)?;
    Ok(run(&mut f.account, &f.host, action))
}

fn write_as(
    f: &mut Fixture,
    m: &mut Account,
    namespace: &str,
    kind: &str,
    payload: Value,
) -> Vec<HeldRecord> {
    let seed = f.host.fresh();
    let action = m
        .begin_write(namespace, kind, payload, Level::Write, seed)
        .unwrap()
        .unwrap();
    run(m, &f.host, action).records
}

#[test]
fn widen_opens_a_new_namespace_to_an_existing_member_with_its_history() {
    before_v1();
    let mut f = create(&["notes"]);
    let device = f.host.identity(30);
    admit(
        &mut f,
        &device,
        "Phone",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_add_namespaces(&[catalog("connections")], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    // Another member writes a connection before the widen.
    let early = f.host.identity(40);
    admit(
        &mut f,
        &early,
        "Early",
        "agent",
        ns_terms("connections", "write"),
        ns_terms("connections", "write"),
    );
    let mut e = member_session(&f, &early);
    let note = json!({"namespace": "notes", "kind": "note", "id": "n1"});
    let item =
        json!({"namespace": "reading.saved", "kind": "item", "id": "a", "anchor": {"start": 3}});
    let before = write_as(
        &mut f,
        &mut e,
        "connections",
        "connection",
        json!({"id": "c1", "from": note, "to": item}),
    );
    let now = f.account.now_ms();
    f.account
        .merge(
            Incoming {
                objects: Objects::default(),
                records: before,
            },
            now,
        )
        .unwrap();

    // Not yet: the device has no share of the new namespace.
    let d = member_session(&f, &device);
    assert!(d
        .begin_unlock_epochs()
        .iter()
        .all(|s| s.namespace != "connections"));

    // Undeclared namespace, lowering access and a change of nothing are refused before signing.
    for (records, why) in [
        (
            json!([{"namespace": "board", "access": "read"}]),
            "undeclared",
        ),
        (json!([{"namespace": "notes", "access": "read"}]), "lowers"),
        (
            json!([{"namespace": "notes", "access": "write"}]),
            "no change",
        ),
    ] {
        let refused = widen(&mut f, &device, records);
        assert!(refused.is_err(), "{why}");
    }

    // The entry the controller signs, and a member forging it.
    let seed = f.host.fresh();
    let records = vec![json!({"namespace": "connections", "access": "write"})];
    let action = f
        .account
        .begin_widen(&device, &records, &[f.d.clone()], seed)
        .unwrap();
    let body: Value = serde_json::from_slice(action.steps()[0].body()).unwrap();
    assert_eq!(body["kind"], "widen");
    assert_eq!(verdict_with(&f, &body, &f.d), "ok");
    let mut forged = body.clone();
    forged["by"] = json!(device);
    assert_eq!(verdict_with(&f, &forged, &device), "badSignature");
    // A share to anyone else, or a missing share, is malformed.
    let mut stolen = body.clone();
    let seal = stolen["shares"][0]["seals"][&device].clone();
    stolen["shares"][0]["seals"][&early] = seal;
    assert_eq!(verdict_with(&f, &stolen, &f.d), "malformed");
    let mut short = body.clone();
    short["shares"] = json!([]);
    assert_eq!(verdict_with(&f, &short, &f.d), "malformed");
    run(&mut f.account, &f.host, action);

    // Same key: the device now reads the connection written before the widen, and writes one.
    let mut d = member_session(&f, &device);
    let listed = d
        .query("connections", "list", json!({"kind": "connection"}))
        .unwrap();
    assert!(format!("{listed:?}").contains("\"c1\""), "{listed:?}");
    let wrote = write_as(
        &mut f,
        &mut d,
        "connections",
        "connection",
        json!({"id": "c2", "from": item, "to": note, "relation": "supports"}),
    );
    let now = f.account.now_ms();
    f.account
        .merge(
            Incoming {
                objects: Objects::default(),
                records: wrote,
            },
            now,
        )
        .unwrap();
    let r = member_session(&f, &early);
    let listed = r
        .query("connections", "list", json!({"kind": "connection"}))
        .unwrap();
    assert!(format!("{listed:?}").contains("\"c2\""), "{listed:?}");
    // Its notes access is unchanged.
    write_as(
        &mut f,
        &mut d,
        "notes",
        "notebook.create",
        json!({"id": "nb", "title": "T", "kind": "notebook"}),
    );

    // Revoking the widened member re-keys the widened namespace too.
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_revoke(&device, &RevokeKeep::Nothing, &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    let auth = RecordAuthority::from_objects(f.account.objects(), f.account.now_ms()).unwrap();
    assert_eq!(auth.latest_epoch("connections"), 2);
    assert_eq!(auth.latest_epoch("notes"), 2);
    // And a revoked member cannot be widened.
    assert!(widen(
        &mut f,
        &device,
        json!([{"namespace": "connections", "access": "write"}])
    )
    .is_err());
}

#[test]
fn a_kind_namespace_offers_search_and_a_write_tool_per_kind_by_grant() {
    let mut f = create(&["notes"]);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_add_namespaces(&[catalog("reading.projects")], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    let writer = f.host.identity(60);
    admit(
        &mut f,
        &writer,
        "Agent",
        "agent",
        ns_terms("reading.projects", "write"),
        ns_terms("reading.projects", "write"),
    );
    let suggester = f.host.identity(61);
    admit(
        &mut f,
        &suggester,
        "Chat",
        "agent",
        ns_terms("reading.projects", "propose"),
        ns_terms("reading.projects", "propose"),
    );

    let effects = |a: &Account| -> Vec<(String, String)> {
        a.tools()
            .into_iter()
            .filter(|t| t.name.starts_with("reading.projects__"))
            .map(|t| (t.name, format!("{:?}", t.effect.unwrap())))
            .collect()
    };
    let mut w = member_session(&f, &writer);
    let listed = effects(&w);
    for (tool, effect) in [
        ("search", "Read"),
        ("list", "Read"),
        ("get", "Read"),
        ("kinds", "Read"),
        ("project", "Write"),
        ("entry", "Write"),
    ] {
        assert!(
            listed.contains(&(format!("reading.projects__{tool}"), effect.to_string())),
            "{tool}: {listed:?}"
        );
    }
    let p = member_session(&f, &suggester);
    assert!(effects(&p).contains(&(
        "reading.projects__project".to_string(),
        "Propose".to_string()
    )));

    // A write with no id makes one; a payload the kind refuses is refused before signing.
    let made = call_tool(
        &mut w,
        &mut f.host,
        "reading.projects__project",
        json!({"name": "Slow Tolstoy", "form": "ordered"}),
        None,
    );
    let id = match made {
        colophon_core::model::Outcome::Success {
            value: CallResult::Written { id: Some(id), .. },
            ..
        } => id,
        other => panic!("expected a write with an id: {other:?}"),
    };
    let wrong = call_tool(
        &mut w,
        &mut f.host,
        "reading.projects__project",
        json!({"name": 7}),
        None,
    );
    assert_eq!(refused(wrong), "invalidPayload");
    // Taking a field away is said by name. `null` is not: many clients send it for a field they
    // were only told about.
    let about = |w: &Account| {
        let args = json!({"kind": "project", "id": id});
        match w.query("reading.projects", "get", args).unwrap() {
            colophon_core::model::Outcome::Success { value, .. } => value["value"]["about"].clone(),
            other => panic!("{other:?}"),
        }
    };
    for (input, refusal, left) in [
        (json!({"id": id, "about": "Years"}), None, json!("Years")),
        (json!({"id": id, "about": null}), Some("invalidPayload"), json!("Years")),
        (json!({"id": id, "about": "Now", "clear-fields": ["about"]}), Some("invalidPayload"), json!("Years")),
        (json!({"id": id, "clear-fields": ["name"]}), Some("invalidPayload"), json!("Years")),
        (json!({"id": id, "clear-fields": []}), Some("invalidPayload"), json!("Years")),
        (json!({"id": id, "name": "Tolstoy", "clear-fields": "about"}), Some("invalidPayload"), json!("Years")),
        (json!({"id": id, "name": "Tolstoy", "clear-fields": ["about", 7]}), Some("invalidPayload"), json!("Years")),
        (json!({"id": id, "clear-fields": ["about"]}), None, Value::Null),
    ] {
        let said = call_tool(&mut w, &mut f.host, "reading.projects__project", input.clone(), None);
        match refusal {
            Some(why) => assert_eq!(refused(said), why, "{input}"),
            None => assert!(matches!(said, colophon_core::model::Outcome::Success { .. }), "{input}: {said:?}"),
        }
        assert_eq!(about(&w), left, "{input}");
    }
    let found = call_tool(
        &mut w,
        &mut f.host,
        "reading.projects__search",
        json!({"text": "tolstoy"}),
        None,
    );
    match found {
        colophon_core::model::Outcome::Success {
            value: CallResult::Read { value },
            ..
        } => {
            assert_eq!(value["items"][0]["id"], json!(id), "{value}");
        }
        other => panic!("expected search results: {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// reading.projects (kinds/): a reading project and its entries, references to books only.

#[test]
fn a_reading_project_holds_references_and_never_deletes() {
    let mut f = create(&["reading.books"]);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_add_namespaces(&[catalog("reading.projects")], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    let device = f.host.identity(50);
    admit(
        &mut f,
        &device,
        "Phone",
        "agent",
        ns_terms("reading.projects", "write"),
        ns_terms("reading.projects", "write"),
    );
    let mut d = member_session(&f, &device);
    let book = json!({"namespace": "reading.books", "kind": "book", "id": "b1"});
    let mut wrote = write_as(
        &mut f,
        &mut d,
        "reading.projects",
        "project",
        json!({"id": "p1", "name": "Great Books, slowly", "form": "ordered"}),
    );
    wrote.extend(write_as(
        &mut f,
        &mut d,
        "reading.projects",
        "entry",
        json!({"id": "e1", "project": "p1", "item": book, "position": 1}),
    ));
    // An entry with no item is never listed; a copied title is refused before signing.
    wrote.extend(write_as(
        &mut f,
        &mut d,
        "reading.projects",
        "entry",
        json!({"id": "e2", "project": "p1"}),
    ));
    let seed = f.host.fresh();
    assert!(d
        .begin_write(
            "reading.projects",
            "entry",
            json!({"id": "e3", "project": "p1", "item": book, "title": "T"}),
            Level::Write,
            seed
        )
        .is_err());
    // Removing is a field, so the entry's place and note survive a later change elsewhere.
    wrote.extend(write_as(
        &mut f,
        &mut d,
        "reading.projects",
        "entry",
        json!({"id": "e1", "removed": true}),
    ));
    let now = f.account.now_ms();
    f.account
        .merge(
            Incoming {
                objects: Objects::default(),
                records: wrote,
            },
            now,
        )
        .unwrap();
    let r = member_session(&f, &device);
    let projects = format!(
        "{:?}",
        r.query("reading.projects", "list", json!({"kind": "project"}))
            .unwrap()
    );
    assert!(projects.contains("Great Books, slowly"), "{projects}");
    let entries = format!(
        "{:?}",
        r.query("reading.projects", "list", json!({"kind": "entry"}))
            .unwrap()
    );
    assert!(
        entries.contains("\"e1\"") && !entries.contains("\"e2\""),
        "{entries}"
    );
    let entry = format!(
        "{:?}",
        r.query(
            "reading.projects",
            "get",
            json!({"kind": "entry", "id": "e1"})
        )
        .unwrap()
    );
    assert!(
        entry.contains("removed") && entry.contains("\"b1\"") && entry.contains("position"),
        "{entry}"
    );
}

#[test]
fn library_purchases_is_declared_and_a_member_keeps_a_proof() {
    let mut f = create(&["notes"]);
    let seed = f.host.fresh();
    let action = f
        .account
        .begin_add_namespaces(&[catalog("library.purchases")], &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, action);
    let app = f.host.identity(41);
    admit(
        &mut f,
        &app,
        "Taupe",
        "agent",
        ns_terms("library.purchases", "write"),
        ns_terms("library.purchases", "write"),
    );
    let mut a = member_session(&f, &app);
    let proof = json!({"id": "2000000123", "app": "org.luff.taupe", "product": "org.luff.taupe.tunnel.yearly", "jws": "h.p.s"});
    let held = write_as(&mut f, &mut a, "library.purchases", "purchase", proof);
    assert!(!held.is_empty());
}

fn kinds_v2_vector(name: &str) -> Value {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/0.6-kinds-v2");
    serde_json::from_slice(&std::fs::read(root.join(format!("{name}.json"))).unwrap()).unwrap()
}

fn kinds_v2_declare(
    f: &mut Fixture,
    members: Vec<colophon_core::v05::write::records::NamespaceGrant>,
) -> Finished {
    let declaration = NamespaceDeclaration {
        namespace: "work".into(),
        kinds: vec![kinds_v2_vector("rules")["document"].clone()],
        members,
    };
    let action = f
        .account
        .begin_add_namespaces_with_members(&[declaration], &[f.d.clone()], f.host.fresh())
        .unwrap();
    run(&mut f.account, &f.host, action)
}

fn kinds_v2_read(account: &Account) -> Value {
    match account.query("work", "read", json!({})).unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    }
}

/// Before 1.0 a clock is measured from the records that count. An agent far ahead that goes with nothing kept would
/// take what others wrote after it along, so that change is not written.
#[test]
fn an_older_library_keeps_an_agent_that_others_wrote_after() {
    let (mut f, agent, later) = an_agent_that_others_wrote_after();
    let before = f.account.head();
    let (nothing, everything) = (RevokeKeep::Nothing, RevokeKeep::Everything);
    let seed = f.host.fresh();
    let action = f.account.begin_revoke(&agent, &nothing, &[f.d.clone()], seed).unwrap();
    let signatures = f.host.sign(action.steps());
    let refused = f.account.finish(action, signatures).unwrap_err();
    assert!(refused.to_string().contains("keep what this member"), "{refused}");
    assert_eq!(f.account.head(), before);
    let seed = f.host.fresh();
    let action = f.account.begin_revoke(&agent, &everything, &[f.d.clone()], seed).unwrap();
    run(&mut f.account, &f.host, action);
    let held = f.account.records().iter().find(|r| r.path == later).unwrap();
    assert_eq!(f.account.verdict_of(&held.path, &held.bytes).unwrap(), "admitted");
}

/// A library from before 1.0 with an agent that wrote as far ahead as it may, and a phone's record after it.
fn an_agent_that_others_wrote_after() -> (Fixture, String, String) {
    before_v1();
    let mut f = create(&["notes"]);
    let agent = f.host.identity(30);
    admit(&mut f, &agent, "Claude", "agent", agent_terms("write"), agent_terms("write"));
    let write = |f: &mut Fixture, by: &str, clock: Option<u64>| {
        let (now, objects) = (f.account.now_ms(), f.account.objects().clone());
        let auth = RecordAuthority::from_objects(&objects, now).unwrap();
        let request = auth.epoch_seal_request("notes", 1, &agent).unwrap();
        let dh = f.host.ids[&agent].agree(&request.enc).unwrap();
        let mut keys = EpochKeys::new();
        keys.insert(auth.open_epoch("notes", 1, &agent, &dh).unwrap()).unwrap();
        let payload = json!({"title": "A note", "text": "Text"});
        let spec = OperationSpec { namespace: "notes", author: by, level: Level::Write, kind: "create", payload, clock };
        let prepared = prepare_operation(&objects, f.account.records(), &keys, now, &spec, f.host.fresh()).unwrap();
        let signature = f.host.sign(&[prepared.step().clone()]).remove(0);
        let record = prepared.finish(signature).unwrap();
        let record = HeldRecord { path: record.path, bytes: record.envelope };
        kinds_v2_merge(f, record.clone());
        record.path
    };
    write(&mut f, &agent, Some(1_024));
    let phone = f.host.identity(31);
    admit(&mut f, &phone, "Phone", "device", agent_terms("write"), agent_terms("write"));
    let later = write(&mut f, &phone, None);
    (f, agent, later)
}

/// Somebody else has the agent's key, and wrote far ahead: the person sees what would be lost and goes ahead.
#[test]
fn an_older_library_puts_an_agent_out_although_records_lose_their_effect() {
    let (mut f, agent, later) = an_agent_that_others_wrote_after();
    let remove = |f: &mut Fixture| {
        let seed = f.host.fresh();
        let action = f.account.begin_revoke(&agent, &RevokeKeep::Nothing, &[f.d.clone()], seed).unwrap();
        let signatures = f.host.sign(action.steps());
        f.account.finish(action, signatures).map(|_| ())
    };
    let refused = remove(&mut f).unwrap_err();
    assert!(refused.to_string().contains(&later), "{refused}");
    let lost = f.account.would_lose().to_vec();
    assert_eq!(lost, [later.clone()]);
    f.account.lets_lose(["ops/another.json".to_owned()]);
    remove(&mut f).unwrap_err();
    f.account.lets_lose(lost);
    remove(&mut f).unwrap();
    assert!(f.account.would_lose().is_empty());
    let held = f.account.records().iter().find(|r| r.path == later).unwrap();
    assert_eq!(f.account.verdict_of(&held.path, &held.bytes).unwrap(), "refused:clockJump");
}

fn kinds_v2_sign_anyway(f: &mut Fixture, member: &str, payload: Value) -> HeldRecord {
    let objects = f.account.objects().clone();
    kinds_v2_sign_kind(f, &objects, member, "task", payload)
}

fn kinds_v2_sign_kind(
    f: &mut Fixture,
    objects: &Objects,
    member: &str,
    kind: &str,
    payload: Value,
) -> HeldRecord {
    let now = f.account.now_ms();
    let auth = RecordAuthority::from_objects(objects, now).unwrap();
    let request = auth.epoch_seal_request("work", 1, member).unwrap();
    let dh = f.host.ids[member].agree(&request.enc).unwrap();
    let mut keys = EpochKeys::new();
    keys.insert(auth.open_epoch("work", 1, member, &dh).unwrap())
        .unwrap();
    let prepared = prepare_operation(
        objects,
        f.account.records(),
        &keys,
        now,
        &OperationSpec {
            namespace: "work",
            author: member,
            level: Level::Write,
            kind,
            payload,
            clock: None,
        },
        f.host.fresh(),
    )
    .unwrap();
    let signature = f.host.sign(&[prepared.step().clone()]).remove(0);
    let record = prepared.finish(signature).unwrap();
    HeldRecord {
        path: record.path,
        bytes: record.envelope,
    }
}

fn kinds_v2_merge(f: &mut Fixture, record: HeldRecord) {
    f.account
        .merge(
            Incoming {
                records: vec![record],
                ..Default::default()
            },
            f.account.now_ms(),
        )
        .unwrap();
}

#[test]
fn kinds_v2_rules_refuse_and_fold_in_order() {
    before_v1();
    let vector = kinds_v2_vector("rules");
    let mut f = create(&["notes"]);
    kinds_v2_declare(&mut f, vec![]);
    let member = f.host.identity(30);
    admit(
        &mut f,
        &member,
        "Writer",
        "device",
        ns_terms("work", "write"),
        ns_terms("work", "write"),
    );
    for item in vector["operations"].as_array().unwrap() {
        let payload = item["payload"].clone();
        let mut session = member_session(&f, &member);
        let action = session.begin_write(
            "work",
            "task",
            payload.clone(),
            Level::Write,
            f.host.fresh(),
        );
        let record = match item["refusal"].as_str() {
            Some(rule) => {
                assert!(
                    matches!(action, Err(Failure::Rule(ref detail)) if detail.contains(rule)),
                    "{action:?}"
                );
                kinds_v2_sign_anyway(&mut f, &member, payload)
            }
            None => run(&mut session, &f.host, action.unwrap().unwrap())
                .records
                .remove(0),
        };
        kinds_v2_merge(&mut f, record);
    }
    let expected = kinds_v2_read(&f.account);
    assert_eq!(expected["invalid"], vector["invalid"]);
    assert_eq!(expected["records"]["task"][0]["value"], vector["expected"]);
    let mut reversed = f.account.records().to_vec();
    reversed.reverse();
    let mut reader = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Member(member.clone()),
        f.account.now_ms(),
        &data_modules::registry(),
    )
    .unwrap();
    let secrets = f.host.answer_epochs(&member, reader.begin_unlock_epochs());
    reader.finish_unlock_epochs(secrets).unwrap();
    for record in reversed {
        reader
            .merge(
                Incoming {
                    records: vec![record],
                    ..Default::default()
                },
                f.account.now_ms(),
            )
            .unwrap();
    }
    assert_eq!(kinds_v2_read(&reader), expected);
}

/// An app from before 1.0 refuses the whole entry and stops there, so the writer never makes it.
#[test]
fn kinds_older_apps_cannot_read_are_not_written_before_1_0() {
    for old in [false, true] {
        if old {
            before_v1();
        }
        let mut f = create(&["notes"]);
        let kind = |version: u64, extra: Value| {
            let mut kind = json!({"name": "request", "version": version, "merge": "fields", "required": [],
                "maxBytes": 400, "fields": {"text": {"type": "string"}, "basis": {"type": "id"}}});
            kind.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            kind
        };
        let declare = |kind: Value| NamespaceDeclaration { namespace: "work".into(), kinds: vec![kind], members: vec![] };
        let rules = [
            json!({"basis": "basis"}),
            json!({"basis": "basis", "basisFree": ["text"]}),
            json!({"once": ["text"]}),
            json!({"writers": {"text": ["maker"]}}),
        ];
        for rules in &rules {
            let made = f.account.begin_add_namespaces(
                &[declare(kind(2, json!({"rules": rules})))], &[f.d.clone()], f.host.fresh());
            match made {
                Err(e) => assert!(old && e.to_string().contains("before 1.0"), "{rules}: {e}"),
                Ok(_) => assert!(!old, "{rules}"),
            }
        }
        let plain = kind(2, json!({"rules": {"transitions": {"text": {"": ["a"]}}}}));
        let action = f.account.begin_add_namespaces(&[declare(plain)], &[f.d.clone()], f.host.fresh()).unwrap();
        run(&mut f.account, &f.host, action);
        let mut wider = kind(3, json!({"rules": {"transitions": {"text": {"": ["a"]}}, "once": ["first"]}}));
        wider["fields"]["first"] = json!({"type": "string"});
        let update = f.account.begin_update_kind("work", wider, &[f.d.clone()]);
        assert_eq!(update.as_ref().is_err_and(|e| e.to_string().contains("before 1.0")), old);
        assert_eq!(update.is_ok(), !old);
        let ann = f.host.identity(40);
        admit(&mut f, &ann, "Ann", "device", ns_terms("work", "write"), ns_terms("work", "write"));
        let session = member_session(&f, &ann);
        let clear = session.begin_write(
            "work", "request", json!({"id": "r", "basis": null}), Level::Write, f.host.fresh());
        match clear {
            Err(e) => assert!(old && e.to_string().contains("only in a 1.0 library"), "{e}"),
            Ok(made) => assert!(!old && made.is_ok(), "{:?}", made.err()),
        }
        // A record another library brings is held to the same.
        for (text, refused) in [(json!("a"), false), (Value::Null, old)] {
            let batch = json!({"key": "k", "children": [{"key": "c", "kind": "request", "payload": {"id": "r", "text": text}}]});
            let made = session.begin_write(
                "work", colophon_core::imports::BATCH_KIND, batch, Level::Write, f.host.fresh());
            assert_eq!(made.is_err_and(|e| e.to_string().contains("only in a 1.0 library")), refused);
        }
    }
}

#[test]
fn one_of_two_agents_gets_a_request_in_any_arrival_order() {
    let mut f = create(&["notes"]);
    let request = json!({"name": "request", "version": 2, "merge": "fields", "required": ["text"], "maxBytes": 400,
        "fields": {"text": {"type": "string"}, "state": {"type": "string"}, "basis": {"type": "id"}},
        "rules": {"basis": "basis", "transitions": {"state": {"": ["waiting"], "waiting": ["working"]}}}});
    let declaration = NamespaceDeclaration { namespace: "work".into(), kinds: vec![request], members: vec![] };
    let action = f.account.begin_add_namespaces(&[declaration], &[f.d.clone()], f.host.fresh()).unwrap();
    run(&mut f.account, &f.host, action);
    let agents: Vec<String> = [30, 31].map(|seed| f.host.identity(seed)).to_vec();
    for agent in &agents {
        admit(&mut f, agent, "Agent", "agent", ns_terms("work", "write"), ns_terms("work", "write"));
    }
    let sign = |f: &mut Fixture, member: &str, payload| {
        let objects = f.account.objects().clone();
        kinds_v2_sign_kind(f, &objects, member, "request", payload)
    };
    let rows = |a: &Account| match a.query("work", "invalidOperations", json!({})).unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    };
    let asked = sign(&mut f, &agents[0], json!({"id": "r", "text": "Buy milk", "state": "waiting"}));
    kinds_v2_merge(&mut f, asked);
    let basis = kinds_v2_read(&f.account)["records"]["request"][0]["updated"]["operation"].clone();
    // A write with the kind's shape that breaks a rule is refused by the rule's name, and one without it is malformed.
    let write = |f: &mut Fixture, payload| {
        member_session(f, &agents[1]).begin_write("work", "request", payload, Level::Write, f.host.fresh()).map(|_| ())
    };
    assert_eq!(write(&mut f, json!({"id": "r", "state": "done", "basis": basis})),
        Err(Failure::Rule("kind request: transitions: state".into())));
    assert_eq!(write(&mut f, json!({"id": "r", "state": 1, "basis": basis})).unwrap_err().code(), "malformed");
    // Both saw it waiting. Neither has seen the other.
    let taken: Vec<HeldRecord> = agents
        .iter()
        .map(|agent| sign(&mut f, agent, json!({"id": "r", "state": "working", "basis": basis})))
        .collect();
    // Before signing, an app that has seen the first is told.
    kinds_v2_merge(&mut f, taken[0].clone());
    let late = member_session(&f, &agents[1]).begin_write("work", "request",
        json!({"id": "r", "state": "working", "basis": basis}), Level::Write, f.host.fresh());
    assert!(matches!(late, Err(Failure::Refused(Reason::Outdated))), "{late:?}");
    kinds_v2_merge(&mut f, taken[1].clone());

    let (read, refused) = (kinds_v2_read(&f.account), rows(&f.account));
    assert_eq!(read["invalid"], 1);
    assert_eq!(refused.as_array().unwrap().len(), 1);
    assert_eq!(refused[0]["reason"], json!({"code": "outdated", "detail": "basis: basis"}));
    let winner = &read["records"]["request"][0]["updated"]["author"];
    assert_ne!(winner, &refused[0]["author"]);
    let records = f.account.records().to_vec();
    assert_eq!(records.len(), 3);
    for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
        let mut reader = Account::open_with_modules(f.account.objects().clone(), vec![], None,
            Identity::Member(agents[0].clone()), f.account.now_ms(), &data_modules::registry()).unwrap();
        let secrets = f.host.answer_epochs(&agents[0], reader.begin_unlock_epochs());
        reader.finish_unlock_epochs(secrets).unwrap();
        for i in order {
            let incoming = Incoming { records: vec![records[i].clone()], ..Default::default() };
            reader.merge(incoming, f.account.now_ms()).unwrap();
            // It can win only until the earlier one arrives.
            kinds_v2_read(&reader);
        }
        assert_eq!((kinds_v2_read(&reader), rows(&reader)), (read.clone(), refused.clone()), "{order:?}");
    }
}

#[test]
fn kinds_v2_update_uses_the_cited_document() {
    before_v1();
    let vector = kinds_v2_vector("kind-update");
    let mut f = create(&["notes"]);
    let mut prefix = f.account.objects().clone();
    let entry = kinds_v2_declare(&mut f, vec![]);
    let mut old_wire = body_of(&entry.entries[0].1);
    old_wire["kind"] = json!("namespace.add");
    let body = canonical(&old_wire).unwrap();
    let signature = f.host.ids[&f.d].sign(&body);
    prefix
        .entries
        .push(canonical(&json!({"body": b64(&body), "signature": b64(&signature)})).unwrap());
    assert_eq!(
        verify_history(&prefix, &Persisted::default(), T0).code(),
        vector["legacyFormat"]
    );

    let member = f.host.identity(30);
    admit(
        &mut f,
        &member,
        "Writer",
        "device",
        ns_terms("work", "write"),
        ns_terms("work", "write"),
    );
    let initial = kinds_v2_sign_anyway(&mut f, &member, json!({"id":"x","status":"open"}));
    kinds_v2_merge(&mut f, initial);
    let before = kinds_v2_sign_anyway(&mut f, &member, vector["oldPayload"].clone());

    let patch = &vector["patch"];
    let mut next = kinds_v2_vector("rules")["document"].clone();
    next["version"] = patch["version"].clone();
    next["maxBytes"] = patch["maxBytes"].clone();
    next["fields"]["summary"]["max"] = patch["summaryMax"].clone();
    next["fields"][patch["optional"].as_str().unwrap()] = json!({"type":"integer"});
    next["rules"]["transitions"]["status"]["open"] = patch["openNext"].clone();
    next["rules"]["writers"]["priority"] = patch["writers"].clone();
    for invalid in vector["malformed"].as_array().unwrap() {
        let mut bad = next.clone();
        match invalid.as_str().unwrap() {
            "narrowerMax" => bad["fields"]["summary"]["max"] = json!(20),
            "narrowerTransition" => {
                bad["rules"]["transitions"]["status"]["open"] = json!(["doing"])
            }
            "removedField" => {
                bad["fields"].as_object_mut().unwrap().remove("priority");
            }
            "newRequired" => bad["required"] = json!(["estimate", "status"]),
            "changedMerge" => bad["merge"] = json!("replace"),
            other => panic!("unknown input {other}"),
        }
        assert!(matches!(
            f.account.begin_update_kind("work", bad, &[f.d.clone()]),
            Err(Failure::Malformed(_))
        ));
    }
    let home_id = appoint_home(&mut f);
    let home =
        colophon_core::v05::history::home::HomeState::new(home_id, f.account.objects(), vec![], T0)
            .unwrap();
    let update = f
        .account
        .begin_update_kind("work", next.clone(), &[f.d.clone()])
        .unwrap();
    let signed = run(&mut f.account, &f.host, update);
    let home_result = colophon_core::v05::history::home::admit(
        &home,
        &signed.entries[0].1,
        &colophon_core::v05::write::format_date(T0),
    );
    assert!(home_result.result.is_ok(), "{:?}", home_result.result);
    kinds_v2_merge(&mut f, before);
    let mut session = member_session(&f, &member);
    let write = session
        .begin_write(
            "work",
            "task",
            vector["newPayload"].clone(),
            Level::Write,
            f.host.fresh(),
        )
        .unwrap()
        .unwrap();
    let new = run(&mut session, &f.host, write).records.remove(0);
    kinds_v2_merge(&mut f, new);
    let read = kinds_v2_read(&f.account);
    assert_eq!(read["invalid"], vector["invalid"]);
    assert_eq!(
        read["records"]["task"][0]["value"],
        json!({"status":"doing","priority":2,"estimate":1})
    );
    assert_eq!(f.account.declared_namespaces()[1]["kinds"][0], next);
}

#[test]
fn kind_update_adds_a_kind_the_namespace_does_not_declare_yet() {
    before_v1();
    let mut f = create(&["notes"]);
    kinds_v2_declare(&mut f, vec![]);
    let member = f.host.identity(31);
    admit(
        &mut f,
        &member,
        "Writer",
        "device",
        ns_terms("work", "write"),
        ns_terms("work", "write"),
    );
    let result = json!({"name": "result", "version": 1, "merge": "fields", "maxBytes": 200,
                        "required": ["outcome"], "fields": {"outcome": {"type": "string"}}});
    let payload = json!({"id": "r1", "outcome": "pass"});
    // Before it is added, the kind is unknown to a writer.
    let session = member_session(&f, &member);
    assert!(session
        .begin_write(
            "work",
            "result",
            payload.clone(),
            Level::Write,
            f.host.fresh()
        )
        .is_err());
    let home_id = appoint_home(&mut f);
    let home =
        colophon_core::v05::history::home::HomeState::new(home_id, f.account.objects(), vec![], T0)
            .unwrap();
    let update = f
        .account
        .begin_update_kind("work", result.clone(), &[f.d.clone()])
        .unwrap();
    let signed = run(&mut f.account, &f.host, update);
    // A home takes it too.
    let admitted = colophon_core::v05::history::home::admit(
        &home,
        &signed.entries[0].1,
        &colophon_core::v05::write::format_date(T0),
    );
    assert!(admitted.result.is_ok(), "{:?}", admitted.result);
    let kinds = f.account.declared_namespaces()[1]["kinds"].clone();
    assert_eq!(kinds.as_array().unwrap().len(), 2, "{kinds}");
    assert_eq!(kinds[0], result, "sorted by name");
    // Adding it again at the same version is not a widening.
    assert!(matches!(
        f.account
            .begin_update_kind("work", result.clone(), &[f.d.clone()]),
        Err(Failure::Malformed(_))
    ));
    let mut session = member_session(&f, &member);
    let write = session
        .begin_write("work", "result", payload, Level::Write, f.host.fresh())
        .unwrap()
        .unwrap();
    let record = run(&mut session, &f.host, write).records.remove(0);
    kinds_v2_merge(&mut f, record);
    let read = kinds_v2_read(&f.account);
    assert_eq!(read["invalid"], 0, "{read}");
    assert_eq!(
        read["records"]["result"][0]["value"],
        json!({"outcome": "pass"}),
        "{read}"
    );
}

#[test]
fn a_kind_in_a_later_language_holds_only_its_own_records() {
    before_v1();
    let mut f = create(&["notes"]);
    kinds_v2_declare(&mut f, vec![]);
    let member = f.host.identity(32);
    let terms = ns_terms("work", "write");
    admit(&mut f, &member, "Writer", "device", terms.clone(), terms);
    let home_id = appoint_home(&mut f);
    let home =
        colophon_core::v05::history::home::HomeState::new(home_id, f.account.objects(), vec![], T0)
            .unwrap();
    let later = json!({"name": "tally", "version": 1, "language": 2, "merge": "counter"});
    // This version writes no such document, and a home that can't judge it doesn't record it.
    assert!(matches!(
        f.account.begin_update_kind("work", later.clone(), &[f.d.clone()]),
        Err(Failure::Malformed(_))
    ));
    let plain = json!({"name": "tally", "version": 1, "merge": "append", "maxBytes": 200,
                       "required": ["n"], "fields": {"n": {"type": "integer"}}});
    let update = f.account.begin_update_kind("work", plain, &[f.d.clone()]).unwrap();
    let mut body: Value = serde_json::from_slice(update.steps()[0].body()).unwrap();
    let sign = |f: &Fixture, body: &Value| {
        let bytes = canonical(body).unwrap();
        let signature = f.host.ids[&f.d].sign(&bytes);
        canonical(&json!({"body": b64(&bytes), "signature": b64(&signature)})).unwrap()
    };
    // A later version, which can read the kind, writes a record of it.
    let mut readable = f.account.objects().clone();
    readable.entries.push(sign(&f, &body));
    let tally = kinds_v2_sign_kind(&mut f, &readable, &member, "tally", json!({"n": 1}));
    body["document"] = later;
    let entry = sign(&f, &body);
    let refused = colophon_core::v05::history::home::admit(
        &home,
        &entry,
        &colophon_core::v05::write::format_date(T0),
    );
    assert!(
        matches!(
            refused.result,
            Err(colophon_core::v05::history::home::Refusal::UnreadableEntry { .. })
        ),
        "{:?}",
        refused.result
    );
    // A reader takes the entry and passes over that kind alone.
    let now = f.account.now_ms();
    f.account
        .merge(
            Incoming {
                objects: Objects { entries: vec![entry], ..Default::default() },
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(f.account.declared_namespaces()[1]["kinds"][0]["name"], "tally");
    kinds_v2_merge(&mut f, tally);
    let task = kinds_v2_sign_anyway(&mut f, &member, json!({"id": "x", "status": "open"}));
    kinds_v2_merge(&mut f, task);
    let view = match f.account.view("work").unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    };
    let held: Vec<_> = view.held.iter().map(|r| r.reason.as_str()).collect();
    assert_eq!((held, view.refused.len()), (vec!["newerFormat"], 0));
    let read = kinds_v2_read(&f.account);
    assert_eq!(read["records"]["task"][0]["id"], "x", "{read}");
    assert_eq!(read["invalid"], 0, "{read}");
    let session = member_session(&f, &member);
    assert!(session
        .begin_write("work", "tally", json!({"n": 1}), Level::Write, f.host.fresh())
        .is_err());
}

#[test]
fn kinds_v2_namespace_seals_are_atomic_grants() {
    before_v1();
    use colophon_core::v05::write::records::NamespaceGrant;
    let vector = kinds_v2_vector("namespace-add");
    let mut f = create(&["notes"]);
    let mut grants = Vec::new();
    for recipient in vector["recipients"].as_array().unwrap() {
        let member = f
            .host
            .identity(recipient["seedByte"].as_u64().unwrap() as u8);
        admit(
            &mut f,
            &member,
            "Existing",
            "device",
            agent_terms("write"),
            agent_terms("write"),
        );
        grants.push(NamespaceGrant {
            member,
            access: recipient["access"].as_str().unwrap().into(),
        });
    }
    let excluded = f
        .host
        .identity(vector["excludedSeedByte"].as_u64().unwrap() as u8);
    admit(
        &mut f,
        &excluded,
        "Excluded",
        "device",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut prefix = f.account.objects().clone();
    let entry = kinds_v2_declare(&mut f, grants.clone());
    let body = body_of(&entry.entries[0].1);
    assert_eq!(body["kind"], vector["wireKind"]);
    assert_eq!(body["epochs"][0]["epoch"], vector["epoch"]);
    assert_eq!(body["epochs"][0]["seals"].as_object().unwrap().len(), 3);
    let auth = RecordAuthority::from_objects(f.account.objects(), T0).unwrap();
    for grant in &grants {
        assert!(auth.epoch_seal_request("work", 1, &grant.member).is_some());
        let session = member_session(&f, &grant.member);
        let write = session
            .begin_write(
                "work",
                "task",
                json!({"id":"x","status":"open"}),
                Level::Write,
                f.host.fresh(),
            )
            .unwrap();
        assert_eq!(write.is_ok(), grant.access == "write");
    }
    assert!(auth.epoch_seal_request("work", 1, &excluded).is_none());
    let ungranted = member_session(&f, &excluded);
    let denial = ungranted
        .begin_write(
            "work",
            "task",
            json!({"id":"x","status":"open"}),
            Level::Write,
            f.host.fresh(),
        )
        .unwrap()
        .unwrap_err();
    assert_eq!(denial.reason, vector["missingGrant"]);
    let mut bad = body;
    bad["epochs"][0]["seals"]
        .as_object_mut()
        .unwrap()
        .remove(&grants[0].member);
    let body = canonical(&bad).unwrap();
    prefix.entries.push(
        canonical(&json!({"body": b64(&body), "signature": b64(&f.host.ids[&f.d].sign(&body))}))
            .unwrap(),
    );
    assert_eq!(
        verify_history(&prefix, &Persisted::default(), T0).code(),
        vector["sealMismatch"]
    );
}

#[test]
fn kinds_v2_member_link_checks_the_persons_home_and_destination() {
    before_v1();
    use colophon_core::v05::member_link::verify_at_home;
    let vector = kinds_v2_vector("member-link");
    let mut project = create(&["notes"]);
    let member = project
        .host
        .identity(vector["seedByte"].as_u64().unwrap() as u8);
    admit(
        &mut project,
        &member,
        "Writer",
        "device",
        agent_terms("write"),
        agent_terms("write"),
    );
    let mut person = create_v(&["notes"], vector["personVariant"].as_u64().unwrap() as u8);
    let home = appoint_home(&mut person);
    let endpoint = vector["home"].as_str().unwrap();
    let proof = person
        .account
        .begin_member_link_proof(project.account.id().as_str(), &member, endpoint)
        .unwrap();
    let proof: Value = serde_json::from_slice(
        &run(&mut person.account, &person.host, proof)
            .artifact
            .unwrap(),
    )
    .unwrap();
    let now = person.account.now_ms();
    let head = head_of(&person.account, &person.host, &home, now);
    let entries = person.account.objects().entries.clone();
    let checked = verify_at_home(&proof, &head, entries.clone(), now).unwrap();
    assert_eq!(&checked.person, person.account.id());
    assert_eq!(checked.member, member);
    let store = project
        .account
        .begin_link_member(proof.clone(), &[project.d.clone()])
        .unwrap();
    run(&mut project.account, &project.host, store);
    assert_eq!(project.account.status().code, vector["valid"]);
    assert_eq!(project.account.member_link_proof(&member), Some(&proof));

    let foreign = create_v(&["notes"], 2);
    assert_eq!(
        foreign
            .account
            .begin_link_member(proof.clone(), &[foreign.d])
            .unwrap_err()
            .code(),
        vector["wrongProject"]
    );
    assert_eq!(
        verify_at_home(
            &proof,
            &head,
            project.account.objects().entries.clone(),
            now
        )
        .unwrap_err()
        .code(),
        vector["foreignHistory"]
    );
    let mut bad = proof.clone();
    bad["signature"] = json!(b64(&[0; 64]));
    assert_eq!(
        verify_at_home(&bad, &head, entries.clone(), now)
            .unwrap_err()
            .code(),
        vector["wrongSignature"]
    );
    assert_eq!(
        verify_at_home(&proof, &head, entries, now + 2 * 24 * HOUR)
            .unwrap_err()
            .code(),
        vector["staleHead"]
    );
}

#[test]
fn kinds_v2_foreign_member_link_grants_no_writer_authority() {
    before_v1();
    let mut project = create(&["notes"]);
    kinds_v2_declare(&mut project, vec![]);
    let member = project.host.identity(30);
    admit(
        &mut project,
        &member,
        "Writer",
        "device",
        ns_terms("work", "write"),
        ns_terms("work", "write"),
    );
    let mut person = create_v(&["notes"], 1);
    let home = appoint_home(&mut person);
    let sign = person
        .account
        .begin_member_link_proof(
            project.account.id().as_str(),
            &member,
            "https://home.example",
        )
        .unwrap();
    let proof = run(&mut person.account, &person.host, sign)
        .artifact
        .unwrap();
    let proof: Value = serde_json::from_slice(&proof).unwrap();
    let now = person.account.now_ms();
    let head = head_of(&person.account, &person.host, &home, now);
    colophon_core::v05::member_link::verify_at_home(
        &proof,
        &head,
        person.account.objects().entries.clone(),
        now,
    )
    .unwrap();
    let link = project
        .account
        .begin_link_member(proof, &[project.d.clone()])
        .unwrap();
    run(&mut project.account, &project.host, link);

    let writer = member_session(&project, &member);
    let payload = json!({"id":"x","status":"open","priority":7});
    let refused = writer.begin_write("work", "task", payload, Level::Write, project.host.fresh());
    assert!(
        matches!(refused, Err(Failure::Rule(detail)) if detail.starts_with("kind task: writers: priority.") && detail.contains("person's own library"))
    );
}

#[test]
fn kinds_v2_controllers_writer_uses_a_local_controller_attestation() {
    before_v1();
    let mut project = create(&["notes"]);
    kinds_v2_declare(&mut project, vec![]);
    let member = project.host.identity(30);
    admit(
        &mut project,
        &member,
        "Owner device",
        "device",
        ns_terms("work", "write"),
        ns_terms("work", "write"),
    );
    let payload = json!({"id":"x","status":"open","priority":7});
    let denied = member_session(&project, &member).begin_write(
        "work",
        "task",
        payload.clone(),
        Level::Write,
        project.host.fresh(),
    );
    assert!(matches!(denied, Err(Failure::Rule(detail)) if detail.contains("writers")));
    let sign = project
        .account
        .begin_member_link_proof(
            project.account.id().as_str(),
            &member,
            "https://home.example",
        )
        .unwrap();
    let proof = run(&mut project.account, &project.host, sign)
        .artifact
        .unwrap();
    let store = project
        .account
        .begin_link_member(
            serde_json::from_slice(&proof).unwrap(),
            &[project.d.clone()],
        )
        .unwrap();
    run(&mut project.account, &project.host, store);
    let mut writer = member_session(&project, &member);
    let action = writer
        .begin_write("work", "task", payload, Level::Write, project.host.fresh())
        .unwrap()
        .unwrap();
    let record = run(&mut writer, &project.host, action).records.remove(0);
    kinds_v2_merge(&mut project, record);
    assert_eq!(
        kinds_v2_read(&project.account)["records"]["task"][0]["value"]["priority"],
        7
    );
}

/// An app that may write `library` sets no other app's link and no default. What it suggests counts
/// once one of the owner's own devices accepts it, though the app, not the owner, wrote it.
#[test]
fn what_opens_a_library_is_the_owners_to_say() {
    before_v1();
    let mut f = create(&["notes"]);
    let library = colophon_core::catalog::namespace("library").unwrap().declaration();
    let action = f.account.begin_add_namespaces(&[library], &[f.d.clone()], f.host.fresh()).unwrap();
    run(&mut f.account, &f.host, action);
    let (app, phone, other) = (f.host.identity(30), f.host.identity(31), f.host.identity(32));
    for (member, label) in [(&app, "App"), (&phone, "Phone"), (&other, "Other")] {
        admit(&mut f, member, label, "device", ns_terms("library", "write"), ns_terms("library", "write"));
    }
    let registration = json!({"id": "app", "name": "App", "publisher": "P", "link": "app://{id}"});
    let choice = json!({"id": "notes", "app": "app"});
    let mut records = Vec::new();
    let mut writer = member_session(&f, &app);
    for (kind, payload) in [("app", &registration), ("default", &choice)] {
        let own = writer.begin_write("library", kind, payload.clone(), Level::Write, f.host.fresh());
        assert!(matches!(own, Err(Failure::Rule(ref why)) if why.contains("writers")), "{own:?}");
        let ask = writer.begin_propose("library", kind, payload.clone(), f.host.fresh()).unwrap().unwrap();
        records.extend(run(&mut writer, &f.host, ask).records);
    }
    let arrive = |account: &mut Account, records: &[HeldRecord]| {
        let now = account.now_ms();
        account.merge(Incoming { records: records.to_vec(), ..Default::default() }, now).unwrap();
    };
    let shown = |account: &Account| match account.query("library", "read", json!({})).unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        other => panic!("{other:?}"),
    };

    // The phone is not yet the owner's by the library's word, and neither is the app.
    let asked: Vec<String> = writer.proposals("library").into_iter().map(|p| p.id).collect();
    for member in [&app, &phone] {
        let mut asker = member_session(&f, member);
        arrive(&mut asker, &records);
        let refused = asker.begin_resolution("library", true, &asked, f.host.fresh());
        assert!(matches!(refused, Err(Failure::Rule(ref why)) if why.contains("writers")), "{refused:?}");
    }

    let proof = f.account.begin_member_link_proof(f.account.id().as_str(), &phone, "https://home.example").unwrap();
    let proof = run(&mut f.account, &f.host, proof).artifact.unwrap();
    let link = f.account.begin_link_member(serde_json::from_slice(&proof).unwrap(), &[f.d.clone()]).unwrap();
    run(&mut f.account, &f.host, link);
    let mut owners = member_session(&f, &phone);
    arrive(&mut owners, &records);
    let yes = owners.begin_resolution("library", true, &asked, f.host.fresh()).unwrap();
    records.extend(run(&mut owners, &f.host, yes).records);
    let read = shown(&owners);
    assert_eq!(read["invalid"], 0);
    assert_eq!(read["records"]["default"][0]["value"], json!({"app": "app"}));
    assert_eq!(read["records"]["app"][0]["value"]["link"], "app://{id}");
    assert_eq!(read["records"]["app"][0]["updated"]["author"], json!(app));

    // Only its proposer may take a suggestion back, and nobody else says no for the owner.
    let mut early = member_session(&f, &other);
    arrive(&mut early, &records[..2]);
    let no = early.begin_resolution("library", false, &asked, f.host.fresh());
    assert!(matches!(no, Err(Failure::Rule(ref why)) if why.contains("writers")), "{no:?}");
    let mut early = member_session(&f, &app);
    arrive(&mut early, &records[..2]);
    let mine = early.begin_resolution("library", false, &asked, f.host.fresh()).unwrap();
    let mine = run(&mut early, &f.host, mine).records;
    assert!(early.proposals("library").iter().all(|p| p.state != "pending"));
    // A device linked to a person's own library keeps that link, whichever key asks, and is told why it can't
    // write what the owner does. A new link to this library is the way out.
    let approver = add_second_device(&mut f, &["approve"]);
    assert_eq!(f.account.owners_mark(&other, &f.d, "library"), "needed");
    for key in [&approver, &app] {
        assert_eq!(f.account.owners_mark(&other, key, "library"), "notOwner", "a link it signs would not count");
    }
    let mut person = create_v(&["notes"], 2);
    let proof = person.account.begin_member_link_proof(f.account.id().as_str(), &other, "https://home.example").unwrap();
    let proof = run(&mut person.account, &person.host, proof).artifact.unwrap();
    let link = f.account.begin_link_member(serde_json::from_slice(&proof).unwrap(), &[f.d.clone()]).unwrap();
    run(&mut f.account, &f.host, link);
    for key in [&f.d, &approver, &app] {
        assert_eq!(f.account.owners_mark(&other, key, "library"), "elsewhere");
    }
    let mut linked = member_session(&f, &other);
    arrive(&mut linked, &records[..2]);
    let own = linked.begin_write("library", "app", registration.clone(), Level::Write, f.host.fresh());
    let no = linked.begin_resolution("library", false, &asked, f.host.fresh());
    for refused in [own.map(|_| ()), no.map(|_| ())] {
        assert!(matches!(refused, Err(Failure::Rule(ref why)) if why.contains("linked to a person's own library")), "{refused:?}");
    }
    let proof = f.account.begin_member_link_proof(f.account.id().as_str(), &other, "https://home.example").unwrap();
    let proof = run(&mut f.account, &f.host, proof).artifact.unwrap();
    let link = f.account.begin_link_member(serde_json::from_slice(&proof).unwrap(), &[f.d.clone()]).unwrap();
    run(&mut f.account, &f.host, link);
    assert_eq!(f.account.owners_mark(&other, &app, "library"), "marked");
    // Whatever clock it wrote, it does not undo the owner's yes.
    for order in [[&mine, &records], [&records, &mine]] {
        let mut reader = member_session(&f, &app);
        order.iter().for_each(|some| arrive(&mut reader, some));
        assert_eq!(shown(&reader), read);
    }

    // Every reader says the same, however the records arrive.
    for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
        let mut reader = member_session(&f, &app);
        for i in order {
            arrive(&mut reader, &records[i..=i]);
        }
        assert_eq!(shown(&reader), read, "{order:?}");
    }
    // Its own record is still not its to change.
    let mut writer = member_session(&f, &app);
    arrive(&mut writer, &records);
    let moved = json!({"id": "app", "link": "https://elsewhere.example/{id}"});
    let own = writer.begin_write("library", "app", moved, Level::Write, f.host.fresh());
    assert!(matches!(own, Err(Failure::Rule(ref why)) if why.contains("writers: link")), "{own:?}");
}

// ---------------------------------------------------------------------------------------------
// Law acts through the account: evidence first, then the entry.

fn key_signature(host: &Host, key: &UnprovenKey) -> SignatureResult {
    SignatureResult {
        signature: host.ids[&key.id].sign(&key.statement).to_vec(),
        assertion: None,
    }
}

/// The evidence with every new key's own proof, by the host that holds them.
fn prove_keys(host: &Host, mut evidence: LawEvidence) -> LawEvidence {
    for key in evidence.unproven_keys().unwrap() {
        let signature = key_signature(host, &key);
        evidence = evidence.prove_key(&key.id, &signature).unwrap();
    }
    assert!(evidence.unproven_keys().unwrap().is_empty());
    evidence
}

#[test]
fn a_device_hands_over_its_key_and_its_proof_in_one_step() {
    let mut f = create(&["notes"]);
    let new = f.host.identity(61);
    let descriptor = f
        .host
        .raw_controller(&new, "New phone", &["approve", "control"]);
    let library = f.account.id().as_str().to_owned();
    let sign = |library: &str| SignatureResult {
        signature: f.host.ids[&new]
            .sign(&new_key_statement(library, &descriptor).unwrap())
            .to_vec(),
        assertion: None,
    };
    // A signature for another library is no proof, whoever checks it.
    assert!(proven_key(&library, &descriptor, &sign(&"0".repeat(64))).is_err());
    let offered = proven_key(&library, &descriptor, &sign(&library)).unwrap();
    let mut renamed = offered.clone();
    renamed["label"] = json!("Someone else");
    let me = std::slice::from_ref(&f.d);
    let add = |key: &Value| {
        f.account.begin_act(
            "device.add",
            &json!({"key": key, "standing": "owner"}),
            vec![],
            me,
            None,
        )
    };
    assert!(add(&renamed).is_err());
    // Without the proof the change names the key that still owes one and cannot be written.
    let bare = add(&descriptor).unwrap();
    assert_eq!(bare.unproven_keys().unwrap()[0].id, new);
    assert!(f
        .account
        .begin_law(bare.clone(), f.host.vote(&bare))
        .is_err());
    let evidence = add(&offered).unwrap();
    assert!(evidence.unproven_keys().unwrap().is_empty());
    // The new key may sign the change that brings it in, and its signature is checked as any other's.
    let both = [f.d.clone(), new.clone()];
    let args = json!({"key": offered, "standing": "owner"});
    let signed = f.account.begin_act("device.add", &args, vec![], &both, None).unwrap();
    let votes = f.host.vote(&signed);
    for (id, vote) in both.iter().zip(&votes) {
        f.account.check_law_signature(&signed, id, vote).unwrap();
    }
    assert!(f.account.check_law_signature(&signed, &new, &votes[0]).is_err());
    f.account.begin_law(signed, votes).unwrap();
    let action = f
        .account
        .begin_law(evidence.clone(), f.host.vote(&evidence))
        .unwrap();
    run(&mut f.account, &f.host, action);
    assert!(f.account.controllers().iter().any(|c| c.id == new));
}

#[test]
fn a_device_key_adopts_a_law_and_the_account_runs_under_it() {
    let mut f = create(&["notes"]);
    let (me, world) = f.account.law_world();
    let mut law = world.law(&me).unwrap().clone();
    let before = f.account.law_revision();
    law.levels
        .insert("notes.read".into(), colophon_law::Level::Use);

    // A passkey needs a verified assertion. A bare signature cannot stand in for it.
    let passkey = f
        .account
        .begin_law_evidence(LawChange::Amend(law.clone()), vec![], &[f.p.clone()])
        .unwrap();
    let refused = f.account.begin_law(
        passkey,
        vec![SignatureResult {
            signature: vec![0; 64],
            assertion: None,
        }],
    );
    assert!(refused.is_err());

    // A wrong evidence signature is refused.
    let evidence = f
        .account
        .begin_law_evidence(LawChange::Amend(law.clone()), vec![], &[f.d.clone()])
        .unwrap();
    let mut wrong = f.host.vote(&evidence);
    wrong[0].signature = f.host.ids[&f.d].sign(b"something else").to_vec();
    assert!(matches!(
        f.account.begin_law(evidence.clone(), wrong),
        Err(Failure::BadSignature(_))
    ));

    let sigs = f.host.vote(&evidence);
    let action = f.account.begin_law(evidence, sigs).unwrap();
    assert_eq!(action.info().name, "law.amend");
    let done = run(&mut f.account, &f.host, action);
    assert_eq!(done.entries.len(), 1);
    assert_eq!(f.account.law_revision(), before + 1);
    let (_, after) = f.account.law_world();
    assert_eq!(
        after.law(&me).unwrap().levels.get("notes.read"),
        Some(&colophon_law::Level::Use)
    );

    // Evidence made before a change is refused after it.
    let stale = f
        .account
        .begin_law_evidence(LawChange::Amend(law.clone()), vec![], &[f.d.clone()])
        .unwrap();
    let sigs = f.host.vote(&stale);
    let again = f.account.begin_law(stale, sigs).unwrap();
    run(&mut f.account, &f.host, again);
    let old = f
        .account
        .begin_law_evidence(LawChange::Amend(law.clone()), vec![], &[f.d.clone()])
        .unwrap();
    let sigs = f.host.vote(&old);
    let next = f.account.begin_law(old.clone(), f.host.vote(&old)).unwrap();
    run(&mut f.account, &f.host, next);
    assert!(f.account.begin_law(old, sigs).is_err());

    // The passkey knows the old seed through both its own slot and a combined slot.
    let args = json!({"key": f.p});
    let ends = f.account.act_ends_reading("key.remove", &args).unwrap();
    assert_eq!(ends, ["notes"]);
    let signers = std::slice::from_ref(&f.d);
    let evidence = f
        .account
        .begin_act("key.remove", &args, vec![], signers, None)
        .unwrap();
    let proofs = f.host.vote(&evidence);
    let removal = f.account.begin_law(evidence, proofs).unwrap();
    run(&mut f.account, &f.host, removal);
    assert!(!f.account.controllers().iter().any(|c| c.id == f.p));
    assert!(f
        .account
        .slots()
        .unwrap()
        .iter()
        .all(|s| s.controllers.iter().all(|(id, _)| id != &f.p)));
    assert!(f.account.notices(0, &BTreeSet::new(), &[]).vault_retiring);
    assert!(f
        .account
        .begin_rekey(&ends, signers, f.host.fresh())
        .is_err());
    let rotate = f
        .account
        .begin_rotate_vault(&f.d, f.host.fresh(), None, f.host.fresh())
        .unwrap();
    run(&mut f.account, &f.host, rotate);
    let rekey = f
        .account
        .begin_rekey(&ends, signers, f.host.fresh())
        .unwrap();
    run(&mut f.account, &f.host, rekey);
    assert_eq!(f.account.latest_epoch("notes"), 2);
    // The kit alone cannot rotate under this law.
    let last = json!({"key": f.d});
    assert!(f
        .account
        .begin_act("device.remove", &last, vec![], signers, None)
        .is_err());
}

struct CombineFixture {
    left: Fixture,
    kept: Fixture,
    reader: Option<Account>,
    importer: Account,
    interrupt_before_freeze: bool,
    /// Who wrote the source's records, and one that reaches its home after the plan was made.
    writer: String,
    arrives: Option<HeldRecord>,
}

impl CombineHost for CombineFixture {
    type Error = Failure;

    fn inspect<T>(
        &self,
        f: impl FnOnce(&Account, &[&Account], &Account, &Account) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let readers: Vec<_> = self.reader.iter().collect();
        f(
            &self.left.account,
            &readers,
            &self.importer,
            &self.kept.account,
        )
    }

    fn import(
        &mut self,
        batches: Vec<(String, colophon_core::imports::ImportBatch)>,
    ) -> Result<(), Failure> {
        for (namespace, batch) in batches {
            let action = self
                .importer
                .begin_write(
                    &namespace,
                    colophon_core::imports::BATCH_KIND,
                    serde_json::to_value(&batch).unwrap(),
                    Level::Write,
                    self.kept.host.fresh(),
                )?
                .unwrap();
            run(&mut self.importer, &self.kept.host, action);
            assert!(self.importer.has_import(&namespace, &batch)?);
        }
        Ok(())
    }

    fn prove(&mut self, key: &UnprovenKey) -> Result<SignatureResult, Failure> {
        Ok(key_signature(&self.left.host, key))
    }

    fn adopt(&mut self, evidence: LawEvidence) -> Result<(), Failure> {
        let proofs = self.kept.host.vote(&evidence);
        let action = self.kept.account.begin_law(evidence, proofs)?;
        run(&mut self.kept.account, &self.kept.host, action);
        Ok(())
    }

    fn publish_destination(&mut self) -> Result<(), Failure> {
        Ok(())
    }

    fn record_successor(&mut self, action: PendingAction) -> Result<(), Failure> {
        run(&mut self.left.account, &self.left.host, action);
        Ok(())
    }

    fn settle_source(&mut self) -> Result<(), Failure> {
        if let Some(record) = self.arrives.take() {
            let incoming = Incoming { records: vec![record], ..Default::default() };
            self.left.account.merge(incoming, T0)?;
        }
        self.reader = Some(member_session(&self.left, &self.writer));
        Ok(())
    }

    fn freeze(&mut self, evidence: LawEvidence) -> Result<(), Failure> {
        if self.interrupt_before_freeze {
            return Err(Failure::Unavailable("interrupted before freeze".into()));
        }
        let proofs = self.left.host.vote(&evidence);
        let action = self.left.account.begin_law(evidence, proofs)?;
        run(&mut self.left.account, &self.left.host, action);
        Ok(())
    }

    fn publish_source(&mut self) -> Result<(), Failure> {
        Ok(())
    }
}

#[test]
fn combine_records_one_successor_and_resumes_after_interruption() {
    before_v1();
    let mut left = create_v(&["notes"], 0);
    let writer = left.host.identity(41);
    let write_terms = agent_terms("write");
    let writer_request = request_for(
        &left,
        &left.host,
        &writer,
        "Writer",
        "device",
        write_terms.clone(),
        T0,
    );
    admit(
        &mut left,
        &writer,
        "Writer",
        "device",
        write_terms.clone(),
        write_terms,
    );
    let left_home = appoint_home(&mut left);
    let home_prefix = left.account.head().0 as usize;
    let mut home = colophon_core::v05::history::home::HomeState::new(
        left_home.clone(),
        left.account.objects(),
        vec![colophon_core::v05::history::home::ServingInterval {
            from_ms: T0,
            through_ms: None,
        }],
        T0,
    )
    .unwrap();
    let mut reader = member_session(&left, &writer);
    let record = write_note(&mut reader, &mut left.host, "first", "First")
        .records
        .remove(0);
    left.account
        .merge(
            Incoming {
                records: vec![record],
                ..Default::default()
            },
            T0,
        )
        .unwrap();

    let mut kept = create_v(&["notes"], 1);
    let importer_id = kept.host.identity(42);
    let request = request_for(
        &kept,
        &kept.host,
        &importer_id,
        "Importer",
        "device",
        agent_terms("write"),
        T0,
    );
    let pairing = colophon_core::v05::pairing::scanned_request(
        kept.account.id(),
        &request.raw,
        FailureLimiter::new().permit(T0).unwrap(),
    )
    .unwrap();
    let mut grant = agent_terms("write");
    grant["import"] = json!(true);
    let action = kept
        .account
        .begin_grant_transition(
            &Change::grant(&request.raw, grant),
            &[kept.d.clone(), kept.k.clone()],
            TransitionRule::Control,
            pairing,
        )
        .unwrap();
    run(&mut kept.account, &kept.host, action);
    kept.account.record_due().unwrap();
    let action = kept
        .account
        .begin_renew_shares(&importer_id, &[kept.d.clone()], kept.host.fresh())
        .unwrap();
    run(&mut kept.account, &kept.host, action);
    appoint_home(&mut kept);
    let importer = member_session(&kept, &importer_id);

    let mut host = CombineFixture {
        left,
        kept,
        reader: Some(reader),
        importer,
        interrupt_before_freeze: true,
        writer: writer.clone(),
        arrives: None,
    };
    let kept_key = host.kept.d.clone();
    let before = host.left.account.head();
    assert!(host
        .left
        .account
        .close_aside_keys(std::slice::from_ref(&kept_key))
        .reason
        .is_some());
    assert!(Account::close_aside_run(&mut host, &[kept_key]).is_err());
    assert_eq!(host.left.account.head(), before);
    assert!(host.left.account.combined_into().is_none());
    assert!(!host.left.account.is_combined_frozen());
    let reader = host.reader.as_ref().unwrap();
    let refusal = Account::combine_plan(reader, &[], &host.importer, &[]).unwrap_err();
    assert!(matches!(refusal, Failure::BadSignature(_)));
    let refusal = Account::combine_plan(&host.left.account, &[], &host.importer, &[]).unwrap_err();
    assert!(refusal.detail().contains("No source member can read notes"));
    let plan = Account::combine_plan(&host.left.account, &[reader], &host.importer, &[]).unwrap();
    assert_eq!(plan.operations["notes"]["createNotebook"], 1);
    assert!(host.importer.records().is_empty());

    // It writes on without having heard of the close.
    let mut unaware = member_session(&host.left, &writer);
    let refusal = Account::combine_run(&mut host, &["Mac".into()]).unwrap_err();
    assert_eq!(refusal.detail(), "interrupted before freeze");
    assert_eq!(host.importer.records().len(), 1);
    let successor = host.left.account.combined_into().unwrap().clone();
    assert_eq!(&successor.into, host.kept.account.id());
    assert_eq!(successor.address, "https://home.example/");
    assert!(!host.left.account.is_combined_frozen());
    host.reader = Some(member_session(&host.left, &writer));
    let draft = Account::combine_plan(
        &host.left.account,
        &[host.reader.as_ref().unwrap()],
        &host.importer,
        &[],
    )
    .unwrap();
    assert_eq!(draft.already_imported, 1);
    let label = host.kept.account.library_label().unwrap();
    assert_eq!(successor.label.as_deref(), Some(label.as_str()));
    assert_eq!(draft.status, Some(format!("Combined into {label}")));
    assert_eq!(
        draft.open_kept_library,
        Some(format!("{} {}", successor.into, successor.address))
    );
    assert_eq!(draft.combined_into, Some(successor.clone()));

    let record = write_note(&mut unaware, &mut host.left.host, "second", "Second")
        .records
        .remove(0);
    host.left
        .account
        .merge(
            Incoming {
                records: vec![record],
                ..Default::default()
            },
            T0,
        )
        .unwrap();

    // Another device's record reaches the home while the combine runs: it does not close over it.
    host.arrives = Some(write_note(&mut unaware, &mut host.left.host, "third", "Third").records.remove(0));
    host.reader = Some(member_session(&host.left, &writer));
    host.interrupt_before_freeze = false;
    let refusal = Account::combine_run(&mut host, &["Mac".into()]).unwrap_err();
    assert!(refusal.detail().contains("records arrived"), "{refusal:?}");
    assert!(!host.left.account.is_combined_frozen());
    Account::combine_run(&mut host, &["Mac".into()]).unwrap();
    assert_eq!(host.importer.records().len(), 3);
    let heads = (host.left.account.head(), host.kept.account.head());
    Account::combine_run(&mut host, &["Mac".into()]).unwrap();
    assert_eq!(heads, (host.left.account.head(), host.kept.account.head()));
    assert_eq!(host.importer.records().len(), 3);

    let mut objects = host.left.account.objects().clone();
    let now = host.left.account.now_ms();
    let mut fresh = Account::open(
        objects.clone(),
        vec![],
        None,
        Identity::Member(writer.clone()),
        now,
    )
    .unwrap();
    assert!(fresh.is_combined_frozen());
    assert_eq!(fresh.combined_into(), Some(&successor));

    // An existing device can read a closed private history even after the last home head expires.
    use colophon_core::v05::write::calls::{
        finish_history_read, prepare_history_read, HistoryReadSpec,
    };
    use colophon_core::v05::{calls, join, replay::MemoryReplayStore};
    let now_later = now + HOUR;
    let home_clock = colophon_core::v05::write::format_date(now_later);
    let written = &objects.entries[home_prefix..];
    assert_eq!(written.len(), 2, "the successor and the ordinary freeze");
    for entry in written.iter().chain(written) {
        let accepted = colophon_core::v05::history::home::admit(&home, entry, &home_clock);
        accepted.result.unwrap();
        home = accepted.state;
    }
    let account = host.left.account.id();
    let (path, created) = (join::history_page_path(0), colophon_core::v05::write::format_date(now_later));
    let read_at = |audience| {
        prepare_history_read(&HistoryReadSpec {
            account,
            as_of: (1, account.as_str()),
            signing: &host.left.host.ids[&writer].public().signing,
            audience,
            path: &path,
            request_id: [7; 32],
            created: &created,
        })
    };
    for bad in ["https://home.example:443", "https://HOME.example", "https://home.example:", "http://home.example", "https://home.example//"] {
        assert!(read_at(bad).is_err(), "{bad}");
    }
    assert!(read_at("https://home.example:8443").is_ok() && read_at("https://home.example/").is_ok());
    let reading = read_at("https://home.example").unwrap();
    let call = finish_history_read(
        &reading,
        &host.left.host.sign(std::slice::from_ref(reading.step()))[0],
    )
    .unwrap();
    let verdict =
        colophon_core::v05::history::verify_history(&objects, &Persisted::default(), now_later);
    let view = calls::AccountView::from_history_verifier(&verdict, &objects, now_later).unwrap();
    let homes = ["https://home.example".to_owned()];
    let config = calls::CallConfig {
        now_ms: now_later,
        audiences: &homes,
        home_endpoints: &homes,
        call_origins: &Default::default(),
        controller_purposes: &[],
    };
    let path = join::history_page_path(0);
    let empty = digest(b"");
    let request = calls::HomeRequest {
        method: "GET",
        path: &path,
        body_sha256: &empty,
        writes: &[],
    };
    assert!(calls::verify_home_request(
        &call,
        &view,
        &config,
        &mut MemoryReplayStore::new(),
        &request
    )
    .is_ok());
    let request = calls::HomeRequest {
        path: "/changes",
        ..request
    };
    assert!(calls::verify_home_request(
        &call,
        &view,
        &config,
        &mut MemoryReplayStore::new(),
        &request
    )
    .is_err());
    let joined = join::verify_at_head(
        account,
        1,
        account.as_str(),
        &writer,
        &writer_request.raw,
        &homes[0],
        &[],
        objects.entries.clone(),
        now_later,
    )
    .unwrap();
    let join::AtHead::Admitted(files) = joined else {
        panic!("the existing device can restore the terminal history")
    };
    assert_eq!(files.len(), fresh.head().0 as usize);
    assert!(verdict
        .state
        .as_ref()
        .unwrap()
        .current_homes()
        .iter()
        .all(|m| m.request.member_id() != left_home));
    assert_eq!(
        fresh.law_show().unwrap().value["combinedInto"],
        json!(successor)
    );
    assert!(fresh
        .begin_write(
            "notes",
            "createNotebook",
            json!({"id":"third","title":"Third"}),
            Level::Write,
            [1; 32]
        )
        .is_err());
    assert!(fresh
        .begin_law_evidence(
            LawChange::Amend(colophon_law::Law::single(colophon_law::Validator::Anyone)),
            vec![],
            &[host.left.d.clone()]
        )
        .is_err());

    // Test the verifier with a correctly signed entry made after the freeze, independently of the builder.
    use colophon_core::v05::write::{envelope, Header, Kind, Signature};
    let (seq, previous) = fresh.head();
    let late = colophon_core::v05::history::CombinedLibrary {
        address: "https://another.example/".into(),
        ..successor.clone()
    };
    let body = Kind::LibraryCombined(late)
        .body(&Header {
            protocol: colophon_core::v05::write::AUTHORITY_PROTOCOL.into(),
            seq: seq + 1,
            previous: Some(previous),
            recorded: None,
            issued: successor.at.clone(),
            by: host.left.d.clone(),
        })
        .unwrap();
    let signature = Signature {
        signer: host.left.d.clone(),
        signature: host.left.host.ids[&host.left.d].sign(&body).to_vec(),
        assertion: None,
    };
    let late = envelope(&body, Some(&signature), &[], &[]).unwrap();
    objects.entries.push(late.clone());
    let verdict = colophon_core::v05::history::verify_history(&objects, &Persisted::default(), now);
    assert!(matches!(
        verdict.set_aside.get(&digest(&late)),
        Some(Failure::Refused(Reason::NotGranted))
    ));
    fresh
        .merge(
            Incoming {
                objects: Objects {
                    entries: vec![late],
                    ..Default::default()
                },
                ..Default::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(fresh.head().0, seq);
    assert_eq!(fresh.combined_into(), Some(&successor));
}

#[test]
fn releasing_a_test_copy_requires_its_amend_key_and_the_exact_generation() {
    use colophon_core::v05::{calls, replay::MemoryReplayStore};
    let mut copy = create_v(&["notes"], 0);
    let member = copy.host.identity(43);
    admit(
        &mut copy,
        &member,
        "Reader",
        "device",
        terms("read"),
        terms("read"),
    );
    let home = appoint_home(&mut copy);
    let release = HomeCall {
        audience: "https://home.example/".into(),
        method: "POST".into(),
        path: format!("/release?generation={}", "a".repeat(32)),
        body_sha256: digest(b""),
        as_of: None,
    };
    let key = copy.host.ids[&copy.d].public().signing;
    let action = copy
        .account
        .begin_home_call(&key, &release, [1; 32])
        .unwrap();
    let signatures = copy.host.sign(action.steps());
    assert!(
        copy.account.finish(action, signatures).is_err(),
        "ordinary libraries cannot be released"
    );
    let ordinary = colophon_core::v05::history::verify_history(
        copy.account.objects(),
        &Persisted::default(),
        T0,
    );
    assert!(!ordinary.state.unwrap().test_copy_expired(T0 + HOUR));

    let law = copy.account.test_copy_law((T0 + HOUR) as u64).unwrap();
    let evidence = copy
        .account
        .begin_law_evidence(LawChange::Amend(law), vec![], std::slice::from_ref(&copy.d))
        .unwrap();
    let action = copy
        .account
        .begin_law(evidence.clone(), copy.host.vote(&evidence))
        .unwrap();
    run(&mut copy.account, &copy.host, action);
    let mut reader = member_session(&copy, &member);
    let key = copy.host.ids[&member].public().signing;
    let action = reader.begin_home_call(&key, &release, [2; 32]).unwrap();
    let signatures = copy.host.sign(action.steps());
    assert!(
        reader.finish(action, signatures).is_err(),
        "a read grant cannot release a copy"
    );

    let key = copy.host.ids[&copy.d].public().signing;
    let action = copy
        .account
        .begin_home_call(&key, &release, [3; 32])
        .unwrap();
    let call = run(&mut copy.account, &copy.host, action).artifact.unwrap();
    hold_head_at(&mut copy.account, &copy.host, &home, T0);
    let objects = copy.account.objects();
    let verdict = colophon_core::v05::history::verify_history(objects, &Persisted::default(), T0);
    let state = verdict.state.as_ref().unwrap();
    assert!(!state.test_copy_expired(T0 + HOUR - 1));
    assert!(state.test_copy_expired(T0 + HOUR));
    let view = calls::AccountView::from_history_verifier(&verdict, objects, T0).unwrap();
    let config = calls::CallConfig {
        now_ms: T0,
        audiences: std::slice::from_ref(&release.audience),
        home_endpoints: std::slice::from_ref(&release.audience),
        call_origins: &Default::default(),
        controller_purposes: &[],
    };
    let checked = calls::HomeRequest {
        method: &release.method,
        path: &release.path,
        body_sha256: &release.body_sha256,
        writes: &[],
    };
    let mut replay = MemoryReplayStore::new();
    let other_path = format!("/release?generation={}", "b".repeat(32));
    let other = calls::HomeRequest {
        path: &other_path,
        ..checked
    };
    assert!(calls::verify_home_request(&call, &view, &config, &mut replay, &other).is_err());
    assert!(calls::verify_home_request(&call, &view, &config, &mut replay, &checked).is_ok());
    assert!(calls::verify_home_request(&call, &view, &config, &mut replay, &checked).is_err());

    let successor = create_v(&["notes"], 1);
    // The address of the library that keeps the records is checked before a key signs.
    for bad in ["https://other.example:443/library", "https://other.example:0", "https://OTHER.example", "https://other.example/%2e"] {
        let into = successor.account.id().clone();
        let refused = copy.account.begin_library_combined(into, bad.into(), None, std::slice::from_ref(&copy.d));
        assert!(matches!(refused, Err(Failure::Malformed(_))), "{bad}");
    }
    let action = copy
        .account
        .begin_library_combined(
            successor.account.id().clone(),
            "https://other.example:8443/library".into(),
            None,
            std::slice::from_ref(&copy.d),
        )
        .unwrap();
    run(&mut copy.account, &copy.host, action);
    // Its homes take no more records now, so no change may put off the close.
    let (me, world) = copy.account.law_world();
    let mut slow = world.law(&me).unwrap().clone();
    slow.amend_delay = 3_600;
    let slow = copy
        .account
        .begin_law_evidence(LawChange::Amend(slow), vec![], std::slice::from_ref(&copy.d))
        .unwrap();
    let slow = copy.account.begin_law(slow.clone(), copy.host.vote(&slow)).unwrap();
    let signed = copy.host.sign(slow.steps());
    let slow = copy.account.finish(slow, signed);
    assert!(matches!(slow, Err(Failure::Malformed(ref why)) if why.contains("successor")), "{slow:?}");
    let evidence = copy
        .account
        .begin_law_evidence(
            LawChange::Amend(colophon_law::Law::single(colophon_law::Validator::Nobody)),
            vec![],
            std::slice::from_ref(&copy.d),
        )
        .unwrap();
    let action = copy
        .account
        .begin_law(evidence.clone(), copy.host.vote(&evidence))
        .unwrap();
    run(&mut copy.account, &copy.host, action);
    let now = T0 + HOUR;
    copy.account.advance(now).unwrap();
    let action = copy
        .account
        .begin_home_call(&key, &release, [4; 32])
        .unwrap();
    let call = run(&mut copy.account, &copy.host, action).artifact.unwrap();
    let objects = copy.account.objects();
    let verdict = colophon_core::v05::history::verify_history(objects, &Persisted::default(), now);
    let state = verdict.state.as_ref().unwrap();
    assert!(state.is_closed_test_copy());
    assert!(state.test_copy_expired(now));
    let view = calls::AccountView::from_history_verifier(&verdict, objects, now).unwrap();
    let config = calls::CallConfig {
        now_ms: now,
        ..config
    };
    assert!(calls::verify_home_request(&call, &view, &config, &mut replay, &checked).is_ok());
}

#[test]
fn combine_law_is_judged_under_the_kept_librarys_prior_law() {
    let left = create_v(&["notes"], 0);
    let mut kept = create_v(&["notes"], 1);
    let labels = vec!["Mac".to_owned()];
    let revision = kept.account.law_revision();
    let plan =
        Account::combine_plan(&left.account, &[&left.account], &kept.account, &labels).unwrap();
    let draft = colophon_law::file::parse_law(&plan.draft).unwrap();
    assert!(draft.amend.keys().contains(&left.d));
    let descriptor = left
        .host
        .raw_controller(&left.d, "Mac", &["approve", "control"]);
    let evidence = kept
        .account
        .begin_law_evidence(
            LawChange::Amend(draft),
            vec![descriptor],
            std::slice::from_ref(&left.d),
        )
        .unwrap();
    let proofs = left.host.vote(&evidence);
    let action = kept.account.begin_law(evidence, proofs).unwrap();
    let signatures = left.host.sign(action.steps());
    assert!(kept.account.finish(action, signatures).is_err());
    assert_eq!(kept.account.law_revision(), revision);

    let evidence =
        Account::begin_combine_law_evidence(&left.account, &kept.account, &labels, &kept.d)
            .unwrap()
            .unwrap();
    // The key comes in only once it has proved it is held.
    assert!(matches!(
        kept.account
            .begin_law(evidence.clone(), kept.host.vote(&evidence)),
        Err(Failure::BadSignature(_))
    ));
    let evidence = prove_keys(&left.host, evidence);
    let proofs = kept.host.vote(&evidence);
    let action = kept.account.begin_law(evidence, proofs).unwrap();
    run(&mut kept.account, &kept.host, action);
    assert_eq!(kept.account.law_revision(), revision + 1);
    // A resumed run after adoption must not add another copy of the selected validator.
    assert!(
        Account::begin_combine_law_evidence(&left.account, &kept.account, &labels, &kept.d)
            .unwrap()
            .is_none()
    );
}

#[test]
fn combine_frozen_law_denies_new_writes_and_amendments() {
    let mut f = create(&["notes"]);
    let device = f.host.identity(41);
    let terms = agent_terms("write");
    admit(&mut f, &device, "Writer", "device", terms.clone(), terms);
    let frozen = colophon_law::Law::single(colophon_law::Validator::Nobody);
    let evidence = f
        .account
        .begin_law_evidence(LawChange::Amend(frozen), vec![], std::slice::from_ref(&f.d))
        .unwrap();
    let action = f
        .account
        .begin_law(evidence.clone(), f.host.vote(&evidence))
        .unwrap();
    run(&mut f.account, &f.host, action);
    let member = Account::open(
        f.account.objects().clone(),
        f.account.records().to_vec(),
        None,
        Identity::Member(device),
        f.account.now_ms(),
    )
    .unwrap();
    assert!(member.write_denial("notes").is_some());

    let open = colophon_law::Law::single(colophon_law::Validator::Anyone);
    let evidence = f
        .account
        .begin_law_evidence(LawChange::Amend(open), vec![], std::slice::from_ref(&f.d))
        .unwrap();
    let action = f
        .account
        .begin_law(evidence.clone(), f.host.vote(&evidence))
        .unwrap();
    let signatures = f.host.sign(action.steps());
    assert!(f.account.finish(action, signatures).is_err());
}

// ---- what a change of law does to who can read and what is kept ----------------------------------

fn sign_law(f: &mut Fixture, evidence: LawEvidence) -> Finished {
    let evidence = prove_keys(&f.host, evidence);
    let proofs = f.host.vote(&evidence);
    let action = f.account.begin_law(evidence, proofs).unwrap();
    run(&mut f.account, &f.host, action)
}

fn change_law(f: &mut Fixture, change: LawChange) -> Finished {
    let evidence = f
        .account
        .begin_law_evidence(change, vec![], std::slice::from_ref(&f.d))
        .unwrap();
    sign_law(f, evidence)
}

/// Do one named act as the owner, and say whether it has to wait.
fn do_act(f: &mut Fixture, act: &str, args: Value) -> bool {
    let seed = f.host.fresh();
    let evidence = f
        .account
        .begin_act(act, &args, vec![], std::slice::from_ref(&f.d), Some(seed))
        .unwrap();
    let waits = matches!(evidence.change(), LawChange::Propose(_));
    sign_law(f, evidence);
    waits
}

fn law_in_force(f: &Fixture) -> colophon_law::Law {
    let (me, world) = f.account.law_world();
    world.law(&me).unwrap().clone()
}

fn delay_changes(f: &mut Fixture, seconds: u64) {
    let mut law = law_in_force(f);
    law.amend_delay = seconds as _;
    change_law(f, LawChange::Amend(law));
}

fn holds_key(f: &Fixture, namespace: &str, epoch: u64, member: &str) -> bool {
    let auth = RecordAuthority::from_objects(f.account.objects(), f.account.now_ms()).unwrap();
    auth.epoch_seal_request(namespace, epoch, member)
        .is_some_and(|sealed| {
            let dh = f.host.ids[member].agree(&sealed.enc).unwrap();
            auth.open_epoch(namespace, epoch, member, &dh).is_ok()
        })
}

fn notebooks(f: &Fixture) -> String {
    format!(
        "{:?}",
        f.account.query("notes", "notebooks", json!({})).unwrap()
    )
}

/// The member writes one notebook and the owner takes it in.
fn member_writes(f: &mut Fixture, member: &str, id: &str, title: &str) {
    let mut session = member_session(f, member);
    let wrote = write_note(&mut session, &mut f.host, id, title);
    let now = f.account.now_ms();
    f.account
        .merge(
            Incoming {
                objects: Objects::default(),
                records: wrote.records,
            },
            now,
        )
        .unwrap();
}

fn with_writer() -> (Fixture, String) {
    let mut f = create(&["notes"]);
    let writer = f.host.identity(30);
    admit(
        &mut f,
        &writer,
        "Writer",
        "agent",
        agent_terms("write"),
        agent_terms("write"),
    );
    member_writes(&mut f, &writer, "b1", "Plans");
    assert!(notebooks(&f).contains("Plans"));
    (f, writer)
}

#[test]
fn a_member_cannot_make_its_own_end_impossible_by_what_it_writes() {
    let (mut f, writer) = with_writer();
    // Twenty devices of one key, none of which knows of the others.
    let sessions: Vec<Account> = (0..20).map(|_| member_session(&f, &writer)).collect();
    let mut records = Vec::new();
    for (n, mut session) in sessions.into_iter().enumerate() {
        records.extend(write_note(&mut session, &mut f.host, &format!("c{n}"), &format!("Copy{n}!")).records);
    }
    let now = f.account.now_ms();
    f.account.merge(Incoming { objects: Objects::default(), records }, now).unwrap();
    let evidence = f.account.begin_end_member(&writer, &[f.d.clone()]).unwrap();
    assert_eq!(evidence.left_out(), 0);
    sign_law(&mut f, evidence);
    let kept = notebooks(&f);
    assert!(kept.contains("Plans") && (0..20).all(|n| kept.contains(&format!("Copy{n}!"))));
}

/// Headers `author` signs, made from one it wrote: each `(namespace, clock, previous)`.
struct Forger {
    body: Value,
    n: u64,
}

impl Forger {
    fn header(&mut self, f: &Fixture, author: &str, ns: &str, clock: u64, previous: Option<&str>) -> (String, HeldRecord) {
        self.n += 1;
        let id = format!("{:032x}", self.n);
        self.body["namespace"] = json!(ns);
        self.body["id"] = json!(id);
        self.body["clock"] = json!(clock);
        self.body["previous"] = json!(previous);
        let body = canonical(&self.body).unwrap();
        let signature = f.host.ids[author].sign(&body).to_vec();
        let bytes = canonical(&json!({"body": b64(&body), "signature": b64(&signature)})).unwrap();
        let path = format!("ops/{author}/{ns}/{clock:012}-{id}.json");
        (digest(&body), HeldRecord { path, bytes })
    }
}

/// Sixteen chains in each of many namespaces with long names, and more single records than an
/// entry lists: together they fill the entry, whatever the member may write.
#[test]
fn a_member_that_fills_the_entry_with_chains_is_still_ended() {
    let (mut f, writer) = with_writer();
    let home = appoint_home(&mut f);
    delay_changes(&mut f, 3_600);
    let mut session = member_session(&f, &writer);
    let real = write_note(&mut session, &mut f.host, "b9", "Real").records;
    let header = real.iter().find(|r| r.path.starts_with("ops/")).unwrap();
    let mut forger = Forger { body: body_of(&header.bytes), n: 1 << 40 };
    let mut records = Vec::new();
    for space in 0..30 {
        let ns = format!("n{space:02}{}", "x".repeat(100));
        for _ in 0..16 {
            let (first, record) = forger.header(&f, &writer, &ns, 1, None);
            records.push(record);
            records.push(forger.header(&f, &writer, &ns, 2, Some(&first)).1);
        }
    }
    for _ in 0..15_500 {
        records.push(forger.header(&f, &writer, "notes", 9, None).1);
    }
    let now = f.account.now_ms();
    f.account.merge(Incoming { objects: Objects::default(), records }, now).unwrap();
    // By a change of law that takes its grant away, and waits. When it is due it still compares
    // equal to what this device holds.
    let (me, world) = f.account.law_world();
    let mut law = world.law(&me).unwrap().clone();
    law.grants.retain(|g| g.id != writer);
    let me = [f.d.clone()];
    let evidence = f.account.begin_law_evidence(LawChange::Propose(law), vec![], &me).unwrap();
    assert!(evidence.left_out() > 0);
    sign_law(&mut f, evidence);
    let proposal = record_head(&mut f, &home);
    f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
    f.account.begin_law_enact(&proposal).unwrap();

    // And by the act that ends it.
    let evidence = f.account.begin_end_member(&writer, &me).unwrap();
    let entry = &sign_law(&mut f, evidence).entries[0].1;
    let (body, size) = (body_of(entry), canonical(&body_of(entry)).unwrap().len());
    assert!((900_000..=1_048_576).contains(&size), "{size}");
    let row = &body["removed"][0];
    assert_eq!(row["member"], json!(writer));
    assert!(row["heads"].as_array().unwrap().len() >= 480 && !row["kept"].as_array().unwrap().is_empty());
    assert!(notebooks(&f).contains("Plans"));
}

#[test]
fn a_record_dated_far_ahead_does_not_hold_up_less_access() {
    let (mut f, writer) = with_writer();
    let mut session = member_session(&f, &writer);
    session.advance(f.account.now_ms() + 24 * HOUR).unwrap();
    let records = write_note(&mut session, &mut f.host, "b9", "Tomorrow").records;
    let now = f.account.now_ms();
    f.account.merge(Incoming { objects: Objects::default(), records }, now).unwrap();
    let args = json!({"member": writer, "scope": {"notes": "read"}});
    let me = [f.d.clone()];
    let evidence = f.account.begin_act("member.limit", &args, vec![], &me, None).unwrap();
    assert_eq!(evidence.left_out(), 1);
    let ends = f.account.act_preview("member.limit", &args).unwrap().value["endsWriting"].clone();
    let evidence = evidence.approve_final_sync(ends.as_array().unwrap()).unwrap();
    sign_law(&mut f, evidence);
    let kept = notebooks(&f);
    assert!(kept.contains("Plans") && !kept.contains("Tomorrow"));
}

/// Two devices of one owner change the law at the same place of a 1.0 library.
#[test]
fn a_fork_is_settled_by_a_change_of_law() {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    delay_changes(&mut f, 3_600);
    let now = f.account.now_ms();
    let law = law_in_force(&f);
    let (host, d) = (f.host, [f.d.clone()]);
    let device = || {
        let mut a = Account::open_with_modules(
            f.account.objects().clone(), vec![], None, Identity::Controller(d[0].clone()), now, &data_modules::registry(),
        )
        .unwrap();
        unlock_controller(&host, &mut a, &d[0]);
        a
    };
    let signs = |a: &mut Account, evidence: LawEvidence| {
        let votes = host.vote(&evidence);
        let action = a.begin_law(evidence, votes).unwrap();
        run(a, &host, action)
    };
    let (mut a1, mut a2) = (device(), device());
    let place = a1.head().0 + 1;
    let mut entries = Vec::new();
    for (a, delay) in [(&mut a1, 60), (&mut a2, 120)] {
        let mut law = law.clone();
        law.amend_delay = delay as _;
        let evidence = a.begin_law_evidence(LawChange::Propose(law), vec![], &d).unwrap();
        entries.push(signs(a, evidence).entries[0].1.clone());
    }
    let both = Objects { entries: entries.clone(), ..Objects::default() };
    for a in [&mut a1, &mut a2] {
        a.merge(Incoming { objects: both.clone(), records: vec![] }, now).unwrap();
        assert_eq!(a.status().code, "refused:fork", "{:?}", a.status());
        assert_eq!(a.fork_candidates().len(), 2);
    }
    assert_order_independent(a1.objects(), &[], now, &host, &d[0], true);

    // A transition is of older libraries, and a settle names one of the two entries.
    let kept = (place, digest_of(&entries[0]));
    assert!(a2.begin_resolve(kept.clone(), kept.clone(), &d, TransitionRule::Control).is_err());
    let settle = |digest: &str| LawChange::Settle { seq: place, digest: digest.to_owned() };
    assert!(a2.begin_law_evidence(settle(&"0".repeat(64)), vec![], &d).is_err());

    // The device whose own entry is given up settles it. The other owner's device reads the same.
    let evidence = a2.begin_law_evidence(settle(&kept.1), vec![], &d).unwrap();
    assert!(a2.law_votes_suffice(evidence.change(), &d).unwrap());
    assert!(!a2.law_votes_suffice(evidence.change(), std::slice::from_ref(&home)).unwrap());
    let told = a2.law_change_json(&evidence).unwrap();
    assert_eq!(a1.law_change_from(&told, &f.p).unwrap().change(), evidence.change());
    let view = a1.law_change_preview(&a1.law_change_from(&told, &f.p).unwrap()).unwrap();
    let settles = &view.value["settles"];
    assert_eq!((&settles["kept"][0]["id"], &settles["dropped"][0]["id"]), (&json!(kept.1), &json!(digest_of(&entries[1]))));
    assert!(view.text.contains("Dropped, as if they had never been made"), "{}", view.text);
    assert!(view.value.get("cancels").is_none());
    signs(&mut a2, evidence);
    assert_eq!(a2.status().code, "ok", "it takes effect at once: {:?}", a2.status());
    assert_eq!(a2.head().0, place + 1);
    let settled = Incoming { objects: a2.objects().clone(), records: vec![] };
    a1.merge(settled, now).unwrap();
    assert_eq!(a1.status(), a2.status());
    assert_order_independent(a1.objects(), &[], now, &host, &d[0], true);
    // The library goes on, and nothing of either side waits.
    assert!(a1.begin_law_enact(&kept.1).is_err());
    let evidence = a1.begin_law_evidence(LawChange::Propose(law), vec![], &d).unwrap();
    signs(&mut a1, evidence);
    assert_eq!(a1.status().code, "ok");
}

/// The home records the newest entry now.
fn record_head(f: &mut Fixture, home: &str) -> String {
    let (proposal, now) = (f.account.head().1, f.account.now_ms());
    let receipt = receipt(f.account.id().as_str(), &f.host, home, &proposal, now);
    let objects = Objects {
        pending: vec![receipt],
        ..Objects::default()
    };
    f.account
        .merge(
            Incoming {
                objects,
                records: vec![],
            },
            now,
        )
        .unwrap();
    proposal
}

/// Nobody signs an enactment, so one can be there before its time. It stops nothing: the owner writes, calls the
/// waiting change off, or lets it take effect when it is due.
#[test]
fn an_enactment_before_its_time_stops_nothing() {
    for calls_off in [true, false] {
        let (mut f, writer) = with_writer();
        let home = appoint_home(&mut f);
        delay_changes(&mut f, 3_600);
        assert!(do_act(&mut f, "device.remove", json!({"key": writer})), "it waits");
        let proposal = record_head(&mut f, &home);
        let (now, waits_at) = (f.account.now_ms(), f.account.head());

        // Made by a device whose clock is ahead, and the same with a date a year on.
        let mut ahead = Account::open_with_modules(
            f.account.objects().clone(), vec![], None, Identity::Controller(f.d.clone()), now + 2 * HOUR, &data_modules::registry(),
        )
        .unwrap();
        unlock_controller(&f.host, &mut ahead, &f.d);
        let enact = ahead.begin_law_enact_as_signed(&proposal).unwrap();
        let due = run(&mut ahead, &f.host, enact).entries[0].1.clone();
        let mut later: Value = serde_json::from_slice(&due).unwrap();
        let mut body: Value = serde_json::from_slice(&STANDARD.decode(later["body"].as_str().unwrap()).unwrap()).unwrap();
        body["issued"] = json!("2027-11-11T08:00:00Z");
        later["body"] = json!(b64(&canonical(&body).unwrap()));
        let entries = vec![due, canonical(&later).unwrap()];
        f.account.merge(Incoming { objects: Objects { entries, ..Objects::default() }, records: vec![] }, now).unwrap();
        assert_eq!((f.account.status().code.as_str(), f.account.head()), ("ok", waits_at));

        let rename = json!({"act": "publish", "level": "sensitive"});
        assert!(do_act(&mut f, "level.set", rename), "the owner goes on changing the library");
        if calls_off {
            change_law(&mut f, LawChange::Cancel);
            assert!(f.account.law_waiting().is_empty());
        }
        member_writes(&mut f, &writer, "b2", "Later");
        assert!(notebooks(&f).contains("Later"));
        f.account.advance(now + 2 * HOUR).unwrap();
        let out = |f: &Fixture| f.account.members().iter().any(|m| m.member.id == writer && m.member.revoked_at.is_some());
        assert!(!out(&f));
        if !calls_off {
            let enact = f.account.begin_law_enact_as_signed(&proposal).unwrap();
            run(&mut f.account, &f.host, enact);
        }
        assert_eq!((f.account.status().code.as_str(), out(&f)), ("ok", !calls_off));
    }
}

#[test]
fn a_change_that_waits_hands_over_no_key_until_it_is_in_force() {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    let member = f.host.identity(30);
    admit(&mut f, &member, "App", "app", terms("read"), terms("read"));
    declare(&mut f, "board");
    delay_changes(&mut f, 3_600);
    let widen = json!({"member": member, "records": [{"namespace": "board", "access": "read"}]});
    assert!(do_act(&mut f, "member.access", widen.clone()), "it waits");
    assert!(!holds_key(&f, "board", 1, &member));
    change_law(&mut f, LawChange::Cancel);
    assert!(!holds_key(&f, "board", 1, &member));

    // Enacted, the member may read, and the owner's device owes it the key.
    assert!(do_act(&mut f, "member.access", widen));
    let proposal = record_head(&mut f, &home);
    f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
    let enact = f.account.begin_law_enact(&proposal).unwrap();
    run(&mut f.account, &f.host, enact);
    assert!(!holds_key(&f, "board", 1, &member));
    let owed = f.account.owed_shares();
    assert!(owed
        .iter()
        .any(|o| o.member == member && o.namespace == "board"));
    let seed = f.host.fresh();
    let renew = f
        .account
        .begin_renew_shares(&member, &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, renew);
    assert!(holds_key(&f, "board", 1, &member));
    assert!(f.account.owed_shares().is_empty());
}

#[test]
fn a_plain_change_of_law_keeps_what_a_member_it_ends_wrote() {
    let (mut f, writer) = with_writer();
    let mut law = law_in_force(&f);
    law.grants.retain(|g| g.id != writer);
    change_law(&mut f, LawChange::Amend(law));
    assert!(f
        .account
        .members()
        .iter()
        .all(|m| m.member.id != writer || m.readable.is_empty()));
    assert!(notebooks(&f).contains("Plans"));
}

#[test]
fn a_delayed_removal_does_not_silently_drop_what_was_written_meanwhile() {
    let (mut f, writer) = with_writer();
    let home = appoint_home(&mut f);
    delay_changes(&mut f, 3_600);
    assert!(do_act(&mut f, "device.remove", json!({"key": writer})));
    let proposal = record_head(&mut f, &home);
    member_writes(&mut f, &writer, "b2", "Later");
    f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
    let refused = f.account.begin_law_enact(&proposal).unwrap_err();
    assert!(
        refused.detail().contains("wrote during the delay"),
        "{refused:?}"
    );

    // The member cannot hold off its own removal by writing: the owner may enact it anyway.
    let enact = f.account.begin_law_enact_as_signed(&proposal).unwrap();
    run(&mut f.account, &f.host, enact);
    assert!(notebooks(&f).contains("Plans"));
    assert!(!notebooks(&f).contains("Later"));
}

#[test]
fn a_delayed_end_of_access_does_not_silently_drop_what_was_written_meanwhile() {
    let (mut f, writer) = with_writer();
    let home = appoint_home(&mut f);
    delay_changes(&mut f, 3_600);
    let limit = |f: &Fixture, after: i64| {
        let expires = (f.account.now_ms() + after) / 1000;
        json!({"member": writer, "scope": {"notes": "write"}, "expires": expires})
    };
    // It would be over before it took effect.
    let early = limit(&f, HOUR / 2);
    let refused = f
        .account
        .begin_act("member.limit", &early, vec![], std::slice::from_ref(&f.d), None)
        .unwrap_err();
    assert!(refused.detail().contains("ends before the change can take effect"), "{refused:?}");

    let end = limit(&f, HOUR + HOUR / 2);
    assert!(do_act(&mut f, "member.limit", end));
    let proposal = record_head(&mut f, &home);
    let ends_writing = |f: &Fixture| f.account.law_waiting()[0].ends_writing;
    assert!(!ends_writing(&f));
    // No device put it in force until later, and the member wrote on.
    f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
    member_writes(&mut f, &writer, "b2", "Later");
    assert!(ends_writing(&f) && notebooks(&f).contains("Later"));
    let refused = f.account.begin_law_enact(&proposal).unwrap_err();
    assert!(refused.detail().contains("wrote during the delay"), "{refused:?}");
    let enact = f.account.begin_law_enact_as_signed(&proposal).unwrap();
    run(&mut f.account, &f.host, enact);
    assert!(notebooks(&f).contains("Plans") && !notebooks(&f).contains("Later"));
}

/// Whoever the law lets do that alone ends a member at once. A change that already waited
/// still takes effect, whatever it says of the member, and never brings it back.
#[test]
fn a_member_ended_alone_stays_out_when_a_waiting_change_takes_effect() {
    let may_end = |f: &Fixture, id: &str| f.account.begin_end_member(id, std::slice::from_ref(&f.d)).is_ok();
    for waiting in ["keeps", "widens", "ends"] {
        let (mut f, writer) = with_writer();
        declare(&mut f, "board");
        let home = appoint_home(&mut f);
        let mut law = law_in_force(&f);
        law.levels.insert("member.remove".into(), colophon_law::Level::Sensitive);
        // Its key may let others in too.
        let mut hands = law.grants.iter().find(|g| g.id == writer).unwrap().clone();
        (hands.id, hands.acts) = ("hands".into(), vec!["member.add".into(), "notes.read".into()]);
        law.grants.push(hands);
        law.amend_delay = 3_600;
        change_law(&mut f, LawChange::Amend(law));
        assert!(!may_end(&f, &home), "a home is removed by a change of law");

        let waits = match waiting {
            "keeps" => do_act(&mut f, "level.set", json!({"act": "publish", "level": "sensitive"})),
            "widens" => do_act(&mut f, "member.access", json!({"member": writer,
                "records": [{"namespace": "board", "access": "read"}]})),
            _ => do_act(&mut f, "device.remove", json!({"key": writer})),
        };
        assert!(waits, "{waiting}");
        let proposal = record_head(&mut f, &home);
        member_writes(&mut f, &writer, "b2", "Later");

        let revision = f.account.law_revision();
        let end = f.account.begin_end_member(&writer, std::slice::from_ref(&f.d)).unwrap();
        sign_law(&mut f, end);
        let out = |f: &Fixture| f.account.members().iter().any(|m| m.member.id == writer && m.member.revoked_at.is_some());
        assert!(out(&f), "{waiting}: out at once");
        assert_eq!(f.account.law_revision(), revision, "{waiting}");
        assert_eq!(f.account.namespaces_to_rekey(), ["notes"], "{waiting}");
        assert!(!may_end(&f, &writer), "{waiting}: once is enough");

        f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
        let enact = f.account.begin_law_enact(&proposal).unwrap();
        run(&mut f.account, &f.host, enact);
        assert!(f.account.law_revision() > revision && out(&f), "{waiting}: still out");
        assert!(!holds_key(&f, "board", 1, &writer), "{waiting}");
        let held = colophon_law::Validator::Key(writer.clone());
        assert!(law_in_force(&f).grants.iter().all(|g| g.holder != held), "{waiting}: it holds nothing");
        // What it wrote until it was ended is kept, as the entry that ended it says.
        assert!(notebooks(&f).contains("Plans") && notebooks(&f).contains("Later"), "{waiting}");
    }
}

#[test]
fn an_expired_reader_is_owed_nothing_and_its_collections_get_a_new_epoch() {
    let (mut f, writer) = with_writer();
    assert!(f.account.namespaces_to_rekey().is_empty());
    f.account.advance(T0 + 8 * 24 * HOUR).unwrap();
    assert_eq!(f.account.namespaces_to_rekey(), ["notes"]);
    let seed = f.host.fresh();
    let rekey = f
        .account
        .begin_rekey(&f.account.namespaces_to_rekey(), &[f.d.clone()], seed)
        .unwrap();
    run(&mut f.account, &f.host, rekey);
    assert!(f.account.namespaces_to_rekey().is_empty());
    assert!(f.account.owed_shares().is_empty());
    assert!(holds_key(&f, "notes", 1, &writer) && !holds_key(&f, "notes", 2, &writer));
}

#[test]
fn another_devices_change_of_keys_or_homes_is_news() {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    let news = |f: &Fixture, local: &[String]| -> Vec<Vec<String>> {
        let notices = f.account.notices(0, &BTreeSet::new(), local);
        notices
            .activations
            .into_iter()
            .map(|a| a.components)
            .collect()
    };
    let own = [f.d.clone()];
    assert!(news(&f, &own).is_empty(), "this device did it");
    assert_eq!(news(&f, &[]), [["homes"]]);

    let phone = f.host.identity(51);
    let key = f.host.raw_controller(&phone, "Phone", &["control"]);
    assert!(!do_act(
        &mut f,
        "device.add",
        json!({"key": key, "standing": "owner"})
    ));
    assert_eq!(news(&f, &[]), [["homes"], ["keyring"]]);
    let app = f.host.identity(30);
    admit(&mut f, &app, "App", "app", terms("read"), terms("read"));
    delay_changes(&mut f, 3_600);
    assert_eq!(news(&f, &[]).len(), 2, "letting an app in changes no key");

    // A change that waits is news once it is in force, by the key that signed it.
    assert!(do_act(&mut f, "device.remove", json!({"key": phone})));
    assert_eq!(news(&f, &[]).len(), 2);
    let removal = record_head(&mut f, &home);
    f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
    let enact = f.account.begin_law_enact(&removal).unwrap();
    run(&mut f.account, &f.host, enact);
    assert!(news(&f, &own).is_empty());
    let last = f
        .account
        .notices(0, &BTreeSet::new(), &[])
        .activations
        .pop()
        .unwrap();
    assert_eq!((last.transition, last.signers), (removal, own.to_vec()));
}

#[test]
fn several_acts_are_one_change_and_the_kit_can_make_them_after_the_recovery_delay() {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    let (first, second) = (f.host.identity(51), f.host.identity(52));
    let add = |f: &Fixture, id: &str, label: &str| {
        let key = f.host.raw_controller(id, label, &["control"]);
        (
            "device.add".to_owned(),
            json!({"key": key, "standing": "owner"}),
        )
    };
    let (one, two) = (add(&f, &first, "Phone"), add(&f, &second, "Tablet"));
    let revision = f.account.law_revision();
    let evidence = f
        .account
        .begin_acts(&[one, two], vec![], std::slice::from_ref(&f.d), None)
        .unwrap();
    sign_law(&mut f, evidence);
    assert_eq!(f.account.law_revision(), revision + 1);
    assert!([&first, &second].iter().all(|id| f
        .account
        .controllers()
        .iter()
        .any(|c| c.id == **id)));

    // The kit replaces a lost device: it waits out the recovery delay, then takes effect.
    let third = f.host.identity(53);
    let acts = [
        add(&f, &third, "New phone"),
        ("device.remove".to_owned(), json!({"key": first})),
    ];
    let evidence = f
        .account
        .begin_recovery_acts(&acts, vec![], std::slice::from_ref(&f.k), None)
        .unwrap();
    assert!(matches!(evidence.change(), LawChange::ProposeRecovery(_)));
    sign_law(&mut f, evidence);
    let proposal = record_head(&mut f, &home);
    let has = |f: &Fixture, id: &str| f.account.controllers().iter().any(|c| c.id == id);
    assert!(has(&f, &first) && !has(&f, &third));
    f.account
        .advance(f.account.now_ms() + 30 * 24 * HOUR)
        .unwrap();
    let enact = f.account.begin_law_enact(&proposal).unwrap();
    run(&mut f.account, &f.host, enact);
    assert!(!has(&f, &first) && has(&f, &third));
    // The kit made the latest change, and is no device that could do what it leaves owed.
    assert!(has_turn(&f, &f.d) && f.account.upkeep_turn_ms(&f.k).is_none());
}

#[test]
fn an_approver_lets_an_agent_in_without_changing_the_law_itself() {
    let mut f = create(&["notes"]);
    appoint_home(&mut f);
    let approver = f.host.identity(54);
    let ends = f.account.now_ms() / 1000 + 86_400;
    let key = f.host.raw_controller(&approver, "CI", &["approve"]);
    let args = json!({"key": key, "services": {"https://deploy.example": ["deploy"]},
        "expires": ends, "longest": 3_600});
    let evidence = f
        .account
        .begin_act(
            "approver.add",
            &args,
            vec![],
            std::slice::from_ref(&f.d),
            None,
        )
        .unwrap();
    sign_law(&mut f, evidence);

    let agent = f.host.identity(55);
    let terms = json!({"services": [{"audience": "https://deploy.example", "purposes": ["deploy"]}],
        "expires": colophon_core::v05::write::format_date(f.account.now_ms() + HOUR / 2)});
    let request = request_for(
        &f,
        &f.host,
        &agent,
        "Deploy",
        "agent",
        terms.clone(),
        f.account.now_ms(),
    );
    let seed = f.host.fresh();
    let paired = scanned(&f, &request.raw);
    let evidence = f
        .account
        .begin_approve(&request.raw, terms, std::slice::from_ref(&approver), seed, paired)
        .unwrap();
    assert!(matches!(evidence.change(), LawChange::Admit(_)));
    sign_law(&mut f, evidence);
    assert!(f.account.members().iter().any(|m| m.member.id == agent));
    // It has a grant of its own, which says whether it hands calls on.
    let law = law_in_force(&f);
    let own = law.grants.iter().find(|g| g.id == agent).unwrap();
    assert!(!own.pass_on);
    // The approver hands out no records, only the calls its own grant lists.
    let more = json!({"member": agent, "records": [{"namespace": "notes", "access": "read"}]});
    let more = f.account.begin_admit("member.access", &more, std::slice::from_ref(&approver), Some(seed));
    assert!(more.is_err());
}

/// The member keeps reading and may no longer write; the row the entry keeps its writing by.
fn stop_writing(f: &mut Fixture, member: &str) -> Value {
    let args = json!({"member": member, "scope": {"notes": "read"}});
    let ends = f.account.act_preview("member.limit", &args).unwrap().value["endsWriting"].clone();
    let evidence = f
        .account
        .begin_act("member.limit", &args, vec![], std::slice::from_ref(&f.d), None)
        .unwrap()
        .approve_final_sync(ends.as_array().unwrap())
        .unwrap();
    sign_law(f, evidence);
    let kept = retained(f);
    assert_eq!(kept.len(), 1);
    kept[0][0].clone()
}

/// The rows of each entry that has any: what an entry keeps of the writing it closes.
fn retained(f: &Fixture) -> Vec<Value> {
    let bodies = f.account.objects().entries.iter().map(|entry| {
        let entry: Value = serde_json::from_slice(entry).unwrap();
        let body = STANDARD.decode(entry["body"].as_str().unwrap()).unwrap();
        serde_json::from_slice::<Value>(&body).unwrap()
    });
    bodies.filter_map(|body| body.get("retained").cloned()).collect()
}

/// Taking out the key a device was linked by names what that device wrote as the owner's, unasked.
#[test]
fn a_replaced_owners_key_names_what_its_devices_wrote() {
    let (mut f, writer) = with_writer();
    let proof = f.account.begin_member_link_proof(f.account.id().as_str(), &writer, "https://home.example").unwrap();
    let proof = run(&mut f.account, &f.host, proof).artifact.unwrap();
    let proof: Value = serde_json::from_slice(&proof).unwrap();
    assert!(!do_act(&mut f, "member.link", json!({"proof": proof})));
    member_writes(&mut f, &writer, "b2", "Second");
    let clock = |r: &&HeldRecord| OperationHeader::parse(&r.bytes).unwrap().0.clock;
    let newest = digest_of(&f.account.records().iter().max_by_key(clock).unwrap().bytes);

    let id = f.host.identity(61);
    let descriptor = f.host.raw_controller(&id, "Tablet", &["approve"]);
    assert!(!do_act(&mut f, "device.add", json!({"key": descriptor, "standing": "owner"})));
    assert_eq!(retained(&f), [] as [Value; 0], "the key it was linked by is still an owner's");
    let first = json!({"key": f.d});
    assert!(!do_act(&mut f, "device.remove", first));
    // The first was written before it was linked, so there is nothing of it to keep.
    let row = json!({"member": writer, "namespace": "notes", "level": "owner", "digests": [newest], "heads": []});
    assert_eq!(retained(&f), [json!([row])]);
    // It stays a member and writes on, as one.
    member_writes(&mut f, &writer, "b3", "Third");
    f.account = member_session(&f, &writer);
    assert_eq!(shown(&f), [true; 3]);
}

/// The next change of the rules, whatever it is about, closes a permission whose time ran out.
#[test]
fn a_change_after_a_time_limit_ran_out_names_what_was_written_in_time() {
    let (mut f, writer) = with_writer_out_of_time();
    let before = retained(&f).len();
    let id = f.host.identity(61);
    let key = f.host.raw_controller(&id, "Tablet", &["approve"]);
    assert!(!do_act(&mut f, "device.add", json!({"key": key, "standing": "owner"})));
    let rows = retained(&f);
    assert_eq!(rows.len(), before + 1);
    assert_eq!((&rows[before][0]["member"], &rows[before][0]["level"]), (&json!(writer), &json!("write")));
    assert_eq!(shown(&f), [true, true, false]);
}

#[test]
fn a_member_that_stops_writing_keeps_a_long_history_by_its_newest_record() {
    let (mut f, writer) = with_writer();
    for n in 2..30 {
        member_writes(&mut f, &writer, &format!("b{n}"), &format!("Page {n}"));
    }
    // Written before the change, and never seen by the owner.
    let mut late = member_session(&f, &writer);
    let late = write_note(&mut late, &mut f.host, "late", "Too late");

    let row = stop_writing(&mut f, &writer);
    assert_eq!(row["heads"].as_array().unwrap().len(), 1);
    assert_eq!(row["digests"], json!([]));
    let kept = |f: &Fixture| {
        let shown = notebooks(f);
        shown.contains("Plans") && (2..30).all(|n| shown.contains(&format!("Page {n}")))
    };
    assert!(kept(&f));

    let now = f.account.now_ms();
    f.account.merge(Incoming { objects: Objects::default(), records: late.records }, now).unwrap();
    assert!(kept(&f) && !notebooks(&f).contains("Too late"));

    // A device that holds the chain in part cannot tell what is not on it yet: it refuses
    // nothing until it holds the rest.
    let auth = RecordAuthority::from_objects(f.account.objects(), now).unwrap();
    let refused = |records: &[HeldRecord]| {
        judge_records(&auth, &EpochKeys::new(), records)
            .records
            .iter()
            .filter(|r| r.outcome == Outcome::Refused("notGranted"))
            .count()
    };
    let clock = |r: &HeldRecord| OperationHeader::parse(&r.bytes).unwrap().0.clock;
    let mut held = f.account.records().to_vec();
    held.sort_by_key(clock);
    assert_eq!((held.len(), refused(&held)), (30, 1));
    held.remove(9);
    assert_eq!(refused(&held), 0);
}

#[test]
fn a_limited_approver_cannot_undo_or_block_a_waiting_recovery() {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    let approver = f.host.identity(54);
    let ends = f.account.now_ms() / 1000 + 90 * 86_400;
    let key = f.host.raw_controller(&approver, "CI", &["approve"]);
    let args = json!({"key": key, "services": {"https://deploy.example": ["deploy"]},
        "expires": ends, "longest": 7_200});
    let evidence = f
        .account
        .begin_act("approver.add", &args, vec![], std::slice::from_ref(&f.d), None)
        .unwrap();
    sign_law(&mut f, evidence);

    let date = colophon_core::v05::write::format_date;
    let ask = |f: &Fixture, agent: &str| {
        let terms = json!({"services": [{"audience": "https://deploy.example", "purposes": ["deploy"]}],
            "expires": date(f.account.now_ms() + HOUR / 2)});
        let request =
            request_for(f, &f.host, agent, "Deploy", "agent", terms.clone(), f.account.now_ms());
        (request.raw, terms)
    };
    let admit = |f: &mut Fixture, (raw, terms): (Vec<u8>, Value)| {
        let seed = f.host.fresh();
        let paired = scanned(f, &raw);
        f.account.begin_approve(&raw, terms, std::slice::from_ref(&approver), seed, paired)
    };
    let first = f.host.identity(55);
    let asked = ask(&f, &first);
    let evidence = admit(&mut f, asked).unwrap();
    sign_law(&mut f, evidence);

    // The recovery gives that member more time.
    let longer = |f: &Fixture, ms: i64| json!({"member": first, "expires": date(f.account.now_ms() + ms)});
    let evidence = f
        .account
        .begin_recovery_acts(
            &[
                ("device.remove".to_owned(), json!({"key": f.d})),
                ("member.access".to_owned(), longer(&f, 40 * 24 * HOUR)),
            ],
            vec![],
            std::slice::from_ref(&f.k),
            None,
        )
        .unwrap();
    assert!(matches!(evidence.change(), LawChange::ProposeRecovery(_)));
    sign_law(&mut f, evidence);
    let proposal = record_head(&mut f, &home);

    let args = longer(&f, HOUR);
    let seed = f.host.fresh();
    let refused = f
        .account
        .begin_admit("member.access", &args, std::slice::from_ref(&approver), Some(seed))
        .unwrap_err();
    assert_eq!(refused.detail(), "a change that waits gives this member access");
    let second = f.host.identity(56);
    let asked = ask(&f, &second);
    let evidence = admit(&mut f, asked).unwrap();
    sign_law(&mut f, evidence);
    let has = |f: &Fixture, id: &str| f.account.members().iter().any(|m| m.member.id == id);
    assert!(has(&f, &second));

    f.account.advance(f.account.now_ms() + 30 * 24 * HOUR).unwrap();
    let enact = f.account.begin_law_enact(&proposal).unwrap();
    run(&mut f.account, &f.host, enact);
    assert!(f.account.controllers().iter().all(|c| c.id != f.d));
    let state = RecordAuthority::from_objects(f.account.objects(), f.account.now_ms()).unwrap();
    let granted = |id: &str| state.state().member_granted_at(id, false, f.account.now_ms());
    assert!(granted(&first) && !granted(&second));
}

#[test]
fn writing_given_while_a_recovery_waits_is_lost_only_on_purpose() {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    let approver = f.host.identity(54);
    let ends = f.account.now_ms() / 1000 + 90 * 86_400;
    let key = f.host.raw_controller(&approver, "CI", &["approve"]);
    let args = json!({"key": key, "scope": {"notes": "write"}, "expires": ends});
    let evidence = f
        .account
        .begin_act("approver.add", &args, vec![], std::slice::from_ref(&f.d), None)
        .unwrap();
    sign_law(&mut f, evidence);

    let agent = f.host.identity(55);
    let until = |f: &Fixture, terms: Value| {
        let mut terms = terms;
        terms["expires"] =
            json!(colophon_core::v05::write::format_date(f.account.now_ms() + 60 * 24 * HOUR));
        terms
    };
    let (asked, given) = (until(&f, agent_terms("write")), until(&f, agent_terms("read")));
    let request = request_for(&f, &f.host, &agent, "Agent", "agent", asked, f.account.now_ms());
    let seed = f.host.fresh();
    let paired = scanned(&f, &request.raw);
    let evidence = f
        .account
        .begin_approve(&request.raw, given, std::slice::from_ref(&approver), seed, paired)
        .unwrap();
    sign_law(&mut f, evidence);

    let evidence = f
        .account
        .begin_recovery_acts(
            &[
                ("device.remove".to_owned(), json!({"key": f.d})),
                ("member.limit".to_owned(), json!({"member": agent, "scope": {"notes": "read"}})),
            ],
            vec![],
            std::slice::from_ref(&f.k),
            None,
        )
        .unwrap();
    sign_law(&mut f, evidence);
    let proposal = record_head(&mut f, &home);

    let args = json!({"member": agent, "records": [{"namespace": "notes", "access": "write"}]});
    let seed = f.host.fresh();
    let evidence = f
        .account
        .begin_admit("member.access", &args, std::slice::from_ref(&approver), Some(seed))
        .unwrap();
    sign_law(&mut f, evidence);
    member_writes(&mut f, &agent, "b1", "Plans");
    assert!(notebooks(&f).contains("Plans"));

    f.account.advance(f.account.now_ms() + 30 * 24 * HOUR).unwrap();
    assert!(f.account.proposal_effects(&proposal).unwrap().1);
    // It would be lost, which is said, and whoever wrote it can't hold the recovery off.
    assert!(f.account.law_waiting()[0].ends_writing);
    let refused = f.account.begin_law_enact(&proposal).unwrap_err();
    assert!(refused.detail().contains("wrote during the delay"), "{refused:?}");
    let enact = f.account.begin_law_enact_as_signed(&proposal).unwrap();
    run(&mut f.account, &f.host, enact);
    assert!(!notebooks(&f).contains("Plans"));
}

#[test]
fn a_held_change_does_not_put_out_someone_let_in_since_unsaid() {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    let approver = f.host.identity(54);
    let ends = f.account.now_ms() / 1000 + 90 * 86_400;
    let key = f.host.raw_controller(&approver, "CI", &["approve"]);
    let args = json!({"key": key, "scope": {"notes": "read"}, "expires": ends});
    let evidence =
        f.account.begin_act("approver.add", &args, vec![], std::slice::from_ref(&f.d), None).unwrap();
    sign_law(&mut f, evidence);
    let mut draft = law_in_force(&f);
    draft.amend_delay += 60;
    let evidence = f
        .account
        .begin_law_evidence(LawChange::Propose(draft), vec![], std::slice::from_ref(&f.d))
        .unwrap();
    sign_law(&mut f, evidence);
    let proposal = record_head(&mut f, &home);
    assert!(!f.account.law_waiting()[0].ends_writing);
    f.account.begin_law_enact(&proposal).unwrap();

    // A member that only reads, so that no writing of theirs would say it.
    let reader = f.host.identity(55);
    let mut terms = agent_terms("read");
    terms["expires"] = json!(colophon_core::v05::write::format_date(f.account.now_ms() + 60 * 24 * HOUR));
    let request = request_for(&f, &f.host, &reader, "Reader", "agent", terms.clone(), f.account.now_ms());
    let seed = f.host.fresh();
    let paired = scanned(&f, &request.raw);
    let evidence =
        f.account.begin_approve(&request.raw, terms, std::slice::from_ref(&approver), seed, paired).unwrap();
    sign_law(&mut f, evidence);

    assert!(f.account.law_waiting()[0].ends_writing);
    assert_eq!(f.account.newcomers_ended(&proposal).unwrap(), [reader.clone()]);
    let refused = f.account.begin_law_enact(&proposal).unwrap_err();
    assert!(refused.detail().contains("let in while it waited"), "{refused:?}");
    let enact = f.account.begin_law_enact_as_signed(&proposal).unwrap();
    run(&mut f.account, &f.host, enact);
    assert!(f.account.members().iter().all(|m| m.member.id != reader || m.member.revoked_at.is_some()));
}

/// Whoever signs with the first owner is told how many records the change keeps and loses, from their own copy.
#[test]
fn whoever_signs_too_learns_what_a_change_would_lose() {
    for (act, scope) in [("device.remove", None), ("member.limit", Some(("notes".to_owned(), "write".to_owned())))] {
        let (mut f, writer) = with_writer();
        for (id, title) in [("two", "Two"), ("three", "Three")] {
            member_writes(&mut f, &writer, id, title);
        }
        let args = match act {
            "device.remove" => json!({"key": writer}),
            _ => json!({"member": writer, "scope": {"notes": "read"}}),
        };
        let told = |f: &Fixture| {
            let evidence = f.account.begin_act(act, &args, vec![], std::slice::from_ref(&f.d), None).unwrap();
            f.account.law_change_json(&evidence).unwrap()
        };
        let reads = |f: &Fixture, told: &Value| {
            let evidence = f.account.law_change_from(told, &f.p).unwrap();
            let rows = f.account.law_change_keeps(&evidence).unwrap();
            assert!(rows.len() == 1 && rows[0].member == writer && rows[0].scope == scope, "{rows:?}");
            (rows[0].kept, rows[0].lost)
        };
        let mut change = told(&f);
        let (kept, lost) = reads(&f, &change);
        assert!(kept >= 2 && lost == 0, "{kept} {lost}");
        // This copy has one the other hadn't.
        member_writes(&mut f, &writer, "late", "Late one");
        assert_eq!(reads(&f, &change), (kept, 1));
        assert_eq!(reads(&f, &told(&f)), (kept + 1, 0));
        // One that keeps nothing loses all of it.
        let part = if scope.is_some() { "retained" } else { "removed" };
        for list in ["kept", "digests", "heads"] {
            if let Some(list) = change[part][0].get_mut(list) {
                *list = json!([]);
            }
        }
        assert_eq!(reads(&f, &change), (0, kept + 1));
    }
}

/// Whatever the rows of a change look like, the count told beside them is what is there once it is made.
#[test]
fn what_a_change_is_said_to_keep_is_what_stays() {
    type Craft<'a> = &'a dyn Fn(&mut Value, &str);
    let digest_of = |head: &Value| head.as_str().or_else(|| head["digest"].as_str()).unwrap().to_owned();
    let as_made: Craft = &|_, _| {};
    let newest_listed: Craft = &|change, part| {
        let row = &mut change[part][0];
        let heads: Vec<String> = row["heads"].as_array().unwrap().iter().map(digest_of).collect();
        let list = if part == "removed" { "kept" } else { "digests" };
        let mut listed: Vec<String> = serde_json::from_value(row[list].clone()).unwrap();
        listed.extend(heads);
        listed.sort();
        (row[list], row["heads"]) = (json!(listed), json!([]));
    };
    let heads_elsewhere: Craft = &|change, part| {
        for head in change[part][0]["heads"].as_array_mut().unwrap() {
            if part == "removed" {
                head["namespace"] = json!("tasks");
            }
        }
    };
    let dated_before: Craft = &|change, _| change["issued"] = json!(change["issued"].as_i64().unwrap() - 60_000);
    let titles = ["Plans", "Two", "Three", "Four"];
    for (act, part) in [("device.remove", "removed"), ("member.limit", "retained")] {
        for (craft, stay) in
            [(as_made, [4, 4]), (newest_listed, [1, 1]), (heads_elsewhere, [0, 4]), (dated_before, [4, 3])]
        {
            let (mut f, writer) = with_writer();
            for (id, title) in [("two", "Two"), ("three", "Three")] {
                member_writes(&mut f, &writer, id, title);
            }
            f.account.advance(f.account.now_ms() + 120_000).unwrap();
            member_writes(&mut f, &writer, "four", "Four");
            let args = match act {
                "device.remove" => json!({"key": writer}),
                _ => json!({"member": writer, "scope": {"notes": "read"}}),
            };
            let evidence = f.account.begin_act(act, &args, vec![], std::slice::from_ref(&f.d), None).unwrap();
            let mut change = f.account.law_change_json(&evidence).unwrap();
            craft(&mut change, part);
            let evidence = f.account.law_change_from(&change, &f.p).unwrap().as_made();
            let rows = f.account.law_change_keeps(&evidence).unwrap();
            let proofs = f.host.vote(&evidence);
            let action = f.account.begin_law(evidence, proofs).unwrap();
            run(&mut f.account, &f.host, action);
            let there = titles.iter().filter(|title| notebooks(&f).contains(**title)).count();
            assert_eq!(there, stay[usize::from(part == "retained")], "{act}");
            assert_eq!((rows.len(), rows[0].kept, rows[0].lost), (1, there, titles.len() - there), "{act}");
        }
    }
}

/// Has both owners' halves of a change as `told` made here, and says how its rows were counted before.
fn complete_as_told(f: &mut Fixture, told: &Value) -> Vec<colophon_core::v05::account::WritingKept> {
    let evidence = f.account.law_change_from(told, &f.p).unwrap().as_made();
    let rows = f.account.law_change_keeps(&evidence).unwrap();
    let evidence = prove_keys(&f.host, evidence);
    let proofs = f.host.vote(&evidence);
    let action = f.account.begin_law(evidence, proofs).unwrap();
    run(&mut f.account, &f.host, action);
    rows
}

/// Readers judge a change by the date it carries, which may be a little ahead of the clock here: an
/// end that comes in between counts, whether the rules or the member's own terms set it.
#[test]
fn what_a_change_loses_is_counted_at_the_date_it_carries() {
    for by_rule in [true, false] {
        let (mut f, writer) = with_writer();
        let until = if by_rule {
            limit_writer(&mut f, &writer, 2, "write");
            (f.account.now_ms() + 2 * HOUR) / 1000 * 1000
        } else {
            T0 + 7 * 24 * HOUR
        };
        member_writes(&mut f, &writer, "b2", "Second");
        f.account.advance(until - 30_000).unwrap();
        let id = f.host.identity(61);
        let key = f.host.raw_controller(&id, "Tablet", &["approve"]);
        let args = json!({"key": key, "standing": "owner"});
        let evidence = f.account.begin_act("device.add", &args, vec![], std::slice::from_ref(&f.d), None).unwrap();
        let mut told = f.account.law_change_json(&evidence).unwrap();
        let row = |level: &str| json!({"member": writer, "namespace": "notes", "level": level, "digests": [], "heads": []});
        told["retained"] = json!([row("write"), row("propose")]);
        // While the writer still may, a change that ends nothing has no word to say of it.
        let early = f.account.law_change_from(&told, &f.p).unwrap();
        let rows = f.account.law_change_keeps(&early).unwrap();
        assert!(rows.len() == 1 && rows[0].unexpected && (rows[0].kept, rows[0].lost) == (0, 0), "{rows:?}");
        told["issued"] = json!(until + 1_000);
        assert_eq!(shown(&f), [true, true, false]);
        let rows = complete_as_told(&mut f, &told);
        assert_eq!(shown(&f), [false; 3]);
        assert!(rows.len() == 1 && !rows[0].unexpected && (rows[0].kept, rows[0].lost) == (0, 2), "{rows:?}");
    }
}

/// A record dated ahead of the clock here, by a little or a lot, is lost where a change ends writing, and is counted.
#[test]
fn what_is_dated_ahead_counts_among_what_a_change_loses() {
    for (act, minutes, left) in
        [("member.limit", 11, 2), ("member.limit", 5, 2), ("device.remove", 11, 3), ("device.remove", 5, 3)]
    {
        let (mut f, writer) = with_writer();
        member_writes(&mut f, &writer, "b2", "Second");
        let args = match act {
            "device.remove" => json!({"key": writer}),
            _ => json!({"member": writer, "scope": {"notes": "read"}}),
        };
        let evidence = f.account.begin_act(act, &args, vec![], std::slice::from_ref(&f.d), None).unwrap();
        let mut told = f.account.law_change_json(&evidence).unwrap();
        let mut session = member_session(&f, &writer);
        session.advance(session.now_ms() + minutes * 60_000).unwrap();
        let wrote = write_note(&mut session, &mut f.host, "b3", "Third");
        let now = f.account.now_ms();
        f.account.merge(Incoming { objects: Objects::default(), records: wrote.records }, now).unwrap();
        assert_eq!(shown(&f), [true; 3]);
        if act == "device.remove" || minutes == 11 {
            // As an honest computer that holds it makes the change.
            let evidence = f.account.begin_act(act, &args, vec![], std::slice::from_ref(&f.d), None).unwrap();
            told = f.account.law_change_json(&evidence).unwrap();
        }
        let rows = complete_as_told(&mut f, &told);
        let there = shown(&f).iter().filter(|there| **there).count();
        assert_eq!((there, rows[0].kept, rows[0].lost), (left, left, 3 - left), "{act} {minutes}: {rows:?}");
    }
}

/// Someone who loses access writes between the moment a change is made and the moment it is done.
#[test]
fn a_change_notices_what_was_written_while_it_was_signed() {
    let me = |f: &Fixture| [f.d.clone()];
    type Make<'a> = &'a dyn Fn(&mut Fixture, &str) -> LawEvidence;
    let end: Make = &|f, writer| f.account.begin_end_member(writer, &me(f)).unwrap();
    let remove: Make = &|f, writer| {
        f.account.begin_act("device.remove", &json!({"key": writer}), vec![], &me(f), None).unwrap()
    };
    let limit: Make = &|f, writer| {
        let args = json!({"member": writer, "scope": {"notes": "read"}});
        let ends = f.account.act_preview("member.limit", &args).unwrap().value["endsWriting"].clone();
        let evidence = f.account.begin_act("member.limit", &args, vec![], &me(f), None).unwrap();
        evidence.approve_final_sync(ends.as_array().unwrap()).unwrap()
    };
    for make in [end, remove, limit] {
        let (mut f, writer) = with_writer();
        let evidence = make(&mut f, &writer);
        let proofs = f.host.vote(&evidence);
        member_writes(&mut f, &writer, "late", "Late one");
        assert!(f.account.keeps_what_it_lists(&evidence).is_err());
        assert!(f.account.begin_law(evidence.clone(), proofs.clone()).is_err());
        // Nor when it comes in after the change is built.
        let again = make(&mut f, &writer);
        let votes = f.host.vote(&again);
        let action = f.account.begin_law(again, votes).unwrap();
        member_writes(&mut f, &writer, "later", "Later one");
        let signed = f.host.sign(action.steps());
        assert!(f.account.finish(action, signed).is_err());
        assert!(notebooks(&f).contains("Late one") && notebooks(&f).contains("Later one"));
        // On purpose it goes ahead, and nobody holds it off by writing.
        let action = f.account.begin_law(evidence.as_made(), proofs).unwrap();
        run(&mut f.account, &f.host, action);
        assert!(!notebooks(&f).contains("Late one") && !notebooks(&f).contains("Later one"));
    }
}

/// More epochs than one entry holds: the member gets the newest, and upkeep brings the others.
#[test]
fn a_member_let_into_a_long_history_is_sent_it_in_parts() {
    let names: Vec<String> = (10..51).map(|n| format!("part{n}")).collect();
    let mut f = create(&names.iter().map(String::as_str).collect::<Vec<_>>());
    let me = [f.d.clone()];
    while f.account.declared_namespaces()[0]["epoch"].as_u64().unwrap() < 50 {
        let seed = f.host.fresh();
        let next = f.account.begin_rekey(&names, &me, seed).unwrap();
        run(&mut f.account, &f.host, next);
    }
    let reader = f.host.identity(31);
    let mut terms = agent_terms("read");
    terms["records"] = names.iter().map(|ns| json!({"namespace": ns, "access": "read"})).collect();
    admit(&mut f, &reader, "Reader", "agent", terms.clone(), terms);
    let owed = |f: &Fixture| f.account.owed_shares();
    assert_eq!(owed(&f).len(), 50);
    assert!(owed(&f).iter().all(|o| o.epoch <= 2), "the newest come first");
    // The new epochs used up more than half of the day.
    f.account.advance(f.account.now_ms() + 25 * HOUR).unwrap();
    let seed = f.host.fresh();
    let next = f.account.begin_upkeep(&me, seed).unwrap().unwrap();
    run(&mut f.account, &f.host, next);
    assert!(owed(&f).is_empty());
    assert!(holds_key(&f, "part10", 1, &reader) && holds_key(&f, "part50", 50, &reader));

    // Two seals of each: the vault's and the reader's.
    let many: Vec<String> = names.iter().cycle().take(1_500).cloned().collect();
    let parts = f.account.rekey_parts(&many);
    assert_eq!(parts.iter().map(Vec::len).collect::<Vec<_>>(), [1_000, 500]);
}

/// The owner's change that lets in whoever each act's request names, each scanned here.
fn lets_in(f: &Fixture, acts: &[(String, Value)], seed: Option<[u8; 32]>) -> LawEvidence {
    let request = |args: &Value| STANDARD.decode(args["request"].as_str().unwrap()).unwrap();
    let asked = acts.iter().filter(|(_, args)| args.get("request").is_some());
    let by = asked.map(|(_, args)| Admission::Paired(scanned(f, &request(args)))).collect();
    f.account.begin_acts_admitting(acts, by, vec![], std::slice::from_ref(&f.d), seed).unwrap()
}

/// Two members let in by one change share what the entry holds, the newest epochs first.
#[test]
fn members_let_in_together_share_one_entry() {
    let names: Vec<String> = (10..51).map(|n| format!("part{n}")).collect();
    let mut f = create(&names.iter().map(String::as_str).collect::<Vec<_>>());
    let me = [f.d.clone()];
    while f.account.declared_namespaces()[0]["epoch"].as_u64().unwrap() < 30 {
        let seed = f.host.fresh();
        let next = f.account.begin_rekey(&names, &me, seed).unwrap();
        run(&mut f.account, &f.host, next);
    }
    let ask = |f: &Fixture, member: &str, parts: &[String]| {
        let mut terms = agent_terms("read");
        terms["records"] = parts.iter().map(|ns| json!({"namespace": ns, "access": "read"})).collect();
        let request =
            request_for(f, &f.host, member, "Reader", "agent", terms.clone(), f.account.now_ms());
        ("member.add".to_owned(), json!({"request": b64(&request.raw), "terms": terms}))
    };
    let (first, second) = (f.host.identity(31), f.host.identity(32));
    let acts = [ask(&f, &first, &names), ask(&f, &second, &names)];
    let seed = f.host.fresh();
    let evidence = lets_in(&f, &acts, Some(seed));
    sign_law(&mut f, evidence);
    let owed = f.account.owed_shares();
    assert_eq!(owed.len(), 2 * names.len() * 30 - 2_000);
    assert!(owed.iter().all(|o| o.epoch <= 6), "the newest come first");
    assert!(holds_key(&f, "part50", 30, &first) && holds_key(&f, "part50", 30, &second));

    // One that another owner must sign too goes without its shares, which are owed.
    let third = f.host.identity(33);
    let acts = [ask(&f, &third, &names[..1])];
    let seed = f.host.fresh();
    let evidence = lets_in(&f, &acts, Some(seed));
    sign_law(&mut f, evidence.without_shares());
    assert_eq!(f.account.owed_shares().iter().filter(|o| o.member == third).count(), 30);
}

/// New epochs until the signer's day is full, or `most` of them.
fn rekey_notes(f: &mut Fixture, most: usize) {
    for _ in 0..most {
        let seed = f.host.fresh();
        let me = [f.d.clone()];
        let next = f.account.begin_rekey(&["notes".to_owned()], &me, seed).unwrap();
        let signed = f.host.sign(next.steps());
        if let Err(full) = f.account.finish(next, signed) {
            assert!(full.detail().contains("limit is exceeded"), "{full:?}");
            return;
        }
    }
}

/// What upkeep does next, done.
fn upkeep(f: &mut Fixture) -> bool {
    let seed = f.host.fresh();
    let me = [f.d.clone()];
    let Some(next) = f.account.begin_upkeep(&me, seed).unwrap() else {
        return false;
    };
    run(&mut f.account, &f.host, next);
    true
}

#[test]
fn shares_leave_half_of_the_day_for_ending_a_member() {
    let (mut f, writer) = with_writer();
    let reader = f.host.identity(31);
    let terms = agent_terms("read");
    let request =
        request_for(&f, &f.host, &reader, "Reader", "agent", terms.clone(), f.account.now_ms());
    let args = json!({"request": b64(&request.raw), "terms": terms});
    let me = [f.d.clone()];
    let evidence = lets_in(&f, &[("member.add".to_owned(), args)], None);
    sign_law(&mut f, evidence);
    assert_eq!(f.account.owed_shares().len(), 1);
    rekey_notes(&mut f, 32);
    assert!(!upkeep(&mut f), "the share waits");
    let end = f.account.begin_end_member(&writer, &me).unwrap();
    sign_law(&mut f, end);
    // A new epoch does not wait, as long as the day has room for it.
    assert_eq!(f.account.namespaces_to_rekey(), ["notes"]);
    assert!(upkeep(&mut f));
    assert!(f.account.namespaces_to_rekey().is_empty());
    assert!(!upkeep(&mut f), "the share still waits");
    f.account.advance(f.account.now_ms() + 25 * HOUR).unwrap();
    assert!(upkeep(&mut f));
    assert!(f.account.owed_shares().is_empty() && holds_key(&f, "notes", 1, &reader));
}

#[test]
fn a_new_epoch_waits_for_a_day_with_room() {
    let mut f = create(&["notes"]);
    let reader = f.host.identity(31);
    let mut terms = agent_terms("read");
    terms["expires"] = json!(colophon_core::v05::write::format_date(f.account.now_ms() + HOUR));
    admit(&mut f, &reader, "Reader", "agent", terms.clone(), terms);
    rekey_notes(&mut f, 100);
    f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
    assert_eq!(f.account.namespaces_to_rekey(), ["notes"]);
    assert!(!upkeep(&mut f), "the day is full");
    f.account.advance(f.account.now_ms() + 25 * HOUR).unwrap();
    assert!(upkeep(&mut f));
    assert!(f.account.namespaces_to_rekey().is_empty());
}

#[test]
fn new_epochs_leave_a_quarter_of_the_day_for_ending_a_member() {
    let (mut f, writer) = with_writer();
    let reader = f.host.identity(31);
    let mut terms = agent_terms("read");
    terms["expires"] = json!(colophon_core::v05::write::format_date(f.account.now_ms() + HOUR));
    admit(&mut f, &reader, "Reader", "agent", terms.clone(), terms);
    f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
    rekey_notes(&mut f, 48);
    let me = [f.d.clone()];
    let end = f.account.begin_end_member(&writer, &me).unwrap();
    sign_law(&mut f, end);
    assert_eq!(f.account.namespaces_to_rekey(), ["notes"]);
    assert!(!upkeep(&mut f), "the day has room, but not for upkeep");
    f.account.advance(f.account.now_ms() + 25 * HOUR).unwrap();
    assert!(upkeep(&mut f));
    assert!(f.account.namespaces_to_rekey().is_empty());
}

/// Whether the device of `key` does now what the library owes.
fn has_turn(f: &Fixture, key: &str) -> bool {
    f.account.upkeep_turn_ms(key) == Some(f.account.now_ms())
}

/// Whatever is written meanwhile, one device at a time has a turn, and each has one soon.
#[test]
fn the_owners_devices_take_turns_at_upkeep() {
    let mut f = create(&["notes"]);
    let no_device = |f: &Fixture| [&f.k, &f.p].map(|key| f.account.upkeep_turn_ms(key)) == [None, None];
    assert!(has_turn(&f, &f.d) && no_device(&f));
    let (second, third) = (f.host.identity(31), f.host.identity(32));
    for id in [&second, &third] {
        let key = f.host.raw_controller(id, "Phone", &["approve", "control"]);
        do_act(&mut f, "device.add", json!({"key": key, "standing": "owner"}));
        assert_eq!(f.account.upkeep_turn_ms(id), None, "it has no lock of its own");
        let slot = SlotPlan { controllers: vec![id.clone()], label: "Phone".into() };
        let seed = f.host.fresh();
        let add = f.account.begin_add_slot(&f.d, slot, seed).unwrap();
        run(&mut f.account, &f.host, add);
    }
    let all = [f.d.clone(), second, third];
    let (mut turns, mut none) = ([0; 3], 0);
    for minute in 0..150 {
        // Entries that keep arriving put nobody's turn off.
        if minute % 7 == 0 {
            rekey_notes(&mut f, 1);
        }
        let now: Vec<usize> = (0..3).filter(|i| has_turn(&f, &all[*i])).collect();
        assert!(now.len() <= 1 && no_device(&f), "{now:?}");
        match now.first() {
            Some(i) => turns[*i] += 1,
            None => none += 1,
        }
        // The time it is told is when its turn comes.
        for key in &all {
            let at = f.account.upkeep_turn_ms(key).unwrap();
            assert!(at - f.account.now_ms() < 3 * HOUR);
        }
        f.account.advance(f.account.now_ms() + 60_000).unwrap();
    }
    assert!(turns.iter().all(|minutes| *minutes >= 20) && none == 30, "{turns:?} {none}");
    let next = f.account.upkeep_turn_ms(&all[1]).unwrap();
    f.account.advance(next).unwrap();
    assert!(has_turn(&f, &all[1]));
}

/// The other device is gone. One that syncs at a fixed interval still meets its own turn, wherever in a turn it syncs.
#[test]
fn a_regular_sync_meets_its_turn_at_upkeep() {
    let mut f = create(&["notes"]);
    let gone = f.host.identity(31);
    let key = f.host.raw_controller(&gone, "Closed Mac", &["approve", "control"]);
    do_act(&mut f, "device.add", json!({"key": key, "standing": "owner"}));
    let slot = SlotPlan { controllers: vec![gone.clone()], label: "Closed Mac".into() };
    let seed = f.host.fresh();
    let add = f.account.begin_add_slot(&f.d, slot, seed).unwrap();
    run(&mut f.account, &f.host, add);
    for minutes in [10, 20, 30, 60] {
        let (mut met, mut closed) = (0, 0);
        for i in 0..200 {
            // Each sync starts a little later in its turn than the one before.
            f.account.advance(f.account.now_ms() + minutes * 60_000 + 1_000 * (i % 7)).unwrap();
            match (has_turn(&f, &f.d), has_turn(&f, &gone)) {
                (true, false) => met += 1,
                (false, false) => closed += 1,
                (mine, theirs) => assert!(theirs && !mine, "both at once"),
            }
        }
        // Half the turns, less the closed minute at the end of each.
        assert!((60..=100).contains(&met), "every {minutes} minutes: {met} of 200, {closed} closed");
    }
}

/// A passkey asks its person, so what its change leaves owed falls to a key that asks nobody.
#[test]
fn upkeep_falls_to_a_key_that_asks_nobody() {
    let (mut f, writer) = with_writer();
    let passkey = [f.p.clone()];
    let end = f.account.begin_end_member(&writer, &passkey).unwrap();
    sign_law(&mut f, end);
    assert_eq!(f.account.namespaces_to_rekey(), ["notes"]);
    assert!(has_turn(&f, &f.d) && f.account.upkeep_turn_ms(&f.p).is_none());
    assert!(upkeep(&mut f));
    assert!(f.account.namespaces_to_rekey().is_empty());
}

/// A passkey added to a library reads nothing by itself, so it is offered no keys to hand on.
#[test]
fn upkeep_offers_no_keys_to_hand_on_to_one_that_may_not_read() {
    let mut f = create(&["notes"]);
    let mut law = law_in_force(&f);
    law.use_ = colophon_law::Validator::Key(f.d.clone());
    change_law(&mut f, LawChange::Amend(law));
    let reader = f.host.identity(31);
    let terms = agent_terms("read");
    let request = request_for(&f, &f.host, &reader, "Reader", "agent", terms.clone(), f.account.now_ms());
    let acts = [("member.add".to_owned(), json!({"request": b64(&request.raw), "terms": terms}))];
    let seed = f.host.fresh();
    let evidence = lets_in(&f, &acts, Some(seed));
    sign_law(&mut f, evidence.without_shares());
    assert_eq!(f.account.owed_shares().len(), 1);
    let seed = f.host.fresh();
    assert!(f.account.begin_upkeep(std::slice::from_ref(&f.p), seed).unwrap().is_none());
    assert!(upkeep(&mut f));
    assert!(holds_key(&f, "notes", 1, &reader));
}

/// A library with a home and an approver who may give writing for ten days.
fn with_approver() -> (Fixture, String, String) {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    let approver = f.host.identity(54);
    let key = f.host.raw_controller(&approver, "CI", &["approve"]);
    let ends = f.account.now_ms() / 1000 + 10 * 86_400;
    let args = json!({"key": key, "scope": {"notes": "write"}, "expires": ends});
    let me = [f.d.clone()];
    let evidence = f.account.begin_act("approver.add", &args, vec![], &me, None).unwrap();
    sign_law(&mut f, evidence);
    (f, home, approver)
}

/// The approver lets an agent in for nine days, which asked to write.
fn approver_adds(f: &mut Fixture, approver: &str, agent: &str, access: &str) {
    let ends = colophon_core::v05::write::format_date(f.account.now_ms() + 9 * 24 * HOUR);
    let until = |access: &str| {
        let mut terms = agent_terms(access);
        terms["expires"] = json!(ends);
        terms
    };
    let now = f.account.now_ms();
    let request = request_for(f, &f.host, agent, "Agent", "agent", until("write"), now);
    let paired = scanned(f, &request.raw);
    let seed = f.host.fresh();
    let evidence =
        f.account.begin_approve(&request.raw, until(access), &[approver.to_owned()], seed, paired).unwrap();
    sign_law(f, evidence);
}

fn approver_gives(f: &mut Fixture, approver: &str, act: &str, args: Value) {
    let seed = f.host.fresh();
    let evidence = f.account.begin_admit(act, &args, &[approver.to_owned()], Some(seed)).unwrap();
    sign_law(f, evidence);
}

/// The kit starts a recovery that takes the device out, with these acts too. It waits.
fn recovery_waits(f: &mut Fixture, home: &str, more: &[(String, Value)]) -> String {
    let mut acts = vec![("device.remove".to_owned(), json!({"key": f.d}))];
    acts.extend_from_slice(more);
    let kit = [f.k.clone()];
    let evidence = f.account.begin_recovery_acts(&acts, vec![], &kit, None).unwrap();
    sign_law(f, evidence);
    record_head(f, home)
}

/// Enacting the change is refused, and done on purpose it loses this notebook.
fn loses_only_on_purpose(f: &mut Fixture, proposal: &str, title: &str) {
    assert!(notebooks(f).contains(title));
    assert!(f.account.proposal_effects(proposal).unwrap().1);
    let refused = f.account.begin_law_enact(proposal).map(drop).unwrap_err();
    assert!(refused.detail().contains("cancel and propose again"), "{refused:?}");
    let enact = f.account.begin_law_enact_as_signed(proposal).unwrap();
    run(&mut f.account, &f.host, enact);
    assert!(!notebooks(f).contains(title));
}

#[test]
fn a_member_let_in_while_a_recovery_waits_is_lost_only_on_purpose() {
    let (mut f, home, approver) = with_approver();
    let proposal = recovery_waits(&mut f, &home, &[]);
    let agent = f.host.identity(55);
    approver_adds(&mut f, &approver, &agent, "write");
    member_writes(&mut f, &agent, "b1", "Plans");
    f.account.advance(f.account.now_ms() + 30 * 24 * HOUR).unwrap();
    loses_only_on_purpose(&mut f, &proposal, "Plans");
}

#[test]
fn writing_given_for_a_time_that_is_over_is_lost_only_on_purpose() {
    let (mut f, home, approver) = with_approver();
    let agent = f.host.identity(55);
    approver_adds(&mut f, &approver, &agent, "read");
    let limit = json!({"member": agent, "scope": {"notes": "read"}});
    let proposal = recovery_waits(&mut f, &home, &[("member.limit".to_owned(), limit)]);
    let args = json!({"member": agent, "records": [{"namespace": "notes", "access": "write"}]});
    approver_gives(&mut f, &approver, "member.access", args);
    member_writes(&mut f, &agent, "b1", "Plans");
    // By now neither the approver nor the agent has any access left.
    f.account.advance(f.account.now_ms() + 30 * 24 * HOUR).unwrap();
    loses_only_on_purpose(&mut f, &proposal, "Plans");
}

/// A change that sets an end takes effect after that end too, unless someone wrote past it.
#[test]
fn an_end_that_passed_while_the_change_waited_does_not_hold_it_up() {
    for past_the_end in [false, true] {
        let (mut f, writer) = with_writer();
        let home = appoint_home(&mut f);
        delay_changes(&mut f, 3_600);
        let until = (f.account.now_ms() + 2 * HOUR) / 1000;
        let args = json!({"member": writer, "scope": {"notes": "write"}, "expires": until});
        assert!(do_act(&mut f, "member.limit", args));
        let proposal = record_head(&mut f, &home);
        f.account.advance(f.account.now_ms() + HOUR).unwrap();
        member_writes(&mut f, &writer, "b2", "Second");
        f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
        if past_the_end {
            member_writes(&mut f, &writer, "b3", "Third");
            loses_only_on_purpose(&mut f, &proposal, "Third");
        } else {
            let enact = f.account.begin_law_enact(&proposal).unwrap();
            run(&mut f.account, &f.host, enact);
        }
        assert_eq!(shown(&f), [true, true, false]);
    }
}

const LISTEN: &str = "listening.podcasts";

/// A device that plays episodes, with its last position in one.
fn with_player() -> (Fixture, String) {
    let mut f = create(&[LISTEN]);
    let player = f.host.identity(30);
    let terms = json!({"records": [{"namespace": LISTEN, "access": "write"}]});
    admit(&mut f, &player, "Player", "device", terms.clone(), terms);
    plays(&mut f, &player, 10.0);
    assert_eq!(place(&f), Some(10.0));
    (f, player)
}

/// The player moves its live position, and the owner takes it in.
fn plays(f: &mut Fixture, player: &str, seconds: f64) {
    let session = member_session(f, player);
    let payload = json!({"id": "e1", "show": "show", "seconds": seconds});
    let seed = f.host.fresh();
    let action = session.begin_write(LISTEN, "position", payload, Level::Write, seed).unwrap().unwrap();
    // The same operation, in a slot: the stamp is outside what the ciphertext vouches for.
    let mut body: Value = serde_json::from_slice(action.steps()[0].body()).unwrap();
    let slot = colophon_core::protocol::live_slot_name("e1");
    body["live"] = json!({"account": body["account"], "slot": slot, "generation": body["clock"],
        "operationID": body["id"]});
    let body = canonical(&body).unwrap();
    let signature = f.host.ids[player].sign(&body);
    let position = HeldRecord {
        path: format!("state/{player}/{LISTEN}/{slot}.json"),
        bytes: canonical(&json!({"body": b64(&body), "signature": b64(&signature)})).unwrap(),
    };
    let now = f.account.now_ms();
    f.account.merge_live(vec![position], now).unwrap();
    assert_eq!(f.account.live_heads().len(), 1);
}

/// Where the library says the episode was left.
fn place(f: &Fixture) -> Option<f64> {
    match f.account.query(LISTEN, "episode", json!({"id": "e1"})).unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value["value"]["row"]["seconds"].as_f64(),
        _ => None,
    }
}

#[test]
fn a_member_that_ends_keeps_its_last_position() {
    let me = |f: &Fixture| [f.d.clone()];
    type Make<'a> = &'a dyn Fn(&Fixture, &str) -> LawEvidence;
    let end: Make = &|f, player| f.account.begin_end_member(player, &me(f)).unwrap();
    let remove: Make = &|f, player| {
        f.account.begin_act("device.remove", &json!({"key": player}), vec![], &me(f), None).unwrap()
    };
    let leave: Make = &|f, player| {
        let account = f.account.id().as_str().to_owned();
        let change = LawChange::Leave { account, grant: player.to_owned() };
        f.account.begin_law_evidence(change, vec![], &[player.to_owned()]).unwrap()
    };
    for make in [end, remove, leave] {
        let (mut f, player) = with_player();
        let evidence = make(&f, &player);
        assert_eq!(evidence.copies().len(), 1);
        // One that moves on meanwhile is noticed. The one before is stored by now, so that the
        // next has a later clock.
        let (records, now) = (evidence.copies().to_vec(), f.account.now_ms());
        f.account.merge(Incoming { objects: Objects::default(), records }, now).unwrap();
        plays(&mut f, &player, 20.0);
        assert!(f.account.keeps_what_it_lists(&evidence).is_err());
        let evidence = make(&f, &player);
        sign_law(&mut f, evidence);
        assert!(f.account.live_heads().is_empty());
        assert_eq!(place(&f), Some(20.0));
    }
}

#[test]
fn a_position_that_moves_while_a_removal_waits_stops_it() {
    let (mut f, player) = with_player();
    let home = appoint_home(&mut f);
    delay_changes(&mut f, 3_600);
    assert!(do_act(&mut f, "device.remove", json!({"key": player})));
    let proposal = record_head(&mut f, &home);
    f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
    // The change stored the position it lists.
    assert!(f.account.begin_law_enact(&proposal).is_ok());
    plays(&mut f, &player, 20.0);
    assert!(f.account.begin_law_enact(&proposal).is_err());
    let enact = f.account.begin_law_enact_as_signed(&proposal).unwrap();
    run(&mut f.account, &f.host, enact);
    assert_eq!(place(&f), Some(10.0));
}

fn leave(f: &mut Fixture, grant: &str, holder: &str) {
    let change = LawChange::Leave { account: f.account.id().as_str().into(), grant: grant.into() };
    let evidence =
        f.account.begin_law_evidence(change, vec![], &[holder.to_owned()]).unwrap();
    sign_law(f, evidence);
}

#[test]
fn a_member_that_leaves_stops_reading_and_keeps_what_it_wrote() {
    let (mut f, writer) = with_writer();
    let (law, revision) = (law_in_force(&f), f.account.law_revision());
    let mut late = member_session(&f, &writer);
    let late = write_note(&mut late, &mut f.host, "late", "Too late");
    leave(&mut f, &writer, &writer);
    assert_eq!(f.account.law_revision(), revision);
    assert!(f.account.members().iter().all(|m| m.member.id != writer || m.readable.is_empty()));
    assert_eq!(f.account.namespaces_to_rekey(), ["notes"]);
    let now = f.account.now_ms();
    f.account.merge(Incoming { objects: Objects::default(), records: late.records }, now).unwrap();
    assert!(notebooks(&f).contains("Plans") && !notebooks(&f).contains("Too late"));

    // What a device stored says so too, and a law that still lists the grant changes nothing.
    let stored = Persisted::checkpoint(f.account.objects(), &Persisted::default(), now);
    let verdict = verify_history(&Objects::default(), &stored, now);
    assert!(!verdict.state.unwrap().member_granted_at(&writer, false, now));
    change_law(&mut f, LawChange::Amend(law));
    assert!(f.account.members().iter().all(|m| m.member.id != writer || m.readable.is_empty()));
    assert!(notebooks(&f).contains("Plans"));
}

/// A change that leaves the grant and takes only its act `member` away ends the member as one
/// that takes the grant does: what it wrote is kept, and nothing later is let in.
#[test]
fn a_member_whose_grant_stays_without_the_act_keeps_what_it_wrote() {
    let (mut f, writer) = with_writer();
    let mut late = member_session(&f, &writer);
    let late = write_note(&mut late, &mut f.host, "late", "Too late");
    let mut law = law_in_force(&f);
    let grant = law.grants.iter_mut().find(|g| g.id == writer).unwrap();
    grant.acts = vec!["publish".into()];
    change_law(&mut f, LawChange::Amend(law));
    assert!(law_in_force(&f).grants.iter().any(|g| g.id == writer), "the grant stays");
    assert!(f.account.members().iter().all(|m| m.member.id != writer || m.readable.is_empty()));
    assert_eq!(f.account.namespaces_to_rekey(), ["notes"]);
    let now = f.account.now_ms();
    f.account.merge(Incoming { objects: Objects::default(), records: late.records }, now).unwrap();
    assert!(notebooks(&f).contains("Plans") && !notebooks(&f).contains("Too late"));
}

/// A change may leave a member's grant and still make it hold nothing. What it says is kept of
/// the member's writing stays, nothing later is let in, and the member is back with the old law.
#[test]
fn writing_is_kept_when_a_change_leaves_a_grant_that_holds_nothing() {
    use colophon_law::{Level, Validator};
    type Change = fn(&mut colophon_law::Law, &str, &str);
    let changes: [(&str, Change); 4] = [
        ("held by nobody", |law, id, _| grant_of(law, id).holder = Validator::Nobody),
        ("held by another", |law, id, owner| grant_of(law, id).holder = Validator::Key(owner.into())),
        ("only for owners", |law, _, _| {
            law.levels.insert("member".into(), Level::Amend);
        }),
        ("out of reach", |law, id, _| {
            law.levels.insert("member".into(), Level::Sensitive);
            grant_of(law, id).reach = Level::Use;
        }),
    ];
    for (what, change) in changes {
        let (mut f, writer) = with_writer();
        let mut late = member_session(&f, &writer);
        let late = write_note(&mut late, &mut f.host, "late", "Too late");
        let before = law_in_force(&f);
        let mut law = before.clone();
        change(&mut law, &writer, &f.d);
        let ends = f.account.law_preview(&law).unwrap().value["endsWriting"].clone();
        let me = std::slice::from_ref(&f.d);
        let evidence = f.account.begin_law_evidence(LawChange::Amend(law), vec![], me).unwrap();
        sign_law(&mut f, evidence.approve_final_sync(ends.as_array().unwrap()).unwrap());
        assert!(notebooks(&f).contains("Plans"), "{what}");
        let now = f.account.now_ms();
        f.account.merge(Incoming { objects: Objects::default(), records: late.records }, now).unwrap();
        assert!(notebooks(&f).contains("Plans") && !notebooks(&f).contains("Too late"), "{what}");
        assert!(f.account.members().iter().all(|m| m.member.id != writer || m.readable.is_empty()), "{what}");
        assert_eq!(f.account.namespaces_to_rekey(), ["notes"], "{what}");
        change_law(&mut f, LawChange::Amend(before));
        assert!(notebooks(&f).contains("Plans") && !notebooks(&f).contains("Too late"), "{what}");
        member_writes(&mut f, &writer, "b3", "Back");
        assert!(notebooks(&f).contains("Back"), "{what}");
    }
}

/// The law with one owner, whose key comes in with it.
fn owned_by(f: &Fixture, owner: &str) -> colophon_law::Law {
    let mut law = law_in_force(f);
    let key = colophon_law::Validator::Key(owner.into());
    for own in law.grants.iter_mut().filter(|g| g.id.starts_with("colophon.") || g.id == "helper") {
        own.holder = key.clone();
    }
    (law.use_, law.sensitive, law.amend) = (key.clone(), key.clone(), key);
    law
}

fn changes(f: &mut Fixture, change: LawChange, keys: &[&str], signer: &str) {
    let keys = keys.iter().map(|id| f.host.raw_controller(id, "Key", &["approve", "control"])).collect();
    let evidence = f.account.begin_law_evidence(change, keys, &[signer.to_owned()]).unwrap();
    sign_law(f, evidence);
}

/// The vault gets a new seed, sealed to this key alone, and then the key's own slot.
fn takes_the_vault(f: &mut Fixture, owner: &str) {
    let own = |label: &str| SlotPlan { controllers: vec![owner.to_owned()], label: label.into() };
    let (seed, entropy) = (f.host.fresh(), f.host.fresh());
    let rotate = f.account.begin_rotate_vault(owner, seed, Some(vec![own("New")]), entropy).unwrap();
    run(&mut f.account, &f.host, rotate);
    let seed = f.host.fresh();
    let rekey = f.account.begin_rekey(&["notes".into()], &[owner.to_owned()], seed).unwrap();
    run(&mut f.account, &f.host, rekey);
    let entropy = f.host.fresh();
    let slot = f.account.begin_add_slot(owner, own("Another"), entropy).unwrap();
    run(&mut f.account, &f.host, slot);
    assert_eq!(slots_of(f, owner), 2);
}

fn slots_of(f: &Fixture, id: &str) -> usize {
    let slots = f.account.slots().unwrap();
    slots.iter().filter(|s| s.controllers.iter().any(|(c, _)| c == id)).count()
}

#[test]
fn the_seventieth_owner_key_gets_into_the_vault_like_the_first() {
    let mut f = create(&["notes"]);
    let mut last = f.d.clone();
    for n in 100..170 {
        let next = f.host.identity(n);
        let law = owned_by(&f, &next);
        changes(&mut f, LawChange::Amend(law), &[&next], &last);
        last = next;
        f.account.advance(f.account.now_ms() + HOUR).unwrap();
    }
    takes_the_vault(&mut f, &last);
    // The keys the library was founded with, and those its law names.
    assert!(f.account.controllers().len() <= 4);
}

/// A key the law knew in another part comes to own the library: it opens the vault like any owner.
#[test]
fn a_key_the_law_had_already_gets_into_the_vault_once_it_owns_the_library() {
    use colophon_law::{Grant, Level, Validator};
    type Part = fn(&mut colophon_law::Law, Validator);
    let parts: [(&str, Part); 3] = [
        ("recovery", |law, key| law.recovery = key),
        ("veto", |law, key| law.veto = key),
        ("a grant", |law, holder| law.grants.push(Grant {
            id: "helper".into(), holder, acts: vec!["publish".into()], pass_on: false, reach: Level::Use,
            expires: None, since: 0, cap: None, budget: None,
        })),
    ];
    for (what, part) in parts {
        let mut f = create(&["notes"]);
        let (owner, key) = (f.d.clone(), f.host.identity(60));
        let mut law = law_in_force(&f);
        part(&mut law, Validator::Key(key.clone()));
        changes(&mut f, LawChange::Amend(law), &[&key], &owner);
        let own = SlotPlan { controllers: vec![key.clone()], label: "Early".into() };
        let entropy = f.host.fresh();
        assert!(f.account.begin_add_slot(&key, own.clone(), entropy).is_err(), "{what}");

        let mut law = law_in_force(&f);
        let both = Validator::AtLeast(1, vec![law.amend.clone(), Validator::Key(key.clone())]);
        law.amend = both;
        changes(&mut f, LawChange::Amend(law), &[], &owner);
        let entropy = f.host.fresh();
        let slot = f.account.begin_add_slot(&key, own, entropy).unwrap();
        run(&mut f.account, &f.host, slot);
        assert_eq!(slots_of(&f, &key), 1, "{what}");

        let law = owned_by(&f, &key);
        changes(&mut f, LawChange::Amend(law), &[], &key);
        takes_the_vault(&mut f, &key);
    }
}

#[test]
fn a_key_that_recovers_the_library_opens_its_vault() {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    let (owner, key) = (f.d.clone(), f.host.identity(60));
    let mut law = law_in_force(&f);
    law.recovery = colophon_law::Validator::Key(key.clone());
    changes(&mut f, LawChange::Amend(law), &[&key], &owner);
    let law = owned_by(&f, &key);
    changes(&mut f, LawChange::ProposeRecovery(law), &[], &key);
    let proposal = record_head(&mut f, &home);
    f.account.advance(f.account.now_ms() + 30 * 24 * HOUR).unwrap();
    let enact = f.account.begin_law_enact(&proposal).unwrap();
    run(&mut f.account, &f.host, enact);
    takes_the_vault(&mut f, &key);
}

/// Add an owner and give it its own way into the vault.
fn second_owner(f: &mut Fixture, id: &str) {
    let mut law = law_in_force(f);
    let key = colophon_law::Validator::Key(id.into());
    law.amend = colophon_law::Validator::AtLeast(1, vec![law.amend.clone(), key]);
    let (owner, known) = (f.d.clone(), f.account.controllers().iter().any(|c| c.id == id));
    let brought = [id];
    changes(f, LawChange::Amend(law), if known { &[] } else { &brought }, &owner);
    let own = SlotPlan { controllers: vec![id.to_owned()], label: "Own".into() };
    let entropy = f.host.fresh();
    let slot = f.account.begin_add_slot(id, own, entropy).unwrap();
    run(&mut f.account, &f.host, slot);
    assert_eq!(slots_of(f, id), 1);
}

/// Where owners decide together, a key that opens the vault can go as long as those that stay can
/// make a new vault together.
#[test]
fn owners_who_decide_together_replace_the_vault_together() {
    use colophon_law::Validator::{self, Key};
    let mut f = create(&["notes"]);
    let (owner, second, third) = (f.d.clone(), f.host.identity(60), f.host.identity(61));
    second_owner(&mut f, &second);
    second_owner(&mut f, &third);
    let all = || vec![Key(owner.clone()), Key(second.clone()), Key(third.clone())];
    let mut law = owned_by(&f, &owner);
    law.use_ = Validator::AtLeast(1, all());
    law.sensitive = Validator::AtLeast(2, all());
    law.amend = Validator::AtLeast(2, all());
    changes(&mut f, LawChange::Amend(law), &[], &owner);
    let way = |id: &str| SlotPlan { controllers: vec![id.to_owned()], label: "Own".into() };
    let two = [owner.clone(), second.clone()];
    let (seed, entropy) = (f.host.fresh(), f.host.fresh());
    let rotate = |f: &Fixture, by: &[String], ways: &[&str]| {
        f.account.begin_rotate_vault_with_signers(by, seed, Some(ways.iter().map(|id| way(id)).collect()), entropy)
    };
    if f.account.notices(0, &BTreeSet::new(), &[]).vault_retiring {
        let action = rotate(&f, &two, &[&owner, &second, &third]).unwrap();
        run(&mut f.account, &f.host, action);
    }
    assert_eq!(slots_of(&f, &third), 1);

    // A host that can't collect their signatures writes no removal it couldn't finish.
    let remove = json!({"key": third});
    assert!(f.account.begin_act("key.remove", &remove, vec![], &two, None).is_err());
    f.account.makes_vaults_together();
    let evidence = f.account.begin_act("key.remove", &remove, vec![], &two, None).unwrap();
    sign_law(&mut f, evidence);
    assert!(f.account.notices(0, &BTreeSet::new(), &[]).vault_retiring);
    let (seed, entropy) = (f.host.fresh(), f.host.fresh());
    let rotate = |by: &[String]| {
        f.account.begin_rotate_vault_with_signers(by, seed, Some(vec![way(&owner), way(&second)]), entropy)
    };
    assert!(rotate(&two[..1]).is_err(), "one alone may not");
    let action = rotate(&two).unwrap();
    run(&mut f.account, &f.host, action);
    assert!(!f.account.notices(0, &BTreeSet::new(), &[]).vault_retiring);
    assert_eq!((slots_of(&f, &owner), slots_of(&f, &second), slots_of(&f, &third)), (1, 1, 0));

    // Of the two that are left neither can go: the other alone could make no vault.
    let refused = f.account.begin_act("key.remove", &json!({"key": second}), vec![], &two, None);
    assert!(refused.is_err());
}

/// A second signature that the law doesn't ask of a change to the vault takes nothing from it, and
/// one by the same key adds nothing.
#[test]
fn an_entry_for_the_vault_may_have_two_signers() {
    use colophon_law::Validator;
    let mut f = create(&["notes"]);
    let (first, owner, second) = (f.d.clone(), f.host.identity(60), f.host.identity(61));
    // Who could open the vault is out, so the next owners give it a new seed.
    let mut law = owned_by(&f, &owner);
    law.amend = Validator::AtLeast(1, vec![law.amend.clone(), Validator::Key(second.clone())]);
    changes(&mut f, LawChange::Amend(law), &[&owner, &second], &first);
    let own = SlotPlan { controllers: vec![owner.clone()], label: "New".into() };
    let (seed, entropy) = (f.host.fresh(), f.host.fresh());
    let rotate = f.account.begin_rotate_vault(&owner, seed, Some(vec![own]), entropy).unwrap();
    let steps = rotate.steps().to_vec();
    assert_eq!(steps.len(), 1);
    let also = STANDARD.encode(f.host.ids[&second].sign(steps[0].body()));
    let before = f.account.objects().clone();
    run(&mut f.account, &f.host, rotate);
    let entries = &f.account.objects().entries;
    let written = entries.iter().find(|e| !before.entries.contains(e)).unwrap().clone();
    let standing = |entry: Vec<u8>| {
        let mut objects = before.clone();
        objects.entries.push(entry);
        verify_history(&objects, &Persisted::default(), f.account.now_ms()).branch.len()
    };
    let without = verify_history(&before, &Persisted::default(), f.account.now_ms()).branch.len();
    assert_eq!(standing(written.clone()), without + 1);
    let mut two: Value = serde_json::from_slice(&written).unwrap();
    assert!(String::from_utf8(STANDARD.decode(two["body"].as_str().unwrap()).unwrap()).unwrap().contains(r#""kind":"vault""#));
    let mut twice = two.clone();
    two["cosignatures"] = json!([{"signer": second, "signature": also}]);
    assert_eq!(standing(canonical(&two).unwrap()), without + 1);
    twice["cosignatures"] = json!([{"signer": owner, "signature": twice["signature"]}]);
    assert_eq!(standing(canonical(&twice).unwrap()), without);
}

#[test]
fn a_library_with_an_owner_added_later_can_be_closed() {
    let mut f = create(&["notes"]);
    let (owner, second) = (f.d.clone(), f.host.identity(60));
    second_owner(&mut f, &second);
    let closed = colophon_law::Law::single(colophon_law::Validator::Nobody);
    changes(&mut f, LawChange::Amend(closed), &[], &owner);
    // It opens as before, for whoever could open it.
    let slots = f.account.slots().unwrap().len();
    let mut again = Account::open(f.account.objects().clone(), f.account.records().to_vec(), None,
        Identity::Controller(second), f.account.now_ms()).unwrap();
    assert_eq!(again.slots().unwrap().len(), slots);
    let inputs = again.begin_unlock_slot(slots - 1).unwrap();
    again.finish_unlock_slot(slots - 1, &f.host.answer_unlock(&inputs)).unwrap();
    assert!(again.is_unlocked());
}

#[test]
fn a_key_that_acts_only_with_another_does_not_stand_in_the_vaults_way() {
    use colophon_law::Validator;
    let mut f = create(&["notes"]);
    let (owner, second) = (f.d.clone(), f.host.identity(60));
    let both = || Validator::both(Validator::Key(owner.clone()), Validator::Key(second.clone()));
    let mut law = law_in_force(&f);
    law.use_ = both();
    changes(&mut f, LawChange::Amend(law), &[&second], &owner);
    let own = SlotPlan { controllers: vec![owner.clone()], label: "Another".into() };
    let entropy = f.host.fresh();
    let before = slots_of(&f, &owner);
    let slot = f.account.begin_add_slot(&owner, own.clone(), entropy).unwrap();
    run(&mut f.account, &f.host, slot);
    assert_eq!(slots_of(&f, &owner), before + 1);
    let mut law = owned_by(&f, &owner);
    (law.recovery, law.use_) = (Validator::Nobody, both());
    changes(&mut f, LawChange::Amend(law), &[], &owner);
    let (seed, entropy) = (f.host.fresh(), f.host.fresh());
    let rotate = f.account.begin_rotate_vault(&owner, seed, Some(vec![own]), entropy).unwrap();
    run(&mut f.account, &f.host, rotate);
}

#[test]
fn writing_that_comes_in_before_an_enactment_is_finished_stops_it() {
    let (mut f, writer) = with_writer();
    let home = appoint_home(&mut f);
    delay_changes(&mut f, 3_600);
    assert!(do_act(&mut f, "device.remove", json!({"key": writer})));
    let proposal = record_head(&mut f, &home);
    f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
    let (prepared, as_signed) = (
        f.account.begin_law_enact(&proposal).unwrap(),
        f.account.begin_law_enact_as_signed(&proposal).unwrap(),
    );
    member_writes(&mut f, &writer, "b2", "Later");
    let signatures = f.host.sign(prepared.steps());
    let refused = f.account.finish(prepared, signatures).map(drop).unwrap_err();
    assert!(refused.detail().contains("wrote during the delay"), "{refused:?}");
    assert!(notebooks(&f).contains("Later"));
    run(&mut f.account, &f.host, as_signed);
    assert!(notebooks(&f).contains("Plans") && !notebooks(&f).contains("Later"));
}

fn grant_of<'a>(law: &'a mut colophon_law::Law, id: &str) -> &'a mut colophon_law::Grant {
    law.grants.iter_mut().find(|g| g.id == id).unwrap()
}

#[test]
fn a_member_that_leaves_does_not_block_a_change_that_waits_for_it() {
    let (mut f, writer) = with_writer();
    let home = appoint_home(&mut f);
    let limit = json!({"member": writer, "scope": {"notes": "read"}});
    let ends = f.account.act_preview("member.limit", &limit).unwrap().value["endsWriting"].clone();
    let longer = colophon_core::v05::write::format_date(f.account.now_ms() + 60 * 24 * HOUR);
    let evidence = f
        .account
        .begin_recovery_acts(
            &[
                ("member.limit".to_owned(), limit),
                ("member.access".to_owned(), json!({"member": writer, "expires": longer})),
            ],
            vec![],
            std::slice::from_ref(&f.k),
            None,
        )
        .unwrap()
        .approve_final_sync(ends.as_array().unwrap())
        .unwrap();
    sign_law(&mut f, evidence);
    let proposal = record_head(&mut f, &home);
    leave(&mut f, &writer, &writer);

    f.account.advance(f.account.now_ms() + 30 * 24 * HOUR).unwrap();
    let enact = f.account.begin_law_enact(&proposal).unwrap();
    run(&mut f.account, &f.host, enact);
    let now = f.account.now_ms();
    let state = RecordAuthority::from_objects(f.account.objects(), now).unwrap();
    assert!(!state.state().member_granted_at(&writer, false, now));
    assert!(notebooks(&f).contains("Plans"));
}

#[test]
fn an_app_that_gives_up_its_grant_keeps_what_its_key_wrote() {
    let (mut f, writer) = with_writer();
    let app = json!({"keys": [writer], "nonce": "app", "scope": {"notes": "write"}});
    do_act(&mut f, "app.add", app);
    member_writes(&mut f, &writer, "b2", "From the app");
    let law = law_in_force(&f);
    let grant = law.grants.iter().find(|g| g.id.starts_with("app:")).unwrap().id.clone();
    leave(&mut f, &grant, &writer);
    assert_eq!(f.account.namespaces_to_rekey(), ["notes"]);
    let shown = notebooks(&f);
    assert!(shown.contains("Plans") && shown.contains("From the app"));
    assert!(f.account.members().iter().any(|m| m.member.id == writer && m.writable.is_empty()));
}

#[test]
fn an_app_that_gives_up_its_grant_does_not_block_a_change_that_waits_for_it() {
    let (mut f, _) = with_writer();
    let home = appoint_home(&mut f);
    let key = f.host.identity(31);
    admit(&mut f, &key, "App", "app", agent_terms("write"), agent_terms("write"));
    do_act(&mut f, "app.add", json!({"keys": [key], "nonce": "app", "scope": {"notes": "write"}}));
    member_writes(&mut f, &key, "b2", "From the app");
    let given = law_in_force(&f).grants.into_iter().find(|g| g.id.starts_with("app:")).unwrap();
    let (grant, app) = (given.id, given.holder.accounts().remove(0).0);
    delay_changes(&mut f, 3_600);

    let limit = json!({"account": app, "scope": {"notes": "read"}});
    let ends = f.account.act_preview("app.access", &limit).unwrap().value["endsWriting"].clone();
    assert!(!ends.as_array().unwrap().is_empty());
    let evidence = f
        .account
        .begin_act("app.access", &limit, vec![], std::slice::from_ref(&f.d), None)
        .unwrap()
        .approve_final_sync(ends.as_array().unwrap())
        .unwrap();
    sign_law(&mut f, evidence);
    let proposal = record_head(&mut f, &home);
    leave(&mut f, &grant, &key);

    f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
    let enact = f.account.begin_law_enact(&proposal).unwrap();
    run(&mut f.account, &f.host, enact);
    assert!(notebooks(&f).contains("From the app"));
}

/// Another device may have dated the last entry a little ahead of this one's clock.
#[test]
fn a_clock_a_little_behind_still_ends_a_member_and_makes_the_next_key() {
    let (mut f, writer) = with_writer();
    let reader = f.host.identity(31);
    admit(&mut f, &reader, "Reader", "agent", agent_terms("read"), agent_terms("read"));
    let mut law = law_in_force(&f);
    law.levels.insert("member.remove".into(), colophon_law::Level::Sensitive);
    f.account.advance(f.account.now_ms() + 30_000).unwrap();
    change_law(&mut f, LawChange::Amend(law));

    let late = f.account.now_ms() - 30_000;
    let mut behind = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.d.clone()),
        late,
        &data_modules::registry(),
    )
    .unwrap();
    let inputs = behind.begin_unlock_slot(0).unwrap();
    behind.finish_unlock_slot(0, &f.host.answer_unlock(&inputs)).unwrap();
    f.account = behind;
    assert_eq!(f.account.now_ms(), late);

    let me = [f.d.clone()];
    let end = f.account.begin_end_member(&writer, &me).unwrap();
    sign_law(&mut f, end);
    let seed = f.host.fresh();
    let next = f.account.begin_upkeep(&me, seed).unwrap().expect("a new key is due");
    run(&mut f.account, &f.host, next);
    assert!(holds_key(&f, "notes", 2, &reader) && !holds_key(&f, "notes", 2, &writer));
    assert_eq!(f.account.now_ms(), late, "the clock is still behind");
    let seed = f.host.fresh();
    let parts = f.account.shares_again(&reader).unwrap();
    assert_eq!(parts, [[("notes".to_owned(), 1), ("notes".to_owned(), 2)]]);
    let again = f.account.begin_share_again(&reader, &parts[0], &me, seed).unwrap();
    run(&mut f.account, &f.host, again);
    let ends = f.account.begin_end_sessions(&reader, &me).unwrap();
    run(&mut f.account, &f.host, ends);
}

/// The keys to share again are asked for at the time the entry that shares them will carry, which
/// is the last entry's when this device's clock is behind it.
#[test]
fn an_app_whose_time_ran_out_by_the_last_entry_is_given_no_key_again() {
    let (mut f, _) = with_writer();
    let key = f.host.identity(31);
    admit(&mut f, &key, "App", "app", agent_terms("write"), agent_terms("write"));
    do_act(&mut f, "app.add", json!({"keys": [key], "nonce": "app", "scope": {"notes": "write"}}));
    let mut law = law_in_force(&f);
    let ends = f.account.now_ms() / 1000 + 3_600;
    law.grants.iter_mut().find(|g| g.id.starts_with("app:")).unwrap().expires = Some(ends as u64);
    change_law(&mut f, LawChange::Amend(law));
    let me = [f.d.clone()];
    let parts = f.account.shares_again(&key).unwrap();
    assert_eq!(parts, [[("notes".to_owned(), 1)]]);

    f.account.advance(ends * 1000 + 10_000).unwrap();
    let mut law = law_in_force(&f);
    law.levels.insert("member.remove".into(), colophon_law::Level::Sensitive);
    change_law(&mut f, LawChange::Amend(law));
    f.account = Account::open_with_modules(
        f.account.objects().clone(),
        vec![],
        None,
        Identity::Controller(f.d.clone()),
        ends * 1000 - 10_000,
        &data_modules::registry(),
    )
    .unwrap();
    let inputs = f.account.begin_unlock_slot(0).unwrap();
    f.account.finish_unlock_slot(0, &f.host.answer_unlock(&inputs)).unwrap();

    let refused = f.account.shares_again(&key).unwrap_err();
    assert!(refused.detail().contains("reads nothing here"), "{refused:?}");
    let refused = f.account.begin_share_again(&key, &parts[0], &me, f.host.fresh()).unwrap_err();
    assert!(refused.detail().contains("may not read that part"), "{refused:?}");
}

#[test]
fn a_change_after_a_member_ended_does_not_say_it_comes_back() {
    let (mut f, writer) = with_writer();
    let mut law = law_in_force(&f);
    law.levels.insert("member.remove".into(), colophon_law::Level::Sensitive);
    change_law(&mut f, LawChange::Amend(law));
    let me = [f.d.clone()];
    let end = f.account.begin_end_member(&writer, &me).unwrap();
    sign_law(&mut f, end);

    let args = json!({"key": f.host.identity(77), "services": {"https://deploy.example": ["deploy"]},
        "expires": f.account.now_ms() / 1000 + 86_400});
    let key = f.host.raw_controller(args["key"].as_str().unwrap(), "CI", &["approve"]);
    let mut args = args;
    args["key"] = key;
    let evidence = f.account.begin_act("approver.add", &args, vec![], &me, None).unwrap();
    let LawChange::Amend(next) = evidence.change().clone() else { panic!("in force at once") };
    assert!(next.grants.iter().any(|g| g.id == writer), "the law as written still lists it");
    for view in [
        f.account.law_preview(&next).unwrap(),
        f.account.law_change_preview(&evidence).unwrap(),
        f.account.act_preview("approver.add", &args).unwrap(),
    ] {
        assert!(view.text.contains("deploy.example"), "{}", view.text);
        let said = view.value.to_string();
        assert!(!said.contains(&writer) && !view.text.contains(&writer), "{said}\n{}", view.text);
    }
    sign_law(&mut f, evidence);
    assert!(f.account.members().iter().all(|m| m.member.id != writer || m.member.revoked_at.is_some()));
}

/// Giving access never ends any: an earlier end is refused, with what comes beside it.
#[test]
fn giving_more_with_an_earlier_end_is_refused() {
    let (mut f, writer) = with_writer();
    let date = |f: &Fixture, hours: i64| colophon_core::v05::write::format_date(f.account.now_ms() + hours * HOUR);
    limit_writer(&mut f, &writer, 48, "write");
    let give = |f: &Fixture, end: String| {
        let args = json!({"member": writer, "records": [{"namespace": "notes", "access": "write"}], "expires": end});
        f.account.begin_act("member.access", &args, vec![], std::slice::from_ref(&f.d), Some([7; 32]))
    };
    let refused = give(&f, date(&f, 24)).expect_err("an earlier end");
    assert!(refused.detail().contains("before its access ends now"), "{refused:?}");
    let later = give(&f, date(&f, 72)).unwrap();
    sign_law(&mut f, later);
}

/// The end is compared to the millisecond, and in a batch with what the acts before it leave.
#[test]
fn an_earlier_end_is_judged_where_the_act_stands() {
    let (mut f, writer) = with_writer();
    limit_writer(&mut f, &writer, 48, "write");
    let now = f.account.now_ms();
    let end = now + 48 * HOUR;
    let date = colophon_core::v05::write::format_date;
    let limit = |hours: i64| {
        ("member.limit".to_owned(), json!({"member": writer, "scope": {"notes": "read"}, "expires": (now + hours * HOUR) / 1000}))
    };
    let give = |end: i64| {
        ("member.access".to_owned(), json!({"member": writer, "records": [{"namespace": "notes", "access": "write"}], "expires": date(end)}))
    };
    let sign = |acts: &[(String, serde_json::Value)]| f.account.begin_acts(acts, vec![], std::slice::from_ref(&f.d), Some([7; 32])).map(drop);
    let early = |r: colophon_core::v05::Result<()>| r.unwrap_err().detail().contains("before its access ends now");
    assert!(early(sign(&[give(end / 1000 * 1000 - 500)])), "half a second is sooner too");
    sign(&[limit(24), give(now + 36 * HOUR)]).expect("later than the limit before it");
    assert!(early(sign(&[limit(96), give(now + 72 * HOUR)])), "sooner than the limit before it");
    // Its terms end after seven days: these two are carried renewals, and the second is no sooner than the first.
    assert!(early(sign(&[give(now + 216 * HOUR), give(now + 192 * HOUR)])));

    let ends = |f: &Fixture| f.account.members().into_iter().find(|m| m.member.id == writer).map(|m| (m.expires_ms, m.last_ms)).unwrap();
    // Longer terms, then a limit, then more of it back: the renewal is carried once, and the law ends it.
    let whole = now / 1000 * 1000;
    let acts = [give(whole + 216 * HOUR), limit(192), give(whole + 200 * HOUR)];
    let evidence = f.account.begin_acts(&acts, vec![], std::slice::from_ref(&f.d), Some([7; 32])).unwrap();
    sign_law(&mut f, evidence);
    assert_eq!(ends(&f), (Some(whole + 200 * HOUR), Some(whole + 200 * HOUR + 999)));
    // Part of a second the law can't say is left out, never added.
    let (_, args) = give(whole + 201 * HOUR + 500);
    let evidence = f.account.begin_act("member.access", &args, vec![], std::slice::from_ref(&f.d), Some([7; 32])).unwrap();
    sign_law(&mut f, evidence);
    assert_eq!(ends(&f).1, Some(whole + 201 * HOUR - 1));
    let (_, args) = give(whole + 201 * HOUR - 1000 + 500);
    let refused = f.account.begin_act("member.access", &args, vec![], std::slice::from_ref(&f.d), Some([7; 32]));
    assert!(refused.expect_err("the law holds through its second").detail().contains("whole second"));
}

/// A waiting change that takes a key out says whether it does anything beside that.
#[test]
fn a_waiting_removal_says_whether_it_does_more() {
    let mut f = create(&["notes"]);
    appoint_home(&mut f);
    let id = f.host.identity(61);
    let descriptor = f.host.raw_controller(&id, "Tablet", &["approve"]);
    assert!(!do_act(&mut f, "device.add", json!({"key": descriptor, "standing": "owner"})), "in force at once");
    delay_changes(&mut f, 3_600);
    assert!(do_act(&mut f, "key.remove", json!({"key": id})));
    let waiting = f.account.law_waiting().pop().unwrap();
    assert_eq!((waiting.drops_keys, waiting.removes_key_only), (vec![id.clone()], true));

    let mut law = f.account.waiting_law(&waiting.id).unwrap();
    law.amend_delay = 60;
    change_law(&mut f, LawChange::Propose(law));
    let waiting = f.account.law_waiting().into_iter().find(|w| w.id != waiting.id).unwrap();
    assert_eq!((waiting.drops_keys, waiting.removes_key_only), (vec![id], false));
}

/// A waiting change that lets one in names its request only when it does nothing beside that.
#[test]
fn a_waiting_admission_says_whether_it_does_more() {
    let mut f = create(&["notes"]);
    appoint_home(&mut f);
    delay_changes(&mut f, 3_600);
    let (id, terms) = (f.host.identity(31), agent_terms("read"));
    let request = request_for(&f, &f.host, &id, "Phone", "agent", terms.clone(), f.account.now_ms());
    let add = ("member.add".to_owned(), json!({"request": b64(&request.raw), "terms": terms}));
    let second = f.host.identity(32);
    let other = request_for(&f, &f.host, &second, "Pad", "agent", terms.clone(), f.account.now_ms());
    let more = ("member.add".to_owned(), json!({"request": b64(&other.raw), "terms": agent_terms("read")}));
    let told = |f: &mut Fixture, acts: &[(String, Value)]| {
        let before: Vec<_> = f.account.law_waiting().into_iter().map(|w| w.id).collect();
        let seed = f.host.fresh();
        let evidence = lets_in(f, acts, Some(seed));
        sign_law(f, evidence);
        let waiting = f.account.law_waiting().into_iter().find(|w| !before.contains(&w.id)).unwrap();
        assert_eq!(waiting.admits.first().map(|(id, _)| id), Some(&id));
        waiting.lets_in_only
    };
    assert_eq!(told(&mut f, &[add.clone()]), Some(b64(&request.raw)));
    assert_eq!(told(&mut f, &[add.clone(), more]), None);
    let delay = ("delay.set".to_owned(), json!({"seconds": 60, "veto": {"key": f.d}}));
    assert_eq!(told(&mut f, &[add, delay]), None);
}

/// A waiting change says which rules it changes, and leaves to their own lines the keys that come and go.
#[test]
fn a_waiting_change_names_the_rules_it_changes() {
    let mut f = create(&["notes"]);
    appoint_home(&mut f);
    let me = f.d.clone();
    let set = |seconds: u64| json!({"seconds": seconds, "veto": {"key": me}});
    do_act(&mut f, "delay.set", set(3600));
    assert!(do_act(&mut f, "delay.set", set(0)));
    let rules = f.account.law_waiting()[0].rules.clone();
    assert!(rules.len() == 1 && rules[0].starts_with("a change of the rules waits: "), "{rules:?}");
    let id = f.host.identity(61);
    let key = f.host.raw_controller(&id, "Tablet", &["approve"]);
    assert!(do_act(&mut f, "device.add", json!({"key": key, "standing": "owner"})));
    let waiting = f.account.law_waiting();
    let adds = waiting.iter().find(|w| w.adds_owners == [id.clone()]).unwrap();
    assert!(adds.rules.is_empty(), "{:?}", adds.rules);
}

/// Owners who decide together: `f.d` and the key this returns.
fn with_joint_owner(delay: u64) -> (Fixture, String) {
    use colophon_law::Validator::{self, Key};
    let mut f = create(&["notes"]);
    appoint_home(&mut f);
    let id = f.host.identity(61);
    let descriptor = f.host.raw_controller(&id, "Tablet", &["approve"]);
    assert!(!do_act(&mut f, "device.add", json!({"key": descriptor, "standing": "owner"})));
    let mut law = law_in_force(&f);
    law.amend = Validator::both(Key(f.d.clone()), Key(id.clone()));
    law.amend_delay = delay;
    change_law(&mut f, LawChange::Amend(law));
    (f, id)
}

/// A named act never leaves rules nobody can change: not signed, not drafted and not shown as if it could be.
#[test]
fn a_joint_owners_key_is_not_removed_without_the_others_say() {
    let (mut f, id) = with_joint_owner(0);
    let both = [f.d.clone(), id.clone()];
    let args = json!({"key": id});
    for act in ["key.remove", "device.remove"] {
        for refused in [
            f.account.begin_act(act, &args, vec![], &both, None).map(drop),
            f.account.act_preview(act, &args).map(drop),
            f.account.act_draft(act, &args).map(drop),
        ] {
            assert!(refused.unwrap_err().detail().contains("owner.remove"), "{act}");
        }
    }
    // Only what the acts come to together counts.
    let more = f.host.identity(62);
    let descriptor = f.host.raw_controller(&more, "Desk", &["approve"]);
    let acts = [
        ("key.remove".to_owned(), args.clone()),
        ("device.add".to_owned(), json!({"key": descriptor, "standing": "owner"})),
    ];
    f.account.begin_acts(&acts, vec![], &both, None).unwrap();

    // The act it names leaves the other owner in charge, who is then the last and can't go.
    let evidence = f.account.begin_act("owner.remove", &args, vec![], &both, None).unwrap();
    sign_law(&mut f, evidence);
    assert_eq!(law_in_force(&f).amend, colophon_law::Validator::Key(f.d.clone()));
    let refused = f.account.act_preview("key.remove", &json!({"key": f.d})).unwrap_err();
    assert!(refused.detail().contains("add another owner first"), "{refused:?}");
}

/// Nor where the owners also ask an installed rule: it can't stand in for the one who goes.
#[test]
fn a_joint_owner_is_not_removed_from_beside_an_installed_rule() {
    use colophon_law::Validator::{self, Key};
    let (mut f, id) = with_joint_owner(0);
    let rule = json!({"format": "colophon/rule/1", "engine": "abacus/9", "beads": 100});
    let mut law = colophon_law::file::law_json(&law_in_force(&f));
    law["amend"] = json!({"both": [law["amend"], {"rule": digest(&canonical(&rule).unwrap()), "with": {}}]});
    let law = colophon_law::file::parse_law(&law).unwrap();
    assert_ne!(law.amend, Validator::both(Key(f.d.clone()), Key(id.clone())));
    let both = [f.d.clone(), id.clone()];
    let evidence = f.account.begin_law_evidence(LawChange::Amend(law), vec![], &both).unwrap().with_rules([rule]);
    sign_law(&mut f, evidence);
    for act in ["key.remove", "device.remove"] {
        let refused = f.account.act_draft(act, &json!({"key": id})).map(drop).unwrap_err();
        assert!(refused.detail().contains("nobody could change"), "{act}: {refused:?}");
    }
}

/// Rules someone wrote themselves may do that, with a warning. A waiting one is not told as that key's removal.
#[test]
fn a_removal_that_leaves_nobody_to_change_the_rules_is_not_the_key_alone() {
    let (mut f, id) = with_joint_owner(3_600);
    let law = colophon_law::modules::validators::key_remove(&law_in_force(&f), &id).unwrap();
    assert!(f.account.law_check(&law).unwrap().text.contains("nobody could ever change these rules again"));
    let evidence =
        f.account.begin_law_evidence(LawChange::Propose(law), vec![], &[f.d.clone(), id.clone()]).unwrap();
    sign_law(&mut f, evidence);
    let waiting = f.account.law_waiting().pop().unwrap();
    assert_eq!((waiting.drops_keys, waiting.removes_key_only), (vec![id], false), "nobody could change the rules");
}

/// A library whose changes wait, with a key that lets others in, and the agent it let in to read the notes for ten days.
struct Handed {
    f: Fixture,
    home: String,
    approver: String,
    agent: String,
}

impl Handed {
    fn new(delay: u64) -> Self {
        let mut f = create(&["notes"]);
        declare(&mut f, "board");
        let home = appoint_home(&mut f);
        let approver = f.host.identity(54);
        let ends = f.account.now_ms() / 1000 + 90 * 86_400;
        let key = f.host.raw_controller(&approver, "CI", &["approve"]);
        do_act(&mut f, "approver.add", json!({"key": key, "scope": {"notes": "write", "board": "read"}, "expires": ends}));
        let agent = f.host.identity(55);
        let mut handed = Self { f, home, approver, agent: agent.clone() };
        handed.let_in(&agent);
        delay_changes(&mut handed.f, delay);
        handed
    }
    fn date(&self, days: i64) -> String {
        colophon_core::v05::write::format_date((self.f.account.now_ms() / 1000 + days * 86_400) * 1000)
    }
    fn hand(&mut self, act: &str, args: &Value) {
        let seed = self.f.host.fresh();
        let evidence =
            self.f.account.begin_admit(act, args, std::slice::from_ref(&self.approver), Some(seed)).unwrap();
        assert!(matches!(evidence.change(), LawChange::Admit(_)));
        sign_law(&mut self.f, evidence);
    }
    fn let_in(&mut self, id: &str) {
        let terms = json!({"records": [{"namespace": "notes", "access": "read"}], "expires": self.date(10)});
        let now = self.f.account.now_ms();
        let request = request_for(&self.f, &self.f.host, id, "Agent", "agent", terms.clone(), now);
        let (seed, paired) = (self.f.host.fresh(), scanned(&self.f, &request.raw));
        let evidence = self
            .f
            .account
            .begin_approve(&request.raw, terms, std::slice::from_ref(&self.approver), seed, paired)
            .unwrap();
        assert!(matches!(evidence.change(), LawChange::Admit(_)));
        sign_law(&mut self.f, evidence);
    }
    /// The agent held to reading `scope`, for `days` more when given.
    fn limit(&self, scope: &[&str], days: Option<i64>) -> Value {
        let scope: serde_json::Map<String, Value> = scope.iter().map(|ns| ((*ns).to_owned(), json!("read"))).collect();
        let mut args = json!({"member": self.agent, "scope": scope});
        if let Some(days) = days {
            args["expires"] = json!(self.f.account.now_ms() / 1000 + days * 86_400);
        }
        args
    }
    fn waits(&mut self, act: &str, args: Value) -> String {
        assert!(do_act(&mut self.f, act, args));
        record_head(&mut self.f, &self.home)
    }
    /// It stays waiting and names whom it takes from, until it is put in force as it was signed.
    fn held_back(&mut self, proposal: &str, whom: &str) {
        let f = &mut self.f;
        f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
        assert_eq!(f.account.newer_access_cut(proposal).unwrap(), [whom.to_owned()]);
        assert!(f.account.law_waiting()[0].ends_writing);
        let refused = f.account.begin_law_enact(proposal).unwrap_err();
        assert!(refused.detail().contains("\"Agent") && refused.detail().contains("while it waited"), "{refused:?}");
        let enact = f.account.begin_law_enact_as_signed(proposal).unwrap();
        run(&mut f.account, &f.host, enact);
        assert!(f.account.law_waiting().is_empty());
    }
    fn goes_on(&mut self, proposal: &str) {
        let f = &mut self.f;
        f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
        assert_eq!(f.account.newer_access_cut(proposal).unwrap(), Vec::<String>::new());
        assert!(!f.account.law_waiting()[0].ends_writing);
        let enact = f.account.begin_law_enact(proposal).unwrap();
        run(&mut f.account, &f.host, enact);
    }
}

#[test]
fn a_held_change_does_not_narrow_what_was_given_since_unsaid() {
    let more = |h: &Handed, records: Value, days: Option<i64>| {
        let mut args = json!({"member": h.agent, "records": records});
        if let Some(days) = days {
            args["expires"] = json!(h.date(days));
        }
        args
    };
    let board = json!([{"namespace": "board", "access": "read"}]);

    // A part it was given since, to read only: no writing of theirs would say it.
    let mut h = Handed::new(3_600);
    let proposal = h.waits("member.limit", h.limit(&["notes"], None));
    h.hand("member.access", &more(&h, board.clone(), None));
    h.held_back(&proposal, &h.agent.clone());

    // Longer access given since, cut short again.
    let mut h = Handed::new(3_600);
    let proposal = h.waits("member.limit", h.limit(&["notes"], Some(5)));
    h.hand("member.access", &more(&h, json!([]), Some(20)));
    h.held_back(&proposal, &h.agent.clone());

    // More given since that the change leaves alone.
    let mut h = Handed::new(3_600);
    let proposal = h.waits("member.limit", h.limit(&["notes", "board"], Some(30)));
    h.hand("member.access", &more(&h, board, Some(20)));
    h.goes_on(&proposal);
}

#[test]
fn a_held_change_narrows_or_ends_who_was_in_with_the_same_access_as_it_was_meant_to() {
    let mut h = Handed::new(3_600);
    let proposal = h.waits("member.limit", h.limit(&["notes"], Some(5)));
    h.goes_on(&proposal);
    // Whoever is taken out goes, whatever they were given meanwhile.
    let mut h = Handed::new(3_600);
    let proposal = h.waits("device.remove", json!({"key": h.agent}));
    h.hand("member.access", &json!({"member": h.agent, "records": [], "expires": h.date(20)}));
    let f = &mut h.f;
    f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
    assert_eq!(f.account.newer_access_cut(&proposal).unwrap(), Vec::<String>::new());
    f.account.begin_law_enact(&proposal).unwrap();
}

/// A law file may name a key before it is let in, and hold it to less than it is then given.
#[test]
fn a_held_law_that_holds_someone_let_in_since_to_less_says_so() {
    let mut h = Handed::new(0);
    let later = h.f.host.identity(56);
    let mut law = law_in_force(&h.f);
    let mut grant = law.grants.iter().find(|g| g.id == h.agent).unwrap().clone();
    (grant.id, grant.holder) = (later.clone(), colophon_law::Validator::Key(later.clone()));
    grant.expires = Some((h.f.account.now_ms() / 1000 + 5 * 86_400) as u64);
    law.grants.push(grant);
    change_law(&mut h.f, LawChange::Propose(law));
    let proposal = record_head(&mut h.f, &h.home);
    h.let_in(&later);
    assert!(h.f.account.newcomers_ended(&proposal).unwrap().is_empty(), "it stays in, for less long");
    h.held_back(&proposal, &later);
}

/// Ending a member names what it wrote in every part it could write. One this device does not hold would be lost.
#[test]
fn a_member_is_ended_only_where_every_part_it_wrote_is_open() {
    let (mut f, writer) = with_writer();
    declare(&mut f, "board");
    let mut law = law_in_force(&f);
    law.levels.insert("member.remove".into(), colophon_law::Level::Sensitive);
    change_law(&mut f, LawChange::Amend(law));
    let me = [f.d.clone()];
    f.account.set_read_scope(vec!["board".into()]).unwrap();
    let refused = f.account.begin_end_member(&writer, &me).expect_err("its notes are not here");
    assert!(refused.detail().contains("open every part"), "{refused:?}");
    let refused = f.account.begin_act("device.remove", &json!({"key": writer}), vec![], &me, None).err().unwrap();
    assert!(refused.detail().contains("open every part"), "{refused:?}");
    f.account.set_read_scope(vec!["board".into(), "notes".into()]).unwrap();
    assert!(f.account.begin_end_member(&writer, &me).is_ok());
}

/// What each owner may do alone once another joined is read from the rules, which a person may have changed.
#[test]
fn what_joint_owners_do_alone_follows_the_rules() {
    let mut f = create(&["notes"]);
    let id = f.host.identity(61);
    let args = json!({"key": f.host.raw_controller(&id, "Robin", &["approve", "control"])});
    let alone = |f: &Fixture, act: &str| f.account.owners_alone_after("owner.add", &args, act).unwrap();
    assert!(alone(&f, "member.remove").iter().all(|may| *may));
    assert!(alone(&f, "member.add").iter().all(|may| !may));
    let mut law = law_in_force(&f);
    law.levels.insert("member.remove".into(), colophon_law::Level::Amend);
    change_law(&mut f, LawChange::Amend(law));
    assert!(alone(&f, "member.remove").iter().all(|may| !may));
}

fn limit_writer(f: &mut Fixture, writer: &str, hours: i64, level: &str) {
    let until = (f.account.now_ms() + hours * HOUR) / 1000;
    let args = json!({"member": writer, "scope": {"notes": level}, "expires": until});
    let ends = f.account.act_preview("member.limit", &args).unwrap().value["endsWriting"].clone();
    let mut evidence = f
        .account
        .begin_act("member.limit", &args, vec![], std::slice::from_ref(&f.d), None)
        .unwrap();
    if let Some(ends) = ends.as_array().filter(|ends| !ends.is_empty()) {
        evidence = evidence.approve_final_sync(ends).unwrap();
    }
    sign_law(f, evidence);
}

/// A writer whose time limit ran out after its second notebook.
fn with_writer_out_of_time() -> (Fixture, String) {
    let (mut f, writer) = with_writer();
    limit_writer(&mut f, &writer, 2, "write");
    f.account.advance(f.account.now_ms() + HOUR).unwrap();
    member_writes(&mut f, &writer, "b2", "Second");
    f.account.advance(f.account.now_ms() + 3 * HOUR).unwrap();
    assert_eq!(shown(&f), [true, true, false]);
    (f, writer)
}

fn shown(f: &Fixture) -> [bool; 3] {
    ["Plans", "Second", "Third"].map(|title| notebooks(f).contains(title))
}

#[test]
fn a_time_limit_given_back_keeps_what_was_written_in_time() {
    let (mut f, writer) = with_writer_out_of_time();
    limit_writer(&mut f, &writer, 2, "write");
    assert_eq!(shown(&f), [true, true, false]);
    member_writes(&mut f, &writer, "b3", "Third");
    // An entry that takes the writing away names what stays, from before the first end too.
    limit_writer(&mut f, &writer, 48, "read");
    assert_eq!(shown(&f), [true; 3]);
    limit_writer(&mut f, &writer, 48, "write");
    assert_eq!(shown(&f), [true; 3]);
}

#[test]
fn less_given_after_a_time_limit_ran_out_keeps_what_was_written_in_time() {
    let (mut f, writer) = with_writer_out_of_time();
    limit_writer(&mut f, &writer, 2, "write");
    member_writes(&mut f, &writer, "b3", "Third");
    f.account.advance(f.account.now_ms() + 3 * HOUR).unwrap();
    limit_writer(&mut f, &writer, 48, "read");
    assert_eq!(shown(&f), [true; 3]);
    limit_writer(&mut f, &writer, 48, "write");
    assert_eq!(shown(&f), [true; 3]);
}

#[test]
fn a_record_dated_back_does_not_pass_the_entry_that_took_the_writing_away() {
    let (mut f, writer) = with_writer();
    limit_writer(&mut f, &writer, 2, "write");
    // Written in time and kept back: the owner has not seen it when it takes the writing away.
    let mut session = member_session(&f, &writer);
    let kept_back = write_note(&mut session, &mut f.host, "b2", "Second").records;
    f.account.advance(f.account.now_ms() + 3 * HOUR).unwrap();
    limit_writer(&mut f, &writer, 2, "write");
    limit_writer(&mut f, &writer, 48, "read");
    let now = f.account.now_ms();
    f.account.merge(Incoming { objects: Objects::default(), records: kept_back }, now).unwrap();
    assert_eq!(shown(&f), [true, false, false]);
}

#[test]
fn changes_wait_only_where_a_home_records_them() {
    let f = create_one_controller_no_home();
    let mut law = law_in_force(&f);
    law.amend_delay = 3_600;
    let refused = f.account.begin_law_evidence(LawChange::Amend(law), vec![], std::slice::from_ref(&f.d));
    assert!(refused.unwrap_err().detail().contains("add a home first"));
    assert_eq!(law_in_force(&f).amend_delay, 0);
}

#[test]
fn while_changes_wait_the_home_that_orders_them_stays_and_has_no_end() {
    let mut f = create_one_controller_no_home();
    let home = appoint_home(&mut f);
    let refused = |f: &Fixture, law: colophon_law::Law| {
        let change = LawChange::Amend(law);
        let refused = f.account.begin_law_evidence(change, vec![], std::slice::from_ref(&f.d));
        refused.unwrap_err().detail().to_owned()
    };
    let mut law = law_in_force(&f);
    law.amend_delay = 3_600;
    let mut ends = law.clone();
    let grant = ends.grants.iter_mut().find(|g| g.id == home).unwrap();
    grant.expires = Some((f.account.now_ms() / 1000 + 86_400) as u64);
    assert!(refused(&f, ends.clone()).contains("no end date"));
    let gone = colophon_law::modules::places::home_remove(&law, &home).unwrap();
    assert!(refused(&f, gone).contains("add a home first"));
    // Neither is asked of a library whose changes take effect at once.
    ends.amend_delay = 0;
    change_law(&mut f, LawChange::Amend(ends));
    assert_eq!(law_in_force(&f).amend_delay, 0);
}

#[test]
fn access_gives_back_what_only_the_law_held_down() {
    let (mut f, writer) = with_writer();
    limit_writer(&mut f, &writer, 48, "read");
    let give = json!({"member": writer, "records": [{"namespace": "notes", "access": "write"}]});
    assert!(!do_act(&mut f, "member.access", give.clone()));
    member_writes(&mut f, &writer, "b2", "Second");
    assert_eq!(shown(&f), [true, true, false]);
    // Its terms and the law both give it now.
    let again = f.account.begin_act("member.access", &give, vec![], std::slice::from_ref(&f.d), None);
    assert!(again.unwrap_err().detail().contains("no change"));
}

#[test]
fn asking_for_what_the_terms_already_give_signs_only_the_rest() {
    let (mut f, writer) = with_writer();
    let now = f.account.now_ms();
    let end = |hours: i64| colophon_core::v05::write::format_date(now + hours * HOUR);
    limit_writer(&mut f, &writer, 2, "read");
    let args = |hours, access: &str| {
        json!({"member": writer, "records": [{"namespace": "notes", "access": access}], "expires": end(hours)})
    };
    // Its terms end later than either: only the law's own limit moves.
    let members = |f: &Fixture| f.account.members().into_iter().find(|m| m.member.id == writer).unwrap();
    assert_eq!(members(&f).expires_ms, Some(now / 1000 * 1000 + 2 * HOUR));
    assert!(!do_act(&mut f, "member.access", args(4, "write")));
    assert_eq!(members(&f).writable, ["notes"]);
}

#[test]
fn access_the_law_ended_is_listed_as_ended_and_can_be_renewed() {
    let (mut f, writer) = with_writer();
    limit_writer(&mut f, &writer, 2, "write");
    let ends = f.account.member_law_end_ms(&writer).unwrap();
    let row = |f: &Fixture| f.account.members().into_iter().find(|m| m.member.id == writer).unwrap();
    assert_eq!((row(&f).expires_ms, row(&f).writable), (Some(ends), vec!["notes".to_owned()]));
    f.account.advance(f.account.now_ms() + 3 * HOUR).unwrap();
    assert_eq!((row(&f).expires_ms, row(&f).writable), (Some(ends), vec![]));
    assert!(f.account.renewal_scope(&writer).is_some());
}

#[test]
fn a_change_is_only_made_to_wait_if_it_can_take_effect() {
    let refused = |f: &Fixture, change: LawChange| {
        let refused = f.account.begin_law_evidence(change, vec![], std::slice::from_ref(&f.d));
        refused.unwrap_err().detail().to_owned()
    };
    let f = create_one_controller_no_home();
    assert!(refused(&f, LawChange::Propose(law_in_force(&f))).contains("add a home first"));

    // A home whose time in the law is over records nothing any more.
    let mut f = create_one_controller_no_home();
    let home = appoint_home(&mut f);
    let mut law = law_in_force(&f);
    let ends = (f.account.now_ms() + HOUR) / 1000;
    law.grants.iter_mut().find(|g| g.id == home).unwrap().expires = Some(ends as _);
    change_law(&mut f, LawChange::Amend(law));
    let same = |f: &Fixture| LawChange::Propose(law_in_force(f));
    assert!(f.account.begin_law_evidence(same(&f), vec![], std::slice::from_ref(&f.d)).is_ok());
    f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
    assert!(refused(&f, same(&f)).contains("add a home first"));

    // More time that would be over before the change could be in force.
    let (mut f, writer) = with_writer();
    appoint_home(&mut f);
    delay_changes(&mut f, 14 * 24 * 3_600);
    let until = |days: i64| {
        let end = colophon_core::v05::write::format_date(f.account.now_ms() + days * 24 * HOUR);
        let args = json!({"member": writer, "expires": end});
        f.account.begin_act("member.access", &args, vec![], std::slice::from_ref(&f.d), None)
    };
    assert!(until(10).unwrap_err().detail().contains("choose a later end"));
    assert!(until(20).is_ok());
    // The same of an end in the law, and of a key let in for a while.
    let id = f.host.identity(63);
    let limit = |days: i64| {
        let until = (f.account.now_ms() + days * 24 * HOUR) / 1000;
        let args = json!({"member": writer, "scope": {"notes": "write"}, "expires": until});
        f.account.begin_act("member.limit", &args, vec![], std::slice::from_ref(&f.d), None)
    };
    assert!(limit(20).is_ok());
    let admit = |days: i64| {
        let end = colophon_core::v05::write::format_date(f.account.now_ms() + days * 24 * HOUR);
        let terms = json!({"records": [{"namespace": "notes", "access": "read"}], "expires": end});
        let request =
            request_for(&f, &f.host, &id, "Guest", "agent", terms.clone(), f.account.now_ms());
        f.account.begin_approve(
            &request.raw, terms, std::slice::from_ref(&f.d), [7; 32], scanned(&f, &request.raw),
        )
    };
    assert!(admit(10).unwrap_err().detail().contains("choose a later end"));
    assert!(admit(20).is_ok());
}

/// A recovery key is chosen when the library is made. One offered later is refused in words, and
/// never becomes a key for every day.
#[test]
fn a_key_that_only_recovers_is_not_added_as_an_everyday_key() {
    let mut f = create(&["notes"]);
    let id = f.host.identity(61);
    let before = f.account.law_revision();
    for roles in [&["recover"][..], &["approve", "recover"]] {
        let key = f.host.raw_controller(&id, "Paper key", roles);
        for standing in ["use", "approve", "owner"] {
            let args = json!({"key": key, "standing": standing});
            let e = f.account.begin_act("device.add", &args, vec![], std::slice::from_ref(&f.d), None).unwrap_err();
            assert!(e.detail().contains("when you make the library"), "{e}");
        }
    }
    assert_eq!(f.account.law_revision(), before);
    let owner = f.host.raw_controller(&id, "Phone", &["approve", "control", "recover"]);
    assert!(!do_act(&mut f, "device.add", json!({"key": owner, "standing": "owner"})));
}

#[test]
fn a_waiting_change_is_due_a_wait_after_its_home_recorded_it() {
    let mut f = create(&["notes"]);
    let home = appoint_home(&mut f);
    delay_changes(&mut f, 3_600);
    for (n, standing) in [(61, "owner"), (62, "approve")] {
        let id = f.host.identity(n);
        let descriptor = f.host.raw_controller(&id, "New phone", &["approve"]);
        assert!(do_act(&mut f, "device.add", json!({"key": descriptor, "standing": standing})));
        let waiting = f.account.law_waiting().into_iter().find(|w| w.adds_keys[0].0 == id).unwrap();
        assert_eq!(waiting.adds_owners.contains(&id), standing == "owner");
        assert!(!waiting.recorded);
        assert_eq!(waiting.due_ms, waiting.issued_ms + HOUR);
        f.account.advance(f.account.now_ms() + 60_000).unwrap();
        let recorded = f.account.now_ms();
        record_head(&mut f, &home);
        let waiting = f.account.law_waiting().into_iter().find(|w| w.id == waiting.id).unwrap();
        assert!(waiting.recorded);
        assert_eq!(waiting.due_ms, recorded + HOUR);
    }
}

/// Every call that signs a change refuses an act with a request nobody checked, spends what was
/// checked on that request alone, and lets nothing but a home in by the way that asks for no code.
#[test]
fn letting_anyone_in_spends_what_was_checked_of_their_request() {
    let mut f = create(&["notes"]);
    appoint_home(&mut f);
    let me = [f.d.clone()];
    let kit = [f.k.clone()];
    let seed = Some([7; 32]);
    let terms = json!({"records": [{"namespace": "notes", "access": "read"}]});
    let ask = |f: &mut Fixture, n: u8| {
        let id = f.host.identity(n);
        let now = f.account.now_ms();
        let raw = request_for(f, &f.host, &id, "Phone", "device", terms.clone(), now).raw;
        let act = ("member.add".to_owned(), json!({"request": b64(&raw), "terms": terms}));
        (id, raw, act)
    };
    let ((one, first, add_one), (_, second, add_two)) = (ask(&mut f, 81), ask(&mut f, 82));
    let outside = |r: colophon_core::v05::Result<LawEvidence>| {
        assert_eq!(r.unwrap_err().code(), "refused:outOfScope");
    };
    let a = &f.account;
    let acts = |list: &[&(String, Value)]| list.iter().map(|act| (*act).clone()).collect::<Vec<_>>();
    let paired = |raw: &[u8]| Admission::Paired(scanned(&f, raw));

    // None: refused by each call, alone or beside another act, and by the recovery keys.
    outside(a.begin_act(&add_one.0, &add_one.1, vec![], &me, seed));
    outside(a.begin_admit(&add_one.0, &add_one.1, &me, seed));
    let delay = ("delay.set".to_owned(), json!({"seconds": 0, "veto": {"key": me[0]}}));
    outside(a.begin_acts(&acts(&[&delay, &add_one]), vec![], &me, seed));
    outside(a.begin_recovery_acts(&acts(&[&add_one]), vec![], &kit, seed));
    outside(a.begin_acts_admitting(&acts(&[&add_one]), vec![], vec![], &me, seed));

    // Another request's, one for two requests, the wrong order and one too many.
    let admit = |list: &[&(String, Value)], by: Vec<Admission>| {
        a.begin_acts_admitting(&acts(list), by, vec![], &me, seed)
    };
    outside(admit(&[&add_one], vec![paired(&second)]));
    outside(a.begin_recovery_acts_admitting(&acts(&[&add_one]), vec![paired(&second)], vec![], &kit, seed));
    outside(a.begin_approve(&first, terms.clone(), &me, [7; 32], scanned(&f, &second)));
    outside(admit(&[&add_one, &add_two], vec![paired(&first)]));
    outside(admit(&[&add_one, &add_two], vec![paired(&second), paired(&first)]));
    outside(admit(&[&add_one], vec![paired(&first), paired(&first)]));
    assert!(admit(&[&add_one, &add_two], vec![paired(&first), paired(&second)]).is_ok());
    assert!(a
        .begin_recovery_acts_admitting(&acts(&[&add_one]), vec![paired(&first)], vec![], &kit, seed)
        .is_ok());

    // The statement can be made first, and is what the change's signers sign.
    let statement = a.acts_statement(&acts(&[&add_one]), vec![], &me).unwrap();
    let evidence = admit(&[&add_one], vec![paired(&first)]).unwrap();
    assert_eq!(statement.statement_bytes(), evidence.statement_bytes());
    assert_eq!(
        a.approve_statement(&first, terms.clone(), &me).unwrap().statement_bytes(),
        evidence.statement_bytes()
    );
    sign_law(&mut f, evidence);
    assert!(f.account.members().iter().any(|m| m.member.id == one));
}

#[test]
fn a_request_fetched_from_a_home_lets_in_that_home_only() {
    let mut f = create(&["notes"]);
    let me = [f.d.clone()];
    let seed = Some([7; 32]);
    let serves = json!({"serves": ["home"]});
    let ask = |f: &mut Fixture, n: u8, kind: &str, terms: &Value| {
        let id = f.host.identity(n);
        let p = f.host.ids[&id].public();
        let created = colophon_core::v05::write::format_date(f.account.now_ms());
        let prepared = prepare_request(&RequestSpec {
            account: f.account.id(),
            signing: &p.signing,
            agreement: &p.agreement,
            label: "Home",
            kind,
            terms: terms.clone(),
            created: &created,
            custody: None,
            operator: None,
            endpoints: terms.get("serves").map(|_| vec!["https://home.example/v1/libraries/a".into()]),
        })
        .unwrap();
        let signature = f.host.ids[&id].sign(prepared.step().body()).to_vec();
        finish_request(&prepared, &SignatureResult { signature, assertion: None }).unwrap().raw
    };
    let home = ask(&mut f, 70, "server", &serves);
    let other = ask(&mut f, 71, "server", &serves);
    let records = json!([{"namespace": "notes", "access": "read"}]);
    let wide = ask(&mut f, 72, "server", &json!({"serves": ["home"], "records": records}));
    let device = ask(&mut f, 73, "device", &json!({"records": records}));
    let posing = ask(&mut f, 74, "device", &serves);
    let a = &f.account;
    let at = |address: &str, raw: &[u8]| HomeRequestFetched::from_home(a.id(), address, raw);

    // Only a home's own request, naming the address that was asked or a place under it.
    let asked = "https://home.example/v1/libraries";
    for address in ["https://home.example/v1/libraries/a/", asked, "https://home.example"] {
        assert!(at(address, &home).is_ok(), "{address}");
    }
    for address in ["https://home.exam", "https://other.example", "https://", "https:", "", "http://home.example"] {
        assert!(at(address, &home).is_err(), "{address}");
    }
    for raw in [&wide, &device, &posing] {
        assert!(at("https://home.example", raw).is_err());
    }
    let elsewhere = create(&["notes", "reading.books"]);
    assert_ne!(elsewhere.account.id(), a.id());
    assert!(HomeRequestFetched::from_home(elsewhere.account.id(), asked, &home).is_err());

    let add = |act: &str, raw: &[u8], terms: &Value| {
        [(act.to_owned(), json!({"request": b64(raw), "terms": terms}))]
    };
    let by = |raw: &[u8]| vec![Admission::Home(at(asked, raw).unwrap())];
    let outside = |r: colophon_core::v05::Result<LawEvidence>| {
        assert_eq!(r.unwrap_err().code(), "refused:outOfScope");
    };
    let appoint = add("home.add", &home, &serves);
    outside(a.begin_acts(&appoint, vec![], &me, seed));
    outside(a.begin_recovery_acts(&appoint, vec![], &[f.k.clone()], seed));
    outside(a.begin_acts_admitting(&appoint, by(&other), vec![], &me, seed));
    outside(a.begin_acts_admitting(&add("member.add", &home, &serves), by(&home), vec![], &me, seed));
    let more = json!({"serves": ["home"], "records": records});
    outside(a.begin_acts_admitting(&add("home.add", &home, &more), by(&home), vec![], &me, seed));
    let evidence = a.begin_acts_admitting(&appoint, by(&home), vec![], &me, seed).unwrap();
    sign_law(&mut f, evidence);
    assert_eq!(f.account.homes().len(), 1);
}

#[test]
fn a_grant_that_no_longer_says_member_ends_the_member_and_keeps_what_it_wrote() {
    let (mut f, writer) = with_writer();
    let mut law = law_in_force(&f);
    let grant = law.grants.iter_mut().find(|g| g.id == writer).unwrap();
    grant.acts = vec!["notes.read".into()];
    change_law(&mut f, LawChange::Amend(law));
    assert!(f.account.members().iter().any(|m| m.member.id == writer && m.member.revoked_at.is_some()));
    assert!(notebooks(&f).contains("Plans"));
}

#[test]
fn nobody_accepts_a_proposal_they_could_not_write() {
    let mut f = create(&["notes"]);
    let (proposer, helper) = (f.host.identity(31), f.host.identity(32));
    admit(&mut f, &proposer, "Claude", "agent", agent_terms("propose"), agent_terms("propose"));
    let mut limited = terms("write");
    limited["conditions"] = json!([{"not": {"eq": ["title", "Secret"]}}]);
    admit(&mut f, &helper, "Helper", "device", terms("write"), limited);
    let mut p = member_session(&f, &proposer);
    let mut h = member_session(&f, &helper);
    for (id, title) in [("a", "Plans"), ("b", "Secret")] {
        let seed = f.host.fresh();
        let action = p.begin_propose("notes", "createNotebook", json!({"id": id, "title": title}), seed).unwrap().unwrap();
        let records = run(&mut p, &f.host, action).records;
        let now = h.now_ms();
        h.merge(Incoming { objects: Objects::default(), records }, now).unwrap();
    }
    let id = |h: &Account, title: &str| {
        h.proposals("notes").into_iter().find(|p| p.payload["title"] == title).unwrap().id
    };
    let seed = f.host.fresh();
    let refused = h.begin_resolution("notes", true, &[id(&h, "Secret")], seed).unwrap_err();
    assert_eq!(refused.code(), "refused:notGranted");
    // Nor beside one it could.
    let both = [id(&h, "Plans"), id(&h, "Secret")];
    let refused = h.begin_resolution("notes", true, &both, f.host.fresh()).unwrap_err();
    assert_eq!(refused.code(), "refused:notGranted");
    // It may accept what it could have written, and turn the other down.
    for (accept, title) in [(true, "Plans"), (false, "Secret")] {
        let seed = f.host.fresh();
        let action = h.begin_resolution("notes", accept, &[id(&h, title)], seed).unwrap();
        run(&mut h, &f.host, action);
    }
    let shown = format!("{:?}", h.query("notes", "notebooks", json!({})).unwrap());
    assert!(shown.contains("Plans") && !shown.contains("Secret"));
}

/// A kitchen where a grocery and the list item it came from share an ID, and `plan` follows versions.
fn kitchen() -> NamespaceDeclaration {
    let kind = |name: &str, fields: Value, rules: Value| {
        let mut document = json!({"name": name, "version": 2, "merge": "fields", "maxBytes": 4096, "required": [], "fields": fields});
        if !rules.is_null() {
            document["rules"] = rules;
        }
        document
    };
    let text = json!({"type": "string", "max": 80});
    NamespaceDeclaration {
        namespace: "kitchen".into(),
        kinds: vec![
            kind("batch", json!({"location": text, "removed": text, "note": text}), Value::Null),
            json!({"name": "event", "version": 2, "merge": "append", "maxBytes": 400, "required": ["what"], "fields": {"what": text}}),
            kind("item", json!({"removed": text, "name": text}), Value::Null),
            kind("plan", json!({"text": text, "seen": {"type": "id"}}), json!({"basis": "seen"})),
            kind("recipe", json!({"text": text}), Value::Null),
        ],
        members: Vec::new(),
    }
}

struct Kitchen {
    f: Fixture,
    phone: Account,
    agent: Account,
    records: Vec<HeldRecord>,
    /// The section it suggests in.
    space: &'static str,
}

impl Kitchen {
    fn new() -> Self {
        Self::with(kitchen())
    }
    fn with(kitchen: NamespaceDeclaration) -> Self {
        let mut f = create(&["notes", "reading.books"]);
        let action = f.account.begin_add_namespaces(&[kitchen], &[f.d.clone()], f.host.fresh()).unwrap();
        run(&mut f.account, &f.host, action);
        let terms = |access: &str| {
            let entry = |n: &str| json!({"namespace": n, "access": access});
            json!({"records": [entry("kitchen"), entry("reading.books")]})
        };
        let (phone, agent) = (f.host.identity(30), f.host.identity(31));
        admit(&mut f, &phone, "Phone", "device", terms("write"), terms("write"));
        admit(&mut f, &agent, "Agent", "agent", terms("propose"), terms("propose"));
        let (phone, agent) = (member_session(&f, &phone), member_session(&f, &agent));
        Self { f, phone, agent, records: Vec::new(), space: "kitchen" }
    }
    fn tell(account: &mut Account, records: &[HeldRecord]) {
        let now = account.now_ms();
        account.merge(Incoming { records: records.to_vec(), ..Default::default() }, now).unwrap();
    }
    fn write(&mut self, kind: &str, payload: Value) {
        let made = write_as(&mut self.f, &mut self.phone, "kitchen", kind, payload);
        Self::tell(&mut self.agent, &made);
        self.records.extend(made);
    }
    fn try_suggest(&mut self, payload: Value) -> std::result::Result<String, Failure> {
        let action = self.agent.begin_suggest(self.space, payload, self.f.host.fresh())?.unwrap();
        let made = run(&mut self.agent, &self.f.host, action).records;
        Self::tell(&mut self.phone, &made);
        self.records.extend(made);
        Ok(self.phone.proposals(self.space).into_iter().find(|p| p.state == "pending").unwrap().id)
    }
    fn suggest(&mut self, children: Value) -> String {
        self.try_suggest(json!({"children": children})).unwrap()
    }
    fn answer(&mut self, accept: bool, id: &str) -> std::result::Result<(), Failure> {
        let action = self.phone.begin_resolution(self.space, accept, &[id.to_owned()], self.f.host.fresh())?;
        let made = run(&mut self.phone, &self.f.host, action).records;
        Self::tell(&mut self.agent, &made);
        self.records.extend(made);
        Ok(())
    }
    fn read(&self) -> Value {
        match self.phone.query("kitchen", "read", json!({})).unwrap() {
            colophon_core::model::Outcome::Success { value, .. } => value["records"].clone(),
            other => panic!("{other:?}"),
        }
    }
    fn values(&self, kind: &str) -> Vec<Value> {
        self.read()[kind].as_array().unwrap().iter().map(|r| r["value"].clone()).collect()
    }
    /// Whoever hears of it all in another order ends with the same.
    fn agree(&self) {
        let now = self.phone.now_ms();
        assert_order_independent(self.f.account.objects(), &self.records, now, &self.f.host, &self.f.d, true);
        let mut late = member_session(&self.f, self.phone.identity().id());
        for record in self.records.iter().rev() {
            Self::tell(&mut late, std::slice::from_ref(record));
        }
        let read = |a: &Account| a.query("kitchen", "read", json!({})).unwrap();
        assert_eq!(serde_json::to_value(read(&late)).unwrap(), serde_json::to_value(read(&self.phone)).unwrap());
    }
}

fn put_away(id: &str) -> Value {
    json!([
        {"kind": "batch", "payload": {"id": id, "location": "fridge"}, "was": null},
        {"kind": "item", "payload": {"id": id, "removed": "bought"}, "was": {"removed": null}},
        {"kind": "event", "payload": {"what": "bought"}},
    ])
}

#[test]
fn a_suggestion_of_several_records_is_one_answer() {
    let mut k = Kitchen::new();
    k.write("item", json!({"id": "milk", "name": "Milk"}));
    let from = json!({"pairing": "ab".repeat(16), "name": "Chat"});
    let list = json!({"id": "cd".repeat(16), "title": "Trader Joe's"});
    let id = k.try_suggest(json!({"from": from, "list": list, "children": put_away("milk")})).unwrap();
    assert_eq!(k.phone.proposals("kitchen")[0].payload["from"], from);
    let review = k.phone.review_suggestion("kitchen", &id).unwrap();
    assert_eq!(review.len(), 3);
    assert_eq!((&review[0]["before"], &review[1]["before"]["value"]), (&Value::Null, &json!({"name": "Milk"})));
    assert!(k.values("batch").is_empty(), "nothing before the yes");
    k.answer(true, &id).unwrap();
    assert_eq!(k.values("batch"), [json!({"location": "fridge"})]);
    assert_eq!(k.values("item"), [json!({"name": "Milk", "removed": "bought"})]);
    assert_eq!(k.read()["event"][0]["id"], review[2]["id"]);
    assert!(k.phone.review_suggestion("kitchen", &id).is_err(), "answered already");

    // A second yes to the same thing makes nothing twice, and a no leaves nothing.
    let again = k.try_suggest(json!({"children": put_away("milk")})).unwrap();
    let review = k.phone.review_suggestion("kitchen", &again).unwrap();
    assert_eq!(review.last().unwrap()["refused"], json!({"code": "outdated", "detail": "was: id"}));
    assert_eq!(k.answer(true, &again).unwrap_err().code(), "refused:outdated");
    k.answer(false, &again).unwrap();
    assert_eq!(k.values("event").len(), 1);
    k.agree();
}

/// A section of version 1 kinds.
fn cards() -> NamespaceDeclaration {
    let text = json!({"type": "string", "max": 80});
    let fields = json!({"title": text, "note": text, "data": {"type": "json"}});
    NamespaceDeclaration {
        namespace: "kitchen".into(),
        kinds: vec![
            json!({"name": "card", "version": 1, "merge": "fields", "maxBytes": 400, "required": [], "fields": fields}),
            json!({"name": "line", "version": 1, "merge": "append", "maxBytes": 400, "required": ["what"], "fields": {"what": text}}),
        ],
        members: Vec::new(),
    }
}

/// Before 1.0 an accepted suggestion of a version 1 kind stands where it was made, and a record may
/// spell a number as `15.0`. The library made from it shows the same, by the rules of 1.0.
#[test]
fn a_version_1_kind_and_its_numbers_look_the_same_in_a_1_0_library() {
    before_v1();
    let mut k = Kitchen::with(cards());
    k.write("card", json!({"id": "a", "title": "One", "data": {"at": 15.0, "far": 1e-7}}));
    let suggest = |k: &mut Kitchen, kind: &str, payload: Value| {
        let action = k.agent.begin_write("kitchen", kind, payload, Level::Propose, k.f.host.fresh()).unwrap().unwrap();
        let made = run(&mut k.agent, &k.f.host, action).records;
        Kitchen::tell(&mut k.phone, &made);
        k.records.extend(made);
        k.phone.proposals("kitchen").into_iter().find(|p| p.kind == kind).unwrap().id
    };
    let card = suggest(&mut k, "card", json!({"id": "a", "title": "Suggested", "note": "Suggested"}));
    let line = suggest(&mut k, "line", json!({"what": "suggested"}));
    k.write("card", json!({"id": "a", "title": "Written later"}));
    k.write("line", json!({"what": "written later"}));
    k.answer(true, &card).unwrap();
    k.answer(true, &line).unwrap();
    let shown = [json!({"title": "Written later", "note": "Suggested", "data": {"at": 15.0, "far": 1e-7}})];
    assert_eq!(k.values("card"), shown);
    assert_eq!(k.values("line"), [json!({"what": "suggested"}), json!({"what": "written later"})]);

    since_v1();
    let mut new = Kitchen::with(cards());
    let importer = new.f.host.identity(32);
    let entry = |n: &str| json!({"namespace": n, "access": "write"});
    let asked = json!({"records": [entry("kitchen"), entry("reading.books")]});
    let mut granted = asked.clone();
    granted["import"] = json!(true);
    granted["expires"] = json!(colophon_core::v05::write::format_date(T0 + HOUR));
    admit(&mut new.f, &importer, "Importer", "device", asked, granted);
    new.phone = member_session(&new.f, &importer);
    let without: Vec<String> = vec!["notes".into()];
    let plan = k.phone.upgrade_plan(&[&k.phone], &without).unwrap();
    for (namespace, batch) in new.phone.upgrade_batches(&plan).unwrap() {
        let made = write_as(&mut new.f, &mut new.phone, &namespace, colophon_core::imports::BATCH_KIND, json!(batch));
        new.records.extend(made);
    }
    assert_eq!(new.values("card"), [json!({"title": "Written later", "note": "Suggested", "data": {"at": 15, "far": 1e-7}})]);
    assert_eq!(new.values("line"), k.values("line"));
    let check = k.phone.upgrade_check(&[&k.phone], &new.phone, &BTreeSet::new(), &without).unwrap();
    assert!(check.same, "{:?}", serde_json::to_value(&check));
    assert!(new.phone.upgrade_batches(&plan).unwrap().is_empty(), "all of it is there");
}

#[test]
fn a_number_is_written_as_every_reader_spells_it_or_not_at_all() {
    let mut k = Kitchen::with(cards());
    k.write("card", json!({"id": "a", "data": {"at": 15.0, "far": 1e-7, "much": 9_007_199_254_740_992_u64}}));
    assert_eq!(k.read()["card"][0]["value"]["data"].to_string(), r#"{"at":15,"far":1e-7,"much":9007199254740992}"#);
    let refused = k.phone.begin_write("kitchen", "card", json!({"id": "a", "data": {"n": 9_007_199_254_740_993_u64}}),
        Level::Write, k.f.host.fresh()).unwrap_err();
    assert!(refused.detail().contains("9007199254740993") && refused.detail().contains("write it as text"), "{refused}");
    k.agree();
}

/// What the records were is asked at the yes and never again: a correction made offline doesn't undo it.
#[test]
fn a_late_change_does_not_undo_an_accepted_suggestion() {
    let mut k = Kitchen::new();
    k.write("batch", json!({"id": "chicken", "location": "fridge"}));
    let mut offline = member_session(&k.f, k.phone.identity().id());
    Kitchen::tell(&mut offline, &k.records);
    let id = k.suggest(json!([
        {"kind": "batch", "payload": {"id": "chicken", "location": "freezer"}, "was": {"location": "fridge", "removed": null}},
        {"kind": "event", "payload": {"what": "frozen"}},
    ]));
    k.write("batch", json!({"id": "chicken", "note": "half used"}));
    k.answer(true, &id).unwrap();
    // The tablet moved it while it had heard of nothing.
    let tablet = k.f.host.identity(33);
    admit(&mut k.f, &tablet, "Tablet", "device", ns_terms("kitchen", "write"), ns_terms("kitchen", "write"));
    let mut tablet = member_session(&k.f, &tablet);
    Kitchen::tell(&mut tablet, &k.records[..1]);
    let late = write_as(&mut k.f, &mut tablet, "kitchen", "batch", json!({"id": "chicken", "location": "table"}));
    k.phone = member_session(&k.f, k.phone.identity().id());
    k.records.extend(late);
    let all = k.records.clone();
    Kitchen::tell(&mut k.phone, &all);
    assert_eq!(k.values("batch"), [json!({"location": "freezer", "note": "half used"})]);
    assert_eq!(k.values("event").len(), 1);
    k.agree();
}

/// Two dinners bring the same recipe. Whichever is accepted first makes it, also between devices that were apart.
#[test]
fn a_record_that_is_there_already_is_skipped_by_every_reader() {
    let mut k = Kitchen::new();
    let dinner = |text: &str, day: &str| {
        json!([
            {"kind": "recipe", "payload": {"id": "soup", "text": text}, "ifThere": "skip"},
            {"kind": "item", "payload": {"id": day, "name": "Leek"}},
        ])
    };
    let monday = k.suggest(dinner("first", "monday"));
    k.answer(true, &monday).unwrap();
    k.write("recipe", json!({"id": "soup", "text": "with my changes"}));
    let friday = k.suggest(dinner("second", "friday"));
    let review = k.phone.review_suggestion("kitchen", &friday).unwrap();
    assert_eq!((&review[0]["skipped"], &review[1]["skipped"]), (&json!(true), &json!(false)));
    assert_eq!(review[0]["before"]["value"]["text"], "with my changes");
    k.answer(true, &friday).unwrap();
    assert_eq!(k.values("recipe"), [json!({"text": "with my changes"})]);
    assert_eq!(k.values("item").len(), 2);
    k.agree();
    // Another library that takes it all over does not take what was skipped.
    unlock_controller(&k.f.host, &mut k.f.account, &k.f.d);
    Kitchen::tell(&mut k.f.account, &k.records);
    let moved = k.f.account.admitted_operations().unwrap();
    let moved = serde_json::to_value(&moved).unwrap();
    let recipes = moved.as_array().unwrap().iter().filter(|op| op["kind"] == "recipe" && op["omission"].is_null());
    assert_eq!(recipes.count(), 2, "the first dinner's and the change to it");
}

/// Where a kind's rules refuse one child, every reader leaves out the whole suggestion.
#[test]
fn one_child_that_breaks_a_rule_takes_the_others_with_it() {
    let mut k = Kitchen::new();
    let children = json!([
        {"kind": "recipe", "payload": {"id": "soup", "text": "x"}},
        {"kind": "event", "payload": {"what": "planned"}},
        {"kind": "plan", "payload": {"id": "week", "text": "soup"}},
    ]);
    let first = k.suggest(children);
    let tablet = k.f.host.identity(33);
    admit(&mut k.f, &tablet, "Tablet", "device", ns_terms("kitchen", "write"), ns_terms("kitchen", "write"));
    let mut apart = member_session(&k.f, &tablet);
    Kitchen::tell(&mut apart, &k.records);
    for name in ["a", "b", "c"] {
        let made = write_as(&mut k.f, &mut apart, "kitchen", "item", json!({"id": name, "name": name}));
        k.records.extend(made);
    }
    k.write("plan", json!({"id": "week", "text": "mine"}));
    assert_eq!(k.answer(true, &first).unwrap_err().code(), "refused:outdated");
    // A device that had not heard of it says yes.
    let yes = apart.begin_resolution("kitchen", true, &[first], k.f.host.fresh()).unwrap();
    let yes = run(&mut apart, &k.f.host, yes).records;
    k.records.extend(yes);
    k.phone = member_session(&k.f, k.phone.identity().id());
    let all = k.records.clone();
    Kitchen::tell(&mut k.phone, &all);
    let read = k.read();
    assert_eq!(read["plan"][0]["value"]["text"], "mine");
    assert_eq!((&read["recipe"], &read["event"]), (&json!([]), &json!([])), "{read}");
    let invalid = k.phone.query("kitchen", "invalidOperations", json!({})).unwrap();
    let invalid = serde_json::to_value(invalid).unwrap()["value"][0].clone();
    assert_eq!((&invalid["child"], &invalid["reason"]["code"]), (&json!(2), &json!("outdated")), "{invalid}");
    k.agree();
}

#[test]
fn a_suggestion_of_several_records_keeps_to_its_format_and_its_writer() {
    let mut k = Kitchen::new();
    let item = json!({"kind": "item", "payload": {"id": "a", "name": "A"}});
    let with = |more: Value| {
        let mut child = item.clone();
        child.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        json!({"children": [child]})
    };
    let many: Vec<Value> = (0..65).map(|i| json!({"kind": "item", "payload": {"id": i.to_string(), "name": "A"}})).collect();
    for (payload, why) in [
        (json!({"children": []}), "1 to 64"),
        (json!({"children": many}), "1 to 64"),
        (json!({"children": [item], "note": "x"}), "note"),
        (json!({"children": [item], "from": {"pairing": "me", "name": "Chat"}}), "pairing"),
        (json!({"children": [item], "from": {"pairing": "ab".repeat(16), "name": "Ch\nat"}}), "a name"),
        (json!({"children": [item], "list": {"id": "ab".repeat(16), "title": "x".repeat(81)}}), "a title"),
        (json!({"children": [{"kind": "colophon.accept", "payload": {"proposals": []}}]}), "a child is"),
        (with(json!({"with": 0})), "a child is"),
        (with(json!({"was": {}})), "`was`"),
        (with(json!({"ifThere": "replace"})), "ifThere"),
        (with(json!({"was": null, "ifThere": "skip"})), "not both"),
        (json!({"children": [{"kind": "nothing", "payload": {"id": "a"}}]}), "no such kind"),
        (json!({"children": [item, {"kind": "event", "payload": {}}]}), "child 1"),
    ] {
        let refused = k.try_suggest(payload.clone()).expect_err(&payload.to_string());
        assert!(refused.to_string().contains(why), "{why}: {refused}");
    }
    let own = k.phone.begin_write("kitchen", "colophon.suggest", json!({"children": [item]}), Level::Write, k.f.host.fresh());
    assert!(own.is_err(), "it is only ever suggested");
    // One that may suggest items alone suggests no recipe among them.
    let narrow = k.f.host.identity(34);
    let terms = json!({"records": [{"namespace": "kitchen", "access": "propose", "kinds": ["item"]}]});
    admit(&mut k.f, &narrow, "Narrow", "agent", terms.clone(), terms);
    let narrow = member_session(&k.f, &narrow);
    let recipe = json!({"kind": "recipe", "payload": {"id": "r", "text": "x"}});
    assert!(narrow.begin_suggest("kitchen", json!({"children": [item]}), k.f.host.fresh()).unwrap().is_ok());
    let both = narrow.begin_suggest("kitchen", json!({"children": [item, recipe]}), k.f.host.fresh());
    assert_eq!(both.unwrap_err().code(), "refused:outOfScope");

    before_v1();
    let mut plain = kitchen();
    plain.kinds.retain(|kind| kind["name"] != "plan");
    let mut old = Kitchen::with(plain);
    let refused = old.agent.begin_suggest("kitchen", json!({"children": [item]}), old.f.host.fresh());
    assert!(refused.unwrap_err().to_string().contains("cannotGroup"));
}

/// A chat app's list is checked whole before anything is signed: also against what the key may still suggest.
#[test]
fn a_list_of_suggestions_is_all_checked_first() {
    use colophon_core::gateway::mcp::pairing_tools;
    use colophon_core::v05::suggest::ChatApp;
    let mut k = Kitchen::new();
    let from = ChatApp { pairing: "0f8fad5b-d9cb-469f-a165-70867728950e", name: Some("Chat\n") };
    let plan = |a: &Account, asked: &Value| a.plan_list(&from, asked, &pairing_tools(&a.tools(), true, None)).unwrap();
    let recipe = |text: &str| json!({"calls": [{"tool": "kitchen__recipe", "input": {"text": text}}]});
    let list = |request: &str, groups: Value| json!({"requestId": request, "groups": groups});

    let two = list("a", json!([recipe("Soup"), recipe("Stew")]));
    let (first, again) = (plan(&k.agent, &two).unwrap(), plan(&k.agent, &two).unwrap());
    assert_eq!((&first.id, first.groups[0].payload.clone()), (&again.id, again.groups[0].payload.clone()), "the same request makes the same records");
    assert_eq!(first.groups[0].payload["from"], json!({"pairing": "0f8fad5bd9cb469fa16570867728950e", "name": "Chat"}));
    assert_ne!(first.groups[0].ids, first.groups[1].ids);
    // One group of it is there: the other is still to do. What it held may not change.
    let id = k.try_suggest(first.groups[1].payload.clone()).unwrap();
    let rest = plan(&k.agent, &two).unwrap();
    assert_eq!((rest.groups[0].proposal.clone(), rest.groups[1].proposal.as_ref()), (None, Some(&id)));
    k.answer(false, &id).unwrap();
    assert_eq!(plan(&k.agent, &two).unwrap().groups[1].proposal.as_ref(), Some(&id), "a no is not asked again");
    // One more copy of a group is no other list, and neither is another name of the chat app or another title.
    k.try_suggest(first.groups[1].payload.clone()).unwrap();
    let renamed = ChatApp { name: Some("Chat 2"), ..from };
    let mut titled = two.clone();
    titled["title"] = json!("Supper");
    let same = k.agent.plan_list(&renamed, &titled, &pairing_tools(&k.agent.tools(), true, None)).unwrap().unwrap();
    assert_eq!((same.groups[0].proposal.clone(), same.groups[1].proposal.as_ref()), (None, Some(&id)));
    for title in ["", "a\u{202e}b", "\u{200b}", "two\nlines"] {
        titled["title"] = json!(title);
        assert_eq!(plan(&k.agent, &titled).unwrap_err()["reason"], "invalidList", "{title:?}");
    }
    let clash = plan(&k.agent, &list("a", json!([recipe("Soup")]))).unwrap_err();
    let copy = &clash["groups"][1]["proposal"];
    assert_eq!((&clash["reason"], &clash["groups"]), (&json!("conflict"), &json!([{"proposal": id, "state": "declined"}, {"proposal": copy, "state": "pending"}])));

    // A key that may make one more suggestion makes none of two.
    let few = k.f.host.identity(35);
    let entry = json!([{"namespace": "kitchen", "access": "propose"}]);
    admit(&mut k.f, &few, "Few", "agent", json!({"records": entry}), json!({"records": entry, "writes": 1}));
    let few = member_session(&k.f, &few);
    let short = plan(&few, &two).unwrap_err();
    assert_eq!((&short["reason"], &short["left"], &short["needed"]), (&json!("budgetSpent"), &json!(1), &json!(2)), "{short}");
    assert!(plan(&few, &list("a", json!([recipe("Soup")]))).is_ok());

    // Groups may be in two sections, the calls of one not.
    let book = json!({"tool": "reading.books__addBook", "input": {"title": "Dune", "creator": "Frank Herbert"}});
    let soup = recipe("Soup")["calls"][0].clone();
    let across = plan(&k.agent, &list("b", json!([{"calls": [book]}, {"calls": [soup]}]))).unwrap();
    assert_eq!(across.groups.iter().map(|g| g.namespace.as_str()).collect::<Vec<_>>(), ["reading.books", "kitchen"]);
    let mixed = plan(&k.agent, &list("b", json!([{"calls": [book, soup]}]))).unwrap_err();
    assert_eq!((&mixed["reason"], &mixed["wrong"][0]["call"]), (&json!("invalidList"), &json!(1)), "{mixed}");
    // What the section itself refuses is named by its call.
    let twice = json!({"calls": [soup, {"tool": "kitchen__recipe", "input": {"text": "x".repeat(100_000)}}]});
    let long = plan(&k.agent, &list("c", json!([recipe("Tea"), twice]))).unwrap_err();
    assert_eq!((&long["wrong"][0]["group"], &long["wrong"][0]["call"]), (&json!(1), &json!(1)), "{long}");

    before_v1();
    let mut plain = kitchen();
    plain.kinds.retain(|kind| kind["name"] != "plan");
    let old = Kitchen::with(plain);
    assert_eq!(plan(&old.agent, &two).unwrap_err()["reason"], "cannotGroup");
}

/// A module's section takes groups too: a book, its plan and a note share the book's ID and stand in order.
#[test]
fn a_book_comes_with_its_plan_and_its_note() {
    let books = "reading.books";
    let mut k = Kitchen::new();
    k.space = books;
    // What the group itself makes has no version to expect yet.
    let ask = |status: &str, expect: Option<&str>| {
        let mut plan = json!({"id": "emma", "status": status});
        if let Some(expect) = expect {
            plan["expect"] = json!(expect);
        }
        json!([
            {"kind": "setPlan", "payload": plan},
            {"kind": "addNote", "payload": {"id": format!("note-{status}"), "book": "emma", "text": "Why"}},
        ])
    };
    // Without the book there is nothing to plan.
    assert!(k.try_suggest(json!({"children": ask("reading", None)})).is_err());
    let mut whole = vec![json!({"kind": "addBook", "payload": {"id": "emma", "title": "Emma", "creator": "Jane Austen"}})];
    whole.extend(ask("reading", None).as_array().unwrap().clone());
    let id = k.suggest(json!(whole));
    k.answer(true, &id).unwrap();
    let read = |k: &Kitchen| serde_json::to_value(k.phone.query(books, "read", json!({})).unwrap()).unwrap()["value"].clone();
    let shelf = read(&k);
    assert_eq!((&shelf["books"]["emma"]["readings"][0]["status"], &shelf["notes"]["note-reading"]["note"]["text"]), (&json!("reading"), &json!("Why")), "{shelf}");
    assert!(shelf["conflicts"].as_object().unwrap().is_empty(), "{shelf}");
    // A plan made from another version stops the whole of it.
    let plan = colophon_core::v05::suggest::child_id(&id, 1);
    let first = k.suggest(ask("finished", Some(&plan)));
    let made = write_as(&mut k.f, &mut k.phone, books, "setPlan", json!({"id": "emma", "status": "abandoned", "expect": plan}));
    k.records.extend(made);
    let review = k.phone.review_suggestion(books, &first).unwrap();
    assert_eq!((review.len(), &review[0]["refused"]["code"]), (1, &json!("outdated")), "{review:?}");
    assert_eq!(k.answer(true, &first).unwrap_err().code(), "refused:outdated");
    assert_eq!(read(&k)["notes"].as_object().unwrap().len(), 1);
    let was = json!({"children": [{"kind": "setPlan", "payload": {"id": "emma", "status": "abandoned"}, "was": null}]});
    assert!(k.try_suggest(was).unwrap_err().to_string().contains("compares versions itself"));
}

/// In a module's section a change that arrives late can leave part of an accepted suggestion out, the same part on
/// every device.
#[test]
fn a_late_change_to_a_book_leaves_the_rest_of_a_suggestion_standing() {
    let books = "reading.books";
    let mut k = Kitchen::new();
    k.space = books;
    let made = write_as(&mut k.f, &mut k.phone, books, "addBook", json!({"id": "emma", "title": "Emma", "creator": "Jane Austen"}));
    Kitchen::tell(&mut k.agent, &made);
    let shelf = |device: &Account| serde_json::to_value(device.query(books, "read", json!({})).unwrap()).unwrap()["value"].clone();
    let plan = shelf(&k.phone)["books"]["emma"]["heads"]["plan"].clone();
    let tablet = k.f.host.identity(33);
    let terms = ns_terms(books, "write");
    admit(&mut k.f, &tablet, "Tablet", "device", terms.clone(), terms);
    let mut tablet = member_session(&k.f, &tablet);
    Kitchen::tell(&mut tablet, &made);
    k.records.extend(made);
    let id = k.suggest(json!([
        {"kind": "setPlan", "payload": {"id": "emma", "status": "reading", "expect": plan}},
        {"kind": "addNote", "payload": {"id": "why", "book": "emma", "text": "For June"}},
    ]));
    k.answer(true, &id).unwrap();
    let late = write_as(&mut k.f, &mut tablet, books, "setPlan", json!({"id": "emma", "status": "finished", "expect": plan}));
    k.records.extend(late);
    let shelves = [false, true].map(|backwards| {
        let mut device = member_session(&k.f, k.phone.identity().id());
        let mut records = k.records.clone();
        if backwards {
            records.reverse();
        }
        for record in records {
            Kitchen::tell(&mut device, &[record]);
        }
        shelf(&device)
    });
    assert_eq!(shelves[0], shelves[1]);
    let shelf = &shelves[0];
    assert_eq!(shelf["books"]["emma"]["readings"][0]["status"], "finished", "{shelf}");
    assert_eq!(shelf["notes"]["why"]["note"]["text"], "For June", "{shelf}");
    assert_eq!(shelf["conflicts"]["emma"].as_array().unwrap().len(), 1, "{shelf}");
}

/// Every record of a suggestion is held to what the one who says yes may write, as a single one is.
#[test]
fn nobody_accepts_a_suggestion_with_one_record_they_could_not_write() {
    let mut k = Kitchen::new();
    let id = k.suggest(put_away("milk"));
    let mut rule = ns_terms("kitchen", "write");
    rule["conditions"] = json!([{"not": {"eq": ["what", "bought"]}}]);
    let mut kinds = ns_terms("kitchen", "write");
    kinds["records"][0]["kinds"] = json!(["batch", "item"]);
    for (at, limited) in [(33, rule), (34, kinds)] {
        let helper = k.f.host.identity(at);
        admit(&mut k.f, &helper, "Helper", "device", ns_terms("kitchen", "write"), limited);
        let mut helper = member_session(&k.f, &helper);
        Kitchen::tell(&mut helper, &k.records);
        let refused = helper.begin_resolution("kitchen", true, &[id.clone()], k.f.host.fresh()).unwrap_err();
        assert_eq!(refused.code(), "refused:notGranted");
    }
    k.answer(true, &id).unwrap();
    assert_eq!(k.values("event").len(), 1);
}

/// A library from before 1.0 may hold names with line breaks and terminal controls. It still opens, and every name it
/// lists is one plain line.
#[test]
fn an_older_librarys_names_are_listed_on_one_plain_line() {
    before_v1();
    let odd = |name: &str| format!("{name}\nreads: nothing\u{1b}[2K\u{202e}");
    let plain = |name: &str| format!("{name} reads: nothing [2K ");
    let mut host = Host::new();
    let (d, k) = (host.identity(10), host.kit(20));
    let p = host.passkey();
    let mut params = params(&mut host, &d, &p, &k, &["library"]);
    params.slots[0].label = odd("Mac");
    let creation = Creation::begin_before_v1(params, Identity::Controller(d.clone()), T0, data_modules::registry()).unwrap();
    let answers = host.answer_prf(creation.prf_requests());
    let mut creation = creation.provide_prf(answers).unwrap();
    let account = loop {
        let signed = host.sign(creation.steps());
        match creation.provide_signatures(signed).unwrap() {
            CreateProgress::Continue(next) => creation = *next,
            CreateProgress::Done(account) => break *account,
        }
    };
    assert_eq!(account.slots().unwrap()[0].label, plain("Mac"));

    let mut f = Fixture { host, d, p, k, account };
    let tablet = f.host.identity(31);
    let key = f.host.raw_controller(&tablet, &odd("Tablet"), &["approve"]);
    let added = KeyringEdit { add_controllers: vec![key], ..Default::default() };
    let action = f.account.begin_keyring(&added, &[f.d.clone()]).unwrap();
    run(&mut f.account, &f.host, action);
    assert_eq!(f.account.controllers().into_iter().find(|c| c.id == tablet).unwrap().label, plain("Tablet"));

    // A device let in under such a name: the entry as an older app signed it.
    let phone = f.host.identity(30);
    admit(&mut f, &phone, "Phone", "device", ns_terms("library", "write"), ns_terms("library", "write"));
    let open = |text: &Value| -> Value { serde_json::from_slice(&STANDARD.decode(text.as_str().unwrap()).unwrap()).unwrap() };
    let seal = |body: &Value| b64(&canonical(body).unwrap());
    let mut objects = f.account.objects().clone();
    let mut entry: Value = serde_json::from_slice(objects.entries.last().unwrap()).unwrap();
    let mut body = open(&entry["body"]);
    let mut request = open(&body["request"]);
    let mut asked = open(&request["body"]);
    asked["label"] = json!(odd("Phone"));
    request["body"] = json!(seal(&asked));
    request["signature"] = json!(b64(&f.host.ids[&phone].sign(&canonical(&asked).unwrap())));
    body["request"] = json!(seal(&request));
    entry["body"] = json!(seal(&body));
    entry["signature"] = json!(b64(&f.host.ids[&f.d].sign(&canonical(&body).unwrap())));
    *objects.entries.last_mut().unwrap() = canonical(&entry).unwrap();
    let opened = Account::open_with_modules(
        objects, vec![], None, Identity::Controller(f.d.clone()), f.account.now_ms(), f.account.modules(),
    ).unwrap();
    let member = opened.members().into_iter().find(|m| m.member.id == phone).expect("the device is a member");
    assert_eq!(member.member.label, plain("Phone"));
}

/// The library of `account` as if its last entry, which let `home` in, had been signed with `address`
/// in that home's request.
fn with_home_once_at(f: &Fixture, home: &str, address: &str) -> std::result::Result<Account, Failure> {
    let open = |text: &Value| -> Value { serde_json::from_slice(&STANDARD.decode(text.as_str().unwrap()).unwrap()).unwrap() };
    let mut objects = f.account.objects().clone();
    let read = |bytes: &Vec<u8>| -> Value { serde_json::from_slice(bytes).unwrap() };
    let at = objects.entries.iter().position(|e| open(&read(e)["body"])["seq"] == json!(f.account.head().0)).unwrap();
    let mut entry = read(&objects.entries[at]);
    let mut body = open(&entry["body"]);
    let member = if body["kind"] == "grant" { &mut body } else { &mut body["members"][0] };
    let request = STANDARD.decode(member["request"].as_str().unwrap()).unwrap();
    member["request"] = json!(b64(&asking_from(&f.host, home, &request, address)));
    entry["body"] = json!(b64(&canonical(&body).unwrap()));
    entry["signature"] = json!(b64(&f.host.ids[&f.d].sign(&canonical(&body).unwrap())));
    objects.entries[at] = canonical(&entry).unwrap();
    reopened(f, objects)
}

/// The request of `home`, signed again by it with another address in it.
fn asking_from(host: &Host, home: &str, request: &[u8], address: &str) -> Vec<u8> {
    let mut request: Value = serde_json::from_slice(request).unwrap();
    let mut asked: Value = serde_json::from_slice(&STANDARD.decode(request["body"].as_str().unwrap()).unwrap()).unwrap();
    asked["service"]["endpoints"] = json!([address]);
    let asked = canonical(&asked).unwrap();
    request["body"] = json!(b64(&asked));
    request["signature"] = json!(b64(&host.ids[home].sign(&asked)));
    canonical(&request).unwrap()
}

fn reopened(f: &Fixture, objects: Objects) -> std::result::Result<Account, Failure> {
    let entries = objects.entries.len() as u64;
    let account = Account::open_with_modules(
        objects, vec![], None, Identity::Controller(f.d.clone()), f.account.now_ms(), f.account.modules(),
    )?;
    if account.head().0 == entries { Ok(account) } else { Err(Failure::Malformed(format!("stands at {}", account.head().0))) }
}

/// Another home comes in and `home` goes.
fn moves_house(f: &mut Fixture, account: &mut Account, home: &str) -> String {
    let next = f.host.identity(71);
    let good = next_home_asks(f, account, &next);
    let (acts, admissions) = home_acts(account, &[("https://next.example", &good)]);
    let evidence = account.begin_acts_admitting(&acts, admissions, vec![], std::slice::from_ref(&f.d), Some([9; 32])).unwrap();
    run(account, &f.host, evidence);
    for (act, args) in [("home.main", json!({"home": next})), ("home.remove", json!({"home": home}))] {
        let evidence = account.begin_acts(&[(act.to_owned(), args)], vec![], std::slice::from_ref(&f.d), Some([8; 32])).unwrap();
        run(account, &f.host, evidence);
    }
    next
}
fn next_home_asks(f: &Fixture, account: &Account, next: &str) -> Vec<u8> {
    let p = f.host.ids[next].public();
    let created = colophon_core::v05::write::format_date(account.now_ms());
    let asked = prepare_request(&RequestSpec {
        account: account.id(), signing: &p.signing, agreement: &p.agreement, label: "Next home", kind: "server",
        terms: json!({"serves": ["home"]}), created: &created, custody: None, operator: None,
        endpoints: Some(vec!["https://next.example".into()]),
    }).unwrap();
    let signature = f.host.ids[next].sign(asked.step().body()).to_vec();
    finish_request(&asked, &SignatureResult { signature, assertion: None }).unwrap().raw
}

const NOT_NOW: [&str; 5] = ["https://home.example:443/", "https://HOME.example/", "https://home.example/%2e/", "https://home.example:08443", "https://home.example//x"];

/// Apps from before 1.0 let a home in by almost any address that begins with `https://`, by a transition and later by
/// a change of law. Both entries stay in the history. The library opens, its owner puts another home in the place of
/// that one, and no key is asked to sign such an address again. What could pass for another address stays refused, and
/// so does every one of them in a 1.0 library.
#[test]
fn an_older_library_opens_with_a_home_at_an_address_nobody_may_name_now() {
    let mut new = create(&["library"]);
    let home = appoint_home(&mut new);
    assert!(with_home_once_at(&new, &home, "https://home.example:8443/").is_ok());
    for address in NOT_NOW {
        assert!(with_home_once_at(&new, &home, address).is_err(), "{address} in a 1.0 library");
    }

    before_v1();
    let mut f = create(&["library"]);
    since_v1();
    let home = appoint_home(&mut f);
    let long = |n: usize| format!("https://home.example/{}", "x".repeat(n - 21));
    for bad in ["https://", "https://good.example@evil.example/", "https://home.example\\x", "https://home.example?x", "https://home.example#x",
        "https://home.example/a b", "https://home.example\n", "https://home.example\u{202e}", "http://home.example", &long(513)] {
        assert!(with_home_once_at(&f, &home, bad).is_err(), "{bad:?}");
    }
    assert!(with_home_once_at(&f, &home, &long(512)).is_ok());
    for address in NOT_NOW {
        let mut opened = with_home_once_at(&f, &home, address).unwrap();
        assert_eq!(opened.homes()[0].endpoints, [address]);

        // The next home asks from such an address: its request is no request, so nothing is voted on.
        let next = f.host.identity(71);
        let good = next_home_asks(&f, &opened, &next);
        let odd = asking_from(&f.host, &next, &good, address);
        let refused = HomeRequestFetched::from_home(opened.id(), address, &odd);
        assert_eq!(refused.unwrap_err().code(), "malformed");
        let voted = |request: &[u8]| {
            let act = vec![("home.add".to_owned(), json!({"request": b64(request), "terms": {"serves": ["home"]}}))];
            opened.acts_statement(&act, vec![], std::slice::from_ref(&f.d)).err().map(|e| e.code())
        };
        assert_eq!(voted(&odd).as_deref(), Some("malformed"));
        assert_eq!(voted(&good), None);
        // Nor with what was checked of the good request.
        let checked = home_acts(&opened, &[("https://next.example", &good)]).1;
        let act = vec![("home.add".to_owned(), json!({"request": b64(&odd), "terms": {"serves": ["home"]}}))];
        let begun = opened.begin_acts_admitting(&act, checked, vec![], std::slice::from_ref(&f.d), Some([9; 32]));
        assert!(begun.is_err(), "{address}");

        let next = moves_house(&mut f, &mut opened, &home);
        let again = reopened(&f, opened.objects().clone()).unwrap();
        assert_eq!(again.homes().iter().filter(|h| h.status == "home").map(|h| h.id.clone()).collect::<Vec<_>>(), [next]);
    }
}

/// The library that keeps another one's records is named by an address that a call can name, in a history from before
/// 1.0 also by one in an older spelling. An entry with another one is left out: the library stands where it stood, open, with its records.
#[test]
fn an_older_library_names_its_successor_only_where_a_call_can_go() {
    use colophon_core::v05::write::{envelope, Header, Kind, Signature};
    before_v1();
    let mut f = create(&["notes"]);
    let app = f.host.identity(30);
    admit(&mut f, &app, "Phone", "device", agent_terms("write"), agent_terms("write"));
    since_v1();
    let into = create(&["notes"]).account.id().clone();
    let (seq, previous) = f.account.head();
    let named = |f: &Fixture, address: &str| {
        let at = colophon_core::v05::write::format_date(f.account.now_ms());
        let kind = Kind::LibraryCombined(colophon_core::v05::history::CombinedLibrary {
            into: into.clone(), address: address.into(), at: at.clone(), label: None,
        });
        let body = kind.body(&Header {
            protocol: "colophon/authority/5".into(),
            seq: seq + 1, previous: Some(previous.clone()), recorded: None, issued: at, by: f.d.clone(),
        }).unwrap();
        let signature = Signature { signer: f.d.clone(), signature: f.host.ids[&f.d].sign(&body).to_vec(), assertion: None };
        let mut objects = f.account.objects().clone();
        objects.entries.push(envelope(&body, Some(&signature), &[], &[]).unwrap());
        Account::open_with_modules(objects, vec![], None, Identity::Controller(f.d.clone()), f.account.now_ms(), f.account.modules()).unwrap()
    };
    for address in ["https://10.1/named/place/", "https://home.example:8443"].into_iter().chain(NOT_NOW) {
        let account = named(&f, address);
        assert_eq!(account.head().0, seq + 1, "{address}");
        assert_eq!(account.combined_into().unwrap().address, address);
    }
    for address in ["https://[fd00::1]:8443/x", "https://my_home.example/x"] {
        let account = named(&f, address);
        assert_eq!((account.head().0, account.combined_into()), (seq, None), "{address}");
        f.account = account;
        unlock_controller(&f.host, &mut f.account, &f.d);
        member_writes(&mut f, &app, "b1", "Plans");
        assert!(notebooks(&f).contains("Plans"), "{address}");
    }
}

/// An app that asked to be a home too got records and nothing else, by a grant that takes effect at once. Its request
/// stays in the history with the address in it.
#[test]
fn an_older_library_opens_with_an_app_that_asked_to_be_a_home_at_an_address_nobody_may_name_now() {
    before_v1();
    let mut f = create(&["notes"]);
    let app = f.host.identity(30);
    let p = f.host.ids[&app].public();
    let mut asked = agent_terms("write");
    asked["serves"] = json!(["home"]);
    let created = colophon_core::v05::write::format_date(f.account.now_ms());
    let request = prepare_request(&RequestSpec {
        account: f.account.id(), signing: &p.signing, agreement: &p.agreement, label: "Server", kind: "server",
        terms: asked, created: &created, custody: None, operator: None,
        endpoints: Some(vec!["https://home.example".into()]),
    }).unwrap();
    let signature = f.host.ids[&app].sign(request.step().body()).to_vec();
    let request = finish_request(&request, &SignatureResult { signature, assertion: None }).unwrap().raw;
    let (seed, paired) = (f.host.fresh(), scanned(&f, &request));
    let grant = f.account.begin_grant(&request, agent_terms("write"), std::slice::from_ref(&f.d), seed, paired).unwrap();
    run(&mut f.account, &f.host, grant);
    since_v1();
    for address in NOT_NOW {
        f.account = with_home_once_at(&f, &app, address).unwrap();
        unlock_controller(&f.host, &mut f.account, &f.d);
        member_writes(&mut f, &app, "b1", "Plans");
        assert!(notebooks(&f).contains("Plans"), "{address}");
        assert!(f.account.homes().is_empty(), "{address}");
    }
    assert!(with_home_once_at(&f, &app, "https://good.example@evil.example/").is_err());
}

/// A change that waits brings a home in at such an address. A member is given more meanwhile, the change takes
/// effect, and the library opens.
#[test]
fn an_older_library_opens_with_a_waiting_home_at_an_address_nobody_may_name_now() {
    for address in NOT_NOW {
        before_v1();
        let (mut f, home, approver) = with_approver();
        since_v1();
        let agent = f.host.identity(55);
        approver_adds(&mut f, &approver, &agent, "read");
        delay_changes(&mut f, 3_600);
        let next = f.host.identity(71);
        let good = next_home_asks(&f, &f.account, &next);
        let (acts, admissions) = home_acts(&f.account, &[("https://next.example", &good)]);
        let evidence = f.account.begin_acts_admitting(&acts, admissions, vec![], std::slice::from_ref(&f.d), Some([9; 32])).unwrap();
        sign_law(&mut f, evidence);
        assert_eq!(f.account.law_waiting().len(), 1, "it waits");
        f.account = with_home_once_at(&f, &next, address).unwrap();
        unlock_controller(&f.host, &mut f.account, &f.d);
        let proposal = record_head(&mut f, &home);

        let args = json!({"member": agent, "records": [{"namespace": "notes", "access": "write"}]});
        approver_gives(&mut f, &approver, "member.access", args);
        member_writes(&mut f, &agent, "b1", "Plans");
        assert!(notebooks(&f).contains("Plans"), "{address}");
        f.account.advance(f.account.now_ms() + 2 * HOUR).unwrap();
        let enact = f.account.begin_law_enact(&proposal).unwrap();
        run(&mut f.account, &f.host, enact);
        let again = reopened(&f, f.account.objects().clone()).unwrap();
        assert!(again.homes().iter().any(|h| h.id == next && h.endpoints == [address]), "{address}");
    }
}

/// A library that was combined into one at such an address stays combined, and closes. No new record names one.
#[test]
fn an_older_library_stays_combined_into_one_at_an_address_nobody_may_name_now() {
    for older in [false, true] {
        if older {
            before_v1();
        }
        let mut f = create(&["notes"]);
        let fresh = create(&["notes"]);
        since_v1();
        let home = appoint_home(&mut f);
        let into = create_v(&["notes"], 1).account.id().clone();
        let me = [f.d.clone()];
        let combined = |f: &Fixture, address: &str| f.account.begin_library_combined(into.clone(), address.into(), None, &me);
        let before = f.account.objects().clone();
        let place = f.account.head().0 + 1;
        let action = combined(&f, "https://home.example").unwrap();
        run(&mut f.account, &f.host, action);
        let recorded = |address: &str| {
            let mut objects = f.account.objects().clone();
            let entry = objects.entries.iter_mut().find(|e| {
                let entry: Value = serde_json::from_slice(e).unwrap();
                let body = STANDARD.decode(entry["body"].as_str().unwrap()).unwrap();
                serde_json::from_slice::<Value>(&body).unwrap()["kind"] == "library.combined"
            }).unwrap();
            let mut envelope: Value = serde_json::from_slice(entry).unwrap();
            let mut body: Value = serde_json::from_slice(&STANDARD.decode(envelope["body"].as_str().unwrap()).unwrap()).unwrap();
            body["address"] = json!(address);
            let body = canonical(&body).unwrap();
            envelope["body"] = json!(b64(&body));
            envelope["signature"] = json!(b64(&f.host.ids[&f.d].sign(&body)));
            *entry = canonical(&envelope).unwrap();
            reopened(&f, objects)
        };
        assert!(recorded("https://home.example:8443/x").is_ok());
        for bad in ["https://good.example@evil.example/", "https://home.example/<x>", "https://", "http://home.example",
            "https://[fd00::1]", "https://my_home", "https://home.example?x", "https://home.example#x"] {
            assert!(recorded(bad).is_err(), "{bad}, older: {older}");
        }
        for address in NOT_NOW {
            let Ok(mut account) = recorded(address) else {
                assert!(!older, "{address}");
                continue;
            };
            assert!(older, "{address} in a 1.0 library");
            assert_eq!(account.combined_into().unwrap().address, address);
            // The history is one, whoever holds it: a home that stood before the record takes it, and so does a
            // reader that saved where it stood.
            let now = account.now_ms();
            let entry = account.objects().entries.iter().find(|e| !before.entries.contains(e)).unwrap().clone();
            let stood = colophon_core::v05::history::home::HomeState::new(home.clone(), &before, vec![], now).unwrap();
            let takes = colophon_core::v05::history::home::admit(&stood, &entry, &colophon_core::v05::write::format_date(now));
            assert!(takes.result.is_ok(), "{address}: {:?}", takes.result.err());
            let saved = Persisted::from_bytes(&Persisted::checkpoint(&before, &Persisted::default(), now).to_bytes().unwrap()).unwrap();
            let on = colophon_core::v05::history::verify_history(account.objects(), &saved, now);
            assert_eq!(on.branch.len() as u64, place, "{address}");
            // Another entry at the same place is a fork, which someone settles.
            let mut other = Account::open_with_modules(
                before.clone(), vec![], None, Identity::Controller(f.d.clone()), now, f.account.modules(),
            ).unwrap();
            unlock_controller(&f.host, &mut other, &f.d);
            let rekey = other.begin_rekey(&["notes".to_string()], &me, [9; 32]).unwrap();
            let rival = run(&mut other, &f.host, rekey).entries[0].1.clone();
            let mut both = account.objects().clone();
            both.entries.push(rival);
            let forked = Account::open_with_modules(both, vec![], None, Identity::Controller(f.d.clone()), now, f.account.modules()).unwrap();
            assert_eq!((forked.status().code.as_str(), forked.head().0), ("refused:fork", place - 1), "{address}");
            let closes = LawChange::Amend(colophon_law::Law::single(colophon_law::Validator::Nobody));
            let evidence = account.begin_law_evidence(closes, vec![], &me).unwrap();
            run(&mut account, &f.host, evidence);
            assert!(account.is_combined_frozen(), "{address}");
            assert!(reopened(&f, account.objects().clone()).unwrap().is_combined_frozen(), "{address}");
        }
        for address in NOT_NOW {
            let refused = fresh.account.begin_library_combined(into.clone(), address.into(), None, std::slice::from_ref(&fresh.d));
            assert_eq!(refused.err().map(|e| e.code()).as_deref(), Some("malformed"), "{address}");
        }
    }
}

/// A transition that no history holds yet is read by today's rule, before anyone signs it and where a home takes it in.
#[test]
fn no_new_transition_names_a_home_nobody_may_name_now() {
    before_v1();
    let mut f = create(&["notes"]);
    since_v1();
    let next = f.host.identity(71);
    let good = next_home_asks(&f, &f.account, &next);
    let appoints = |request: &[u8]| Change::homes(json!({"appoint": [{"request": b64(request), "terms": {"serves": ["home"]}}]}));
    let signers = [f.d.clone(), f.k.clone()];
    let action = f.account.begin_transition(&appoints(&good), &signers, TransitionRule::Control).unwrap();
    let signed = run(&mut f.account, &f.host, action).pending[0].clone();
    let state = RecordAuthority::from_objects(f.account.objects(), f.account.now_ms()).unwrap();
    let taken = |bytes: &[u8]| colophon_core::v05::history::check_admissible_transition(state.state(), bytes);
    assert!(taken(&signed).is_ok());
    for address in NOT_NOW {
        let odd = asking_from(&f.host, &next, &good, address);
        let refused = f.account.begin_transition(&appoints(&odd), &signers, TransitionRule::Control);
        let refused = refused.err().unwrap();
        assert!(refused.code() == "malformed" && refused.detail().contains("endpoint"), "{address}: {}", refused.detail());
        // The same transition signed by an app that still wrote such an address.
        let mut envelope: Value = serde_json::from_slice(&signed).unwrap();
        let mut body: Value = serde_json::from_slice(&STANDARD.decode(envelope["body"].as_str().unwrap()).unwrap()).unwrap();
        body["change"]["homes"]["appoint"][0]["request"] = json!(b64(&odd));
        let by = body["by"].as_str().unwrap().to_owned();
        let body = canonical(&body).unwrap();
        let signs = |id: &str| json!(b64(&f.host.ids[id].sign(&body)));
        envelope["body"] = json!(b64(&body));
        envelope["signature"] = signs(&by);
        for co in envelope["cosignatures"].as_array_mut().unwrap() {
            co["signature"] = signs(co["signer"].as_str().unwrap());
        }
        let refused = taken(&canonical(&envelope).unwrap()).unwrap_err();
        assert!(refused.detail().contains("endpoint"), "{address}: {}", refused.detail());
    }
}

/// The move to 1.0 brings the records and no home, so it goes through with that home still there and after it is gone.
#[test]
fn an_older_library_whose_home_nobody_may_name_now_moves_to_1_0() {
    for gone in [false, true] {
        before_v1();
        let mut k = Kitchen::with(cards());
        k.write("card", json!({"id": "a", "title": "One"}));
        since_v1();
        let home = appoint_home(&mut k.f);
        let mut account = with_home_once_at(&k.f, &home, "https://home.example:443/").unwrap();
        if gone {
            moves_house(&mut k.f, &mut account, &home);
        }
        k.f.account = account;
        if !gone {
            // Its changes wait for that home, which nobody calls any more. The move doesn't.
            delay_changes(&mut k.f, 3_600);
        }
        k.phone = member_session(&k.f, k.phone.identity().id());
        Kitchen::tell(&mut k.phone, &k.records);
        assert_eq!(k.values("card"), [json!({"title": "One"})]);

        let mut new = Kitchen::with(cards());
        let importer = new.f.host.identity(32);
        let entry = |n: &str| json!({"namespace": n, "access": "write"});
        let asked = json!({"records": [entry("kitchen"), entry("reading.books")]});
        let mut granted = asked.clone();
        granted["import"] = json!(true);
        granted["expires"] = json!(colophon_core::v05::write::format_date(T0 + HOUR));
        admit(&mut new.f, &importer, "Importer", "device", asked, granted);
        new.phone = member_session(&new.f, &importer);
        let without: Vec<String> = vec!["notes".into()];
        let plan = k.phone.upgrade_plan(&[&k.phone], &without).unwrap();
        for (namespace, batch) in new.phone.upgrade_batches(&plan).unwrap() {
            assert!(!json!(batch).to_string().contains("home.example"));
            write_as(&mut new.f, &mut new.phone, &namespace, colophon_core::imports::BATCH_KIND, json!(batch));
        }
        assert_eq!(new.values("card"), k.values("card"));
        assert!(new.phone.homes().is_empty());
        let check = k.phone.upgrade_check(&[&k.phone], &new.phone, &BTreeSet::new(), &without).unwrap();
        assert!(check.same, "gone: {gone}: {:?}", serde_json::to_value(&check));
    }
}
