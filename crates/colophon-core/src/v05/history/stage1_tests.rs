#![allow(clippy::unwrap_used)]

#[path = "../../../tests/v05_engine_support/mod.rs"]
pub(crate) mod support;

use super::{
    parse_entry, state, verify_history, Activation, CombinedLibrary, Entry, Objects, Persisted,
    State, Suspension,
};
use crate::v05::ids::AccountId;
use crate::v05::write::{envelope, format_date, Header, Kind, Signature};
use colophon_core::v05::account::RevokeKeep;
use colophon_law::model::{Law, Validator};
use serde_json::{json, Value};
use support::{Fixture, HOUR, T0};

const ISSUED: i64 = T0 + 120_000;

// The fixture generates the same wire objects using the ordinary library build.
fn fixture_objects(fixture: &Fixture) -> Objects {
    let objects = fixture.account.objects();
    Objects {
        entries: objects.entries.clone(),
        pending: objects.pending.clone(),
        heads: objects.heads.clone(),
        ..Objects::default()
    }
}

fn fixture() -> (Fixture, String, State, Entry) {
    let mut f = support::create_v(&["notes"], 3);
    let member = f.host.identity(91);
    let mut terms = support::terms_for(&[("notes", "read")]);
    terms["expires"] = json!(format_date(T0 + HOUR));
    let before = verify_history(&fixture_objects(&f), &Persisted::default(), T0)
        .state
        .unwrap();
    support::admit(&mut f, &member, "Member", "agent", terms.clone(), terms);
    let grant = parse_entry(f.account.objects().entries.last().unwrap()).unwrap();
    assert_eq!(grant.kind, "grant");
    (f, member, before, grant)
}

fn admit_fixture() -> (Fixture, String, State) {
    let (f, member, before, grant) = fixture();
    let after = parity(&before, &grant, T0).unwrap();
    (f, member, after)
}

fn sign(f: &Fixture, before: &State, signer: &str, kind: &Kind) -> Entry {
    let body = kind
        .body(&Header {
            protocol: before.protocol().into(),
            seq: before.seq() + 1,
            previous: before.history().last().cloned(),
            recorded: None,
            issued: format_date(ISSUED),
            by: signer.to_owned(),
        })
        .unwrap();
    let signature = Signature {
        signer: signer.to_owned(),
        signature: f.host.ids[signer].sign(&body).to_vec(),
        assertion: None,
    };
    parse_entry(&envelope(&body, Some(&signature), &[], &[]).unwrap()).unwrap()
}

fn parity(before: &State, entry: &Entry, clock: i64) -> Result<State, state::Outcome> {
    let mut live = before.clone();
    let bytes = serde_json::to_vec(before).unwrap();
    let pending = state::Pending::default();
    let heads = state::HeadSet::default();
    let copied = state::apply(before, entry, &pending, &heads, clock);
    let applied = state::apply_in_place(&mut live, entry, &pending, &heads, clock);
    match (&copied, &applied) {
        (Ok(expected), Ok(())) => {
            assert_eq!(
                serde_json::to_vec(&live).unwrap(),
                serde_json::to_vec(expected).unwrap()
            );
        }
        (Err(expected), Err(actual)) => {
            assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
            assert_eq!(serde_json::to_vec(&live).unwrap(), bytes);
        }
        (a, b) => panic!("{} differed: copy={a:?}, in place={b:?}", entry.kind),
    }
    applied.map(|()| live)
}

fn adopted(before: &State, law: &colophon_law::model::Law) -> State {
    let mut json = serde_json::to_value(before).unwrap();
    json["constitution"]["directory"] = serde_json::to_value(&before.keyring.controllers).unwrap();
    json["constitution"]["law"] = colophon_law::file::law_json(law);
    serde_json::from_value(json).unwrap()
}

fn assert_held(before: &State, entry: &Entry) {
    assert!(matches!(
        parity(before, entry, entry.issued - 60_001),
        Err(state::Outcome::Held(why)) if why == "issued more than 60 s ahead"
    ));
}

#[test]
fn preinstalled_member_grants_give_the_same_verdict() {
    support::before_v1();
    let (_, member, before, grant) = fixture();
    let after = parity(&before, &grant, T0).unwrap();
    let mut law = before.law_in_force().clone();
    law.amend_delay = 1;
    let mut installed = after
        .law_in_force()
        .grants
        .iter()
        .find(|g| g.id == member)
        .unwrap()
        .clone();
    installed.since = law.revision;
    law.grants.push(installed);
    let guarded = adopted(&before, &law);
    assert!(parity(&guarded, &grant, T0)
        .unwrap()
        .member_granted_at(&member, false, T0));

    law.grants.last_mut().unwrap().holder = Validator::Nobody;
    let guarded = adopted(&before, &law);
    assert!(matches!(
        parity(&guarded, &grant, T0),
        Err(state::Outcome::Fail(crate::v05::Failure::Malformed(why)))
            if why == "existing grant does not authorize this member"
    ));
}

#[test]
fn renew_widen_end_sessions_and_rekey_match_for_success_and_refusal() {
    support::before_v1();
    let (f, member, before) = admit_fixture();
    let renew = Kind::Renew {
        member: member.clone(),
        expires: Some(format_date(T0 + 2 * HOUR)),
        shares: vec![],
    };
    let widen = Kind::Widen {
        member: member.clone(),
        records: vec![json!({"namespace":"notes", "access":"write"})],
        shares: vec![],
    };
    let end = Kind::EndSessions {
        member: member.clone(),
    };
    let rekey = Kind::Rekey {
        epochs: vec![json!({"namespace":"notes", "epoch":2})],
    };
    for (signer, kind) in [
        (&f.d, &renew),
        (&f.d, &widen),
        (&f.d, &end),
        (&member, &end),
        (&f.d, &rekey),
    ] {
        let entry = sign(&f, &before, signer, kind);
        parity(&before, &entry, ISSUED).unwrap();
        assert_held(&before, &entry);
    }
    let mut full = serde_json::to_value(&before).unwrap();
    let item = full["rate"][0].clone();
    assert_eq!(item["charged"], json!(f.d));
    full["rate"] = json!(vec![
        item;
        before.keyring.policy.rate_account().entries() as usize
    ]);
    let full = serde_json::from_value(full).unwrap();
    let entry = sign(&f, &before, &f.d, &widen);
    assert!(matches!(
        parity(&full, &entry, ISSUED - 60_001),
        Err(state::Outcome::Fail(crate::v05::Failure::Malformed(why)))
            if why == "rate: the signer's limit is exceeded"
    ));
}

#[test]
fn revoke_preserves_the_grant_only_when_the_law_is_guarded() {
    support::before_v1();
    let (mut f, member, before) = admit_fixture();
    f.account.advance(ISSUED).unwrap();
    let action = f
        .account
        .begin_revoke(
            &member,
            &RevokeKeep::Nothing,
            &[f.d.clone()],
            f.host.fresh(),
        )
        .unwrap();
    let finished = support::run(&mut f.account, &f.host, action);
    let entry = parse_entry(&finished.entries[0].1).unwrap();
    assert_eq!(entry.kind, "revoke");
    for delay in [0, 1] {
        let mut law = before.law_in_force().clone();
        law.amend_delay = delay;
        let guarded = adopted(&before, &law);
        let after = parity(&guarded, &entry, ISSUED).unwrap();
        assert_eq!(
            after.law_in_force().grants.iter().any(|g| g.id == member),
            delay != 0
        );
        assert_held(&guarded, &entry);
    }
}

#[test]
fn the_fallback_updates_suspensions_and_finality_only_on_success() {
    support::before_v1();
    let (f, member, before) = admit_fixture();
    let entry = sign(&f, &before, &f.d, &Kind::EndSessions { member });
    let mut suspended = before.clone();
    suspended.suspensions.push(Suspension {
        key: f.d.clone(),
        unit: f.d.clone(),
        transition: String::new(),
        t_bytes: vec![],
        receipts: vec![],
        due_ms: T0 - 8 * 24 * HOUR,
    });
    let after = parity(&suspended, &entry, ISSUED).unwrap();
    assert!(after.suspensions.is_empty());
    assert_held(&suspended, &entry);

    let mut provisional = before;
    provisional.activations.push(Activation {
        seq: provisional.seq(),
        digest: provisional.history().last().unwrap().clone(),
        transition: String::new(),
        by: f.d.clone(),
        witnesses: Default::default(),
        removal_only: false,
        final_: false,
        witnessed: false,
        due_ms: T0,
        revokes: vec![],
    });
    let after = parity(&provisional, &entry, ISSUED).unwrap();
    assert!(after.activations[0].final_);
    assert_held(&provisional, &entry);
}

#[test]
fn an_invalid_envelope_does_not_replace_the_candidate_state() {
    support::before_v1();
    let (f, member, before) = admit_fixture();
    let entry = sign(&f, &before, &f.d, &Kind::EndSessions { member });
    let good = entry.raw.clone();
    let mut invalid: Value = serde_json::from_slice(&good).unwrap();
    invalid["signature"] = json!(support::b64(&[0; 64]));
    let mut bad = vec![b' '];
    bad.extend(serde_json::to_vec(&invalid).unwrap());
    assert!(bad < good);
    let rejected = parse_entry(&bad).unwrap();
    assert_eq!(entry.env.digest, rejected.env.digest);
    assert!(matches!(
        parity(&before, &rejected, ISSUED),
        Err(state::Outcome::Fail(crate::v05::Failure::BadSignature(_)))
    ));
    let expected = parity(&before, &entry, ISSUED).unwrap();
    let mut objects = fixture_objects(&f);
    objects.entries.extend([bad, good]);
    let verdict = verify_history(&objects, &Persisted::default(), ISSUED);
    assert!(verdict.stop.is_none());
    assert_eq!(verdict.branch, expected.history());
    assert_eq!(
        serde_json::to_vec(&verdict.state.unwrap()).unwrap(),
        serde_json::to_vec(&expected).unwrap()
    );
}

#[test]
fn revoking_the_last_grant_in_a_combining_library_snapshots_its_readers() {
    support::before_v1();
    let (mut f, member, before) = admit_fixture();
    f.account.advance(ISSUED).unwrap();
    let action = f
        .account
        .begin_revoke(
            &member,
            &RevokeKeep::Nothing,
            &[f.d.clone()],
            f.host.fresh(),
        )
        .unwrap();
    let finished = support::run(&mut f.account, &f.host, action);
    let entry = parse_entry(&finished.entries[0].1).unwrap();

    let mut law = Law::single(Validator::Nobody);
    law.revision = before.law_revision();
    let mut grant = before
        .law_in_force()
        .grants
        .iter()
        .find(|grant| grant.id == member)
        .unwrap()
        .clone();
    grant.holder = Validator::either(Validator::Key(member.clone()), Validator::Key(f.d.clone()));
    grant.acts.push("revoke".into());
    law.grants.push(grant);
    let mut before = adopted(&before, &law);
    let successor = support::create_v(&["notes"], 4);
    before.combined_into = Some(CombinedLibrary {
        into: AccountId::parse(successor.account.id().as_str()).unwrap(),
        address: "https://home.example/".into(),
        at: format_date(T0),
        label: None,
    });

    // Naming the kept library stops the writes only where the law can change at once.
    assert!(before.closing());
    let mut slow = before.law_in_force().clone();
    slow.amend_delay = 3_600;
    assert!(!adopted(&before, &slow).closing());

    let closed = parity(&before, &entry, ISSUED).unwrap();
    assert!(closed.combined_frozen() && closed.closing());
    assert!(closed.combined_history_reader(&member, ISSUED).is_ok());
    let after = sign(&f, &closed, &f.d, &Kind::EndSessions { member });
    assert!(matches!(
        parity(&closed, &after, ISSUED),
        Err(state::Outcome::Fail(crate::v05::Failure::Refused(
            crate::v05::Reason::NotGranted
        )))
    ));
}

/// `State::only_takes` of one grant: the same acts said otherwise take nothing, and the author's `since` counts for nothing.
#[test]
fn a_grant_that_only_reads_otherwise_takes_nothing() {
    support::before_v1();
    let (_, member, before) = admit_fixture();
    let mut law = before.law_in_force().clone();
    law.grants.push(colophon_law::Grant {
        id: "app:notes".into(),
        holder: Validator::Key(member),
        acts: ["notes.read", "notes.propose", "notes.write"].map(String::from).to_vec(),
        pass_on: false,
        expires: None,
        reach: colophon_law::Level::Use,
        since: law.revision,
        cap: None,
        budget: None,
    });
    let state = adopted(&before, &law);
    let changed = |change: &dyn Fn(&mut colophon_law::Grant)| {
        let mut law = state.law_in_force().clone();
        change(law.grants.last_mut().unwrap());
        (state.only_takes(&law, &super::law::Carried::default()), state.law_in_force().install(&law).grants.pop().unwrap().since)
    };
    let since = state.law_in_force().grants.last().unwrap().since;
    assert_eq!(changed(&|_| ()), (false, since));
    assert!(!changed(&|g| g.acts.reverse()).0, "another order");
    assert!(!changed(&|g| g.acts.push("notes.read".into())).0, "said twice");
    assert!(changed(&|g| g.acts = vec!["notes.write".into(), "notes.read".into()]).0);
    assert!(changed(&|g| g.expires = Some(9)).0);
    assert_eq!(changed(&|g| g.since += 7), (false, since), "it doesn't begin again");
}
