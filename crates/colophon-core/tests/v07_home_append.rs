#![allow(clippy::unwrap_used)]

#[path = "v05_engine_support/mod.rs"]
mod support;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_core::v05::{
    encoding::canonical,
    history::{home, law, resumes_unchanged, verify_history, Objects, Persisted},
    write::{calls, envelope, format_date, Header, Kind, Signature, SignatureResult},
};
use colophon_law::{
    evidence,
    model::{Statement, What},
};
use std::collections::BTreeMap;
use support::{Fixture, HOUR, T0};

fn sign(f: &Fixture, body: &[u8]) -> Vec<u8> {
    envelope(
        body,
        Some(&Signature {
            signer: f.d.clone(),
            signature: f.host.ids[&f.d].sign(body).to_vec(),
            assertion: None,
        }),
        &[],
        &[],
    )
    .unwrap()
}

#[test]
fn the_home_serializes_the_same_checkpoint_as_a_full_fold() {
    let mut f = support::create_v(&["reading.saved"], 3);
    let home_id = support::appoint_home(&mut f);
    let member = f.host.identity(111);
    let terms = support::terms_for(&[("reading.saved", "write")]);
    support::admit(&mut f, &member, "Device", "device", terms.clone(), terms);
    let mut now = T0 + 3 * HOUR;
    let mut objects = Objects {
        entries: f.account.objects().entries.clone(),
        ..Objects::default()
    };
    let mut home = home::HomeState::new(home_id, &objects, vec![], now).unwrap();
    let assert_checkpoint = |home: &home::HomeState, objects: &Objects, now| {
        let saved = home.to_bytes().unwrap();
        let value: serde_json::Value = serde_json::from_slice(&saved).unwrap();
        let checkpoint = STANDARD
            .decode(value["checkpoint"].as_str().unwrap())
            .unwrap();
        let slow = Persisted::checkpoint(objects, &Persisted::default(), now);
        assert!(
            checkpoint == slow.to_bytes().unwrap(),
            "checkpoint bytes differ at clock {now} after {} entries",
            objects.entries.len()
        );
        saved
    };
    let next_body = |home: &home::HomeState, now| {
        let (_, verdict) = home.verified_history(now).unwrap();
        Kind::EndSessions {
            member: member.clone(),
        }
        .body(&Header {
            protocol: colophon_core::v05::write::AUTHORITY_PROTOCOL.into(),
            seq: verdict.branch.len() as u64 + 1,
            previous: verdict.branch.last().cloned(),
            recorded: None,
            issued: format_date(now),
            by: f.d.clone(),
        })
        .unwrap()
    };
    assert_checkpoint(&home, &objects, now);
    for _ in 0..3 {
        now += 1_000;
        assert!(resumes_unchanged(
            &Objects::default(),
            &home.persisted().unwrap(),
            now
        ));
        let entry = sign(&f, &next_body(&home, now));
        let admission = home::admit(&home, &entry, &format_date(now));
        admission.result.unwrap();
        home = admission.state;
        objects.entries.push(entry);
        assert_checkpoint(&home, &objects, now);
    }

    let body = next_body(&home, now);
    let bad = envelope(
        &body,
        Some(&Signature {
            signer: f.d.clone(),
            signature: f.host.ids[&f.d].sign(b"another body").to_vec(),
            assertion: None,
        }),
        &[],
        &[],
    )
    .unwrap();
    let admission = home::admit(&home, &bad, &format_date(now));
    assert_eq!(admission.result.unwrap_err().code(), "badSignature");
    let saved = assert_checkpoint(&admission.state, &objects, now);

    let reopened = home::HomeState::from_bytes(&saved).unwrap();
    assert_checkpoint(&reopened, &objects, now);
    let entry = sign(&f, &body);
    let admission = home::admit(&reopened, &entry, &format_date(now));
    admission.result.unwrap();
    objects.entries.push(entry);
    assert_checkpoint(&admission.state, &objects, now);
}

#[test]
fn home_append_matches_a_reopened_home_and_an_act_needs_its_receipt() {
    const NS: &str = "reading.saved";
    let mut f = support::create_v(&[NS], 3);
    let home_id = support::appoint_home(&mut f);
    let member = f.host.identity(111);
    let terms = support::terms_for(&[(NS, "write")]);
    support::admit(&mut f, &member, "Device", "device", terms.clone(), terms);
    let now = T0 + 3 * HOUR;
    let date = format_date(now);
    let initial = home::HomeState::new(home_id.clone(), f.account.objects(), vec![], now).unwrap();
    let reopened = home::HomeState::from_bytes(&initial.to_bytes().unwrap()).unwrap();
    let (seq, previous) = f.account.head();
    let body = Kind::EndSessions { member }
        .body(&Header {
            protocol: colophon_core::v05::write::AUTHORITY_PROTOCOL.into(),
            seq: seq + 1,
            previous: Some(previous),
            recorded: None,
            issued: date.clone(),
            by: f.d.clone(),
        })
        .unwrap();
    let immediate = sign(&f, &body);
    let left = home::admit(&initial, &immediate, &date);
    let right = home::admit(&reopened, &immediate, &date);
    left.result.unwrap();
    right.result.unwrap();
    assert_eq!(
        left.state.to_bytes().unwrap(),
        right.state.to_bytes().unwrap()
    );
    let persisted = left.state.persisted().unwrap();
    let immediate_verdict = verify_history(&Default::default(), &persisted, now);
    assert_eq!(immediate_verdict.branch.len() as u64, seq + 1);
    let st = immediate_verdict.state.unwrap();

    let statement = Statement {
        domain: evidence::DOMAIN.into(),
        target: st.account().as_str().into(),
        what: What::Act("read".into()),
        seen: vec![(st.account().as_str().into(), st.law_revision())],
    };
    let proof = f.host.ids[&f.d].sign(&evidence::statement_bytes(&statement));
    let proofs = BTreeMap::from([(f.d.clone(), support::b64(&proof))]);
    let body =
        law::signed_body(&st, law::Change::Act, &statement, &[], &proofs, &f.d, now).unwrap();
    let act = sign(&f, &body);
    let reopened = home::HomeState::from_bytes(&right.state.to_bytes().unwrap()).unwrap();
    let left = home::admit(&left.state, &act, &date);
    let right = home::admit(&reopened, &act, &date);
    left.result.unwrap();
    right.result.unwrap();
    let waiting = left.state.to_bytes().unwrap();
    assert_eq!(waiting, right.state.to_bytes().unwrap());
    assert_eq!(left.receipts.len(), 1);
    assert_eq!(right.receipts.len(), 1);
    assert_eq!(left.receipts[0].body, right.receipts[0].body);
    let reopened = home::HomeState::from_bytes(&waiting).unwrap();
    let (_, held) = reopened.verified_history(now).unwrap();
    assert_eq!(held.branch.len() as u64, seq + 1);
    assert!(matches!(
        held.stop,
        Some(colophon_core::v05::history::Stop::Held { .. })
    ));
    let draft = calls::prepare_receipt(&left.receipts[0]).unwrap();
    let signature = SignatureResult {
        signature: f.host.ids[&home_id].sign(draft.step().body()).to_vec(),
        assertion: None,
    };
    let (_, left) = calls::finish_receipt(&left.state, &draft, &signature, &date).unwrap();
    let (_, right) = calls::finish_receipt(&reopened, &draft, &signature, &date).unwrap();
    assert_eq!(left.to_bytes().unwrap(), right.to_bytes().unwrap());
    let (_, accepted) = right.verified_history(now).unwrap();
    assert!(accepted.stop.is_none());
    assert_eq!(accepted.branch.len() as u64, seq + 2);
}

#[test]
fn a_home_whose_member_grant_is_over_records_no_act() {
    let mut f = support::create_v(&["reading.saved"], 3);
    let home_id = support::appoint_home(&mut f);
    let now = T0 + 3 * HOUR;
    let home = home::HomeState::new(home_id.clone(), f.account.objects(), vec![], now).unwrap();
    let state = |home: &home::HomeState, at| home.verified_history(at).unwrap().1.state.unwrap();
    let entry = |st: &colophon_core::v05::history::State, change: law::Change<'_>, what: What, at| {
        let me = st.account().as_str();
        let seen = vec![(me.into(), st.law_revision())];
        let statement = Statement { domain: evidence::DOMAIN.into(), target: me.into(), what, seen };
        let proof = f.host.ids[&f.d].sign(&evidence::statement_bytes(&statement));
        let proofs = BTreeMap::from([(f.d.clone(), support::b64(&proof))]);
        sign(&f, &law::signed_body(st, change, &statement, &[], &proofs, &f.d, at).unwrap())
    };
    let st = state(&home, now);
    let mut ends = st.law_in_force().clone();
    let grant = ends.grants.iter_mut().find(|g| g.id == home_id).unwrap();
    grant.expires = Some(now as u64 / 1000 + 10);
    let text = canonical(&colophon_law::file::law_json(&ends)).unwrap();
    let named = What::Amend(evidence::digest(&text));
    let env = entry(&st, law::Change::Amend(&ends), named, now);
    let changed = home::admit(&home, &env, &format_date(now));
    changed.result.unwrap();

    // Signed while the grant is live. The home may record it until then, and not after.
    let st = state(&changed.state, now);
    let act = entry(&st, law::Change::Act, What::Act("read".into()), now + 8_000);
    let late = home::admit(&changed.state, &act, &format_date(now + 12_000));
    let why = format!("{:?}", late.result.unwrap_err());
    assert!(why.contains("no longer current"), "{why}");
    assert!(late.receipts.is_empty());
    assert_eq!(late.state.to_bytes().unwrap(), changed.state.to_bytes().unwrap());
    let in_time = home::admit(&changed.state, &act, &format_date(now + 10_000));
    in_time.result.unwrap();
    assert_eq!(in_time.receipts.len(), 1);
}

#[test]
fn prepared_law_votes_accept_exactly_the_evidence_signature_encoding() {
    let mut f = support::create_v(&["reading.saved"], 3);
    let home_id = support::appoint_home(&mut f);
    let now = T0 + 3 * HOUR;
    let date = format_date(now);
    let home = home::HomeState::new(home_id, f.account.objects(), vec![], now).unwrap();
    let st = home.verified_history(now).unwrap().1.state.unwrap();
    let statement = Statement {
        domain: evidence::DOMAIN.into(),
        target: st.account().as_str().into(),
        what: What::Act("read".into()),
        seen: vec![(st.account().as_str().into(), st.law_revision())],
    };
    let identity = &f.host.ids[&f.d];
    let signature = identity.sign(&evidence::statement_bytes(&statement));
    let sig = p256::ecdsa::Signature::from_slice(&signature).unwrap();
    let opposite_s =
        p256::ecdsa::Signature::from_scalars(sig.r().to_bytes(), (-*sig.s()).to_bytes()).unwrap();
    let padded = support::b64(&signature);
    for (proof, valid) in [
        (padded.clone(), true),
        (support::b64(&opposite_s.to_bytes()), true),
        (padded.trim_end_matches('=').to_owned(), false),
        (support::b64(&signature[..63]), false),
        (support::b64(&[0; 64]), false),
        (support::b64(&identity.sign(b"another statement")), false),
    ] {
        assert_eq!(
            evidence::verify(
                &support::b64(&identity.public().signing),
                &statement,
                &proof
            ),
            valid
        );
        let proofs = BTreeMap::from([(f.d.clone(), proof)]);
        let body =
            law::signed_body(&st, law::Change::Act, &statement, &[], &proofs, &f.d, now).unwrap();
        let admission = home::admit(&home, &sign(&f, &body), &date);
        assert_eq!(admission.result.is_ok(), valid);
        if !valid {
            assert_eq!(
                admission.state.to_bytes().unwrap(),
                home.to_bytes().unwrap()
            );
        }
    }
}
