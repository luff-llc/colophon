//! Signed, synthetic histories using the same host and builders as the /5 journeys.
#[path = "../data_modules/mod.rs"]
mod data_modules;

use super::*;
use colophon_core::v05::history::{home, law as authority, Claim};
use colophon_law::{evidence, file, Grant, Law, Level, Link, Validator};

fn account(label: &str, owner: &Key) -> Chain {
    founded(label, owner, AUTHORITY_PROTOCOL)
}

/// A library from before 1.0, for what only such a library may hold.
fn account_before_v1(label: &str, owner: &Key) -> Chain {
    founded(label, owner, MARKER)
}

fn founded(label: &str, owner: &Key, marker: &str) -> Chain {
    let mut chain = Chain::new(T0 + SEC);
    let mut host = Host::default();
    host.add(owner);
    let ring = keyring(
        vec![raw_controller(
            owner,
            &key(2),
            label,
            &["approve", "control"],
        )],
        vec![slot_for(&owner.id, label)],
        1,
        0,
    );
    chain.genesis_marked(
        marker,
        &host,
        label,
        &[],
        ring,
        std::slice::from_ref(&owner.id),
    );
    chain
}

fn sign_body(body: &[u8], keys: &[&Key]) -> Vec<u8> {
    let signatures: Vec<_> = keys
        .iter()
        .map(|k| Signature {
            signer: k.id.clone(),
            signature: k.sign_raw(body),
            assertion: None,
        })
        .collect();
    envelope(body, signatures.first(), &signatures[1..], &[]).unwrap()
}

/// What the change carries for the keys it brings in: each one's own signature, unless it signs
/// the entry. The tests' keys are found by their number.
fn proven(st: &State, descriptors: &[Value], signers: &[&Key]) -> authority::Carried {
    let mut carried = authority::Carried::default();
    if !st.is_v1() {
        return carried;
    }
    for d in descriptors {
        let id = colophon_core::v05::descriptor::Controller::parse(d.clone(), "key")
            .unwrap()
            .id();
        let Some(k) = (1..=64).map(key).find(|k| k.id == id) else {
            panic!("whose key is {id}?")
        };
        if signers.iter().any(|s| s.id == id) {
            continue;
        }
        let statement = authority::key_statement(st.account().as_str(), d).unwrap();
        let proof = if d["key"]["form"] == "raw" {
            authority::proof_json(&k.sign_raw(&statement), None)
        } else {
            let (signature, (auth, client)) =
                assertion_over(&k, &statement, d["verification"] == true);
            authority::proof_json(&signature, Some((&auth, &client)))
        };
        carried.proofs.insert(id, proof);
    }
    carried
}

fn entry(st: &State, law: &Law, descriptors: &[Value], keys: &[&Key]) -> Vec<u8> {
    entry_ending(st, law, descriptors, keys, &[])
}

/// [`entry`], with what is kept of each member it ends.
fn entry_ending(st: &State, law: &Law, descriptors: &[Value], keys: &[&Key], removed: &[Value]) -> Vec<u8> {
    let carried = authority::Carried { removed: removed.to_vec(), ..proven(st, descriptors, keys) };
    let statement = authority::statement(st, law);
    let proofs: BTreeMap<String, String> = keys
        .iter()
        .map(|k| (k.id.clone(), evidence::sign(&k.sk, &statement)))
        .collect();
    let body = authority::signed_body_with(
        st,
        authority::Change::Amend(law),
        &carried,
        &statement,
        descriptors,
        &proofs,
        &keys[0].id,
        st.last_issued_ms(),
    )
    .unwrap();
    sign_body(&body, keys)
}

fn adopt(chain: &mut Chain, law: &Law, descriptors: &[Value], keys: &[&Key]) {
    let before = chain.state();
    chain
        .objects
        .entries
        .push(entry(&before, law, descriptors, keys));
    let after = chain.state();
    let aside = chain.verdict().set_aside;
    assert_eq!(after.law_revision(), before.law_revision() + 1, "{aside:?}");
    assert_eq!(after.law_in_force(), &before.law_in_force().install(law));
}

#[test]
fn amend_is_legitimate() {
    let (a, b) = (key(1), key(3));
    let mut chain = account("alpha", &a);
    let proposed = Law::single(Validator::Key(b.id.clone()));
    let descriptor = raw_controller(&b, &key(4), "B", &["control"]);
    let rejected = entry(&chain.state(), &proposed, &[descriptor], &[&b]);
    chain.objects.entries.push(rejected.clone());
    let v = chain.verdict();
    assert!(v.set_aside[&digest(&rejected)]
        .detail()
        .contains("NotAtAmendLevel"));
    assert_eq!(v.state.unwrap().law_revision(), 0);
    assert!(!chain.state().permits(&[b.id], "grant"));
    // A readable sibling still extends the verified head.
    adopt(
        &mut chain,
        &Law::single(Validator::Key(a.id.clone())),
        &[],
        &[&a],
    );
}

#[test]
fn amend_touches_only_target() {
    let (a, b, other) = (key(1), key(3), key(7));
    let mut alpha = account_before_v1("alpha", &a);
    let beta = account_before_v1("beta", &other);
    let checkpoint = |chain: &Chain| {
        Persisted::checkpoint(&chain.objects, &Persisted::default(), chain.now)
            .to_bytes()
            .unwrap()
    };
    let original = checkpoint(&beta);
    let mut libs = authority::VerifiedLibraries::default();
    libs.include(&beta.objects, &Persisted::default(), beta.now)
        .unwrap();
    let local = Persisted::from_libraries(&libs);
    let mut law = Law::single(Validator::either(
        Validator::Key(a.id.clone()),
        Validator::Key(b.id.clone()),
    ));
    law.levels.insert("grant".into(), Level::Amend);
    law.use_ = Validator::Account(beta.account(), Level::Use);
    let descriptors = [
        raw_controller(&b, &key(4), "B", &["recover"]),
        raw_controller(&other, &key(8), "beta signer", &["recover"]),
    ];
    adopt(&mut alpha, &law, &descriptors, &[&a]);
    let state = verify_history(&alpha.objects, &local, alpha.now)
        .state
        .unwrap();
    assert!(state.permits(std::slice::from_ref(&other.id), "read"));
    assert!(!alpha
        .state()
        .permits(std::slice::from_ref(&other.id), "read"));
    // The foreign use-level signer cannot adopt. The vote reaches the exact amend evaluator.
    let denied = entry(&state, &Law::single(Validator::Anyone), &[], &[&other]);
    alpha.objects.entries.push(denied.clone());
    let v = verify_history(&alpha.objects, &local, alpha.now);
    assert!(v.set_aside[&digest(&denied)]
        .detail()
        .contains("NotAtAmendLevel"));
    // Only B is available on this host. Build and verify a real /5 member approval.
    let mut b_only = Host::default();
    b_only.add(&b);
    let member = key(21);
    alpha.signed(&b_only, grant_kind(&alpha.account(), 21), T0 + SEC, &[&b]);
    let granted = alpha.state();
    assert!(granted
        .current_principal(&member.id, Claim::Member, alpha.now)
        .is_ok());
    assert!(granted
        .law_in_force()
        .grants
        .iter()
        .any(|g| g.id == member.id));
    let mut removed = granted.law_in_force().clone();
    removed.grants.clear();
    adopt(&mut alpha, &removed, &[], &[&b]);
    assert!(alpha
        .state()
        .current_principal(&member.id, Claim::Member, alpha.now)
        .is_err());
    // Changing alpha through a verified foreign account changes only alpha.
    let mut delegated = removed.clone();
    delegated.amend = Validator::Account(beta.account(), Level::Amend);
    adopt(&mut alpha, &delegated, &[], &[&b]);
    let before = verify_history(&alpha.objects, &local, alpha.now)
        .state
        .unwrap();
    let final_vote = entry(&before, &removed, &[], &[&other]);
    alpha.objects.entries.push(final_vote);
    let with_beta = verify_history(&alpha.objects, &local, alpha.now);
    assert_eq!(
        with_beta.state.unwrap().law_in_force(),
        &before.law_in_force().install(&removed)
    );
    assert_eq!(alpha.state().law_in_force(), before.law_in_force());
    assert_eq!(checkpoint(&beta), original);
}

/// The key that holds the grant a link narrows.
const READER: &str = "7ead7ead7ead7ead7ead7ead7ead7ead";

fn linked() -> (Chain, Key, Link) {
    let owner = key(1);
    let mut chain = account("links", &owner);
    let mut law = Law::single(Validator::Key(owner.id.clone()));
    law.levels.insert("adopt".into(), Level::Amend);
    law.grants.push(Grant {
        id: "library-card".into(),
        holder: Validator::Key(READER.into()),
        acts: vec!["read".into(), "borrow".into(), "adopt".into()],
        pass_on: true,
        expires: None,
        since: 0,
        reach: Level::Use,
        cap: None,
        budget: None,
    });
    adopt(&mut chain, &law, &[], &[&owner]);
    let link = Link {
        target: chain.account(),
        grant: "library-card".into(),
        issuer: vec![READER.into()],
        to: "session".into(),
        acts: vec!["read".into(), "erase".into(), "adopt".into()],
        pass_on: false,
        expires: None,
        since: chain.state().law_revision(),
    };
    (chain, owner, link)
}

#[test]
fn link_only_narrows() {
    let (chain, _, link) = linked();
    let state = chain.state();
    for (act, allowed) in [
        ("read", true),
        ("borrow", false),
        ("erase", false),
        ("adopt", false),
    ] {
        assert_eq!(
            state.permits_via(&["session".into()], &link, act, chain.now),
            allowed
        );
    }
}

#[test]
fn no_grant_no_link() {
    let (mut chain, owner, link) = linked();
    let mut law = chain.state().law_in_force().clone();
    law.grants[0].id = "replacement".into();
    adopt(&mut chain, &law, &[], &[&owner]);
    assert!(!chain
        .state()
        .permits_via(&["session".into()], &link, "read", chain.now));
}

#[test]
fn delegated_permission_uses_the_callers_clock() {
    let (mut chain, owner, mut link) = linked();
    let mut law = chain.state().law_in_force().clone();
    let expires = (chain.now / SEC) as u64;
    law.grants[0].expires = Some(expires);
    adopt(&mut chain, &law, &[], &[&owner]);
    let state = chain.state();
    link.since = state.law_revision();
    let keys = ["session".into()];
    assert!(state.permits_via(&keys, &link, "read", chain.now));
    assert!(!state.permits_via(&keys, &link, "read", chain.now + SEC));
    link.expires = Some(expires - 1);
    assert!(!state.permits_via(&keys, &link, "read", chain.now));
}

#[test]
fn unreadable_law_leaves_the_home_serving() {
    let f = fixture();
    let (mut chain, h, _) = account_with_home(&f);
    let state = chain.state();
    let home = home::HomeState::new(h.id, &chain.objects, vec![], chain.now).unwrap();
    let valid = entry(&state, state.law_in_force(), &[], &[&f.a]);
    let env: Value = serde_json::from_slice(&valid).unwrap();
    let mut body: Value =
        serde_json::from_slice(&STANDARD.decode(env["body"].as_str().unwrap()).unwrap()).unwrap();
    body["law"]["amend"] = json!({"futureValidator": true});
    let bad = sign_body(&canonical(&body).unwrap(), &[&f.a]);
    let clock = format_date(state.last_issued_ms());
    let refused = home::admit(&home, &bad, &clock);
    assert!(refused.result.is_err());
    assert!(refused.state.persisted().unwrap().stop_floor().is_none());
    let admitted = home::admit(&refused.state, &valid, &clock);
    assert!(admitted.result.is_ok(), "{:?}", admitted.result);
    chain.objects.entries.push(bad);
    for version in ["colophon/authority/5", "colophon/authority/7"] {
        body["protocol"] = json!(version);
        chain
            .objects
            .entries
            .push(sign_body(&canonical(&body).unwrap(), &[&f.a]));
    }
    let v = chain.verdict();
    assert!(v.stop.is_none());
    assert_eq!(v.set_aside.len(), 3);
    assert_eq!(v.state.unwrap().law_in_force(), state.law_in_force());
}

#[test]
fn update_only_law_keeps_answers_and_writes_nothing_at_the_home() {
    let f = fixture();
    let (mut chain, h, _) = account_with_home(&f);
    let mut guarded = chain.state().law_in_force().clone();
    guarded.amend = Validator::Key(f.a.id.clone());
    adopt(&mut chain, &guarded, &[], &[&f.a]);
    let before = chain.state();
    let home = home::HomeState::new(h.id, &chain.objects, vec![], chain.now).unwrap();
    let open = entry(&before, &Law::single(Validator::Anyone), &[], &[&f.a]);
    let env: Value = serde_json::from_slice(&open).unwrap();
    let mut body: Value =
        serde_json::from_slice(&STANDARD.decode(env["body"].as_str().unwrap()).unwrap()).unwrap();
    body["law"]["version"] = json!(file::LANGUAGE_VERSION + 1);
    let original_statement = file::parse_statement(&body["statement"]).unwrap();
    let mut statement = original_statement.clone();
    statement.what =
        colophon_law::model::What::Amend(evidence::digest(body["law"].to_string().as_bytes()));
    body["statement"] = file::statement_json(&statement);
    body["evidence"] = json!(BTreeMap::from([(
        f.a.id.clone(),
        evidence::sign(&f.a.sk, &statement),
    )]));
    let update = sign_body(&canonical(&body).unwrap(), &[&f.a]);
    let clock = format_date(before.last_issued_ms());
    let refused = home::admit(&home, &update, &clock);
    assert!(matches!(
        &refused.result,
        Err(home::Refusal::UnreadableEntry { kind, version: None, .. }) if kind == "law"
    ));
    assert_eq!(home.to_bytes().unwrap(), refused.state.to_bytes().unwrap());

    let unsigned = envelope(&canonical(&body).unwrap(), None, &[], &[]).unwrap();
    // A valid envelope signature with an unrelated statement proof is insufficient.
    body["evidence"][&f.a.id] = json!(evidence::sign(&f.a.sk, &original_statement));
    let wrong_proof = sign_body(&canonical(&body).unwrap(), &[&f.a]);
    body["statement"] = file::statement_json(&original_statement);
    let wrong_law = sign_body(&canonical(&body).unwrap(), &[&f.a]);
    // B has a descriptor in the directory and a valid proof, but no amendment permission.
    body["by"] = json!(f.b.id);
    body["statement"] = file::statement_json(&statement);
    body["evidence"] = json!(BTreeMap::from([(
        f.b.id.clone(),
        evidence::sign(&f.b.sk, &statement),
    )]));
    let unapproved = sign_body(&canonical(&body).unwrap(), &[&f.b]);

    chain.objects.entries.extend([
        update.clone(),
        unsigned.clone(),
        wrong_proof.clone(),
        wrong_law.clone(),
        unapproved.clone(),
    ]);
    let verdict = chain.verdict();
    assert!(verdict.stop.is_none());
    assert!(matches!(
        &verdict.set_aside[&digest(&update)],
        Failure::NewerFormat(detail) if detail.contains("requires an update")
    ));
    for entry in [&unsigned, &wrong_proof, &wrong_law, &unapproved] {
        let failure = &verdict.set_aside[&digest(entry)];
        assert!(
            matches!(failure, Failure::Malformed(_) | Failure::BadSignature(_)),
            "{failure:?}"
        );
    }

    let retained = verdict.state.unwrap();
    assert_eq!(retained.history(), before.history());
    assert_eq!(retained.law_in_force(), before.law_in_force());
    assert!(!retained.permits(&["stranger".into()], "read"));
    assert!(retained.permits(std::slice::from_ref(&f.a.id), "read"));

    let valid = entry(&before, before.law_in_force(), &[], &[&f.a]);
    assert!(home::admit(&refused.state, &valid, &clock).result.is_ok());
}

#[test]
fn legacy_checkpoint_revisits_a_set_aside_law_at_a_decided_sequence() {
    let owner = key(1);
    let mut chain = account("checkpoint", &owner);
    let before = chain.state();
    let law = before.law_in_force();
    let signed = entry(&before, law, &[], &[&owner]);
    let unsigned_body = authority::signed_body(
        &before,
        authority::Change::Amend(law),
        &authority::statement(&before, law),
        &[],
        &BTreeMap::<String, String>::new(),
        &owner.id,
        before.last_issued_ms(),
    )
    .unwrap();
    let unsigned = envelope(&unsigned_body, None, &[], &[]).unwrap();
    chain.objects.entries.extend([signed, unsigned.clone()]);
    let baseline = chain.verdict();
    assert!(baseline.set_aside.contains_key(&digest(&unsigned)));
    let checkpoint = Persisted::checkpoint(&chain.objects, &Persisted::default(), chain.now);
    let mut bytes: Value = serde_json::from_slice(&checkpoint.to_bytes().unwrap()).unwrap();
    bytes.as_object_mut().unwrap().remove("law_set_aside");
    let legacy = Persisted::from_bytes(&serde_json::to_vec(&bytes).unwrap()).unwrap();
    let resumed = verify_history(&Objects::default(), &legacy, chain.now);
    assert_eq!(resumed.branch, baseline.branch);
    assert_eq!(resumed.set_aside, baseline.set_aside);
}

#[test]
fn a_grant_cannot_be_stamped_after_its_law_revision() {
    let (mut chain, owner, _) = linked();
    let before = chain.state();
    let mut law = before.law_in_force().clone();
    law.grants[0].since = law.revision + 1;
    let invalid = entry(&before, &law, &[], &[&owner]);
    chain.objects.entries.push(invalid.clone());
    let verdict = chain.verdict();
    assert!(verdict.stop.is_none());
    assert!(verdict.set_aside[&digest(&invalid)]
        .detail()
        .contains("stamped later"));
    assert_eq!(verdict.state.unwrap().law_in_force(), before.law_in_force());
}

#[test]
fn lean_lawcheck_vectors_through_the_fold() {
    let owner = key(1);
    // The cases name keys `a` and `k10` and count to 0, which only a library from before 1.0 takes.
    let genesis = account_before_v1("vectors", &owner);
    let mut counts = [0; 2];
    let corpus = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../colophon-law/conformance/vectors.jsonl"),
    )
    .unwrap();
    for line in corpus
        .lines()
        .filter(|line| line.contains("\"kind\":\"lawcheck\""))
    {
        let v: Value = serde_json::from_str(line).unwrap();
        let law = file::read_law(v["text"].as_str().unwrap()).unwrap();
        let mut chain = Chain {
            objects: genesis.objects.clone(),
            now: genesis.now,
        };
        adopt(&mut chain, &law, &[], &[&owner]);
        let keys: Vec<String> = serde_json::from_value(v["keys"].clone()).unwrap();
        let expected = v["expect"].as_bool().unwrap();
        assert_eq!(
            chain.state().permits(&keys, v["act"].as_str().unwrap()),
            expected,
            "{line}"
        );
        counts[usize::from(expected)] += 1;
    }
    assert!(counts.iter().all(|n| *n > 0));
}

#[test]
fn derived_law_matches_control_units_without_a_four_key_limit() {
    let keys: Vec<_> = (1..=6).map(key).collect();
    let controllers: Vec<_> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            let mut c = raw_controller(k, &key(80 + i as u8), "controller", &["control"]);
            c["holder"] = json!(format!("holder{}", i / 2));
            c
        })
        .collect();
    for holders in [false, true] {
        let mut raw = keyring(controllers.clone(), vec![], 2, 0);
        if holders {
            raw["countBy"] = json!("holders");
        }
        let k = colophon_core::v05::history::keyring::Keyring::parse(raw, 0).unwrap();
        let law = authority::derived_law(&k, true);
        assert!(matches!(law.amend, Validator::AtLeast(2, _)));
        let world = colophon_law::World {
            accounts: BTreeMap::from([("account".into(), law)]),
        };
        for mask in 0..(1 << keys.len()) {
            let signers: Vec<_> = keys
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, k)| k.id.clone())
                .collect();
            let units: std::collections::BTreeSet<_> = signers
                .iter()
                .map(|id| k.unit_of(&k.controllers[id]))
                .collect();
            assert_eq!(
                colophon_law::permits(&world, &signers, "account", "adopt"),
                units.len() >= 2
            );
        }
    }
}

fn vote(
    state: &State,
    change: authority::Change<'_>,
    st: &colophon_law::model::Statement,
    descriptors: &[Value],
    key: &Key,
) -> Vec<u8> {
    vote_at(state, change, st, descriptors, key, state.last_issued_ms())
}

fn vote_at(
    state: &State,
    change: authority::Change<'_>,
    st: &colophon_law::model::Statement,
    descriptors: &[Value],
    key: &Key,
    issued: i64,
) -> Vec<u8> {
    let proofs = BTreeMap::from([(key.id.clone(), evidence::sign(&key.sk, st))]);
    let body = authority::signed_body_with(
        state,
        change,
        &proven(state, descriptors, &[key]),
        st,
        descriptors,
        &proofs,
        &key.id,
        issued,
    )
    .unwrap();
    sign_body(&body, &[key])
}

#[test]
fn delayed_amendment_survives_checkpoint_and_veto_invalidates_it() {
    check_recorded_law_delay(false);
}

#[test]
fn delayed_recovery_uses_the_home_recording_and_respects_veto() {
    check_recorded_law_delay(true);
}

#[test]
fn every_home_tells_of_a_waiting_change_until_the_time_its_first_recording_gives() {
    let f = fixture();
    let (mut chain, _) = account_with_homes(&f, &[(key(40), key(41)), (key(42), key(43))]);
    let mut slow = chain.state().law_in_force().clone();
    slow.amend = Validator::Key(f.a.id.clone());
    slow.amend_delay = 20;
    adopt(&mut chain, &slow, &[], &[&f.a]);
    let current = chain.state();
    let mut wanted = current.law_in_force().clone();
    wanted.amend = Validator::Key(f.b.id.clone());
    let statement = authority::statement(&current, &wanted);
    let proposal = vote(&current, authority::Change::Propose(&wanted), &statement, &[], &f.a);
    let id = body_digest_of_env(&proposal);
    let first = current.main_home().unwrap();
    let (a, b) = if first == key(40).id { (key(40), key(42)) } else { (key(42), key(40)) };
    let recorded = current.last_issued_ms() + 7;
    let due = recorded + 20 * SEC;
    let open = |h: &Key| home::HomeState::new(h.id.clone(), &chain.objects, vec![], recorded).unwrap();
    let told = |before: &home::HomeState, after: &home::HomeState, now| {
        home::proposal_notices(before, after, now)
            .into_iter()
            .map(|n| (n.object, n.kind, n.deadline))
            .collect::<Vec<_>>()
    };
    let expected = vec![(id.clone(), "proposal", format_date(due))];

    // The home that orders changes counts from its own recording, signed or not yet.
    let home_a = open(&a);
    let at_a = home::admit(&home_a, &proposal, &format_date(recorded));
    assert!(at_a.result.is_ok(), "{:?}", at_a.result);
    assert_eq!(told(&home_a, &at_a.state, recorded), expected);
    let signed = receipt(current.account().as_str(), &a, &id, recorded);
    let finished =
        home::finish_receipt(&at_a.state, &id, &signed, &format_date(recorded)).unwrap();
    assert_eq!(told(&home_a, &finished, recorded), expected);
    assert_eq!(told(&at_a.state, &finished, recorded), vec![], "told once");

    // Another home that hears of it later uses the same time, not its own clock.
    let home_b = open(&b);
    let catch_up = |now| {
        let r = home::admit_with_receipts(
            &home_b, &proposal, &[], std::slice::from_ref(&signed), &format_date(now));
        assert!(r.result.is_ok(), "{:?}", r.result);
        r.state
    };
    let later = recorded + 5 * SEC;
    assert_eq!(told(&home_b, &catch_up(later), later), expected);

    // It takes no change the first home has not recorded, so its own clock never sets the time.
    let early = home::admit(&home_b, &proposal, &format_date(later));
    assert!(matches!(early.result, Err(home::Refusal::PrimaryRequired(_))), "{:?}", early.result);

    // Once the delay is over, or the same page brings the enactment, nothing waits.
    let after = recorded + 60 * SEC;
    let caught_up = catch_up(after);
    assert_eq!(told(&home_b, &caught_up, after), vec![]);
    chain.objects.entries.push(proposal.clone());
    let enact = envelope(&authority::enact_body(&chain.state(), &[], &id, due).unwrap(), None, &[], &[])
        .unwrap();
    let covering = head(
        current.account().as_str(), &a, chain.seq() + 1, &body_digest_of_env(&enact), due + SEC);
    let covered = home::admit(&caught_up, &covering, &format_date(after));
    let enacted = home::admit(&covered.state, &enact, &format_date(after));
    assert!(enacted.result.is_ok(), "{:?}", enacted.result);
    assert_eq!(told(&home_b, &enacted.state, after), vec![]);

    // So does a cancellation in the same page, however much of the delay is left.
    let cancel = vote_at(
        &chain.state(),
        authority::Change::Cancel,
        &authority::cancel_statement(&chain.state()),
        &[],
        &f.a,
        recorded + 1,
    );
    let cancelled = home::admit(&finished, &cancel, &format_date(recorded + 1));
    assert!(cancelled.result.is_ok(), "{:?}", cancelled.result);
    assert_eq!(told(&home_a, &cancelled.state, recorded + 1), vec![]);
}

fn check_recorded_law_delay(recovery: bool) {
    let f = fixture();
    let (mut chain, h, _) = account_with_home(&f);
    let vetoer = key(5);
    let mut guarded = chain.state().law_in_force().clone();
    guarded.amend = Validator::Key(f.a.id.clone());
    guarded.amend_delay = 20;
    guarded.recovery = Validator::Key(f.b.id.clone());
    guarded.recovery_delay = 40;
    guarded.veto = Validator::Key(vetoer.id.clone());
    adopt(
        &mut chain,
        &guarded,
        &[raw_controller(&vetoer, &key(6), "V", &["recover"])],
        &[&f.a],
    );
    let current = chain.state();
    let mut wanted = current.law_in_force().clone();
    wanted.amend = Validator::Key(f.b.id.clone());
    let (statement, signer, delay) = if recovery {
        (
            authority::recovery_statement(&current, &wanted),
            &f.b,
            40 * SEC,
        )
    } else {
        (authority::statement(&current, &wanted), &f.a, 20 * SEC)
    };
    let direct = entry(&current, &wanted, &[], &[&f.a]);
    let mut direct_objects = chain.objects.clone();
    direct_objects.entries.push(direct.clone());
    assert!(
        verify_history(&direct_objects, &Persisted::default(), chain.now)
            .set_aside
            .contains_key(&digest(&direct))
    );

    let issued = current.last_issued_ms();
    let received = issued + 2 * delay + 123;
    let due = received + delay;
    let proposal_kind = || {
        if recovery {
            authority::Change::ProposeRecovery(&wanted)
        } else {
            authority::Change::Propose(&wanted)
        }
    };
    let proposal = vote(&current, proposal_kind(), &statement, &[], signer);
    let id = body_digest_of_env(&proposal);
    let home = home::HomeState::new(h.id.clone(), &chain.objects, vec![], received).unwrap();
    let proposed = home::admit(&home, &proposal, &format_date(received));
    assert!(proposed.result.is_ok(), "{:?}", proposed.result);
    assert_eq!(proposed.receipts.len(), 1);
    chain.objects.entries.push(proposal);
    let waiting = chain.state();
    assert_eq!(waiting.law_in_force(), current.law_in_force());
    let enact = |at| {
        envelope(
            &authority::enact_body(&waiting, &[], &id, at).unwrap(),
            None,
            &[],
            &[],
        )
        .unwrap()
    };
    let just_one_sync = enact(issued + delay);
    let check = |objects: &Objects, candidate: Vec<u8>, now, base: &Persisted| {
        let mut objects = objects.clone();
        objects.entries.push(candidate);
        verify_history(&objects, base, now)
    };
    let no_receipt = &chain.objects;
    let dry = Persisted::default();
    let immediate = check(no_receipt, just_one_sync.clone(), received, &dry);
    assert!(matches!(
        immediate.stop,
        Some(colophon_core::v05::history::Stop::Held { .. })
    ));
    let held = home::admit(&proposed.state, &just_one_sync, &format_date(received));
    assert!(matches!(
        held.result,
        Err(home::Refusal::Verification(Failure::Unavailable(_)))
    ));
    let signed_receipt = receipt(current.account().as_str(), &h, &id, received);
    let recorded =
        home::finish_receipt(&held.state, &id, &signed_receipt, &format_date(received)).unwrap();
    let mut with_receipt = no_receipt.clone();
    with_receipt.pending.push(signed_receipt.clone());
    let cp = Persisted::checkpoint(&with_receipt, &dry, received);
    let cp = Persisted::from_bytes(&cp.to_bytes().unwrap()).unwrap();

    let too_early = enact(due - 1);
    assert!(check(&with_receipt, too_early.clone(), due, &dry)
        .set_aside
        .contains_key(&digest(&too_early)));
    let ready = enact(due);
    for now in [due - 1, due, due + SEC] {
        assert!(matches!(
            check(no_receipt, ready.clone(), now, &dry).stop,
            Some(colophon_core::v05::history::Stop::Held { .. })
        ));
        let from_scratch = check(&with_receipt, ready.clone(), now, &dry);
        let reopened = check(&Objects::default(), ready.clone(), now, &cp);
        assert_eq!(from_scratch.branch, reopened.branch);
        assert_eq!(
            from_scratch.branch.len() as u64,
            waiting.history().len() as u64 + u64::from(now >= due)
        );
    }
    let mut with_head = no_receipt.clone();
    for at in [received + SEC, received] {
        with_head.heads.push(head(
            current.account().as_str(),
            &h,
            waiting.history().len() as u64,
            &id,
            at,
        ));
    }
    for _ in 0..2 {
        assert_eq!(
            check(&with_head, ready.clone(), due, &dry).branch.last(),
            Some(&body_digest_of_env(&ready))
        );
        with_head.heads.reverse();
    }
    let admitted = home::admit(&recorded, &ready, &format_date(due));
    assert!(admitted.result.is_ok(), "{:?}", admitted.result);
    let state = admitted
        .state
        .verified_history(due)
        .unwrap()
        .1
        .state
        .unwrap();
    assert_eq!(
        state.law_in_force(),
        &current.law_in_force().install(&wanted)
    );

    // The vetoer's own signature is recorded during the window, even though the
    // proposal's signature is already older than the full delay.
    let cancel = vote_at(
        &waiting,
        authority::Change::Cancel,
        &authority::cancel_statement(&waiting),
        &[],
        &vetoer,
        received + 1,
    );
    let vetoed = home::admit(&recorded, &cancel, &format_date(received + 1));
    assert!(vetoed.result.is_ok(), "{:?}", vetoed.result);
    let cancelled = vetoed.state.verified_history(due).unwrap().1.state.unwrap();
    let mut expected = current.law_in_force().clone();
    expected.revision += 1;
    assert_eq!(cancelled.law_in_force(), &expected);
    assert!(authority::enact_body(&cancelled, &[], &id, due).is_err());
    // Even a recording built at the cancelled revision cannot enact the vetoed proposal.
    assert!(home::admit(&vetoed.state, &ready, &format_date(due))
        .result
        .is_err());

    let repeated = vote_at(&cancelled, proposal_kind(), &statement, &[], signer, due);
    assert!(check(
        &Objects::default(),
        repeated.clone(),
        due,
        &vetoed.state.persisted().unwrap()
    )
    .set_aside[&digest(&repeated)]
        .detail()
        .contains("revisions are stale"));
}

#[test]
fn a_signed_act_uses_the_law_and_clock_at_the_home() {
    use colophon_law::model::{Statement, What};

    let f = fixture();
    let (mut chain, h, _) = account_with_home(&f);
    let old = chain.state();
    let mut allowed = old.law_in_force().clone();
    allowed.use_ = Validator::Nobody;
    allowed.grants.push(Grant {
        id: "everyday-key".into(),
        holder: Validator::Key(f.b.id.clone()),
        acts: vec!["everyday".into()],
        pass_on: false,
        expires: Some(((old.last_issued_ms() + 90 * SEC) / SEC) as u64),
        since: 0,
        reach: Level::Use,
        cap: None,
        budget: None,
    });
    allowed.sensitive = Validator::Key(f.b.id.clone());
    allowed.levels.insert("everyday".into(), Level::Use);
    allowed.levels.insert("sensitive".into(), Level::Sensitive);
    let statement = |act: &str| Statement {
        domain: evidence::DOMAIN.into(),
        target: old.account().as_str().to_owned(),
        what: What::Act(act.into()),
        seen: vec![(old.account().as_str().to_owned(), old.law_revision())],
    };
    let everyday = statement("everyday");
    let sensitive = statement("sensitive");
    adopt(&mut chain, &allowed, &[], &[&f.a]);
    let current = chain.state();
    let at = current.last_issued_ms() + 90 * SEC;
    let home = home::HomeState::new(h.id.clone(), &chain.objects, vec![], at).unwrap();
    let act = |st: &State, statement| vote(st, authority::Change::Act, statement, &[], &f.b);
    let admit = |home: &home::HomeState, st, statement| {
        home::admit(home, &act(st, statement), &format_date(at))
    };
    let accepted = admit(&home, &current, &everyday);
    assert!(accepted.result.is_ok(), "{:?}", accepted.result);
    let object = body_digest_of_env(&act(&current, &everyday));
    let receipt = receipt(current.account().as_str(), &h, &object, at);
    let committed =
        home::finish_receipt(&accepted.state, &object, &receipt, &format_date(at)).unwrap();
    assert_eq!(
        committed.verified_history(at).unwrap().1.branch.last(),
        Some(&object)
    );
    // A device may be a minute behind the home that recorded the act.
    let mut held = chain.objects.clone();
    held.entries.push(act(&current, &everyday));
    held.pending.push(receipt.clone());
    for (behind, counts) in [(60 * SEC, true), (60 * SEC + 1, false)] {
        let read = verify_history(&held, &Persisted::default(), at - behind);
        assert_eq!(read.branch.last() == Some(&object), counts, "{behind} ms behind: {:?}", read.stop);
    }
    assert!(admit(&home, &current, &sensitive).result.is_err());
    assert!(
        home::admit(&home, &act(&current, &everyday), &format_date(at + SEC))
            .result
            .is_err()
    );

    allowed.grants.retain(|grant| grant.id != "everyday-key");
    adopt(&mut chain, &allowed, &[], &[&f.a]);
    let revoked = chain.state();
    let home = home::HomeState::new(h.id, &chain.objects, vec![], at).unwrap();
    assert!(admit(&home, &revoked, &everyday).result.is_err());
}

#[test]
fn signed_statement_binds_domain_target_seen_and_exact_law() {
    use colophon_law::model::What;
    let a = key(1);
    let mut chain = account("binding", &a);
    let state = chain.state();
    let wanted = Law::single(Validator::Anyone);
    let good = authority::statement(&state, &wanted);
    let mut invalid = Vec::new();
    for n in 0..6 {
        let mut st = good.clone();
        match n {
            0 => st.domain.push('x'),
            1 => st.target.push('x'),
            2 => st.seen.clear(),
            3 => st.seen[0].1 += 1,
            4 => st.seen.push(("unverified library".into(), 0)),
            _ => st.what = What::Amend(evidence::law_digest(state.law_in_force())),
        }
        invalid.push(vote(
            &state,
            authority::Change::Amend(&wanted),
            &st,
            &[],
            &a,
        ));
    }
    // A valid outer signature cannot turn a different signed statement into a vote.
    let proofs = BTreeMap::from([(
        a.id.clone(),
        evidence::sign(&a.sk, &authority::cancel_statement(&state)),
    )]);
    let body = authority::signed_body(
        &state,
        authority::Change::Amend(&wanted),
        &good,
        &[],
        &proofs,
        &a.id,
        state.last_issued_ms(),
    )
    .unwrap();
    invalid.push(sign_body(&body, &[&a]));
    chain.objects.entries.extend(invalid.iter().cloned());
    let v = chain.verdict();
    assert!(v.stop.is_none());
    assert_eq!(v.state.unwrap().law_in_force(), state.law_in_force());
    assert!(invalid
        .iter()
        .all(|bytes| v.set_aside.contains_key(&digest(bytes))));
}

#[test]
fn changed_grant_invalidates_the_old_link_and_checks_sensitive_reach() {
    let (mut chain, owner, mut link) = linked();
    let mut law = chain.state().law_in_force().clone();
    law.levels.insert("read".into(), Level::Sensitive);
    adopt(&mut chain, &law, &[], &[&owner]);
    assert!(!chain
        .state()
        .permits_via(&["session".into()], &link, "read", chain.now));
    law.grants[0].reach = Level::Sensitive;
    adopt(&mut chain, &law, &[], &[&owner]);
    let state = chain.state();
    assert!(!state.permits_via(&["session".into()], &link, "read", chain.now));
    link.since = state.law_revision();
    assert!(state.permits_via(&["session".into()], &link, "read", chain.now));
}

#[test]
fn restamping_a_grant_ends_member_links_in_the_same_sync() {
    use colophon_core::v05::calls::AccountView;
    use colophon_core::v05::write::calls::{finish_link, prepare_link, LinkSpec};

    let f = fixture();
    let (mut chain, home, host) = account_with_home(&f);
    let (member, session) = (key(21), key(23));
    chain.signed(&host, grant_kind(&chain.account(), 21), chain.now, &[&f.a]);
    let before = chain.state();
    let view = |c: &Chain| {
        let verdict = c.verdict();
        let mut objects = c.objects.clone();
        objects.heads.push(head(
            &c.account(),
            &home,
            verdict.branch.len() as u64,
            verdict.branch.last().unwrap(),
            c.now,
        ));
        AccountView::from_history_verifier(&verdict, &objects, c.now).unwrap()
    };
    let issue = format_date(chain.now);
    let expires = format_date(chain.now + 60 * SEC);
    let spec = LinkSpec {
        account: before.account(),
        member: &member.id,
        prior: &[],
        to_signing: &session.point,
        terms: agent_terms(),
        session: Some(0),
        not_before: &issue,
        expires: &expires,
        created: &issue,
    };
    let old = prepare_link(&view(&chain), &spec).unwrap();
    let signature = SignatureResult {
        signature: member.sign_raw(old.step().body()),
        assertion: None,
    };
    finish_link(&old, &signature, &view(&chain), chain.now).unwrap();

    let mut law = before.law_in_force().clone();
    law.grants
        .iter_mut()
        .find(|g| g.id == member.id)
        .unwrap()
        .expires = Some((chain.now / SEC) as u64 + 120);
    adopt(&mut chain, &law, &[], &[&f.a]);
    let after = chain.state();
    assert!(after.member_granted(&member.id, true));
    assert_eq!(
        after
            .members()
            .iter()
            .find(|m| m.request.member_id() == member.id)
            .unwrap()
            .end_sessions,
        vec![after.history().len() as u64]
    );
    let amended_view = view(&chain);
    assert!(finish_link(&old, &signature, &amended_view, chain.now).is_err());
    let new = prepare_link(
        &amended_view,
        &LinkSpec {
            session: Some(1),
            ..spec
        },
    )
    .unwrap();
    let signature = SignatureResult {
        signature: member.sign_raw(new.step().body()),
        assertion: None,
    };
    finish_link(&new, &signature, &amended_view, chain.now).unwrap();
}

#[test]
fn a_revoked_member_loses_standing_even_while_its_law_grant_remains() {
    let (owner, member) = (key(1), key(21));
    let mut chain = account_before_v1("revoked-under-delay", &owner);
    let mut host = Host::default();
    host.add(&owner);
    chain.signed(
        &host,
        grant_kind(&chain.account(), 21),
        chain.now,
        &[&owner],
    );
    let mut law = chain.state().law_in_force().clone();
    law.amend_delay = 10;
    adopt(&mut chain, &law, &[], &[&owner]);
    assert!(chain.state().member_granted(&member.id, true));
    chain.signed(
        &host,
        Kind::Revoke {
            member: member.id.clone(),
            kept: vec![],
            heads: vec![],
            epochs: vec![],
        },
        chain.now,
        &[&owner],
    );
    let state = chain.state();
    assert!(state
        .law_in_force()
        .grants
        .iter()
        .any(|g| g.id == member.id));
    assert!(!state.member_granted(&member.id, false));
    assert!(!state.member_granted(&member.id, true));
    assert!(state
        .current_principal(&member.id, Claim::Member, chain.now)
        .is_err());
    assert_eq!(state.replay_principal_count(chain.now), 1);
}

#[test]
fn call_signers_and_controllers_have_distinct_standing() {
    use colophon_core::v05::calls::{AccountView, CallConfig};
    use colophon_core::v05::descriptor::{Controller, Role};
    use colophon_core::v05::write::calls::{finish_call, prepare_call, CallSignerSpec, CallSpec};

    let f = fixture();
    let (mut chain, home, _) = account_with_home(&f);
    let (reader, grant, veto, recovery) = (key(51), key(53), key(55), key(57));
    let mut law = chain.state().law_in_force().clone();
    let call_signer = Claim::CallSigner {
        suspended_ok: false,
    };
    assert!(chain
        .state()
        .current_principal(&f.b.id, call_signer, chain.now)
        .is_ok());
    law.grants.retain(|grant| grant.id == home.id);
    law.use_ = Validator::Key(reader.id.clone());
    law.sensitive = Validator::Key(f.a.id.clone());
    law.amend = Validator::Key(f.a.id.clone());
    law.default_level = Level::Amend;
    law.levels.insert("read".into(), Level::Use);
    law.levels.insert("publish".into(), Level::Sensitive);
    law.veto = Validator::Key(veto.id.clone());
    law.recovery = Validator::Key(recovery.id.clone());
    law.grants.push(Grant {
        id: "publish".into(),
        holder: Validator::Key(grant.id.clone()),
        acts: vec!["publish".into()],
        pass_on: false,
        reach: Level::Sensitive,
        since: 0,
        expires: Some((chain.now / SEC) as u64),
        cap: None,
        budget: None,
    });
    let descriptors = [
        raw_controller(&reader, &key(52), "Reader", &["control"]),
        raw_controller(&grant, &key(54), "Grant holder", &["control"]),
        raw_controller(&veto, &key(56), "Veto", &["control"]),
        raw_controller(&recovery, &key(58), "Recovery", &["control"]),
    ];
    adopt(&mut chain, &law, &descriptors, &[&f.a]);
    let state = chain.state();
    let controller = Claim::Controller {
        roles: &[Role::Control],
        suspended_ok: false,
    };
    assert!(state
        .current_principal(&f.a.id, controller, chain.now)
        .is_ok());
    for k in [&reader, &grant, &veto, &recovery] {
        assert!(state
            .current_principal(&k.id, controller, chain.now)
            .is_err());
    }
    chain.objects.heads.push(head(
        &chain.account(),
        &home,
        state.history().len() as u64,
        state.history().last().unwrap(),
        chain.now,
    ));
    let view =
        AccountView::from_history_verifier(&chain.verdict(), &chain.objects, chain.now).unwrap();
    let audience = "https://example.test";
    let cfg = CallConfig {
        now_ms: chain.now,
        audiences: &[audience.into()],
        call_origins: &BTreeMap::new(),
        controller_purposes: &["read".into(), "publish".into()],
        home_endpoints: &[],
    };
    for ((key, raw), (read, publish)) in [&reader, &grant, &veto, &recovery]
        .into_iter()
        .zip(descriptors)
        .zip([(true, false), (false, true), (false, false), (false, false)])
    {
        let signer = Controller::parse(raw, "call signer").unwrap();
        for (purpose, allowed) in [("read", read), ("publish", publish)] {
            let call = prepare_call(&CallSpec {
                account: state.account(),
                as_of: (
                    state.history().len() as u64,
                    state.history().last().unwrap(),
                ),
                signer: CallSignerSpec::Controller(key.id.clone()),
                key: &key.point,
                links: &[],
                audience,
                purpose,
                args: json!({}),
                request_id: [79; 32],
                created: &format_date(chain.now),
                webauthn: false,
            })
            .unwrap();
            let signature = SignatureResult {
                signature: key.sign_raw(call.step().body()),
                assertion: None,
            };
            let result = finish_call(&call, &signature, &view, &cfg);
            assert_eq!(result.is_ok(), allowed, "{purpose} {result:?}");
            assert_eq!(
                state.controller_allows_call(&signer, audience, purpose, chain.now),
                allowed
            );
        }
        assert!(!state.controller_allows_call(&signer, audience, "publish", chain.now + SEC));
    }
    // The recovery key too: it hands in its change of law itself.
    assert_eq!(state.replay_principal_count(chain.now), 5);
    assert_eq!(state.replay_principal_count(chain.now + SEC), 4);
    for k in [&f.a, &reader, &grant] {
        assert!(state
            .current_principal(&k.id, call_signer, chain.now)
            .is_ok());
    }
    for k in [&f.b, &veto, &recovery] {
        assert!(state
            .current_principal(&k.id, call_signer, chain.now)
            .is_err());
    }
    assert!(state
        .current_principal(&grant.id, call_signer, chain.now + SEC)
        .is_err());

    law.grants.retain(|g| g.id != "publish");
    adopt(&mut chain, &law, &[], &[&f.a]);
    assert!(chain
        .state()
        .current_principal(&grant.id, call_signer, chain.now)
        .is_err());
}

#[test]
fn installed_law_warnings_are_available_in_account_notices() {
    use colophon_core::v05::account::{Account, Identity};

    let owner = key(1);
    let mut chain = account_before_v1("warnings", &owner);
    let mut host = Host::default();
    host.add(&owner);
    chain.signed(
        &host,
        grant_kind(&chain.account(), 21),
        chain.now,
        &[&owner],
    );
    let notices = |c: &Chain| {
        Account::open_with_modules(
            c.objects.clone(),
            vec![],
            None,
            Identity::Controller(owner.id.clone()),
            c.now,
            &data_modules::registry(),
        )
        .unwrap()
        .notices(0, &Default::default(), &[])
        .law_warnings
    };
    assert!(notices(&chain).contains(&"grantToBareKey".into()));

    let mut law = chain.state().law_in_force().clone();
    law.amend = Validator::Nobody;
    law.veto = Validator::Anyone;
    adopt(&mut chain, &law, &[], &[&owner]);
    let warnings = notices(&chain);
    for code in ["lawFrozen", "lockedOut", "vetoOpen"] {
        assert!(warnings.contains(&code.to_owned()), "{warnings:?}");
    }
}

#[test]
fn a_member_entry_cannot_install_a_grant_around_the_delay() {
    let a = key(1);
    let mut chain = account_before_v1("guarded-members", &a);
    let mut law = Law::single(Validator::Key(a.id.clone()));
    law.amend_delay = 10;
    adopt(&mut chain, &law, &[], &[&a]);
    let before = chain.state();
    let mut host = Host::default();
    host.add(&a);
    let batch = prepare_signed(
        &chain.objects,
        chain.now,
        grant_kind(&chain.account(), 21),
        T0 + SEC,
        std::slice::from_ref(&a.id),
    )
    .unwrap();
    let signatures = host.sign(batch.steps());
    let err = batch.finish(signatures).unwrap_err();
    assert!(err.detail().contains("propose and enact"));
    assert_eq!(chain.state().law_in_force(), before.law_in_force());
}

#[test]
fn all_quorum_signers_must_sign_the_same_statement() {
    let (a, b) = (key(1), key(3));
    let mut chain = account("quorum", &a);
    let quorum = Law::single(Validator::AtLeast(
        2,
        vec![Validator::Key(a.id.clone()), Validator::Key(b.id.clone())],
    ));
    adopt(
        &mut chain,
        &quorum,
        &[raw_controller(&b, &key(4), "B", &["control"])],
        &[&a],
    );
    let state = chain.state();
    let replacement = Law::single(Validator::Key(a.id.clone()));
    let st = authority::statement(&state, &replacement);
    let other = authority::statement(&state, &quorum);
    let mixed = BTreeMap::from([
        (a.id.clone(), evidence::sign(&a.sk, &st)),
        (b.id.clone(), evidence::sign(&b.sk, &other)),
    ]);
    let body = authority::signed_body(
        &state,
        authority::Change::Amend(&replacement),
        &st,
        &[],
        &mixed,
        &a.id,
        state.last_issued_ms(),
    )
    .unwrap();
    let rejected = sign_body(&body, &[&a, &b]);
    chain.objects.entries.push(rejected.clone());
    assert!(chain.verdict().set_aside.contains_key(&digest(&rejected)));
    adopt(&mut chain, &replacement, &[], &[&a, &b]);
}

#[test]
fn an_account_validator_needs_its_verified_revision_in_seen() {
    let (a, b) = (key(1), key(3));
    let mut target = account("target", &a);
    let mut foreign = account("foreign", &b);
    let local = |c: &Chain| {
        let mut libs = authority::VerifiedLibraries::default();
        libs.include(&c.objects, &Persisted::default(), c.now)
            .unwrap();
        Persisted::from_libraries(&libs)
    };
    let delegated = Law::single(Validator::Account(foreign.account(), Level::Amend));
    adopt(
        &mut target,
        &delegated,
        &[raw_controller(&b, &key(4), "B", &["control"])],
        &[&a],
    );
    let first = local(&foreign);
    let before = verify_history(&target.objects, &first, target.now)
        .state
        .unwrap();
    let wanted = Law::single(Validator::Key(a.id.clone()));
    let st = authority::statement(&before, &wanted);
    assert_eq!(st.seen.len(), 2);
    assert!(st.seen.windows(2).all(|p| p[0].0 < p[1].0));
    let mut omitted = st.clone();
    omitted
        .seen
        .retain(|(account, _)| account != &foreign.account());
    let missing = vote(
        &before,
        authority::Change::Amend(&wanted),
        &omitted,
        &[],
        &b,
    );
    let valid = vote(&before, authority::Change::Amend(&wanted), &st, &[], &b);
    // The statement writer sorts seen before signing. Reorder the wire array
    // and sign the enclosing authority body to exercise the reader's check.
    let env: Value = serde_json::from_slice(&valid).unwrap();
    let mut body: Value =
        serde_json::from_slice(&STANDARD.decode(env["body"].as_str().unwrap()).unwrap()).unwrap();
    body["statement"]["seen"].as_array_mut().unwrap().reverse();
    let unsorted = sign_body(&canonical(&body).unwrap(), &[&b]);
    let mut duplicate = st.clone();
    duplicate.seen.insert(0, st.seen[0].clone());
    let repeated = vote(
        &before,
        authority::Change::Amend(&wanted),
        &duplicate,
        &[],
        &b,
    );
    target.objects.entries.extend([
        missing.clone(),
        unsorted.clone(),
        repeated.clone(),
        valid.clone(),
    ]);
    let v = verify_history(&target.objects, &first, target.now);
    for refused in [missing, unsorted, repeated] {
        assert!(v.set_aside.contains_key(&digest(&refused)));
    }
    assert_eq!(
        v.state.unwrap().law_in_force(),
        &before.law_in_force().install(&wanted)
    );

    // The same keys still speak for the foreign library, but their old evidence is stale.
    adopt(
        &mut foreign,
        &Law::single(Validator::Key(b.id.clone())),
        &[],
        &[&b],
    );
    let v = verify_history(&target.objects, &local(&foreign), target.now);
    assert!(v.set_aside[&digest(&valid)].detail().contains("stale"));
    assert_eq!(v.state.unwrap().law_in_force(), before.law_in_force());
}

/// A synthetic authenticator's assertion over `bytes`, with user presence and verification.
fn assertion_over(k: &Key, bytes: &[u8], uv: bool) -> (Vec<u8>, (Vec<u8>, Vec<u8>)) {
    let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
    auth.push(if uv { 0x05 } else { 0x01 });
    auth.extend([0, 0, 0, 1]);
    let client = canonical(&json!({
        "type": "webauthn.get",
        "challenge": colophon_core::v05::signature::challenge(bytes),
        "origin": format!("https://{RP}"),
    }))
    .unwrap();
    (k.sign_webauthn(&auth, &client), (auth, client))
}

fn passkey_entry(st: &State, law: &Law, k: &Key, uv: bool, swap: Option<&Law>) -> Vec<u8> {
    let statement = authority::statement(st, law);
    // `swap` signs the evidence over another law's statement: the entry must be set aside.
    let signed = swap.map_or_else(
        || statement.clone(),
        |other| authority::statement(st, other),
    );
    let (signature, (auth, client)) = assertion_over(k, &evidence::statement_bytes(&signed), uv);
    let proofs = BTreeMap::from([(
        k.id.clone(),
        authority::proof_json(&signature, Some((&auth, &client))),
    )]);
    let body = authority::signed_body(
        st,
        authority::Change::Amend(law),
        &statement,
        &[],
        &proofs,
        &k.id,
        st.last_issued_ms(),
    )
    .unwrap();
    let (signature, assertion) = assertion_over(k, &body, uv);
    let primary = Signature {
        signer: k.id.clone(),
        signature,
        assertion: Some(assertion),
    };
    envelope(&body, Some(&primary), &[], &[]).unwrap()
}

#[test]
fn a_passkey_changes_the_law_and_only_with_its_user_verified() {
    let (a, p, b) = (key(1), key(9), key(3));
    let mut chain = account("alpha", &a);
    let with_passkey = Law::single(Validator::either(
        Validator::Key(a.id.clone()),
        Validator::Key(p.id.clone()),
    ));
    adopt(
        &mut chain,
        &with_passkey,
        &[passkey_controller(&p, "Passkey", &["control"])],
        &[&a],
    );
    let next = Law::single(Validator::Key(p.id.clone()));
    let before = chain.state();
    for bad in [
        passkey_entry(&before, &next, &p, false, None),
        passkey_entry(&before, &next, &p, true, Some(&with_passkey)),
        passkey_entry(&before, &next, &b, true, None),
    ] {
        chain.objects.entries.push(bad.clone());
        let v = chain.verdict();
        assert!(v.set_aside.contains_key(&digest(&bad)));
        assert_eq!(v.state.unwrap().law_revision(), before.law_revision());
        chain.objects.entries.pop();
    }
    chain
        .objects
        .entries
        .push(passkey_entry(&before, &next, &p, true, None));
    let after = chain.state();
    assert_eq!(after.law_revision(), before.law_revision() + 1);
    assert_eq!(after.law_in_force(), &before.law_in_force().install(&next));
}

fn act_entry(st: &State, change: &colophon_law::modules::Change, k: &Key) -> Vec<u8> {
    let statement = authority::statement(st, &change.law);
    let proofs = BTreeMap::from([(k.id.clone(), evidence::sign(&k.sk, &statement))]);
    let removed = st.members_ended(&change.law, &change.created);
    let removed = removed
        .iter()
        .map(|id| json!({"member": id, "kept": [], "heads": []}))
        .collect();
    let body = authority::signed_body_with(
        st,
        authority::Change::Amend(&change.law),
        &authority::Carried {
            accounts: change.created.clone(),
            founded: change.nonces.clone(),
            removed,
            ..Default::default()
        },
        &statement,
        &[],
        &proofs,
        &k.id,
        st.last_issued_ms(),
    )
    .unwrap();
    sign_body(&body, &[k])
}

#[test]
fn an_app_is_an_account_the_library_owns_and_grants() {
    use colophon_law::modules::{grants, named};
    let (a, app_key, stranger) = (key(1), key(5), key(7));
    let mut chain = account("alpha", &a);
    adopt(&mut chain, &grants::founding(&a.id), &[], &[&a]);
    let st = chain.state();
    let library = st.account().as_str().to_owned();
    let add = named::build(
        st.law_in_force(),
        &library,
        "app.add",
        &json!({"keys": [app_key.id], "nonce": "notes-app", "scope": {"notes": "write"}}),
    )
    .unwrap();
    let app = add.created.keys().next().unwrap().clone();
    chain.objects.entries.push(act_entry(&st, &add, &a));
    let st = chain.state();
    assert_eq!(st.owned_laws_in_force().keys().collect::<Vec<_>>(), [&app]);
    // The app's key speaks through the app's account, and only within what it was granted.
    assert!(st.permits(std::slice::from_ref(&app_key.id), "notes.write"));
    assert!(!st.permits(std::slice::from_ref(&app_key.id), "books.write"));
    assert!(!st.permits(std::slice::from_ref(&app_key.id), "export"));
    assert!(!st.permits(&[stranger.id], "notes.write"));

    // Nobody founds an account here that its library does not amend.
    let mut taken = add.clone();
    taken.created.get_mut(&app).unwrap().amend = Validator::Key(app_key.id.clone());
    let bad = act_entry(&st, &taken, &a);
    chain.objects.entries.push(bad.clone());
    assert!(chain.verdict().set_aside.contains_key(&digest(&bad)));
    chain.objects.entries.pop();

    // Removing the app ends its grant and its account together.
    let remove = named::build(
        st.law_in_force(),
        &library,
        "app.remove",
        &json!({"account": app}),
    )
    .unwrap();
    chain.objects.entries.push(act_entry(&st, &remove, &a));
    let st = chain.state();
    assert!(st.owned_laws_in_force().is_empty());
    assert!(!st.permits(&[app_key.id], "notes.write"));
}

#[test]
fn an_app_key_reads_and_writes_only_what_the_law_grants_its_app() {
    use colophon_core::v05::terms::Access;
    use colophon_law::modules::named;
    let (owner, device) = (key(1), key(21));
    let mut chain = account_before_v1("apps", &owner);
    let mut host = Host::default();
    host.add(&owner);
    chain.signed(
        &host,
        grant_kind(&chain.account(), 21),
        chain.now,
        &[&owner],
    );
    let st = chain.state();
    let now = chain.now;
    // A plain member is judged by its terms: the law adds nothing to refuse.
    assert!(st.law_allows_records_at(&device.id, "books", Access::Write, now));

    let library = st.account().as_str().to_owned();
    let add = named::build(
        st.law_in_force(),
        &library,
        "app.add",
        &json!({"keys": [device.id], "nonce": "reader", "scope": {"notes": "propose"}}),
    )
    .unwrap();
    let app = add.created.keys().next().unwrap().clone();
    chain.objects.entries.push(act_entry(&st, &add, &owner));
    let st = chain.state();
    assert!(st.member_granted(&device.id, false));
    // Proposing is not writing: nothing here is the app's to write without being asked.
    assert!(st.everyday_writes(&device.id, now).is_empty());
    assert!(st.law_allows_records_at(&device.id, "notes", Access::Read, now));
    assert!(st.law_allows_records_at(&device.id, "notes", Access::Propose, now));
    assert!(!st.law_allows_records_at(&device.id, "notes", Access::Write, now));
    assert!(!st.law_allows_records_at(&device.id, "books", Access::Read, now));

    let widen = named::build(
        st.law_in_force(),
        &library,
        "app.access",
        &json!({"account": app, "scope": {"notes": "write", "books": "read"}}),
    )
    .unwrap();
    chain.objects.entries.push(act_entry(&st, &widen, &owner));
    let st = chain.state();
    // What the app was granted to write is everyday for its key; the owner's key runs no app.
    assert_eq!(st.everyday_writes(&device.id, now), ["notes"]);
    assert!(st.everyday_writes(&owner.id, now).is_empty());
    assert!(st.law_allows_records_at(&device.id, "notes", Access::Write, now));
    assert!(st.law_allows_records_at(&device.id, "books", Access::Read, now));
    assert!(!st.law_allows_records_at(&device.id, "books", Access::Propose, now));

    let remove = named::build(
        st.law_in_force(),
        &library,
        "app.remove",
        &json!({"account": app}),
    )
    .unwrap();
    chain.objects.entries.push(act_entry(&st, &remove, &owner));
    let st = chain.state();
    assert!(st.owned_laws_in_force().is_empty());
    assert!(!st.member_granted(&device.id, false));
}

fn member_entry(st: &State, law: &colophon_law::Law, members: &[Value], k: &Key) -> Vec<u8> {
    let statement = authority::statement(st, law);
    let proofs = BTreeMap::from([(k.id.clone(), evidence::sign(&k.sk, &statement))]);
    let body = authority::signed_body_with(
        st,
        authority::Change::Amend(law),
        &authority::Carried {
            members: members.to_vec(),
            ..Default::default()
        },
        &statement,
        &[],
        &proofs,
        &k.id,
        st.last_issued_ms(),
    )
    .unwrap();
    sign_body(&body, &[k])
}

#[test]
fn a_change_of_law_admits_a_member_with_its_request_and_terms() {
    use colophon_law::modules::{grants, named};
    let (owner, device) = (key(1), key(21));
    let mut chain = account("members", &owner);
    adopt(&mut chain, &grants::founding(&owner.id), &[], &[&owner]);
    let st = chain.state();
    let library = st.account().as_str().to_owned();
    let Kind::Grant { request, terms, .. } = grant_kind(&chain.account(), 21) else {
        unreachable!()
    };
    let member = json!({"request": STANDARD.encode(&request), "terms": terms, "shares": []});
    let add = named::build(
        st.law_in_force(),
        &library,
        "member.add",
        &json!({"member": device.id, "passOn": false}),
    )
    .unwrap();
    let find = |st: &State| {
        st.members()
            .iter()
            .find(|m| m.request.member_id() == device.id)
            .cloned()
    };
    assert!(find(&st).is_none());

    // The member comes in only with its grant: the same members under the old law are refused,
    // and so is the grant's key under another key's request.
    let bare = member_entry(
        &st,
        &st.law_in_force().install(st.law_in_force()),
        std::slice::from_ref(&member),
        &owner,
    );
    chain.objects.entries.push(bare.clone());
    assert!(chain.verdict().set_aside.contains_key(&digest(&bare)));
    chain.objects.entries.pop();

    chain.objects.entries.push(member_entry(
        &st,
        &add.law,
        std::slice::from_ref(&member),
        &owner,
    ));
    let st = chain.state();
    let admitted = find(&st).expect("the member is in");
    assert_eq!(admitted.revoked_seq, None);
    assert_eq!(admitted.provisional, None);
    assert!(st.member_granted(&device.id, false));

    // Admitting the same key again is refused, and removing the key ends its membership.
    let again = named::build(
        st.law_in_force(),
        &library,
        "member.add",
        &json!({"member": device.id, "passOn": false}),
    );
    assert!(again.is_err());
    let remove = named::build(
        st.law_in_force(),
        &library,
        "device.remove",
        &json!({"key": device.id}),
    )
    .unwrap();
    chain.objects.entries.push(act_entry(&st, &remove, &owner));
    let st = chain.state();
    assert!(!st.member_granted(&device.id, false));

    // Nor does the key come back once it is out, signed all the same: whatever it was stays what its records were written as.
    let back = named::build(st.law_in_force(), &library, "member.add", &json!({"member": device.id, "passOn": false})).unwrap();
    let back = member_entry(&st, &back.law, std::slice::from_ref(&member), &owner);
    chain.objects.entries.push(back.clone());
    assert!(chain.verdict().set_aside.contains_key(&digest(&back)));
    assert_eq!(chain.state().members().iter().filter(|m| m.request.member_id() == device.id).count(), 1);
}

#[test]
fn the_laws_places_bind_which_homes_carry_and_which_orders() {
    use colophon_law::modules::named;
    use std::collections::BTreeSet;
    let f = fixture();
    let (mut chain, lo, hi, _host) = account_with_two_homes(&f);
    let ids = |st: &State| -> BTreeSet<String> {
        st.current_homes()
            .iter()
            .map(|m| m.request.member_id())
            .collect()
    };
    let both = BTreeSet::from([lo.id.clone(), hi.id.clone()]);
    assert_eq!(ids(&chain.state()), both);
    let act = |chain: &mut Chain, name: &str, home: &Key| {
        let st = chain.state();
        let library = st.account().as_str().to_owned();
        let change =
            named::build(st.law_in_force(), &library, name, &json!({"home": home.id})).unwrap();
        adopt(chain, &change.law, &[], &[&f.a]);
    };
    // Once the law names a place, only named places carry.
    act(&mut chain, "home.add", &hi);
    assert_eq!(ids(&chain.state()), BTreeSet::from([hi.id.clone()]));
    assert_eq!(chain.state().main_home(), Some(hi.id.clone()));
    act(&mut chain, "home.add", &lo);
    assert_eq!(ids(&chain.state()), both);
    assert_eq!(chain.state().main_home(), Some(hi.id.clone()));
    act(&mut chain, "home.main", &lo);
    assert_eq!(chain.state().main_home(), Some(lo.id.clone()));
    act(&mut chain, "home.remove", &hi);
    assert_eq!(ids(&chain.state()), BTreeSet::from([lo.id.clone()]));
}

/// Staging and production are two audiences. An approver holds a grant for one of them.
const STAGING: &str = "https://deploy.example/staging";
const PRODUCTION: &str = "https://deploy.example/production";

fn deploy_terms(audience: &str, expires: Option<&str>) -> Value {
    let mut terms =
        json!({"services": [{"audience": audience, "purposes": ["deploy"]}], "depth": 1});
    if let Some(expires) = expires {
        terms["expires"] = json!(expires);
    }
    terms
}

/// Agent `n`, let in with `terms`.
fn agent(account: &str, n: u8, terms: Value) -> authority::Carried {
    let request = request(
        account,
        &key(n),
        &key(n + 1),
        "Agent",
        "agent",
        terms.clone(),
    );
    authority::Carried {
        members: vec![json!({"request": b64(&request), "terms": terms, "shares": []})],
        ..Default::default()
    }
}

/// Agent `n` with a later end.
fn later(n: u8, ms: i64) -> authority::Carried {
    authority::Carried {
        access: vec![json!({"member": key(n).id, "shares": [], "expires": format_date(ms)})],
        ..Default::default()
    }
}

/// An entry that lets members in without changing the law, by `by` alone.
fn admission(st: &State, act: &str, carried: &authority::Carried, by: &Key) -> Vec<u8> {
    admission_at(st, act, carried, by, T0 + SEC)
}

fn admission_at(st: &State, act: &str, carried: &authority::Carried, by: &Key, at: i64) -> Vec<u8> {
    let statement = authority::act_statement(st, act);
    let proofs = BTreeMap::from([(by.id.clone(), evidence::sign(&by.sk, &statement))]);
    let body = authority::signed_body_with(
        st,
        authority::Change::Admit,
        carried,
        &statement,
        &[],
        &proofs,
        &by.id,
        at,
    )
    .unwrap();
    sign_body(&body, &[by])
}

/// The owner lets `approver` hand out staging deploys for at most an hour, for a day.
/// The law with its approvers' grants lasting: what one that ends allows takes a home to record it,
/// and these libraries have none.
fn lasting(mut law: Law) -> Law {
    law.grants.iter_mut().filter(|g| g.id.starts_with("approver:")).for_each(|g| g.expires = None);
    law
}

fn with_approver() -> (Chain, Host, Key, Key) {
    use colophon_law::modules::named;
    let (owner, approver) = (key(1), key(41));
    let mut chain = account("deploys", &owner);
    let mut host = Host::default();
    host.add(&owner);
    host.add(&approver);
    let st = chain.state();
    let ends = u64::try_from(chain.now / 1000).unwrap() + 86_400;
    let change = named::build(
        st.law_in_force(),
        st.account().as_str(),
        "approver.add",
        &json!({"key": approver.id, "services": {STAGING: ["deploy"]}, "expires": ends, "longest": 3_600}),
    )
    .unwrap();
    let descriptor = raw_controller(&approver, &key(42), "CI approver", &["approve"]);
    adopt(&mut chain, &lasting(change.law), &[descriptor], &[&owner]);
    (chain, host, owner, approver)
}

#[test]
fn an_approver_hands_out_only_what_its_grant_lists_and_only_for_a_while() {
    let (mut chain, _, owner, approver) = with_approver();
    let account = chain.account();
    let at = chain.now;
    let within = format_date(at + 3_600 * SEC);
    // The reason a verifier sets the entry aside, or nothing when it holds.
    let refused = |chain: &Chain, entry: Vec<u8>| {
        let mut with = Chain {
            objects: chain.objects.clone(),
            ..Chain::new(chain.now)
        };
        with.objects.entries.push(entry.clone());
        let verdict = with.verdict();
        let before = chain.state();
        verdict.set_aside.get(&digest(&entry)).map(|why| {
            assert_eq!(verdict.state.unwrap().history(), before.history());
            format!("{why:?}")
        })
    };

    for (audience, expires, why) in [
        (PRODUCTION, Some(within.clone()), "does not cover"),
        (STAGING, None, "needs an end"),
        (STAGING, Some(format_date(at + 3_601 * SEC)), "longer than"),
    ] {
        let asked = agent(&account, 21, deploy_terms(audience, expires.as_deref()));
        let entry = admission(&chain.state(), "member.add", &asked, &approver);
        let said = refused(&chain, entry).expect("it is refused");
        assert!(said.contains(why), "{audience} {expires:?}: {said}");
    }

    // Within it, the agent is in. Its record says which grant let it in.
    let good = agent(&account, 21, deploy_terms(STAGING, Some(&within)));
    let entry = admission(&chain.state(), "member.add", &good, &approver);
    assert_eq!(refused(&chain, entry.clone()), None);
    chain.objects.entries.push(entry);
    let st = chain.state();
    let let_in = key(21);
    let member = st
        .members()
        .iter()
        .find(|m| m.request.member_id() == let_in.id)
        .unwrap();
    assert_eq!(
        member.via.as_ref().unwrap().grant,
        format!("approver:{}", approver.id)
    );
    assert!(member.terms.allows(STAGING, "deploy") && !member.terms.allows(PRODUCTION, "deploy"));
    assert!(st.member_granted(&let_in.id, true));

    // It cannot let in a home or an importer, whatever its grant says.
    for terms in [
        json!({"serves": ["home"]}),
        json!({"records": [], "import": true, "expires": within}),
    ] {
        let asked = agent(&account, 51, terms);
        assert!(refused(
            &chain,
            admission(&chain.state(), "member.add", &asked, &approver)
        )
        .is_some());
    }

    // The approver cannot lengthen what the owner gave, nor change the rules itself.
    let theirs = agent(&account, 31, deploy_terms(PRODUCTION, None));
    chain
        .objects
        .entries
        .push(admission(&chain.state(), "member.add", &theirs, &owner));
    assert!(chain.state().member_granted(&key(31).id, true));
    let longer = admission(
        &chain.state(),
        "member.access",
        &later(31, at + 60 * SEC),
        &approver,
    );
    assert!(refused(&chain, longer).unwrap().contains("gave itself"));
    let open = self::entry(
        &chain.state(),
        &Law::single(Validator::Key(approver.id.clone())),
        &[],
        &[&approver],
    );
    assert!(refused(&chain, open).is_some());
    // Its own member it may renew, inside the same limits.
    let longer = admission(
        &chain.state(),
        "member.access",
        &later(21, at + 7_200 * SEC),
        &approver,
    );
    assert!(refused(&chain, longer).unwrap().contains("longer than"));
}

#[test]
fn changing_or_dropping_an_approvers_grant_ends_whoever_it_let_in() {
    use colophon_law::modules::named;
    let (mut chain, _, owner, approver) = with_approver();
    let (account, at) = (chain.account(), chain.now);
    let within = format_date(at + 3_600 * SEC);
    for n in [21, 23] {
        let asked = agent(&account, n, deploy_terms(STAGING, Some(&within)));
        chain
            .objects
            .entries
            .push(admission(&chain.state(), "member.add", &asked, &approver));
    }
    // The owner takes one of them over by renewing it: it no longer rests on the approver.
    let renewed = later(23, at + 7 * 86_400 * SEC);
    chain
        .objects
        .entries
        .push(admission(&chain.state(), "member.access", &renewed, &owner));
    assert_eq!(chain.state().members().len(), 2);
    for (act, args) in [
        ("approver.remove", json!({"key": approver.id})),
        ("device.remove", json!({"key": approver.id})),
        (
            "approver.add",
            json!({"key": approver.id, "services": {STAGING: ["check"]}, "expires": at / 1000 + 60}),
        ),
    ] {
        let st = chain.state();
        assert!(st.member_granted(&key(21).id, true));
        let change = named::build(st.law_in_force(), &account, act, &args).unwrap();
        assert_eq!(
            st.members_ended(&change.law, &change.created),
            [key(21).id],
            "{act}"
        );
        let mut after = Chain {
            objects: chain.objects.clone(),
            ..Chain::new(chain.now)
        };
        after.objects.entries.push(act_entry(&st, &change, &owner));
        let st = after.state();
        assert_eq!(st.law_revision(), chain.state().law_revision() + 1, "{act}");
        assert!(
            st.current_principal(&key(21).id, Claim::Member, at)
                .is_err(),
            "{act}"
        );
        assert!(
            st.current_principal(&key(23).id, Claim::Member, at).is_ok(),
            "{act}"
        );
    }
}

/// A library with the part `notes` that keys 1 and 3 own together. Key 41 may let agents read
/// `notes`, and let key 21 in. The host signs for all of them; the last is the part's key.
fn owned_together() -> (Chain, Host, [Key; 4], EpochKeys) {
    let (one, two, approver, agent) = (key(1), key(3), key(41), key(21));
    let mut chain = Chain::new(T0 + SEC);
    let mut host = Host::default();
    for k in [&one, &two, &approver] {
        host.add(k);
    }
    let first = vec![raw_controller(&one, &key(2), "One", &["approve", "control"])];
    let ring = keyring(first, vec![slot_for(&one.id, "One")], 1, 0);
    chain.genesis_marked(AUTHORITY_PROTOCOL, &host, "Shared", &["notes"], ring, std::slice::from_ref(&one.id));
    let at = chain.now;
    let ids = [one.id.clone()];
    let (batch, epochs) =
        prepare_rekey(&chain.objects, at, &ids, at, &["notes".into()], [1; 32]).unwrap();
    chain.run(&host, batch);
    // The approver joins after the second owner: an owner alone could not have added it.
    for (act, args, who, signers) in [
        ("owner.add", json!({"key": two.id}), raw_controller(&two, &key(4), "Two", &["approve"]), vec![&one]),
        (
            "approver.add",
            json!({"key": approver.id, "scope": {"notes": "read"}, "expires": at / 1000 + 86_400}),
            raw_controller(&approver, &key(42), "Approver", &["approve"]),
            vec![&one, &two],
        ),
    ] {
        let law = lasting(law_act(&chain.state(), act, &args));
        adopt(&mut chain, &law, &[who], &signers);
    }
    let terms = json!({
        "records": [{"namespace": "notes", "access": "read"}],
        "expires": format_date(at + 3_600 * SEC),
    });
    let asked = request(&chain.account(), &agent, &key(22), "Agent", "agent", terms.clone());
    let (_, _, member) =
        records::admitted_member(&chain.objects, at, &asked, terms, &epochs, Some([2; 32]))
            .unwrap();
    let carried = authority::Carried {
        members: vec![member],
        ..Default::default()
    };
    let entry = admission_at(&chain.state(), "member.add", &carried, &approver, at);
    chain.objects.entries.push(entry);
    (chain, host, [one, two, approver, agent], epochs)
}

fn law_act(st: &State, act: &str, args: &Value) -> Law {
    colophon_law::modules::named::build(st.law_in_force(), st.account().as_str(), act, args)
        .unwrap()
        .law
}

/// `owned_together`, with the agent owed an epoch that was made while the law kept it out, and
/// the renewal with which the first owner alone gives it that epoch.
fn owed_a_share() -> (Chain, Host, [Key; 4], Kind) {
    let (mut chain, host, keys, _) = owned_together();
    let [one, two, _, agent] = &keys;
    let limit = |chain: &mut Chain, scope: Value| {
        let law = law_act(&chain.state(), "member.limit", &json!({"member": agent.id, "scope": scope}));
        adopt(chain, &law, &[], &[one, two]);
    };
    limit(&mut chain, json!({"other": "read"}));
    let ids = [one.id.clone()];
    let at = chain.now;
    let (batch, epochs) =
        prepare_rekey(&chain.objects, at, &ids, at, &["notes".into()], [3; 32]).unwrap();
    chain.run(&host, batch);
    limit(&mut chain, json!({"notes": "read"}));
    let auth = RecordAuthority::from_objects(&chain.objects, at).unwrap();
    assert!(!auth.sealed_to("notes", 2).contains(&agent.id));
    let batch =
        prepare_renew_shares(&chain.objects, at, &ids, at, &agent.id, &epochs, [4; 32]).unwrap();
    let body: Value = serde_json::from_slice(batch.steps()[0].body()).unwrap();
    let renew = Kind::Renew {
        member: agent.id.clone(),
        expires: None,
        shares: body["shares"].as_array().unwrap().clone(),
    };
    (chain, host, keys, renew)
}

/// Why the library refuses `kind` signed by these keys.
fn refusal(chain: &Chain, host: &Host, kind: Kind, signers: &[&Key]) -> String {
    let ids: Vec<String> = signers.iter().map(|k| k.id.clone()).collect();
    prepare_signed(&chain.objects, chain.now, kind, chain.now, &ids)
        .and_then(|batch| {
            let signed = host.sign(batch.steps());
            batch.finish(signed)
        })
        .map(|_| ())
        .unwrap_err()
        .to_string()
}

#[test]
fn one_owners_renewal_does_not_free_a_member_from_its_approver() {
    let (mut chain, host, [one, two, approver, agent], renew) = owed_a_share();
    let via = |st: &State| {
        let m = st.members().iter().find(|m| m.request.member_id() == agent.id).unwrap();
        m.via.clone().unwrap().grant
    };
    let before = via(&chain.state());
    let at = chain.now;
    chain.signed(&host, renew, at, &[&one]);
    let st = chain.state();
    assert_eq!(via(&st), before);
    let auth = RecordAuthority::from_objects(&chain.objects, at).unwrap();
    assert!(auth.sealed_to("notes", 2).contains(&agent.id));
    assert!(st.current_principal(&agent.id, Claim::Member, at).is_ok());
    let dropped = law_act(&st, "approver.remove", &json!({"key": approver.id}));
    let kept = records::removed_member(&chain.objects, &[], at, &agent.id, 1_000).unwrap().0;
    chain.objects.entries.push(entry_ending(&st, &dropped, &[], &[&one, &two], &[kept]));
    let after = chain.state();
    assert_eq!(after.law_revision(), st.law_revision() + 1);
    assert!(after.current_principal(&agent.id, Claim::Member, at).is_err());
}

#[test]
fn one_owner_seals_only_what_both_ends_may_read() {
    // The agent may no longer read the part.
    let (mut chain, host, [one, two, _, agent], renew) = owed_a_share();
    let args = json!({"member": agent.id, "scope": {"other": "read"}});
    let law = law_act(&chain.state(), "member.limit", &args);
    adopt(&mut chain, &law, &[], &[&one, &two]);
    let why = refusal(&chain, &host, renew, &[&one]);
    assert!(why.contains("only what both may read"), "{why}");

    // The owner alone may no longer read: that takes both.
    let (mut chain, host, [one, two, _, _], renew) = owed_a_share();
    let mut law = chain.state().law_in_force().clone();
    law.levels.insert("read".into(), Level::Sensitive);
    adopt(&mut chain, &law, &[], &[&one, &two]);
    assert!(chain.state().permits_at(std::slice::from_ref(&one.id), "rekey", chain.now));
    let why = refusal(&chain, &host, renew, &[&one]);
    assert!(why.contains("only what both may read"), "{why}");
}

#[test]
fn an_owner_reads_at_a_home_only_what_the_law_lets_it_read_alone() {
    use colophon_core::v05::descriptor::Controller;
    let (mut chain, _, [one, two, _, _], _) = owned_together();
    let raw = raw_controller(&one, &key(2), "One", &["approve", "control"]);
    let owner = Controller::parse(raw, "owner").unwrap();
    let asks = |st: &State, purpose: &str| {
        st.controller_allows_call(&owner, "https://home.example", purpose, T0 + SEC)
    };
    let purposes = colophon_core::v05::calls::HOME_PURPOSES;
    assert!(purposes.iter().all(|p| asks(&chain.state(), p)));
    let mut law = chain.state().law_in_force().clone();
    law.levels.insert("read".into(), Level::Sensitive);
    adopt(&mut chain, &law, &[], &[&one, &two]);
    let st = chain.state();
    assert!(!purposes.iter().any(|p| asks(&st, p)));
    assert!(st.permits_at(&[one.id.clone(), two.id.clone()], "read", chain.now));
}

#[test]
fn an_owner_who_left_neither_recovers_nor_calls_off() {
    let (mut chain, _, [one, two, _, _], _) = owned_together();
    let spare = key(61);
    let mut law = chain.state().law_in_force().clone();
    law.recovery = Validator::AtLeast(
        1,
        vec![Validator::Key(two.id.clone()), Validator::Key(spare.id.clone())],
    );
    law.recovery_delay = 40;
    let who = raw_controller(&spare, &key(62), "Spare", &["recover"]);
    adopt(&mut chain, &law, &[who], &[&one, &two]);

    // Whether the entry takes: it is not set aside, and the history does not stop at it.
    let takes = |chain: &Chain, entry: Vec<u8>| {
        let mut objects = chain.objects.clone();
        objects.entries.push(entry.clone());
        let v = verify_history(&objects, &Persisted::default(), chain.now);
        v.branch.last() == Some(&body_digest_of_env(&entry))
    };
    let recover = |st: &State, by: &Key| {
        let mut wanted = st.law_in_force().clone();
        wanted.amend = Validator::Key(by.id.clone());
        let statement = authority::recovery_statement(st, &wanted);
        vote(st, authority::Change::ProposeRecovery(&wanted), &statement, &[], by)
    };
    let cancel = |st: &State, by: &Key| {
        vote(st, authority::Change::Cancel, &authority::cancel_statement(st), &[], by)
    };
    let with = |chain: &Chain, entry: Vec<u8>| {
        let mut objects = chain.objects.clone();
        objects.entries.push(entry);
        Chain { objects, now: chain.now }
    };
    let st = chain.state();
    assert!(takes(&chain, recover(&st, &two)));
    let waiting = with(&chain, recover(&st, &spare));
    assert!(takes(&waiting, cancel(&waiting.state(), &two)));
    // Nobody signs an enactment. One that a stranger dates a year ahead keeps no owner from
    // calling the recovery off, nor from writing anything else.
    let id = body_digest_of_env(waiting.objects.entries.last().unwrap());
    let theirs = receipt(st.account().as_str(), &key(63), &id, st.last_issued_ms());
    let body = canonical(&json!({
        "protocol": AUTHORITY_PROTOCOL, "kind": "law", "operation": "enact", "proposal": id,
        "receipt": b64(&theirs), "seq": waiting.seq() + 1, "previous": id, "by": spare.id,
        "revision": st.law_revision(), "issued": format_date(chain.now + 365 * 86_400 * SEC),
    }))
    .unwrap();
    let forged = with(&waiting, canonical(&json!({"body": b64(&body)})).unwrap());
    assert!(takes(&forged, cancel(&waiting.state(), &two)));
    let ids = [one.id.clone()];
    prepare_rekey(&forged.objects, chain.now, &ids, chain.now, &["notes".into()], [8; 32]).unwrap();

    let left = law_act(&st, "owner.remove", &json!({"key": two.id}));
    adopt(&mut chain, &left, &[], &[&one, &two]);
    let st = chain.state();
    assert!(!takes(&chain, recover(&st, &two)));
    let waiting = with(&chain, recover(&st, &spare));
    assert!(waiting.state().law_revision() == st.law_revision());
    assert!(!takes(&waiting, cancel(&waiting.state(), &two)));
    assert!(takes(&waiting, cancel(&waiting.state(), &one)));
}

/// What the agent of [`owned_together`] can open of `chain`.
fn agents_library(chain: &Chain, agent: &Key) -> colophon_core::v05::account::Account {
    use colophon_core::v05::account::{Account, EpochSecret, Identity};
    let me = Identity::Member(agent.id.clone());
    let mut a = Account::open(chain.objects.clone(), vec![], None, me, chain.now).unwrap();
    let agreement = p256::SecretKey::from_slice(&[22; 32]).unwrap();
    let answers = a
        .begin_unlock_epochs()
        .into_iter()
        .map(|step| {
            let peer = p256::PublicKey::from_sec1_bytes(&step.peer).unwrap();
            let dh = p256::ecdh::diffie_hellman(agreement.to_nonzero_scalar(), peer.as_affine());
            EpochSecret { shared: EcdhOutput::from_host(dh.raw_secret_bytes().as_slice()).unwrap(), step }
        })
        .collect();
    a.finish_unlock_epochs(answers).unwrap();
    // Neither a share that was opened nor one that holds another key is asked for again.
    assert!(a.begin_unlock_epochs().is_empty());
    a
}

#[test]
fn a_member_never_uses_another_key_as_an_epochs_and_an_owner_can_share_it_again() {
    let (chain, host, [one, _, approver, agent], epochs) = owned_together();
    let (at, ids) = (chain.now, [one.id.clone()]);
    let entry: Value = {
        let env: Value = serde_json::from_slice(chain.objects.entries.last().unwrap()).unwrap();
        let body = colophon_core::v05::encoding::decode_base64(env["body"].as_str().unwrap(), 1 << 20);
        serde_json::from_slice(&body.unwrap()).unwrap()
    };
    let member = &entry["members"][0];
    // The same library with another first key, and that key sealed to the agent as epoch 1's.
    let mut other = Chain::new(at);
    other.objects.entries.push(chain.objects.entries[0].clone());
    let (batch, wrong) =
        prepare_rekey(&other.objects, at, &ids, at, &["notes".into()], [9; 32]).unwrap();
    other.run(&host, batch);
    let asked = STANDARD.decode(member["request"].as_str().unwrap()).unwrap();
    let terms = member["terms"].clone();
    let (_, _, forged) =
        records::admitted_member(&other.objects, at, &asked, terms, &wrong, Some([8; 32])).unwrap();
    let epoch = [("notes".to_string(), 1)];

    // Whoever holds the wrong key cannot pass it on by accident.
    let refused = records::prepare_share_again(&chain.objects, at, &ids, at, &agent.id, &epoch, &wrong, [7; 32]);
    let refused = refused.map(|_| ()).unwrap_err().to_string();
    assert!(refused.contains("not that epoch's key"), "{refused}");

    // Let in with the wrong key: the agent sets it aside, and one owner alone puts it right.
    let mut misled = Chain { objects: chain.objects.clone(), now: at };
    misled.objects.entries.pop();
    let carried = authority::Carried { members: vec![forged.clone()], ..Default::default() };
    misled.objects.entries.push(admission_at(&misled.state(), "member.add", &carried, &approver, at));
    assert_eq!(agents_library(&misled, &agent).bad_shares(), epoch);
    // A new key, sealed to it as it should be, does not make what it reads whole.
    let (batch, _) = prepare_rekey(&misled.objects, at, &ids, at, &["notes".into()], [5; 32]).unwrap();
    misled.run(&host, batch);
    let agents = agents_library(&misled, &agent);
    assert_eq!(agents.bad_shares(), epoch);
    let denied = agents.access("notes").unwrap();
    assert!(denied.detail.contains("share it again"), "{denied:?}");
    let batch =
        records::prepare_share_again(&misled.objects, at, &ids, at, &agent.id, &epoch, &epochs, [7; 32]).unwrap();
    misled.run(&host, batch);
    let agents = agents_library(&misled, &agent);
    assert!(agents.bad_shares().is_empty());
    assert_eq!(agents.access("notes"), None);

    // A wrong share that comes later takes nothing from the right one.
    let mut later = Chain { objects: chain.objects.clone(), now: at };
    let renew = Kind::Renew { member: agent.id.clone(), expires: None, shares: forged["shares"].as_array().unwrap().clone() };
    later.signed(&host, renew, at, &[&one]);
    assert!(agents_library(&later, &agent).bad_shares().is_empty());
}

#[test]
fn who_may_renew_and_rekey_by_a_grant_shares_an_epoch_as_who_may_only_rekey_does() {
    for acts in [vec!["rekey", "read"], vec!["renew", "rekey", "read"]] {
        let (mut chain, host, [one, two, _, agent], epochs) = owned_together();
        let mut law = chain.state().law_in_force().clone();
        law.sensitive = Validator::Key(two.id.clone());
        law.grants.retain(|g| g.id != "colophon.rekey");
        law.grants.push(colophon_law::model::Grant {
            id: "shares".into(),
            holder: Validator::Key(one.id.clone()),
            acts: acts.iter().map(|act| (*act).to_owned()).collect(),
            reach: Level::Sensitive,
            ..law.grants[0].clone()
        });
        adopt(&mut chain, &law, &[], &[&one, &two]);
        let (at, ids) = (chain.now, [one.id.clone()]);
        assert!(!chain.state().permits_at(&ids, "member.add", at));
        let epoch = [("notes".to_string(), 1)];
        let batch =
            records::prepare_share_again(&chain.objects, at, &ids, at, &agent.id, &epoch, &epochs, [7; 32]).unwrap();
        chain.run(&host, batch);
        assert!(agents_library(&chain, &agent).bad_shares().is_empty());
    }
}

#[test]
fn only_the_entry_that_introduces_an_epoch_names_its_key() {
    let (chain, host, [one, _, _, agent], epochs) = owned_together();
    let (at, ids) = (chain.now, [one.id.clone()]);
    let (batch, _) =
        prepare_rekey(&chain.objects, at, &ids, at, &["notes".into()], [3; 32]).unwrap();
    let body: Value = serde_json::from_slice(batch.steps()[0].body()).unwrap();
    let epoch = body["epochs"][0].clone();
    assert!(epoch["check"].as_str().is_some_and(|c| c.len() == 64));
    let without = |check: Option<Value>| {
        let mut e = epoch.clone();
        e.as_object_mut().unwrap().remove("check");
        if let Some(check) = check {
            e["check"] = check;
        }
        Kind::Rekey { epochs: vec![e] }
    };
    for check in [None, Some(json!("00")), Some(json!("F".repeat(64))), Some(json!(1))] {
        let why = refusal(&chain, &host, without(check), &[&one]);
        assert!(why.starts_with("malformed"), "{why}");
    }
    let batch = records::prepare_share_again(
        &chain.objects, at, &ids, at, &agent.id, &[("notes".into(), 1)], &epochs, [7; 32],
    )
    .unwrap();
    let body: Value = serde_json::from_slice(batch.steps()[0].body()).unwrap();
    let mut share = body["shares"][0].clone();
    assert!(share.get("check").is_none());
    share["check"] = epoch["check"].clone();
    let kind = Kind::Renew { member: agent.id.clone(), expires: None, shares: vec![share] };
    let why = refusal(&chain, &host, kind, &[&one]);
    assert!(why.contains("only the entry that introduces"), "{why}");
}
