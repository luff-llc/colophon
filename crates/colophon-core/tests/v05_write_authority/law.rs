//! Signed, synthetic histories using the same host and builders as the /5 journeys.
use super::*;
use colophon_core::v05::history::{home, law as authority, Claim};
use colophon_law::{evidence, file, Grant, Law, Level, Link, Validator};

fn account(label: &str, owner: &Key) -> Chain {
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
    chain.genesis(&host, label, &[], ring, std::slice::from_ref(&owner.id));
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

fn entry(st: &State, law: &Law, descriptors: &[Value], keys: &[&Key]) -> Vec<u8> {
    let statement = authority::statement(st, law);
    let proofs = keys
        .iter()
        .map(|k| (k.id.clone(), evidence::sign(&k.sk, &statement)))
        .collect();
    let body = authority::signed_body(
        st,
        authority::Change::Amend(law),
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
    assert_eq!(after.law_revision(), before.law_revision() + 1);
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
    let mut alpha = account("alpha", &a);
    let beta = account("beta", &other);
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

fn linked() -> (Chain, Key, Link) {
    let owner = key(1);
    let mut chain = account("links", &owner);
    let mut law = Law::single(Validator::Key(owner.id.clone()));
    law.levels.insert("adopt".into(), Level::Amend);
    law.grants.push(Grant {
        id: "library-card".into(),
        holder: Validator::Key("reader".into()),
        acts: vec!["read".into(), "borrow".into(), "adopt".into()],
        pass_on: true,
        expires: None,
        since: 0,
        reach: Level::Use,
    });
    adopt(&mut chain, &law, &[], &[&owner]);
    let link = Link {
        target: chain.account(),
        grant: "library-card".into(),
        issuer: vec!["reader".into()],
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
        assert_eq!(state.permits_via(&["session".into()], &link, act), allowed);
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
        .permits_via(&["session".into()], &link, "read"));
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
fn lean_lawcheck_vectors_through_the_fold() {
    let owner = key(1);
    let genesis = account("vectors", &owner);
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
        let law = authority::derived_law(&k);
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
    let proofs = BTreeMap::from([(key.id.clone(), evidence::sign(&key.sk, st))]);
    let body = authority::signed_body(
        state,
        change,
        st,
        descriptors,
        &proofs,
        &key.id,
        state.last_issued_ms(),
    )
    .unwrap();
    sign_body(&body, &[key])
}

#[test]
fn delayed_amendment_survives_checkpoint_and_veto_invalidates_it() {
    let (a, vetoer, b) = (key(1), key(5), key(3));
    let mut chain = account("delay", &a);
    let mut guarded = Law::single(Validator::Key(a.id.clone()));
    guarded.amend_delay = 20;
    guarded.veto = Validator::Key(vetoer.id.clone());
    adopt(
        &mut chain,
        &guarded,
        &[raw_controller(&vetoer, &key(6), "V", &["recover"])],
        &[&a],
    );
    let current = chain.state();
    let wanted = Law::single(Validator::Key(b.id.clone()));
    let descriptors = [raw_controller(&b, &key(4), "B", &["control"])];
    let direct = entry(&current, &wanted, &descriptors, &[&a]);
    let statement = authority::statement(&current, &wanted);
    let proposal = vote(
        &current,
        authority::Change::Propose(&wanted),
        &statement,
        &descriptors,
        &a,
    );
    let id = body_digest_of_env(&proposal);
    chain.objects.entries.extend([direct.clone(), proposal]);
    let v = chain.verdict();
    assert!(v.set_aside.contains_key(&digest(&direct)));
    let waiting = v.state.unwrap();
    assert_eq!(waiting.law_in_force(), current.law_in_force());
    let due = waiting.last_issued_ms() + 20 * SEC;
    let record = |ms| {
        envelope(
            &authority::enact_body(&waiting, &id, ms).unwrap(),
            None,
            &[],
            &[],
        )
        .unwrap()
    };
    let cp = Persisted::checkpoint(&chain.objects, &Persisted::default(), due);
    let cp = Persisted::from_bytes(&cp.to_bytes().unwrap()).unwrap();
    let replay = |bytes| {
        verify_history(
            &Objects {
                entries: vec![bytes],
                ..Default::default()
            },
            &cp,
            due,
        )
    };
    let early = record(due - 1);
    assert!(replay(early.clone())
        .set_aside
        .contains_key(&digest(&early)));
    let enacted = replay(record(due)).state.unwrap();
    assert_eq!(
        enacted.law_in_force(),
        &current.law_in_force().install(&wanted)
    );
    assert!(enacted.permits(&[b.id], "grant"));

    let cancel = vote(
        &waiting,
        authority::Change::Cancel,
        &authority::cancel_statement(&waiting),
        &[],
        &vetoer,
    );
    chain.objects.entries.push(cancel);
    let cancelled = chain.state();
    let mut expected = current.law_in_force().clone();
    expected.revision += 1;
    assert_eq!(cancelled.law_in_force(), &expected);
    assert!(authority::enact_body(&cancelled, &id, due).is_err());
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
        .permits_via(&["session".into()], &link, "read"));
    law.grants[0].reach = Level::Sensitive;
    adopt(&mut chain, &law, &[], &[&owner]);
    let state = chain.state();
    assert!(!state.permits_via(&["session".into()], &link, "read"));
    link.since = state.law_revision();
    assert!(state.permits_via(&["session".into()], &link, "read"));
}

#[test]
fn a_member_entry_cannot_install_a_grant_around_the_delay() {
    let a = key(1);
    let mut chain = account("guarded-members", &a);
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
    target
        .objects
        .entries
        .extend([missing.clone(), valid.clone()]);
    let v = verify_history(&target.objects, &first, target.now);
    assert!(v.set_aside.contains_key(&digest(&missing)));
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
