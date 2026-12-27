//! One Register trial against synthetic account history and record stores.
#![allow(clippy::unwrap_used, unexpected_cfgs)]

#[path = "../tests/v05_engine_support/mod.rs"]
mod support;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_core::v05::{
    encoding::digest,
    history::{home, verify_history, Persisted, Verdict},
    records::{EpochKeys, Level, RecordAuthority},
    write::{
        envelope, format_date,
        records::{prepare_operation_fast, OperationSpec, WriteBasis},
        Header, Kind, Signature, SignatureResult,
    },
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{env, fs, time::Instant};
use support::{Fixture, Host, HOUR, T0};

const NS: &str = "reading.saved";
const NOW: i64 = T0 + 3 * HOUR;
const DEVICE_SEED: u8 = 111;
const INTAKE_ENTRIES: usize = 64;
const CORE_ITERATIONS: usize = 3;

fn sign(f: &Fixture, body: &[u8]) -> Vec<u8> {
    let primary = Signature {
        signer: f.d.clone(),
        signature: f.host.ids[&f.d].sign(body).to_vec(),
        assertion: None,
    };
    envelope(body, Some(&primary), &[], &[]).unwrap()
}

fn add_device(f: &mut Fixture) -> String {
    let member = f.host.identity(DEVICE_SEED);
    let terms = support::terms_for(&[(NS, "write")]);
    support::admit(
        f,
        &member,
        "Synthetic device",
        "device",
        terms.clone(),
        terms,
    );
    member
}

// Build the signed chain directly with the public body and envelope builders. The fixture
// generator only needs the preceding digest and does not run the verifier for each prefix.
fn history_extension(f: &Fixture, member: &str, count: usize) -> Vec<(Vec<u8>, i64)> {
    let (seq, mut previous) = f.account.head();
    let kind = Kind::EndSessions {
        member: member.into(),
    };
    (0..count)
        .map(|i| {
            // Keep the signed entries inside the account's 24-hour signer rate budget.
            let issued = NOW + (i as i64 + 1) * (HOUR / 2);
            let body = kind
                .body(&Header {
                    protocol: colophon_core::v05::write::AUTHORITY_PROTOCOL.into(),
                    seq: seq + (i as u64) + 1,
                    previous: Some(previous.clone()),
                    recorded: None,
                    issued: format_date(issued),
                    by: f.d.clone(),
                })
                .unwrap();
            previous = digest(&body);
            (sign(f, &body), issued)
        })
        .collect()
}

// Length framing makes the ordered digest unambiguous even when the component sizes vary.
fn fixture_digest<'a>(bytes: impl IntoIterator<Item = &'a [u8]>) -> String {
    let mut hash = Sha256::new();
    for part in bytes {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    support::hex(&hash.finalize())
}

fn history_evidence(verdict: &Verdict, count: usize, last_entry: &[u8]) -> Value {
    assert!(
        verdict.stop.is_none() && !verdict.rollback,
        "{:?}",
        verdict.stop
    );
    assert!(verdict.conflicts.is_empty());
    let state = verdict.state.as_ref().unwrap();
    assert_eq!(verdict.branch.len(), count);
    assert_eq!(state.history(), verdict.branch.as_slice());
    let entry: Value = serde_json::from_slice(last_entry).unwrap();
    let expected = digest(&STANDARD.decode(entry["body"].as_str().unwrap()).unwrap());
    assert_eq!(verdict.branch.last(), Some(&expected));
    json!({"entries": count, "head_digest": expected})
}

fn fold(count: usize, seed: u8) -> Measurement {
    // The device can replay without a home. This prefix contains only signed entries,
    // so all `count` entries put real signatures through the verifier.
    let mut f = support::create_v(&[NS], seed);
    let member = add_device(&mut f);
    let mut objects = f.account.objects().clone();
    assert!(objects.entries.iter().all(|bytes| {
        let entry: Value = serde_json::from_slice(bytes).unwrap();
        entry["signature"].is_string()
    }));
    let mut extension = history_extension(&f, &member, count - objects.entries.len());
    let now = extension.last().unwrap().1;
    objects
        .entries
        .extend(extension.drain(..).map(|(entry, _)| entry));

    let start = Instant::now();
    let verdict = verify_history(&objects, &Persisted::default(), now);
    let value = start.elapsed().as_secs_f64() * 1_000.0;

    let mut check = history_evidence(&verdict, count, objects.entries.last().unwrap());
    let device = verdict
        .state
        .as_ref()
        .unwrap()
        .members()
        .iter()
        .find(|m| m.request.member_id() == member)
        .unwrap();
    assert_eq!(
        device.end_sessions.len(),
        count - f.account.objects().entries.len()
    );
    check["session_cuts"] = json!(device.end_sessions.len());
    check["fixture_sha256"] = json!(fixture_digest(objects.entries.iter().map(Vec::as_slice)));
    if count == 1_000 {
        // A changed signature must block exactly the final entry of this signed fixture.
        let last = objects.entries.last_mut().unwrap();
        let mut invalid: Value = serde_json::from_slice(last).unwrap();
        invalid["signature"] = json!(support::b64(&[0; 64]));
        *last = serde_json::to_vec(&invalid).unwrap();
        let refused = verify_history(&objects, &Persisted::default(), now);
        assert_eq!(refused.branch.len(), count - 1);
        check["invalid_signature"] = json!("refused");
    }
    Measurement { value, check }
}

fn intake(seed: u8) -> Measurement {
    let mut f = support::create_v(&[NS], seed);
    let home_id = support::appoint_home(&mut f);
    let member = add_device(&mut f);
    let initial = f.account.objects();
    let mut state = home::HomeState::new(
        home_id,
        initial,
        vec![home::ServingInterval {
            from_ms: 0,
            through_ms: None,
        }],
        NOW,
    )
    .unwrap();
    let entries = history_extension(&f, &member, INTAKE_ENTRIES);
    let dates: Vec<_> = entries
        .iter()
        .map(|(_, issued)| format_date(*issued))
        .collect();

    let start = Instant::now();
    for ((entry, _), date) in entries.iter().zip(&dates) {
        let admitted = home::admit(&state, entry, date);
        admitted.result.unwrap();
        state = admitted.state;
    }
    let value = INTAKE_ENTRIES as f64 / start.elapsed().as_secs_f64();

    let (last_entry, now) = entries.last().unwrap();
    let (_, verdict) = state.verified_history(*now).unwrap();
    let mut check = history_evidence(&verdict, initial.entries.len() + INTAKE_ENTRIES, last_entry);
    check["admitted"] = json!(INTAKE_ENTRIES);
    check["fixture_sha256"] = json!(fixture_digest(
        initial
            .entries
            .iter()
            .map(Vec::as_slice)
            .chain(entries.iter().map(|(entry, _)| entry.as_slice()))
    ));
    Measurement { value, check }
}

fn sync(count: usize, seed: u8) -> Measurement {
    let mut f = support::create_v(&[NS], seed);
    let home = support::appoint_home(&mut f);
    let member = &add_device(&mut f);
    let src = support::MemSource::new();
    src.store_account(&f.account);
    let mut sim = support::SimHome::new(&f, &home, "https://home.example", NOW);
    let auth = RecordAuthority::from_objects(f.account.objects(), NOW).unwrap();
    let seal = auth.epoch_seal_request(NS, 1, member).unwrap();
    let identity = &f.host.ids[member];
    let key = auth
        .open_epoch(NS, 1, member, &identity.agree(&seal.enc).unwrap())
        .unwrap();
    let mut keys = EpochKeys::new();
    keys.insert(key).unwrap();
    let mut tips = Vec::new();
    let mut entropy = Host::new();
    let mut records = Vec::with_capacity(count);
    for i in 0..count {
        let spec = OperationSpec {
            namespace: NS,
            author: member,
            level: Level::Write,
            kind: "capture",
            payload: json!({"id":format!("item-{i:06}"),
                "title":format!("Synthetic saved item {i}"),
                "url":format!("https://example.invalid/{i}")}),
            clock: None,
        };
        let basis = WriteBasis {
            highest: i as u64,
            tips: &tips,
            reserved: i as u64,
            nonce_used: &|_, _, _| false,
        };
        let prepared =
            prepare_operation_fast(&auth, &keys, NOW, &spec, entropy.fresh(), &basis).unwrap();
        let signature = identity.sign(prepared.step().body()).to_vec();
        let record = prepared
            .finish(SignatureResult {
                signature,
                assertion: None,
            })
            .unwrap();
        tips = vec![record.digest];
        src.put(&record.path, record.envelope.clone());
        assert!(!sim.files.contains_key(&record.path));
        records.push((record.path, record.envelope));
    }
    let mut engine = support::member_engine(&f, &f.host, &src, member, NOW);
    assert_eq!(engine.account().records().len(), count);
    assert!(engine.source_faults().is_empty());
    for (path, _) in &records {
        assert_eq!(engine.record_verdict(path).as_deref(), Some("admitted"));
    }

    let start = Instant::now();
    let faults = support::sync_pass(&mut engine, &src, &home, &mut sim, &f.host, NOW);
    let value = start.elapsed().as_secs_f64() * 1_000.0;

    assert!(faults.is_empty(), "{faults:?}");
    for (path, bytes) in &records {
        assert_eq!(
            sim.files.get(path),
            Some(bytes),
            "home did not acknowledge {path}"
        );
    }
    let accepted = sim
        .files
        .keys()
        .filter(|path| path.starts_with("ops/"))
        .count();
    assert_eq!(accepted, count);
    let check = json!({"acknowledged": accepted,
        "fixture_sha256": fixture_digest(records.iter().flat_map(|(p, b)| [p.as_bytes(), b.as_slice()]))});
    Measurement { value, check }
}

#[cfg(bench07_law)]
mod law {
    use super::*;
    use colophon_core::v05::{history::law as authority, write::calls};
    use colophon_law::{
        evidence,
        model::{Level as LawLevel, Statement, What},
    };
    use std::collections::BTreeMap;

    pub fn trial() -> Value {
        measure(
            11,
            &[
                (
                    "law_judge_everyday_us",
                    1,
                    |seed| judge(false, seed),
                    |seed| judge(false, seed),
                ),
                (
                    "law_judge_amend_us",
                    13,
                    |seed| judge(true, seed),
                    |seed| judge(true, seed),
                ),
            ],
        )
    }

    fn judge(amend: bool, seed: u8) -> Measurement {
        let mut f = support::create_v(&[NS], seed);
        let home_id = support::appoint_home(&mut f);
        let objects = f.account.objects();
        let verdict = verify_history(objects, &Persisted::default(), NOW);
        let state = verdict.state.unwrap();
        let mut replacement = state.law_in_force().clone();
        replacement
            .levels
            .insert("review".into(), LawLevel::Sensitive);
        let (change, statement) = if amend {
            (
                authority::Change::Amend(&replacement),
                authority::statement(&state, &replacement),
            )
        } else {
            (
                authority::Change::Act,
                Statement {
                    domain: evidence::DOMAIN.into(),
                    target: state.account().as_str().into(),
                    what: What::Act("read".into()),
                    seen: vec![(state.account().as_str().into(), state.law_revision())],
                },
            )
        };
        let proof = f.host.ids[&f.d].sign(&evidence::statement_bytes(&statement));
        let proofs = BTreeMap::from([(f.d.clone(), support::b64(&proof))]);
        let body =
            authority::signed_body(&state, change, &statement, &[], &proofs, &f.d, NOW).unwrap();
        let entry = sign(&f, &body);
        let initial_home = home::HomeState::new(
            home_id.clone(),
            objects,
            vec![home::ServingInterval {
                from_ms: 0,
                through_ms: None,
            }],
            NOW,
        )
        .unwrap();
        let date = format_date(NOW);

        let start = Instant::now();
        let admission = home::admit(&initial_home, &entry, &date);
        let value = start.elapsed().as_secs_f64() * 1_000_000.0;

        admission.result.unwrap();
        let mut committed = admission.state;
        assert_eq!(admission.receipts.len(), usize::from(!amend));
        for receipt in &admission.receipts {
            let draft = calls::prepare_receipt(receipt).unwrap();
            let signed = f.host.ids[&home_id].sign(draft.step().body()).to_vec();
            let sig = SignatureResult {
                signature: signed,
                assertion: None,
            };
            let (_, state) = calls::finish_receipt(&committed, &draft, &sig, &date).unwrap();
            committed = state;
        }
        let (_, verdict) = committed.verified_history(NOW).unwrap();
        let mut check = history_evidence(&verdict, objects.entries.len() + 1, &entry);
        let after = verdict.state.as_ref().unwrap();
        assert_eq!(
            after.law_revision(),
            state.law_revision() + u64::from(amend)
        );
        if amend {
            assert_eq!(
                after.law_in_force().levels.get("review"),
                Some(&LawLevel::Sensitive)
            );
        }
        // The signed statement is kept intact while the envelope signature is corrupted.
        // Run this check outside the sample against the untouched home from this iteration.
        let bad = envelope(
            &body,
            Some(&Signature {
                signer: f.d.clone(),
                signature: vec![0; 64],
                assertion: None,
            }),
            &[],
            &[],
        )
        .unwrap();
        assert!(home::admit(&initial_home, &bad, &date).result.is_err());
        check["verdict"] = json!("accepted");
        check["invalid_signature"] = json!("refused");
        check["law_revision"] = json!(after.law_revision());
        check["law_digest"] = json!(evidence::law_digest(after.law_in_force()));
        check["fixture_sha256"] = json!(fixture_digest(
            objects
                .entries
                .iter()
                .map(Vec::as_slice)
                .chain(std::iter::once(entry.as_slice()))
        ));
        Measurement { value, check }
    }
}

struct Measurement {
    value: f64,
    check: Value,
}

type Run = fn(u8) -> Measurement;
type Scenario = (&'static str, u8, Run, Run);

fn measure(iterations: usize, scenarios: &[Scenario]) -> Value {
    let mut results = Vec::with_capacity(scenarios.len());
    // Different signed inputs at every iteration prevent a process-global memo from
    // turning a repeated input into a cache hit. Both releases use the same seed schedule.
    for (_, seed, warmup, _) in scenarios {
        let warmup = warmup(*seed);
        assert!(warmup.value.is_finite() && warmup.value > 0.0);
        results.push((warmup, Vec::new(), Vec::new()));
    }
    for i in 1..=iterations {
        for ((name, seed, _, run), (_, values, checks)) in scenarios.iter().zip(&mut results) {
            eprintln!("bench07 {name} iteration {i}/{iterations}");
            let result = run(*seed + i as u8);
            assert!(result.value.is_finite() && result.value > 0.0);
            values.push(result.value);
            checks.push(result.check);
        }
    }
    let mut metrics = serde_json::Map::new();
    for ((name, _, _, _), (warmup, values, checks)) in scenarios.iter().zip(results) {
        let mut sorted = values.clone();
        sorted.sort_by(f64::total_cmp);
        metrics.insert(
            (*name).into(),
            json!({
                "sample": sorted[iterations / 2], "iterations": values, "checks": checks,
                "warmup": {"value": warmup.value, "check": warmup.check},
            }),
        );
    }
    Value::Object(metrics)
}

fn core_trial() -> Value {
    // The warmup uses the same path at a smaller scale for the large fixtures. Each measured
    // iteration generates and signs the complete fixture before entering its timed section.
    measure(
        CORE_ITERATIONS,
        &[
            (
                "fold_1k_ms",
                1,
                |seed| fold(1_000, seed),
                |seed| fold(1_000, seed),
            ),
            (
                "fold_10k_ms",
                5,
                |seed| fold(1_000, seed),
                |seed| fold(10_000, seed),
            ),
            (
                "sync_10k_ms",
                13,
                |seed| sync(1_000, seed),
                |seed| sync(10_000, seed),
            ),
            ("home_intake_eps", 17, intake, intake),
        ],
    )
}

fn main() {
    let args: Vec<_> = env::args().collect();
    assert_eq!(args.len(), 3, "usage: bench07 core|law|fold100k OUT.json");
    let metrics = match args[1].as_str() {
        "core" => core_trial(),
        "fold100k" => {
            // One complete, unprimed replay in this process. All five trial processes
            // use the same signed fixture and their own verifier state.
            let sample = fold(100_000, 10);
            json!({"fold_100k_ms": {"sample": sample.value,
                "iterations": [sample.value], "checks": [sample.check]}})
        }
        #[cfg(bench07_law)]
        "law" => law::trial(),
        _ => panic!("unavailable metric set: {}", args[1]),
    };
    let raw = json!({"metric_set": args[1], "pid": std::process::id(), "metrics": metrics});
    fs::write(&args[2], serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
}
