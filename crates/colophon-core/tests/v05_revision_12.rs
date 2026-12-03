//! Native authority finality and keyring regression tests.
#![allow(clippy::unwrap_used)]
use colophon_core::v05::encoding::parse_date;
use colophon_core::v05::history::{verify_history, Objects, Persisted};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

fn cand() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/0.5")
}
fn files(dir: &Path) -> Vec<Vec<u8>> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .map(|r| r.map(|e| e.unwrap().path()).collect())
        .unwrap_or_default();
    v.sort();
    v.into_iter()
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .map(|p| fs::read(p).unwrap())
        .collect()
}
/// A rules vector: records, every branch, and the objects other than heads.
fn rules(name: &str) -> (Objects, i64) {
    let dir = cand().join("rules").join(name);
    let case: Value = serde_json::from_slice(&fs::read(dir.join("case.json")).unwrap()).unwrap();
    let now = parse_date(
        case["verifier"]["now"]
            .as_str()
            .unwrap_or("2026-11-20T00:00:00Z"),
    )
    .unwrap();
    let mut o = Objects {
        entries: files(&dir.join("records/authority")),
        ..Default::default()
    };
    for e in fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("branch-")
        {
            o.entries.extend(files(&p.join("authority")));
        }
    }
    for p in files(&dir.join("objects")) {
        o.pending.push(p);
    }
    (o, now)
}
fn is_final(v: &colophon_core::v05::history::Verdict, seq: u64) -> bool {
    v.state
        .as_ref()
        .unwrap()
        .activations()
        .iter()
        .find(|a| a.seq == seq)
        .is_some_and(|a| a.final_)
}

// ---- M1 -----------------------------------------------------------------------------------

/// Finality by the fixed point covers the activation against a `vetoed`, in any order the
/// objects arrive in.
#[test]
fn m1_excusal_final_is_not_displaced_by_vetoed() {
    let (objects, now) = rules("t-excusal-final-not-displaced-by-vetoed");
    let v = verify_history(&objects, &Persisted::default(), now);
    assert_eq!(v.code(), "ok");
    assert_eq!(v.branch.len(), 7);
    assert!(is_final(&v, 3), "the addition is final by excusal");
    for rot in 1..objects.entries.len() {
        let mut shuffled = objects.clone();
        shuffled.entries.rotate_left(rot);
        let w = verify_history(&shuffled, &Persisted::default(), now);
        assert_eq!(w.branch, v.branch, "rotation {rot}");
    }
}

/// The other direction: when the `vetoed` displaces the activation, the later revocation that
/// excused one of its witnesses goes with it, and both homes stay current.
#[test]
fn m1_vetoed_displaces_the_activation_and_the_later_revocation() {
    let (objects, now) = rules("t-vetoed-displaces-activation-and-later-revocation");
    let v = verify_history(&objects, &Persisted::default(), now);
    assert_eq!(v.code(), "ok");
    assert_eq!(v.branch.len(), 3);
    let s = v.state.as_ref().unwrap();
    assert!(
        s.activations().iter().all(|a| a.seq < 3),
        "no activation at or after seq 3 stands"
    );
    assert_eq!(s.current_homes().len(), 2, "H1 stays a home");
    for rot in 1..objects.entries.len() {
        let mut shuffled = objects.clone();
        shuffled.entries.rotate_left(rot);
        let w = verify_history(&shuffled, &Persisted::default(), now);
        assert_eq!(w.branch, v.branch, "rotation {rot}");
    }
}

// ---- Fix round H1: one meaning of "final" ---------------------------------------------------

/// A `vetoed` held beside an activation that is final by the cascade or by a full set changes
/// nothing, in any order.
#[test]
fn h1_a_vetoed_never_rolls_back_a_final_activation() {
    for (name, len, finals) in [
        ("t-cascade-final-not-displaced-by-vetoed", 6, vec![3, 4]),
        ("t-full-set-final-not-displaced-by-vetoed", 5, vec![3]),
    ] {
        let (objects, now) = rules(name);
        let v = verify_history(&objects, &Persisted::default(), now);
        assert_eq!(
            (v.code(), v.branch.len()),
            ("ok".to_string(), len),
            "{name}"
        );
        for sq in &finals {
            assert!(is_final(&v, *sq), "{name}: seq {sq}");
        }
        for rot in 1..objects.entries.len() {
            let mut shuffled = objects.clone();
            shuffled.entries.rotate_left(rot);
            let w = verify_history(&shuffled, &Persisted::default(), now);
            assert_eq!(w.branch, v.branch, "{name}: rotation {rot}");
        }
    }
}

// ---- Engine correction: an agreement change drops slots (§8.3) -------------------------------

#[test]
fn rekeying_the_slotted_controller_drops_its_slot_and_retires_the_vault() {
    let (objects, now) = rules("t-rekey-slotted-drops-slot");
    let v = verify_history(&objects, &Persisted::default(), now);
    assert_eq!((v.code(), v.branch.len()), ("ok".to_string(), 3));
    let s = v.state.unwrap();
    assert_eq!(
        s.keyring().slots.len(),
        0,
        "the slot naming the re-keyed key is gone"
    );
    assert!(s.vault_retiring(), "the vault is retiring");
    // The same change as an immediate entry that keeps the slot is refused.
    let (objects, now) = rules("i-rekey-slotted-as-immediate");
    let v = verify_history(&objects, &Persisted::default(), now);
    assert_eq!((v.code(), v.seq()), ("malformed".to_string(), 3));
}
