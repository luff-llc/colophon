//! Every case of `conformance/0.6-sessions/reading-now-anchor.json`
//! (`docs/reading-now-cell.md` §4 and §5): the anchor and presence encodings, the decode verdicts
//! in their order (two-fault cases included) and the conversions between an anchor and a
//! `position` record.
#![allow(clippy::unwrap_used)]
use base64::{engine::general_purpose::STANDARD, Engine};
use colophon_core::v06::reading_now::{Anchor, CodingError, Presence, MAXIMUM_PROGRESS};
use serde_json::Value;
use std::path::PathBuf;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/0.6-sessions/reading-now-anchor.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}
fn list<'a>(v: &'a Value, k: &str) -> &'a Vec<Value> {
    v[k].as_array().unwrap()
}
fn anchor_of(v: &Value) -> Anchor {
    Anchor::new(
        v["book"].as_str().unwrap(),
        v["progress"].as_u64().unwrap(),
        v["page"].as_u64(),
        v["locator"].as_str(),
        v["reading"].as_bool().unwrap(),
    )
    .unwrap()
}
fn code(c: &str) -> CodingError {
    *CodingError::ORDER.iter().find(|e| e.code() == c).unwrap()
}

#[test]
fn the_error_order_is_the_files() {
    let v = vectors();
    let order: Vec<&str> = list(&v["rules"], "errorOrder").iter().map(|c| c.as_str().unwrap()).collect();
    let ours: Vec<&str> = CodingError::ORDER.iter().map(|e| e.code()).collect();
    assert_eq!(ours, order);
}

#[test]
fn every_encoding_is_the_canonical_text() {
    let v = vectors();
    let cases = list(&v, "encode");
    assert_eq!(cases.len(), 10);
    for c in cases {
        let a = anchor_of(&c["anchor"]);
        let text = c["text"].as_str().unwrap();
        assert_eq!(a.text(), text, "{}", c["name"]);
        assert_eq!(Anchor::decode(text.as_bytes()).unwrap(), a, "{}", c["name"]);
    }
    let cases = list(&v, "presence");
    assert_eq!(cases.len(), 2);
    for c in cases {
        let p = &c["presence"];
        let p = Presence::new(p["label"].as_str().unwrap(), p["reading"].as_bool().unwrap()).unwrap();
        let text = c["text"].as_str().unwrap();
        assert_eq!(p.text(), text, "{}", c["name"]);
        assert_eq!(Presence::decode(text.as_bytes()).unwrap(), p, "{}", c["name"]);
    }
}

#[test]
fn every_decode_verdict_is_the_files() {
    let v = vectors();
    let cases = list(&v, "decode");
    assert_eq!(cases.len(), 77);
    let mut valid = 0;
    let mut two_faults = 0;
    for c in cases {
        let name = c["name"].as_str().unwrap();
        if name.starts_with("two faults") {
            two_faults += 1;
        }
        let bytes = match c.get("base64") {
            Some(b) => STANDARD.decode(b.as_str().unwrap()).unwrap(),
            None => c["text"].as_str().unwrap().as_bytes().to_vec(),
        };
        let anchor = c["kind"] == "anchor";
        let got = if anchor {
            Anchor::decode(&bytes).map(|a| a.text())
        } else {
            Presence::decode(&bytes).map(|p| p.text())
        };
        if c["valid"].as_bool().unwrap() {
            valid += 1;
            let want = if anchor {
                anchor_of(&c["anchor"]).text()
            } else {
                let p = &c["presence"];
                Presence::new(p["label"].as_str().unwrap(), p["reading"].as_bool().unwrap())
                    .unwrap()
                    .text()
            };
            assert_eq!(got, Ok(want), "{name}");
        } else {
            assert_eq!(got, Err(code(c["error"].as_str().unwrap())), "{name}");
        }
    }
    assert_eq!(valid, 11);
    assert_eq!(two_faults, 10);
}

#[test]
fn every_record_is_the_files_and_reads_back_as_the_anchor() {
    let v = vectors();
    let cases = list(&v, "record");
    assert_eq!(cases.len(), 6);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let a = anchor_of(&c["anchor"]);
        let fields = a.position_fields();
        assert_eq!(fields, c["fields"], "{name}");
        let back = Anchor::from_record(
            a.book(),
            fields["fraction"].as_f64().unwrap(),
            fields["page"].as_u64(),
            Some(&fields["readingNow"]),
            a.reading(),
        )
        .unwrap();
        assert_eq!(back, a, "{name}");
    }
}

#[test]
fn every_seeded_anchor_is_the_files() {
    let v = vectors();
    let cases = list(&v, "seed");
    assert_eq!(cases.len(), 20);
    let mut kept = 0;
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let place = (!c["place"].is_null()).then(|| &c["place"]);
        let got = Anchor::from_record(
            c["book"].as_str().unwrap(),
            c["fraction"].as_f64().unwrap(),
            c["page"].as_u64(),
            place,
            c["reading"].as_bool().unwrap(),
        )
        .unwrap();
        assert_eq!(got, anchor_of(&c["expect"]), "{name}");
        kept += usize::from(got.locator().is_some());
    }
    assert_eq!(kept, 2);
}

#[test]
fn every_progress_survives_the_record() {
    for p in 0..=MAXIMUM_PROGRESS {
        let a = Anchor::new("b", p, None, None, false).unwrap();
        assert_eq!(Anchor::progress_of(a.fraction()), p);
    }
    for odd in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.0, -1.0] {
        assert_eq!(Anchor::progress_of(odd), 0, "{odd}");
    }
    assert_eq!(Anchor::progress_of(7.0), MAXIMUM_PROGRESS);
}

#[test]
fn values_out_of_the_format_cannot_be_made() {
    assert_eq!(Anchor::new("", 0, None, None, false), Err(CodingError::BadText));
    assert_eq!(Anchor::new("b", 0, None, Some(""), false), Err(CodingError::BadText));
    assert_eq!(Anchor::new("b", 0, None, Some("\u{3000}"), false), Err(CodingError::BadText));
    assert_eq!(Anchor::new("b", MAXIMUM_PROGRESS + 1, None, None, false), Err(CodingError::OutOfRange));
    assert_eq!(Anchor::new("b", 0, Some(1 << 53), None, false), Err(CodingError::OutOfRange));
    assert_eq!(Presence::new("a\u{7f}", false), Err(CodingError::BadText));
    // The same place, reading or not.
    let a = Anchor::new("b", 5, Some(1), Some("x"), true).unwrap();
    assert!(a.same_place(&a.with_reading(false)));
    assert!(!a.same_place(&Anchor::new("b", 6, Some(1), Some("x"), true).unwrap()));
}
