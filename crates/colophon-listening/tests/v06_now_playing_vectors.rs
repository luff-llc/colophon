//! Every case of `conformance/0.6-sessions/now-playing-anchor.json` (§S12): the anchor and
//! presence encodings, the decode verdicts in their order (two-fault cases included) and the
//! translations, signed 64-bit extremes included.
#![allow(clippy::unwrap_used)]
use base64::{engine::general_purpose::STANDARD, Engine};
use colophon_listening::now_playing::{Anchor, ClockOffset, CodingError, Presence};
use serde_json::Value;
use std::path::PathBuf;

fn vectors() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/0.6-sessions/now-playing-anchor.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}
fn list<'a>(v: &'a Value, k: &str) -> &'a Vec<Value> {
    v[k].as_array().unwrap()
}
fn anchor_of(v: &Value) -> Anchor {
    Anchor::new(
        v["episode"].as_str().unwrap(),
        v["show"].as_str().unwrap(),
        v["positionMs"].as_u64().unwrap(),
        v["ratePermille"].as_u64().unwrap(),
        v["playing"].as_bool().unwrap(),
        v["at"].as_u64().unwrap(),
    )
    .unwrap()
}
/// A signed 64-bit input: a JSON number within ±(2^53 − 1), else its decimal string.
fn wide(v: &Value) -> i64 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        n => n.as_i64().unwrap(),
    }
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
    assert_eq!(cases.len(), 8);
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
        let p = Presence::new(p["label"].as_str().unwrap(), p["playing"].as_bool().unwrap()).unwrap();
        let text = c["text"].as_str().unwrap();
        assert_eq!(p.text(), text, "{}", c["name"]);
        assert_eq!(Presence::decode(text.as_bytes()).unwrap(), p, "{}", c["name"]);
    }
}

#[test]
fn every_decode_verdict_is_the_files() {
    let v = vectors();
    let cases = list(&v, "decode");
    assert_eq!(cases.len(), 80);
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
                Presence::new(p["label"].as_str().unwrap(), p["playing"].as_bool().unwrap())
                    .unwrap()
                    .text()
            };
            assert_eq!(got, Ok(want), "{name}");
        } else {
            assert_eq!(got, Err(code(c["error"].as_str().unwrap())), "{name}");
        }
    }
    assert_eq!(valid, 9);
    assert_eq!(two_faults, 15);
}

#[test]
fn every_translation_is_the_files() {
    let v = vectors();
    let cases = list(&v, "translate");
    assert_eq!(cases.len(), 36);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let a = anchor_of(&c["anchor"]);
        let clock = ClockOffset {
            offset_ms: wide(&c["offsetMs"]),
            error_ms: wide(&c["offsetErrorMs"]),
            sample_age_ms: wide(&c["sampleAgeMs"]),
        };
        let p = a.projected(wide(&c["nowMs"]), clock, wide(&c["maximumProjectionMs"]));
        let e = &c["expect"];
        assert_eq!(p.age_ms, e["ageMs"].as_i64().unwrap(), "{name}: ageMs");
        assert_eq!(p.elapsed_ms, e["elapsedMs"].as_u64().unwrap(), "{name}: elapsedMs");
        assert_eq!(p.capped, e["capped"].as_bool().unwrap(), "{name}: capped");
        assert_eq!(p.position_ms, e["positionMs"].as_u64().unwrap(), "{name}: positionMs");
        assert_eq!(p.error_bound_ms, e["errorBoundMs"].as_u64().unwrap(), "{name}: errorBoundMs");
    }
}

#[test]
fn restamping_and_pausing_keep_the_trajectory() {
    let a = Anchor::new("ep-1", "show-1", 60_000, 1_250, true, 10_000).unwrap();
    let r = a.restamped(14_000, ClockOffset::LOCAL, 75_000);
    assert_eq!((r.position_ms(), r.at(), r.playing(), r.rate_permille()), (65_000, 14_000, true, 1_250));
    let p = a.paused(14_000, 75_000);
    assert_eq!((p.position_ms(), p.at(), p.playing()), (65_000, 14_000, false));
    // A paused anchor does not move, whatever the clock.
    assert_eq!(p.paused(1_000_000, 75_000).position_ms(), 65_000);
}

#[test]
fn values_out_of_the_format_cannot_be_made() {
    assert_eq!(Anchor::new("", "s", 0, 1_000, false, 0), Err(CodingError::BadText));
    assert_eq!(Anchor::new("e", "\u{3000}", 0, 1_000, false, 0), Err(CodingError::BadText));
    assert_eq!(Anchor::new("e", "s", 1 << 53, 1_000, false, 0), Err(CodingError::OutOfRange));
    assert_eq!(Presence::new("a\u{7f}", false), Err(CodingError::BadText));
}
