//! The 0.6 stream client through the UniFFI build's exports only: the stream transcripts
//! (ticket, open, frames, close, backoff, polling fallback), and that the handles are `Send +
//! Sync` and serialize concurrent calls. The session vectors are `v06_conformance.rs` (a
//! conformance build). The wasm crate runs the same stream sources.
#![allow(clippy::unwrap_used)]
pub use colophon_ffi::v05::api::*;
use std::sync::Arc;
#[path = "v06_support/stream.rs"]
mod stream;

#[test]
fn the_stream_client_runs_ticket_open_frames_close_backoff_and_resume() {
    stream::ticket_open_frames_close_backoff_resume();
}
#[test]
fn the_stream_backoff_is_seeded_and_capped() {
    stream::backoff_is_seeded_and_capped();
}
#[test]
fn a_refused_or_ended_stream_falls_back_to_polling() {
    stream::refusals_fall_back_to_polling();
}
#[test]
fn one_ticket_call_is_out_at_a_time() {
    stream::one_ticket_call_at_a_time();
}
#[test]
fn stream_misuse_is_a_typed_error() {
    stream::misuse_is_typed();
}

#[test]
fn the_handles_are_send_and_sync_and_serialize_concurrent_calls() {
    fn send_sync<T: Send + Sync>() {}
    send_sync::<HomeStream>();
    send_sync::<SessionEndpoint>();
    send_sync::<SessionAccountView>();
    send_sync::<NowPlayingCore>();
    send_sync::<ReadingNowCore>();
    // Eight threads race for the one outstanding ticket call: exactly one is answered, the
    // others are refused because the first already took it. Without serialization two could
    // both see it outstanding.
    for _ in 0..20 {
        let s = HomeStream::new(
            "h".into(),
            stream::BASE.into(),
            stream_default_config(),
            None,
        )
        .unwrap();
        assert_eq!(s.next(0).unwrap().kind, StreamStepKind::NeedTicketCall);
        let won: usize = (0..8)
            .map(|_| {
                let s = Arc::clone(&s);
                std::thread::spawn(move || s.ticket_request(b"c".to_vec(), 0).is_ok())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| usize::from(h.join().unwrap()))
            .sum();
        assert_eq!(won, 1);
        assert_eq!(s.unstable_mints().unwrap(), 1, "one mint counted");
    }
}

fn np_options() -> NowPlayingCoreOptions {
    NowPlayingCoreOptions {
        label: "Kitchen iPad".into(),
        handoff_policy: NowPlayingCoreHandoffPolicy::Automatic,
        position_provider: false,
        stream_live: true,
        maximum_projection_ms: None,
        republish_ms: None,
        request_timeout_ms: None,
        position_timeout_ms: None,
        ping_ms: None,
    }
}

#[test]
fn the_now_playing_machine_crosses_as_records_and_its_commands_are_endpoint_json() {
    let policy = session_default_policy().unwrap();
    let m = NowPlayingCore::new("aaaa".into(), policy.clone(), np_options(), None, vec![9; 16]).unwrap();
    let view = NowPlayingCellView { holder: None, is_holder: false, gated: false, entitled: true, can_write: true };
    let s = m.opened(view, None, None, 1_000).unwrap();
    let presence = s.effects.iter().find(|e| e.kind == NowPlayingEffectKind::Cell).unwrap();
    assert_eq!(presence.command.as_deref(), Some("presence"));
    assert_eq!(presence.bytes, br#"{"label":"Kitchen iPad","playing":false}"#.to_vec());
    assert!(presence.command_json.as_deref().unwrap().starts_with(r#"{"command":"presence""#));
    // A free cell: the request takes at once, and the command is the endpoint's own JSON.
    let s = m.request_playback(1_000).unwrap();
    let id = s.request.unwrap();
    let take = s.effects.iter().find(|e| e.command.as_deref() == Some("take")).unwrap();
    assert_eq!(take.command_json.as_deref(), Some(r#"{"command":"take","state":null}"#));
    let claim = r#"{"term":1,"rank":0,"holder":"aaaa"}"#;
    let view = NowPlayingCellView { holder: Some("aaaa".into()), is_holder: true, gated: false, entitled: true, can_write: true };
    m.cell_view(view, 1_010).unwrap();
    let ev = format!(r#"{{"event":"becameHolder","claim":{claim},"snapshot":"","via":"take"}}"#);
    let s = m.cell_event(ev, 1_010).unwrap();
    let resolved = s.effects.iter().find(|e| e.kind == NowPlayingEffectKind::Resolved).unwrap();
    assert_eq!(resolved.request, Some(id));
    assert!(resolved.json.contains(r#""kind":"play""#));
    assert!(m.is_holder().unwrap());
    // A malformed event changes nothing; an update outside the format is a typed code.
    assert!(m.cell_event(r#"{"event":"nope"}"#.into(), 1_020).is_err());
    let bad = NowPlayingCorePlayback { episode: String::new(), show: "s".into(), position_ms: 0, rate_permille: 1_000, playing: true };
    match m.update(bad, 1_020) {
        Err(AccountError::Malformed { code, .. }) => assert_eq!(code, "nowPlaying:badText"),
        other => panic!("{:?}", other.map(|s| s.effects.len())),
    }
    // The codec helpers.
    let a = br#"{"at":98765432,"episode":"ep-1","playing":true,"positionMs":1234567,"ratePermille":1250,"show":"show-1"}"#;
    assert_eq!(now_playing_decode_anchor(a.to_vec()).unwrap().position_ms, 1_234_567);
    match now_playing_decode_anchor(b"{}".to_vec()) {
        Err(AccountError::Malformed { code, .. }) => assert_eq!(code, "nowPlaying:missingField"),
        other => panic!("{:?}", other.map(|a| a.at)),
    }
    let p = now_playing_projection(a.to_vec(), 98_766_432, 0, 0, 0, 75_000).unwrap();
    assert_eq!(p.position_ms, 1_234_567 + 1_250);
    assert!(NowPlayingCore::new("aaaa".into(), policy, NowPlayingCoreOptions { label: " ".into(), ..np_options() }, None, vec![9; 16]).is_err());
}

#[test]
fn concurrent_calls_on_the_now_playing_machine_are_refused_not_interleaved() {
    let policy = session_default_policy().unwrap();
    let m = NowPlayingCore::new("aaaa".into(), policy, np_options(), None, vec![9; 16]).unwrap();
    let busy = std::sync::atomic::AtomicUsize::new(0);
    for _ in 0..200 {
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for t in 0..200u64 {
                        match m.tick(t) {
                            Ok(_) => {}
                            Err(AccountError::Reentered { code, .. }) => {
                                assert_eq!(code, "nowPlaying:busy");
                                busy.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            Err(e) => panic!("{e:?}"),
                        }
                    }
                });
            }
        });
        if busy.load(std::sync::atomic::Ordering::Relaxed) > 0 {
            return;
        }
    }
    panic!("no concurrent call was ever refused");
}

fn rn_options() -> ReadingNowCoreOptions {
    ReadingNowCoreOptions {
        label: "Kitchen iPad".into(),
        handoff_policy: NowPlayingCoreHandoffPolicy::Automatic,
        stream_live: true,
        request_timeout_ms: None,
        publish_interval_ms: None,
        write_interval_ms: None,
    }
}

#[test]
fn the_reading_now_machine_crosses_as_records_and_its_commands_are_endpoint_json() {
    let policy = session_default_policy().unwrap();
    let m = ReadingNowCore::new("aaaa".into(), policy.clone(), rn_options(), None, None, vec![9; 16]).unwrap();
    let view = NowPlayingCellView { holder: None, is_holder: false, gated: false, entitled: true, can_write: true };
    let s = m.opened(view, None, None, 1_000).unwrap();
    let presence = s.effects.iter().find(|e| e.kind == ReadingNowEffectKind::Cell).unwrap();
    assert_eq!(presence.command.as_deref(), Some("presence"));
    assert_eq!(presence.bytes, br#"{"label":"Kitchen iPad","reading":false}"#.to_vec());
    // A free cell: the request takes at once, and the command is the endpoint's own JSON.
    let s = m.request_reading(ReadingNowIntent::Continue, 1_000).unwrap();
    let id = s.request.unwrap();
    let take = s.effects.iter().find(|e| e.command.as_deref() == Some("take")).unwrap();
    assert_eq!(take.command_json.as_deref(), Some(r#"{"command":"take","state":null}"#));
    let claim = r#"{"term":1,"rank":0,"holder":"aaaa"}"#;
    let view = NowPlayingCellView { holder: Some("aaaa".into()), is_holder: true, gated: false, entitled: true, can_write: true };
    m.cell_view(view, 1_010).unwrap();
    let ev = format!(r#"{{"event":"becameHolder","claim":{claim},"snapshot":"","via":"take"}}"#);
    let s = m.cell_event(ev, 1_010).unwrap();
    let resolved = s.effects.iter().find(|e| e.kind == ReadingNowEffectKind::Resolved).unwrap();
    assert_eq!(resolved.request, Some(id));
    assert!(resolved.json.contains(r#""kind":"read""#));
    assert!(m.is_holder().unwrap());
    // Reading on, then closing the book: the stop is a `WritePosition` with the record's fields.
    let place = |page: u64, reading: bool| ReadingNowCorePlace {
        book: "book-1".into(),
        progress: page * 1_000,
        page: Some(page),
        locator: Some(format!("loc-{page}")),
        reading,
    };
    m.update(place(212, true), 2_000).unwrap();
    let s = m.update(place(212, false), 3_000).unwrap();
    let write = s.effects.iter().find(|e| e.kind == ReadingNowEffectKind::WritePosition).unwrap();
    let stopped = br#"{"book":"book-1","locator":"loc-212","page":212,"progress":212000,"reading":false}"#;
    assert_eq!(write.bytes, stopped.to_vec());
    assert_eq!(
        write.position_json.as_deref(),
        Some(r#"{"fraction":0.212,"page":212,"readingNow":{"locator":"loc-212","page":212,"progress":212000}}"#)
    );
    assert_eq!(m.local_anchor().unwrap(), Some(stopped.to_vec()));
    // The place counts as written only once the write is reported done; a failed one is asked
    // for again at the next stop.
    let asked = write.write.unwrap();
    assert!(m.position_written(asked, false, 3_001).unwrap().effects.is_empty());
    let again = m.flush(3_002).unwrap();
    let retry = again.effects.iter().find(|e| e.kind == ReadingNowEffectKind::WritePosition).unwrap();
    assert_ne!(retry.write, Some(asked));
    m.position_written(retry.write.unwrap(), true, 3_003).unwrap();
    assert!(m.flush(3_004).unwrap().effects.is_empty());
    assert!(m.writes_passive_position("book-1".into()).unwrap());
    // A malformed event changes nothing; an update outside the format is a typed code.
    assert!(m.cell_event(r#"{"event":"nope"}"#.into(), 3_010).is_err());
    match m.update(ReadingNowCorePlace { book: String::new(), ..place(1, true) }, 3_020) {
        Err(AccountError::Malformed { code, .. }) => assert_eq!(code, "readingNow:badText"),
        other => panic!("{:?}", other.map(|s| s.effects.len())),
    }
    // The codec helpers and the record conversions.
    let a = reading_now_decode_anchor(stopped.to_vec()).unwrap();
    assert_eq!((a.page, a.progress, a.locator.as_deref(), a.reading), (Some(212), 212_000, Some("loc-212"), false));
    match reading_now_decode_anchor(b"{}".to_vec()) {
        Err(AccountError::Malformed { code, .. }) => assert_eq!(code, "readingNow:missingField"),
        other => panic!("{:?}", other.map(|a| a.progress)),
    }
    assert!(reading_now_decode_presence(br#"{"label":"Kitchen iPad","reading":true}"#.to_vec()).unwrap().reading);
    assert_eq!(reading_now_position_fields(stopped.to_vec()).unwrap(), write.position_json.clone().unwrap());
    let own = r#"{"locator":"loc-212","page":212,"progress":212000}"#;
    assert_eq!(reading_now_seed_anchor("book-1".into(), 0.212, Some(212), Some(own.into()), false).unwrap(), stopped.to_vec());
    // A newer fraction beside the older extension: the locator is dropped.
    let seeded = reading_now_seed_anchor("book-1".into(), 0.5, Some(500), Some(own.into()), false).unwrap();
    assert_eq!(seeded, br#"{"book":"book-1","locator":null,"page":500,"progress":500000,"reading":false}"#.to_vec());
    // A label that breaks the text rule, and a policy the cell does not declare, are refused.
    let bad_label = ReadingNowCoreOptions { label: " ".into(), ..rn_options() };
    match ReadingNowCore::new("aaaa".into(), policy.clone(), bad_label, None, None, vec![9; 16]) {
        Err(AccountError::Malformed { code, .. }) => assert_eq!(code, "readingNow:options"),
        _ => panic!("a blank label was accepted"),
    }
    let append = policy.replace(r#""fold":"latest""#, r#""fold":"append""#);
    assert_ne!(append, policy);
    match ReadingNowCore::new("aaaa".into(), append, rn_options(), None, None, vec![9; 16]) {
        Err(AccountError::Malformed { code, .. }) => assert_eq!(code, "readingNow:policy"),
        _ => panic!("an undeclared policy was accepted"),
    }
    let quick = ReadingNowCoreOptions { write_interval_ms: Some(1_000), ..rn_options() };
    match ReadingNowCore::new("aaaa".into(), policy.clone(), quick, None, None, vec![9; 16]) {
        Err(AccountError::Malformed { code, .. }) => assert_eq!(code, "readingNow:interval"),
        _ => panic!("a write interval below the floor was accepted"),
    }
    // A kept place the record does not hold is unwritten: a device that starts as a follower of
    // that book is asked to write it.
    let kept = br#"{"book":"book-1","locator":null,"page":7,"progress":7000,"reading":false}"#.to_vec();
    let recorded = br#"{"book":"book-1","locator":null,"page":5,"progress":5000,"reading":false}"#.to_vec();
    let m = ReadingNowCore::new("aaaa".into(), policy, rn_options(), Some(kept.clone()), Some(recorded.clone()), vec![9; 16]).unwrap();
    let view = NowPlayingCellView { holder: Some("bbbb".into()), is_holder: false, gated: false, entitled: true, can_write: true };
    let s = m.opened(view, None, Some(recorded), 1_000).unwrap();
    let write = s.effects.iter().find(|e| e.kind == ReadingNowEffectKind::WritePosition).unwrap();
    assert_eq!(write.bytes, kept);
}
