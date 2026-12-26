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
    let m = NowPlayingCore::new(
        "aaaa".into(),
        policy.clone(),
        np_options(),
        None,
        vec![9; 16],
    )
    .unwrap();
    let view = NowPlayingCellView {
        holder: None,
        is_holder: false,
        gated: false,
        entitled: true,
        can_write: true,
    };
    let s = m.opened(view, None, None, 1_000).unwrap();
    let presence = s
        .effects
        .iter()
        .find(|e| e.kind == NowPlayingEffectKind::Cell)
        .unwrap();
    assert_eq!(presence.command.as_deref(), Some("presence"));
    assert_eq!(
        presence.bytes,
        br#"{"label":"Kitchen iPad","playing":false}"#.to_vec()
    );
    assert!(presence
        .command_json
        .as_deref()
        .unwrap()
        .starts_with(r#"{"command":"presence""#));
    // A free cell: the request takes at once, and the command is the endpoint's own JSON.
    let s = m.request_playback(1_000).unwrap();
    let id = s.request.unwrap();
    let take = s
        .effects
        .iter()
        .find(|e| e.command.as_deref() == Some("take"))
        .unwrap();
    assert_eq!(
        take.command_json.as_deref(),
        Some(r#"{"command":"take","state":null}"#)
    );
    let claim = r#"{"term":1,"rank":0,"holder":"aaaa"}"#;
    let view = NowPlayingCellView {
        holder: Some("aaaa".into()),
        is_holder: true,
        gated: false,
        entitled: true,
        can_write: true,
    };
    m.cell_view(view, 1_010).unwrap();
    let ev = format!(r#"{{"event":"becameHolder","claim":{claim},"snapshot":"","via":"take"}}"#);
    let s = m.cell_event(ev, 1_010).unwrap();
    let resolved = s
        .effects
        .iter()
        .find(|e| e.kind == NowPlayingEffectKind::Resolved)
        .unwrap();
    assert_eq!(resolved.request, Some(id));
    assert!(resolved.json.contains(r#""kind":"play""#));
    assert!(m.is_holder().unwrap());
    // A malformed event changes nothing; an update outside the format is a typed code.
    assert!(m.cell_event(r#"{"event":"nope"}"#.into(), 1_020).is_err());
    let bad = NowPlayingCorePlayback {
        episode: String::new(),
        show: "s".into(),
        position_ms: 0,
        rate_permille: 1_000,
        playing: true,
    };
    match m.update(bad, 1_020) {
        Err(AccountError::Malformed { code, .. }) => assert_eq!(code, "nowPlaying:badText"),
        other => panic!("{:?}", other.map(|s| s.effects.len())),
    }
    // The codec helpers.
    let a = br#"{"at":98765432,"episode":"ep-1","playing":true,"positionMs":1234567,"ratePermille":1250,"show":"show-1"}"#;
    assert_eq!(
        now_playing_decode_anchor(a.to_vec()).unwrap().position_ms,
        1_234_567
    );
    match now_playing_decode_anchor(b"{}".to_vec()) {
        Err(AccountError::Malformed { code, .. }) => assert_eq!(code, "nowPlaying:missingField"),
        other => panic!("{:?}", other.map(|a| a.at)),
    }
    let p = now_playing_projection(a.to_vec(), 98_766_432, 0, 0, 0, 75_000).unwrap();
    assert_eq!(p.position_ms, 1_234_567 + 1_250);
    assert!(NowPlayingCore::new(
        "aaaa".into(),
        policy,
        NowPlayingCoreOptions {
            label: " ".into(),
            ..np_options()
        },
        None,
        vec![9; 16]
    )
    .is_err());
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
