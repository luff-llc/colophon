use colophon_core::v06::session::{Body, Command, Frame, Input, Output, Policy, Session};

fn pong(from: &str, echo: u64, t: u64) -> Input {
    Input::Frame {
        frame: Frame {
            from: from.into(),
            to: Some("a".into()),
            retain: false,
            body: Body::Pong { t, echo, hold: 0 },
        },
        writer: true,
        key: None,
        n: None,
    }
}

#[test]
fn pong_matches_the_peer_and_echo_once() {
    let mut s = Session::new("a", true, Policy::default(), None).with_entitled(["a", "b", "c"]);
    s.handle(
        Input::App {
            command: Command::Join { state: None },
        },
        0,
    );
    let sent = s.handle(
        Input::App {
            command: Command::Ping { to: "b".into() },
        },
        10,
    );
    assert!(sent.iter().any(|o| matches!(
        o,
        Output::Send {
            frame: Frame {
                body: Body::Ping { t: 10 },
                ..
            }
        }
    )));
    s.handle(pong("c", 10, 15), 15);
    s.handle(pong("b", 11, 15), 15);
    assert!(s.offset_to("b").is_none() && s.offset_to("c").is_none());
    s.handle(pong("b", 10, 15), 20);
    let best = s.offset_to("b").expect("matching sample");
    // A different claimed remote clock at the same RTT cannot replace the consumed sample.
    s.handle(pong("b", 10, 900), 20);
    assert_eq!(s.offset_to("b"), Some(best));
}
