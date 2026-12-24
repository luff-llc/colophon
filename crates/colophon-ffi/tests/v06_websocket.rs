//! The WebSocket client binding is made from the URL itself: the `Host` header and request target it sends are the
//! parse of the same URL the host connects to, so a host cannot connect to one server while the upgrade names another.
#![cfg(feature = "native05")]
#![allow(clippy::unwrap_used)]
use colophon_ffi::v05::api::{
    websocket_default_config, websocket_target, WebSocketClient, WebSocketEffectKind,
};

fn request(url: &str) -> String {
    let c =
        WebSocketClient::new(url.to_string(), vec![3; 32], 0, websocket_default_config()).unwrap();
    let e = c.connected(0).unwrap();
    assert_eq!(e[0].kind, WebSocketEffectKind::Write);
    String::from_utf8(e[0].bytes.clone().unwrap()).unwrap()
}

#[test]
fn the_request_names_exactly_what_the_target_connects_to() {
    for url in [
        "wss://home.test/v1/libraries/x/stream?ticket=T",
        "wss://home.test:8443/s",
        "ws://127.0.0.1:9/s?a=b",
        "wss://[::1]:9443/s",
        "wss://HOME.test/s",
    ] {
        let t = websocket_target(url.to_string()).unwrap();
        let req = request(url);
        let mut lines = req.split("\r\n");
        assert_eq!(
            lines.next().unwrap(),
            format!("GET {} HTTP/1.1", t.request_target),
            "{url}"
        );
        assert_eq!(
            lines.next().unwrap(),
            format!("Host: {}", t.host_header),
            "{url}"
        );
        let default = if t.secure { 443 } else { 80 };
        assert!(
            t.port == default || t.host_header.ends_with(&format!(":{}", t.port)),
            "{url}"
        );
    }
}

#[test]
fn a_url_the_target_refuses_makes_no_client() {
    for url in [
        "https://home.test/",
        "wss://user@home.test/",
        "wss://home.test/#f",
        "wss://home.test/\r\nX: y",
        "wss://ho st/",
    ] {
        assert!(websocket_target(url.to_string()).is_err(), "{url}");
        assert!(
            WebSocketClient::new(url.to_string(), vec![3; 32], 0, websocket_default_config())
                .is_err(),
            "{url}"
        );
    }
    assert!(WebSocketClient::new(
        "wss://home.test/".into(),
        vec![3; 31],
        0,
        websocket_default_config()
    )
    .is_err());
}
