//! The WebSocket client codec: the protocol table carried over from the Kotlin client's tests
//! (`WebSocketProtocolTest`), the upgrade, the limits and deadlines, every split of the input
//! across reads, and deterministic adversarial streams.
#![allow(clippy::unwrap_used)]
use super::*;

const T0: i64 = 1_000_000;

fn target() -> WsTarget {
    WsTarget::parse("wss://home.test/v1/libraries/x/stream?ticket=T0KEN").unwrap()
}
fn client() -> WsClient {
    WsClient::new(&target(), [7u8; 32], T0, WsConfig::default())
}

/// A server frame, as valid or as broken as asked.
fn frame(
    opcode: u8,
    payload: &[u8],
    fin: bool,
    rsv: u8,
    masked: bool,
    form: Option<u8>,
    claimed: Option<u64>,
) -> Vec<u8> {
    let n = claimed.unwrap_or(payload.len() as u64);
    let form = form.unwrap_or(if n <= 125 {
        7
    } else if n <= 0xffff {
        16
    } else {
        64
    });
    let mut f = vec![(if fin { 0x80 } else { 0 }) | (rsv << 4) | opcode];
    let m = if masked { 0x80 } else { 0 };
    match form {
        7 => f.push(m | n as u8),
        16 => {
            f.push(m | 126);
            f.extend_from_slice(&(n as u16).to_be_bytes());
        }
        _ => {
            f.push(m | 127);
            f.extend_from_slice(&n.to_be_bytes());
        }
    }
    let key = [1u8, 2, 3, 4];
    if masked {
        f.extend_from_slice(&key);
        f.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i & 3]));
    } else {
        f.extend_from_slice(payload);
    }
    f
}
fn text(s: &str) -> Vec<u8> {
    frame(OP_TEXT, s.as_bytes(), true, 0, false, None, None)
}
fn part(op: u8, b: &[u8], fin: bool) -> Vec<u8> {
    frame(op, b, fin, 0, false, None, None)
}
fn close(code: Option<u16>, reason: &[u8]) -> Vec<u8> {
    let mut p = code.map(|c| c.to_be_bytes().to_vec()).unwrap_or_default();
    p.extend_from_slice(reason);
    frame(OP_CLOSE, &p, true, 0, false, None, None)
}

/// A client frame the machine wrote, unmasked.
#[derive(Debug)]
struct Out {
    opcode: u8,
    fin: bool,
    masked: bool,
    mask: [u8; 4],
    payload: Vec<u8>,
}
fn decode(bytes: &[u8]) -> Out {
    let opcode = bytes[0] & 0x0f;
    let fin = bytes[0] & 0x80 != 0;
    let masked = bytes[1] & 0x80 != 0;
    let (n, mut at) = match bytes[1] & 0x7f {
        126 => (u16::from_be_bytes([bytes[2], bytes[3]]) as usize, 4),
        127 => (
            u64::from_be_bytes(bytes[2..10].try_into().unwrap()) as usize,
            10,
        ),
        n => (n as usize, 2),
    };
    let mut mask = [0u8; 4];
    if masked {
        mask.copy_from_slice(&bytes[at..at + 4]);
        at += 4;
    }
    let payload = bytes[at..at + n]
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ mask[i & 3])
        .collect();
    Out {
        opcode,
        fin,
        masked,
        mask,
        payload,
    }
}

/// Drives a client the way a host does: every `Write` is acknowledged as written at once.
struct Host {
    c: WsClient,
    reports: Vec<String>,
    frames: Vec<Out>,
    sent: Vec<(u64, bool)>,
    closed_socket: bool,
    request: Vec<u8>,
}
impl Host {
    fn new(c: WsClient) -> Self {
        Self {
            c,
            reports: vec![],
            frames: vec![],
            sent: vec![],
            closed_socket: false,
            request: vec![],
        }
    }
    fn take(&mut self, effects: Vec<WsEffect>, now: i64) {
        let mut queue = effects;
        while !queue.is_empty() {
            let mut next = Vec::new();
            for e in queue {
                match e {
                    WsEffect::Write { id, bytes } => {
                        if self.request.is_empty() && bytes.starts_with(b"GET ") {
                            self.request = bytes;
                        } else {
                            self.frames.push(decode(&bytes));
                        }
                        next.extend(self.c.written(id, now));
                    }
                    WsEffect::Opened => self.reports.push("open".into()),
                    WsEffect::Message(t) => self.reports.push(format!("message:{t}")),
                    WsEffect::Refused(r) => self.reports.push(format!("refused:{}", r.status)),
                    WsEffect::Ended { code, .. } => self.reports.push(format!(
                        "closed:{}",
                        code.map_or("null".to_string(), |c| c.to_string())
                    )),
                    WsEffect::Sent { id, ok } => self.sent.push((id, ok)),
                    WsEffect::CloseSocket => self.closed_socket = true,
                }
            }
            queue = next;
        }
    }
    fn connect(&mut self) {
        let e = self.c.connected(T0);
        self.take(e, T0);
    }
    fn feed(&mut self, bytes: &[u8], now: i64) {
        let e = self.c.received(bytes, now);
        self.take(e, now);
    }
    fn key(&self) -> String {
        let req = String::from_utf8(self.request.clone()).unwrap();
        req.lines()
            .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
            .unwrap()
            .to_string()
    }
    fn accept_head(&self, extra: &str) -> Vec<u8> {
        let accept = base64_encode(&sha1(&[self.key().as_bytes(), GUID].concat()));
        format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n{extra}\r\n").into_bytes()
    }
    fn upgrade(&mut self) {
        self.connect();
        let head = self.accept_head("");
        self.feed(&head, T0);
        assert_eq!(self.reports, vec!["open".to_string()]);
    }
    fn close_code(&self) -> Option<i32> {
        self.frames.iter().find(|f| f.opcode == OP_CLOSE).map(|f| {
            if f.payload.len() >= 2 {
                i32::from(u16::from_be_bytes([f.payload[0], f.payload[1]]))
            } else {
                0
            }
        })
    }
}

#[test]
fn sha1_and_the_rfc_accept_value() {
    assert_eq!(base64_encode(&sha1(b"abc")), "qZk+NkcGgWq6PiVxeFDCbJzQ2J0=");
    assert_eq!(base64_encode(&sha1(b"")), "2jmj7l5rSw0yVb/vlWAYkK/YBwk=");
    let rfc = base64_encode(&sha1(
        &[b"dGhlIHNhbXBsZSBub25jZQ==".as_slice(), GUID].concat(),
    ));
    assert_eq!(rfc, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}

#[test]
fn targets() {
    let t = target();
    assert!(t.secure);
    assert_eq!(
        (t.host.as_str(), t.port, t.host_header.as_str()),
        ("home.test", 443, "home.test")
    );
    assert_eq!(t.request_target, "/v1/libraries/x/stream?ticket=T0KEN");
    let p = WsTarget::parse("ws://127.0.0.1:8080?a=b").unwrap();
    assert_eq!(
        (
            p.secure,
            p.port,
            p.host_header.as_str(),
            p.request_target.as_str()
        ),
        (false, 8080, "127.0.0.1:8080", "/?a=b")
    );
    let v6 = WsTarget::parse("wss://[::1]:9443/s").unwrap();
    assert_eq!(
        (v6.host.as_str(), v6.host_header.as_str()),
        ("::1", "[::1]:9443")
    );
    for bad in [
        "http://home.test/s?ticket=SECRET",
        "https://home.test/",
        "wss://user:pw@home.test/s?ticket=SECRET",
        "wss://home.test/s#f",
        "wss:///s",
        "wss://home.test:0/",
        "wss://home.test:65536/",
        "wss://home.test:x/",
        "wss://ho st/",
        "wss://home_test/",
        "stream?ticket=SECRET",
        "wss://[::1/",
    ] {
        let e = WsTarget::parse(bad).unwrap_err();
        assert!(!e.0.contains("SECRET"), "{bad}");
    }
}

#[test]
fn the_request_is_minimal() {
    let mut h = Host::new(client());
    h.connect();
    let req = String::from_utf8(h.request.clone()).unwrap();
    let lines: Vec<&str> = req.trim_end().split("\r\n").collect();
    assert_eq!(lines[0], "GET /v1/libraries/x/stream?ticket=T0KEN HTTP/1.1");
    let names: Vec<String> = lines[1..]
        .iter()
        .map(|l| l.split(':').next().unwrap().to_ascii_lowercase())
        .collect();
    assert_eq!(
        names,
        [
            "host",
            "upgrade",
            "connection",
            "sec-websocket-key",
            "sec-websocket-version"
        ]
    );
    use base64::Engine as _;
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(h.key())
            .unwrap()
            .len(),
        16
    );
    // Another seed, another key.
    let mut other = Host::new(WsClient::new(&target(), [8u8; 32], T0, WsConfig::default()));
    other.connect();
    assert_ne!(h.key(), other.key());
}

/// The upgrade cases: the answer after the request, and what is reported.
#[test]
fn upgrade_table() {
    let ok = |h: &Host| base64_encode(&sha1(&[h.key().as_bytes(), GUID].concat()));
    type Answer = Box<dyn Fn(&Host) -> Vec<u8>>;
    let cases: Vec<(&str, Answer, Vec<&str>)> = vec![
        (
            "a valid upgrade",
            Box::new(|h: &Host| h.accept_head("")),
            vec!["open"],
        ),
        (
            "a wrong accept",
            Box::new(|_: &Host| {
                b"HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\r\n".to_vec()
            }),
            vec!["closed:null"],
        ),
        (
            "no Upgrade",
            Box::new(move |h: &Host| {
                format!(
                    "HTTP/1.1 101 OK\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                    ok(h)
                )
                .into_bytes()
            }),
            vec!["closed:null"],
        ),
        (
            "Connection without upgrade",
            Box::new(move |h: &Host| {
                format!("HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: keep-alive\r\nSec-WebSocket-Accept: {}\r\n\r\n", ok(h)).into_bytes()
            }),
            vec!["closed:null"],
        ),
        (
            "an extension",
            Box::new(|h: &Host| h.accept_head("Sec-WebSocket-Extensions: permessage-deflate\r\n")),
            vec!["closed:null"],
        ),
        (
            "a subprotocol",
            Box::new(|h: &Host| h.accept_head("Sec-WebSocket-Protocol: chat\r\n")),
            vec!["closed:null"],
        ),
        (
            "two accepts",
            Box::new(move |h: &Host| {
                h.accept_head(&format!("Sec-WebSocket-Accept: {}\r\n", ok(h)))
            }),
            vec!["closed:null"],
        ),
        (
            "HTTP/1.0",
            Box::new(move |h: &Host| {
                format!("HTTP/1.0 101 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n", ok(h)).into_bytes()
            }),
            vec!["closed:null"],
        ),
        (
            "other cases and a list",
            Box::new(move |h: &Host| {
                format!("HTTP/1.1 101 OK\r\nupgrade: WebSocket\r\nconnection: keep-alive, Upgrade\r\nsec-websocket-accept: {}\r\n\r\n", ok(h)).into_bytes()
            }),
            vec!["open"],
        ),
        (
            "an empty reason phrase",
            Box::new(move |h: &Host| {
                format!("HTTP/1.1 101 \r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n", ok(h)).into_bytes()
            }),
            vec!["open"],
        ),
        (
            "no space after the status",
            Box::new(move |h: &Host| {
                format!("HTTP/1.1 101\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n", ok(h)).into_bytes()
            }),
            vec!["closed:null"],
        ),
        (
            "403 with a body",
            Box::new(|_: &Host| {
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 28\r\n\r\n{\"result\":\"refused:revoked\"}".to_vec()
            }),
            vec!["refused:403"],
        ),
        (
            "429 Retry-After",
            Box::new(|_: &Host| {
                b"HTTP/1.1 429 Too Many\r\nRetry-After: 7\r\nContent-Length: 2\r\n\r\n{}".to_vec()
            }),
            vec!["refused:429"],
        ),
        (
            "a body over the cap",
            Box::new(|_: &Host| b"HTTP/1.1 503 Busy\r\nContent-Length: 9000\r\n\r\n".to_vec()),
            vec!["refused:503"],
        ),
        (
            "a length and a coding",
            Box::new(|_: &Host| {
                b"HTTP/1.1 401 No\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\nabc"
                    .to_vec()
            }),
            vec!["refused:401"],
        ),
        (
            "a malformed status line",
            Box::new(|_: &Host| b"HTTP/1.1 1O1 Switching\r\n\r\n".to_vec()),
            vec!["closed:null"],
        ),
        (
            "HTTP/2",
            Box::new(|_: &Host| b"HTTP/2 101\r\n\r\n".to_vec()),
            vec!["closed:null"],
        ),
        (
            "a folded header",
            Box::new(|_: &Host| {
                b"HTTP/1.1 101 OK\r\nUpgrade: websocket\r\n  more\r\n\r\n".to_vec()
            }),
            vec!["closed:null"],
        ),
        (
            "bare LF",
            Box::new(|_: &Host| b"HTTP/1.1 101 OK\nUpgrade: websocket\n\n".to_vec()),
            vec!["closed:null"],
        ),
        (
            "a bare CR",
            Box::new(|_: &Host| b"HTTP/1.1 101 OK\rUpgrade: websocket\r\n\r\n".to_vec()),
            vec!["closed:null"],
        ),
        (
            "a NUL",
            Box::new(|_: &Host| b"HTTP/1.1 101 OK\r\nX: a\0b\r\n\r\n".to_vec()),
            vec!["closed:null"],
        ),
        (
            "a name that is not a token",
            Box::new(|_: &Host| b"HTTP/1.1 101 OK\r\nX Y: a\r\n\r\n".to_vec()),
            vec!["closed:null"],
        ),
        (
            "a line with no colon",
            Box::new(|_: &Host| b"HTTP/1.1 101 OK\r\nnothing\r\n\r\n".to_vec()),
            vec!["closed:null"],
        ),
        (
            "an interim 100",
            Box::new(|_: &Host| b"HTTP/1.1 100 Continue\r\n\r\n".to_vec()),
            vec!["closed:null"],
        ),
        (
            "101 headers",
            Box::new(|_: &Host| {
                let mut s = String::from("HTTP/1.1 101 OK\r\n");
                for i in 0..101 {
                    s.push_str(&format!("X-{i}: a\r\n"));
                }
                s.push_str("\r\n");
                s.into_bytes()
            }),
            vec!["closed:null"],
        ),
        (
            "a head over 16 KiB",
            Box::new(|_: &Host| {
                let mut s = String::from("HTTP/1.1 101 OK\r\n");
                for i in 0..40 {
                    s.push_str(&format!("X-{i}: {}\r\n", "a".repeat(500)));
                }
                s.push_str("\r\n");
                s.into_bytes()
            }),
            vec!["closed:null"],
        ),
        (
            "a line over 8 KiB",
            Box::new(|_: &Host| {
                format!("HTTP/1.1 101 OK\r\nX: {}\r\n\r\n", "a".repeat(8_200)).into_bytes()
            }),
            vec!["closed:null"],
        ),
    ];
    for (name, answer, want) in cases {
        let mut h = Host::new(client());
        h.connect();
        let bytes = answer(&h);
        h.feed(&bytes, T0 + 1);
        assert_eq!(h.reports, want, "{name}");
        if want[0] != "open" {
            assert!(h.closed_socket, "{name}: the socket is dropped");
        }
    }
}

#[test]
fn refusal_bodies() {
    let refuse = |answer: &[u8], end: bool| {
        let mut h = Host::new(client());
        h.connect();
        let mut got = None;
        let mut effects = h.c.received(answer, T0);
        if end {
            effects.extend(h.c.eof(T0));
        }
        for e in effects {
            if let WsEffect::Refused(r) = e {
                got = Some(r);
            }
        }
        got.unwrap()
    };
    let r = refuse(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 28\r\nX-Probe: 1\r\n\r\n{\"result\":\"refused:revoked\"}", false);
    assert_eq!(
        (r.status, r.body.as_slice()),
        (403, b"{\"result\":\"refused:revoked\"}".as_slice())
    );
    assert!(r
        .headers
        .contains(&("X-Probe".to_string(), "1".to_string())));
    let c = refuse(b"HTTP/1.1 401 No\r\nTransfer-Encoding: chunked\r\n\r\na\r\n{\"result\":\r\n11\r\n\"refused:ticket\"}\r\n0\r\n\r\n", false);
    assert_eq!(c.body, b"{\"result\":\"refused:ticket\"}");
    let e = refuse(
        b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\nnope",
        true,
    );
    assert_eq!(e.body, b"nope");
    let cut = refuse(
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 28\r\n\r\n{\"res",
        true,
    );
    assert!(cut.body.is_empty());
    // The status and headers stand when the body does not arrive by the upgrade deadline.
    let mut h = Host::new(client());
    h.connect();
    h.feed(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 28\r\n\r\n{", T0);
    assert!(h.reports.is_empty());
    let e = h.c.tick(T0 + WsConfig::default().upgrade_ms);
    assert!(e
        .iter()
        .any(|x| matches!(x, WsEffect::Refused(r) if r.status == 403 && r.body.is_empty())));
}

/// The frame table: bytes from the server after the upgrade, the reports, and the close code the
/// client sends (0: a close frame without a code; None: no close frame).
#[test]
fn frame_table() {
    let v = vec!["open", "closed:null"];
    type Case = (String, Vec<u8>, Vec<String>, Option<i32>);
    let mut cases: Vec<Case> = vec![];
    let mut add = |name: &str, bytes: Vec<u8>, want: Vec<&str>, sends: Option<i32>| {
        cases.push((
            name.to_string(),
            bytes,
            want.into_iter().map(str::to_string).collect(),
            sends,
        ));
    };
    add(
        "a text message",
        [text("hello"), close(Some(1000), b"")].concat(),
        vec!["open", "message:hello", "closed:1000"],
        Some(1000),
    );
    add(
        "an empty message",
        [text(""), close(Some(1000), b"")].concat(),
        vec!["open", "message:", "closed:1000"],
        Some(1000),
    );
    add(
        "fragments with a ping between",
        [
            part(OP_TEXT, b"ab", false),
            part(OP_PING, b"p1", true),
            part(OP_CONT, b"cd", false),
            part(OP_CONT, b"ef", true),
            close(Some(1000), b""),
        ]
        .concat(),
        vec!["open", "message:abcdef", "closed:1000"],
        Some(1000),
    );
    add(
        "UTF-8 split across fragments",
        [
            part(OP_TEXT, &[0xE2, 0x82], false),
            part(OP_CONT, &[0xAC, b'x'], true),
            close(Some(1000), b""),
        ]
        .concat(),
        vec!["open", "message:€x", "closed:1000"],
        Some(1000),
    );
    add(
        "a continuation with no message",
        part(OP_CONT, b"x", true),
        v.clone(),
        Some(1002),
    );
    add(
        "a text frame inside a message",
        [part(OP_TEXT, b"a", false), text("b")].concat(),
        v.clone(),
        Some(1002),
    );
    for (n, rsv) in [("RSV1", 4), ("RSV2", 2), ("RSV3", 1)] {
        add(
            &format!("reserved bit {n}"),
            frame(OP_TEXT, b"x", true, rsv, false, None, None),
            v.clone(),
            Some(1002),
        );
    }
    for op in [3u8, 4, 5, 6, 7, 0xB, 0xC, 0xD, 0xE, 0xF] {
        add(
            &format!("opcode {op}"),
            frame(op, b"", true, 0, false, None, None),
            v.clone(),
            Some(1002),
        );
    }
    add(
        "a masked frame",
        frame(OP_TEXT, b"x", true, 0, true, None, None),
        v.clone(),
        Some(1002),
    );
    add(
        "a ping of 126 bytes",
        frame(OP_PING, &[0; 126], true, 0, false, None, None),
        v.clone(),
        Some(1002),
    );
    add(
        "a fragmented ping",
        frame(OP_PING, b"p", false, 0, false, None, None),
        v.clone(),
        Some(1002),
    );
    add(
        "16 bits for 5 bytes",
        frame(OP_TEXT, b"hello", true, 0, false, Some(16), None),
        v.clone(),
        Some(1002),
    );
    add(
        "64 bits for 200 bytes",
        frame(OP_TEXT, &[b'a'; 200], true, 0, false, Some(64), None),
        v.clone(),
        Some(1002),
    );
    add(
        "a length with its top bit",
        frame(OP_TEXT, b"", true, 0, false, Some(64), Some((1 << 63) + 5)),
        v.clone(),
        Some(1002),
    );
    add(
        "a claimed 2^62",
        frame(OP_TEXT, b"", true, 0, false, Some(64), Some(1 << 62)),
        v.clone(),
        Some(1009),
    );
    add(
        "exactly 20,480 bytes",
        [text(&"m".repeat(20_480)), close(Some(1000), b"")].concat(),
        vec!["open", "message:MAX", "closed:1000"],
        Some(1000),
    );
    add(
        "20,481 bytes",
        text(&"m".repeat(20_481)),
        v.clone(),
        Some(1009),
    );
    add(
        "fragments over 20,480",
        [
            part(OP_TEXT, &[b'm'; 7_000], false),
            part(OP_CONT, &[b'm'; 7_000], false),
            part(OP_CONT, &[b'm'; 7_000], true),
        ]
        .concat(),
        v.clone(),
        Some(1009),
    );
    for (n, bad) in [
        ("an overlong form", vec![0xC0, 0xAF]),
        ("a surrogate", vec![0xED, 0xA0, 0x80]),
        ("0xF5", vec![0xF5, 0x80, 0x80, 0x80]),
        ("a cut sequence", vec![b'a', 0xE2, 0x82]),
        ("past U+10FFFF", vec![0xF4, 0x90, 0x80, 0x80]),
    ] {
        add(
            &format!("text with {n}"),
            part(OP_TEXT, &bad, true),
            v.clone(),
            Some(1007),
        );
    }
    add(
        "a binary message",
        part(OP_BINARY, &[1, 2, 3], true),
        v.clone(),
        Some(1003),
    );
    for code in [4008u16, 1012, 1008, 1001, 3000, 4999] {
        add(
            &format!("close {code}"),
            close(Some(code), b"why"),
            vec!["open", &format!("closed:{code}")],
            Some(i32::from(code)),
        );
    }
    add(
        "a close with no code",
        close(None, b""),
        vec!["open", "closed:null"],
        Some(0),
    );
    add(
        "a one-byte close",
        frame(OP_CLOSE, &[3], true, 0, false, None, None),
        v.clone(),
        Some(1002),
    );
    for code in [0u16, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000, 65535] {
        add(
            &format!("close code {code}"),
            close(Some(code), b""),
            v.clone(),
            Some(1002),
        );
    }
    add(
        "a close reason not UTF-8",
        close(Some(1000), &[0xFF]),
        v.clone(),
        Some(1007),
    );
    add(
        "an unsolicited pong",
        [
            part(OP_PONG, b"u", true),
            text("after"),
            close(Some(1000), b""),
        ]
        .concat(),
        vec!["open", "message:after", "closed:1000"],
        Some(1000),
    );
    add(
        "a message after the close",
        [close(Some(1000), b""), text("late")].concat(),
        vec!["open", "closed:1000"],
        Some(1000),
    );
    let cases_len = cases.len();
    let mut failures = vec![];
    for (name, bytes, want, sends) in &cases {
        let mut h = Host::new(client());
        h.upgrade();
        h.feed(bytes, T0 + 10);
        if sends.is_some() && !h.closed_socket {
            // After our close, the server's answer is awaited at most `close_ms`.
            let e = h.c.tick(T0 + 10 + WsConfig::default().close_ms);
            h.take(e, T0 + 10 + WsConfig::default().close_ms);
        }
        let got: Vec<String> = h
            .reports
            .iter()
            .map(|r| {
                if r.len() > 20_000 {
                    "message:MAX".to_string()
                } else {
                    r.clone()
                }
            })
            .collect();
        if &got != want {
            failures.push(format!("{name}: reported {got:?}, expected {want:?}"));
        }
        if h.close_code() != *sends {
            failures.push(format!(
                "{name}: sent close {:?}, expected {sends:?}",
                h.close_code()
            ));
        }
        if h.frames.iter().any(|f| !f.masked || !f.fin) {
            failures.push(format!("{name}: an unmasked or fragmented client frame"));
        }
        if sends.is_some() && !h.closed_socket {
            failures.push(format!(
                "{name}: the socket was not dropped by the close deadline"
            ));
        }
    }
    assert!(cases_len >= 56, "{cases_len}");
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn pings_are_answered_and_at_most_one_pong_waits() {
    let mut h = Host::new(client());
    h.upgrade();
    // Pongs are not acknowledged here, so they stay outstanding.
    let mut writes = vec![];
    for i in 0..1_000u32 {
        for e in h.c.received(&part(OP_PING, &i.to_be_bytes(), true), T0 + 1) {
            if let WsEffect::Write { id, bytes } = e {
                writes.push((id, decode(&bytes)));
            }
        }
    }
    assert_eq!(writes.len(), 1, "one pong out, the rest coalesced");
    assert_eq!(writes[0].1.payload, 0u32.to_be_bytes());
    // When it is written, the latest ping is answered.
    let e = h.c.written(writes[0].0, T0 + 2);
    let next: Vec<Out> = e
        .into_iter()
        .filter_map(|x| {
            if let WsEffect::Write { bytes, .. } = x {
                Some(decode(&bytes))
            } else {
                None
            }
        })
        .collect();
    assert_eq!(next.len(), 1);
    assert_eq!(
        (next[0].opcode, next[0].payload.as_slice()),
        (OP_PONG, 999u32.to_be_bytes().as_slice())
    );
}

#[test]
fn sends_are_masked_with_fresh_keys_bounded_and_end_exactly_once() {
    let mut h = Host::new(client());
    h.upgrade();
    let mut masks = std::collections::BTreeSet::new();
    for i in 0..300 {
        let (id, e) = h.c.send_text(&format!("message {i} ✓"), T0 + 1).unwrap();
        assert_eq!(id, i + 1);
        h.take(e, T0 + 1);
    }
    for f in &h.frames {
        assert!(f.masked && f.fin && f.opcode == OP_TEXT);
        masks.insert(f.mask);
    }
    assert!(masks.len() >= 298, "{}", masks.len());
    assert_eq!(h.sent.len(), 300);
    assert!(h.sent.iter().all(|(_, ok)| *ok));
    assert_eq!(
        h.c.send_text(&"x".repeat(20_481), T0).unwrap_err(),
        WsSendError::TooLarge
    );
    assert_eq!(
        h.c.send_text(&"é".repeat(10_241), T0).unwrap_err(),
        WsSendError::TooLarge
    );
    assert!(h.c.send_text(&"y".repeat(20_480), T0).is_ok());
    // Outstanding writes are bounded; on the end each gets one outcome.
    let mut c = client();
    let _ = c.connected(T0);
    let head = {
        let mut hh = Host::new(WsClient::new(&target(), [7u8; 32], T0, WsConfig::default()));
        hh.connect();
        hh.accept_head("")
    };
    let _ = c.received(&head, T0);
    let mut ids = vec![];
    loop {
        match c.send_text("z", T0) {
            Ok((id, _)) => ids.push(id),
            Err(e) => {
                assert_eq!(e, WsSendError::QueueFull);
                break;
            }
        }
    }
    // The request write is outstanding too (never acknowledged here).
    assert_eq!(ids.len(), WsConfig::default().max_pending_writes - 1);
    let first = ids[0];
    let e = c.written(first, T0);
    assert_eq!(
        e,
        vec![WsEffect::Sent {
            id: first,
            ok: true
        }]
    );
    let end = c.write_failed(ids[1], T0);
    let outcomes: Vec<(u64, bool)> = end
        .iter()
        .filter_map(|x| {
            if let WsEffect::Sent { id, ok } = x {
                Some((*id, *ok))
            } else {
                None
            }
        })
        .collect();
    assert_eq!(outcomes.len(), ids.len() - 1);
    assert!(outcomes.iter().all(|(_, ok)| !ok));
    assert!(end.contains(&WsEffect::CloseSocket));
    // A late acknowledgement changes nothing.
    assert!(c.written(ids[2], T0).is_empty());
    assert_eq!(c.send_text("late", T0).unwrap_err(), WsSendError::NotOpen);
}

#[test]
fn the_caller_closes_with_its_code_and_hears_nothing_after() {
    for (given, sent) in [
        (1000u16, 1000u16),
        (1001, 1001),
        (1002, 1002),
        (4000, 4000),
        (1005, 1000),
        (1006, 1000),
        (999, 1000),
    ] {
        let mut h = Host::new(client());
        h.upgrade();
        let e = h.c.close(given, T0 + 1);
        h.take(e, T0 + 1);
        assert_eq!(h.close_code(), Some(i32::from(sent)), "close({given})");
        assert!(!h.closed_socket, "the server's answer is awaited");
        h.feed(&[text("ignored"), close(Some(sent), b"")].concat(), T0 + 2);
        assert!(h.closed_socket);
        assert_eq!(h.reports, vec!["open"], "nothing after close({given})");
    }
    // No answer: dropped at the close deadline.
    let mut h = Host::new(client());
    h.upgrade();
    let e = h.c.close(1000, T0);
    h.take(e, T0);
    assert_eq!(h.c.deadline(), Some(T0 + WsConfig::default().close_ms));
    let e = h.c.tick(T0 + WsConfig::default().close_ms);
    assert!(e.contains(&WsEffect::CloseSocket));
    assert_eq!(h.reports, vec!["open"]);
    // A close while connecting reports nothing.
    let mut c = client();
    let e = c.close(1000, T0);
    assert_eq!(e, vec![WsEffect::CloseSocket]);
}

#[test]
fn deadlines() {
    let cfg = WsConfig::default();
    // The upgrade.
    let mut h = Host::new(client());
    assert_eq!(h.c.deadline(), Some(T0 + cfg.upgrade_ms));
    h.connect();
    assert!(h.c.tick(T0 + cfg.upgrade_ms - 1).is_empty());
    let e = h.c.tick(T0 + cfg.upgrade_ms);
    assert!(e.iter().any(|x| matches!(
        x,
        WsEffect::Ended {
            failure: Some(WsFailure::UpgradeTimeout),
            ..
        }
    )));
    // Idle: received bytes push it back.
    let mut h = Host::new(client());
    h.upgrade();
    h.feed(&part(OP_PONG, b"", true), T0 + 50_000);
    assert_eq!(h.c.deadline(), Some(T0 + 50_000 + cfg.idle_ms));
    let e = h.c.tick(T0 + 50_000 + cfg.idle_ms);
    assert!(e.iter().any(|x| matches!(
        x,
        WsEffect::Ended {
            code: None,
            failure: Some(WsFailure::Idle)
        }
    )));
    // A write the host never completes.
    let mut h = Host::new(client());
    h.upgrade();
    let (id, _) = h.c.send_text("w", T0 + 1).unwrap();
    assert_eq!(h.c.deadline(), Some(T0 + 1 + cfg.write_ms));
    let e = h.c.tick(T0 + 1 + cfg.write_ms);
    assert!(e.contains(&WsEffect::Sent { id, ok: false }));
    assert!(e.iter().any(|x| matches!(
        x,
        WsEffect::Ended {
            failure: Some(WsFailure::WriteTimeout),
            ..
        }
    )));
    // A fragmented message dripped a byte at a time inside the idle timeout.
    let mut h = Host::new(client());
    h.upgrade();
    h.feed(&part(OP_TEXT, b"a", false), T0 + 10);
    let mut now = T0 + 10;
    while now < T0 + 10 + cfg.message_ms {
        now += 1_000;
        h.feed(&part(OP_CONT, b"b", false), now);
        let e = h.c.tick(now);
        h.take(e, now);
    }
    assert_eq!(h.reports, vec!["open", "closed:null"]);
    assert_eq!(h.close_code(), Some(1008));
}

/// Every split of a valid exchange across two reads, and byte by byte, gives the same result.
#[test]
fn every_chunk_boundary() {
    let mut base = Host::new(client());
    base.connect();
    let mut stream = base.accept_head("");
    stream.extend(
        [
            part(OP_TEXT, "é€".as_bytes(), false),
            part(OP_PING, b"pp", true),
            part(OP_CONT, &"x".repeat(300).into_bytes(), true),
            text("two"),
            close(Some(1000), b"bye"),
        ]
        .concat(),
    );
    let whole = {
        let mut h = Host::new(client());
        h.connect();
        h.feed(&stream, T0);
        (h.reports.clone(), h.close_code())
    };
    assert_eq!(
        whole.0[..3],
        [
            "open".to_string(),
            format!("message:é€{}", "x".repeat(300)),
            "message:two".to_string()
        ]
    );
    for split in 0..=stream.len() {
        let mut h = Host::new(client());
        h.connect();
        h.feed(&stream[..split], T0);
        h.feed(&stream[split..], T0);
        assert_eq!(
            (h.reports.clone(), h.close_code()),
            whole,
            "split at {split}"
        );
    }
    let mut h = Host::new(client());
    h.connect();
    for b in &stream {
        h.feed(std::slice::from_ref(b), T0);
    }
    assert_eq!((h.reports.clone(), h.close_code()), whole, "byte by byte");
    // The same for a refusal.
    let refusal =
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 28\r\n\r\n{\"result\":\"refused:revoked\"}";
    for split in 0..=refusal.len() {
        let mut h = Host::new(client());
        h.connect();
        h.feed(&refusal[..split], T0);
        h.feed(&refusal[split..], T0);
        assert_eq!(h.reports, vec!["refused:403"], "split at {split}");
    }
}

/// A small deterministic generator (xorshift), so a failure is reproducible.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Random and adversarial streams after the upgrade, fed in random chunks: each ends in reports
/// or a failure, never a panic, and the machine's buffers stay within their bounds.
#[test]
fn adversarial_streams() {
    let mut r = Rng(0x0123_4567_89ab_cdef);
    let max = WsConfig::default().max_message;
    for round in 0..20_000 {
        let mut h = Host::new(client());
        h.upgrade();
        let input = match round % 3 {
            0 => {
                let n = r.below(4096) as usize;
                r.bytes(n)
            }
            1 => {
                let mut v = vec![];
                for _ in 0..r.below(6) + 1 {
                    v.push(r.next() as u8);
                    let m = if r.below(8) == 0 { 0x80 } else { 0 };
                    match r.below(3) {
                        0 => v.push(m | r.below(126) as u8),
                        1 => {
                            v.push(m | 126);
                            v.extend_from_slice(&(r.next() as u16).to_be_bytes());
                        }
                        _ => {
                            v.push(m | 127);
                            let claimed = match r.below(4) {
                                0 => u64::MAX,
                                1 => i64::MAX as u64,
                                2 => r.next(),
                                _ => r.below(70_000),
                            };
                            v.extend_from_slice(&claimed.to_be_bytes());
                        }
                    }
                    let k = r.below(300) as usize;
                    v.extend(r.bytes(k));
                }
                v
            }
            _ => {
                let mut v = vec![];
                for _ in 0..r.below(8) + 1 {
                    let op = [OP_TEXT, OP_PING, OP_PONG, OP_CLOSE, OP_CONT][r.below(5) as usize];
                    let n = if op & 8 != 0 {
                        r.below(126)
                    } else {
                        r.below(3000)
                    } as usize;
                    let payload = if op == OP_CLOSE && n >= 2 {
                        [vec![0x03, 0xE8], vec![b'r'; n.min(123) - 2]].concat()
                    } else {
                        vec![b'a'; n]
                    };
                    v.extend(part(op, &payload, r.below(5) != 0));
                }
                for _ in 0..r.below(4) {
                    if !v.is_empty() {
                        let i = r.below(v.len() as u64) as usize;
                        v[i] ^= 1 << r.below(8);
                    }
                }
                v
            }
        };
        let mut at = 0;
        while at < input.len() {
            let n = (r.below(64) as usize + 1).min(input.len() - at);
            h.feed(&input[at..at + n], T0 + 1);
            assert!(
                h.c.rx.len() <= max + 14 + 64,
                "round {round}: {} unparsed bytes",
                h.c.rx.len()
            );
            assert!(
                h.c.message.as_ref().map_or(0, |(m, _)| m.len()) <= max,
                "round {round}"
            );
            at += n;
        }
        let e = h.c.eof(T0 + 2);
        h.take(e, T0 + 2);
        assert!(h.c.is_done(), "round {round}");
        assert_eq!(
            h.reports
                .iter()
                .filter(|r| r.starts_with("closed:"))
                .count(),
            1,
            "round {round}: one end"
        );
    }
}

/// Random and mutated upgrade answers: each opens, is refused or fails; never a panic, and the
/// head buffer stays bounded.
#[test]
fn adversarial_heads() {
    let mut r = Rng(0xfeed_beef_0bad_cafe);
    for round in 0..20_000 {
        let mut h = Host::new(client());
        h.connect();
        let mut input = match round % 3 {
            0 => {
                let n = r.below(2048) as usize;
                r.bytes(n)
            }
            1 => h.accept_head(""),
            _ => b"HTTP/1.1 403 Forbidden\r\nContent-Length: 28\r\nTransfer-Encoding: chunked\r\n\r\n{\"result\":\"refused:revoked\"}".to_vec(),
        };
        if round % 3 != 0 {
            for _ in 0..r.below(4) + 1 {
                let i = r.below(input.len() as u64) as usize;
                input[i] = r.next() as u8;
            }
        }
        let mut at = 0;
        while at < input.len() {
            let n = (r.below(128) as usize + 1).min(input.len() - at);
            h.feed(&input[at..at + n], T0);
            assert!(
                h.c.head.len() <= MAX_HEAD + 128 + WsConfig::default().max_refusal_body + 4096,
                "round {round}"
            );
            at += n;
        }
        let e = h.c.eof(T0);
        h.take(e, T0);
        assert!(
            h.c.is_done() || h.reports == ["open"],
            "round {round}: {:?}",
            h.reports
        );
        assert!(h.reports.len() <= 2);
    }
}

#[test]
fn tiny_frames_share_one_budget_per_read() {
    for opcode in [OP_TEXT, OP_PONG] {
        let mut h = Host::new(client());
        h.upgrade();
        let pair = [0x80 | opcode, 0];
        h.feed(&pair.repeat(256), T0);
        assert!(h.c.is_open());
        let effects = h.c.received(&pair.repeat(512), T0);
        assert!(effects.len() <= 258);
        h.take(effects, T0);
        assert_eq!(h.close_code(), Some(1008));
    }
}

#[test]
fn empty_fragments_are_counted_per_message_however_the_bytes_are_split() {
    // A text message opened empty, then empty continuations, then a final "x".
    let message = |empties: usize| {
        let mut b = vec![OP_TEXT, 0];
        b.extend([OP_CONT, 0].repeat(empties));
        b.extend([0x80 | OP_CONT, 1, b'x']);
        b
    };
    // 256 empty frames (the first and 255 continuations) are taken, in one read or split.
    for split in [None, Some(3), Some(300)] {
        let mut h = Host::new(client());
        h.upgrade();
        let m = message(255);
        match split {
            None => h.feed(&m, T0),
            Some(n) => {
                h.feed(&m[..n], T0);
                h.feed(&m[n..], T0);
            }
        }
        assert!(h.c.is_open(), "split {split:?}");
        assert_eq!(h.close_code(), None, "split {split:?}");
    }
    // One more ends the connection, in one read or split.
    for split in [None, Some(3), Some(300)] {
        let mut h = Host::new(client());
        h.upgrade();
        let m = message(256);
        match split {
            None => h.feed(&m, T0),
            Some(n) => {
                h.feed(&m[..n], T0);
                h.feed(&m[n..], T0);
            }
        }
        assert_eq!(h.close_code(), Some(1008), "split {split:?}");
    }
    // The count starts again with each message.
    let mut h = Host::new(client());
    h.upgrade();
    h.feed(&message(255), T0);
    h.feed(&message(255), T0);
    assert!(h.c.is_open());
}

#[test]
fn ticket_stays_out_of_url_and_upgrade_debug() {
    let url = "wss://h/?/stream?ticket=SECRET&after=a&ticket=SECOND";
    assert_eq!(
        crate::v05::engine::stream::redact_url(url),
        "wss://h/?/stream?ticket=<redacted>&after=a&ticket=<redacted>"
    );
    let target = WsTarget::parse(url).unwrap();
    assert!(!format!("{target:?}").contains("SECRET"));
    let mut c = WsClient::new(&target, [0; 32], T0, WsConfig::default());
    let effects = c.connected(T0);
    let debug = format!("{effects:?}");
    assert!(!debug.contains("83, 69, 67, 82, 69, 84") && !debug.contains("SECRET"));
}

#[test]
fn upgrade_headers_are_added_before_connecting_and_checked() {
    let mut c = client();
    c.add_header("Authorization", "Bearer s3cret").unwrap();
    c.add_header("X-Marginalia-Platform", "Android").unwrap();
    for (n, v) in [
        ("Host", "evil.test"),
        ("sec-websocket-key", "x"),
        ("Connection", "close"),
        ("Bad Name", "x"),
        ("", "x"),
        ("X-Ok", "a\r\nInjected: 1"),
        ("X-Ok", "a\nb"),
    ] {
        assert!(c.add_header(n, v).is_err(), "{n:?} {v:?} must be refused");
    }
    let effects = c.connected(T0);
    let written: Vec<u8> = effects
        .iter()
        .filter_map(|e| match e {
            WsEffect::Write { bytes, .. } => Some(bytes.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    let text = String::from_utf8(written).unwrap();
    assert!(
        text.contains("\r\nAuthorization: Bearer s3cret\r\nX-Marginalia-Platform: Android\r\n\r\n"),
        "{text}"
    );
    assert!(text.ends_with("\r\n\r\n"));
    assert_eq!(text.matches("\r\n\r\n").count(), 1);
    assert!(c.add_header("X-Late", "1").is_err());
}
