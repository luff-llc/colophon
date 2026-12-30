//! HTTPS to the account's home (docs/agent-access.md §4). The engine builds every request; the
//! transport only sends it and reads the answer within bounds. TLS is the platform's
//! (`native-tls`). No cookies, no redirect followed (the engine reports a 3xx), one deadline
//! for the whole request.
use colophon_core::v05::engine::exchange::{retry_after_s, Method, Response};
use std::io::Read;
use std::time::{Duration, Instant};

/// The most bytes of an answer read (the engine's own bound).
pub const MAX_BODY: u64 = colophon_core::v05::engine::exchange::MAX_BODY as u64;
/// One deadline for a request, its body included.
pub const DEADLINE: Duration = Duration::from_secs(60);

/// A request to send.
#[derive(Clone)]
pub struct HttpRequest {
    /// The method.
    pub method: Method,
    /// The full URL.
    pub url: String,
    /// Headers, `Authorization` included when the request carries a call.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}
impl std::fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.method.as_str(), self.url)
    }
}

/// Sends requests to homes. A transport error is a sentence: the home was not reached.
pub trait Transport {
    /// Send `req` and return the answer, whatever its status.
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String>;

    /// Open a WebSocket at a `wss://` address a home's stream gave.
    fn socket(&mut self, _url: &str) -> Result<Socket, NoSocket> {
        Err(NoSocket::Unreachable("this transport opens no sockets".into()))
    }

    /// From now on no request goes on past `end`, for whoever waits for it no longer than that; None lifts it.
    fn until(&mut self, _end: Option<Instant>) {}

    /// The address to open a home's stream at, given the `wss://` (or `ws://`) URL the engine
    /// built: the URL itself, once it may be reached by the same rule as a request.
    fn stream_url(&self, url: &str) -> Result<String, String> {
        allowed_url(&http_form(url)?, false)
            .map_err(|_| "the home's stream address may not be reached".to_string())?;
        Ok(url.to_string())
    }
}

/// A WebSocket URL as the HTTP URL of the same place. The URL carries a ticket, so an error
/// never repeats it.
fn http_form(url: &str) -> Result<String, String> {
    match url.split_once("://") {
        Some(("wss", rest)) => Ok(format!("https://{rest}")),
        Some(("ws", rest)) => Ok(format!("http://{rest}")),
        _ => Err("the home's stream has no WebSocket address".into()),
    }
}

/// Why there is no socket.
pub enum NoSocket {
    /// The home answered the upgrade with something else.
    Refused(Response),
    /// The home was not reached.
    Unreachable(String),
}

/// The largest message read: a home's own bound is far below, and the stream refuses anything past 64 KiB.
const MAX_SOCKET_MESSAGE: usize = 128 * 1024;
/// How long connecting, and each step of the handshake, may take.
const SOCKET_DEADLINE: Duration = Duration::from_secs(10);

/// An open WebSocket to a home.
pub struct Socket(tungstenite::WebSocket<tungstenite::stream::MaybeTlsStream<std::net::TcpStream>>);

impl Socket {
    fn open(url: &str) -> Result<Self, NoSocket> {
        use tungstenite::client::IntoClientRequest;
        let lost = |e: String| NoSocket::Unreachable(e);
        let request = url.into_client_request().map_err(|_| lost("not a stream's address".into()))?;
        let host = request.uri().host().unwrap_or_default().trim_matches(['[', ']']).to_string();
        let port = request.uri().port_u16().unwrap_or(if request.uri().scheme_str() == Some("ws") { 80 } else { 443 });
        let addresses = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port)).map_err(|e| lost(e.to_string()))?;
        let mut tcp = Err(lost(format!("{host} has no address")));
        for address in addresses {
            tcp = std::net::TcpStream::connect_timeout(&address, SOCKET_DEADLINE).map_err(|e| lost(e.to_string()));
            if tcp.is_ok() {
                break;
            }
        }
        let tcp = tcp?;
        let ready = tcp.set_nodelay(true).and_then(|()| tcp.set_read_timeout(Some(SOCKET_DEADLINE)));
        ready.and_then(|()| tcp.set_write_timeout(Some(SOCKET_DEADLINE))).map_err(|e| lost(e.to_string()))?;
        let config = tungstenite::protocol::WebSocketConfig::default()
            .max_message_size(Some(MAX_SOCKET_MESSAGE))
            .max_frame_size(Some(MAX_SOCKET_MESSAGE));
        match tungstenite::client_tls_with_config(request, tcp, Some(config), None) {
            Ok((socket, _)) => Ok(Self(socket)),
            Err(tungstenite::HandshakeError::Failure(tungstenite::Error::Http(answer))) => {
                let (parts, body) = answer.into_parts();
                let headers = parts.headers.iter().filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_string()))).collect();
                Err(NoSocket::Refused(Response { status: parts.status.as_u16(), headers, body: body.unwrap_or_default() }))
            }
            // The address holds the ticket, so no error names it.
            Err(_) => Err(lost("the stream could not be opened".into())),
        }
    }

    /// The next text, or none within `ms`; an error when the socket is closed, with the code it was closed with.
    pub fn read(&mut self, ms: u64) -> Result<Option<String>, Option<u16>> {
        use tungstenite::stream::MaybeTlsStream;
        use tungstenite::{Error, Message};
        let wait = Some(Duration::from_millis(ms.max(1)));
        let set = match self.0.get_mut() {
            MaybeTlsStream::Plain(tcp) => tcp.set_read_timeout(wait),
            MaybeTlsStream::NativeTls(tls) => tls.get_mut().set_read_timeout(wait),
            _ => Ok(()),
        };
        set.map_err(|_| None)?;
        match self.0.read() {
            Ok(Message::Text(text)) => Ok(Some(text.to_string())),
            Ok(Message::Close(frame)) => Err(frame.map(|f| f.code.into())),
            Ok(_) => Ok(None),
            Err(Error::Io(e)) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => Ok(None),
            Err(_) => Err(None),
        }
    }

    /// Sends a text; false when the socket is gone.
    pub fn send(&mut self, text: &str) -> bool {
        self.0.send(tungstenite::Message::text(text)).is_ok()
    }

    /// Closes it with this code.
    pub fn close(mut self, code: u16) {
        let _ = self.0.close(Some(tungstenite::protocol::CloseFrame { code: code.into(), reason: "".into() }));
        let _ = self.0.flush();
    }
}

/// Whether `url` may be sent to: `https`, or plain `http` to a literal loopback address when
/// `loopback_http` is set (a home on this machine during development). A URL with a user name
/// or password is refused.
pub fn allowed_url(url: &str, loopback_http: bool) -> Result<(), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("not a URL: {url}"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("not a home address: {url}"));
    }
    match scheme {
        "https" => Ok(()),
        "http" => {
            let host = if let Some(v6) = authority.strip_prefix('[') {
                v6.split(']').next().unwrap_or("")
            } else {
                authority.rsplit_once(':').map_or(authority, |(h, _)| h)
            };
            let loopback = host == "localhost"
                || host == "::1"
                || host
                    .parse::<std::net::Ipv4Addr>()
                    .is_ok_and(|a| a.is_loopback());
            if loopback && loopback_http {
                Ok(())
            } else if loopback {
                Err("plain http to this machine needs COLOPHON_ALLOW_LOOPBACK_HTTP=1".into())
            } else {
                Err(format!("a home is reached over https, not {url}"))
            }
        }
        _ => Err(format!("a home is reached over https, not {url}")),
    }
}

/// Whether `url`'s host is this machine: a loopback address, `localhost` or a name under
/// `.localhost` (RFC 6761), or a name this machine resolves only to loopback addresses (a test
/// home's name in the hosts file).
pub fn loopback_host(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, tail) = v6.split_once(']').unwrap_or((v6, ""));
        (h, tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().ok()),
            None => (authority, None),
        }
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    use std::net::ToSocketAddrs;
    match (host.as_str(), port.unwrap_or(443)).to_socket_addrs() {
        Ok(addrs) => {
            let addrs: Vec<_> = addrs.collect();
            !addrs.is_empty() && addrs.iter().all(|a| a.ip().is_loopback())
        }
        Err(_) => false,
    }
}

/// The transport over the network.
pub struct HttpTransport {
    agent: ureq::Agent,
    loopback_http: bool,
    /// For homes on this machine only: an agent that trusts a test root
    /// (`COLOPHON_LOOPBACK_ROOT_PEM`) instead of the platform's store. Never used for any other host.
    loopback_tls: Option<ureq::Agent>,
    /// When the one who asked stops waiting ([`Transport::until`]).
    end: Option<Instant>,
}

impl HttpTransport {
    /// A transport with the platform's TLS and trust store.
    pub fn new(loopback_http: bool) -> Self {
        Self {
            agent: ureq::Agent::new_with_config(Self::config_builder().build()),
            loopback_http,
            loopback_tls: None,
            end: None,
        }
    }

    /// The same with another deadline, for an answer that takes thought.
    pub(crate) fn with_deadline(loopback_http: bool, deadline: Duration) -> Self {
        Self {
            agent: ureq::Agent::new_with_config(Self::config_builder().timeout_global(Some(deadline)).build()),
            loopback_http,
            loopback_tls: None,
            end: None,
        }
    }

    /// The same, and homes on this machine (`loopback_host`) are trusted by `roots_pem` alone: a
    /// test home with its own certificate authority (the release gate, device walks). Every other
    /// host keeps the platform's store, so a test root can never vouch for a home elsewhere.
    pub fn with_loopback_roots(loopback_http: bool, roots_pem: &[u8]) -> Result<Self, String> {
        use ureq::tls::{parse_pem, PemItem, RootCerts, TlsConfig, TlsProvider};
        let mut roots = Vec::new();
        for item in parse_pem(roots_pem) {
            if let PemItem::Certificate(c) = item.map_err(|e| format!("the test root: {e}"))? {
                roots.push(c);
            }
        }
        if roots.is_empty() {
            return Err("the test root holds no certificate".into());
        }
        let config = Self::config_builder()
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::NativeTls)
                    .root_certs(RootCerts::new_with_certs(&roots))
                    .build(),
            )
            .build();
        Ok(Self {
            loopback_tls: Some(ureq::Agent::new_with_config(config)),
            ..Self::new(loopback_http)
        })
    }

    pub(crate) fn config_builder() -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
        use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(DEADLINE))
            .save_redirect_history(false)
            .user_agent(concat!("colophon/", env!("CARGO_PKG_VERSION")))
            .tls_config(
                TlsConfig::builder()
                    .provider(TlsProvider::NativeTls)
                    .root_certs(RootCerts::PlatformVerifier)
                    .build(),
            )
    }
}

/// Send only this test home's requests directly to a local relay. The signed HTTPS
/// audience stays intact. Only the destination of the outgoing copy changes.
#[cfg(feature = "test-hooks")]
pub fn local_home(origin: &'static str, port: std::num::NonZeroU16) -> Box<dyn Transport> {
    struct Local {
        inner: HttpTransport,
        origin: &'static str,
        port: std::num::NonZeroU16,
    }

    impl Transport for Local {
        fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
            let path = req
                .url
                .strip_prefix(self.origin)
                .filter(|s| s.starts_with('/'))
                .ok_or_else(|| format!("expected test home {}", self.origin))?;
            let mut local = req.clone();
            local.url = format!("http://127.0.0.1:{}{path}", self.port);
            self.inner.send(&local)
        }
        fn socket(&mut self, url: &str) -> Result<Socket, NoSocket> {
            let host = self.origin.trim_start_matches("https");
            let path = url.strip_prefix("wss").and_then(|u| u.strip_prefix(host));
            let path = path.ok_or_else(|| NoSocket::Unreachable(format!("expected test home {}", self.origin)))?;
            self.inner.socket(&format!("ws://127.0.0.1:{}{path}", self.port))
        }
        fn until(&mut self, end: Option<Instant>) {
            self.inner.until(end);
        }
        fn stream_url(&self, url: &str) -> Result<String, String> {
            let path = http_form(url)?
                .strip_prefix(self.origin)
                .filter(|s| s.starts_with('/'))
                .map(str::to_string)
                .ok_or_else(|| format!("expected test home {}", self.origin))?;
            Ok(format!("ws://127.0.0.1:{}{path}", self.port))
        }
    }

    let config = HttpTransport::config_builder().proxy(None).build();
    Box::new(Local {
        inner: HttpTransport {
            agent: ureq::Agent::new_with_config(config),
            loopback_http: true,
            loopback_tls: None,
            end: None,
        },
        origin,
        port,
    })
}

impl Transport for HttpTransport {
    fn socket(&mut self, url: &str) -> Result<Socket, NoSocket> {
        // The same rule as for a request: `wss`, or plain `ws` to this machine where that is allowed.
        let plain = url.strip_prefix("ws").map_or_else(|| url.to_string(), |rest| format!("http{rest}"));
        allowed_url(&plain, self.loopback_http).map_err(|_| NoSocket::Unreachable("not a home's address".into()))?;
        Socket::open(url)
    }

    fn until(&mut self, end: Option<Instant>) {
        self.end = end;
    }

    fn stream_url(&self, url: &str) -> Result<String, String> {
        allowed_url(&http_form(url)?, self.loopback_http)
            .map_err(|_| "the home's stream address may not be reached".to_string())?;
        Ok(url.to_string())
    }
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        allowed_url(&req.url, self.loopback_http)?;
        let mut b = ureq::http::Request::builder()
            .method(req.method.as_str())
            .uri(&req.url);
        for (k, v) in &req.headers {
            b = b.header(k.as_str(), v.as_str());
        }
        let r = b.body(req.body.clone()).map_err(|e| e.to_string())?;
        let agent = match &self.loopback_tls {
            Some(test) if loopback_host(&req.url) => test,
            _ => &self.agent,
        };
        let late = || format!("{} didn't answer in time.", host_of(&req.url));
        let r = match self.end.map(|end| end.saturating_duration_since(Instant::now()).min(DEADLINE)) {
            None => r,
            Some(left) if left.is_zero() => return Err(late()),
            Some(left) => agent.configure_request(r).timeout_global(Some(left)).build(),
        };
        let resp = agent.run(r).map_err(|e| match e {
            ureq::Error::Timeout(_) => late(),
            e => format!("{} can't be reached ({e}).", host_of(&req.url)),
        })?;
        let status = resp.status().as_u16();
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.as_str().to_string(), v.to_str().ok()?.to_string())))
            .collect();
        let mut body = Vec::new();
        resp.into_body()
            .into_reader()
            .take(MAX_BODY + 1)
            .read_to_end(&mut body)
            .map_err(|e| format!("The answer of {} broke off ({e}).", host_of(&req.url)))?;
        if body.len() as u64 > MAX_BODY {
            return Err("the home's answer exceeds its bound".into());
        }
        Ok(Response {
            status,
            headers,
            body,
        })
    }
}

/// The scheme and host of a URL, for diagnostics (a path can name an account; a query never
/// carries a credential here, but is left out all the same).
pub fn host_of(url: &str) -> String {
    match url.split_once("://") {
        Some((s, rest)) => format!("{s}://{}", rest.split(['/', '?']).next().unwrap_or("")),
        None => String::new(),
    }
}

/// A `Retry-After` in whole seconds, when the answer has one: at least 1, and an hour at most, as the engine honours it.
pub fn retry_after(r: &Response) -> Option<u64> {
    retry_after_s(r).and_then(|s| u64::try_from(s).ok())
}

/// A home that answered 429 or 503: busy, and when to try again (its `Retry-After`, or 5 s).
pub fn busy(now_ms: i64, r: &Response) -> crate::error::CliError {
    crate::error::CliError::wait("The library's home is busy.", now_ms, retry_after(r).unwrap_or(5))
}

/// The `result` of a home's error answer (`{"result":"refused:…"}`), validated as §1 names it.
pub fn home_result(r: &Response) -> Option<String> {
    if r.body.len() > 65_536 {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(&r.body).ok()?;
    let s = v.get("result")?.as_str()?;
    let name = s.strip_prefix("refused:").unwrap_or(s);
    let ok = !name.is_empty()
        && name.len() <= 48
        && name.as_bytes()[0].is_ascii_lowercase()
        && name.bytes().all(|b| b.is_ascii_alphanumeric());
    ok.then(|| s.to_string())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn only_https_except_loopback_when_asked() {
        assert!(allowed_url("https://home.example/v1/libraries/x", false).is_ok());
        assert!(allowed_url("http://home.example/x", true).is_err());
        assert!(allowed_url("http://127.0.0.1:8787/x", false).is_err());
        assert!(allowed_url("http://127.0.0.1:8787/x", true).is_ok());
        assert!(allowed_url("http://[::1]:8787/x", true).is_ok());
        assert!(allowed_url("http://localhost/x", true).is_ok());
        assert!(allowed_url("http://127.0.0.1.example/x", true).is_err());
        assert!(allowed_url("https://user:pw@home.example/", false).is_err());
        assert!(allowed_url("ftp://home.example/", false).is_err());
        assert!(allowed_url("home.example", false).is_err());
    }

    #[test]
    fn a_test_root_is_only_for_this_machine() {
        assert!(loopback_host("https://127.0.0.1:443/v1"));
        assert!(loopback_host("https://[::1]/v1"));
        assert!(loopback_host("https://localhost/v1"));
        assert!(loopback_host("https://home.gate.localhost:8443/v1"));
        assert!(!loopback_host("https://127.0.0.1.example/v1"));
        assert!(!loopback_host("https://localhost.example/v1"));
        assert!(!loopback_host("https://user@localhost/v1"));
        assert!(!loopback_host("https://10.0.0.1/v1"));
        assert!(!loopback_host("not a url"));
        assert!(HttpTransport::with_loopback_roots(false, b"nothing here").is_err());
    }

    #[test]
    fn refusals_and_waits_are_read_strictly() {
        let r = |status, headers: Vec<(&str, &str)>, body: &str| Response {
            status,
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            body: body.as_bytes().to_vec(),
        };
        assert_eq!(
            retry_after(&r(429, vec![("Retry-After", "30")], "")),
            Some(30)
        );
        assert_eq!(retry_after(&r(429, vec![("retry-after", "0")], "")), Some(1));
        assert_eq!(retry_after(&r(429, vec![("retry-after", "172800")], "")), Some(3_600));
        assert_eq!(
            retry_after(&r(429, vec![("Retry-After", "soon")], "")),
            None
        );
        assert_eq!(
            home_result(&r(403, vec![], "{\"result\":\"refused:revoked\"}")).as_deref(),
            Some("refused:revoked")
        );
        assert_eq!(
            home_result(&r(403, vec![], "{\"result\":\"refused:Bad\"}")),
            None
        );
        assert_eq!(home_result(&r(403, vec![], "nope")), None);
        assert_eq!(host_of("https://h.example/v1/x?y"), "https://h.example");
    }

    #[test]
    fn a_home_that_does_not_speak_tls_is_not_trusted() {
        // A local listener answering in plain HTTP on an https URL: the handshake fails and
        // nothing of its answer is taken. scripts/test-cli.sh also checks an untrusted certificate.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                use std::io::Write;
                let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
            }
        });
        let mut t = HttpTransport::new(false);
        let r = t.send(&HttpRequest {
            method: Method::Get,
            url: format!("https://127.0.0.1:{port}/head"),
            headers: vec![],
            body: vec![],
        });
        assert!(r.is_err(), "{:?}", r.map(|x| x.status));
        let _ = server.join();
    }
}
