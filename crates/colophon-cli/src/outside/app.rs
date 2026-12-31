//! The outside app as the keeper sees it: the sign-in it holds, and one request.
//!
//! A sign-in is a file of the keeper's own folder that only its user can read. It goes into a request here, on its way
//! out, and only to the address of the connection it belongs to; it is in no answer, record or line of the log.
use crate::dir::Dir;
use crate::error::{CliError, CliResult};
use crate::host::Env;
use crate::transport::{allowed_url, loopback_host, HttpTransport};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use colophon_outside::service::{encode, origin, Auth, OAuth, Request, Service};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Read as _;
use std::sync::Mutex;
use std::time::Duration;

/// How long an app may take to answer.
pub(super) const ANSWER: Duration = Duration::from_secs(100);
/// The most of an answer that is read.
pub(super) const MAX_ANSWER: u64 = 8 << 20;
/// A token is renewed this long before it ends.
const EARLY_MS: i64 = 60_000;
/// The most that a sign-in's file holds.
const MAX_FILE: u64 = 256 * 1024;
/// The headers of an answer that an agent is told: what to read next, and when to ask again.
const TOLD: [&str; 6] = ["link", "location", "retry-after", "etag", "x-ratelimit-remaining", "x-ratelimit-reset"];

/// What the keeper signs in with.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub(super) enum SignIn {
    /// An app that asks nobody.
    None,
    /// A key or token.
    Key { key: String },
    /// A name and a password.
    Basic { user: String, password: String },
    /// A sign-in in the browser. `ends` is when `access` ends, in milliseconds, or 0 for never.
    #[serde(rename_all = "camelCase")]
    OAuth { client: String, client_secret: Option<String>, access: String, refresh: Option<String>, ends: i64,
        /// What the app says it let this in for, when it says.
        granted: Option<String> },
}

impl SignIn {
    /// Every spelling of the sign-in that an app may say back: as it is, and as it was sent.
    fn secrets(&self) -> Vec<String> {
        let (all, sent) = match self {
            SignIn::None => (vec![], None),
            SignIn::Key { key } => (vec![key], None),
            SignIn::Basic { user, password } => (vec![password], Some(STANDARD.encode(format!("{user}:{password}")))),
            SignIn::OAuth { client_secret, access, refresh, .. } => ([Some(access), client_secret.as_ref(), refresh.as_ref()].into_iter().flatten().collect(), None),
        };
        let mut out: Vec<String> = sent.into_iter().collect();
        for s in all {
            let percent = encode(s);
            let quoted = json!(s).to_string();
            let quoted = quoted[1..quoted.len() - 1].to_owned();
            out.extend([STANDARD.encode(s), percent.replace("%20", "+"), lower(&percent), percent, quoted.replace('/', "\\/"), quoted, s.clone()]);
        }
        out.sort_by_key(|s| std::cmp::Reverse(s.len()));
        out.dedup();
        out
    }
}

/// `%2F` as `%2f`; the rest of the text as it is.
fn lower(percent: &str) -> String {
    let mut left = 0;
    percent.chars().map(|c| {
        if c == '%' {
            left = 3;
        }
        left = i32::max(left - 1, -1);
        if left >= 0 { c.to_ascii_lowercase() } else { c }
    }).collect()
}

/// One connection, as its file holds it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Connection {
    pub id: String,
    pub name: String,
    pub service: String,
    pub title: String,
    pub site: Option<String>,
    /// Since when.
    pub at: String,
    pub sign_in: SignIn,
    /// What the app signs its webhooks with.
    pub hook: Option<String>,
}

/// The file's name for a connection's sign-in, and for the document of its app.
pub(super) fn files(id: &str) -> (String, String) {
    (format!("{id}.json"), format!("{id}.service.json"))
}

impl Connection {
    pub fn load(dir: &Dir, id: &str) -> CliResult<Option<Self>> {
        let Some(raw) = dir.read(&files(id).0, MAX_FILE)? else { return Ok(None) };
        serde_json::from_slice(&raw).map(Some).map_err(|_| CliError::local(format!("the file of the connection {id} is damaged")))
    }
    pub fn store(&self, dir: &Dir) -> CliResult<()> {
        let raw = zeroize::Zeroizing::new(serde_json::to_vec(self).map_err(|e| CliError::local(e.to_string()))?);
        dir.write_atomic(&files(&self.id).0, &raw)
    }
}

/// An answer over HTTP.
pub(super) struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Why there is none.
pub(super) enum Failed {
    /// Nothing left this computer, so nothing was done.
    NotSent(String),
    /// It may have been done.
    NoAnswer(String),
}

impl Failed {
    pub fn words(&self) -> &str {
        match self {
            Failed::NotSent(w) | Failed::NoAnswer(w) => w,
        }
    }
}

/// Sends one request. It follows no redirect: the sign-in would go along.
pub(super) fn send(req: &Request, timeout: Duration, most: u64) -> Result<Answer, Failed> {
    allowed_url(&req.url, true).map_err(Failed::NotSent)?;
    let host = origin(&req.url).to_owned();
    let not = |why: String| Failed::NotSent(format!("{host} can't be reached ({why})."));
    let mut config = HttpTransport::config_builder().timeout_global(Some(timeout)).timeout_connect(Some(Duration::from_secs(20)));
    if loopback_host(&req.url) {
        config = config.proxy(None);
    }
    let agent = ureq::Agent::new_with_config(config.build());
    let mut b = ureq::http::Request::builder().method(req.method.as_str()).uri(&req.url);
    for (k, v) in &req.headers {
        b = b.header(k.as_str(), v.as_str());
    }
    let r = b.body(req.body.clone().unwrap_or_default()).map_err(|e| not(e.to_string()))?;
    let answer = agent.run(r).map_err(|e| {
        use ureq::{Error, Timeout};
        let never = match &e {
            Error::BadUri(_) | Error::Http(_) | Error::HostNotFound | Error::ConnectionFailed | Error::InvalidProxyUrl | Error::ConnectProxyFailed(_)
                | Error::Tls(_) | Error::NativeTls(_) | Error::TlsRequired | Error::Timeout(Timeout::Resolve | Timeout::Connect) => true,
            Error::Io(e) => e.kind() == std::io::ErrorKind::ConnectionRefused,
            _ => false,
        };
        if never { not(e.to_string()) } else { Failed::NoAnswer(format!("{host} didn't answer ({e}).")) }
    })?;
    let status = answer.status().as_u16();
    let headers = answer.headers().iter().filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned()))).collect();
    let mut body = Vec::new();
    answer.into_body().into_reader().take(most + 1).read_to_end(&mut body)
        .map_err(|e| Failed::NoAnswer(format!("the answer of {host} broke off ({e}).")))?;
    if body.len() as u64 > most {
        // It was done; only what it said is too long.
        body = json!({"tooLong": format!("the answer is over {} MB: ask for less", most >> 20)}).to_string().into_bytes();
    }
    Ok(Answer { status, headers, body })
}

/// Puts the sign-in into a request.
fn signed(req: &Request, auth: &Auth, sign_in: &SignIn) -> CliResult<Request> {
    let mut req = req.clone();
    let bearer = |key: &str| ("Authorization".to_owned(), format!("Bearer {key}"));
    match (auth, sign_in) {
        (Auth::None, _) => {}
        (Auth::Header { name, before }, SignIn::Key { key }) => req.headers.push((name.clone(), format!("{before}{key}"))),
        (Auth::Query { name }, SignIn::Key { key }) => {
            req.url.push(if req.url.contains('?') { '&' } else { '?' });
            req.url.push_str(&format!("{}={}", encode(name), encode(key)));
        }
        (Auth::Basic, SignIn::Basic { user, password }) => {
            req.headers.push(("Authorization".into(), format!("Basic {}", STANDARD.encode(format!("{user}:{password}")))));
        }
        (Auth::OAuth(_), SignIn::OAuth { access, .. }) => req.headers.push(bearer(access)),
        _ => return Err(CliError::refused("signIn", "this app wants another kind of sign-in now: connect it again")),
    }
    Ok(req)
}

/// Asks the app's token address, with what a grant needs, and gives the sign-in that comes back.
pub(super) fn token(at: &OAuth, client: &str, client_secret: Option<&str>, refresh: Option<&str>, grant: &[(&str, &str)], now: i64) -> CliResult<SignIn> {
    let mut form: Vec<(&str, &str)> = grant.to_vec();
    form.push(("client_id", client));
    form.extend(client_secret.map(|s| ("client_secret", s)));
    let body = form.iter().map(|(k, v)| format!("{}={}", encode(k), encode(v))).collect::<Vec<_>>().join("&");
    let req = Request { method: "POST".into(), url: at.token.clone(), body: Some(body.into_bytes()), headers: vec![
        ("Content-Type".into(), "application/x-www-form-urlencoded".into()), ("Accept".into(), "application/json".into())] };
    let answer = send(&req, Duration::from_secs(30), MAX_FILE).map_err(|e| CliError::transport(e.words()))?;
    let v: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
    let Some(access) = v["access_token"].as_str().filter(|_| (200..300).contains(&answer.status)) else {
        let why = v["error"].as_str().filter(|e| e.len() <= 100 && e.bytes().all(|b| b.is_ascii_graphic())).unwrap_or("no token");
        let why = format!("{} refused the sign-in ({}, {why})", origin(&at.token), answer.status);
        // A server that is down says nothing about the sign-in.
        return Err(if answer.status >= 500 || answer.status == 429 { CliError::transport(why) } else { CliError::refused("signIn", &why) });
    };
    let ends = v["expires_in"].as_i64().or_else(|| v["expires_in"].as_str()?.parse().ok()).map_or(0, |s| now.saturating_add(s.max(0).saturating_mul(1_000)));
    let granted = v["scope"].as_str().map(|s| s.chars().take(4_000).collect());
    // A refresh that brings no new one keeps the old.
    let refresh = v["refresh_token"].as_str().or(refresh).map(str::to_owned);
    Ok(SignIn::OAuth { client: client.into(), client_secret: client_secret.map(str::to_owned), access: access.into(), refresh, ends, granted })
}

/// The sign-in to use now. A token that ends soon, or that the app just refused (`refused`), is renewed first, by one
/// request at a time, and kept before it is used: some apps end the old one at once.
fn usable(dir: &Dir, shared: &Mutex<Connection>, auth: &Auth, refused: Option<&str>, now: i64) -> CliResult<Connection> {
    let mut c = shared.lock().map_err(|_| CliError::local("the sign-in can't be used: start the keeper again"))?;
    let (Auth::OAuth(at), SignIn::OAuth { client, client_secret, access, refresh, ends, granted: before }) = (auth, &c.sign_in) else {
        return Ok(c.clone());
    };
    let ending = *ends > 0 && *ends <= now + EARLY_MS;
    if !ending && refused != Some(access) {
        return Ok(c.clone());
    }
    let refresh = refresh.as_deref().ok_or_else(|| CliError::refused("signIn", "the sign-in has ended, and the app gave nothing to renew it with: connect it again"))?;
    let mut sign_in = token(at, client, client_secret.as_deref(), Some(refresh), &[("grant_type", "refresh_token"), ("refresh_token", refresh)], now)?;
    if let SignIn::OAuth { granted, .. } = &mut sign_in {
        *granted = granted.take().or_else(|| before.clone());
    }
    // The person may have connected it anew or taken it away meanwhile: that stands.
    if Connection::load(dir, &c.id)?.is_none_or(|file| file.at != c.at) {
        return Err(CliError::local("the connection was changed just now: try again"));
    }
    c.sign_in = sign_in;
    c.store(dir)?;
    Ok(c.clone())
}

/// What came of one request to the app.
pub(super) struct Outcome {
    /// `done`, `failed` or `unknown`, as a run's record has it.
    pub state: &'static str,
    /// For the agent.
    pub value: Value,
    /// For the record and the log: no more than the app's own short message.
    pub why: Option<String>,
    pub status: Option<u16>,
    /// What to say of the connection: that its sign-in doesn't work, or that it does.
    pub sign_in_works: Option<Result<(), String>>,
    /// How many seconds the app asks to be left alone.
    pub rest: Option<i64>,
}

impl Outcome {
    pub fn not(reason: &str, why: String) -> Self {
        Self { state: "failed", value: json!({"ok": false, "reason": reason, "detail": why}), why: Some(why), status: None, sign_in_works: None, rest: None }
    }
}

/// The shortest sign-in that is taken: a shorter one would stand in many answers by chance.
const SHORTEST: usize = 6;

/// Takes every trace of the sign-in out of an answer: some apps say back what they were sent.
fn without(secrets: &[String], body: Vec<u8>) -> Vec<u8> {
    let found = |b: &[u8], s: &str| b.windows(s.len()).any(|w| w == s.as_bytes());
    let bad: Vec<&String> = secrets.iter().filter(|s| s.len() >= SHORTEST && body.len() >= s.len() && found(&body, s)).collect();
    if bad.is_empty() {
        return body;
    }
    let mut text = String::from_utf8_lossy(&body).into_owned();
    for s in bad {
        text = text.replace(s.as_str(), "[the sign-in]");
    }
    text.into_bytes()
}

/// Fields of an answer that let whoever reads them in somewhere. Apps put them among what is only to be read: a
/// repository's own short-lived clone token, the key a webhook sends along. In small letters, without `_` and `-`. A second
/// net and no promise: what keeps secrets from an agent is that the actions that hand them out wait for the person.
const HIDDEN: [&str; 7] = ["accesstoken", "authorizationheader", "clientsecret", "privatekey", "refreshtoken", "tempclonetoken", "tempdownloadtoken"];

fn hidden(name: &str, value: &Value) -> bool {
    let holds = match value {
        Value::Null | Value::Bool(_) => false,
        Value::Number(_) => true,
        Value::String(s) => !s.is_empty(),
        Value::Array(l) => !l.is_empty(),
        Value::Object(m) => !m.is_empty(),
    };
    holds && HIDDEN.contains(&name.replace(['_', '-'], "").to_ascii_lowercase().as_str())
}

/// An answer without the sign-in, read as JSON: however the app spells a letter, it is the same here. Without what
/// `HIDDEN` names too, unless the person `allowed` this very request: an app may show a new secret only this once.
fn clean(v: Value, secrets: &[String], allowed: bool) -> Value {
    let text = |s: &str| String::from_utf8_lossy(&without(secrets, s.as_bytes().to_vec())).into_owned();
    match v {
        Value::String(s) => json!(text(&s)),
        Value::Array(l) => l.into_iter().map(|v| clean(v, secrets, allowed)).collect(),
        Value::Object(m) => m.into_iter().map(|(k, v)| {
            let hide = !allowed && hidden(&k, &v);
            (text(&k), if hide { json!("[hidden]") } else { clean(v, secrets, allowed) })
        }).collect::<serde_json::Map<_, _>>().into(),
        other => other,
    }
}

/// Makes one request with the connection's sign-in, and says what came of it. `changes` is false for one that only reads,
/// `allowed` true for one the person was asked about and said yes to.
pub(super) fn act(dir: &Dir, shared: &Mutex<Connection>, service: &Service, req: &Request, changes: bool, allowed: bool, now: i64) -> Outcome {
    let sign_in = |e: CliError| {
        let broken = e.reason() == "signIn";
        let mut o = Outcome::not(if broken { "signIn" } else { "unavailable" }, e.detail().to_owned());
        o.sign_in_works = broken.then(|| Err(e.detail().to_owned()));
        o
    };
    let mut refused: Option<String> = None;
    let (answer, c) = loop {
        let c = match usable(dir, shared, &service.auth, refused.as_deref(), now) {
            Ok(c) => c,
            Err(e) => return sign_in(e),
        };
        let whole = match signed(req, &service.auth, &c.sign_in) {
            Ok(r) => r,
            Err(e) => return sign_in(e),
        };
        // The words of the HTTP library may hold the address, and with it a key that goes in the query.
        let clean = |why: &str| String::from_utf8_lossy(&without(&c.sign_in.secrets(), why.as_bytes().to_vec())).into_owned();
        match (send(&whole, ANSWER, MAX_ANSWER), &c.sign_in) {
            // Refused before it was done, so once more with a new token.
            (Ok(a), SignIn::OAuth { access, refresh: Some(_), .. }) if a.status == 401 && refused.is_none() => refused = Some(access.clone()),
            (Ok(a), _) => break (a, c),
            (Err(Failed::NoAnswer(why)), _) if changes => {
                let detail = format!("{} It may have been done all the same: look before you do it again.", clean(&why));
                return Outcome { state: "unknown", value: json!({"ok": false, "reason": "unknown", "detail": detail}), why: Some(detail), status: None, sign_in_works: None, rest: None };
            }
            (Err(e), _) => return Outcome::not("unavailable", clean(e.words())),
        }
    };
    let status = answer.status;
    let secrets = c.sign_in.secrets();
    let body = without(&secrets, answer.body);
    let said: Value = clean(serde_json::from_slice(&body).unwrap_or(Value::Null), &secrets, allowed);
    let did = service.did(status, &said);
    let mut value = json!({"ok": did, "status": status});
    if !said.is_null() {
        value["result"] = said.clone();
    } else if let Ok(text) = std::str::from_utf8(&body) {
        if !text.is_empty() {
            value["text"] = json!(text);
        }
    } else {
        value["base64"] = json!(STANDARD.encode(&body));
    }
    let told: serde_json::Map<String, Value> = answer.headers.iter()
        .filter(|(k, _)| TOLD.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), json!(String::from_utf8_lossy(&without(&secrets, v.clone().into_bytes())))))
        .collect();
    if !told.is_empty() {
        value["headers"] = Value::Object(told);
    }
    let rest = rest(status, &answer.headers, now);
    if did {
        return Outcome { state: "done", value, why: None, status: Some(status), sign_in_works: Some(Ok(())), rest };
    }
    let message = ["message", "error", "detail"].iter().find_map(|k| said[*k].as_str().or_else(|| said[*k]["message"].as_str()));
    let why = match message {
        Some(m) => format!("{} answered {status}: {}", c.title, m.chars().take(300).collect::<String>()),
        None => format!("{} answered {status}", c.title),
    };
    value["reason"] = json!("appRefused");
    value["detail"] = json!(why);
    let maybe = changes && matches!(status, 502 | 504);
    if maybe {
        value["reason"] = json!("unknown");
        value["detail"] = json!(format!("{why}. It may have been done all the same: look before you do it again."));
    }
    let sign_in_works = (status == 401).then(|| Err(format!("{} doesn't take the sign-in any more: connect it again", c.title)));
    Outcome { state: if maybe { "unknown" } else { "failed" }, value, why: Some(why), status: Some(status), sign_in_works, rest }
}

/// The longest an app is left alone because it asked for it, in seconds.
const MOST_REST: i64 = 3_600;

/// How long the app asks to be left alone when it refuses: by `Retry-After`, or because its allowance is used up. An
/// answer that did what was asked says nothing of the next one: many apps count each kind of request apart.
fn rest(status: u16, headers: &[(String, String)], now: i64) -> Option<i64> {
    let number = |k: &str| headers.iter().find(|(n, _)| n == k).and_then(|(_, v)| v.trim().parse::<i64>().ok());
    if !matches!(status, 403 | 429 | 503) {
        return None;
    }
    let asked = number("retry-after");
    let used = number("x-ratelimit-reset").filter(|_| number("x-ratelimit-remaining") == Some(0)).map(|at| at.saturating_sub(now / 1_000));
    let some = (status == 429).then_some(30);
    asked.or(used.filter(|s| (1..=MOST_REST).contains(s))).or(some).map(|s| s.clamp(1, MOST_REST))
}

/// Opens a file with a secret in it, which nobody but this user may be able to read.
fn private(path: &str) -> CliResult<std::fs::File> {
    let file = std::fs::File::open(path).map_err(|e| CliError::local(format!("cannot read {path}: {e}")))?;
    crate::dir::check_private(&file, false, path)?;
    Ok(file)
}

/// Reads a secret from a private file or standard input, or asks for it. Never from the command line, which every
/// program on the computer can read.
pub(super) fn secret(env: &mut Env, from: Option<&str>, what: &str, flag: &str) -> CliResult<String> {
    let text = match from {
        Some("-") => crate::args::read_limited(std::io::stdin().lock(), 64 * 1024)?,
        Some(path) => crate::args::read_limited(private(path)?, 64 * 1024)?,
        None => env.answer.as_mut().and_then(|ask| ask(&format!("{what}: ")))
            .ok_or_else(|| crate::error::usage(format!("{what} is needed: {flag} <file>, or {flag} - to read it from standard input")))?,
    };
    let text = text.trim();
    if text.is_empty() || text.chars().any(char::is_control) {
        return Err(crate::error::usage(format!("{what} is one line of text")));
    }
    if text.len() < SHORTEST {
        return Err(crate::error::usage(format!("{what} is shorter than {SHORTEST} characters: it couldn't be told from other text in what the app says, to keep it from agents")));
    }
    Ok(text.to_owned())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_sign_in_comes_back_in_no_spelling() {
        let key = SignIn::Key { key: "k/ey \"1 + 2".into() };
        let name = SignIn::Basic { user: "mira".into(), password: "pass/word".into() };
        for (s, said) in [(&key, "k/ey \"1 + 2"), (&key, "k%2Fey%20%221%20%2B%202"), (&key, "k%2fey%20%221%20%2b%202"), (&key, "k%2Fey+%221+%2B+2"),
            (&key, "k/ey \\\"1 + 2"), (&key, "k\\/ey \\\"1 + 2"), (&name, "Basic bWlyYTpwYXNzL3dvcmQ="), (&name, "pass%2Fword"), (&name, "pass/word")] {
            let left = String::from_utf8(without(&s.secrets(), format!("you sent <{said}>").into_bytes())).unwrap();
            assert!(left.contains("[the sign-in]") && !left.contains(said), "{said}: {left}");
        }
    }

    #[test]
    fn a_sign_in_is_found_however_json_spells_it() {
        let key = SignIn::Key { key: "k/ey+1 &x=\u{e9}".into() };
        let said: Value = serde_json::from_str(r#"{"you": ["sent \u006b/ey+1 \u0026x=\u00e9"], "temp_clone_token": "abc", "client_secret": "", "name": "garden"}"#).unwrap();
        assert_eq!(clean(said, &key.secrets(), false), json!({"you": ["sent [the sign-in]"], "temp_clone_token": "[hidden]", "client_secret": "", "name": "garden"}));
    }

    #[test]
    fn a_secret_is_hidden_unless_the_person_asked_for_it() {
        let key = SignIn::Key { key: "k/ey+1 &x".into() };
        let said = json!({"clientSecret": "a", "Access-Token": ["b"], "in": [{"PRIVATE_KEY": {"pem": "c"}, "refresh_token": 7}], "private_key": null, "client_secret": {}, "access_token": true, "you": "k/ey+1 &x"});
        assert_eq!(clean(said.clone(), &key.secrets(), false), json!({"clientSecret": "[hidden]", "Access-Token": "[hidden]",
            "in": [{"PRIVATE_KEY": "[hidden]", "refresh_token": "[hidden]"}], "private_key": null, "client_secret": {}, "access_token": true, "you": "[the sign-in]"}));
        let mut whole = said.clone();
        whole["you"] = json!("[the sign-in]");
        assert_eq!(clean(said, &key.secrets(), true), whole);
    }

    #[test]
    fn an_app_is_left_alone_as_long_as_it_asks() {
        let of = |status, h: &[(&str, &str)]| rest(status, &h.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect::<Vec<_>>(), 1_000_000);
        assert_eq!(of(200, &[("retry-after", "9")]), None);
        assert_eq!(of(429, &[("retry-after", "9")]), Some(9));
        assert_eq!(of(503, &[("retry-after", "99999999")]), Some(MOST_REST));
        assert_eq!(of(429, &[("retry-after", "soon")]), Some(30));
        assert_eq!(of(403, &[("x-ratelimit-remaining", "0"), ("x-ratelimit-reset", "1060")]), Some(60));
        assert_eq!(of(200, &[("x-ratelimit-remaining", "0"), ("x-ratelimit-reset", "1060")]), None);
        assert_eq!(of(403, &[("x-ratelimit-remaining", "0"), ("x-ratelimit-reset", "-9223372036854775808")]), None);
        assert_eq!(of(403, &[("x-ratelimit-remaining", "1"), ("x-ratelimit-reset", "1060")]), None);
    }
}
