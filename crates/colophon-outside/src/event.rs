//! Whether a webhook came from the app, and what it is about.
//!
//! An app that sends webhooks signs them with a secret that it and the keeper share. A document says how; without a
//! signature there is nothing to go by, so a service whose webhooks aren't signed has no `events`.
use base64::Engine as _;
use hmac::{Hmac, Mac as _};
use serde_json::{json, Value};
use sha2::Sha256;

/// How an app signs a webhook and says what it is about.
#[derive(Debug, Clone, PartialEq)]
pub struct Events {
    /// The header with the signature.
    header: String,
    /// What stands before it, such as `sha256=`.
    before: String,
    /// The name of its part, in a header such as `t=…,v1=…`.
    part: Option<String>,
    /// `hex` or `base64`.
    hex: bool,
    /// What is signed: `{body}`, with `{time}` where the app signs that too.
    over: String,
    /// Where the time is, and how many seconds old it may be.
    time: Option<(From, i64)>,
    /// What happened.
    kind: From,
    /// The app's own name for this delivery: a webhook is sent again when no answer came.
    key: Option<From>,
    /// A field that the app wants back at once when it tries the address.
    challenge: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
enum From {
    Header(String),
    Field(String),
    Part(String),
}

/// A webhook that came from the app.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// What happened, in the app's word; `challenge` when it only tries the address.
    pub kind: String,
    /// The app's name for it, or the digest of its body: the same one twice is one event.
    pub key: String,
    /// What to answer at once, when the app only tries the address.
    pub reply: Option<String>,
    /// The body.
    pub payload: Value,
}

impl Event {
    pub(crate) fn to_json(&self) -> Value {
        json!({"type": self.kind, "key": self.key, "reply": self.reply})
    }
}

fn from(v: &Value, what: &str) -> Result<From, String> {
    let bad = || format!("\"{what}\" of \"events\" names a header, a field or a part");
    let map = v.as_object().filter(|m| m.len() == 1).ok_or_else(bad)?;
    let (k, v) = map.iter().next().ok_or_else(bad)?;
    let v = v.as_str().filter(|v| !v.is_empty()).ok_or_else(bad)?.to_owned();
    match k.as_str() {
        "header" => Ok(From::Header(v)),
        "field" => Ok(From::Field(v)),
        "part" => Ok(From::Part(v)),
        _ => Err(bad()),
    }
}

impl Events {
    pub(crate) fn read(v: &Value) -> Result<Self, String> {
        let known = ["header", "before", "part", "encoding", "over", "time", "within", "type", "key", "challenge"];
        let map = v.as_object().ok_or("\"events\" is an object")?;
        if let Some(k) = map.keys().find(|k| !known.contains(&k.as_str())) {
            return Err(format!("\"events\" has no \"{k}\""));
        }
        let text = |k: &str| v.get(k).map(|t| t.as_str().map(str::to_owned).ok_or(format!("\"{k}\" of \"events\" is text"))).transpose();
        let over = text("over")?.unwrap_or("{body}".into());
        let time = v.get("time").map(|t| from(t, "time")).transpose()?;
        if !over.contains("{body}") || over.contains("{time}") != time.is_some() {
            return Err("\"over\" of \"events\" has {body}, and {time} where there is a \"time\"".into());
        }
        let within = v.get("within").map_or(Some(300), Value::as_i64).filter(|w| (1..=86_400).contains(w)).ok_or("\"within\" of \"events\" is in seconds")?;
        Ok(Self {
            header: text("header")?.ok_or("\"events\" needs the \"header\" with the signature: one that isn't signed can't be told from a forgery")?,
            before: text("before")?.unwrap_or_default(),
            part: text("part")?,
            hex: match text("encoding")?.as_deref() {
                None | Some("hex") => true,
                Some("base64") => false,
                _ => return Err("\"encoding\" of \"events\" is hex or base64".into()),
            },
            over,
            time: time.map(|t| (t, within)),
            kind: from(&v["type"], "type")?,
            key: v.get("key").map(|k| from(k, "key")).transpose()?,
            challenge: text("challenge")?,
        })
    }
}

/// Checks a webhook against the secret and says what it is about. `now` is in seconds. An `Err` is for the keeper's own
/// log: whoever sent it learns only that it was refused.
pub fn take(events: &Events, secret: &str, headers: &[(String, String)], body: &[u8], now: i64) -> Result<Event, String> {
    let header = |n: &str| headers.iter().find(|(h, _)| h.eq_ignore_ascii_case(n)).map(|(_, v)| v.trim());
    let signed = header(&events.header).ok_or("it isn't signed")?;
    // The same name may stand there more than once, while a secret is changed for another.
    let parts = |name: &str| signed.split([',', ' ']).filter_map(|p| p.trim().split_once('=')).filter(|(k, _)| *k == name).map(|(_, v)| v.to_owned()).collect::<Vec<_>>();
    let given: Vec<String> = match &events.part {
        Some(p) => parts(p),
        None => vec![signed.to_owned()],
    };
    let read = |from: &From, payload: &Value| -> Option<String> {
        match from {
            From::Header(h) => header(h).map(str::to_owned),
            From::Part(p) => parts(p).into_iter().next(),
            From::Field(f) => match f.split('.').try_fold(payload, |v, k| v.get(k))? {
                Value::String(s) => Some(s.clone()),
                v @ (Value::Number(_) | Value::Bool(_)) => Some(v.to_string()),
                _ => None,
            },
        }
    };
    if secret.is_empty() {
        return Err("there is no secret to check it with".into());
    }
    let time = match &events.time {
        None => String::new(),
        Some((from, within)) => {
            let time = read(from, &Value::Null).ok_or("it doesn't say when it was sent")?;
            let at: i64 = time.parse().map_err(|_| "its time is none")?;
            if at.abs_diff(now) > within.unsigned_abs() {
                return Err("it was sent too long ago".into());
            }
            time
        }
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|_| "the secret can't be used")?;
    let mut rest = events.over.as_str();
    while let Some(open) = rest.find('{') {
        mac.update(&rest.as_bytes()[..open]);
        rest = &rest[open..];
        rest = if let Some(r) = rest.strip_prefix("{body}") {
            mac.update(body);
            r
        } else if let Some(r) = rest.strip_prefix("{time}") {
            mac.update(time.as_bytes());
            r
        } else {
            mac.update(b"{");
            &rest[1..]
        };
    }
    mac.update(rest.as_bytes());
    let good = given.iter().any(|g| {
        let Some(g) = g.strip_prefix(events.before.as_str()) else { return false };
        let bytes = if events.hex { from_hex(g) } else { base64::engine::general_purpose::STANDARD.decode(g).ok() };
        // In constant time.
        bytes.is_some_and(|b| mac.clone().verify_slice(&b).is_ok())
    });
    if !good {
        return Err("its signature isn't the app's".into());
    }
    let payload: Value = serde_json::from_slice(body).map_err(|_| "it isn't JSON")?;
    let reply = events.challenge.as_ref().and_then(|c| payload[c.as_str()].as_str()).map(str::to_owned);
    let kind = match &reply {
        Some(_) => "challenge".to_owned(),
        None => read(&events.kind, &payload).ok_or("it doesn't say what happened")?,
    };
    let digest = || {
        use sha2::Digest as _;
        Sha256::digest(body).iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let key = events.key.as_ref().and_then(|k| read(k, &payload)).unwrap_or_else(digest);
    Ok(Event { kind, key, reply, payload })
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}
