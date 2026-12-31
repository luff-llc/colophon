//! A service document: what an outside app can do, and the exact request each action makes.
//!
//! ```json
//! {"format": "outside-service.1", "service": "shelf", "title": "Shelf",
//!  "at": "https://api.shelf.example/v1", "auth": {"kind": "key", "in": "header", "name": "Authorization", "before": "Bearer "},
//!  "actions": {"notes.create": {"does": "write", "title": "Write a note", "method": "POST", "path": "/shelves/{shelf}/notes",
//!     "body": "json", "takes": {"shelf": {"in": "path", "type": "string", "needed": true},
//!                               "text": {"in": "body", "type": "string", "needed": true}}}}}
//! ```
//!
//! The document says where a request may go and what it may hold. An agent gives values for the names in `takes` and
//! nothing else, so it can't reach another address, add a header, or slip a second path into a value.
use crate::event::Events;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// What a service document says it is.
pub const FORMAT: &str = "outside-service.1";
/// The most actions in one document.
const MAX_ACTIONS: usize = 4_000;

/// What an action does to what the app holds. An action that does several things has the last of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Does {
    /// It only looks.
    Read,
    /// It makes or changes something.
    Write,
    /// It takes something away, or ends it.
    Delete,
}

impl Does {
    /// The word in a document and in a record.
    pub fn word(self) -> &'static str {
        match self {
            Does::Read => "read",
            Does::Write => "write",
            Does::Delete => "delete",
        }
    }
    /// The other way.
    pub fn read(word: &str) -> Option<Self> {
        [Does::Read, Does::Write, Does::Delete].into_iter().find(|d| d.word() == word)
    }
}

/// Where a value goes in the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// A `{name}` of the path.
    Path,
    /// The query.
    Query,
    /// A header.
    Header,
    /// A field of the body.
    Body,
    /// The whole body.
    Whole,
}

/// One value an action takes.
#[derive(Debug, Clone, PartialEq)]
pub struct Take {
    /// What the agent calls it.
    pub name: String,
    /// What the app calls it.
    pub sent_as: String,
    /// Where it goes.
    pub place: Place,
    /// `string`, `integer`, `number`, `boolean`, `list`, `object` or `any`.
    pub form: String,
    /// The action can't be done without it.
    pub needed: bool,
    /// The only values there are, where the app says so.
    pub one_of: Vec<Value>,
    /// A value in the path that is several segments, such as a file's path.
    pub slashes: bool,
    /// In words.
    pub about: String,
}

/// One action.
#[derive(Debug, Clone, PartialEq)]
pub struct Action {
    /// Its name: words with dots between.
    pub name: String,
    /// What it does to what the app holds.
    pub does: Does,
    /// In a few words.
    pub title: String,
    /// More of them.
    pub about: String,
    /// Where the app's own documentation is.
    pub docs: Option<String>,
    /// The HTTP method.
    pub method: String,
    /// The path below the service's address.
    pub path: String,
    /// `json`, `form` or none.
    pub body: Option<String>,
    /// What it takes.
    pub takes: Vec<Take>,
}

/// Where the app is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum At {
    /// One address for everybody.
    Fixed(String),
    /// An app that people run themselves: the path below the address each connection has.
    Site(String),
}

/// How the app knows who asks. The secret itself is never in a document.
#[derive(Debug, Clone, PartialEq)]
pub enum Auth {
    /// The app asks nobody.
    None,
    /// A key or token in a header.
    Header {
        /// The header.
        name: String,
        /// What stands before the key, such as `Bearer `.
        before: String,
    },
    /// A key in the query.
    Query {
        /// Its name.
        name: String,
    },
    /// A name and a password, in the `Authorization` header.
    Basic,
    /// A sign-in in the browser (OAuth 2.0 with an authorization code), sent as `Bearer`.
    OAuth(OAuth),
}

/// The addresses of a sign-in in the browser.
#[derive(Debug, Clone, PartialEq)]
pub struct OAuth {
    /// Where the person says yes.
    pub authorize: String,
    /// Where the code becomes a token.
    pub token: String,
    /// What is asked for when the person names nothing else.
    pub scopes: Vec<String>,
    /// What stands between two scopes.
    pub between: String,
    /// More for the authorize address, such as `access_type=offline`.
    pub with: Vec<(String, String)>,
}

/// A service document, read.
#[derive(Debug, Clone, PartialEq)]
pub struct Service {
    /// Its name: small letters, digits and `-`.
    pub name: String,
    /// Its name for people.
    pub title: String,
    /// Where it is.
    pub at: At,
    /// How it knows who asks.
    pub auth: Auth,
    /// Where a person gets the key, or registers for a browser sign-in.
    pub help: Option<String>,
    /// Headers every request has.
    pub headers: Vec<(String, String)>,
    /// The field that says whether the app did it, and what it says when it didn't, for an app that answers 200 even
    /// then.
    pub refused: Option<(String, Value)>,
    /// How it says that something happened.
    pub events: Option<Events>,
    /// What it can do, by name.
    pub actions: BTreeMap<String, Action>,
}

/// A request, without the sign-in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The HTTP method.
    pub method: String,
    /// The whole address.
    pub url: String,
    /// The headers, the body's type among them.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Option<Vec<u8>>,
}

impl Request {
    /// For a person to look at, and for the cases.
    pub fn to_json(&self) -> Value {
        let mut out = json!({"method": self.method, "url": self.url,
            "headers": self.headers.iter().map(|(k, v)| (k.clone(), json!(v))).collect::<Map<_, _>>()});
        if let Some(body) = &self.body {
            // JSON as what it says, since the order of its fields is nobody's to rely on.
            out["body"] = serde_json::from_slice(body).unwrap_or_else(|_| json!(String::from_utf8_lossy(body)));
        }
        out
    }
}

/// Why an input makes no request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wrong {
    /// What has to be there and isn't.
    pub missing: Vec<String>,
    /// What the action doesn't take.
    pub unknown: Vec<String>,
    /// What can't be sent as it is, and why.
    pub unfit: Vec<(String, String)>,
}

impl Wrong {
    /// For an agent, which reads it and asks again.
    pub fn to_json(&self) -> Value {
        json!({"missing": self.missing, "unknown": self.unknown,
            "unfit": self.unfit.iter().map(|(n, w)| (n.clone(), json!(w))).collect::<Map<_, _>>()})
    }
    /// In words.
    pub fn words(&self) -> String {
        let mut out = Vec::new();
        if !self.missing.is_empty() {
            out.push(format!("it needs {}", self.missing.join(", ")));
        }
        if !self.unknown.is_empty() {
            out.push(format!("it takes no {}", self.unknown.join(", ")));
        }
        out.extend(self.unfit.iter().map(|(n, w)| format!("{n} {w}")));
        out.join("; ")
    }
}

/// Headers that are never a value's or a document's to set: who asks, where the request goes, how long it is, and
/// what would make the app take it for another method than the one the action was judged by.
fn reserved(header: &str) -> bool {
    let h = header.to_ascii_lowercase();
    matches!(h.as_str(), "authorization" | "cookie" | "host" | "connection" | "content-length" | "content-type" | "expect" | "forwarded"
        | "te" | "trailer" | "transfer-encoding" | "upgrade" | "x-http-method" | "x-http-method-override" | "x-method-override")
        || h.starts_with("proxy-") || h.starts_with("x-forwarded-") || h.starts_with("x-original-") || h.starts_with("x-rewrite-")
}

fn is_header(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

fn no_control(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

/// The name of a service or of one word of an action.
fn is_word(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') && !s.starts_with('-') && !s.ends_with('-')
}

/// Whether an action may have this name.
pub fn is_action_name(s: &str) -> bool {
    s.len() <= 120 && s.split('.').all(is_word)
}

/// An `https` address with no user, query or fragment. On this machine, `http` too: a test, or an app beside the keeper.
pub fn is_address(s: &str) -> bool {
    let (secure, rest) = match (s.strip_prefix("https://"), s.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (_, Some(rest)) => (false, rest),
        _ => return false,
    };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (name, port) = match host.strip_prefix("[::1]") {
        Some(after) => ("[::1]", after.strip_prefix(':')),
        None => host.split_once(':').map_or((host, None), |(n, p)| (n, Some(p))),
    };
    let here = matches!(name, "127.0.0.1" | "localhost" | "[::1]");
    (secure || here)
        && (here || !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b)))
        && port.is_none_or(|p| p.parse::<u16>().is_ok_and(|p| p > 0))
        && path.split('/').all(|p| !matches!(p, "." | ".."))
        && s.bytes().all(|b| b.is_ascii_graphic() && !b"?#@\\%{}".contains(&b))
}

/// The scheme, host and port of an address: what a sign-in may be sent to.
pub fn origin(url: &str) -> &str {
    let after = url.find("://").map_or(0, |i| i + 3);
    let end = url[after..].find(['/', '?', '#']).map_or(url.len(), |i| after + i);
    &url[..end]
}

/// The `{names}` of a path, or none if it isn't one. A `%` could hide a `..` or a `/`.
fn names_in(path: &str) -> Option<Vec<&str>> {
    let mut out = Vec::new();
    let mut rest = path.strip_prefix('/')?;
    if rest.split('/').any(|p| matches!(p, "." | "..")) || !path.bytes().all(|b| b.is_ascii_graphic() && !b"?#%\\".contains(&b)) {
        return None;
    }
    while let Some(open) = rest.find('{') {
        let close = rest[open..].find('}')? + open;
        out.push(&rest[open + 1..close]);
        rest = &rest[close + 1..];
    }
    (!rest.contains('}')).then_some(out)
}

/// `encodeURIComponent`, without its five exceptions: only unreserved characters stand as they are.
pub fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A value as text, as a path, a query and a form have it.
fn plain(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        v => v.to_string(),
    }
}

/// One value in the path. Many servers undo `%2F` before they look at the path, so a slash or a `..` inside a value
/// could turn one action into another. Neither is sent.
fn in_path(take: &Take, v: &Value) -> Result<String, String> {
    let s = plain(v);
    if !no_control(&s) || s.contains(['\\', '%', ';', '?', '#']) {
        return Err("has a character that can't stand in an address".into());
    }
    let parts: Vec<&str> = s.split('/').collect();
    if parts.len() > 1 && !take.slashes {
        return Err("can't have a slash".into());
    }
    if parts.iter().any(|p| matches!(*p, "" | "." | "..")) {
        return Err("is empty, or has an empty part, \".\" or \"..\"".into());
    }
    Ok(parts.iter().map(|p| encode(p)).collect::<Vec<_>>().join("/"))
}

fn fits(take: &Take, v: &Value) -> Result<(), String> {
    let ok = match take.form.as_str() {
        "string" => v.is_string(),
        "integer" => v.is_i64() || v.is_u64(),
        "number" => v.is_number(),
        "boolean" => v.is_boolean(),
        "list" => v.is_array(),
        "object" => v.is_object(),
        _ => true,
    };
    if !ok {
        return Err(format!("has to be {}", match take.form.as_str() {
            "integer" => "a whole number",
            "list" => "a list",
            "object" => "an object",
            "boolean" => "true or false",
            "number" => "a number",
            _ => "text",
        }));
    }
    let all: Vec<&Value> = v.as_array().map_or_else(|| vec![v], |a| a.iter().collect());
    if !take.one_of.is_empty() && !all.iter().all(|v| take.one_of.contains(v)) {
        let list: Vec<String> = take.one_of.iter().map(plain).collect();
        return Err(format!("has to be one of {}", list.join(", ")));
    }
    if take.place != Place::Body && take.place != Place::Whole && all.iter().any(|v| v.is_object() || v.is_array() || v.is_null()) {
        return Err("has to be one plain value".into());
    }
    Ok(())
}

struct Fields<'a>(&'a Value, String);

impl<'a> Fields<'a> {
    fn of(v: &'a Value, what: impl Into<String>, known: &[&str]) -> Result<Self, String> {
        let what = what.into();
        let map = v.as_object().ok_or_else(|| format!("{what} is an object"))?;
        match map.keys().find(|k| !known.contains(&k.as_str())) {
            Some(k) => Err(format!("{what} has no \"{k}\"")),
            None => Ok(Self(v, what)),
        }
    }
    fn maybe(&self, k: &str) -> Result<Option<&'a str>, String> {
        match self.0.get(k) {
            None => Ok(None),
            Some(Value::String(s)) if s.len() <= 4_000 && !s.contains('\0') => Ok(Some(s)),
            Some(_) => Err(format!("\"{k}\" of {} is text", self.1)),
        }
    }
    fn text(&self, k: &str) -> Result<&'a str, String> {
        self.maybe(k)?.filter(|s| !s.is_empty()).ok_or_else(|| format!("{} needs \"{k}\"", self.1))
    }
    fn yes(&self, k: &str) -> Result<bool, String> {
        match self.0.get(k) {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(format!("\"{k}\" of {} is true or false", self.1)),
        }
    }
    fn pairs(&self, k: &str) -> Result<Vec<(String, String)>, String> {
        let Some(v) = self.0.get(k) else { return Ok(Vec::new()) };
        let bad = || format!("\"{k}\" of {} holds text by name", self.1);
        v.as_object().ok_or_else(bad)?.iter()
            .map(|(n, v)| Ok((n.clone(), v.as_str().filter(|v| no_control(v)).ok_or_else(bad)?.to_owned())))
            .collect()
    }
}

fn read_auth(v: &Value) -> Result<(Auth, Option<String>), String> {
    let f = Fields::of(v, "\"auth\"", &["kind", "in", "name", "before", "help", "authorize", "token", "scopes", "between", "with"])?;
    let auth = match f.text("kind")? {
        "none" => Auth::None,
        "basic" => Auth::Basic,
        "key" => {
            let name = f.text("name")?.to_owned();
            match f.text("in")? {
                "header" if is_header(&name) => {
                    let before = f.maybe("before")?.unwrap_or_default();
                    if !no_control(before) {
                        return Err("\"before\" of \"auth\" is plain text".into());
                    }
                    Auth::Header { name, before: before.to_owned() }
                }
                "query" if no_control(&name) => Auth::Query { name },
                _ => return Err("a key goes in a \"header\" or the \"query\"".into()),
            }
        }
        "oauth2" => {
            let address = |k: &str| f.text(k).and_then(|a| is_address(a).then(|| a.to_owned()).ok_or(format!("\"{k}\" of \"auth\" is an https address")));
            let scopes = match v.get("scopes") {
                None => Vec::new(),
                Some(s) => s.as_array().and_then(|a| a.iter().map(|s| s.as_str().map(str::to_owned)).collect())
                    .ok_or("\"scopes\" of \"auth\" is a list of names")?,
            };
            let with = f.pairs("with")?;
            if let Some((own, _)) = with.iter().find(|(k, _)| ["response_type", "client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "scope"].contains(&k.to_ascii_lowercase().as_str())) {
                return Err(format!("\"with\" of \"auth\" names {own}, which the one who signs in sets itself"));
            }
            Auth::OAuth(OAuth { authorize: address("authorize")?, token: address("token")?, scopes,
                between: f.maybe("between")?.unwrap_or(" ").to_owned(), with })
        }
        _ => return Err("\"kind\" of \"auth\" is none, key, basic or oauth2".into()),
    };
    Ok((auth, f.maybe("help")?.map(str::to_owned)))
}

fn read_take(action: &str, name: &str, v: &Value) -> Result<Take, String> {
    let what = format!("\"{name}\" of {action}");
    let f = Fields::of(v, what.clone(), &["in", "as", "type", "needed", "oneOf", "slashes", "about"])?;
    let place = match f.text("in")? {
        "path" => Place::Path,
        "query" => Place::Query,
        "header" => Place::Header,
        "body" => Place::Body,
        "whole" => Place::Whole,
        _ => return Err(format!("{what} goes in path, query, header, body or whole")),
    };
    let form = f.maybe("type")?.unwrap_or("any");
    if !matches!(form, "string" | "integer" | "number" | "boolean" | "list" | "object" | "any") {
        return Err(format!("{what} has a type that is none"));
    }
    let sent_as = f.maybe("as")?.unwrap_or(name);
    let one_of = match v.get("oneOf") {
        None => Vec::new(),
        Some(l) => l.as_array().cloned().ok_or(format!("\"oneOf\" of {what} is a list"))?,
    };
    if place == Place::Header && (!is_header(sent_as) || reserved(sent_as)) {
        return Err(format!("{what} would set the header {sent_as}, which isn't an agent's to set"));
    }
    if place == Place::Query && sent_as == "_method" {
        return Err(format!("{what} would change the method"));
    }
    if name.is_empty() || name.len() > 200 || !no_control(name) || !no_control(sent_as) {
        return Err(format!("{what} is no name"));
    }
    Ok(Take { name: name.to_owned(), sent_as: sent_as.to_owned(), place, form: form.to_owned(), needed: f.yes("needed")? || place == Place::Path,
        one_of, slashes: f.yes("slashes")?, about: f.maybe("about")?.unwrap_or_default().to_owned() })
}

fn read_action(name: &str, v: &Value, auth: &Auth) -> Result<Action, String> {
    if !is_action_name(name) {
        return Err(format!("\"{name}\" is no name for an action: small letters, digits and -, with dots between"));
    }
    let f = Fields::of(v, name, &["does", "title", "about", "docs", "method", "path", "body", "takes"])?;
    let does = Does::read(f.text("does")?).ok_or(format!("\"does\" of {name} is read, write or delete"))?;
    let method = f.text("method")?;
    if !matches!(method, "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE") {
        return Err(format!("{name} has a method that is none"));
    }
    if does == Does::Read && matches!(method, "PUT" | "PATCH" | "DELETE") {
        return Err(format!("{name} says that it only reads, and is sent as {method}"));
    }
    let path = f.text("path")?;
    let mut wanted = names_in(path).ok_or(format!("{name} has a path that is none"))?;
    let body = f.maybe("body")?;
    if body.is_some_and(|b| !matches!(b, "json" | "form") || matches!(method, "GET" | "HEAD")) {
        return Err(format!("\"body\" of {name} is json or form, and a GET has none"));
    }
    let mut takes = Vec::new();
    for (n, t) in v.get("takes").map_or(Ok(None), |t| t.as_object().map(Some).ok_or(format!("\"takes\" of {name} is an object")))?.into_iter().flatten() {
        let t = read_take(name, n, t)?;
        if matches!(t.place, Place::Body | Place::Whole) && body.is_none() {
            return Err(format!("{name} takes \"{n}\" in a body it doesn't have"));
        }
        if t.place == Place::Query && matches!(auth, Auth::Query { name } if *name == t.sent_as) {
            return Err(format!("{name} takes \"{n}\", which is where the key goes"));
        }
        if matches!(auth, Auth::Header { name, .. } if t.place == Place::Header && name.eq_ignore_ascii_case(&t.sent_as)) {
            return Err(format!("{name} takes \"{n}\", which is where the key goes"));
        }
        if t.place == Place::Path {
            let at = wanted.iter().position(|w| *w == t.sent_as).ok_or(format!("the path of {name} has no {{{}}}", t.sent_as))?;
            wanted.remove(at);
        }
        takes.push(t);
    }
    if let Some(left) = wanted.first() {
        return Err(format!("the path of {name} has {{{left}}}, which it doesn't take"));
    }
    if takes.iter().any(|t| t.place == Place::Whole) && takes.iter().any(|t| t.place == Place::Body) {
        return Err(format!("{name} has a whole body and fields of one"));
    }
    takes.sort_by(|a, b| b.needed.cmp(&a.needed).then_with(|| a.name.cmp(&b.name)));
    Ok(Action { name: name.to_owned(), does, title: f.text("title")?.to_owned(), about: f.maybe("about")?.unwrap_or_default().to_owned(),
        docs: f.maybe("docs")?.map(str::to_owned), method: method.to_owned(), path: path.to_owned(), body: body.map(str::to_owned), takes })
}

impl Service {
    /// Reads a document, or says what is wrong with it.
    pub fn read(v: &Value) -> Result<Self, String> {
        let f = Fields::of(v, "a service", &["format", "service", "title", "about", "source", "at", "auth", "headers", "refused", "events", "actions"])?;
        if f.text("format")? != FORMAT {
            return Err(format!("this version reads {FORMAT}"));
        }
        let name = f.text("service")?;
        if !is_word(name) || name.len() > 64 {
            return Err("\"service\" is small letters, digits and -".into());
        }
        let at = match &v["at"] {
            Value::String(a) if is_address(a) => At::Fixed(a.trim_end_matches('/').to_owned()),
            o @ Value::Object(_) => {
                let path = Fields::of(o, "\"at\"", &["site"])?.maybe("site")?.unwrap_or_default();
                if !path.is_empty() && names_in(path).is_none_or(|n| !n.is_empty()) {
                    return Err("\"site\" of \"at\" is a path".into());
                }
                At::Site(path.trim_end_matches('/').to_owned())
            }
            _ => return Err("\"at\" is an https address, or {\"site\": path} for an app people run themselves".into()),
        };
        let (auth, help) = read_auth(&v["auth"])?;
        let headers = f.pairs("headers")?;
        if let Some((h, _)) = headers.iter().find(|(h, _)| !is_header(h) || reserved(h)) {
            return Err(format!("the header {h} isn't a document's to set"));
        }
        let refused = match v.get("refused") {
            None => None,
            Some(r) => {
                let r = Fields::of(r, "\"refused\"", &["field", "is"])?;
                Some((r.text("field")?.to_owned(), r.0.get("is").cloned().ok_or("\"refused\" needs \"is\"")?))
            }
        };
        let events = v.get("events").map(Events::read).transpose()?;
        let list = v["actions"].as_object().ok_or("a service needs \"actions\"")?;
        if list.is_empty() || list.len() > MAX_ACTIONS {
            return Err(format!("a service has 1 to {MAX_ACTIONS} actions"));
        }
        let actions = list.iter().map(|(n, a)| Ok((n.clone(), read_action(n, a, &auth)?))).collect::<Result<_, String>>()?;
        Ok(Self { name: name.to_owned(), title: f.text("title")?.to_owned(), at, auth, help, headers, refused, events, actions })
    }

    /// An action by its name.
    pub fn action(&self, name: &str) -> Option<&Action> {
        self.actions.get(name)
    }

    /// Whether an answer says that the app did what it was asked.
    pub fn did(&self, status: u16, answer: &Value) -> bool {
        (200..300).contains(&status) && self.refused.as_ref().is_none_or(|(field, is)| answer.get(field) != Some(is))
    }

    /// The address below which every request of a connection stays. `site` is the connection's own, for an app people
    /// run themselves.
    pub fn base(&self, site: Option<&str>) -> Result<String, String> {
        match (&self.at, site) {
            (At::Fixed(a), None) => Ok(a.clone()),
            (At::Fixed(_), Some(_)) => Err(format!("{} has one address for everybody", self.title)),
            (At::Site(path), Some(site)) if is_address(site) => Ok(format!("{}{path}", site.trim_end_matches('/'))),
            (At::Site(_), _) => Err(format!("{} is run by its users: say where, as https://git.example.com", self.title)),
        }
    }

    /// The request an input makes. It holds no sign-in: the keeper adds that, and only for this address.
    pub fn request(&self, site: Option<&str>, action: &Action, input: &Value) -> Result<Request, Wrong> {
        let mut wrong = Wrong::default();
        let empty = Map::new();
        let given = match input {
            Value::Null => &empty,
            Value::Object(m) => m,
            _ => {
                wrong.unfit.push(("the input".into(), "has to be an object".into()));
                return Err(wrong);
            }
        };
        let base = match self.base(site) {
            Ok(b) => b,
            Err(why) => {
                wrong.unfit.push(("the address".into(), why));
                return Err(wrong);
            }
        };
        wrong.unknown = given.keys().filter(|k| !action.takes.iter().any(|t| t.name == **k)).cloned().collect();
        wrong.unknown.sort();
        let mut path = action.path.clone();
        let (mut query, mut headers) = (Vec::new(), self.headers.clone());
        let (mut fields, mut whole) = (Map::new(), None);
        for t in &action.takes {
            let Some(v) = given.get(&t.name) else {
                if t.needed {
                    wrong.missing.push(t.name.clone());
                }
                continue;
            };
            let fit = fits(t, v).and_then(|()| {
                match t.place {
                    Place::Path => path = path.replace(&format!("{{{}}}", t.sent_as), &in_path(t, v)?),
                    Place::Query => {
                        let many: Vec<&Value> = v.as_array().map_or_else(|| vec![v], |a| a.iter().collect());
                        query.extend(many.iter().map(|v| format!("{}={}", encode(&t.sent_as), encode(&plain(v)))));
                    }
                    Place::Header => {
                        let s = v.as_array().map_or_else(|| plain(v), |a| a.iter().map(plain).collect::<Vec<_>>().join(","));
                        if !s.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
                            return Err("has a character that can't stand in a header".into());
                        }
                        headers.retain(|(h, _)| !h.eq_ignore_ascii_case(&t.sent_as));
                        headers.push((t.sent_as.clone(), s));
                    }
                    Place::Body => drop(fields.insert(t.sent_as.clone(), v.clone())),
                    Place::Whole => whole = Some(v.clone()),
                }
                Ok(())
            });
            if let Err(why) = fit {
                wrong.unfit.push((t.name.clone(), why));
            }
        }
        if wrong != Wrong::default() {
            return Err(wrong);
        }
        // One order of names, however the program that uses this crate builds serde_json: the same input is the same request.
        fields.sort_keys();
        if let Some(whole) = &mut whole {
            whole.sort_all_objects();
        }
        fields.values_mut().for_each(Value::sort_all_objects);
        let body = match action.body.as_deref() {
            Some("json") => {
                headers.push(("Content-Type".into(), "application/json".into()));
                Some(whole.unwrap_or(Value::Object(fields)).to_string().into_bytes())
            }
            Some(_) => {
                headers.push(("Content-Type".into(), "application/x-www-form-urlencoded".into()));
                let mut rows = Vec::new();
                for (k, v) in &fields {
                    match v {
                        Value::Array(a) if a.iter().all(|v| !v.is_object() && !v.is_array()) => {
                            rows.extend(a.iter().map(|v| format!("{}={}", encode(k), encode(&plain(v)))));
                        }
                        v => rows.push(format!("{}={}", encode(k), encode(&plain(v)))),
                    }
                }
                Some(rows.join("&").into_bytes())
            }
            None => None,
        };
        let query = if query.is_empty() { String::new() } else { format!("?{}", query.join("&")) };
        Ok(Request { method: action.method.clone(), url: format!("{base}{path}{query}"), headers, body })
    }
}
