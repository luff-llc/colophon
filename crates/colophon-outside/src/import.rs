//! A service document from the description a provider publishes of its own app: OpenAPI 3, Swagger 2 or Google Discovery.
//!
//! A description says how to call an app and not what a call does to it. What an action does is taken from its method
//! and its name, and where the two differ, from the one that does more: a search sent as POST counts as a write, and so
//! does a GET whose name doesn't say that it reads, until a person's own part (`with`) says otherwise.
use crate::service::{is_action_name, Does, Service, FORMAT};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// Words in a name of something that lets others in. An app may give one out, or even make it, with a GET, so looking at
/// it is no mere reading. A webhook's settings can hold the key it sends along,
/// and people put addresses with a password in the variables of their build jobs.
const HANDS_OUT: &[&str] = &["token", "secret", "credential", "password", "registration", "hook", "oauth", "variable"];

/// What was left out, and why.
pub type LeftOut = Vec<(String, String)>;

/// Words in a name of something that takes away.
const TAKES_AWAY: &[&str] = &["delete", "remove", "destroy", "revoke", "purge", "trash", "archive", "cancel", "clear", "wipe", "erase", "uninstall", "leave", "kick", "expire", "terminate", "suspend", "dismiss", "disable"];
/// The first words of a name of something that only reads. Some apps change things with a GET, so its method alone
/// doesn't say it.
const READS: &[&str] = &["get", "list", "search", "find", "query", "info", "history", "lookup", "test", "download", "export", "check", "fetch", "read", "show", "view", "count", "compare", "diff", "describe", "status"];

/// The document and what was left out of it.
///
/// `with` is a person's own part, laid over what the description says: any field of the document, for one action the
/// fields of it that should be others, `only`, a list of the names to keep (`issues.*` for all that begin so), and
/// `without`, values that no action should take, such as a `token` that the description has beside the sign-in, and
/// `reads`, more actions sent as GET that only read (names, or beginnings with `*`). `reads` says nothing of another
/// method, and it may name what the description no longer has. A beginning says nothing of an action whose name speaks
/// of something that lets others in (`HANDS_OUT`): that one has to be named whole.
pub fn import(description: &Value, service: &str, with: &Value) -> Result<(Value, LeftOut), String> {
    let mut left = Vec::new();
    let mut out = if description["discoveryVersion"].is_string() {
        discovery(description, &mut left)?
    } else if description["openapi"].is_string() || description["swagger"].is_string() {
        open_api(description, &mut left)?
    } else {
        return Err("this is no OpenAPI, Swagger or Google Discovery document".into());
    };
    out["format"] = json!(FORMAT);
    out["service"] = json!(service);
    if let Some(with) = with.as_object() {
        for (k, v) in with.iter().filter(|(k, _)| !matches!(k.as_str(), "only" | "without" | "reads" | "actions")) {
            out[k.as_str()] = v.clone();
        }
        if let Some(only) = with.get("only").and_then(Value::as_array) {
            let keep = |n: &str| only.iter().filter_map(Value::as_str).any(|o| named(o, n));
            let gone = only.iter().filter_map(Value::as_str).find(|o| !out["actions"].as_object().into_iter().flatten().any(|(n, _)| named(o, n)));
            if let Some(gone) = gone {
                return Err(format!("\"only\" names {gone}, which the description doesn't have"));
            }
            if let Some(m) = out["actions"].as_object_mut() {
                m.retain(|n, _| keep(n));
            }
        }
        let reads: Vec<&str> = with.get("reads").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
        for (n, a) in out["actions"].as_object_mut().into_iter().flatten() {
            if matches!(a["method"].as_str(), Some("GET" | "HEAD")) && reads.iter().any(|r| *r == n || !hands_out(n) && named(r, n)) {
                a["does"] = json!("read");
            }
        }
        for (name, change) in with.get("actions").and_then(Value::as_object).into_iter().flatten() {
            let action = out["actions"].get_mut(name).ok_or(format!("the description has no action {name}"))?;
            for (k, v) in change.as_object().ok_or(format!("what is laid over {name} is an object"))? {
                action[k.as_str()] = v.clone();
            }
        }
    }
    let auth = out["auth"].clone();
    let without: Vec<&str> = with["without"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    if let Some(m) = out["actions"].as_object_mut() {
        for a in m.values_mut() {
            if let Some(takes) = a["takes"].as_object_mut() {
                // A key's own place isn't an agent's to fill.
                takes.retain(|n, t| {
                    let sent = t["as"].as_str().unwrap_or(n);
                    !without.contains(&n.as_str()) && !(auth["kind"] == "key" && auth["in"] == t["in"] && auth["name"].as_str().is_some_and(|k| k.eq_ignore_ascii_case(sent)))
                });
            }
        }
    }
    // One action that can't be read is left out; a document that can't be is refused.
    let names: Vec<String> = out["actions"].as_object().into_iter().flatten().map(|(n, _)| n.clone()).collect();
    for name in names {
        let mut one = out.clone();
        one["actions"] = json!({name.clone(): out["actions"][&name].clone()});
        if let Err(why) = Service::read(&one) {
            let mut without = one;
            without["actions"] = json!({"a": {"does": "read", "title": "a", "method": "GET", "path": "/a"}});
            Service::read(&without)?;
            left.push((name.clone(), why));
            out["actions"].as_object_mut().map(|m| m.remove(&name));
        }
    }
    Service::read(&out)?;
    Ok((out, left))
}

fn hands_out(name: &str) -> bool {
    HANDS_OUT.iter().any(|w| name.contains(w) || name.replace('-', "").contains(w))
}

/// Whether `pattern`, a name or a beginning with `*`, names this action.
fn named(pattern: &str, name: &str) -> bool {
    pattern.strip_suffix('*').map_or(pattern == name, |start| name.starts_with(start))
}

/// One piece of a name as small words with `-` between: `createIssue` is `create-issue`.
fn kebab(s: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = s.chars().collect();
    for (i, c) in chars.iter().enumerate() {
        if c.is_ascii_alphanumeric() {
            let before = i.checked_sub(1).map(|i| chars[i]);
            let starts = c.is_ascii_uppercase()
                && before.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b.is_ascii_uppercase() && chars.get(i + 1).is_some_and(char::is_ascii_lowercase));
            if starts && !out.ends_with('-') {
                out.push('-');
            }
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_owned()
}

/// `issues/create`, `chat_postMessage` and `issueCreateIssue` in the group `issue` all become a group and what is done.
fn name_of(id: &str, group: Option<&str>) -> String {
    let mut parts: Vec<String> = id.split(['/', '.', '_']).map(kebab).filter(|p| !p.is_empty()).collect();
    if let ([one], Some(group)) = (parts.as_slice(), group.map(kebab).filter(|g| !g.is_empty())) {
        let rest = one.strip_prefix(&format!("{group}-")).unwrap_or(one).to_owned();
        parts = vec![group, rest];
    }
    parts.join(".")
}

fn does(method: &str, name: &str) -> Does {
    let last = name.rsplit('.').next().unwrap_or(name);
    let has = |list: &[&str]| last.split('-').any(|w| list.contains(&w));
    let first = last.split('-').next().unwrap_or_default();
    match method {
        "DELETE" => Does::Delete,
        // Only by its first word: `list-closed` and `download-archive` read, and `cancel-check` doesn't.
        "GET" | "HEAD" if TAKES_AWAY.contains(&first) => Does::Delete,
        "GET" | "HEAD" if READS.contains(&first) && !hands_out(name) => Does::Read,
        _ if has(TAKES_AWAY) => Does::Delete,
        _ => Does::Write,
    }
}

/// The beginning of a description, as plain words.
fn short(v: &Value, most: usize) -> String {
    let s = v.as_str().unwrap_or_default().split_whitespace().collect::<Vec<_>>().join(" ").replace("**", "");
    if s.chars().count() <= most {
        return s;
    }
    let cut: String = s.chars().take(most).collect();
    match cut.rfind(". ") {
        Some(end) if end > most / 3 => cut[..=end].to_owned(),
        _ => format!("{}…", cut.rsplit_once(' ').map_or(cut.as_str(), |(a, _)| a)),
    }
}

/// Follows `$ref` inside the same document.
fn follow<'a>(doc: &'a Value, mut v: &'a Value) -> &'a Value {
    for _ in 0..16 {
        let Some(at) = v["$ref"].as_str().and_then(|r| r.strip_prefix('#')) else { break };
        match doc.pointer(at) {
            Some(next) => v = next,
            None => break,
        }
    }
    v
}

fn form(schema: &Value) -> &'static str {
    let one = match &schema["type"] {
        Value::String(s) => s.as_str(),
        // `["string", "null"]`
        Value::Array(a) => match a.iter().filter_map(Value::as_str).filter(|s| *s != "null").collect::<Vec<_>>().as_slice() {
            [one] => one,
            _ => "",
        },
        _ => "",
    };
    match one {
        "string" => "string",
        "integer" => "integer",
        "number" => "number",
        "boolean" => "boolean",
        "array" => "list",
        "object" => "object",
        _ => "any",
    }
}

fn take(place: &str, schema: &Value, about: &Value, needed: bool) -> Value {
    let mut t = json!({"in": place, "type": form(schema)});
    if needed {
        t["needed"] = json!(true);
    }
    let one_of = if schema["enum"].is_array() { &schema["enum"] } else { &schema["items"]["enum"] };
    if let Some(list) = one_of.as_array().filter(|l| l.len() <= 60 && l.iter().all(|v| !v.is_null())) {
        t["oneOf"] = json!(list);
    }
    let about = short(about, 200);
    if !about.is_empty() {
        t["about"] = json!(about);
    }
    t
}

/// Adds the fields of a body. A field with the name of another value is asked for as `body.<name>`.
fn body(doc: &Value, schema: &Value, takes: &mut Map<String, Value>) {
    let mut fields: BTreeMap<String, Value> = BTreeMap::new();
    let mut needed: Vec<String> = Vec::new();
    let mut open = false;
    let mut todo = vec![follow(doc, schema)];
    while let Some(s) = todo.pop() {
        todo.extend(s["allOf"].as_array().into_iter().flatten().map(|s| follow(doc, s)));
        needed.extend(s["required"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_owned));
        for (n, p) in s["properties"].as_object().into_iter().flatten() {
            let p = follow(doc, p);
            if p["readOnly"] != true {
                fields.insert(n.clone(), p.clone());
            }
        }
        open |= s["properties"].is_null() && s["allOf"].is_null();
    }
    if fields.is_empty() {
        if open {
            takes.insert("body".into(), take("whole", follow(doc, schema), &json!("The whole body"), true));
        }
        return;
    }
    for (n, p) in fields {
        let mut t = take("body", &p, &p["description"], needed.contains(&n));
        let name = if takes.contains_key(&n) {
            t["as"] = json!(n);
            format!("body.{n}")
        } else {
            n
        };
        takes.insert(name, t);
    }
}

/// Whether a value of the path is a path itself.
fn is_path(name: &str) -> bool {
    matches!(name, "path" | "filepath" | "file_path" | "ref" | "basehead")
}

fn open_api(doc: &Value, left: &mut LeftOut) -> Result<Value, String> {
    let old = doc["swagger"].is_string();
    let server = if old {
        match doc["host"].as_str() {
            Some(host) => json!(format!("https://{host}{}", doc["basePath"].as_str().unwrap_or_default().trim_end_matches('/'))),
            None => json!({"site": doc["basePath"].as_str().unwrap_or_default().trim_end_matches('/')}),
        }
    } else {
        match doc["servers"][0]["url"].as_str() {
            Some(url) if url.starts_with("https://") && !url.contains('{') => json!(url.trim_end_matches('/')),
            Some(url) if url.starts_with('/') => json!({"site": url.trim_end_matches('/')}),
            _ => json!({"site": ""}),
        }
    };
    let mut actions = Map::new();
    for (path, item) in doc["paths"].as_object().ok_or("the description has no \"paths\"")? {
        let item = follow(doc, item);
        for method in ["get", "head", "post", "put", "patch", "delete"] {
            let Some(op) = item.get(method) else { continue };
            let upper = method.to_ascii_uppercase();
            let id = op["operationId"].as_str().map(str::to_owned).unwrap_or_else(|| format!("{method}/{}", path.replace(['{', '}'], "")));
            let mut name = name_of(&id, op["tags"][0].as_str());
            if op["deprecated"] == true {
                continue;
            }
            for n in 2..100 {
                if !actions.contains_key(&name) {
                    break;
                }
                name = format!("{}-{n}", name.trim_end_matches(&format!("-{}", n - 1)));
            }
            if !is_action_name(&name) {
                left.push((id, "has no usable name".into()));
                continue;
            }
            let mut takes = Map::new();
            let mut kind = None;
            let mut why = None;
            let mut whole = None;
            // The operation's own word on a parameter stands before the path's.
            for p in item["parameters"].as_array().into_iter().flatten().chain(op["parameters"].as_array().into_iter().flatten()) {
                let p = follow(doc, p);
                let (Some(n), Some(at)) = (p["name"].as_str(), p["in"].as_str()) else { continue };
                let schema = if old { p } else { follow(doc, &p["schema"]) };
                let place = match at {
                    "path" | "query" | "header" => at,
                    "formData" if form(schema) == "any" => {
                        why = Some("takes a file");
                        continue;
                    }
                    "formData" => {
                        kind = Some("form");
                        "body"
                    }
                    "body" => {
                        whole = Some(&p["schema"]);
                        continue;
                    }
                    _ => continue,
                };
                // `Accept` and the like: the document's to set, not the agent's.
                if place == "header" && matches!(n.to_ascii_lowercase().as_str(), "accept" | "authorization" | "content-type" | "cookie") {
                    continue;
                }
                let mut t = take(place, schema, &p["description"], p["required"] == true);
                if place == "path" && is_path(n) {
                    t["slashes"] = json!(true);
                }
                takes.insert(n.to_owned(), t);
            }
            let bare = matches!(method, "get" | "head");
            if !old && !bare && !op["requestBody"].is_null() {
                let content = &follow(doc, &op["requestBody"])["content"];
                let find = |t: &str| content.as_object().into_iter().flatten().find(|(k, _)| k.split(';').next() == Some(t)).map(|(_, v)| &v["schema"]);
                match (find("application/json"), find("application/x-www-form-urlencoded")) {
                    (Some(s), _) => whole = Some(s),
                    (None, Some(s)) => {
                        kind = Some("form");
                        whole = Some(s);
                    }
                    _ => why = Some("takes a file, or a body that is no JSON"),
                }
            }
            if let Some(why) = why {
                left.push((name, why.into()));
                continue;
            }
            if let Some(schema) = whole.filter(|_| !bare) {
                kind = kind.or(Some("json"));
                body(doc, schema, &mut takes);
            }
            let title = [&op["summary"], &op["description"]].into_iter().map(|v| short(v, 120)).find(|s| !s.is_empty()).unwrap_or_else(|| name.replace(['.', '-'], " "));
            let mut a = json!({"does": does(&upper, &name).word(), "title": title, "method": upper, "path": path, "takes": takes});
            let about = short(&op["description"], 400);
            if !about.is_empty() && about != title {
                a["about"] = json!(about);
            }
            if let Some(url) = op["externalDocs"]["url"].as_str() {
                a["docs"] = json!(url);
            }
            if let Some(kind) = kind {
                a["body"] = json!(kind);
            }
            actions.insert(name, a);
        }
    }
    let title = short(&doc["info"]["title"], 80);
    Ok(json!({"title": if title.is_empty() { "App".into() } else { title }, "at": server, "auth": auth(doc, old), "actions": actions}))
}

/// How the app knows who asks: a token where it takes one, since that needs no registration.
fn auth(doc: &Value, old: bool) -> Value {
    let all = if old { &doc["securityDefinitions"] } else { &doc["components"]["securitySchemes"] };
    let mut best: Option<(u8, Value)> = None;
    for s in all.as_object().into_iter().flatten().map(|(_, s)| follow(doc, s)) {
        let one = match (s["type"].as_str(), s["scheme"].as_str().map(str::to_ascii_lowercase).as_deref()) {
            (Some("http"), Some("bearer")) => (0, json!({"kind": "key", "in": "header", "name": "Authorization", "before": "Bearer "})),
            (Some("apiKey"), _) if s["in"] == "header" => (1, json!({"kind": "key", "in": "header", "name": s["name"]})),
            (Some("oauth2"), _) => {
                let flow = if old { s } else { &s["flows"]["authorizationCode"] };
                let (Some(a), Some(t)) = (flow["authorizationUrl"].as_str(), flow["tokenUrl"].as_str()) else { continue };
                (2, json!({"kind": "oauth2", "authorize": a, "token": t}))
            }
            (Some("apiKey"), _) if s["in"] == "query" => (3, json!({"kind": "key", "in": "query", "name": s["name"]})),
            (Some("basic"), _) | (Some("http"), Some("basic")) => (4, json!({"kind": "basic"})),
            _ => continue,
        };
        if best.as_ref().is_none_or(|(b, _)| one.0 < *b) {
            best = Some(one);
        }
    }
    best.map_or(json!({"kind": "none"}), |(_, a)| a)
}

fn discovery(doc: &Value, left: &mut LeftOut) -> Result<Value, String> {
    let root = doc["rootUrl"].as_str().ok_or("the description has no \"rootUrl\"")?.trim_end_matches('/');
    let below = doc["servicePath"].as_str().unwrap_or_default().trim_matches('/');
    let at = if below.is_empty() { root.to_owned() } else { format!("{root}/{below}") };
    // Discovery names a schema by its ID alone.
    let schema = |v: &Value| -> Value {
        match v["$ref"].as_str() {
            Some(r) => doc["schemas"][r].clone(),
            None => v.clone(),
        }
    };
    let own = doc["name"].as_str().unwrap_or_default();
    let mut actions = Map::new();
    let mut todo = vec![doc];
    while let Some(at) = todo.pop() {
        todo.extend(at["resources"].as_object().into_iter().flatten().map(|(_, r)| r));
        for m in at["methods"].as_object().into_iter().flatten().map(|(_, m)| m) {
            let id = m["id"].as_str().unwrap_or_default();
            let name = name_of(id.strip_prefix(&format!("{own}.")).unwrap_or(id), None);
            let method = m["httpMethod"].as_str().unwrap_or("GET");
            // `{+name}` is a value with slashes.
            let written = m["path"].as_str().unwrap_or_default();
            let path = format!("/{}", written.replace("{+", "{").trim_start_matches('/'));
            let mut takes = Map::new();
            for (n, p) in m["parameters"].as_object().into_iter().flatten() {
                let place = if p["location"] == "path" { "path" } else { "query" };
                let mut t = take(place, p, &p["description"], p["required"] == true);
                if p["repeated"] == true {
                    t["type"] = json!("list");
                }
                if written.contains(&format!("{{+{n}}}")) {
                    t["slashes"] = json!(true);
                }
                takes.insert(n.clone(), t);
            }
            let has_body = !m["request"].is_null() && !matches!(method, "GET" | "HEAD");
            if has_body {
                let mut s = schema(&m["request"]);
                for p in s.get_mut("properties").and_then(Value::as_object_mut).into_iter().flatten().map(|(_, p)| p) {
                    if p["$ref"].is_string() {
                        let about = p["description"].clone();
                        *p = json!({"type": "object", "description": about});
                    }
                }
                body(doc, &s, &mut takes);
            }
            let about = short(&m["description"], 400);
            let title = short(&m["description"], 120);
            let mut a = json!({"does": does(method, &name).word(), "title": if title.is_empty() { name.clone() } else { title }, "method": method, "path": path, "takes": takes});
            if about.len() > 120 {
                a["about"] = json!(about);
            }
            if has_body {
                a["body"] = json!("json");
            }
            if is_action_name(&name) {
                actions.insert(name, a);
            } else {
                left.push((id.to_owned(), "has no usable name".into()));
            }
        }
    }
    let mut out = json!({"title": short(&doc["title"], 80), "at": at, "actions": actions, "auth": {"kind": "none"}});
    if doc["auth"]["oauth2"].is_object() {
        out["auth"] = json!({"kind": "oauth2", "authorize": "https://accounts.google.com/o/oauth2/v2/auth", "token": "https://oauth2.googleapis.com/token",
            "with": {"access_type": "offline", "prompt": "consent"}});
    }
    if let Some(url) = doc["documentationLink"].as_str() {
        out["auth"]["help"] = json!(url);
    }
    Ok(out)
}
