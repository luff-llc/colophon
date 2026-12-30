//! How far one agent may go in one connection.
//!
//! The answer comes from one record, `reach`, whose ID names the agent and the connection and which only an owner's
//! device can write. Without a record there is nothing. What can't be read is a no.
use crate::service::Does;
use serde_json::Value;

/// What an agent asks for.
#[derive(Debug, Clone, Copy)]
pub struct Asked<'a> {
    /// Its member ID.
    pub agent: &'a str,
    /// The connection's ID.
    pub connection: &'a str,
    /// The action's name.
    pub action: &'a str,
    /// What the action does.
    pub does: Does,
    /// What the agent gives it.
    pub input: &'a Value,
    /// The time, as a record has it (`2026-12-30T19:00:00Z`).
    pub now: &'a str,
}

/// The answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum May {
    /// Do it.
    Yes,
    /// Do it once the person says yes to exactly this.
    Ask,
    /// Don't.
    No(Why),
}

/// Why not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// The person gave this agent nothing here.
    NoReach,
    /// They did, and it is over.
    Ended,
    /// Not an action of this kind (read, write, delete).
    Level,
    /// Not this action.
    Action,
    /// Not with this value: the name of the input that has to be another.
    Value(String),
}

impl Why {
    /// The reason code.
    pub fn code(&self) -> &'static str {
        match self {
            Why::NoReach => "noReach",
            Why::Ended => "reachEnded",
            Why::Level => "level",
            Why::Action => "action",
            Why::Value(_) => "value",
        }
    }
    /// In words, for the agent. It is final until the person changes it.
    pub fn words(&self, does: Does) -> String {
        match self {
            Why::NoReach => "You were not given this connection. Only the person can.".into(),
            Why::Ended => "Your access to this connection ended. Only the person can give it again.".into(),
            Why::Level => format!("You may not {} here. Only the person can change that.", match does {
                Does::Read => "read",
                Does::Write => "change anything",
                Does::Delete => "take anything away",
            }),
            Why::Action => "This action isn't among those you were given. Only the person can change that.".into(),
            Why::Value(name) => format!("You were given this only for some values of \"{name}\", and this isn't one. Only the person can change that."),
        }
    }
}

/// The ID of the record that says it.
pub fn id(agent: &str, connection: &str) -> String {
    format!("{agent}.{connection}")
}

/// Whether a name is in a list, where `issues.*` stands for all that begin with `issues.`.
fn among(name: &str, list: &Value) -> bool {
    list.as_array().into_iter().flatten().filter_map(Value::as_str).any(|l| match l.strip_suffix('*') {
        Some(start) if start.ends_with('.') => name.starts_with(start),
        _ => l == name,
    })
}

/// Whether every value given is one of those allowed, as text. Upper and lower case count: a value that an app takes
/// for the same one is refused, never let through.
fn allowed(given: Option<&Value>, list: &Value) -> bool {
    let Some(list) = list.as_array() else { return false };
    let plain = |v: &Value| match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    };
    let one = |v: &Value| plain(v).is_some_and(|v| list.iter().any(|l| plain(l).as_ref() == Some(&v)));
    match given {
        None | Some(Value::Null) => false,
        Some(Value::Array(all)) => !all.is_empty() && all.iter().all(one),
        Some(v) => one(v),
    }
}

/// Whether the agent may do it. `reach` is the record with its `id`, or none.
pub fn may(reach: Option<&Value>, asked: &Asked<'_>) -> May {
    let no = |why| May::No(why);
    let Some(r) = reach else { return no(Why::NoReach) };
    if r["id"] != id(asked.agent, asked.connection).as_str() || r["agent"] != asked.agent || r["connection"] != asked.connection {
        return no(Why::NoReach);
    }
    let there = |k: &str| r.get(k).filter(|v| !v.is_null());
    match there("off") {
        None | Some(Value::Bool(false)) => {}
        Some(_) => return no(Why::NoReach),
    }
    // Dates of one spelling sort as text.
    if there("until").is_some_and(|u| u.as_str().is_none_or(|u| u.len() != asked.now.len() || u <= asked.now)) {
        return no(Why::Ended);
    }
    if there("only").is_some_and(|only| !among(asked.action, only)) {
        return no(Why::Action);
    }
    match there("where") {
        None => {}
        Some(Value::Object(limits)) => {
            // The first by name, so that every reader names the same.
            let mut names: Vec<&String> = limits.keys().collect();
            names.sort();
            if let Some(name) = names.into_iter().find(|n| !allowed(asked.input.get(n.as_str()), &limits[n.as_str()])) {
                return no(Why::Value(name.clone()));
            }
        }
        Some(_) => return no(Why::NoReach),
    }
    match r[asked.does.word()].as_str() {
        Some("yes") => May::Yes,
        Some("ask") => May::Ask,
        _ => no(Why::Level),
    }
}

/// Whether the agent may read what the app sent to a connection. The person says so by itself (`events`): a webhook tells
/// of everything in the app, so `only` and `where` can't narrow it.
pub fn hears(reach: Option<&Value>, agent: &str, connection: &str, now: &str) -> bool {
    reach.is_some_and(|r| r["events"] == true) && any(reach, agent, connection, now)
}

/// Whether the agent may do anything at all in a connection now: what it isn't given, it isn't shown.
pub fn any(reach: Option<&Value>, agent: &str, connection: &str, now: &str) -> bool {
    let Some(mut r) = reach.cloned() else { return false };
    if let Some(r) = r.as_object_mut() {
        r.remove("only");
        r.remove("where");
    }
    [Does::Read, Does::Write, Does::Delete].into_iter().any(|does| {
        !matches!(may(Some(&r), &Asked { agent, connection, action: "any", does, input: &Value::Null, now }), May::No(_))
    })
}
