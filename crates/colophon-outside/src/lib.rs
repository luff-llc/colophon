//! Apps outside a library, such as an issue tracker or a mailbox, and what an agent may do in them.
//!
//! A person signs in to such an app once, at a **keeper**: a program of theirs that is a member of the library. The
//! keeper holds the sign-in. An agent asks it for an action and never gets the sign-in. This crate is what every keeper
//! and every app that shows a run has to agree on, with no network, clock or key:
//!
//! - [`service`]: a document that says what an outside app can do, and the exact request an action makes;
//! - [`import`]: that document from the description a provider publishes (OpenAPI, Swagger, Google Discovery);
//! - [`reach`]: how far one agent may go in one connection: yes, only after the person's yes, or no;
//! - [`run`]: what the person says yes to, and what their answer makes of it;
//! - [`find`]: the actions that fit what an agent wants to do;
//! - [`event`]: whether a webhook came from the app, and what it is about;
//! - [`recipes`]: the apps that are ready to connect;
//! - [`kinds`]: the records a keeper and an owner's device leave in the library.
//!
//! `conformance/outside.json` holds the cases for an implementation in any language ([`rule`]).
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod event;
pub mod find;
pub mod import;
pub mod reach;
pub mod run;
pub mod service;

use serde_json::{json, Value};

/// The part of a library where all of this is kept. Agents don't read it: a run shows what other agents asked for.
pub const PART: &str = "outside";

/// The record kinds of [`PART`].
///
/// `connection` and `run` are the keeper's. `reach` and `answer` are written by an owner's devices only,
/// which the library holds everyone to: a keeper can't widen what an agent may do, nor say yes for the person.
pub fn kinds() -> Vec<Value> {
    serde_json::from_str(include_str!("../kinds/outside.kinds.json")).unwrap_or_default()
}

/// The apps this version knows how to connect: where each provider publishes the description of its own app, and what
/// that doesn't say (`with`, for [`import::import`]).
///
/// A recipe names the app's address and where the sign-in goes itself, so that a description fetched later can't send
/// a sign-in elsewhere. Of an app that people run themselves, `from` is a path at the connection's own address.
pub fn recipes() -> Value {
    serde_json::from_str(include_str!("../recipes.json")).unwrap_or_default()
}

fn text<'a>(input: &'a Value, field: &str) -> Result<&'a str, String> {
    input[field].as_str().ok_or_else(|| format!("this needs \"{field}\""))
}

/// A date as records have it, with or without thousandths, as the one spelling that sorts as text.
fn date(s: &str) -> Option<String> {
    let whole = match s.len() {
        20 => format!("{}.000Z", s.strip_suffix('Z')?),
        _ => s.to_owned(),
    };
    let right = whole.len() == 24 && whole.bytes().zip(*b"0000-00-00T00:00:00.000Z").all(|(b, like)| if like == b'0' { b.is_ascii_digit() } else { b == like });
    right.then_some(whole)
}

/// Whether what ends at `until` is over at `now`. With a date that can't be read, it is.
fn over(until: &Value, now: &str) -> bool {
    match (until.as_str().and_then(date), date(now)) {
        (Some(until), Some(now)) => until <= now,
        _ => true,
    }
}

/// The rules by name, for the cases and for a program in another language.
///
/// | Name | Input | Answer |
/// | --- | --- | --- |
/// | `service` | `service` | `true`, or an error that says what is wrong |
/// | `request` | `service`, `site`, `action`, `input` | the request, or `missing`, `unknown` and `unfit` |
/// | `reach` | `reach` (the record or null), `agent`, `connection`, `action`, `does`, `input`, `now` | `may`: `yes`, `ask` or `no`, with `why` |
/// | `hears` | `reach`, `agent`, `connection`, `now` | whether the agent may read what the app sent |
/// | `asked` | `run` (the record) | the digest the person says yes to |
/// | `next` | `run`, `answer` (the record or null), `now` | `wait`, `go`, `declined`, `expired` or `changed` |
/// | `find` | `service`, `want`, `most` | the names of the actions, the best first |
/// | `import` | `description`, `service`, `with` | the service document |
/// | `did` | `service`, `status`, `answer` | whether the app did it |
/// | `event` | `service`, `secret`, `headers`, `body`, `now` (seconds) | `type`, `key` and `reply`, or an error |
pub fn rule(name: &str, input: &Value) -> Result<Value, String> {
    let service = || service::Service::read(&input["service"]);
    Ok(match name {
        "service" => service().map(|_| json!(true))?,
        "request" => {
            let service = service()?;
            let action = service.action(text(input, "action")?).ok_or("there is no such action")?;
            match service.request(input["site"].as_str(), action, &input["input"]) {
                Ok(r) => r.to_json(),
                Err(wrong) => wrong.to_json(),
            }
        }
        "reach" => {
            let does = service::Does::read(text(input, "does")?).ok_or("\"does\" is read, write or delete")?;
            let asked = reach::Asked {
                agent: text(input, "agent")?,
                connection: text(input, "connection")?,
                action: text(input, "action")?,
                does,
                input: &input["input"],
                now: text(input, "now")?,
            };
            match reach::may(input.get("reach").filter(|r| !r.is_null()), &asked) {
                reach::May::Yes => json!({"may": "yes"}),
                reach::May::Ask => json!({"may": "ask"}),
                reach::May::No(why) => json!({"may": "no", "why": why.code()}),
            }
        }
        "hears" => json!(reach::hears(input.get("reach").filter(|r| !r.is_null()), text(input, "agent")?, text(input, "connection")?, text(input, "now")?)),
        "asked" => json!(run::asked(&input["run"])),
        "next" => json!(run::next(&input["run"], input.get("answer").filter(|a| !a.is_null()), text(input, "now")?).word()),
        "find" => {
            let service = service()?;
            let most = input["most"].as_u64().unwrap_or(5) as usize;
            json!(find::find(&service, text(input, "want")?, most).iter().map(|a| a.name.clone()).collect::<Vec<_>>())
        }
        "import" => import::import(&input["description"], text(input, "service")?, &input["with"])?.0,
        "did" => {
            let status = input["status"].as_u64().and_then(|s| u16::try_from(s).ok()).ok_or("this needs \"status\"")?;
            json!(service()?.did(status, &input["answer"]))
        }
        "event" => {
            let service = service()?;
            let headers: Vec<(String, String)> = input["headers"].as_object().into_iter().flatten()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned()))).collect();
            let now = input["now"].as_i64().ok_or("this needs \"now\"")?;
            let events = service.events.as_ref().ok_or("this service sends no events")?;
            event::take(events, text(input, "secret")?, &headers, text(input, "body")?.as_bytes(), now)?.to_json()
        }
        _ => return Err(format!("no rule is called {name}")),
    })
}
