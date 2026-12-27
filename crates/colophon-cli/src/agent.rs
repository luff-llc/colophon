//! `colophon agent`: a standing agent for an app, by the rules of `colophon-agent`.
//!
//! The rules decide what becomes of an answer; this is the host around them. It takes the oldest
//! waiting request, hands the job to an agent through one of the doors below, and writes what the
//! rules make of the answer. The agent itself holds no key and never writes.
//!
//! | Door | How the job gets there |
//! | --- | --- |
//! | `run --command <cmd>` | the job on standard input, the answer on standard output |
//! | `run --claude` | the same, with Claude Code and no tools |
//! | `run --url <url>` | a signed webhook (Standard Webhooks headers); the response is the answer |
//! | `run --wake <url>` | a signed webhook that says only that a request waits; the agent then comes in over MCP |
//! | `run --routine <url>` | the same, for a Claude Code routine's fire address |
//! | `mcp` | the agent asks for the job and gives the answer as tools: standard input, `--http` or `--relay` |
//!
//! Each agent has its own key: a key is used by one process at a time, so a key shared with
//! another program would lock the agent out while that program runs.
use crate::commands::{ok, Reply};
use crate::dir::{hex, select_member};
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, Env, Session};
use crate::mcp::{Called, MemberTools};
use crate::owner::{acting, Opts};
use crate::transport::{retry_after, HttpRequest, HttpTransport, Transport};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use colophon_agent::{apply, job, judge, kinds, rule, undo, Brief, Ground, MAX_TRIES};
use colophon_core::domain::{Effect, Spec};
use colophon_core::gateway::mcp::chat_name;
use colophon_core::v05::account::CallResult;
use colophon_core::v05::kinds::CLEAR_FIELDS;
use colophon_core::v05::encoding::parse_date;
use colophon_core::v05::engine::exchange::Method;
use colophon_core::v05::kinds::Kinds;
use colophon_core::v05::write::format_date;
use serde_json::{json, Map, Value};
use std::io::{Read, Write as _};
use std::time::{Duration, Instant};

/// How long a claimed request stays with an agent that gives no answer.
const LEASE_MS: i64 = 30 * 60_000;
/// How long a door waits for an answer. Shorter than the lease, so an answer is never late.
const ANSWER: Duration = Duration::from_secs(300);
/// The most of an answer that is read.
const MAX_ANSWER: u64 = 1 << 20;
/// The most records of one kind an agent is shown: the latest.
const MAX_SHOWN: usize = 200;
/// The most earlier changes an agent is shown.
const MAX_EARLIER: usize = 50;
/// What the waker and the looker remember, in the member's folder.
const MEMORY: &str = "agent.json";
/// What this agent decided and has not finished doing, by request, in the member's own folder.
const DECIDED: &str = "agent-decided.json";

const HELP: &str = "agent run | mcp | leave | kinds | module | brief | ask | show | take | decline | undo | allow | area | play | replay | rule (see colophon help)";

/// `colophon agent <verb>`.
pub fn cli(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let (verb, rest) = rest.split_first().ok_or_else(|| usage(HELP))?;
    if verb == "kinds" && rest.is_empty() {
        let v = Value::Array(kinds());
        return Ok(ok(v.clone(), format!("{v:#}")));
    }
    if verb == "module" {
        return module(rest);
    }
    if verb == "brief" {
        let o = Opts::parse(rest, &["--into"], &["--installed"])?;
        let [path] = o.positionals.as_slice() else { return Err(usage("agent brief <module.json> [--into <part>] [--installed]")) };
        let brief = crate::module::brief_in(env, wanted, path, o.get("--into"), o.has("--installed"))?;
        return Ok(ok(brief.clone(), format!("{brief:#}")));
    }
    if verb == "mcp" {
        // `--brief` is ours; the rest is what `mcp` takes.
        let at = rest.iter().position(|a| a == "--brief").ok_or_else(|| usage("agent mcp needs --brief <file>"))?;
        let brief = brief(rest.get(at + 1).map(String::as_str))?;
        let others: Vec<String> = rest[..at].iter().chain(&rest[at + 2..]).cloned().collect();
        if others.is_empty() || others == ["--save"] {
            return serve_stdio(env, wanted, brief, !others.is_empty());
        }
        return crate::relay::serve(env, wanted, &others, Some(brief));
    }
    if matches!(verb.as_str(), "area" | "play") {
        return shown(verb, rest);
    }
    if verb == "rule" {
        let [name, from] = rest else { return Err(usage("agent rule <name> <input.json, or - for standard input>")) };
        let input = if from == "-" {
            let text = crate::args::read_limited(std::io::stdin().lock(), crate::args::MAX_INPUT)?;
            crate::args::parse_json(&text).map_err(|e| usage(format!("standard input is not JSON: {e}")))?
        } else {
            read_file(from)?
        };
        let through = std::env::var_os(crate::through::THROUGH).is_some();
        let answer = if through { through_a_chat_app(name, input) } else { rule(name, &input) }.map_err(usage)?;
        return Ok(ok(answer.clone(), format!("{answer:#}")));
    }
    if verb == "replay" {
        let o = Opts::parse(rest, &["--brief", "--area"], &[])?;
        let [id] = o.positionals.as_slice() else { return Err(usage("agent replay <request id> --brief <file> [--area <file>]")) };
        return replay(env, wanted, &brief(o.get("--brief"))?, o.get("--area"), id);
    }
    let o = Opts::parse(
        rest,
        &[
            "--brief", "--command", "--url", "--wake", "--routine", "--secret-file", "--token-file", "--every",
            "--look", "--agent", "--kind", "--fields", "--until",
        ],
        &["--claude", "--once", "--make", "--off"],
    )?;
    let brief = brief(o.get("--brief"))?;
    match (verb.as_str(), o.positionals.as_slice()) {
        ("run", []) => run(env, wanted, &o, &brief),
        ("ask", [text]) => {
            let mut s = acting(env, wanted)?;
            let id = hex(&fresh()?[..8]);
            let now = format_date(env.now());
            write(&mut s, &brief, "request", json!({"id": id, "text": text, "at": now, "day": &now[..10], "status": "new"}))?;
            s.sync_active(env)?;
            Ok(ok(json!({"ok": true, "request": id}), format!("Asked. The answer comes under {id}.")))
        }
        // For good: a request no longer waits for this agent. `run` or `mcp` brings it back.
        ("leave", []) => {
            let mut s = acting(env, wanted)?;
            let me = s.id().to_string();
            write(&mut s, &brief, "agent", json!({"id": me, "removed": true}))?;
            s.sync_active(env)?;
            Ok(ok(json!({"ok": true, "agent": me}), "This agent no longer stands ready.".into()))
        }
        ("show", []) => show(env, wanted, &brief),
        ("take" | "decline" | "undo", [id]) => respond(env, wanted, &brief, verb, id),
        ("allow", []) => allow(env, wanted, &brief, &o),
        _ => Err(usage(HELP)),
    }
}

/// A module that puts this agent into any part of a library: its kinds, what it asks to do there and, from a brief,
/// what it is told. The brief leaves the part open, as the rest of the module does.
fn module(rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--brief", "--name"], &[])?;
    if !o.positionals.is_empty() {
        return Err(usage("agent module [--brief <file>] [--name <name>]"));
    }
    let mut out = json!({
        "format": colophon_law::modules::installed::MODULE_FORMAT,
        "name": "agent",
        "about": "Lets people ask an agent for changes here, and lets the agent answer",
        "kinds": {"@": kinds()},
        "asks": [{"id": "work", "acts": ["@.read", "@.write"]}],
    });
    if let Some(path) = o.get("--brief") {
        let mut told = read_file(path)?;
        let known = Brief::read(&told).map_err(|e| usage(format!("{path}: {e}")))?;
        told["namespace"] = json!("@");
        match (o.get("--name"), plain(&known.name)) {
            (None, None) => return Err(usage(format!("{:?} is no name for a module: give it one with --name, as in garden-helper", known.name))),
            (_, name) => out["name"] = json!(name),
        }
        out["about"] = json!(known.about);
        out["agent"] = told;
    }
    if let Some(name) = o.get("--name") {
        out["name"] = json!(name);
    }
    let wrong = crate::module::check(&out, None).map_err(usage)?.wrong;
    if !wrong.is_empty() {
        return Err(usage(wrong.join("\n  ")));
    }
    Ok(ok(out.clone(), format!("{out:#}")))
}

/// A name for people as one for a module: `Garden helper` is `garden-helper`. None where letters would be lost.
fn plain(name: &str) -> Option<String> {
    let words: Vec<&str> = name.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
    (name.is_ascii() && !words.is_empty()).then(|| words.join("-").to_ascii_lowercase())
}

fn read_file(path: &str) -> CliResult<Value> {
    let text = std::fs::read_to_string(path).map_err(|e| usage(format!("{path}: {e}")))?;
    crate::args::parse_json(&text).map_err(|e| usage(format!("{path} is not JSON: {e}")))
}

fn brief(path: Option<&str>) -> CliResult<Brief> {
    let path = path.ok_or_else(|| usage("agent needs --brief <file>"))?;
    Brief::read(&read_file(path)?).map_err(|e| usage(format!("{path}: {e}")))
}

/// Whether a namespace has every kind and field a brief names, and the four kinds of the agent.
pub(crate) fn fits(brief: &Brief, known: &Kinds) -> Result<(), String> {
    let field = |kind: &str, f: &str| known.documents().iter().any(|d| d["name"] == kind && d["fields"].get(f).is_some());
    for kind in brief.see.iter().map(String::as_str).chain(colophon_agent::OWN_KINDS) {
        if known.get(kind).is_none() {
            return Err(format!("{} has no kind \"{kind}\"", brief.namespace));
        }
    }
    unlike_ours(&brief.namespace, known)?;
    for (kind, fields) in &brief.touch {
        if let Some(f) = fields.iter().find(|f| !field(kind, f)) {
            return Err(format!("{kind} has no field \"{f}\""));
        }
    }
    Ok(())
}

/// Refuses kinds that have the name of one of the agent's own and are something else. Those carry rules that keep an
/// agent in its place (who may write `allow`): a copy without them is not the same kind. An app may add fields.
pub(crate) fn unlike_ours(namespace: &str, known: &Kinds) -> Result<(), String> {
    let known = known.documents();
    for ours in Kinds::parse(kinds()).map_err(|e| e.to_string())?.documents() {
        let Some(theirs) = known.iter().find(|d| d["name"] == ours["name"]) else { continue };
        let same = ["merge", "required", "rules"].iter().all(|k| theirs[k] == ours[k])
            && ours["fields"].as_object().is_some_and(|m| m.iter().all(|(f, t)| theirs["fields"].get(f) == Some(t)));
        if !same {
            return Err(format!("the kind {} in {namespace} is another version of the agent's", ours["name"]));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Records

fn call(s: &mut Session, brief: &Brief, tool: &str, input: Value) -> CliResult<Value> {
    match s.call(&format!("{}__{tool}", brief.namespace), input, None, None)? {
        CallResult::Read { value } => Ok(value),
        CallResult::Written { .. } => Ok(Value::Null),
        CallResult::Proposed { .. } => {
            Err(CliError::refused("notGranted", "the agent's key may only suggest here; it needs to write"))
        }
    }
}

/// Writes one operation. A kind may want each write to name the one before it (`basis`): a request's is the one
/// the agent decided on, which came with the request; any other record's is the one it has now, since what is
/// written to it was decided on that.
fn write(s: &mut Session, brief: &Brief, kind: &str, mut payload: Value) -> CliResult<()> {
    let known = kinds_of(s, brief)?.documents();
    let basis = known.iter().find(|d| d["name"] == kind).and_then(|d| d["rules"]["basis"].as_str());
    if let Some(basis) = basis.filter(|b| kind != "request" || payload.get(*b).is_none_or(Value::is_null)) {
        let id = text(&payload, "id");
        match last_write(s, brief, kind, &id)? {
            Some(last) => payload[basis] = json!(last),
            None => drop(payload.as_object_mut().and_then(|m| m.remove(basis))),
        }
    }
    // A tool names the fields it takes away; an undo gives them as `null`.
    if let Some(m) = payload.as_object_mut() {
        let gone: Vec<String> = m.iter().filter(|(_, v)| v.is_null()).map(|(f, _)| f.clone()).collect();
        if !gone.is_empty() {
            m.retain(|_, v| !v.is_null());
            m.insert(CLEAR_FIELDS.into(), json!(gone));
        }
    }
    call(s, brief, kind, payload).map(drop)
}

/// The operation that last wrote a record, as a `basis` names it.
fn last_write(s: &mut Session, brief: &Brief, kind: &str, id: &str) -> CliResult<Option<String>> {
    let r = call(s, brief, "get", json!({"kind": kind, "id": id}))?;
    Ok(r["updated"]["operation"].as_str().map(str::to_string))
}

/// A record's fields with its `id`, or none.
fn get(s: &mut Session, brief: &Brief, kind: &str, id: &str) -> CliResult<Option<Value>> {
    let r = call(s, brief, "get", json!({"kind": kind, "id": id}))?;
    Ok((!r.is_null()).then(|| flat(kind, &r)))
}

/// A record's fields and its `id`. A request's `basis` is what the next write to it has to name.
fn flat(kind: &str, record: &Value) -> Value {
    let mut v = record["value"].clone();
    v["id"] = record["id"].clone();
    if kind == "request" {
        v["basis"] = record["updated"]["operation"].clone();
    }
    v
}

/// Every record of a kind, the last written last.
fn all(s: &mut Session, brief: &Brief, kind: &str) -> CliResult<Vec<Value>> {
    Ok(rows(s, brief, kind)?.iter().map(|r| flat(kind, r)).collect())
}

/// The same with who wrote each last, and when (`updated`).
fn rows(s: &mut Session, brief: &Brief, kind: &str) -> CliResult<Vec<Value>> {
    let mut out: Vec<Value> = Vec::new();
    let mut input = json!({"kind": kind, "limit": 200});
    loop {
        let page = call(s, brief, "list", input.clone())?;
        out.extend(page["items"].as_array().into_iter().flatten().cloned());
        match page.get("nextCursor") {
            Some(Value::String(next)) => input["cursor"] = json!(next),
            _ => break,
        }
    }
    out.sort_by_key(|r| r["updated"]["clock"].as_u64());
    Ok(out)
}

/// The changes of requests, oldest first, each with its own name (`ref`, `<request>.<place>`) and what
/// the person said to it. One that the app refused was never there.
fn changes(s: &mut Session, brief: &Brief) -> CliResult<Vec<Value>> {
    let answers = all(s, brief, "answer")?;
    let mut out = Vec::new();
    // One answer speaks for a change and for those that go with it.
    for r in all(s, brief, "request")? {
        let id = r["id"].as_str().unwrap_or_default();
        for (n, c) in r["changes"].as_object().into_iter().flatten().filter(|(_, c)| c["form"] != "refused" && c["quiet"] != true) {
            let mut c = c.clone();
            let name = format!("{id}.{n}");
            let head = c["with"].as_u64().map_or(name.clone(), |h| format!("{id}.{h}"));
            if let Some(a) = answers.iter().find(|a| a["id"] == head.as_str()) {
                c["answer"] = a["answer"].clone();
                c["answerHeard"] = a["heard"].clone();
            }
            c["ref"] = json!(name);
            c["request"] = r["id"].clone();
            c["unasked"] = json!(r.get("text").is_none() && r.get("about").is_none());
            c["heard"] = json!(r.get("heard").is_some());
            out.push(c);
        }
    }
    Ok(out)
}

fn kinds_of(s: &mut Session, brief: &Brief) -> CliResult<Kinds> {
    let documents = call(s, brief, "kinds", json!({}))?.as_array().cloned().unwrap_or_default();
    Kinds::parse(documents).map_err(|e| CliError::local(e.to_string()))
}

/// The app's kinds, once they are what the brief and the rules need: asked before a request is claimed and again before
/// an answer is judged. No answer mends this, so it costs a request no try.
fn known(s: &mut Session, brief: &Brief) -> CliResult<Kinds> {
    let documents = call(s, brief, "kinds", json!({}))?.as_array().cloned().unwrap_or_default();
    usable(brief, documents)
}

/// The documents as this version reads them, or `kinds`: what the brief needs isn't there, or can't be judged on.
fn usable(brief: &Brief, documents: Vec<Value>) -> CliResult<Kinds> {
    // Asked before they are parsed: what a later version wrote is no broken document, but a reason to update.
    let there = brief.touch.keys().all(|k| documents.iter().any(|d| d["name"] == k.as_str()));
    if there && !brief.judges(&documents) {
        return Err(CliError::refused("kinds", "a kind the agent may touch says something this version doesn't know: update colophon"));
    }
    let known = Kinds::parse(documents).map_err(|e| CliError::refused("kinds", &e.to_string()))?;
    fits(brief, &known).map_err(|e| CliError::refused("kinds", &format!("{e}: add the agent's kinds first (colophon agent kinds)")))?;
    Ok(known)
}

/// The app's records as the agent sees them, and whether some were left out.
fn records(s: &mut Session, brief: &Brief) -> CliResult<Map<String, Value>> {
    let mut out = Map::new();
    for kind in &brief.see {
        let mut found = all(s, brief, kind)?;
        found.retain(|r| !brief.remove.iter().any(|f| r[f] == true));
        let from = found.len().saturating_sub(MAX_SHOWN);
        out.insert(kind.clone(), json!(found.split_off(from)));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// The desk: a request is claimed, answered and closed here, whichever door the agent uses.

fn the_job(env: &Env, s: &mut Session, brief: &Brief, id: &str, request: Option<&Value>) -> CliResult<Value> {
    let records = records(s, brief)?;
    let mut earlier = changes(s, brief)?;
    earlier.retain(|c| c["request"] != id);
    let from = earlier.len().saturating_sub(MAX_EARLIER);
    let me = s.id().to_string();
    let mut allows = all(s, brief, "allow")?;
    allows.retain(|a| a["agent"] == me.as_str() && a["off"] != true);
    let known = kinds_of(s, brief)?.documents();
    Ok(job(brief, id, request, &records, &known, &earlier.split_off(from), &allows, &format_date(env.now())))
}

/// Says that this agent stands ready, when what it says of itself has changed.
fn stand(s: &mut Session, brief: &Brief, looks: i64) -> CliResult<()> {
    known(s, brief)?;
    let me = s.id().to_string();
    let want = json!({"id": me, "label": brief.name, "about": brief.about, "looks": looks, "words": brief.takes.is_none(),
        "kinds": brief.takes.as_ref().unwrap_or(&brief.see), "removed": false});
    if get(s, brief, "agent", &me)?.as_ref() != Some(&want) {
        write(s, brief, "agent", want)?;
    }
    Ok(())
}

/// The next request for this agent, claimed: one it already holds, or the oldest that waits.
fn next(env: &mut Env, s: &mut Session, brief: &Brief) -> CliResult<Option<Value>> {
    s.sync_required(env)?;
    known(s, brief)?;
    let me = s.id().to_string();
    let now = env.now();
    let mut held = None;
    let (mut begun, mut waiting) = (Vec::new(), Vec::new());
    for r in all(s, brief, "request")? {
        let late = r["since"].as_str().and_then(parse_date).is_none_or(|t| now - t > LEASE_MS);
        match r["status"].as_str() {
            _ if r["removed"] == true || !brief.is_for(&r) => {}
            Some("done" | "failed") => {}
            // Stopped between the reply and the end: what this agent decided is carried out. Changes it
            // finds there and did not decide are anybody's: the request is answered afresh.
            Some("working") if r["by"] == me.as_str() && is_decided(s, &r)? => begun.push(r),
            Some("working") if !late => {
                if r["by"] == me.as_str() {
                    held = Some(r);
                }
            }
            Some("working") => {
                give_back(s, brief, &r, "agent", true)?;
                if tries(&r) < MAX_TRIES {
                    waiting.push(r);
                }
            }
            _ => waiting.push(r),
        }
    }
    for r in begun {
        match go_on(env, s, brief, &r) {
            // One request that the library refuses keeps no other waiting.
            Err(CliError::Refused { detail, .. }) => {
                eprintln!("colophon agent: {}", crate::words::plain(&format!("{}: {detail}", text(&r, "id"))));
                forget(s, &text(&r, "id"))?;
            }
            done => done?,
        }
    }
    if let Some(r) = held {
        let id = r["id"].as_str().unwrap_or_default();
        return the_job(env, s, brief, id, Some(&r)).map(Some);
    }
    waiting.sort_by_key(|r| r["at"].as_str().map(str::to_string));
    for r in waiting {
        let id = r["id"].as_str().unwrap_or_default().to_string();
        // It may have been taken or called off while the ones before it were tried.
        let Some(r) = get(s, brief, "request", &id)?.filter(|r| r["status"] == "new" && r["removed"] != true) else {
            continue;
        };
        write(s, brief, "request", json!({
            "id": id, "basis": r["basis"], "status": "working", "by": me, "since": format_date(now), "problem": "", "tries": tries(&r) + 1,
        }))?;
        s.sync_required(env)?;
        // Another agent may have claimed it at the same moment: only the first claim counts.
        match get(s, brief, "request", &id)? {
            Some(r) if r["by"] == me.as_str() && r["status"] == "working" => {
                return the_job(env, s, brief, &id, Some(&r)).map(Some);
            }
            _ => {}
        }
    }
    s.sync_required(env)?;
    Ok(None)
}

fn tries(r: &Value) -> i64 {
    r["tries"].as_i64().unwrap_or(0)
}

// The library says what stands in a request, not who decided it: whoever may write requests could put
// changes there, for an agent with a wider key to make. So an agent carries out only what it finds in
// its own folder too, and remembers which of it is made: a person who then puts the old value back is
// not overruled by a second run.

fn decided(s: &Session) -> CliResult<Value> {
    let kept = s.dir.open(false)?.read(DECIDED, 4 << 20)?;
    Ok(kept.and_then(|b| serde_json::from_slice(&b).ok()).filter(Value::is_object).unwrap_or_else(|| json!({})))
}

fn keep_decided(s: &Session, all: &Value) -> CliResult<()> {
    s.dir.open(false)?.write_atomic(DECIDED, all.to_string().as_bytes())
}

fn forget(s: &Session, id: &str) -> CliResult<()> {
    let mut all = decided(s)?;
    if let Some(m) = all.as_object_mut() {
        m.remove(id);
    }
    keep_decided(s, &all)
}

fn digest(changes: &Value) -> CliResult<String> {
    use sha2::{Digest, Sha256};
    let bytes = colophon_core::v05::encoding::canonical(changes).map_err(|e| CliError::local(e.to_string()))?;
    Ok(hex(&Sha256::digest(bytes)))
}

fn is_decided(s: &Session, r: &Value) -> CliResult<bool> {
    let id = r["id"].as_str().unwrap_or_default();
    Ok(r.get("changes").is_some() && decided(s)?[id]["changes"] == digest(&r["changes"])?)
}

/// Puts a claimed request back for another try, or ends it when it was tried often enough. A try is
/// not `counted` when the agent was never reached.
fn give_back(s: &mut Session, brief: &Brief, r: &Value, problem: &str, counted: bool) -> CliResult<()> {
    let now = s.engine.account().now_text();
    if !counted {
        let tries = (tries(r) - 1).max(0);
        return write(s, brief, "request", json!({"id": r["id"], "basis": r["basis"], "status": "new", "since": now, "tries": tries}));
    }
    let end = tries(r) >= MAX_TRIES;
    write(s, brief, "request", if end {
        json!({"id": r["id"], "basis": r["basis"], "status": "failed", "problem": problem, "tries": 0})
    } else {
        json!({"id": r["id"], "basis": r["basis"], "status": "new", "since": now})
    })
}

/// A look at the app with nothing asked.
fn look(env: &mut Env, s: &mut Session, brief: &Brief) -> CliResult<Value> {
    s.sync_required(env)?;
    let id = format!("look.{}", hex(&fresh()?[..6]));
    the_job(env, s, brief, &id, None)
}

fn is_look(id: &str) -> bool {
    id.strip_prefix("look.").is_some_and(|h| h.len() == 12 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// How an agent was reached, and so how far its answer goes.
#[derive(Clone, Copy, Default)]
pub(crate) struct Reach<'a> {
    /// The person lets it save: what they asked for is done. Otherwise everything is offered.
    pub saves: bool,
    /// It may report what the person said to it in a chat of its own, under this name. Its word counts as
    /// theirs only when it also saves. An agent that is handed jobs hears nobody.
    pub hears: Option<&'a str>,
}

/// Takes an answer: judges it on the records as they are now, and writes what comes of it. The
/// decided changes are in the library, in one write, before the first of them is made: a run that
/// stops goes on from there and never asks the agent again.
fn answer(env: &mut Env, s: &mut Session, brief: &Brief, id: &str, given: &Value, reach: Reach) -> CliResult<Value> {
    s.sync_required(env)?;
    let me = s.id().to_string();
    let request = get(s, brief, "request", id)?;
    match &request {
        // `by` names this member, not who came in through it: one that may not save answers only its own look.
        Some(r) if reach.saves && r["status"] == "working" && r["by"] == me.as_str() && r["removed"] != true && !is_decided(s, r)? => {}
        Some(_) => return Err(CliError::refused("notYours", "that request is not waiting for your answer")),
        None if is_look(id) => {}
        None => return Err(CliError::refused("notFound", "there is no such job")),
    }
    // Asked in a chat of the agent's own: the words come with the answer to a look.
    let said = given["said"].as_str().map(str::trim).filter(|t| !t.is_empty());
    let heard = said.zip(reach.hears).filter(|_| request.is_none());
    if said.is_some() && heard.is_none() {
        return Err(CliError::refused("notHeard", "words the person said to the agent go with a job from agent_look"));
    }
    let known = known(s, brief)?;
    let documents = known.documents();
    let (allows, mut earlier) = (all(s, brief, "allow")?, changes(s, brief)?);
    earlier.retain(|c| c["request"] != id);
    let waiting = earlier.iter().filter(|c| c["heard"] == true && c["form"] == "offer" && c.get("answer").is_none()).count();
    let mut now_of: std::collections::BTreeMap<(String, String), Value> = Default::default();
    for kind in &brief.see {
        for r in all(s, brief, kind)? {
            now_of.insert((kind.clone(), r["id"].as_str().unwrap_or_default().to_string()), r);
        }
    }
    let now = format_date(env.now());
    let mut judged = judge(
        brief,
        &Ground {
            job: id,
            agent: &me,
            text: request.as_ref().map(|r| r["text"].as_str().unwrap_or_default()).or(heard.map(|(said, _)| said)),
            record: &|kind, record| now_of.get(&(kind.to_string(), record.to_string())).cloned(),
            allows: &allows,
            earlier: &earlier,
            now: &now,
            kinds: &documents,
            // A look needs nobody's leave but `allow`; only what an agent merely heard, or brings by a way
            // the person did not let save, is never more than offered.
            offers_only: !reach.saves,
            begun: request.as_ref().map_or(&Value::Null, |r| &r["changes"]),
        },
        given,
    )
    .map_err(|why| CliError::refused("unclear", why))?;
    // The rules know the brief; the app's kinds say whether a value fits its field.
    let mut dropped: Vec<Value> = judged.dropped.iter().map(|(n, why)| json!({"change": n, "why": why})).collect();
    judged.changes.retain(|n, c| {
        let kind = c["kind"].as_str().unwrap_or_default();
        let mut payload = c["set"].clone();
        payload["id"] = c["id"].clone();
        let required = documents.iter().find(|d| d["name"] == kind).and_then(|d| d["required"].as_array());
        let whole = c.get("was").is_some()
            || required.is_none_or(|r| r.iter().filter_map(Value::as_str).all(|f| c["set"].get(f).is_some()));
        let fits = whole && known.get(kind).is_some_and(|k| k.check(&payload).is_ok());
        if !fits {
            dropped.push(json!({"change": n.parse::<usize>().unwrap_or(0), "why": "unfit"}));
        }
        fits
    });
    let more = judged.changes.values().filter(|c| c["form"] == "offer").count();
    if heard.is_some() && !reach.saves && waiting + more > colophon_agent::MAX_HEARD_OFFERS {
        return Err(CliError::refused("enough", "too many suggestions would wait for the person's answer in the app"));
    }
    let mut r = json!({"id": id, "status": "working", "by": me, "since": now, "reply": judged.reply, "changes": judged.changes,
        "left": dropped.len()});
    if request.is_none() {
        if judged.changes.is_empty() {
            // Nothing to keep: the agent answers in its own chat.
            return Ok(json!({"ok": true, "job": id, "changes": {}, "dropped": dropped}));
        }
        r["at"] = json!(now);
    }
    if let Some(asked) = &request {
        r["basis"] = asked["basis"].clone();
    }
    if let Some(language) = &judged.language {
        r["language"] = json!(language);
    }
    if let Some((said, by)) = heard {
        r["text"] = json!(said);
        r["heard"] = json!(by);
    }
    if known.get("request").is_none_or(|k| k.check(&r).is_err()) {
        return Err(CliError::refused("unclear", "the answer is too large to keep"));
    }
    let mut all = decided(s)?;
    all[id] = json!({"changes": digest(&r["changes"])?, "made": {}});
    keep_decided(s, &all)?;
    if let Err(e) = write(s, brief, "request", r) {
        forget(s, id)?;
        return Err(e);
    }
    let Some(r) = still_ours(env, s, brief, id)? else {
        return Err(CliError::refused("outdated", "that request was called off or taken by another agent; nothing was changed"));
    };
    let changes = finish(s, brief, &r)?;
    s.sync_active(env)?;
    let mut out = json!({"ok": true, "job": id, "changes": changes, "dropped": dropped});
    if judged.unsaid {
        out["note"] = json!("Part of the reply was left out: it names something that was only offered or dropped. The app tells the person what was done.");
    }
    Ok(out)
}

/// Asked after a write to a request and before anything it says is done: the write counts only if nobody took
/// the request or called it off since the agent read it. None when it doesn't, and then the decision is dropped.
/// What comes after this, while the changes are being written, stops none of them.
fn still_ours(env: &mut Env, s: &mut Session, brief: &Brief, id: &str) -> CliResult<Option<Value>> {
    s.sync_required(env)?;
    let me = s.id().to_string();
    let r = get(s, brief, "request", id)?.filter(|r| r["status"] == "working" && r["by"] == me.as_str() && r["removed"] != true);
    match r {
        Some(r) if is_decided(s, &r)? => Ok(Some(r)),
        _ => forget(s, id).map(|()| None),
    }
}

/// Carries out what this agent decided before it was stopped.
fn go_on(env: &mut Env, s: &mut Session, brief: &Brief, r: &Value) -> CliResult<()> {
    let since = format_date(env.now());
    write(s, brief, "request", json!({"id": r["id"], "basis": r["basis"], "status": "working", "since": since}))?;
    match still_ours(env, s, brief, &text(r, "id"))? {
        Some(r) => finish(s, brief, &r).map(drop),
        None => Ok(()),
    }
}

/// Carries out a request's decided changes and closes it. Doing it twice does nothing more.
fn finish(s: &mut Session, brief: &Brief, r: &Value) -> CliResult<Value> {
    let mut changes = r["changes"].clone();
    let id = text(r, "id");
    let known = kinds_of(s, brief)?.documents();
    let mut all = decided(s)?;
    let heads: Vec<String> = changes.as_object().into_iter().flatten().filter(|(_, c)| c["form"] == "done").map(|(n, _)| n.clone()).collect();
    let mut left = r["left"].as_i64().unwrap_or(0);
    for head in heads {
        let mut parts: Vec<(String, Value)> =
            colophon_agent::item(&r["changes"], &head).into_iter().map(|(n, c)| (n.to_string(), c.clone())).collect();
        // A record is put away after all else that is written into it.
        parts.sort_by_key(|(_, c)| c["set"][brief.put_away()] == true);
        let whole: Vec<(&str, &Value)> = parts.iter().map(|(n, c)| (n.as_str(), c)).collect();
        let mut made: Vec<(Value, &Value)> = Vec::new();
        for (n, c) in &parts {
            // Made before this run stopped: this answer's own, and taken back with the rest.
            if let Some(wrote) = all[&id]["made"].get(n) {
                made.push((wrote.clone(), c));
            } else {
                let (kind, record) = (text(c, "kind"), text(c, "id"));
                let now = get(s, brief, &kind, &record)?;
                // Someone may have changed the record since, and the app's own rules may say no: then none of
                // it is done, and the person sees that.
                let made_it = match apply(c, now.as_ref(), brief.put_away()) {
                    Some(fields) => write(s, brief, &kind, fields.clone()).map(|_| Some(fields)).map_err(|e| e.detail().to_string()),
                    // It stood already, by someone else's hand: not this answer's to take back.
                    None if colophon_agent::stands_in(&whole, c, now.as_ref(), brief.put_away()) => Ok(None),
                    None => Err("the record was changed meanwhile".into()),
                };
                match made_it {
                    Ok(None) => {}
                    Ok(Some(fields)) => {
                        if !all[&id]["made"].is_object() {
                            all[&id]["made"] = json!({});
                        }
                        all[&id]["made"][n] = fields.clone();
                        keep_decided(s, &all)?;
                        made.push((fields, c));
                    }
                    Err(e) => {
                        eprintln!("colophon agent: {}: {}", one_line(&text(c, "label")), crate::words::plain(&e.to_string()));
                        take_back(s, brief, &known, &made)?;
                        for (n, _) in &parts {
                            changes[n]["form"] = json!("refused");
                            left += 1;
                        }
                        break;
                    }
                }
            }
        }
    }
    write(s, brief, "request", json!({"id": r["id"], "basis": r["basis"], "status": "done", "changes": changes, "left": left}))?;
    forget(s, &id)?;
    Ok(changes)
}

/// Takes back the parts of an item that were just written, the last first, when a later one could not be: only the
/// fields that were written, and only where nobody changed them since.
fn take_back(s: &mut Session, brief: &Brief, known: &[Value], made: &[(Value, &Value)]) -> CliResult<()> {
    for (wrote, c) in made.iter().rev() {
        let kind = text(c, "kind");
        let now = get(s, brief, &kind, &text(c, "id"))?;
        if let Some(mut fields) = now.and_then(|now| undo(c, &now, known, brief.put_away())) {
            if let Some(m) = fields.as_object_mut().filter(|_| c.get("was").is_some()) {
                m.retain(|f, _| f == "id" || wrote.get(f).is_some());
            }
            write(s, brief, &kind, fields)?;
        } else if colophon_agent::lasts(c, known, brief.put_away()) {
            eprintln!("colophon agent: {}: a part that can't be undone was made, and the rest was refused", one_line(&text(c, "label")));
        }
    }
    Ok(())
}

fn text(v: &Value, field: &str) -> String {
    v[field].as_str().unwrap_or_default().to_string()
}

/// The agent could not answer: the request waits for another try.
fn give_up(env: &mut Env, s: &mut Session, brief: &Brief, id: &str, problem: &str, counted: bool) -> CliResult<()> {
    let me = s.id().to_string();
    if let Some(r) = get(s, brief, "request", id)? {
        if r["status"] == "working" && r["by"] == me.as_str() && !is_decided(s, &r)? {
            give_back(s, brief, &r, problem, counted)?;
            s.sync_active(env)?;
            return Ok(());
        }
    }
    Err(CliError::refused("notYours", "that request is not waiting for your answer"))
}

// ---------------------------------------------------------------------------------------------
// MCP: the agent comes in and asks.

/// The tools an agent gets instead of the member's own. One that may only suggest takes no request
/// the person wrote in the app: it would keep it from an agent that can do it.
pub(crate) fn tools(reach: Reach) -> Vec<Spec> {
    let spec = |name: &str, description: &str, properties: Value, required: Value| Spec {
        name: name.into(),
        description: description.into(),
        input_schema: json!({"type": "object", "additionalProperties": false, "properties": properties, "required": required}),
        effect: Some(Effect::Write),
    };
    let text = json!({"type": "string"});
    let mut all = vec![
        spec(
            "agent_next",
            "Take the next request a person wrote in this app. The answer is a job with its own instructions, or null when \
             nothing waits. Answer it with agent_answer.",
            json!({}),
            json!([]),
        ),
        spec(
            "agent_look",
            "Look at the app. Do this when the person asks you for something here, in your own chat with them, or to offer \
             something that helps now when nobody asked. The answer is a job with its own instructions. Answer it with \
             agent_answer when there is something to change; otherwise there is nothing to close.",
            json!({}),
            json!([]),
        ),
        spec(
            "agent_answer",
            "Answer a job. The app checks each change: what the person asked for is done, the rest is offered to them. The result says what \
             became of each; the app tells the person, so nothing needs correcting.",
            json!({"job": text, "reply": text,
                   "said": {"type": "string", "description": "Only when the person asked for this here, in your chat with them, and only \
                            with a job from agent_look: their own words, exactly. Quote from them. Never put words in their mouth; \
                            leave it out when it is your idea."},
                   "changes": {"type": "array", "items": {"type": "object"},
                   "description": "As the job's \"answer\" schema says."}}),
            json!(["job", "reply", "changes"]),
        ),
        spec("agent_give_up", "Hand a job back: the request waits for another try.", json!({"job": text}), json!(["job"])),
        spec(
            "agent_take",
            "Make one change that was only offered. Only when the person said yes to exactly that change: they pressed the button of a \
             card that shows it, or told you so here. `change` is the request's id, a dot, and the change's place in it (`job.0`).",
            json!({"change": text}),
            json!(["change"]),
        ),
    ];
    if !reach.saves {
        all.retain(|t| matches!(t.name.as_str(), "agent_look" | "agent_answer"));
    } else if reach.hears.is_none() {
        all.retain(|t| t.name != "agent_take");
    }
    all
}

/// [`tools`] for a chat app: named with the app's section (`garden__agent_look`), as relays know a tool's section by its
/// name. A brief has one section, and the agent reaches no other.
pub(crate) fn chat_tools(brief: &Brief, reach: Reach) -> Vec<Spec> {
    let own = tools(reach);
    let named = |name: &str| format!("{}__{name}", brief.namespace);
    // The descriptions name the tools as the chat app sees them, without dots.
    let told = |text: &str| own.iter().fold(text.to_string(), |t, o| t.replace(&o.name, &chat_name(&named(&o.name))));
    own.iter().map(|t| Spec { name: named(&t.name), description: told(&t.description), ..t.clone() }).collect()
}

/// The agent's own name for a tool that a chat app calls; None for one that isn't the agent's, or names
/// another section or none: a relay counts a tool by its section.
pub(crate) fn from_chat_tool<'t>(brief: &Brief, tool: &'t str) -> Option<&'t str> {
    let (_, name) = tool.split_once("__").filter(|(section, _)| *section == brief.namespace)?;
    matches!(name, "agent_next" | "agent_look" | "agent_answer" | "agent_give_up" | "agent_take").then_some(name)
}

/// A call to one of [`tools`].
pub(crate) fn mcp_call(env: &mut Env, s: &mut Session, brief: &Brief, tool: &str, input: &Value, reach: Reach) -> Called {
    let id = input["job"].as_str().unwrap_or_default();
    if !tools(reach).iter().any(|t| t.name == tool) {
        return Called::refused("outOfScope", "that needs leave to save in this section");
    }
    let done = match tool {
        "agent_next" => next(env, s, brief).map(|job| json!({"ok": true, "job": job})),
        "agent_look" => look(env, s, brief).map(|job| json!({"ok": true, "job": job})),
        "agent_answer" => answer(env, s, brief, id, input, reach),
        "agent_give_up" => give_up(env, s, brief, id, "agent", true).map(|()| json!({"ok": true})),
        "agent_take" => s
            .sync_required(env)
            .and_then(|_| say(env, s, brief, "take", input["change"].as_str().unwrap_or_default(), Some(reach.hears.unwrap_or("agent"))))
            .map(|r| r.value),
        _ => return Called::Unknown,
    };
    match done {
        Ok(v) => Called::Reply(v),
        Err(e) => Called::Failed(e.to_json()),
    }
}

/// Opens a member for an agent that comes in over MCP.
pub(crate) fn ready(env: &mut Env, s: &mut Session, brief: &Brief) -> CliResult<()> {
    s.sync_required(env)?;
    // When it comes is up to it: a request is called unattended after two days.
    stand(s, brief, 86_400)?;
    s.sync_active(env).map(drop)
}

fn serve_stdio(env: &mut Env, wanted: Option<&str>, brief: Brief, hears: bool) -> CliResult<Reply> {
    let mut session = crate::relay::open_reading(env, select_member(&env.root, wanted)?)?;
    ready(env, &mut session, &brief)?;
    let tools = MemberTools { env, session, synced_ms: None, agent: Some(brief), hears };
    crate::mcp::run(&mut crate::mcp::Server::new(tools), std::io::stdin().lock(), std::io::stdout().lock())?;
    // Standard output carries only protocol messages.
    std::process::exit(0)
}

// ---------------------------------------------------------------------------------------------
// Doors: the job goes to the agent.

enum Door {
    Command(Vec<String>),
    Claude,
    Url { url: String, secret: Vec<u8> },
    Wake { url: String, secret: Vec<u8> },
    Routine { url: String, token: String },
}

impl Door {
    fn read(o: &Opts) -> CliResult<Door> {
        let file = |k: &str| o.get(k).ok_or_else(|| usage(format!("this door needs {k} <0600 file>")));
        let mut doors = Vec::new();
        if let Some(c) = o.get("--command") {
            doors.push(Door::Command(vec!["/bin/sh".into(), "-c".into(), c.into()]));
        }
        if o.has("--claude") {
            doors.push(Door::Claude);
        }
        if let Some(url) = o.get("--url") {
            doors.push(Door::Url { url: url.into(), secret: secret(file("--secret-file")?)? });
        }
        if let Some(url) = o.get("--wake") {
            doors.push(Door::Wake { url: url.into(), secret: secret(file("--secret-file")?)? });
        }
        if let Some(url) = o.get("--routine") {
            doors.push(Door::Routine { url: url.into(), token: crate::relay::read_token(file("--token-file")?)? });
        }
        match doors.len() {
            1 => Ok(doors.remove(0)),
            _ => Err(usage("agent run takes one of --command, --claude, --url, --wake or --routine")),
        }
    }

    /// Whether the door only says that something waits.
    fn only_wakes(&self) -> bool {
        matches!(self, Door::Wake { .. } | Door::Routine { .. })
    }

    /// Hands over a job and brings back the answer.
    fn ask(&self, job: &Value, now: i64) -> CliResult<Value> {
        match self {
            Door::Command(argv) => {
                let out = pipe(argv, job.to_string().as_bytes())?;
                read_answer(&out)
            }
            Door::Claude => {
                // "@" in a prompt makes Claude Code read a file of that name; "\u0040" is the same letter in JSON.
                let input = job.to_string().replace('@', "\\u0040");
                let argv: Vec<String> = [
                    "claude", "-p", "--output-format", "json", "--json-schema", &job["answer"].to_string(), "--system-prompt",
                    "Your job is the JSON on standard input. Follow its `instructions`.", "--tools", "", "--strict-mcp-config",
                    "--setting-sources", "", "--no-session-persistence",
                ]
                .iter()
                .map(|s| s.to_string())
                .collect();
                let said = read_answer(&pipe(&argv, input.as_bytes())?)?;
                if said["is_error"] == true {
                    return Err(CliError::transport(format!("Claude: {}", said["result"].as_str().unwrap_or("no answer"))));
                }
                match said.get("structured_output") {
                    Some(v) if v.is_object() => Ok(v.clone()),
                    _ => read_answer(said["result"].as_str().unwrap_or_default().as_bytes()),
                }
            }
            Door::Url { url, secret } => {
                let name = if job["request"].is_null() { "app.look" } else { "request.waiting" };
                read_answer(&post(url, secret, name, job, job["job"].as_str().unwrap_or_default(), now)?)
            }
            Door::Wake { .. } | Door::Routine { .. } => Err(CliError::local("a wake brings no answer")),
        }
    }

    /// Says that a request waits, and no more: the words stay in the library.
    fn wake(&self, brief: &Brief, id: &str, now: i64) -> CliResult<()> {
        match self {
            Door::Wake { url, secret } => {
                post(url, secret, "request.waiting", &json!({"namespace": brief.namespace, "request": id}), id, now).map(drop)
            }
            Door::Routine { url, token } => {
                let text = format!(
                    "A request waits for {} in {}. Call agent_next on its MCP server, do the job it gives you with agent_answer, and \
                     repeat until the job is null.",
                    brief.name, brief.namespace
                );
                let headers = vec![
                    ("Authorization".into(), format!("Bearer {token}")),
                    ("Content-Type".into(), "application/json".into()),
                    ("anthropic-version".into(), "2026-10-21".into()),
                ];
                send(url, headers, json!({"text": text}).to_string().into_bytes(), now).map(drop)
            }
            _ => Err(CliError::local("this door brings the whole job")),
        }
    }
}

/// A `whsec_` secret from a 0600 file.
fn secret(path: &str) -> CliResult<Vec<u8>> {
    let text = crate::relay::read_token(path)?;
    text.strip_prefix("whsec_")
        .and_then(|b| STANDARD.decode(b).ok())
        .filter(|b| (24..=64).contains(&b.len()))
        .ok_or_else(|| usage("--secret-file holds whsec_ and 24 to 64 bytes in base64"))
}

/// The Standard Webhooks signature of a message.
fn signature(secret: &[u8], id: &str, at: i64, body: &[u8]) -> CliResult<String> {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret).map_err(|e| CliError::local(e.to_string()))?;
    mac.update(format!("{id}.{at}.").as_bytes());
    mac.update(body);
    Ok(format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes())))
}

fn post(url: &str, secret: &[u8], name: &str, data: &Value, id: &str, now: i64) -> CliResult<Vec<u8>> {
    let body = json!({"eventId": id, "name": name, "timestamp": format_date(now), "data": data}).to_string().into_bytes();
    let at = now / 1000;
    let headers = vec![
        ("Content-Type".into(), "application/json".into()),
        ("webhook-id".into(), id.to_string()),
        ("webhook-timestamp".into(), at.to_string()),
        ("webhook-signature".into(), signature(secret, id, at, &body)?),
    ];
    send(url, headers, body, now)
}

fn send(url: &str, headers: Vec<(String, String)>, body: Vec<u8>, now: i64) -> CliResult<Vec<u8>> {
    let req = HttpRequest { method: Method::Post, url: url.into(), headers, body };
    let r = HttpTransport::with_deadline(true, ANSWER).send(&req).map_err(CliError::transport)?;
    match r.status {
        200..=299 => Ok(r.body),
        429 | 502..=504 => Err(CliError::wait("The agent is busy.", now, retry_after(&r).unwrap_or(60))),
        status => Err(CliError::local(format!("the agent answered {status}"))),
    }
}

fn read_answer(bytes: &[u8]) -> CliResult<Value> {
    serde_json::from_slice(bytes).map_err(|_| CliError::refused("unclear", "the agent's answer is not JSON"))
}

/// Runs a program with `input` on standard input and gives what it printed, within [`ANSWER`].
fn pipe(argv: &[String], input: &[u8]) -> CliResult<Vec<u8>> {
    use std::process::{Command, Stdio};
    let failed = |e: std::io::Error| CliError::local(format!("{}: {e}", argv[0]));
    let mut child = Command::new(&argv[0])
        .args(&argv[1..])
        // The agent works from the job alone: not in this folder, and without what names the key.
        .current_dir(std::env::temp_dir())
        .env_remove("COLOPHON_HOME")
        .env_remove("COLOPHON_MEMBER")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(failed)?;
    let (stdin, stdout) = (child.stdin.take(), child.stdout.take());
    let input = input.to_vec();
    std::thread::spawn(move || {
        if let Some(mut to) = stdin {
            let _ = to.write_all(&input);
        }
    });
    let (done, out) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut said = Vec::new();
        if let Some(from) = stdout {
            let _ = from.take(MAX_ANSWER + 1).read_to_end(&mut said);
        }
        let _ = done.send(said);
    });
    let started = Instant::now();
    let said = out.recv_timeout(ANSWER);
    let long = said.as_ref().is_ok_and(|s| s.len() as u64 > MAX_ANSWER);
    let status = loop {
        match child.try_wait().map_err(failed)? {
            Some(status) => break Some(status),
            None if long || said.is_err() || started.elapsed() > ANSWER => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    // Local, not transport: the program was reached, so this counts as a try.
    match (status, said) {
        _ if long => Err(CliError::local("the agent's answer is too long")),
        // Claude Code says why it failed on standard output.
        (Some(s), Ok(said)) if s.success() || said.first() == Some(&b'{') => Ok(said),
        (Some(s), _) => Err(CliError::local(format!("the agent's program ended with {s}"))),
        (None, _) => Err(CliError::local("the agent gave no answer in time")),
    }
}

/// `6h`, `30m`, `20s`, `1d` in seconds.
pub(crate) fn seconds(text: &str) -> CliResult<i64> {
    let bad = || usage(format!("{text} is not a time: give 20s, 30m, 6h or 1d"));
    let unit = match text.chars().last() {
        Some('s') => 1,
        Some('m') => 60,
        Some('h') => 3_600,
        Some('d') => 86_400,
        _ => return Err(bad()),
    };
    text[..text.len() - 1].parse::<i64>().ok().filter(|n| (1..=10_000).contains(n)).map(|n| n * unit).ok_or_else(bad)
}

fn run(env: &mut Env, wanted: Option<&str>, o: &Opts, brief: &Brief) -> CliResult<Reply> {
    let door = Door::read(o)?;
    let every = o.get("--every").map_or(Ok(20), seconds)?;
    let looks = o.get("--look").map(seconds).transpose()?;
    if door.only_wakes() && looks.is_some() {
        return Err(usage("--look needs a door that brings the answer back; an agent on MCP calls agent_look itself"));
    }
    let mut s = crate::join::open(env, select_member(&env.root, wanted)?)?;
    let mut worked = Vec::new();
    let mut stood = false;
    let mut wait = every as u64;
    loop {
        match round(env, &mut s, brief, &door, every, looks, &mut stood) {
            Ok(done) => {
                wait = every as u64;
                if o.has("--once") {
                    worked.extend(done);
                    return Ok(ok(json!({"ok": true, "jobs": worked}), format!("{} jobs.", worked.len())));
                }
            }
            Err(e) if o.has("--once") => return Err(e),
            // The key was removed or ended: nothing will change by itself.
            Err(e) if e.exit_code() == crate::error::EXIT_NOT_JOINED => return Err(e),
            Err(e) => {
                env.say(&format!("colophon agent: {}", e.detail()));
                // An agent that is away for a moment must not use up a request's tries.
                wait = (wait * 2).min(600);
            }
        }
        (env.sleep)(wait * 1_000);
    }
}

/// Whether a round that ended this way was a try at the request. An agent that wasn't reached made none, and neither did
/// one whose answer couldn't be judged because the app's kinds have changed: the request waits as it did before.
fn a_try(e: &CliError) -> bool {
    !matches!(e, CliError::Transport { .. }) && e.reason() != "kinds"
}

/// A job handed to an agent that this member's owner runs: it does what a request asks, and hears nobody.
fn handed() -> Reach<'static> {
    Reach { saves: true, hears: None }
}

/// One round: every waiting request, then a look when one is due.
fn round(
    env: &mut Env,
    s: &mut Session,
    brief: &Brief,
    door: &Door,
    every: i64,
    looks: Option<i64>,
    stood: &mut bool,
) -> CliResult<Vec<Value>> {
    let folder = s.dir.open(false)?;
    let mut memory: Value = folder
        .read(MEMORY, 1 << 20)?
        .and_then(|b| serde_json::from_slice(&b).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    let mut done = Vec::new();
    if door.only_wakes() {
        s.sync_required(env)?;
        let mut woken = Map::new();
        for r in all(s, brief, "request")? {
            let id = r["id"].as_str().unwrap_or_default();
            if r["removed"] == true || !brief.is_for(&r) || !matches!(r["status"].as_str(), None | Some("new")) {
                continue;
            }
            // Once for each try: a request that comes back waiting is worth another call.
            if memory["woken"][id] != tries(&r) {
                door.wake(brief, id, env.now())?;
                done.push(json!({"job": id, "woken": true}));
            }
            woken.insert(id.to_string(), json!(tries(&r)));
            memory["woken"] = json!(woken);
            folder.write_atomic(MEMORY, memory.to_string().as_bytes())?;
        }
        return Ok(done);
    }
    if !*stood {
        s.sync_required(env)?;
        stand(s, brief, every)?;
        *stood = true;
    }
    while let Some(job) = next(env, s, brief)? {
        let id = job["job"].as_str().unwrap_or_default();
        match door.ask(&job, env.now()).and_then(|a| answer(env, s, brief, id, &a, handed())) {
            Ok(v) => done.push(v),
            // Called off, or another agent's by now: on to the next.
            Err(e) if matches!(e.reason(), "outdated" | "notYours") => done.push(json!({"ok": false, "job": id, "reason": e.reason()})),
            Err(e) => {
                give_up(env, s, brief, id, if e.reason() == "unclear" { "unclear" } else { "agent" }, a_try(&e))?;
                return Err(e);
            }
        }
    }
    if let Some(looks) = looks {
        let now = env.now();
        if memory["looked"].as_i64().is_none_or(|t| now - t >= looks * 1_000) {
            let job = look(env, s, brief)?;
            // Nothing new since the last look: nothing to think about.
            use sha2::{Digest, Sha256};
            let seen = hex(&Sha256::digest(job["records"].to_string().as_bytes()));
            let new = memory["seen"] != seen;
            memory["looked"] = json!(now);
            memory["seen"] = json!(seen);
            folder.write_atomic(MEMORY, memory.to_string().as_bytes())?;
            if new {
                let id = job["job"].as_str().unwrap_or_default();
                let given = door.ask(&job, now)?;
                done.push(answer(env, s, brief, id, &given, handed())?);
            }
        }
    }
    Ok(done)
}

// ---------------------------------------------------------------------------------------------
// The person's side, as an app would do it.

fn show(env: &mut Env, wanted: Option<&str>, brief: &Brief) -> CliResult<Reply> {
    let mut s = acting(env, wanted)?;
    let agents = all(&mut s, brief, "agent")?;
    let mut requests = all(&mut s, brief, "request")?;
    requests.retain(|r| r["removed"] != true);
    for r in &mut requests {
        let looks = agents.iter().filter(|a| colophon_agent::serves(a, r)).filter_map(|a| a["looks"].as_i64()).max();
        let waited = r["since"].as_str().or(r["at"].as_str()).and_then(parse_date).map(|t| env.now() - t);
        r["stands"] = json!(colophon_agent::standing(r["status"].as_str(), waited, looks));
    }
    let changes = changes(&mut s, brief)?;
    let mut said = String::new();
    for r in &requests {
        let asked = r["text"].as_str().unwrap_or(if r.get("about").is_some() { "(about a record)" } else { "(nobody asked)" });
        let came = match (text(r, "stands").as_str(), colophon_agent::outcome(&r["changes"])) {
            ("done", "done") => "done".to_string(),
            ("done", "offered") => "nothing is changed yet, this is suggested".to_string(),
            ("done", _) => "nothing was changed".to_string(),
            (stands, _) => stands.to_string(),
        };
        let asked = match r["heard"].as_str() {
            Some(by) => format!("{asked}  (said in {by})"),
            None => asked.to_string(),
        };
        said.push_str(&format!("{asked}\n  {came}. {}\n", text(r, "reply")));
        for c in changes.iter().filter(|c| c["request"] == r["id"] && !c["with"].is_u64()) {
            let how = c["answer"].as_str().unwrap_or(if c["form"] == "done" { "done" } else { "offered" });
            // What a yes would pass over is read before it is given: the words a change hangs on, on its own line.
            let only = |c: &Value| {
                let on = c["condition"].as_str().map(|w| format!(", only if: {:?}", one_line(w))).unwrap_or_default();
                if c["lasting"] == true { on + ", can't be undone" } else { on }
            };
            said.push_str(&format!("  {how}: {}{}  ({})\n", one_line(&text(c, "label")), only(c), text(c, "ref")));
            // One yes makes every part, so every part is shown.
            for part in changes.iter().filter(|p| p["request"] == r["id"] && p["with"].as_u64().is_some_and(|h| text(c, "ref").ends_with(&format!(".{h}")))) {
                let what = Some(text(part, "label")).filter(|l| !l.is_empty()).unwrap_or_else(|| format!("{} {}", text(part, "kind"), part["set"]));
                said.push_str(&format!("    with it: {}{}\n", one_line(&what), only(part)));
            }
        }
    }
    Ok(ok(json!({"ok": true, "agents": agents, "requests": requests, "changes": changes}), said.trim_end().to_string()))
}

/// `area` and `play`: a document is checked and shown. Neither opens a library.
fn shown(verb: &str, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, if verb == "area" { &["--page"] } else { &["--area"] }, &[])?;
    let [path] = o.positionals.as_slice() else {
        return Err(usage(if verb == "area" { "agent area <area.json> [--page <ui://…>]" } else { "agent play <showcase.json> --area <area.json>" }));
    };
    let document = read_file(path)?;
    if verb == "area" {
        rule("area", &json!({"area": document})).map_err(|e| usage(format!("{path}: {e}")))?;
        let tools = rule("areaTools", &json!({"area": document, "page": o.get("--page")})).map_err(usage)?;
        let library = document["library"].as_str().map(|l| format!(", works in {l}")).unwrap_or_default();
        let mut said = format!("{} ({}{library})\n", one_line(&text(&document, "name")), text(&document, "section"));
        for tool in tools.as_array().into_iter().flatten() {
            said.push_str(&format!("  {}\n    {}\n", text(tool, "name"), one_line(&text(tool, "description"))));
        }
        for (action, c) in document["controls"].as_object().into_iter().flatten().filter(|(_, c)| c["who"] == "person") {
            said.push_str(&format!("  {action}: only the person, in the app\n    {}\n", one_line(&text(c, "label"))));
        }
        return Ok(ok(json!({"ok": true, "area": document, "tools": tools}), said.trim_end().to_string()));
    }
    let area = o.get("--area").ok_or_else(|| usage("agent play needs --area <file>"))?;
    let read = rule("area", &json!({"area": read_file(area)?})).map_err(|e| usage(format!("{area}: {e}")))?;
    let played = rule("play", &json!({"area": read, "showcase": document})).map_err(|e| usage(format!("{path}: {e}")))?;
    let said = format!("Sample: {}\n{}", one_line(&text(&played, "name")), frames(&played));
    Ok(ok(with_ok(played), said))
}

fn with_ok(mut answer: Value) -> Value {
    answer["ok"] = json!(true);
    answer
}

/// What a program behind `mcp --through` asks of a rule. All that reaches it came through a chat app, which can't show who
/// pressed: every press is the agent's, no answer is the person's own, and nobody ticked a card, whatever the program says.
fn through_a_chat_app(name: &str, mut input: Value) -> Result<Value, String> {
    if name == "accept" {
        return Ok(json!({"ok": false, "why": "personOnly"}));
    }
    if name == "press" && input.is_object() {
        input["by"] = json!("agent");
    }
    if name == "replay" {
        for step in input.get_mut("steps").and_then(Value::as_array_mut).into_iter().flatten().filter(|s| s.is_object()) {
            step["by"] = json!("agent");
        }
        if let Some(input) = input.as_object_mut() {
            input.remove("agents");
        }
    }
    rule(name, &input)
}

/// The frames of a showcase or a replay, for a terminal.
fn frames(shown: &Value) -> String {
    let mut out = String::new();
    for f in shown["frames"].as_array().into_iter().flatten() {
        let say = one_line(&text(f, "say"));
        if f["place"] == 0 {
            out.push_str(&format!("  {say}\n"));
            continue;
        }
        let who = if f["by"] == "person" { "the person" } else { "the agent" };
        let at = f["control"].as_str().map(|c| format!(" [{c}]")).unwrap_or_default();
        let state = match f["state"].as_str() {
            Some("reported") => format!(": {} says the person said yes", f["heard"].as_str().map_or("the agent".into(), one_line)),
            Some(state) => format!(": {state}"),
            None => String::new(),
        };
        out.push_str(&format!("{}/{} {who}: {}{at}{state}\n", f["place"], f["of"], one_line(&text(f, "label"))));
        if !say.is_empty() {
            out.push_str(&format!("    {say}\n"));
        }
        if f["lasting"] == true {
            out.push_str("    This can't be undone.\n");
        }
        for part in f["parts"].as_array().into_iter().flatten() {
            let before = part.get("before").map(|b| format!("{b} -> ")).unwrap_or_default();
            out.push_str(&format!("    {} {}: {}\n", text(part, "kind"), text(part, "id"), one_line(&format!("{before}{}", part["after"]))));
        }
        if f["parts"].is_null() {
            for c in f["changed"].as_array().into_iter().flatten() {
                out.push_str(&format!("    changes {} {}\n", one_line(&text(c, "kind")), one_line(&text(c, "id"))));
            }
        }
    }
    for left in shown["leftOut"].as_array().into_iter().flatten() {
        out.push_str(&format!("One change can't be shown ({}): {}\n", left["place"].as_str().unwrap_or("no place"), text(left, "why")));
    }
    out.trim_end().to_string()
}

/// What an agent did for a request, read from the library as this computer has it. Nothing is written.
fn replay(env: &mut Env, wanted: Option<&str>, brief: &Brief, area: Option<&str>, id: &str) -> CliResult<Reply> {
    let area = area
        .map(|path| rule("area", &json!({"area": read_file(path)?})).map_err(|e| usage(format!("{path}: {e}"))))
        .transpose()?;
    let mut s = acting(env, wanted)?;
    let request = get(&mut s, brief, "request", id)?.ok_or_else(|| CliError::refused("notFound", "there is no such request"))?;
    let changes = request.get("changes").filter(|c| !c.is_null()).cloned().unwrap_or(json!({}));
    let mut answers = Map::new();
    for r in rows(&mut s, brief, "answer")? {
        if let Some(place) = r["id"].as_str().and_then(|a| a.strip_prefix(id)?.strip_prefix('.')) {
            let mut answer = flat("answer", &r);
            answer["author"] = r["updated"]["author"].clone();
            answers.insert(place.to_string(), answer);
        }
    }
    // What one of them wrote is not the person's own word.
    let mut agents: Vec<Value> = all(&mut s, brief, "agent")?.iter().map(|a| a["id"].clone()).collect();
    agents.extend(request.get("by").filter(|b| !b.is_null()).cloned());
    let known = kinds_of(&mut s, brief)?;
    let mut records = json!({});
    for c in changes.as_object().into_iter().flatten().map(|(_, c)| c) {
        let (kind, id) = (text(c, "kind"), text(c, "id"));
        // A request is a record too, and may name what isn't there.
        if known.get(&kind).is_none() {
            continue;
        }
        if let Some(record) = get(&mut s, brief, &kind, &id)? {
            records[kind][id] = record;
        }
    }
    let input = json!({"changes": changes, "answers": answers, "agents": agents, "records": records, "area": area, "remove": brief.put_away(), "kinds": known.documents()});
    let replayed = rule("replay", &input).map_err(|e| CliError::refused("malformed", &e))?;
    let said = Some(frames(&replayed)).filter(|f| !f.is_empty()).unwrap_or_else(|| "Nothing was changed or offered.".into());
    let mut out = with_ok(replayed);
    out["request"] = json!(id);
    Ok(ok(out, said))
}

/// A text of the model's on one line of the terminal, so that it can't pass for a line of this program's.
fn one_line(text: &str) -> String {
    crate::words::plain(&text.split_whitespace().collect::<Vec<_>>().join(" "))
}

fn respond(env: &mut Env, wanted: Option<&str>, brief: &Brief, verb: &str, id: &str) -> CliResult<Reply> {
    let mut s = acting(env, wanted)?;
    say(env, &mut s, brief, verb, id, None)
}

/// The records some changes are about, as they are now.
fn records_of(s: &mut Session, brief: &Brief, parts: &[(&str, &Value)]) -> CliResult<std::collections::BTreeMap<(String, String), Value>> {
    let mut out = std::collections::BTreeMap::new();
    for (_, c) in parts {
        let (kind, id) = (text(c, "kind"), text(c, "id"));
        if let Some(r) = get(s, brief, &kind, &id)? {
            out.insert((kind, id), r);
        }
    }
    Ok(out)
}

/// What the person says to one change: here, or as the chat app named in `heard` reports it.
fn say(env: &mut Env, s: &mut Session, brief: &Brief, verb: &str, id: &str, heard: Option<&str>) -> CliResult<Reply> {
    let c = changes(s, brief)?.into_iter().find(|c| c["ref"] == id);
    let c = c.ok_or_else(|| CliError::refused("notFound", "there is no such change"))?;
    let request = get(s, brief, "request", &text(&c, "request"))?.unwrap_or_default();
    let place = id.rsplit('.').next().unwrap_or_default();
    let parts = colophon_agent::item(&request["changes"], place);
    if parts.is_empty() {
        return Err(CliError::refused("notFound", "that change goes with another: answer the first one"));
    }
    if verb != "decline" && !parts.iter().all(|(_, c)| brief.covers(c)) {
        return Err(CliError::refused("notAllowed", "that change writes something this agent may not touch"));
    }
    if heard.is_some() && (c["form"] != "offer" || c["answer"] == "declined" || c["answer"] == "undone") {
        return Err(CliError::refused("answered", "that is not an open offer; the person can still take it in the app"));
    }
    let known = kinds_of(s, brief)?.documents();
    let lasts = |c: &Value| colophon_agent::lasts(c, &known, brief.put_away());
    if verb == "take" && heard.is_some() && parts.iter().any(|(_, c)| lasts(c)) {
        return Err(CliError::refused("lasting", "that can't be undone, so the person says yes to it in the app"));
    }
    let now = records_of(s, brief, &parts)?;
    let record = |kind: &str, id: &str| now.get(&(kind.to_string(), id.to_string())).cloned();
    let take = colophon_agent::take(&request["changes"], place, &record, &known, brief.put_away());
    let standing = take.as_ref().is_some_and(Vec::is_empty);
    // Taken before, and put away by hand since: only the person brings it back.
    if heard.is_some() && c["answer"] == "accepted" && !standing {
        return Err(CliError::refused("answered", "that was taken before and changed since; the person can take it again in the app"));
    }
    let put_back = colophon_agent::put_back(&request["changes"], place, &record, &known, brief.put_away());
    let (writes, said) = match (verb, take, put_back) {
        // Done by hand meanwhile: nothing to write, and the agent learns it was welcome.
        ("take", Some(writes), _) => (writes, "accepted"),
        ("take", None, _) => {
            return Err(CliError::refused("moved", "the record was changed since this was offered; nothing was changed"));
        }
        ("decline", _, _) if !standing => (Vec::new(), "declined"),
        ("undo", _, Some(writes)) => (writes, "undone"),
        ("undo", _, None) if parts.iter().any(|(_, c)| {
            lasts(c) && c["quiet"] != true && colophon_agent::stands_in(&parts, c, record(&text(c, "kind"), &text(c, "id")).as_ref(), brief.put_away())
        }) =>
        {
            return Err(CliError::refused("lasting", "the app's own rules know no way back from that change; it was said when it was offered"));
        }
        _ => return Err(CliError::refused("answered", "that change does not stand that way now")),
    };
    let wrote = !writes.is_empty();
    let mut made: Vec<(Value, &Value)> = Vec::new();
    for (kind, fields) in writes {
        if let Err(e) = write(s, brief, &kind, fields.clone()) {
            // An undo that stops goes on when it is asked for again: the first part is put back last.
            if verb == "take" {
                if let Err(e) = take_back(s, brief, &known, &made) {
                    eprintln!("colophon agent: a part that was made could not be taken back: {}", crate::words::plain(&e.to_string()));
                }
            }
            return Err(e);
        }
        // Two parts may write different fields of one record: a part is the one that set these.
        let of = |c: &Value| c["kind"] == kind.as_str() && c["id"] == fields["id"];
        let sets = |c: &Value| fields.as_object().is_some_and(|m| m.iter().all(|(f, v)| f == "id" || c["set"].get(f) == Some(v)));
        let part = parts.iter().find(|(_, c)| of(c) && sets(c)).or_else(|| parts.iter().find(|(_, c)| of(c)));
        if let Some(c) = part.map(|(_, c)| *c) {
            made.push((fields, c));
        }
    }
    let mut answer = json!({"id": id, "answer": said});
    // Who reported it stays beside the word, until the person says something themselves.
    if heard.is_some() || c["answerHeard"].as_str().is_some_and(|h| !h.is_empty()) {
        answer["heard"] = json!(heard.unwrap_or_default());
    }
    write(s, brief, "answer", answer)?;
    s.sync_active(env)?;
    Ok(ok(json!({"ok": true, "change": id, "answer": said, "wrote": wrote}), format!("{said}: {}", c["label"].as_str().unwrap_or_default())))
}

/// A standing permission. The kind takes one only from an owner's own device, so no agent gives itself more.
fn allow(env: &mut Env, wanted: Option<&str>, brief: &Brief, o: &Opts) -> CliResult<Reply> {
    let mut s = acting(env, wanted)?;
    if !s.engine.account().is_controller_member(s.id()) {
        let (me, library) = (s.id().to_string(), s.member.account.clone());
        return Err(CliError::refused("notGranted", &format!(
            "only a device marked as an owner's may allow this. On the computer with the library's key: \
             `colophon members link {me} --project {library}`, then `colophon members link {me} --proof <the line it prints>`",
        )));
    }
    let kind = o.get("--kind").ok_or_else(|| usage("agent allow needs --kind <kind>"))?;
    let fields: Vec<&str> = o.get("--fields").ok_or_else(|| usage("agent allow needs --fields a,b"))?.split(',').map(str::trim).collect();
    if fields.iter().any(|f| !brief.touch.get(kind).is_some_and(|t| t.contains(*f))) {
        return Err(usage(format!("the brief does not let the agent touch that field of {kind}")));
    }
    let agents = all(&mut s, brief, "agent")?;
    let named: Vec<&Value> = agents.iter().filter(|a| o.get("--agent").is_none_or(|n| a["id"] == n || a["label"] == n)).collect();
    let [agent] = named.as_slice() else {
        return Err(usage("say which agent with --agent <id>; agent show lists them"));
    };
    let mut v = json!({"id": format!("{}.{kind}", agent["id"].as_str().unwrap_or_default()), "agent": agent["id"], "kind": kind,
        "fields": fields, "make": o.has("--make"), "off": o.has("--off")});
    if let Some(until) = o.get("--until") {
        v["until"] = json!(format_date(env.now() + seconds(until)? * 1_000));
    }
    write(&mut s, brief, "allow", v.clone())?;
    s.sync_active(env)?;
    let text = format!("{} {} {kind}: {}.", agent["label"].as_str().unwrap_or_default(),
        if o.has("--off") { "no longer changes unasked" } else { "may now change unasked" }, fields.join(", "));
    Ok(ok(json!({"ok": true, "allow": v}), text))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_webhook_is_signed_as_the_standard_says() {
        // The example of the Standard Webhooks specification's own libraries.
        let secret = STANDARD.decode("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").unwrap();
        let body = br#"{"test": 2432232314}"#;
        assert_eq!(
            signature(&secret, "msg_p5jXN8AQM9LWM0D4loKWxJek", 1_614_265_330, body).unwrap(),
            "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
        );
    }

    #[test]
    fn an_agent_that_hears_nobody_has_no_yes_to_report() {
        let has = |reach| tools(reach).iter().any(|t| t.name == "agent_take");
        assert!(!has(Reach { saves: true, hears: None }), "a job runner or a plain command");
        assert!(!has(Reach { saves: false, hears: Some("Chat") }), "a chat app that may not save");
        assert!(has(Reach { saves: true, hears: Some("Chat") }));
    }

    #[test]
    fn an_area_and_a_showcase_need_no_library() {
        let cases = concat!(env!("CARGO_MANIFEST_DIR"), "/../colophon-agent/conformance");
        let (area, show) = (format!("{cases}/area-list.json"), format!("{cases}/showcase-list.json"));
        let run = |argv: &[&str]| {
            let mut env = Env::process(std::path::PathBuf::from("/nowhere/colophon"), false);
            cli(&mut env, None, &argv.iter().map(|a| a.to_string()).collect::<Vec<_>>())
        };
        let r = run(&["area", &area, "--page", "ui://kitchen/list.html"]).unwrap();
        assert_eq!(r.value["tools"][0]["_meta"]["ui"]["resourceUri"], "ui://kitchen/list.html");
        assert_eq!((&r.value["tools"][1]["name"], r.value["tools"].as_array().map(Vec::len)), (&json!("kitchen__suggest_item"), Some(2)));
        assert!(r.text.unwrap().contains("accept_ticked: only the person, in the app"));
        let r = run(&["play", &show, "--area", &area]).unwrap();
        assert_eq!((&r.value["sample"], &r.value["frames"][5]["records"]["item"]["milk"]["count"]), (&json!(true), &json!(2)));
        let said = r.text.unwrap();
        assert!(said.starts_with("Sample: One yes for several changes\n  A sample shopping list."), "{said}");
        assert!(said.contains("5/5 the person: Add the ticked ones [list.accept]\n"), "{said}");
        let input = format!("{}/pressed-{}.json", std::env::temp_dir().display(), std::process::id());
        let read: Value = serde_json::from_str(&std::fs::read_to_string(&area).unwrap()).unwrap();
        std::fs::write(&input, json!({"area": read, "by": "agent", "action": "accept_ticked"}).to_string()).unwrap();
        assert_eq!(run(&["rule", "press", &input]).unwrap().value, json!({"ok": false, "why": "personOnly"}));
        assert!(matches!(run(&["rule", "no such rule", &input]), Err(CliError::Usage(_))));
        assert_eq!(through_a_chat_app("press", json!({"area": read, "by": "person", "action": "accept_ticked"})).unwrap()["why"], "personOnly");
        assert!(through_a_chat_app("replay", json!({"area": read, "steps": [{"by": "person", "action": "accept_ticked"}]})).is_err());
        let story = json!({"changes": {"0": {"form": "offer", "kind": "item", "id": "milk", "label": "Milk", "set": {"count": 2}, "was": {"count": 1}}}, "kinds": [],
            "records": {"item": {"milk": {"count": 2}}}, "agents": ["helper"], "answers": {"0": {"answer": "accepted", "author": "phone"}}});
        let first = |answer: Value| (answer["frames"][0]["state"].clone(), answer["frames"][0]["by"].clone());
        assert_eq!(first(rule("replay", &story).unwrap()), (json!("taken"), json!("person")));
        assert_eq!(first(through_a_chat_app("replay", story).unwrap()), (json!("reported"), json!("agent")));
        assert_eq!(through_a_chat_app("accept", json!({"ticked": ["0"]})).unwrap(), json!({"ok": false, "why": "personOnly"}));
        let said = frames(&json!({"frames": [{"place": 1, "of": 1, "by": "agent", "label": "Fern: watered", "state": "reported", "heard": "Chat"}]}));
        assert_eq!(said, "1/1 the agent: Fern: watered: Chat says the person said yes");
        std::fs::remove_file(&input).unwrap();
        for wrong in [&["rule", "press"][..], &["area", &show], &["area", &area, "--page", "https://a.example"], &["area", &area, "--area", &area], &["area"],
            &["play", &show], &["play", &area, "--area", &area], &["play", &show, "--area", &format!("{cases}/area-links.json")],
            &["replay", "r1"], &["replay", "--brief", &area]] {
            assert!(matches!(run(wrong), Err(CliError::Usage(_))), "{wrong:?}");
        }
    }

    #[test]
    fn kinds_that_do_not_fit_say_so() {
        let brief = Brief::read(&serde_json::from_str(include_str!("../tests/agent/brief.json")).unwrap()).unwrap();
        let app: Vec<Value> = serde_json::from_str(include_str!("../tests/agent/app.kinds.json")).unwrap();
        let with = |change: &dyn Fn(&mut Vec<Value>)| {
            let mut all = app.clone();
            all.extend(kinds());
            change(&mut all);
            all.sort_by_key(|k| k["name"].as_str().map(str::to_string));
            usable(&brief, all).map(drop).map_err(|e| (e.reason().to_string(), e.detail().to_string()))
        };
        assert_eq!(with(&|_| ()), Ok(()));
        let newer = |r: Result<(), (String, String)>| r.is_err_and(|(reason, why)| reason == "kinds" && why.contains("update colophon"));
        assert!(newer(with(&|k| (k[1]["version"], k[1]["rules"]) = (json!(2), json!({"never": ["place"]})))));
        assert!(newer(with(&|k| k[1]["language"] = json!(2))));
        assert_eq!(with(&|k| drop(k.remove(1))).unwrap_err().0, "kinds");
        assert!(!a_try(&usable(&brief, vec![]).unwrap_err()) && a_try(&CliError::refused("unclear", "")));
        // Broken where the agent touches nothing.
        assert_eq!(with(&|k| k[2]["fields"] = json!([])).unwrap_err().0, "kinds");
    }

    #[test]
    fn a_program_answers_or_says_why_not() {
        let sh = |c: &str| pipe(&["/bin/sh".into(), "-c".into(), c.into()], b"{\"a\":1}");
        assert_eq!(sh("cat").unwrap(), b"{\"a\":1}");
        assert!(sh("exit 3").is_err());
        assert_eq!(seconds("6h").unwrap(), 21_600);
        assert!(seconds("6").is_err() && seconds("").is_err() && seconds("0s").is_err());
    }
}
