//! `colophon mcp`: the member's tools over the Model Context Protocol on standard input and
//! output (docs/agent-access.md §5).
//!
//! JSON-RPC 2.0, one message per line. The server answers `initialize`, `ping`, `tools/list`
//! and `tools/call`, and takes the `notifications/initialized` notification; every other
//! notification is ignored. It offers exactly the tools `colophon tools` lists for the member,
//! and calls them through the same path as `colophon call` ([`crate::commands::call_tool`]):
//! names, schemas and outcomes are the CLI's.
//!
//! - **Outcomes.** A call's outcome is a text content block holding exactly the JSON `colophon
//!   call` prints, and the same value as `structuredContent`. A refusal by the core or the home
//!   (and any other failure of the call itself) is `isError: true` with the JSON the CLI prints
//!   for it, reason code included. JSON-RPC errors are only for messages that are not JSON-RPC,
//!   unknown methods, bad parameters and unknown tool names.
//! - **Request IDs.** A call is repeatable when it carries a request ID in
//!   `params._meta["colophon/requestId"]`, as `colophon call --request-id` makes it. Without
//!   one, the call is made as `colophon call` makes it without `--request-id`: no ledger entry.
//!   The JSON-RPC `id` is never used as a request ID: it names a message, not an intent.
//! - **Sync.** The server catches up with the home before it lists the tools and before each
//!   call, and publishes after a write. Only active devices and controllers outside chat
//!   can reuse a recent catch-up for reads. A home's `Retry-After` is honoured as
//!   it is for `call`: a call made while the home asked us to wait is refused `rateLimited`.
//! - **An old copy.** When a newer version wrote something to the library that this one can't
//!   read, reads still answer from the copy here with `notFollowing` in the value (since when,
//!   as of when, how to update), other calls fail with the same words, and standard error says
//!   it when it is first seen and once an hour after. A home that wasn't reached is not that.
//! - **Leaving someone behind.** No call goes ahead with a change some members' versions can't
//!   read: it fails `leavesBehind` with the list, and a person makes the change with the CLI.
//! - **One writer.** The member's lock is taken when the server starts and held until it ends:
//!   on end of input, the session is dropped and the lock released. Killed, the lock is released
//!   with the process; every file is replaced whole, so nothing is left half written.
//! - **Bounds.** A message is at most [`MAX_LINE`] bytes; a longer one is answered with a
//!   JSON-RPC error and skipped without being held in memory. Inputs are then bounded by the
//!   core as for `call`.
//! - **Not let in yet.** A key whose request waits, whose access ended or was removed still
//!   gets a server: `tools/list` offers `library_status`, which says what it waits for, since
//!   when and where a person approves it (with the request line), and every other call is
//!   `isError` with that reason. Each message looks again, so the tools appear once it is in.
//! - **Library tools.** Beside the member's own tools: `library_status`, `library_changes`
//!   (what waits to change and when), `library_homes`, `library_proposals`, `library_requests`
//!   (the devices waiting at the home to be let in), `library_purchases` (no receipts) and `library_conflicts`, all reads. None lets a key in
//!   or changes keys.
//! - Standard output carries only protocol messages. Diagnostics go to standard error.
use crate::agent::Reach;
use crate::commands::{call_tool, publish_write, Report};
use crate::dir::{select_member, MemberDir};
use crate::error::{CliError, CliResult};
use crate::state::MemberFile;
use crate::host::{Env, Reading, Session, MCP_APP};
use colophon_core::domain::{Effect, Spec};
use colophon_core::gateway::mcp::{list_tools, pairing_tools};
use colophon_core::gateway::{GatewayCall, Paired};
use colophon_core::v05::account::Account;
use colophon_core::v05::suggest::ChatApp;
use serde_json::Value;
use std::io::{BufRead, Write};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender};
use std::time::{Duration, Instant};

// The protocol is the core's, shared with every app that answers chat apps through the gateway.
pub use colophon_core::gateway::mcp::{
    call_result, error, tool_json, Called, Server, Step, Surface, INVALID_PARAMS, INVALID_REQUEST,
    METHOD_NOT_FOUND, PARSE_ERROR, PROTOCOL_VERSIONS, REQUEST_ID_META,
};

/// The longest message read: the CLI's input bound plus room for the JSON-RPC envelope.
pub const MAX_LINE: usize = crate::args::MAX_INPUT as usize + 64 * 1024;

/// The member's tools, over its open session (which holds the member's lock).
pub struct MemberTools<'a> {
    /// Where diagnostics, the network and the clock come from.
    pub env: &'a mut Env,
    /// The member's session.
    pub session: Session,
    /// Last catch-up (ms). A device can share it across a short burst of reads.
    pub synced_ms: Option<i64>,
    /// Serve a standing agent's tools for this app instead of the member's own.
    pub agent: Option<colophon_agent::Brief>,
    /// That agent talks with the person itself, and its word on what they said counts (`--save`).
    pub hears: bool,
}

type Job = Box<dyn FnOnce(&mut MemberTools<'_>) + Send>;

/// The member's tools on a thread of their own, for a server that has more to do than wait for the home.
pub struct Library {
    jobs: SyncSender<Job>,
    thread: std::thread::JoinHandle<()>,
}

impl Library {
    /// Moves the session there. `env` makes what it runs with, on that thread.
    pub fn start(
        session: Session,
        agent: Option<colophon_agent::Brief>,
        env: impl FnOnce() -> Env + Send + 'static,
    ) -> Self {
        let (jobs, todo) = sync_channel::<Job>(1);
        let thread = std::thread::spawn(move || {
            let mut env = env();
            let mut member = MemberTools { env: &mut env, session, synced_ms: None, agent, hears: false };
            for job in todo {
                job(&mut member);
            }
        });
        Self { jobs, thread }
    }

    /// Whether it broke off, after which it answers nothing more.
    pub fn ended(&self) -> bool {
        self.thread.is_finished()
    }

    /// Does `work` there and gives its result. Until it is there, `meanwhile` runs about every 20 ms.
    pub fn ask<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut MemberTools<'_>) -> T + Send + 'static,
        meanwhile: &mut dyn FnMut(),
    ) -> CliResult<T> {
        let (done, result) = sync_channel(1);
        let job: Job = Box::new(move |member| {
            let _ = done.send(work(member));
        });
        // The thread only ends by a panic, which has said why on standard error.
        let gone = || CliError::local("the library stopped answering in this server: start it again");
        self.jobs.send(job).map_err(|_| gone())?;
        loop {
            match result.recv_timeout(Duration::from_millis(20)) {
                Ok(v) => return Ok(v),
                Err(RecvTimeoutError::Timeout) => meanwhile(),
                Err(RecvTimeoutError::Disconnected) => return Err(gone()),
            }
        }
    }
}

/// How long a catch-up serves the reads after it. Writes always catch up first.
pub const READ_SYNC_MS: i64 = 5_000;

impl Surface for MemberTools<'_> {
    fn list(&mut self) -> Vec<Spec> {
        if self.agent.is_some() {
            return crate::agent::tools(self.reach(None));
        }
        let _reading = Reading::begin(true);
        if let Err(e) = self.session.sync(self.env) {
            self.env.say(&format!(
                "listing the tools from this machine's copy; the sync failed: {e}"
            ));
        }
        self.session.note_not_following(self.env);
        self.session.tools()
    }

    fn call(&mut self, tool: &str, input: Value, request_id: Option<&str>) -> Called {
        self.dispatch(tool, input, request_id, None)
    }
}

impl MemberTools<'_> {
    /// How far the standing agent goes for whoever calls: a chat app as far as its pairing says, an
    /// agent on this computer as far as the key does.
    fn reach<'a>(&self, chat: Option<&'a GatewayCall>) -> Reach<'a> {
        let ns = self.agent.as_ref().map_or("", |b| &b.namespace);
        match chat {
            Some(call) => Reach { saves: call.from.allowed.saves(ns), hears: Some(&call.from.name) },
            None => Reach { saves: true, hears: self.hears.then_some("agent") },
        }
    }

    /// The tools of a chat app: the reads it was given and, as its pairing allows, suggestions or the
    /// standing agent's work.
    pub(crate) fn offered_to(&mut self, call: &GatewayCall, namespaces: Option<&[String]>) -> Vec<Spec> {
        let allowed = &call.from.allowed;
        let Some(brief) = self.agent.clone() else {
            let mut tools = pairing_tools(&self.list(), allowed.propose, namespaces);
            if self.session.engine.account().founded_in_1_0() {
                tools.extend(list_tools(&tools));
            }
            return tools;
        };
        let _reading = Reading::begin(true);
        if let Err(e) = self.session.sync(self.env) {
            self.env.say(&format!("listing the tools from this machine's copy; the sync failed: {e}"));
        }
        self.session.note_not_following(self.env);
        let mut tools = pairing_tools(&self.session.tools(), false, Some(std::slice::from_ref(&brief.namespace)));
        if allowed.propose || allowed.saves(&brief.namespace) {
            tools.extend(self.agent_for(call));
        }
        tools
    }

    /// The standing agent's tools under the names a chat app gets, as far as its pairing goes; none without an agent.
    pub(crate) fn agent_for(&self, call: &GatewayCall) -> Vec<Spec> {
        self.agent.as_ref().map(|b| crate::agent::chat_tools(b, self.reach(Some(call)))).unwrap_or_default()
    }

    /// [`MemberTools::dispatch`] for a chat app that waits until `end`: the home gets no longer than that.
    pub(crate) fn dispatch_until(
        &mut self,
        end: Instant,
        tool: &str,
        input: Value,
        request_id: Option<&str>,
        chat: (&GatewayCall, Option<&[String]>),
    ) -> Called {
        self.env.transport.until(Some(end));
        let called = self.dispatch(tool, input, request_id, Some(chat));
        self.env.transport.until(None);
        called
    }

    /// Suggests a list for a chat app ([`Session::suggest_list`]) and publishes it once. After `end` nothing more is
    /// signed, and the home gets no longer than that.
    pub(crate) fn suggest(&mut self, end: Option<Instant>, asked: &Value, (call, namespaces): (&GatewayCall, Option<&[String]>)) -> Called {
        if self.agent.is_some() || !call.from.allowed.propose {
            return Called::refused("outOfScope", "this chat app may not suggest changes here");
        }
        self.env.transport.until(end);
        let called = self.suggest_now(end, asked, &call.from, namespaces);
        self.env.transport.until(None);
        called.unwrap_or_else(|e| Called::Failed(e.to_json()))
    }

    fn suggest_now(&mut self, end: Option<Instant>, asked: &Value, from: &Paired, namespaces: Option<&[String]>) -> CliResult<Called> {
        let caught_up = {
            let _reading = Reading::begin(true);
            self.session.sync(self.env)
        };
        if let Err(e) = caught_up {
            self.session.note_not_following(self.env);
            return Err(self.session.why_behind(e));
        }
        self.synced_ms = Some(self.env.now());
        let offered = pairing_tools(&self.session.tools(), true, namespaces);
        let mut in_time = || end.is_none_or(|end| Instant::now() < end);
        let (mut answer, there) = self.session.suggest_list(&chat_app(from), asked, &offered, &mut in_time)?;
        if there {
            answer = publish_write(self.env, &mut self.session, answer).value;
        }
        Ok(if answer["ok"] == false { Called::Failed(answer) } else { Called::Reply(answer) })
    }

    pub(crate) fn dispatch(
        &mut self,
        tool: &str,
        input: Value,
        request_id: Option<&str>,
        chat: Option<(&GatewayCall, Option<&[String]>)>,
    ) -> Called {
        let mut own = None;
        if let Some(brief) = &self.agent {
            let given = |(call, _): (&GatewayCall, _)| call.from.allowed.propose || call.from.allowed.saves(&brief.namespace);
            let of_agent = if chat.is_some() { crate::agent::from_chat_tool(brief, tool) } else { Some(tool) };
            if let Some(tool) = of_agent {
                if !chat.is_none_or(given) {
                    return Called::refused("outOfScope", "this chat app may not call that tool");
                }
                let reach = self.reach(chat.map(|(call, _)| call));
                return crate::agent::mcp_call(self.env, &mut self.session, brief, tool, &input, reach);
            }
            // Beside the agent's tools a chat app only reads, and only this app.
            own = Some([brief.namespace.clone()]);
        }
        let propose = |call: &GatewayCall| own.is_none() && call.from.allowed.propose;
        let chat = chat.map(|(call, served)| (call, own.as_ref().map(|n| n.as_slice()).or(served)));
        // Project only this spec. A refused chat request must not contact the
        // home. A catch-up may narrow the grant, so repeat the check afterwards.
        let offered = |session: &Session| {
            let Some((call, namespaces)) = chat else {
                return session.effect_of(tool);
            };
            let spec = session.tools().into_iter().find(|s| s.name == tool)?;
            pairing_tools(&[spec], propose(call), namespaces).first()?.effect
        };
        let refused = || Called::refused("outOfScope", "this chat app may not call that tool");
        let effect = offered(&self.session);
        if effect.is_none() {
            if chat.is_some() {
                return refused();
            }
            // Unknown built-in grants still reach the member dispatcher.
            if !Account::has_tool(&crate::modules(), tool) {
                return Called::Unknown;
            }
        }
        let now = self.env.now();
        // A delegated reader must see a removal published since its previous call.
        // Keep the short window for bulk reads on a person's own device.
        let reads = effect == Some(Effect::Read);
        let fresh = reads
            && chat.is_none()
            && self.synced_ms.is_some_and(|at| now >= at && now - at < READ_SYNC_MS)
            && is_active_device_or_controller(&self.session, now);
        if !fresh {
            let caught_up = {
                let _reading = Reading::begin(true);
                self.session.sync(self.env).map_err(|e| self.session.why_behind(e))
            };
            match caught_up {
                // A newer version wrote something this one can't read: the copy here still answers
                // reads, and says how old it is.
                Err(CliError::CannotFollow { .. }) if reads => {}
                Err(e) => {
                    self.session.note_not_following(self.env);
                    return Called::Failed(e.to_json());
                }
                Ok(_) => {}
            }
            self.synced_ms = Some(now);
            if chat.is_some() && offered(&self.session).is_none() {
                return refused();
            }
        }
        let from = chat.map(|(call, _)| chat_app(&call.from));
        let _reading = Reading::begin(reads);
        let called = call_tool(self.env, &mut self.session, tool, input, request_id, true, from.as_ref());
        let behind = self.session.note_not_following(self.env);
        match called {
            Ok(mut r) => {
                if let (Some((call, _)), Some(id)) = (chat, r.value["result"]["proposal"].as_str()) {
                    if let Err(e) = crate::relay::note_suggestion(&self.session.dir.path, id, &call.from) {
                        self.env.say(&format!("a suggestion was made, but not who made it: {e}"));
                    }
                }
                if let Some(behind) = behind {
                    r.value["notFollowing"] = behind;
                }
                match r.value["ok"] == false {
                    true => Called::Failed(r.value),
                    false => Called::Reply(r.value),
                }
            }
            Err(e) if e.reason() == "newerFormat" => Called::Failed(self.session.not_following().unwrap_or(e).to_json()),
            Err(e) => Called::Failed(e.to_json()),
        }
    }
}

/// The chat app of a pairing, as its suggestions name it.
fn chat_app(from: &Paired) -> ChatApp<'_> {
    ChatApp { pairing: &from.id, name: Some(&from.name) }
}

// Selecting a second local replica requires the local device surface. An HTTP bearer,
// relay pairing or agent grant is scoped to a single member.
struct LocalTools<'a>(MemberTools<'a>);

// These tools can select local keys for a second library. Offer them on the local
// device surface only. Relay and scoped chat connections cannot select other keys.
// Closing a library is for good, and a review code comes back to whoever asks for the preview:
// a person closes one with `colophon combine --close`.
const COMBINE_STEPS: &[(&str, crate::combine::Step, &str)] = &[
    ("combine_bring_in", crate::combine::Step::BringIn, "Bring records from another local library into this library. The source stays open."),
    ("combine_take_back", crate::combine::Step::TakeBack, "Remove records that were brought into this library from the given source library ID."),
];

pub(crate) fn is_active_device_or_controller(session: &Session, now: i64) -> bool {
    use colophon_core::v05::account::Standing;
    match session.engine.account().me() {
        Standing::Controller(key) => !key.provisional && !key.suspended,
        Standing::Member(m) => {
            m.member.kind == colophon_core::model::MemberKind::Device
                && m.member.revoked_at.is_none()
                && !m.provisional
                && m.expires_ms.is_none_or(|end| now <= end)
        }
        _ => false,
    }
}

/// Tools about the library itself, offered on the local surface beside the member's own: where
/// this key stands, what is waiting to change, the homes, and how suggestions were answered.
const LIBRARY_TOOLS: &[(&str, &str)] = &[
    ("library_status", "Where this key stands in the library: what it may read, change or suggest and until when, changes left, last catch-up, purchases, or what it waits for and where a person approves it."),
    ("library_changes", "What is waiting to change in the library (keys, homes, access) and when each takes effect, and what changed that no key on this computer signed."),
    ("library_homes", "The library's homes, and a change to them that waits, with its date."),
    ("library_proposals", "The suggestions made in the parts of the library this key reads, and how each was answered. `chatApp` is the chat app that made it, under the name it gave itself: its own claim."),
    ("library_requests", "The devices waiting at the library's home to be let in: who asks, what for, its check (the asking device shows the same one), when they asked and when each request ends. Read only: a person lets a device in, or doesn't, on a device of the library or with `colophon approve` / `colophon requests decline`."),
    ("library_purchases", "The purchases the library keeps: which app bought each, what it covers, until when, and whether it is live or ended. No receipt is returned."),
    ("library_conflicts", "What was changed on two devices at once and kept aside (a book's reading plan, a note's text), with each version and who wrote it. A person keeps one in an app or with `colophon conflicts keep`."),
];

fn library_spec(name: &str, description: &str) -> Spec {
    Spec {
        name: name.into(),
        description: description.into(),
        input_schema: serde_json::json!({"type": "object", "additionalProperties": false, "properties": {}}),
        effect: Some(Effect::Read),
    }
}

/// `library_status` for a key that is in: [`crate::commands::access_words`] and the facts behind it.
fn status_of(env: &Env, s: &Session) -> Value {
    let (state, detail) = crate::commands::access_words(&s.member, &s.state, env.now());
    let account = s.engine.account();
    let kept = account
        .declared_namespaces()
        .as_array()
        .into_iter()
        .flatten()
        .any(|d| d["namespace"] == "library.purchases");
    let readable = s.tools().iter().any(|t| t.name.starts_with("library.purchases__"));
    let purchases = match (kept, readable) {
        (false, _) => "This library keeps no purchases.",
        (true, false) => "This library keeps purchases, and this key can't read them.",
        (true, true) => "This library keeps purchases; the library.purchases tools read them.",
    };
    let standing = s.state.standing.clone().unwrap_or(Value::Null);
    serde_json::json!({
        "ok": true, "state": state, "detail": format!("{detail} {purchases}"),
        "label": s.member.label, "library": s.member.account,
        "expiresAt": standing["expires_ms"].as_i64().map(colophon_core::v05::write::format_date),
        "lastSyncAt": s.state.last_sync_ms.map(colophon_core::v05::write::format_date),
        "purchases": {"kept": kept, "readable": readable},
    })
}

/// Why this key is not in the library now: the home refused it (`fault`), or the history or the
/// clock ended its access. None while it is in.
fn access_ended(s: &Session, fault: Option<&CliError>, now: i64) -> Option<CliError> {
    use colophon_core::v05::account::Standing;
    if let Some(e @ CliError::Standing { .. }) = fault {
        return Some(CliError::standing(e.reason(), e.detail()));
    }
    let account = s.engine.account();
    if s.member.controller {
        let current = match account.me() {
            Standing::Controller(key) => !key.suspended,
            _ => crate::second_key::approver_grant(account, s.id()).is_some(),
        };
        return (!current).then(|| CliError::standing("revoked", "This computer's key is no longer a key of the library."));
    }
    let (state, words) = crate::commands::access_words(&s.member, &s.state, now);
    (state != "joined").then(|| CliError::standing(state, &words))
}

impl LocalTools<'_> {
    fn library_call(&mut self, tool: &str) -> Option<Called> {
        let MemberTools { env, session, synced_ms, .. } = &mut self.0;
        if !LIBRARY_TOOLS.iter().any(|(n, _)| *n == tool) {
            return None;
        }
        let _reading = Reading::begin(true);
        let fault = if tool == "library_conflicts" {
            session.sync_required(env).err()
        } else {
            session.sync(env).err()
        };
        // A copy that can't follow any more is still served, marked with its date.
        let behind = session.note_not_following(env);
        let fault = fault.filter(|_| behind.is_none());
        if let (Some(e), "library_conflicts") = (&fault, tool) {
            return Some(Called::Failed(e.to_json()));
        }
        if fault.is_none() {
            *synced_ms = Some(env.now());
        }
        // What the library holds is for a key that is in it now. A copy kept from before the
        // access ended answers nothing but where the key stands.
        let ended = access_ended(session, fault.as_ref(), env.now());
        if tool != "library_status" {
            if let Some(ended) = ended {
                return Some(Called::Failed(ended.to_json()));
            }
        }
        let answer = match tool {
            "library_status" => {
                let mut value = status_of(env, session);
                if let Some(ended) = ended {
                    value["state"] = Value::String(ended.reason().into());
                    value["detail"] = Value::String(ended.detail().into());
                }
                Ok(value)
            }
            "library_changes" => crate::changes::local_keys(env, &session.dir.account)
                .map(|keys| crate::changes::report(session, &keys).0.detailed()),
            "library_homes" => Ok(crate::owner::homes_report(session, None).detailed()),
            "library_requests" => crate::requests::report(env, session).map(Report::detailed),
            "library_purchases" => crate::purchases::report(session).map(Report::detailed),
            "library_conflicts" => crate::conflicts::report(session).map(Report::detailed),
            _ => {
                let all = crate::owner::readable_proposals(session, &session.member.namespaces);
                crate::relay::with_chat_apps(env, &session.member.account, &all).map(|all| serde_json::json!({"ok": true, "proposals": all}))
            }
        };
        let mut value = match answer {
            Ok(value) => value,
            Err(e) => return Some(Called::Failed(e.to_json())),
        };
        if let Some(e) = fault {
            value["syncFault"] = e.to_json();
        }
        if let Some(behind) = behind {
            value["notFollowing"] = behind;
        }
        Some(Called::Reply(value))
    }
}

impl Surface for LocalTools<'_> {
    fn list(&mut self) -> Vec<Spec> {
        let mut tools = self.0.list();
        tools.extend(LIBRARY_TOOLS.iter().map(|(n, d)| library_spec(n, d)));
        tools.push(Spec {
            name:"copy".into(), description:"Make a test copy of this member’s readable records.".into(),
            input_schema:serde_json::json!({"type":"object","required":["from"],"additionalProperties":false,"properties":{"from":{"type":"string"},"expires":{"type":"string"},"dry-run":{"type":"boolean"}}}),
            effect: Some(Effect::Write),
        });
        if !is_active_device_or_controller(&self.0.session, self.0.env.now()) { return tools; }
        for (name, _, description) in COMBINE_STEPS {
            tools.push(Spec {
                name: (*name).into(),
                description: format!("{description} Preview first. Repeat with yes=true and the returned review to apply this step."),
                input_schema: serde_json::json!({"type":"object","required":["from"],"additionalProperties":false,
                    "properties":{"from":{"type":"string"},"into":{"type":"string"},"yes":{"type":"boolean","default":false},"review":{"type":"string","pattern":"^[0-9a-f]{64}$"}}}),
                effect: Some(Effect::Write),
            });
        }
        tools
    }
    fn call(&mut self, tool: &str, input: Value, request_id: Option<&str>) -> Called {
        if let Some(called) = self.library_call(tool) {
            return called;
        }
        if tool == "copy" {
            let options = match serde_json::from_value(input) {
                Ok(opts) => opts, Err(e) => return Called::Failed(crate::error::CliError::Usage(e.to_string()).to_json()),
            };
            return match crate::copy::run(self.0.env, Some(&mut self.0.session), options) {
                Ok(r) => Called::Reply(r.value), Err(e) => Called::Failed(e.to_json()),
            };
        }
        if let Some((_, step, _)) = COMBINE_STEPS.iter().find(|(name, _, _)| *name == tool) {
            if !is_active_device_or_controller(&self.0.session, self.0.env.now()) { return Called::Unknown; }
            let options = match serde_json::from_value(input) {
                Ok(options) => options,
                Err(e) => return Called::Failed(crate::error::CliError::Usage(e.to_string()).to_json()),
            };
            return match crate::combine::run_step(self.0.env, Some(&mut self.0.session), *step, options) {
                Ok(r) => Called::Reply(r.value),
                Err(e) => Called::Failed(e.to_json()),
            };
        }
        self.0.call(tool, input, request_id)
    }
}

/// The local surface, before and after this key is let in. A key that waits, has ended or
/// was removed still gets a server: it lists `library_status`, which says what it waits for
/// and where a person approves it, and every other call is refused with the same words. Each
/// message looks again, so the member's tools appear once the key is let in.
struct Gate<'a> {
    env: Option<&'a mut Env>,
    dir: MemberDir,
    open: Option<LocalTools<'a>>,
    why: Value,
}

impl<'a> Gate<'a> {
    fn try_open(&mut self) -> Option<&mut LocalTools<'a>> {
        if self.open.is_none() {
            let env = self.env.take()?;
            let _reading = Reading::begin(true);
            match crate::join::open(env, self.dir.clone()) {
                Ok(mut session) => {
                    session.name_app(MCP_APP);
                    env.say(&format!(
                        "colophon mcp: `{}` is let in; serving its tools",
                        session.member.name
                    ));
                    self.open = Some(LocalTools(MemberTools { env, session, synced_ms: None, agent: None, hears: false }));
                }
                Err(e) => {
                    self.why = waiting_json(env, &self.dir, &e);
                    self.env = Some(env);
                }
            }
        }
        self.open.as_mut()
    }
}

/// What a key that can't act yet is told: its reason, the words and, while it waits, the line
/// a person approves.
fn waiting_json(env: &Env, dir: &MemberDir, e: &CliError) -> Value {
    let mut v = e.to_json();
    if let Ok(m) = MemberFile::load(dir) {
        if !m.joined {
            if e.reason() == crate::second_key::LET_IN {
                return v;
            }
            if let Ok(raw) = m.request_bytes() {
                v["request"] = Value::String(colophon_core::v05::encoding::encode_base64url(&raw));
            }
        } else if e.exit_code() == crate::error::EXIT_NOT_JOINED {
            let st = crate::state::load(dir).unwrap_or_default();
            v["detail"] = Value::String(crate::commands::access_words(&m, &st, env.now()).1);
        }
    }
    v
}

impl Surface for Gate<'_> {
    fn list(&mut self) -> Vec<Spec> {
        if let Some(tools) = self.try_open() {
            return tools.list();
        }
        vec![library_spec("library_status", LIBRARY_TOOLS[0].1)]
    }
    fn call(&mut self, tool: &str, input: Value, request_id: Option<&str>) -> Called {
        if let Some(tools) = self.try_open() {
            return tools.call(tool, input, request_id);
        }
        let mut v = self.why.clone();
        if tool == "library_status" {
            // The status itself is an answer, not a failure: it says what to wait for.
            v["ok"] = Value::Bool(true);
            v["state"] = v["reason"].clone();
            return Called::Reply(v);
        }
        Called::Failed(v)
    }
}

/// Serve the member `wanted` names over `input` and `output` until `input` ends. A key that is
/// not let in yet (or no longer) is served too, so the chat app sees why instead of a server
/// that won't start (see [`Gate`]).
pub fn serve(
    env: &mut Env,
    wanted: Option<&str>,
    input: impl BufRead,
    output: impl Write,
) -> CliResult<()> {
    let dir = select_member(&env.root, wanted)?;
    env.say(&format!(
        "colophon mcp: serving `{}` on standard input and output",
        dir.name
    ));
    let mut gate = Gate { env: Some(env), dir, open: None, why: Value::Null };
    if gate.try_open().is_none() {
        if let Some(env) = gate.env.as_mut() {
            env.say(&format!(
                "colophon mcp: not let in yet; the library_status tool says why: {}",
                gate.why["detail"].as_str().unwrap_or_default()
            ));
        }
    }
    let mut server = Server::new(gate);
    run(&mut server, input, output)
}

/// One line of input.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    /// A message's bytes, without the line end.
    Text(Vec<u8>),
    /// A message longer than the bound: skipped, nothing of it kept.
    TooLong,
    /// The end of input.
    End,
}

/// Read one line of at most `max` bytes. A longer line is read to its end and dropped as it is
/// read, so memory stays bounded by `max` and the reader's buffer.
pub fn read_line(r: &mut impl BufRead, max: usize) -> std::io::Result<Line> {
    let mut buf = Vec::new();
    let mut over = false;
    loop {
        let avail = r.fill_buf()?;
        if avail.is_empty() {
            return Ok(if over {
                Line::TooLong
            } else if buf.is_empty() {
                Line::End
            } else {
                Line::Text(buf)
            });
        }
        let (chunk, found) = match avail.iter().position(|b| *b == b'\n') {
            Some(i) => (&avail[..i], true),
            None => (avail, false),
        };
        let used = chunk.len() + usize::from(found);
        if !over {
            if buf.len() + chunk.len() > max {
                over = true;
                buf = Vec::new();
            } else {
                buf.extend_from_slice(chunk);
            }
        }
        r.consume(used);
        if found {
            if over {
                return Ok(Line::TooLong);
            }
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(Line::Text(buf));
        }
    }
}

/// Answer messages from `input` on `output`, one per line, until `input` ends. A write that fails
/// (the client went away) ends the server with that failure.
pub fn run<S: Surface>(
    server: &mut Server<S>,
    mut input: impl BufRead,
    mut output: impl Write,
) -> CliResult<()> {
    loop {
        let reply = match read_line(&mut input, MAX_LINE)? {
            Line::End => return Ok(()),
            Line::TooLong => Some(error(
                Value::Null,
                INVALID_REQUEST,
                &format!("a message is at most {MAX_LINE} bytes"),
            )),
            Line::Text(bytes) => server.handle(&bytes),
        };
        if let Some(v) = reply {
            let mut line = crate::words::json(&v);
            line.push('\n');
            output.write_all(line.as_bytes())?;
            output.flush()?;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    /// One read tool (the protocol itself is tested in the core: `gateway::mcp`).
    struct Fake;
    impl Surface for Fake {
        fn list(&mut self) -> Vec<Spec> {
            vec![Spec {
                name: "notes__notes".into(),
                description: "The notes.".into(),
                input_schema: json!({"type": "object"}),
                effect: Some(Effect::Read),
            }]
        }
        fn call(&mut self, _tool: &str, _input: Value, _request_id: Option<&str>) -> Called {
            Called::Reply(json!({"ok": true}))
        }
    }

    #[test]
    fn lines_are_bounded_and_an_oversized_one_is_skipped() {
        let mut r = Cursor::new(b"abc\r\n0123456789\nxy".to_vec());
        assert_eq!(read_line(&mut r, 5).unwrap(), Line::Text(b"abc".to_vec()));
        assert_eq!(read_line(&mut r, 5).unwrap(), Line::TooLong);
        assert_eq!(read_line(&mut r, 5).unwrap(), Line::Text(b"xy".to_vec()));
        assert_eq!(read_line(&mut r, 5).unwrap(), Line::End);
        // Through the server: the oversized message gets an error, the next one an answer.
        let mut s = Server::new(Fake);
        let big = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"pad\":\"{}\"}}\n",
            " ".repeat(MAX_LINE)
        );
        let input = format!("{big}{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}}\n");
        let mut out = Vec::new();
        run(&mut s, Cursor::new(input.into_bytes()), &mut out).unwrap();
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["error"]["code"], INVALID_REQUEST);
        assert_eq!(lines[0]["id"], Value::Null);
        assert_eq!(lines[1]["id"], 2);
    }
}
