//! The Model Context Protocol layer every member serves its tools through: `colophon mcp` on
//! standard input, `colophon mcp --relay` and `--http`, and every app answering chat apps through
//! the gateway. One copy, so a chat app sees the same tools, names, schemas and outcomes whoever
//! serves them (docs/agent-access.md §5).
//!
//! JSON-RPC 2.0, one message at a time. The server answers `initialize`, `ping`, `tools/list` and
//! `tools/call`, and takes the `notifications/initialized` notification; every other notification
//! is ignored.
//!
//! - **Outcomes.** A call's outcome is a text content block holding exactly the JSON `colophon
//!   call` prints, and the same value as `structuredContent`. A refusal by the core or the home
//!   (and any other failure of the call itself) is `isError: true` with the failure's JSON, reason
//!   code included. JSON-RPC errors are only for messages that are not JSON-RPC, unknown methods,
//!   bad parameters and unknown tool names.
//! - **Request IDs.** A call is repeatable when it carries a request ID in
//!   `params._meta["colophon/requestId"]`. The JSON-RPC `id` is never used as a request ID: it
//!   names a message, not an intent.
//! - **Now or later.** [`Server::handle`] answers at once through a [`Surface`]. A host whose
//!   session is asynchronous (an app) uses [`Server::begin`], runs the [`PendingCall`] through its
//!   own session, and passes the outcome to [`Server::finish`].
//! - **Pairings.** [`pairing_tools`] is what a chat app paired through the gateway may see: reads,
//!   and, when the pairing may propose, every operation as a proposal; never a write. A pairing that
//!   may save ([`super::Allowed::save`]) saves through an app's standing agent (`colophon agent mcp`),
//!   whose rules keep the person's words and what was there before with each change.
//! - **Names.** Chat apps and relays take letters, digits and `_`, and Claude at most [`CHAT_NAME`] characters: one
//!   other name can cost a person the whole connection. So a pairing is offered `reading.saved__items` as
//!   `reading_saved__items` ([`chat_names`]), and the device finds the tool in its own list ([`from_chat`]). The
//!   tool's own name is taken too. Agents on the computer itself see the tools' own names.
use crate::domain::{Effect, Spec};
use serde_json::{json, Map, Value};

/// The protocol versions served, newest first. A client asking for one of them gets it; any other
/// request is answered with the newest.
pub const PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// The `_meta` key that carries a call's request ID.
pub const REQUEST_ID_META: &str = "colophon/requestId";

/// JSON-RPC: not JSON.
pub const PARSE_ERROR: i64 = -32700;
/// JSON-RPC: not a request (or too large, or a batch).
pub const INVALID_REQUEST: i64 = -32600;
/// JSON-RPC: no such method.
pub const METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC: bad parameters, or an unknown tool name.
pub const INVALID_PARAMS: i64 = -32602;

/// The outcome of a tool call.
#[derive(Clone, Debug, PartialEq)]
pub enum Called {
    /// The name does not resolve to a tool this server offers.
    Unknown,
    /// The call's reply: the JSON `colophon call` prints (`{"ok": true, "tool", "result", …}`).
    Reply(Value),
    /// The call failed: the failure's JSON (`{"ok": false, "reason", "detail", …}`).
    Failed(Value),
}

impl Called {
    /// A refusal with a reason code and a detail.
    pub fn refused(reason: &str, detail: &str) -> Self {
        Self::Failed(json!({"ok": false, "reason": reason, "detail": detail}))
    }
}

/// What a server serves: the tools to list, and calls answered at once.
pub trait Surface {
    /// The tools to list.
    fn list(&mut self) -> Vec<Spec>;
    /// Call a tool.
    fn call(&mut self, tool: &str, input: Value, request_id: Option<&str>) -> Called;
    /// What the list just given leaves out, and why: a sentence for each ([`ChatNames::left_out`]).
    fn left_out(&mut self) -> Vec<String> {
        Vec::new()
    }
}

/// A `tools/call` waiting for its outcome ([`Server::begin`]).
#[derive(Clone, Debug, PartialEq)]
pub struct PendingCall {
    /// The JSON-RPC `id` the answer carries.
    pub id: Value,
    /// The tool's full name (`namespace__name`).
    pub tool: String,
    /// The tool's input object.
    pub input: Value,
    /// The request ID from `_meta`, if any.
    pub request_id: Option<String>,
}

/// What a message needs ([`Server::begin`]).
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    /// Answered: the response to send, or none (a notification, a response, a blank message).
    Done(Option<Value>),
    /// A tool call for the host to make, then [`Server::finish`].
    Call(PendingCall),
}

/// A JSON-RPC error answer.
pub fn error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn answer(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

/// A listed tool as MCP describes it: its name and schema; the effect in the description, in
/// `annotations` (`readOnlyHint`) and in `_meta["colophon/effect"]`.
pub fn tool_json(spec: &Spec) -> Value {
    let effect = spec.effect.unwrap_or(Effect::Read);
    let (word, note) = match effect {
        Effect::Read => ("read", "reads this member's copy and changes nothing"),
        Effect::Write => ("write", "applied at once, signed as this agent"),
        Effect::Propose => (
            "propose",
            "a proposal: applied only when a person accepts it",
        ),
    };
    let mut annotations = json!({
        "readOnlyHint": effect == Effect::Read,
        "openWorldHint": false,
    });
    if effect != Effect::Read {
        // A call without a request ID writes again; with one, it is answered from the ledger.
        annotations["idempotentHint"] = json!(false);
    }
    if effect == Effect::Propose {
        annotations["destructiveHint"] = json!(false);
    }
    json!({
        "name": spec.name,
        "description": format!("{} ({word}: {note})", spec.description),
        "inputSchema": spec.input_schema,
        "annotations": annotations,
        "_meta": {"colophon/effect": word},
    })
}

/// A call's outcome as an MCP tool result: the reply, or the failure with `isError`.
pub fn call_result(outcome: Result<&Value, &Value>) -> Value {
    let (value, is_error) = match outcome {
        // A write stored here whose publication failed still happened: not an error, and
        // `published: false` says so.
        Ok(v) => (v.clone(), false),
        Err(e) => (e.clone(), true),
    };
    json!({
        "content": [{"type": "text", "text": colophon_law::evidence::canonical(&value)}],
        "structuredContent": value,
        "isError": is_error,
    })
}

/// The tools a chat app paired through the gateway may call, from the device's own list: every
/// read, and, when the pairing may propose, every operation as a proposal (applied only when a
/// person accepts it); never a write. `namespaces`, when given, limits them to those served.
pub fn pairing_tools(device: &[Spec], propose: bool, namespaces: Option<&[String]>) -> Vec<Spec> {
    device
        .iter()
        .filter(|s| {
            let ns = s.name.split("__").next().unwrap_or_default();
            namespaces.is_none_or(|n| n.iter().any(|x| x == ns))
        })
        .filter_map(|s| match s.effect.unwrap_or(Effect::Read) {
            Effect::Read => Some(s.clone()),
            Effect::Write | Effect::Propose if propose => Some(Spec {
                effect: Some(Effect::Propose),
                ..s.clone()
            }),
            _ => None,
        })
        .collect()
}

/// The name after its section of the tool that suggests a list.
const LIST_TOOL: &str = "suggest";

/// For each section where `offered` suggests something, a tool that suggests several changes at once
/// ([`crate::v05::account::Account::plan_list`]). One for each section, because a relay knows a tool's section by its
/// name: this one reaches no other. None where the section has a tool of that name. Only for a 1.0 library.
pub fn list_tools(offered: &[Spec]) -> Vec<Spec> {
    let mut out: Vec<Spec> = Vec::new();
    for spec in offered.iter().filter(|s| s.effect == Some(Effect::Propose)) {
        let section = spec.name.split("__").next().unwrap_or_default();
        let name = format!("{section}__{LIST_TOOL}");
        if offered.iter().chain(&out).any(|s| s.name == name) {
            continue;
        }
        out.push(Spec {
            name,
            description: "Suggest several changes in this section at once. The person answers each group with one yes or no: put changes \
                that only make sense together in one group, and every separate change in a group of its own. Nothing is changed \
                until they say yes. If one call can't be, nothing is suggested and `wrong` names every one that can't."
                .into(),
            input_schema: json!({"type": "object", "additionalProperties": false, "required": ["requestId", "groups"], "properties": {
                "requestId": {"type": "string", "pattern": "^[!-~]{1,128}$",
                    "description": "An ID you make up for this list. After a lost or late answer, ask again with the same ID and the same groups: \
                        only what is missing is suggested. Take a new ID for other changes."},
                "title": {"type": "string", "minLength": 1, "maxLength": 80, "description": "A few words that name the list for the person."},
                "groups": {"type": "array", "minItems": 1, "maxItems": 64, "items": {
                    "type": "object", "additionalProperties": false, "required": ["calls"], "properties": {
                        "calls": {"type": "array", "minItems": 1, "maxItems": 64, "items": {
                            "type": "object", "additionalProperties": false, "required": ["tool", "input"], "properties": {
                                "tool": {"type": "string", "description": "The name of a tool of this section that suggests a change."},
                                "input": {"type": "object", "description": "What that tool takes."},
                                "was": {"type": ["object", "null"], "description": "What fields of the record must still hold when the person \
                                    says yes, or null for no record yet."},
                                "ifThere": {"type": "string", "enum": ["skip"], "description": "Leave this one out where the record is there \
                                    already. Not together with `was`."},
                            }}},
                    }}},
            }}),
            effect: Some(Effect::Propose),
        });
    }
    out
}

/// The section of a tool of [`list_tools`] that a chat app calls by `name`.
pub fn list_section(offered: &[Spec], name: &str) -> Option<String> {
    let lists = list_tools(offered);
    let spec = lists.iter().find(|s| s.name == name || chat_name(&s.name) == name)?;
    // As for every tool, a name that means another one first is that one.
    if from_chat(offered, name).is_some() {
        return None;
    }
    spec.name.split("__").next().map(str::to_owned)
}

/// A list asked for with that tool, as [`crate::v05::account::Account::plan_list`] reads it. `own` are the tools of the
/// section: a call may leave the section out of a tool's name, or name it as a chat app is offered it.
pub fn section_list(section: &str, own: &[Spec], mut input: Value, request_id: Option<&str>) -> Value {
    if let (Some(map), Some(id)) = (input.as_object_mut(), request_id) {
        map.entry("requestId").or_insert_with(|| json!(id));
    }
    for group in input.get_mut("groups").and_then(Value::as_array_mut).into_iter().flatten() {
        for call in group.get_mut("calls").and_then(Value::as_array_mut).into_iter().flatten() {
            let Some(tool) = call.get("tool").and_then(Value::as_str) else { continue };
            let name = if tool.contains("__") { tool.to_owned() } else { format!("{section}__{tool}") };
            if let Some(spec) = from_chat(own, &name) {
                call["tool"] = json!(spec.name);
            }
        }
    }
    input
}

/// The longest name a chat app takes for a tool.
pub const CHAT_NAME: usize = 64;

/// How many tools that are left out are named.
const MAX_LEFT_OUT: usize = 20;

/// The `_meta` key of a tool list that says which tools it leaves out, and why.
pub const LEFT_OUT_META: &str = "colophon/leftOut";

/// The name a chat app is offered for a tool.
pub fn chat_name(name: &str) -> String {
    name.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect()
}

/// A tool list as a chat app is offered it.
#[derive(Clone, Debug, Default)]
pub struct ChatNames {
    /// The tools, under names every chat app takes.
    pub tools: Vec<Spec>,
    /// The tools that no such name fits, and why: a sentence for each.
    pub left_out: Vec<String>,
}

/// `tools` under names every chat app takes. A tool is left out where another one would have the same name, unless
/// that is its own name already, and where its name is longer than [`CHAT_NAME`] or doesn't begin with a letter.
pub fn chat_names(tools: &[Spec]) -> ChatNames {
    let mut out = ChatNames::default();
    for tool in tools {
        let name = chat_name(&tool.name);
        let other = tools.iter().find(|t| t.name != tool.name && chat_name(&t.name) == name);
        if name.len() > CHAT_NAME {
            out.left_out.push(format!("{}: chat apps take names of at most {CHAT_NAME} characters", tool.name));
        } else if !name.starts_with(|c: char| c.is_ascii_alphabetic()) {
            out.left_out.push(format!("{}: chat apps take names that begin with a letter", tool.name));
        } else if let Some(other) = other.filter(|_| tool.name != name) {
            out.left_out.push(format!("{}: {} would have the same name, {name}", tool.name, other.name));
        } else {
            out.tools.push(Spec { name, ..tool.clone() });
        }
    }
    // The list goes to the chat app each time: a few sentences say enough.
    let more = out.left_out.len().saturating_sub(MAX_LEFT_OUT);
    if more > 0 {
        out.left_out.truncate(MAX_LEFT_OUT);
        out.left_out.push(format!("and {more} more"));
    }
    for why in &mut out.left_out {
        *why = why.chars().take(300).collect();
    }
    out
}

/// The tool of `tools` that a chat app means by `name`: the one it was offered under it ([`chat_names`]), or the one
/// that has it as its own.
pub fn from_chat<'t>(tools: &'t [Spec], name: &str) -> Option<&'t Spec> {
    if let Some(own) = tools.iter().find(|t| t.name == name) {
        return Some(own);
    }
    let mut meant = tools.iter().filter(|t| chat_name(&t.name) == name);
    meant.next().filter(|_| meant.next().is_none() && name.len() <= CHAT_NAME)
}

/// The protocol state over a [`Surface`].
pub struct Server<S: Surface> {
    surface: S,
    initialized: bool,
}

impl<S: Surface> Server<S> {
    /// A server over `surface`, not initialized.
    pub fn new(surface: S) -> Self {
        Self {
            surface,
            initialized: false,
        }
    }

    /// A server that takes tool calls without an `initialize` first: for a transport where each
    /// message arrives on its own (the gateway's HTTP calls), whose client initialized earlier.
    pub fn initialized(surface: S) -> Self {
        Self {
            surface,
            initialized: true,
        }
    }

    /// Answer one message at once; none for a notification, a response, or a blank message.
    pub fn handle(&mut self, bytes: &[u8]) -> Option<Value> {
        match self.begin(bytes) {
            Step::Done(v) => v,
            Step::Call(c) => {
                let called = self
                    .surface
                    .call(&c.tool, c.input.clone(), c.request_id.as_deref());
                Some(Self::finish(c, called))
            }
        }
    }

    /// Read one message: answered here, or a tool call for the host to make.
    pub fn begin(&mut self, bytes: &[u8]) -> Step {
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Step::Done(None);
        }
        let msg: Value = match serde_json::from_slice(bytes) {
            Ok(v) => v,
            Err(_) => return Step::Done(Some(error(Value::Null, PARSE_ERROR, "not JSON"))),
        };
        let Some(obj) = msg.as_object() else {
            return Step::Done(Some(error(
                Value::Null,
                INVALID_REQUEST,
                "a message is one JSON-RPC object; batches are not taken",
            )));
        };
        let id = obj.get("id").cloned();
        let id_ok = match &id {
            None => true,
            Some(Value::String(_)) => true,
            Some(Value::Number(n)) => n.is_i64() || n.is_u64(),
            Some(_) => false,
        };
        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") || !id_ok {
            let id = if id_ok { id } else { None };
            return Step::Done(Some(error(
                id.unwrap_or(Value::Null),
                INVALID_REQUEST,
                "not a JSON-RPC 2.0 request",
            )));
        }
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            // A response to a request we never sent, or nothing at all.
            let response = obj.contains_key("result") || obj.contains_key("error");
            return Step::Done(match (id, response) {
                (_, true) => None,
                (id, false) => Some(error(
                    id.unwrap_or(Value::Null),
                    INVALID_REQUEST,
                    "a request names its method",
                )),
            });
        };
        let params = obj.get("params");
        if params.is_some_and(|p| !p.is_object()) {
            return Step::Done(id.map(|id| error(id, INVALID_PARAMS, "params is an object")));
        }
        let Some(id) = id else {
            if method == "notifications/initialized" {
                self.initialized = true;
            }
            return Step::Done(None);
        };
        let empty = Map::new();
        let params = params.and_then(Value::as_object).unwrap_or(&empty);
        Step::Done(Some(match method {
            "initialize" => {
                let asked = params.get("protocolVersion").and_then(Value::as_str);
                let version = asked
                    .filter(|v| PROTOCOL_VERSIONS.contains(v))
                    .unwrap_or(PROTOCOL_VERSIONS[0]);
                self.initialized = true;
                answer(
                    id,
                    json!({
                        "protocolVersion": version,
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "colophon", "version": env!("CARGO_PKG_VERSION")},
                    }),
                )
            }
            "ping" => answer(id, json!({})),
            "tools/list" | "tools/call" if !self.initialized => {
                error(id, INVALID_REQUEST, "initialize first")
            }
            "tools/list" => {
                let tools: Vec<Value> = self.surface.list().iter().map(tool_json).collect();
                let mut result = json!({ "tools": tools });
                let left_out = self.surface.left_out();
                if !left_out.is_empty() {
                    result["_meta"] = json!({ LEFT_OUT_META: left_out });
                }
                answer(id, result)
            }
            "tools/call" => return Self::call(id, params),
            _ => error(id, METHOD_NOT_FOUND, &format!("no method `{method}`")),
        }))
    }

    fn call(id: Value, params: &Map<String, Value>) -> Step {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return Step::Done(Some(error(id, INVALID_PARAMS, "tools/call names its tool")));
        };
        let input = match params.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(v @ Value::Object(_)) => v.clone(),
            Some(_) => {
                return Step::Done(Some(error(id, INVALID_PARAMS, "arguments is an object")))
            }
        };
        let request_id = match params.get("_meta") {
            None | Some(Value::Null) => None,
            Some(Value::Object(m)) => match m.get(REQUEST_ID_META) {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(_) => {
                    return Step::Done(Some(error(
                        id,
                        INVALID_PARAMS,
                        "_meta[\"colophon/requestId\"] is a string",
                    )))
                }
            },
            Some(_) => return Step::Done(Some(error(id, INVALID_PARAMS, "_meta is an object"))),
        };
        Step::Call(PendingCall {
            id,
            tool: name.to_string(),
            input,
            request_id,
        })
    }

    /// The answer to a pending call, from its outcome.
    pub fn finish(call: PendingCall, called: Called) -> Value {
        match called {
            Called::Unknown => error(
                call.id,
                INVALID_PARAMS,
                &format!("unknown tool `{}`", call.tool),
            ),
            Called::Reply(v) => answer(call.id, call_result(Ok(&v))),
            Called::Failed(e) => answer(call.id, call_result(Err(&e))),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// One read tool and one write tool; the write refuses a second use of a request ID with
    /// other input, as the core does.
    #[derive(Default)]
    struct Fake {
        calls: Vec<(String, Value, Option<String>)>,
    }
    impl Surface for Fake {
        fn list(&mut self) -> Vec<Spec> {
            vec![
                Spec {
                    name: "notes__notes".into(),
                    description: "The notes.".into(),
                    input_schema: json!({"type": "object"}),
                    effect: Some(Effect::Read),
                },
                Spec {
                    name: "notes__addNote".into(),
                    description: "Add a note.".into(),
                    input_schema: json!({"type": "object", "properties": {"text": {"type": "string"}}}),
                    effect: Some(Effect::Write),
                },
            ]
        }
        fn call(&mut self, tool: &str, input: Value, request_id: Option<&str>) -> Called {
            if !self.list().iter().any(|t| t.name == tool) {
                return Called::Unknown;
            }
            self.calls
                .push((tool.into(), input.clone(), request_id.map(str::to_string)));
            if input["text"] == "refuse" {
                return Called::refused("outOfScope", "not granted");
            }
            Called::Reply(json!({"ok": true, "tool": tool, "result": {"effect": "written"}}))
        }
    }

    fn server() -> Server<Fake> {
        let mut s = Server::new(Fake::default());
        s.handle(br#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#);
        s.handle(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        s
    }

    fn h(s: &mut Server<Fake>, text: &str) -> Value {
        s.handle(text.as_bytes()).unwrap()
    }

    #[test]
    fn the_handshake_names_a_version_and_the_tools_capability() {
        let mut s = Server::new(Fake::default());
        let before = h(&mut s, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
        assert_eq!(before["error"]["code"], INVALID_REQUEST);
        let r = h(
            &mut s,
            r#"{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        );
        assert_eq!(r["id"], "a");
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(r["result"]["capabilities"], json!({"tools": {}}));
        assert_eq!(r["result"]["serverInfo"]["name"], "colophon");
        // A version it does not speak is answered with its newest.
        let r = h(
            &mut s,
            r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
        );
        assert_eq!(r["result"]["protocolVersion"], PROTOCOL_VERSIONS[0]);
        assert!(s
            .handle(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .is_none());
        assert_eq!(
            h(&mut s, r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#),
            json!({"jsonrpc": "2.0", "id": 3, "result": {}})
        );
    }

    #[test]
    fn tools_carry_their_schema_and_effect() {
        let mut s = server();
        let r = h(&mut s, r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
        let tools = r["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0]["name"], "notes__notes");
        assert_eq!(tools[0]["annotations"]["readOnlyHint"], true);
        assert_eq!(tools[0]["_meta"]["colophon/effect"], "read");
        assert_eq!(tools[1]["annotations"]["readOnlyHint"], false);
        assert_eq!(tools[1]["_meta"]["colophon/effect"], "write");
        assert!(tools[1]["description"]
            .as_str()
            .unwrap()
            .starts_with("Add a note. (write:"));
        assert_eq!(
            tools[1]["inputSchema"],
            json!({"type": "object", "properties": {"text": {"type": "string"}}})
        );
    }

    #[test]
    fn a_chat_app_gets_names_it_can_take_and_the_device_finds_its_own() {
        let list = |names: &[&str]| -> Vec<Spec> {
            names.iter().map(|n| Spec { name: (*n).into(), description: String::new(), input_schema: json!({}), effect: None }).collect()
        };
        let offered = |tools: &[Spec]| chat_names(tools).tools.into_iter().map(|t| t.name).collect::<Vec<_>>();
        let tools = list(&["reading.saved__items", "notes__note.put", "garden__re-pot", "agent_next"]);
        assert_eq!(offered(&tools), ["reading_saved__items", "notes__note_put", "garden__re_pot", "agent_next"]);
        for (asked, meant) in [("reading_saved__items", "reading.saved__items"), ("reading.saved__items", "reading.saved__items"), ("garden__re_pot", "garden__re-pot")] {
            assert_eq!(from_chat(&tools, asked).unwrap().name, meant);
        }
        // Only the list decides: nothing is made out of the name.
        assert!(from_chat(&tools, "reading_books__items").is_none() && from_chat(&tools, "reading.saved_items").is_none());

        // The one whose own name it is keeps it. Two that would share a name are both left out, in any order.
        let tools = list(&["reading.saved__items", "reading_saved__items", "a.b.c__x", "a.b_c__x"]);
        assert_eq!(offered(&tools), ["reading_saved__items"]);
        assert_eq!(from_chat(&tools, "reading_saved__items").unwrap().name, "reading_saved__items");
        assert!(from_chat(&tools, "a_b_c__x").is_none());
        assert_eq!(from_chat(&tools, "a.b.c__x").unwrap().name, "a.b.c__x");
        let left_out = chat_names(&tools).left_out;
        assert_eq!(left_out.len(), 3);
        assert_eq!(left_out[0], "reading.saved__items: reading_saved__items would have the same name, reading_saved__items");

        let (fits, long) = (format!("a.b__{}", "x".repeat(59)), format!("a.b__{}", "x".repeat(60)));
        let tools = list(&[&fits, &long]);
        assert_eq!(offered(&tools), [chat_name(&fits)]);
        assert!(from_chat(&tools, &chat_name(&long)).is_none() && chat_names(&tools).left_out[0].contains("at most 64"));
        let tools = list(&["9lives__x", "_a__b", ".a__b", "a__b"]);
        assert_eq!((offered(&tools), chat_names(&tools).left_out.len()), (vec!["a__b".to_string()], 3));
        let many: Vec<String> = (0..30).map(|n| format!("{n}__{}", "x".repeat(120))).collect();
        let left_out = chat_names(&list(&many.iter().map(String::as_str).collect::<Vec<_>>())).left_out;
        assert!(left_out.len() == 21 && left_out[20] == "and 10 more" && left_out.iter().all(|w| w.len() <= 300));
    }

    #[test]
    fn a_call_answers_with_the_cli_json_and_a_refusal_is_a_tool_error() {
        let mut s = server();
        let r = h(
            &mut s,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"notes__addNote","arguments":{"text":"hi"},"_meta":{"colophon/requestId":"r-1"}}}"#,
        );
        let result = &r["result"];
        assert_eq!(result["isError"], false);
        let text = result["content"][0]["text"].as_str().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(text).unwrap(),
            json!({"ok": true, "result": {"effect": "written"}, "tool": "notes__addNote"})
        );
        assert_eq!(
            serde_json::from_str::<Value>(text).unwrap(),
            result["structuredContent"]
        );
        assert_eq!(s.surface.calls[0].2.as_deref(), Some("r-1"));
        // Without `_meta`, no request ID: never the JSON-RPC id.
        h(
            &mut s,
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"notes__addNote","arguments":{"text":"x"}}}"#,
        );
        assert_eq!(s.surface.calls[1].2, None);
        // A refusal is a result with isError and the reason code, not a JSON-RPC error.
        let r = h(
            &mut s,
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"notes__addNote","arguments":{"text":"refuse"}}}"#,
        );
        assert!(r.get("error").is_none());
        assert_eq!(r["result"]["isError"], true);
        assert_eq!(r["result"]["structuredContent"]["reason"], "outOfScope");
        assert_eq!(r["result"]["structuredContent"]["ok"], false);
        // No arguments is an empty object.
        h(
            &mut s,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"notes__notes"}}"#,
        );
        assert_eq!(s.surface.calls[3].1, json!({}));
    }

    #[test]
    fn protocol_mistakes_are_jsonrpc_errors() {
        let mut s = server();
        let code = |s: &mut Server<Fake>, t: &str| h(s, t)["error"]["code"].as_i64().unwrap();
        assert_eq!(code(&mut s, "{"), PARSE_ERROR);
        assert_eq!(code(&mut s, "[]"), INVALID_REQUEST);
        assert_eq!(
            code(&mut s, r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#),
            INVALID_REQUEST
        );
        assert_eq!(code(&mut s, r#"{"id":1,"method":"ping"}"#), INVALID_REQUEST);
        assert_eq!(
            code(&mut s, r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#),
            INVALID_REQUEST
        );
        assert_eq!(code(&mut s, r#"{"jsonrpc":"2.0","id":1}"#), INVALID_REQUEST);
        assert_eq!(
            code(
                &mut s,
                r#"{"jsonrpc":"2.0","id":1,"method":"resources/list"}"#
            ),
            METHOD_NOT_FOUND
        );
        assert_eq!(
            code(
                &mut s,
                r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":[1]}"#
            ),
            INVALID_PARAMS
        );
        let call = |args: &str| {
            format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{args}}}"#)
        };
        assert_eq!(code(&mut s, &call("{}")), INVALID_PARAMS);
        assert_eq!(
            code(&mut s, &call(r#"{"name":"notes__deleteNote"}"#)),
            INVALID_PARAMS,
            "not listed"
        );
        assert_eq!(
            code(
                &mut s,
                &call(r#"{"name":"notes__addNote","arguments":[1]}"#)
            ),
            INVALID_PARAMS
        );
        assert_eq!(
            code(
                &mut s,
                &call(r#"{"name":"notes__addNote","_meta":{"colophon/requestId":5}}"#)
            ),
            INVALID_PARAMS
        );
        assert!(s.surface.calls.is_empty(), "nothing was called");
        // Notifications and responses are not answered.
        assert!(s
            .handle(
                br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#
            )
            .is_none());
        assert!(s
            .handle(br#"{"jsonrpc":"2.0","id":5,"result":{}}"#)
            .is_none());
        assert!(s.handle(b"  ").is_none());
    }

    #[test]
    fn a_call_can_be_answered_later_with_the_same_outcome() {
        let mut s = server();
        let body = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"notes__addNote","arguments":{"text":"hi"},"_meta":{"colophon/requestId":"r-1"}}}"#;
        let Step::Call(call) = s.begin(body) else {
            panic!("a tool call")
        };
        assert_eq!(call.tool, "notes__addNote");
        assert_eq!(call.request_id.as_deref(), Some("r-1"));
        assert_eq!(call.input, json!({"text": "hi"}));
        let later = Server::<Fake>::finish(
            call,
            Called::Reply(
                json!({"ok": true, "tool": "notes__addNote", "result": {"effect": "written"}}),
            ),
        );
        let now = h(&mut server(), std::str::from_utf8(body).unwrap());
        assert_eq!(later, now);
        // A message that needs no call is answered by begin itself.
        assert!(matches!(
            s.begin(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#),
            Step::Done(Some(_))
        ));
        // A server for the gateway's per-message transport takes calls without initialize.
        let mut g = Server::initialized(Fake::default());
        assert!(matches!(g.begin(body), Step::Call(_)));
    }

    #[test]
    fn a_pairing_reads_and_proposes_but_never_writes() {
        let device = Fake::default().list();
        let read_only = pairing_tools(&device, false, None);
        assert_eq!(
            read_only
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>(),
            ["notes__notes"]
        );
        let proposing = pairing_tools(&device, true, None);
        assert_eq!(proposing.len(), 2);
        assert_eq!(
            proposing[1].effect,
            Some(Effect::Propose),
            "a write is offered as a proposal"
        );
        let served = vec!["reading.books".to_string()];
        assert!(
            pairing_tools(&device, true, Some(&served)).is_empty(),
            "only the namespaces served"
        );
    }
}
