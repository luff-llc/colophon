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
//!   call, as `call` does, and publishes after a write. A home's `Retry-After` is honoured as
//!   it is for `call`: a call made while the home asked us to wait is refused `rateLimited`.
//! - **One writer.** The member's lock is taken when the server starts and held until it ends:
//!   on end of input, the session is dropped and the lock released. Killed, the lock is released
//!   with the process; every file is replaced whole, so nothing is left half written.
//! - **Bounds.** A message is at most [`MAX_LINE`] bytes; a longer one is answered with a
//!   JSON-RPC error and skipped without being held in memory. Inputs are then bounded by the
//!   core as for `call`.
//! - Standard output carries only protocol messages. Diagnostics go to standard error.
use crate::commands::{call_tool, Reply};
use crate::dir::select_member;
use crate::error::{CliError, CliResult};
use crate::host::{Env, Session};
use colophon_core::domain::{Effect, Spec};
use colophon_core::v05::account::Account;
use serde_json::{json, Map, Value};
use std::io::{BufRead, Write};

/// The protocol versions this server speaks, newest first. A client asking for one of them gets
/// it; any other request is answered with the newest.
pub const PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// The longest message read: the CLI's input bound plus room for the JSON-RPC envelope.
pub const MAX_LINE: usize = crate::args::MAX_INPUT as usize + 64 * 1024;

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

/// The outcome of a tool call, as the server maps it.
#[derive(Debug)]
pub enum Called {
    /// The name does not resolve to a domain tool.
    Unknown,
    /// The call's reply: what `colophon call` prints.
    Reply(Reply),
    /// The call failed: what `colophon call` prints for the failure.
    Failed(CliError),
}

/// What the server serves: the member's tools and calls. [`MemberTools`] is the real one.
pub trait Surface {
    /// The tools to list.
    fn list(&mut self) -> Vec<Spec>;
    /// Call a tool.
    fn call(&mut self, tool: &str, input: Value, request_id: Option<&str>) -> Called;
}

/// The member's tools, over its open session (which holds the member's lock).
pub struct MemberTools<'a> {
    /// Where diagnostics, the network and the clock come from.
    pub env: &'a mut Env,
    /// The member's session.
    pub session: Session,
}

impl Surface for MemberTools<'_> {
    fn list(&mut self) -> Vec<Spec> {
        if let Err(e) = self.session.sync(self.env) {
            self.env.say(&format!(
                "listing the tools from this machine's copy; the sync failed: {e}"
            ));
        }
        self.session.tools()
    }

    fn call(&mut self, tool: &str, input: Value, request_id: Option<&str>) -> Called {
        if !Account::has_tool(tool) {
            return Called::Unknown;
        }
        if let Err(e) = self.session.sync(self.env) {
            return Called::Failed(e);
        }
        match call_tool(self.env, &mut self.session, tool, input, request_id, true) {
            Ok(r) => Called::Reply(r),
            Err(e) => Called::Failed(e),
        }
    }
}

/// Serve the member `wanted` names over `input` and `output` until `input` ends.
pub fn serve(
    env: &mut Env,
    wanted: Option<&str>,
    input: impl BufRead,
    output: impl Write,
) -> CliResult<()> {
    let dir = select_member(&env.root, wanted)?;
    let session = crate::join::open(env, dir)?;
    env.say(&format!(
        "colophon mcp: serving member `{}` on standard input and output",
        session.member.name
    ));
    let mut server = Server::new(MemberTools { env, session });
    server.run(input, output)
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

/// The protocol state over a [`Surface`].
pub struct Server<S: Surface> {
    surface: S,
    initialized: bool,
}

/// A JSON-RPC error answer.
pub fn error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn answer(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

/// A listed tool as MCP describes it: the CLI's name and schema; the effect in the description,
/// in `annotations` (`readOnlyHint`) and in `_meta["colophon/effect"]`.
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

/// A call's outcome as an MCP tool result.
pub fn call_result(reply: Result<&Reply, &CliError>) -> Value {
    let (value, is_error) = match reply {
        // A write stored here whose publication failed still happened: not an error, and
        // `published: false` says so.
        Ok(r) => (r.value.clone(), false),
        Err(e) => (e.to_json(), true),
    };
    json!({
        "content": [{"type": "text", "text": value.to_string()}],
        "structuredContent": value,
        "isError": is_error,
    })
}

impl<S: Surface> Server<S> {
    /// The surface, to adjust between messages (the relay sets what a pairing may call).
    pub fn surface_mut(&mut self) -> &mut S {
        &mut self.surface
    }

    /// A server over `surface`, not initialized.
    pub fn new(surface: S) -> Self {
        Self {
            surface,
            initialized: false,
        }
    }

    /// Answer messages from `input` on `output` until `input` ends. A write that fails (the
    /// client went away) ends the server with that failure.
    pub fn run(&mut self, mut input: impl BufRead, mut output: impl Write) -> CliResult<()> {
        loop {
            let reply = match read_line(&mut input, MAX_LINE)? {
                Line::End => return Ok(()),
                Line::TooLong => Some(error(
                    Value::Null,
                    INVALID_REQUEST,
                    &format!("a message is at most {MAX_LINE} bytes"),
                )),
                Line::Text(bytes) => self.handle(&bytes),
            };
            if let Some(v) = reply {
                let mut line = v.to_string();
                line.push('\n');
                output.write_all(line.as_bytes())?;
                output.flush()?;
            }
        }
    }

    /// Answer one message; none for a notification, a response, or a blank line.
    pub fn handle(&mut self, bytes: &[u8]) -> Option<Value> {
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return None;
        }
        let msg: Value = match serde_json::from_slice(bytes) {
            Ok(v) => v,
            Err(_) => return Some(error(Value::Null, PARSE_ERROR, "not JSON")),
        };
        let Some(obj) = msg.as_object() else {
            return Some(error(
                Value::Null,
                INVALID_REQUEST,
                "a message is one JSON-RPC object; batches are not taken",
            ));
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
            return Some(error(
                id.unwrap_or(Value::Null),
                INVALID_REQUEST,
                "not a JSON-RPC 2.0 request",
            ));
        }
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            // A response to a request we never sent, or nothing at all.
            let response = obj.contains_key("result") || obj.contains_key("error");
            return match (id, response) {
                (_, true) => None,
                (id, false) => Some(error(
                    id.unwrap_or(Value::Null),
                    INVALID_REQUEST,
                    "a request names its method",
                )),
            };
        };
        let params = obj.get("params");
        if params.is_some_and(|p| !p.is_object()) {
            return id.map(|id| error(id, INVALID_PARAMS, "params is an object"));
        }
        let Some(id) = id else {
            if method == "notifications/initialized" {
                self.initialized = true;
            }
            return None;
        };
        let empty = Map::new();
        let params = params.and_then(Value::as_object).unwrap_or(&empty);
        Some(match method {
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
                answer(id, json!({ "tools": tools }))
            }
            "tools/call" => self.call(id, params),
            _ => error(id, METHOD_NOT_FOUND, &format!("no method `{method}`")),
        })
    }

    fn call(&mut self, id: Value, params: &Map<String, Value>) -> Value {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return error(id, INVALID_PARAMS, "tools/call names its tool");
        };
        let input = match params.get("arguments") {
            None | Some(Value::Null) => json!({}),
            Some(v @ Value::Object(_)) => v.clone(),
            Some(_) => return error(id, INVALID_PARAMS, "arguments is an object"),
        };
        let request_id = match params.get("_meta") {
            None | Some(Value::Null) => None,
            Some(Value::Object(m)) => match m.get(REQUEST_ID_META) {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.as_str()),
                Some(_) => {
                    return error(
                        id,
                        INVALID_PARAMS,
                        "_meta[\"colophon/requestId\"] is a string",
                    )
                }
            },
            Some(_) => return error(id, INVALID_PARAMS, "_meta is an object"),
        };
        match self.surface.call(name, input, request_id) {
            Called::Unknown => error(id, INVALID_PARAMS, &format!("unknown tool `{name}`")),
            Called::Reply(r) => answer(id, call_result(Ok(&r))),
            Called::Failed(e) => answer(id, call_result(Err(&e))),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::Cursor;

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
                return Called::Failed(CliError::refused("outOfScope", "not granted"));
            }
            Called::Reply(Reply {
                value: json!({"ok": true, "tool": tool, "result": {"effect": "written"}}),
                text: None,
                exit: 0,
            })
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
            text,
            r#"{"ok":true,"result":{"effect":"written"},"tool":"notes__addNote"}"#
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
    fn lines_are_bounded_and_an_oversized_one_is_skipped() {
        let mut r = Cursor::new(b"abc\r\n0123456789\nxy".to_vec());
        assert_eq!(read_line(&mut r, 5).unwrap(), Line::Text(b"abc".to_vec()));
        assert_eq!(read_line(&mut r, 5).unwrap(), Line::TooLong);
        assert_eq!(read_line(&mut r, 5).unwrap(), Line::Text(b"xy".to_vec()));
        assert_eq!(read_line(&mut r, 5).unwrap(), Line::End);
        // Through the server: the oversized message gets an error, the next one an answer.
        let mut s = server();
        let big = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"pad\":\"{}\"}}\n",
            " ".repeat(MAX_LINE)
        );
        let input = format!("{big}{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}}\n");
        let mut out = Vec::new();
        s.run(Cursor::new(input.into_bytes()), &mut out).unwrap();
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
