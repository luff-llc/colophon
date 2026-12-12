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
//!   call, as `call` does (a read within five seconds of the last catch-up uses this machine's
//!   copy), and publishes after a write. A home's `Retry-After` is honoured as
//!   it is for `call`: a call made while the home asked us to wait is refused `rateLimited`.
//! - **One writer.** The member's lock is taken when the server starts and held until it ends:
//!   on end of input, the session is dropped and the lock released. Killed, the lock is released
//!   with the process; every file is replaced whole, so nothing is left half written.
//! - **Bounds.** A message is at most [`MAX_LINE`] bytes; a longer one is answered with a
//!   JSON-RPC error and skipped without being held in memory. Inputs are then bounded by the
//!   core as for `call`.
//! - Standard output carries only protocol messages. Diagnostics go to standard error.
use crate::commands::call_tool;
use crate::dir::select_member;
use crate::error::CliResult;
use crate::host::{Env, Session};
use colophon_core::domain::{Effect, Spec};
use colophon_core::gateway::{mcp::pairing_tools, GatewayCall};
use colophon_core::v05::account::Account;
use serde_json::Value;
use std::io::{BufRead, Write};

// The protocol is the core's, shared with every app that answers chat apps through the gateway.
pub use colophon_core::gateway::mcp::{
    call_result, error, tool_json, Called, Server, Surface, INVALID_PARAMS, INVALID_REQUEST,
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
    /// When a read last caught up with the home (ms): reads within [`READ_SYNC_MS`] of it use
    /// this machine's copy, so a run of reads costs one round trip, not one each.
    pub synced_ms: Option<i64>,
}

/// How long a catch-up serves the reads after it. Writes always catch up first.
pub const READ_SYNC_MS: i64 = 5_000;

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
        self.dispatch(tool, input, request_id, None)
    }
}

impl MemberTools<'_> {
    pub(crate) fn dispatch(
        &mut self,
        tool: &str,
        input: Value,
        request_id: Option<&str>,
        chat: Option<(&GatewayCall, Option<&[String]>)>,
    ) -> Called {
        // Project only this spec. A refused chat request must not contact the
        // home. A catch-up may narrow the grant, so repeat the check afterwards.
        let offered = |session: &Session| {
            let Some((call, namespaces)) = chat else {
                return session.effect_of(tool);
            };
            let spec = session.tools().into_iter().find(|s| s.name == tool)?;
            pairing_tools(&[spec], call.propose, namespaces).first()?.effect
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
        let fresh = effect == Some(Effect::Read)
            && self.synced_ms.is_some_and(|at| now >= at && now - at < READ_SYNC_MS);
        if !fresh {
            if let Err(e) = self.session.sync(self.env) {
                return Called::Failed(e.to_json());
            }
            self.synced_ms = Some(now);
            if chat.is_some() && offered(&self.session).is_none() {
                return refused();
            }
        }
        let pairing = chat.map(|(call, _)| call.pairing.as_str());
        match call_tool(self.env, &mut self.session, tool, input, request_id, true, pairing) {
            Ok(r) => Called::Reply(r.value),
            Err(e) => Called::Failed(e.to_json()),
        }
    }
}

// Selecting a second local replica requires the local device surface. An HTTP bearer,
// relay pairing or agent grant is scoped to a single member.
struct LocalTools<'a>(MemberTools<'a>);

// These tools can select local keys for a second library. Offer them on the local
// device surface only. Relay and scoped chat connections cannot select other keys.
const COMBINE_STEPS: &[(&str, crate::combine::Step, &str)] = &[
    ("combine_bring_in", crate::combine::Step::BringIn, "Bring records from another local library into this library. The source stays open."),
    ("combine_close", crate::combine::Step::Close, "Permanently close the source library by full ID with its own keys. Confirm this separately with its owner."),
    ("combine_take_back", crate::combine::Step::TakeBack, "Remove records that were brought into this library from the given source library ID."),
];

pub(crate) fn can_select_library(session: &Session, now: i64) -> bool {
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

impl Surface for LocalTools<'_> {
    fn list(&mut self) -> Vec<Spec> {
        let mut tools = self.0.list();
        tools.push(Spec {
            name:"copy".into(), description:"Make a test copy of this member’s readable records.".into(),
            input_schema:serde_json::json!({"type":"object","required":["from"],"additionalProperties":false,"properties":{"from":{"type":"string"},"expires":{"type":"string"},"dry-run":{"type":"boolean"}}}),
            effect: Some(Effect::Write),
        });
        if !can_select_library(&self.0.session, self.0.env.now()) { return tools; }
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
        if tool == "copy" {
            let options = match serde_json::from_value(input) {
                Ok(opts) => opts, Err(e) => return Called::Failed(crate::error::CliError::Usage(e.to_string()).to_json()),
            };
            return match crate::copy::run(self.0.env, Some(&mut self.0.session), options) {
                Ok(r) => Called::Reply(r.value), Err(e) => Called::Failed(e.to_json()),
            };
        }
        if let Some((_, step, _)) = COMBINE_STEPS.iter().find(|(name, _, _)| *name == tool) {
            if !can_select_library(&self.0.session, self.0.env.now()) { return Called::Unknown; }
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
    let mut server = Server::new(LocalTools(MemberTools { env, session, synced_ms: None }));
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
            let mut line = v.to_string();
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
