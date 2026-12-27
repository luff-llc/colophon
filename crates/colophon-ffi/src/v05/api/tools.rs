//! Answering a chat app's MCP messages from an app (docs/agent-access.md §5): the protocol is the
//! core's (`colophon_core::gateway::mcp`), the same one `colophon mcp` serves, so a chat app paired
//! through the gateway sees the same tools, names, schemas and outcomes whoever answers it.
//!
//! The app's session is asynchronous, so a message is a pair: [`library_tools_begin`] reads it and
//! either answers it at once or names the call to make; the app makes the call through its own
//! session (a query for a read, a proposal for an operation) and passes the outcome to
//! [`library_tools_read`], [`ToolProposal::answer`] or [`library_tools_failed`], which give the
//! JSON-RPC answer to send. Nothing is kept between messages.
use super::convert as cv;
use super::engine::{seeds32, AccountEngine};
use super::fault::AccountError;
use super::types::{json, wipe, AccountSigningStep};
use super::{guard, Cell};
use colophon_books::exports::{Host, HostError, Options};
use colophon_core::domain::{Effect, Spec};
use colophon_core::gateway::mcp::{chat_names, from_chat, list_section, list_tools, pairing_tools, section_list, Called, PendingCall, Server, Step, Surface};
use colophon_core::model::Outcome;
use colophon_core::v05::engine::{Engine, RecordSource};
use colophon_core::v05::account::{CallResult, PendingAction, SuggestList, ToolCall};
use colophon_core::v05::suggest::ChatApp;
use serde_json::{json, Value};

/// What a step for a list calls its tool.
const LIST: &str = "suggest";

/// How long a request ID is remembered: 30 days, the command line's default.
const RECEIPTS_MS: i64 = 30 * 86_400_000;

macro_rules! free_fn {
    ($($item:item)*) => {
        $(
            #[cfg_attr(feature = "native05", uniffi::export)]
            #[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
            $item
        )*
    };
}

record! {
    js = "ToolsStep";
    /// What one MCP message needs. With `answer`, send it (empty: send nothing, as for a
    /// notification) and stop. Otherwise make the call: a read (`propose` false) is the query
    /// `name` in `namespace` with `input_json` as its arguments (`read` is the namespace's view);
    /// an operation (`propose` true) is a proposal of kind `name` in `namespace` with
    /// `input_json` as its payload. Use `call_id_json` for this message’s answer.
    #[derive(Debug)]
    pub struct ToolsStep {
        pub answered: bool,
        pub answer: String,
        pub call_id_json: String,
        pub tool: String,
        pub namespace: String,
        pub name: String,
        pub propose: bool,
        /// Several suggestions at once, only from `AccountEngine.begin_tools`: make them with
        /// `begin_tool_list`, not as one proposal.
        pub list: bool,
        pub input_json: String,
        pub request_id: Option<String>,
    }
}

/// Lists the pairing's tools; calls never reach it ([`Server::begin`] hands them back).
struct Listed(Vec<Spec>, Vec<String>);
impl Surface for Listed {
    fn list(&mut self) -> Vec<Spec> {
        self.0.clone()
    }
    fn call(&mut self, _: &str, _: Value, _: Option<&str>) -> Called {
        Called::Unknown
    }
    fn left_out(&mut self) -> Vec<String> {
        std::mem::take(&mut self.1)
    }
}

fn answered(answer: Option<Value>) -> ToolsStep {
    ToolsStep {
        answered: true,
        answer: answer.map(|v| v.to_string()).unwrap_or_default(),
        call_id_json: String::new(),
        tool: String::new(),
        namespace: String::new(),
        name: String::new(),
        propose: false,
        list: false,
        input_json: String::new(),
        request_id: None,
    }
}

fn pending(call_id_json: &str, tool: &str) -> Result<PendingCall, AccountError> {
    let id: Value =
        serde_json::from_str(call_id_json).map_err(|_| AccountError::bad("call ID JSON"))?;
    Ok(PendingCall {
        id,
        tool: tool.to_string(),
        input: Value::Null,
        request_id: None,
    })
}

/// The step for one message, over the device's tool list.
pub(crate) fn begin(body: &[u8], device: &[Spec], may_propose: bool, lists: bool) -> ToolsStep {
    let visible = pairing_tools(device, may_propose, None);
    let mut all = visible.clone();
    if lists {
        all.extend(list_tools(&visible));
    }
    let offered = chat_names(&all);
    let call = match Server::initialized(Listed(offered.tools, offered.left_out)).begin(body) {
        Step::Done(answer) => return answered(answer),
        Step::Call(call) => call,
    };
    if let Some(section) = lists.then(|| list_section(&visible, &call.tool)).flatten() {
        // No other section's tool can be on it: a relay counted this call for this one.
        let only = [section];
        let own = pairing_tools(&visible, true, Some(&only));
        let [namespace] = only;
        return ToolsStep {
            answered: false,
            answer: String::new(),
            call_id_json: call.id.to_string(),
            tool: call.tool,
            name: LIST.into(),
            propose: true,
            list: true,
            input_json: section_list(&namespace, &own, call.input, call.request_id.as_deref()).to_string(),
            namespace,
            request_id: call.request_id,
        };
    }
    let Some(spec) = from_chat(&visible, &call.tool) else {
        let called = if from_chat(device, &call.tool).is_some() {
            Called::refused("outOfScope", "This tool is not offered to this pairing")
        } else {
            Called::Unknown
        };
        return answered(Some(Server::<Listed>::finish(call, called)));
    };
    let (namespace, name) = spec.name.split_once("__").unwrap_or((spec.name.as_str(), ""));
    ToolsStep {
        answered: false,
        answer: String::new(),
        call_id_json: call.id.to_string(),
        tool: spec.name.clone(),
        namespace: namespace.to_string(),
        name: name.to_string(),
        propose: spec.effect.unwrap_or(Effect::Read) != Effect::Read,
        list: false,
        input_json: call.input.to_string(),
        request_id: call.request_id.clone(),
    }
}

free_fn! {
    /// Read one MCP message (`body`, a JSON-RPC object) from a chat app paired through the
    /// gateway. `tools_json` is the device's own tool list (the engine's `tools_json`); the
    /// pairing sees its reads and, when `may_propose`, its operations as proposals, never a write.
    pub fn library_tools_begin(body: Vec<u8>, tools_json: String, may_propose: bool) -> Result<ToolsStep, AccountError> {
        guard(|| {
            let device: Vec<Spec> = serde_json::from_str(&tools_json).map_err(|_| AccountError::bad("tools JSON"))?;
            Ok(begin(&body, &device, may_propose, false))
        })
    }

    /// One rule of the standing agent (`colophon_agent::rule`, where the names and inputs are listed): JSON
    /// in, JSON out. An app that answers a chat app which may save, or runs an agent of its own, decides
    /// with these and never with a copy.
    pub fn agent_rule(name: String, input_json: String) -> Result<String, AccountError> {
        guard(|| {
            if input_json.len() > 16 << 20 {
                return Err(AccountError::bound("a rule's input larger than 16 MiB"));
            }
            let input: Value = serde_json::from_str(&input_json).map_err(|_| AccountError::bad("rule input JSON"))?;
            colophon_agent::rule(&name, &input).map(|v| v.to_string()).map_err(AccountError::bad)
        })
    }

    /// The answer to a read: `value_json` is the query's value.
    pub fn library_tools_read(call_id_json: String, tool: String, value_json: String) -> Result<String, AccountError> {
        guard(|| {
            let value: Value = serde_json::from_str(&value_json).map_err(|_| AccountError::bad("value JSON"))?;
            let reply = json!({"ok": true, "tool": tool, "result": {"effect": "read", "value": value}});
            Ok(Server::<Listed>::finish(pending(&call_id_json, &tool)?, Called::Reply(reply)).to_string())
        })
    }

    /// The answer to a call that failed: a reason code and a detail.
    pub fn library_tools_failed(call_id_json: String, tool: String, reason: String, detail: String) -> Result<String, AccountError> {
        guard(|| {
            Ok(Server::<Listed>::finish(pending(&call_id_json, &tool)?, Called::refused(&reason, &detail)).to_string())
        })
    }
}

// A paired chat app borrows the session's signing key only for proposals.
// Keep the prepared operation opaque across the host's asynchronous signature.
#[cfg_attr(feature = "native05", derive(uniffi::Object))]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub struct ToolProposal {
    pub(crate) owner: u64,
    pub(crate) call: Cell<Option<ToolCall>>,
    tool: String,
}

#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
impl ToolProposal {
    /// Answer this message from the core receipt, whether just signed or replayed.
    pub fn answer(&self, call_id_json: String) -> Result<String, AccountError> {
        guard(|| {
            let call = self.call.lock()?;
            let Some(ToolCall::Done(result @ CallResult::Proposed { .. })) = call.as_ref() else {
                return Err(AccountError::bad("proposal has no receipt"));
            };
            let reply = json!({"ok": true, "tool": self.tool, "result": result});
            Ok(
                Server::<Listed>::finish(pending(&call_id_json, &self.tool)?, Called::Reply(reply))
                    .to_string(),
            )
        })
    }

    /// Empty on replay. Otherwise persist the tool ledger before signing.
    pub fn steps(&self) -> Result<Vec<AccountSigningStep>, AccountError> {
        guard(|| match self.call.lock()?.as_ref() {
            Some(ToolCall::Sign(p)) => Ok(cv::steps(p.steps())),
            Some(ToolCall::Done(_)) => Ok(Vec::new()),
            _ => Err(AccountError::consumed("proposal no longer pending")),
        })
    }
}

/// A list of suggestions while it is made: `AccountEngine.begin_tool_list` checks all of it, then its groups are signed
/// and stored one at a time (`begin_list_group`, `finish_list_group`, `kept`), and `answer` is what the chat app gets.
#[cfg_attr(feature = "native05", derive(uniffi::Object))]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub struct ToolList {
    pub(crate) owner: u64,
    pub(crate) state: Cell<ListState>,
    tool: String,
}

pub(crate) struct ListState {
    /// The list, or the answer that refuses it.
    list: Result<SuggestList, Value>,
    group: Group,
}

/// The group being made: its place in the list and its suggestion's ID.
enum Group {
    None,
    Begun(usize, String, Box<PendingAction>),
    Finished(usize, String),
}

impl ListState {
    /// The steps to sign for the next group that is missing: none where all are there, or the list is refused.
    pub(crate) fn next<S: RecordSource>(&mut self, engine: &Engine<S>, seed: [u8; 32]) -> Result<Vec<AccountSigningStep>, AccountError> {
        if let Group::Finished(..) = self.group {
            return Err(AccountError::consumed("store the last group and say so with `kept` first"));
        }
        self.group = Group::None;
        let Ok(list) = &self.list else { return Ok(Vec::new()) };
        let Some(at) = list.groups.iter().position(|g| g.proposal.is_none()) else { return Ok(Vec::new()) };
        let (id, action) = engine.begin_group(&list.groups[at], seed)?.map_err(|d| AccountError::denied(&d.reason, &d.detail))?;
        let steps = cv::steps(action.steps());
        self.group = Group::Begun(at, id, Box::new(action));
        Ok(steps)
    }

    /// The action that was signed.
    pub(crate) fn signed(&mut self) -> Result<PendingAction, AccountError> {
        match std::mem::replace(&mut self.group, Group::None) {
            Group::Begun(at, id, action) => {
                self.group = Group::Finished(at, id);
                Ok(*action)
            }
            other => {
                self.group = other;
                Err(AccountError::consumed("no group was begun"))
            }
        }
    }

    /// The group that was signed is no suggestion after all.
    pub(crate) fn failed(&mut self) {
        self.group = Group::None;
    }
}

#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
impl ToolList {
    /// The last finished group is stored: the answer may say so. Without this it never does.
    pub fn kept(&self) -> Result<(), AccountError> {
        guard(|| {
            let mut state = self.state.lock()?;
            match std::mem::replace(&mut state.group, Group::None) {
                Group::Finished(at, id) => {
                    if let Some(group) = state.list.as_mut().ok().and_then(|l| l.groups.get_mut(at)) {
                        group.proposal = Some(id);
                    }
                    Ok(())
                }
                other => {
                    state.group = other;
                    Err(AccountError::consumed("no group was finished"))
                }
            }
        })
    }

    /// The answer to the message. A list that stopped halfway says why (`reason`, `detail`) and which groups are there;
    /// the same request again makes the others. With no reason while a group is missing, it is `unfinished`.
    pub fn answer(&self, call_id_json: String, reason: Option<String>, detail: Option<String>) -> Result<String, AccountError> {
        guard(|| {
            let state = self.state.lock()?;
            let called = match &state.list {
                Err(refused) => Called::Failed(refused.clone()),
                Ok(list) => {
                    let missing = list.groups.iter().any(|g| g.proposal.is_none());
                    let reason = reason.or_else(|| missing.then(|| "unfinished".to_owned()));
                    let detail = detail.unwrap_or_else(|| "Not all of the list was made".to_owned());
                    let detail = detail.trim_end_matches('.');
                    match (list.said(reason.as_deref().map(|r| (r, detail))), &reason) {
                        (Some(said), Some(_)) => Called::Failed(said),
                        (Some(said), None) => Called::Reply(said),
                        (None, reason) => Called::refused(reason.as_deref().unwrap_or("unfinished"), detail),
                    }
                }
            };
            Ok(Server::<Listed>::finish(pending(&call_id_json, &self.tool)?, called).to_string())
        })
    }
}

#[cfg(feature = "native05")]
type ListHandle = std::sync::Arc<ToolList>;
#[cfg(not(feature = "native05"))]
type ListHandle = ToolList;

#[cfg(feature = "native05")]
type ProposalHandle = std::sync::Arc<ToolProposal>;
#[cfg(not(feature = "native05"))]
type ProposalHandle = ToolProposal;

#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
impl AccountEngine {
    /// [`library_tools_begin`] with this library in view: in a 1.0 library a chat app that may suggest is also offered,
    /// for each section, a tool that suggests several changes at once. Its step has `list`.
    pub fn begin_tools(&self, body: Vec<u8>, tools_json: String, may_propose: bool) -> Result<ToolsStep, AccountError> {
        self.run(|e| {
            let device: Vec<Spec> = serde_json::from_str(&tools_json).map_err(|_| AccountError::bad("tools JSON"))?;
            Ok(begin(&body, &device, may_propose, e.account().founded_in_1_0()))
        })
    }

    /// Check a list a chat app asked for (a step with `list`) and find which of its groups are there already. Nothing is
    /// signed here, and a list with one fault is refused whole. Pass only what such a step gave (`tool`, `namespace`,
    /// `input_json`): what the chat app may reach was checked there. `name` is what the chat app calls itself.
    pub fn begin_tool_list(&self, tool: String, namespace: String, input_json: String, pairing: String, name: String) -> Result<ListHandle, AccountError> {
        self.run(|e| {
            let asked = json(&input_json, "list input")?;
            let offered = pairing_tools(&e.account().tools(), true, Some(&[namespace]));
            let list = e.plan_list(&ChatApp { pairing: &pairing, name: Some(&name) }, &asked, &offered)?;
            Ok(ListHandle::from(ToolList { owner: self.owner, state: Cell::new(ListState { list, group: Group::None }), tool }))
        })
    }

    /// Restore this member's private ledger after loading records. A reservation
    /// whose record the engine now holds becomes a receipt.
    pub fn restore_tool_ledger(&self, ledger: Vec<u8>) -> Result<(), AccountError> {
        self.run(|e| {
            let entries = serde_json::from_slice(&ledger)
                .map_err(|_| AccountError::bad("invalid tool ledger"))?;
            e.restore_tool_ledger(entries)?;
            Ok(())
        })
    }

    /// Store privately per account and member. Persist before signing and again
    /// after the finished proposal's stores are durable, before publishing.
    pub fn tool_ledger(&self) -> Result<Vec<u8>, AccountError> {
        self.run(|e| {
            serde_json::to_vec(&e.account().tool_ledger())
                .map_err(|_| AccountError::internal("could not encode tool ledger"))
        })
    }

    /// The writes that add the books the person kept from an export (`chosen_ids_json`: an array of
    /// candidate IDs, or `null` for all), decided by the shared import against this library as it is
    /// now: `{"writes":[{"kind","input"}],"report"}`. `names`, `lengths` and `data` are the export's
    /// files, as [`books_import_preview_files`] takes them. Nothing is written.
    pub fn books_import_plan(
        &self,
        names: Vec<String>,
        lengths: Vec<u32>,
        data: Vec<u8>,
        chosen_ids_json: String,
    ) -> Result<String, AccountError> {
        self.run(|e| {
            let files = split_files(names, lengths, data)?;
            plan_books_import(&files, &chosen_ids_json, |name, input| {
                match e.query("reading.books", name, input.clone()) {
                    Ok(Outcome::Success { value, .. }) => Some(value),
                    Ok(Outcome::Failure { reason, .. }) => {
                        Some(json!({"ok": false, "reason": reason}))
                    }
                    Err(_) => None,
                }
            })
        })
    }

    /// Prepare a proposal for the authenticated pairing, or replay its receipt. Receipts older than 30 days
    /// are forgotten first, as the command line does: the ledger holds 4,096 request IDs and would
    /// otherwise refuse every new one. An ID that was forgotten is new again. `name` is what the chat app calls
    /// itself: in a 1.0 library the suggestion then says who asked, on every device.
    pub fn begin_tool_proposal(
        &self,
        tool: String,
        input_json: String,
        pairing: String,
        request_id: Option<String>,
        entropy: Vec<u8>,
        name: Option<String>,
    ) -> Result<ProposalHandle, AccountError> {
        let mut entropy = entropy;
        let result = self.run(|e| {
            let seed = seeds32(&entropy, 1)?;
            let input = json(&input_json, "tool input")?;
            let kept_from = e.account().now_ms().saturating_sub(RECEIPTS_MS);
            e.prune_tool_receipts(kept_from);
            let call =
                e.begin_chat_proposal(&tool, input, request_id.as_deref(), &ChatApp { pairing: &pairing, name: name.as_deref() }, seed[0])?;
            let call = match call {
                Outcome::Failure { reason, detail, .. } => {
                    return Err(AccountError::denied(&reason, &detail))
                }
                Outcome::Success { value, .. } => value,
            };
            match &call {
                ToolCall::InFlight { .. } => {
                    return Err(AccountError::denied(
                        "inFlight",
                        "The suggestion is still pending",
                    ))
                }
                ToolCall::Done(CallResult::Proposed { .. }) => {}
                ToolCall::Sign(p) if p.effect() == Effect::Propose => {}
                _ => return Err(AccountError::denied("outOfScope", "Expected a suggestion")),
            }
            Ok(ProposalHandle::from(ToolProposal {
                owner: self.owner,
                call: Cell::new(Some(call)),
                tool,
            }))
        });
        wipe(&mut entropy);
        result
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn device() -> Vec<Spec> {
        let spec = |name: &str, effect| Spec {
            name: name.into(),
            description: String::new(),
            input_schema: json!({"type": "object"}),
            effect: Some(effect),
        };
        vec![
            spec("reading.books__list", Effect::Read),
            spec("reading.books__setPlan", Effect::Write),
        ]
    }

    fn call(tool: &str) -> Vec<u8> {
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": tool, "arguments": {"a": 1}}})
            .to_string()
            .into_bytes()
    }

    #[test]
    fn a_read_is_handed_back_and_answered_in_the_cli_shape() {
        let step = begin(&call("reading.books__list"), &device(), false, false);
        assert!(!step.answered);
        assert_eq!(
            (step.namespace.as_str(), step.name.as_str(), step.propose),
            ("reading.books", "list", false)
        );
        assert_eq!(step.input_json, r#"{"a":1}"#);
        // The name it was offered under means the same tool.
        let offered = begin(&call("reading_books__list"), &device(), false, false);
        assert_eq!((&offered.tool, &offered.namespace, &offered.name), (&step.tool, &step.namespace, &step.name));
        let answer: Value = serde_json::from_str(
            &library_tools_read(step.call_id_json, step.tool, "[1]".into()).unwrap(),
        )
        .unwrap();
        assert_eq!(answer["id"], 7);
        assert_eq!(
            answer["result"]["structuredContent"]["result"],
            json!({"effect": "read", "value": [1]})
        );
        assert_eq!(answer["result"]["isError"], false);
    }

    #[test]
    fn an_operation_is_a_proposal_only_when_the_pairing_may_propose() {
        let step = begin(&call("reading.books__setPlan"), &device(), true, false);
        assert!(!step.answered && step.propose);
        let refused = begin(&call("reading.books__setPlan"), &device(), false, false);
        let answer: Value = serde_json::from_str(&refused.answer).unwrap();
        assert_eq!(
            answer["result"]["structuredContent"]["reason"],
            "outOfScope"
        );
        assert_eq!(begin(&call("reading_books__setPlan"), &device(), false, false).answer, refused.answer);
        let unknown = begin(&call("reading.books__nope"), &device(), true, false);
        let answer: Value = serde_json::from_str(&unknown.answer).unwrap();
        assert_eq!(answer["error"]["code"], -32602);
    }

    /// `query_json` answers for the device itself. A chat app's call only gets there through this step, which hands
    /// back no tool the device's own list lacks: neither an article's text nor a search through saved articles.
    #[test]
    fn a_chat_app_reads_no_saved_article_the_device_does_not_offer() {
        let answer = |step: &ToolsStep| serde_json::from_str::<Value>(&step.answer).unwrap();
        for tool in ["reading.saved__text", "reading_saved__text", "reading.saved__items", "reading_saved__items"] {
            let step = begin(&call(tool), &device(), true, true);
            assert!(step.answered && step.namespace.is_empty() && step.name.is_empty(), "{tool}");
            assert_eq!(answer(&step)["error"]["code"], -32602, "{tool}");
        }
        // Where the device reads saved articles, the same call is handed back for it to answer.
        let item = Spec { name: "reading.saved__item".into(), ..device()[0].clone() };
        let reader = colophon_saved::host::with_tools(vec![item]);
        let step = begin(&call("reading_saved__text"), &reader, false, false);
        assert_eq!((step.answered, step.namespace.as_str(), step.name.as_str()), (false, "reading.saved", "text"));
        assert!(colophon_saved::host::with_tools(device()).iter().all(|t| !t.name.starts_with("reading.saved__")));
    }

    #[test]
    fn the_list_shows_reads_and_proposals_and_a_notification_needs_nothing() {
        let list = br#"{"jsonrpc":"2.0","id":"l","method":"tools/list"}"#;
        let step = begin(list, &device(), false, false);
        let answer: Value = serde_json::from_str(&step.answer).unwrap();
        assert_eq!(answer["result"]["tools"].as_array().unwrap().len(), 1);
        assert_eq!(answer["result"]["tools"][0]["name"], "reading_books__list");
        assert!(answer["result"].get("_meta").is_none(), "nothing is left out");
        let mut twice = device();
        twice.push(Spec { name: "reading_books__list".into(), ..twice[0].clone() });
        let step = begin(list, &twice, false, false);
        assert!(step.answer.contains("colophon/leftOut") && step.answer.contains("reading.books__list: "), "{}", step.answer);
        let note = begin(
            br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            &device(),
            true,
            false,
        );
        assert!(note.answered && note.answer.is_empty());
    }
}

free_fn! {
    /// Read a book export (Goodreads, Booklist, a saved Amazon list or cart page, HTML or
    /// `.webarchive`) into the candidates an import screen shows, each marked if the library
    /// already has it. `library_rows_json` is the array of every `reading.books__books` row.
    /// Pure: nothing is written (`colophon_books::exports::preview`).
    pub fn books_import_preview(data: Vec<u8>, library_rows_json: String) -> Result<String, AccountError> {
        guard(|| {
            let parsed = colophon_books::exports::parse(&data).map_err(|why| AccountError::Malformed {
                code: "import:unreadable".into(),
                detail: why.chars().take(512).collect(),
            })?;
            let rows = rows(&library_rows_json)?;
            Ok(colophon_books::exports::preview(&parsed, &rows).to_string())
        })
    }

    /// The writes for the candidates the person kept (`chosen_ids_json`: an array of candidate
    /// IDs, or `null` for all), in order: a JSON array of `{"tool", "input", "request"}`. Send
    /// each through the session with its request ID in batches. Only retire finished receipts
    /// from this batch. Preserve earlier receipts and unfinished requests.
    pub fn books_import_writes(data: Vec<u8>, library_rows_json: String, chosen_ids_json: String) -> Result<String, AccountError> {
        guard(|| {
            let parsed = colophon_books::exports::parse(&data).map_err(|why| AccountError::Malformed {
                code: "import:unreadable".into(),
                detail: why.chars().take(512).collect(),
            })?;
            let rows = rows(&library_rows_json)?;
            let chosen: Option<std::collections::HashSet<String>> = serde_json::from_str(&chosen_ids_json)
                .map_err(|_| AccountError::Malformed { code: "import:chosen".into(), detail: "expected an array of IDs or null".into() })?;
            Ok(Value::Array(colophon_books::exports::writes(&parsed, &rows, chosen.as_ref())).to_string())
        })
    }

    /// The catalogue requests for one book (`query_json`: `{"title","creator","isbn"?}`): a JSON
    /// array of `{"source","url"}` for the app to GET. Only the title, author and ISBN go out;
    /// Google Books is included only with `google_key`, which the app holds, never the library.
    /// Pure (`colophon_books::lookup::requests`).
    pub fn books_lookup_requests(query_json: String, google_key: Option<String>) -> Result<String, AccountError> {
        guard(|| {
            use colophon_books::lookup;
            let q = lookup::Query::from_book(&parse_json(&query_json, "lookup:query")?);
            let sources = lookup::Sources { google_key, ..lookup::Sources::default() };
            let out: Vec<Value> = lookup::requests(&q, &sources)
                .into_iter()
                .map(|r| serde_json::json!({"source": r.source.name(), "url": r.url}))
                .collect();
            Ok(Value::Array(out).to_string())
        })
    }

    /// The ranked editions for one book from the answers the app fetched (`answers_json`: an
    /// array of `{"source","status","body"}`, body as text): `{"editions":[...],"failures":[...]}`,
    /// each edition with its covers, the sources' IDs, `confidence` (`sure`, `likely`,
    /// `unsure`), `automatic` on the one an automatic fill may take, and the attribution to show.
    pub fn books_lookup_rank(query_json: String, answers_json: String, google_key: Option<String>) -> Result<String, AccountError> {
        guard(|| {
            use colophon_books::lookup;
            let q = lookup::Query::from_book(&parse_json(&query_json, "lookup:query")?);
            let (editions, failures) = ranked(&q, &answers_json, google_key)?;
            let auto = lookup::automatic(&editions).map(|e| e as *const _);
            let out: Vec<Value> = editions
                .iter()
                .map(|e| {
                    let mut j = e.to_json();
                    j["automatic"] = Value::Bool(auto == Some(e as *const _));
                    j
                })
                .collect();
            Ok(serde_json::json!({"editions": out, "failures": failures}).to_string())
        })
    }

    /// Whether an automatic fill looks up a book (`book_json`: the value `reading.books__book` gave).
    pub fn books_lookup_wanted(book_json: String, check_filled: bool) -> Result<bool, AccountError> {
        guard(|| Ok(colophon_books::lookup::wants_lookup(&parse_json(&book_json, "lookup:book")?, check_filled)))
    }

    /// What an automatic fill does with one book (`book_json`, as `books_lookup_wanted` takes it) and
    /// its ranked editions (`books_lookup_rank`'s `editions`): `{"outcome","entry","input"}` with
    /// `outcome` `write` (`input`: the `editBook` payload, blanks only; `entry`: what it sets),
    /// `needsALook` or `doubtful` (`entry`: the book and its best editions), or `settled`.
    pub fn books_lookup_fill(book_json: String, editions_json: String) -> Result<String, AccountError> {
        guard(|| {
            use colophon_books::lookup::{fill_book, Fill};
            let editions = parse_json(&editions_json, "lookup:editions")?;
            let editions = editions.as_array().map_or(&[][..], Vec::as_slice);
            Ok(match fill_book(&parse_json(&book_json, "lookup:book")?, editions) {
                Fill::Write { input, entry, .. } => json!({"outcome": "write", "entry": entry, "input": input}),
                Fill::NeedsALook(entry) => json!({"outcome": "needsALook", "entry": entry}),
                Fill::Doubtful(entry) => json!({"outcome": "doubtful", "entry": entry}),
                Fill::Settled => json!({"outcome": "settled"}),
            }
            .to_string())
        })
    }

    /// The `editBook` payload when a person picks an edition (one of `books_lookup_rank`'s) for a
    /// book (`book_json`: the value `reading.books__book` gave), with the cover at `cover_url` when
    /// they picked that too. The title and author are never in it. `null` when there is nothing to set.
    pub fn books_lookup_pick(book_json: String, edition_json: String, cover_url: Option<String>) -> Result<String, AccountError> {
        guard(|| {
            let detail = parse_json(&book_json, "lookup:book")?;
            let edition = parse_json(&edition_json, "lookup:edition")?;
            let input = colophon_books::lookup::pick_edition(&detail, &edition, cover_url.as_deref());
            let sets = input.as_object().is_some_and(|o| o.keys().any(|k| k != "id" && k != "expect"));
            Ok(if sets { input } else { Value::Null }.to_string())
        })
    }

    /// The link that opens a `ref` (JSON) in the app with this `library.app` link template, or
    /// nothing when the ref or the template is not one to follow (`colophon_core::catalog::record_link`).
    pub fn record_link(template: String, ref_json: String) -> Option<String> {
        colophon_core::catalog::record_link(&template, &serde_json::from_str(&ref_json).ok()?)
    }

    /// Whether `ref_json` is a well-formed `ref` (`{"namespace","kind","id","anchor"?}`, the anchor
    /// an object of at most 1024 canonical bytes). Its shape only: a ref gives no access.
    pub fn record_ref_is_valid(ref_json: String) -> bool {
        serde_json::from_str(&ref_json).is_ok_and(|v| colophon_core::v05::kinds::valid_ref(&v))
    }
}

/// The editions for `q` in the answers an app fetched (see [`books_lookup_rank`]), and what failed.
fn ranked(
    q: &colophon_books::lookup::Query,
    answers_json: &str,
    google_key: Option<String>,
) -> Result<(Vec<colophon_books::lookup::Edition>, Vec<String>), AccountError> {
    use colophon_books::lookup;
    let answers = parse_json(answers_json, "lookup:answers")?;
    let sources = lookup::Sources {
        google_key,
        ..lookup::Sources::default()
    };
    let mut found = Vec::new();
    let mut failures = Vec::new();
    for a in answers.as_array().into_iter().flatten() {
        let Some(source) = a["source"].as_str().and_then(lookup::Source::from_name) else {
            continue;
        };
        if a["status"].as_u64() != Some(200) {
            failures.push(format!("{} answered {}", source.name(), a["status"]));
            continue;
        }
        match lookup::parse(source, a["body"].as_str().unwrap_or("").as_bytes()) {
            Ok(c) => found.extend(c),
            Err(e) => failures.push(e),
        }
    }
    Ok((lookup::rank(q, found, &sources), failures))
}

fn parse_json(json: &str, code: &str) -> Result<Value, AccountError> {
    serde_json::from_str(json).map_err(|_| AccountError::Malformed {
        code: code.into(),
        detail: "expected JSON".into(),
    })
}

free_fn! {
    /// [`books_import_preview`] for several files read as one export: a Kindle folder from an
    /// Amazon data download. `names` are the files' paths, `lengths` their sizes in bytes, and
    /// `data` their bytes one after another in the same order.
    pub fn books_import_preview_files(names: Vec<String>, lengths: Vec<u32>, data: Vec<u8>, library_rows_json: String) -> Result<String, AccountError> {
        guard(|| {
            let parsed = parse_files(names, lengths, data)?;
            let rows = rows(&library_rows_json)?;
            Ok(colophon_books::exports::preview(&parsed, &rows).to_string())
        })
    }

    /// [`books_import_writes`] for several files read as one export (see
    /// [`books_import_preview_files`]).
    pub fn books_import_writes_files(names: Vec<String>, lengths: Vec<u32>, data: Vec<u8>, library_rows_json: String, chosen_ids_json: String) -> Result<String, AccountError> {
        guard(|| {
            let parsed = parse_files(names, lengths, data)?;
            let rows = rows(&library_rows_json)?;
            let chosen: Option<std::collections::HashSet<String>> = serde_json::from_str(&chosen_ids_json)
                .map_err(|_| AccountError::Malformed { code: "import:chosen".into(), detail: "expected an array of IDs or null".into() })?;
            Ok(Value::Array(colophon_books::exports::writes(&parsed, &rows, chosen.as_ref())).to_string())
        })
    }
}

/// `exports::Host` for an app: reads are answered at once, writes are listed in order for the app
/// to sign, since signing there is asynchronous.
struct Planner<F> {
    read: F,
    writes: Vec<Value>,
}

/// Stands for the operation a listed write will become.
const LATER: &str = "later";

impl<F: FnMut(&str, &Value) -> Option<Value>> Host for Planner<F> {
    fn call(
        &mut self,
        tool: &str,
        mut input: Value,
        request: Option<&str>,
    ) -> Result<CallResult, HostError> {
        let kind = tool.split_once("__").map_or(tool, |(_, kind)| kind);
        if request.is_none() {
            return match (self.read)(kind, &input) {
                Some(value) => Ok(CallResult::Read { value }),
                None => Err(HostError {
                    reason: "unavailable".into(),
                    detail: format!("`{kind}` could not be read"),
                }),
            };
        }
        if input["expect"] == LATER {
            if let Some(fields) = input.as_object_mut() {
                fields.remove("expect");
            }
        }
        self.writes.push(json!({"kind": kind, "input": input}));
        Ok(CallResult::Written {
            namespace: "reading.books".into(),
            operation: LATER.into(),
            id: None,
        })
    }
}

/// The writes for the books the person kept (`chosen`: a JSON array of candidate IDs, or `null` for
/// all), decided by the import every host shares: `{"writes":[{"kind","input"}],"report"}`. `read`
/// answers a `reading.books` query of the library as it is now.
pub fn plan_books_import(
    files: &[(String, Vec<u8>)],
    chosen: &str,
    read: impl FnMut(&str, &Value) -> Option<Value>,
) -> Result<String, AccountError> {
    let parsed =
        colophon_books::exports::parse_files(files).map_err(|why| AccountError::Malformed {
            code: "import:unreadable".into(),
            detail: why.chars().take(512).collect(),
        })?;
    let only: Option<std::collections::HashSet<String>> = serde_json::from_str(chosen)
        .map_err(|_| AccountError::bad("the chosen books are an array of IDs or null"))?;
    let mut host = Planner {
        read,
        writes: Vec::new(),
    };
    let options = Options {
        only,
        ..Options::default()
    };
    let report = colophon_books::exports::apply(&mut host, &parsed, &options).map_err(|e| {
        AccountError::Refused {
            code: e.reason.clone(),
            reason: e.reason,
            detail: e.detail,
        }
    })?;
    Ok(json!({"writes": host.writes, "report": report}).to_string())
}

fn parse_files(
    names: Vec<String>,
    lengths: Vec<u32>,
    data: Vec<u8>,
) -> Result<colophon_books::exports::Parsed, AccountError> {
    let files = split_files(names, lengths, data)?;
    colophon_books::exports::parse_files(&files).map_err(|why| AccountError::Malformed {
        code: "import:unreadable".into(),
        detail: why.chars().take(512).collect(),
    })
}

/// An export's files, from their names, their sizes and all their bytes in the same order.
fn split_files(
    names: Vec<String>,
    lengths: Vec<u32>,
    data: Vec<u8>,
) -> Result<Vec<(String, Vec<u8>)>, AccountError> {
    let bad = |detail: &str| AccountError::Malformed {
        code: "import:files".into(),
        detail: detail.into(),
    };
    if names.len() != lengths.len() {
        return Err(bad("names and lengths differ in count"));
    }
    let mut files = Vec::with_capacity(names.len());
    let mut at = 0usize;
    for (name, len) in names.into_iter().zip(lengths) {
        let end = at
            .checked_add(len as usize)
            .filter(|e| *e <= data.len())
            .ok_or_else(|| bad("lengths run past the data"))?;
        files.push((name, data[at..end].to_vec()));
        at = end;
    }
    if at != data.len() {
        return Err(bad("data left over after the last file"));
    }
    Ok(files)
}

fn rows(json: &str) -> Result<Vec<Value>, AccountError> {
    serde_json::from_str(json).map_err(|_| AccountError::Malformed {
        code: "import:rows".into(),
        detail: "expected the array of reading.books rows".into(),
    })
}
