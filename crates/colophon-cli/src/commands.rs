//! The commands, as functions of an [`Env`] that return what to print and the exit code.
use crate::args::{read_input, Args, Command, USAGE};
use crate::behind::Consent;
use crate::dir::{list_members, lock, select_member};
use crate::error::{CliError, CliResult, EXIT_NOT_JOINED, EXIT_OK, EXIT_REFUSED};
use crate::host::{Env, Reading, Session};
use crate::state::{self, MemberFile};
use colophon_core::domain::Effect;
use colophon_core::model::Outcome;
use colophon_core::v05::account::CallResult;
use colophon_core::v05::suggest::ChatApp;
use serde_json::{json, Value};

/// What a command prints, and how it exits.
#[derive(Debug, Clone)]
pub struct Reply {
    /// The JSON object (stdout under `--json` or when stdout is not a terminal).
    pub value: Value,
    /// The words for a terminal, when they differ from the JSON.
    pub text: Option<String>,
    /// The exit code.
    pub exit: i32,
}

/// What a read of the library finds (`homes`, `changes`, `requests`, `purchases`, `conflicts`):
/// the facts for a script and the words for a person. The CLI prints it as a [`Reply`]; the MCP
/// server's `library_*` tools return the facts with the words as `detail`.
pub(crate) struct Report {
    pub value: Value,
    pub text: String,
}

impl Report {
    /// The facts, with the words as `detail` (an MCP tool's answer).
    pub(crate) fn detailed(mut self) -> Value {
        self.value["detail"] = Value::String(self.text);
        self.value
    }
}

impl From<Report> for Reply {
    fn from(r: Report) -> Self {
        ok(r.value, r.text)
    }
}

pub(crate) fn ok(value: Value, text: String) -> Reply {
    Reply::ok(value).with_text(text)
}

impl Reply {
    fn ok(value: Value) -> Self {
        Self {
            value,
            text: None,
            exit: EXIT_OK,
        }
    }
    fn with_text(mut self, text: String) -> Self {
        self.text = Some(text);
        self
    }
}

/// The member a command acts as: `--as`, else `COLOPHON_MEMBER`.
pub fn wanted_member(args: &Args) -> Option<String> {
    args.member.clone().or_else(|| {
        std::env::var("COLOPHON_MEMBER")
            .ok()
            .filter(|s| !s.is_empty())
    })
}

/// Whether a command only reads: it never signs or renews anything in the library, nor takes up
/// a key that was let in. `call` reads or writes as its tool does, and an MCP server as each call does.
fn only_reads(command: &Command) -> bool {
    match command {
        Command::Help | Command::Version | Command::Status | Command::Tools | Command::Log { .. } => true,
        Command::Call { read_only, .. } => *read_only,
        Command::Join { .. } | Command::Mcp | Command::Sync | Command::SyncAt(_) | Command::Leave { .. } | Command::Migrate { .. } => false,
        Command::Ext { name, rest } => crate::owner::only_reads(name, rest),
    }
}

/// Whether a person asks for a change with this command, so they may also choose to leave
/// someone behind. What `sync` or a standing agent does by itself and what an MCP client asks never may.
pub(crate) fn a_person_changes(command: &Command) -> bool {
    !only_reads(command)
        && !matches!(command, Command::Sync | Command::SyncAt(_) | Command::Mcp)
        && !matches!(command, Command::Ext { name, rest } if name.starts_with("mcp")
            || name == "agent" && rest.first().is_some_and(|verb| verb == "mcp" || verb == "run"))
}

/// Run a parsed command line.
pub fn run(env: &mut Env, args: &Args) -> CliResult<Reply> {
    // A `--dry-run` previews: for as long as the command runs, nothing syncs, signs or is sent.
    let dry = args.command.is_dry_run();
    let _preview = crate::host::Preview::begin(dry);
    let _reading = Reading::begin(only_reads(&args.command));
    let _consent = if a_person_changes(&args.command) {
        Consent::begin(args.leave_behind, env.confirm.clone())
    } else {
        Consent::never()
    };
    let mut reply = run_command(env, args)?;
    let left = crate::behind::shown();
    if !left.is_empty() {
        reply.value["leavesBehind"] = crate::behind::rows(&left);
        if dry {
            env.say(&crate::behind::text(&left));
        }
    }
    Ok(reply)
}

fn run_command(env: &mut Env, args: &Args) -> CliResult<Reply> {
    let wanted = wanted_member(args);
    let wanted = wanted.as_deref();
    match &args.command {
        Command::Help => Ok(Reply::ok(json!({"ok": true, "usage": USAGE})).with_text(USAGE.into())),
        Command::Version => {
            let (version, commit) = (env!("CARGO_PKG_VERSION"), env!("COLOPHON_COMMIT"));
            Ok(
                Reply::ok(json!({"ok": true, "version": version, "commit": commit}))
                    .with_text(format!("colophon {version} ({commit})")),
            )
        }
        Command::Join {
            invite,
            label,
            asks,
            wait,
            timeout_secs,
            accept_unpinned,
        } => {
            let j = crate::join::join(
                env,
                wanted,
                invite,
                label,
                asks,
                *wait,
                *timeout_secs,
                *accept_unpinned,
            )?;
            if j.awaiting {
                let m = select_member(
                    &env.root,
                    Some(j.value["member"].as_str().unwrap_or_default()),
                )
                .and_then(|d| MemberFile::load(&d));
                let text = m.map(|m| crate::join::awaiting_text(&m)).ok();
                Ok(Reply {
                    value: j.value,
                    text,
                    exit: EXIT_NOT_JOINED,
                })
            } else {
                let text = format!(
                    "Let in: this computer opens the library as `{}`.",
                    j.value["member"].as_str().unwrap_or("")
                );
                if let Some(e) = &j.failed {
                    // Joined, but the sync after it failed: say so and fail with it.
                    env.say(&format!("Let in, but catching up with the home failed: {}", e.detail()));
                    return Ok(Reply {
                        value: j.value,
                        text: Some(text),
                        exit: e.exit_code(),
                    });
                }
                Ok(Reply::ok(j.value).with_text(text))
            }
        }
        Command::Status => status(env),
        Command::Tools => {
            let s = crate::join::open(env, select_member(&env.root, wanted)?)?;
            let tools = s.tools();
            let text = tools
                .iter()
                .map(|t| {
                    let effect = match t.effect {
                        Some(Effect::Read) => "read",
                        Some(Effect::Write) => "write",
                        Some(Effect::Propose) => "propose",
                        None => "",
                    };
                    format!("{:<8} {}  {}", effect, t.name, t.description)
                })
                .collect::<Vec<_>>()
                .join("\n");
            Ok(Reply::ok(json!({"ok": true, "tools": tools})).with_text(text))
        }
        Command::Call {
            tool,
            input,
            request_id,
            read_only,
            no_sync,
            propose,
        } => {
            let input = read_input(input)?;
            let mut s = crate::join::open(env, select_member(&env.root, wanted)?)?;
            if !no_sync {
                // Only a write that follows does upkeep, when it is published.
                let _reading = Reading::begin(true);
                s.sync(env)?;
            }
            let (tool, effect) = if tool.contains("__") {
                let effect = if *read_only { s.effect_of(tool) } else { None };
                (tool.clone(), effect)
            } else {
                resolve_short_tool(&s, tool)?
            };
            if *read_only && effect.is_some_and(|e| e != Effect::Read) {
                return Err(CliError::Usage(format!(
                    "`{tool}` is not a read tool: use `colophon call`"
                )));
            }
            let held = ChatApp { pairing: "call-propose", name: None };
            call_tool(env, &mut s, &tool, input, request_id.as_deref(), !no_sync, propose.then_some(&held))
        }
        // Served by `crate::mcp::serve` over the process's standard streams (`main.rs`); a
        // caller that reaches here has no streams to serve on.
        Command::Mcp => Err(CliError::Usage(
            "mcp serves standard input and output: run it as its own process".into(),
        )),
        Command::Sync | Command::SyncAt(_) => {
            let dir = select_member(&env.root, wanted)?;
            let mut s = if let Command::SyncAt(address) = &args.command {
                let mut s = Session::open(env, dir)?;
                s.catch_up_at(env, address)?;
                s
            } else {
                crate::join::open(env, dir)?
            };
            let synced = s.sync_active(env)?;
            for f in &synced.faults {
                env.say(f);
            }
            let account = s.engine.account();
            let (frozen, into) = (account.is_combined_frozen(), account.combined_into().cloned());
            let text = if let Some(name) = s.successor() {
                format!(
                    "This library {} into {name}. Anything written here and not sent before that is only on this computer.",
                    if frozen { "was closed" } else { "is closing" },
                )
            } else if synced.deferred || !synced.faults.is_empty() {
                // What it was is said above.
                "Synced, but not everything went through. `colophon sync` tries again.".to_string()
            } else if synced.changed.is_empty() {
                "Up to date with the library's home.".to_string()
            } else {
                format!(
                    "Caught up with the library's home: new changes in {}.",
                    crate::words::parts(&synced.changed)
                )
            };
            Ok(Reply::ok(json!({
                "ok": true, "stored": synced.stored, "changed": synced.changed,
                "faults": synced.faults, "warnings": synced.warnings, "upkeep": synced.upkeep,
                "standing": s.state.standing, "closedInto": into.filter(|_| frozen),
            }))
            .with_text(text))
        }
        Command::Log {
            mine: _,
            namespace,
            limit,
        } => {
            let s = crate::join::open(env, select_member(&env.root, wanted)?)?;
            let namespaces = match namespace {
                Some(n) => vec![n.clone()],
                None => s.member.namespaces.clone(),
            };
            let mut items = Vec::new();
            'ns: for ns in &namespaces {
                let mut offset = 0;
                loop {
                    let page = match s.engine.history(ns, offset, 200)? {
                        Outcome::Success { value, .. } => value,
                        Outcome::Failure { reason, detail, .. } => {
                            env.say(&format!("{ns}: {reason}: {detail}"));
                            continue 'ns;
                        }
                    };
                    for op in page.items.into_iter().filter(|o| o.author == s.id()) {
                        items.push(json!({"namespace": ns, "operation": op}));
                        if items.len() >= *limit {
                            break 'ns;
                        }
                    }
                    match page.next_offset {
                        Some(n) => offset = n,
                        None => break,
                    }
                }
            }
            Ok(Reply::ok(json!({"ok": true, "log": items})))
        }
        Command::Leave { yes } => leave(env, wanted, *yes),
        Command::Migrate { from } => {
            let (value, text) = crate::migrate::migrate(env, std::path::Path::new(from), wanted)?;
            Ok(Reply::ok(value).with_text(text))
        }
        Command::Ext { name, rest } => match crate::owner::run(env, wanted, name, rest) {
            // Not a failure: the change is made here and waits for another owner.
            Err(CliError::NeedsOwner { detail, line, owners }) => Ok(ok(
                json!({"ok": true, "waiting": true, "cosign": line, "owners": owners}),
                detail,
            )),
            reply => reply,
        },
    }
}

/// Call `tool` on an open, caught-up session, and publish what it wrote when `publish`: the one
/// path `call`, `query` and `mcp` share. The reply is the JSON `call` prints. A write committed
/// on this machine whose publication failed is still a reply (`"published": false`, with the
/// sync's failure and its exit code), never an error: the write happened, and repeating the
/// call with the same request ID returns it without signing again.
pub fn call_tool(
    env: &mut Env,
    s: &mut Session,
    tool: &str,
    input: Value,
    request_id: Option<&str>,
    publish: bool,
    from: Option<&ChatApp<'_>>,
) -> CliResult<Reply> {
    let result = s.call(tool, input, request_id, from).map_err(|e| {
        if e.reason() == "notGranted" && crate::has_tool(tool) {
            CliError::refused("outOfScope", "That tool isn't part of the access this key was given.")
        } else {
            e
        }
    })?;
    let value = json!({"ok": true, "tool": tool, "result": result});
    let CallResult::Written { namespace, operation, .. } = &result else {
        let read = matches!(result, CallResult::Read { .. });
        return Ok(if publish && !read { publish_write(env, s, value) } else { Reply::ok(value) });
    };
    let kind = tool.split_once("__").map_or(tool, |(_, kind)| kind);
    if !publish {
        let mut value = value;
        value["published"] = json!(false);
        if has_basis(s, namespace, kind) {
            value["detail"] = json!("Saved on this computer. Someone else's change can still come first: sync, and look at `invalidOperations` before acting on it.");
        }
        return Ok(Reply::ok(value));
    }
    let reply = publish_write(env, s, value);
    Ok(accepted(env, s, reply, namespace, kind, operation))
}

/// The answer to a published write, once it is known whether the write counts.
pub(crate) fn accepted(
    env: &mut Env,
    s: &mut Session,
    mut reply: Reply,
    namespace: &str,
    kind: &str,
    operation: &str,
) -> Reply {
    if reply.value["published"] == true && has_basis(s, namespace, kind) {
        // Somebody may have decided on the same state a moment ago. What they wrote can still
        // arrive and sort first, so look once more before saying that this write counts.
        (env.sleep)(BASIS_SETTLE_MS);
        if let Err(e) = s.sync_active(env) {
            reply.value["sync"] = e.to_json();
            reply.exit = e.exit_code();
        }
    }
    if let Some((code, why)) = not_accepted(s, namespace, operation) {
        let outdated = code == "outdated";
        reply.value["ok"] = json!(false);
        reply.value["reason"] = json!(if outdated || code == "rule" { &code } else { "notAccepted" });
        reply.value["detail"] = json!(if outdated {
            "Someone else's change to this record came first, so this one does not count. Read the record again before deciding.".into()
        } else {
            format!("The library did not accept this change ({why}). Read the record again.")
        });
        reply.exit = EXIT_REFUSED;
    }
    reply
}

/// How long a write that names its basis waits for others made at the same moment.
const BASIS_SETTLE_MS: u64 = 2_000;

fn ask(s: &Session, namespace: &str, query: &str) -> Value {
    match s.engine.account().query(namespace, query, json!({})) {
        Ok(Outcome::Success { value, .. }) => value,
        _ => Value::Null,
    }
}

/// Whether writes of this kind name their `basis`.
fn has_basis(s: &Session, namespace: &str, kind: &str) -> bool {
    let kinds = ask(s, namespace, "kinds");
    let mut documents = kinds["kinds"].as_array().or(kinds.as_array()).into_iter().flatten();
    documents.any(|k| k["name"] == kind && k["rules"]["basis"].is_string())
}

/// Why a stored write was refused where it folds, if it was and this key can read it.
fn not_accepted(s: &Session, namespace: &str, operation: &str) -> Option<(String, String)> {
    let refused = ask(s, namespace, "invalidOperations");
    let row = refused.as_array()?.iter().find(|r| r["operation"] == operation)?;
    let reason = &row["reason"];
    let code = reason["code"].as_str().unwrap_or("refused");
    Some((code.to_owned(), reason["detail"].as_str().unwrap_or(code).to_owned()))
}

/// The local write is durable even when its publication fails. Keep the receipt
/// and report the sync error separately for write, call and MCP.
pub(crate) fn publish_write(env: &mut Env, s: &mut Session, value: Value) -> Reply {
    let result = s.publish(env);
    publication_result(env, value, result)
}

/// Report the completed exchange without starting another one after a refusal.
pub(crate) fn publication_result<T>(env: &mut Env, mut value: Value, result: CliResult<T>) -> Reply {
    value["published"] = json!(result.is_ok());
    let mut reply = Reply::ok(value);
    if let Err(e) = result {
        env.say(&format!(
            "Saved on this computer, but the library's home has not confirmed it: {} The next sync sends it if it is missing there and still taken.",
            e.detail()
        ));
        reply.value["sync"] = e.to_json();
        reply.exit = e.exit_code();
    }
    reply
}

/// Resolve a short name and its effect from the same member tool list.
fn resolve_short_tool(s: &Session, tool: &str) -> CliResult<(String, Option<Effect>)> {
    // The first `__` ends the namespace; a kind may have more of them, or start with `_`.
    let mut matches = s.tools().into_iter().filter(|t| t.name.split_once("__").is_some_and(|(_, name)| name == tool));
    let Some(first) = matches.next() else {
        return Ok((tool.to_string(), None));
    };
    let Some(second) = matches.next() else {
        return Ok((first.name, first.effect));
    };
    let mut names = vec![first.name, second.name];
    names.extend(matches.map(|t| t.name));
    Err(CliError::Usage(format!(
        "`{tool}` names several tools: {}",
        names.join(", ")
    )))
}

/// Where one key on this computer stands, in a state code (for `--json`) and a sentence:
/// what it may do and until when, or what it waits for and where, or why it ended.
pub(crate) fn access_words(m: &MemberFile, st: &state::StateFile, now: i64) -> (&'static str, String) {
    let (code, mut text) = standing_words(m, st, now);
    if st.not_following_ms.is_some() {
        text.push(' ');
        text.push_str(&crate::words::not_following(st.not_following_ms, st.last_sync_ms));
    }
    (code, text)
}

fn standing_words(m: &MemberFile, st: &state::StateFile, now: i64) -> (&'static str, String) {
    use crate::words::when;
    if !m.joined {
        return ("awaitingApproval", crate::join::awaiting_text(m));
    }
    if m.controller {
        return (
            "joined",
            format!("\"{}\" is the library's own key: it can let others in and change keys and homes.", m.label),
        );
    }
    let standing = st.standing.clone().unwrap_or(Value::Null);
    let row = match serde_json::from_value::<colophon_core::v05::account::MemberInfo>(standing) {
        Ok(row) if row.member.id == m.member => row,
        _ => {
            return (
                "unknown",
                format!("Current access for \"{}\" could not be verified. Sync again.", m.label),
            );
        }
    };
    if row.member.revoked_at.is_some() {
        return (
            "revoked",
            format!(
                "\"{}\" was removed from the library. To come back, delete this key with \
                 `colophon leave` and ask with a new one (`colophon request`).",
                m.label
            ),
        );
    }
    if row.provisional {
        return ("awaitingApproval", format!("\"{}\" is waiting to be let in.", m.label));
    }
    let expires = row.expires_ms;
    if let Some(end) = expires.filter(|e| *e < now) {
        return (
            "expired",
            format!(
                "Access for \"{}\" ended {}. Ask the person who keeps the library to give it a \
                 later end (`colophon access {} --until 30d` on their computer), then run `colophon sync` \
                 here. It needs no new request.",
                m.label,
                when(end),
                &m.member[..m.member.len().min(16)]
            ),
        );
    }
    let scope = crate::owner::effective_scope(&row);
    let access = if scope.is_empty() {
        "has no current access to records".to_string()
    } else {
        format!("can {}", crate::owner::scope_words(&scope))
    };
    let mut text = format!(
        "\"{}\" {access}{}.",
        m.label,
        match expires {
            Some(end) => format!(" until {}", when(end)),
            None => String::new(),
        }
    );
    if let Some(budget) = row.member.grant.as_ref().and_then(|g| g.write_budget) {
        let left = budget.saturating_sub(row.member.writes);
        text.push_str(&format!(" {left} of its {budget} changes are left."));
    }
    match st.last_sync_ms {
        Some(at) => text.push_str(&format!(" Last caught up {}.", when(at))),
        None => text.push_str(" It hasn't caught up with the library's home yet."),
    }
    if let Some(until) = st.backoff_until_ms.filter(|u| *u > now) {
        text.push_str(&format!(" The home asked it to wait until {}.", when(until)));
    }
    ("joined", text)
}

fn status(env: &mut Env) -> CliResult<Reply> {
    let mut members = Vec::new();
    let mut lines = Vec::new();
    for d in list_members(&env.root)? {
        let Ok(mut m) = MemberFile::load(&d) else {
            members.push(json!({"member": d.name, "account": d.account, "damaged": true}));
            lines.push(format!(
                "`{}`: this computer's files for it are damaged; delete them with `colophon leave --as {}/{}`.",
                d.name, d.account, d.name
            ));
            continue;
        };
        let mut let_in = None;
        if !m.joined {
            // Let in since the last command? Look, quietly: status still answers offline.
            match crate::join::open(env, d.clone()) {
                Ok(_) => m = MemberFile::load(&d)?,
                Err(e) if e.reason() == crate::second_key::LET_IN => let_in = Some(e.detail().to_owned()),
                Err(_) => {}
            }
        }
        let st = state::load(&d).unwrap_or_default();
        let standing = st.standing.clone().unwrap_or(Value::Null);
        let expires = standing["expires_ms"].as_i64();
        let (state_word, sentence) = match let_in {
            Some(words) => (crate::second_key::LET_IN, words),
            None => access_words(&m, &st, env.now()),
        };
        lines.push(format!(
            "{} (library {}, `{}`):\n  {}",
            m.label,
            &m.account[..8],
            m.name,
            sentence.replace('\n', "\n  ")
        ));
        members.push(json!({
            "member": m.name, "memberId": m.member, "account": m.account, "home": m.home,
            "label": m.label, "state": state_word, "asked": m.terms,
            "standing": st.standing, "expiresMs": expires,
            "writesLeft": standing["member"]["grant"]["writeBudget"].as_u64().map(|b| {
                b.saturating_sub(standing["member"]["writes"].as_u64().unwrap_or(0))
            }),
            "lastSyncMs": st.last_sync_ms, "backoffUntilMs": st.backoff_until_ms,
            "notFollowingSinceMs": st.not_following_ms,
            "ledger": st.ledger.len(),
        }));
    }
    let text = if lines.is_empty() {
        "This computer has no keys for any library yet. Ask to be let in with `colophon request`, \
         or make a library with `colophon create`."
            .to_string()
    } else {
        lines.join("\n")
    };
    Ok(Reply::ok(json!({"ok": true, "members": members})).with_text(text))
}

fn leave(env: &mut Env, wanted: Option<&str>, yes: bool) -> CliResult<Reply> {
    use std::io::IsTerminal;
    let d = select_member(&env.root, wanted)?;
    let _held = lock(&d)?;
    let m = MemberFile::load(&d)?;
    if !yes {
        if !std::io::stdin().is_terminal() {
            return Err(CliError::Usage(
                "leave deletes this computer's key for the library: pass --yes".into(),
            ));
        }
        eprint!(
            "Delete this computer's key and copy of the library for `{}`? Type its name: ",
            d.name
        );
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        if line.trim() != d.name {
            return Err(CliError::Usage("not confirmed".into()));
        }
    }
    // Overwrite the key before unlinking it: a copy on disk is the member.
    d.open(false)?.shred(crate::dir::KEY_FILE)?;
    std::fs::remove_dir_all(&d.path)?;
    if let Some(parent) = d.path.parent() {
        let _ = std::fs::remove_dir(parent);
    }
    let next = format!(
        "The library still lets \"{}\" in until its owner ends that: on a device that has the \
         library, Settings > Library > Access, or `colophon revoke {}` on the computer that keeps \
         the library's key.",
        m.label,
        &m.member[..m.member.len().min(16)]
    );
    env.say(&next);
    Ok(Reply::ok(json!({
        "ok": true, "left": d.name, "memberId": m.member, "account": m.account,
        "revoke": next,
    }))
    .with_text(format!("Deleted this computer's key and copy of the library for `{}`.", d.name)))
}
