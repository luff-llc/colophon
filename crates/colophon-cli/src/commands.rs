//! The commands, as functions of an [`Env`] that return what to print and the exit code.
use crate::args::{read_input, Args, Command, USAGE};
use crate::dir::{list_members, lock, select_member};
use crate::error::{CliError, CliResult, EXIT_NOT_JOINED, EXIT_OK};
use crate::host::{Env, Session};
use crate::state::{self, MemberFile};
use colophon_core::domain::Effect;
use colophon_core::model::Outcome;
use colophon_core::v05::account::Account;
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

/// Run a parsed command line.
pub fn run(env: &mut Env, args: &Args) -> CliResult<Reply> {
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
        } => {
            let input = read_input(input)?;
            let mut s = crate::join::open(env, select_member(&env.root, wanted)?)?;
            if !no_sync {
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
            call_tool(env, &mut s, &tool, input, request_id.as_deref(), !no_sync, None)
        }
        // Served by `crate::mcp::serve` over the process's standard streams (`main.rs`); a
        // caller that reaches here has no streams to serve on.
        Command::Mcp => Err(CliError::Usage(
            "mcp serves standard input and output: run it as its own process".into(),
        )),
        Command::Sync => {
            let mut s = crate::join::open(env, select_member(&env.root, wanted)?)?;
            let synced = s.sync_active(env)?;
            for f in &synced.faults {
                env.say(f);
            }
            let text = if synced.changed.is_empty() {
                "Up to date with the library's home.".to_string()
            } else {
                format!(
                    "Caught up with the library's home: new changes in {}.",
                    crate::words::parts(&synced.changed)
                )
            };
            Ok(Reply::ok(json!({
                "ok": true, "stored": synced.stored, "changed": synced.changed,
                "faults": synced.faults, "warnings": synced.warnings, "standing": s.state.standing,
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
        Command::Ext { name, rest } => crate::owner::run(env, wanted, name, rest),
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
    pairing: Option<&str>,
) -> CliResult<Reply> {
    let result = s.call(tool, input, request_id, pairing).map_err(|e| {
        if e.reason() == "notGranted" && Account::has_tool(&crate::modules(), tool) {
            CliError::refused("outOfScope", "That tool isn't part of the access this key was given.")
        } else {
            e
        }
    })?;
    let value = json!({"ok": true, "tool": tool, "result": result});
    let wrote = !matches!(result, colophon_core::v05::account::CallResult::Read { .. });
    if wrote && publish {
        return Ok(publish_write(env, s, value));
    }
    Ok(Reply::ok(value))
}

/// The local write is durable even when its publication fails. Keep the receipt
/// and report the sync error separately for write, call and MCP.
pub(crate) fn publish_write(env: &mut Env, s: &mut Session, mut value: Value) -> Reply {
    let result = s.sync_active(env);
    value["published"] = json!(result.is_ok());
    let mut reply = Reply::ok(value);
    if let Err(e) = result {
        env.say(&format!(
            "Saved on this computer, but not yet at the library's home: {} The next sync sends it.",
            e.detail()
        ));
        reply.value["sync"] = e.to_json();
        reply.exit = e.exit_code();
    }
    reply
}

/// Resolve a short name and its effect from the same member tool list.
fn resolve_short_tool(s: &Session, tool: &str) -> CliResult<(String, Option<Effect>)> {
    let suffix = format!("__{tool}");
    let mut matches = s.tools().into_iter().filter(|t| t.name.ends_with(&suffix));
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

fn status(env: &Env) -> CliResult<Reply> {
    let mut members = Vec::new();
    let mut lines = Vec::new();
    for d in list_members(&env.root)? {
        let Ok(m) = MemberFile::load(&d) else {
            members.push(json!({"member": d.name, "account": d.account, "damaged": true}));
            continue;
        };
        let st = state::load(&d).unwrap_or_default();
        let standing = st.standing.clone().unwrap_or(Value::Null);
        let expires = standing["expires_ms"].as_i64();
        let state_word = if !m.joined {
            "awaitingApproval"
        } else if standing["member"]["revokedAt"].is_u64() {
            "revoked"
        } else if expires.is_some_and(|e| e < env.now()) {
            "expired"
        } else {
            "joined"
        };
        lines.push(format!(
            "{}/{}  {}  \"{}\"  {}",
            &m.account[..8],
            m.name,
            state_word,
            m.label,
            m.home
        ));
        members.push(json!({
            "member": m.name, "memberId": m.member, "account": m.account, "home": m.home,
            "label": m.label, "state": state_word, "asked": m.terms,
            "standing": st.standing, "expiresMs": expires,
            "writesLeft": standing["member"]["grant"]["writeBudget"].as_u64().map(|b| {
                b.saturating_sub(standing["member"]["writes"].as_u64().unwrap_or(0))
            }),
            "lastSyncMs": st.last_sync_ms, "backoffUntilMs": st.backoff_until_ms,
            "ledger": st.ledger.len(),
        }));
    }
    let text = if lines.is_empty() {
        "No members on this machine.".to_string()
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
