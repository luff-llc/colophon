//! `colophon law`: the constitution's drafting tools over this library's law in force (galley
//! `docs/constitution/`, colophon `docs/colophon-0.7-acts.md`). Show it, draw its graph, check a
//! draft for warnings and preview what a draft would newly allow and refuse, for every key this
//! library knows. `law adopt|propose <file>`, `law cancel` and `law enact <proposal>` are the
//! law acts, signed by this device's key.
use crate::commands::Reply;
use crate::error::{CliError, CliResult};
use crate::host::{Env, Session};
use colophon_law::file::{parse_json, parse_law};
use colophon_law::Law;
use serde_json::{json, Value};

fn usage(s: impl Into<String>) -> CliError {
    CliError::Usage(s.into())
}

fn ok(value: Value, text: String) -> Reply {
    Reply {
        value,
        text: Some(text),
        exit: 0,
    }
}

/// `colophon law show|graph|check|preview`: the views the core draws (`Account::law_*`).
pub fn run(env: &mut Env, session: Session, rest: &[String]) -> CliResult<Reply> {
    let _ = env;
    let account = session.engine.account();
    let view = match rest {
        [cmd] if cmd == "show" => account.law_show()?,
        [cmd] if cmd == "graph" => account.law_graph()?,
        [cmd] if cmd == "acts" => {
            let acts = colophon_law::modules::named::ACTS;
            return Ok(ok(json!({"acts": acts}), acts.join("\n") + "\n"));
        }
        [cmd, file] if cmd == "check" => account.law_check(&read_draft(file)?)?,
        [cmd, file] if cmd == "preview" => account.law_preview(&read_draft(file)?)?,
        [cmd, act, args] if cmd == "try" => {
            let mut view = account.act_preview(act, &read_args(args)?)?;
            let ends = account.act_ends_reading(act, &read_args(args)?)?;
            if !ends.is_empty() {
                view.text.push_str(&format!(
                    "Takes a reader away from: {}. Each gets a new key afterwards.\n",
                    ends.join(", ")
                ));
            }
            view.value["endsReading"] = json!(ends);
            view
        }
        _ => return Err(usage(USE)),
    };
    Ok(ok(view.value, view.text))
}

const USE: &str = "law show | law graph | law check <file> | law preview <file> | \
                   law adopt <file> | law propose <file> | law cancel | law enact <proposal> | \
                   law acts | law try <act> <json> | law do <act> <json>";

/// What one named act did.
pub struct Done {
    /// The law has a delay: the act waits it out and nothing else was done yet.
    pub held: bool,
    /// The law's revision afterwards.
    pub revision: u64,
    /// The namespaces a reader left.
    pub ends: Vec<String>,
    /// Those namespaces got a new key.
    pub rekeyed: bool,
    /// The members that were sealed keys they were owed.
    pub shared: std::collections::BTreeSet<String>,
}

/// Do one named act as this device's key: sign the statement and the entry, store it and
/// sync; then keep the read binding both ways. A key the act lets read is sealed the keys it
/// is owed, and the namespaces a reader left get a new key, so it cannot open what is
/// written next.
pub fn do_act(env: &mut Env, s: &mut Session, act: &str, args: &Value) -> CliResult<Done> {
    use colophon_core::v05::account::LawChange;
    use colophon_core::v05::write::SignatureResult;
    let me = s.id().to_string();
    let account = s.engine.account();
    let ends = account.act_ends_reading(act, args)?;
    let evidence =
        account.begin_act(act, args, vec![], std::slice::from_ref(&me), Some(crate::host::fresh()?))?;
    let held = matches!(evidence.change(), LawChange::Propose(_));
    let signature = SignatureResult {
        signature: s.sign_raw(&evidence.statement_bytes()),
        assertion: None,
    };
    let action = s.engine.account().begin_law(evidence, vec![signature])?;
    s.act(action)?;
    s.sync(env)?;
    let revision = s.engine.account().law_revision();
    let mut done = Done { held, revision, ends, rekeyed: false, shared: Default::default() };
    if held {
        return Ok(done);
    }
    done.shared = s
        .engine
        .account()
        .owed_shares()
        .into_iter()
        .filter(|o| !o.provisional)
        .map(|o| o.member)
        .collect();
    for member in &done.shared {
        let action = s.engine.account().begin_renew_shares(
            member,
            std::slice::from_ref(&me),
            crate::host::fresh()?,
        )?;
        s.act(action)?;
    }
    if !done.shared.is_empty() {
        s.sync(env)?;
    }
    if !done.ends.is_empty() {
        let action = s.engine.account().begin_rekey(
            &done.ends,
            std::slice::from_ref(&me),
            crate::host::fresh()?,
        )?;
        s.act(action)?;
        s.sync(env)?;
        done.rekeyed = true;
    }
    Ok(done)
}

/// The law acts: sign the statement and the entry with this device's key, store it and sync.
pub fn write(env: &mut Env, mut s: Session, rest: &[String]) -> CliResult<Reply> {
    use colophon_core::v05::account::LawChange;
    use colophon_core::v05::write::SignatureResult;
    let me = s.id().to_string();
    let account = s.engine.account();
    let before = account.law_revision();
    if let [cmd, act, args] = rest {
        if cmd == "do" {
            let done = do_act(env, &mut s, act, &read_args(args)?)?;
            let Done { held, revision: rev, ends, rekeyed, shared: owed } = done;
            let mut text = if held {
                format!("{act} is waiting out the law's delay. Run `colophon law enact <proposal>` after it.")
            } else {
                format!("Done: {act}. The law is at revision {rev} (was {before}).")
            };
            if rekeyed {
                text.push_str(&format!(
                    "\nA reader left {}: what is written there next has a new key.",
                    ends.join(", ")
                ));
            } else if !ends.is_empty() {
                text.push_str(&format!(
                    "\nA reader leaves {} when this takes effect; a new key starts there then.",
                    ends.join(", ")
                ));
            }
            return Ok(ok(
                json!({"ok": true, "act": act, "held": held, "revision": rev, "was": before, "endsReading": ends, "rekeyed": rekeyed, "shared": owed}),
                text,
            ));
        }
    }
    let (action, done) = match rest {
        [cmd, file] if cmd == "adopt" || cmd == "propose" => {
            let draft = read_draft(file)?;
            let change = if cmd == "adopt" {
                LawChange::Amend(draft)
            } else {
                LawChange::Propose(draft)
            };
            (change, cmd.as_str())
        }
        [cmd] if cmd == "cancel" => (LawChange::Cancel, "cancel"),
        [cmd, proposal] if cmd == "enact" => {
            let action = account.begin_law_enact(proposal)?;
            s.act(action)?;
            s.sync(env)?;
            let rev = s.engine.account().law_revision();
            return Ok(ok(
                json!({"ok": true, "revision": rev}),
                format!("Enacted the held change. The law is at revision {rev}."),
            ));
        }
        _ => return Err(usage(USE)),
    };
    let evidence = account.begin_law_evidence(action, vec![], &[me])?;
    let signature = SignatureResult {
        signature: s.sign_raw(&evidence.statement_bytes()),
        assertion: None,
    };
    let action = s.engine.account().begin_law(evidence, vec![signature])?;
    s.act(action)?;
    s.sync(env)?;
    let rev = s.engine.account().law_revision();
    let text = match done {
        "adopt" => format!("Adopted the new law. It is at revision {rev} (was {before})."),
        "propose" => "Proposed the new law. It takes effect after the delay, unless someone \
                      cancels it; then run `colophon law enact <proposal>`."
            .to_owned(),
        _ => "Cancelled the changes that were waiting.".to_owned(),
    };
    Ok(ok(
        json!({"ok": true, "revision": rev, "was": before}),
        text,
    ))
}

/// The arguments of a named act: one JSON object.
fn read_args(text: &str) -> CliResult<serde_json::Value> {
    serde_json::from_str(text)
        .map_err(|e| CliError::local(format!("the act's arguments are one JSON object: {e}")))
}

fn read_draft(file: &str) -> CliResult<Law> {
    let text = if file == "-" {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
            .map_err(|e| CliError::local(format!("reading standard input: {e}")))?;
        s
    } else {
        std::fs::read_to_string(file)
            .map_err(|e| CliError::local(format!("reading {file}: {e}")))?
    };
    let v =
        parse_json(&text).map_err(|e| usage(format!("the draft is not a law file: {}", e.0)))?;
    parse_law(&v).map_err(|e| usage(format!("the draft is not a law file: {}", e.0)))
}
