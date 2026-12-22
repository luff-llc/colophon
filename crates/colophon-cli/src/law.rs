//! `colophon law`: the constitution's drafting tools over this library's law in force (galley
//! `docs/constitution/`, colophon `docs/colophon-0.7-acts.md`). Show it, draw its graph, check a
//! draft for warnings and preview what a draft would newly allow and refuse, for every key this
//! library knows. `law adopt|propose <file>`, `law cancel` and `law enact <proposal>` are the
//! law acts, signed by this device's key (a passkey can't sign law evidence yet).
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
        [cmd, file] if cmd == "check" => account.law_check(&read_draft(file)?)?,
        [cmd, file] if cmd == "preview" => account.law_preview(&read_draft(file)?)?,
        _ => return Err(usage(USE)),
    };
    Ok(ok(view.value, view.text))
}

const USE: &str = "law show | law graph | law check <file> | law preview <file> | \
                   law adopt <file> | law propose <file> | law cancel | law enact <proposal>";

/// The law acts: sign the statement and the entry with this device's key, store it and sync.
pub fn write(env: &mut Env, mut s: Session, rest: &[String]) -> CliResult<Reply> {
    use colophon_core::v05::account::LawChange;
    use colophon_core::v05::write::SignatureResult;
    let me = s.id().to_string();
    let account = s.engine.account();
    let before = account.law_revision();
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
