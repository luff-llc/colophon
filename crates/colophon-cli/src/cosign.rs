//! `colophon cosign`: a change two owners sign on two computers.
//!
//! Where owners decide together, a command that changes who is in or what the rules are signs
//! its half, keeps the change here (`cosign.json`) and prints one line. The other owner's
//! `cosign <line>` reads the change against their own copy of the library, shows it, and
//! answers with their signatures. `cosign <answer>` on the first computer adds its last
//! signature and publishes. The answer names the change by its digest and carries signatures
//! only, so what is published is what was kept here.
use crate::commands::{ok, Reply};
use crate::error::{usage, CliError, CliResult};
use crate::host::{Env, Session};
use crate::law::{publish_law, Done};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use colophon_core::v05::account::{Account, LawChange, LawEvidence};
use colophon_core::v05::records::HeldRecord;
use colophon_core::v05::write::SignatureResult;
use colophon_law::modules::validators;
use serde_json::{json, Value};

const FILE: &str = "cosign.json";
const MAX: u64 = 64 << 20;

/// Whether the library's owners decide together.
pub fn together(account: &Account) -> bool {
    let (id, world) = account.law_world();
    world.accounts.get(&id).is_some_and(|law| validators::together(&law.amend))
}

fn damaged() -> CliError {
    CliError::local("the list of changes waiting for another owner is damaged")
}

fn kept(s: &Session) -> CliResult<Vec<Value>> {
    match s.dir.open(false)?.read(FILE, MAX)? {
        None => Ok(Vec::new()),
        Some(raw) => serde_json::from_slice(&raw).map_err(|_| damaged()),
    }
}

/// Keep the changes that can still be completed: one made before the library's last change
/// can't be.
fn keep(s: &Session, mut rows: Vec<Value>) -> CliResult<()> {
    let head = s.engine.account().head().1;
    rows.retain(|r| r["change"]["head"] == json!(head));
    let raw = serde_json::to_vec(&rows).map_err(|e| CliError::local(e.to_string()))?;
    s.dir.open(false)?.write_atomic(FILE, &raw)
}

fn line(v: &Value) -> String {
    URL_SAFE_NO_PAD.encode(v.to_string())
}

fn digest(change: &Value) -> String {
    // canonical, because the order a map keeps differs between builds, and two of them compare this
    colophon_law::evidence::digest(colophon_law::file::canonical(change).as_bytes())
}

fn labels(account: &Account, ids: &[String]) -> Vec<String> {
    let names = account.key_labels();
    ids.iter().map(|id| names.get(id).cloned().unwrap_or_else(|| id.clone())).collect()
}

fn raw(signature: &[u8]) -> SignatureResult {
    SignatureResult { signature: signature.to_vec(), assertion: None }
}

/// Keep a change this key signed and say who completes it. The answer is the command's end.
pub fn ask(s: &Session, evidence: &LawEvidence, signature: &[u8]) -> CliResult<CliError> {
    let account = s.engine.account();
    let owners = account.law_cosigners(evidence);
    if owners.is_empty() {
        return Ok(CliError::refused(
            "needsOwner",
            "this library's rules need more than one other key for that, or a passkey: this command can ask one \
             other owner's computer. Nothing changed",
        ));
    }
    let change = account.law_change_json(evidence)?;
    let ask = line(&json!({"cosign": 1, "change": change, "signature": STANDARD.encode(signature)}));
    let mut rows = kept(s)?;
    rows.push(json!({
        "id": digest(&change), "change": change, "signature": STANDARD.encode(signature), "line": ask,
        "copies": evidence.copies().iter()
            .map(|r| json!([r.path, STANDARD.encode(&r.bytes)])).collect::<Vec<_>>(),
    }));
    keep(s, rows)?;
    let owners = labels(account, &owners);
    Ok(CliError::NeedsOwner {
        detail: format!(
            "Signed here. This library's owners decide together, so nothing has changed yet: {} signs it too, with\n\n  \
             colophon cosign {ask}\n\nThen run `colophon cosign <the answer it prints>` here.",
            crate::words::or_list(&owners)
        ),
        line: ask,
        owners,
    })
}

/// What the change does, in words, from this computer's own reading of it.
fn words(s: &Session, evidence: &LawEvidence) -> CliResult<(Value, String)> {
    let account = s.engine.account();
    let mut view = account.law_change_preview(evidence)?;
    let names = account.key_labels();
    let name = |id: &Value| {
        let id = id.as_str().unwrap_or("?");
        names.get(id).cloned().unwrap_or_else(|| id.to_owned())
    };
    let carried = evidence.carried_json()?;
    let mut said = Vec::new();
    for k in evidence.keys() {
        said.push(format!("Brings in the key \"{}\".", k["label"].as_str().unwrap_or("?")));
    }
    for m in carried["members"].as_array().into_iter().flatten() {
        let asked = m["label"].as_str().unwrap_or("?");
        let end = match m["terms"]["expires"].as_str() {
            Some(at) => format!("until {at}"),
            None => "with no end".into(),
        };
        said.push(format!("Lets \"{asked}\" in, {end}: {}.", crate::join::asks_text(&m["terms"])));
    }
    for a in carried["access"].as_array().into_iter().flatten() {
        said.push(format!(
            "Gives \"{}\" more: {}.",
            name(&a["member"]),
            crate::join::asks_text(&json!({"records": a["records"]}))
        ));
    }
    for r in carried["removed"].as_array().into_iter().flatten() {
        said.push(format!("Ends the access of \"{}\".", name(&r["member"])));
    }
    for r in carried["retained"].as_array().into_iter().flatten() {
        said.push(format!(
            "\"{}\" may no longer {} in {}; {} of its records are kept.",
            name(&r["member"]),
            r["level"].as_str().unwrap_or("write"),
            r["namespace"].as_str().unwrap_or("?"),
            r["digests"].as_array().map_or(0, Vec::len)
        ));
    }
    if matches!(evidence.change(), LawChange::Propose(_) | LawChange::ProposeRecovery(_)) {
        said.push("It waits out the library's delay before it takes effect.".into());
    }
    said.push(view.text);
    view.value["carries"] = carried;
    Ok((view.value, said.join("\n")))
}

/// `cosign [<line>] [--yes] [--dry-run]`.
pub fn cli(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let yes = rest.iter().any(|a| a == "--yes" || a == "-y");
    let dry = rest.iter().any(|a| a == "--dry-run");
    let lines: Vec<&String> = rest.iter().filter(|a| !a.starts_with('-')).collect();
    if rest.iter().any(|a| a.starts_with('-') && !["--yes", "-y", "--dry-run"].contains(&a.as_str())) || (yes && dry) {
        return Err(usage("cosign [<line>] [--yes | --dry-run]"));
    }
    let (owner, _) = crate::owner::dirs(env, wanted)?;
    let mut s = Session::open(env, owner)?;
    s.sync_required(env)?;
    let text = match lines.as_slice() {
        [] => {
            keep(&s, kept(&s)?)?;
            let waiting: Vec<Value> = kept(&s)?.iter().map(|r| json!({"id": r["id"], "cosign": r["line"]})).collect();
            let text = if waiting.is_empty() {
                "Nothing waits for another owner's signature.".into()
            } else {
                waiting
                    .iter()
                    .map(|w| format!("Another owner signs this: colophon cosign {}", w["cosign"].as_str().unwrap_or("")))
                    .collect::<Vec<_>>()
                    .join("\n\n")
            };
            return Ok(ok(json!({"ok": true, "waiting": waiting}), text));
        }
        [one] => one,
        _ => return Err(usage("cosign takes one line")),
    };
    let bad = || usage("that is neither a change to sign nor another owner's answer: copy the whole line");
    let read = URL_SAFE_NO_PAD.decode(text.trim().trim_end_matches('=')).map_err(|_| bad())?;
    let v: Value = serde_json::from_slice(&read).map_err(|_| bad())?;
    if v["cosign"] == json!(1) {
        answer(env, &s, &v, yes, dry)
    } else if v["cosigned"] == json!(1) && !dry {
        complete(env, &mut s, &v)
    } else {
        Err(bad())
    }
}

fn signature(v: &Value) -> CliResult<Vec<u8>> {
    v.as_str()
        .and_then(|t| STANDARD.decode(t).ok())
        .filter(|sig| sig.len() == 64)
        .ok_or_else(|| usage("that line has no whole signature: copy it again"))
}

/// The other owner's half: read the change here, show it, and sign it.
fn answer(env: &mut Env, s: &Session, v: &Value, yes: bool, dry: bool) -> CliResult<Reply> {
    let account = s.engine.account();
    let evidence = account.law_change_from(&v["change"], s.id())?;
    if !account.law_votes_suffice(evidence.change(), evidence.signers()) {
        return Err(CliError::refused("notGranted", "your signature would not complete that change"));
    }
    let (shows, text) = words(s, &evidence)?;
    let by = labels(account, &evidence.signers()[..1]).remove(0);
    // The first signature is checked before the change is shown as theirs.
    let mine = s.sign_raw(&evidence.statement_bytes());
    let action = account.begin_law(evidence, vec![raw(&signature(&v["signature"])?), raw(&mine)])?;
    env.say(&format!("\"{by}\" asks you to sign this change:\n{text}"));
    if dry {
        return Ok(ok(json!({"ok": true, "dryRun": true, "by": by, "shows": shows}), "Nothing signed.".into()));
    }
    crate::owner::agree(env, yes, "Sign it? [y/N] ", "nothing signed")?;
    let body = action
        .steps()
        .iter()
        .find(|step| step.signer() == s.id())
        .map(|step| s.sign_raw(step.body()))
        .ok_or_else(|| CliError::local("the change asks this key for no signature"))?;
    let reply = line(&json!({
        "cosigned": 1, "id": digest(&v["change"]), "signer": s.id(),
        "statement": STANDARD.encode(mine), "body": STANDARD.encode(body),
    }));
    let text = format!("Signed. Give this answer to \"{by}\", who completes it:\n\n  colophon cosign {reply}");
    Ok(ok(json!({"ok": true, "answer": reply, "by": by, "shows": shows}), text))
}

/// The first owner's end: the kept change with both signatures goes into the library.
fn complete(env: &mut Env, s: &mut Session, v: &Value) -> CliResult<Reply> {
    let signer = v["signer"].as_str().unwrap_or_default().to_owned();
    let Some(row) = kept(s)?.into_iter().find(|r| r["id"] == v["id"]) else {
        return Err(usage(
            "no change made here waits for that answer: it was completed already, or belongs to another computer",
        ));
    };
    let me = s.id().to_owned();
    let copies = row["copies"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| {
            let path = c[0].as_str().ok_or_else(damaged)?.to_owned();
            let bytes = c[1].as_str().and_then(|b| STANDARD.decode(b).ok()).ok_or_else(damaged)?;
            Ok(HeldRecord { path, bytes })
        })
        .collect::<CliResult<Vec<_>>>()?;
    let account = s.engine.account();
    let evidence = account.law_change_from(&row["change"], &signer)?.with_copies(copies);
    if evidence.signers().first() != Some(&me) {
        return Err(damaged());
    }
    let held = matches!(evidence.change(), LawChange::Propose(_) | LawChange::ProposeRecovery(_));
    let mut done = Done { ends: account.law_change_ends_reading(&evidence), ..Done::default() };
    let action = account.begin_law(evidence, vec![raw(&signature(&row["signature"])?), raw(&signature(&v["statement"])?)])?;
    s.install_law(action, &[(signer.clone(), signature(&v["body"])?)], (!held).then_some(&mut done))?;
    let proposal = held.then(|| s.engine.account().head().1);
    let revision = publish_law(env, s)?;
    keep(s, kept(s)?)?;
    let who = labels(s.engine.account(), std::slice::from_ref(&signer)).remove(0);
    if let Some(id) = &proposal {
        return Ok(crate::owner::held(s, json!({"ok": true}), "the change both owners signed", id));
    }
    // A key the change made an owner's gets its own way in, as `keys add` gives one.
    let waiting: Vec<_> = s
        .engine
        .account()
        .controllers()
        .into_iter()
        .filter(|k| {
            let added = |d: &Value| d["label"] == json!(k.label) && d["roles"].as_array().is_some_and(|r| r.contains(&json!("control")));
            !k.has_slot && k.form == "raw" && row["change"]["keys"].as_array().into_iter().flatten().any(added)
        })
        .collect();
    for k in waiting {
        crate::owner::give_key_slot(env, s, &me, &k.id, &k.label)?;
    }
    Ok(ok(
        json!({"ok": true, "done": true, "with": who, "revision": revision, "rekeyed": done.rekeyed, "endsReading": done.ends}),
        format!("Done: you and \"{who}\" both signed it. It is in force."),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The engine for rules makes every map in a build keep its order, and the other owner's
    /// computer may have been built without it.
    #[test]
    fn a_change_has_one_id_whatever_order_its_fields_are_kept_in() {
        let mut other = serde_json::Map::new();
        other.insert("levels".into(), json!({}));
        other.insert("body".into(), json!("x"));
        assert_eq!(digest(&json!({"body": "x", "levels": {}})), digest(&Value::Object(other)));
        assert_eq!(
            digest(&json!({"b": 1, "a": 2})),
            colophon_law::evidence::digest(br#"{"a":2,"b":1}"#),
        );
    }
}
