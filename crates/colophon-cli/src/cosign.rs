//! `colophon cosign`: a change two owners sign on two computers.
//!
//! Where owners decide together, a command that changes who is in or what the rules are signs
//! its half, keeps the change here (`cosign.json`) and prints one line. The other owner's
//! `cosign <line>` reads the change against their own copy of the library, shows it, and
//! answers with their signatures. `cosign <answer>` on the first computer adds its last
//! signature and publishes. The answer names the change by its digest and carries signatures
//! only, so what is published is what was kept here.
use crate::commands::{ok, Reply};
use crate::dir::MemberDir;
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, Env, Session};
use crate::law::{publish_law, sync_writer, Done};
use crate::state::MemberFile;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use colophon_core::v05::account::{Account, ControllerInfo, LawChange, LawEvidence, WritingKept};
use colophon_core::v05::descriptor::Controller;
use colophon_core::v05::encoding::parse_date;
use colophon_core::v05::member_link::MemberLink;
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
    colophon_law::evidence::digest(colophon_law::evidence::canonical(change).as_bytes())
}

fn labels(account: &Account, ids: &[String]) -> Vec<String> {
    let names = account.key_labels();
    ids.iter().map(|id| names.get(id).cloned().unwrap_or_else(|| id.clone())).collect()
}

fn raw(signature: &[u8]) -> SignatureResult {
    SignatureResult { signature: signature.to_vec(), assertion: None }
}

/// Keep a change this key signed and say who completes it. The answer is the command's end.
/// The line goes without the keys sealed to whoever the change lets in: they would make it longer
/// than an argument may be, and nobody signs them in the statement. They are owed from then on,
/// and completing the change gives them.
pub fn ask(s: &Session, evidence: &LawEvidence, signature: &[u8]) -> CliResult<CliError> {
    let account = s.engine.account();
    let owners = account.law_cosigners(evidence)?;
    if owners.is_empty() {
        return Ok(CliError::refused(
            "needsOwner",
            "this library's rules need more than one other key for that, or a passkey: this command can ask one \
             other owner's computer. Nothing changed",
        ));
    }
    let evidence = &evidence.clone().without_shares();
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

/// Kinds of record a module brings, where owners add those together: this key's half is signed and
/// kept, and another owner's completes it.
pub fn ask_kinds(s: &Session, act: &str, args: &Value) -> CliResult<CliError> {
    let account = s.engine.account();
    let me = s.id().to_owned();
    let owners = account.entry_cosigners(act, std::slice::from_ref(&me))?;
    let Some(other) = owners.first() else {
        return Ok(CliError::refused(
            "needsOwner",
            "this library's rules need more than one other key to add kinds of record, or a passkey: this command can \
             ask one other owner's computer. Nothing changed",
        ));
    };
    let action = account.begin_module_kinds(args, &[me, other.clone()], fresh()?)?;
    let action = action.ok_or_else(|| CliError::local("the module's kinds are in place already"))?;
    let step = action.steps().first().ok_or_else(|| CliError::local("the change asks this key for no signature"))?;
    let (body, signature) = (STANDARD.encode(step.body()), STANDARD.encode(s.sign_raw(step.body())?));
    let mut change = kinds_change(step.body())?;
    change["head"] = json!(account.head().1);
    let ask = line(&json!({"cosign": 1, "kinds": body, "signature": signature}));
    let mut rows = kept(s)?;
    rows.push(json!({
        "id": digest(&json!(body)), "change": change, "kinds": body, "signature": signature, "line": ask,
    }));
    keep(s, rows)?;
    let owners = labels(account, &owners);
    Ok(CliError::NeedsOwner {
        detail: format!(
            "Signed here. This library's owners decide together, and the kinds of record go in first: {} signs them too, with\n\n  \
             colophon cosign {ask}\n\nThen run `colophon cosign <the answer it prints>` here, and the same `colophon module` command again.",
            crate::words::or_list(&owners)
        ),
        line: ask,
        owners,
    })
}

/// What is kept of an entry that adds kinds, as of a change of law: when it was made.
fn kinds_change(body: &[u8]) -> CliResult<Value> {
    let v: Value = serde_json::from_slice(body).map_err(|_| damaged())?;
    Ok(json!({"issued": v["issued"].as_str().and_then(parse_date)}))
}

/// The kinds an entry adds, in words.
fn kinds_words(body: &[u8]) -> CliResult<(Value, String)> {
    let v: Value = serde_json::from_slice(body).map_err(|_| damaged())?;
    let one = [json!({"namespace": v["namespace"], "kinds": [v["document"]]})];
    let new = v["kind"] == "namespace.add";
    let parts = if new { v["namespaces"].as_array().map(Vec::as_slice).unwrap_or_default() } else { &one };
    let mut lines = Vec::new();
    for part in parts {
        let ns = part["namespace"].as_str().unwrap_or("?");
        let names: Vec<&str> = part["kinds"].as_array().into_iter().flatten().filter_map(|k| k["name"].as_str()).collect();
        lines.push(if new {
            format!("The library starts to keep {ns} ({}).", names.join(", "))
        } else {
            format!("The kind {} in {ns} is added or made wider.", names.join(", "))
        });
    }
    Ok((json!({"kinds": parts, "new": new}), lines.join("\n")))
}

/// The other owner's half of [`ask_kinds`].
fn answer_kinds(env: &mut Env, s: &mut Session, v: &Value, yes: bool, dry: bool) -> CliResult<Reply> {
    let body = v["kinds"].as_str().and_then(|t| STANDARD.decode(t).ok()).ok_or_else(|| usage("that line is not whole: copy it again"))?;
    let (shows, text) = kinds_words(&body)?;
    let me = s.id().to_owned();
    let head: Value = serde_json::from_slice(&body).map_err(|_| damaged())?;
    let first = head["by"].as_str().unwrap_or_default().to_owned();
    if first == me {
        return Err(usage("this key signed that change already: another owner signs it"));
    }
    if dry {
        look_newer(s, head["seq"].as_u64().and_then(|seq| seq.checked_sub(1)))?;
    }
    let account = s.engine.account();
    account.begin_kinds_from(&body, &signature(&v["signature"])?, &[first.clone(), me.clone()])?;
    let by = labels(account, &[first]).remove(0);
    env.say(&format!("\"{by}\" asks you to sign this change:\n{text}"));
    if dry {
        return Ok(ok(json!({"ok": true, "dryRun": true, "by": by, "shows": shows}), "Nothing signed.".into()));
    }
    in_time(env, &kinds_change(&body)?)?;
    crate::owner::agree(env, s, yes, "Sign it? [y/N] ", "nothing signed")?;
    let reply = line(&json!({"cosigned": 1, "id": digest(&v["kinds"]), "signer": me, "body": STANDARD.encode(s.sign_raw(&body)?)}));
    let text = format!("Signed. Give this answer to \"{by}\", who completes it:\n\n  colophon cosign {reply}");
    Ok(ok(json!({"ok": true, "answer": reply, "by": by, "shows": shows}), text))
}

/// The parts of what a member is given that [`crate::join::asks_text`] doesn't say: the kinds
/// it may write, that it is a home, how far it may hand on. A part this version has no words
/// for is shown as it is written.
fn more_text(terms: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for entry in terms["records"].as_array().into_iter().flatten() {
        let ns = entry["namespace"].as_str().unwrap_or("?");
        if let Some(kinds) = entry["kinds"].as_array() {
            let kinds: Vec<_> = kinds.iter().map(|k| k.as_str().unwrap_or("?")).collect();
            out.push(format!("In {ns} it may only write: {}.", if kinds.is_empty() { "nothing".into() } else { kinds.join(", ") }));
        }
    }
    let rest = |v: &Value, said: &[&str]| -> Vec<String> {
        v.as_object()
            .into_iter()
            .flatten()
            .filter(|(k, _)| !said.contains(&k.as_str()))
            .map(|(k, v)| format!("{k}: {v}"))
            .collect()
    };
    for (k, said) in [("records", ["namespace", "access", "kinds"].as_slice()), ("services", &["audience"])] {
        for entry in terms[k].as_array().into_iter().flatten() {
            let name = entry["namespace"].as_str().or(entry["audience"].as_str()).unwrap_or("?");
            out.extend(rest(entry, said).into_iter().map(|t| format!("For {name}, {t}.")));
        }
    }
    out.extend(rest(terms, &["records", "services", "expires"]).into_iter().map(|t| format!("With {t}.")));
    out
}

/// A key a change brings in: what it is, where it comes from and what it may do, as data and in words.
fn key_words(key: &Controller) -> (Value, String) {
    let id = key.id();
    let passkey = key.key().webauthn();
    let what = json!({
        "id": id, "label": key.label(), "roles": key.value()["roles"], "holder": key.holder(),
        "form": if passkey.is_some() { "webauthn" } else { "raw" },
        "site": passkey.map(|p| p.rp()), "origins": passkey.map(|p| p.authority_origins().unwrap_or(p.origins())),
    });
    let mut words = format!("Brings in the key \"{}\" ({id}): ", key.label());
    match passkey {
        None => words.push_str("a key kept on a device or computer"),
        Some(p) => {
            words.push_str(&format!("a passkey or security key of {}", p.rp()));
            let origins = p.authority_origins().unwrap_or(p.origins());
            if !origins.is_empty() {
                words.push_str(&format!(", used at {}", origins.join(", ")));
            }
        }
    }
    let roles: Vec<&str> = what["roles"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    words.push_str(&format!(". Its roles: {}.", if roles.is_empty() { "none".into() } else { roles.join(", ") }));
    (what, words)
}

/// How many of a member's records a change keeps, and loses.
fn kept_words(row: &WritingKept) -> String {
    if row.unexpected {
        return "  It says what is kept of what that member wrote, though by this computer's copy the change doesn't end \
                that: some of its records could be LOST."
            .into();
    }
    if row.kept + row.lost == 0 {
        return "  This computer holds none of its records, so it can't say what is kept of them.".into();
    }
    let mut out = format!("  {} of its records {} kept", row.kept, if row.kept == 1 { "is" } else { "are" });
    if row.lost > 0 {
        out.push_str(&format!(", and {} that this computer holds {} LOST", row.lost, if row.lost == 1 { "is" } else { "are" }));
    }
    out + "."
}

/// What the change does, in words, from this computer's own reading of it.
fn words(s: &Session, evidence: &LawEvidence, keeps: &[WritingKept]) -> CliResult<(Value, String)> {
    let account = s.engine.account();
    let mut view = account.law_change_preview(evidence)?;
    let names = account.key_names();
    let name = |id: &Value| {
        let id = id.as_str().unwrap_or("?");
        names.get(id).cloned().unwrap_or_else(|| id.to_owned())
    };
    let carried = evidence.carried_json()?;
    let mut said = Vec::new();
    // The rules below name a key by its id until it is in.
    let mut said_keys = Vec::new();
    for key in evidence.new_keys()? {
        let (what, words) = key_words(&key);
        said.push(words);
        said_keys.push(what);
    }
    for m in carried["members"].as_array().into_iter().flatten() {
        let asked = m["label"].as_str().unwrap_or("?");
        let end = match m["terms"]["expires"].as_str() {
            Some(at) => format!("until {at}"),
            None => "with no end".into(),
        };
        let id = m["member"].as_str().unwrap_or("?");
        let kind = m["kind"].as_str().unwrap_or("?");
        said.push(format!("Lets the {kind} \"{asked}\" ({id}) in, {end}: {}.", crate::join::asks_text(&m["terms"])));
        let at: Vec<&str> = m["endpoints"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        if !at.is_empty() {
            said.push(format!("  It is reached at {}.", at.join(", ")));
        }
        said.extend(more_text(&m["terms"]));
    }
    for a in carried["access"].as_array().into_iter().flatten() {
        let who = name(&a["member"]);
        if a["records"].is_array() {
            let more = json!({"records": a["records"]});
            said.push(format!("Gives \"{who}\" more: {}.", crate::join::asks_text(&more)));
            said.extend(more_text(&more));
        }
        if let Some(end) = a.get("expires") {
            said.push(match end.as_str() {
                Some(end) => format!("Lets \"{who}\" stay until {end}."),
                None => format!("Lets \"{who}\" stay with no end."),
            });
        }
    }
    for proof in carried["links"].as_array().into_iter().flatten() {
        let link = MemberLink::parse(proof)?;
        said.push(format!(
            "Says that \"{}\" is the person of library {}, on {}.",
            name(&json!(link.member)),
            link.person.as_str(),
            link.home
        ));
    }
    for r in carried["rules"].as_array().into_iter().flatten() {
        let document = colophon_law::rules::RuleDocument::read(r).map_err(|e| usage(e.0))?;
        let source = r["source"].as_str().map_or_else(|| r.to_string(), str::to_owned);
        said.push(format!("Brings the rule {}:\n{source}", document.digest()));
    }
    for row in keeps {
        let who = name(&json!(row.member));
        said.push(match &row.scope {
            None => format!("Ends the access of \"{who}\"."),
            Some((section, level)) if level == "owner" => {
                format!("\"{who}\" is no longer one of the owner's devices in {section}.")
            }
            Some((section, level)) => format!("\"{who}\" may no longer {level} in {section}."),
        });
        said.push(kept_words(row));
    }
    if matches!(evidence.change(), LawChange::Propose(_) | LawChange::ProposeRecovery(_)) {
        said.push("It waits out the library's delay before it takes effect.".into());
    }
    said.push(view.text);
    view.value["carries"] = carried;
    view.value["newKeys"] = json!(said_keys);
    view.value["keeps"] = keeps
        .iter()
        .map(|row| {
            let (section, level) = row.scope.clone().unzip();
            json!({"member": row.member, "namespace": section, "level": level, "kept": row.kept, "lost": row.lost,
                   "held": row.kept + row.lost, "unexpected": row.unexpected})
        })
        .collect();
    Ok((view.value, said.join("\n")))
}

/// Sign or complete a change without what someone who loses access by it wrote after it was made.
pub(crate) const LATE: &str = "--drop-late-writes";

/// What `cosign` was asked.
struct Asked {
    yes: bool,
    dry: bool,
    drop_late: bool,
    /// Call off a change made here.
    call_off: bool,
    /// What the line says; none lists what waits.
    line: Option<Value>,
}

fn not_a_line() -> CliError {
    usage("that is neither a change to sign nor another owner's answer: copy the whole line")
}

/// What a line another owner's computer printed says. `-` reads it from standard input.
fn read_line(given: &str) -> CliResult<Value> {
    let text = match given {
        "-" => crate::args::read_limited(std::io::stdin().lock(), MAX)?,
        line => line.to_owned(),
    };
    let raw = URL_SAFE_NO_PAD.decode(text.trim().trim_end_matches('=')).map_err(|_| not_a_line())?;
    serde_json::from_slice(&raw).map_err(|_| not_a_line())
}

/// `[<line> | -] [--yes | --dry-run | --call-off] [--drop-late-writes]`.
fn asked(rest: &[String]) -> CliResult<Asked> {
    let (flags, lines): (Vec<&str>, Vec<&str>) =
        rest.iter().map(String::as_str).partition(|a| a.starts_with('-') && *a != "-");
    let has = |flag: &str| flags.contains(&flag);
    let (yes, dry, drop_late, call_off) = (has("--yes") || has("-y"), has("--dry-run"), has(LATE), has("--call-off"));
    if flags.iter().any(|a| !["--yes", "-y", "--dry-run", "--call-off", LATE].contains(a))
        || [yes, dry, call_off].iter().filter(|on| **on).count() > 1
    {
        return Err(usage("cosign [<line> | -] [--yes | --dry-run | --call-off] [--drop-late-writes]"));
    }
    let line = match lines.as_slice() {
        [] => None,
        [one] => Some(read_line(one)?),
        _ => return Err(usage("cosign takes one line")),
    };
    if drop_late && (line.is_none() || call_off) {
        return Err(usage(format!("{LATE} goes with a change to sign, or with the other owner's answer to one")));
    }
    if call_off && line.as_ref().is_none_or(|v| v["cosign"] != json!(1)) {
        return Err(usage("--call-off goes with the line of a change that asks for a signature"));
    }
    Ok(Asked { yes, dry, drop_late, call_off, line })
}

/// `cosign [<line> | -] [--yes | --dry-run | --call-off] [--drop-late-writes]`.
pub fn cli(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let Asked { yes, dry, drop_late, call_off, line } = asked(rest)?;
    let (owner, device) = crate::owner::dirs(env, wanted)?;
    let mut s = Session::open(env, owner)?;
    s.sync_required(env)?;
    let v = match line {
        None => {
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
        Some(v) => v,
    };
    if call_off {
        forget(&s, &v)
    } else if v["cosign"] == json!(1) && v["kinds"].is_string() {
        answer_kinds(env, &mut s, &v, yes, dry)
    } else if v["cosign"] == json!(1) {
        answer(env, &mut s, device, &v, yes, dry, drop_late)
    } else if v["cosigned"] == json!(1) && !dry {
        complete(env, &mut s, device, &v, drop_late)
    } else {
        Err(not_a_line())
    }
}

/// `cosign <line> --call-off`: a change made here stops waiting. An answer to it completes nothing then.
fn forget(s: &Session, v: &Value) -> CliResult<Reply> {
    let id = json!(digest(if v["kinds"].is_string() { &v["kinds"] } else { &v["change"] }));
    let mut rows = kept(s)?;
    let before = rows.len();
    rows.retain(|r| r["id"] != id);
    if rows.len() == before {
        return Err(usage(
            "that change doesn't wait on this computer: only the one that made it can call it off. To say no to another \
             owner's change, don't sign it, and tell them",
        ));
    }
    keep(s, rows)?;
    Ok(ok(json!({"ok": true, "calledOff": id}), "Called off: it no longer waits here. Nothing changed.".into()))
}

fn signature(v: &Value) -> CliResult<Vec<u8>> {
    v.as_str()
        .and_then(|t| STANDARD.decode(t).ok())
        .filter(|sig| sig.len() == 64)
        .ok_or_else(|| usage("that line has no whole signature: copy it again"))
}

/// A dry run doesn't sync, so the change may go on from the entry `on` that this computer has not seen yet.
fn look_newer(s: &Session, on: Option<u64>) -> CliResult<()> {
    if on.is_some_and(|on| on > s.engine.account().head().0) {
        return Err(CliError::refused(
            "preview",
            "that change goes on from a newer copy of the library than this computer has: run `colophon sync`, then look again",
        ));
    }
    Ok(())
}

/// How old a change may be when it is signed: a home refuses an entry dated five minutes back, and it has to get there.
const IN_TIME_MS: i64 = 5 * 60_000 - 10_000;

/// Both owners sign the date the first gave the change, so it can't be moved: too old, it would be signed for nothing.
fn in_time(env: &Env, change: &Value) -> CliResult<()> {
    match change["issued"].as_i64() {
        Some(issued) if env.now().saturating_sub(issued) <= IN_TIME_MS => Ok(()),
        _ => Err(CliError::refused(
            "expired",
            "that change was made more than five minutes ago, and a home takes none that old. Nothing was signed: make it \
             again, and complete it within five minutes",
        )),
    }
}

/// The other owner's half: read the change here, show it, and sign it.
fn answer(
    env: &mut Env,
    s: &mut Session,
    device: MemberDir,
    v: &Value,
    yes: bool,
    dry: bool,
    drop_late: bool,
) -> CliResult<Reply> {
    // What is lost is counted over all that this computer can have.
    let _writer = if dry {
        look_newer(s, v["change"]["seq"].as_u64())?;
        None
    } else if narrows(&v["change"]) {
        synced_device(env, s, device)?
    } else {
        None
    };
    let account = s.engine.account();
    let evidence = account.law_change_from(&v["change"], s.id())?;
    if !account.law_votes_suffice(evidence.change(), evidence.signers())? {
        return Err(CliError::refused("notGranted", "your signature would not complete that change"));
    }
    // It says what the other computer held, which this one compares with its own copy.
    let evidence = evidence.as_made();
    let keeps = account.law_change_keeps(&evidence)?;
    let (shows, mut text) = words(s, &evidence, &keeps)?;
    if dry && !keeps.is_empty() {
        text.push_str("\nA dry run doesn't sync, so its count of records can be too low. Signing syncs first, and counts again.");
    }
    let by = labels(account, &evidence.signers()[..1]).remove(0);
    if !dry {
        in_time(env, &v["change"])?;
    }
    // The first signature is checked before the change is shown as theirs.
    let first = raw(&signature(&v["signature"])?);
    account.check_law_signature(&evidence, &evidence.signers()[0], &first)?;
    env.say(&format!("\"{by}\" asks you to sign this change:\n{text}"));
    let (behind, left) = s.engine.law_leaves_behind(&evidence)?;
    crate::behind::homes_read(&behind)?;
    if dry {
        crate::behind::show(&left);
        return Ok(ok(json!({"ok": true, "dryRun": true, "by": by, "shows": shows}), "Nothing signed.".into()));
    }
    let lost: usize = keeps.iter().map(|row| row.lost).sum();
    if keeps.iter().any(|row| row.unexpected) && !drop_late {
        return Err(CliError::refused(
            "losesRecords",
            format!(
                "this change says what is kept of someone's records though, by this computer's copy, it doesn't end what \
                 they may write, so what is lost can't be counted. Run `colophon sync` on both and ask \"{by}\" to make the \
                 change again. To sign it as it is, add `{LATE}`. Nothing signed"
            )
            .as_str(),
        ));
    }
    if lost > 0 && !drop_late {
        let bare = if keeps.iter().any(|row| row.lost > 0 && row.kept == 0) {
            " It keeps nothing of what someone wrote, which a computer that was only behind would not ask."
        } else {
            ""
        };
        return Err(CliError::refused(
            "losesRecords",
            &format!(
                "this change would lose {lost} record{} that this computer holds.{bare} The other computer may not have had \
                 {} yet: run `colophon sync` on both and ask \"{by}\" to make the change again. To sign it as it is, add \
                 `{LATE}`. Nothing signed",
                if lost == 1 { "" } else { "s" },
                if lost == 1 { "it" } else { "them" },
            ),
        ));
    }
    crate::behind::settle(&left)?;
    let mine = s.sign_raw(&evidence.statement_bytes())?;
    let action = account.begin_law(evidence.clone(), vec![first, raw(&mine)])?;
    crate::owner::agree(env, s, yes, "Sign it? [y/N] ", "nothing signed")?;
    in_time(env, &v["change"])?;
    // What came in while the person read is lost too, and they haven't seen that.
    let part = |row: &WritingKept| (row.member.clone(), row.scope.as_ref().map(|(namespace, _)| namespace.clone()));
    let shown: std::collections::BTreeMap<_, _> = keeps.iter().map(|row| (part(row), (row.lost, row.unexpected))).collect();
    let now = s.engine.account().law_change_keeps(&evidence)?;
    if now.iter().any(|row| {
        let (lost, unexpected) = shown.get(&part(row)).copied().unwrap_or_default();
        row.lost > lost || (row.unexpected && !unexpected)
    }) {
        return Err(CliError::refused(
            "conflict",
            "someone this change takes access from wrote more while you were asked, and it would lose that. Nothing was \
             signed: run the command again to see what it loses now",
        ));
    }
    let body = action
        .steps()
        .iter()
        .find(|step| step.signer() == s.id())
        .map(|step| s.sign_raw(step.body()))
        .transpose()?
        .ok_or_else(|| CliError::local("the change asks this key for no signature"))?;
    let reply = line(&json!({
        "cosigned": 1, "id": digest(&v["change"]), "signer": s.id(),
        "statement": STANDARD.encode(mine), "body": STANDARD.encode(body),
    }));
    let text = format!("Signed. Give this answer to \"{by}\", who completes it:\n\n  colophon cosign {reply}");
    Ok(ok(json!({"ok": true, "answer": reply, "by": by, "shows": shows}), text))
}

/// Whether a change ends someone's access or writing, and so lists what is kept of it.
fn narrows(change: &Value) -> bool {
    ["removed", "retained"].iter().any(|part| change[*part].as_array().is_some_and(|rows| !rows.is_empty()))
}

/// This computer's own device, synced, so that its latest edits count in a change that narrows.
/// None where it isn't in the library: it has no edits the library would take.
fn synced_device(env: &mut Env, s: &mut Session, device: MemberDir) -> CliResult<Option<Session>> {
    if !device.path.exists() {
        return Ok(None);
    }
    let file = MemberFile::load(&device)?;
    let members = s.engine.members();
    let is_in = members.iter().any(|m| m.member.id == file.member && m.member.revoked_at.is_none());
    if !file.joined || !is_in {
        return Ok(None);
    }
    sync_writer(env, s, device).map(Some)
}

/// The first owner's end: the kept change with both signatures goes into the library.
fn complete(env: &mut Env, s: &mut Session, device: MemberDir, v: &Value, drop_late: bool) -> CliResult<Reply> {
    let signer = v["signer"].as_str().unwrap_or_default().to_owned();
    let Some(row) = kept(s)?.into_iter().find(|r| r["id"] == v["id"]) else {
        return Err(usage(
            "no change made here waits for that answer: it was completed already, or belongs to another computer",
        ));
    };
    in_time(env, &row["change"])?;
    // Its lock is held until the change is published, so that no edit slips in between.
    let writer = if narrows(&row["change"]) { synced_device(env, s, device)? } else { None };
    let me = s.id().to_owned();
    if let Some(body) = row["kinds"].as_str() {
        let body = STANDARD.decode(body).map_err(|_| damaged())?;
        let action = s.engine.account().begin_kinds_from(&body, &signature(&row["signature"])?, &[me, signer.clone()])?;
        let stores = s.stage_action_with(action, &[(signer.clone(), signature(&v["body"])?)])?;
        s.commit_change(env, stores)?;
        // It is made: whatever becomes of the sync, nothing waits for it here.
        keep(s, kept(s)?)?;
        s.sync_required(env)?;
        let who = labels(s.engine.account(), std::slice::from_ref(&signer)).remove(0);
        return Ok(ok(
            json!({"ok": true, "done": true, "with": who, "again": true}),
            format!("Done: you and \"{who}\" both signed the kinds of record. Run the same `colophon module` command again for the rest."),
        ));
    }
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
    let mut evidence = account.law_change_from(&row["change"], &signer)?.with_copies(copies);
    if drop_late {
        evidence = evidence.as_made();
    }
    if evidence.signers().first() != Some(&me) {
        return Err(damaged());
    }
    let held = matches!(evidence.change(), LawChange::Propose(_) | LawChange::ProposeRecovery(_));
    account.keeps_what_it_lists(&evidence).map_err(|e| {
        CliError::from(e).with_detail(|d| format!("{d}. Or complete it as it is, without that, with {LATE}"))
    })?;
    let brought: Vec<String> = evidence.new_keys()?.iter().map(Controller::id).collect();
    let mut done = Done { ends: account.law_change_ends_reading(&evidence), ..Done::default() };
    let action = account.begin_law(evidence, vec![raw(&signature(&row["signature"])?), raw(&signature(&v["statement"])?)])?;
    s.install_law(env, action, &[(signer.clone(), signature(&v["body"])?)], (!held).then_some(&mut done))?;
    let proposal = held.then(|| s.latest_change());
    // It is made: whatever becomes of the sync, nothing waits for it here.
    keep(s, kept(s)?)?;
    let revision = publish_law(env, s)?;
    drop(writer);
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
        .filter(|k| needs_way_in(k, &brought))
        .collect();
    for k in waiting {
        crate::owner::give_key_slot(env, s, &me, &k.id, &k.label)?;
    }
    Ok(ok(
        json!({"ok": true, "done": true, "with": who, "revision": revision, "rekeyed": done.rekeyed, "endsReading": done.ends}),
        format!("Done: you and \"{who}\" both signed it. It is in force."),
    ))
}

/// Whether `k` is an owner's key that a change `brought` and that can't open the library yet. By the key itself: two
/// may have names that are shown the same.
fn needs_way_in(k: &ControllerInfo, brought: &[String]) -> bool {
    !k.has_slot && k.form == "raw" && k.roles.iter().any(|r| r == "control") && brought.contains(&k.id)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn only_the_key_a_change_brought_gets_a_way_in() {
        // The base point of the curve; any point does.
        let point = STANDARD.decode("BGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU=").unwrap();
        let key = |id: &str, roles: &[&str], has_slot| ControllerInfo {
            id: id.into(),
            key: colophon_core::v05::descriptor::KeyDescriptor::new_raw(point.clone(), None).unwrap(),
            label: "My tablet".into(),
            roles: roles.iter().map(|r| r.to_string()).collect(),
            form: "raw".into(),
            verification: false,
            holder: None,
            has_slot,
            provisional: false,
            suspended: false,
            added_seq: 2,
            added_by: vec![],
        };
        // Signed as "My\u{202e}tablet", and shown as the name another key without a way in has.
        let brought = ["new".to_owned()];
        assert!(needs_way_in(&key("new", &["approve", "control"], false), &brought));
        assert!(!needs_way_in(&key("another", &["approve", "control"], false), &brought));
        assert!(!needs_way_in(&key("new", &["approve"], false), &brought));
        assert!(!needs_way_in(&key("new", &["approve", "control"], true), &brought));
    }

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

    fn ask(rest: &[&str]) -> CliResult<Asked> {
        asked(&rest.iter().map(|a| (*a).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn late_writes_are_dropped_only_where_a_change_is_signed_or_completed() {
        let (change, answer) = (line(&json!({"cosign": 1})), line(&json!({"cosigned": 1})));
        assert!(ask(&[&answer, LATE]).unwrap().drop_late && ask(&[&change, LATE]).unwrap().drop_late);
        for rest in [vec![LATE], vec![change.as_str(), "--call-off", LATE]] {
            let refused = ask(&rest).err().unwrap();
            assert_eq!(refused.reason(), "usage");
            assert!(refused.detail().contains("answer"), "{refused}");
        }
        assert!(ask(&[]).unwrap().line.is_none());
        assert_eq!(ask(&[&change, "--yes"]).unwrap().line.unwrap()["cosign"], 1);
        assert!(ask(&[&change, "--call-off"]).unwrap().call_off);
        for rest in [vec!["--call-off"], vec![answer.as_str(), "--call-off"], vec![change.as_str(), "--call-off", "--yes"], vec!["--what"], vec!["--yes", "--dry-run"], vec!["no line"], vec![change.as_str(), answer.as_str()]] {
            assert_eq!(ask(&rest).err().unwrap().reason(), "usage");
        }
    }

    #[test]
    fn only_a_change_that_ends_something_narrows() {
        assert!(!narrows(&json!({"removed": [], "retained": []})));
        assert!(narrows(&json!({"removed": [{"member": "a"}], "retained": []})));
        assert!(narrows(&json!({"removed": [], "retained": [{"member": "a"}]})));
    }
}
