//! Reviewed operations on two local replicas. Only an explicit close signs source history.
use crate::commands::Reply;
use crate::dir::{list_members, select_member, unusable_members, MemberDir};
use crate::error::{CliError, CliResult};
use crate::host::{Env, Session};
use crate::upgrade::{behind_text, check_reads, file_digest, file_here, merge_text, note_merge, only_for_good, try_merge};
use crate::owner::{
    create_import_destination, library_expiry, split_home, COMBINE_IMPORTER, DEVICE,
};
use colophon_core::v05::account::{Account, CloseAsideHost, LawEvidence, PendingAction};
use colophon_core::v05::encoding::{decode_base64, digest, is_lower_hex};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;

#[derive(Clone, Copy)]
pub(crate) enum Step {
    BringIn,
    Close,
    TakeBack,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StepOptions {
    from: String,
    into: Option<String>,
    #[serde(default)]
    yes: bool,
    review: Option<String>,
}

impl StepOptions {
    fn approval(&self) -> CliResult<Option<&str>> {
        match (self.yes, self.review.as_deref()) {
            (false, None) => Ok(None),
            (true, Some(review)) if is_lower_hex(review, 64) => Ok(Some(review)),
            _ => Err(CliError::Usage(
                "preview this step first, then supply both yes and the returned review".into(),
            )),
        }
    }
}

fn reply(value: Value) -> Reply {
    Reply {
        value,
        text: None,
        exit: 0,
    }
}

pub(crate) fn cli(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let mut opts = StepOptions::default();
    let mut args = rest.iter();
    let mut step = None;
    let mut new = false;
    let mut label = None;
    let mut expires = None;
    let mut dry_run = false;
    while let Some(flag) = args.next() {
        let mut value = || {
            args.next()
                .filter(|v| !v.starts_with("--") && !v.is_empty())
                .cloned()
                .ok_or_else(|| CliError::Usage(format!("{flag} needs a value")))
        };
        match flag.as_str() {
            "--yes" if !opts.yes => opts.yes = true,
            "--review" if opts.review.is_none() => opts.review = Some(value()?),
            "--dry-run" if !dry_run => dry_run = true,
            "--into" if opts.into.is_none() && !new => opts.into = Some(value()?),
            "--from" if opts.from.is_empty() => opts.from = value()?,
            "--bring-in" if step.is_none() => step = Some(Step::BringIn),
            "--close" if step.is_none() => step = Some(Step::Close),
            "--take-back" if step.is_none() && opts.from.is_empty() => {
                opts.from = value()?;
                step = Some(Step::TakeBack);
            }
            "--into-new" if !new && opts.into.is_none() => new = true,
            "--label" if label.is_none() => label = Some(value()?),
            "--expires" if expires.is_none() => expires = Some(value()?),
            _ => {
                return Err(CliError::Usage(format!(
                    "unknown or conflicting option {flag}"
                )))
            }
        }
    }
    if opts.from.is_empty() || (dry_run && opts.yes) {
        return Err(CliError::Usage(
            "choose a source and either preview or apply".into(),
        ));
    }
    if new {
        if step.is_some() {
            return Err(CliError::Usage("prepare the new library separately".into()));
        }
        let dir = record_key(env, &opts.from)?;
        check_actor(env, wanted, &dir)?;
        return prepare_kept(
            env,
            dir,
            label.as_deref().unwrap_or("Combined library"),
            expires.as_deref(),
            opts.approval()?,
        );
    }
    if label.is_some() || expires.is_some() {
        return Err(CliError::Usage(
            "--label and --expires require --into-new".into(),
        ));
    }
    let step = step.ok_or_else(|| {
        CliError::Usage("choose one step: --bring-in, --take-back, or --close".into())
    })?;
    if let Some(selector) = &opts.into {
        check_actor(env, wanted, &record_key(env, selector)?)?;
    } else if let Some(actor) = wanted {
        let dir = select_member(&env.root, Some(actor))?;
        opts.into = Some(format!("{}/{}", dir.account, dir.name));
    }
    run_step(env, None, step, opts)
}

fn check_actor(env: &Env, wanted: Option<&str>, dir: &MemberDir) -> CliResult<()> {
    if let Some(actor) = wanted {
        if select_member(&env.root, Some(actor))?.path != dir.path {
            return Err(CliError::Usage(
                "choose the same key as the selected member".into(),
            ));
        }
    }
    Ok(())
}

// The core identifies the exact publications for bring-in and take-back.
// Bind a close to both actual keys, their authority heads and record revisions.
pub(crate) fn snapshot(session: &Session) -> Value {
    let account = session.engine.account();
    let revisions: Vec<_> = session
        .member
        .namespaces
        .iter()
        .map(|ns| (ns, account.revision(ns)))
        .collect();
    json!([session.dir.account, session.id(), account.head(), revisions])
}

pub(crate) fn reviewed(
    operation: &str,
    subject: Value,
    result: &mut Value,
    expected: Option<&str>,
) -> CliResult<bool> {
    let review = digest(colophon_law::evidence::canonical(&json!([operation, subject, &*result])).as_bytes());
    if expected.is_some_and(|token| token != review) {
        return Err(CliError::refused(
            "conflict",
            "the selection changed. Preview this step again before applying it",
        ));
    }
    result["review"] = json!(review);
    Ok(expected.is_some())
}

// Setup has its own approval. A retry after a successful provision sees the new
// library in the local directory and cannot provision a second one with the same review.
fn prepare_kept(
    env: &mut Env,
    dir: MemberDir,
    label: &str,
    duration: Option<&str>,
    review: Option<&str>,
) -> CliResult<Reply> {
    let source = selected(env, dir, review.is_some())?;
    let (origin, _) = split_home(&source.member.home)?;
    if !origin.starts_with("https://") {
        return Err(CliError::Usage(
            "the kept library needs an HTTPS home address".into(),
        ));
    }
    let expires = duration
        .map(|d| library_expiry(&source.member.home, d, env.now()))
        .transpose()?;
    let account = source.engine.account();
    let spaces: Vec<_> = account.copy_plan(&[])?.counts.into_keys().collect();
    if spaces.is_empty() {
        return Err(CliError::Usage(
            "choose a source device with readable namespaces".into(),
        ));
    }
    let libraries: std::collections::BTreeSet<_> = list_members(&env.root)?
        .into_iter()
        .map(|dir| dir.account)
        .collect();
    let mut result = json!({
        "intoNew": true, "empty": true, "home": origin, "label": label,
        "namespaces": spaces, "expires": duration, "importer": COMBINE_IMPORTER,
    });
    let subject = json!([source.dir.account, source.id(), account.head(), libraries]);
    if reviewed("prepare", subject, &mut result, review)? {
        let made = create_import_destination(
            env,
            &origin,
            label,
            &spaces,
            &account.declared_namespaces(),
            false,
            expires,
        )?;
        let id = made.value["account"]
            .as_str()
            .ok_or_else(|| CliError::local("creation returned no library ID"))?;
        result["ok"] = json!(true);
        result["account"] = json!(id);
        result["importer"] = json!(format!("{id}/{COMBINE_IMPORTER}"));
        result["expiresAt"] = made.value["expiresAt"].clone();
    }
    Ok(reply(result))
}

/// A library's keys kept here, opened.
pub(crate) struct Sources {
    pub keys: Vec<Session>,
    /// The names of those that could not be read or synced now.
    pub left_out: Vec<String>,
    /// Those the home refuses, or that no longer act in the library, and why. What such a key wrote
    /// and never sent is only in its own copy.
    pub ended: Vec<(Session, String)>,
}

/// The sessions of a library's keys kept here, synced unless this is a preview.
pub(crate) fn open_sources(env: &mut Env, id: &str, preview: bool) -> CliResult<Sources> {
    let mut dirs = list_members(&env.root)?;
    dirs.retain(|dir| dir.account == id);
    let mut left_out = unusable_members(&env.root, id)?;
    for name in &left_out {
        env.say(&format!("Skipping a source key ({name}): its folder can't be used"));
    }
    let mut ended = Vec::new();
    let mut skip = |env: &mut Env, name: &str, session: Option<Session>, error: &CliError| {
        let words = format!("Skipping a source key ({name}): {}", error.detail());
        match (error, session) {
            // Said at the end, where it stays so.
            (CliError::Standing { reason, .. }, Some(session)) => return ended.push((session, reason.clone(), words)),
            // It was never let in, so it has written nothing.
            (CliError::Standing { .. }, None) => {}
            _ => left_out.push(name.to_owned()),
        }
        env.say(&words);
    };
    let mut source = Vec::new();
    for dir in dirs {
        let name = dir.name.clone();
        let opened = if preview {
            Session::open_snapshot(env, dir)
        } else {
            crate::join::open(env, dir)
        };
        match opened {
            Ok(session) => source.push(session),
            Err(error) => skip(env, &name, None, &error),
        }
    }
    if !preview
        && !source
            .iter()
            .any(|s| s.engine.account().is_combined_frozen())
    {
        // Publish a previously recorded successor before syncing its readers on a retry. A key
        // of the library goes before them too: its sync may record what is due, and a preview
        // must bind the history every reader then has.
        source.sort_by_key(|s| {
            (s.engine.account().combined_into().is_none(), !s.member.controller)
        });
        // Sync those `due` says, and set aside the ones that can't.
        let mut sync = |env: &mut Env, source: &mut Vec<Session>, due: &dyn Fn(&Session) -> bool| {
            for mut session in std::mem::take(source) {
                match if due(&session) { session.sync_required(env) } else { Ok(()) } {
                    Ok(()) => source.push(session),
                    Err(error) => {
                        let name = session.dir.name.clone();
                        skip(env, &name, Some(session), &error);
                    }
                }
            }
        };
        sync(env, &mut source, &|_| true);
        if source.iter().filter(|s| !s.member.controller).count() > 1 {
            sync(env, &mut source, &|session| !session.member.controller);
        }
        // An owner's sync may add an entry, as when someone's access ran out: a key synced
        // before it is behind, and the next preview would not match this one.
        let newest = source.iter().map(|s| s.engine.account().head().0).max();
        sync(env, &mut source, &|session| Some(session.engine.account().head().0) != newest);
        // The home tells a close to members alone, and refuses the library's own key. A member here has it now, and
        // the key takes it from there.
        if source.iter().any(|s| s.engine.account().is_combined_frozen()) {
            for (session, why, words) in std::mem::take(&mut ended) {
                let dir = session.dir.clone();
                if !session.member.controller {
                    ended.push((session, why, words));
                    continue;
                }
                drop(session);
                source.push(crate::join::open(env, dir)?);
            }
        }
    }
    let mut refused = Vec::new();
    for (session, why, words) in ended {
        env.say(&words);
        refused.push((session, why));
    }
    Ok(Sources { keys: source, left_out, ended: refused })
}

/// The other copies of a key's library kept here, as they are, and the names of those that can't be read whole.
pub(crate) fn other_copies(env: &Env, key: &MemberDir) -> CliResult<(Vec<Session>, Vec<String>)> {
    let mut left_out = unusable_members(&env.root, &key.account)?;
    let mut copies = Vec::new();
    for dir in list_members(&env.root)?.into_iter().filter(|dir| dir.account == key.account && dir.name != key.name) {
        let name = dir.name.clone();
        match Session::open_snapshot(env, dir) {
            Ok(session) => {
                // What of it can be read still counts.
                if check_reads(&session).is_err() {
                    left_out.push(name);
                }
                copies.push(session);
            }
            // It was never let in, so it has written nothing.
            Err(CliError::Standing { .. }) => {}
            Err(_) => left_out.push(name),
        }
    }
    Ok((copies, left_out))
}

/// A bare library ID selects its device. A key selector always selects that exact replica.
fn record_key(env: &Env, selector: &str) -> CliResult<MemberDir> {
    if is_lower_hex(selector, 64) {
        let device = MemberDir::new(&env.root, selector, DEVICE)?;
        if device.exists() {
            return Ok(device);
        }
        return Err(CliError::Usage(
            "select a local key for this library".into(),
        ));
    }
    select_member(&env.root, Some(selector))
}

fn checked_session(env: &mut Env, session: &mut Session, apply: bool) -> CliResult<()> {
    if apply && crate::mcp::is_active_device_or_controller(session, env.now()) {
        session.sync_import(env)?;
    }
    if !crate::mcp::is_active_device_or_controller(session, env.now()) {
        return Err(CliError::refused(
            "notAllowed",
            "choose an active device or controller to work with two libraries",
        ));
    }
    Ok(())
}

fn selected(env: &mut Env, dir: MemberDir, apply: bool) -> CliResult<Session> {
    let mut session = if apply {
        crate::join::open(env, dir)?
    } else {
        Session::open_snapshot(env, dir)?
    };
    checked_session(env, &mut session, apply)?;
    Ok(session)
}

pub(crate) fn run_step(
    env: &mut Env,
    serving: Option<&mut Session>,
    step: Step,
    opts: StepOptions,
) -> CliResult<Reply> {
    if opts.from.is_empty() {
        return Err(CliError::Usage("choose the source library".into()));
    }
    let review = opts.approval()?;
    let dir = match (opts.into.as_deref(), serving.as_ref()) {
        (Some(selector), _) => record_key(env, selector)?,
        (None, Some(session)) => session.dir.clone(),
        (None, None) => {
            return Err(CliError::Usage(
                "choose the kept key with --into or --as".into(),
            ))
        }
    };
    let mut opened;
    let into = match serving {
        Some(session) if session.dir.path == dir.path => {
            checked_session(env, session, opts.yes)?;
            session
        }
        Some(_) => {
            return Err(CliError::Usage(
                "choose the kept key serving this tool".into(),
            ))
        }
        None => {
            opened = selected(env, dir, opts.yes)?;
            &mut opened
        }
    };
    match step {
        Step::BringIn => bring_in(env, into, &opts.from, review),
        Step::Close => close_aside(env, into, &opts.from, review),
        Step::TakeBack => take_back(env, into, &opts.from, review),
    }
}

fn bring_in(
    env: &mut Env,
    into: &mut Session,
    selector: &str,
    review: Option<&str>,
) -> CliResult<Reply> {
    let dir = record_key(env, selector)?;
    if dir.account == into.dir.account {
        return Err(CliError::Usage("choose two different libraries".into()));
    }
    let mut source = if review.is_some() {
        let mut reader = crate::join::open(env, dir)?;
        reader.sync_import(env)?;
        check_reads(&reader)?;
        reader
    } else {
        Session::open_snapshot(env, dir)?
    };
    let (others, left_out) = other_copies(env, &source.dir)?;
    // The trial leaves out files whose bytes are not here, so they are all here before the real step, but
    // those that no home of the source has either.
    let mut fetched = 0;
    if review.is_some() {
        let spaces = into.member.namespaces.clone();
        let mut asked = BTreeSet::new();
        for (ns, batch) in Account::bring_in_batches(source.engine.account(), into.engine.account(), &spaces)? {
            let published = batch.children.iter().filter(|child| child.kind == "colophon.blobPublish");
            let Some(digest) = published.filter_map(file_digest).next() else { continue };
            if asked.insert((ns.clone(), digest.to_owned()))
                && file_here([&source, &*into].into_iter().chain(&others), &ns, digest)?.is_none()
                && source.fetch_blob(env, &ns, digest)?.is_some()
            {
                fetched += 1;
            }
        }
    }
    // Tried first, in memory: what it would do to the records of both is in the review.
    let copies: Vec<_> = others.iter().map(|s| s.engine.account()).collect();
    let (mut result, tried, _) = try_merge(source.engine.account(), &copies, into, env, &|ns, digest| {
        file_here([&source, &*into].into_iter().chain(&others), ns, digest)
    })?;
    if !left_out.is_empty() {
        result["keysLeftOut"] = json!(left_out);
    }
    // A preview names what an approval refuses.
    if let (Err(error), Some(blockers)) = (check_reads(&source), result["blockers"].as_array_mut()) {
        blockers.push(json!(error.detail()));
    }
    result["from"] = json!(source.dir.account);
    result["into"] = json!(into.dir.account);
    let subject = json!([snapshot(&source), snapshot(into)]);
    let approved = reviewed("bring-in", subject, &mut result, review).map_err(|error| if fetched == 0 { error } else {
        CliError::refused("conflict", &format!("{fetched} files the preview could not read are on this computer now. Preview this step again"))
    })?;
    if !approved {
        let stopped = stopped_text(&result);
        let text = Some(format!("{}{}", behind_text(&result), merge_text(&result)))
            .filter(|text| !(text.is_empty() && stopped.is_empty()))
            .map(|text| if stopped.is_empty() {
                format!("Not everything is brought in as it is there.{text}\nTo go on: --yes --review {}",
                    result["review"].as_str().unwrap_or_default())
            } else {
                format!("Nothing can be brought in as things are.{stopped}{text}")
            });
        return Ok(Reply { value: result, text, exit: 0 });
    }
    let blockers: Vec<_> = result["blockers"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    if !blockers.is_empty() {
        return Err(CliError::refused("notGranted", &blockers.join(" ")));
    }
    let (from, kept) = (source.engine.account(), into.engine.account());
    let spaces = into.member.namespaces.clone();
    let tried = tried.ok_or_else(|| CliError::refused("unavailable", "this could not be tried first"))?;
    if !tried.check.refused.is_empty() {
        return Err(CliError::refused("conflict", &format!(
            "some changes would have no effect in the kept library, so nothing was brought in.{}", merge_text(&result),
        )));
    }
    let step = Account::bring_in(from, kept, &spaces, &tried.without)?;
    step.plan.imports.require_clear()?;
    let mut batches = step.batches;
    batches.retain(|(ns, batch)| !tried.skipped.contains(&(ns.clone(), batch.key.clone())));
    let before = kept.before_merge()?;
    into.publish_imports(batches, |ns, digest| {
        file_here(std::iter::once(&source).chain(&others), ns, digest)?
            .ok_or_else(|| CliError::refused("unavailable", "a file is no longer on this computer. Preview this step again"))
    })?;
    into.settle_from(source.engine.account().id().as_str())?;
    into.sync_import(env)?;
    // Its own close may have started meanwhile, and then nothing of this was sent.
    into.require_open()?;
    let check = into.engine.account().check_merge(&before, source.engine.account(), &spaces, &tried.absent)?;
    let whole = check == tried.check;
    if !whole {
        // Someone else wrote to the kept library meanwhile, or this did what the trial had not shown.
        note_merge(&mut result, &check);
    }
    result["ok"] = json!(whole);
    if let Some(files) = result.as_object_mut().and_then(|result| result.remove("missingFiles")) {
        result["filesLeftBehind"] = files;
    }
    let text = format!(
        "{}{}{}",
        if whole { "Brought in." } else { "Brought in, and the kept library is NOT as the preview showed." },
        behind_text(&result),
        merge_text(&result),
    );
    Ok(Reply { value: result, text: Some(text), exit: i32::from(!whole) })
}

/// Why a bring-in would be refused, in words.
fn stopped_text(v: &Value) -> String {
    let mut out: String = v["blockers"].as_array().into_iter().flatten().filter_map(Value::as_str)
        .map(|why| format!("\n{why}")).collect();
    for issue in v["operationBlockers"].as_array().into_iter().flatten() {
        let reasons: Vec<_> = issue["reasons"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        out.push_str(&format!("\n{}: {} {} changes can't go in: {}.", issue["namespace"].as_str().unwrap_or_default(),
            issue["count"], issue["kind"].as_str().unwrap_or_default(), reasons.join(", ")));
    }
    if v["refused"].as_object().is_some_and(|refused| !refused.is_empty()) {
        out.push_str("\nSome changes would have no effect in the kept library.");
    }
    out
}

/// Refuse to close a library while something of it is stored here and is not in effect in it. `copies`
/// are the copies of its other keys.
fn check_nothing_held(from: &Account, copies: &[&Account]) -> CliResult<u64> {
    let held = from.held_back(&[from], copies, &[]);
    if !only_for_good(&held) {
        return Err(CliError::refused("unavailable", &format!(
            "some records of the source library are stored here and not in effect in it ({}): sync its keys first",
            held.iter().map(|(why, n)| format!("{n} {why}")).collect::<Vec<_>>().join(", "),
        )));
    }
    Ok(held.values().sum::<usize>() as u64)
}

/// A library whose close was cut off still needs the one it names to take its last changes, so that one
/// stays open until then. Only libraries kept on this computer can be asked.
fn check_none_closing_into(env: &Env, closing: &MemberDir) -> CliResult<()> {
    for dir in list_members(&env.root)?.into_iter().filter(|dir| dir.account != closing.account) {
        let id = dir.account.clone();
        // One that can't be opened can't be closed from here either.
        let Ok(session) = Session::open_snapshot(env, dir) else { continue };
        let account = session.engine.account();
        if !account.is_combined_frozen() && account.combined_into().is_some_and(|into| into.into.as_str() == closing.account) {
            return Err(CliError::refused("unavailable", &format!(
                "library {id} has not finished closing into this one: finish that first"
            )));
        }
    }
    Ok(())
}

fn close_aside(
    env: &mut Env,
    into: &mut Session,
    id: &str,
    review: Option<&str>,
) -> CliResult<Reply> {
    if !is_lower_hex(id, 64) || id == into.dir.account {
        return Err(CliError::Usage(
            "give the full ID of a different source library".into(),
        ));
    }
    let Sources { keys: mut source, left_out, ended } = open_sources(env, id, review.is_none())?;
    // Check every source namespace through the device that reads its records.
    // Other local keys only supply signatures required by the source's own law.
    let newest = source.iter().map(|s| s.engine.account().head().0).max();
    let at = source
        .iter()
        .position(|s| s.dir.name == DEVICE && Some(s.engine.account().head().0) == newest)
        .ok_or_else(|| {
            CliError::refused(
                "unavailable",
                "sync the source library's device before closing it",
            )
        })?;
    let held = source.iter().map(|s| s.id().to_owned()).collect::<Vec<_>>();
    let from = source.remove(at);
    let account = from.engine.account();
    account.check_close_destination(into.engine.account())?;
    if account.combined_into().is_none() {
        check_none_closing_into(env, &from.dir)?;
    }
    let keys = account.close_aside_keys(&held);
    let mut too_late = 0;
    if !account.is_combined_frozen() {
        from.engine.check_final_sync_reads()?;
        into.engine.check_final_sync_reads()?;
        account.check_aside_copies(into.engine.account())?;
        // It can't be opened again, so nothing that is only on this computer may be in it.
        if !left_out.is_empty() {
            return Err(CliError::refused("unavailable", &format!(
                "these keys of the source library kept here could not be read or synced, and may hold changes of \
                 their own: {}", left_out.join(", "),
            )));
        }
        let copies: Vec<_> = source.iter().chain(ended.iter().map(|(s, _)| s)).map(|s| s.engine.account()).collect();
        too_late = check_nothing_held(account, &copies)?;
    }
    let mut result = json!({
        "from": id, "into": into.dir.account, "keptLabel": into.engine.account().library_label(),
        "alreadyClosed": keys.already_closed, "reason": keys.reason,
    });
    let others: Vec<_> = account.members().into_iter()
        .filter(|m| m.member.revoked_at.is_none() && !m.home && !m.writable.is_empty() && !held.contains(&m.member.id))
        .map(|m| m.member.label)
        .collect();
    let own = if keys.already_closed { Default::default() } else { account.left_to(into.engine.account())? };
    let mut said = String::new();
    if !keys.already_closed {
        if keys.reason.is_none() {
            said.push_str("Closing can't be undone. From its first step on, this library takes no more changes on any device, \
                once all its homes run this version. Update them first: an older home goes on taking changes that the \
                kept library never gets, and this command can't tell. ");
        }
        said.push_str(&format!("The records stay in {}.",
            into.engine.account().library_label().unwrap_or_else(|| into.dir.account.clone())));
        if !others.is_empty() {
            said.push_str(&format!("\nThese can still write to the library that closes: {}. What they have not sent \
                when it closes stays on them, so sync each of them first.", others.join(", ")));
            result["otherWriters"] = json!(others);
        }
        for (ns, count) in &own {
            said.push_str(&format!("\n{ns}: {count} changes stay behind, as the kept library has its own names and says itself who may open it."));
        }
        if !own.is_empty() {
            result["leftBehind"] = json!(own);
        }
        if too_late != 0 {
            said.push_str(&format!("\n{too_late} records a removed key sent too late are in neither library."));
            result["tooLate"] = json!(too_late);
        }
    }
    let subject = json!([snapshot(&from), snapshot(into), keys.signers, others]);
    if reviewed("close", subject, &mut result, review)? {
        if let Some(reason) = keys.reason {
            use colophon_core::v05::account::CloseAsideReason::*;
            return Err(match reason {
                NeedsPasskey => CliError::refused(
                    "needsPasskey",
                    "use the source library’s passkey to close it",
                ),
                NeedsOtherDevice => CliError::refused(
                    "needsOtherDevice",
                    "another device’s key is needed to close the source library",
                ),
                NotAllowed => CliError::refused(
                    "notAllowed",
                    "the source library’s rules do not allow this close",
                ),
            });
        }
        let mut run = LocalClose {
            env,
            from,
            readers: source,
            ended: ended.into_iter().map(|(session, _)| session).collect(),
            into,
        };
        Account::close_aside_run(&mut run, &held)?;
        result["ok"] = json!(true);
        result["combinedInto"] = json!(run.from.engine.account().combined_into());
        said = "Closed.".into();
    } else if !said.is_empty() {
        said.push_str(&format!("\nTo go on: --yes --review {}", result["review"].as_str().unwrap_or_default()));
    }
    let text = Some(said).filter(|said| !said.is_empty());
    Ok(Reply { value: result, text, exit: 0 })
}

fn take_back(
    env: &mut Env,
    into: &mut Session,
    source: &str,
    review: Option<&str>,
) -> CliResult<Reply> {
    if !is_lower_hex(source, 64) || source == into.dir.account {
        return Err(CliError::Usage(
            "give the full ID of a different source library".into(),
        ));
    }
    // A frozen source cannot be used to recover retracted records.
    let dir = record_key(env, source)?;
    let original = selected(env, dir, review.is_some())?;
    if original.engine.account().combined_into().is_some() {
        return Err(CliError::refused("notAllowed", "the source has a successor"));
    }
    let (counts, publications) = into.engine.account().take_back_review(source)?;
    let mut result = json!({"sourceLibrary": source, "into": into.dir.account, "counts": counts});
    let apply = reviewed("take-back", json!([snapshot(&original), publications]), &mut result, review)?;
    if apply {
        for (ns, count) in &counts {
            for _ in 0..count.div_ceil(colophon_core::imports::TAKE_BACK_LIMIT) {
                let action = into
                    .engine
                    .begin_take_back(ns, source, crate::host::fresh()?)?
                    .map_err(|denial| CliError::refused(&denial.reason, &denial.detail))?;
                into.act(action)?;
            }
        }
        into.sync_import(env)?;
        if !into.engine.account().take_back_plan(source)?.is_empty() {
            return Err(CliError::refused(
                "unavailable",
                "some records from this library still need to be taken back",
            ));
        }
    }
    result["applied"] = json!(apply);
    Ok(reply(result))
}

struct LocalClose<'a> {
    env: &'a mut Env,
    from: Session,
    readers: Vec<Session>,
    ended: Vec<Session>,
    into: &'a Session,
}

impl LocalClose<'_> {
    fn source_key(&self, id: &str) -> CliResult<&Session> {
        self.readers
            .iter()
            .chain(std::iter::once(&self.from))
            .find(|s| s.id() == id)
            .ok_or_else(|| {
                CliError::refused(
                    "needsOtherDevice",
                    "another device’s key is needed to close the source library",
                )
            })
    }

    /// The signatures of the other source keys here that `action` needs.
    fn other_signatures(&self, action: &PendingAction) -> CliResult<Vec<(String, Vec<u8>)>> {
        let mut others = Vec::new();
        for step in action
            .steps()
            .iter()
            .filter(|step| step.signer() != self.from.id())
        {
            if step.challenge().is_some() {
                return Err(CliError::refused(
                    "needsPasskey",
                    "use the source library’s passkey to close it",
                ));
            }
            others.push((
                step.signer().to_owned(),
                self.source_key(step.signer())?.sign_raw(step.body())?,
            ));
        }
        Ok(others)
    }
}

impl CloseAsideHost for LocalClose<'_> {
    type Error = CliError;

    fn libraries<T>(
        &self,
        read: impl FnOnce(&Account, &Account) -> colophon_core::v05::Result<T>,
    ) -> CliResult<T> {
        Ok(read(
            self.from.engine.account(),
            self.into.engine.account(),
        )?)
    }

    fn successor(&mut self, action: PendingAction) -> CliResult<()> {
        let others = self.other_signatures(&action)?;
        self.from.act_with(action, &others)?;
        Ok(())
    }

    fn settle(&mut self) -> CliResult<()> {
        self.from.sync_import(self.env)?;
        self.from.engine.check_final_sync_reads()?;
        let copies: Vec<_> = self.readers.iter().chain(&self.ended).map(|s| s.engine.account()).collect();
        check_nothing_held(self.from.engine.account(), &copies).map(|_| ())
    }

    /// The home has the freeze before this computer keeps it. A frozen copy no longer reads its home,
    /// so one kept first would close the library later without what others sent until then.
    fn freeze_source(&mut self, evidence: LawEvidence) -> CliResult<()> {
        let mut closing = self.from.trial(self.env)?;
        let body = evidence.statement_bytes();
        let proofs = evidence
            .signers()
            .iter()
            .map(|id| {
                Ok(colophon_core::v05::write::SignatureResult {
                    signature: self.source_key(id)?.sign_raw(&body)?,
                    assertion: None,
                })
            })
            .collect::<CliResult<Vec<_>>>()?;
        let action = closing.engine.account().begin_law(evidence, proofs)?;
        let others = self.other_signatures(&action)?;
        let stores = closing.act_with(action, &others)?;
        closing.sync_required(self.env)?;
        self.from.commit_actions(&stores)
    }

    fn publish_close(&mut self) -> CliResult<()> {
        self.from.sync_required(self.env)?;
        let account = self.from.engine.account();
        let branch = account.branch_digests();
        let held = |wanted: &String| {
            account.objects().entries.iter().rev().find(|entry| {
                let envelope: Option<Value> = serde_json::from_slice(entry).ok();
                let body = envelope.and_then(|v| decode_base64(v["body"].as_str()?, 1 << 22).ok());
                body.is_some_and(|body| digest(&body) == *wanted)
            })
        };
        // The closed home can acknowledge the upload but no longer produces current heads.
        // Give the source readers we used the already verified closing entries locally.
        for reader in &self.readers {
            let prefix = reader.engine.account().branch_digests();
            if prefix.len() < branch.len().saturating_sub(2) || !branch.starts_with(prefix) {
                continue;
            }
            for (at, wanted) in branch.iter().enumerate().skip(prefix.len()) {
                let bytes = held(wanted).ok_or_else(|| CliError::local("an entry of the library is missing"))?;
                reader.engine.source().store(&[(format!("authority/{:08}.json", at + 1), bytes.clone())])?;
            }
        }
        Ok(())
    }
}
