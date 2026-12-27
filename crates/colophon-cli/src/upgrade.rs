//! `upgrade`: move a whole library into a newly made one, and prove that it arrived.
//!
//! The move is a combine into an empty library that this command makes, followed by a
//! comparison of the two. The old library is only read. Closing it stays a separate step
//! (`combine --close`), for its owner to take after using the new one.
use crate::combine::{open_sources, reviewed, snapshot, Sources};
use crate::commands::Reply;
use crate::dir::{hex, list_members, owner_run_lock, Dir, MemberDir};
use crate::error::{CliError, CliResult};
use crate::host::{fresh, Env, Session};
use crate::owner::{
    found_for_import, link_importer, paced, split_home, write_name, InitialImport, COMBINE_IMPORTER, DEVICE,
    OWNER,
};
use crate::transport::{HttpRequest, Transport};
use colophon_core::blobs::BlobRead;
use colophon_core::imports::ImportChild;
use colophon_core::v05::account::{Account, CopyPlan, MergeCheck, UpgradeCheck};
use colophon_core::v05::encoding::is_lower_hex;
use colophon_core::v05::write::format_date;
use colophon_core::v05::engine::exchange::Response;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// In the new library's owner directory: the library it was made from, and how far the move got.
const MARK: &str = "upgrade";

/// Nothing a home or an app answers names its build, so this can only be said.
const UPDATE_FIRST: &str = "Update every home and app of the library to this version first; this command can't tell which \
    they run. An older one can't open the new library. Changes made to the old library's keys or access with this version \
    also stop older apps: they save on their device, and nothing arrives until they are updated";

/// Why a move that is over does not go on.
const CHANGED: &str = "the old library changed after it was moved and compared, and nothing of that was moved: make \
    the changes again in the new library, or bring them in with `combine --bring-in`, through a key that may import";

struct Options {
    from: String,
    rehearse: bool,
    /// A second library whose records the rehearsal brings in after the move.
    with: Option<String>,
    review: Option<String>,
}

fn options(rest: &[String]) -> CliResult<Options> {
    let usage = || {
        CliError::Usage("upgrade --from <library-id> [--rehearse [--with <library-id>] | --yes --review <review>]".into())
    };
    let (mut from, mut with, mut rehearse, mut yes, mut review) = (None, None, false, false, None);
    let mut args = rest.iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--from" if from.is_none() => from = args.next().cloned(),
            "--with" if with.is_none() => with = Some(args.next().ok_or_else(usage)?.clone()),
            "--review" if review.is_none() => review = Some(args.next().ok_or_else(usage)?.clone()),
            "--rehearse" if !rehearse => rehearse = true,
            "--yes" if !yes => yes = true,
            _ => return Err(usage()),
        }
    }
    let from = from.filter(|id| is_lower_hex(id, 64)).ok_or_else(usage)?;
    if yes != review.is_some() || (yes && rehearse) {
        return Err(usage());
    }
    if with.as_ref().is_some_and(|id| !rehearse || !is_lower_hex(id, 64) || *id == from) {
        return Err(usage());
    }
    Ok(Options { from, rehearse, with, review })
}

pub(crate) fn cli(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    if wanted.is_some() {
        return Err(CliError::Usage("upgrade uses every key kept here for the library: leave out --as".into()));
    }
    let opts = options(rest)?;
    // A preview syncs first, so what it shows and binds is the library as its home has it.
    let mut old = Old::open(env, &opts.from, opts.rehearse)?;
    if opts.rehearse {
        return rehearse(env, &mut old, opts.with.as_deref());
    }
    let earlier = Mark::find(env, &opts.from)?;
    let mut plan = old.plan()?;
    let mut result = old.describe(&plan)?;
    result["into"] = json!(earlier.as_ref().map(|m| &m.library));
    let until = earlier.as_ref().filter(|m| m.compared.is_none())
        .map(|m| importer_end(env, &m.library)).transpose()?.flatten();
    result["importUntil"] = json!(until.map(format_date));
    if earlier.is_none() {
        result["updateFirst"] = json!(UPDATE_FIRST);
    }
    let fingerprint = plan.fingerprint()?;
    if earlier.as_ref().and_then(|m| m.compared.as_ref()).is_some_and(|before| *before != fingerprint) {
        result["changedSince"] = json!(true);
    }
    let subject = json!(old.keys.iter().map(snapshot).collect::<Vec<_>>());
    if !reviewed("upgrade", subject, &mut result, opts.review.as_deref())? {
        return Ok(reply(result, 0));
    }
    old.require_whole()?;
    let unread = old.unread();
    if !unread.is_empty() {
        return Err(CliError::refused("unavailable", &format!(
            "no key here reads all of {}: give one read access, sync it, then preview again",
            unread.join(", "),
        )));
    }
    let waiting = old.account().unanswered_proposals(&old.readers());
    if waiting != 0 {
        return Err(CliError::refused("conflict", &format!(
            "{waiting} suggestions are unanswered, and only an answer can be moved: accept or decline \
             them (`colophon proposals`), then preview again"
        )));
    }
    plan.imports.require_clear()?;
    // A move that was compared is over: the new library is in use, and a change made to the old one
    // since would come after it, whatever it was made before.
    let compared = earlier.as_ref().and_then(|mark| mark.compared.as_ref());
    if compared.is_some_and(|before| *before != fingerprint) {
        return Err(CliError::refused("conflict", CHANGED));
    }
    if compared.is_none() && until.is_some_and(|end| end <= env.now()) {
        return Err(CliError::refused("expired", &format!(
            "the time to fill the new library is over and it was never found whole: delete its folder, {}, and \
             preview again to start with another",
            env.root.join(earlier.as_ref().map_or("", |mark| &mark.library)).display(),
        )));
    }
    let mark = match earlier {
        Some(mark) => mark,
        None => Mark { library: old.found(env, false)?, compared: None },
    };
    let _run = owner_run_lock(&MemberDir::new(&env.root, &mark.library, OWNER)?)?;
    if mark.compared.is_none() {
        let founded = Session::open_snapshot(env, MemberDir::new(&env.root, &mark.library, OWNER)?)?;
        if !old.account().founds_alike(founded.engine.account()) {
            return Err(CliError::refused("conflict", &format!(
                "the old library's parts, kinds or rules changed since the new one was made with them: delete its \
                 folder, {}, and preview again to start with another",
                env.root.join(&mark.library).display(),
            )));
        }
        drop(founded);
        old.fill(env, &mark.library, &mut plan)?;
    }

    // Compared through the new library's own device, which has only what the home gave it.
    let mut device = Session::open(env, MemberDir::new(&env.root, &mark.library, DEVICE)?)?;
    paced(env, |env| device.sync_import(env))?;
    let moved = if mark.compared.is_none() {
        old.check_reads()?;
        let check = old.compare(device.engine.account(), &BTreeSet::new())?;
        result["check"] = json!(check);
        result["ok"] = json!(check.same);
        check.same
    } else {
        // In use since, so there is nothing to compare: it says when it was found the same, no more.
        result["movedEarlier"] = json!(true);
        true
    };
    result["into"] = json!(mark.library);
    if moved {
        if mark.compared.is_none() {
            Mark { library: mark.library.clone(), compared: Some(fingerprint) }.store(env, &opts.from)?;
        }
        // Last, and again on a run that finds it missing: the name belongs to the new ID, so the comparison above
        // does not know it, and a run that stopped after it could not go on if the move was not marked as over.
        let name = old.readers().into_iter().find_map(|reader| reader.names_to_carry().1);
        if let (None, Some(name)) = (device.engine.account().names_to_carry().1, name) {
            // The records are there: a name that does not fit is given by hand.
            if let Err(error) = old.name(env, &mut device, &name) {
                result["nameNotGiven"] = json!(error.detail());
            }
        }
    } else {
        result["startAgain"] = json!(env.root.join(&mark.library).display().to_string());
    }
    Ok(reply(result, i32::from(!moved)))
}

/// Build the new library in a temporary folder, with a transport that refuses every request.
fn rehearse(env: &mut Env, old: &mut Old, with: Option<&str>) -> CliResult<Reply> {
    let other = with.map(|id| other_library(env, id)).transpose()?;
    let folder = Folder::new(env)?;
    let done = rehearse_in(env, old, other.as_ref(), &folder);
    folder.remove()?;
    done
}

fn rehearse_in(env: &Env, old: &mut Old, other: Option<&Old>, folder: &Folder) -> CliResult<Reply> {
    let now = env.now();
    let mut away = Env {
        root: folder.path.clone(),
        transport: Box::new(NoHome),
        clock: Box::new(move || now),
        sleep: Box::new(|_| {}),
        diag: Box::new(|_| {}),
        confirm: None,
        answer: None,
        touch: Box::new(crate::touch::ThisComputer::default()),
    };
    let mut plan = old.plan()?;
    let mut result = old.describe(&plan)?;
    result["rehearsal"] = json!(true);
    // A file whose bytes were never fetched here cannot be moved without asking the home for it.
    let mut absent = BTreeSet::new();
    for (ns, file) in plan.files() {
        if old.file(&ns, &file.digest)?.is_none() {
            absent.insert((ns, file.digest));
        }
    }
    result["filesNotHere"] = json!(absent.len());
    if plan.imports.require_clear().is_err() {
        result["ok"] = json!(false);
        return Ok(reply(result, 1));
    }
    plan.without_files(&absent);
    let library = old.found(&mut away, true)?;
    old.fill(&mut away, &library, &mut plan)?;
    // Opened again from disk, so the comparison reads what was stored.
    let mut new = Session::open(&away, MemberDir::new(&away.root, &library, COMBINE_IMPORTER)?)?;
    let again = new.engine.account().upgrade_batches(&plan)?.len();
    let check = old.compare(new.engine.account(), &absent)?;
    let mut same = check.same && again == 0 && absent.is_empty() && old.require_whole().is_ok() && old.unread().is_empty()
        && old.check_reads().is_ok() && old.account().unanswered_proposals(&old.readers()) == 0;
    result["check"] = json!(check);
    if let Some(other) = other {
        let mut added = add(other, &mut new, &away)?;
        added["keysLeftOut"] = json!(other.left_out);
        // Everything of the first library is still there beside the second one's records.
        let kept = old.compare(new.engine.account(), &absent)?;
        added["missingAfter"] = json!(kept.namespaces.values().map(|c| c.missing).sum::<usize>());
        added["refusedAfter"] = json!(kept.namespaces.values().map(|c| c.refused).sum::<usize>());
        added["ok"] = json!(added["ok"] == true && added["missingAfter"] == 0 && added["refusedAfter"] == 0 && other.left_out.is_empty());
        same &= added["ok"] == true;
        result["with"] = added;
    }
    result["ok"] = json!(same);
    Ok(reply(result, i32::from(!same)))
}

/// The second library, through the latest copy here that reads most of it.
fn other_library(env: &mut Env, id: &str) -> CliResult<Old> {
    let Sources { mut keys, left_out, ended } = open_sources(env, id, true)?;
    // The latest copy first: an older one reads all of a library that has since grown.
    keys.sort_by_key(|s| {
        let account = s.engine.account();
        let (head, records) = freshness(s);
        std::cmp::Reverse((head, std::cmp::Reverse(account.unread(&[account]).len()), records))
    });
    if keys.is_empty() {
        return Err(CliError::Usage("no key of the second library is kept here".into()));
    }
    Ok(Old { keys, left_out, ended })
}

/// How much of its library a key's local copy holds. A key with access may never have synced.
fn freshness(key: &Session) -> (u64, usize) {
    let account = key.engine.account();
    (account.head().0, account.records().len())
}

/// Bring the second library's records into the rehearsal's, as `combine --bring-in` does.
fn add(library: &Old, into: &mut Session, env: &Env) -> CliResult<Value> {
    let from = library.account();
    let (mut result, check, tried) = try_merge(from, &library.copies(), into, env, &|ns, digest| library.file(ns, digest))?;
    // The rehearsal goes on with what the trial made.
    *into = tried;
    let behind = from.left_behind(&library.copies())?;
    let nothing = |field: &str| result[field].as_object().is_none_or(serde_json::Map::is_empty);
    let whole = check.is_some_and(|Merged { check, .. }| check.kept_whole() && check.differs_from_source.is_empty())
        && result["left"] == 0 && result["filesNotHere"] == 0 && nothing("cantBringHere") && nothing("noEffectHere")
        // What this key can't read is unknown here, so it never counts as arrived.
        && behind.unread.is_empty() && behind.unread_kinds.is_empty() && behind.unanswered_suggestions == 0
        && only_for_good(&behind.held) && library.check_reads().is_ok();
    result["from"] = json!(from.id().as_str());
    // Named also when there is none.
    result["unread"] = json!(behind.unread);
    result["held"] = json!(behind.held);
    result["ok"] = json!(whole);
    Ok(result)
}

/// Reads a file of a part from this computer, by its digest. None when its bytes are not here.
type ReadFile<'a> = &'a dyn Fn(&str, &str) -> CliResult<Option<Vec<u8>>>;

/// Try to bring what `into` lacks of another library into it, but the files that are not on this computer,
/// and say what that would do to the records of both. What would have no effect is left out by name, and
/// the rest is tried again. Answers the trial, too. No check when nothing could be brought in.
/// `copies` are the other copies of the other library kept here: what only they hold is named. `file`
/// reads a file from this computer.
pub(crate) fn try_merge(
    from: &Account,
    copies: &[&Account],
    into: &Session,
    env: &Env,
    file: ReadFile,
) -> CliResult<(Value, Option<Merged>, Session)> {
    let spaces = into.member.namespaces.clone();
    let behind = json!(from.left_behind(copies)?);
    let mut files = std::collections::BTreeMap::new();
    let mut without = BTreeSet::new();
    loop {
        let mut trial = into.trial(env)?;
        let step = Account::bring_in(from, trial.engine.account(), &spaces, &without)?;
        let mut result = json!(step.plan);
        if let (Some(result), Value::Object(behind)) = (result.as_object_mut(), behind.clone()) {
            result.extend(behind);
        }
        if step.plan.imports.require_clear().is_err() || !step.plan.blockers.is_empty() {
            return Ok((result, None, trial));
        }
        let mut absent = BTreeSet::new();
        let mut missing = std::collections::BTreeMap::new();
        let mut skipped = BTreeSet::new();
        let mut here = Vec::new();
        let before = trial.engine.account().before_merge()?;
        for (ns, batch) in step.batches {
            if let Some(digest) = batch.children.iter().find_map(file_digest) {
                let name = (ns.clone(), digest.to_owned());
                if !files.contains_key(&name) {
                    files.insert(name.clone(), file(&ns, digest)?);
                }
                if files[&name].is_none() {
                    absent.insert(name.clone());
                }
                let published = batch.children[0].kind == "colophon.blobPublish";
                // Only the bytes are missing: who keeps a file that is in the kept library goes on.
                let named = || matches!(trial.engine.blob_manifest(&ns, digest), Ok(colophon_core::model::Outcome::Success { .. }));
                if absent.contains(&name) && (published || !named()) {
                    let descriptor = &batch.children[0].payload["manifest"]["descriptor"];
                    if published {
                        missing.insert(name, json!({"namespace": ns, "digest": digest,
                            "mediaType": descriptor["mediaType"], "size": descriptor["size"]}));
                    }
                    skipped.insert((ns, batch.key));
                    continue;
                }
            }
            here.push((ns, batch));
        }
        trial.publish_imports(here, |ns, digest| {
            files.get(&(ns.to_owned(), digest.to_owned())).cloned().flatten()
                .ok_or_else(|| CliError::local("a file is not on this computer"))
        })?;
        let settled = trial.settle_from(from.id().as_str())?;
        // All that the two held must still be there, side by side.
        let check = trial.engine.account().check_merge(&before, from, &spaces, &absent)?;
        let tried = without.len();
        for ns in check.refused.keys() {
            let of = |ops: &BTreeSet<(String, String)>| ops.iter().filter(|(space, _)| space == ns).cloned().collect::<BTreeSet<_>>();
            let brought = of(&step.operations);
            let idle: Vec<_> = brought.intersection(&check.refused_operations).cloned().collect();
            // When it is a change of the kept library that lost its effect, nothing says to which of
            // these, so none of this part comes in.
            without.extend(if idle.is_empty() { brought.into_iter().collect() } else { idle });
        }
        if without.len() != tried {
            continue;
        }
        let left = Account::bring_in(from, trial.engine.account(), &spaces, &without)?;
        left.plan.imports.require_clear()?;
        let left = left.batches.iter().filter(|(ns, batch)| !skipped.contains(&(ns.clone(), batch.key.clone()))).count();
        result["filesNotHere"] = json!(absent.len());
        result["settled"] = json!(settled);
        if !missing.is_empty() {
            result["missingFiles"] = json!(missing.into_values().collect::<Vec<_>>());
        }
        result["left"] = json!(left);
        note_merge(&mut result, &check);
        return Ok((result, Some(Merged { check, absent, skipped, without }), trial));
    }
}

/// What a merge did, but to what it left out.
pub(crate) struct Merged {
    pub check: MergeCheck,
    /// Files that are not on this computer: namespace and digest.
    pub absent: BTreeSet<(String, String)>,
    /// The publications that wait for them: namespace and key.
    pub skipped: BTreeSet<(String, String)>,
    /// The other library's changes that would have no effect: namespace and ID.
    pub without: BTreeSet<(String, String)>,
}

/// Say in `result` what a merge did to the records of both libraries.
pub(crate) fn note_merge(result: &mut Value, check: &MergeCheck) {
    if let (Some(result), Value::Object(check)) = (result.as_object_mut(), json!(check)) {
        result.extend(check);
    }
}

/// What a key leaves behind in its library, in words.
pub(crate) fn behind_text(v: &Value) -> String {
    let mut out = String::new();
    for ns in v["unread"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        out.push_str(&if v["unreadKinds"][ns].is_object() {
            format!("\nIts key can't read all of {ns}: only the kinds it reads come in, and what is stored there and not in effect is not counted.")
        } else {
            format!("\nIts key can't read all of {ns}, so that part is left out.")
        });
    }
    for (field, what) in [
        ("unreadKinds", "its key can't read them"),
        ("cantBringHere", "the kept library can't take them, or they build on some that stay behind"),
        ("noEffectHere", "they, or changes they go with, would have no effect in the kept library or end the effect of others"),
    ] {
        for (ns, kinds) in v[field].as_object().into_iter().flatten() {
            for (kind, n) in kinds.as_object().into_iter().flatten().filter(|(_, n)| **n != 0) {
                out.push_str(&format!("\n{ns}: {n} {kind} changes stay behind, because {what}."));
            }
        }
    }
    for (field, what) in [
        ("missingFiles", "is not on this computer. If its home doesn't have it either, it stays behind"),
        ("filesLeftBehind", "stays behind: neither this computer nor its home has it. A later bring-in brings it once one does"),
    ] {
        for file in v[field].as_array().into_iter().flatten() {
            out.push_str(&format!("\n{}: the file {} ({}, {} bytes) {what}.", file["namespace"].as_str().unwrap_or_default(),
                file["digest"].as_str().unwrap_or_default(), file["mediaType"].as_str().unwrap_or_default(), file["size"]));
        }
    }
    for (why, n) in v["held"].as_object().into_iter().flatten() {
        out.push_str(&format!("\n{n} records are stored here, not in effect in the library they come from, and stay behind ({why})."));
    }
    if let Some(n) = v["unansweredSuggestions"].as_u64().filter(|n| *n != 0) {
        out.push_str(&format!("\n{n} suggestions nobody has answered stay behind."));
    }
    for name in v["keysLeftOut"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        out.push_str(&format!("\nThe key {name} kept here could not be read, so its own changes may be missing."));
    }
    out
}

/// What a merge changed, in words.
pub(crate) fn merge_text(v: &Value) -> String {
    let sum = |field: &str| v[field].as_object().into_iter().flatten().filter_map(|(_, n)| n.as_u64()).sum::<u64>();
    let mut out = String::new();
    let (both, kept) = (v["merge"]["inBoth"].as_u64().unwrap_or_default(), v["merge"]["toPick"].as_u64().unwrap_or_default());
    if both != 0 {
        out.push_str(&format!("\n{both} things are in both libraries. The newest change of each stands: {} from here, {} from there, {} some of each.",
            v["merge"]["newestHere"], v["merge"]["newestThere"], v["merge"]["fromEach"]));
    }
    if kept != 0 {
        out.push_str(&format!("\n{kept} texts were changed in both libraries. Both versions are kept for you to pick from."));
    }
    for (ns, n) in v["stillInUse"].as_object().into_iter().flatten() {
        let n: u64 = n.as_object().into_iter().flatten().filter_map(|(_, n)| n.as_u64()).sum();
        out.push_str(&format!("\n{ns}: {n} things were removed there and are in use here, so they stay."));
    }
    for (field, what) in [
        ("changedRecords", "values the kept library had read differently now"),
        ("differsFromSource", "values of the other library are different here, or in another order"),
        ("newConflicts", "changes conflict with one in the other library"),
        ("refused", "changes had an effect in the other library and have none here"),
        ("late", "changes are older than some brought in before, and count here as newer"),
    ] {
        if sum(field) != 0 {
            out.push_str(&format!("\n{} {what}.", sum(field)));
        }
    }
    for (ns, fields) in v["sharedSettings"].as_object().into_iter().flatten() {
        let fields: Vec<_> = fields.as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        out.push_str(&format!("\n{ns}: only one library had set {}, which holds for both now.", fields.join(", ")));
    }
    for at in v["firstDifferences"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        out.push_str(&format!("\n  {at}"));
    }
    out
}

/// A file's bytes, from the first of `keys` that has them on this computer.
pub(crate) fn file_here<'a>(keys: impl IntoIterator<Item = &'a Session>, ns: &str, digest: &str) -> CliResult<Option<Vec<u8>>> {
    for key in keys {
        if let BlobRead::Available(bytes) = key.engine.read_blob(ns, digest)? {
            return Ok(Some(bytes));
        }
    }
    Ok(None)
}

/// The file an import's child publishes or refers to.
pub(crate) fn file_digest(child: &ImportChild) -> Option<&str> {
    match child.kind.as_str() {
        "colophon.blobPublish" => child.payload["manifest"]["descriptor"]["digest"].as_str(),
        "colophon.blobReference" => child.payload["digest"].as_str(),
        _ => None,
    }
}

/// The old library, through every key of it kept here.
struct Old {
    keys: Vec<Session>,
    /// Keys kept here that could not be read or synced now.
    left_out: Vec<String>,
    /// Keys kept here that may not act in the library now, and why.
    ended: Vec<(Session, String)>,
}

/// Whether nothing is held back but what a removed member wrote too late, which the library
/// itself never shows.
pub(crate) fn only_for_good(held: &std::collections::BTreeMap<String, usize>) -> bool {
    held.keys().all(|why| why == "held:revokedBackdated")
}

/// Refuse a copy with a file on disk that could not be read, or a live value older than one this
/// computer has seen: what it held is unknown.
pub(crate) fn check_reads(key: &Session) -> CliResult<()> {
    key.engine.check_final_sync_reads()?;
    if !key.engine.stale_live().is_empty() {
        return Err(CliError::refused("unavailable", &format!(
            "a value kept here by {} is older than one it had before: sync, then preview again", key.dir.name,
        )));
    }
    Ok(())
}

/// The kinds of a library whose rules name a key's ID as a writer. Keys have other IDs in a new library.
fn kinds_naming_keys(declared: &Value) -> Vec<Value> {
    let named = |who: &Value| {
        let who: Vec<_> = who.as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        !who.contains(&"any") && who.iter().any(|id| is_lower_hex(id, 32))
    };
    let mut out = Vec::new();
    for row in declared.as_array().into_iter().flatten() {
        for kind in row["kinds"].as_array().into_iter().flatten() {
            let fields: Vec<_> = kind["rules"]["writers"].as_object().into_iter().flatten()
                .filter(|(_, who)| named(who)).map(|(field, _)| field).collect();
            if !fields.is_empty() {
                out.push(json!({"namespace": row["namespace"], "kind": kind["name"], "fields": fields}));
            }
        }
    }
    out
}

/// When the new library's importing key stops, if it is still kept here.
fn importer_end(env: &Env, library: &str) -> CliResult<Option<i64>> {
    let importer = Session::open_snapshot(env, MemberDir::new(&env.root, library, COMBINE_IMPORTER)?)?;
    let account = importer.engine.account();
    Ok(account.members().into_iter().find(|m| m.member.id == importer.id()).and_then(|m| m.expires_ms))
}

impl Old {
    fn open(env: &mut Env, id: &str, read_only: bool) -> CliResult<Self> {
        let Sources { mut keys, left_out, ended } = open_sources(env, id, read_only)?;
        if keys.is_empty() && left_out.is_empty() && ended.is_empty() {
            return Err(CliError::Usage("no key of that library is kept here: `colophon status` lists them".into()));
        }
        // The fullest copy answers for the library; the others lend their reading access.
        keys.sort_by_key(|s| std::cmp::Reverse((freshness(s), s.member.controller)));
        if !keys.iter().any(|s| s.member.controller) {
            return Err(CliError::refused("notAllowed", "only the computer that holds the library's key can upgrade it"));
        }
        Ok(Self { keys, left_out, ended })
    }

    fn account(&self) -> &Account {
        self.keys[0].engine.account()
    }

    fn readers(&self) -> Vec<&Account> {
        self.keys.iter().map(|s| s.engine.account()).collect()
    }

    /// Every copy kept here, also of a key that may not act now.
    fn copies(&self) -> Vec<&Account> {
        self.keys.iter().chain(self.ended.iter().map(|(s, _)| s)).map(|s| s.engine.account()).collect()
    }

    fn held(&self) -> std::collections::BTreeMap<String, usize> {
        self.account().held_back(&self.readers(), &self.copies(), &self.unread())
    }

    fn check_reads(&self) -> CliResult<()> {
        self.keys.iter().try_for_each(check_reads)
    }

    /// Refuse while something of the library that is stored here, or on a key kept here, would
    /// stay behind unseen.
    fn require_whole(&self) -> CliResult<()> {
        if !self.left_out.is_empty() {
            return Err(CliError::refused("unavailable", &format!(
                "these keys kept here could not be read or synced, and may hold changes of their own: {}. \
                 Close the program that uses them, then preview again",
                self.left_out.join(", "),
            )));
        }
        let held = self.held();
        if !only_for_good(&held) {
            return Err(CliError::refused("unavailable", &format!(
                "some records are stored here and not in effect in the copy a move reads ({}): sync every key kept \
                 here, then preview again. What only a key that has ended holds goes with its folder",
                held.iter().map(|(why, n)| format!("{n} {why}")).collect::<Vec<_>>().join(", "),
            )));
        }
        Ok(())
    }

    fn unread(&self) -> Vec<String> {
        self.account().unread(&self.readers())
    }

    fn plan(&self) -> CliResult<CopyPlan> {
        Ok(self.account().upgrade_plan(&self.readers(), &self.unread())?)
    }

    fn compare(&self, into: &Account, absent: &BTreeSet<(String, String)>) -> CliResult<UpgradeCheck> {
        Ok(self.account().upgrade_check(&self.readers(), into, absent, &self.unread())?)
    }

    /// What would move, and what a new library cannot take over and its people do again.
    fn describe(&self, plan: &CopyPlan) -> CliResult<Value> {
        let account = self.account();
        let mut result = serde_json::to_value(plan).map_err(|e| CliError::local(e.to_string()))?;
        let files = plan.files();
        result["from"] = json!(account.id().as_str());
        result["files"] = json!({
            "count": files.len(),
            "bytes": files.iter().map(|(_, f)| f.size).sum::<u64>(),
        });
        result["unread"] = json!(self.unread());
        result["keysLeftOut"] = json!(self.left_out);
        result["keysEnded"] = json!(self.ended.iter()
            .map(|(s, why)| (&s.dir.name, why)).collect::<std::collections::BTreeMap<_, _>>());
        result["held"] = json!(self.held());
        result["unansweredSuggestions"] = json!(account.unanswered_proposals(&self.readers()));
        // The new library has these made for it. Any other key kept here, as an agent's, has to join it again.
        let here: BTreeSet<&str> = self.keys.iter()
            .filter(|s| [OWNER, DEVICE, COMBINE_IMPORTER].contains(&s.dir.name.as_str()))
            .map(Session::id).collect();
        let policy = account.policy();
        let declared = account.declared_namespaces();
        result["toDoAgain"] = json!({
            "members": account.members().into_iter()
                .filter(|m| m.member.revoked_at.is_none() && !m.home && !here.contains(m.member.id.as_str()))
                .map(|m| json!({"label": m.member.label, "kind": m.member.kind,
                    "readable": m.readable, "writable": m.writable}))
                .collect::<Vec<_>>(),
            "keys": account.controllers().into_iter()
                .filter(|c| !here.contains(c.id.as_str()))
                .map(|c| json!({"label": c.label, "form": c.form, "roles": c.roles}))
                .collect::<Vec<_>>(),
            "ownedAccounts": account.owned_accounts(),
            "otherHomes": account.homes().len().saturating_sub(1),
            "thresholds": {"control": policy.threshold, "recover": policy.recover_threshold, "add": policy.add_threshold},
            "law": account.law_installed(),
            "kinds": kinds_naming_keys(&declared),
            "podcastJobs": account.waiting_jobs(&self.readers())?,
            "deviceDecisions": declared.as_array().is_some_and(|rows| rows.iter()
                .any(|row| row["namespace"] == colophon_core::catalog::DEVICE_DECISIONS.namespace)),
        });
        Ok(result)
    }

    /// Make the new, empty library with this one's parts, kinds, policy and first label.
    fn found(&self, env: &mut Env, homeless: bool) -> CliResult<String> {
        let account = self.account();
        let declared = account.declared_namespaces();
        let rows = declared.as_array().ok_or_else(|| CliError::local("invalid namespaces"))?;
        let spaces: Vec<String> = rows.iter()
            .filter_map(|r| r["namespace"].as_str().map(str::to_owned))
            .collect();
        let (origin, _) = split_home(&self.keys[0].member.home)?;
        let label = account.names_to_carry().0.map(|label| label.replace(char::is_control, " "));
        let made = found_for_import(
            env,
            &origin,
            label.as_deref().unwrap_or("Library"),
            &spaces,
            InitialImport {
                declarations: rows,
                copy: false,
                expires: None,
                policy: Some(account.policy_to_carry()),
                homeless,
                note: (!homeless).then(|| (MARK, Mark::bytes(account.id().as_str(), None))),
            },
        )?;
        made.value["account"].as_str().map(str::to_owned)
            .ok_or_else(|| CliError::local("creation returned no library ID"))
    }

    /// Publish what the new library still lacks. A home is asked only when it has one.
    fn fill(&mut self, env: &mut Env, library: &str, plan: &mut CopyPlan) -> CliResult<()> {
        let mut into = Session::open(env, MemberDir::new(&env.root, library, COMBINE_IMPORTER)?)?;
        let homed = !into.engine.account().homes().is_empty();
        if homed {
            // The first upload of the library itself, if an earlier run stopped before it.
            let mut owner = Session::open(env, MemberDir::new(&env.root, library, OWNER)?)?;
            paced(env, |env| owner.sync_import(env))?;
            drop(owner);
            paced(env, |env| into.sync_import(env))?;
        }
        let batches = into.engine.account().upgrade_batches(plan)?;
        into.publish_imports(batches, |ns, digest| {
            if let Some(bytes) = self.file(ns, digest)? {
                return Ok(bytes);
            }
            if !homed {
                return Err(CliError::refused("unavailable", "a file's bytes are not on this computer"));
            }
            let mut last = CliError::refused("unavailable", "no key here can read a file of the library");
            for key in &mut self.keys {
                match paced_file(env, key, ns, digest) {
                    Ok(bytes) => return Ok(bytes),
                    Err(error) => last = error,
                }
            }
            Err(last)
        })?;
        if homed {
            paced(env, |env| into.sync_import(env))?;
        }
        Ok(())
    }

    /// A file's bytes as this computer holds them.
    fn file(&self, ns: &str, digest: &str) -> CliResult<Option<Vec<u8>>> {
        file_here(&self.keys, ns, digest)
    }

    /// Give the new library the old one's private display name, stored under the new ID.
    fn name(&self, env: &mut Env, device: &mut Session, name: &str) -> CliResult<()> {
        if !device.engine.account().can_import_display_names() {
            let mut owner = Session::open(env, MemberDir::new(&env.root, &device.dir.account, OWNER)?)?;
            link_importer(env, &mut owner, device.id())?;
            paced(env, |env| owner.sync_import(env))?;
            paced(env, |env| device.sync_import(env))?;
        }
        let id = device.dir.account.clone();
        write_name(device, &id, name)?;
        paced(env, |env| device.sync_import(env))
    }
}

fn paced_file(env: &mut Env, key: &mut Session, ns: &str, digest: &str) -> CliResult<Vec<u8>> {
    let mut bytes = Vec::new();
    paced(env, |env| {
        bytes = key.import_blob(env, ns, digest)?;
        Ok(())
    })?;
    Ok(bytes)
}

/// The new library of an earlier run, so running again goes on with it. It is written as soon as
/// that library is whole here; one left half made before that holds no records and is not used.
struct Mark {
    library: String,
    /// What the old library held when the two were compared and found the same.
    compared: Option<String>,
}

impl Mark {
    fn find(env: &Env, from: &str) -> CliResult<Option<Self>> {
        for dir in list_members(&env.root)?.into_iter().filter(|d| d.name == OWNER) {
            let Some(bytes) = dir.open(false)?.read(MARK, 4096)? else { continue };
            let value: Value = serde_json::from_slice(&bytes)
                .map_err(|_| CliError::local("the upgrade's own note is unreadable"))?;
            if value["from"] == from {
                return Ok(Some(Self {
                    library: dir.account.clone(),
                    compared: value["compared"].as_str().map(str::to_owned),
                }));
            }
        }
        Ok(None)
    }

    fn store(self, env: &Env, from: &str) -> CliResult<Self> {
        MemberDir::new(&env.root, &self.library, OWNER)?
            .open(false)?
            .write_atomic(MARK, &Self::bytes(from, self.compared.as_deref()))?;
        Ok(self)
    }

    fn bytes(from: &str, compared: Option<&str>) -> Vec<u8> {
        json!({"from": from, "compared": compared}).to_string().into_bytes()
    }
}

/// The temporary folder a rehearsal builds its library in, deleted when it ends. It holds keys.
struct Folder {
    path: std::path::PathBuf,
    /// Locked for as long as the rehearsal runs, so another can tell what a stopped one left.
    _running: std::fs::File,
}
impl Folder {
    const PREFIX: &'static str = "colophon-upgrade-";
    /// In each of these folders and in no other.
    const RUNNING: &'static str = "rehearsal";

    fn new(env: &mut Env) -> CliResult<Self> {
        let temp = std::env::temp_dir().canonicalize().map_err(|e| CliError::local(e.to_string()))?;
        for entry in std::fs::read_dir(&temp).into_iter().flatten().flatten() {
            if Self::is_left_over(env, &entry) {
                if let Err(error) = std::fs::remove_dir_all(entry.path()) {
                    env.say(&format!("A stopped rehearsal's copy could not be deleted, remove it yourself: {}: {error}",
                        entry.path().display()));
                }
            }
        }
        let path = temp.join(format!("{}{}", Self::PREFIX, hex(&fresh()?[..16])));
        // Locked under another name first: from the moment the file has its own, it says who runs.
        let running = Dir::root(&path)?.lock("starting")?;
        running.lock()?;
        std::fs::rename(path.join("starting"), path.join(Self::RUNNING))?;
        Ok(Self { path, _running: running })
    }

    /// Whether a rehearsal made this folder and is no longer running.
    fn is_left_over(env: &mut Env, entry: &std::fs::DirEntry) -> bool {
        entry.file_name().to_str().and_then(|name| name.strip_prefix(Self::PREFIX)).is_some_and(|id| is_lower_hex(id, 32))
            && entry.file_type().is_ok_and(|kind| kind.is_dir())
            && entry.path().join(Self::RUNNING).exists()
            && match Dir::root(&entry.path()).and_then(|dir| dir.lock(Self::RUNNING)) {
                Ok(file) => file.try_lock().is_ok(),
                Err(error) => {
                    env.say(&format!("A folder that may be a stopped rehearsal's copy can't be read, look at it yourself: {}: {}",
                        entry.path().display(), error.detail()));
                    false
                }
            }
    }

    /// Delete it, or say that it is still there.
    fn remove(&self) -> CliResult<()> {
        match std::fs::remove_dir_all(&self.path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(CliError::local(format!(
                "the rehearsal's copy could not be deleted, remove it yourself: {}: {error}", self.path.display()
            ))),
            _ => Ok(()),
        }
    }
}
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct NoHome;
impl Transport for NoHome {
    fn send(&mut self, _: &HttpRequest) -> Result<Response, String> {
        Err("a rehearsal sends nothing".into())
    }
}

fn reply(value: Value, exit: i32) -> Reply {
    let text = text(&value);
    Reply { value, text: Some(text), exit }
}

/// The words for a terminal.
fn text(v: &Value) -> String {
    let count = |v: &Value| v.as_u64().unwrap_or_default();
    let records: u64 = v["counts"].as_object().into_iter().flatten()
        .flat_map(|(_, kinds)| kinds.as_object().into_iter().flatten())
        .map(|(_, n)| count(n))
        .sum();
    let mut out = format!(
        "{records} records and {} files in {} parts.",
        count(&v["files"]["count"]),
        v["counts"].as_object().map_or(0, serde_json::Map::len),
    );
    for group in v["operationBlockers"].as_array().into_iter().flatten() {
        out.push_str(&format!("\nCannot move: {group}"));
    }
    for ns in v["unread"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        out.push_str(&format!("\nNo key here reads all of {ns}, so it is not included."));
    }
    let left_out = v["keysLeftOut"].as_array().map_or(0, Vec::len);
    if left_out != 0 {
        out.push_str(&format!("\n{left_out} keys kept here could not be read, so their own changes may be missing."));
    }
    for (name, why) in v["keysEnded"].as_object().into_iter().flatten() {
        out.push_str(&format!(
            "\nThe key {name} kept here can't act in the old library ({}): what it never sent is counted below.",
            why.as_str().unwrap_or_default(),
        ));
    }
    for (why, n) in v["held"].as_object().into_iter().flatten() {
        out.push_str(&format!("\n{n} stored records are not in effect in the old library and stay behind ({why})."));
    }
    let waiting = count(&v["unansweredSuggestions"]);
    if waiting != 0 {
        out.push_str(&format!("\n{waiting} suggestions need an answer first (`colophon proposals`)."));
    }
    if count(&v["filesNotHere"]) != 0 {
        out.push_str(&format!(
            "\n{} files are not on this computer, so the rehearsal left them out.", v["filesNotHere"]));
    }
    let again = &v["toDoAgain"];
    let labels = |rows: &Value| rows.as_array().into_iter().flatten()
        .filter_map(|r| r["label"].as_str()).collect::<Vec<_>>().join(", ");
    for (what, rows) in [("These ask to join the new library again", &again["members"]),
                         ("These keys are added again", &again["keys"])] {
        if rows.as_array().is_some_and(|r| !r.is_empty()) {
            out.push_str(&format!("\n{what}: {}.", labels(rows)));
        }
    }
    let owned = again["ownedAccounts"].as_array().map_or(0, Vec::len);
    if owned != 0 {
        out.push_str(&format!("\n{owned} accounts of apps or machines are made again."));
    }
    if count(&again["otherHomes"]) != 0 {
        out.push_str(&format!("\n{} other homes are added again.", again["otherHomes"]));
    }
    let must = &again["thresholds"];
    if ["control", "recover", "add"].iter().any(|what| count(&must[what]) > 1) {
        out.push_str(&format!(
            "\nHow many keys must agree is set again: {} to change the library, {} to recover it, {} to add a key.",
            must["control"], must["recover"], must["add"],
        ));
    }
    if again["law"] == true {
        out.push_str("\nThe library's own rules for changes (`colophon law`) are set again.");
    }
    for row in again["kinds"].as_array().into_iter().flatten() {
        let fields: Vec<_> = row["fields"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        out.push_str(&format!(
            "\n{}: the kind {} names the keys that may write {}. Keys have other IDs in the new library, so add \
             those (`colophon kinds update`).",
            row["namespace"].as_str().unwrap_or_default(), row["kind"].as_str().unwrap_or_default(), fields.join(", "),
        ));
    }
    let jobs = again["podcastJobs"].as_array().map_or(0, Vec::len);
    if jobs != 0 {
        out.push_str(&format!(
            "\n{jobs} podcast requests wait for a worker that has another ID in the new library: ask again there."));
    }
    if again["deviceDecisions"] == true {
        out.push_str("\nEach device asks again for what it decided for itself (library.devices).");
    }
    if let Some(spaces) = v["check"]["namespaces"].as_object() {
        for (ns, c) in spaces.iter().filter(|(_, c)| count(&c["missing"]) + count(&c["differences"]) != 0) {
            out.push_str(&format!("\n{ns}: {} missing, {} different.", c["missing"], c["differences"]));
        }
        out.push_str(match (v["ok"] == true, v["rehearsal"] == true) {
            (true, true) => "\nThe rehearsal's library holds the same. Nothing was sent, and it is deleted.",
            (false, true) => "\nThe rehearsal's library does NOT hold everything. Nothing was sent, and it is deleted.",
            (true, false) => "\nThe new library holds the same. The old one is still open.",
            (false, false) => "\nThe new library is NOT the same yet. The old one is unchanged: keep using it.",
        });
    } else if v["movedEarlier"] == true {
        out.push_str("\nAll of it was moved and compared earlier. Nothing was done or checked now.");
    } else if let Some(review) = v["review"].as_str() {
        if v["changedSince"] == true {
            out.push_str(&format!("\nThis can't go on: {CHANGED}."));
            return out;
        }
        if let Some(first) = v["updateFirst"].as_str() {
            out.push_str(&format!("\n{first}."));
        }
        out.push_str(&format!("\nNothing changed yet. To go on: --yes --review {review}"));
    }
    if let Some(why) = v["nameNotGiven"].as_str() {
        out.push_str(&format!("\nThe new library has no private name yet: {why}"));
    }
    let with = &v["with"];
    if with.is_object() {
        let sum = |v: &Value| v.as_object().into_iter().flatten()
            .flat_map(|(_, kinds)| kinds.as_object().into_iter().flatten())
            .map(|(_, n)| count(n))
            .sum::<u64>();
        out.push_str(&format!(
            "\nSecond library: {} records brought in, {} could not be, {} things in both, {} files not on this computer.",
            sum(&with["operations"]), sum(&with["cantBringHere"]) + sum(&with["noEffectHere"]), count(&with["itemsPresentInBoth"]),
            count(&with["filesNotHere"]),
        ));
        out.push_str(&merge_text(with));
        out.push_str(&behind_text(with));
        out.push_str(if with["ok"] == true { "\nBoth are whole." } else { "\nThe two are NOT both whole in one library." });
    }
    if let Some(folder) = v["startAgain"].as_str() {
        out.push_str(&format!("\nIf it stays so, delete {folder} and preview again to start with another new library."));
    }
    if let Some(id) = v["into"].as_str() {
        out.push_str(&format!("\nNew library: {id}"));
    }
    out
}
