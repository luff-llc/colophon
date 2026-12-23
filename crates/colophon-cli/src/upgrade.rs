//! `upgrade`: move a whole library into a newly made one, and prove that it arrived.
//!
//! The move is a combine into an empty library that this command makes, followed by a
//! comparison of the two. The old library is only read. Closing it stays a separate step
//! (`combine --close`), for its owner to take after using the new one.
use crate::combine::{open_sources, reviewed, snapshot};
use crate::commands::Reply;
use crate::dir::{hex, list_members, owner_run_lock, MemberDir};
use crate::error::{CliError, CliResult};
use crate::host::{fresh, Env, Session};
use crate::owner::{
    found_for_import, link_importer, paced, split_home, write_name, InitialImport, COMBINE_IMPORTER, DEVICE,
    OWNER,
};
use crate::transport::{HttpRequest, Transport};
use colophon_core::blobs::BlobRead;
use colophon_core::v05::account::{Account, CopyPlan, UpgradeCheck};
use colophon_core::v05::encoding::is_lower_hex;
use colophon_core::v05::engine::exchange::Response;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// In the new library's owner directory: the library it was made from, and how far the move got.
const MARK: &str = "upgrade";

struct Options {
    from: String,
    rehearse: bool,
    review: Option<String>,
}

fn options(rest: &[String]) -> CliResult<Options> {
    let usage = || {
        CliError::Usage("upgrade --from <library-id> [--rehearse | --yes --review <review>]".into())
    };
    let (mut from, mut rehearse, mut yes, mut review) = (None, false, false, None);
    let mut args = rest.iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--from" if from.is_none() => from = args.next().cloned(),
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
    Ok(Options { from, rehearse, review })
}

pub(crate) fn cli(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    if wanted.is_some() {
        return Err(CliError::Usage("upgrade uses every key kept here for the library: leave out --as".into()));
    }
    let opts = options(rest)?;
    // A preview syncs first, so what it shows and binds is the library as its home has it.
    let mut old = Old::open(env, &opts.from, opts.rehearse)?;
    if opts.rehearse {
        return rehearse(env, &mut old);
    }
    let earlier = Mark::find(env, &opts.from)?;
    let mut plan = old.plan()?;
    let mut result = old.describe(&plan)?;
    result["into"] = json!(earlier.as_ref().map(|m| &m.library));
    let subject = json!(old.keys.iter().map(snapshot).collect::<Vec<_>>());
    if !reviewed("upgrade", subject, &mut result, opts.review.as_deref())? {
        return Ok(reply(result, 0));
    }
    let waiting = old.account().unanswered_proposals();
    if waiting != 0 {
        return Err(CliError::refused("conflict", &format!(
            "{waiting} suggestions are unanswered, and only an answer can be moved: accept or decline \
             them (`colophon proposals`), then preview again"
        )));
    }
    plan.imports.require_clear()?;
    let mark = match earlier {
        Some(mark) => mark,
        None => {
            let library = old.found(env, false)?;
            Mark { library, compared: false }.store(env, &opts.from)?
        }
    };
    let _run = owner_run_lock(&MemberDir::new(&env.root, &mark.library, OWNER)?)?;
    old.fill(env, &mark.library, &mut plan)?;

    // Compared through the new library's own device, which has only what the home gave it.
    let mut device = Session::open(env, MemberDir::new(&env.root, &mark.library, DEVICE)?)?;
    paced(env, |env| device.sync_import(env))?;
    let check = old.compare(device.engine.account(), &BTreeSet::new())?;
    // Once compared, the new library is in use and its own changes are not differences.
    let moved = if mark.compared { check.namespaces.values().all(|c| c.missing == 0) } else { check.same };
    result["into"] = json!(mark.library);
    result["check"] = json!(check);
    result["ok"] = json!(moved);
    if moved && !mark.compared {
        if let (_, Some(name)) = old.account().names_to_carry() {
            old.name(env, &mut device, &name)?;
        }
        Mark { library: mark.library.clone(), compared: true }.store(env, &opts.from)?;
    }
    Ok(reply(result, i32::from(!moved)))
}

/// Build the new library in a temporary folder, with a transport that refuses every request.
fn rehearse(env: &mut Env, old: &mut Old) -> CliResult<Reply> {
    let folder = Folder::new()?;
    let now = env.now();
    let mut away = Env {
        root: folder.0.clone(),
        transport: Box::new(NoHome),
        clock: Box::new(move || now),
        sleep: Box::new(|_| {}),
        diag: Box::new(|_| {}),
        confirm: None,
        answer: None,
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
    let new = Session::open(&away, MemberDir::new(&away.root, &library, COMBINE_IMPORTER)?)?;
    let again = new.engine.account().upgrade_batches(&plan)?.len();
    let check = old.compare(new.engine.account(), &absent)?;
    let same = check.same && again == 0;
    result["check"] = json!(check);
    result["ok"] = json!(same);
    Ok(reply(result, i32::from(!same)))
}

/// The old library, through every key of it kept here.
struct Old {
    keys: Vec<Session>,
}

impl Old {
    fn open(env: &mut Env, id: &str, read_only: bool) -> CliResult<Self> {
        let mut dirs = list_members(&env.root)?;
        dirs.retain(|dir| dir.account == id);
        if dirs.is_empty() {
            return Err(CliError::Usage("no key of that library is kept here: `colophon status` lists them".into()));
        }
        let mut keys = open_sources(env, dirs, read_only);
        // The most recent copy answers for the library; the others lend their reading access.
        keys.sort_by_key(|s| std::cmp::Reverse((s.engine.account().head().0, s.member.controller)));
        if !keys.iter().any(|s| s.member.controller) {
            return Err(CliError::refused("notAllowed", "only the computer that holds the library's key can upgrade it"));
        }
        Ok(Self { keys })
    }

    fn account(&self) -> &Account {
        self.keys[0].engine.account()
    }

    fn readers(&self) -> Vec<&Account> {
        self.keys.iter().map(|s| s.engine.account()).collect()
    }

    fn plan(&self) -> CliResult<CopyPlan> {
        Ok(self.account().upgrade_plan(&self.readers())?)
    }

    fn compare(&self, into: &Account, absent: &BTreeSet<(String, String)>) -> CliResult<UpgradeCheck> {
        Ok(self.account().upgrade_check(&self.readers(), into, absent)?)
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
        result["unansweredSuggestions"] = json!(account.unanswered_proposals());
        let here: BTreeSet<&str> = self.keys.iter().map(Session::id).collect();
        let policy = account.policy();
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
        let made = found_for_import(
            env,
            &origin,
            account.names_to_carry().0.as_deref().unwrap_or("Library"),
            &spaces,
            InitialImport {
                declarations: rows,
                copy: false,
                expires: None,
                policy: Some(account.policy_to_carry()),
                homeless,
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
        for key in &self.keys {
            if let BlobRead::Available(bytes) = key.engine.read_blob(ns, digest)? {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    /// Give the new library the old one's private display name, stored under the new ID.
    fn name(&self, env: &mut Env, device: &mut Session, name: &str) -> CliResult<()> {
        if !device.engine.account().can_import_display_names() {
            let mut owner = Session::open(env, MemberDir::new(&env.root, &device.dir.account, OWNER)?)?;
            link_importer(&mut owner, device.id())?;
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

/// The new library of an earlier run, so running again goes on with it. It is written only once
/// that library exists whole; one left half made holds no records and is not used.
struct Mark {
    library: String,
    compared: bool,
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
                    compared: value["compared"] == true,
                }));
            }
        }
        Ok(None)
    }

    fn store(self, env: &Env, from: &str) -> CliResult<Self> {
        MemberDir::new(&env.root, &self.library, OWNER)?
            .open(false)?
            .write_atomic(MARK, json!({"from": from, "compared": self.compared}).to_string().as_bytes())?;
        Ok(self)
    }
}

/// A rehearsal's folder, removed with everything in it, its throwaway keys included.
struct Folder(std::path::PathBuf);
impl Folder {
    fn new() -> CliResult<Self> {
        let path = std::env::temp_dir()
            .canonicalize()
            .map_err(|e| CliError::local(e.to_string()))?
            .join(format!("colophon-upgrade-{}", hex(&fresh()?[..16])));
        Ok(Self(path))
    }
}
impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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
    if let Some(spaces) = v["check"]["namespaces"].as_object() {
        for (ns, c) in spaces.iter().filter(|(_, c)| count(&c["missing"]) + count(&c["differences"]) != 0) {
            out.push_str(&format!("\n{ns}: {} missing, {} different.", c["missing"], c["differences"]));
        }
        out.push_str(match (v["ok"] == true, v["rehearsal"] == true) {
            (true, true) => "\nThe rehearsal's library holds the same. Nothing was sent, and it is deleted.",
            (false, true) => "\nThe rehearsal's library is NOT the same. Nothing was sent, and it is deleted.",
            (true, false) => "\nThe new library holds the same. The old one is still open.",
            (false, false) => "\nThe new library is NOT the same yet. The old one is unchanged: keep using it.",
        });
    } else if let Some(review) = v["review"].as_str() {
        out.push_str(&format!("\nNothing changed yet. To go on: --yes --review {review}"));
    }
    if let Some(id) = v["into"].as_str() {
        out.push_str(&format!("\nNew library: {id}"));
    }
    out
}
