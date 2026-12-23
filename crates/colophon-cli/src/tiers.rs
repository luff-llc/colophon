//! `colophon tier`: from where each part of the library can be opened (`colophon_core::tier`).
//! The declaration is a record a controller-linked member signs. It says how far a page of that
//! part may be served and gives no one access.
use crate::commands::{ok, Reply};
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, Env, Session};
use crate::owner::{agree, dirs, link_importer, namespace_add};
use crate::words::part;
use colophon_core::tier::{self, Tier};
use colophon_core::v05::records::Level;
use colophon_core::v05::terms::valid_namespace;
use colophon_core::model::Outcome;
use serde_json::{json, Value};

const USE: &str = "tier [<part> [local|tailnet|tunnel|public]] [--yes] [--dry-run]";

/// Run `tier` with its own options.
pub(crate) fn cli(
    env: &mut Env,
    wanted: Option<&str>,
    words: &[String],
    yes: bool,
    dry_run: bool,
) -> CliResult<Reply> {
    match words {
        [] => list(env, wanted),
        [ns] => show(env, wanted, ns),
        [ns, to] => {
            let to = Tier::parse(to).ok_or_else(|| usage(USE))?;
            set(env, wanted, ns, to, yes, dry_run)
        }
        _ => Err(usage(USE)),
    }
}

fn keeps(s: &Session, ns: &str) -> bool {
    s.engine
        .account()
        .declared_namespaces()
        .as_array()
        .is_some_and(|all| all.iter().any(|d| d["namespace"] == ns))
}

/// The tier of `ns` as this key reads it. A library that never declared one has every part on
/// this computer only; a key that may not read the declarations is told so, never `local`.
fn read(s: &Session, ns: &str) -> CliResult<Tier> {
    if !keeps(s, tier::NAMESPACE) {
        return Ok(Tier::Local);
    }
    match s
        .engine
        .query(tier::NAMESPACE, "get", json!({"kind": tier::KIND, "id": ns}))?
    {
        Outcome::Success { value, .. } => Ok(tier::declared(&value)),
        Outcome::Failure { reason, detail, .. } => Err(CliError::refused(&reason, &detail)),
    }
}

fn json_of(ns: &str, tier: Tier) -> Value {
    json!({"namespace": ns, "tier": tier.code(), "name": tier.name(), "about": tier.about()})
}

fn open(env: &mut Env, wanted: Option<&str>) -> CliResult<Session> {
    let mut s = crate::join::open(env, crate::dir::select_member(&env.root, wanted)?)?;
    s.sync(env)?;
    Ok(s)
}

fn list(env: &mut Env, wanted: Option<&str>) -> CliResult<Reply> {
    let s = open(env, wanted)?;
    let declared = s.engine.account().declared_namespaces();
    let mut rows = Vec::new();
    let mut lines = Vec::new();
    for ns in declared
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| d["namespace"].as_str())
    {
        let tier = read(&s, ns)?;
        lines.push(format!("{ns}  {}: {}", tier.name(), tier.about()));
        rows.push(json_of(ns, tier));
    }
    Ok(ok(json!({"ok": true, "tiers": rows}), lines.join("\n")))
}

fn show(env: &mut Env, wanted: Option<&str>, ns: &str) -> CliResult<Reply> {
    let s = open(env, wanted)?;
    if !keeps(&s, ns) {
        return Err(unknown(ns));
    }
    let tier = read(&s, ns)?;
    let mut value = json_of(ns, tier);
    value["ok"] = json!(true);
    Ok(ok(value, format!("{ns}  {}: {}", tier.name(), tier.about())))
}

fn unknown(ns: &str) -> CliError {
    usage(format!("this library keeps no `{ns}` (see `colophon namespaces`)"))
}

fn set(
    env: &mut Env,
    wanted: Option<&str>,
    ns: &str,
    to: Tier,
    yes: bool,
    dry_run: bool,
) -> CliResult<Reply> {
    if !valid_namespace(ns) {
        return Err(usage(format!("`{ns}` is not a namespace")));
    }
    let (owner_dir, device_dir) = dirs(env, wanted)?;
    let mut owner = Session::open(env, owner_dir.clone())?;
    owner.sync(env)?;
    if !keeps(&owner, ns) {
        return Err(unknown(ns));
    }
    let from = read(&owner, ns)?;
    let was = json!({"from": from.code()});
    let reply = |published: bool, text: String| {
        let mut value = json_of(ns, to);
        value["ok"] = json!(true);
        value["from"] = was["from"].clone();
        value["published"] = json!(published);
        ok(value, text)
    };
    if from == to {
        return Ok(reply(true, format!("{ns} is already {}. {}.", to.name(), to.about())));
    }
    env.say(&format!(
        "{}: {} -> {}\n{}.\nAccess does not change: who may read or change it stays as it is.",
        part(ns), from.name(), to.name(), to.about(),
    ));
    if dry_run {
        let mut r = reply(false, "Nothing changed (dry run).".into());
        r.value["dryRun"] = json!(true);
        return Ok(r);
    }
    // Only reaching further is asked about; bringing a part nearer is always safe.
    if to > from {
        agree(env, yes, "Let it be opened from further away?", "nothing changed")?;
    }

    // The record is the device's, so the device needs the namespace and the library's word that
    // it belongs to the person who holds the library's key. Each step is skipped once done.
    let declared = keeps(&owner, tier::NAMESPACE);
    drop(owner);
    let device = crate::state::MemberFile::load(&device_dir)?;
    if !declared || !device.namespaces.iter().any(|n| n == tier::NAMESPACE) {
        let added = namespace_add(env, wanted, &["add".into(), tier::NAMESPACE.into()])?;
        if added.value["held"] == true {
            return Ok(added);
        }
    }
    let mut owner = Session::open(env, owner_dir)?;
    owner.sync(env)?;
    if owner.engine.account().member_link_proof(&device.member).is_none() {
        link_importer(&mut owner, &device.member)?;
        owner.sync(env)?;
    }
    drop(owner);

    let mut s = Session::open(env, device_dir)?;
    s.sync(env)?;
    match s
        .engine
        .begin_write(tier::NAMESPACE, tier::KIND, tier::payload(ns, to), Level::Write, fresh()?)?
    {
        Ok(action) => s.act(action)?,
        Err(denial) => return Err(CliError::refused(&denial.reason, &denial.detail)),
    };
    let published = match s.sync_active(env) {
        Ok(_) => true,
        Err(e) => {
            env.say(&format!("changed on this device; publication failed: {}", e.detail()));
            false
        }
    };
    let now = read(&s, ns)?;
    if now != to {
        return Err(CliError::refused("conflict", "another change to this tier won: look again and retry"));
    }
    Ok(reply(
        published,
        format!(
            "{ns} is now {}{}. {}.",
            to.name(),
            if published { "" } else { " on this device" },
            to.about()
        ),
    ))
}
