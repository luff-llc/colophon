//! `colophon tier`: from where each part of the library can be opened (`colophon_core::tier`).
//! The declaration is a record a controller-linked member signs. It says how far a page of that
//! part may be served and gives no one access.
use crate::commands::{ok, Reply};
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, Env, Session};
use crate::owner::{agree, dirs, effective_scope, held, link_importer, namespace_add};
use crate::words::part;
use colophon_core::tier::{self, Tier};
use colophon_core::v05::member_link::MemberLink;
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
    if dry_run && words.len() < 2 {
        return Err(usage("--dry-run shows a change: name the part and its new tier"));
    }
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

fn changed(now: Tier) -> CliError {
    CliError::refused(
        "conflict",
        &format!("someone else set this tier to {} meanwhile: look again and retry", now.code()),
    )
}

fn write(s: &mut Session, ns: &str, to: Tier) -> CliResult<()> {
    match s
        .engine
        .begin_write(tier::NAMESPACE, tier::KIND, tier::payload(ns, to), Level::Write, fresh()?)?
    {
        Ok(action) => s.act(action).map(|_| ()),
        Err(denial) => Err(CliError::refused(&denial.reason, &denial.detail)),
    }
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
    let declared = keeps(&owner, tier::NAMESPACE);
    let from = read(&owner, ns)?;
    let device = crate::state::MemberFile::load(&device_dir)?;
    let account = owner.engine.account();
    let linked = account.is_controller_member(&device.member);
    // A link to another person's library says whose the device is: keep it.
    let elsewhere = account.member_link_proof(&device.member).is_some_and(|proof| {
        MemberLink::parse(proof).map_or(true, |link| link.person != *account.id())
    });
    let standing = owner.engine.members().into_iter().find(|m| m.member.id == device.member);
    drop(owner);
    let has_part = declared && device.namespaces.iter().any(|n| n == tier::NAMESPACE);
    let given = standing
        .as_ref()
        .and_then(|m| m.member.grant.as_ref())
        .is_some_and(|g| g.namespaces.iter().any(|n| n == tier::NAMESPACE));
    let writes = standing
        .is_some_and(|m| effective_scope(&m).get(tier::NAMESPACE).is_some_and(|level| *level == 2));
    // Checked before anything is signed: a device that had the tiers and may not change them was
    // limited on purpose.
    if declared && (has_part || given) && !writes {
        return Err(CliError::refused(
            "notGranted",
            &format!(
                "this computer's device may not change `{0}`. Let it with `colophon access {1} --write {0}`",
                tier::NAMESPACE, device.member,
            ),
        ));
    }
    // The device signs the tiers, so it may hold one the home does not have, from a publication
    // that failed. Read without a sync, which would publish it. A device that does not know it
    // may write tiers never signed one.
    let mut kept = from;
    if has_part {
        let s = Session::open(env, device_dir.clone())?;
        let account = s.engine.account();
        if account.can_import_display_names() && account.write_denial(tier::NAMESPACE).is_none() {
            kept = read(&s, ns)?;
        }
    }
    if !linked && elsewhere {
        return Err(CliError::refused(
            "outOfScope",
            "this computer's device is linked to a person's own library, so it can't set tiers here",
        ));
    }
    let was = json!({"from": from.code()});
    let reply = |published: bool, text: String| {
        let mut value = json_of(ns, to);
        value["ok"] = json!(true);
        value["from"] = was["from"].clone();
        value["published"] = json!(published);
        value["linksDevice"] = json!(!linked);
        ok(value, text)
    };
    if from == to && kept == to {
        let mut r = reply(true, format!("{ns} is already {}. {}.", to.name(), to.about()));
        r.value["linksDevice"] = json!(false);
        return Ok(r);
    }
    env.say(&format!(
        "{}: {} -> {}\n{}.\nThe tier gives no one access: who may read or change it stays as it is.",
        part(ns), from.name(), to.name(), to.about(),
    ));
    if kept != from {
        env.say(&format!(
            "This device still has {}, which the home does not. This replaces it.",
            kept.name(),
        ));
    }
    if !linked {
        env.say(
            "This computer's device is not marked as yours yet, and only an owner's device may set \
             a tier. This marks it, once. An owner's device that may write display names can then \
             also rename the library's keys.",
        );
    }
    if dry_run {
        let mut r = reply(false, "Nothing changed (dry run).".into());
        r.value["dryRun"] = json!(true);
        return Ok(r);
    }
    // Bringing a part nearer is always safe. Reaching further, and marking the device, is asked.
    match (to > from.min(kept), linked) {
        (true, _) => agree(env, yes, "Let it be opened from further away?", "nothing changed")?,
        (false, false) => agree(env, yes, "Mark this device as yours and set it?", "nothing changed")?,
        (false, true) => {}
    }

    // The record is the device's, so the device needs the namespace and the library's word that
    // it belongs to the person who holds the library's key. Each step is skipped once done.
    if !has_part {
        let added = namespace_add(env, wanted, &["add".into(), tier::NAMESPACE.into()])?;
        if added.value["held"] == true {
            return Ok(added);
        }
    }
    if !linked {
        let mut owner = Session::open(env, owner_dir)?;
        owner.sync(env)?;
        if let Some(id) = link_importer(&mut owner, &device.member)? {
            let mut value = json_of(ns, from);
            value["ok"] = json!(true);
            let mut waits = held(&owner, value, "marking this computer's device as yours", &id);
            waits.text = waits.text.map(|text| {
                format!("{text}\nThe tier is still {}. Set it again once that is done.", from.name())
            });
            owner.sync(env)?;
            return Ok(waits);
        }
        owner.sync(env)?;
    }

    let mut s = Session::open(env, device_dir)?;
    if kept != from {
        // Signed over what the device kept before anything is sent, so the two go out together
        // and this one stands. When that fails, the sync below says so.
        write(&mut s, ns, to)?;
        let _ = s.sync_active(env);
    } else {
        s.sync(env)?;
    }
    match read(&s, ns)? {
        now if now == to => {}
        // Still what the person was shown and agreed to change.
        now if now == from => write(&mut s, ns, to)?,
        now => return Err(changed(now)),
    }
    let published = match s.sync_active(env) {
        Ok(_) => true,
        Err(e) => {
            env.say(&format!("changed on this device, but not published: {}. It goes out with this device's next sync; to undo it, set the tier back.", e.detail()));
            false
        }
    };
    let now = read(&s, ns)?;
    if now != to {
        return Err(changed(now));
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
