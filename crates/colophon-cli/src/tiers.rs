//! `colophon tier`: from where each part of the library can be opened (`colophon_core::tier`).
//! The declaration is a record a controller-linked member signs. It says how far a page of that
//! part may be served and gives no one access.
use crate::commands::{ok, publish_write, Reply};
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

const USE: &str = "tier [<part> [local|tailnet|tunnel|public]] [--yes]";

/// Run `tier` with its own options.
pub(crate) fn cli(
    env: &mut Env,
    wanted: Option<&str>,
    words: &[String],
    yes: bool,
) -> CliResult<Reply> {
    match words {
        [] => list(env, wanted),
        [ns] => show(env, wanted, ns),
        [ns, to] => {
            let to = Tier::parse(to).ok_or_else(|| usage(USE))?;
            set(env, wanted, ns, to, yes)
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
    // A library this program can no longer follow has no current tiers to show.
    s.sync_active(env)?;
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

/// Everything the library's home has, and everything this key holds. A change is signed over this
/// only, so no tier set before it can stand after it.
fn catch_up(s: &mut Session, env: &mut Env) -> CliResult<()> {
    match s.sync_active(env)?.faults.first() {
        None => Ok(()),
        Some(fault) => Err(CliError::refused("unavailable", fault)),
    }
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

/// Whether the device is marked as belonging to the holder of the library's key. A link to
/// another person's library says whose the device is, and is kept.
fn marked(owner: &Session, device: &str) -> CliResult<bool> {
    let account = owner.engine.account();
    let elsewhere = account
        .member_link_proof(device)
        .is_some_and(|proof| MemberLink::parse(proof).map_or(true, |link| link.person != *account.id()));
    match account.is_controller_member(device) {
        true => Ok(true),
        false if elsewhere => Err(CliError::refused(
            "outOfScope",
            "this computer's device is linked to a person's own library, so it can't set tiers here",
        )),
        false => Ok(false),
    }
}

fn set(
    env: &mut Env,
    wanted: Option<&str>,
    ns: &str,
    to: Tier,
    yes: bool,
) -> CliResult<Reply> {
    if !valid_namespace(ns) {
        return Err(usage(format!("`{ns}` is not a namespace")));
    }
    // The library that `colophon tier` shows with the same words.
    let chosen = crate::dir::select_member(&env.root, wanted)?;
    let wanted = format!("{}/{}", chosen.account, chosen.name);
    let wanted = Some(wanted.as_str());
    let (owner_dir, device_dir) = dirs(env, wanted)?;
    let mut owner = Session::open(env, owner_dir.clone())?;
    catch_up(&mut owner, env)?;
    if !keeps(&owner, ns) {
        return Err(unknown(ns));
    }
    let declared = keeps(&owner, tier::NAMESPACE);
    let mut from = read(&owner, ns)?;
    let old = !owner.engine.account().founded_in_1_0();
    let device = crate::state::MemberFile::load(&device_dir)?;
    let mut links = !marked(&owner, &device.member)?;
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
    // The device may hold a tier the home does not have yet, from a change that could not be
    // published. That one goes out first, so this one is signed after it. A device that can't
    // sync is found out here, before the library is changed for it.
    let mut s = Session::open(env, device_dir.clone())?;
    catch_up(&mut s, env)?;
    s.require_open()?;
    if has_part {
        from = read(&s, ns)?;
    }
    drop(s);
    let answer = |links: bool| {
        let mut value = json_of(ns, to);
        value["ok"] = json!(true);
        value["from"] = json!(from.code());
        value["linksDevice"] = json!(links && from != to);
        value
    };
    if from == to {
        let mut value = answer(links);
        value["published"] = json!(true);
        return Ok(ok(value, format!("{ns} is already {}. {}.", to.name(), to.about())));
    }
    env.say(&format!(
        "{}: {} -> {}\n{}.\nThe tier gives no one access: who may read or change it stays as it is.",
        part(ns), from.name(), to.name(), to.about(),
    ));
    if links {
        env.say(
            "This computer's device is not marked as yours yet, and only an owner's device may set \
             a tier. This marks it, once. An owner's device that may write display names can then \
             also rename the library's keys.",
        );
        if old {
            env.say(
                "This library was made before 1.0. An app that is not up to date may stop syncing it \
                 after this, until the app is updated.",
            );
        }
    }
    // Bringing a part nearer is always safe. Reaching further, and marking the device, is asked.
    match (to > from, links) {
        (true, _) => agree(env, yes, "Let it be opened from further away?", "nothing changed")?,
        (false, true) => agree(env, yes, "Mark this device as yours and set it?", "nothing changed")?,
        (false, false) => {}
    }

    // The record is the device's, so the device needs the namespace and the library's word that
    // it belongs to the person who holds the library's key. Each step is skipped once done.
    if !has_part {
        let added = namespace_add(env, wanted, &["add".into(), tier::NAMESPACE.into()])?;
        if added.value["held"] == true {
            return Ok(added);
        }
    }
    if links {
        let mut owner = Session::open(env, owner_dir)?;
        catch_up(&mut owner, env)?;
        links = !marked(&owner, &device.member)?;
        let waiting = if links { link_importer(&mut owner, &device.member)? } else { None };
        if let Some(id) = waiting {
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
    catch_up(&mut s, env)?;
    match read(&s, ns)? {
        now if now == to => {}
        // Still what the person was shown and agreed to change.
        now if now == from => write(&mut s, ns, to)?,
        now => return Err(changed(now)),
    }
    let mut reply = publish_write(env, &mut s, answer(links));
    let now = match read(&s, ns) {
        Ok(now) => now,
        Err(e) if reply.exit == 0 => return Err(e),
        // The unconfirmed publication is what to report: it says when to retry. Which tier
        // stands is not known.
        Err(e) => {
            for key in ["tier", "name", "about"] {
                reply.value[key] = Value::Null;
            }
            reply.text = Some(format!("{ns} was set to {} on this computer, but its tier now can't be read: {}", to.name(), e.detail()));
            return Ok(reply);
        }
    };
    if now != to {
        // Someone else's tier stands. An unconfirmed publication still says when to retry.
        if reply.exit == 0 {
            return Err(changed(now));
        }
        for (key, value) in json_of(ns, now).as_object().into_iter().flatten() {
            reply.value[key] = value.clone();
        }
        reply.text = Some(changed(now).detail().into());
        return Ok(reply);
    }
    let here = if reply.exit == 0 { "" } else { " on this computer" };
    reply.text = Some(format!("{ns} is now {}{here}. {}.", to.name(), to.about()));
    Ok(reply)
}
