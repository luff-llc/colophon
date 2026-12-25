//! `colophon tier`: from where each part of the library can be opened (`colophon_core::tier`).
//! The declaration is a record a controller-linked member signs. It says how far a page of that
//! part may be served and gives no one access.
use crate::commands::{ok, publish_write, Reply};
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, Env, Session};
use crate::owner::{ask, dirs};
use crate::owners::{catch_up, keeps, OwnersDevice, Waits};
use crate::words::part;
use colophon_core::tier::{self, Tier};
use colophon_core::v05::records::Level;
use colophon_core::v05::terms::valid_namespace;
use colophon_core::model::Outcome;
use serde_json::{json, Value};

const DOING: &str = "set tiers";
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
    let mut from = read(&owner, ns)?;
    let old = !owner.engine.account().founded_in_1_0();
    // Checked before anything is signed.
    let device = OwnersDevice::look(&owner, &device_dir, tier::NAMESPACE, DOING)?;
    let links = device.links;
    drop(owner);
    // The device may hold a tier the home does not have yet, from a change that could not be
    // published. That one goes out first, so this one is signed after it. A device that can't
    // sync is found out here, before the library is changed for it.
    let mut s = Session::open(env, device_dir.clone())?;
    catch_up(&mut s, env)?;
    s.require_open()?;
    if device.has_part {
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
        (true, _) => ask(env, yes, "Let it be opened from further away?", "nothing changed")?,
        (false, true) => ask(env, yes, "Mark this device as yours and set it?", "nothing changed")?,
        (false, false) => {}
    }

    match device.make_ready(env, wanted, &owner_dir, DOING)? {
        None => {}
        Some(Waits::ForPart(reply)) => return Ok(reply),
        Some(Waits::ForLink(mut reply)) => {
            for (key, value) in json_of(ns, from).as_object().into_iter().flatten() {
                reply.value[key] = value.clone();
            }
            reply.text = reply.text.map(|text| {
                format!("{text}\nThe tier is still {}. Set it again once that is done.", from.name())
            });
            return Ok(reply);
        }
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
