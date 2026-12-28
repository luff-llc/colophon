//! `colophon changes`: what is waiting to change in the library and what changed that no key on
//! this computer signed (spec §17.5), with dates, and `changes refuse <id>` to say no to a
//! waiting change of keys or homes. The MCP server answers the same report (`library_changes`).
use crate::commands::{ok, Reply, Report};
use crate::dir::{list_members, MemberDir};
use crate::error::{usage, CliError, CliResult};
use crate::host::{Env, Session};
use crate::state::MemberFile;
use crate::words::{and_list, when};
use colophon_core::v05::account::CameSecond;
use colophon_core::v05::write::format_date;
use serde_json::json;
use std::collections::BTreeMap;

/// The IDs of every key and device kept on this computer for `account`.
pub(crate) fn local_keys(env: &Env, account: &str) -> CliResult<Vec<String>> {
    Ok(list_members(&env.root)?
        .into_iter()
        .filter(|d| d.account == account)
        .filter_map(|d| MemberFile::load(&d).ok().map(|m| m.member))
        .collect())
}

fn labels(s: &Session) -> BTreeMap<String, String> {
    let account = s.engine.account();
    let mut out: BTreeMap<String, String> = account
        .controllers()
        .into_iter()
        .map(|c| (c.id, c.label))
        .collect();
    for m in s.engine.members() {
        out.entry(m.member.id).or_insert(m.member.label);
    }
    out
}

fn named(labels: &BTreeMap<String, String>, ids: &[String]) -> String {
    and_list(
        &ids.iter()
            .map(|id| match labels.get(id) {
                Some(l) if !l.is_empty() => format!("\"{l}\""),
                _ => format!("a key ({})", &id[..id.len().min(8)]),
            })
            .collect::<Vec<_>>(),
    )
}

fn what_changes(components: &[String], adds: &str, removes: &str) -> String {
    let mut parts = Vec::new();
    if !adds.is_empty() {
        parts.push(format!("adding {adds} as a key"));
    }
    if !removes.is_empty() {
        parts.push(format!("removing the key {removes}"));
    }
    if components.iter().any(|c| c == "homes") {
        parts.push("changing the library's homes".into());
    }
    if parts.is_empty() {
        parts.push("changing the library's keys".into());
    }
    let text = and_list(&parts);
    let mut c = text.chars();
    c.next()
        .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
        .unwrap_or_default()
}

/// What of the person's own came second to another device's change, or to the home too late, in words. `None` when nothing did.
pub(crate) fn second_words(s: &Session, second: &CameSecond) -> Option<String> {
    let mut out: Vec<String> = Vec::new();
    if !second.changes.is_empty() {
        for (too_late, why) in [
            (false, "another device changed the library first"),
            (true, "it was made while the library's home could not be reached and came there more than five minutes later"),
        ] {
            let changes: Vec<&str> = second.changes.iter().filter(|c| c.too_late == too_late).map(|c| c.text.as_str()).collect();
            if !changes.is_empty() {
                out.push(format!("This did not happen, because {why}: {}", changes.join(" ")));
            }
        }
        out.push("Do it again if you still want it.".into());
        if second.changes.iter().any(|c| c.too_late) {
            out.push("If this keeps happening, check that this computer's date and time are right.".into());
        }
    }
    let records = |n: u64| if n == 1 { "1 record".to_string() } else { format!("{n} records") };
    if !second.still_in.is_empty() {
        let verb = if second.still_in.len() == 1 { "is" } else { "are" };
        out.push(format!(
            "{} {verb} still in the library, so what is written here for what they read is kept on this computer{} until you end that access again, or let them stay with `colophon changes let-stay`.",
            named(&labels(s), &second.still_in),
            if second.held > 0 { format!(" ({} so far)", records(second.held)) } else { String::new() },
        ));
    }
    if second.waiting > 0 {
        out.push(format!(
            "{} written here after a change that did not happen can't reach the other devices or be read here for now. \
             Nothing is deleted.",
            records(second.waiting)
        ));
    }
    (!out.is_empty()).then(|| out.join(" "))
}

/// Keep the answer to `changes` in every key and device this computer has for the library, `s` included.
fn answer(env: &Env, s: &mut Session, changes: &[String]) -> CliResult<()> {
    fn keep(s: &mut Session, changes: &[String]) -> CliResult<()> {
        s.state.answered_second.extend(changes.iter().cloned());
        s.engine.answer_came_second(s.state.answered_second.iter().cloned());
        crate::state::commit(&s.dir, &s.state)
    }
    keep(s, changes)?;
    for dir in list_members(&env.root)? {
        if dir.account == s.dir.account && dir.name != s.dir.name && MemberFile::load(&dir)?.joined {
            keep(&mut Session::open(env, dir)?, changes)?;
        }
    }
    Ok(())
}

/// The report: waiting changes, waiting changes of the rules, and changes since the last look
/// that no key in `keys` signed. Also the newest of those, to mark them seen.
pub(crate) fn report(s: &Session, keys: &[String]) -> (Report, u64) {
    let shown_seq = s.state.shown_seq;
    let account = s.engine.account();
    let names = labels(s);
    let notices = s.engine.notices(shown_seq, &Default::default(), keys);
    let mut lines = Vec::new();
    let mut waiting = Vec::new();
    for p in &notices.pending {
        let signers: Vec<String> = p.signers.iter().map(|(id, _)| id.clone()).collect();
        let mut line = format!(
            "{}, signed by {}",
            what_changes(&p.components, &named(&names, &p.adds), &named(&names, &p.removes)),
            named(&names, &signers)
        );
        line.push_str(&match p.due_ms {
            Some(due) => format!(", takes effect {}.", when(due)),
            None => ", takes effect once the library's homes have recorded it.".into(),
        });
        if p.full_set == Some(true) {
            line.push_str(" Every key signed it, so it can't be refused.");
        } else if let Some(end) = p.veto_deadline_ms {
            line.push_str(&format!(" A key that can change keys can say no until {}", when(end)));
            line.push_str(&if p.vetoable {
                format!(": `colophon changes refuse {}`.", &p.digest[..16])
            } else {
                ", from a device that holds one.".into()
            });
        }
        lines.push(format!("- {line}"));
        waiting.push(json!({
            "id": p.digest, "components": p.components, "adds": p.adds, "removes": p.removes,
            "signers": signers, "dueAt": p.due_ms.map(format_date),
            "refuseUntil": p.veto_deadline_ms.map(format_date), "refusable": p.vetoable,
            "everyKeySigned": p.full_set == Some(true),
        }));
    }
    let mut rules = Vec::new();
    for w in account.law_waiting() {
        let mut what = Vec::new();
        if !w.admits.is_empty() {
            let admitted: Vec<String> = w.admits.iter().map(|(_, l)| format!("\"{l}\"")).collect();
            what.push(format!("letting {} in", and_list(&admitted)));
        }
        if !w.removes.is_empty() {
            what.push(format!("ending access for {}", named(&names, &w.removes)));
        }
        if !w.widens.is_empty() {
            what.push(format!("giving {} more access", named(&names, &w.widens)));
        }
        if what.is_empty() {
            what.push(if w.recovery {
                "recovering the library".into()
            } else {
                "changing the library's rules".into()
            });
        }
        let mut sentence = and_list(&what);
        if let Some(f) = sentence.get(..1) {
            sentence = f.to_uppercase() + &sentence[1..];
        }
        let cut = account.newer_access_cut(&w.id).unwrap_or_default();
        let newer = if cut.is_empty() {
            String::new()
        } else {
            format!(
                " It stays waiting: it would take away access given to {} since it was signed. Call it off and make it \
                 again to keep that, or finish it with `--drop-late-writes`.",
                named(&names, &cut)
            )
        };
        lines.push(format!(
            "- {sentence}, signed by {}, waits until {}{}. Then `colophon law enact {}` finishes it; \
             `colophon law cancel` calls it off before then.{newer}",
            named(&names, std::slice::from_ref(&w.by)),
            when(w.due_ms),
            if w.recorded { "" } else { " or shortly after, once a home has recorded it" },
            w.id
        ));
        rules.push(json!({
            "proposal": w.id, "by": w.by, "dueAt": format_date(w.due_ms), "recorded": w.recorded,
            "admits": w.admits.iter().map(|(id, label)| json!({"id": id, "label": label})).collect::<Vec<_>>(),
            "removes": w.removes, "widens": w.widens, "cutsNewer": cut, "recovery": w.recovery,
        }));
    }
    let mut text = if lines.is_empty() {
        "Nothing is waiting to change.".to_string()
    } else {
        format!("Waiting to change:\n{}", lines.join("\n"))
    };
    let mut unseen = Vec::new();
    let mut newest = shown_seq;
    let mut seen_lines = Vec::new();
    for a in &notices.activations {
        newest = newest.max(a.seq);
        let at = a.receipted.iter().map(|(_, at)| *at).min();
        seen_lines.push(format!(
            "- {}{}, signed by {}.",
            what_changes(&a.components, "", ""),
            at.map(|t| format!(" on {}", when(t))).unwrap_or_default(),
            named(&names, &a.signers)
        ));
        unseen.push(json!({
            "seq": a.seq, "id": a.transition, "components": a.components, "signers": a.signers,
            "at": at.map(format_date),
        }));
    }
    if !seen_lines.is_empty() {
        text.push_str(&format!(
            "\n\nChanged since you last looked, by no key on this computer:\n{}\nIf you didn't \
             expect one of these, look at the library's keys (`colophon members`) from a device you trust.",
            seen_lines.join("\n")
        ));
    }
    if let Some(words) = notices.came_second.as_ref().and_then(|second| second_words(s, second)) {
        text.push_str(&format!("\n\n{words}"));
    }
    for held in &notices.held_back {
        text.push_str(&format!(
            "\n\n{} of the changes made here in {} wait: they were made on top of what a removed key wrote and no home has. \
             Nobody has them, this computer neither, until an owner's device sends that or the others have written enough.",
            held.changes, held.namespace
        ));
    }
    if notices.no_home {
        text.push_str(
            "\n\nThis library has no home, so nothing witnesses when a change was made. Add one \
             with `colophon home add <url>`.",
        );
    }
    let value = json!({"ok": true, "waiting": waiting, "rules": rules, "unseen": unseen,
                       "noHome": notices.no_home,
                       "heldBack": notices.held_back,
                       "cameSecond": notices.came_second.as_ref().map(|c| json!({
                           "changes": c.changes.iter().map(|c| json!({"id": c.id, "event": c.event, "text": c.text, "tooLate": c.too_late})).collect::<Vec<_>>(),
                           "stillIn": c.still_in, "recordsHeld": c.held, "recordsWaiting": c.waiting,
                       }))});
    (Report { value, text }, newest)
}

/// The session `changes` reads as: the library's key when this computer keeps it, else the
/// one member (`--as`).
fn open(env: &Env, wanted: Option<&str>) -> CliResult<Session> {
    let members = list_members(&env.root)?;
    let pick: Option<MemberDir> = match wanted {
        None => members.into_iter().find(|m| m.name == crate::owner::OWNER),
        Some(_) => None,
    };
    match pick {
        Some(d) => Session::open(env, d),
        None => Session::open(env, crate::dir::select_member(&env.root, wanted)?),
    }
}

/// `changes [--keep]`, `changes refuse <id>` and `changes let-stay`.
pub fn cli(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    match rest {
        [] => list(env, wanted, true),
        [flag] if flag == "--keep" => list(env, wanted, false),
        [verb, id] if verb == "refuse" => refuse(env, wanted, id),
        [verb] if verb == "let-stay" => let_stay(env, wanted),
        _ => Err(usage("changes [--keep] | changes refuse <id> | changes let-stay")),
    }
}

fn list(env: &mut Env, wanted: Option<&str>, mark: bool) -> CliResult<Reply> {
    // The library's key while it is one, else this computer's device (a key retired on a phone reads nothing).
    let (mut s, synced) = match wanted {
        None => crate::owner::reader(env, None)?,
        Some(_) => {
            let mut s = open(env, wanted)?;
            let synced = s.sync(env).map(|_| ());
            (s, synced)
        }
    };
    if let Err(e) = synced {
        env.say(&format!(
            "This is what this computer last saw; it couldn't check for newer changes: {}",
            e.detail()
        ));
    }
    let keys = local_keys(env, &s.dir.account)?;
    let (report, newest) = report(&s, &keys);
    // Shown is answered, unless someone is still in: that the person says themselves.
    let second = s.came_second();
    if mark && second.still_in.is_empty() && !second.changes.is_empty() {
        let changes: Vec<String> = second.changes.into_iter().map(|c| c.id).collect();
        answer(env, &mut s, &changes)?;
    }
    if mark && newest > s.state.shown_seq {
        s.state.shown_seq = newest;
        crate::state::commit(&s.dir, &s.state)?;
    }
    Ok(report.into())
}

/// Who a change that came second would have ended may stay, and what was kept here for that goes out.
fn let_stay(env: &mut Env, wanted: Option<&str>) -> CliResult<Reply> {
    let (mut s, _) = crate::owner::reader(env, wanted)?;
    let second = s.came_second();
    let names = named(&labels(&s), &second.still_in);
    let changes: Vec<String> = second.changes.into_iter().map(|c| c.id).collect();
    answer(env, &mut s, &changes)?;
    let text = if second.still_in.is_empty() {
        "Nobody is in the library that a change made here would have ended.".to_string()
    } else {
        format!("{names} may stay. What was kept on this computer goes out with the next sync.")
    };
    Ok(Report { value: json!({"ok": true, "letStay": second.still_in}), text }.into())
}

fn refuse(env: &mut Env, wanted: Option<&str>, id: &str) -> CliResult<Reply> {
    let mut s = open(env, wanted)?;
    s.sync_required(env)?;
    if !s.member.controller {
        return Err(CliError::refused(
            "notGranted",
            "only a key of the library can say no to a change, and this computer doesn't keep one",
        ));
    }
    let pending = s.engine.account().pending();
    let found: Vec<_> = pending.iter().filter(|p| p.digest.starts_with(id)).collect();
    let p = match found.as_slice() {
        [one] => (*one).clone(),
        [] => {
            return Err(usage(format!(
                "no waiting change starts with `{id}`: `colophon changes` lists them (a change of \
                 the library's rules is called off with `colophon law cancel`)"
            )))
        }
        _ => return Err(usage(format!("`{id}` names several waiting changes: give more of it"))),
    };
    if !p.vetoable {
        let why = match (p.full_set, p.veto_deadline_ms) {
            (Some(true), _) => "every key signed it, so it can't be refused".to_string(),
            (_, Some(end)) if s.engine.account().now_ms() > end => {
                format!("the time to say no ended {}", when(end))
            }
            _ => "this computer's key can't say no to it".to_string(),
        };
        return Err(CliError::refused("notGranted", &why));
    }
    let me = s.id().to_string();
    let action = s.engine.account().begin_veto(&p.digest, &[me])?;
    s.act(action)?;
    s.sync(env)?;
    Ok(ok(
        json!({"ok": true, "refused": p.digest}),
        "Said no: that change won't take effect.".into(),
    ))
}
