//! `colophon conflicts`: what changed on two devices at once and was kept aside, library-wide,
//! and `conflicts keep <object> <alternative|current>` to keep one. Today the books part says
//! which of its parts were kept aside (a book's reading plan, a note's text, its details); a
//! plan is kept with `resolvePlan` and a note with `resolveNote`, each naming the head the
//! person saw and exactly the alternatives shown, so nothing changed since is overwritten
//! unseen. The MCP server answers the same report (`library_conflicts`).
use crate::commands::{ok, publish_write, Reply};
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, Env, Session};
use serde_json::{json, Value};

const BOOKS: &str = "reading.books";

/// A reading status, in words.
fn status(s: &str) -> &str {
    match s {
        "unplanned" => "no plan",
        "wantToRead" => "want to read",
        "reading" => "reading",
        "paused" => "paused",
        "finished" => "finished",
        "doneEnough" => "done enough",
        "abandoned" => "stopped",
        other => other,
    }
}

/// A plan as a person reads it: "reading, started 2026-03".
fn plan_words(p: &Value) -> String {
    let mut out = status(p["status"].as_str().unwrap_or("unplanned")).to_string();
    if let Some(d) = p["started"].as_str() {
        out.push_str(&format!(", started {d}"));
    }
    if let Some(d) = p["finished"].as_str() {
        out.push_str(&format!(", finished {d}"));
    }
    out
}

fn part_words(component: &str) -> &str {
    match component {
        "plan" => "its reading plan",
        "text" => "a note's text",
        "metadata" => "its details",
        "holding" => "its copy",
        "progress" => "its reading position",
        "loan" => "its loan",
        "parent" => "a note on a removed book",
        _ => "a change",
    }
}

/// Every open conflict this key can read, by part: `(namespace, rows)`.
pub(crate) fn open(s: &Session) -> CliResult<Vec<(String, Vec<Value>)>> {
    let account = s.engine.account();
    let mut out = Vec::new();
    if account.may_read(BOOKS) {
        let mut rows = Vec::new();
        let mut args = json!({"limit": 100});
        loop {
            let page = match s.engine.query(BOOKS, "openConflicts", args.clone())? {
                colophon_core::model::Outcome::Success { value, .. } => value["value"].clone(),
                _ => break,
            };
            rows.extend(page["rows"].as_array().cloned().unwrap_or_default());
            match page["next"].as_str() {
                Some(next) if rows.len() < 1000 => args["cursor"] = json!(next),
                _ => break,
            }
        }
        out.push((BOOKS.to_string(), rows));
    }
    Ok(out)
}

/// The current plan of a book, for "keep the current one".
fn current_plan(s: &Session, book: &str) -> CliResult<Value> {
    match s.engine.query(BOOKS, "book", json!({"id": book}))? {
        colophon_core::model::Outcome::Success { value, .. } => Ok(value["value"]["currentReading"].clone()),
        _ => Err(CliError::refused("notFound", "that book is no longer on the shelf")),
    }
}

fn current_note(s: &Session, note: &str) -> CliResult<Value> {
    match s.engine.query(BOOKS, "note", json!({"id": note}))? {
        colophon_core::model::Outcome::Success { value, .. } => Ok(value["value"]["text"].clone()),
        _ => Err(CliError::refused("notFound", "that note is no longer there")),
    }
}

/// The report: each part kept aside, with the alternatives and how to keep one.
pub(crate) fn report(s: &Session) -> CliResult<(Value, String)> {
    let parts = open(s)?;
    let mut lines = Vec::new();
    let mut rows_out = Vec::new();
    for (ns, rows) in &parts {
        for r in rows {
            let title = r["title"].as_str().unwrap_or("A book");
            let object = r["object"].as_str().unwrap_or("");
            let component = r["component"].as_str().unwrap_or("");
            let mut line = format!(
                "\"{title}\": {} was changed on two devices at once.",
                part_words(component)
            );
            let alternatives = r["alternatives"].as_array().cloned().unwrap_or_default();
            if component == "plan" {
                if let Ok(now) = current_plan(s, object) {
                    line.push_str(&format!("\n    Now: {} (`colophon conflicts keep {object} current`)", plan_words(&now)));
                }
            }
            for a in &alternatives {
                let by = a["authorLabel"].as_str().filter(|l| !l.is_empty()).unwrap_or("another device");
                let op = a["operation"].as_str().unwrap_or("");
                let what = match component {
                    "plan" => plan_words(&a["candidate"]),
                    "text" => format!("\"{}\"", a["candidate"]["text"].as_str().unwrap_or("").chars().take(60).collect::<String>()),
                    _ => "another version".into(),
                };
                let keep = if r["resolve"].is_string() {
                    format!(" (`colophon conflicts keep {object} {}`)", &op[..op.len().min(12)])
                } else {
                    String::new()
                };
                line.push_str(&format!("\n    From {by}: {what}{keep}"));
            }
            if !r["resolve"].is_string() {
                line.push_str("\n    Change it again in the app to settle it.");
            }
            lines.push(format!("- {line}"));
            let mut row = r.clone();
            row["namespace"] = json!(ns);
            rows_out.push(row);
        }
    }
    let text = if lines.is_empty() {
        "Nothing was changed on two devices at once: there is nothing to choose.".to_string()
    } else {
        format!(
            "Changed on two devices at once, so one change was kept aside (nothing was lost):\n{}",
            lines.join("\n")
        )
    };
    Ok((json!({"ok": true, "conflicts": rows_out}), text))
}

/// `conflicts [keep <object> <alternative|current> [--yes]]`.
pub fn cli(env: &mut Env, s: Session, rest: &[String], yes: bool) -> CliResult<Reply> {
    match rest {
        [] => {
            let (value, text) = report(&s)?;
            Ok(ok(value, text))
        }
        [verb, object, choice] if verb == "keep" => keep(env, s, object, choice, yes),
        _ => Err(usage(
            "conflicts, or conflicts keep <book or note> <alternative|current> [--yes]",
        )),
    }
}

fn keep(env: &mut Env, mut s: Session, object: &str, choice: &str, yes: bool) -> CliResult<Reply> {
    let parts = open(&s)?;
    let found: Vec<&Value> = parts
        .iter()
        .flat_map(|(_, rows)| rows.iter())
        .filter(|r| r["object"] == object && r["resolve"].is_string())
        .collect();
    let row = match found.as_slice() {
        [one] => *one,
        [] => {
            return Err(CliError::refused(
                "notFound",
                "nothing of that is waiting for a choice (`colophon conflicts` lists what is)",
            ))
        }
        _ => return Err(usage("that has more than one part to choose: settle it in the app")),
    };
    let component = row["component"].as_str().unwrap_or("");
    let title = row["title"].as_str().unwrap_or("the book");
    let alternatives = row["alternatives"].as_array().cloned().unwrap_or_default();
    let chosen = if choice == "current" {
        None
    } else {
        let hits: Vec<&Value> = alternatives
            .iter()
            .filter(|a| a["operation"].as_str().is_some_and(|op| op.starts_with(choice)))
            .collect();
        match hits.as_slice() {
            [one] => Some(*one),
            [] => return Err(usage(format!("`{choice}` is not one of the alternatives (`colophon conflicts` lists them)"))),
            _ => return Err(usage(format!("`{choice}` matches several alternatives: give more of it"))),
        }
    };
    // What is kept, and the exact head and alternatives shown, as the domain asks.
    let (kind, mut payload, said) = match component {
        "plan" => {
            let plan = match chosen {
                Some(a) => a["candidate"].clone(),
                None => current_plan(&s, object)?,
            };
            let mut p = json!({"id": object, "status": plan["status"].as_str().unwrap_or("unplanned")});
            for d in ["started", "finished"] {
                if plan.get(d).is_some() {
                    p[d] = plan[d].clone();
                }
            }
            ("resolvePlan", p, format!("Keep \"{title}\" as {}", plan_words(&plan)))
        }
        "text" => {
            let text = match chosen {
                Some(a) => a["candidate"]["text"].clone(),
                None => current_note(&s, object)?,
            };
            let preview: String = text.as_str().unwrap_or("").chars().take(60).collect();
            ("resolveNote", json!({"id": object, "text": text}), format!("Keep the note on \"{title}\" as \"{preview}\""))
        }
        _ => return Err(usage("settle that change in the app")),
    };
    payload["expect"] = row["head"].clone();
    payload["resolves"] = row["resolves"].clone();
    env.say(&format!(
        "{said}? The other {} kept aside will be settled.",
        if alternatives.len() == 1 { "version" } else { "versions" }
    ));
    crate::owner::agree(env, yes, "Keep this one? [y/N] ", "nothing changed")?;
    let action = match s.engine.account().begin_write(
        BOOKS,
        kind,
        payload,
        colophon_core::v05::records::Level::Write,
        fresh()?,
    )? {
        Ok(a) => a,
        Err(d) => return Err(CliError::refused(&d.reason, &d.detail)),
    };
    s.act(action)?;
    let mut reply = publish_write(env, &mut s, json!({"ok": true, "namespace": BOOKS, "kind": kind, "object": object}));
    // The domain settles it only if the head and alternatives are still the ones shown.
    let settled = open(&s)?
        .iter()
        .flat_map(|(_, rows)| rows.iter())
        .all(|r| !(r["object"] == object && r["component"] == component));
    reply.value["settled"] = json!(settled);
    reply.text = Some(if settled {
        format!("Kept. \"{title}\" has one version again.")
    } else {
        "It changed again meanwhile, so nothing was overwritten: run `colophon conflicts` to see it now.".into()
    });
    Ok(reply)
}
