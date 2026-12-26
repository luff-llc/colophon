//! Book conflicts for the CLI and MCP. A keep command must repeat the review from
//! the listing. Fetching a new list at confirmation cannot authorize unseen edits.
use colophon_core::v05::names::shown;
use crate::commands::{publication_result, Reply, Report};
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
    let mut out = status(p["status"].as_str().unwrap_or("unknown")).to_string();
    if let Some(d) = p["started"].as_str() {
        out.push_str(&format!(", started {d}"));
    }
    if let Some(d) = p["finished"].as_str() {
        out.push_str(&format!(", finished {d}"));
    }
    out
}

// Keep the terminal preview short. The JSON row and its review use every byte.
fn note_words(value: &Value) -> String {
    let text = value.as_str().unwrap_or_default();
    match text.char_indices().nth(60) {
        Some((end, _)) => format!(
            "{}… (full text in `colophon --json conflicts`)",
            json!(&text[..end])
        ),
        None => value.to_string(),
    }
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

/// Every row must be complete. A missing page cannot prove a conflict was settled.
fn open(s: &Session) -> CliResult<Vec<Value>> {
    if !s.engine.account().may_read(BOOKS) {
        return Err(CliError::refused(
            "notGranted",
            "this key cannot read the book library",
        ));
    }
    let unavailable = || CliError::refused("unavailable", "could not read all book conflicts");
    let mut rows = Vec::new();
    let mut args = json!({"limit": 100});
    loop {
        let colophon_core::model::Outcome::Success { value, .. } =
            s.engine.query(BOOKS, "openConflicts", args.clone())?
        else {
            return Err(unavailable());
        };
        let page = &value["value"];
        let total = page["total"].as_u64().ok_or_else(unavailable)?;
        let batch = page["rows"].as_array().ok_or_else(unavailable)?;
        if total > 1000 || batch.iter().any(|r| r["truncated"] == true) {
            return Err(unavailable());
        }
        rows.extend(batch.iter().cloned());
        match &page["next"] {
            Value::Null if rows.len() as u64 == total => break,
            Value::String(next) if !batch.is_empty() && (rows.len() as u64) < total => {
                args["cursor"] = json!(next);
            }
            _ => return Err(unavailable()),
        }
    }
    for row in &mut rows {
        row["namespace"] = json!(BOOKS);
        match row["resolve"].as_str() {
            Some("resolvePlan") if !row["current"]["status"].is_string() => {
                return Err(unavailable())
            }
            Some("resolveNote") if !row["current"].is_string() => return Err(unavailable()),
            _ => {}
        }
        if row["resolve"].is_string() {
            crate::combine::reviewed("keep", json!([s.dir.account, s.id()]), row, None)?;
        }
    }
    Ok(rows)
}

/// The report: each part kept aside, with the alternatives and how to keep one.
pub(crate) fn report(s: &Session) -> CliResult<Report> {
    let rows_out = open(s)?;
    let mut lines = Vec::new();
    for row in &rows_out {
        let title = shown(row["title"].as_str().unwrap_or("A book"));
        let component = row["component"].as_str().unwrap_or("");
        let mut line = format!(
            "\"{title}\": {} was changed on two devices at once.",
            part_words(component)
        );
        let review = row["review"].as_str();
        let command = |which: &str| match review {
            Some(key) => format!(" (`colophon conflicts keep {which} --review {key}`)"),
            None => String::new(),
        };
        if review.is_some() || (component == "text" && row["current"].is_string()) {
            let now = &row["current"];
            let words = if component == "plan" {
                plan_words(now)
            } else {
                note_words(now)
            };
            line.push_str(&format!("\n    Now: {words}{}", command("current")));
        }
        for a in row["alternatives"].as_array().into_iter().flatten() {
            let by = a["authorLabel"]
                .as_str()
                .filter(|l| !l.is_empty())
                .map_or_else(|| "another device".to_string(), shown);
            let op = a["operation"].as_str().unwrap_or("");
            let candidate = &a["candidate"];
            let what = match component {
                "plan" if candidate["reread"] == true => {
                    format!("start another reading ({})", plan_words(candidate))
                }
                "plan" => format!("{}{}", plan_words(candidate), command(op)),
                "text" if candidate["text"].is_string() => {
                    format!("{}{}", note_words(&candidate["text"]), command(op))
                }
                "text" => "delete the note".into(),
                _ => "another version".into(),
            };
            line.push_str(&format!("\n    From {by}: {what}"));
        }
        if review.is_none() {
            if component == "text" && row["current"].is_string() {
                line.push_str(
                    "\n    This note includes app data. Review it in the app that created it.",
                );
            } else {
                line.push_str("\n    This part cannot be settled here.");
            }
        }
        lines.push(format!("- {line}"));
    }
    let text = if lines.is_empty() {
        "Nothing was changed on two devices at once: there is nothing to choose.".to_string()
    } else {
        format!(
            "Changed on two devices at once, so one change was kept aside (nothing was lost):\n{}",
            lines.join("\n")
        )
    };
    Ok(Report {
        value: json!({"ok": true, "conflicts": rows_out}),
        text,
    })
}

/// The review identifies the library, key and one exact conflict group. In particular,
/// a note and a book may have the same ID. Neither ID is needed as a shell argument.
pub fn cli(
    env: &mut Env,
    s: Session,
    rest: &[String],
    review: Option<&str>,
    yes: bool,
) -> CliResult<Reply> {
    match (rest, review) {
        ([], None) if !yes => report(&s).map(Reply::from),
        ([verb, choice], Some(key)) if verb == "keep" => keep(env, s, choice, key, yes),
        _ => Err(usage(
            "conflicts, or conflicts keep <alternative|current> --review <review> [--yes]",
        )),
    }
}

fn keep(env: &mut Env, mut s: Session, choice: &str, review: &str, yes: bool) -> CliResult<Reply> {
    let rows = open(&s)?;
    let row = rows.iter().find(|r| r["review"] == review).ok_or_else(|| {
        CliError::refused(
            "conflict",
            "the versions or library changed. Run `colophon conflicts` again",
        )
    })?;
    let object = row["object"]
        .as_str()
        .ok_or_else(|| usage("missing conflict object"))?;
    let component = row["component"].as_str().unwrap_or("");
    let title = shown(row["title"].as_str().unwrap_or("the book"));
    let alternatives = row["alternatives"].as_array().cloned().unwrap_or_default();
    let chosen = if choice == "current" {
        None
    } else {
        let hits: Vec<&Value> = alternatives
            .iter()
            .filter(|a| {
                a["operation"]
                    .as_str()
                    .is_some_and(|op| !choice.is_empty() && op.starts_with(choice))
            })
            .collect();
        match hits.as_slice() {
            [one] => Some(*one),
            [] => {
                return Err(usage(format!(
                    "`{choice}` is not one of the alternatives (`colophon conflicts` lists them)"
                )))
            }
            _ => {
                return Err(usage(format!(
                    "`{choice}` matches several alternatives: give more of it"
                )))
            }
        }
    };
    // What is kept, and the exact head and alternatives shown, as the domain asks.
    let (kind, mut payload, said) = match component {
        "plan" => {
            let plan = match chosen {
                Some(a) => a["candidate"].clone(),
                None => row["current"].clone(),
            };
            if plan["reread"] == true {
                return Err(usage(
                    "starting another reading is separate from choosing the current plan",
                ));
            }
            let status = plan["status"]
                .as_str()
                .ok_or_else(|| usage("that choice has no reading status"))?;
            let mut p = json!({"id": object, "status": status});
            for d in ["started", "finished"] {
                if plan.get(d).is_some() {
                    p[d] = plan[d].clone();
                }
            }
            (
                "resolvePlan",
                p,
                format!("Keep \"{title}\" as {}", plan_words(&plan)),
            )
        }
        "text" => {
            let text = match chosen {
                Some(a) => a["candidate"]["text"].clone(),
                None => row["current"].clone(),
            };
            if !text.is_string() {
                return Err(usage("a deletion cannot be chosen as note text"));
            }
            (
                "resolveNote",
                json!({"id": object, "text": text}),
                format!("Keep the note on \"{title}\" as {}", note_words(&text)),
            )
        }
        _ => return Err(usage("settle that change in the app")),
    };
    payload["expect"] = row["head"].clone();
    payload["resolves"] = row["resolves"].clone();
    env.say(&format!(
        "{said}? The other {} kept aside will be settled.",
        if alternatives.len() == 1 {
            "version"
        } else {
            "versions"
        }
    ));
    crate::owner::agree(env, &mut s, yes, "Keep this one? [y/N] ", "nothing changed")?;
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
    let result = s.sync_required(env).and_then(|()| s.require_open());
    let mut reply = publication_result(
        env,
        json!({"ok": true, "namespace": BOOKS, "kind": kind, "object": object}),
        result,
    );
    // The write is durable locally. A failed exchange or reread is not a settlement.
    if reply.exit != 0 {
        return Ok(reply);
    }
    let remaining = match open(&s) {
        Ok(rows) => rows,
        Err(e) => {
            reply.value["check"] = e.to_json();
            reply.exit = e.exit_code();
            reply.text = Some(
                "Saved, but could not verify the result. Run `colophon conflicts` again.".into(),
            );
            return Ok(reply);
        }
    };
    let settled = !remaining
        .iter()
        .any(|r| r["object"] == object && r["component"] == component);
    reply.value["settled"] = json!(settled);
    reply.text = Some(if settled {
        format!("Kept. \"{title}\" has one version of that part again.")
    } else {
        "It changed again meanwhile. Run `colophon conflicts` to see it now.".into()
    });
    Ok(reply)
}
