//! A showcase, and the replay of what really happened, as the same frames, so that one player draws both.
//!
//! Nothing here is stored or sent: values in, values out. A showcase is `sample`, and an app that plays one says so.

use crate::area::Area;
use crate::card::{check_change, items, left_out, Said, Seen};
use crate::text::{closed, size, tame, within, words};
use crate::{apply, put_back, stands_in, take};
use serde_json::{json, Map, Value};

/// The format of a showcase.
pub const SHOWCASE_FORMAT: &str = "colophon/showcase/1";
/// The most steps of a showcase.
pub const MAX_STEPS: usize = 50;
/// The most bytes of a showcase, or of the steps of a session.
pub const MAX_SHOW: usize = 1 << 20;
/// The most bytes of records in all frames of a showcase together: each frame holds them all.
const MAX_FRAMES: usize = 8 << 20;

/// One step, pressed: its frame, without its place. `noted` are the fields that a session may have kept of the press.
fn step(area: &Area, step: &Value, noted: &[&str]) -> Result<Value, String> {
    let known = [&["by", "action", "input", "say", "changes"], noted].concat();
    let map = closed(step, "a step", &known)?;
    if step["by"] != "agent" && step["by"] != "person" {
        return Err("\"by\" is \"agent\" or \"person\"".into());
    }
    // In a showcase its author wrote the input, not the person.
    let typed = !noted.is_empty() && step["by"] == "person";
    let pressed = area.pressed(&step["by"], &step["action"], &step["input"], typed);
    if pressed["ok"] != true {
        let field = pressed["field"].as_str().map(|f| format!(" ({f})")).unwrap_or_default();
        return Err(format!("{}{field}", pressed["why"].as_str().unwrap_or_default()));
    }
    let mut frame = pressed["step"].clone();
    if let Some(other) = noted.iter().find(|f| map.get(**f).is_some_and(|v| *v != frame[**f])) {
        return Err(format!("\"{other}\" is not what the area says"));
    }
    if let Some(say) = map.get("say") {
        words(say, "short").map_err(|why| format!("\"say\" ({why})"))?;
        frame["say"] = say.clone();
    }
    let none = vec![];
    let changes = map.get("changes").map_or(Some(&none), Value::as_array).ok_or("\"changes\" is a list")?;
    let mut changed: Vec<Value> = vec![];
    for change in changes {
        check_change(change, false).map_err(|why| format!("a change ({why})"))?;
        let (kind, set) = (change["kind"].as_str().unwrap_or_default(), change["set"].as_object());
        if !set.is_some_and(|set| area.may_show(frame["action"].as_str().unwrap_or_default(), kind, set)) {
            return Err(format!("this control doesn't change {}", tame(kind).unwrap_or("that")));
        }
        name(&mut changed, change);
    }
    frame["changed"] = json!(changed);
    Ok(frame)
}

/// Adds a change's record to those that changed, once.
fn name(changed: &mut Vec<Value>, change: &Value) {
    let record = json!({"kind": change["kind"], "id": change["id"]});
    if !changed.contains(&record) {
        changed.push(record);
    }
}

/// Plays a showcase through its app's area: `{"sample": true, "name", "frames"}`. Frame 0 is the start, and each other
/// one a step, pressed as [`Area::press`] allows and nothing else: a showcase where the agent presses what is
/// the person's is refused, with the step's number. So is one that shows a change that wouldn't apply, or a control changing
/// what another one is there to change.
pub fn play(area: &Area, showcase: &Value, remove: &str) -> Result<Value, String> {
    if size(showcase) > MAX_SHOW {
        return Err(format!("a showcase has at most {MAX_SHOW} bytes"));
    }
    let map = closed(showcase, "a showcase", &["format", "name", "about", "sample", "steps"])?;
    if map.get("format").and_then(Value::as_str) != Some(SHOWCASE_FORMAT) {
        return Err(format!("not a showcase this reader knows: \"format\" must be \"{SHOWCASE_FORMAT}\""));
    }
    words(&showcase["name"], "line").map_err(|why| format!("a showcase's \"name\" is one plain line ({why})"))?;
    let steps = showcase["steps"].as_array().filter(|s| (1..=MAX_STEPS).contains(&s.len()));
    let steps = steps.ok_or(format!("a showcase has 1 to {MAX_STEPS} \"steps\""))?;
    let mut records = showcase["sample"].clone();
    let good = |kind: &Value| kind.as_object().is_some_and(|m| m.values().all(Value::is_object));
    if !records.as_object().is_some_and(|kinds| kinds.values().all(good)) {
        return Err("\"sample\" holds records by kind, then by ID".into());
    }
    within(&records).map_err(|why| format!("a text in \"sample\" ({why})"))?;
    let mut start = json!({"place": 0, "of": steps.len(), "records": records, "changed": []});
    if let Some(about) = map.get("about") {
        words(about, "short").map_err(|why| format!("\"about\" ({why})"))?;
        start["say"] = about.clone();
    }
    let mut frames = vec![start];
    let mut held = size(&records);
    for (n, given) in steps.iter().enumerate() {
        let n = n + 1;
        let mut frame = step(area, given, &[]).map_err(|why| format!("step {n}: {why}"))?;
        for change in given["changes"].as_array().into_iter().flatten() {
            let no = |why: &str| format!("step {n}: {why}");
            let (kind, id) = (change["kind"].as_str().unwrap_or_default(), change["id"].as_str().unwrap_or_default());
            let kind = records.get_mut(kind).and_then(Value::as_object_mut).ok_or_else(|| no("a change of a kind that \"sample\" doesn't have"))?;
            let Some(Value::Object(mut fields)) = apply(change, kind.get(id), remove) else {
                return Err(no("a change that doesn't apply"));
            };
            fields.remove("id");
            if let Some(record) = kind.entry(id).or_insert_with(|| json!({})).as_object_mut() {
                record.extend(fields);
            }
        }
        held += size(&records);
        if held > MAX_FRAMES {
            return Err(format!("step {n}: the frames together are too large: use fewer or smaller records"));
        }
        frame["place"] = json!(n);
        frame["of"] = json!(steps.len());
        frame["records"] = records.clone();
        frames.push(frame);
    }
    Ok(json!({"sample": true, "name": showcase["name"], "frames": frames}))
}

/// What was pressed in a session, as frames: `{"sample": false, "frames"}`. A step is as in a showcase, and may keep what
/// [`Area::press`] said of it, which must then be what the area says now. `from` is `session`: the app that kept the steps
/// says that they happened, no record does.
pub fn replay_steps(area: &Area, steps: &Value) -> Result<Value, String> {
    if size(steps) > MAX_SHOW {
        return Err(format!("\"steps\" has at most {MAX_SHOW} bytes"));
    }
    let steps = steps.as_array().ok_or("\"steps\" is a list")?;
    let mut frames = vec![];
    for (n, given) in steps.iter().enumerate() {
        let mut frame = step(area, given, &["control", "label", "does"]).map_err(|why| format!("step {}: {why}", n + 1))?;
        frame["place"] = json!(n + 1);
        frame["of"] = json!(steps.len());
        frames.push(frame);
    }
    Ok(json!({"sample": false, "from": "session", "frames": frames}))
}

/// What an agent did for a request, as frames: `{"sample": false, "from": "records", "frames", "leftOut"?}`, one for each item in order.
///
/// `form` is what the request says, and `state` what became of it: `stands`, `gone` (undone or changed since, or an offer
/// that no longer fits), `offered`, `undone` (the person took it back, and can say yes again; where only an
/// agent or a chat app says so it is `offered`), `taken` (the person said yes and it holds), `reported` (it holds, and nothing but a chat app or an
/// agent says that the person said yes: `heard` names it where it has a name that can be shown), `there` (it holds, and nobody said yes: someone may have
/// done it by hand), `declined` or `refused`. The records say what holds, the person's answer who wanted it.
/// `undo` is true where it can be taken back as a whole now, and an app shows Undo only there; `lasting` where it never can. `item` is its place in `changes`, for the answer. `by` is the person for what they took, declined or took back themselves, else
/// the agent. That takes an answer with its `author`, the member that last wrote it, and `agents`, the members that are agents. `control` is where the app shows such a change, not something that was pressed. `quiet` changes aren't
/// shown; `leftOut` names those that can't be, and why.
pub fn replay(
    changes: &Value,
    said: &Value,
    agents: &Value,
    record: &dyn Fn(&str, &str) -> Option<Value>,
    area: Option<&Area>,
    kinds: &[Value],
    remove: &str,
) -> Result<Value, String> {
    let said = Said::read(said)?;
    let (mut frames, mut left) = (vec![], vec![]);
    for Seen { place, item } in items(changes, kinds, remove)? {
        let item = match item {
            Ok(item) => item,
            Err(fault) => {
                left.push(left_out(&place, fault));
                continue;
            }
        };
        // A chat app's word for a press isn't the person's press, nor is an agent's.
        let own = said.own(&place, agents);
        let answer = match said.to(&place) {
            None => None,
            Some(a) => match a.as_str() {
                Some(a @ ("accepted" | "declined" | "undone")) => Some(a),
                _ => {
                    left.push(left_out(&place, ("answer", String::new())));
                    continue;
                }
            },
        };
        let shown = || item["parts"].as_array().into_iter().flatten().filter(|c| c["quiet"] != true);
        let whole = crate::item(changes, &place);
        let held = shown().all(|c| {
            let now = record(c["kind"].as_str().unwrap_or_default(), c["id"].as_str().unwrap_or_default());
            stands_in(&whole, c, now.as_ref(), remove)
        });
        let state = match (item["form"].as_str(), answer) {
            (Some("refused"), _) => "refused",
            (Some("done"), _) if held => "stands",
            (Some("done"), _) => "gone",
            (_, Some("declined")) => "declined",
            (_, Some("accepted")) if held && own => "taken",
            (_, Some("accepted")) if held => "reported",
            _ if held => "there",
            (_, None | Some("undone")) if take(changes, &place, record, kinds, remove).is_some() => match answer {
                Some(_) if own => "undone",
                _ => "offered",
            },
            _ => "gone",
        };
        let mut changed = vec![];
        let mut parts = vec![];
        for c in shown() {
            name(&mut changed, c);
            let mut part = json!({"kind": c["kind"], "id": c["id"], "after": c["set"]});
            if let Some(was) = c.get("was") {
                part["before"] = was.clone();
            }
            parts.push(part);
        }
        let by = if matches!(state, "taken" | "declined" | "undone") && own { "person" } else { "agent" };
        let mut frame = json!({
            "item": place, "by": by, "label": item["label"], "form": item["form"], "state": state, "changed": changed, "parts": parts,
        });
        if let Some(why) = item.get("why") {
            frame["say"] = why.clone();
        }
        if let Some(name) = said.heard(&place).filter(|_| matches!(state, "reported" | "declined")).and_then(tame) {
            frame["heard"] = json!(name);
        }
        if item["lasting"] == true {
            frame["lasting"] = json!(true);
        } else if held && matches!(state, "stands" | "taken" | "reported") && put_back(changes, &place, record, kinds, remove).is_some() {
            frame["undo"] = json!(true);
        }
        let made: Vec<_> = shown().filter_map(|c| Some((c["kind"].as_str()?, c["set"].as_object()?))).collect();
        if let Some((action, c)) = area.and_then(|area| area.writer(&made)) {
            frame["action"] = json!(action);
            frame["control"] = json!(c.control);
            frame["does"] = json!(c.does);
        }
        frames.push(frame);
    }
    let of = frames.len();
    for (n, frame) in frames.iter_mut().enumerate() {
        frame["place"] = json!(n + 1);
        frame["of"] = json!(of);
    }
    let mut out = Map::from_iter([("sample".into(), json!(false)), ("from".into(), json!("records")), ("frames".into(), json!(frames))]);
    if !left.is_empty() {
        out.insert("leftOut".into(), json!(left));
    }
    Ok(Value::Object(out))
}
