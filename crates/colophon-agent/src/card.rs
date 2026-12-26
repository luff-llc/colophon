//! Cards: what an agent shows a person, as data.
//!
//! `cards.json` is the table of the kinds, and of what an agent may say in each. Nothing in a card is layout, a
//! link to press, a button's label or a colour: the app draws it, and what can be pressed comes from the app's
//! [`Area`]. Who said it, when, and what it would change are the app's to add, never the agent's.

use crate::area::{names_section, Area};
use crate::text::{cards, id, limit, looks, size, tame, unknown, within, words};
use crate::{condition_of, item, lasts, stands, take, Touch};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The format of a card.
pub const CARD_FORMAT: &str = "colophon/card/1";
/// The fields of one part of the table's cards: `agent` (what an agent gives of a card), `host` (what only the app adds),
/// `item` and `part`. A reader that doesn't know one of them refuses the card.
fn fields(of: &str) -> Vec<&'static str> {
    cards()["fields"][of].as_array().into_iter().flatten().filter_map(Value::as_str).collect()
}

/// The most changes one request can keep, those an app's own program added included.
const MAX_KEPT: usize = 1000;

/// Why a card is refused, and the field: a path such as `says.options.2`, empty for the whole card.
pub type Fault = (&'static str, String);

/// Checks a card. `from` is `host` for one the app made itself; whatever else it says, the card is an agent's, and
/// what only the app adds is refused as `notAgents`.
///
/// The other reasons: `card` (no object), `bytes`, `unknown` (a field), `format`, `kind`, `missing`, `list`, `few`,
/// `many`, `same` (two alike), `place` (no such place), `with` (a field that needs another), `ticked`, `form`,
/// `shape` (a change that is none), `area`, and those of a text: `text`, `control`, `hidden`, `empty`, `long`, `lines`.
pub fn card(card: &Value, from: &Value) -> Result<(), Fault> {
    let host = from == "host";
    let hosts = fields("host");
    let map = card.as_object().ok_or(("card", String::new()))?;
    if let Some(field) = hosts.iter().find(|f| !host && map.contains_key(**f)) {
        return Err(("notAgents", field.to_string()));
    }
    if let Some(field) = unknown(map, &[fields("agent"), hosts].concat()) {
        return Err(("unknown", tame(field).unwrap_or_default().into()));
    }
    // The items are measured one by one.
    if size(&map.iter().filter(|(k, _)| *k != "items").map(|(k, v)| (k.clone(), v.clone())).collect()) > limit("bytes") {
        return Err(("bytes", String::new()));
    }
    if card["format"] != CARD_FORMAT {
        return Err(("format", "format".into()));
    }
    let shape = card["kind"].as_str().and_then(|k| cards()["cards"].get(k)).ok_or(("kind", "kind".to_string()))?;
    id(&card["id"]).map_err(|why| (why, "id".to_string()))?;
    says(&shape["says"], &card["says"])?;
    match (shape["items"] == true, map.get("items")) {
        (true, None) if !host => return Err(("notAgents", "kind".into())),
        (true, None) => return Err(("missing", "items".into())),
        (false, Some(_)) => return Err(("unknown", "items".into())),
        (true, Some(items)) => check_items(items)?,
        (false, None) => {}
    }
    for field in ["by", "at"] {
        map.get(field).map_or(Ok(()), |v| words(v, "line")).map_err(|why| (why, field.to_string()))?;
    }
    for field in ["facts", "marks"] {
        if let Some(list) = map.get(field) {
            let list = list.as_array().ok_or(("list", field.to_string()))?;
            if list.len() > limit(field) {
                return Err(("many", field.into()));
            }
        }
    }
    if map.get("request").is_some_and(|r| !r.is_object()) {
        return Err(("shape", "request".into()));
    }
    for field in ["facts", "marks", "request"] {
        map.get(field).map_or(Ok(()), within).map_err(|why| (why, field.to_string()))?;
    }
    if map.get("area").is_some_and(|a| !names_section(a)) {
        return Err(("area", "area".into()));
    }
    Ok(())
}

/// Checks what the agent says, against the table.
fn says(shape: &Value, says: &Value) -> Result<(), Fault> {
    let nothing = Map::new();
    let shape = shape.as_object().unwrap_or(&nothing);
    let given = says.as_object().ok_or(("missing", "says".to_string()))?;
    let known: Vec<&str> = shape.keys().map(String::as_str).collect();
    if let Some(field) = unknown(given, &known) {
        return Err(("unknown", tame(field).map_or("says".into(), |f| format!("says.{f}"))));
    }
    for (name, rule) in shape {
        let at = format!("says.{name}");
        let Some(value) = given.get(name) else {
            if rule["optional"] == true {
                continue;
            }
            return Err(("missing", at));
        };
        if rule.get("with").is_some_and(|other| other.as_str().is_none_or(|other| !given.contains_key(other))) {
            return Err(("with", at));
        }
        if let Some(length) = rule["text"].as_str() {
            words(value, length).map_err(|why| (why, at))?;
        } else if let Some(length) = rule["list"].as_str() {
            let list = value.as_array().ok_or(("list", at.clone()))?;
            let bound = |k: &str| rule[k].as_u64().unwrap_or(0);
            if (list.len() as u64) < bound("min") {
                return Err(("few", at));
            }
            if list.len() as u64 > bound("max") {
                return Err(("many", at));
            }
            let mut seen = BTreeSet::new();
            for (n, text) in list.iter().enumerate() {
                words(text, length).map_err(|why| (why, format!("{at}.{n}")))?;
                if !seen.insert(looks(text.as_str().unwrap_or_default())) && rule["distinct"] == true {
                    return Err(("same", format!("{at}.{n}")));
                }
            }
        } else {
            let list = rule["placeIn"].as_str().and_then(|l| given.get(l)?.as_array());
            let nth = value.as_u64().zip(rule["from"].as_u64()).and_then(|(n, from)| n.checked_sub(from));
            if !nth.is_some_and(|n| list.is_some_and(|l| n < l.len() as u64)) {
                return Err(("place", at));
            }
        }
    }
    Ok(())
}

/// Whether a text is a change's place as the rules write it: a whole number with nothing in front of it.
fn is_place(place: &str) -> bool {
    place.parse::<u32>().is_ok_and(|n| n.to_string() == place)
}

fn check_items(items: &Value) -> Result<(), Fault> {
    let items = items.as_array().ok_or(("list", "items".to_string()))?;
    if items.len() > limit("items") {
        return Err(("many", "items".into()));
    }
    let mut places = BTreeSet::new();
    for (n, item) in items.iter().enumerate() {
        let at = |(why, at): Fault| (why, format!("items.{n}{}{at}", if at.is_empty() { "" } else { "." }));
        check_item(item).map_err(at)?;
        if item["form"] == "refused" {
            return Err(at(("form", "form".into())));
        }
        if size(item) > limit("bytes") {
            return Err(at(("bytes", String::new())));
        }
        if !places.insert(item["place"].as_str()) {
            return Err(at(("same", "place".into())));
        }
    }
    Ok(())
}

/// Checks one item: `{place, label, form, ticked, parts, why?, quote?, condition?, lasting?}`. It is `lasting` when a part is.
fn check_item(item: &Value) -> Result<(), Fault> {
    let map = item.as_object().ok_or(("shape", String::new()))?;
    if unknown(map, &fields("item")).is_some() {
        return Err(("unknown", String::new()));
    }
    if !item["place"].as_str().is_some_and(is_place) {
        return Err(("place", "place".into()));
    }
    words(&item["label"], "short").map_err(|why| (why, "label".to_string()))?;
    for field in ["why", "quote", "condition"] {
        map.get(field).map_or(Ok(()), |v| words(v, "long")).map_err(|why| (why, field.to_string()))?;
    }
    if map.get("lasting").is_some_and(|l| l != true) {
        return Err(("shape", "lasting".into()));
    }
    // What hangs on a condition, or can't be undone, is never ticked for the person.
    let held = map.contains_key("condition") || map.contains_key("lasting");
    let ticked = match item["form"].as_str() {
        Some("offer") => map.get("ticked").is_some_and(|t| t == false || t == true && !held),
        Some("done" | "refused") => !map.contains_key("ticked"),
        _ => return Err(("form", "form".into())),
    };
    if !ticked {
        return Err(("ticked", "ticked".into()));
    }
    let parts = item["parts"].as_array().filter(|p| !p.is_empty()).ok_or(("list", "parts".to_string()))?;
    for (n, part) in parts.iter().enumerate() {
        check_change(part, true).map_err(|why| (why, format!("parts.{n}")))?;
        // It gets no line of its own, so it writes over nothing, and there is one at most.
        let second = parts[..n].iter().any(|p| p["quiet"] == true);
        if part["quiet"] == true && (second || !part["was"].is_null()) {
            return Err(("quiet", format!("parts.{n}")));
        }
    }
    if parts.iter().any(|p| p["lasting"] == true) != map.contains_key("lasting") {
        return Err(("shape", "lasting".into()));
    }
    Ok(())
}

/// Checks a change: `{kind, id, set, was?}`, and `quiet` and `lasting` where a kept one may have them. `was` says only what `set`
/// writes over, `null` takes nothing away (only an undo does), and every text in it can be seen.
pub(crate) fn check_change(change: &Value, kept: bool) -> Result<(), &'static str> {
    let map = change.as_object().ok_or("shape")?;
    let marked = |f: &str| map.get(f).is_some_and(|q| !kept || q != true);
    if unknown(map, &fields("part")).is_some() || marked("quiet") || marked("lasting") {
        return Err("shape");
    }
    id(&change["kind"])?;
    id(&change["id"])?;
    let set = change["set"].as_object().ok_or("shape")?;
    let was = map.get("was").map(|was| was.as_object().ok_or("shape")).transpose()?;
    if set.is_empty() || set.contains_key("id") || set.values().any(Value::is_null) || was.is_some_and(|w| w.keys().any(|f| !set.contains_key(f))) {
        return Err("shape");
    }
    within(&change["set"])?;
    was.map_or(Ok(()), |_| within(&change["was"]))
}

/// What the person sees as one, of a request's changes: the item as a card shows it, or why it can't be shown.
pub(crate) struct Seen {
    pub(crate) place: String,
    pub(crate) item: Result<Value, Fault>,
}

/// Every item of `changes`, in order. An item that is all `quiet` is left out. Anything that is no item, or holds
/// something a person couldn't see, is an error under its place, so that nothing goes missing without a word. What can't
/// be undone is read from the app's `kinds`, whatever the change says of itself.
pub(crate) fn items(changes: &Value, kinds: &[Value], remove: &str) -> Result<Vec<Seen>, String> {
    let map = changes.as_object().ok_or("\"changes\" is an object, by place")?;
    if map.len() > MAX_KEPT {
        return Err(format!("a request has at most {MAX_KEPT} changes"));
    }
    let mut out = vec![];
    let mut found = BTreeSet::new();
    for place in map.keys() {
        let parts = item(changes, place);
        found.extend(parts.iter().map(|(n, _)| *n));
        if !parts.is_empty() && !parts.iter().all(|(_, c)| c["quiet"] == true) {
            out.push(Seen { place: place.clone(), item: whole(place, &parts, kinds, remove) });
        }
    }
    // It goes with a change that isn't there, or that itself goes with another.
    let lone = map.keys().filter(|n| !found.contains(n.as_str()));
    out.extend(lone.map(|n| Seen { place: n.clone(), item: Err(("with", String::new())) }));
    out.sort_by_key(|s| (s.place.parse::<u32>().unwrap_or(u32::MAX), s.place.clone()));
    Ok(out)
}

/// One item as a card shows it. A `quiet` part stays among the parts, marked: a yes makes it too, and [`accept`]
/// has to see when it is another one.
fn whole(place: &str, parts: &[(&str, &Value)], kinds: &[Value], remove: &str) -> Result<Value, Fault> {
    let head = parts[0].1;
    if parts.iter().any(|(n, _)| !is_place(n)) {
        return Err(("place", String::new()));
    }
    if parts.iter().any(|(_, c)| c["form"] != head["form"]) {
        return Err(("form", String::new()));
    }
    if head["quiet"] == true {
        return Err(("quiet", String::new()));
    }
    if head["form"] == "offer" && parts.iter().enumerate().any(|(n, (_, a))| parts[..n].iter().any(|(_, b)| contradict(a, b))) {
        return Err(("twice", String::new()));
    }
    let part = |c: &Value| -> Value {
        let known = ["kind", "id", "set", "was"].into_iter().filter_map(|f| Some((f.to_string(), c.get(f)?.clone())));
        let marks = [("quiet", c["quiet"] == true), ("lasting", lasts(c, kinds, remove))];
        known.chain(marks.into_iter().filter(|(_, is)| *is).map(|(f, _)| (f.to_string(), json!(true)))).collect::<Map<_, _>>().into()
    };
    let mut out = json!({"place": place, "label": head["label"], "form": head["form"],
        "parts": parts.iter().map(|(_, c)| part(c)).collect::<Vec<_>>()});
    for field in ["why", "quote"] {
        if let Some(said) = head.get(field).filter(|v| !v.is_null()) {
            out[field] = said.clone();
        }
    }
    // One yes makes every part, so what any of them hangs on holds for all.
    let mut on: Vec<String> = parts.iter().filter_map(|(_, c)| condition_of(c)).collect();
    on.dedup();
    if !on.is_empty() {
        out["condition"] = json!(on.join("\n"));
    }
    let lasting = parts.iter().any(|(_, c)| lasts(c, kinds, remove));
    if lasting {
        out["lasting"] = json!(true);
    }
    if head["form"] == "offer" {
        out["ticked"] = json!(on.is_empty() && !lasting);
    }
    check_item(&out).map(|()| out)
}

/// What the person said to a request's items: by place, a word or the `answer` record that holds it.
pub(crate) struct Said<'a>(&'a Value);

impl<'a> Said<'a> {
    pub(crate) fn read(answers: &'a Value) -> Result<Self, String> {
        if answers.is_null() || answers.is_object() { Ok(Self(answers)) } else { Err("\"answers\" is an object, by place".into()) }
    }
    pub(crate) fn to(&self, place: &str) -> Option<&'a Value> {
        self.0.get(place).filter(|a| !a.is_null()).map(|a| a.get("answer").unwrap_or(a))
    }
    /// Whether an offer at this place waits for a yes: nothing was said to it, or a yes was undone since.
    fn waits(&self, place: &str) -> bool {
        self.to(place).is_none_or(|said| said == "undone")
    }
    /// Who reported the answer, as it says itself.
    pub(crate) fn heard(&self, place: &str) -> Option<&'a str> {
        self.0.get(place)?.get("heard")?.as_str().filter(|name| !name.is_empty())
    }
    /// Whether the person gave this answer themselves. The library shows that: a member wrote it (`author`) that is none of
    /// the `agents`, and it names nobody who reported it. A word alone, or not knowing the agents, shows nothing.
    pub(crate) fn own(&self, place: &str, agents: &Value) -> bool {
        let Some(answer) = self.0.get(place) else { return false };
        let author = answer["author"].as_str().filter(|a| !a.is_empty());
        let known = agents.as_array().filter(|all| all.iter().all(|a| a.as_str().is_some_and(|a| !a.is_empty())));
        author.zip(known).is_some_and(|(author, agents)| !agents.iter().any(|a| a == author))
            && matches!(&answer["heard"], Value::Null | Value::String(_))
            && self.heard(place).is_none()
    }
}

/// A place and why it is left out, for the person's app to say that there is more than it shows.
pub(crate) fn left_out(place: &str, (why, at): Fault) -> Value {
    let mut out = json!({"why": why, "at": at});
    if let Some(place) = tame(place) {
        out["place"] = json!(place);
    }
    out
}

/// Whether the agent may bring all of an item: every part is of a kind the app has, and in the fields that `touch` (a brief's, by
/// kind) lets it write, when that is given.
fn brings(item: &Value, kinds: &[Value], touch: Option<&Touch>) -> bool {
    let has = |part: &Value| kinds.iter().any(|k| k["name"] == part["kind"]) && touch.is_none_or(|t| crate::covered(t, part));
    item["parts"].as_array().is_some_and(|parts| parts.iter().all(has))
}

/// The card for a request's `changes`: `{"ok": true, "card", "leftOut"}`, or `{"ok": false, "why", "at"}`. What was refused,
/// answered or is `quiet` isn't on it. An offer that was taken and undone is, not ticked; so is one that
/// can't stand beside one above it that is, such as another number for the same thing. `touch` are the fields the agent may write, by kind, as in its brief: what goes beyond
/// them, or is of a kind the app doesn't have, is left out as `notCovered`. `leftOut` names what can't be shown as it is, and why: an app says so, and
/// never takes one of those by a press on this card.
#[allow(clippy::too_many_arguments)]
pub fn changes_card(card_id: &Value, changes: &Value, kinds: &[Value], touch: Option<&Touch>, remove: &str, said: &Value, note: &Value, area: &Value) -> Result<Value, String> {
    let said = Said::read(said)?;
    let (mut shown, mut left, mut ticked) = (vec![], vec![], Vec::<Value>::new());
    for Seen { place, item } in items(changes, kinds, remove)? {
        match item {
            Ok(item) if item["form"] == "offer" && !said.waits(&place) => {}
            Ok(item) if item["form"] != "offer" && said.to(&place).is_some() => {}
            Err(_) if said.to(&place).is_some() && !(changes[&place]["form"] == "offer" && said.waits(&place)) => {}
            Ok(item) if item["form"] == "refused" => {}
            Ok(item) if !brings(&item, kinds, touch) => left.push(left_out(&place, ("notCovered", String::new()))),
            Ok(item) if size(&item) > limit("bytes") => left.push(left_out(&place, ("bytes", String::new()))),
            Ok(mut item) => {
                let parts = item["parts"].as_array().cloned().unwrap_or_default();
                if item["ticked"] == true {
                    if said.to(&place).is_some() || parts.iter().any(|p| ticked.iter().any(|t| at_odds(p, t, remove))) {
                        item["ticked"] = json!(false);
                    } else {
                        ticked.extend(parts);
                    }
                }
                shown.push(item);
            }
            Err(fault) => left.push(left_out(&place, fault)),
        }
    }
    let mut out = json!({"format": CARD_FORMAT, "kind": "changes", "id": card_id, "says": {}, "items": shown});
    if !note.is_null() {
        out["says"]["note"] = note.clone();
    }
    if !area.is_null() {
        out["area"] = json!(Area::read(area)?.section);
    }
    Ok(match card(&out, &json!("host")) {
        Ok(()) => json!({"ok": true, "card": out, "leftOut": left}),
        Err(fault) => refused(fault),
    })
}

/// Whether two parts of one item contradict each other: they are of one record, and write other values in the same field or make it in
/// different ways. One may put away what another changes: that is what the person sees as one.
pub(crate) fn contradict(a: &Value, b: &Value) -> bool {
    let (one, other) = (&a["set"], &b["set"]);
    let differ = |(f, v): (&String, &Value)| other.get(f).is_some_and(|there| there != v);
    same_record(a, b)
        && (one.as_object().is_some_and(|m| m.iter().any(differ)) || (a.get("was").is_none() || b.get("was").is_none()) && one != other)
}

/// Whether two changes of different items can't both stand: they contradict each other, or one puts away what the other writes.
fn at_odds(a: &Value, b: &Value, remove: &str) -> bool {
    let away = |c: &Value| c["set"][remove] == true;
    contradict(a, b) || same_record(a, b) && (away(a) || away(b)) && a["set"] != b["set"]
}

fn same_record(a: &Value, b: &Value) -> bool {
    a["kind"] == b["kind"] && a["id"] == b["id"]
}

/// The answer for a card that is refused.
pub(crate) fn refused((why, at): Fault) -> Value {
    json!({"ok": false, "why": why, "at": at})
}

/// One yes for several changes of a `changes` card: `{"ok": true, "places", "lasting"}`, or `{"ok": false, "why", "place"?}`
/// with `nothing` (nothing is ticked), `unknown` (no such offer on the card), `answered`, `notCovered` (see [`changes_card`]),
/// `changed` (what would be made now is not what the card showed, so the yes was to something else), `moved` (the records were
/// changed since, so it can't be made) or `clash` (it can't stand beside one ticked above it, such as another number for the
/// same thing: the person has to choose). All or none. What isn't ticked is not declined. `lasting` are the places that can't be undone.
///
/// An offer the person undid can be taken again, but only by a yes they give in the app: never pass on one that a chat app or an
/// agent reports.
///
/// It writes nothing. For each place, in this order, [`take`] gives the writes, from the records as they are by then.
#[allow(clippy::too_many_arguments)]
pub fn accept(
    shown: &Value,
    changes: &Value,
    kinds: &[Value],
    touch: Option<&Touch>,
    record: &dyn Fn(&str, &str) -> Option<Value>,
    remove: &str,
    said: &Value,
    ticked: &Value,
) -> Result<Value, String> {
    card(shown, &json!("host")).map_err(|(why, at)| format!("not a card: {why} {at}"))?;
    let on_card = shown["items"].as_array().ok_or("only a card of changes takes ticks")?;
    let said = Said::read(said)?;
    let ticked = match ticked {
        Value::Null => &vec![],
        ticked => ticked.as_array().ok_or("\"ticked\" is a list of places")?,
    };
    let now = items(changes, kinds, remove)?;
    let bare = |item: &Value| {
        let mut item = item.clone();
        item.as_object_mut().map(|m| m.remove("ticked"));
        item
    };
    let mut places = BTreeSet::new();
    for tick in ticked {
        let no = |why: &str| {
            let mut no = json!({"ok": false, "why": why});
            if let Some(place) = tick.as_str().and_then(tame) {
                no["place"] = json!(place);
            }
            Ok(no)
        };
        let Some(item) = on_card.iter().find(|i| i["place"] == *tick && i["form"] == "offer") else {
            return no("unknown");
        };
        let place = tick.as_str().unwrap_or_default();
        if !said.waits(place) {
            return no("answered");
        }
        if !brings(item, kinds, touch) {
            return no("notCovered");
        }
        if !now.iter().any(|s| s.place == place && s.item.as_ref().is_ok_and(|now| bare(now) == bare(item))) {
            return no("changed");
        }
        if take(changes, place, record, kinds, remove).is_none() {
            return no("moved");
        }
        places.insert(place);
    }
    if places.is_empty() {
        return Ok(json!({"ok": false, "why": "nothing"}));
    }
    // In the order of the card, each on what those before it leave.
    let mut left: BTreeMap<(String, String), Value> = BTreeMap::new();
    // Each change with whether its own item puts the record away.
    let mut made: Vec<(&Value, bool)> = vec![];
    for place in on_card.iter().filter_map(|i| i["place"].as_str()).filter(|p| places.contains(p)) {
        let then = |kind: &str, id: &str| left.get(&(kind.to_string(), id.to_string())).cloned().or_else(|| record(kind, id));
        let Some(writes) = take(changes, place, &then, kinds, remove) else {
            return Ok(json!({"ok": false, "why": "clash", "place": place}));
        };
        for (kind, fields) in writes {
            let id = fields["id"].as_str().unwrap_or_default().to_string();
            let mut after = left.remove(&(kind.clone(), id.clone())).or_else(|| record(&kind, &id)).unwrap_or_else(|| json!({}));
            if let (Some(after), Some(fields)) = (after.as_object_mut(), fields.as_object()) {
                after.extend(fields.clone());
            }
            left.insert((kind, id), after);
        }
        // What was ticked above it still stands, and so does all of this one.
        let there = |c: &Value| {
            let (kind, id) = (c["kind"].as_str().unwrap_or_default(), c["id"].as_str().unwrap_or_default());
            left.get(&(kind.to_string(), id.to_string())).cloned().or_else(|| record(kind, id))
        };
        let parts = item(changes, place);
        let away = |c: &Value| parts.iter().any(|(_, p)| same_record(p, c) && p["set"][remove] == true);
        made.extend(parts.iter().map(|(_, c)| (*c, away(c))));
        let holds = |c: &Value, away: bool| {
            let mut now = there(c);
            if let Some(now) = now.as_mut().and_then(Value::as_object_mut).filter(|_| away && c["set"][remove] != true) {
                now.remove(remove);
            }
            stands(c, now.as_ref(), remove)
        };
        if !made.iter().all(|(c, away)| holds(c, *away)) {
            return Ok(json!({"ok": false, "why": "clash", "place": place}));
        }
    }
    let taken = on_card.iter().filter(|i| i["place"].as_str().is_some_and(|p| places.contains(p)));
    let lasting: Vec<_> = taken.clone().filter(|i| i["lasting"] == true).map(|i| &i["place"]).collect();
    Ok(json!({"ok": true, "places": taken.map(|i| &i["place"]).collect::<Vec<_>>(), "lasting": lasting}))
}
