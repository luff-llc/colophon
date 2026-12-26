//! An app's agent area: the named actions an agent may call, and the controls the app lights up for them.
//!
//! The agent never clicks. It calls an action by name, the app does what its own control does, and lights that
//! control up. What saves, sends, approves, pays, shares or removes is the person's to press, and a document that
//! says otherwise is refused.

use crate::text::{check, closed, limit, tame, unknown, within, words};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The format of an [`Area`].
pub const AREA_FORMAT: &str = "colophon/area/1";
/// The most controls in one area.
pub const MAX_CONTROLS: usize = 32;
/// The longest name of a tool, `section__action`: chat apps take no longer one.
const MAX_TOOL: usize = 64;
/// The most code points in one text of an action's input.
const MAX_INPUT: usize = 4000;
/// The greatest whole number every reader can hold.
const MAX_WHOLE: u64 = (1 << 53) - 1;

/// What a control may do, whether an agent may be the one to do it, and the words an agent reads.
const DOES: [(&str, bool, &str); 9] = [
    ("look", true, "Only looks. Nothing changes."),
    ("draft", true, "Changes only what is on the screen. Nothing is saved."),
    ("suggest", true, "Leaves a suggestion, which the person answers."),
    ("save", false, "Saves. Only the person presses this."),
    ("send", false, "Sends. Only the person presses this."),
    ("approve", false, "Approves. Only the person presses this."),
    ("pay", false, "Pays. Only the person presses this."),
    ("share", false, "Shares. Only the person presses this."),
    ("remove", false, "Removes. Only the person presses this."),
];

/// An area that was read and found good.
#[derive(Clone, Debug)]
pub struct Area {
    /// The app's section, which its tools' names begin with.
    pub section: String,
    /// The area's name, for a person.
    pub name: String,
    controls: BTreeMap<String, Control>,
}

#[derive(Clone, Debug)]
pub(crate) struct Control {
    /// Whether an agent may call it. The person may press every control.
    agents: bool,
    pub(crate) does: &'static str,
    means: &'static str,
    pub(crate) control: String,
    label: String,
    inputs: Vec<Input>,
    writes: Option<(String, BTreeSet<String>)>,
}

#[derive(Clone, Debug)]
struct Input {
    name: String,
    label: String,
    kind: &'static str,
    required: bool,
    choices: Option<Vec<Value>>,
}

/// A name: a letter from a to z, then those that `rest` takes.
fn is_name(s: &str, rest: fn(u8) -> bool) -> bool {
    s.bytes().next().is_some_and(|b| b.is_ascii_lowercase()) && s.bytes().all(rest)
}
fn is_section(s: &str) -> bool {
    is_name(s, |b| b.is_ascii_lowercase() || b.is_ascii_digit())
}
fn is_input(s: &str) -> bool {
    is_name(s, |b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Whether a value is a section's name.
pub(crate) fn names_section(v: &Value) -> bool {
    v.as_str().is_some_and(|s| is_section(s) && s.len() <= MAX_TOOL)
}

/// Whether an address names a page of a section's app: `ui://<section>/<name>`, the name in segments of letters,
/// digits, `.`, `_` and `-`, at most 200 characters in all.
pub fn is_page(address: &str, section: &str) -> bool {
    let name = address.strip_prefix("ui://").and_then(|a| a.strip_prefix(section)).and_then(|a| a.strip_prefix('/'));
    let segment = |s: &str| !matches!(s, "" | "." | "..") && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    is_section(section) && address.len() <= 200 && name.is_some_and(|n| n.split('/').all(segment))
}

impl Area {
    /// Reads an area. What this reader does not know is refused, never passed over.
    pub fn read(document: &Value) -> Result<Area, String> {
        let map = closed(document, "an area", &["format", "section", "name", "controls"])?;
        if map.get("format").and_then(Value::as_str) != Some(AREA_FORMAT) {
            return Err(format!("not an area this reader knows: \"format\" must be \"{AREA_FORMAT}\""));
        }
        let section = document["section"].as_str().filter(|s| is_section(s)).ok_or("an area's \"section\" is small letters and digits, a letter first")?;
        words(&document["name"], "line").map_err(|why| format!("an area's \"name\" is one plain line ({why})"))?;
        let given = document["controls"].as_object().ok_or("an area needs \"controls\", an object")?;
        if !(1..=MAX_CONTROLS).contains(&given.len()) {
            return Err(format!("an area has 1 to {MAX_CONTROLS} controls"));
        }
        let mut controls = BTreeMap::new();
        for (action, control) in given {
            if !is_name(action, |b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
                return Err("an action's name is small letters, digits and _, a letter first".into());
            }
            if section.len() + 2 + action.len() > MAX_TOOL {
                return Err(format!("\"{section}__{}…\" is longer than {MAX_TOOL} characters", action.chars().take(20).collect::<String>()));
            }
            controls.insert(action.clone(), Control::read(control).map_err(|why| format!("{action}: {why}"))?);
        }
        // Lit up for the agent, it would look as if the agent had pressed what is the person's.
        let persons: BTreeSet<&str> = controls.values().filter(|c| !c.agents).map(|c| c.control.as_str()).collect();
        if let Some((action, _)) = controls.iter().find(|(_, c)| c.agents && persons.contains(c.control.as_str())) {
            return Err(format!("{action}: its \"control\" is also one that only the person presses"));
        }
        Ok(Area { section: section.into(), name: document["name"].as_str().unwrap_or_default().into(), controls })
    }

    /// The area as MCP tools, one for each control an agent may call, in the order of their names. What only the person
    /// presses is no tool: a chat app can't show who pressed, so there is nothing there that it could report as theirs.
    /// `page` is the address of the page that shows the area. It goes to the actions that look and to no other: a chat app
    /// opens a page anew at each call of a tool that names one.
    pub fn tools(&self, page: Option<&str>) -> Result<Value, String> {
        if page.is_some_and(|p| !is_page(p, &self.section)) {
            return Err(format!("\"page\" is an address like ui://{}/page.html", self.section));
        }
        if page.is_some() && !self.controls.values().any(|c| c.does == "look") {
            return Err("\"page\" needs an action that looks, to open it".into());
        }
        let tool = |(action, c): (&String, &Control)| {
            let end = if c.label.ends_with(['.', '!', '?', '…']) { "" } else { "." };
            let mut tool = json!({
                "name": format!("{}__{action}", self.section),
                "title": c.label,
                "description": format!("{}{end} {}", c.label, c.means),
                "inputSchema": schema(&c.inputs),
                "_meta": {"ui": {"visibility": ["model", "app"]}},
            });
            if c.does == "look" {
                tool["annotations"] = json!({"readOnlyHint": true});
                if let Some(page) = page {
                    tool["_meta"]["ui"]["resourceUri"] = json!(page);
                }
            }
            tool
        };
        Ok(self.controls.iter().filter(|(_, c)| c.agents).map(tool).collect())
    }

    /// What an action does, or why it does nothing: `{"ok": true, "step"}`, or `{"ok": false, "why", "field"?}` with
    /// `unknown` (no such action), `personOnly` or `input`. `by` is `person` only for a press the app saw itself. A call that
    /// came through a chat app is the agent's, also one from a card there; so is whatever else `by` says.
    pub fn press(&self, by: &Value, action: &Value, input: &Value) -> Value {
        let no = |why: &str| json!({"ok": false, "why": why});
        let Some((action, c)) = action.as_str().and_then(|a| self.controls.get_key_value(a)) else {
            return no("unknown");
        };
        let by = if by == "person" { "person" } else { "agent" };
        if by == "agent" && !c.agents {
            return no("personOnly");
        }
        let empty = json!({});
        let input = if input.is_null() { &empty } else { input };
        match input.as_object().ok_or(None).and_then(|given| fits(&c.inputs, given)) {
            Err(field) => {
                let mut no = no("input");
                if let Some(field) = field {
                    no["field"] = json!(field);
                }
                no
            }
            Ok(()) => json!({"ok": true, "step": {
                "by": by, "action": action, "control": c.control, "label": c.label, "does": c.does, "input": input,
            }}),
        }
    }

    /// The first control, by name, that changes these fields of a kind.
    pub(crate) fn writer(&self, kind: &str, set: &Map<String, Value>) -> Option<(&str, &Control)> {
        self.controls.iter().find(|(_, c)| c.changes(kind, set)).map(|(action, c)| (action.as_str(), c))
    }

    /// Whether pressing `action` may show this change. A kind that some control writes is what the app keeps: only a
    /// control that says so changes it, or a draft would be shown as saved.
    pub(crate) fn may_show(&self, action: &str, kind: &str, set: &Map<String, Value>) -> bool {
        let kept = self.controls.values().any(|c| c.writes.as_ref().is_some_and(|(k, _)| k == kind));
        self.controls.get(action).is_some_and(|c| c.does != "look" && (!kept || c.changes(kind, set)))
    }
}

impl Control {
    fn read(document: &Value) -> Result<Control, String> {
        let map = closed(document, "a control", &["who", "does", "control", "label", "inputs", "writes"])?;
        let agents = match map.get("who").and_then(Value::as_str) {
            Some("agent") => true,
            Some("person") => false,
            _ => return Err("\"who\" is \"agent\" or \"person\"".into()),
        };
        let (does, may, means) = DOES.into_iter().find(|(does, ..)| document["does"] == *does).ok_or("\"does\" is a word that is not known")?;
        if agents && !may {
            return Err(format!("\"{does}\" is the person's to press, never an agent's"));
        }
        let control = document["control"].as_str().filter(|c| (1..=128).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_graphic()));
        let control = control.ok_or("\"control\" is an identifier of 1 to 128 visible ASCII characters")?;
        words(&document["label"], "line").map_err(|why| format!("\"label\" is one plain line ({why})"))?;
        let mut inputs: Vec<Input> = vec![];
        if let Some(list) = map.get("inputs") {
            for input in list.as_array().ok_or("\"inputs\" is a list")? {
                let input = Input::read(input)?;
                if inputs.iter().any(|i| i.name == input.name) {
                    return Err(format!("two inputs are called \"{}\"", input.name));
                }
                inputs.push(input);
            }
        }
        let writes = match map.get("writes") {
            None => None,
            Some(_) if matches!(does, "look" | "draft" | "suggest") => return Err(format!("\"{does}\" writes nothing the app keeps")),
            Some(writes) => {
                closed(writes, "\"writes\"", &["kind", "fields"])?;
                crate::text::id(&writes["kind"]).map_err(|why| format!("\"writes\" needs a \"kind\" ({why})"))?;
                let fields = crate::names(writes.get("fields"), "the fields of \"writes\"")?;
                within(&writes["fields"])?;
                if fields.is_empty() {
                    return Err("\"writes\" names no field".into());
                }
                Some((writes["kind"].as_str().unwrap_or_default().to_string(), fields.into_iter().collect()))
            }
        };
        Ok(Control { agents, does, means, control: control.into(), label: document["label"].as_str().unwrap_or_default().into(), inputs, writes })
    }

    fn changes(&self, kind: &str, set: &Map<String, Value>) -> bool {
        self.writes.as_ref().is_some_and(|(k, fields)| k == kind && set.keys().all(|f| fields.contains(f)))
    }
}

impl Input {
    fn read(document: &Value) -> Result<Input, String> {
        let map = closed(document, "an input", &["name", "label", "type", "required", "choices"])?;
        let name = document["name"].as_str().filter(|n| is_input(n)).ok_or("an input's \"name\" is letters, digits and _, a small letter first")?;
        let bad = |what: &str| format!("the input \"{}\": {what}", tame(name).unwrap_or("…"));
        words(&document["label"], "line").map_err(|why| bad(&format!("\"label\" is one plain line ({why})")))?;
        let kind = ["string", "integer", "boolean"].into_iter().find(|k| document["type"] == *k);
        let kind = kind.ok_or_else(|| bad("\"type\" is \"string\", \"integer\" or \"boolean\""))?;
        let required = match map.get("required") {
            None => true,
            Some(r) => r.as_bool().ok_or_else(|| bad("\"required\" is true or false"))?,
        };
        let choices = match map.get("choices") {
            None => None,
            Some(_) if kind != "string" => return Err(bad("only a string has \"choices\"")),
            Some(list) => {
                let names = crate::names(Some(list), "\"choices\"").map_err(|why| bad(&why))?;
                if names.is_empty() {
                    return Err(bad("\"choices\" is empty"));
                }
                let list: Vec<Value> = names.into_iter().map(Value::String).collect();
                list.iter().try_for_each(|c| words(c, "line")).map_err(|why| bad(&format!("a choice is one plain line ({why})")))?;
                Some(list)
            }
        };
        Ok(Input { name: name.into(), label: document["label"].as_str().unwrap_or_default().into(), kind, required, choices })
    }

    fn takes(&self, value: &Value) -> bool {
        match (self.kind, &self.choices) {
            ("string", Some(choices)) => choices.contains(value),
            ("string", None) => check(value, MAX_INPUT, Some(limit("longLines"))).is_ok(),
            ("integer", _) => value.as_i64().is_some_and(|n| n.unsigned_abs() <= MAX_WHOLE),
            _ => value.is_boolean(),
        }
    }
}

/// Whether an input is one the control takes; else the field that is wrong, when it can be named.
fn fits(inputs: &[Input], given: &Map<String, Value>) -> Result<(), Option<String>> {
    let names: Vec<&str> = inputs.iter().map(|i| i.name.as_str()).collect();
    if let Some(other) = unknown(given, &names) {
        return Err(tame(other).map(str::to_string));
    }
    match inputs.iter().find(|i| given.get(&i.name).map_or(i.required, |v| !i.takes(v))) {
        Some(wrong) => Err(Some(wrong.name.clone())),
        None => Ok(()),
    }
}

fn schema(inputs: &[Input]) -> Value {
    let field = |i: &Input| {
        let mut field = json!({"type": i.kind, "description": i.label});
        match (&i.choices, i.kind) {
            (Some(choices), _) => field["enum"] = json!(choices),
            (None, "string") => field["maxLength"] = json!(MAX_INPUT),
            _ => {}
        }
        (i.name.clone(), field)
    };
    json!({
        "type": "object",
        "properties": inputs.iter().map(field).collect::<Map<_, _>>(),
        "required": inputs.iter().filter(|i| i.required).map(|i| &i.name).collect::<Vec<_>>(),
        "additionalProperties": false,
    })
}
