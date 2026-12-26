//! An app's agent area: the named actions an agent may call, and the controls the app lights up for them.
//!
//! The agent never clicks. It calls an action by name, the app does what its own control does, and lights that
//! control up. What saves, sends, approves, pays, shares or removes is the person's to press, and a document that
//! says otherwise is refused.

use crate::text::{blank, check, closed, limit, size, tame, unknown, within, words};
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
/// The longest web address an input holds, in code points.
const MAX_ADDRESS: usize = 8192;
/// The most items a list may be given at once, when the area names no smaller number.
const MAX_ITEMS: usize = 200;
/// The most of a whole input, in bytes of JSON.
const MAX_GIVEN: usize = 256 * 1024;
/// The most kinds that one press writes.
const MAX_WRITES: usize = 8;
/// The `_meta` key of a tool that says which section of the library it works in.
const SECTION_META: &str = "colophon/section";
/// The greatest whole number every reader can hold.
const MAX_WHOLE: u64 = (1 << 53) - 1;

/// What a control may do, whether an agent may be the one to do it, and the words an agent reads.
const DOES: [(&str, bool, &str); 12] = [
    ("look", true, "Only looks. Nothing changes."),
    ("draft", true, "Changes only what is on the screen. Nothing is saved."),
    ("suggest", true, "Leaves a suggestion, which the person answers."),
    ("open", false, "Opens the app's own page. Only the person presses this."),
    ("decline", false, "Says no. Only the person presses this."),
    ("undo", false, "Takes something back. Only the person presses this."),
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
    /// The section of the library that the area works in, such as `reading.saved`, when it says one.
    pub library: Option<String>,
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
    /// The fields it may change, by kind.
    writes: BTreeMap<String, BTreeSet<String>>,
    /// Whether calling it opens a new card.
    card: bool,
}

#[derive(Clone, Debug)]
struct Input {
    name: String,
    label: String,
    kind: &'static str,
    required: bool,
    choices: Option<Vec<Value>>,
    /// Of a list: the inputs of each item, and how many items there may be.
    items: Option<(Vec<Input>, usize)>,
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

/// Whether a text can name a section of a library, as `colophon_law::modules::grants::is_namespace` says it.
fn is_namespace(s: &str) -> bool {
    s.len() <= 128
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_'))
        && s.split(['.', '_']).all(|part| !part.is_empty())
}

#[test]
fn a_library_section_is_named_as_the_law_says() {
    let long = "a".repeat(129);
    for s in ["reading.saved", "notes", "a_b.c1", "1a", &long[1..], &long, "", ".", "a.", "a__b", "_a", "a..b", "A", "a-b", "ü", "a b"] {
        assert_eq!(is_namespace(s), colophon_law::modules::grants::is_namespace(s), "{s}");
    }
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
        let map = closed(document, "an area", &["format", "section", "library", "name", "controls"])?;
        if map.get("format").and_then(Value::as_str) != Some(AREA_FORMAT) {
            return Err(format!("not an area this reader knows: \"format\" must be \"{AREA_FORMAT}\""));
        }
        let section = document["section"].as_str().filter(|s| is_section(s)).ok_or("an area's \"section\" is small letters and digits, a letter first")?;
        let library = match map.get("library") {
            None => None,
            Some(l) => Some(l.as_str().filter(|l| is_namespace(l)).ok_or("an area's \"library\" is a section of the library, such as reading.saved")?),
        };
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
        Ok(Area { section: section.into(), library: library.map(Into::into), name: document["name"].as_str().unwrap_or_default().into(), controls })
    }

    /// The area as MCP tools, one for each control an agent may call, in the order of their names. What only the person
    /// presses is no tool: a chat app can't show who pressed, so there is nothing there that it could report as theirs.
    /// `page` is the address of the page that shows the area. A chat app opens a page anew at each call of a tool that names
    /// one, so it goes only to the actions that open a card (`card`), or to those that look where none does.
    /// Each tool says in `_meta` which section of the library the area works in, when the area does.
    pub fn tools(&self, page: Option<&str>) -> Result<Value, String> {
        if page.is_some_and(|p| !is_page(p, &self.section)) {
            return Err(format!("\"page\" is an address like ui://{}/page.html", self.section));
        }
        let cards = self.controls.values().any(|c| c.card);
        let opens = |c: &Control| if cards { c.card } else { c.does == "look" };
        if page.is_some() && !self.controls.values().any(opens) {
            return Err("\"page\" needs an action to open it: one with \"card\", or one that looks".into());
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
            }
            if let Some(page) = page.filter(|_| opens(c)) {
                tool["_meta"]["ui"]["resourceUri"] = json!(page);
            }
            if let Some(library) = &self.library {
                tool["_meta"][SECTION_META] = json!(library);
            }
            tool
        };
        Ok(self.controls.iter().filter(|(_, c)| c.agents).map(tool).collect())
    }

    /// What an action does, or why it does nothing: `{"ok": true, "step"}`, or `{"ok": false, "why", "field"?}` with
    /// `unknown` (no such action), `personOnly`, `large` (the input is over 256 KiB: send less at once) or `input`. In a list, `field` is like `links.3.url`, the first item being 0.
    /// `by` is `person` only for a press the app saw itself. A call that
    /// came through a chat app is the agent's, also one from a card there; so is whatever else `by` says.
    pub fn press(&self, by: &Value, action: &Value, input: &Value) -> Value {
        self.pressed(by, action, input, by == "person")
    }

    /// The same. `typed` says that a text of the input is what the person typed, which nothing here judges.
    pub(crate) fn pressed(&self, by: &Value, action: &Value, input: &Value, typed: bool) -> Value {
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
        if size(input) > MAX_GIVEN {
            return no("large");
        }
        match input.as_object().ok_or(None).and_then(|given| fits(&c.inputs, given, typed)) {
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

    /// The first control, by name, that makes all of these changes, each a kind and its fields; when none does, the first that
    /// makes the first of them. One that takes back or says no makes none, though it may write the same fields.
    pub(crate) fn writer(&self, changes: &[(&str, &Map<String, Value>)]) -> Option<(&str, &Control)> {
        let first = |of: &[(&str, &Map<String, Value>)]| self.controls.iter().find(|(_, c)| !matches!(c.does, "undo" | "decline") && of.iter().all(|(kind, set)| c.changes(kind, set)));
        let head = changes.get(..1)?;
        first(changes).or_else(|| first(head)).map(|(action, c)| (action.as_str(), c))
    }

    /// Whether pressing `action` may show this change. A kind that some control writes is what the app keeps: only a
    /// control that says so changes it, or a draft would be shown as saved.
    pub(crate) fn may_show(&self, action: &str, kind: &str, set: &Map<String, Value>) -> bool {
        let kept = self.controls.values().any(|c| c.writes.contains_key(kind));
        self.controls.get(action).is_some_and(|c| !matches!(c.does, "look" | "open") && (!kept || c.changes(kind, set)))
    }
}

impl Control {
    fn read(document: &Value) -> Result<Control, String> {
        let map = closed(document, "a control", &["who", "does", "control", "label", "inputs", "writes", "card"])?;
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
        let inputs = map.get("inputs").map(|list| Input::list(list, true)).transpose()?.unwrap_or_default();
        let card = map.get("card").map(|c| c.as_bool().ok_or("\"card\" is true or false")).transpose()?.unwrap_or_default();
        if card && !agents {
            return Err("\"card\" is for an action that an agent calls".into());
        }
        let mut writes = BTreeMap::new();
        if let Some(given) = map.get("writes") {
            if matches!(does, "look" | "draft" | "suggest" | "open") {
                return Err(format!("\"{does}\" writes nothing the app keeps"));
            }
            let list = given.as_array().map_or(std::slice::from_ref(given), Vec::as_slice);
            if !(1..=MAX_WRITES).contains(&list.len()) {
                return Err(format!("\"writes\" is one kind with its fields, or a list of 1 to {MAX_WRITES}"));
            }
            for one in list {
                closed(one, "\"writes\"", &["kind", "fields"])?;
                crate::text::id(&one["kind"]).map_err(|why| format!("\"writes\" needs a \"kind\" ({why})"))?;
                let fields = crate::names(one.get("fields"), "the fields of \"writes\"")?;
                within(&one["fields"])?;
                if fields.is_empty() {
                    return Err("\"writes\" names no field".into());
                }
                if writes.insert(one["kind"].as_str().unwrap_or_default().to_string(), fields.into_iter().collect()).is_some() {
                    return Err("\"writes\" names a kind twice".into());
                }
            }
        }
        Ok(Control { agents, does, means, control: control.into(), label: document["label"].as_str().unwrap_or_default().into(), inputs, writes, card })
    }

    fn changes(&self, kind: &str, set: &Map<String, Value>) -> bool {
        self.writes.get(kind).is_some_and(|fields| set.keys().all(|f| fields.contains(f)))
    }
}

impl Input {
    /// Reads inputs, each with a name of its own. `lists` says whether one of them may be a list.
    fn list(list: &Value, lists: bool) -> Result<Vec<Input>, String> {
        let mut inputs: Vec<Input> = vec![];
        for input in list.as_array().ok_or("\"inputs\" is a list")? {
            let input = Input::read(input, lists)?;
            if inputs.iter().any(|i| i.name == input.name) {
                return Err(format!("two inputs are called \"{}\"", input.name));
            }
            inputs.push(input);
        }
        Ok(inputs)
    }

    fn read(document: &Value, lists: bool) -> Result<Input, String> {
        let map = closed(document, "an input", &["name", "label", "type", "required", "choices", "of", "most"])?;
        let name = document["name"].as_str().filter(|n| is_input(n)).ok_or("an input's \"name\" is letters, digits and _, a small letter first")?;
        let bad = |what: &str| format!("the input \"{}\": {what}", tame(name).unwrap_or("…"));
        words(&document["label"], "line").map_err(|why| bad(&format!("\"label\" is one plain line ({why})")))?;
        let kind = ["string", "address", "integer", "boolean", "list"].into_iter().find(|k| document["type"] == *k);
        let kind = kind.ok_or_else(|| bad("\"type\" is \"string\", \"address\", \"integer\", \"boolean\" or \"list\""))?;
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
        let items = if kind == "list" {
            if !lists {
                return Err(bad("a list holds no other list"));
            }
            let of = Input::list(map.get("of").unwrap_or(&Value::Null), false).map_err(|why| bad(&format!("\"of\": {why}")))?;
            if of.is_empty() {
                return Err(bad("\"of\" says what each item has"));
            }
            let most = map.get("most").map_or(Some(MAX_ITEMS), |m| m.as_u64().and_then(|m| m.try_into().ok()));
            Some((of, most.filter(|m| (1..=MAX_ITEMS).contains(m)).ok_or_else(|| bad(&format!("\"most\" is 1 to {MAX_ITEMS}")))?))
        } else if map.contains_key("of") || map.contains_key("most") {
            return Err(bad("only a list has \"of\" and \"most\""));
        } else {
            None
        };
        Ok(Input { name: name.into(), label: document["label"].as_str().unwrap_or_default().into(), kind, required, choices, items })
    }

    /// Whether it takes a value; else what is wrong, as the end of a path: empty for the value itself.
    /// What the person typed or pasted themselves is theirs: any text will do, and the app's own rules judge it.
    fn takes(&self, value: &Value, typed: bool) -> Result<(), String> {
        let fine = match (self.kind, &self.choices, &self.items) {
            (_, _, Some((of, most))) => {
                let list = value.as_array().filter(|l| (1..=*most).contains(&l.len())).ok_or(String::new())?;
                for (n, item) in list.iter().enumerate() {
                    let item = item.as_object().ok_or(format!(".{n}"))?;
                    fits(of, item, typed).map_err(|field| format!(".{n}{}", field.map(|f| format!(".{f}")).unwrap_or_default()))?;
                }
                true
            }
            ("string", Some(choices), _) => choices.contains(value),
            ("string" | "address", None, _) if typed => value.is_string(),
            ("string", ..) => check(value, MAX_INPUT, Some(limit("longLines"))).is_ok(),
            ("address", ..) => is_address(value),
            ("integer", ..) => value.as_i64().is_some_and(|n| n.unsigned_abs() <= MAX_WHOLE),
            _ => value.is_boolean(),
        };
        if fine { Ok(()) } else { Err(String::new()) }
    }
}

/// Whether a value looks like an address on the web: `http://` or `https://`, then something that is no path, with no space, nothing
/// that shows as one, and nothing hidden. Whether it is a good one, with a host there is, is for the app to say.
fn is_address(value: &Value) -> bool {
    let rest = value.as_str().and_then(|s| {
        let (scheme, rest) = s.split_once("://")?;
        (scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")).then_some(rest)
    });
    check(value, MAX_ADDRESS, None).is_ok()
        && rest.is_some_and(|r| !r.contains(|c: char| blank(c) || c == '\\') && !r.starts_with(['/', '?', '#']) && !r.is_empty())
}

/// Whether an input is one the control takes; else the field that is wrong, when it can be named.
fn fits(inputs: &[Input], given: &Map<String, Value>, typed: bool) -> Result<(), Option<String>> {
    let names: Vec<&str> = inputs.iter().map(|i| i.name.as_str()).collect();
    if let Some(other) = unknown(given, &names) {
        return Err(tame(other).map(str::to_string));
    }
    for i in inputs {
        match given.get(&i.name) {
            Some(value) => i.takes(value, typed).map_err(|end| Some(format!("{}{end}", i.name)))?,
            None if i.required => return Err(Some(i.name.clone())),
            None => {}
        }
    }
    Ok(())
}

fn schema(inputs: &[Input]) -> Value {
    let field = |i: &Input| {
        let kind = match i.kind {
            "address" => "string",
            "list" => "array",
            other => other,
        };
        let mut field = json!({"type": kind, "description": i.label});
        match (&i.choices, i.kind) {
            (Some(choices), _) => field["enum"] = json!(choices),
            (None, "string") => field["maxLength"] = json!(MAX_INPUT),
            (None, "address") => {
                field["maxLength"] = json!(MAX_ADDRESS);
                field["pattern"] = json!(r"^[Hh][Tt][Tt][Pp][Ss]?://[^\s/?#\\][^\s\\]*$");
            }
            _ => {}
        }
        if let Some((of, most)) = &i.items {
            field["minItems"] = json!(1);
            field["maxItems"] = json!(most);
            field["items"] = schema(of);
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
