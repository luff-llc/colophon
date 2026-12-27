//! What stands where two libraries were joined and both say something about one thing.
//!
//! The rule is one sentence: the newest change stands, field by field, whichever library it came from. Records that come
//! in keep the date they were first written, but fold after everything the kept library holds, so an old change from the
//! other library could go over a newer one here. [`Merge`] reads both sides in their order and finds each such place, and
//! the newest word is then said again on top, with the date and the writer it had. Nothing is taken out: the other word
//! stays in the history. Text that both sides wrote is not settled here: both versions are kept for a person.
//!
//! It is worked out from the kept library alone, so a run that was cut short goes on where it stopped, and one that is
//! done finds nothing more to do. What is said again came in with the rest, and goes when the rest is taken back.
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

/// A thing and the part of it that has a head of its own: an episode's `position`, a book's `metadata`.
pub type Place = (String, Cow<'static, str>);

/// One change, of either library.
#[derive(Clone, Copy, Debug)]
pub struct Change<'a> {
    /// Its ID here.
    pub id: &'a str,
    /// Its kind.
    pub kind: &'a str,
    /// What it says, as it is here.
    pub payload: &'a Value,
    /// When it was made, as its writer signed, in milliseconds. `None`: no date, which counts as the oldest.
    pub made_ms: Option<i64>,
    /// The library it came in from. `None`: it was made here, or said again here to settle.
    pub library: Option<&'a str>,
}

/// What a change says, and what it was made on.
#[derive(Clone, Debug, Default)]
pub struct Says {
    /// The heads it names, and what it expects each to be. One that names another version had no effect.
    pub expects: Vec<(Place, Value)>,
    /// Places that have a version from this change on, though it says nothing that two libraries could disagree on.
    pub starts: Vec<Place>,
    /// What a new thing starts with. Where its library had the thing, the change had no effect.
    pub creates: Vec<Place>,
    /// Each field it sets.
    pub sets: Vec<(Place, Cow<'static, str>, Value)>,
}

impl Says {
    /// A change of `fields` of one place, made on the version that `payload` names in `expect`, if it names one.
    pub fn of(object: &str, component: &'static str, payload: &Value, fields: &[&'static str]) -> Self {
        let place = (object.to_owned(), Cow::Borrowed(component));
        Self {
            expects: payload.get("expect").map(|e| (place.clone(), e.clone())).into_iter().collect(),
            sets: fields.iter()
                .filter_map(|field| Some((place.clone(), Cow::Borrowed(*field), payload.get(*field)?.clone())))
                .collect(),
            ..Self::default()
        }
    }
}

/// The parts of which both versions are kept where two libraries changed them on different versions, for a person to pick.
const PICKED: [&str; 3] = ["text", "cell", "plan"];

/// The last word of one library on a field.
#[derive(Clone, Debug)]
struct Last {
    value: Value,
    made_ms: Option<i64>,
    /// Its place in the order of all changes.
    at: usize,
    /// The change that said it.
    id: String,
    /// It names the version it was made on, so it goes over no other unseen.
    based: bool,
}

/// What one library said so far.
#[derive(Clone, Debug, Default)]
pub struct Side {
    fields: BTreeMap<Place, BTreeMap<Cow<'static, str>, Last>>,
    /// The changes that name the version that stands: some modules pass over one that says nothing new.
    heads: BTreeMap<Place, Vec<String>>,
}

impl Side {
    /// What this library last said of a field.
    pub fn get(&self, object: &str, component: &'static str, field: &'static str) -> Option<&Value> {
        Some(&self.fields.get(&(object.to_owned(), Cow::Borrowed(component)))?.get(field)?.value)
    }
}

/// Both libraries' last word on a field.
#[derive(Clone, Debug, PartialEq)]
pub struct Word {
    /// The field.
    pub field: Cow<'static, str>,
    /// The newest word: what is to stand.
    pub newest: Value,
    /// The other side's, if it said anything.
    pub other: Option<Value>,
    /// The newest came in from the other library.
    pub brought: bool,
    /// Both versions are kept, for a person to pick from.
    pub picks: bool,
    /// The change that said the newest word.
    pub said_by: String,
    /// When that was.
    pub made_ms: Option<i64>,
    /// The last change of the other library here.
    pub theirs: String,
}

/// Two libraries' changes, read in their order.
#[derive(Debug, Default)]
pub struct Merge {
    here: Side,
    there: BTreeMap<String, Side>,
    count: usize,
}

impl Merge {
    /// Read the next change. `says` answers for it, given what its own library said before.
    pub fn read(&mut self, change: &Change<'_>, says: impl FnOnce(&Side) -> Option<Says>) {
        self.count += 1;
        let at = self.count;
        let none = Side::default();
        let side = match change.library {
            None => &self.here,
            Some(library) => self.there.get(library).unwrap_or(&none),
        };
        let Some(said) = says(side) else { return };
        // Made on the version its own library had, or on what another brought in and stood here.
        let current = |(place, expects): &(Place, Value)| match expects.as_str() {
            Some(id) => std::iter::once(side).chain(std::iter::once(&self.here)).chain(self.there.values())
                .any(|side| side.heads.get(place).is_some_and(|heads| heads.iter().any(|head| head == id))),
            None => !side.heads.contains_key(place),
        };
        if !said.expects.iter().all(current) || said.creates.iter().any(|place| side.heads.contains_key(place)) {
            return;
        }
        let based = !said.expects.is_empty() || !said.creates.is_empty();
        let side = match change.library {
            None => &mut self.here,
            Some(library) => self.there.entry(library.to_owned()).or_default(),
        };
        let starts: Vec<_> = said.starts.into_iter().chain(said.creates).collect();
        let news: BTreeSet<_> = starts.iter().cloned()
            .chain(said.sets.iter()
                .filter(|(place, field, value)| {
                    side.fields.get(place).and_then(|f| f.get(field)).is_none_or(|last| last.value != *value)
                })
                .map(|(place, ..)| place.clone()))
            .collect();
        for place in starts.into_iter().chain(said.sets.iter().map(|(place, ..)| place.clone())) {
            let heads = side.heads.entry(place.clone()).or_default();
            if news.contains(&place) {
                heads.clear();
            }
            if heads.last().is_none_or(|head| head != change.id) {
                heads.push(change.id.to_owned());
            }
        }
        for (place, field, value) in said.sets {
            let last = Last { value, made_ms: change.made_ms, at, id: change.id.to_owned(), based };
            side.fields.entry(place).or_default().insert(field, last);
        }
    }

    /// Everyone but `source`: this library, and those that came into it.
    fn others<'a>(&'a self, source: &'a str) -> impl Iterator<Item = &'a Side> {
        std::iter::once(&self.here).chain(self.there.iter().filter(move |(library, _)| *library != source).map(|(_, side)| side))
    }

    /// Every place that `source` spoke of since anyone else did, with the newest word on each such field. Of two with one
    /// date the one that was here first stands, so that every device gives the same answer. Not a place that only
    /// `source` ever spoke of: that stands as its own library left it.
    pub fn since(&self, source: &str) -> Vec<(Place, Vec<Word>)> {
        let Some(theirs) = self.there.get(source) else { return Vec::new() };
        let mut out = Vec::new();
        for (place, fields) in &theirs.fields {
            if !self.others(source).any(|side| side.heads.contains_key(place)) {
                continue;
            }
            let words: Vec<_> = fields.iter()
                .filter_map(|(field, last)| {
                    let said = || self.others(source).filter_map(|side| side.fields.get(place)?.get(field));
                    if said().any(|here| here.at > last.at) {
                        return None;
                    }
                    let mut here: Option<&Last> = None;
                    for one in said() {
                        if here.is_none_or(|here| one.made_ms > here.made_ms) {
                            here = Some(one);
                        }
                    }
                    let brought = here.is_none_or(|here| last.made_ms > here.made_ms);
                    let (newest, other) = match here {
                        Some(here) if !brought => (here, Some(last)),
                        _ => (last, here),
                    };
                    Some(Word {
                        field: field.clone(),
                        newest: newest.value.clone(),
                        other: other.map(|last| last.value.clone()),
                        brought,
                        picks: last.based && here.is_some() && PICKED.contains(&place.1.as_ref()),
                        said_by: newest.id.clone(),
                        made_ms: newest.made_ms,
                        theirs: last.id.clone(),
                    })
                })
                .collect();
            if !words.is_empty() {
                out.push((place.clone(), words));
            }
        }
        out
    }
}

/// How many things two libraries both hold, and how they come together.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    /// Things that both hold.
    pub in_both: usize,
    /// Of those, the ones where the kept library's words are the newest.
    pub newest_here: usize,
    /// The ones where the other library's are.
    pub newest_there: usize,
    /// The ones that take some fields from each.
    pub from_each: usize,
    /// Queues that both have: they become one, the newer first.
    pub queues_joined: usize,
    /// Texts written in both, or changed in both: both versions are kept for the person to pick from.
    pub to_pick: usize,
}

/// One field on which two libraries disagree, for a person to look at.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Difference {
    /// The part of the library.
    pub namespace: String,
    /// The kind, for a declared part, or the module's name for this part of the thing.
    pub component: String,
    /// The thing's ID.
    pub id: String,
    /// The field.
    pub field: String,
    /// What stands.
    pub newest: Value,
    /// What the other library said.
    pub other: Value,
    /// Whether what stands came from the other library.
    pub brought: bool,
    /// Neither gives way: both are kept, for the person to pick from.
    pub picks: bool,
}

impl Summary {
    /// Count the places of one part, by the thing each is of, and add up to `room` differences to `shown`. `both` are
    /// the things that both libraries hold in any case.
    pub(crate) fn add(
        &mut self,
        namespace: &str,
        places: &[(Place, Vec<Word>)],
        both: impl IntoIterator<Item = String>,
        shown: &mut Vec<Difference>,
        room: usize,
    ) {
        let mut things: BTreeMap<String, [bool; 2]> = both.into_iter().map(|id| (id, [false; 2])).collect();
        for ((object, component), words) in places {
            // Nothing of either queue gives way, and a queue is not a thing a person holds.
            if component == "queue" {
                self.queues_joined += usize::from(words.iter().any(|word| word.other.as_ref().is_some_and(|o| *o != word.newest)));
                continue;
            }
            for word in words {
                let Some(other) = &word.other else { continue };
                let thing = things.entry(object.clone()).or_default();
                if *other == word.newest {
                    continue;
                }
                if !word.picks {
                    thing[usize::from(word.brought)] = true;
                }
                if shown.len() < room {
                    shown.push(Difference {
                        namespace: namespace.to_owned(),
                        component: component.to_string(),
                        id: object.clone(),
                        field: word.field.to_string(),
                        newest: word.newest.clone(),
                        other: other.clone(),
                        brought: word.brought,
                        picks: word.picks,
                    });
                }
            }
        }
        self.in_both += things.len();
        for sides in things.values() {
            match sides {
                [true, true] => self.from_each += 1,
                [true, false] => self.newest_here += 1,
                [false, true] => self.newest_there += 1,
                [false, false] => {}
            }
        }
    }
}

/// Those of `words` that `now` doesn't say yet, by field.
pub fn unsaid(words: &[Word], now: &Value) -> Map<String, Value> {
    words.iter()
        .filter(|word| now.get(word.field.as_ref()).unwrap_or(&Value::Null) != &word.newest)
        .map(|word| (word.field.to_string(), word.newest.clone()))
        .collect()
}

/// For what a person picks from: the newer word that an older one from the other library went over unseen. `None` where
/// it stands, or where both were kept.
pub fn gone_over<'a>(word: &'a Word, now: &Value) -> Option<&'a Value> {
    (!word.brought && word.other.as_ref() == Some(now) && word.newest != *now).then_some(&word.newest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const THERE: Option<&str> = Some("there");

    /// Read `(id, library, date, value)` as changes of one field, each made on the version `expect` names, if it does.
    fn read(changes: &[(&str, Option<&str>, Option<i64>, Value)]) -> Merge {
        let mut merge = Merge::default();
        for (id, library, made_ms, payload) in changes {
            let change = Change { id, kind: "set", payload, made_ms: *made_ms, library: *library };
            merge.read(&change, |_| Some(Says::of("thing", "part", payload, &["field", "more"])));
        }
        merge
    }

    fn newest(merge: &Merge, field: &str) -> Option<(Value, bool)> {
        let (_, words) = merge.since("there").into_iter().next()?;
        words.into_iter().find(|w| w.field == field).map(|w| (w.newest, w.brought))
    }

    #[test]
    fn the_newest_word_stands_field_by_field() {
        let merge = read(&[
            ("a", None, Some(5), json!({"field": "here", "more": "here"})),
            ("b", THERE, Some(4), json!({"field": "there"})),
            ("c", THERE, Some(6), json!({"more": "there"})),
        ]);
        assert_eq!(newest(&merge, "field"), Some((json!("here"), false)));
        assert_eq!(newest(&merge, "more"), Some((json!("there"), true)));
        // On one date, or none, this library's stands.
        for date in [Some(5), None] {
            let merge = read(&[("a", None, date, json!({"field": "here"})), ("b", THERE, date, json!({"field": "there"}))]);
            assert_eq!(newest(&merge, "field"), Some((json!("here"), false)));
        }
        // A field that only the other says something of is the other's.
        let merge = read(&[("a", None, Some(5), json!({"more": "here"})), ("b", THERE, None, json!({"field": "there"}))]);
        assert_eq!(newest(&merge, "field"), Some((json!("there"), true)));
        // A thing that only the other has stands as it was there.
        assert!(read(&[("b", THERE, Some(4), json!({"field": "there"}))]).since("there").is_empty());
    }

    /// A word said again to settle has the date it had: a later one from the other library is compared with that.
    #[test]
    fn a_word_said_again_keeps_its_date_and_one_said_anew_does_not() {
        let mut changes = vec![
            ("a", None, Some(5), json!({"field": "here"})),
            ("b", THERE, Some(4), json!({"field": "there"})),
            ("settled", None, Some(5), json!({"field": "here"})),
        ];
        assert!(read(&changes).since("there").is_empty(), "settled once is settled");
        changes.push(("c", THERE, Some(50), json!({"field": "later there"})));
        assert_eq!(newest(&read(&changes), "field"), Some((json!("later there"), true)));

        // Someone goes back to the old word after a newer one came in: that is a word of today.
        let changes = [
            ("a", None, Some(5), json!({"field": "here"})),
            ("b", THERE, Some(6), json!({"field": "there"})),
            ("anew", None, Some(100), json!({"field": "here"})),
            ("c", THERE, Some(50), json!({"field": "later there"})),
        ];
        assert_eq!(newest(&read(&changes), "field"), Some((json!("here"), false)));
    }

    /// A change that was refused in its own library says nothing.
    #[test]
    fn one_made_on_another_version_says_nothing() {
        let merge = read(&[
            ("a", None, Some(1), json!({"field": "here"})),
            ("b", THERE, Some(2), json!({"field": "there", "expect": null})),
            ("c", THERE, Some(4), json!({"field": "stale there", "expect": null})),
            ("d", THERE, Some(3), json!({"field": "next there", "expect": "b"})),
        ]);
        assert_eq!(newest(&merge, "field"), Some((json!("next there"), true)));
    }

    /// A library that was itself made from another one: what it holds came in, and is its own all the same.
    #[test]
    fn what_came_in_before_counts_as_this_librarys() {
        let first = Some("first");
        let merge = read(&[("a", first, Some(9), json!({"field": "here"})), ("b", THERE, Some(4), json!({"field": "there"}))]);
        assert_eq!(newest(&merge, "field"), Some((json!("here"), false)));
        let merge = read(&[("a", first, Some(1), json!({"field": "here"})), ("b", THERE, Some(4), json!({"field": "there"}))]);
        let (_, words) = merge.since("there").remove(0);
        assert_eq!((&words[0].newest, &words[0].other, words[0].brought), (&json!("there"), &Some(json!("here")), true));
    }

    /// Making a thing that is there already has no effect in its library, so nothing was made on that version.
    #[test]
    fn a_thing_is_made_once_and_words_that_both_changed_are_picked_from() {
        let mut merge = Merge::default();
        let text = |id, library, made_ms, says: Says| {
            (Change { id, kind: "k", payload: &Value::Null, made_ms: Some(made_ms), library }, says)
        };
        let place: Place = ("note".into(), Cow::Borrowed("text"));
        let made = |value: &str| Says { creates: vec![place.clone()], sets: vec![(place.clone(), "text".into(), json!(value))], ..Says::default() };
        let edited = |value: &str, on: &str| Says { creates: Vec::new(), expects: vec![(place.clone(), json!(on))], ..made(value) };
        for (change, says) in [
            text("a", None, 1, made("here")),
            text("b", THERE, 2, made("there")),
            text("c", THERE, 3, made("made twice")),
            text("d", THERE, 4, edited("on the second", "c")),
            text("e", THERE, 5, edited("last there", "b")),
        ] {
            merge.read(&change, |_| Some(says));
        }
        let (_, words) = merge.since("there").remove(0);
        assert_eq!((&words[0].newest, &words[0].other, words[0].picks), (&json!("last there"), &Some(json!("here")), true));
        let (mut sum, mut shown) = (Summary::default(), Vec::new());
        sum.add("ns", &merge.since("there"), [], &mut shown, 5);
        assert_eq!((sum.in_both, sum.newest_there, shown[0].picks), (1, 0, true));
    }
}
