//! What each change says, and what makes the newest word stand, when two libraries were joined (see
//! [`colophon_core::merge`]). Where someone is in an episode, whether it is finished, a show's settings, a preference and
//! a playlist go by date. The two queues become one: the newer first, then what only the other holds and is not finished.
//! A note's text is only put back where an older edit went over it unseen; where both are kept, a person picks.
use crate::{digest, items, text, PodcastsState};
use colophon_core::merge::{gone_over, unsaid, Change, Place, Says, Side, Word};
use colophon_core::records::canonical;
use serde_json::{json, Value};
use std::borrow::Cow;

const STATE: &str = "stateRevision";
const POSITION: &str = "positionRevision";
/// How many episodes a queue holds.
const QUEUE: usize = 1024;

fn place(object: &str, component: &'static str) -> Place {
    (object.to_owned(), Cow::Borrowed(component))
}

/// The value of a payload without what it was made on.
fn whole(payload: &Value) -> Value {
    let mut value = payload.clone();
    if let Some(fields) = value.as_object_mut() {
        fields.remove("expect");
    }
    value
}

pub(crate) fn says(change: &Change<'_>, side: &Side) -> Option<Says> {
    let p = change.payload;
    let id = text(p, "id");
    let one = |component, fields: &[&'static str]| Some(Says::of(id, component, p, fields));
    match change.kind {
        "setState" => one(STATE, &["consumption"]),
        "position" => {
            // A report of progress never goes back; only its own library's place counts.
            let back = p.get("expect").is_none() && p["seek"] != true
                && side.get(id, POSITION, "seconds").is_some_and(|was| p["seconds"].as_f64() < was.as_f64());
            if back { None } else { one(POSITION, &["seconds"]) }
        }
        "recoverPosition" => {
            let mut out = Says {
                expects: vec![
                    (place(id, POSITION), p["expectedPosition"].clone()),
                    (place(id, STATE), p["expectedState"].clone()),
                ],
                sets: vec![(place(id, POSITION), "seconds".into(), p["seconds"].clone())],
                ..Says::default()
            };
            if p["inProgress"] == true {
                out.sets.push((place(id, STATE), "consumption".into(), "inProgress".into()));
            }
            Some(out)
        }
        "follow" | "unfollow" => {
            let mut out = Says::of(id, "show", p, &["url", "title"]);
            out.sets.push((place(id, "show"), "following".into(), (change.kind == "follow").into()));
            Some(out)
        }
        "editShow" => one("show", &["title", "skipIntro", "skipOutro"]),
        "queue" => Some(Says::of("queue", "queue", p, &["episodes"])),
        "completePlayback" => {
            let mut out = Says { expects: vec![(place("queue", "queue"), p["expect"].clone())], ..Says::default() };
            let mut left = items(&p["baseQueue"]).to_vec();
            for event in items(&p["events"]) {
                let episode = text(event, "episode");
                left.retain(|id| id != episode);
                out.expects.push((place(episode, POSITION), event["expectedPosition"].clone()));
                out.expects.push((place(episode, STATE), event["expectedState"].clone()));
                out.sets.push((place(episode, POSITION), "seconds".into(), event["endSeconds"].clone()));
                out.sets.push((place(episode, STATE), "consumption".into(), "completed".into()));
            }
            out.sets.push((place("queue", "queue"), "episodes".into(), left.into()));
            Some(out)
        }
        "setPreferences" => {
            let mut out = Says::default();
            for one in items(&p["changes"]) {
                let at = place(&crate::validation::preference_key(one), "preference");
                out.expects.push((at.clone(), one["expect"].clone()));
                out.sets.push((at, "value".into(), whole(one)));
            }
            Some(out)
        }
        "savePlaylist" => {
            let mut out = Says::of(id, "playlist", p, &[]);
            out.sets.push((place(id, "playlist"), "playlist".into(), whole(p)));
            Some(out)
        }
        "editNote" => one("text", &["text"]),
        "addNote" => Some(Says { creates: vec![place(id, "text")], sets: vec![(place(id, "text"), "text".into(), p["text"].clone())], ..Says::default() }),
        _ => None,
    }
}

/// Whether nobody goes on with this episode.
fn done(episode: Option<&Value>) -> bool {
    episode.is_some_and(|e| matches!(text(e, "consumption"), "doneEnough" | "completed" | "abandoned"))
}

pub(crate) fn settle(state: &PodcastsState, (object, component): &Place, words: &[Word]) -> Option<(String, Value)> {
    let object = object.as_str();
    let word = words.first()?;
    match component.as_ref() {
        STATE | POSITION => {
            let episode = state.episodes.get(object)?;
            // Compared as numbers: 30 and 30.0 are one place.
            let same = unsaid(words, episode).is_empty()
                || word.newest.as_f64().is_some_and(|s| episode[word.field.as_ref()].as_f64() == Some(s));
            let show = episode["show"].as_str();
            if same || component == STATE && show.is_none() {
                return None;
            }
            let mut p = json!({"id": object, "expect": episode[component.as_ref()], word.field.as_ref(): word.newest});
            if let Some(show) = show {
                p["show"] = show.into();
            }
            if component == POSITION {
                p["seek"] = true.into();
            }
            Some((if component == STATE { "setState" } else { "position" }.into(), p))
        }
        "show" => {
            let show = state.shows.get(object)?;
            let mut p = json!({"id": object, "expect": show["revision"]});
            let mut left = unsaid(words, show);
            if let Some(following) = left.remove("following") {
                if following != true {
                    return Some(("unfollow".into(), p));
                }
                p["url"] = left.remove("url").unwrap_or_else(|| show["url"].clone());
                return Some(("follow".into(), p));
            }
            // Where its feed is comes with a follow, and is not a setting.
            left.remove("url");
            if left.is_empty() {
                return None;
            }
            p.as_object_mut()?.extend(left);
            Some(("editShow".into(), p))
        }
        "queue" => {
            let mut queue = items(&word.newest).to_vec();
            for id in word.other.iter().flat_map(|other| items(other)) {
                if !queue.contains(id) && !done(id.as_str().and_then(|id| state.episodes.get(id))) {
                    queue.push(id.clone());
                }
            }
            queue.truncate(QUEUE);
            (state.queue["episodes"] != json!(queue))
                .then(|| ("queue".into(), json!({"episodes": queue, "expect": state.queue["revision"]})))
        }
        "preference" => {
            let now = state.preferences.get(object).unwrap_or(&Value::Null);
            if now["value"] == word.newest["value"] {
                return None;
            }
            let mut change = word.newest.clone();
            change["expect"] = now["revision"].clone();
            // One ID for one act: the version it follows and what it says.
            let id = digest(&canonical(&change).ok()?);
            Some(("setPreferences".into(), json!({"id": format!("merge-{id}"), "changes": [change]})))
        }
        "playlist" => {
            let now = state.playlists.get(object).unwrap_or(&Value::Null);
            let same = word.newest.as_object()?.iter().all(|(field, value)| now.get(field) == Some(value));
            let mut p = word.newest.clone();
            p["expect"] = now["revision"].clone();
            (!same).then(|| ("savePlaylist".into(), p))
        }
        "text" => {
            // Where the newer text was set aside, both are kept.
            let note = state.notes.get(object).filter(|n| n["deleted"] != true)?;
            let newer = gone_over(word, &note["text"])?;
            Some(("editNote".into(), json!({"id": object, "text": newer, "expect": note["revision"]})))
        }
        _ => None,
    }
}
