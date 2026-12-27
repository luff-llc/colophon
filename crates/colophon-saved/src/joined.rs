//! What each change says, and what makes the newest word stand, when two libraries were joined (see
//! [`colophon_core::merge`]). What someone read, a link's details and tags, their place in it, a feed's folders and a
//! subscription go by date. The two listening queues become one: the newer first, then what only the other holds and is
//! not finished.
use crate::{arr, is_queue, strv, SavedState, STALE_QUEUES};
use colophon_core::merge::{unsaid, Change, Place, Says, Word};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::BTreeSet;

/// How many items a queue holds.
const QUEUE: usize = 200;

pub(crate) fn says(change: &Change<'_>) -> Option<Says> {
    let p = change.payload;
    let id = strv(p, "id");
    let place = |object: &str, component| -> Place { (object.to_owned(), Cow::Borrowed(component)) };
    Some(match change.kind {
        "capture" => Says { creates: vec![place(id, "state"), place(id, "metadata")], ..Says::default() },
        "setState" => {
            let mut out = Says::of(id, "state", p, &["consumption", "retention"]);
            if let Some(state) = p["state"].as_str() {
                out.sets.retain(|(_, field, _)| field != "consumption");
                let consumption = match state {
                    "reading" => "inProgress",
                    "unread" => "notStarted",
                    _ => "completed",
                };
                out.sets.push((place(id, "state"), "consumption".into(), consumption.into()));
            }
            out
        }
        "editMetadata" => {
            let mut out = Says::of(id, "metadata", p, &["title", "creator", "summary", "collection"]);
            if let Some(tags) = p["tags"].as_array() {
                let tags: BTreeSet<_> = tags.iter().filter_map(Value::as_str).map(str::trim).filter(|t| !t.is_empty()).collect();
                out.sets.push((place(id, "metadata"), "tags".into(), json!(tags)));
            }
            out
        }
        "position" => {
            let item = strv(p, "item");
            let mut out = Says::of(item, "position", p, &[]);
            out.sets.push((place(item, "position"), "position".into(), json!({"source": p["source"], "position": p["position"]})));
            out
        }
        "followFeed" | "refreshFeed" | "unfollowFeed" => {
            Says { starts: vec![place(id, "feed")], ..Says::of(id, "feed", p, &[]) }
        }
        "organizeFeed" => Says::of(id, "feed", p, &["folders"]),
        "setMagazineSubscription" => {
            let publication = strv(p, "publication");
            let mut value = p.clone();
            value.as_object_mut()?.remove("expect");
            let mut out = Says::of(publication, "subscription", p, &[]);
            out.sets.push((place(publication, "subscription"), "subscription".into(), value));
            out
        }
        "setQueue" => Says::of("queue", "queue", p, &["items"]),
        _ => return None,
    })
}

pub(crate) fn settle(state: &SavedState, (object, component): &Place, words: &[Word]) -> Option<(String, Value)> {
    let word = words.first()?;
    let live = || state.items.get(object).filter(|i| i.value["deleted"] != true);
    match component.as_ref() {
        "state" | "metadata" => {
            let item = live()?;
            let fields = unsaid(words, &item.value);
            let mut p = json!({"id": object, "expect": item.heads[component.as_ref()]});
            let kind = if component == "state" { "setState" } else { "editMetadata" };
            (!fields.is_empty()).then_some(())?;
            p.as_object_mut()?.extend(fields);
            Some((kind.into(), p))
        }
        "position" => {
            let item = live()?;
            let now = item.position.clone().unwrap_or_default();
            if word.newest["source"] == now["source"] && word.newest["position"] == now["position"] {
                return None;
            }
            Some(("position".into(), json!({"item": object, "source": word.newest["source"],
                "position": word.newest["position"], "expect": item.heads["position"]})))
        }
        "feed" => {
            let feed = &state.feeds.get(object)?.value;
            (feed["followed"] == true && feed["folders"] != word.newest)
                .then(|| ("organizeFeed".into(), json!({"id": object, "folders": word.newest, "expect": feed["revision"]})))
        }
        "subscription" => {
            let now = state.subscriptions.get(object).unwrap_or(&Value::Null);
            let same = word.newest.as_object()?.iter().all(|(field, value)| now.get(field) == Some(value));
            let mut p = word.newest.clone();
            p["expect"] = now["revision"].clone();
            (!same).then(|| ("setMagazineSubscription".into(), p))
        }
        "queue" => {
            let mut queue = arr(&word.newest).to_vec();
            let goes_on = |id: &Value| {
                id.as_str().and_then(|id| state.items.get(id)).is_some_and(|item| {
                    item.value["deleted"] != true
                        && !matches!(strv(&item.value, "consumption"), "doneEnough" | "completed" | "abandoned")
                })
            };
            for id in word.other.iter().flat_map(|other| arr(other)) {
                if !queue.contains(id) && goes_on(id) {
                    queue.push(id.clone());
                }
            }
            queue.truncate(QUEUE);
            // It answers for the orders that were set aside, too.
            let aside: Vec<_> = state.conflicts.iter().filter(|c| is_queue(c)).map(|c| c["operation"].clone()).take(STALE_QUEUES).collect();
            if arr(&state.queue["items"]) == queue && aside.is_empty() {
                return None;
            }
            let mut p = json!({"items": queue, "expect": state.queue["revision"]});
            if !aside.is_empty() {
                p["resolves"] = aside.into();
            }
            Some(("setQueue".into(), p))
        }
        _ => None,
    }
}
