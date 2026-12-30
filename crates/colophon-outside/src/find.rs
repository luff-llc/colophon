//! The actions that fit what an agent wants to do, from their names and descriptions alone.
//!
//! No model and no network: the same words give the same list everywhere. The agent reads the list and picks.
use crate::service::{Action, Service};
use std::collections::{BTreeMap, BTreeSet};

/// Words that say the same as another, as providers write it.
const SAME: &[(&str, &str)] = &[
    ("add", "create"), ("make", "create"), ("new", "create"), ("open", "create"), ("write", "create"), ("post", "create"), ("send", "create"),
    ("show", "get"), ("read", "get"), ("fetch", "get"), ("see", "get"), ("view", "get"), ("look", "get"), ("retrieve", "get"),
    ("all", "list"), ("every", "list"), ("find", "search"), ("query", "search"),
    ("remove", "delete"), ("trash", "delete"), ("destroy", "delete"),
    ("change", "update"), ("edit", "update"), ("modify", "update"), ("patch", "update"), ("set", "update"), ("rename", "update"),
    ("reply", "comment"), ("answer", "comment"), ("mail", "message"), ("email", "message"),
    ("repository", "repo"), ("pr", "pull"), ("ticket", "issue"), ("bug", "issue"), ("file", "content"),
];
/// Words that say nothing here.
const EMPTY: &[&str] = &["a", "an", "the", "of", "to", "in", "on", "for", "from", "with", "and", "or", "my", "me", "i", "is", "it", "this", "that", "by", "as", "at", "one"];

/// The words of a text, each cut to its stem: `getIssues` is `get` and `issue`.
fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut small = false;
    for c in text.chars().chain([' ']) {
        if (!c.is_alphanumeric() || (c.is_uppercase() && small)) && !word.is_empty() {
            out.push(stem(&word));
            word.clear();
        }
        small = c.is_lowercase();
        if c.is_alphanumeric() {
            word.extend(c.to_lowercase());
        }
    }
    out.retain(|w| !EMPTY.contains(&w.as_str()));
    out
}

fn stem(word: &str) -> String {
    for (end, with) in [("ies", "y"), ("sses", "ss"), ("ing", ""), ("ed", ""), ("s", "")] {
        if let Some(start) = word.strip_suffix(end).filter(|s| s.len() >= 3 && !(end == "s" && s.ends_with(['s', 'u', 'i']))) {
            return format!("{start}{with}");
        }
    }
    word.to_owned()
}

/// The word that stands for all that say the same.
fn same(word: &str) -> String {
    SAME.iter().find(|(w, _)| stem(w) == word).map_or_else(|| word.to_owned(), |(_, s)| stem(s))
}

/// An action, how many words its name has, how much each word says of it, and the very words.
type Row<'a> = (&'a Action, usize, BTreeMap<String, f64>, BTreeSet<String>);

/// The best actions for `want`, the best first; at most `most`.
pub fn find<'a>(service: &'a Service, want: &str, most: usize) -> Vec<&'a Action> {
    // Asked for by its name, it is the one.
    if let Some(a) = service.action(want.trim()) {
        return vec![a];
    }
    let wanted: BTreeSet<String> = words(want).into_iter().collect();
    // Each word of an action, with how much it says of it there: 4 in the name, 3 in the title, 1 elsewhere. A word counts
    // under the one that stands for it, and a little more when it is the very word.
    let rows: Vec<Row> = service.actions.values().map(|a| {
        let (mut says, mut very) = (BTreeMap::new(), BTreeSet::new());
        let mut length = 0;
        for (text, much) in [(&a.name, 4.0), (&a.title, 3.0), (&format!("{} {}", a.about, a.path), 1.0)] {
            let list = words(text);
            if much > 3.5 {
                length = list.iter().collect::<BTreeSet<_>>().len();
            }
            for w in list {
                says.entry(same(&w)).or_insert(much);
                very.insert(w);
            }
        }
        (a, length, says, very)
    }).collect();
    // A word that few actions have says more than one that many do.
    let mut common: BTreeMap<&str, usize> = BTreeMap::new();
    for w in rows.iter().flat_map(|(_, _, says, _)| says.keys()) {
        *common.entry(w).or_default() += 1;
    }
    let rare = |w: &str| (1.0 + rows.len() as f64 / (1 + common.get(w).copied().unwrap_or(0)) as f64).ln();
    let mut scored: Vec<(f64, &Action)> = rows.iter().filter_map(|(a, length, says, very)| {
        let score: f64 = wanted.iter().map(|w| {
            let one = same(w);
            says.get(&one).map_or(0.0, |much| much * rare(&one) * if very.contains(w) { 1.2 } else { 1.0 })
        }).sum();
        // Of two that fit as well, the one that is about less.
        (score > 0.0).then(|| (score / (1.0 + 0.06 * *length as f64), *a))
    }).collect();
    scored.sort_by(|(x, a), (y, b)| y.total_cmp(x).then_with(|| a.name.cmp(&b.name)));
    scored.into_iter().take(most).map(|(_, a)| a).collect()
}
