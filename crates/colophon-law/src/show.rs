//! Words and pictures for people: validators as text, and the graph of accounts as Mermaid.
//! The picture keeps "both" and "either" as junctions, so two co-owners who must act together
//! look different from two who may act alone (GPT review gap E, 6 Dec 2026).

use serde_json::Value;

use crate::evidence::canonical;
use crate::file::grant_json;
use crate::model::{Grant, Law, Level, Validator, World};
use crate::modules::installed::Module;
use crate::store::short;
use crate::rules::{RuleUse, DOORS, LEAVING, UNLISTED};

/// How ids are shown. Ids are names already; a surface may still show them differently.
pub trait Names {
    fn account(&self, a: &str) -> String {
        a.to_owned()
    }
    fn key(&self, k: &str) -> String {
        k.to_owned()
    }
    fn rule(&self, digest: &str) -> String {
        digest.to_owned()
    }
}

/// Show every id as itself.
pub struct Plain;
impl Names for Plain {}

/// A string as it is, unless that could be read as something else.
pub fn word(s: &str) -> String {
    let plain = s.chars().all(|c| c.is_alphanumeric() || "-_.:/+@#%".contains(c));
    if plain && !s.is_empty() && serde_json::from_str::<Value>(s).is_err() {
        s.to_owned()
    } else {
        Value::from(s).to_string()
    }
}

/// "rule hours (from 9, to 17)".
pub fn rule_text(r: &RuleUse, n: &dyn Names) -> String {
    format!("rule {}", set_text(&n.rule(r.digest()), r.settings()))
}

/// "hours (from 9, to 17)": something and what it is set to.
pub fn set_text(name: &str, settings: &Value) -> String {
    let settings: Vec<String> = settings
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| match v {
            Value::String(s) => format!("{} {}", word(k), word(s)),
            v => format!("{} {}", word(k), canonical(v)),
        })
        .collect();
    if settings.is_empty() {
        name.to_owned()
    } else {
        format!("{name} ({})", settings.join(", "))
    }
}

/// A name in a description of who may do something. One that would read as another part of the
/// description says what it is, in quotes.
fn told_apart(what: &str, name: String) -> String {
    let taken = ["", "anyone", "nobody"].contains(&name.as_str())
        || ["rule ", "at least ", "key ", "account "].iter().any(|p| name.starts_with(p))
        || name.contains(" at ")
        || name.contains(['(', ')', ',', '"']);
    if taken { format!("{what} {}", Value::from(name)) } else { name }
}

/// A key, by the name someone gave it or by its own. It says that it is a key, since an account may
/// be called the same.
pub fn key_text(k: &str, n: &dyn Names) -> String {
    let name = n.key(k);
    let told = if name == k { word(k) } else { told_apart("", name) };
    format!("key {}", told.trim_start())
}

/// Acts as a list. One whose name would read as several, or as none, is quoted.
pub fn acts_text(acts: &[String]) -> String {
    let told: Vec<String> = acts.iter().map(|a| act_text(a)).collect();
    if told.is_empty() { "nothing".to_owned() } else { told.join(", ") }
}

pub fn validator_text(v: &Validator, n: &dyn Names) -> String {
    match v {
        Validator::Key(k) => key_text(k, n),
        Validator::Rule(r) => rule_text(r, n),
        Validator::Account(a, Level::Use) => told_apart("account", n.account(a)),
        Validator::Account(a, l) => format!("{} at {}", told_apart("account", n.account(a)), l.name()),
        Validator::Both(x, y) => {
            format!("both({}, {})", validator_text(x, n), validator_text(y, n))
        }
        Validator::Either(x, y) => {
            format!("either({}, {})", validator_text(x, n), validator_text(y, n))
        }
        Validator::Anyone => "anyone".into(),
        Validator::Nobody => "nobody".into(),
        Validator::AtLeast(k, vs) => format!(
            "at least {k} of ({})",
            vs.iter()
                .map(|v| validator_text(v, n))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// What a grant gives beyond its acts, in words.
pub fn powers(reach: Level, pass_on: bool) -> String {
    let mut out = vec![];
    if reach != Level::Use {
        out.push("sensitive acts too");
    }
    if pass_on {
        out.push("may pass it on");
    }
    if out.is_empty() {
        String::new()
    } else {
        format!(" ({})", out.join(", "))
    }
}

/// What a module brings, and what it asks for.
pub fn module_text(m: &Module) -> String {
    let mut out = format!("{} ({}): {}\n", m.called(), short(&m.digest), m.about);
    for ns in m.kinds.keys() {
        out += &format!("  keeps records in {ns}\n");
    }
    for (name, t) in &m.translations {
        let end = |side: &str| {
            let part = |name: &str| t[side][name].as_str().unwrap_or("?").to_owned();
            format!("{}/{}", part("namespace"), part("kind"))
        };
        out += &format!("  brings the translation {name:?} of {:?} to {:?}\n", end("from"), end("to"));
    }
    if m.agent.is_some() {
        out += "  brings what its agent is told (see its \"agent\")\n";
    }
    for (name, rule) in &m.rules {
        #[cfg(feature = "cedar")]
        let readable = rule
            .check()
            .map_or_else(|e| format!(", which cannot be run here: {e}"), |()| String::new());
        #[cfg(not(feature = "cedar"))]
        let readable = ", which cannot be run here";
        out += &format!("  brings the rule {name} ({}){readable}\n", short(rule.digest()));
    }
    for ask in &m.asks {
        let held = if ask.rules.is_empty() {
            String::new()
        } else {
            let rules = ask.rules.iter().map(|(name, settings)| set_text(name, settings));
            format!(", held to {}", rules.collect::<Vec<_>>().join(" and "))
        };
        let more = powers(ask.reach, ask.pass_on);
        out += &format!("  asks to do {}{more}{held}\n", acts_text(&ask.acts));
    }
    out
}

/// A Mermaid node id from any name: only letters and digits survive, plus a short digest so
/// two names never share a node.
fn node_id(prefix: &str, name: &str) -> String {
    let clean: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(24)
        .collect();
    let d = crate::evidence::digest(name.as_bytes());
    format!("{prefix}_{clean}_{}", &d[..6])
}

fn esc(s: &str) -> String {
    s.replace('"', "'")
}

struct Mermaid<'a> {
    out: Vec<String>,
    junctions: usize,
    names: &'a dyn Names,
}

impl Mermaid<'_> {
    /// Draw `v` flowing into node `into` with `label`. Returns nothing; adds lines.
    fn flow(&mut self, v: &Validator, into: &str, label: &str) {
        let arrow = |from: String, label: &str| {
            if label.is_empty() {
                format!("  {from} --> {into}")
            } else {
                format!("  {from} -- \"{}\" --> {into}", esc(label))
            }
        };
        match v {
            Validator::Key(k) => {
                let id = node_id("k", k);
                self.out
                    .push(format!("  {id}([\"{}\"])", esc(&self.names.key(k))));
                self.out.push(arrow(id, label));
            }
            Validator::Rule(r) => {
                let id = node_id("r", r.voice());
                let text = rule_text(r, self.names);
                self.out.push(format!("  {id}{{{{\"{}\"}}}}", esc(&text)));
                self.out.push(arrow(id, label));
            }
            Validator::Account(a, l) => {
                let lab = if *l == Level::Use || label == l.name() {
                    label.to_owned()
                } else {
                    format!("{label}, as its {}", l.name())
                };
                self.out.push(arrow(node_id("a", a), lab.trim()));
            }
            Validator::Both(x, y) | Validator::Either(x, y) => {
                self.junctions += 1;
                let j = format!("j{}", self.junctions);
                let word = if matches!(v, Validator::Both(..)) {
                    "both"
                } else {
                    "either"
                };
                self.out.push(format!("  {j}{{{{\"{word}\"}}}}"));
                self.out.push(arrow(j.clone(), label));
                self.flow(x, &j, "");
                self.flow(y, &j, "");
            }
            Validator::Anyone => {
                self.junctions += 1;
                self.out
                    .push(format!("  any{}((\"anyone\"))", self.junctions));
                self.out
                    .push(arrow(format!("any{}", self.junctions), label));
            }
            Validator::Nobody => {}
            Validator::AtLeast(k, vs) => {
                self.junctions += 1;
                let j = format!("j{}", self.junctions);
                self.out
                    .push(format!("  {j}{{{{\"at least {k} of {}\"}}}}", vs.len()));
                self.out.push(arrow(j.clone(), label));
                for v in vs {
                    self.flow(v, &j, "");
                }
            }
        }
    }
}

/// The whole world as a Mermaid flowchart. Accounts are boxes, keys are pills.
pub fn mermaid(w: &World, n: &dyn Names) -> String {
    let mut m = Mermaid {
        out: vec!["flowchart TB".into()],
        junctions: 0,
        names: n,
    };
    for a in w.accounts.keys() {
        m.out
            .push(format!("  {}[\"{}\"]", node_id("a", a), esc(&n.account(a))));
    }
    for (a, law) in &w.accounts {
        let into = node_id("a", a);
        // Levels held by the same validator are drawn once.
        let mut groups: Vec<(Vec<&str>, &Validator)> = vec![];
        for l in Level::ALL {
            let v = law.validator(l);
            match groups.iter_mut().find(|(_, g)| *g == v) {
                Some((names, _)) => names.push(l.name()),
                None => groups.push((vec![l.name()], v)),
            }
        }
        for (levels, v) in groups {
            m.flow(v, &into, &levels.join(", "));
        }
        if law.can_change() {
            m.flow(&law.veto, &into, "may cancel a change");
            m.flow(&law.recovery, &into, "may recover it");
        }
        for g in &law.grants {
            let label = format!(
                "grant: {}{}",
                acts_text(&g.acts),
                if g.pass_on { " (may pass on)" } else { "" }
            );
            m.flow(&g.holder, &into, &label);
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    m.out.retain(|l| {
        let drawn_once = ["k_", "r_"].iter().any(|p| l.trim_start().starts_with(p));
        !drawn_once || l.contains("-->") || seen.insert(l.clone())
    });
    m.out.join("\n")
}

/// An act as a preview names it: one with an empty name shows as such.
pub fn act_text(act: &str) -> String {
    let ours = act == UNLISTED || act == LEAVING || DOORS.contains(&act);
    let taken = act == "nothing" || act == "none";
    if ours { act.to_owned() } else if taken { Value::from(act).to_string() } else { word(act) }
}

/// What was edited in this law, line by line, where a list of who may do what would not tell: the
/// level of an act, each field of a grant, the order in which grants pay, and the waits.
pub fn edits(old: &Law, new: &Law, n: &dyn Names) -> Vec<String> {
    let mut out = vec![];
    let mut acts = old.named_acts();
    acts.extend(new.named_acts());
    acts.sort();
    acts.dedup();
    for act in acts {
        let (was, is) = (old.level_of(&act), new.level_of(&act));
        if was != is {
            out.push(format!("{}: {} level becomes {}", act_text(&act), was.name(), is.name()));
        }
    }
    let (was, is) = (old.default_level, new.default_level);
    if was != is {
        out.push(format!("acts not listed: {} level becomes {}", was.name(), is.name()));
    }
    let field = |g: &Grant, name: &str| match name {
        // an account may be called what a key is called
        "holder" => canonical(&crate::file::validator_json(&g.holder)),
        _ => grant_json(g).get(name).map_or("none".to_owned(), canonical),
    };
    let kept: Vec<(&Grant, &Grant)> = old
        .grants
        .iter()
        .filter_map(|o| Some((o, new.grants.iter().find(|g| g.id == o.id)?)))
        .collect();
    for (o, g) in &kept {
        for name in ["holder", "acts", "passOn", "reach", "expires", "cap", "budget"] {
            let (was, is, id) = (field(o, name), field(g, name), word(&g.id));
            if was == is {
                continue;
            }
            let [a, b] = [&o.holder, &g.holder].map(|v| validator_text(v, n));
            let (was, is) = if name == "holder" && a != b { (a, b) } else { (was, is) };
            out.push(format!("grant {id}: {name} {was} becomes {is}"));
        }
    }
    let order = |law: &Law| {
        let ids: Vec<String> = law.grants.iter().map(|g| word(&g.id)).collect();
        if ids.is_empty() { "no grant".to_owned() } else { ids.join(", ") }
    };
    let (was, is) = (order(old), order(new));
    if was != is {
        out.push(format!("the grants, first to pay first, are {is}; before, {was}"));
    }
    if old.install(new).can_change() {
        for (what, was, is) in [
            ("a change", old.amend_delay, new.amend_delay),
            ("a recovery", old.recovery_delay, new.recovery_delay),
        ] {
            if was != is {
                out.push(format!("{what} waits {is}s, not {was}s"));
            }
        }
        if old.prove_new_keys != new.prove_new_keys {
            let is = if new.prove_new_keys { "must" } else { "need not" };
            out.push(format!("new keys {is} prove that they are held"));
        }
    }
    out
}
