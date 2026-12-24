//! Words and pictures for people: validators as text, and the graph of accounts as Mermaid.
//! The picture keeps "both" and "either" as junctions, so two co-owners who must act together
//! look different from two who may act alone (GPT review gap E, 6 Dec 2026).

use serde_json::Value;

use crate::file::canonical;
use crate::model::{Level, Validator, World};
use crate::rules::RuleUse;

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
fn word(s: &str) -> String {
    let plain = s.chars().all(|c| c.is_alphanumeric() || "-_.:/+@#%".contains(c));
    if plain && !s.is_empty() && serde_json::from_str::<Value>(s).is_err() {
        s.to_owned()
    } else {
        Value::from(s).to_string()
    }
}

/// "rule hours (from 9, to 17)".
pub fn rule_text(r: &RuleUse, n: &dyn Names) -> String {
    let settings: Vec<String> = r
        .settings()
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| match v {
            Value::String(s) => format!("{} {}", word(k), word(s)),
            v => format!("{} {}", word(k), canonical(v)),
        })
        .collect();
    let name = n.rule(r.digest());
    if settings.is_empty() {
        format!("rule {name}")
    } else {
        format!("rule {name} ({})", settings.join(", "))
    }
}

pub fn validator_text(v: &Validator, n: &dyn Names) -> String {
    match v {
        Validator::Key(k) => n.key(k),
        Validator::Rule(r) => rule_text(r, n),
        Validator::Account(a, Level::Use) => n.account(a),
        Validator::Account(a, l) => format!("{} at {}", n.account(a), l.name()),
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
                g.acts.join(", "),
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
