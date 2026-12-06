//! Words and pictures for people: validators as text, and the graph of accounts as Mermaid.
//! The picture keeps "both" and "either" as junctions, so two co-owners who must act together
//! look different from two who may act alone (GPT review gap E, 6 Dec 2026).

use crate::model::{AccountId, KeyId, Level, Validator, World};

pub trait Names {
    fn account(&self, a: AccountId) -> String;
    fn key(&self, k: KeyId) -> String;
}

pub fn validator_text(v: &Validator, n: &dyn Names) -> String {
    match v {
        Validator::Key(k) => n.key(*k),
        Validator::Account(a, Level::Use) => n.account(*a),
        Validator::Account(a, l) => format!("{} at {}", n.account(*a), l.name()),
        Validator::Both(x, y) => format!("both({}, {})", validator_text(x, n), validator_text(y, n)),
        Validator::Either(x, y) => format!("either({}, {})", validator_text(x, n), validator_text(y, n)),
        Validator::Anyone => "anyone".into(),
        Validator::Nobody => "nobody".into(),
    }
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
            if label.is_empty() { format!("  {from} --> {into}") } else { format!("  {from} -- \"{}\" --> {into}", esc(label)) }
        };
        match v {
            Validator::Key(k) => {
                self.out.push(format!("  k{k}([\"{}\"])", esc(&self.names.key(*k))));
                self.out.push(arrow(format!("k{k}"), label));
            }
            Validator::Account(a, l) => {
                let lab = if *l == Level::Use { label.to_owned() } else { format!("{label}, through its {}", l.name()) };
                self.out.push(arrow(format!("a{a}"), lab.trim()));
            }
            Validator::Both(x, y) | Validator::Either(x, y) => {
                self.junctions += 1;
                let j = format!("j{}", self.junctions);
                let word = if matches!(v, Validator::Both(..)) { "both" } else { "either" };
                self.out.push(format!("  {j}{{{{\"{word}\"}}}}"));
                self.out.push(arrow(j.clone(), label));
                self.flow(x, &j, "");
                self.flow(y, &j, "");
            }
            Validator::Anyone => {
                self.junctions += 1;
                self.out.push(format!("  any{}((\"anyone\"))", self.junctions));
                self.out.push(arrow(format!("any{}", self.junctions), label));
            }
            Validator::Nobody => {}
        }
    }
}

/// The whole world as a Mermaid flowchart. Accounts are boxes, keys are pills.
pub fn mermaid(w: &World, n: &dyn Names) -> String {
    let mut m = Mermaid { out: vec!["flowchart LR".into()], junctions: 0, names: n };
    for a in w.accounts.keys() {
        m.out.push(format!("  a{a}[\"{}\"]", esc(&n.account(*a))));
    }
    for (a, law) in &w.accounts {
        let into = format!("a{a}");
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
        for g in &law.grants {
            let label = format!("grant: {}{}", g.acts.join(", "), if g.pass_on { " (may pass on)" } else { "" });
            m.flow(&g.holder, &into, &label);
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    m.out.retain(|l| !l.trim_start().starts_with('k') || l.contains("-->") || seen.insert(l.clone()));
    m.out.join("\n")
}
