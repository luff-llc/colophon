//! `colophon law`: the constitution's drafting tools over this library's law in force (galley
//! `docs/constitution/`, colophon `docs/colophon-0.7-acts.md`). Show it, draw its graph, check a
//! draft for warnings and preview what a draft would newly allow and refuse, for every key this
//! library knows. Nothing here signs or changes the library: adopting a draft is a law act.
use crate::commands::Reply;
use crate::error::{CliError, CliResult};
use crate::host::{Env, Session};
use colophon_law::file::{law_json, parse_json, parse_law};
use colophon_law::show::{mermaid, validator_text, Names};
use colophon_law::{law_keys, preview_all, warnings, Law, Level, Warning, World};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn usage(s: impl Into<String>) -> CliError {
    CliError::Usage(s.into())
}

fn ok(value: Value, text: String) -> Reply {
    Reply { value, text: Some(text), exit: 0 }
}

/// Labels for keys (the people's names for devices, passkeys and agents) and this library.
struct Labels {
    keys: BTreeMap<String, String>,
    me: String,
}

impl Names for Labels {
    fn account(&self, a: &str) -> String {
        if a == self.me {
            "this library".into()
        } else {
            a.to_owned()
        }
    }
    fn key(&self, k: &str) -> String {
        self.keys.get(k).cloned().unwrap_or_else(|| k.to_owned())
    }
}

/// `law <show|graph|check <file>|preview <file>>`.
pub fn run(env: &mut Env, session: Session, rest: &[String]) -> CliResult<Reply> {
    let _ = env;
    let account = session.engine.account();
    let (me, world) = account.law_world();
    let names = Labels { keys: account.key_labels(), me: me.clone() };
    let law = world
        .law(&me)
        .cloned()
        .ok_or_else(|| CliError::local("this library has no law yet"))?;
    match rest {
        [cmd] if cmd == "show" => Ok(show(&law, &names)),
        [cmd] if cmd == "graph" => {
            let m = mermaid(&world, &names);
            Ok(ok(json!({"mermaid": m}), m))
        }
        [cmd, file] if cmd == "check" || cmd == "preview" => {
            let draft = read_draft(file)?;
            let mut after = world.clone();
            after.accounts.insert(me.clone(), draft.clone());
            if cmd == "check" {
                Ok(check(&after, &me, &names))
            } else {
                Ok(preview(&world, &after, &law, &draft, &me, &names))
            }
        }
        _ => Err(usage("law show | law graph | law check <file> | law preview <file>")),
    }
}

fn read_draft(file: &str) -> CliResult<Law> {
    let text = if file == "-" {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
            .map_err(|e| CliError::local(format!("reading standard input: {e}")))?;
        s
    } else {
        std::fs::read_to_string(file).map_err(|e| CliError::local(format!("reading {file}: {e}")))?
    };
    let v = parse_json(&text).map_err(|e| usage(format!("the draft is not a law file: {}", e.0)))?;
    parse_law(&v).map_err(|e| usage(format!("the draft is not a law file: {}", e.0)))
}

fn show(law: &Law, n: &Labels) -> Reply {
    let mut text = format!("Law at revision {}\n", law.revision);
    for l in Level::ALL {
        text.push_str(&format!("  {:<9} {}\n", l.name(), validator_text(law.validator(l), n)));
    }
    for g in &law.grants {
        text.push_str(&format!(
            "  grant {}: {} may {}{}\n",
            g.id,
            validator_text(&g.holder, n),
            g.acts.join(", "),
            if g.pass_on { " (may pass it on)" } else { "" }
        ));
    }
    if law.amend_delay > 0 {
        text.push_str(&format!("  changes wait {}s; cancel: {}\n", law.amend_delay, validator_text(&law.veto, n)));
    }
    ok(json!({"law": law_json(law)}), text.trim_end().to_owned())
}

fn warning_text(w: &Warning, n: &Labels) -> String {
    match w {
        Warning::GrantToBareKey { grant, key } => {
            format!("grant {grant} is held by the key {} alone: if it is lost, only a change of the rules replaces it", n.key(key))
        }
        Warning::LawFrozen => "nobody could ever change these rules again".into(),
        Warning::LawOpen => "anyone at all could change these rules".into(),
        Warning::NamesMissingAccount(a) => format!("it names {a}, which this library does not know"),
        Warning::VetoOpen => "anyone at all could cancel a waiting change".into(),
        Warning::LockedOut => "no key anywhere could change or recover these rules: you would be locked out".into(),
    }
}

fn check(after: &World, me: &str, n: &Labels) -> Reply {
    let found: Vec<String> = warnings(after, me).iter().map(|w| warning_text(w, n)).collect();
    let text = if found.is_empty() {
        "No warnings.".to_owned()
    } else {
        found.iter().map(|w| format!("- {w}")).collect::<Vec<_>>().join("\n")
    };
    ok(json!({"warnings": found}), text)
}

fn preview(before: &World, after: &World, law: &Law, draft: &Law, me: &str, n: &Labels) -> Reply {
    let mut acts = law.named_acts();
    for a in draft.named_acts() {
        if !acts.contains(&a) {
            acts.push(a);
        }
    }
    let mut keys: Vec<String> = before.accounts.values().chain(after.accounts.values()).flat_map(law_keys).collect();
    keys.sort();
    keys.dedup();
    let mut changes = Vec::new();
    let mut text = String::new();
    for k in &keys {
        for (account, allowed, refused) in preview_all(before, after, std::slice::from_ref(k), &acts) {
            text.push_str(&format!("{} in {}:", n.key(k), n.account(&account)));
            if !allowed.is_empty() {
                text.push_str(&format!(" newly may {}.", allowed.join(", ")));
            }
            if !refused.is_empty() {
                text.push_str(&format!(" may no longer {}.", refused.join(", ")));
            }
            text.push('\n');
            changes.push(json!({"key": k, "label": n.key(k), "account": account, "allowed": allowed, "refused": refused}));
        }
    }
    let asks = validator_text(&law.amend, n);
    text.push_str(&format!("Adopting it needs {asks}."));
    let warned: Vec<String> = warnings(after, me).iter().map(|w| warning_text(w, n)).collect();
    for w in &warned {
        text.push_str(&format!("\nWarning: {w}"));
    }
    ok(json!({"changes": changes, "adoptionNeeds": asks, "warnings": warned}), text)
}
