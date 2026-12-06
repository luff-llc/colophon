//! `law`: every act is one command.
//!
//! ```text
//! law init
//! law account new mike                         # a silent device key, nothing asked
//! law account new taupe --kind app
//! law grant mike taupe recordListening,readHistory --as mike
//! law check mike recordListening --as taupe
//! law draft mike mike.json ; edit ; law preview mike mike.json ; law adopt mike mike.json --as mike
//! law graph --mermaid
//! ```
//!
//! The world lives in `$LAW_HOME` (default `~/.law`). Answers come from the depth-free checker
//! (`exact.rs`); the Lean model is adopting the same answer.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use colophon_law::evidence::Statement;
use colophon_law::exact::Speakers;
use colophon_law::file::{law_json, read_law, write_law, FileError};
use colophon_law::model::{AccountId, Because, Grant, KeyId, Law, Level, Validator, World};
use colophon_law::show::{mermaid, validator_text, Names};
use colophon_law::store::Store;

const HELP: &str = "law: the account constitution, one command per act

Acts on the world (no law needed):
  law init                                   start a world in $LAW_HOME (default ~/.law)
  law account new NAME [--kind K] [--owner A]... [--joint] [--through LEVEL]
                                             make an account. It always gets one silent device
                                             key for ordinary use. With no owner it governs
                                             itself. With owners, its sensitive and amend levels
                                             pass through them, as each owner speaks at LEVEL
                                             (default use). --joint: all owners together;
                                             default: any one of them
  law key new ACCOUNT [--label L]            make another key on this device (in no law yet)

Use (asks the target's law):
  law check TARGET ACT --as WHO              would this be permitted, and why
  law do TARGET ACT --as WHO                 do it: check, sign, and record evidence

Amend (each is a change of TARGET's law, checked under the law in force, previewed first):
  law grant TARGET HOLDER ACT[,ACT] [--pass-on] --as WHO
  law revoke TARGET HOLDER --as WHO          remove every grant to HOLDER
  law level TARGET ACT use|sensitive|amend --as WHO
  law adopt TARGET FILE --as WHO             adopt a drafted law file

Read:
  law show [ACCOUNT]                         an account's law, in words and as its file
  law draft TARGET [FILE]                    write TARGET's law to a file to edit
  law preview TARGET FILE                    what FILE would newly allow and refuse, per key
  law graph [--mermaid]                      the web of accounts
  law evidence [--verify]                    the signed log of acts

WHO is a key label, key:N, or an account name (every key this device made for it).
HOLDER is an account name, a key label, or key:N.";

struct Args {
    pos: Vec<String>,
    flags: BTreeMap<String, Vec<String>>,
}

const SWITCHES: [&str; 4] = ["--pass-on", "--joint", "--mermaid", "--verify"];

fn parse_args() -> Args {
    let mut pos = vec![];
    let mut flags: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        if SWITCHES.contains(&a.as_str()) {
            flags.entry(a).or_default().push(String::new());
        } else if a.starts_with("--") {
            let v = it.next().unwrap_or_default();
            flags.entry(a).or_default().push(v);
        } else {
            pos.push(a);
        }
    }
    Args { pos, flags }
}

impl Args {
    fn flag(&self, k: &str) -> Option<&str> {
        self.flags.get(k).and_then(|v| v.first()).map(String::as_str)
    }
    fn has(&self, k: &str) -> bool {
        self.flags.contains_key(k)
    }
    fn who(&self) -> Result<&str, FileError> {
        self.flag("--as").ok_or_else(|| FileError("say who is acting with --as".into()))
    }
}

struct StoreNames<'a>(&'a Store);

impl Names for StoreNames<'_> {
    fn account(&self, a: AccountId) -> String {
        self.0.account_name(a)
    }
    fn key(&self, k: KeyId) -> String {
        self.0.key_name(k)
    }
}

fn home() -> PathBuf {
    if let Some(d) = std::env::var_os("LAW_HOME") {
        return PathBuf::from(d);
    }
    let base = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
    base.join(".law")
}

fn holder(s: &Store, spec: &str) -> Result<Validator, FileError> {
    if let Some(n) = spec.strip_prefix("key:") {
        return Ok(Validator::Key(n.parse().map_err(|_| FileError(format!("bad key \"{spec}\"")))?));
    }
    if let Some((id, _)) = s.keys.iter().find(|(_, k)| k.label == spec) {
        return Ok(Validator::Key(*id));
    }
    Ok(Validator::Account(s.account(spec)?, Level::Use))
}

fn because_text(s: &Store, law: &Law, b: &Because) -> String {
    match b {
        Because::Level(l) => format!("speaks at the {} level ({})", l.name(), validator_text(law.validator(*l), &StoreNames(s))),
        Because::Grant(i) => format!("holds grant {} ({})", law.grants[*i].id, validator_text(&law.grants[*i].holder, &StoreNames(s))),
    }
}

fn refusal_text(s: &Store, law: &Law, act: &str) -> String {
    let l = law.level_of(act);
    let tail = if l == Level::Amend { "grants never reach the amend level" } else { "no grant for it is held" };
    format!("{act} is at the {} level; its law asks for {}, and {tail}", l.name(), validator_text(law.validator(l), &StoreNames(s)))
}

fn exact_newly(before: &World, after: &World, keys: &[KeyId], t: AccountId, acts: &[String]) -> (Vec<String>, Vec<String>) {
    let mut allowed = vec![];
    let mut refused = vec![];
    for a in acts {
        let (b, n) = (colophon_law::model::permits(before, keys, t, a), colophon_law::model::permits(after, keys, t, a));
        if n && !b {
            allowed.push(a.clone());
        }
        if b && !n {
            refused.push(a.clone());
        }
    }
    (allowed, refused)
}

/// The preview: for every key in the world, what the new law would newly allow or refuse on the
/// target, over every act either law names.
fn preview(s: &Store, target: AccountId, new_law: &Law) -> Vec<String> {
    let before = &s.world;
    let mut after = s.world.clone();
    after.accounts.insert(target, new_law.clone());
    let mut acts = before.law(target).map(Law::named_acts).unwrap_or_default();
    for a in new_law.named_acts() {
        if !acts.contains(&a) {
            acts.push(a);
        }
    }
    let mut lines = vec![];
    for k in s.keys.keys() {
        let (allowed, refused) = exact_newly(before, &after, &[*k], target, &acts);
        let amend_before = Speakers::compute(before, &[*k]).speaks(&[*k], &before.law(target).map_or(Validator::Nobody, |l| l.amend.clone()));
        let amend_after = Speakers::compute(&after, &[*k]).speaks(&[*k], &new_law.amend);
        let mut parts = vec![];
        if !allowed.is_empty() {
            parts.push(format!("newly allowed: {}", allowed.join(", ")));
        }
        if !refused.is_empty() {
            parts.push(format!("newly refused: {}", refused.join(", ")));
        }
        if amend_after && !amend_before {
            parts.push("gains the power to change this law".into());
        }
        if amend_before && !amend_after {
            parts.push("loses the power to change this law".into());
        }
        if !parts.is_empty() {
            lines.push(format!("  {}: {}", s.key_name(*k), parts.join("; ")));
        }
    }
    if lines.is_empty() {
        lines.push("  no key gains or loses anything".into());
    }
    lines
}

/// Every change of law goes through here: preview, check under the law in force, record, save.
fn amend_with(s: &mut Store, target: AccountId, new_law: Law, who: &str, act: &str) -> Result<(), FileError> {
    let keys = s.speakers(who)?;
    let old = s.world.law(target).cloned().ok_or_else(|| FileError("no such account".into()))?;
    println!("Preview of {act} on {}:", s.account_name(target));
    for l in preview(s, target, &new_law) {
        println!("{l}");
    }
    let revision = s.accounts[&target].revision;
    let ok = Speakers::compute(&s.world, &keys).speaks(&keys, &old.amend);
    let st = Statement { target, act: act.into(), revision };
    if !ok {
        let why = format!("changing this law asks for {}", validator_text(&old.amend, &StoreNames(s)));
        s.record(st, &keys, false, why.clone())?;
        return Err(FileError(format!("refused: {why}")));
    }
    let e = s.record(st, &keys, true, format!("speaks at the amend level ({})", validator_text(&old.amend, &StoreNames(s))))?;
    s.world.accounts.insert(target, new_law);
    if let Some(info) = s.accounts.get_mut(&target) {
        info.revision += 1;
    }
    s.save()?;
    println!("Adopted. {} is now at revision {} (evidence #{}).", s.account_name(target), revision + 1, e.seq);
    Ok(())
}

fn show(s: &Store, id: AccountId) {
    let Some(law) = s.world.law(id) else { return };
    let info = &s.accounts[&id];
    let n = StoreNames(s);
    println!("{} (account {id}, {}, revision {})", info.name, info.kind, info.revision);
    for l in Level::ALL {
        println!("  {:<9} {}", l.name(), validator_text(law.validator(l), &n));
    }
    if !law.levels.is_empty() {
        let lv: Vec<String> = law.levels.iter().map(|(a, l)| format!("{a}={}", l.name())).collect();
        println!("  levels    {} (anything else: {})", lv.join(", "), law.default_level.name());
    }
    for g in &law.grants {
        let i = g.id - 1;
        println!("  grant {}   {} may {}{}", i + 1, validator_text(&g.holder, &n), g.acts.join(", "), if g.pass_on { ", and may pass it on" } else { "" });
    }
}

fn run(a: &Args) -> Result<(), FileError> {
    let dir = a.flag("--dir").map_or_else(home, PathBuf::from);
    let cmd: Vec<&str> = a.pos.iter().map(String::as_str).collect();
    match cmd.as_slice() {
        [] | ["help"] => println!("{HELP}"),
        ["init"] => {
            Store::init(&dir)?;
            println!("A new world in {}.", dir.display());
        }
        ["account", "new", name] => {
            let mut s = Store::open(&dir)?;
            if s.account(name).is_ok() {
                return Err(FileError(format!("\"{name}\" already exists")));
            }
            let kind = a.flag("--kind").unwrap_or("person").to_owned();
            let owners: Vec<AccountId> = a.flags.get("--owner").into_iter().flatten().map(|o| s.account(o)).collect::<Result<_, _>>()?;
            let id = s.next_account();
            let key = s.new_key(&format!("{name}-device"), id)?;
            let owner_level = match a.flag("--through") {
                None => Level::Use,
                Some(l) => Level::from_name(l).ok_or_else(|| FileError(format!("unknown level \"{l}\"")))?,
            };
            let through = |_lvl: Level| {
                let mut v: Option<Validator> = None;
                for o in &owners {
                    let leaf = Validator::Account(*o, owner_level);
                    v = Some(match v {
                        None => leaf,
                        Some(prev) if a.has("--joint") => Validator::both(prev, leaf),
                        Some(prev) => Validator::either(prev, leaf),
                    });
                }
                v
            };
            let law = match (through(Level::Sensitive), through(Level::Amend)) {
                (Some(sens), Some(am)) => Law { sensitive: sens, amend: am, ..Law::single(Validator::Key(key)) },
                _ => Law::single(Validator::Key(key)),
            };
            let made = s.add_account(name, &kind, law);
            debug_assert_eq!(made, id);
            s.save()?;
            println!("{name} exists (account {id}). This device holds its key {name}-device; nothing was asked.");
            show(&s, id);
        }
        ["account", "list"] | ["accounts"] => {
            let s = Store::open(&dir)?;
            for id in s.world.accounts.keys() {
                show(&s, *id);
            }
        }
        ["key", "new", acct] => {
            let mut s = Store::open(&dir)?;
            let id = s.account(acct)?;
            let n = s.keys.values().filter(|k| k.made_for == id).count() + 1;
            let label = a.flag("--label").map_or_else(|| format!("{}-key{n}", s.account_name(id)), str::to_owned);
            let k = s.new_key(&label, id)?;
            s.save()?;
            println!("Made {label} (key:{k}) on this device. It speaks for nothing until a law names it.");
        }
        ["show"] => {
            let s = Store::open(&dir)?;
            for id in s.world.accounts.keys() {
                show(&s, *id);
            }
        }
        ["show", acct] => {
            let s = Store::open(&dir)?;
            let id = s.account(acct)?;
            show(&s, id);
            if let Some(l) = s.world.law(id) {
                println!("\n{}", write_law(l));
            }
        }
        [verb @ ("check" | "do"), target, act] => {
            let s = Store::open(&dir)?;
            let t = s.account(target)?;
            let keys = s.speakers(a.who()?)?;
            let law = s.world.law(t).cloned().ok_or_else(|| FileError("no such account".into()))?;
            let answer = colophon_law::model::permits_because(&s.world, &keys, t, act);
            let why = match &answer {
                Some(b) => because_text(&s, &law, b),
                None => refusal_text(&s, &law, act),
            };
            if *verb == "do" {
                let st = Statement { target: t, act: (*act).into(), revision: s.accounts[&t].revision };
                let e = s.record(st, &keys, answer.is_some(), why.clone())?;
                println!("{} {act} on {}: {why} (evidence #{})", if answer.is_some() { "Done:" } else { "Refused:" }, s.account_name(t), e.seq);
            } else {
                println!("{} {act} on {}: {why}", if answer.is_some() { "Permitted:" } else { "Refused:" }, s.account_name(t));
            }
            if answer.is_none() {
                return Err(FileError(String::new()));
            }
        }
        ["grant", target, hold, acts] => {
            let mut s = Store::open(&dir)?;
            let t = s.account(target)?;
            let mut law = s.world.law(t).cloned().ok_or_else(|| FileError("no such account".into()))?;
            // A grant's id is the revision that creates it, so an id is never reused and a link
            // to a revoked grant can never come back to life by accident.
            let id = s.accounts[&t].revision;
            law.grants.push(Grant { id, holder: holder(&s, hold)?, acts: acts.split(',').map(str::to_owned).collect(), pass_on: a.has("--pass-on"), expires: None });
            amend_with(&mut s, t, law, a.who()?, "grant")?;
        }
        ["revoke", target, hold] => {
            let mut s = Store::open(&dir)?;
            let t = s.account(target)?;
            let h = holder(&s, hold)?;
            let mut law = s.world.law(t).cloned().ok_or_else(|| FileError("no such account".into()))?;
            let before = law.grants.len();
            law.grants.retain(|g| g.holder != h);
            if law.grants.len() == before {
                return Err(FileError(format!("{} holds no grant on {target}", hold)));
            }
            amend_with(&mut s, t, law, a.who()?, "revoke")?;
        }
        ["level", target, act, lvl] => {
            let mut s = Store::open(&dir)?;
            let t = s.account(target)?;
            let l = Level::from_name(lvl).ok_or_else(|| FileError(format!("unknown level \"{lvl}\": use, sensitive or amend")))?;
            let mut law = s.world.law(t).cloned().ok_or_else(|| FileError("no such account".into()))?;
            law.levels.insert((*act).into(), l);
            amend_with(&mut s, t, law, a.who()?, "level")?;
        }
        ["draft", target, rest @ ..] => {
            let s = Store::open(&dir)?;
            let t = s.account(target)?;
            let text = write_law(s.world.law(t).ok_or_else(|| FileError("no such account".into()))?);
            match rest.first() {
                Some(path) => {
                    std::fs::write(path, text + "\n").map_err(|e| FileError(e.to_string()))?;
                    println!("Wrote {}'s law to {path}. Edit it, then `law preview {target} {path}`.", s.account_name(t));
                }
                None => println!("{text}"),
            }
        }
        ["preview", target, path] => {
            let s = Store::open(&dir)?;
            let t = s.account(target)?;
            let new_law = read_law(&std::fs::read_to_string(path).map_err(|e| FileError(e.to_string()))?)?;
            println!("If {} adopted {path}:", s.account_name(t));
            for l in preview(&s, t, &new_law) {
                println!("{l}");
            }
            let old = s.world.law(t).map_or(Validator::Nobody, |l| l.amend.clone());
            println!("Adopting it asks for {}.", validator_text(&old, &StoreNames(&s)));
        }
        ["adopt", target, path] => {
            let mut s = Store::open(&dir)?;
            let t = s.account(target)?;
            let new_law = read_law(&std::fs::read_to_string(path).map_err(|e| FileError(e.to_string()))?)?;
            amend_with(&mut s, t, new_law, a.who()?, "adopt")?;
        }
        ["graph"] => {
            let s = Store::open(&dir)?;
            if a.has("--mermaid") {
                println!("{}", mermaid(&s.world, &StoreNames(&s)));
            } else {
                for e in colophon_law::model::graph(&s.world, &s.world.accounts.keys().copied().collect::<Vec<_>>()) {
                    let src = match e.source {
                        colophon_law::model::Source::Key(k) => s.key_name(k),
                        colophon_law::model::Source::Account(x, Level::Use) => s.account_name(x),
                        colophon_law::model::Source::Account(x, l) => format!("{} at {}", s.account_name(x), l.name()),
                    };
                    let why = match e.reason {
                        colophon_law::model::Reason::Level(l) => l.name().to_owned(),
                        colophon_law::model::Reason::Grant { acts, pass_on } => format!("grant {}{}", acts.join(","), if pass_on { " (pass on)" } else { "" }),
                    };
                    println!("{src} -> {} [{why}]", s.account_name(e.target));
                }
            }
        }
        ["evidence"] => {
            let s = Store::open(&dir)?;
            if a.has("--verify") {
                let n = s.verify_evidence()?;
                println!("{n} entries; the chain is unbroken and every signature verifies.");
            } else {
                for e in s.evidence()? {
                    let who: Vec<String> = e.signatures.iter().map(|(k, _)| s.key_name(*k)).collect();
                    println!("#{} {} {} on {} (revision {}) by {}: {}", e.seq, if e.permitted { "did" } else { "refused" }, e.statement.act, s.account_name(e.statement.target), e.statement.revision, who.join(" + "), e.because);
                }
            }
        }
        ["law-json", target] => {
            let s = Store::open(&dir)?;
            let t = s.account(target)?;
            println!("{}", law_json(s.world.law(t).ok_or_else(|| FileError("no such account".into()))?));
        }
        _ => return Err(FileError(format!("unknown command `{}`; see `law help`", cmd.join(" ")))),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(&parse_args()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            if !e.0.is_empty() {
                eprintln!("law: {e}");
            }
            ExitCode::FAILURE
        }
    }
}
