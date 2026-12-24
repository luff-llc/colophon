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
//! The world lives in `$LAW_HOME` (default `~/.law`). Every act is a statement the acting keys
//! sign (model `Evidence.lean`); the answer is the model's, computed exactly.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use colophon_law::evidence::{amend_statement_law, law_digest, DOMAIN};
use colophon_law::exact::Speakers;
use colophon_law::file::{check_law, read_law, write_law, FileError, LARGEST};
use colophon_law::model::{
    cancel, enact, law_keys, permits_because, permits_statement, propose, propose_recovery, recover,
    AccountId, Because, Grant, KeyId, Law, Level, Proposal, Reason, Signed, Source, Statement, Validator,
    Warning, What, World, nameable,
};
use colophon_law::modules::installed::{installed, mark, with_module, without_module, Module};
use colophon_law::modules::without_holder;
use colophon_law::rules::{
    decided_anew, ruled_speaks, rules_moved, settle, turned, turns_on, Answer, RuleUse, Says,
};
use colophon_law::show::{act_text, acts_text, edits, key_text, mermaid, rule_text, set_text, validator_text, word, Names};
use colophon_law::store::{now, short, Store};

/// What the rules of a law are asked about when the law itself is to change: one name for each
/// door, whatever step is taken through it.
const AMEND: &str = "law.amend";
const RECOVER: &str = "law.recover";
const VETO: &str = "law.veto";

const HELP: &str = "law: the account constitution, one command per act

Acts on the world (no law needed):
  law init                                   start a world in $LAW_HOME (default ~/.law)
  law account new NAME [--kind K] [--owner A]... [--joint] [--through LEVEL]
                                             make an account. It gets one silent device key
                                             for ordinary use. With no owner it governs itself.
                                             With owners, its sensitive and amend levels pass
                                             through them, each speaking at LEVEL (default use);
                                             --joint: all owners together, else any one
  law key new ACCOUNT [--name N]             make another key on this device (in no law yet)

Use (asks the target's law, now):
  law check TARGET ACT --as WHO [--at UNIXTIME]
                                             would this be permitted, and why
  law do TARGET ACT --as WHO                 do it: sign the statement, check it, record it

Amend (each is a change of TARGET's law, previewed, signed, checked under the law in force):
  law grant TARGET HOLDER ACT[,ACT] [--pass-on] [--sensitive] [--until UNIXTIME] --as WHO
  law revoke TARGET HOLDER --as WHO          HOLDER keeps no part in any grant
  law level TARGET ACT use|sensitive|amend --as WHO
  law adopt TARGET FILE --as WHO             adopt a drafted law file now
  law propose TARGET FILE --as WHO           for a law with a delay: start the wait
  law propose-recovery TARGET FILE --as WHO  the law's recovery replaces it, after recoveryDelay
  law enact TARGET                           put a waiting change or recovery into effect after its delay
  law cancel TARGET --as WHO                 cancel what is waiting (amend or veto may)

Modules (what an app, an agent or a rule brings comes as one file):
  law module read FILE                       what a module brings and asks for
  law module install TARGET FILE --for HOLDER [--into SECTION] [--set RULE.FIELD=VALUE]... --as WHO
                                             HOLDER gets what the module asks for, held to its
                                             rules. Installing again upgrades it. One that fits any
                                             section goes --into one, and is NAME@SECTION from then on
  law module list TARGET
  law module remove TARGET NAME --as WHO     its grants go; what it recorded stays

Read:
  law show [ACCOUNT]                         an account's law, in words and as its file
  law draft TARGET [FILE]                    write TARGET's law to a file to edit
  law preview TARGET FILE                    what FILE would change, key by key
  law resolve LAYER...                       fold layers (nearest first: local, product, charter) into one law
  law graph [--mermaid]                      the web of accounts
  law evidence [--verify]                    the signed log of acts

A name that begins with -- goes after a lone --, at the end.
WHO is a key, or an account (meaning every key this device made for it); comma separated.
HOLDER is an account or a key. Names are this device's labels; ids are derived, never chosen.";

struct Args {
    pos: Vec<String>,
    flags: BTreeMap<String, Vec<String>>,
}

const SWITCHES: [&str; 5] = [
    "--pass-on",
    "--joint",
    "--mermaid",
    "--verify",
    "--sensitive",
];

fn parse_args() -> Args {
    let mut pos = vec![];
    let mut flags: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        if a == "--" {
            pos.extend(it.by_ref());
        } else if SWITCHES.contains(&a.as_str()) {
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
        self.flags
            .get(k)
            .and_then(|v| v.first())
            .map(String::as_str)
    }
    fn has(&self, k: &str) -> bool {
        self.flags.contains_key(k)
    }
    fn who(&self) -> Result<&str, FileError> {
        self.flag("--as")
            .ok_or_else(|| FileError("say who is acting with --as".into()))
    }
}

struct N<'a>(&'a Store);

impl Names for N<'_> {
    fn account(&self, a: &str) -> String {
        self.0.account_name(a)
    }
    fn key(&self, k: &str) -> String {
        self.0.key_name(k)
    }
    fn rule(&self, digest: &str) -> String {
        self.0.rule_name(digest)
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
    if let Some(k) = s.key(spec) {
        return Ok(Validator::Key(k));
    }
    Ok(Validator::Account(s.account(spec)?, Level::Use))
}

fn law_of(s: &Store, t: &str) -> Result<Law, FileError> {
    s.world
        .law(t)
        .cloned()
        .ok_or_else(|| FileError("no such account".into()))
}

fn because_text(s: &Store, law: &Law, b: &Because) -> String {
    match b {
        Because::Level(l) => format!(
            "speaks at the {} level ({})",
            l.name(),
            validator_text(law.validator(*l), &N(s))
        ),
        Because::Grant(i) => format!(
            "holds grant {} ({})",
            law.grants[*i].id,
            validator_text(&law.grants[*i].holder, &N(s))
        ),
    }
}

fn refusal_text(s: &Store, law: &Law, act: &str) -> String {
    let l = law.level_of(act);
    let tail = if l == Level::Amend {
        "grants never reach the amend level"
    } else {
        "no live grant that reaches it is held"
    };
    format!(
        "{act} is at the {} level; the law asks for {}, and {tail}",
        l.name(),
        validator_text(law.validator(l), &N(s))
    )
}

/// What a new law would change, key by key and in its own text.
/// The model's warnings (`Tools.lean`, `Recovery.lean`) in words. Every law is legal; these are
/// for the author.
fn warning_lines(s: &Store, w: &World, target: &str) -> Vec<String> {
    // What there is to say of changing a law at its last revision is that nothing does.
    let last = w.law(target).is_some_and(|l| !l.can_change());
    let note = "  note: this law has the last revision there is, so nothing changes it any more";
    colophon_law::model::warnings(w, target)
        .into_iter()
        .filter(|x| !last || matches!(x, Warning::GrantToBareKey { .. } | Warning::NamesMissingAccount(_)))
        .map(|x| match x {
            Warning::GrantToBareKey { grant, key } => format!("  note: grant {grant} is held by the bare key {}; name its account so it follows key changes", s.key_name(&key)),
            Warning::LawFrozen => "  note: nobody can ever amend this law".to_owned(),
            Warning::LawOpen => "  note: anyone at all can change this law".to_owned(),
            Warning::NamesMissingAccount(a) => format!("  note: it leans on {}, which does not exist here", short(&a)),
            Warning::ChangeWaitsOnRule => "  note: this law can be changed only when a rule says yes; if it says no, or cannot be run, nobody can change it".to_owned(),
            Warning::VetoOpen => "  note: anyone at all can cancel what is waiting (the veto is open)".to_owned(),
            Warning::LockedOut => "  note: no key named anywhere in this world can change this law, by amendment or recovery: locked out".to_owned(),
        })
        .chain(last.then(|| note.to_owned()))
        .collect()
}

/// Which code these rules now are, when their names and settings read as before.
fn other_code(was: &[RuleUse], is: &[RuleUse]) -> String {
    let digests: Vec<String> = is
        .iter()
        .filter(|r| was.iter().all(|o| o.digest() != r.digest()))
        .map(|r| short(r.digest()))
        .collect();
    if digests.is_empty() {
        return String::new();
    }
    format!(", which is other code now ({})", digests.join(", "))
}

fn preview(s: &Store, target: &str, new_law: &Law) -> Vec<String> {
    let n = N(s);
    let before = &s.world;
    let old = before
        .law(target)
        .cloned()
        .unwrap_or_else(|| Law::single(Validator::Nobody));
    if !old.can_change() {
        return warning_lines(s, before, target);
    }
    let mut after = s.world.clone();
    after
        .accounts
        .insert(target.to_owned(), old.install(new_law));
    let mut lines = vec![];
    // The last revision there is: what it says of changing it means nothing.
    let last = !after.accounts[target].can_change();
    for lvl in Level::ALL.into_iter().filter(|l| !last || *l != Level::Amend) {
        let (a, b) = (old.validator(lvl), new_law.validator(lvl));
        if a != b {
            let (was, is) = (validator_text(a, &n), validator_text(b, &n));
            // The same words over other code: only the digest tells them apart.
            let code = if was == is { other_code(&a.rules(), &b.rules()) } else { String::new() };
            lines.push(format!("  {} level: {was} becomes {is}{code}", lvl.name()));
        }
    }
    if !last && old.veto != new_law.veto {
        lines.push(format!(
            "  who may cancel a waiting change: {} becomes {}",
            validator_text(&old.veto, &n),
            validator_text(&new_law.veto, &n)
        ));
    }
    if !last
        && (old.recovery != new_law.recovery || old.recovery_delay != new_law.recovery_delay)
    {
        lines.push(format!(
            "  recovery: {} after {}s becomes {} after {}s",
            validator_text(&old.recovery, &n),
            old.recovery_delay,
            validator_text(&new_law.recovery, &n),
            new_law.recovery_delay
        ));
    }
    let t = now();
    let (bw, aw) = (before.at(t), after.at(t));
    // Every key this device knows or a law names, each alone and then together, so a change only a
    // quorum feels still shows.
    let mut every: Vec<KeyId> = s.keys.keys().cloned().collect();
    for k in before.accounts.values().chain([new_law]).flat_map(law_keys) {
        if !every.contains(&k) {
            every.push(k);
        }
    }
    let mut groups: Vec<(String, Vec<KeyId>)> = every
        .iter()
        .map(|k| (key_text(k, &N(s)), vec![k.clone()]))
        .collect();
    groups.push(("all keys together".into(), every));
    // What a rule says at one moment is no property of the law, so no rule is run: an answer that
    // turns on one is said as such, and the rules themselves are listed below.
    for (label, ks) in &groups {
        let mut parts: BTreeMap<(String, usize), Vec<String>> = BTreeMap::new();
        for (account, what, is) in turned(&bw, &aw, ks) {
            let on = if account == target {
                String::new()
            } else {
                format!(" on {}", s.account_name(&account))
            };
            parts.entry((on, is as usize)).or_default().push(act_text(&what));
        }
        let words = [
            "newly allowed",
            "newly refused",
            "from now on only if a rule says yes",
        ];
        let parts: Vec<String> = parts
            .into_iter()
            .map(|((on, is), what)| format!("{}{on}: {}", words[is], what.join(", ")))
            .collect();
        if !parts.is_empty() {
            lines.push(format!("  {label}: {}", parts.join("; ")));
        }
    }
    for g in &new_law.grants {
        let was = old.grants.iter().find(|o| o.id == g.id);
        if was.is_some_and(|o| o.holder == g.holder) {
            continue;
        }
        let named = |rules: &[RuleUse]| -> Vec<String> {
            rules.iter().map(|r| rule_text(r, &n)).collect()
        };
        let (rules, before) = (g.holder.rules(), was.map(|o| o.holder.rules()).unwrap_or_default());
        let (is, was) = (named(&rules), named(&before));
        if is == was && rules != before {
            let code = other_code(&before, &rules);
            lines.push(format!("  grant {} is held to {}{code}", g.id, is.join(" and ")));
        } else if is != was {
            let held = |rules: &[String]| match rules {
                [] => "no rule".to_owned(),
                rules => rules.join(" and "),
            };
            let before = if was.is_empty() {
                String::new()
            } else {
                format!(", was {}", held(&was))
            };
            lines.push(format!("  grant {} is held to {}{before}", g.id, held(&is)));
        }
    }
    let told = |all: Vec<(AccountId, String)>| -> String {
        let named = all.into_iter().map(|(account, what)| {
            let what = act_text(&what);
            if account == target {
                what
            } else {
                format!("{what} on {}", s.account_name(&account))
            }
        });
        named.collect::<Vec<_>>().join(", ")
    };
    let moved = told(rules_moved(before, &after));
    if !moved.is_empty() {
        lines.push(format!("  may be decided by other rules, or other settings: {moved}"));
    }
    let anew = told(decided_anew(before, &after));
    if !anew.is_empty() {
        lines.push(format!(
            "  decided otherwise, so amounts, links, waits and signed statements may fare differently: {anew}"
        ));
    }
    lines.extend(edits(&old, new_law, &n).into_iter().map(|e| format!("  edited: {e}")));
    if lines.is_empty() {
        lines.push("  nothing changes for any key, alone or all together".into());
    }
    lines.push(
        "  a statement signed before this counts afterwards only for an act at the use level or for leaving a grant".into(),
    );
    for r in new_law.rules() {
        match s.rule(r.digest()).map(|d| d.check()) {
            Some(Ok(())) => {}
            Some(Err(e)) => lines.push(format!("  note: {} cannot be run here: {e}", rule_text(&r, &n))),
            None => lines.push(format!("  note: {} is not on this device, so what turns on it cannot be told here", rule_text(&r, &n))),
        }
    }
    for id in old.restamped(new_law) {
        lines.push(format!(
            "  grant {} becomes a new grant: links resting on it end, and a budget begins again",
            word(&id)
        ));
    }
    for g in &old.grants {
        if new_law.grants.iter().all(|n| n.id != g.id) {
            lines.push(format!("  grant {} goes: links resting on it end", word(&g.id)));
        }
    }
    lines.extend(warning_lines(s, &after, target));
    lines
}

/// The rules that would settle it and that this device cannot run, as the reason it cannot tell.
fn cannot_tell(s: &Store, says: &Says, holds: impl Fn(&[KeyId]) -> bool) -> FileError {
    let decide = turns_on(s.world.rules(), says, holds);
    let unknown: Vec<String> = s
        .world
        .rules()
        .iter()
        .filter(|r| decide.iter().any(|v| v == r.voice()))
        .map(|r| rule_text(r, &N(s)))
        .collect();
    FileError(format!(
        "cannot tell: it turns on {}, which this device cannot run",
        unknown.join(" and ")
    ))
}

/// A law at the last revision takes no change from anyone.
fn may_move(s: &Store, target: &str) -> Result<(), FileError> {
    if law_of(s, target)?.can_change() {
        return Ok(());
    }
    Err(FileError(format!(
        "refused: {}'s law has the last revision there is, so nothing changes it any more",
        s.account_name(target)
    )))
}

/// May these keys go through this door, as far as the rules let this device tell? With the rules
/// that say yes.
fn through(
    s: &Store,
    target: &str,
    act: &str,
    at: u64,
    keys: &[KeyId],
    door: &Validator,
) -> Result<(bool, Vec<KeyId>), FileError> {
    let says = s.ask(target, act, at);
    match ruled_speaks(&s.world, &says, keys, door) {
        Answer::Unknown => Err(cannot_tell(s, &says, |rules| {
            Speakers::compute(&s.world, &[keys, rules].concat())
                .speaks(&[keys, rules].concat(), door)
        })),
        answer => Ok((answer == Answer::Yes, willing(&says))),
    }
}

/// The rules that say yes, named as voices beside the keys.
fn willing(says: &Says) -> Vec<KeyId> {
    says.iter()
        .filter(|(_, a)| *a == Answer::Yes)
        .map(|(v, _)| v.clone())
        .collect()
}

/// The evidence for a statement with these rules speaking for it too.
fn beside(ev: &[Signed], st: &Statement, rules: &[KeyId]) -> Vec<Signed> {
    let mut out = ev.to_vec();
    out.extend(rules.iter().map(|r| Signed {
        key: r.clone(),
        statement: st.clone(),
    }));
    out
}

/// Sign a statement with the acting keys and turn the signatures into model evidence.
type Sigs = (Vec<(KeyId, String)>, Vec<Signed>);

fn signed(s: &Store, st: &Statement, keys: &[KeyId]) -> Result<Sigs, FileError> {
    let sigs = s.sign(st, keys)?;
    let ev = sigs
        .iter()
        .map(|(k, _)| Signed {
            key: k.clone(),
            statement: st.clone(),
        })
        .collect();
    Ok((sigs, ev))
}

/// Open the world; a command that writes (and so holds the lock) first finishes or undoes an
/// act a crash left half done.
fn open(dir: &std::path::Path, writes: bool) -> Result<Store, FileError> {
    let mut s = Store::open(dir)?;
    if writes {
        if let Some(note) = s.recover()? {
            eprintln!("law: {note}");
        }
    }
    Ok(s)
}

/// Every change of law made at once goes through here: preview, sign a statement naming the
/// exact new law, check it under the law in force (model `amendStatement`), record and save.
///
/// `module` says which document a module's grants now come from, or that it is gone. It is kept in
/// the same step as the law.
fn amend_with(
    s: &mut Store,
    target: &str,
    new_law: Law,
    who: &str,
    act: &str,
    module: Option<(&str, Option<String>)>,
) -> Result<(), FileError> {
    let at = now();
    let keys = s.speakers(who)?;
    let old = law_of(s, target)?;
    check_law(&new_law)?;
    may_move(s, target)?;
    println!("Preview of {act} on {}:", s.account_name(target));
    for l in preview(s, target, &new_law) {
        println!("{l}");
    }
    if old.amend_delay > 0 {
        return Err(FileError(format!(
            "{}'s law makes changes wait {}s: use `law propose {} FILE --as ...`, then `law enact`",
            s.account_name(target),
            old.amend_delay,
            s.account_name(target)
        )));
    }
    let digest = law_digest(&new_law);
    let st = Statement {
        domain: DOMAIN.into(),
        target: target.to_owned(),
        what: What::Amend(digest.clone()),
        seen: s.seen(target),
    };
    let (sigs, ev) = signed(s, &st, &keys)?;
    let says = s.ask(target, AMEND, at);
    let change = |rules: &[KeyId]| {
        amend_statement_law(
            &s.world,
            0,
            0,
            DOMAIN,
            &beside(&ev, &st, rules),
            &st,
            &new_law,
        )
    };
    if settle(s.world.rules(), &says, |rules| change(rules).is_some()) == Answer::Unknown {
        return Err(cannot_tell(s, &says, |rules| change(rules).is_some()));
    }
    match change(&willing(&says)) {
        Some(next) => {
            let why = format!(
                "speaks at the amend level ({})",
                validator_text(&old.amend, &N(s))
            );
            s.world = next;
            forget_changed_modules(s, target, &old);
            if let (Some((name, digest)), Some(info)) = (module, s.accounts.get_mut(target)) {
                match digest {
                    Some(digest) => info.modules.insert(name.to_owned(), digest),
                    None => info.modules.remove(name),
                };
            }
            let rev = s.world.law(target).map_or(0, |l| l.revision);
            let e = s.commit(at, st, sigs, true, why)?;
            println!(
                "Adopted. {} is now at revision {rev} (evidence #{}).",
                s.account_name(target),
                e.seq
            );
            Ok(())
        }
        None => {
            let why = format!(
                "changing this law asks for {}",
                validator_text(&old.amend, &N(s))
            );
            s.commit(at, st, sigs, false, why.clone())?;
            Err(FileError(format!("refused: {why}")))
        }
    }
}

/// Which document a module's grants came from is known only while they are what it asked for. When
/// the law changed them any other way, by hand or after a wait, the note goes; and a module whose
/// last grant went is out.
fn forget_changed_modules(s: &mut Store, target: &str, old: &Law) {
    let Some(new) = s.world.law(target).cloned() else { return };
    let Some(info) = s.accounts.get_mut(target) else { return };
    info.modules.retain(|name, _| {
        let mark = mark(name);
        let of = |law: &Law| -> Vec<Grant> {
            let mine = law.grants.iter().filter(|g| g.id.starts_with(&mark));
            mine.map(|g| Grant { since: 0, ..g.clone() }).collect()
        };
        of(old) == of(&new)
    });
}

fn show(s: &Store, id: &str) {
    let Some(law) = s.world.law(id) else { return };
    let n = N(s);
    let kind = s.accounts.get(id).map_or("", |a| a.kind.as_str());
    println!(
        "{} ({kind}, revision {}, id {})",
        s.account_name(id),
        law.revision,
        short(id)
    );
    for l in Level::ALL {
        if l == Level::Amend && !law.can_change() {
            continue;
        }
        println!("  {:<9} {}", l.name(), validator_text(law.validator(l), &n));
    }
    if !law.levels.is_empty() {
        let lv: Vec<String> = law
            .levels
            .iter()
            .map(|(a, l)| format!("{}={}", act_text(a), l.name()))
            .collect();
        println!(
            "  levels    {} (anything else: {})",
            lv.join(", "),
            law.default_level.name()
        );
    }
    if law.can_change() && (law.amend_delay > 0 || law.veto != Validator::Nobody) {
        println!(
            "  changes   wait {}s; may be cancelled by {}",
            law.amend_delay,
            validator_text(&law.veto, &n)
        );
    }
    if law.can_change() && law.recovery != Validator::Nobody {
        println!(
            "  recovery  {} may replace this law after {}s, unless cancelled",
            validator_text(&law.recovery, &n),
            law.recovery_delay
        );
    }
    for l in warning_lines(s, &s.world, id) {
        println!("{l}");
    }
    for g in &law.grants {
        let mut extra = vec![];
        if g.reach != Level::Use {
            extra.push("sensitive acts too".to_owned());
        }
        if g.pass_on {
            extra.push("may pass it on".to_owned());
        }
        if let Some(e) = g.expires {
            extra.push(format!("until {e}"));
        }
        let extra = if extra.is_empty() {
            String::new()
        } else {
            format!(" ({})", extra.join(", "))
        };
        println!(
            "  grant {}  {} may {}{extra}{}",
            word(&g.id),
            validator_text(&g.holder, &n),
            acts_text(&g.acts),
            beyond(law, g)
        );
    }
    for p in s.proposals.iter().filter(|p| p.target == id) {
        if p.revision != law.revision {
            println!(
                "  void      a change proposed at {} against revision {}: the law has moved since",
                p.made_at, p.revision
            );
            continue;
        }
        println!(
            "  waiting   a change proposed at {} against revision {}, takes effect {}",
            p.made_at,
            p.revision,
            from(p.made_at.saturating_add(if s.recovering.contains(id) {
                law.recovery_delay
            } else {
                law.amend_delay
            }))
        );
    }
}

fn read_module(path: &str) -> Result<(Module, serde_json::Value), FileError> {
    let text = std::fs::read_to_string(path).map_err(|e| FileError(format!("{path}: {e}")))?;
    let document = colophon_law::file::parse_json(&text)?;
    Ok((Module::read(&document)?, document))
}

/// `--into SECTION`, for a module that leaves its section open.
fn placed(a: &Args, module: Module) -> Result<Module, FileError> {
    match a.flag("--into") {
        Some(section) => module.put_into(section).map_err(|e| FileError(e.0)),
        None => Ok(module),
    }
}

/// `--set RULE.FIELD=VALUE`, by rule. A value that reads as JSON is that; anything else is text.
/// A rule's name may have dots in it, so the longest one the module brings is meant.
fn settings(
    a: &Args,
    module: &Module,
) -> Result<BTreeMap<String, serde_json::Map<String, serde_json::Value>>, FileError> {
    let mut out: BTreeMap<String, serde_json::Map<_, _>> = BTreeMap::new();
    for given in a.flags.get("--set").into_iter().flatten() {
        let (name, value) = given
            .split_once('=')
            .ok_or_else(|| FileError(format!("--set takes RULE.FIELD=VALUE, got {given}")))?;
        let (rule, field) = module
            .rules
            .keys()
            .filter_map(|rule| Some((rule, name.strip_prefix(rule.as_str())?.strip_prefix('.')?)))
            .max_by_key(|(rule, _)| rule.len())
            .ok_or_else(|| {
                FileError(format!("{} brings no rule that {name} is a setting of", module.name))
            })?;
        let value = colophon_law::file::parse_json(value).unwrap_or_else(|_| value.into());
        out.entry(rule.clone())
            .or_default()
            .insert(field.to_owned(), value);
    }
    Ok(out)
}

/// What a grant gives beyond its acts, in words.
fn powers(reach: Level, pass_on: bool) -> String {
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

/// What a grant names and does not give, now.
fn beyond(law: &Law, g: &Grant) -> String {
    if !g.live(now()) {
        return ", but it has ended".to_owned();
    }
    let not: Vec<String> = g.acts.iter().filter(|a| !g.reaches(law, a)).cloned().collect();
    if not.is_empty() {
        String::new()
    } else {
        format!(", but it does not reach {}", acts_text(&not))
    }
}

/// From when something that waits can take effect.
fn from(due: u64) -> String {
    if due > LARGEST {
        "never: its wait ends after the last time there is".to_owned()
    } else {
        format!("from {due}")
    }
}

/// What a module brings, and what it asks for.
fn module_text(m: &Module) -> String {
    let mut out = format!("{} ({}): {}\n", m.called(), short(&m.digest), m.about);
    for ns in m.kinds.keys() {
        out += &format!("  keeps records in {ns}\n");
    }
    for (name, t) in &m.translations {
        let end = |side: &str| {
            let part = |name: &str| t[side][name].as_str().unwrap_or("?").to_owned();
            format!("{}/{}", part("namespace"), part("kind"))
        };
        out += &format!("  brings the translation {name:?} of {:?} to {:?}, which \"colophon module install\" puts into the library\n", end("from"), end("to"));
    }
    if m.agent.is_some() {
        out += "  brings what its agent is told (see its \"agent\")\n";
    }
    for (name, rule) in &m.rules {
        let readable = rule
            .check()
            .map_or_else(|e| format!(", which cannot be run here: {e}"), |()| String::new());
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

/// The modules this account has, with the digest of the document each came from if that is known.
/// One that asks for nothing has no grant in the law, only its note here.
fn modules_of(s: &Store, target: &str, law: &Law) -> BTreeMap<String, Option<String>> {
    let mut out: BTreeMap<_, _> = installed(law).into_iter().map(|n| (n, None)).collect();
    if let Some(info) = s.accounts.get(target) {
        out.extend(info.modules.iter().map(|(n, d)| (n.clone(), Some(d.clone()))));
    }
    out
}

/// A module that changes nothing in the law leaves no change to wait for: only this device's note of
/// which document it came from, or that it is gone. Whoever may change the law may do that.
fn note_module(
    s: &mut Store,
    target: &str,
    who: &str,
    name: &str,
    digest: Option<String>,
) -> Result<(), FileError> {
    let law = law_of(s, target)?;
    let keys = s.speakers(who)?;
    if !through(s, target, AMEND, now(), &keys, &law.amend)?.0 {
        let asks = validator_text(&law.amend, &N(s));
        return Err(FileError(format!("refused: that asks for {asks}")));
    }
    if let Some(info) = s.accounts.get_mut(target) {
        match digest {
            Some(digest) => info.modules.insert(name.to_owned(), digest),
            None => info.modules.remove(name),
        };
    }
    s.save()
}

fn fresh_grant_id(law: &Law) -> String {
    let base = format!("g{}", law.revision + 1);
    let mut id = base.clone();
    let mut n = 1;
    while law.grants.iter().any(|g| g.id == id) {
        n += 1;
        id = format!("{base}-{n}");
    }
    id
}

fn run(a: &Args) -> Result<(), FileError> {
    let dir = a.flag("--dir").map_or_else(home, PathBuf::from);
    let cmd: Vec<&str> = a.pos.iter().map(String::as_str).collect();
    let writes = !matches!(
        cmd.as_slice(),
        [] | ["help"]
            | ["show", ..]
            | ["draft", ..]
            | ["preview", ..]
            | ["graph"]
            | ["resolve", ..]
            | ["check", ..]
            | ["accounts"]
            | ["module", "read" | "list", ..]
            | ["account", "list"]
            | ["evidence"]
    );
    if cmd.as_slice() == ["init"] {
        std::fs::create_dir_all(&dir).map_err(|e| FileError(e.to_string()))?;
    }
    let _lock = if writes {
        Some(Store::lock(&dir)?)
    } else {
        None
    };
    match cmd.as_slice() {
        [] | ["help"] => println!("{HELP}"),
        ["init"] => {
            Store::init(&dir)?;
            println!("A new world in {}.", dir.display());
        }
        ["account", "new", name] => {
            let mut s = open(&dir, writes)?;
            let kind = a.flag("--kind").unwrap_or("person").to_owned();
            let owners: Vec<AccountId> = a
                .flags
                .get("--owner")
                .into_iter()
                .flatten()
                .map(|o| s.account(o))
                .collect::<Result<_, _>>()?;
            let owner_level = match a.flag("--through") {
                None => Level::Use,
                Some(l) => Level::from_name(l)
                    .ok_or_else(|| FileError(format!("unknown level \"{l}\"")))?,
            };
            let key = s.new_key(&format!("{name}-device"), "")?;
            let mut through: Option<Validator> = None;
            for o in &owners {
                let leaf = Validator::Account(o.clone(), owner_level);
                through = Some(match through {
                    None => leaf,
                    Some(prev) if a.has("--joint") => Validator::both(prev, leaf),
                    Some(prev) => Validator::either(prev, leaf),
                });
            }
            let law = match through {
                Some(v) => Law {
                    sensitive: v.clone(),
                    amend: v,
                    ..Law::single(Validator::Key(key.clone()))
                },
                None => Law::single(Validator::Key(key.clone())),
            };
            let id = match s.create(name, &kind, law) {
                Ok(id) => id,
                Err(e) => {
                    s.keys.remove(&key);
                    let _ = std::fs::remove_file(dir.join("keys").join(&key));
                    return Err(e);
                }
            };
            if let Some(k) = s.keys.get_mut(&key) {
                k.made_for = id.clone();
            }
            s.save()?;
            println!("{name} exists. This device holds its key {name}-device; nothing was asked.");
            show(&s, &id);
        }
        ["account", "list"] | ["accounts"] | ["show"] => {
            let s = open(&dir, writes)?;
            for id in s.world.accounts.keys() {
                show(&s, id);
            }
        }
        ["key", "new", acct] => {
            let mut s = open(&dir, writes)?;
            let id = s.account(acct)?;
            let n = s.keys.values().filter(|k| k.made_for == id).count() + 1;
            let name = a
                .flag("--name")
                .map_or_else(|| format!("{}-key{n}", s.account_name(&id)), str::to_owned);
            s.new_key(&name, &id)?;
            s.save()?;
            println!("Made {name} on this device. It speaks for nothing until a law names it.");
        }
        ["show", acct] => {
            let s = open(&dir, writes)?;
            let id = s.account(acct)?;
            show(&s, &id);
            println!("\n{}", write_law(&law_of(&s, &id)?));
        }
        [verb @ ("check" | "do"), target, act] => {
            let mut s = open(&dir, writes)?;
            let t = s.account(target)?;
            let keys = s.speakers(a.who()?)?;
            let law = law_of(&s, &t)?;
            if !nameable(act) {
                return Err(FileError(format!("no law can name the act {act:?}, so nobody may do it")));
            }
            let at = match a.flag("--at") {
                Some(at) if *verb == "check" => at
                    .parse()
                    .ok()
                    .filter(|at| *at <= LARGEST)
                    .ok_or_else(|| FileError(format!("--at takes a unix time, at most {LARGEST}")))?,
                Some(_) => return Err(FileError("an act is done now: --at is for check".into())),
                None => now(),
            };
            let live = s.world.at(at);
            let says = s.ask(&t, act, at);
            let because =
                |rules: &[KeyId]| permits_because(&live, &[&keys, rules].concat(), &t, act);
            if settle(live.rules(), &says, |rules| because(rules).is_some()) == Answer::Unknown {
                return Err(cannot_tell(&s, &says, |rules| because(rules).is_some()));
            }
            let answer = because(&willing(&says));
            let why = match &answer {
                Some(b) => because_text(&s, &law.at(at), b),
                None => refusal_text(&s, &law, act),
            };
            if *verb == "do" {
                let st = Statement {
                    domain: DOMAIN.into(),
                    target: t.clone(),
                    what: What::Act((*act).into()),
                    seen: s.seen(&t),
                };
                let (sigs, ev) = signed(&s, &st, &keys)?;
                let ev = beside(&ev, &st, &willing(&says));
                let ok = permits_statement(&s.world, at, DOMAIN, &ev, &st);
                debug_assert_eq!(ok, answer.is_some());
                let e = s.commit(at, st, sigs, ok, why.clone())?;
                println!(
                    "{} {act} on {}: {why} (evidence #{})",
                    if ok { "Done:" } else { "Refused:" },
                    s.account_name(&t),
                    e.seq
                );
            } else {
                println!(
                    "{} {act} on {}: {why}",
                    if answer.is_some() {
                        "Permitted:"
                    } else {
                        "Refused:"
                    },
                    s.account_name(&t)
                );
            }
            if answer.is_none() {
                return Err(FileError(String::new()));
            }
        }
        ["grant", target, hold, acts] => {
            let mut s = open(&dir, writes)?;
            let t = s.account(target)?;
            let mut law = law_of(&s, &t)?;
            let expires = a
                .flag("--until")
                .map(|u| {
                    u.parse::<u64>()
                        .map_err(|_| FileError("--until takes a unix time".into()))
                })
                .transpose()?;
            law.grants.push(Grant {
                id: fresh_grant_id(&law),
                holder: holder(&s, hold)?,
                acts: acts.split(',').map(str::to_owned).collect(),
                pass_on: a.has("--pass-on"),
                expires,
                reach: if a.has("--sensitive") {
                    Level::Sensitive
                } else {
                    Level::Use
                },
                since: 0,
                cap: None,
                budget: None,
            });
            amend_with(&mut s, &t, law, a.who()?, "grant", None)?;
        }
        ["revoke", target, hold] => {
            let mut s = open(&dir, writes)?;
            let t = s.account(target)?;
            let gone = match holder(&s, hold)? {
                // at whatever level it was let in
                Validator::Account(id, _) => Level::ALL.map(|l| Validator::Account(id.clone(), l)).to_vec(),
                key => vec![key],
            };
            let before = law_of(&s, &t)?;
            let law = gone
                .iter()
                .fold(before.clone(), |law, gone| without_holder(&law, gone).unwrap_or(law));
            if law == before {
                return Err(FileError(format!("{hold} holds no grant on {target}")));
            }
            amend_with(&mut s, &t, law, a.who()?, "revoke", None)?;
        }
        ["level", target, act, lvl] => {
            let mut s = open(&dir, writes)?;
            let t = s.account(target)?;
            let l = Level::from_name(lvl).ok_or_else(|| {
                FileError(format!("unknown level \"{lvl}\": use, sensitive or amend"))
            })?;
            let mut law = law_of(&s, &t)?;
            law.levels.insert((*act).into(), l);
            amend_with(&mut s, &t, law, a.who()?, "level", None)?;
        }
        ["module", "read", path] => {
            print!("{}", module_text(&placed(a, read_module(path)?.0)?));
            println!("  its kinds and translations are not checked here: `colophon module read` does that");
        }
        ["module", "list", target] => {
            let s = open(&dir, writes)?;
            let t = s.account(target)?;
            let law = law_of(&s, &t)?;
            for (name, digest) in modules_of(&s, &t, &law) {
                println!("{name} ({})", digest.map_or("unknown document".into(), |d| short(&d)));
                let mark = mark(&name);
                for g in law.grants.iter().filter(|g| g.id.starts_with(&mark)) {
                    let more = powers(g.reach, g.pass_on);
                    println!("  {} may {}{more}{}", validator_text(&g.holder, &N(&s)), acts_text(&g.acts), beyond(&law, g));
                }
            }
        }
        ["module", "install", target, path] => {
            let mut s = open(&dir, writes)?;
            let t = s.account(target)?;
            let law = law_of(&s, &t)?;
            let (module, document) = read_module(path)?;
            let module = placed(a, module)?;
            let called = module.called();
            let actor = match a.flag("--for") {
                Some(who) => holder(&s, who)?,
                None => return Err(FileError("say who does what it asks for with --for".into())),
            };
            let grants = module
                .grants(&actor, &settings(a, &module)?)
                .map_err(|e| FileError(e.0))?;
            print!("{}", module_text(&module));
            let there = modules_of(&s, &t, &law).contains_key(&called);
            let next = with_module(&law, &module.mark(), grants).map_err(|e| FileError(e.0))?;
            s.keep_module(&document)?;
            if law.stays(&next) {
                note_module(&mut s, &t, a.who()?, &called, Some(module.digest.clone()))?;
                println!("Installed {called}. The law stays as it is.");
                return Ok(());
            }
            let act = if there { "upgrade" } else { "install" };
            let from = Some((called.as_str(), Some(module.digest.clone())));
            amend_with(&mut s, &t, next, a.who()?, act, from)?;
        }
        ["module", "remove", target, name] => {
            let mut s = open(&dir, writes)?;
            let t = s.account(target)?;
            let law = law_of(&s, &t)?;
            if !modules_of(&s, &t, &law).contains_key(*name) {
                return Err(FileError(format!("{target} has no module {name}")));
            }
            let next = without_module(&law, &mark(name)).map_err(|e| FileError(e.0))?;
            if law.stays(&next) {
                note_module(&mut s, &t, a.who()?, name, None)?;
                println!("Removed {name}. It had no grants, so the law stays as it is.");
                return Ok(());
            }
            amend_with(&mut s, &t, next, a.who()?, "remove", Some((name, None)))?;
        }
        ["draft", target, rest @ ..] => {
            let s = open(&dir, writes)?;
            let t = s.account(target)?;
            let text = write_law(&law_of(&s, &t)?);
            match rest.first() {
                Some(path) => {
                    std::fs::write(path, text + "\n").map_err(|e| FileError(e.to_string()))?;
                    println!(
                        "Wrote {}'s law to {path}. Edit it, then `law preview {target} {path}`.",
                        s.account_name(&t)
                    );
                }
                None => println!("{text}"),
            }
        }
        ["preview", target, path] => {
            let s = open(&dir, writes)?;
            let t = s.account(target)?;
            let new_law =
                read_law(&std::fs::read_to_string(path).map_err(|e| FileError(e.to_string()))?)?;
            println!("If {} adopted {path}:", s.account_name(&t));
            for l in preview(&s, &t, &new_law) {
                println!("{l}");
            }
            let old = law_of(&s, &t)?;
            if !old.can_change() {
                return Ok(());
            }
            println!(
                "Adopting it asks for {}{}.",
                validator_text(&old.amend, &N(&s)),
                if old.amend_delay > 0 {
                    format!(", and a wait of {}s", old.amend_delay)
                } else {
                    String::new()
                }
            );
        }
        ["adopt", target, path] => {
            let mut s = open(&dir, writes)?;
            let t = s.account(target)?;
            let new_law =
                read_law(&std::fs::read_to_string(path).map_err(|e| FileError(e.to_string()))?)?;
            amend_with(&mut s, &t, new_law, a.who()?, "adopt", None)?;
        }
        [verb @ ("propose" | "propose-recovery"), target, path] => {
            let rec = *verb == "propose-recovery";
            let mut s = open(&dir, writes)?;
            let t = s.account(target)?;
            let new_law =
                read_law(&std::fs::read_to_string(path).map_err(|e| FileError(e.to_string()))?)?;
            let keys = s.speakers(a.who()?)?;
            let old = law_of(&s, &t)?;
            check_law(&new_law)?;
            may_move(&s, &t)?;
            for l in preview(&s, &t, &new_law) {
                println!("{l}");
            }
            let st = Statement {
                domain: DOMAIN.into(),
                target: t.clone(),
                what: What::Amend(law_digest(&new_law)),
                seen: s.seen(&t),
            };
            let (sigs, _) = signed(&s, &st, &keys)?;
            let at = now();
            let (door, delay) = if rec {
                (&old.recovery, old.recovery_delay)
            } else {
                (&old.amend, old.amend_delay)
            };
            let act = if rec { RECOVER } else { AMEND };
            let (_, rules) = through(&s, &t, act, at, &keys, door)?;
            let voices = [keys.clone(), rules].concat();
            let made = if rec {
                propose_recovery(&s.world, at, &voices, &t, new_law)
            } else {
                propose(&s.world, at, &voices, &t, new_law)
            }
            // What was signed is kept. The rules are asked again when the change takes effect.
            .map(|p| Proposal { keys, ..p });
            match made {
                Some(p) => {
                    let when = p
                        .made_at
                        .checked_add(delay)
                        .ok_or_else(|| FileError("the delay runs past the end of time".into()))?;
                    s.proposals.retain(|q| q.target != t);
                    s.proposals.push(p);
                    s.proposed_in.insert(t.clone(), s.head.0 + 1);
                    if rec {
                        s.recovering.insert(t.clone());
                    } else {
                        s.recovering.remove(&t);
                    }
                    let what = if rec { "recovery" } else { "change" };
                    s.commit(
                        at,
                        st,
                        sigs,
                        true,
                        format!("{what} proposed; takes effect {} unless cancelled", from(when)),
                    )?;
                    println!("Proposed a {what}. It can take effect {} (in {delay}s). Until then {} or the veto ({}) may cancel it.", from(when), validator_text(&old.amend, &N(&s)), validator_text(&old.veto, &N(&s)));
                }
                None => {
                    let why = format!(
                        "proposing a {} asks for {}",
                        if rec { "recovery" } else { "change" },
                        validator_text(door, &N(&s))
                    );
                    s.commit(at, st, sigs, false, why.clone())?;
                    return Err(FileError(format!("refused: {why}")));
                }
            }
        }
        ["enact", target] => {
            let mut s = open(&dir, writes)?;
            let t = s.account(target)?;
            let p = s
                .proposals
                .iter()
                .find(|p| p.target == t)
                .cloned()
                .ok_or_else(|| FileError("nothing is waiting".into()))?;
            let st = Statement {
                domain: DOMAIN.into(),
                target: t.clone(),
                what: What::Amend(law_digest(&p.new_law)),
                seen: s.seen(&t),
            };
            s.check_proposal(&p)?;
            let sigs = s.sign(&st, &p.keys)?;
            let at = now();
            let rec = s.recovering.contains(&t);
            let says = s.ask(&t, if rec { RECOVER } else { AMEND }, at);
            let take = |rules: &[KeyId]| {
                let p = Proposal {
                    keys: [&p.keys, rules].concat(),
                    ..p.clone()
                };
                if rec {
                    recover(&s.world, at, &p)
                } else {
                    enact(&s.world, at, &p)
                }
            };
            if settle(s.world.rules(), &says, |rules| take(rules).is_some()) == Answer::Unknown {
                return Err(cannot_tell(&s, &says, |rules| take(rules).is_some()));
            }
            let done = take(&willing(&says));
            match done {
                Some(next) => {
                    let old = law_of(&s, &t)?;
                    s.world = next;
                    forget_changed_modules(&mut s, &t, &old);
                    s.proposals.retain(|q| q.target != t);
                    s.proposed_in.remove(&t);
                    s.recovering.remove(&t);
                    s.commit(
                        at,
                        st,
                        sigs,
                        true,
                        if rec {
                            "recovered after its delay"
                        } else {
                            "enacted after its delay"
                        }
                        .into(),
                    )?;
                    println!(
                        "Enacted. {} is now at revision {}.",
                        s.account_name(&t),
                        s.world.law(&t).map_or(0, |l| l.revision)
                    );
                }
                None => {
                    let law = law_of(&s, &t)?;
                    let (door, delay) = if rec {
                        (&law.recovery, law.recovery_delay)
                    } else {
                        (&law.amend, law.amend_delay)
                    };
                    let due = p.made_at.saturating_add(delay);
                    let why = if law.revision != p.revision {
                        "refused: the law moved since it was proposed (cancelled or changed)".to_owned()
                    } else if at < due {
                        format!("not yet: it can take effect {}", from(due))
                    } else {
                        // Its wait is over, so waiting longer is no answer.
                        format!(
                            "refused: this change asks for {}, and that is not so now",
                            validator_text(door, &N(&s))
                        )
                    };
                    return Err(FileError(why));
                }
            }
        }
        ["cancel", target] => {
            let mut s = open(&dir, writes)?;
            let t = s.account(target)?;
            let keys = s.speakers(a.who()?)?;
            let st = Statement {
                domain: DOMAIN.into(),
                target: t.clone(),
                what: What::Act("cancel".into()),
                seen: s.seen(&t),
            };
            let law = law_of(&s, &t)?;
            may_move(&s, &t)?;
            let (sigs, _) = signed(&s, &st, &keys)?;
            let at = now();
            let mut voices = keys.clone();
            let mut unsure = None;
            for (door, act) in [(&law.amend, AMEND), (&law.veto, VETO)] {
                match through(&s, &t, act, at, &keys, door) {
                    Ok((true, rules)) => voices.extend(rules),
                    Ok((false, _)) => {}
                    Err(why) => unsure = Some(why),
                }
            }
            let done = cancel(&s.world, &voices, &t);
            if let (None, Some(unsure)) = (&done, unsure) {
                return Err(unsure);
            }
            match done {
                Some(next) => {
                    s.world = next;
                    s.proposals.retain(|q| q.target != t);
                    s.proposed_in.remove(&t);
                    s.recovering.remove(&t);
                    s.commit(
                        at,
                        st,
                        sigs,
                        true,
                        "cancelled: the law moved to its next revision unchanged".into(),
                    )?;
                    println!("Cancelled. Anything proposed against the old revision is dead.");
                }
                None => {
                    let law = law_of(&s, &t)?;
                    let why = format!(
                        "cancelling asks for {} or {}",
                        validator_text(&law.amend, &N(&s)),
                        validator_text(&law.veto, &N(&s))
                    );
                    s.commit(at, st, sigs, false, why.clone())?;
                    return Err(FileError(format!("refused: {why}")));
                }
            }
        }
        ["resolve", files @ ..] if !files.is_empty() => {
            let texts = files
                .iter()
                .map(|f| std::fs::read_to_string(f).map_err(|e| FileError(format!("{f}: {e}"))))
                .collect::<Result<Vec<_>, _>>()?;
            for (f, t) in files.iter().zip(&texts) {
                colophon_law::file::read_layer(t).map_err(|e| FileError(format!("{f}: {e}")))?;
            }
            let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
            let law = colophon_law::file::resolve_texts(&refs)
                .ok_or_else(|| FileError("the layers leave a gap: no layer says who may use, do sensitive things or amend, or the default level".into()))?;
            println!("{}", write_law(&law));
        }
        ["graph"] => {
            let s = open(&dir, writes)?;
            if a.has("--mermaid") {
                println!("{}", mermaid(&s.world, &N(&s)));
            } else {
                let ids: Vec<AccountId> = s.world.accounts.keys().cloned().collect();
                for e in colophon_law::model::graph(&s.world, &ids) {
                    let src = match e.source {
                        Source::Key(k) => key_text(&k, &N(&s)),
                        Source::Rule(r) => rule_text(&r, &N(&s)),
                        Source::Account(x, Level::Use) => s.account_name(&x),
                        Source::Account(x, l) => format!("{} at {}", s.account_name(&x), l.name()),
                    };
                    let why = match e.reason {
                        Reason::Level(l) => l.name().to_owned(),
                        Reason::Grant { acts, pass_on } => format!(
                            "grant {}{}",
                            acts_text(&acts),
                            if pass_on { " (pass on)" } else { "" }
                        ),
                        Reason::Recovery => "recovery".to_owned(),
                        Reason::Veto => "veto".to_owned(),
                    };
                    println!("{src} -> {} [{why}]", s.account_name(&e.target));
                }
            }
        }
        ["evidence"] => {
            let s = open(&dir, writes)?;
            if a.has("--verify") {
                let (n, head) = s.verify_evidence()?;
                println!(
                    "{n} entries; the chain is unbroken and every signature verifies. Head: {head}"
                );
            } else {
                for (e, _, _) in s.evidence()? {
                    let who: Vec<String> =
                        e.signatures.iter().map(|(k, _)| s.key_name(k)).collect();
                    let what = match &e.statement.what {
                        What::Act(a) => a.clone(),
                        What::Amend(d) => format!("change of law to {}", &d[..12.min(d.len())]),
                    };
                    println!(
                        "#{} {} {what} on {} by {}: {}",
                        e.seq,
                        if e.permitted { "did" } else { "refused" },
                        s.account_name(&e.statement.target),
                        who.join(" + "),
                        e.because
                    );
                }
            }
        }
        _ => {
            return Err(FileError(format!(
                "unknown command `{}`; see `law help`",
                cmd.join(" ")
            )))
        }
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

#[allow(dead_code)]
fn unused(_: &World) {}
