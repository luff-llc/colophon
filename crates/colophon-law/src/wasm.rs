//! The checker for a web page, with no JavaScript glue generator: JSON in, JSON out.
//!
//! ```js
//! const p = law_alloc(bytes.length); new Uint8Array(memory.buffer, p, bytes.length).set(bytes);
//! const out = law_call(p, bytes.length);      // frees the input
//! const text = decode(new Uint8Array(memory.buffer, out, law_result_len()));
//! ```

use serde_json::{json, Map, Value};

use crate::file::{
    law_json, parse_accounts, parse_json, parse_law, read_law, validator_json, FileError, LARGEST,
};
use crate::model::{self, AccountId, Because, KeyId, Level, World};
use crate::rules::{decided_anew, ruled_speaks, rules_moved, settle, turned, Answer};
use crate::show::{act_text, edits, key_text, mermaid, validator_text, word, Names};

const LAST: &str = "this law has the last revision there is, so nothing changes it any more";

static mut RESULT: Vec<u8> = Vec::new();

#[no_mangle]
pub extern "C" fn law_alloc(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len);
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

#[no_mangle]
pub extern "C" fn law_result_len() -> usize {
    // SAFETY: wasm32 here is single-threaded; RESULT is only touched by law_call and this.
    unsafe { (*std::ptr::addr_of!(RESULT)).len() }
}

/// # Safety
/// `ptr` must come from `law_alloc(len)` with `len` bytes written. It is freed here.
#[no_mangle]
pub unsafe extern "C" fn law_call(ptr: *mut u8, len: usize) -> *const u8 {
    let input = Vec::from_raw_parts(ptr, len, len);
    let text = String::from_utf8_lossy(&input).into_owned();
    let out = match handle(&text) {
        Ok(v) => v,
        Err(e) => json!({"error": e.0}),
    };
    let r = &mut *std::ptr::addr_of_mut!(RESULT);
    *r = out.to_string().into_bytes();
    r.as_ptr()
}

/// Display names the page may pass; an id without one is shown as itself.
struct JsonNames<'a>(&'a Value);

impl Names for JsonNames<'_> {
    fn account(&self, a: &str) -> String {
        self.0["accounts"][a]
            .as_str()
            .map_or_else(|| a.to_owned(), str::to_owned)
    }
    fn key(&self, k: &str) -> String {
        self.0["keys"][k]
            .as_str()
            .map_or_else(|| k.to_owned(), str::to_owned)
    }
}

/// The act a question is about: a question that names none has no answer.
fn act(j: &Value) -> Result<&str, FileError> {
    j.as_str()
        .filter(|act| crate::file::written_as_is(act))
        .ok_or_else(|| FileError("an act must be a name that needs no escape".into()))
}

fn u(j: &Value, k: &str) -> Result<AccountId, FileError> {
    j[k].as_str()
        .map(str::to_owned)
        .ok_or_else(|| FileError(format!("\"{k}\" must be a name")))
}

/// The keys a question names. What is named like a rule is no key, and counts for nobody.
fn keys(j: &Value, k: &str) -> Result<Vec<KeyId>, FileError> {
    let named: Vec<KeyId> = j[k]
        .as_array()
        .ok_or_else(|| FileError(format!("\"{k}\" must be a list of keys")))?
        .iter()
        .map(|x| {
            x.as_str()
                .map(str::to_owned)
                .ok_or_else(|| FileError("a key must be a name".into()))
        })
        .collect::<Result<_, _>>()?;
    Ok(named.into_iter().filter(|k| crate::rules::is_key(k)).collect())
}

/// The time to answer at (seconds since 1970): the page has the clock, so it must say.
fn now(j: &Value) -> Result<u64, FileError> {
    j["now"]
        .as_u64()
        .ok_or_else(|| FileError("\"now\" must be a whole number of seconds".into()))
}

fn world(j: &Value) -> Result<World, FileError> {
    parse_accounts(&j["world"])
}

fn world_json(w: &World) -> Value {
    Value::Object(
        w.accounts
            .iter()
            .map(|(id, l)| (id.clone(), law_json(l)))
            .collect::<Map<_, _>>(),
    )
}

fn handle(text: &str) -> Result<Value, FileError> {
    let j = parse_json(text)?;
    let names = JsonNames(&j["names"]);
    match j["op"].as_str().unwrap_or_default() {
        "permit" => {
            let w = world(&j)?.at(now(&j)?);
            let t = u(&j, "target")?;
            let act = act(&j["act"])?;
            let ks = keys(&j, "keys")?;
            let Some(law) = w.law(&t) else {
                return Ok(json!({"permit": false, "why": "no such account"}));
            };
            let lvl = law.level_of(act);
            let answer = settle(w.rules(), &vec![], |rules| {
                model::permits(&w, &[&ks, rules].concat(), &t, act)
            });
            if answer == Answer::Unknown {
                return Ok(json!({"permit": false, "unknown": true, "level": lvl.name(),
                    "why": "it turns on a rule, and this page runs no rules"}));
            }
            let (permit, why) = match model::permits_because(&w, &ks, &t, act) {
                Some(Because::Level(l)) => (
                    true,
                    format!(
                        "speaks at the {} level: {}",
                        l.name(),
                        validator_text(law.validator(l), &names)
                    ),
                ),
                Some(Because::Grant(i)) => (
                    true,
                    format!(
                        "holds grant {}: {}",
                        law.grants[i].id,
                        validator_text(&law.grants[i].holder, &names)
                    ),
                ),
                None => (
                    false,
                    format!(
                        "{act} is at the {} level, which asks for {}{}",
                        lvl.name(),
                        validator_text(law.validator(lvl), &names),
                        if lvl == Level::Amend {
                            "; grants never reach the amend level"
                        } else {
                            ", and no grant for it is held"
                        }
                    ),
                ),
            };
            Ok(json!({"permit": permit, "level": lvl.name(), "why": why}))
        }
        "matrix" => {
            let w = world(&j)?.at(now(&j)?);
            let ks = keys(&j, "keys")?;
            let acts = j["acts"]
                .as_array()
                .ok_or_else(|| FileError("\"acts\" must be a list of acts".into()))?
                .iter()
                .map(act)
                .collect::<Result<Vec<_>, _>>()?;
            let says = |ask: &dyn Fn(&[KeyId]) -> bool| {
                match settle(w.rules(), &vec![], |rules| ask(&[&ks, rules].concat())) {
                    Answer::Yes => json!(true),
                    Answer::No => json!(false),
                    Answer::Unknown => Value::Null,
                }
            };
            let rows: Vec<Value> = w
                .accounts
                .keys()
                .map(|t| json!({"target": t, "permits": acts.iter().map(|a| says(&|ks| model::permits(&w, ks, t, a))).collect::<Vec<_>>(),
                    "amend": says(&|ks| w.accounts[t].can_change() && model::speaks(&w, ks, &w.accounts[t].amend))}))
                .collect();
            Ok(json!({"rows": rows}))
        }
        "readLaw" => match read_law(j["text"].as_str().unwrap_or_default()) {
            Ok(l) => Ok(json!({"ok": true, "law": law_json(&l)})),
            Err(e) => Ok(json!({"ok": false, "error": e.0})),
        },
        "preview" => {
            let before = world(&j)?;
            let t = u(&j, "target")?;
            let new_law = parse_law(&j["law"])?;
            let old = before
                .law(&t)
                .ok_or_else(|| FileError(format!("no account {t}")))?;
            if !old.can_change() {
                return Err(FileError(LAST.into()));
            }
            let mut after = before.clone();
            after.accounts.insert(t.clone(), old.install(&new_law));
            let on = |account: &AccountId| {
                if *account == t {
                    String::new()
                } else {
                    format!(" on {}", names.account(account))
                }
            };
            let time = now(&j)?;
            let (was, is) = (before.at(time), after.at(time));
            // Each key the page knows or a law names, then all of them together: a change that only
            // several feel shows there.
            let mut every = keys(&j, "speakers")?;
            for k in before.accounts.values().chain([&new_law]).flat_map(model::law_keys) {
                if !every.contains(&k) {
                    every.push(k);
                }
            }
            let mut groups: Vec<(String, Vec<KeyId>)> =
                every.iter().map(|k| (key_text(k, &names), vec![k.clone()])).collect();
            groups.push(("All keys together".into(), every));
            let mut out = vec![];
            for (name, ks) in groups {
                let mut changed: [Vec<String>; 3] = Default::default();
                for (account, what, answer) in turned(&was, &is, &ks) {
                    changed[answer as usize].push(format!("{}{}", act_text(&what), on(&account)));
                }
                let [allowed, refused, waits] = changed;
                if ![&allowed, &refused, &waits].iter().all(|c| c.is_empty()) {
                    out.push(json!({"name": name, "allowed": allowed, "refused": refused, "waitsOnRule": waits}));
                }
            }
            let told = |all: Vec<(AccountId, String)>| -> Vec<String> {
                let all = all.into_iter();
                all.map(|(account, what)| format!("{}{}", act_text(&what), on(&account))).collect()
            };
            // every grant that is not there afterwards as the grant it was
            let is: Vec<_> = after.accounts[&t].grants.iter().map(|g| (&g.id, g.since)).collect();
            let ended = old.grants.iter().filter(|g| !is.contains(&(&g.id, g.since)));
            let ended: Vec<String> = ended.map(|g| word(&g.id)).collect();
            Ok(json!({"changes": out, "adoptionAsks": validator_text(&old.amend, &names), "rulesMoved": told(rules_moved(&before, &after)),
                "decidedAnew": told(decided_anew(&before, &after)), "edits": edits(old, &new_law, &names), "linksEnd": ended, "waits": old.amend_delay,
                "never": time.saturating_add(old.amend_delay) > LARGEST,
                "last": !after.accounts[&t].can_change()}))
        }
        "amend" => {
            let w = world(&j)?;
            let t = u(&j, "target")?;
            let new_law = parse_law(&j["law"])?;
            if w.law(&t).is_some_and(|l| !l.can_change()) {
                return Ok(
                    json!({"ok": false, "why": LAST}),
                );
            }
            if w.law(&t).is_some_and(|l| l.amend_delay > LARGEST - now(&j).unwrap_or(0).min(LARGEST)) {
                return Ok(json!({"ok": false, "why": "this law makes changes wait past the last time there is, so none ever takes effect"}));
            }
            if let Some(l) = w.law(&t).filter(|l| l.amend_delay > 0) {
                return Ok(
                    json!({"ok": false, "why": format!("this law makes changes wait {}s: propose it, then enact it after the wait", l.amend_delay)}),
                );
            }
            let ks = keys(&j, "keys")?;
            if let Some(law) = w.law(&t) {
                if ruled_speaks(&w, &vec![], &ks, &law.amend) == Answer::Unknown {
                    return Ok(json!({"ok": false, "unknown": true, "why": "it turns on a rule, and this page runs no rules"}));
                }
            }
            match crate::exact::amend(&w, &ks, &t, new_law) {
                Ok(next) => Ok(json!({"ok": true, "world": world_json(&next)})),
                Err(model::Refusal::NotAtAmendLevel(v)) => Ok(
                    json!({"ok": false, "why": format!("changing this law asks for {}", validator_text(&v, &names)), "asks": validator_json(&v)}),
                ),
                Err(model::Refusal::LastRevision) => Ok(
                    json!({"ok": false, "why": LAST}),
                ),
                Err(model::Refusal::Unreadable(why)) => Ok(
                    json!({"ok": false, "why": why}),
                ),
                Err(model::Refusal::NoSuchAccount(a)) => {
                    Ok(json!({"ok": false, "why": format!("no account {a}")}))
                }
            }
        }
        "describe" => {
            let w = world(&j)?;
            let accts: Vec<Value> = w
                .accounts
                .iter()
                .map(|(id, l)| json!({
                    "id": id, "name": names.account(id),
                    "use": validator_text(&l.use_, &names),
                    "sensitive": validator_text(&l.sensitive, &names),
                    "amend": validator_text(&l.amend, &names),
                    "veto": validator_text(&l.veto, &names),
                    "recovery": validator_text(&l.recovery, &names),
                    "grants": l.grants.iter().map(|g| json!({"id": g.id, "holder": validator_text(&g.holder, &names), "acts": g.acts, "passOn": g.pass_on})).collect::<Vec<_>>(),
                }))
                .collect();
            Ok(json!({"accounts": accts}))
        }
        "graph" => Ok(json!({"mermaid": mermaid(&world(&j)?, &names)})),
        other => Err(FileError(format!("unknown op \"{other}\""))),
    }
}
