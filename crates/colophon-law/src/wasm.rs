//! The checker for a web page, with no JavaScript glue generator: JSON in, JSON out.
//!
//! ```js
//! const p = law_alloc(bytes.length); new Uint8Array(memory.buffer, p, bytes.length).set(bytes);
//! const out = law_call(p, bytes.length);      // frees the input
//! const text = decode(new Uint8Array(memory.buffer, out, law_result_len()));
//! ```

use serde_json::{json, Map, Value};

use crate::file::{
    law_json, parse_accounts, parse_json, parse_law, read_law, validator_json, FileError,
};
use crate::model::{self, AccountId, Because, KeyId, Level, World};
use crate::rules::{ruled_speaks, rules_moved, settle, Answer};
use crate::show::{mermaid, validator_text, Names};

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

fn u(j: &Value, k: &str) -> Result<AccountId, FileError> {
    j[k].as_str()
        .map(str::to_owned)
        .ok_or_else(|| FileError(format!("\"{k}\" must be a name")))
}

fn keys(j: &Value, k: &str) -> Result<Vec<KeyId>, FileError> {
    j[k].as_array()
        .ok_or_else(|| FileError(format!("\"{k}\" must be a list of keys")))?
        .iter()
        .map(|x| {
            x.as_str()
                .map(str::to_owned)
                .ok_or_else(|| FileError("a key must be a name".into()))
        })
        .collect()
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

fn answer(a: Answer) -> &'static str {
    match a {
        Answer::Yes => "yes",
        Answer::No => "no",
        Answer::Unknown => "unknown",
    }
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
            let act = j["act"].as_str().unwrap_or_default();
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
            let acts: Vec<String> = j["acts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|a| a.as_str().map(str::to_owned))
                .collect();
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
            let mut after = before.clone();
            let installed = before.law(&t).map_or(new_law.clone(), |old| old.install(&new_law));
            after.accounts.insert(t.clone(), installed);
            // Every act any law names, on every account: a change here is felt where others lean on it.
            let acts: std::collections::BTreeSet<String> = before
                .accounts
                .values()
                .chain([&new_law])
                .flat_map(model::Law::named_acts)
                .collect();
            let time = now(&j)?;
            let (was, is) = (before.at(time), after.at(time));
            let on = |account: &AccountId| {
                if *account == t {
                    String::new()
                } else {
                    format!(" on {}", names.account(account))
                }
            };
            let can = |w: &World, k: &KeyId, account: &str, act: &str| {
                settle(w.rules(), &vec![], |rules| {
                    model::permits(w, &[std::slice::from_ref(k), rules].concat(), account, act)
                })
            };
            let amends = |w: &World, k: &KeyId| match w.law(&t) {
                Some(law) if law.can_change() => {
                    ruled_speaks(w, &vec![], std::slice::from_ref(k), &law.amend)
                }
                _ => Answer::No,
            };
            let mut out = vec![];
            for k in keys(&j, "speakers")? {
                let mut changed: [Vec<String>; 3] = Default::default();
                for account in is.accounts.keys() {
                    for act in &acts {
                        let answer = can(&is, &k, account, act);
                        if answer != can(&was, &k, account, act) {
                            changed[answer as usize].push(format!("{act}{}", on(account)));
                        }
                    }
                }
                let [allowed, refused, waits] = changed;
                let (a0, a1) = (amends(&was, &k), amends(&is, &k));
                if ![&allowed, &refused, &waits].iter().all(|c| c.is_empty()) || a0 != a1 {
                    out.push(json!({"key": k, "name": names.key(&k), "allowed": allowed, "refused": refused,
                        "waitsOnRule": waits, "amend": if a0 == a1 { Value::Null } else { json!(answer(a1)) }}));
                }
            }
            let moved: Vec<String> = rules_moved(&before, &after)
                .into_iter()
                .map(|(account, what)| format!("{what}{}", on(&account)))
                .collect();
            let asks = before
                .law(&t)
                .map(|l| validator_text(&l.amend, &names))
                .unwrap_or_default();
            Ok(json!({"changes": out, "acts": acts, "adoptionAsks": asks, "rulesMoved": moved}))
        }
        "amend" => {
            let w = world(&j)?;
            let t = u(&j, "target")?;
            let new_law = parse_law(&j["law"])?;
            if w.law(&t).is_some_and(|l| !l.can_change()) {
                return Ok(
                    json!({"ok": false, "why": "this law has the last revision there is, so nothing changes it any more"}),
                );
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
                    json!({"ok": false, "why": "this law has the last revision there is, so nothing changes it any more"}),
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
                    "grants": l.grants.iter().map(|g| json!({"id": g.id, "holder": validator_text(&g.holder, &names), "acts": g.acts, "passOn": g.pass_on})).collect::<Vec<_>>(),
                }))
                .collect();
            Ok(json!({"accounts": accts}))
        }
        "graph" => Ok(json!({"mermaid": mermaid(&world(&j)?, &names)})),
        other => Err(FileError(format!("unknown op \"{other}\""))),
    }
}
