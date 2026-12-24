//! A law as a file. Follows `docs/constitution/lean/Constitution/LawFile.lean`: the same JSON
//! shape, and anything unreadable is an error with a reason, never a guess.
//!
//! Two places where this reader is stricter than the Lean one today (both raised with the
//! model's owner on 6 Dec 2026, Article 9 "nothing is ambiguous"): a JSON object with the same
//! key twice is refused, and a field this reader does not know is refused.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Map, Value};

use crate::model::{Grant, Law, Level, Link, Validator, World};
use crate::rules::{RuleUse, RULE_PREFIX};

/// Why a file could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileError(pub String);

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FileError {}

pub(crate) fn err<T>(msg: impl Into<String>) -> Result<T, FileError> {
    Err(FileError(msg.into()))
}

/// JSON that refuses an object holding the same key twice.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Strict, E> {
        Ok(Strict(Value::Bool(v)))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Strict, E> {
        Ok(Strict(Value::from(v)))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Strict, E> {
        Ok(Strict(Value::from(v)))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Strict, E> {
        Ok(Strict(json!(v)))
    }
    fn visit_str<E>(self, v: &str) -> Result<Strict, E> {
        Ok(Strict(Value::String(v.to_owned())))
    }
    fn visit_string<E>(self, v: String) -> Result<Strict, E> {
        Ok(Strict(Value::String(v)))
    }
    fn visit_unit<E>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }
    fn visit_none<E>(self) -> Result<Strict, E> {
        Ok(Strict(Value::Null))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Strict, A::Error> {
        let mut out = vec![];
        while let Some(Strict(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Strict(Value::Array(out)))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Strict, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            let Strict(v) = map.next_value()?;
            if out.insert(k.clone(), v).is_some() {
                return Err(de::Error::custom(format!("the key \"{k}\" appears twice")));
            }
        }
        Ok(Strict(Value::Object(out)))
    }
}

/// One reading of the text (model `LawFile.lean`, 6 Dec 2026): a key may not be written with a
/// backslash escape, and a number is plain digits (no sign, fraction or exponent) no larger than
/// 2^53 - 1, so every JSON reader in every language reads it the same. Text too deep is refused
/// before anything walks into it.
fn scan(text: &str, deepest: usize) -> Result<(), FileError> {
    scan_shape(text, deepest)?;
    match too_large(text).next() {
        Some(at) => err(format!("{} is larger than 2^53 - 1", &text[at])),
        None => Ok(()),
    }
}

/// The largest whole number a file can hold: 2^53 - 1.
pub const LARGEST: u64 = 9_007_199_254_740_991;
/// How many objects and lists of a law may stand inside one another, the law itself counted, both as
/// it is written and in its normal form, where everything left out is written. So a law that can be
/// read can be written and read again.
const DEEPEST: usize = 64;
/// The same for a file with laws in it, or any other. The parser itself stops at 128.
const DEEPEST_FILE: usize = 120;

/// The numbers past the largest a file can hold, by where they stand.
fn too_large(text: &str) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
    let b = text.as_bytes();
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < b.len() {
            match b[i] {
                b'"' => {
                    i += 1;
                    while i < b.len() && b[i] != b'"' {
                        i += if b[i] == b'\\' { 2 } else { 1 };
                    }
                    i += 1;
                }
                c if c.is_ascii_digit() => {
                    let start = i;
                    while i < b.len() && b[i].is_ascii_digit() {
                        i += 1;
                    }
                    // one that begins with 0 is no number in JSON, and the parser says so
                    if b[start] != b'0' && text[start..i].parse::<u64>().map_or(true, |n| n > LARGEST) {
                        return Some(start..i);
                    }
                }
                _ => i += 1,
            }
        }
        None
    })
}

fn scan_shape(text: &str, deepest: usize) -> Result<(), FileError> {
    let mut nested = 0usize;
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' => {
                let start = i;
                let mut escaped = false;
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        escaped = true;
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
                let mut j = i;
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if escaped && j < b.len() && b[j] == b':' {
                    return err(format!(
                        "a key is written with an escape: {}",
                        &text[start..i.min(text.len())]
                    ));
                }
            }
            c if c == b'-' || c.is_ascii_digit() => {
                let start = i;
                while i < b.len()
                    && (b[i].is_ascii_digit() || matches!(b[i], b'-' | b'+' | b'.' | b'e' | b'E'))
                {
                    i += 1;
                }
                let tok = &text[start..i];
                if !tok.bytes().all(|c| c.is_ascii_digit()) {
                    return err(format!("{tok} is not a plain whole number"));
                }
            }
            b'{' | b'[' => {
                nested += 1;
                if nested > deepest {
                    return err(format!("nested more than {deepest} objects and lists deep"));
                }
                i += 1;
            }
            b'}' | b']' => {
                nested = nested.saturating_sub(1);
                i += 1;
            }
            _ => i += 1,
        }
    }
    Ok(())
}

/// Parse JSON text, refusing duplicate keys, escaped keys and numbers that are not plain.
pub fn parse_json(text: &str) -> Result<Value, FileError> {
    scan(text, DEEPEST_FILE)?;
    parse_strict(text)
}

fn parse_strict(text: &str) -> Result<Value, FileError> {
    serde_json::from_str::<Strict>(text)
        .map(|s| s.0)
        .map_err(|e| FileError(format!("not readable JSON: {e}")))
}

pub(crate) fn obj<'a>(j: &'a Value, what: &str) -> Result<&'a Map<String, Value>, FileError> {
    j.as_object()
        .ok_or_else(|| FileError(format!("{what} must be an object, got {j}")))
}

pub(crate) fn only_fields(
    m: &Map<String, Value>,
    allowed: &[&str],
    what: &str,
) -> Result<(), FileError> {
    for k in m.keys() {
        if !allowed.contains(&k.as_str()) {
            return err(format!(
                "unknown field \"{k}\" in {what}: expected {}",
                allowed.join(", ")
            ));
        }
    }
    Ok(())
}

pub(crate) fn name(j: &Value, what: &str) -> Result<String, FileError> {
    j.as_str()
        .map(str::to_owned)
        .ok_or_else(|| FileError(format!("{what} must be a name (a string), got {j}")))
}

pub(crate) fn nat(j: &Value, what: &str) -> Result<u64, FileError> {
    j.as_u64()
        .filter(|n| *n <= LARGEST)
        .ok_or_else(|| FileError(format!("{what} must be a whole number up to 2^53 - 1, got {j}")))
}

/// Is this field name written without an escape? A key with one is refused in a law, so nothing that
/// stands before a colon may need one: an act, a setting, an account.
pub(crate) fn written_as_is(name: &str) -> bool {
    name.bytes().all(|c| c >= b' ' && c != b'"' && c != b'\\')
}

pub(crate) fn as_is(name: &str) -> Result<String, FileError> {
    if written_as_is(name) {
        Ok(name.to_owned())
    } else {
        err(format!("the name {name:?} needs an escape"))
    }
}

pub fn parse_level(j: &Value) -> Result<Level, FileError> {
    let s = j
        .as_str()
        .ok_or_else(|| FileError(format!("a level must be a string, got {j}")))?;
    Level::from_name(s).ok_or_else(|| {
        FileError(format!(
            "unknown level \"{s}\": expected use, sensitive or amend"
        ))
    })
}

pub fn parse_validator(j: &Value) -> Result<Validator, FileError> {
    validator_within(j, DEEPEST - 1)
}

/// `left` is how many objects and lists it may take: 63 in a law itself, and 61 in a grant, which
/// stands in a list in the law.
fn validator_within(j: &Value, left: usize) -> Result<Validator, FileError> {
    if left == 0 {
        return err("a validator is nested too deep");
    }
    match j {
        Value::String(s) if s == "anyone" => Ok(Validator::Anyone),
        Value::String(s) if s == "nobody" => Ok(Validator::Nobody),
        Value::Object(m) => {
            if let Some(k) = m.get("key") {
                only_fields(m, &["key"], "a key validator")?;
                let k = name(k, "\"key\"")?;
                if k.starts_with(RULE_PREFIX) {
                    return err("a key may not be named like a rule");
                }
                Ok(Validator::Key(k))
            } else if let Some(r) = m.get("rule") {
                only_fields(m, &["rule", "with"], "a rule")?;
                let none = Value::Object(Map::new());
                let with = m.get("with").unwrap_or(&none);
                let digest = name(r, "\"rule\"")?;
                Ok(Validator::Rule(RuleUse::within(&digest, with, left - 1)?))
            } else if let Some(a) = m.get("account") {
                only_fields(m, &["account", "level"], "an account validator")?;
                let lvl = m
                    .get("level")
                    .ok_or_else(|| FileError("an account validator needs a \"level\"".into()))?;
                Ok(Validator::Account(
                    name(a, "\"account\"")?,
                    parse_level(lvl)?,
                ))
            } else if let Some(b) = m.get("both") {
                only_fields(m, &["both"], "\"both\"")?;
                let (v, w) = pair(b, "both", left)?;
                Ok(Validator::both(v, w))
            } else if let Some(e) = m.get("either") {
                only_fields(m, &["either"], "\"either\"")?;
                let (v, w) = pair(e, "either", left)?;
                Ok(Validator::either(v, w))
            } else if let Some(k) = m.get("atLeast") {
                only_fields(m, &["atLeast", "of"], "\"atLeast\"")?;
                if left < 2 {
                    return err("a validator is nested too deep");
                }
                let k = nat(k, "\"atLeast\"")?;
                let of = m
                    .get("of")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        FileError("\"atLeast\" needs \"of\", a list of validators".into())
                    })?
                    .iter()
                    .map(|v| validator_within(v, left.saturating_sub(2)))
                    .collect::<Result<_, _>>()?;
                Ok(Validator::AtLeast(k, of))
            } else {
                err(format!("unknown validator: {j}"))
            }
        }
        _ => err(format!("unknown validator: {j}")),
    }
}

fn pair(j: &Value, name: &str, left: usize) -> Result<(Validator, Validator), FileError> {
    match j.as_array().map(Vec::as_slice) {
        Some([v, w]) => {
            let inner = left.saturating_sub(2);
            Ok((validator_within(v, inner)?, validator_within(w, inner)?))
        }
        _ => err(format!("\"{name}\" takes exactly two validators")),
    }
}

pub(crate) fn str_list(j: &Value, what: &str) -> Result<Vec<String>, FileError> {
    let arr = j
        .as_array()
        .ok_or_else(|| FileError(format!("{what} must be a list")))?;
    arr.iter()
        .map(|a| {
            a.as_str()
                .map(str::to_owned)
                .ok_or_else(|| FileError(format!("{what} must hold names, got {a}")))
        })
        .collect()
}

/// The acts a grant or an ask names. Each may stand as a field name in `levels`, so it is written as
/// it is everywhere: whatever a grant names can be given a level. Lean: `parseAct`.
pub(crate) fn act_names(j: Option<&Value>) -> Result<Vec<String>, FileError> {
    let acts = str_list(j.unwrap_or(&Value::Null), "\"acts\"")?;
    acts.iter().map(|act| as_is(act)).collect()
}

pub fn parse_grant(j: &Value) -> Result<Grant, FileError> {
    let m = obj(j, "a grant")?;
    only_fields(
        m,
        &[
            "id", "holder", "acts", "passOn", "expires", "reach", "since", "cap", "budget",
        ],
        "a grant",
    )?;
    let reach = match m.get("reach") {
        None => Level::Use,
        Some(r) => parse_level(r)?,
    };
    let since = match m.get("since") {
        None => 0,
        Some(n) => nat(n, "\"since\"")?,
    };
    let id = name(
        m.get("id")
            .ok_or_else(|| FileError("a grant needs an \"id\"".into()))?,
        "a grant's \"id\"",
    )?;
    let expires = match m.get("expires") {
        None => None,
        Some(e) => Some(nat(e, "\"expires\"")?),
    };
    let holder = validator_within(
        m.get("holder")
            .ok_or_else(|| FileError("a grant needs a \"holder\"".into()))?,
        DEEPEST - 3,
    )?;
    let acts = act_names(m.get("acts"))?;
    let pass_on = match m.get("passOn") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(other) => return err(format!("\"passOn\" must be true or false, got {other}")),
    };
    let cap = m.get("cap").map(|e| nat(e, "\"cap\"")).transpose()?;
    let budget = m.get("budget").map(|e| nat(e, "\"budget\"")).transpose()?;
    Ok(Grant {
        id,
        holder,
        acts,
        pass_on,
        expires,
        reach,
        since,
        cap,
        budget,
    })
}

fn parse_prove_new_keys(m: &Map<String, Value>) -> Result<Option<bool>, FileError> {
    match m.get("proveNewKeys") {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(other) => err(format!(
            "\"proveNewKeys\" must be true or false, got {other}"
        )),
    }
}

pub fn parse_law(j: &Value) -> Result<Law, FileError> {
    let m = obj(j, "a law")?;
    only_fields(
        m,
        &[
            "use",
            "sensitive",
            "amend",
            "defaultLevel",
            "levels",
            "grants",
            "revision",
            "amendDelay",
            "veto",
            "recovery",
            "recoveryDelay",
            "proveNewKeys",
            "version",
        ],
        "a law",
    )?;
    let opt_nat = |k: &str| -> Result<u64, FileError> { m.get(k).map_or(Ok(0), |n| nat(n, k)) };
    match m
        .get("version")
        .map(|v| nat(v, "\"version\""))
        .transpose()?
    {
        None | Some(LANGUAGE_VERSION) => {}
        Some(0) => return err("version 0 does not exist"),
        Some(n) => {
            return err(format!(
                "written in version {n} of the language; this reader knows {LANGUAGE_VERSION}"
            ))
        }
    }
    let revision = opt_nat("revision")?;
    let amend_delay = opt_nat("amendDelay")?;
    let recovery_delay = opt_nat("recoveryDelay")?;
    let prove_new_keys = parse_prove_new_keys(m)?.unwrap_or(true);
    let opt_validator = |k: &str| -> Result<Validator, FileError> {
        m.get(k).map_or(Ok(Validator::Nobody), parse_validator)
    };
    let veto = opt_validator("veto")?;
    let recovery = opt_validator("recovery")?;
    let need = |k: &str| {
        m.get(k)
            .ok_or_else(|| FileError(format!("a law needs \"{k}\"")))
    };
    let use_ = parse_validator(need("use")?)?;
    let sensitive = parse_validator(need("sensitive")?)?;
    let amend = parse_validator(need("amend")?)?;
    let default_level = parse_level(need("defaultLevel")?)?;
    let mut levels = BTreeMap::new();
    match m.get("levels") {
        None => {}
        Some(Value::Object(kvs)) => {
            for (name, l) in kvs {
                levels.insert(as_is(name)?, parse_level(l)?);
            }
        }
        Some(other) => return err(format!("\"levels\" must be an object, got {other}")),
    }
    let grants = match m.get("grants") {
        None => vec![],
        Some(g) => g
            .as_array()
            .ok_or_else(|| FileError("\"grants\" must be a list".into()))?
            .iter()
            .map(parse_grant)
            .collect::<Result<Vec<Grant>, _>>()?,
    };
    let mut ids: Vec<&str> = grants.iter().map(|g| g.id.as_str()).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return err("two grants in one law share an id");
    }
    if grants.iter().any(|g| g.since > revision) {
        return err("a grant is stamped later than the law's revision");
    }
    Ok(Law {
        use_,
        sensitive,
        amend,
        default_level,
        levels,
        grants,
        revision,
        amend_delay,
        veto,
        recovery,
        recovery_delay,
        prove_new_keys,
    })
}

/// Lean `LawFile.lean`: `languageVersion`.
pub const LANGUAGE_VERSION: u64 = 1;

/// Lean `LawFile.lean`: `Reading`: three answers, not two. A law in a later version of the
/// language is not a broken file: the reader says "update", keeps what it has, writes nothing.
#[derive(Clone, Debug)]
pub enum Reading {
    Law(Box<Law>),
    UpdateRequired(u64),
    Malformed(String),
}

/// Lean `LawFile.lean`: `open_`: strict scan, JSON, then the version before anything else.
pub fn open_law(text: &str) -> Reading {
    // A later version may allow larger numbers, and the parser stops at some of them. So each is
    // read as one that is just too large, and the version says what that means.
    let mut held = String::with_capacity(text.len());
    let mut done = 0;
    for at in too_large(text) {
        held += &text[done..at.start];
        held += "9007199254740992";
        done = at.end;
    }
    held += &text[done..];
    let j = match scan_shape(text, DEEPEST).and_then(|()| parse_strict(&held)) {
        Ok(j) => j,
        Err(e) => return Reading::Malformed(e.0),
    };
    match read_law_value(&j) {
        Reading::Law(_) if done > 0 => {
            Reading::Malformed("a number is larger than 2^53 - 1".into())
        }
        reading => reading,
    }
}

/// Read the law represented by a JSON value, with the same rules as opening its serialized text.
pub fn open_law_value(value: &Value) -> Reading {
    if plainly_serializable(value, 64) {
        read_law_value(value)
    } else {
        // Use the text reader for unusual numbers, keys, and deep inputs so they get its
        // precise diagnostics. A Value cannot contain duplicate object keys.
        open_law(&value.to_string())
    }
}

fn plainly_serializable(value: &Value, depth: u32) -> bool {
    if depth == 0 {
        return false;
    }
    match value {
        Value::Number(n) => n.as_u64().is_some_and(|n| n <= LARGEST),
        Value::Array(values) => values.iter().all(|v| plainly_serializable(v, depth - 1)),
        Value::Object(fields) => fields.iter().all(|(key, value)| {
            written_as_is(key) && plainly_serializable(value, depth - 1)
        }),
        _ => true,
    }
}

fn read_law_value(j: &Value) -> Reading {
    if let Some(v) = j.as_object().and_then(|m| m.get("version")) {
        match nat(v, "\"version\"") {
            Err(e) => return Reading::Malformed(e.0),
            Ok(0) => return Reading::Malformed("version 0 does not exist".into()),
            Ok(n) if n > LANGUAGE_VERSION => return Reading::UpdateRequired(n),
            Ok(_) => {}
        }
    }
    match parse_law(j) {
        Ok(l) => Reading::Law(Box::new(l)),
        Err(e) => Reading::Malformed(e.0),
    }
}

/// Read a law from text. Lean: `LawFile.read`.
pub fn read_law(text: &str) -> Result<Law, FileError> {
    match open_law(text) {
        Reading::Law(l) => Ok(*l),
        Reading::UpdateRequired(n) => err(format!(
            "written in version {n} of the language; this reader knows {LANGUAGE_VERSION}: update"
        )),
        Reading::Malformed(e) => err(e),
    }
}

/// Could this law, written down, be read again as itself? A draft that could not is refused before
/// anyone signs it.
pub fn check_law(law: &Law) -> Result<(), FileError> {
    match read_law(&canonical(&law_json(law))) {
        Ok(read) if read == *law => Ok(()),
        Ok(_) => err("no law file holds this law: it would be read as another"),
        Err(e) => err(format!("no law file holds this law: {e}")),
    }
}

pub fn parse_link(j: &Value) -> Result<Link, FileError> {
    let m = obj(j, "a link")?;
    only_fields(
        m,
        &[
            "target", "grant", "since", "issuer", "to", "acts", "passOn", "expires",
        ],
        "a link",
    )?;
    let since = m.get("since").map_or(Ok(0), |n| nat(n, "\"since\""))?;
    let target = name(
        m.get("target")
            .ok_or_else(|| FileError("a link needs \"target\"".into()))?,
        "\"target\"",
    )?;
    let grant = name(
        m.get("grant")
            .ok_or_else(|| FileError("a link needs \"grant\"".into()))?,
        "\"grant\"",
    )?;
    let pass_on = match m.get("passOn") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(other) => return err(format!("\"passOn\" must be true or false, got {other}")),
    };
    let expires = match m.get("expires") {
        None => None,
        Some(e) => Some(nat(e, "\"expires\"")?),
    };
    let issuer = m
        .get("issuer")
        .and_then(Value::as_array)
        .ok_or_else(|| FileError("a link needs \"issuer\", a list of keys".into()))?
        .iter()
        .map(|k| name(k, "an issuer key"))
        .collect::<Result<_, _>>()?;
    let to = name(
        m.get("to")
            .ok_or_else(|| FileError("a link needs \"to\"".into()))?,
        "\"to\"",
    )?;
    let acts = str_list(
        m.get("acts")
            .ok_or_else(|| FileError("a link needs \"acts\"".into()))?,
        "\"acts\"",
    )?;
    Ok(Link {
        target,
        grant,
        since,
        issuer,
        to,
        acts,
        pass_on,
        expires,
    })
}

/// A world file: `{"accounts": {"<id>": <law>, ...}}`.
pub fn parse_world(j: &Value) -> Result<World, FileError> {
    let m = obj(j, "a world")?;
    only_fields(m, &["accounts"], "a world")?;
    parse_accounts(
        m.get("accounts")
            .ok_or_else(|| FileError("a world needs \"accounts\"".into()))?,
    )
}

/// `{"<id>": <law>, ...}`, as in the model's `conformance/worlds.json`.
pub fn parse_accounts(j: &Value) -> Result<World, FileError> {
    let accts = obj(j, "\"accounts\"")?;
    let mut world = World::default();
    for (id, law) in accts {
        let law = parse_law(law).map_err(|e| FileError(format!("account {id}: {e}")))?;
        world.accounts.insert(as_is(id)?, law);
    }
    Ok(world)
}

/// The canonical text of a value: fields sorted by code point, no whitespace (RFC 8785, for the
/// whole numbers used here). Every digest and signature is over this. It sorts for itself:
/// `Value::to_string` keeps whatever order the map keeps, and that changes when any crate in the
/// build turns on `serde_json/preserve_order`, as the rule engine does.
pub fn canonical(v: &Value) -> String {
    fn write(v: &Value, out: &mut String) {
        match v {
            Value::Object(m) => {
                let mut fields: Vec<_> = m.iter().collect();
                fields.sort_by_key(|(k, _)| *k);
                out.push('{');
                for (i, (k, v)) in fields.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&Value::from(k.as_str()).to_string());
                    out.push(':');
                    write(v, out);
                }
                out.push('}');
            }
            Value::Array(vs) => {
                out.push('[');
                for (i, v) in vs.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(v, out);
                }
                out.push(']');
            }
            plain => out.push_str(&plain.to_string()),
        }
    }
    let mut out = String::new();
    write(v, &mut out);
    out
}

pub fn level_json(l: Level) -> Value {
    Value::String(l.name().into())
}

pub fn validator_json(v: &Validator) -> Value {
    match v {
        Validator::Key(k) => json!({ "key": k }),
        Validator::Rule(r) => r.to_json(),
        Validator::Account(a, l) => json!({ "account": a, "level": l.name() }),
        Validator::Both(x, y) => json!({ "both": [validator_json(x), validator_json(y)] }),
        Validator::Either(x, y) => json!({ "either": [validator_json(x), validator_json(y)] }),
        Validator::Anyone => json!("anyone"),
        Validator::Nobody => json!("nobody"),
        Validator::AtLeast(k, vs) => {
            json!({ "atLeast": k, "of": vs.iter().map(validator_json).collect::<Vec<_>>() })
        }
    }
}

pub fn grant_json(g: &Grant) -> Value {
    let mut j = json!({ "id": g.id, "holder": validator_json(&g.holder), "acts": g.acts, "passOn": g.pass_on,
                        "reach": level_json(g.reach), "since": g.since });
    if let Some(m) = j.as_object_mut() {
        for (k, v) in [("expires", g.expires), ("cap", g.cap), ("budget", g.budget)] {
            if let Some(v) = v {
                m.insert(k.into(), json!(v));
            }
        }
    }
    j
}

pub fn law_json(l: &Law) -> Value {
    let levels: Map<String, Value> = l
        .levels
        .iter()
        .map(|(k, v)| (k.clone(), level_json(*v)))
        .collect();
    let mut j = json!({
        "use": validator_json(&l.use_),
        "sensitive": validator_json(&l.sensitive),
        "amend": validator_json(&l.amend),
        "defaultLevel": level_json(l.default_level),
        "levels": levels,
        "grants": l.grants.iter().map(grant_json).collect::<Vec<_>>(),
        "revision": l.revision,
        "amendDelay": l.amend_delay,
        "veto": validator_json(&l.veto),
        "recovery": validator_json(&l.recovery),
        "recoveryDelay": l.recovery_delay,
        "version": LANGUAGE_VERSION,
    });
    // Written only when it is off, so a law that keeps the default has the digest it always had.
    if !l.prove_new_keys {
        j["proveNewKeys"] = json!(false);
    }
    j
}

pub fn world_json(w: &World) -> Value {
    let accounts: Map<String, Value> = w
        .accounts
        .iter()
        .map(|(id, l)| (id.clone(), law_json(l)))
        .collect();
    json!({ "accounts": accounts })
}

/// The law in the model's normal form: every field written (`proveNewKeys` only when false), thresholds kept as written
/// (`{"atLeast":k,"of":[...]}`, never spelled out). Digests and account ids are taken of this.
pub fn law_json_normal(l: &Law) -> Value {
    law_json(l)
}

/// A law written for people: pretty JSON.
pub fn write_law(l: &Law) -> String {
    serde_json::to_string_pretty(&law_json(l)).unwrap_or_default()
}

/// A statement, as the model writes it:
/// `{"domain", "target", "act": A | "amend": digest, "seen": [{"account", "revision"}]}`.
pub fn parse_statement(j: &Value) -> Result<crate::model::Statement, FileError> {
    let m = obj(j, "a statement")?;
    only_fields(
        m,
        &["domain", "target", "act", "amend", "seen"],
        "a statement",
    )?;
    let what = match (m.get("act"), m.get("amend")) {
        (Some(a), None) => crate::model::What::Act(as_is(&name(a, "\"act\"")?)?),
        (None, Some(d)) => crate::model::What::Amend(name(d, "\"amend\"")?),
        _ => return err("a statement names exactly one of \"act\" and \"amend\""),
    };
    let seen = m
        .get("seen")
        .and_then(Value::as_array)
        .ok_or_else(|| FileError("a statement needs \"seen\", a list".into()))?
        .iter()
        .map(|p| {
            let pm = obj(p, "a seen account")?;
            only_fields(pm, &["account", "revision"], "a seen account")?;
            Ok((
                name(pm.get("account").unwrap_or(&Value::Null), "\"account\"")?,
                nat(pm.get("revision").unwrap_or(&Value::Null), "\"revision\"")?,
            ))
        })
        .collect::<Result<_, FileError>>()?;
    Ok(crate::model::Statement {
        domain: name(m.get("domain").unwrap_or(&Value::Null), "\"domain\"")?,
        target: name(m.get("target").unwrap_or(&Value::Null), "\"target\"")?,
        what,
        seen,
    })
}

/// The statement as written; `seen` is sorted by account so the signed bytes have one form.
pub fn statement_json(s: &crate::model::Statement) -> Value {
    let mut sorted = s.seen.clone();
    sorted.sort();
    let seen: Vec<Value> = sorted
        .iter()
        .map(|(a, r)| json!({"account": a, "revision": r}))
        .collect();
    let mut j = json!({"domain": s.domain, "target": s.target, "seen": seen});
    if let Some(m) = j.as_object_mut() {
        match &s.what {
            crate::model::What::Act(a) => m.insert("act".into(), json!(a)),
            crate::model::What::Amend(d) => m.insert("amend".into(), json!(d)),
        };
    }
    j
}

/// Lean `LawFile.lean`: `parseLayer`: a law file with every field optional, no `revision`, and
/// `drop` (grant ids to remove from farther layers).
pub fn parse_layer(j: &Value) -> Result<crate::model::Layer, FileError> {
    let m = obj(j, "a layer")?;
    only_fields(
        m,
        &[
            "use",
            "sensitive",
            "amend",
            "defaultLevel",
            "levels",
            "grants",
            "amendDelay",
            "veto",
            "recovery",
            "recoveryDelay",
            "proveNewKeys",
            "version",
            "drop",
        ],
        "a layer",
    )?;
    if let Some(v) = m.get("version") {
        let n = nat(v, "\"version\"")?;
        if n != LANGUAGE_VERSION {
            return err(format!("version {n} is not readable here"));
        }
    }
    let v = |k: &str| m.get(k).map(parse_validator).transpose();
    let n = |k: &str| m.get(k).map(|x| nat(x, k)).transpose();
    let mut levels = BTreeMap::new();
    match m.get("levels") {
        None => {}
        Some(Value::Object(kvs)) => {
            for (name, l) in kvs {
                levels.insert(as_is(name)?, parse_level(l)?);
            }
        }
        Some(other) => return err(format!("\"levels\" must be an object, got {other}")),
    }
    let grants = match m.get("grants") {
        None => vec![],
        Some(g) => g
            .as_array()
            .ok_or_else(|| FileError("\"grants\" must be a list".into()))?
            .iter()
            .map(parse_grant)
            .collect::<Result<Vec<_>, _>>()?,
    };
    let mut ids: Vec<&str> = grants.iter().map(|g| g.id.as_str()).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return err("two grants in one layer share an id");
    }
    let drop = match m.get("drop") {
        None => vec![],
        Some(d) => str_list(d, "\"drop\"")?,
    };
    Ok(crate::model::Layer {
        use_: v("use")?,
        sensitive: v("sensitive")?,
        amend: v("amend")?,
        veto: v("veto")?,
        recovery: v("recovery")?,
        amend_delay: n("amendDelay")?,
        recovery_delay: n("recoveryDelay")?,
        default_level: m.get("defaultLevel").map(parse_level).transpose()?,
        levels,
        grants,
        prove_new_keys: parse_prove_new_keys(m)?,
        drop,
    })
}

/// Lean `LawFile.lean`: `readLayer`: as strictly as a law; a later version is not read.
pub fn read_layer(text: &str) -> Result<crate::model::Layer, FileError> {
    scan(text, DEEPEST)?;
    parse_layer(&parse_strict(text)?)
}

/// Lean `LawFile.lean`: `resolveTexts`: read layers, nearest first, and fold them into one law;
/// `None` when a layer cannot be read or the layers together leave a gap.
pub fn resolve_texts(texts: &[&str]) -> Option<Law> {
    let layers = texts
        .iter()
        .map(|t| read_layer(t))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    crate::model::resolve(&layers)
}

#[cfg(test)]
mod value_reading_tests {
    use super::*;

    #[test]
    fn value_reader_matches_the_text_reader() {
        let law = law_json(&Law::single(Validator::Anyone));
        let mut deep = law.clone();
        for _ in 0..140 {
            deep = json!([deep]);
        }
        for value in [
            law,
            json!({"version": 2}),
            json!({"version": 0}),
            json!({"version": 9007199254740991_u64}),
            json!({"version": 9007199254740992_u64}),
            json!({"version": 2, "other": -1}),
            json!({"version": 2, "other": 1.0}),
            json!({"version": 2, "other": {"escaped\nkey": true}}),
            json!({"version": 2, "other": {"escaped\\key": true}}),
            json!({"version": 2, "other": {"literal": "\n"}}),
            deep,
        ] {
            match (open_law_value(&value), open_law(&value.to_string())) {
                (Reading::Law(a), Reading::Law(b)) => assert_eq!(a, b),
                (Reading::UpdateRequired(a), Reading::UpdateRequired(b)) => assert_eq!(a, b),
                (Reading::Malformed(a), Reading::Malformed(b)) => assert_eq!(a, b),
                (a, b) => panic!("different readings: {a:?} and {b:?}"),
            }
        }
    }
}
