//! Runs a rule: a small program an account installs and its law asks. This is the engine called
//! `cedar/4` in a rule's document: a part of the Cedar policy language, version 4, asked one
//! question.
//!
//! ```text
//! principal  Account::"<the account the act is done on>"
//! action     Action::"<the act>"
//! resource   Account::"<the same account>"
//! context    { act: "<the act, as text>", now: datetime, settings: {..} }
//! ```
//!
//! The answer is yes if the policies allow the request and none of them fails. It is no if they do
//! not allow it, or if one of them fails. Cedar by itself passes over a policy that fails, which
//! would drop a `forbid` unseen.
//!
//! There is no answer, and this engine cannot tell, for a source that does not read, one that uses
//! what is not in [`FUNCTIONS`] or a word of [`NOT_HERE`], one with another character outside its
//! texts than those of ASCII ([`is_ours`]), and a source, settings or a name past a limit. A later version may read more, so a no here could be a yes there. Cedar refuses what it
//! does not know while reading, never later. `conformance/cedar-4.json` holds the answers that must
//! stay as they are when the Cedar release this crate is pinned to changes.
//!
//! The part is small so that another engine can be written: allowing and forbidding, `when` and
//! `unless`, comparing and counting, sets, records, dates and lengths of time.
//!
//! Every engine must give the same answer, so nothing here depends on the machine. Cedar has no
//! loops, no clock and no network, and its values cannot grow, so the limits on size bound its
//! work. It does stop early when its stack runs low, and that depends on who calls it, so the
//! limits also keep every source shallow and there is always stack enough for one.

use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityId, EntityTypeName, EntityUid, PolicySet,
    Request, RestrictedExpression,
};
use serde_json::Value;

/// The most bytes of source.
pub const MAX_SOURCE: usize = 4096;
/// The most words, texts and signs in a source: see [`check`].
pub const MAX_TOKENS: usize = 512;
/// How deep brackets of any kind may nest in a source.
pub const MAX_DEPTH: usize = 16;
/// The most bytes of settings, as JSON with no spaces.
pub const MAX_SETTINGS: usize = 4096;

/// The most bytes of an act's name, and of an account's.
pub const MAX_NAME: usize = 1024;

/// Every function and method a rule may call.
pub const FUNCTIONS: [&str; 14] = [
    "contains",
    "containsAll",
    "containsAny",
    "datetime",
    "duration",
    "durationSince",
    "offset",
    "toDate",
    "toDays",
    "toHours",
    "toMilliseconds",
    "toMinutes",
    "toSeconds",
    "toTime",
];
/// Words and signs of Cedar 4 that a rule may not have outside a text or a comment.
pub const NOT_HERE: [&str; 4] = ["is", "like", "?", "@"];
/// The words that are no function and may stand before a bracket.
const BEFORE_BRACKET: [&str; 6] = ["permit", "forbid", "if", "then", "else", "in"];

/// Enough for any source within the limits, in a debug build too.
#[cfg(any(debug_assertions, not(target_arch = "wasm32")))]
const STACK: usize = 32 * 1024 * 1024;
/// A module's memory never shrinks, and a home drops one that grew too large, so an optimized
/// module takes no more than several times what the deepest source uses.
#[cfg(all(not(debug_assertions), target_arch = "wasm32"))]
const STACK: usize = 4 * 1024 * 1024;

/// What a rule is asked: may this act be done, on this account, now?
#[derive(Clone, Copy, Debug)]
pub struct Question<'a> {
    pub act: &'a str,
    pub account: &'a str,
    /// seconds since 1970
    pub at: u64,
}

/// Is this source within the limits, and of the part of Cedar a rule may use? A run of ASCII
/// letters, digits and `_` is one token, and holds digits only if it starts with one; a text in quotes is one, and so is any other character
/// that is not white space. Comments are not counted.
///
/// This reads the source beside Cedar, so the two must see the same tokens in it. Outside a text
/// in quotes it holds the printable characters of ASCII and as white space a blank, a tab, `\n` and
/// `\r`, nothing else: Cedar passes over every blank of Unicode, and which characters are letters
/// changes between releases of Unicode. A comment ends with its line, at `\n` or `\r`.
fn is_ours(source: &str) -> Result<(), String> {
    if source.len() > MAX_SOURCE {
        return Err(format!("a rule takes at most {MAX_SOURCE} bytes"));
    }
    let (mut tokens, mut depth) = (0, 0usize);
    let mut rest = source.chars().peekable();
    // The word just before, if the last token was one.
    let mut word = String::new();
    while let Some(c) = rest.next() {
        let white = matches!(c, ' ' | '\t' | '\n' | '\r');
        if !white && !c.is_ascii_graphic() {
            return Err(format!("a rule has {c:?} only in a text"));
        }
        let before = if white || c == '/' && rest.peek() == Some(&'/') {
            String::new()
        } else {
            std::mem::take(&mut word)
        };
        match c {
            _ if white => continue,
            '/' if rest.peek() == Some(&'/') => {
                while let Some(c) = rest.next_if(|c| !matches!(c, '\n' | '\r')) {
                    if c != '\t' && c != ' ' && !c.is_ascii_graphic() {
                        return Err(format!("a rule has {c:?} only in a text"));
                    }
                }
                continue;
            }
            '"' => {
                while let Some(c) = rest.next() {
                    match c {
                        '\\' => {
                            rest.next();
                        }
                        '"' => break,
                        _ => {}
                    }
                }
            }
            '(' | '[' | '{' => {
                let known = |list: &[&str]| list.contains(&before.as_str());
                if c == '(' && !before.is_empty() && !known(&FUNCTIONS) && !known(&BEFORE_BRACKET) {
                    return Err(format!("a rule has no `{before}()`"));
                }
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(format!("a rule nests brackets at most {MAX_DEPTH} deep"));
                }
            }
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            c if c.is_ascii_alphanumeric() || c == '_' => {
                word.push(c);
                while let Some(c) = rest.next_if(|c| c.is_ascii_alphanumeric() || *c == '_') {
                    word.push(c);
                }
                // Cedar ends a number where its digits end, so to it `1is` is two words.
                if c.is_ascii_digit() && !word.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("a rule has no `{word}`: a word starts with a letter or `_`"));
                }
                if NOT_HERE.contains(&word.as_str()) {
                    return Err(format!("a rule has no `{word}`"));
                }
            }
            c if NOT_HERE.iter().any(|sign| sign.starts_with(c) && sign.len() == 1) => {
                return Err(format!("a rule has no `{c}`"));
            }
            _ => {}
        }
        tokens += 1;
        if tokens > MAX_TOKENS {
            return Err(format!("a rule takes at most {MAX_TOKENS} words and signs"));
        }
    }
    Ok(())
}

/// For whoever writes a rule: why this source could never say yes, if it could not.
pub fn check(source: &str) -> Result<(), String> {
    is_ours(source)?;
    let policies = on_enough_stack(|| read(source))?;
    if policies.is_empty() {
        return Err("this rule says nothing, so it allows nothing".into());
    }
    Ok(())
}

fn read(source: &str) -> Result<PolicySet, String> {
    source
        .parse()
        .map_err(|e: cedar_policy::ParseErrors| format!("this rule does not read: {e}"))
}

/// Does the rule say yes to this question, under these settings? `None` if this engine cannot tell.
pub fn allows(source: &str, settings: &Value, question: &Question<'_>) -> Option<bool> {
    is_ours(source).ok()?;
    on_enough_stack(|| {
        let policies = read(source).ok()?;
        let request = request(settings, question)?;
        let answer = Authorizer::new().is_authorized(&request, &policies, &Entities::empty());
        let failed = answer.diagnostics().errors().next().is_some();
        Some(answer.decision() == Decision::Allow && !failed)
    })
}

fn on_enough_stack<T>(run: impl FnOnce() -> T) -> T {
    stacker::maybe_grow(STACK, STACK, run)
}

fn uid(kind: &str, id: &str) -> Option<EntityUid> {
    let kind: EntityTypeName = kind.parse().ok()?;
    Some(EntityUid::from_type_name_and_id(kind, EntityId::new(id)))
}

fn request(settings: &Value, q: &Question<'_>) -> Option<Request> {
    if q.act.len() > MAX_NAME || q.account.len() > MAX_NAME {
        return None;
    }
    if !settings.is_object() || settings.to_string().len() > MAX_SETTINGS {
        return None;
    }
    let context = Context::from_pairs([
        (
            "act".to_owned(),
            RestrictedExpression::new_string(q.act.to_owned()),
        ),
        (
            "now".to_owned(),
            RestrictedExpression::new_datetime(date_time(q.at)?),
        ),
        ("settings".to_owned(), expression(settings)?),
    ])
    .ok()?;
    let account = uid("Account", q.account)?;
    Request::new(
        account.clone(),
        uid("Action", q.act)?,
        account,
        context,
        None,
    )
    .ok()
}

/// A setting as Cedar holds it. Cedar has no null, and its numbers are whole.
fn expression(v: &Value) -> Option<RestrictedExpression> {
    Some(match v {
        Value::Null => return None,
        Value::Bool(b) => RestrictedExpression::new_bool(*b),
        Value::Number(n) => RestrictedExpression::new_long(n.as_i64()?),
        Value::String(s) => RestrictedExpression::new_string(s.clone()),
        Value::Array(vs) => {
            RestrictedExpression::new_set(vs.iter().map(expression).collect::<Option<Vec<_>>>()?)
        }
        Value::Object(m) => {
            let fields = m
                .iter()
                .map(|(k, v)| Some((k.clone(), expression(v)?)))
                .collect::<Option<Vec<_>>>()?;
            RestrictedExpression::new_record(fields).ok()?
        }
    })
}

/// `2026-12-24T03:40:00Z`. None past the year 9999, which Cedar cannot write.
fn date_time(at: u64) -> Option<String> {
    let days = i64::try_from(at / 86_400).ok()?;
    let second = at % 86_400;
    // Days since 1 March of the year 0, in cycles of 400 years; a year that starts in March has
    // its leap day last.
    let z = days.checked_add(719_468)?;
    let (cycle, day) = (z / 146_097, z % 146_097);
    let year_of_cycle = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day_of_year = day - (365 * year_of_cycle + year_of_cycle / 4 - year_of_cycle / 100);
    let from_march = (5 * day_of_year + 2) / 153;
    let date = day_of_year - (153 * from_march + 2) / 5 + 1;
    let month = if from_march < 10 {
        from_march + 3
    } else {
        from_march - 9
    };
    let year = year_of_cycle + cycle * 400 + i64::from(month <= 2);
    (year <= 9999).then(|| {
        format!(
            "{year:04}-{month:02}-{date:02}T{:02}:{:02}:{:02}Z",
            second / 3600,
            second / 60 % 60,
            second % 60
        )
    })
}
