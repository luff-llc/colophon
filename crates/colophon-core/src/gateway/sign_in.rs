//! The code a person compares when a chat app signs in: made from the sign-in's own details.
//!
//! The relay runs the chat app's OAuth sign-in and tells the device what it is: who asks, the exact
//! address the answer goes back to, the challenge only that sign-in can meet, the access asked for and
//! until when. The device picks a random value after it has all of these and answers with it. Each side
//! then makes the digest and the code by itself: the relay's page from the sign-in it keeps, the device
//! from what it was told. The device never shows a code it was sent, and the relay is never sent one, so
//! two sign-ins that were mixed up show two different codes. Nobody can look for details that give a
//! wanted code, because the random value comes last.
//!
//! What it does not do: the page that shows the code is the relay's, and every request comes through the
//! relay. So this guards against a mix-up and a swapped link, not against a relay that lies. Such a relay
//! can still use an approval, within what that approval allows and until its end, which the device
//! checks on every request. And someone who sends a person a link to a sign-in of their own gets a code that
//! matches on both sides: only the address it returns to tells them apart, so an app shows that address first
//! and as large as the code. The relay seals what it passes on itself, so it can read it; an app says that
//! where the person approves.
//!
//! `conformance/chat-sign-in.json` holds the cases for the relay's side.
use super::{GatewayError, GatewayResult};
use crate::v05::encoding::{canonical, hex, parse_date};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The first line of what is hashed.
pub const SIGN_IN_DOMAIN: &str = "colophon/chat-sign-in/1";
const MAX_REDIRECT: usize = 2048;

/// One sign-in of a chat app, as the relay describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignIn {
    /// The name the chat app gives itself. Nobody checked it.
    pub name: String,
    /// The OAuth client ID.
    pub client: String,
    /// What the relay says to the person beside it, such as that it can read what passes through. Not a detail of
    /// the sign-in, so not in the digest.
    pub note: String,
    /// The exact address the sign-in returns to.
    pub redirect: String,
    /// The PKCE challenge (S256) of this sign-in.
    pub challenge: String,
    /// The access asked for, sorted, each once.
    pub scopes: Vec<String>,
    /// The end asked for (a date as the library writes them), if any.
    pub ends: Option<String>,
}

impl SignIn {
    /// Reads the body of a pairing request. Every detail must be there and well-formed: a sign-in the
    /// person can't be told about is not one they can approve.
    pub fn read(b: &Value) -> GatewayResult<Self> {
        let bad = |what: &str| GatewayError::new("invalidBody", format!("Expected {what}."));
        // Taken exactly as sent: what a trim removes differs between languages, and the relay hashes what it sent.
        let text = |k: &str| b[k].as_str().filter(|s| s.trim() == *s).unwrap_or_default().to_string();
        let name = text("name");
        if name.is_empty() || name.len() > 120 || name.chars().any(unseen) {
            return Err(bad("the chat app's name"));
        }
        let client = text("clientId");
        if client.is_empty() || client.len() > 256 || !visible(&client) {
            return Err(bad("the client ID"));
        }
        let note = b["client"].as_str().unwrap_or_default().to_string();
        if !(b["client"].is_null() || b["client"].is_string()) || note.len() > 256 || note.chars().any(unseen) {
            return Err(bad("at most a sentence for the person in client"));
        }
        let redirect = b["redirect"].as_str().unwrap_or_default().to_string();
        if !returns(&redirect) {
            return Err(bad("the exact return address"));
        }
        let challenge = b["challenge"].as_str().unwrap_or_default().to_string();
        if challenge.len() != 43 || !challenge.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c)) {
            return Err(bad("the S256 challenge"));
        }
        let asked = b["scopes"].as_array().ok_or_else(|| bad("the access asked for"))?;
        let mut scopes = asked
            .iter()
            .map(|s| s.as_str().filter(|s| !s.is_empty() && s.len() <= 64 && visible(s)).map(str::to_string))
            .collect::<Option<Vec<_>>>()
            .filter(|s| s.len() <= 16)
            .ok_or_else(|| bad("the access asked for"))?;
        scopes.sort();
        scopes.dedup();
        let ends = match &b["ends"] {
            Value::Null => None,
            Value::String(s) if parse_date(s).is_some() => Some(s.clone()),
            _ => return Err(bad("the end asked for as a date, or none")),
        };
        Ok(Self { name, client, note, redirect, challenge, scopes, ends })
    }

    /// The digest of this sign-in with the device's random value: SHA-256, in hex, of the domain, a line
    /// break and the canonical JSON of every detail.
    pub fn digest(&self, nonce: &str) -> GatewayResult<String> {
        let all = json!({"name": self.name, "client": self.client, "redirect": self.redirect, "challenge": self.challenge,
                         "scopes": self.scopes, "ends": self.ends, "nonce": nonce});
        let bytes = canonical(&all).map_err(|e| GatewayError::new("invalidBody", e.to_string()))?;
        let mut input = format!("{SIGN_IN_DOMAIN}\n").into_bytes();
        input.extend(bytes);
        Ok(hex(&Sha256::digest(&input)))
    }

    /// Where the sign-in returns to, short enough to compare: the site, or an app's own scheme with its colon.
    /// An app says which of the two it is ([`to_app`]): `chat.example:` alone reads like a site.
    pub fn returns_to(&self) -> &str {
        returns_to(&self.redirect)
    }
}

/// [`SignIn::returns_to`] for a stored address.
pub fn returns_to(redirect: &str) -> &str {
    match redirect.split_once("://") {
        Some(("https" | "http", rest)) => rest.split(['/', '?']).next().unwrap_or(rest),
        _ => redirect.split(['/', '?']).next().unwrap_or(redirect),
    }
}

/// Whether a [`returns_to`] is an app on the person's device, by its own scheme, and no site. Nothing checks
/// who made that app.
pub fn to_app(returns_to: &str) -> bool {
    returns_to.ends_with(':')
}

/// The six digits of a digest: its first 12 hex digits as a number, the last six decimal digits of it.
pub fn code(digest: &str) -> String {
    let n = digest.get(..12).and_then(|h| u64::from_str_radix(h, 16).ok()).unwrap_or(0) % 1_000_000;
    format!("{:03}-{:03}", n / 1000, n % 1000)
}

/// A character that shows nothing or turns the text around it: a name with one can look like another. These are the
/// control characters (Cc), Unicode's Default_Ignorable_Code_Point, the two separators U+2028 and U+2029, and the
/// empty Braille pattern U+2800. No others are refused inside a name. A joined emoji holds some of these: the relay
/// takes them out before it sends and hashes a name. A device that asks to join a library is held to a narrower rule
/// of its own, since no relay cleans its name first.
fn unseen(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fff8}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

fn visible(s: &str) -> bool {
    s.bytes().all(|c| (0x21..0x7f).contains(&c))
}

/// An address a sign-in may return to: https, http on the person's own computer, or an app's own
/// scheme with a dot in it (RFC 8252). No fragment, and no user part that could pass for the site.
fn returns(v: &str) -> bool {
    if v.len() > MAX_REDIRECT || !visible(v) || v.contains(['#', '\\']) {
        return false;
    }
    match v.split_once(':') {
        Some((scheme @ ("https" | "http"), rest)) => {
            let Some(rest) = rest.strip_prefix("//") else { return false };
            let host = rest.split(['/', '?']).next().unwrap_or_default();
            let (name, port) = match host.split_once(']') {
                Some((n, port)) if n.starts_with('[') => (n, port),
                _ => host.find(':').map_or((host, ""), |at| host.split_at(at)),
            };
            let port = port.is_empty() || port.strip_prefix(':').is_some_and(|p| !p.starts_with('0') && p.bytes().all(|c| c.is_ascii_digit()) && p.parse::<u16>().is_ok());
            !name.is_empty() && port && !host.contains('@') && (scheme == "https" || ["127.0.0.1", "localhost", "[::1"].contains(&name))
        }
        Some((scheme, _)) => {
            scheme.contains('.')
                && scheme.starts_with(|c: char| c.is_ascii_lowercase())
                && scheme.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b".-+".contains(&c))
        }
        None => false,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_cases_hold() {
        let all: Value = serde_json::from_str(include_str!("../../../../conformance/chat-sign-in.json")).unwrap();
        for c in all["cases"].as_array().unwrap() {
            let s = SignIn::read(&c["body"]).unwrap();
            let digest = s.digest(c["nonce"].as_str().unwrap()).unwrap();
            assert_eq!(json!({"digest": digest, "code": code(&digest), "returnsTo": s.returns_to(), "toApp": to_app(s.returns_to())}), c["expect"], "{}", c["name"]);
        }
        for c in all["refused"].as_array().unwrap() {
            let mut b = all["cases"][0]["body"].clone();
            for (k, v) in c["set"].as_object().unwrap() {
                b[k] = v.clone();
            }
            assert!(SignIn::read(&b).is_err(), "{}", c["name"]);
        }
    }
}
