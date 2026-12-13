//! `colophon purchases`: the proofs of purchase the library keeps (`library.purchases`), in
//! words: which app bought what, what it covers, until when, and whether it is live or ended.
//! The store's signed transaction is read for its dates only, without checking it (a paid
//! service checks each proof itself), and is never printed: neither the text nor `--json`
//! carries a receipt. The MCP server answers the same report (`library_purchases`).
use crate::commands::{ok, Reply};
use crate::error::CliResult;
use crate::host::Session;
use crate::words::when;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use colophon_core::v05::write::format_date;
use serde_json::{json, Value};

const PURCHASES: &str = "library.purchases";

/// The claims of a JWS's payload, unchecked: only its dates are read.
fn claims(jws: &str) -> Value {
    let mut parts = jws.split('.');
    let (Some(_), Some(payload), Some(_), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Value::Null;
    };
    URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null)
}

fn ms(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_f64().map(|f| f as i64))
}

/// One proof as plain facts, with no receipt in it.
pub(crate) fn describe(id: &str, value: &Value, now: i64) -> (Value, String) {
    let app = value["app"].as_str().unwrap_or("an app");
    let product = value["product"].as_str().unwrap_or("");
    let c = claims(value["jws"].as_str().unwrap_or(""));
    let expires = ms(&c["expiresDate"]);
    let revoked = ms(&c["revocationDate"]);
    let grace = value["renewal"].as_str().is_some_and(|r| !r.is_empty());
    // A rented home covers the whole library; an app's purchase covers the kind of data it keeps.
    let whole = product.to_ascii_lowercase().contains("home");
    let covers = if whole {
        "the whole library (a rented home)".to_string()
    } else {
        format!("what {app} keeps, for the whole library")
    };
    let (state, words) = match (revoked, expires) {
        (Some(at), _) => ("ended", format!("ended {} (refunded or revoked)", when(at))),
        (None, Some(at)) if at > now => ("live", format!("live until {}", when(at))),
        (None, Some(at)) if grace => (
            "grace",
            format!("its period ended {}; the store is still trying to renew it", when(at)),
        ),
        (None, Some(at)) => ("ended", format!("ended {}", when(at))),
        (None, None) => ("live", "live, with no end".to_string()),
    };
    (
        json!({"id": id, "app": app, "product": product, "covers": if whole {"library"} else {"app"},
               "state": state, "expiresAt": expires.map(format_date), "endedAt": revoked.map(format_date),
               "renewing": grace}),
        format!("- {app}: {product}. Covers {covers}; {words}."),
    )
}

/// The report: every proof the library keeps, or why this key can't see them.
pub(crate) fn report(s: &Session) -> CliResult<(Value, String)> {
    let account = s.engine.account();
    if !account.may_read(PURCHASES) {
        return Ok((
            json!({"ok": true, "readable": false, "purchases": []}),
            "This key doesn't read the library's purchases. The library's keeper can give it \
             that with `colophon access <key> --read library.purchases`."
                .into(),
        ));
    }
    let now = account.now_ms();
    let mut rows = Vec::new();
    let mut lines = Vec::new();
    let mut args = json!({"kind": "purchase", "limit": 200});
    for _ in 0..50 {
        let page = match s.engine.query(PURCHASES, "list", args.clone())? {
            colophon_core::model::Outcome::Success { value, .. } => value,
            _ => break,
        };
        let page = if page.get("items").is_some() { page } else { page["value"].clone() };
        for item in page["items"].as_array().into_iter().flatten() {
            let (row, line) = describe(item["id"].as_str().unwrap_or(""), &item["value"], now);
            rows.push(row);
            lines.push(line);
        }
        match page["nextCursor"].as_str() {
            Some(next) => args["cursor"] = json!(next),
            None => break,
        }
    }
    let text = if lines.is_empty() {
        "The library keeps no purchases. An app that is bought keeps its proof here, for every \
         app the library lets in."
            .to_string()
    } else {
        format!(
            "Purchases the library keeps (as the store recorded them; each paid service checks them itself):\n{}",
            lines.join("\n")
        )
    };
    Ok((json!({"ok": true, "readable": true, "purchases": rows}), text))
}

/// `colophon purchases`.
pub fn cli(s: &Session) -> CliResult<Reply> {
    let (value, text) = report(s)?;
    Ok(ok(value, text))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jws(claims: Value) -> String {
        format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(claims.to_string()))
    }

    #[test]
    fn a_proof_is_said_in_words_and_never_printed() {
        let now = 1_800_000_000_000;
        let secret = jws(json!({"expiresDate": now + 86_400_000, "signedDate": now}));
        let value = json!({"app": "Reader", "product": "reader.yearly", "jws": secret});
        let (row, line) = describe("1000", &value, now);
        assert_eq!(row["state"], "live");
        assert!(line.contains("live until"), "{line}");
        assert!(!row.to_string().contains(&secret) && !line.contains(&secret));
        let ended = json!({"app": "Reader", "product": "home.monthly",
                           "jws": jws(json!({"expiresDate": now - 1}))});
        let (row, line) = describe("1001", &ended, now);
        assert_eq!((row["state"].as_str(), row["covers"].as_str()), (Some("ended"), Some("library")));
        assert!(line.contains("whole library"), "{line}");
        let refunded = json!({"app": "Reader", "product": "p",
                              "jws": jws(json!({"expiresDate": now + 5, "revocationDate": now - 5}))});
        assert_eq!(describe("1002", &refunded, now).0["state"], "ended");
        let grace = json!({"app": "Reader", "product": "p", "renewal": "r",
                           "jws": jws(json!({"expiresDate": now - 5}))});
        assert_eq!(describe("1003", &grace, now).0["state"], "grace");
    }
}
