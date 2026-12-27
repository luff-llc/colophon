//! Evidence: who did an act, on what statement, and what the checker said.
//!
//! A key speaks only for the statement it signed (model `Evidence.lean`): the domain, the
//! target, the act or the digest of the exact new law, and every account relied on with its
//! revision. The bytes signed are the statement in the model's JSON shape, keys sorted, no
//! whitespace; for the values used here (ASCII names, whole numbers) that is RFC 8785.
//!
//! The log on disk chains entries by digest, and every signer also signs the whole entry (its
//! place in the chain, the time, the decision and the reason), so no part of an entry can be
//! changed without breaking a signature. An entry with no signature is refused.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::file::{law_json_normal, parse_statement, statement_json};
use crate::model::{KeyId, Law, Statement};

/// The domain this implementation's statements are made for.
pub const DOMAIN: &str = "colophon-law/v1";

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// JSON with every object's fields in the order of their names' bytes and no spaces: what is
/// signed and digested. It says the order itself, because `serde_json` keeps another one when
/// anything in the build asks it to.
pub fn canonical(value: &Value) -> String {
    match value {
        Value::Object(fields) => {
            let mut fields: Vec<_> = fields.iter().collect();
            fields.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            let fields: Vec<_> = fields
                .into_iter()
                .map(|(name, v)| format!("{}:{}", Value::from(name.as_str()), canonical(v)))
                .collect();
            format!("{{{}}}", fields.join(","))
        }
        Value::Array(items) => {
            format!("[{}]", items.iter().map(canonical).collect::<Vec<_>>().join(","))
        }
        plain => plain.to_string(),
    }
}

/// The digest of a law: SHA-256 of its canonical law file in normal form (every field written,
/// thresholds kept as written, keys sorted).
pub fn law_digest(law: &Law) -> String {
    digest(canonical(&law_json_normal(law)).as_bytes())
}

/// The exact bytes a key signs for a statement.
pub fn statement_bytes(st: &Statement) -> Vec<u8> {
    canonical(&statement_json(st)).into_bytes()
}

fn sign_bytes(key: &SigningKey, bytes: &[u8]) -> String {
    let sig: Signature = key.sign(bytes);
    B64.encode(sig.to_bytes())
}

pub(crate) fn verify_bytes(public_b64: &str, bytes: &[u8], sig_b64: &str) -> bool {
    let Ok(pk) = B64.decode(public_b64) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_sec1_bytes(&pk) else {
        return false;
    };
    let Ok(sig) = B64.decode(sig_b64) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&sig) else {
        return false;
    };
    vk.verify(bytes, &sig).is_ok()
}

pub fn sign(key: &SigningKey, st: &Statement) -> String {
    sign_bytes(key, &statement_bytes(st))
}

pub fn verify(public_b64: &str, st: &Statement, sig_b64: &str) -> bool {
    verify_bytes(public_b64, &statement_bytes(st), sig_b64)
}

pub fn public_b64(key: &SigningKey) -> String {
    B64.encode(VerifyingKey::from(key).to_encoded_point(true).as_bytes())
}

/// One line of the evidence log.
#[derive(Clone, Debug)]
pub struct Entry {
    pub seq: u64,
    pub prev: String,
    pub at: u64,
    pub statement: Statement,
    /// (key, signature over the statement)
    pub signatures: Vec<(KeyId, String)>,
    pub permitted: bool,
    pub because: String,
}

impl Entry {
    /// Everything but the entry signatures: what each signer also signs.
    pub fn body(&self) -> Value {
        json!({
            "seq": self.seq,
            "prev": self.prev,
            "at": self.at,
            "statement": statement_json(&self.statement),
            "signatures": self.signatures.iter().map(|(k, s)| json!({"key": k, "sig": s})).collect::<Vec<_>>(),
            "permitted": self.permitted,
            "because": self.because,
        })
    }

    pub fn body_bytes(&self) -> Vec<u8> {
        canonical(&self.body()).into_bytes()
    }

    pub fn sign_entry(&self, key: &SigningKey) -> String {
        sign_bytes(key, &self.body_bytes())
    }

    pub fn verify_entry(&self, public_b64: &str, sig: &str) -> bool {
        verify_bytes(public_b64, &self.body_bytes(), sig)
    }

    pub fn from_json(j: &Value) -> Option<(Entry, Vec<(KeyId, String)>)> {
        let e = Entry {
            seq: j["seq"].as_u64()?,
            prev: j["prev"].as_str()?.to_owned(),
            at: j["at"].as_u64()?,
            statement: parse_statement(&j["statement"]).ok()?,
            signatures: j["signatures"]
                .as_array()?
                .iter()
                .map(|s| Some((s["key"].as_str()?.to_owned(), s["sig"].as_str()?.to_owned())))
                .collect::<Option<_>>()?,
            permitted: j["permitted"].as_bool()?,
            because: j["because"].as_str()?.to_owned(),
        };
        let entry_sigs = j["entrySignatures"]
            .as_array()?
            .iter()
            .map(|s| Some((s["key"].as_str()?.to_owned(), s["sig"].as_str()?.to_owned())))
            .collect::<Option<_>>()?;
        Some((e, entry_sigs))
    }

    pub fn to_json(&self, entry_sigs: &[(KeyId, String)]) -> Value {
        let mut j = self.body();
        if let Some(m) = j.as_object_mut() {
            m.insert(
                "entrySignatures".into(),
                entry_sigs
                    .iter()
                    .map(|(k, s)| json!({"key": k, "sig": s}))
                    .collect(),
            );
        }
        j
    }
}

/// The digest the next entry names as `prev`: of the whole line, entry signatures included.
pub fn line_digest(line: &Value) -> String {
    digest(canonical(line).as_bytes())
}

/// Lean `amendStatement` with the digest taken from the law itself, as the model does: a
/// caller cannot pair a statement with a law it does not name.
#[allow(clippy::too_many_arguments)]
pub fn amend_statement_law(
    w: &crate::model::World,
    now: u64,
    made_at: u64,
    domain: &str,
    ev: &[crate::model::Signed],
    s: &Statement,
    new_law: &Law,
) -> Option<crate::model::World> {
    crate::model::amend_statement_at(
        w,
        now,
        made_at,
        domain,
        ev,
        s,
        new_law,
        &law_digest(new_law),
    )
}
