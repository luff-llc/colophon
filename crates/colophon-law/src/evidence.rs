//! Evidence: who did an act, under which law revision, and what the checker said.
//!
//! A statement names the target, the act and the revision of the target's law it was checked
//! under (the shape the model is adopting, 6 Dec 2026: `{target, act, revision}`), plus a domain
//! tag and, for a change of law, the digest of the new law (security check F1/F2, 6 Dec 2026).
//! Each key that speaks signs exactly that statement with ECDSA P-256 over SHA-256, so a
//! signature for a note cannot be replayed for a change of law, under a later law, or for a
//! different new law. Entries chain by digest.
//!
//! The signed bytes are the statement as JSON with keys sorted and no whitespace. For the values
//! used here (ASCII names, whole numbers) that is exactly RFC 8785 canonical JSON.
//! Not yet covered (waits on the model's evidence layer): the revisions of every account on the
//! derivation path, not only the target's.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::model::{AccountId, KeyId};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub target: AccountId,
    pub act: String,
    pub revision: u64,
    /// for a change of law: the digest of the new law's canonical file
    pub law: Option<String>,
}

/// Every signed statement starts with this, so the bytes can mean nothing else.
pub const DOMAIN: &str = "colophon-law/statement/v1";

impl Statement {
    pub fn to_json(&self) -> Value {
        let mut j = json!({"domain": DOMAIN, "target": self.target, "act": self.act, "revision": self.revision});
        if let (Some(l), Some(m)) = (&self.law, j.as_object_mut()) {
            m.insert("law".into(), json!(l));
        }
        j
    }

    /// The exact bytes a key signs: sorted keys, no whitespace.
    pub fn bytes(&self) -> Vec<u8> {
        self.to_json().to_string().into_bytes()
    }
}

/// The digest a statement carries for a new law.
pub fn law_digest(law: &crate::model::Law) -> String {
    digest(crate::file::law_json(law).to_string().as_bytes())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub fn sign(key: &SigningKey, st: &Statement) -> String {
    let sig: Signature = key.sign(&st.bytes());
    B64.encode(sig.to_bytes())
}

pub fn public_b64(key: &SigningKey) -> String {
    B64.encode(VerifyingKey::from(key).to_encoded_point(true).as_bytes())
}

pub fn verify(public_b64: &str, st: &Statement, sig_b64: &str) -> bool {
    let Ok(pk) = B64.decode(public_b64) else { return false };
    let Ok(vk) = VerifyingKey::from_sec1_bytes(&pk) else { return false };
    let Ok(sig) = B64.decode(sig_b64) else { return false };
    let Ok(sig) = Signature::from_slice(&sig) else { return false };
    vk.verify(&st.bytes(), &sig).is_ok()
}

/// One line of the evidence log.
#[derive(Clone, Debug)]
pub struct Entry {
    pub seq: u64,
    pub prev: String,
    pub statement: Statement,
    pub signatures: Vec<(KeyId, String)>,
    pub permitted: bool,
    pub because: String,
}

impl Entry {
    pub fn to_json(&self) -> Value {
        json!({
            "seq": self.seq,
            "prev": self.prev,
            "statement": self.statement.to_json(),
            "signatures": self.signatures.iter().map(|(k, s)| json!({"key": k, "sig": s})).collect::<Vec<_>>(),
            "permitted": self.permitted,
            "because": self.because,
        })
    }

    pub fn from_json(j: &Value) -> Option<Entry> {
        let st = &j["statement"];
        if st["domain"].as_str()? != DOMAIN {
            return None;
        }
        Some(Entry {
            seq: j["seq"].as_u64()?,
            prev: j["prev"].as_str()?.to_owned(),
            statement: Statement {
                target: st["target"].as_str()?.to_owned(),
                act: st["act"].as_str()?.to_owned(),
                revision: st["revision"].as_u64()?,
                law: st["law"].as_str().map(str::to_owned),
            },
            signatures: j["signatures"]
                .as_array()?
                .iter()
                .map(|s| Some((s["key"].as_str()?.to_owned(), s["sig"].as_str()?.to_owned())))
                .collect::<Option<_>>()?,
            permitted: j["permitted"].as_bool()?,
            because: j["because"].as_str()?.to_owned(),
        })
    }

    /// The digest the next entry names as `prev`.
    pub fn digest(&self) -> String {
        digest(self.to_json().to_string().as_bytes())
    }
}
