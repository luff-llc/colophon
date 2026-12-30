//! A change of law that one key signs and another must sign too, on two computers.
//!
//! The first computer signs the statement and sends the change as data
//! ([`Account::law_change_json`]). The second reads it against its own verified copy of the
//! library ([`Account::law_change_from`]), so it judges the change itself and signs no more
//! than it was shown. Both then build the same body: the change says when it was made and at
//! which head, and a copy of the library that is at another head refuses it.
use super::authority::{self, LAW_AMEND, LAW_RECOVER, LAW_VETO};
use super::{Account, LawChange, LawEvidence, PendingAction};
use crate::v05::write::authority::prepare_signed;
use crate::v05::write::Kind;
use crate::v05::encoding::decode_base64;
use crate::v05::encoding::bounds;
use crate::v05::{malformed, require, Result};
use colophon_law::rules::Answer;
use colophon_law::file;
use serde_json::{json, Map, Value};

const FIELDS: [&str; 18] = [
    "account", "seq", "head", "change", "law", "keys", "issued", "accounts", "members", "access",
    "removed", "retained", "by", "founded", "links", "proofs",
    "rules", "kept",
];

impl LawEvidence {
    /// What the change carries besides the law, for a host to show: the members it lets in,
    /// widens and ends, the writing it closes and the rules it brings.
    pub fn carried_json(&self) -> Result<Value> {
        let c = &self.carried;
        let members = c
            .members
            .iter()
            .map(|m| {
                let raw = m["request"].as_str().ok_or_else(|| malformed("a member without a request"))?;
                let raw = decode_base64(raw, bounds::REQUEST_BODY * 2 + 4_096)?;
                let request = crate::v05::members::Request::parse(&raw, true)?;
                request.check_names()?;
                Ok(json!({
                    "member": request.member_id(), "label": request.label, "kind": request.kind_name(),
                    "endpoints": request.endpoints, "terms": m["terms"],
                }))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(json!({"members": members, "access": c.access, "links": c.links, "removed": c.removed, "retained": c.retained, "rules": c.rules}))
    }

    /// Descriptors of the keys the change brings in.
    pub fn keys(&self) -> &[Value] {
        &self.keys
    }

    /// Each key the change brings in.
    pub fn new_keys(&self) -> Result<Vec<crate::v05::descriptor::Controller>> {
        self.keys
            .iter()
            .map(|k| {
                let c = crate::v05::descriptor::Controller::parse(k.clone(), "keys[]")?;
                c.check_names()?;
                Ok(c)
            })
            .collect()
    }
}

impl Account {
    /// Whether these keys together may make this change. Refused when that turns on a rule this
    /// version cannot run.
    pub fn law_votes_suffice(&self, change: &LawChange, keys: &[String]) -> Result<bool> {
        let st = self.d.auth.state();
        let world = st.world();
        let speaks = |door| st.speaks_at(keys, door, self.now_ms);
        authority::decided(match change {
            LawChange::Amend(_) | LawChange::Propose(_) => speaks(LAW_AMEND),
            LawChange::ProposeRecovery(_) => speaks(LAW_RECOVER),
            LawChange::Cancel => speaks(LAW_VETO),
            // At a fork the state is the one before it.
            LawChange::Settle { .. } => match self.ground(change) {
                Ok(side) if speaks(LAW_AMEND) == Answer::Yes => side.state().speaks_at(keys, LAW_AMEND, self.now_ms),
                Ok(_) => speaks(LAW_AMEND),
                Err(_) => Answer::No,
            },
            LawChange::End(members) => match st.answer_at(keys, authority::MEMBER_REMOVE, self.now_ms) {
                Answer::Yes => Answer::Yes,
                _ if st.ends_own(keys, members, self.now_ms)? => Answer::Yes,
                answer => answer,
            },
            LawChange::Admit(name) | LawChange::Act(name) => {
                st.answer_at(keys, name, self.now_ms)
            }
            LawChange::Together(parts) => {
                let answers: Vec<Answer> =
                    parts.iter().map(|(id, act)| st.answer_in(id, keys, act, self.now_ms)).collect();
                [Answer::No, Answer::Unknown].into_iter().find(|a| answers.contains(a)).unwrap_or(Answer::Yes)
            }
            LawChange::Leave { account, grant } => {
                let gives_up = world.law(account).is_some_and(|law| {
                    law.grants.iter().any(|g| &g.id == grant && st.may_give_up(keys, &g.holder))
                });
                if gives_up { Answer::Yes } else { Answer::No }
            }
        })
    }

    /// Whether these keys may sign an entry of this kind now (`keyring`, `rekey`, …). Refused
    /// when that turns on a rule this version cannot run.
    pub fn keys_may(&self, act: &str, keys: &[String]) -> Result<bool> {
        self.d.auth.state().decides_at(keys, act, self.now_ms)
    }

    /// Whether each owner, as they are once the act `change` is in force, may do `act` alone.
    pub fn owners_alone_after(&self, change: &str, args: &Value, act: &str) -> Result<Vec<bool>> {
        let built = self.build_acts(&[(change.to_owned(), args.clone())], None)?;
        let after = self.d.auth.state().preview_law(&built.law, &built.carried.accounts);
        let owners = built.law.amend.keys().into_iter();
        owners.map(|key| after.decides_at(&[key], act, self.now_ms)).collect()
    }

    /// The device keys any one of which completes this change, beside the keys that signed it.
    /// Refused when there is none this version can tell of, and one that turns on a rule it
    /// cannot run.
    pub fn law_cosigners(&self, evidence: &LawEvidence) -> Result<Vec<String>> {
        self.completing(&evidence.signers, |keys| self.law_votes_suffice(&evidence.change, keys))
    }

    /// The same for an entry of its own kind, such as `namespace.add`.
    pub fn entry_cosigners(&self, act: &str, signers: &[String]) -> Result<Vec<String>> {
        self.completing(signers, |keys| self.keys_may(act, keys))
    }

    /// The entry that adds kinds of record, begun by `signers[0]`, for the others to sign or to
    /// finish. Everything about it is checked again against this copy of the library, and
    /// `first` is that key's signature over it.
    pub fn begin_kinds_from(&self, body: &[u8], first: &[u8], signers: &[String]) -> Result<PendingAction> {
        self.require_writable()?;
        let v = crate::v05::encoding::strict_parse(body)?;
        let bad = || malformed("that is not kinds of record for this library");
        let list = |name: &str| v[name].as_array().cloned().ok_or_else(bad);
        let kind = match v["kind"].as_str() {
            Some("namespace.add") => Kind::AddNamespaces { namespaces: list("namespaces")?, epochs: list("epochs")? },
            Some("kind.update") => Kind::UpdateKind {
                namespace: v["namespace"].as_str().ok_or_else(bad)?.to_owned(),
                document: v["document"].clone(),
            },
            _ => return Err(bad()),
        };
        let issued_ms = crate::v05::encoding::date(v["issued"].as_str().ok_or_else(bad)?, "issued")?;
        require(
            issued_ms <= self.now_ms.saturating_add(60_000),
            "that change is dated wrongly: check both computers' clocks",
        )?;
        let name = kind.name();
        let batch = prepare_signed(&self.writable_objects(), self.now_ms, kind, issued_ms, signers)?;
        require(
            batch.steps().first().is_some_and(|step| step.body() == body),
            "the library changed since that change was made: make it again",
        )?;
        let by = self.d.auth.state().signer_directory().get(&signers[0]).ok_or_else(bad)?;
        let rule = crate::v05::signature::AuthorityRule::Control;
        let checked = crate::v05::signature::verify_authority_signature(by, body, first, None, rule);
        if !matches!(checked, Ok(crate::v05::signature::Checked::Verified)) {
            return Err(crate::v05::bad_signature("the first owner's signature is not over that change"));
        }
        Ok(self.batch_action(name, batch))
    }

    fn completing(&self, signers: &[String], suffice: impl Fn(&[String]) -> Result<bool>) -> Result<Vec<String>> {
        let st = self.d.auth.state();
        let mut found = Vec::new();
        let mut unknown = None;
        for id in st.controller_ids() {
            if signers.contains(&id)
                || st.signer_directory().get(&id).is_none_or(|c| c.key().webauthn().is_some())
                || st.controller_provisional(&id).is_some()
                || st.suspended(&id, self.now_ms)
            {
                continue;
            }
            match suffice(&[signers, std::slice::from_ref(&id)].concat()) {
                Ok(true) => found.push(id),
                Ok(false) => {}
                Err(cannot_tell) => unknown = Some(cannot_tell),
            }
        }
        match unknown {
            Some(cannot_tell) if found.is_empty() => Err(cannot_tell),
            _ => Ok(found),
        }
    }

    /// The change as data, for another key to read, judge and sign.
    pub fn law_change_json(&self, evidence: &LawEvidence) -> Result<Value> {
        let (seq, head) = self.ground(&evidence.change)?.head()?;
        let c = &evidence.carried;
        let mut out = json!({
            "account": self.id().as_str(), "seq": seq, "head": head,
            "keys": evidence.keys, "issued": evidence.issued_ms, "by": evidence.signers[0],
            "members": c.members, "access": c.access, "links": c.links, "removed": c.removed, "retained": c.retained,
            "founded": c.founded, "proofs": c.proofs, "rules": c.rules,
        });
        let (change, law) = match &evidence.change {
            LawChange::Amend(law) => ("amend", Some(law)),
            LawChange::Propose(law) => ("propose", Some(law)),
            LawChange::ProposeRecovery(law) => ("proposeRecovery", Some(law)),
            LawChange::Cancel => ("cancel", None),
            LawChange::Settle { seq, digest } => {
                out["kept"] = json!({"seq": seq, "digest": digest});
                ("settle", None)
            }
            LawChange::Admit(_)
            | LawChange::End(_)
            | LawChange::Act(_)
            | LawChange::Together(_)
            | LawChange::Leave { .. } => {
                return Err(malformed("a named act is signed by itself"))
            }
        };
        out["change"] = json!(change);
        if let Some(law) = law {
            out["law"] = file::law_json(law);
        }
        out["accounts"] = Value::Object(
            c.accounts.iter().map(|(id, law)| (id.clone(), file::law_json(law))).collect(),
        );
        Ok(out)
    }

    /// Read such a change against this copy of the library. The statement is made again here,
    /// from this copy, so what `cosigner` signs is what the change says.
    ///
    /// Whoever it lets in was checked by the key that made it, which spent the pairing: the entry
    /// needs that key's own signatures, over the statement and over the same body.
    pub fn law_change_from(&self, value: &Value, cosigner: &str) -> Result<LawEvidence> {
        let bad = || malformed("that is not a change of this library's rules");
        let o: &Map<String, Value> = value.as_object().ok_or_else(bad)?;
        require(
            o.keys().all(|k| FIELDS.contains(&k.as_str())),
            "that change has a part this version does not know",
        )?;
        let text = |name: &str| o.get(name).and_then(Value::as_str).ok_or_else(bad);
        let list = |name: &str| o.get(name).and_then(Value::as_array).cloned().ok_or_else(bad);
        let law = |v: &Value| file::parse_law(v).map_err(|e| malformed(e.0));
        require(text("account")? == self.id().as_str(), "that change is for another library")?;
        let next = || law(o.get("law").ok_or_else(bad)?);
        let change = match text("change")? {
            "amend" => LawChange::Amend(next()?),
            "propose" => LawChange::Propose(next()?),
            "proposeRecovery" => LawChange::ProposeRecovery(next()?),
            "cancel" => LawChange::Cancel,
            "settle" => {
                let kept = o.get("kept").ok_or_else(bad)?;
                LawChange::Settle {
                    seq: kept["seq"].as_u64().ok_or_else(bad)?,
                    digest: kept["digest"].as_str().ok_or_else(bad)?.to_owned(),
                }
            }
            _ => return Err(bad()),
        };
        let ground = self.ground(&change)?;
        let (seq, head) = ground.head()?;
        require(
            o.get("seq").and_then(Value::as_u64) == Some(seq) && text("head")? == head,
            "the library changed since that change was made: make it again",
        )?;
        let st = ground.state();
        let issued_ms = o.get("issued").and_then(Value::as_i64).ok_or_else(bad)?;
        require(
            issued_ms >= st.last_issued_ms() && issued_ms <= self.now_ms.saturating_add(60_000),
            "that change is dated wrongly: check both computers' clocks",
        )?;
        let statement = match &change {
            LawChange::Amend(law) | LawChange::Propose(law) => authority::statement(st, law),
            LawChange::ProposeRecovery(law) => authority::recovery_statement(st, law),
            LawChange::Cancel => authority::cancel_statement(st),
            LawChange::Settle { .. } => authority::settle_statement(st),
            _ => return Err(bad()),
        };
        let by = text("by")?.to_owned();
        require(by != cosigner, "this key signed that change already: another owner signs it")?;
        let mut accounts = std::collections::BTreeMap::new();
        for (id, v) in o.get("accounts").and_then(Value::as_object).ok_or_else(bad)? {
            accounts.insert(id.clone(), law(v)?);
        }
        let texts = |name: &str| o.get(name).and_then(Value::as_object).ok_or_else(bad);
        let mut founded = std::collections::BTreeMap::new();
        for (id, nonce) in texts("founded")? {
            founded.insert(id.clone(), nonce.as_str().ok_or_else(bad)?.to_owned());
        }
        let proofs = texts("proofs")?.iter().map(|(id, v)| (id.clone(), v.clone())).collect();
        Ok(LawEvidence {
            library: self.id().as_str().to_owned(),
            prove: st.proves_new_keys(),
            change,
            statement: (&statement).into(),
            keys: list("keys")?,
            signers: vec![by, cosigner.to_owned()],
            issued_ms,
            revision: st.law_revision(),
            carried: authority::Carried {
                accounts,
                founded,
                members: list("members")?,
                access: list("access")?,
                links: list("links")?,
                removed: list("removed")?,
                retained: list("retained")?,
                proofs,
                rules: list("rules")?,
            },
            to_approve: Vec::new(),
            copies: Vec::new(),
            left_out: 0,
            as_made: false,
        })
    }

    /// The namespaces a change takes a reader away from, once it is in force.
    pub fn law_change_ends_reading(&self, evidence: &LawEvidence) -> Vec<String> {
        match &evidence.change {
            LawChange::Amend(law) => self.ended_readers(law, &evidence.carried.accounts),
            _ => Vec::new(),
        }
    }
}
