//! What a module's install or upgrade carries beside its grants: access for the keys that do its
//! work. The law lets their account do what the module asks; what a key opens and writes is also
//! in the terms it was let in on, so what those lack travels in the same change.
use super::{authority, Account, Built};
use crate::catalog::TRANSLATIONS;
use crate::v05::terms::Access as Terms;
use crate::v05::{malformed, require, Result};
use colophon_law::modules::grants::{self, parse_record_act, Access, RecordAct, Scope};
use colophon_law::modules::installed::{self, Module};
use colophon_law::{Level, Validator};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// One namespace a module's work needs of a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Asked {
    pub member: String,
    pub namespace: String,
    pub access: &'static str,
    /// Whether the key's own terms lack it, so the change gives it.
    pub given: bool,
    /// Whether the library keeps the namespace already.
    pub kept: bool,
}

/// A change can give access only to namespaces the library keeps.
pub(super) fn kinds_in_place(asked: &[Asked]) -> Result<()> {
    match asked.iter().find(|a| !a.kept) {
        None => Ok(()),
        Some(a) => Err(malformed(format!(
            "this library does not keep {} yet: add what the module brings first",
            a.namespace
        ))),
    }
}

/// The most a module asks of each namespace, whatever its rules say at some hour.
fn scope(module: &Module) -> Scope {
    let mut out = Scope::new();
    for act in module.asks.iter().flat_map(|a| &a.acts) {
        let Some((namespace, act)) = parse_record_act(act) else { continue };
        let access = match act {
            RecordAct::Read => Access::Read,
            RecordAct::Propose => Access::Propose,
            RecordAct::Write | RecordAct::Accept => Access::Write,
        };
        let held = out.entry(namespace.to_owned()).or_insert(access);
        *held = (*held).max(access);
    }
    out
}

impl Account {
    /// Puts what the keys that do a module's work lack into `carried`, and says all it asks.
    pub(super) fn module_access(
        &self,
        act: &str,
        args: &Value,
        seed: Option<[u8; 32]>,
        built: &mut Built,
        carried: &mut authority::Carried,
    ) -> Result<()> {
        let module = crate::v05::account::modules::putting_in(args)?;
        let st = self.d.auth.state();
        let keys = self.module_keys(act, args, &module, built)?;
        let scope = scope(&module);
        // The library's translations start with the first module that brings one.
        let starts = |namespace: &str| namespace == TRANSLATIONS.namespace && !module.translations.is_empty();
        for namespace in scope.keys() {
            require(
                st.namespaces().contains(namespace) || module.kinds.contains_key(namespace) || starts(namespace),
                &format!("{} asks for {namespace}, which this library does not keep: add it first", module.name),
            )?;
        }
        for (index, key) in keys.iter().enumerate() {
            // Let in by the same change: its terms are what was just agreed.
            if built.carried.members.iter().any(|m| {
                let request = m["request"].as_str().and_then(|raw| crate::v05::encoding::decode_base64(raw, 1 << 20).ok());
                request
                    .and_then(|raw| crate::v05::members::Request::parse(&raw, true).ok())
                    .is_some_and(|r| r.member_id() == *key)
            }) {
                continue;
            }
            let member = st
                .latest_member(key)
                .filter(|m| m.revoked_seq.is_none() && st.member_granted_at(key, false, self.now_ms))
                .ok_or_else(|| malformed(format!("{act}: {key} is not let in to this library: let it in first")))?;
            require(
                member.home == crate::v05::history::HomeStatus::NotHome,
                "a home does no module's work",
            )?;
            let mut records = Vec::new();
            for (namespace, access) in &scope {
                let wanted = match access {
                    Access::Read => Terms::Read,
                    Access::Propose => Terms::Propose,
                    Access::Write => Terms::Write,
                };
                let given = member.record_entry_at(namespace, u64::MAX).is_none_or(|had| had.access < wanted);
                let kept = st.namespaces().contains(namespace);
                if given && kept {
                    records.push(json!({"namespace": namespace, "access": access.name()}));
                }
                built.asked.push(Asked {
                    member: key.clone(),
                    namespace: namespace.clone(),
                    access: access.name(),
                    given,
                    kept,
                });
            }
            built.law = grants::member_access(&built.law, key, &scope, None).map_err(|e| malformed(e.0))?;
            if !records.is_empty() {
                carried.access.extend(crate::v05::write::records::member_access(
                    &self.writable_objects(),
                    self.now_ms,
                    key,
                    &records,
                    None,
                    &self.d.keys,
                    super::act_seed(seed, index),
                )?);
            }
        }
        Ok(())
    }

    /// The keys that do the module's work: those named, or those of the account that is to do it.
    /// A rule binds an account the library founded. An owner's key, or a member acting for
    /// itself, would pass it by.
    fn module_keys(&self, act: &str, args: &Value, module: &Module, built: &Built) -> Result<Vec<String>> {
        let st = self.d.auth.state();
        let keys: Vec<String> = if let Some(keys) = args.get("keys") {
            let listed = keys.as_array().ok_or_else(|| malformed(format!("{act}: \"keys\" is a list of text")))?;
            listed
                .iter()
                .map(|k| k.as_str().map(str::to_owned))
                .collect::<Option<_>>()
                .ok_or_else(|| malformed(format!("{act}: \"keys\" is a list of text")))?
        } else {
            let who = match args.get("holder") {
                Some(holder) => colophon_law::file::parse_validator(holder).map_err(|e| malformed(e.0))?,
                None if act == "module.upgrade" => {
                    installed::actor(&built.law, &module.called()).map_err(|e| malformed(e.0))?
                }
                None => return Err(malformed("module.install needs \"keys\": the keys that do what it asks for")),
            };
            let Validator::Account(account, Level::Use) = &who else {
                return Err(malformed(format!("{act}: an account of this library does a module's work: name its keys with \"keys\"")));
            };
            st.owned_keys(account)
                .or_else(|| built.carried.accounts.get(account).map(|law| law.use_.keys()))
                .ok_or_else(|| malformed(format!("{act}: this library has no account {account}")))?
        };
        for key in &keys {
            require(
                !st.controller_in_law(key),
                "an owner's key is held to no module's rules: name another key",
            )?;
        }
        Ok(keys)
    }
}

impl Asked {
    /// The rows of one change, for a host.
    pub(crate) fn to_json(&self) -> Value {
        json!({"member": self.member, "namespace": self.namespace, "access": self.access, "given": self.given})
    }

    pub(crate) fn text(&self, names: &BTreeMap<String, String>) -> String {
        let who = names.get(&self.member).unwrap_or(&self.member);
        let may = match self.access {
            "read" => "reads",
            "propose" => "suggests changes in",
            _ => "writes",
        };
        format!("\"{who}\" is given access it did not have: it {may} {}.\n", self.namespace)
    }
}
