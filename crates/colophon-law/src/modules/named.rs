//! Every named act by its one name. The name is the command an agent types and the control a
//! person presses; the arguments are one JSON object. An argument the act does not define is
//! refused, never ignored.

use super::grants::{Access, Scope};
use super::validators::Standing;
use super::approvers::{self, Services};
use super::installed::{self, Module};
use super::{actors, grants, guards, places, recovery, refuse, validators, Change, Refused};
use crate::file::{check_law, parse_level, parse_validator};
use crate::model::{Law, Level, Validator};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// The named acts that are shapes of one amendment, in the order a surface lists them.
pub const ACTS: [&str; 31] = [
    "device.add",
    "device.remove",
    "member.add",
    "member.access",
    "member.limit",
    "member.link",
    "passkey.add",
    "securityKey.add",
    "key.remove",
    "owner.add",
    "owner.remove",
    "approver.add",
    "approver.remove",
    "app.add",
    "app.access",
    "app.remove",
    "agent.add",
    "agent.remove",
    "machine.add",
    "machine.remove",
    "exit.allow",
    "exit.end",
    "home.add",
    "home.main",
    "home.remove",
    "recovery.set",
    "delay.set",
    "level.set",
    "module.install",
    "module.upgrade",
    "module.remove",
];

/// The arguments of one act, each read at most once; what is left over is refused.
struct Args<'a> {
    act: &'a str,
    left: Map<String, Value>,
}

impl<'a> Args<'a> {
    fn new(act: &'a str, args: &Value) -> Result<Self, Refused> {
        match args {
            Value::Object(m) => Ok(Args {
                act,
                left: m.clone(),
            }),
            _ => refuse(format!("{act} takes one object of arguments")),
        }
    }

    fn take(&mut self, name: &str) -> Result<Value, Refused> {
        match self.left.remove(name) {
            Some(v) => Ok(v),
            None => refuse(format!("{} needs \"{name}\"", self.act)),
        }
    }

    fn text(&mut self, name: &str) -> Result<String, Refused> {
        match self.take(name)? {
            Value::String(s) if !s.is_empty() => Ok(s),
            _ => refuse(format!("{}: \"{name}\" is text", self.act)),
        }
    }

    fn number(&mut self, name: &str) -> Result<u64, Refused> {
        match self.take(name)?.as_u64() {
            Some(n) => Ok(n),
            None => refuse(format!("{}: \"{name}\" is a whole number", self.act)),
        }
    }

    fn flag(&mut self, name: &str) -> Result<bool, Refused> {
        match self.left.remove(name) {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(b),
            Some(_) => refuse(format!("{}: \"{name}\" is true or false", self.act)),
        }
    }

    fn validator(&mut self, name: &str) -> Result<Validator, Refused> {
        let j = self.take(name)?;
        parse_validator(&j).map_err(|e| Refused(format!("{}: \"{name}\": {}", self.act, e.0)))
    }

    fn texts(&mut self, name: &str) -> Result<Vec<String>, Refused> {
        let act = self.act;
        let bad = || Refused(format!("{act}: \"{name}\" is a list of text"));
        match self.take(name)? {
            Value::Array(items) => items
                .into_iter()
                .map(|v| match v {
                    Value::String(s) if !s.is_empty() => Ok(s),
                    _ => Err(bad()),
                })
                .collect(),
            _ => Err(bad()),
        }
    }

    /// The owner's key a new key stands beside, when the act names one.
    fn beside(&mut self) -> Result<Option<String>, Refused> {
        self.left.contains_key("beside").then(|| self.text("beside")).transpose()
    }

    fn scope(&mut self) -> Result<Scope, Refused> {
        let act = self.act;
        let bad = || {
            Refused(format!(
                "{act}: \"scope\" maps a namespace to read, propose or write"
            ))
        };
        match self.take("scope")? {
            Value::Object(m) => m
                .into_iter()
                .map(|(ns, v)| {
                    let access = v.as_str().and_then(Access::from_name).ok_or_else(bad)?;
                    Ok((ns, access))
                })
                .collect(),
            _ => Err(bad()),
        }
    }

    /// `{"https://deploy.example/staging": ["deploy"], "urn:example": "*"}`.
    fn services(&mut self) -> Result<Services, Refused> {
        let act = self.act;
        let bad = || {
            Refused(format!(
                "{act}: \"services\" maps an audience to a list of purposes, or to \"*\""
            ))
        };
        let Some(Value::Object(m)) = self.left.remove("services") else {
            return Err(bad());
        };
        m.into_iter()
            .map(|(audience, v)| {
                let purposes = match v {
                    Value::String(s) if s == "*" => None,
                    Value::Array(items) => Some(
                        items
                            .iter()
                            .map(|p| p.as_str().map(str::to_owned).ok_or_else(bad))
                            .collect::<Result<Vec<_>, _>>()?,
                    ),
                    _ => return Err(bad()),
                };
                Ok((audience, purposes))
            })
            .collect()
    }

    /// `{"hours": {"from": "8h"}}`: what the module's rules are set to, where it is not as it suggests.
    fn settings(&mut self) -> Result<BTreeMap<String, Map<String, Value>>, Refused> {
        let act = self.act;
        let bad = || Refused(format!("{act}: \"settings\" maps a rule to its settings"));
        match self.left.remove("settings") {
            None => Ok(BTreeMap::new()),
            Some(Value::Object(m)) => m
                .into_iter()
                .map(|(rule, with)| Ok((rule, with.as_object().ok_or_else(bad)?.clone())))
                .collect(),
            Some(_) => Err(bad()),
        }
    }

    fn done(self) -> Result<(), Refused> {
        match self.left.keys().next() {
            None => Ok(()),
            Some(extra) => refuse(format!("{} does not take \"{extra}\"", self.act)),
        }
    }
}

/// The change with the nonce its new account's id was derived with, which readers check the id by.
fn founded(mut change: Change, id: String, nonce: String) -> Change {
    change.nonces.insert(id, nonce);
    change
}

/// The account a module's grants go to when it runs on `keys`, founded for the module as an app's is.
fn module_actor(account: &str, name: &str, keys: &[String]) -> Result<(String, Law, String), Refused> {
    let nonce = format!("module:{name}");
    let law = actors::owned_law(account, keys)?;
    Ok((crate::store::account_id(&law, &nonce), law, nonce))
}

/// `module.install` and `module.upgrade`: the grants its asks come to, held by the account it runs
/// as, and the rules they name. An upgrade keeps who does its work and what its rules were set to.
fn module_put_in(law: &Law, account: &str, a: &mut Args<'_>, upgrade: bool) -> Result<Change, Refused> {
    let mut which = json!({"module": a.take("module")?});
    if let Some(section) = a.left.remove("into") {
        which["into"] = section;
    }
    let module = Module::of(&which).map_err(|e| Refused(format!("{}: {}", a.act, e.0)))?;
    let called = module.called();
    let there = installed::installed(law).contains(&called);
    if there && !upgrade {
        return refuse(format!("{} is installed already: upgrade it instead", called));
    }
    if !there && upgrade {
        return refuse(format!("no module {} is installed here", called));
    }
    if module.asks.is_empty() {
        return refuse(format!("{} asks for nothing, so no rule of the library changes with it", called));
    }
    let mut founding = None;
    let actor = match (a.left.contains_key("keys"), a.left.contains_key("holder")) {
        (true, true) => return refuse(format!("{} takes \"keys\" or \"holder\", not both", a.act)),
        (true, false) => {
            let (id, own, nonce) = module_actor(account, &called, &a.texts("keys")?)?;
            let who = Validator::Account(id.clone(), Level::Use);
            founding = Some((id, own, nonce));
            who
        }
        (false, true) => match a.validator("holder")? {
            Validator::Anyone | Validator::Nobody => return refuse("a module's grants name their holder"),
            who => who,
        },
        (false, false) if upgrade => installed::actor(law, &called)?,
        (false, false) => return refuse(format!("{} needs \"keys\": the keys that do what it asks for", a.act)),
    };
    let settings = a.settings()?;
    let grants = if upgrade {
        module.upgraded_grants(law, &actor, &settings)?
    } else {
        module.grants(&actor, &settings)?
    };
    let mut change = Change::of(installed::with_module(law, &module.mark(), grants)?);
    // As for any grant of records: an act the law does not name is an amendment, which no grant
    // reaches. A level someone set on purpose stays.
    if change.law.default_level != Level::Use {
        for act in module.asks.iter().flat_map(|ask| &ask.acts).filter(|act| grants::parse_record_act(act).is_some()) {
            change.law.levels.entry(act.clone()).or_insert(Level::Use);
        }
    }
    if let Some((id, own, nonce)) = founding {
        change.created.insert(id.clone(), own);
        change.nonces.insert(id, nonce);
    }
    let named: Vec<_> = change.law.rules();
    let brought = module.rules.values().filter(|d| named.iter().any(|r| r.digest() == d.digest()));
    change.rules = brought.map(crate::rules::RuleDocument::to_json).collect();
    Ok(change)
}

/// Build the change one named act asks for, against the law in force of `account`.
///
/// `app.add` and `machine.add` take a `nonce`; the new account's id is derived from its founding
/// law and that nonce, as every account id is, so the same request always names the same account.
pub fn build(law: &Law, account: &str, act: &str, args: &Value) -> Result<Change, Refused> {
    let mut a = Args::new(act, args)?;
    let change = match act {
        "device.add" => {
            let key = a.text("key")?;
            let standing = match a.text("standing")?.as_str() {
                "use" => Standing::Use,
                "approve" => Standing::Approve,
                "owner" => Standing::Owner,
                _ => return refuse("device.add: \"standing\" is use, approve or owner"),
            };
            Change::of(match a.beside()? {
                Some(who) => validators::key_beside(law, &key, &who, standing.levels())?,
                None => validators::device_add(law, &key, standing)?,
            })
        }
        "member.add" => {
            let (member, pass_on) = (a.text("member")?, a.flag("passOn")?);
            Change::of(grants::member_add(law, &member, pass_on)?)
        }
        "member.access" => {
            let member = a.text("member")?;
            let scope = if a.left.contains_key("scope") { a.scope()? } else { Scope::new() };
            let expires = if a.left.contains_key("expires") { Some(a.number("expires")?) } else { None };
            Change::of(grants::member_access(law, &member, &scope, expires)?)
        }
        "member.limit" => {
            let (member, scope) = (a.text("member")?, a.scope()?);
            let expires = if a.left.contains_key("expires") { Some(a.number("expires")?) } else { None };
            Change::of(grants::member_limit(law, &member, &scope, expires)?)
        }
        "member.link" => Change::of(grants::member_link(law, &a.text("member")?)?),
        "device.remove" | "key.remove" => Change::of(validators::key_remove(law, &a.text("key")?)?),
        "passkey.add" | "securityKey.add" => {
            let key = a.text("key")?;
            Change::of(match a.beside()? {
                Some(who) => {
                    validators::key_beside(law, &key, &who, &[Level::Sensitive, Level::Amend])?
                }
                None if act == "passkey.add" => validators::passkey_add(law, &key)?,
                None => validators::security_key_add(law, &key)?,
            })
        }
        "owner.add" => Change::of(validators::owner_add(law, &a.text("key")?)?),
        "owner.remove" => Change::of(validators::owner_remove(law, &a.text("key")?)?),
        "approver.add" => {
            let key = a.text("key")?;
            let scope = if a.left.contains_key("scope") { a.scope()? } else { Scope::new() };
            let services = if a.left.contains_key("services") { a.services()? } else { Services::new() };
            let expires = a.number("expires")?;
            let longest = if a.left.contains_key("longest") { Some(a.number("longest")?) } else { None };
            Change::of(approvers::approver_add(law, &key, &scope, &services, expires, longest)?)
        }
        "approver.remove" => Change::of(approvers::approver_remove(law, &a.text("key")?)?),
        "app.add" => {
            let (keys, nonce, scope) = (a.texts("keys")?, a.text("nonce")?, a.scope()?);
            let id = crate::store::account_id(&actors::owned_law(account, &keys)?, &nonce);
            founded(actors::app_add(law, account, &id, &keys, &scope)?, id, nonce)
        }
        "app.access" => {
            let (id, scope) = (a.text("account")?, a.scope()?);
            Change::of(actors::app_access(law, &id, &scope)?)
        }
        "app.remove" => Change::of(actors::app_remove(law, &a.text("account")?)?),
        "machine.add" => {
            let (key, nonce, scope) = (a.text("key")?, a.text("nonce")?, a.scope()?);
            let founding = actors::owned_law(account, std::slice::from_ref(&key))?;
            let id = crate::store::account_id(&founding, &nonce);
            founded(actors::machine_add(law, account, &id, &key, &scope)?, id, nonce)
        }
        "machine.remove" => Change::of(actors::machine_remove(law, &a.text("account")?)?),
        "agent.add" => {
            let (name, holder, scope) = (a.text("name")?, a.validator("holder")?, a.scope()?);
            let (expires, sessions) = (a.number("expires")?, a.flag("sessions")?);
            Change::of(actors::agent_add(
                law, &name, holder, &scope, expires, sessions,
            )?)
        }
        "agent.remove" => Change::of(actors::agent_remove(law, &a.text("name")?)?),
        "exit.allow" => {
            let (name, holder, scope) = (a.text("name")?, a.validator("holder")?, a.scope()?);
            let expires = a.number("expires")?;
            Change::of(actors::exit_allow(law, &name, holder, &scope, expires)?)
        }
        "exit.end" => Change::of(actors::exit_end(law, &a.text("name")?)?),
        "home.add" => {
            let (home, admit) = (a.text("home")?, a.flag("admit")?);
            let named = places::home_add(law, &home)?;
            Change::of(if admit { grants::member_add(&named, &home, false)? } else { named })
        }
        "home.main" => Change::of(places::home_main(law, &a.text("home")?)?),
        "home.remove" => Change::of(places::home_remove(law, &a.text("home")?)?),
        "recovery.set" => {
            let (who, seconds) = (a.validator("who")?, a.number("seconds")?);
            Change::of(recovery::recovery_set(law, who, seconds))
        }
        "delay.set" => {
            let (seconds, veto) = (a.number("seconds")?, a.validator("veto")?);
            Change::of(guards::delay_set(law, seconds, veto))
        }
        "level.set" => {
            let act_name = a.text("act")?;
            let level = parse_level(&a.take("level")?)
                .map_err(|e| Refused(format!("level.set: \"level\": {}", e.0)))?;
            Change::of(guards::level_set(law, &act_name, level)?)
        }
        "module.install" => module_put_in(law, account, &mut a, false)?,
        "module.upgrade" => module_put_in(law, account, &mut a, true)?,
        "module.remove" => {
            let name = a.text("name")?;
            if !installed::installed(law).contains(&name) {
                return refuse(format!("no module {name} is installed here"));
            }
            Change::of(installed::without_module(law, &installed::mark(&name))?)
        }
        _ => return refuse(format!("no act named {act}")),
    };
    a.done()?;
    for law in change.created.values().chain([&change.law]) {
        check_law(law).map_err(|e| Refused(format!("{act}: {e}")))?;
    }
    Ok(change)
}
