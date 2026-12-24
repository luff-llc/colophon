//! Actors: apps, agents, machines and exits, each acting inside one grant without asking again.
//!
//! An app or a machine is an account the library owns: its amend rule is the library, and its
//! own law names the keys it runs on. The library grants that account, never a bare key, so
//! the app's keys can change without touching the library's law. Where several apps of one
//! publisher share a device key, each still has its own account and grant, but the separation
//! between them is not cryptographic, and a surface that shows access says so.
//!
//! Which app opens a kind of data by default is the person's preference, kept as a record in
//! the library. It is not in the law: changing the default changes nobody's access.

use super::grants::{end_access, set_access, Scope};
use super::{grant, or, refuse, Change, Refused};
use crate::model::{AccountId, Law, Level, Validator};

/// The grant an actor holds in the library: `app:<account>`, `agent:<name>`, `exit:<name>`.
pub fn grant_id(kind: &str, who: &str) -> String {
    format!("{kind}:{who}")
}

/// The founding law of an account the library owns: these keys use it, the library changes it.
pub fn owned_law(owner: &str, keys: &[String]) -> Result<Law, Refused> {
    if keys.is_empty() || keys.iter().any(String::is_empty) {
        return refuse("an owned account runs on at least one key");
    }
    let runs_on = keys
        .iter()
        .skip(1)
        .fold(Validator::Key(keys[0].clone()), |v, k| {
            or(&v, Validator::Key(k.clone()))
        });
    let mut law = Law::single(runs_on);
    law.amend = Validator::Account(owner.to_owned(), Level::Amend);
    Ok(law)
}

/// The account an owned-account grant names, if its holder is one account at the use level.
pub fn holder_account(law: &Law, id: &str) -> Option<AccountId> {
    match &grant(law, id)?.holder {
        Validator::Account(a, Level::Use) => Some(a.clone()),
        _ => None,
    }
}

fn add_owned(
    law: &Law,
    kind: &str,
    owner: &str,
    account: &str,
    keys: &[String],
    scope: &Scope,
) -> Result<Change, Refused> {
    let id = grant_id(kind, account);
    if grant(law, &id).is_some() {
        return refuse(format!("{id} already has access: change it instead"));
    }
    let holder = Validator::Account(account.to_owned(), Level::Use);
    let mut change = Change::of(set_access(law, &id, holder, scope, None, false)?);
    change
        .created
        .insert(account.to_owned(), owned_law(owner, keys)?);
    Ok(change)
}

/// `app.add`: create an app account owned by `library`, running on `keys`, and grant it `scope`.
/// `account` is the id the caller derived for the app's founding law ([`owned_law`]).
pub fn app_add(
    law: &Law,
    library: &str,
    account: &str,
    keys: &[String],
    scope: &Scope,
) -> Result<Change, Refused> {
    add_owned(law, "app", library, account, keys, scope)
}

/// `app.access`: change what an app may use. The scope written is the scope held.
pub fn app_access(law: &Law, account: &str, scope: &Scope) -> Result<Law, Refused> {
    let id = grant_id("app", account);
    let Some(g) = grant(law, &id) else {
        return refuse(format!("no app {account}"));
    };
    set_access(law, &id, g.holder.clone(), scope, g.expires, g.pass_on)
}

/// `app.remove`: drop the app's grant. Its account remains and holds nothing here.
pub fn app_remove(law: &Law, account: &str) -> Result<Law, Refused> {
    end_access(law, &grant_id("app", account))
}

/// `machine.add`: an account owned by the library whose law names only the machine's key,
/// granted `scope`. Not a device: it reads only what the grant lists.
pub fn machine_add(
    law: &Law,
    library: &str,
    account: &str,
    key: &str,
    scope: &Scope,
) -> Result<Change, Refused> {
    add_owned(law, "machine", library, account, &[key.to_owned()], scope)
}

/// `machine.remove`: drop the machine's grant.
pub fn machine_remove(law: &Law, account: &str) -> Result<Law, Refused> {
    end_access(law, &grant_id("machine", account))
}

/// `agent.add`: an agent (its own account, or a bare key) gets `scope` until `expires`. An
/// agent's grant always ends; `sessions` lets it hand narrower keys to its own sessions.
pub fn agent_add(
    law: &Law,
    name: &str,
    holder: Validator,
    scope: &Scope,
    expires: u64,
    sessions: bool,
) -> Result<Law, Refused> {
    if matches!(holder, Validator::Anyone | Validator::Nobody) {
        return refuse("an agent's grant names its holder");
    }
    let id = grant_id("agent", name);
    if grant(law, &id).is_some() {
        return refuse(format!("{id} already has access: remove it first"));
    }
    set_access(law, &id, holder, scope, Some(expires), sessions)
}

/// `agent.remove`: drop the agent's grant.
pub fn agent_remove(law: &Law, name: &str) -> Result<Law, Refused> {
    end_access(law, &grant_id("agent", name))
}

/// `exit.allow`: let `holder` (the device half of a relay, answering a chat app) send what
/// `scope` covers out of the library's protection until `expires`. This cannot be undone: what
/// left has left. Ending it stops what comes after.
pub fn exit_allow(
    law: &Law,
    name: &str,
    holder: Validator,
    scope: &Scope,
    expires: u64,
) -> Result<Law, Refused> {
    if matches!(holder, Validator::Anyone | Validator::Nobody) {
        return refuse("an exit names who carries the data out");
    }
    let id = grant_id("exit", name);
    if grant(law, &id).is_some() {
        return refuse(format!("{id} is already allowed: end it first"));
    }
    set_access(law, &id, holder, scope, Some(expires), false)
}

/// `exit.end`: drop the exit's grant.
pub fn exit_end(law: &Law, name: &str) -> Result<Law, Refused> {
    end_access(law, &grant_id("exit", name))
}
