//! Validators: who may speak for the account. Devices, passkeys and security keys.
//!
//! No key is the account. Each of these acts adds or removes a way to prove a speaker, and the
//! account stays the same account with the same state. Removing a key protects what comes
//! after; it cannot take back what was already read.

use super::{names, or, refuse, without, Refused};
use crate::model::{Law, Level, Validator};

/// What a device may do once it is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Everyday acts only: it reads and writes records, and cannot change the rules.
    Use,
    /// Everyday and sensitive acts: it can also let others in, and cannot change the rules.
    Approve,
    /// Every level: it can also let others in and change the rules.
    Owner,
}

fn key(id: &str) -> Result<Validator, Refused> {
    if id.is_empty() {
        return refuse("a key needs an id");
    }
    Ok(Validator::Key(id.to_owned()))
}

fn add(law: &Law, id: &str, levels: &[Level]) -> Result<Law, Refused> {
    let k = key(id)?;
    let mut next = law.clone();
    for level in levels {
        let slot = match level {
            Level::Use => &mut next.use_,
            Level::Sensitive => &mut next.sensitive,
            Level::Amend => &mut next.amend,
        };
        *slot = or(slot, k.clone());
    }
    if next == *law {
        return refuse("that key is already in");
    }
    Ok(next)
}

/// `device.add`: let a device's key in.
pub fn device_add(law: &Law, id: &str, standing: Standing) -> Result<Law, Refused> {
    match standing {
        Standing::Use => add(law, id, &[Level::Use]),
        Standing::Approve => add(law, id, &[Level::Use, Level::Sensitive]),
        Standing::Owner => add(law, id, &Level::ALL),
    }
}

/// `passkey.add`: a passkey may approve sensitive acts and change the rules. It is not an
/// everyday key: nothing asks for it on an ordinary read or write.
pub fn passkey_add(law: &Law, id: &str) -> Result<Law, Refused> {
    add(law, id, &[Level::Sensitive, Level::Amend])
}

/// `securityKey.add`: the same standing as a passkey, held on hardware.
pub fn security_key_add(law: &Law, id: &str) -> Result<Law, Refused> {
    add(law, id, &[Level::Sensitive, Level::Amend])
}

/// `device.remove` and `key.remove`: take a key out everywhere it speaks: every level, veto,
/// recovery, and every grant it holds. A grant left with nobody to hold it is dropped. If no
/// key could then change the rules, the law is still built: `model::warnings` says `LawFrozen`.
pub fn key_remove(law: &Law, id: &str) -> Result<Law, Refused> {
    let k = key(id)?;
    let named = [
        &law.use_,
        &law.sensitive,
        &law.amend,
        &law.veto,
        &law.recovery,
    ]
    .into_iter()
    .any(|v| names(v, &k))
        || law.grants.iter().any(|g| names(&g.holder, &k));
    if !named {
        return refuse("that key is not in this law");
    }
    let mut next = law.clone();
    next.use_ = without(&law.use_, &k);
    next.sensitive = without(&law.sensitive, &k);
    next.amend = without(&law.amend, &k);
    next.veto = without(&law.veto, &k);
    next.recovery = without(&law.recovery, &k);
    next.grants = law
        .grants
        .iter()
        .map(|g| crate::model::Grant {
            holder: without(&g.holder, &k),
            ..g.clone()
        })
        .filter(|g| g.holder != Validator::Nobody || g.acts.is_empty())
        .collect();
    Ok(next)
}
