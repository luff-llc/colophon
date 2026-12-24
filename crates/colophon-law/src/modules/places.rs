//! Places: where state lives. A home carries the account's state and decides nothing.
//!
//! A place is written in the law with the words the law already has: a grant, held by the
//! home's key, for the act of carrying. One home also holds the act of ordering: it places
//! changes in sequence and stamps the time an everyday act is judged at. Neither act reads a
//! record or changes a rule, so naming a home hands it no authority.
//!
//! A lookup service that says where a library lives is a hint. After opening, the answer is
//! checked against the homes the law names; a home the law does not name is not one of its places.

use super::grants::member_grant;
use super::{drop_grant, grant, put_grant, refuse, Refused};
use crate::model::{Grant, Law, Level, Validator};

/// The act of holding and relaying the account's encrypted state.
pub const CARRY: &str = "home.carry";
/// The act of ordering changes and stamping receipts. One home holds it at a time.
pub const ORDER: &str = "home.order";

/// The grant a home holds: `home:<key id>`.
pub fn grant_id(home: &str) -> String {
    format!("home:{home}")
}

/// The homes a law names, in the order they were added.
pub fn homes(law: &Law) -> Vec<String> {
    law.grants
        .iter()
        .filter(|g| g.acts.iter().any(|a| a == CARRY))
        .filter_map(|g| g.id.strip_prefix("home:").map(str::to_owned))
        .collect()
}

/// The home that orders changes, if the law names one.
pub fn main_home(law: &Law) -> Option<String> {
    law.grants
        .iter()
        .find(|g| g.acts.iter().any(|a| a == ORDER))
        .and_then(|g| g.id.strip_prefix("home:").map(str::to_owned))
}

/// The homes a law gives both carrying and ordering, in its order: the first one that is in orders.
pub fn ordering(law: &Law) -> impl Iterator<Item = &str> {
    let has = |g: &Grant, act: &str| g.acts.iter().any(|a| a == act);
    law.grants
        .iter()
        .filter(move |g| has(g, CARRY) && has(g, ORDER))
        .filter_map(|g| g.id.strip_prefix("home:"))
}

fn home_grant(home: &str, order: bool) -> Grant {
    let mut acts = vec![CARRY.to_owned()];
    if order {
        acts.push(ORDER.to_owned());
    }
    Grant {
        id: grant_id(home),
        holder: Validator::Key(home.to_owned()),
        acts,
        pass_on: false,
        expires: None,
        reach: Level::Use,
        since: 0,
        cap: None,
        budget: None,
    }
}

/// `home.add`: name a home as a place. The first home also orders.
pub fn home_add(law: &Law, home: &str) -> Result<Law, Refused> {
    if home.is_empty() {
        return refuse("a home needs its key id");
    }
    if grant(law, &grant_id(home)).is_some() {
        return refuse("that home is already one of this account's places");
    }
    let mut next = law.clone();
    put_grant(&mut next, home_grant(home, main_home(law).is_none()));
    Ok(next)
}

/// `home.main`: make this home the one that orders. The one that did keeps carrying.
pub fn home_main(law: &Law, home: &str) -> Result<Law, Refused> {
    if grant(law, &grant_id(home)).is_none() {
        return refuse("add the home before making it the main one");
    }
    if main_home(law).as_deref() == Some(home) {
        return refuse("that home already orders changes");
    }
    let mut next = law.clone();
    for other in homes(law) {
        put_grant(&mut next, home_grant(&other, other == home));
    }
    Ok(next)
}

/// A law that names no places, naming `homes` (the first orders): the homes that already carry
/// the account. Naming one of them alone would drop the others.
pub fn homes_named(law: &Law, homes: &[String]) -> Result<Law, Refused> {
    let mut next = law.clone();
    for home in homes {
        next = home_add(&next, home)?;
    }
    Ok(next)
}

/// `home.remove`: stop naming a home, and end its membership if the law carries one. If it
/// ordered, the longest-standing remaining home does.
pub fn home_remove(law: &Law, home: &str) -> Result<Law, Refused> {
    let mut next = law.clone();
    drop_grant(&mut next, &grant_id(home))?;
    if member_grant(&next, home).is_some() {
        drop_grant(&mut next, home)?;
    }
    if main_home(&next).is_none() {
        if let Some(first) = homes(&next).first() {
            put_grant(&mut next, home_grant(first, true));
        }
    }
    Ok(next)
}
