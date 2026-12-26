//! Signers: a key that signs calls for named purposes, and does nothing else for the account.
//!
//! It is for a key a person has to touch: its signature says that someone was there. A key that
//! signs calls by its standing could also change the law, so a signer holds a grant instead, for
//! the purposes in it and until its end.
//!
//! The law judges a key's call by its purpose alone, in the same words it judges the account's
//! own acts by. So a purpose here must not read as one of those: see [`check_purpose`].

use super::named::ACTS;
use super::{drop_grant, put_grant, refuse, Refused};
use crate::model::{Grant, Law, Level, Validator, STRUCTURAL};

/// First words of acts the account itself knows beside the named acts.
const OWN: [&str; 8] = ["access", "colophon", "kind", "kinds", "law", "library", "module", "owners"];

/// The grant a signer holds: `signer:<key>`.
pub fn signer_id(key: &str) -> String {
    format!("signer:{key}")
}

/// Whether a signer may be given `purpose`: words of `a-z`, `0-9` and `-` with dots between, at
/// least two, the first not one that acts of the account start with. `deploy.production` is one;
/// `read`, `write:notes`, `member.add` and `colophon.home.write` are what the account decides by.
pub fn check_purpose(purpose: &str) -> Result<(), Refused> {
    let word = |w: &str| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let words: Vec<&str> = purpose.split('.').collect();
    if words.len() < 2 || !words.iter().all(|w| word(w)) {
        return refuse(format!(
            "a key that only signs is given purposes such as production.deploy: words with a dot between, not \"{purpose}\""
        ));
    }
    let acts = ACTS.iter().chain(&STRUCTURAL).filter_map(|act| act.split('.').next());
    if OWN.into_iter().chain(acts).any(|first| first == words[0]) {
        return refuse(format!("\"{purpose}\" reads as an act on the library itself, which a key that only signs is never given"));
    }
    Ok(())
}

/// `key` may sign calls for `purposes` until `expires` (seconds since the Unix epoch). A signer
/// already in has its grant replaced. Where the law keeps a purpose for its amenders no grant
/// reaches it, and nothing is built.
pub fn signer_add(law: &Law, key: &str, purposes: &[String], expires: u64) -> Result<Law, Refused> {
    if key.is_empty() || purposes.is_empty() {
        return refuse("a signer needs a key and a purpose");
    }
    let mut next = law.clone();
    for purpose in purposes {
        check_purpose(purpose)?;
        // Naming a level here would give or take what another grant already says about it.
        let own = signer_id(key);
        if !law.levels.contains_key(purpose) && law.grants.iter().any(|g| g.id != own && g.acts.contains(purpose)) {
            return refuse(format!("the library's rules give \"{purpose}\" to another key without a level: set its level first"));
        }
        // Unnamed, its level would be the law's default, which a grant may not reach.
        if *next.levels.entry(purpose.clone()).or_insert(Level::Sensitive) == Level::Amend {
            return refuse(format!("the library's rules keep \"{purpose}\" for the keys that change them"));
        }
    }
    let grant = Grant {
        id: signer_id(key),
        holder: Validator::Key(key.to_owned()),
        acts: purposes.to_vec(),
        pass_on: false,
        expires: Some(expires),
        reach: Level::Sensitive,
        since: 0,
        cap: None,
        budget: None,
    };
    put_grant(&mut next, grant);
    Ok(next)
}

/// The key signs nothing any more. Its purposes keep their level, so no weaker key gains them.
pub fn signer_remove(law: &Law, key: &str) -> Result<Law, Refused> {
    let mut next = law.clone();
    drop_grant(&mut next, &signer_id(key))?;
    Ok(next)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::model::{permits_at, World};

    fn world(law: Law) -> World {
        let mut world = World::default();
        world.accounts.insert("me".into(), law);
        world
    }

    #[test]
    fn a_signer_signs_for_its_purposes_until_its_end_and_does_nothing_else() {
        let law = Law::single(Validator::Key("owner".into()));
        let law = signer_add(&law, "k", &["production.deploy".into()], 100).unwrap();
        let may = |act: &str, at: u64| permits_at(&world(law.clone()), at, &["k".to_owned()], "me", act);
        assert!(may("production.deploy", 100));
        assert!(!may("production.deploy", 101), "it ends");
        for act in ACTS.iter().copied().chain(["staging.deploy", "read", "write:notes", "law.amend", "vault", "rekey"]) {
            assert!(!may(act, 50), "{act}");
        }
        let gone = signer_remove(&law, "k").unwrap();
        assert!(!permits_at(&world(gone), 50, &["k".to_owned()], "me", "production.deploy"));
        assert!(signer_remove(&Law::single(Validator::Nobody), "k").is_err());
    }

    #[test]
    fn a_purpose_that_reads_as_an_act_of_the_account_is_never_given() {
        let own = ["read", "vault", "rekey", "*", "", "a..b", "Production.deploy", "write:notes", "production.deploy#x",
            "colophon.home.write", "law.amend", "library.combined", "kinds.set", "owners.upkeep"];
        for act in ACTS.iter().chain(&STRUCTURAL).copied().chain(own) {
            assert!(check_purpose(act).is_err(), "{act}");
        }
        for purpose in ["production.deploy", "staging.home.move", "app-store.submit"] {
            assert!(check_purpose(purpose).is_ok(), "{purpose}");
        }
    }

    /// A grant covers an act by its whole name, so naming a purpose's level gives nobody else the purpose.
    #[test]
    fn a_grant_of_everything_gives_no_purpose() {
        let mut law = Law::single(Validator::Key("owner".into()));
        let wide = ["*", "production.*", "production", "urn:gate#*"].map(str::to_owned).to_vec();
        law.grants.push(Grant {
            id: "wide".into(), holder: Validator::Key("w".into()), acts: wide, pass_on: false, expires: None,
            reach: Level::Sensitive, since: 0, cap: None, budget: None,
        });
        let law = signer_add(&law, "k", &["production.deploy".into()], 100).unwrap();
        assert!(!permits_at(&world(law), 50, &["w".to_owned()], "me", "production.deploy"));
    }

    #[test]
    fn a_purpose_kept_for_the_amenders_is_not_given() {
        let mut law = Law::single(Validator::Key("owner".into()));
        law.levels.insert("production.deploy".into(), Level::Amend);
        assert!(signer_add(&law, "k", &["production.deploy".into()], 100).is_err());
        // Nor is its level set under a grant someone else holds.
        let mut law = signer_add(&law, "k", &["staging.deploy".into()], 100).unwrap();
        assert!(signer_add(&law, "other", &["staging.deploy".into()], 100).is_ok());
        law.levels.remove("staging.deploy");
        assert!(signer_add(&law, "other", &["staging.deploy".into()], 100).is_err());
    }
}
