//! Grants: what a holder may do. Record acts, the founding law, and setting or ending access.
//!
//! Every namespace has four record acts and no more: `<namespace>.read`, `.propose`, `.write`
//! and `.accept`. Each operation a kind or domain defines maps to exactly one of them, so a
//! grant does not change when a kind gains an operation.

use super::{drop_grant, put_grant, refuse, Refused};
use crate::model::{Act, Grant, Law, Level, Validator};
use std::collections::BTreeMap;

/// One of a namespace's four record acts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecordAct {
    Read,
    Propose,
    Write,
    Accept,
}

impl RecordAct {
    pub const ALL: [RecordAct; 4] = [
        RecordAct::Read,
        RecordAct::Propose,
        RecordAct::Write,
        RecordAct::Accept,
    ];

    pub fn name(self) -> &'static str {
        match self {
            RecordAct::Read => "read",
            RecordAct::Propose => "propose",
            RecordAct::Write => "write",
            RecordAct::Accept => "accept",
        }
    }
}

/// The act string a law names: `reading.books.write`.
pub fn record_act(namespace: &str, act: RecordAct) -> Act {
    format!("{namespace}.{}", act.name())
}

/// Whether every part between two dots starts with a letter, a digit or `_`, so that no name is a path
/// (`..`), an option (`-a`) or seems to end where it doesn't.
pub fn dotted(name: &str) -> bool {
    name.split('.').all(|part| part.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
}

/// Whether a text can name a namespace: 1 to 128 lowercase ASCII letters and digits, with single
/// `.` and `_` between them. A tool's name joins a namespace and a kind with `__`, so no namespace
/// has that in it or ends in a way that moves it.
pub fn is_namespace(name: &str) -> bool {
    name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_')
        && name.split(['.', '_']).all(|part| !part.is_empty())
}

/// The namespace and record act an act string names, if it is one.
pub fn parse_record_act(act: &str) -> Option<(&str, RecordAct)> {
    let (namespace, last) = act.rsplit_once('.')?;
    let which = RecordAct::ALL.into_iter().find(|a| a.name() == last)?;
    is_namespace(namespace).then_some((namespace, which))
}

/// How much of a namespace a holder may use. Each includes the one before: whoever may propose
/// reads everything in the namespace, and whoever may write also proposes and accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    Read,
    Propose,
    Write,
}

impl Access {
    pub fn name(self) -> &'static str {
        match self {
            Access::Read => "read",
            Access::Propose => "propose",
            Access::Write => "write",
        }
    }

    pub fn from_name(s: &str) -> Option<Access> {
        [Access::Read, Access::Propose, Access::Write]
            .into_iter()
            .find(|a| a.name() == s)
    }

    /// The record acts this access is made of.
    pub fn acts(self, namespace: &str) -> Vec<Act> {
        let which: &[RecordAct] = match self {
            Access::Read => &[RecordAct::Read],
            Access::Propose => &[RecordAct::Read, RecordAct::Propose],
            Access::Write => &RecordAct::ALL,
        };
        which.iter().map(|a| record_act(namespace, *a)).collect()
    }
}

/// Access by namespace, as a person chooses it: "books: write, notes: read".
pub type Scope = BTreeMap<String, Access>;

/// The acts a scope lists, in namespace order.
pub fn scope_acts(scope: &Scope) -> Vec<Act> {
    scope
        .iter()
        .flat_map(|(ns, access)| access.acts(ns))
        .collect()
}

/// The scope a grant's acts amount to: for each namespace, the widest access whose acts are
/// all listed. Acts that are not record acts are left out.
pub fn scope_of(g: &Grant) -> Scope {
    let mut out = Scope::new();
    for act in &g.acts {
        if let Some((ns, _)) = parse_record_act(act) {
            let widest = [Access::Write, Access::Propose, Access::Read]
                .into_iter()
                .find(|access| access.acts(ns).iter().all(|a| g.acts.contains(a)));
            if let Some(access) = widest {
                out.insert(ns.to_owned(), access);
            }
        }
    }
    out
}

/// Acts on the account itself that are sensitive in every founding law: they cannot be undone.
pub const SENSITIVE: [&str; 2] = ["rekey", "export"];

/// The law an account starts with: one silent key holds every level, record acts are everyday,
/// and nothing is granted to anyone else. A stronger proof arrives only when the account wants
/// something this one cannot give.
pub fn founding(key: &str) -> Law {
    let mut law = Law::single(Validator::Key(key.to_owned()));
    for act in SENSITIVE {
        law.levels.insert(act.into(), Level::Sensitive);
    }
    law
}

/// The act a member's grant names: its key is in the library's key directory.
pub const MEMBER: &str = "member";

/// `member.add`: let the key `id` in as a member. The grant says the key belongs here; what
/// it reads and writes is in the terms it was admitted with, which travel in the same entry.
/// `pass_on` lets it hand its membership to sessions it starts.
pub fn member_add(law: &Law, id: &str, pass_on: bool) -> Result<Law, Refused> {
    if law.grants.iter().any(|g| g.id == id) {
        return refuse("that key is already a member");
    }
    let mut next = law.clone();
    next.grants.push(Grant {
        id: id.to_owned(),
        holder: super::validators::key(id)?,
        acts: vec![MEMBER.into()],
        pass_on,
        expires: None,
        reach: Level::Sensitive,
        since: 0,
        cap: None,
        budget: None,
    });
    Ok(next)
}

/// `member.access`: a member already in is given more to read or write. Its terms say what;
/// they travel in the same entry, and the law itself only has to carry the member's grant. A
/// member the law holds to less (`member.limit`) is let up to `scope` in those namespaces, and
/// one whose grant ends sooner than `expires` (seconds since the Unix epoch) is let in until then.
pub fn member_access(
    law: &Law,
    id: &str,
    scope: &Scope,
    expires: Option<u64>,
) -> Result<Law, Refused> {
    let Some(had) = member_grant(law, id) else {
        return refuse("that key is not a member");
    };
    let mut g = had.clone();
    if limited(had) && !scope.is_empty() {
        let mut held = scope_of(had);
        for (ns, access) in scope {
            let e = held.entry(ns.clone()).or_insert(*access);
            *e = (*e).max(*access);
        }
        g.acts = std::iter::once(MEMBER.to_owned()).chain(scope_acts(&held)).collect();
    }
    if let (Some(ends), Some(expires)) = (g.expires, expires) {
        g.expires = Some(ends.max(expires));
    }
    let mut next = law.clone();
    if g != *had {
        put_grant(&mut next, g);
    }
    Ok(next)
}

/// `member.link`: a member already in is said to be a person's own key. The proof the person's
/// key signed travels in the same entry; the law only has to carry the member's grant.
pub fn member_link(law: &Law, id: &str) -> Result<Law, Refused> {
    if member_grant(law, id).is_none() {
        return refuse("that key is not a member");
    }
    Ok(law.clone())
}

/// The grant that says `id` belongs in this library, if the law carries one.
pub fn member_grant<'a>(law: &'a Law, id: &str) -> Option<&'a Grant> {
    law.grants
        .iter()
        .find(|g| g.id == id && g.acts.iter().any(|a| a == MEMBER))
}

/// Whether a member's grant holds it to less than its terms: it lists record acts beside
/// `member`, and those are then the most it may do in any namespace.
pub fn limited(g: &Grant) -> bool {
    g.acts.iter().any(|a| parse_record_act(a).is_some())
}

/// `member.limit`: a member already in may do no more than `scope` (its terms stay the most it
/// was given; this holds it to less), and, with `expires`, its membership ends then (seconds
/// since the Unix epoch). Reading taken away starts a new key for that namespace, and writing
/// taken away is closed with the records the owner approved, as for any change of law. An empty
/// scope is refused: ending a member's access is `device.remove`.
pub fn member_limit(law: &Law, id: &str, scope: &Scope, expires: Option<u64>) -> Result<Law, Refused> {
    let Some(g) = member_grant(law, id) else {
        return refuse("that key is not a member");
    };
    if scope.is_empty() {
        return refuse("member.limit needs at least one namespace: ending access is device.remove");
    }
    if scope.keys().any(|ns| ns.is_empty()) {
        return refuse("a namespace needs a name");
    }
    let mut g = g.clone();
    g.acts = std::iter::once(MEMBER.to_owned()).chain(scope_acts(scope)).collect();
    if expires.is_some() {
        g.expires = expires;
    }
    let mut next = law.clone();
    put_grant(&mut next, g);
    Ok(next)
}

/// Give `holder` this scope under the grant `id`, until `expires` (seconds since the Unix epoch;
/// `None` is until removed). An existing grant of that id is replaced whole, so the scope
/// written is the scope held. An empty scope is refused: ending access is [`end_access`].
pub fn set_access(
    law: &Law,
    id: &str,
    holder: Validator,
    scope: &Scope,
    expires: Option<u64>,
    pass_on: bool,
) -> Result<Law, Refused> {
    if id.is_empty() {
        return refuse("a grant needs an id");
    }
    if scope.is_empty() {
        return refuse("a grant needs at least one namespace");
    }
    if scope.keys().any(|ns| ns.is_empty()) {
        return refuse("a namespace needs a name");
    }
    let mut next = law.clone();
    // Reading and writing records are everyday acts. A law that keeps its unnamed acts for
    // amendments gets each granted record act named as everyday, so the grant can reach it.
    // A level someone set on purpose is left alone, and the grant then does not reach it.
    if next.default_level != Level::Use {
        for act in scope_acts(scope) {
            next.levels.entry(act).or_insert(Level::Use);
        }
    }
    put_grant(
        &mut next,
        Grant {
            id: id.to_owned(),
            holder,
            acts: scope_acts(scope),
            pass_on,
            expires,
            reach: Level::Use,
            since: 0,
            cap: None,
            budget: None,
        },
    );
    Ok(next)
}

/// Drop the grant `id`. Whoever could read a namespace only through it stops being a reader,
/// which starts a new key epoch for that namespace (the read binding, applied by the core).
pub fn end_access(law: &Law, id: &str) -> Result<Law, Refused> {
    let mut next = law.clone();
    drop_grant(&mut next, id)?;
    Ok(next)
}

/// The namespaces whose readers change between two laws: a grant that could read was removed,
/// narrowed past reading, or changed holder. The core starts a new epoch for each.
pub fn readers_changed(old: &Law, new: &Law) -> Vec<String> {
    let mut out = vec![];
    for g in &old.grants {
        let kept = new
            .grants
            .iter()
            .find(|n| n.id == g.id && n.holder == g.holder);
        for act in &g.acts {
            if let Some((ns, RecordAct::Read)) = parse_record_act(act) {
                let still = kept.is_some_and(|n| n.acts.contains(act));
                if !still && !out.iter().any(|o| o == ns) {
                    out.push(ns.to_owned());
                }
            }
        }
    }
    out
}
