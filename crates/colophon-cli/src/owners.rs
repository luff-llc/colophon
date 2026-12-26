//! This computer's device as the owner's own: what a library keeps for its owner (access tiers,
//! translations) is a record one of the owner's devices signs. It needs access to that part, and
//! the library's word that it belongs to whoever holds the library's key.
use crate::commands::Reply;
use crate::dir::MemberDir;
use crate::error::{CliError, CliResult};
use crate::host::{Env, Session};
use crate::owner::{effective_scope, held, link_importer, namespace_add};
use serde_json::{json, Value};

/// The library keeps `ns`.
pub(crate) fn keeps(s: &Session, ns: &str) -> bool {
    s.engine
        .account()
        .declared_namespaces()
        .as_array()
        .is_some_and(|all| all.iter().any(|d| d["namespace"] == ns))
}

/// Everything the library's home has, and everything this key holds. A change is signed over this
/// only, so nothing written before it can stand after it.
pub(crate) fn catch_up(s: &mut Session, env: &mut Env) -> CliResult<()> {
    match s.sync_active(env)?.faults.first() {
        None => Ok(()),
        Some(fault) => Err(CliError::refused("unavailable", fault)),
    }
}

/// What this computer's device still lacks to write `namespace` as the owner's.
pub(crate) struct OwnersDevice {
    namespace: &'static str,
    member: String,
    /// It has the part already.
    pub has_part: bool,
    /// The library does not say yet that it is the owner's.
    pub links: bool,
}

/// Why it has to wait.
pub(crate) enum Waits {
    ForPart(Reply),
    ForLink(Reply),
}

impl OwnersDevice {
    /// Refuses a device that had the part and may not change it: it was limited on purpose. `doing`
    /// ends "so it can't …".
    pub fn look(owner: &Session, dir: &MemberDir, namespace: &'static str, doing: &str) -> CliResult<OwnersDevice> {
        let device = crate::state::MemberFile::load(dir)?;
        let links = !marked(owner, &device.member, namespace, doing)?;
        let declared = keeps(owner, namespace);
        let standing = owner.engine.members().into_iter().find(|m| m.member.id == device.member);
        let has_part = declared && device.namespaces.iter().any(|n| n == namespace);
        let given = standing
            .as_ref()
            .and_then(|m| m.member.grant.as_ref())
            .is_some_and(|g| g.namespaces.iter().any(|n| n == namespace));
        let writes = standing.is_some_and(|m| effective_scope(&m).get(namespace).is_some_and(|level| *level == 2));
        if declared && (has_part || given) && !writes {
            return Err(CliError::refused(
                "notGranted",
                &format!(
                    "this computer's device may not change `{namespace}`. Let it with `colophon access {} --write {namespace}`",
                    device.member,
                ),
            ));
        }
        Ok(OwnersDevice { namespace, member: device.member, has_part, links })
    }

    /// Gives it what it lacks. Each step is skipped once done.
    pub fn make_ready(&self, env: &mut Env, wanted: Option<&str>, owner_dir: &MemberDir, doing: &str) -> CliResult<Option<Waits>> {
        if !self.has_part {
            let added = namespace_add(env, wanted, &["add".into(), self.namespace.into()])?;
            if added.value["held"] == true {
                return Ok(Some(Waits::ForPart(added)));
            }
        }
        if self.links {
            let mut owner = Session::open(env, owner_dir.to_owned())?;
            catch_up(&mut owner, env)?;
            let links = !marked(&owner, &self.member, self.namespace, doing)?;
            let waiting = if links { link_importer(env, &mut owner, &self.member)? } else { None };
            let waits = waiting.map(|id| {
                held(&owner, json!({"ok": true}) as Value, "marking this computer's device as yours", &id)
            });
            owner.sync(env)?;
            return Ok(waits.map(Waits::ForLink));
        }
        Ok(None)
    }
}

/// Whether the device is marked as belonging to the holder of the library's key. A link to
/// another person's library says whose the device is, and is kept.
fn marked(owner: &Session, device: &str, namespace: &str, doing: &str) -> CliResult<bool> {
    let account = owner.engine.account();
    match account.owners_mark(device, account.identity().id(), namespace) {
        "marked" | "notAsked" => Ok(true),
        "elsewhere" => Err(CliError::refused(
            "outOfScope",
            &format!(
                "this computer's device is linked to a person's own library, so it can't {doing} here. \
                 To make it this library's own, sign a new link as the owner: \
                 colophon members link {device} --project {}",
                account.id().as_str()
            ),
        )),
        _ => Ok(false),
    }
}
