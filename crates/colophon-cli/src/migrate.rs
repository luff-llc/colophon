//! `colophon migrate <directory>`: keep using a key the JavaScript CLI made.
//!
//! The JavaScript CLI (deleted in 0.6.0) kept one member per directory: `cli.json` (the role,
//! label, home and account), `member-keys.bin` (version 1, a big-endian 16-bit length, then the
//! signing and agreement keys as PKCS#8 P-256), or the same file in the subdirectory
//! `cli.json` names as `memberKeys`, and the member's own signed request at
//! `records/requests/<member>.json`. This copies the key into a member directory of this CLI
//! (`colophon-cli/key/2`, the two scalars) with that same request, then opens it the way a
//! joined member is opened: the history is read from the home and checked, and the member is
//! taken as joined only when that history admits exactly this key and request. Nothing in the
//! old directory is changed, and the library is not asked for anything new.
//!
//! A JavaScript owner directory (`"role": "owner"`) holds the library's key in `owner/` and the
//! history it verified under `records/`. That key becomes this CLI's `owner` (the controller),
//! over a copy of that history, and is taken only when a slot of the account opens with it.
//! The old directory's device key is not moved: the library's key lets in a fresh `device`, as
//! `colophon create` does, and the old one is named so it can be revoked.
use crate::dir::{list_members, MemberDir};
use crate::error::{CliError, CliResult};
use crate::host::{identity_of, Env, Session};
use crate::state::{KeyFile, MemberFile, ScalarPair};
use colophon_core::v05::encoding::is_lower_hex;
use colophon_core::v05::members::Request;
use serde_json::{json, Value};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

/// The P-256 curve's object identifier, DER-encoded (1.2.840.10045.3.1.7).
const P256_OID: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// The private scalar of a PKCS#8 P-256 key as WebCrypto exports it: the `ECPrivateKey`'s
/// version 1 and its 32-byte octet string. The curve must be P-256.
fn pkcs8_scalar(der: &[u8]) -> CliResult<Zeroizing<[u8; 32]>> {
    let bad = || CliError::local("the old member key file is not a P-256 key pair");
    if !der.windows(P256_OID.len()).any(|w| w == P256_OID) {
        return Err(bad());
    }
    let marker = [0x02, 0x01, 0x01, 0x04, 0x20];
    let at = der
        .windows(marker.len())
        .position(|w| w == marker)
        .ok_or_else(bad)?
        + marker.len();
    let bytes = der.get(at..at + 32).ok_or_else(bad)?;
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(bytes);
    Ok(out)
}

/// The two scalars of a JavaScript CLI `member-keys.bin`.
fn read_key_pair(bytes: &[u8]) -> CliResult<ScalarPair> {
    let bad = || CliError::local("the old member key file is damaged");
    if bytes.len() < 4 || bytes[0] != 1 {
        return Err(bad());
    }
    let agreement_at = 3 + usize::from(u16::from_be_bytes([bytes[1], bytes[2]]));
    if agreement_at <= 3 || agreement_at >= bytes.len() {
        return Err(bad());
    }
    Ok((
        pkcs8_scalar(&bytes[3..agreement_at])?,
        pkcs8_scalar(&bytes[agreement_at..])?,
    ))
}

/// A file of the old directory, read without following a symbolic link anywhere on the way
/// from `from`; none when it is not there. The old CLI made its subfolders mode 755, so only
/// the key file is required to be private (checked by the caller).
fn read_old(from: &Path, rel: &str, max: u64) -> CliResult<Option<Vec<u8>>> {
    use std::io::Read;
    let mut path = from.to_path_buf();
    for part in rel.split('/') {
        path.push(part);
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(CliError::local(format!(
                    "{} is a symbolic link; not followed",
                    path.display()
                )))
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(CliError::local(format!(
                    "cannot read {}: {e}",
                    path.display()
                )))
            }
        }
    }
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|e| CliError::local(format!("cannot read {}: {e}", path.display())))?;
    if !meta.is_file() || meta.len() > max {
        return Err(CliError::local(format!(
            "{} is not a file of the expected size",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .and_then(|f| f.take(max + 1).read_to_end(&mut bytes))
        .map_err(|e| CliError::local(format!("cannot read {}: {e}", path.display())))?;
    Ok(Some(bytes))
}

/// The key file must be readable by this user only.
fn private_key_file(path: &Path) -> CliResult<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let m = std::fs::symlink_metadata(path)
        .map_err(|e| CliError::local(format!("cannot read {}: {e}", path.display())))?;
    if m.permissions().mode() & 0o077 != 0 || m.uid() != rustix::process::getuid().as_raw() {
        return Err(CliError::local(format!(
            "{} can be read by other users; it must be mode 600 and yours",
            path.display()
        )));
    }
    Ok(())
}

/// The member's own signed request: `records/requests/<member>.json`, or where the old CLI kept
/// it while joining, `private/join-<account>.request`.
fn old_request(from: &Path, member: &str, account: Option<&str>) -> CliResult<Option<Vec<u8>>> {
    if let Some(r) = read_old(from, &format!("records/requests/{member}.json"), 64 * 1024)? {
        return Ok(Some(r));
    }
    let mut names: Vec<String> = match account {
        Some(a) if is_lower_hex(a, 64) => vec![format!("join-{a}.request")],
        _ => std::fs::read_dir(from.join("private"))
            .map(|d| {
                d.flatten()
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter(|n| n.starts_with("join-") && n.ends_with(".request"))
                    .collect()
            })
            .unwrap_or_default(),
    };
    names.sort();
    for n in names {
        if let Some(r) = read_old(from, &format!("private/{n}"), 64 * 1024)? {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

/// `migrate`.
pub fn migrate(env: &mut Env, from: &Path, name: Option<&str>) -> CliResult<(Value, String)> {
    if !from.is_dir() {
        return Err(CliError::Usage(format!(
            "{} is not a directory the JavaScript colophon kept",
            from.display()
        )));
    }
    let config_bytes = read_old(from, "cli.json", 32 * 1024)?.ok_or_else(|| {
        CliError::Usage(format!(
            "{} has no cli.json: it is not a directory the JavaScript colophon kept",
            from.display()
        ))
    })?;
    let config: Value = serde_json::from_slice(&config_bytes)
        .map_err(|_| CliError::local("the old cli.json is damaged"))?;
    let home = config["home"]
        .as_str()
        .ok_or_else(|| CliError::local("the old cli.json names no home"))?
        .trim_end_matches('/')
        .to_string();
    if config["role"].as_str() == Some("owner") {
        return migrate_owner(env, from, &config, &home);
    }
    let label = config["label"]
        .as_str()
        .unwrap_or("Migrated key")
        .to_string();
    let key_rel = match config["memberKeys"].as_str() {
        Some(sub) if !sub.contains('/') && !sub.starts_with('.') => {
            format!("{sub}/member-keys.bin")
        }
        Some(_) => return Err(CliError::local("the old cli.json names an odd key folder")),
        None => "member-keys.bin".to_string(),
    };
    let mut raw = read_old(from, &key_rel, 1024)?
        .ok_or_else(|| CliError::local("the old directory holds no member key"))?;
    private_key_file(&from.join(&key_rel))?;
    let pair = read_key_pair(&raw);
    raw.zeroize();
    let (signing, agreement) = pair?;
    let key = KeyFile::from_scalars(&signing, &agreement)?;
    drop((signing, agreement));
    let identity = identity_of(&key)?;
    let member_id = identity.id();
    let request_bytes =
        old_request(from, &member_id, config["account"].as_str())?.ok_or_else(|| {
            CliError::local(
                "the old directory does not hold this key's own request (records/requests or \
             private/join-<library>.request); ask to join again with `colophon request` instead",
            )
        })?;
    let request = Request::parse(&request_bytes, false)
        .map_err(|e| CliError::local(format!("the old request is not valid: {e:?}")))?;
    let public = identity.public();
    if request.signing != public.signing || request.agreement != public.agreement {
        return Err(CliError::local(
            "the old request was made by another key than the one kept beside it",
        ));
    }
    let account = request.account.as_str().to_string();
    if !is_lower_hex(&account, 64)
        || config["account"]
            .as_str()
            .is_some_and(|a| a != account.as_str())
    {
        return Err(CliError::local(
            "the old cli.json and the key's request name different libraries",
        ));
    }
    let body: Value = serde_json::from_slice(&request.body)
        .map_err(|_| CliError::local("the old request is not valid"))?;
    let terms = body["terms"].clone();
    let name = name.map_or_else(
        || crate::dir::name_from_label(&request.label),
        str::to_string,
    );
    if list_members(&env.root)?.iter().any(|m| m.name == name) {
        return Err(CliError::Usage(format!(
            "a member named `{name}` already exists here: pass --as <another name>"
        )));
    }
    let (head_account, seq, head, _) = crate::join::fetch_head(env, &home)?;
    if head_account != account {
        return Err(CliError::refused(
            "fork",
            "the home now serves another library than the old key belongs to",
        ));
    }
    let dir = MemberDir::new(&env.root, &account, &name)?;
    dir.open(true)?;
    {
        let _held = crate::dir::lock(&dir)?;
        if dir.exists() {
            return Err(CliError::local(format!(
                "member `{name}` appeared meanwhile"
            )));
        }
        key.create(&dir)?;
        let member = MemberFile::new(
            &name,
            &account,
            &home,
            (seq, &head),
            &label,
            &member_id,
            terms,
            &request_bytes,
            env.now(),
        );
        // The account is the one the old directory was set up for and the key's own signed
        // request names: it is not taken from the home.
        MemberFile {
            pinned: true,
            ..member
        }
        .store(&dir)?;
    }
    // A key whose request the library has not let in yet stays here as that request, waiting
    // for approval like `colophon request` (exit 3); later commands pick the approval up.
    // Anything but waiting for approval leaves nothing behind, so the move can be tried again.
    let dir_path = dir.path.clone();
    let opened = crate::join::open(env, dir);
    let mut session = match opened {
        Ok(s) => s,
        Err(e) => {
            if e.exit_code() != 3 {
                let _ = std::fs::remove_dir_all(&dir_path);
            }
            return Err(e);
        }
    };
    let synced = session.sync(env).map(|_| ());
    let value = json!({
        "ok": synced.is_ok(),
        "migrated": true,
        "member": name,
        "memberId": member_id,
        "account": account,
        "home": home,
        "from": from.display().to_string(),
    });
    let text = format!(
        "Moved {name} ({member_id}) from {}. The old directory is unchanged; delete it once this works.",
        from.display()
    );
    synced?;
    Ok((value, text))
}

/// The largest history copied from an old owner directory.
const MAX_OWNER_HISTORY: u64 = 1 << 30;

/// Every file of the old `records/` folder at its store path, without following a symbolic
/// link. Hidden files (the old store's journal) are skipped, and so are blobs, which the
/// library's key does not need to administer the library.
fn old_records(from: &Path) -> CliResult<Vec<(String, Vec<u8>)>> {
    fn walk(
        dir: &Path,
        prefix: &str,
        out: &mut Vec<(String, Vec<u8>)>,
        total: &mut u64,
    ) -> CliResult<()> {
        let entries = std::fs::read_dir(dir)
            .map_err(|e| CliError::local(format!("cannot read {}: {e}", dir.display())))?;
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| !n.starts_with('.'))
            .collect();
        names.sort();
        for name in names {
            let path = dir.join(&name);
            let rel = format!("{prefix}{name}");
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| CliError::local(format!("cannot read {}: {e}", path.display())))?;
            if meta.file_type().is_symlink() {
                return Err(CliError::local(format!(
                    "{} is a symbolic link; not followed",
                    path.display()
                )));
            }
            if meta.is_dir() {
                if rel != "blobs" {
                    walk(&path, &format!("{rel}/"), out, total)?;
                }
            } else if meta.is_file() {
                let max = colophon_core::v05::engine::MAX_RECORD as u64;
                if meta.len() > max {
                    return Err(CliError::local(format!(
                        "{} is larger than a record",
                        path.display()
                    )));
                }
                *total += meta.len();
                if *total > MAX_OWNER_HISTORY {
                    return Err(CliError::local(
                        "the old history is larger than this CLI copies",
                    ));
                }
                let bytes = std::fs::read(&path)
                    .map_err(|e| CliError::local(format!("cannot read {}: {e}", path.display())))?;
                out.push((rel, bytes));
            }
        }
        Ok(())
    }
    let records = from.join("records");
    match std::fs::symlink_metadata(&records) {
        Ok(m) if m.is_dir() => {}
        _ => {
            return Err(CliError::local(
                "the old owner directory holds no records folder",
            ))
        }
    }
    let mut out = Vec::new();
    walk(&records, "", &mut out, &mut 0)?;
    if !out.iter().any(|(p, _)| p.starts_with("authority/")) {
        return Err(CliError::local("the old owner directory holds no history"));
    }
    Ok(out)
}

/// `migrate` of a JavaScript owner directory: its library key becomes `owner`, and a fresh
/// `device` is let in by it.
fn migrate_owner(
    env: &mut Env,
    from: &Path,
    config: &Value,
    home: &str,
) -> CliResult<(Value, String)> {
    use crate::owner::{make_device, DEVICE, OWNER};
    // The old CLI kept the library's ID in cli.json only when it joined one; an owner's is in
    // its session file.
    let session_account = read_old(from, "private/session.json", 1 << 20)?
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v["account"].as_str().map(str::to_string));
    let account = config["account"]
        .as_str()
        .map(str::to_string)
        .or(session_account)
        .filter(|a| is_lower_hex(a, 64))
        .ok_or_else(|| {
            CliError::local("the old directory names no library (cli.json or private/session.json)")
        })?;
    if list_members(&env.root)?
        .iter()
        .any(|m| m.account == account && (m.name == OWNER || m.name == DEVICE))
    {
        return Err(CliError::Usage(
            "this directory already holds this library's key or device: use another --dir".into(),
        ));
    }
    let key_rel = "owner/member-keys.bin";
    let mut raw = read_old(from, key_rel, 1024)?.ok_or_else(|| {
        CliError::local("the old owner directory holds no library key (owner/member-keys.bin)")
    })?;
    private_key_file(&from.join(key_rel))?;
    let pair = read_key_pair(&raw);
    raw.zeroize();
    let (signing, agreement) = pair?;
    let key = KeyFile::from_scalars(&signing, &agreement)?;
    drop((signing, agreement));
    let me = identity_of(&key)?.id();
    let history = old_records(from)?;
    let (head_account, seq, head, _) = crate::join::fetch_head(env, home)?;
    if head_account != account {
        return Err(CliError::refused(
            "fork",
            "the home now serves another library than the old key belongs to",
        ));
    }
    let label = config["label"].as_str().unwrap_or("Owner").to_string();
    let mut spaces: Vec<String> = config["records"]
        .as_array()
        .map(|r| {
            r.iter()
                .filter_map(|x| x["namespace"].as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    spaces.sort();
    spaces.dedup();
    let owner_dir = MemberDir::new(&env.root, &account, OWNER)?;
    owner_dir.open(true)?;
    let made = (|| -> CliResult<Session> {
        {
            let _held = crate::dir::lock(&owner_dir)?;
            if owner_dir.exists() {
                return Err(CliError::local("the library's key appeared here meanwhile"));
            }
            crate::dir::Replica::open(&owner_dir)?.store(&history)?;
            key.create(&owner_dir)?;
            let file = MemberFile::new(
                OWNER,
                &account,
                home,
                (seq, &head),
                &label,
                &me,
                json!({}),
                &[],
                env.now(),
            );
            MemberFile {
                joined: true,
                pinned: true,
                controller: true,
                namespaces: spaces.clone(),
                ..file
            }
            .store(&owner_dir)?;
        }
        // Opening unlocks the slot this key controls: a key that controls none is refused here.
        let mut owner = Session::open(env, owner_dir.clone())?;
        owner.sync(env)?;
        // The library's key opens every namespace the account declares, including those added
        // after the old cli.json was written.
        let all: Vec<String> = owner
            .engine
            .account()
            .declared_namespaces()
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|d| d["namespace"].as_str().map(str::to_string))
            .collect();
        let mut wanted = spaces.clone();
        wanted.extend(all);
        wanted.sort();
        wanted.dedup();
        if wanted == spaces {
            return Ok(owner);
        }
        drop(owner);
        {
            let _held = crate::dir::lock(&owner_dir)?;
            let mut m = MemberFile::load(&owner_dir)?;
            m.namespaces = wanted.clone();
            m.store(&owner_dir)?;
        }
        spaces = wanted;
        let mut owner = Session::open(env, owner_dir.clone())?;
        owner.sync(env)?;
        Ok(owner)
    })();
    let mut owner = match made {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&owner_dir.path);
            return Err(e);
        }
    };
    let now = env.now();
    let (device_dir, device) = make_device(
        &env.root,
        &mut owner,
        &account,
        home,
        &crate::second_key::device_name(&label),
        &spaces,
        DEVICE,
        None,
        now,
    )?;
    owner.sync(env)?;
    drop(owner);
    let mut d = Session::open(env, device_dir)?;
    d.sync(env)?;
    // The old device key, to revoke once this works.
    let old_device = read_old(
        from,
        &match config["memberKeys"].as_str() {
            Some(sub) if !sub.contains('/') && !sub.starts_with('.') => {
                format!("{sub}/member-keys.bin")
            }
            _ => "member-keys.bin".to_string(),
        },
        1024,
    )?
    .and_then(|mut b| {
        let id = read_key_pair(&b)
            .ok()
            .and_then(|(s, a)| KeyFile::from_scalars(&s, &a).ok())
            .and_then(|k| identity_of(&k).ok())
            .map(|i| i.id());
        b.zeroize();
        id
    });
    let value = json!({
        "ok": true,
        "migrated": true,
        "owner": me,
        "device": device,
        "oldDevice": old_device,
        "account": account,
        "home": home,
        "from": from.display().to_string(),
    });
    let mut text = format!(
        "Moved the library key of {account} from {}. Let in a fresh device for this machine, \
         {device} (written to the library: read and write on {}).",
        from.display(),
        if spaces.is_empty() {
            "its namespaces".to_string()
        } else {
            spaces.join(", ")
        }
    );
    if let Some(old) = &old_device {
        text.push_str(&format!(
            " Revoke the old device once this works: colophon revoke {old}."
        ));
    }
    text.push_str(" The old directory is unchanged; delete it once this works.");
    Ok((value, text))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A PKCS#8 P-256 key as WebCrypto exports it, scalar 0x01..0x20 (synthetic).
    fn pkcs8(scalar: &[u8; 32]) -> Vec<u8> {
        let mut v = vec![
            0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
            0x3d, 0x02, 0x01,
        ];
        v.extend_from_slice(&P256_OID);
        v.extend_from_slice(&[0x04, 0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20]);
        v.extend_from_slice(scalar);
        v.extend_from_slice(&[0xa1, 0x44, 0x03, 0x42, 0x00, 0x04]);
        v.extend_from_slice(&[0u8; 64]);
        v
    }

    #[test]
    fn a_javascript_key_file_gives_its_two_scalars_and_nothing_else_parses() {
        let s: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
        let a: [u8; 32] = std::array::from_fn(|i| 0x40 + i as u8);
        let (ds, da) = (pkcs8(&s), pkcs8(&a));
        let mut file = vec![1u8];
        file.extend_from_slice(&(ds.len() as u16).to_be_bytes());
        file.extend_from_slice(&ds);
        file.extend_from_slice(&da);
        let (gs, ga) = read_key_pair(&file).unwrap();
        assert_eq!(*gs, s);
        assert_eq!(*ga, a);
        let id = identity_of(&KeyFile::from_scalars(&gs, &ga).unwrap()).unwrap();
        assert_eq!(id.public().signing.len(), 65);
        let mut wrong_version = file.clone();
        wrong_version[0] = 2;
        assert!(read_key_pair(&wrong_version).is_err());
        assert!(read_key_pair(&file[..3]).is_err());
        let mut other_curve = ds.clone();
        let at = other_curve.windows(10).position(|w| w == P256_OID).unwrap();
        other_curve[at + 9] = 0x22;
        assert!(pkcs8_scalar(&other_curve).is_err());
    }
}
