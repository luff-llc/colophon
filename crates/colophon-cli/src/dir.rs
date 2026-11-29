//! The member directory (docs/agent-access.md §4): `<root>/<account>/<member>/`, holding
//!
//! - `key.json` (mode 0600): the 32-byte seed the member's software identity is expanded from
//!   (§7.5) and the key that seals the replica's saved state;
//! - `member.json`: the request this member made and where it stands;
//! - `state.json`: the sealed engine state and the tool-receipt ledger, written together;
//! - `replica/`: the verified objects and records, at their store paths;
//! - `lock`: held with an exclusive file lock for as long as a process acts as the member.
//!
//! The root is `COLOPHON_HOME`, or `~/.colophon`. Directories are created mode 0700.
use crate::error::{CliError, CliResult};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The members' root: `COLOPHON_HOME`, else `~/.colophon`.
pub fn default_root() -> CliResult<PathBuf> {
    if let Some(r) = std::env::var_os("COLOPHON_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(r));
    }
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| CliError::local("HOME is not set; set COLOPHON_HOME"))?;
    Ok(PathBuf::from(home).join(".colophon"))
}

/// A member name: what `--as` takes, and the directory's name.
pub fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// A member name made from a label: lower case, runs of other characters as one `-`.
pub fn name_from_label(label: &str) -> String {
    let mut out = String::new();
    for c in label.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 48 {
            break;
        }
    }
    let out = out.trim_end_matches('-').to_string();
    if out.is_empty() {
        "agent".into()
    } else {
        out
    }
}

/// Create a directory (and its parents) private to this user.
pub fn private_dir(path: &Path) -> CliResult<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| CliError::local(format!("cannot create {}: {e}", path.display())))
}

/// One member's directory.
#[derive(Debug, Clone)]
pub struct MemberDir {
    /// `<root>/<account>/<name>`.
    pub path: PathBuf,
    /// The account's 64-hex ID.
    pub account: String,
    /// The member's name.
    pub name: String,
}

impl MemberDir {
    /// The directory for `account` and `name` under `root`.
    pub fn new(root: &Path, account: &str, name: &str) -> CliResult<Self> {
        if !colophon_core::v05::encoding::is_lower_hex(account, 64) {
            return Err(CliError::local("an account ID is 64 lower-case hex"));
        }
        if !valid_name(name) {
            return Err(CliError::Usage(format!(
                "`{name}` is not a member name: 1 to 64 letters, digits, `.`, `_` or `-`"
            )));
        }
        Ok(Self {
            path: root.join(account).join(name),
            account: account.into(),
            name: name.into(),
        })
    }
    /// The key file.
    pub fn key(&self) -> PathBuf {
        self.path.join("key.json")
    }
    /// The member file.
    pub fn member(&self) -> PathBuf {
        self.path.join("member.json")
    }
    /// The state file (sealed engine state and the receipt ledger).
    pub fn state(&self) -> PathBuf {
        self.path.join("state.json")
    }
    /// The replica.
    pub fn replica(&self) -> PathBuf {
        self.path.join("replica")
    }
    /// The lock file.
    pub fn lock_path(&self) -> PathBuf {
        self.path.join("lock")
    }
    /// Whether a member is kept here.
    pub fn exists(&self) -> bool {
        self.member().is_file()
    }
}

/// Every member under `root`, as `(account, name)`, sorted.
pub fn list_members(root: &Path) -> CliResult<Vec<MemberDir>> {
    let mut out = Vec::new();
    let Ok(accounts) = fs::read_dir(root) else {
        return Ok(out);
    };
    for a in accounts.flatten() {
        let account = a.file_name().to_string_lossy().to_string();
        if !colophon_core::v05::encoding::is_lower_hex(&account, 64) {
            continue;
        }
        let Ok(members) = fs::read_dir(a.path()) else {
            continue;
        };
        for m in members.flatten() {
            let name = m.file_name().to_string_lossy().to_string();
            if let Ok(d) = MemberDir::new(root, &account, &name) {
                if d.exists() {
                    out.push(d);
                }
            }
        }
    }
    out.sort_by(|a, b| (&a.account, &a.name).cmp(&(&b.account, &b.name)));
    Ok(out)
}

/// The member `--as` (or `COLOPHON_MEMBER`) names: `<name>` or `<account>/<name>`. With no name,
/// the only member there is.
pub fn select_member(root: &Path, wanted: Option<&str>) -> CliResult<MemberDir> {
    let all = list_members(root)?;
    let found: Vec<&MemberDir> = match wanted {
        None => all.iter().collect(),
        Some(w) => match w.split_once('/') {
            Some((acct, name)) => all
                .iter()
                .filter(|m| m.name == name && m.account.starts_with(acct) && !acct.is_empty())
                .collect(),
            None => all.iter().filter(|m| m.name == w).collect(),
        },
    };
    match found.as_slice() {
        [one] => Ok((*one).clone()),
        [] if all.is_empty() => Err(CliError::standing(
            "notJoined",
            "no member on this machine: run `colophon join` first",
        )),
        [] => Err(CliError::standing(
            "notJoined",
            &format!(
                "no member named `{}` (colophon status lists them)",
                wanted.unwrap_or("")
            ),
        )),
        _ => Err(CliError::Usage(
            "more than one member matches: pass --as <member>, or --as <account>/<member>".into(),
        )),
    }
}

/// The exclusive lock a process holds while it acts as a member. Dropped, it is released.
#[derive(Debug)]
pub struct MemberLock {
    _file: File,
}

/// Take the member's lock without waiting: a second process acting as the same member is
/// refused rather than queued behind the first.
pub fn lock(dir: &MemberDir) -> CliResult<MemberLock> {
    private_dir(&dir.path)?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(dir.lock_path())?;
    match file.try_lock() {
        Ok(()) => Ok(MemberLock { _file: file }),
        Err(std::fs::TryLockError::WouldBlock) => Err(CliError::local(format!(
            "member `{}` is in use by another colophon process",
            dir.name
        ))),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Write `bytes` to `path` all or nothing: a synchronised sibling, renamed into place, then the
/// directory synchronised. `mode` is the new file's permission bits.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> CliResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| CliError::local("a file needs a directory"))?;
    let name = path
        .file_name()
        .ok_or_else(|| CliError::local("a file needs a name"))?
        .to_string_lossy();
    let mut nonce = [0u8; 8];
    crate::host::fill_random(&mut nonce)?;
    let tmp = parent.join(format!(".{name}.{}.tmp", hex(&nonce)));
    let result = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        if let Ok(d) = File::open(parent) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|e| CliError::local(format!("cannot write {}: {e}", path.display())))
}

/// Read a file that must not be readable by anyone but this user (the key file): refused when
/// its mode lets the group or others read or write it.
pub fn read_private(path: &Path) -> CliResult<Vec<u8>> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| CliError::local(format!("cannot read {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(CliError::local(format!("{} is not a file", path.display())));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(CliError::local(format!(
            "{} is readable by others; it must be mode 0600",
            path.display()
        )));
    }
    Ok(fs::read(path)?)
}

/// Lower-case hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Whether `path` is a relative store path that stays inside the replica.
pub fn valid_store_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 1024 || path.contains('\\') || path.contains('\0') {
        return false;
    }
    // Segment by segment, before any normalisation: no empty, `.`, `..` or hidden segment.
    path.split('/')
        .all(|s| !s.is_empty() && !s.starts_with('.'))
}

/// Whether a store path may be replaced with other bytes (live state and heads); every other
/// path is immutable once written.
fn replaceable(path: &str) -> bool {
    path.starts_with("state/") || path.starts_with("heads/") || path.starts_with("records/heads/")
}

/// The replica: the record store the engine reads, as files at their store paths.
#[derive(Debug, Clone)]
pub struct Replica {
    root: PathBuf,
}

impl Replica {
    /// The replica at `root`.
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }
    /// Every stored path, sorted; hidden and temporary files are not listed.
    pub fn listing(&self) -> CliResult<Vec<String>> {
        let mut out = Vec::new();
        if self.root.is_dir() {
            walk(&self.root, "", &mut out)?;
        }
        out.sort();
        Ok(out)
    }
    fn file(&self, path: &str) -> CliResult<PathBuf> {
        if !valid_store_path(path) {
            return Err(CliError::local(format!("not a store path: {path}")));
        }
        Ok(self.root.join(path))
    }
    /// Store verified bytes at their paths, each all or nothing. An immutable path that holds
    /// other bytes is refused, never replaced.
    pub fn store(&self, stores: &[(String, Vec<u8>)]) -> CliResult<()> {
        for (path, bytes) in stores {
            let file = self.file(path)?;
            if let Ok(old) = fs::read(&file) {
                if &old == bytes {
                    continue;
                }
                if !replaceable(path) {
                    return Err(CliError::local(format!(
                        "the replica holds other bytes at the immutable path {path}"
                    )));
                }
            }
            if let Some(parent) = file.parent() {
                private_dir(parent)?;
            }
            write_atomic(&file, bytes, 0o600)?;
        }
        Ok(())
    }
}

fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) -> CliResult<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let kind = entry.file_type()?;
        let path = format!("{prefix}{name}");
        if kind.is_symlink() {
            return Err(CliError::local(format!(
                "a symbolic link in the replica: {path}"
            )));
        }
        if kind.is_dir() {
            walk(&entry.path(), &format!("{path}/"), out)?;
        } else if kind.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

impl colophon_core::v05::engine::RecordSource for Replica {
    fn read(&self, path: &str) -> colophon_core::Result<Vec<u8>> {
        let file = self
            .file(path)
            .map_err(|e| colophon_core::Error(e.to_string()))?;
        let meta = fs::symlink_metadata(&file)
            .map_err(|_| colophon_core::Error(format!("missing {path}")))?;
        if !meta.is_file() {
            return Err(colophon_core::Error(format!("not a file: {path}")));
        }
        if meta.len() > colophon_core::v05::engine::MAX_RECORD as u64 {
            return Err(colophon_core::Error(format!("too large: {path}")));
        }
        fs::read(&file).map_err(|_| colophon_core::Error(format!("unreadable {path}")))
    }
    fn read_blob(&self, path: &str) -> colophon_core::Result<colophon_core::blobs::BlobRead> {
        let Ok(file) = self.file(path) else {
            return Ok(colophon_core::blobs::BlobRead::Missing);
        };
        Ok(match fs::read(file) {
            Ok(b) => colophon_core::blobs::BlobRead::Available(b),
            Err(_) => colophon_core::blobs::BlobRead::Missing,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    pub(crate) fn scratch(name: &str) -> PathBuf {
        let mut n = [0u8; 6];
        crate::host::fill_random(&mut n).unwrap();
        let d = std::env::temp_dir().join(format!("colophon-cli-{name}-{}", hex(&n)));
        fs::create_dir_all(&d).unwrap();
        d
    }

    const ACCT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn names() {
        assert!(valid_name("assistant"));
        assert!(valid_name("a.b_c-1"));
        assert!(!valid_name(""));
        assert!(!valid_name(".hidden"));
        assert!(!valid_name("../up"));
        assert!(!valid_name("a/b"));
        assert!(!valid_name(&"a".repeat(65)));
        assert_eq!(
            name_from_label("Assistant on the home server"),
            "assistant-on-the-home-server"
        );
        assert_eq!(name_from_label("  !!  "), "agent");
        assert!(valid_name(&name_from_label(&"Long label ".repeat(20))));
        assert!(MemberDir::new(Path::new("/r"), "nothex", "a").is_err());
        assert!(MemberDir::new(Path::new("/r"), ACCT, "../x").is_err());
    }

    #[test]
    fn store_paths_stay_inside() {
        assert!(valid_store_path("authority/00000001.json"));
        assert!(valid_store_path("ops/a/b/c.json"));
        assert!(!valid_store_path("/etc/passwd"));
        assert!(!valid_store_path("../x"));
        assert!(!valid_store_path("a/../../x"));
        assert!(!valid_store_path("a/./b"));
        assert!(!valid_store_path("a/.hidden"));
        assert!(!valid_store_path(""));
    }

    #[test]
    fn the_lock_admits_one_process_per_member() {
        let root = scratch("lock");
        let d = MemberDir::new(&root, ACCT, "one").unwrap();
        let held = lock(&d).unwrap();
        let again = lock(&d).unwrap_err();
        assert!(again.detail().contains("in use"), "{again}");
        drop(held);
        lock(&d).unwrap();
        let mode = fs::metadata(&d.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn private_files_are_written_whole_and_checked() {
        let root = scratch("private");
        let f = root.join("key.json");
        write_atomic(&f, b"secret", 0o600).unwrap();
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(read_private(&f).unwrap(), b"secret");
        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private(&f).is_err(), "a readable key file is refused");
        // No temporary file is left behind.
        let left: Vec<_> = fs::read_dir(&root).unwrap().flatten().collect();
        assert_eq!(left.len(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_replica_never_replaces_an_immutable_record() {
        use colophon_core::v05::engine::RecordSource;
        let root = scratch("replica");
        let r = Replica::new(root.join("replica"));
        r.store(&[("authority/00000001.json".into(), b"one".to_vec())])
            .unwrap();
        r.store(&[("authority/00000001.json".into(), b"one".to_vec())])
            .unwrap();
        assert!(r
            .store(&[("authority/00000001.json".into(), b"two".to_vec())])
            .is_err());
        r.store(&[("state/x.json".into(), b"a".to_vec())]).unwrap();
        r.store(&[("state/x.json".into(), b"b".to_vec())]).unwrap();
        assert!(r.store(&[("../escape".into(), b"x".to_vec())]).is_err());
        assert_eq!(
            r.listing().unwrap(),
            vec!["authority/00000001.json".to_string(), "state/x.json".into()]
        );
        assert_eq!(r.read("state/x.json").unwrap(), b"b");
        assert!(r.read("../x").is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn selecting_a_member() {
        let root = scratch("select");
        let none = select_member(&root, None).unwrap_err();
        assert_eq!(none.exit_code(), 3);
        let other = "f".repeat(64);
        for (acct, name) in [(ACCT, "a"), (ACCT, "b"), (other.as_str(), "a")] {
            let d = MemberDir::new(&root, acct, name).unwrap();
            private_dir(&d.path).unwrap();
            fs::write(d.member(), b"{}").unwrap();
        }
        assert_eq!(select_member(&root, Some("b")).unwrap().name, "b");
        assert!(select_member(&root, Some("a")).is_err(), "two accounts");
        assert_eq!(select_member(&root, Some("fff/a")).unwrap().account, other);
        assert!(select_member(&root, None).is_err(), "three members");
        assert_eq!(select_member(&root, Some("c")).unwrap_err().exit_code(), 3);
        assert_eq!(list_members(&root).unwrap().len(), 3);
        fs::remove_dir_all(root).unwrap();
    }
}
