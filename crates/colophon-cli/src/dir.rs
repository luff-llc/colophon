//! The member directory (docs/agent-access.md §4): `<root>/<account>/<member>/`, holding
//!
//! - `key.json` (mode 0600): the 32-byte seed the member's software identity is expanded from
//!   (§7.5) and the key that seals the replica's saved state;
//! - `member.json`: the request this member made and where it stands;
//! - `state.json`: the sealed engine state and the request ledger, written together;
//! - `replica/`: the verified objects and records, at their store paths;
//! - `lock`: held with an exclusive file lock for as long as a process acts as the member.
//!
//! The root is `COLOPHON_HOME`, or `~/.colophon`.
//!
//! **Confinement.** The root is opened once by its path (a symbolic link there is the person's
//! own choice) and must be a directory this user owns that no group or other user can reach.
//! Everything below it is reached from directory descriptors: each directory and file is opened
//! relative to its parent's descriptor with `O_NOFOLLOW`, so a symbolic link anywhere below the
//! root is refused, and every check (type, owner, mode) is made on the descriptor that is then
//! read or written. Directories are created mode 0700 and must stay private to this user; the
//! key file must be mode 0600. Writes go to a fresh sibling (`O_CREAT|O_EXCL`), are synchronised
//! and renamed into place, and the directory is synchronised; the key file is linked into place
//! so an existing key is never replaced.
use crate::error::{CliError, CliResult};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Paths in the replica, each with its bytes.
type Stores = Vec<(String, Vec<u8>)>;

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

/// The folders on this computer that hold the owner key of `account`: the default root, and the
/// per-library folders people keep under `~/.config/colophon/projects/<name>/` (one level down
/// too, for an owner folder such as `<name>/owner-rust`). A folder qualifies when
/// `<folder>/<account>/owner/key.json` exists. Read only; nothing is opened for writing.
pub fn roots_holding(account: &str) -> Vec<PathBuf> {
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty()).map(PathBuf::from);
    roots_holding_in(default_root().ok(), home, account)
}

fn roots_holding_in(default: Option<PathBuf>, home: Option<PathBuf>, account: &str) -> Vec<PathBuf> {
    if !valid_account_dir(account) {
        return Vec::new();
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    candidates.extend(default);
    if let Some(home) = home {
        let projects = home.join(".config/colophon/projects");
        for entry in sorted_dirs(&projects) {
            candidates.push(entry.clone());
            candidates.extend(sorted_dirs(&entry));
        }
    }
    let mut found: Vec<PathBuf> = Vec::new();
    for root in candidates {
        let key = root.join(account).join("owner").join("key.json");
        if std::fs::symlink_metadata(&key).is_ok_and(|m| m.is_file()) && !found.contains(&root) {
            found.push(root);
        }
    }
    found
}

fn valid_account_dir(account: &str) -> bool {
    !account.is_empty()
        && account.len() <= 128
        && account
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn sorted_dirs(path: &Path) -> Vec<PathBuf> {
    let Ok(read) = std::fs::read_dir(path) else { return Vec::new() };
    let mut dirs: Vec<PathBuf> = read
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect();
    dirs.sort();
    dirs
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

/// Lower-case hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn os_error(what: &str, e: Errno) -> CliError {
    if e == Errno::LOOP || e == Errno::NOTDIR {
        CliError::local(format!(
            "{what} is a symbolic link or not a directory: refused"
        ))
    } else {
        CliError::local(format!("{what}: {e}"))
    }
}

/// An opened directory that is this user's and private to them.
#[derive(Debug)]
pub struct Dir {
    fd: OwnedFd,
    what: String,
}

const PRIVATE_DIR: u32 = 0o700;
const PRIVATE_FILE: u32 = 0o600;

/// The descriptor's type, owner and mode bits, checked: a directory or a regular file as
/// `dir` asks, owned by this user, and reachable by nobody else.
pub(crate) fn check_private(fd: impl AsFd, dir: bool, what: &str) -> CliResult<u64> {
    let st = rustix::fs::fstat(fd).map_err(|e| os_error(what, e))?;
    let kind = FileType::from_raw_mode(st.st_mode as _);
    let want = if dir {
        FileType::Directory
    } else {
        FileType::RegularFile
    };
    if kind != want {
        return Err(CliError::local(format!(
            "{what} is not a {}",
            if dir { "directory" } else { "file" }
        )));
    }
    if st.st_uid != rustix::process::getuid().as_raw() {
        return Err(CliError::local(format!(
            "{what} belongs to another user: refused"
        )));
    }
    if (st.st_mode as u32) & 0o077 != 0 {
        return Err(CliError::local(format!(
            "{what} can be reached by other users; it must be mode {:o}",
            if dir { PRIVATE_DIR } else { PRIVATE_FILE }
        )));
    }
    Ok(st.st_size as u64)
}

/// One path component: not empty, `.` or `..`, and with no `/` or NUL.
fn component(name: &str) -> CliResult<&str> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Err(CliError::local(format!("not a file name: {name}")));
    }
    Ok(name)
}

impl Dir {
    /// The root, by its path: created mode 0700 if it does not exist, and refused unless it is
    /// a directory this user owns that no one else can reach.
    pub fn root(path: &Path) -> CliResult<Self> {
        let what = path.display().to_string();
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let fd = match rustix::fs::open(path, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => {
                use std::os::unix::fs::DirBuilderExt;
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(PRIVATE_DIR)
                    .create(path)
                    .map_err(|e| CliError::local(format!("cannot create {what}: {e}")))?;
                if let Some(parent) = path.parent() {
                    if let Ok(p) = File::open(parent) {
                        p.sync_all()
                            .map_err(|e| CliError::local(format!("cannot sync {what}: {e}")))?;
                    }
                }
                rustix::fs::open(path, flags, Mode::empty()).map_err(|e| os_error(&what, e))?
            }
            Err(e) => return Err(os_error(&what, e)),
        };
        check_private(&fd, true, &what)?;
        Ok(Self { fd, what })
    }

    /// A subdirectory, never through a symbolic link; created mode 0700 (and the creation
    /// synchronised) when `create` and it does not exist.
    pub fn sub(&self, name: &str, create: bool) -> CliResult<Self> {
        let name = component(name)?;
        let what = format!("{}/{name}", self.what);
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match rustix::fs::openat(&self.fd, name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if create => {
                match rustix::fs::mkdirat(&self.fd, name, Mode::from_raw_mode(PRIVATE_DIR as _)) {
                    Ok(()) | Err(Errno::EXIST) => {}
                    Err(e) => return Err(os_error(&what, e)),
                }
                self.sync()?;
                rustix::fs::openat(&self.fd, name, flags, Mode::empty())
                    .map_err(|e| os_error(&what, e))?
            }
            Err(e) => return Err(os_error(&what, e)),
        };
        check_private(&fd, true, &what)?;
        Ok(Self { fd, what })
    }

    /// Whether `name` names an entry here (not following a symbolic link).
    pub fn has(&self, name: &str) -> bool {
        rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW).is_ok()
    }

    /// The bytes of the regular file `name`, or none when there is none; at most `max` bytes.
    /// The file is opened without following a symbolic link, and checked and read through the
    /// same descriptor.
    pub fn read(&self, name: &str, max: u64) -> CliResult<Option<Vec<u8>>> {
        let name = component(name)?;
        let what = format!("{}/{name}", self.what);
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match rustix::fs::openat(&self.fd, name, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(os_error(&what, e)),
        };
        let size = check_private(&fd, false, &what)?;
        if size > max {
            return Err(CliError::local(format!("{what} is too large")));
        }
        let mut bytes = Vec::with_capacity(size as usize);
        File::from(fd)
            .take(max + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| CliError::local(format!("cannot read {what}: {e}")))?;
        if bytes.len() as u64 > max {
            return Err(CliError::local(format!("{what} is too large")));
        }
        Ok(Some(bytes))
    }

    /// Synchronise this directory; a failure is an error.
    fn sync(&self) -> CliResult<()> {
        rustix::fs::fsync(&self.fd).map_err(|e| os_error(&format!("syncing {}", self.what), e))
    }

    /// A fresh sibling holding `bytes`, synchronised: its name.
    fn stage(&self, name: &str, bytes: &[u8]) -> CliResult<String> {
        let mut nonce = [0u8; 8];
        crate::host::fill_random(&mut nonce)?;
        let tmp = format!(".{name}.{}.tmp", hex(&nonce));
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::openat(
            &self.fd,
            tmp.as_str(),
            flags,
            Mode::from_raw_mode(PRIVATE_FILE as _),
        )
        .map_err(|e| os_error(&format!("{}/{tmp}", self.what), e))?;
        let mut f = File::from(fd);
        let written = f.write_all(bytes).and_then(|()| f.sync_all());
        if let Err(e) = written {
            let left = self.unstage(&tmp);
            return Err(CliError::local(format!(
                "cannot write {}/{name}: {e}{left}",
                self.what
            )));
        }
        Ok(tmp)
    }

    /// Remove a staged file: nothing on success, else words saying it was left behind.
    fn unstage(&self, tmp: &str) -> String {
        match rustix::fs::unlinkat(&self.fd, tmp, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => String::new(),
            Err(e) => format!(
                "; the staged file {}/{tmp} could not be removed: {e}",
                self.what
            ),
        }
    }

    /// Remove staged files a crashed process left here (they may hold a copy of a secret).
    /// Called with the member's lock held, so no other writer is staging.
    fn sweep_staged(&self) -> CliResult<()> {
        let mut d = rustix::fs::Dir::new(self.reopen()?).map_err(|e| os_error(&self.what, e))?;
        let mut stale = Vec::new();
        while let Some(entry) = d.read() {
            let entry = entry.map_err(|e| os_error(&self.what, e))?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') && name.ends_with(".tmp") {
                stale.push(name);
            }
        }
        for tmp in stale {
            let left = self.unstage(&tmp);
            if !left.is_empty() {
                return Err(CliError::local(left.trim_start_matches("; ").to_string()));
            }
        }
        Ok(())
    }

    /// Replace `name` with `bytes`, all or nothing.
    pub fn write_atomic(&self, name: &str, bytes: &[u8]) -> CliResult<()> {
        let name = component(name)?;
        let tmp = self.stage(name, bytes)?;
        if let Err(e) = rustix::fs::renameat(&self.fd, tmp.as_str(), &self.fd, name) {
            let left = self.unstage(&tmp);
            let e = os_error(&format!("{}/{name}", self.what), e);
            return Err(CliError::local(format!("{}{left}", e.detail())));
        }
        self.sync()
    }

    /// Create `name` holding `bytes`, all or nothing, and never over an existing entry.
    pub fn create_new(&self, name: &str, bytes: &[u8]) -> CliResult<()> {
        let name = component(name)?;
        let tmp = self.stage(name, bytes)?;
        let linked = rustix::fs::linkat(&self.fd, tmp.as_str(), &self.fd, name, AtFlags::empty());
        let left = self.unstage(&tmp);
        if !left.is_empty() {
            return Err(CliError::local(left.trim_start_matches("; ").to_string()));
        }
        match linked {
            Ok(()) => self.sync(),
            Err(Errno::EXIST) => Err(CliError::local(format!(
                "{}/{name} already exists",
                self.what
            ))),
            Err(e) => Err(os_error(&format!("{}/{name}", self.what), e)),
        }
    }

    /// Overwrite the regular file `name` with zeros, then remove it.
    pub fn shred(&self, name: &str) -> CliResult<()> {
        let name = component(name)?;
        let flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        if let Ok(fd) = rustix::fs::openat(&self.fd, name, flags, Mode::empty()) {
            let size = check_private(&fd, false, name).unwrap_or(0);
            let mut f = File::from(fd);
            let _ = f
                .write_all(&vec![0u8; size as usize])
                .and_then(|()| f.sync_all());
        }
        match rustix::fs::unlinkat(&self.fd, name, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(e) => Err(os_error(name, e)),
        }
    }

    /// The entries here with their types (not following symbolic links); hidden entries are
    /// left out.
    fn entries(&self) -> CliResult<Vec<(String, FileType)>> {
        // A new open of this directory, not a duplicate: a duplicate shares the read position,
        // and a second listing would start at the end.
        let mut d = rustix::fs::Dir::new(self.reopen()?).map_err(|e| os_error(&self.what, e))?;
        let mut out = Vec::new();
        while let Some(entry) = d.read() {
            let entry = entry.map_err(|e| os_error(&self.what, e))?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let kind = match entry.file_type() {
                FileType::Unknown => {
                    rustix::fs::statat(&self.fd, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
                        .map(|st| FileType::from_raw_mode(st.st_mode as _))
                        .unwrap_or(FileType::Unknown)
                }
                k => k,
            };
            out.push((name, kind));
        }
        Ok(out)
    }

    /// Take the exclusive lock file `name`, without waiting.
    pub(crate) fn lock(&self, name: &str) -> CliResult<File> {
        let what = format!("{}/{name}", self.what);
        let flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::openat(
            &self.fd,
            name,
            flags,
            Mode::from_raw_mode(PRIVATE_FILE as _),
        )
        .map_err(|e| os_error(&what, e))?;
        check_private(&fd, false, &what)?;
        Ok(File::from(fd))
    }
}

/// One member's directory.
#[derive(Debug, Clone)]
pub struct MemberDir {
    /// `<root>/<account>/<name>`.
    pub path: PathBuf,
    /// The root.
    pub root: PathBuf,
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
            root: root.to_path_buf(),
            account: account.into(),
            name: name.into(),
        })
    }
    /// Open the member's directory through the root, refusing symbolic links and directories
    /// another user can reach; created when `create`.
    pub fn open(&self, create: bool) -> CliResult<Dir> {
        Dir::root(&self.root)?
            .sub(&self.account, create)?
            .sub(&self.name, create)
    }
    /// Whether a member is kept here.
    pub fn exists(&self) -> bool {
        self.open(false).is_ok_and(|d| d.has(MEMBER_FILE))
    }
}

/// The member file's name.
pub const MEMBER_FILE: &str = "member.json";
/// The key file's name.
pub const KEY_FILE: &str = "key.json";
/// The state file's name.
pub const STATE_FILE: &str = "state.json";
/// Changes of the library that a home refused.
pub const REFUSED_FILE: &str = "refused.json";
/// What this key makes by itself and a home refused.
pub const HELD_OFF_FILE: &str = "held-off.json";

/// Every member under `root`, as `(account, name)`, sorted. A member directory that is a
/// symbolic link is listed, so that opening it is refused with a reason rather than ignored.
pub fn list_members(root: &Path) -> CliResult<Vec<MemberDir>> {
    let mut out = Vec::new();
    if !root.exists() {
        return Ok(out);
    }
    let r = Dir::root(root)?;
    for (account, kind) in r.entries()? {
        if !colophon_core::v05::encoding::is_lower_hex(&account, 64) || kind != FileType::Directory
        {
            continue;
        }
        let Ok(a) = r.sub(&account, false) else {
            continue;
        };
        for (name, kind) in a.entries()? {
            let Ok(d) = MemberDir::new(root, &account, &name) else {
                continue;
            };
            let listed = match kind {
                FileType::Symlink => true,
                FileType::Directory => a.sub(&name, false).is_ok_and(|m| m.has(MEMBER_FILE)),
                _ => false,
            };
            if listed {
                out.push(d);
            }
        }
    }
    out.sort_by(|a, b| (&a.account, &a.name).cmp(&(&b.account, &b.name)));
    Ok(out)
}

/// The keys kept for `account` under `root` that [`list_members`] passes over, by name: folders that
/// hold a key and cannot be used as one. A command that must see every key names them.
pub fn unusable_members(root: &Path, account: &str) -> CliResult<Vec<String>> {
    if !root.join(account).exists() {
        return Ok(Vec::new());
    }
    let Ok(folder) = Dir::root(root)?.sub(account, false) else {
        return Ok(vec!["all of them".into()]);
    };
    let listed = list_members(root)?;
    Ok(folder.entries()?.into_iter()
        .filter(|(name, kind)| *kind == FileType::Directory
            && !listed.iter().any(|m| m.account == account && m.name == *name)
            // What cannot be looked into may hold one too.
            && folder.sub(name, false).map_or(true, |dir| dir.has(KEY_FILE)))
        .map(|(name, _)| name)
        .collect())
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
    // A library's own key (`owner`) makes no tool calls: beside its device, the device acts.
    let found: Vec<&MemberDir> = if wanted.is_none() && found.len() > 1 {
        let acting: Vec<&MemberDir> = found
            .iter()
            .copied()
            .filter(|m| m.name != "owner")
            .collect();
        if acting.len() == 1 {
            acting
        } else {
            found
        }
    } else {
        found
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

/// Hold an existing member still while reading, without creating or sweeping any files.
pub(crate) fn snapshot_lock(dir: &MemberDir) -> CliResult<MemberLock> {
    let d = dir.open(false)?;
    let fd = rustix::fs::openat(
        &d.fd,
        "lock",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| os_error("source member lock", e))?;
    check_private(&fd, false, "source member lock")?;
    let file = File::from(fd);
    file.try_lock_shared()
        .map_err(|_| CliError::local("the source member is in use"))?;
    Ok(MemberLock { file })
}

/// The exclusive lock a process holds while it acts as a member. Dropped, it is released.
#[derive(Debug)]
pub struct MemberLock {
    file: File,
}

impl Drop for MemberLock {
    /// Said outright, because closing the file is not enough: a program started meanwhile by
    /// another thread has a copy of it until it runs, and the copy would keep the lock.
    fn drop(&mut self) {
        // The next to take it is not to be mistaken for this one.
        let _ = self.file.set_len(0);
        let _ = self.file.unlock();
    }
}

/// How long a command waits for a `colophon sync` beside it.
const SYNC_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
/// How long for whoever took the lock just now to say who it is.
const NAME_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// Take the member's lock. A second process acting as the same member is refused rather than queued behind the first,
/// but waits a moment for a `sync`: one that watches takes the lock whenever something changed.
pub fn lock(dir: &MemberDir) -> CliResult<MemberLock> {
    lock_within(dir, SYNC_WAIT)
}

fn lock_within(dir: &MemberDir, wait: std::time::Duration) -> CliResult<MemberLock> {
    let began = std::time::Instant::now();
    loop {
        let held = match take_lock(dir)? {
            Ok(held) => return Ok(held),
            Err(held) => held,
        };
        let patience = match held.split_whitespace().nth(2) {
            Some("sync") => wait,
            _ if held.is_empty() => wait.min(NAME_WAIT),
            _ => std::time::Duration::ZERO,
        };
        if began.elapsed() >= patience {
            return Err(CliError::local(in_use(&dir.name, &held)));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// The lock, or the note of who holds it: empty when they have not said yet.
fn take_lock(dir: &MemberDir) -> CliResult<Result<MemberLock, String>> {
    use std::io::{Read, Seek, Write};
    let d = dir.open(true)?;
    let file = d.lock("lock")?;
    match file.try_lock() {
        Ok(()) => {
            // Held as a lock from here, so that it is let go of outright if what follows fails.
            let mut held = MemberLock { file };
            // Who holds it, for the next process to name: pid, since when (ms), the command. In one write, over the
            // note of whoever was stopped before it could take its own away, so that nobody reads half of it.
            let since = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as i64);
            let note = format!("{} {since} {}\n", std::process::id(), running_command());
            let file = &mut held.file;
            let _ = file.rewind().and_then(|()| file.write_all(note.as_bytes())).and_then(|()| file.set_len(note.len() as u64));
            d.sweep_staged()?;
            Ok(Ok(held))
        }
        Err(std::fs::TryLockError::WouldBlock) => {
            let mut held = String::new();
            let _ = (&file).take(256).read_to_string(&mut held);
            Ok(Err(held.lines().next().unwrap_or_default().to_string()))
        }
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// The command this process runs (`mcp`, `sync` …), for a lock's holder note.
fn running_command() -> String {
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--as" | "--dir" => {
                args.next();
            }
            s if s.starts_with('-') => {}
            s => return s.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').take(32).collect(),
        }
    }
    String::new()
}

const ONE_AT_A_TIME: &str = "right now, and only one command at a time can.";

/// Whether a member could not be opened because another process holds it.
pub(crate) fn is_in_use(e: &CliError) -> bool {
    matches!(e, CliError::Local(text) if text.contains(ONE_AT_A_TIME))
}

/// Why a member can't be opened while another process holds it, with what to do.
fn in_use(name: &str, held: &str) -> String {
    let mut parts = held.split_whitespace();
    let pid = parts.next();
    let since = parts.next().and_then(|s| s.parse::<i64>().ok());
    let command = parts.next();
    let mut who = match command {
        Some(c) => format!("`colophon {c}`"),
        None => "Another colophon command".to_string(),
    };
    let mut about = Vec::new();
    if let Some(p) = pid {
        about.push(format!("process {p}"));
    }
    if let Some(t) = since {
        about.push(format!("since {}", crate::words::when(t)));
    }
    if !about.is_empty() {
        who.push_str(&format!(" ({})", about.join(", ")));
    }
    let mut text = format!("{who} is using `{name}` {ONE_AT_A_TIME}");
    if command == Some("mcp") {
        text.push_str(
            " Use the tools it serves, or stop it and run this again (when it runs as a \
             background service: `launchctl bootout` it on a Mac, `systemctl --user stop` it on Linux).",
        );
    } else {
        text.push_str(" Wait for it to finish, then run this again.");
    }
    text
}

/// The library's owner-command lock (`run-lock` in the owner's directory), held for a whole owner
/// command that changes the library: such a command acts as the owner and then the device, one
/// after the other, and a second owner command must not run between those steps. It is separate
/// from each member's own `lock`, which the command still takes as it opens each member.
pub fn owner_run_lock(owner: &MemberDir) -> CliResult<MemberLock> {
    let d = owner.open(true)?;
    let file = d.lock("run-lock")?;
    match file.try_lock() {
        Ok(()) => Ok(MemberLock { file }),
        Err(std::fs::TryLockError::WouldBlock) => Err(CliError::local(
            "another owner command is changing this library: run this one when it has finished",
        )),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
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

/// The stores of one decision while they are being written, in the replica's own directory.
/// Hidden, so never a store path.
const TOGETHER: &str = ".together";
const MAX_TOGETHER: u64 = 1 << 30;

/// Files in memory, by store path.
type Files = BTreeMap<String, Vec<u8>>;

/// The replica: the record store the engine reads, as files at their store paths, reached only
/// through the member directory's descriptor.
#[derive(Debug, Clone)]
pub struct Replica {
    dir: Arc<Dir>,
    /// What an unfinished save still has to write, for a reader that may not write.
    unfinished: Arc<BTreeMap<String, Vec<u8>>>,
    /// What a trial wrote: kept in memory over the files, and gone with it.
    trial: Option<Arc<Mutex<Files>>>,
}

impl Replica {
    /// The replica of `member`, created if absent.
    pub fn open(member: &MemberDir) -> CliResult<Self> {
        let replica = Self {
            dir: Arc::new(member.open(true)?.sub("replica", true)?),
            unfinished: Arc::default(),
            trial: None,
        };
        replica.finish_together()?;
        Ok(replica)
    }
    pub(crate) fn snapshot(member: &MemberDir) -> CliResult<Self> {
        let mut replica = Self {
            dir: Arc::new(member.open(false)?.sub("replica", false)?),
            unfinished: Arc::default(),
            trial: None,
        };
        if let Some(stores) = replica.unfinished_save()? {
            replica.unfinished = Arc::new(stores.into_iter().collect());
        }
        Ok(replica)
    }

    /// The same files, where nothing that is stored from now on reaches the disk.
    pub(crate) fn trial(&self) -> Self {
        Self { trial: Some(Arc::default()), ..self.clone() }
    }

    fn trial_files(&self) -> Option<std::sync::MutexGuard<'_, Files>> {
        self.trial.as_ref().map(|files| files.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// Every stored path, sorted; hidden and temporary files are not listed.
    pub fn listing(&self) -> CliResult<Vec<String>> {
        let mut out = Vec::new();
        walk(&self.dir, "", &mut out)?;
        out.extend(self.unfinished.keys().cloned());
        if let Some(files) = self.trial_files() {
            out.extend(files.keys().cloned());
        }
        out.sort();
        out.dedup();
        Ok(out)
    }
    /// The directory holding `path`'s file, and the file's name.
    fn parent_of(&self, path: &str, create: bool) -> CliResult<(Dir, String)> {
        if !valid_store_path(path) {
            return Err(CliError::local(format!("not a store path: {path}")));
        }
        let mut parts: Vec<&str> = path.split('/').collect();
        let file = parts.pop().unwrap_or_default().to_string();
        let mut d = self.dir.sub_self()?;
        for p in parts {
            d = d.sub(p, create)?;
        }
        Ok((d, file))
    }
    fn read_path(&self, path: &str) -> CliResult<Option<Vec<u8>>> {
        if let Some(bytes) = self.trial_files().and_then(|files| files.get(path).cloned()) {
            return Ok(Some(bytes));
        }
        if let Some(bytes) = self.unfinished.get(path) {
            return Ok(Some(bytes.clone()));
        }
        let (d, file) = match self.parent_of(path, false) {
            Ok(x) => x,
            Err(_) if !valid_store_path(path) => {
                return Err(CliError::local(format!("not a store path: {path}")))
            }
            Err(_) => return Ok(None),
        };
        d.read(&file, colophon_core::v05::engine::MAX_RECORD as u64)
    }
    /// Store what one decision wrote, all or nothing: what a stopped process or a full disk
    /// leaves out is written when the replica is next opened.
    pub fn store_together(&self, stores: &[(String, Vec<u8>)]) -> CliResult<()> {
        if stores.len() < 2 || self.trial.is_some() {
            return self.store(stores);
        }
        let mut batch: BTreeMap<&str, &[u8]> = BTreeMap::new();
        for (path, bytes) in stores {
            self.missing_at(path, bytes)?;
            if batch.insert(path, bytes).is_some_and(|old| old != bytes && !replaceable(path)) {
                return Err(CliError::local(format!("two different records for the immutable path {path}")));
            }
        }
        let list: Vec<_> = stores.iter().map(|(p, b)| (p, STANDARD.encode(b))).collect();
        let list = serde_json::to_vec(&list).map_err(|e| CliError::local(e.to_string()))?;
        self.dir.write_atomic(TOGETHER, &list)?;
        self.finish_together()
    }
    fn unfinished_save(&self) -> CliResult<Option<Stores>> {
        let Some(list) = self.dir.read(TOGETHER, MAX_TOGETHER)? else {
            return Ok(None);
        };
        let bad = || CliError::local("the replica's unfinished save can't be read");
        let list: Vec<(String, String)> = serde_json::from_slice(&list).map_err(|_| bad())?;
        list.into_iter()
            .map(|(path, bytes)| Ok((path, STANDARD.decode(bytes).map_err(|_| bad())?)))
            .collect::<CliResult<Vec<_>>>()
            .map(Some)
    }
    fn finish_together(&self) -> CliResult<()> {
        let Some(stores) = self.unfinished_save()? else {
            return Ok(());
        };
        self.store(&stores)?;
        let left = self.dir.unstage(TOGETHER);
        if left.is_empty() {
            self.dir.sync()
        } else {
            Err(CliError::local(left.trim_start_matches("; ").to_string()))
        }
    }
    /// Whether `path` still has to be written; other bytes at an immutable path are refused.
    fn missing_at(&self, path: &str, bytes: &[u8]) -> CliResult<bool> {
        let old = self.read_path(path)?;
        if old.is_some() && old.as_deref() != Some(bytes) && !replaceable(path) {
            return Err(CliError::local(format!(
                "the replica holds other bytes at the immutable path {path}"
            )));
        }
        Ok(old.as_deref() != Some(bytes))
    }
    /// Store verified bytes at their paths, each all or nothing. An immutable path that holds
    /// other bytes is refused, never replaced.
    pub fn store(&self, stores: &[(String, Vec<u8>)]) -> CliResult<()> {
        for (path, bytes) in stores {
            if !self.missing_at(path, bytes)? {
                continue;
            }
            if let Some(mut files) = self.trial_files() {
                files.insert(path.clone(), bytes.clone());
                continue;
            }
            let (d, file) = self.parent_of(path, true)?;
            d.write_atomic(&file, bytes)?;
        }
        Ok(())
    }
}

impl Dir {
    /// Another descriptor for this directory.
    fn sub_self(&self) -> CliResult<Self> {
        Ok(Self {
            fd: self.reopen()?,
            what: self.what.clone(),
        })
    }

    /// This directory opened again through its own descriptor.
    fn reopen(&self) -> CliResult<OwnedFd> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        rustix::fs::openat(&self.fd, ".", flags, Mode::empty()).map_err(|e| os_error(&self.what, e))
    }
}

fn walk(dir: &Dir, prefix: &str, out: &mut Vec<String>) -> CliResult<()> {
    for (name, kind) in dir.entries()? {
        let path = format!("{prefix}{name}");
        match kind {
            FileType::Directory => walk(&dir.sub(&name, false)?, &format!("{path}/"), out)?,
            FileType::RegularFile => out.push(path),
            FileType::Symlink => {
                return Err(CliError::local(format!(
                    "a symbolic link in the replica: {path}"
                )))
            }
            _ => {}
        }
    }
    Ok(())
}

impl colophon_core::v05::engine::RecordSource for Replica {
    fn read_unlisted(&self, path: &str) -> colophon_core::Result<Option<Vec<u8>>> {
        self.read_path(path).map_err(|e| colophon_core::Error(e.to_string()))
    }
    fn read(&self, path: &str) -> colophon_core::Result<Vec<u8>> {
        match self.read_path(path) {
            Ok(Some(b)) => Ok(b),
            Ok(None) => Err(colophon_core::Error(format!("missing {path}"))),
            Err(e) => Err(colophon_core::Error(e.to_string())),
        }
    }
    fn read_blob(&self, path: &str) -> colophon_core::Result<colophon_core::blobs::BlobRead> {
        Ok(match self.read_path(path) {
            Ok(Some(b)) => colophon_core::blobs::BlobRead::Available(b),
            _ => colophon_core::blobs::BlobRead::Missing,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    pub(crate) fn scratch(name: &str) -> PathBuf {
        let mut n = [0u8; 6];
        crate::host::fill_random(&mut n).unwrap();
        let d = std::env::temp_dir().join(format!("colophon-cli-{name}-{}", hex(&n)));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    }

    const ACCT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn a_command_waits_for_a_sync_and_for_nothing_else() {
        use std::time::{Duration, Instant};
        let dir = MemberDir::new(&scratch("lock"), ACCT, "helper").unwrap();
        let hold = |note: &str| {
            let file = dir.open(true).unwrap().lock("lock").unwrap();
            file.try_lock().unwrap();
            file.set_len(0).unwrap();
            std::io::Write::write_all(&mut &file, note.as_bytes()).unwrap();
            file
        };
        let short = Duration::from_millis(300);
        let tries = |wait| {
            let began = Instant::now();
            let got = lock_within(&dir, wait);
            (got.map(drop), began.elapsed())
        };
        let held = hold("7 1766700000000 mcp\n");
        let (got, took) = tries(Duration::from_secs(10));
        assert!(is_in_use(&got.unwrap_err()) && took < short, "an mcp server is not waited for: {took:?}");
        drop(held);
        for note in ["7 1766700000000 sync\n", ""] {
            let held = hold(note);
            let (got, took) = tries(short);
            assert!(is_in_use(&got.unwrap_err()) && took >= short, "{note:?}: waited for, but not for ever: {took:?}");
            let soon = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                drop(held);
            });
            assert_eq!(tries(Duration::from_secs(10)).0, Ok(()));
            soon.join().unwrap();
        }
        // A lock says who has it for as long as they have it.
        let note = || std::fs::read_to_string(dir.path.join("lock")).unwrap();
        let mine = lock(&dir).unwrap();
        assert!(note().starts_with(&format!("{} ", std::process::id())));
        drop(mine);
        assert_eq!(note(), "");
        let _ = std::fs::remove_dir_all(&dir.root);
    }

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
    fn a_dropped_lock_is_free_while_a_program_being_started_still_has_a_copy_of_it() {
        let d = MemberDir::new(&scratch("lock-copy"), ACCT, "agent").unwrap();
        for take in [lock, owner_run_lock] {
            let held = take(&d).unwrap();
            let copy = held.file.try_clone().unwrap();
            assert!(take(&d).is_err());
            drop(held);
            drop(take(&d).unwrap());
            drop(copy);
        }
    }

    #[test]
    fn the_owner_run_lock_admits_one_owner_command_and_leaves_the_member_lock_free() {
        let root = scratch("run-lock");
        let d = MemberDir::new(&root, ACCT, "owner").unwrap();
        let run = owner_run_lock(&d).unwrap();
        let again = owner_run_lock(&d).unwrap_err();
        assert!(again.detail().contains("another owner command"), "{again}");
        // The command still opens the owner as a member while it holds the run lock.
        drop(lock(&d).unwrap());
        drop(run);
        owner_run_lock(&d).unwrap();
    }

    #[test]
    fn the_lock_admits_one_process_per_member() {
        let root = scratch("lock");
        let d = MemberDir::new(&root, ACCT, "one").unwrap();
        let held = lock(&d).unwrap();
        let again = lock(&d).unwrap_err();
        assert!(again.detail().contains("is using `one` right now"), "{again}");
        drop(held);
        lock(&d).unwrap();
        let mode = std::fs::metadata(&d.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn private_files_are_written_whole_and_checked() {
        let root = scratch("private");
        let d = Dir::root(&root).unwrap();
        d.create_new("key.json", b"secret").unwrap();
        assert!(
            d.create_new("key.json", b"other").is_err(),
            "never replaced"
        );
        let f = root.join("key.json");
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(d.read("key.json", 64).unwrap().unwrap(), b"secret");
        assert!(d.read("key.json", 3).is_err(), "bounded");
        d.write_atomic("state.json", b"one").unwrap();
        d.write_atomic("state.json", b"two").unwrap();
        assert_eq!(d.read("state.json", 64).unwrap().unwrap(), b"two");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            d.read("key.json", 64).is_err(),
            "a readable key file is refused"
        );
        // No temporary file is left behind.
        let left: Vec<_> = std::fs::read_dir(&root).unwrap().flatten().collect();
        assert_eq!(left.len(), 2);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn staged_files_a_crash_left_are_removed_when_the_member_is_next_locked() {
        let root = scratch("stale");
        let d = MemberDir::new(&root, ACCT, "s").unwrap();
        let m = d.open(true).unwrap();
        m.create_new("key.json", b"secret").unwrap();
        // A crash between staging and linking leaves the secret in a hidden sibling.
        std::fs::write(d.path.join(".key.json.0011223344556677.tmp"), b"secret").unwrap();
        std::fs::set_permissions(
            d.path.join(".key.json.0011223344556677.tmp"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        drop(lock(&d).unwrap());
        let left: Vec<String> = std::fs::read_dir(&d.path)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(left.is_empty(), "{left:?}");
        assert!(d.path.join("key.json").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_save_that_stopped_halfway_is_finished_when_the_replica_opens() {
        let root = scratch("together");
        let m = MemberDir::new(&root, ACCT, "m").unwrap();
        let entry = |n: u8| (format!("authority/0000000{n}.json"), vec![n]);
        let r = Replica::open(&m).unwrap();
        // The second write meets a full disk, or the process ends before it.
        r.store(&[entry(1)]).unwrap();
        let list = [1, 2].map(|n| (entry(n).0, STANDARD.encode(entry(n).1)));
        r.dir.write_atomic(TOGETHER, &serde_json::to_vec(&list).unwrap()).unwrap();
        assert_eq!(r.listing().unwrap(), [entry(1).0]);
        // One that only reads sees the save whole and leaves it to be finished.
        let read = Replica::snapshot(&m).unwrap();
        assert_eq!(read.listing().unwrap(), [entry(1).0, entry(2).0]);
        assert_eq!(read.read_path(&entry(2).0).unwrap(), Some(entry(2).1));
        assert_eq!(r.listing().unwrap(), [entry(1).0]);
        let r = Replica::open(&m).unwrap();
        assert_eq!(r.listing().unwrap(), [entry(1).0, entry(2).0]);
        assert_eq!(r.dir.read(TOGETHER, 64).unwrap(), None);
        // A decision that can't be stored whole leaves nothing.
        let other = (entry(2).0, b"other".to_vec());
        assert!(r.store_together(&[entry(3), other]).is_err());
        assert!(r.store_together(&[entry(3), (entry(3).0, b"other".to_vec())]).is_err());
        assert_eq!(r.listing().unwrap(), [entry(1).0, entry(2).0]);
        r.store_together(&[entry(2), entry(3)]).unwrap();
        assert_eq!(r.listing().unwrap().len(), 3);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn symbolic_links_and_shared_directories_are_refused() {
        let root = scratch("links");
        let d = MemberDir::new(&root, ACCT, "m").unwrap();
        let m = d.open(true).unwrap();
        // A key file that is a link to a file elsewhere.
        let elsewhere = scratch("elsewhere");
        std::fs::write(elsewhere.join("key.json"), b"{}").unwrap();
        std::os::unix::fs::symlink(elsewhere.join("key.json"), d.path.join("key.json")).unwrap();
        let e = m.read("key.json", 64).unwrap_err();
        assert!(e.detail().contains("symbolic link"), "{e}");
        // A member directory that is a link to another directory.
        let other = MemberDir::new(&root, ACCT, "linked").unwrap();
        std::os::unix::fs::symlink(&elsewhere, &other.path).unwrap();
        let e = other.open(false).unwrap_err();
        assert!(e.detail().contains("symbolic link"), "{e}");
        assert!(lock(&other).is_err());
        assert!(list_members(&root).unwrap().iter().all(|x| x.name != "m"));
        // An account directory, then the root, that others can reach.
        std::fs::set_permissions(root.join(ACCT), std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = d.open(false).unwrap_err();
        assert!(e.detail().contains("other users"), "{e}");
        std::fs::set_permissions(root.join(ACCT), std::fs::Permissions::from_mode(0o700)).unwrap();
        d.open(false).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(d.open(false).is_err(), "a group-reachable root");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(elsewhere).unwrap();
    }

    #[test]
    fn the_replica_never_replaces_an_immutable_record() {
        use colophon_core::v05::engine::RecordSource;
        let root = scratch("replica");
        let m = MemberDir::new(&root, ACCT, "r").unwrap();
        let r = Replica::open(&m).unwrap();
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
        assert!(r.read("ops/missing.json").is_err());
        // A link placed inside the replica is refused, not followed.
        std::os::unix::fs::symlink("/etc", m.path.join("replica/ops")).unwrap();
        assert!(r.listing().is_err());
        assert!(r.read("ops/passwd").is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn selecting_a_member() {
        let root = scratch("select");
        let none = select_member(&root, None).unwrap_err();
        assert_eq!(none.exit_code(), 3);
        let other = "f".repeat(64);
        for (acct, name) in [(ACCT, "a"), (ACCT, "b"), (other.as_str(), "a")] {
            let d = MemberDir::new(&root, acct, name).unwrap();
            d.open(true)
                .unwrap()
                .write_atomic(MEMBER_FILE, b"{}")
                .unwrap();
        }
        assert_eq!(select_member(&root, Some("b")).unwrap().name, "b");
        assert!(select_member(&root, Some("a")).is_err(), "two accounts");
        assert_eq!(select_member(&root, Some("fff/a")).unwrap().account, other);
        assert!(select_member(&root, None).is_err(), "three members");
        assert_eq!(select_member(&root, Some("c")).unwrap_err().exit_code(), 3);
        assert_eq!(list_members(&root).unwrap().len(), 3);
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod roots_tests {
    use super::*;

    fn key(at: &Path) {
        std::fs::create_dir_all(at).expect("create fixture key directory");
        std::fs::write(at.join("key.json"), b"{}").expect("write fixture key");
    }

    #[test]
    fn finds_the_project_folder_that_holds_the_librarys_owner_key() {
        let home = std::env::temp_dir().join(format!("colophon-roots-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let default = home.join(".colophon");
        key(&default.join("other").join("owner"));
        let owner = home.join(".config/colophon/projects/mine/owner-rust");
        key(&owner.join("lib1").join("owner"));
        let found = roots_holding_in(Some(default.clone()), Some(home.clone()), "lib1");
        assert_eq!(found, vec![owner.clone()]);
        assert!(roots_holding_in(Some(default.clone()), Some(home.clone()), "nothing").is_empty());
        // A second folder with the same library's key: both listed, nobody guesses.
        key(&default.join("lib1").join("owner"));
        let both = roots_holding_in(Some(default.clone()), Some(home.clone()), "lib1");
        assert_eq!(both, vec![default, owner]);
        assert!(roots_holding_in(None, Some(home.clone()), "../x").is_empty());
        let _ = std::fs::remove_dir_all(&home);
    }
}
