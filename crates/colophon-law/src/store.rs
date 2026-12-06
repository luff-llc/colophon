//! A world on disk, for the `law` command. One directory:
//!
//! * `world.json`: every account's law and the name this device calls it by, every key's public
//!   half, and proposals waiting out a delay
//! * `keys/<id>`: the secret half of the keys this device holds (hex, file mode 0600)
//! * `evidence.jsonl`: one signed, chained entry per act
//!
//! Ids are not chosen (model `Creation.lean`, security check F1): an account's id is the digest
//! of its founding law and a nonce, a key's id the digest of its public half. People use names,
//! which are this device's own labels for those ids and mean nothing to anyone else.
//!
//! This is a single-device store for trying the model. Sync, homes and encryption at rest are
//! Colophon's job and are not here.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use p256::ecdsa::SigningKey;
use serde_json::{json, Map, Value};

use crate::evidence::{self, Entry};
use crate::file::{law_json, parse_json, parse_law, FileError};
use crate::model::{AccountId, KeyId, Law, Proposal, Statement, Validator, World};

#[derive(Clone, Debug)]
pub struct KeyInfo {
    pub name: String,
    /// the account this key was made for (a note for people; the law decides what it may do)
    pub made_for: AccountId,
    pub public: String,
}

#[derive(Clone, Debug)]
pub struct AccountInfo {
    pub name: String,
    pub kind: String,
}

/// Names are what people type: letters, digits, `.`, `_` and `-`, so each is a command-line word
/// with no quoting (Article 9).
pub fn check_name(id: &str) -> Result<(), FileError> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !id.starts_with('.');
    if ok {
        Ok(())
    } else {
        Err(FileError(format!("\"{id}\" is not a usable name: letters, digits, '.', '_' and '-' only")))
    }
}

/// Lean `Creation.lean`: `idOf`. The account id is "a" and the SHA-256, in hex, of the canonical
/// JSON of `{"domain":"colophon-law/account/v1","law":<founding law>,"nonce":<nonce>}`.
pub fn account_id(founding: &Law, nonce: &str) -> AccountId {
    let j = json!({"domain": "colophon-law/account/v1", "law": crate::file::law_json_normal(founding), "nonce": nonce});
    format!("a{}", evidence::digest(j.to_string().as_bytes()))
}

/// A key's id: "k" and the SHA-256, in hex, of its compressed SEC1 public key (base64 text).
pub fn key_id(public_b64: &str) -> KeyId {
    format!("k{}", evidence::digest(public_b64.as_bytes()))
}

pub struct Store {
    pub dir: PathBuf,
    pub world: World,
    pub accounts: BTreeMap<AccountId, AccountInfo>,
    pub keys: BTreeMap<KeyId, KeyInfo>,
    pub proposals: Vec<Proposal>,
}

fn io(e: std::io::Error) -> FileError {
    FileError(e.to_string())
}

/// Bytes from the operating system.
pub fn os_random<const N: usize>() -> Result<[u8; N], FileError> {
    let mut b = [0u8; N];
    fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).map_err(io)?;
    Ok(b)
}

/// Seconds since 1970: the "now" this device checks at.
pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn proposal_json(p: &Proposal) -> Value {
    json!({"target": p.target, "law": law_json(&p.new_law), "keys": p.keys, "madeAt": p.made_at, "revision": p.revision})
}

impl Store {
    fn path_world(dir: &Path) -> PathBuf {
        dir.join("world.json")
    }

    fn empty(dir: &Path) -> Store {
        Store { dir: dir.to_owned(), world: World::default(), accounts: BTreeMap::new(), keys: BTreeMap::new(), proposals: vec![] }
    }

    pub fn init(dir: &Path) -> Result<Store, FileError> {
        if Self::path_world(dir).exists() {
            return Err(FileError(format!("{} already holds a world", dir.display())));
        }
        fs::create_dir_all(dir.join("keys")).map_err(io)?;
        let s = Self::empty(dir);
        s.save()?;
        Ok(s)
    }

    pub fn open(dir: &Path) -> Result<Store, FileError> {
        let text = fs::read_to_string(Self::path_world(dir))
            .map_err(|_| FileError(format!("no world in {}: run `law init` first", dir.display())))?;
        let j = parse_json(&text)?;
        for k in ["accounts", "keys"] {
            if !j[k].is_object() {
                return Err(FileError(format!("{} is damaged: no \"{k}\"", Self::path_world(dir).display())));
            }
        }
        if !j["proposals"].is_array() {
            return Err(FileError(format!("{} is damaged: no \"proposals\"", Self::path_world(dir).display())));
        }
        let mut s = Self::empty(dir);
        let str_of = |v: &Value| v.as_str().unwrap_or_default().to_owned();
        for (id, a) in j["accounts"].as_object().into_iter().flatten() {
            s.world.accounts.insert(id.clone(), parse_law(&a["law"])?);
            s.accounts.insert(id.clone(), AccountInfo { name: str_of(&a["name"]), kind: str_of(&a["kind"]) });
        }
        for (id, k) in j["keys"].as_object().into_iter().flatten() {
            s.keys.insert(id.clone(), KeyInfo { name: str_of(&k["name"]), made_for: str_of(&k["madeFor"]), public: str_of(&k["public"]) });
        }
        for p in j["proposals"].as_array().into_iter().flatten() {
            s.proposals.push(Proposal {
                target: str_of(&p["target"]),
                new_law: parse_law(&p["law"])?,
                keys: p["keys"].as_array().into_iter().flatten().map(str_of).collect(),
                made_at: p["madeAt"].as_u64().unwrap_or(0),
                revision: p["revision"].as_u64().unwrap_or(0),
            });
        }
        Ok(s)
    }

    fn world_text(&self) -> Result<String, FileError> {
        let accounts: Map<String, Value> = self
            .world
            .accounts
            .iter()
            .map(|(id, law)| {
                let info = self.accounts.get(id).cloned().unwrap_or(AccountInfo { name: String::new(), kind: String::new() });
                (id.clone(), json!({"name": info.name, "kind": info.kind, "law": law_json(law)}))
            })
            .collect();
        let keys: Map<String, Value> = self
            .keys
            .iter()
            .map(|(id, k)| (id.clone(), json!({"name": k.name, "madeFor": k.made_for, "public": k.public})))
            .collect();
        let proposals: Vec<Value> = self.proposals.iter().map(proposal_json).collect();
        serde_json::to_string_pretty(&json!({"accounts": accounts, "keys": keys, "proposals": proposals}))
            .map_err(|e| FileError(e.to_string()))
    }

    pub fn save(&self) -> Result<(), FileError> {
        let tmp = self.dir.join("world.json.tmp");
        fs::write(&tmp, self.world_text()? + "\n").map_err(io)?;
        fs::rename(tmp, Self::path_world(&self.dir)).map_err(io)
    }

    /// Make a key on this device, silently.
    pub fn new_key(&mut self, name: &str, made_for: &str) -> Result<KeyId, FileError> {
        check_name(name)?;
        if self.keys.values().any(|k| k.name == name) {
            return Err(FileError(format!("a key named \"{name}\" already exists")));
        }
        let sk = loop {
            if let Ok(k) = SigningKey::from_slice(&os_random::<32>()?) {
                break k;
            }
        };
        let public = evidence::public_b64(&sk);
        let id = key_id(&public);
        let mut opts = fs::OpenOptions::new();
        let f = opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            f.mode(0o600);
        }
        let mut file = f.open(self.dir.join("keys").join(&id)).map_err(io)?;
        file.write_all(evidence::hex(&sk.to_bytes()).as_bytes()).map_err(io)?;
        self.keys.insert(id.clone(), KeyInfo { name: name.to_owned(), made_for: made_for.to_owned(), public });
        Ok(id)
    }

    /// The secret half of a key, if this device holds it.
    pub fn secret(&self, id: &str) -> Option<SigningKey> {
        if !self.keys.contains_key(id) {
            return None;
        }
        let text = fs::read_to_string(self.dir.join("keys").join(id)).ok()?;
        let t = text.trim();
        let bytes: Option<Vec<u8>> = (0..t.len()).step_by(2).map(|i| u8::from_str_radix(t.get(i..i + 2)?, 16).ok()).collect();
        let sk = SigningKey::from_slice(&bytes?).ok()?;
        // The file's name is not trusted: the key inside must be the key named.
        (key_id(&evidence::public_b64(&sk)) == id).then_some(sk)
    }

    /// Create an account under its founding law (model `create`): its id is derived, never chosen.
    pub fn create(&mut self, name: &str, kind: &str, founding: Law) -> Result<AccountId, FileError> {
        check_name(name)?;
        if self.accounts.values().any(|a| a.name == name) {
            return Err(FileError(format!("\"{name}\" already exists")));
        }
        let nonce = evidence::hex(&os_random::<16>()?);
        let id = account_id(&founding, &nonce);
        if self.world.accounts.contains_key(&id) {
            return Err(FileError("that account already exists".into()));
        }
        self.world.accounts.insert(id.clone(), founding);
        self.accounts.insert(id.clone(), AccountInfo { name: name.to_owned(), kind: kind.to_owned() });
        Ok(id)
    }

    /// An account by this device's name for it, or by id.
    pub fn account(&self, s: &str) -> Result<AccountId, FileError> {
        if self.world.accounts.contains_key(s) {
            return Ok(s.to_owned());
        }
        self.accounts
            .iter()
            .find(|(_, a)| a.name == s)
            .map(|(id, _)| id.clone())
            .ok_or_else(|| FileError(format!("no account named \"{s}\"")))
    }

    pub fn key(&self, s: &str) -> Option<KeyId> {
        if self.keys.contains_key(s) {
            return Some(s.to_owned());
        }
        self.keys.iter().find(|(_, k)| k.name == s).map(|(id, _)| id.clone())
    }

    pub fn account_name(&self, id: &str) -> String {
        self.accounts.get(id).map_or_else(|| short(id), |a| a.name.clone())
    }

    pub fn key_name(&self, id: &str) -> String {
        self.keys.get(id).map_or_else(|| short(id), |k| k.name.clone())
    }

    /// Resolve `--as`: a key, or an account meaning every key this device made for it. Comma
    /// separated.
    pub fn speakers(&self, spec: &str) -> Result<Vec<KeyId>, FileError> {
        let mut out: Vec<KeyId> = vec![];
        for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let found: Vec<KeyId> = if let Some(k) = self.key(part) {
                vec![k]
            } else if let Ok(a) = self.account(part) {
                self.keys.iter().filter(|(_, k)| k.made_for == a).map(|(id, _)| id.clone()).collect()
            } else {
                return Err(FileError(format!("no key or account named \"{part}\"")));
            };
            for k in found {
                if self.secret(&k).is_none() {
                    return Err(FileError(format!("this device does not hold {}", self.key_name(&k))));
                }
                if !out.contains(&k) {
                    out.push(k);
                }
            }
        }
        if out.is_empty() {
            return Err(FileError(format!("\"{spec}\" names no key on this device")));
        }
        Ok(out)
    }

    /// Every account the target's authority can pass through, with its revision: what a signer
    /// "saw" (model `Evidence.lean`). Sorted by id so the statement has one form.
    pub fn seen(&self, target: &str) -> Vec<(AccountId, u64)> {
        fn walk(v: &Validator, out: &mut Vec<AccountId>) {
            for (a, _) in v.accounts() {
                if !out.contains(&a) {
                    out.push(a);
                }
            }
        }
        let mut todo = vec![target.to_owned()];
        let mut found: Vec<AccountId> = vec![];
        while let Some(a) = todo.pop() {
            if found.contains(&a) {
                continue;
            }
            found.push(a.clone());
            if let Some(l) = self.world.law(&a) {
                let mut next = vec![];
                for v in [&l.use_, &l.sensitive, &l.amend, &l.veto] {
                    walk(v, &mut next);
                }
                for g in &l.grants {
                    walk(&g.holder, &mut next);
                }
                todo.extend(next);
            }
        }
        found.sort();
        found.into_iter().filter_map(|a| self.world.law(&a).map(|l| (a, l.revision))).collect()
    }

    fn evidence_path(&self) -> PathBuf {
        self.dir.join("evidence.jsonl")
    }

    /// Every entry, with its entry signatures and the digest of its line.
    pub fn evidence(&self) -> Result<Vec<(Entry, Vec<(KeyId, String)>, String)>, FileError> {
        let text = fs::read_to_string(self.evidence_path()).unwrap_or_default();
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                let j = parse_json(l)?;
                let (e, sigs) = Entry::from_json(&j).ok_or_else(|| FileError(format!("unreadable evidence line: {l}")))?;
                Ok((e, sigs, evidence::line_digest(&j)))
            })
            .collect()
    }

    /// Sign the statement with each key and return the signatures (key, base64).
    pub fn sign(&self, statement: &Statement, keys: &[KeyId]) -> Vec<(KeyId, String)> {
        keys.iter().filter_map(|k| self.secret(k).map(|sk| (k.clone(), evidence::sign(&sk, statement)))).collect()
    }

    /// Record an act: append a signed entry and, if `changed`, save the world, as one step as
    /// far as a single device can make it: the new world is written beside the old, the entry
    /// appended, then the new world renamed into place.
    pub fn commit(&self, statement: Statement, signatures: Vec<(KeyId, String)>, permitted: bool, because: String, changed: bool) -> Result<Entry, FileError> {
        if signatures.is_empty() {
            return Err(FileError("no key signed this act".into()));
        }
        let log = self.evidence()?;
        let prev = log.last().map_or_else(|| "0".repeat(64), |(_, _, d)| d.clone());
        let e = Entry { seq: log.len() as u64 + 1, prev, at: now(), statement, signatures, permitted, because };
        let entry_sigs: Vec<(KeyId, String)> =
            e.signatures.iter().filter_map(|(k, _)| self.secret(k).map(|sk| (k.clone(), e.sign_entry(&sk)))).collect();
        let tmp = self.dir.join("world.json.next");
        if changed {
            fs::write(&tmp, self.world_text()? + "\n").map_err(io)?;
        }
        let mut f = fs::OpenOptions::new().append(true).create(true).open(self.evidence_path()).map_err(io)?;
        writeln!(f, "{}", e.to_json(&entry_sigs)).map_err(io)?;
        f.sync_all().map_err(io)?;
        if changed {
            fs::rename(tmp, Self::path_world(&self.dir)).map_err(io)?;
        }
        Ok(e)
    }

    /// Check every entry: the chain is unbroken, every entry is signed, and every signature,
    /// over the statement and over the whole entry, is genuine for its key.
    pub fn verify_evidence(&self) -> Result<(usize, String), FileError> {
        let log = self.evidence()?;
        let mut prev = "0".repeat(64);
        for (e, entry_sigs, d) in &log {
            if e.prev != prev {
                return Err(FileError(format!("entry {}: chain broken", e.seq)));
            }
            if e.signatures.is_empty() || entry_sigs.len() != e.signatures.len() {
                return Err(FileError(format!("entry {}: not signed by every key it names", e.seq)));
            }
            for ((k, sig), (k2, esig)) in e.signatures.iter().zip(entry_sigs) {
                let Some(info) = self.keys.get(k) else {
                    return Err(FileError(format!("entry {}: unknown key {}", e.seq, short(k))));
                };
                if k != k2 || key_id(&info.public) != *k || !evidence::verify(&info.public, &e.statement, sig) || !e.verify_entry(&info.public, esig) {
                    return Err(FileError(format!("entry {}: a signature by {} does not verify", e.seq, info.name)));
                }
            }
            prev = d.clone();
        }
        Ok((log.len(), prev))
    }

    /// Hold the world for one command, so two commands cannot lose each other's change.
    pub fn lock(dir: &Path) -> Result<Lock, FileError> {
        let path = dir.join("lock");
        match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(_) => Ok(Lock(path)),
            Err(_) => Err(FileError(format!("another law command holds {} (remove it if none is running)", path.display()))),
        }
    }
}

pub struct Lock(PathBuf);

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// The first characters of a long id, for people.
pub fn short(id: &str) -> String {
    id.chars().take(9).collect()
}
