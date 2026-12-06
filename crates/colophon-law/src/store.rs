//! A world on disk, for the `law` command. One directory:
//!
//! * `world.json`: every account's law, its revision and name, and every key's public half
//! * `keys/<id>`: the secret half of the keys this device holds (hex, file mode 0600)
//! * `evidence.jsonl`: one signed, chained entry per act
//!
//! This is a single-device store for trying the model. Sync, homes and encryption at rest are
//! Colophon's job and are not here.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use p256::ecdsa::SigningKey;
use serde_json::{json, Map, Value};

use crate::evidence::{self, Entry, Statement};
use crate::file::{law_json, parse_json, parse_law, FileError};
use crate::model::{AccountId, KeyId, Law, World};

#[derive(Clone, Debug)]
pub struct KeyInfo {
    pub label: String,
    /// the account this key was made for (a label for people; the law decides what it may do)
    pub made_for: AccountId,
    pub public: String,
}

#[derive(Clone, Debug)]
pub struct AccountInfo {
    pub name: String,
    pub kind: String,
    pub revision: u64,
}

pub struct Store {
    pub dir: PathBuf,
    pub world: World,
    pub accounts: BTreeMap<AccountId, AccountInfo>,
    pub keys: BTreeMap<KeyId, KeyInfo>,
}

fn io(e: std::io::Error) -> FileError {
    FileError(e.to_string())
}

/// 32 bytes from the operating system, for a new device key.
fn os_random() -> Result<[u8; 32], FileError> {
    let mut b = [0u8; 32];
    fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).map_err(io)?;
    Ok(b)
}

impl Store {
    pub fn path_world(dir: &Path) -> PathBuf {
        dir.join("world.json")
    }

    pub fn init(dir: &Path) -> Result<Store, FileError> {
        if Self::path_world(dir).exists() {
            return Err(FileError(format!("{} already holds a world", dir.display())));
        }
        fs::create_dir_all(dir.join("keys")).map_err(io)?;
        let s = Store { dir: dir.to_owned(), world: World::default(), accounts: BTreeMap::new(), keys: BTreeMap::new() };
        s.save()?;
        Ok(s)
    }

    pub fn open(dir: &Path) -> Result<Store, FileError> {
        let text = fs::read_to_string(Self::path_world(dir))
            .map_err(|_| FileError(format!("no world in {}: run `law init` first", dir.display())))?;
        let j = parse_json(&text)?;
        let mut s = Store { dir: dir.to_owned(), world: World::default(), accounts: BTreeMap::new(), keys: BTreeMap::new() };
        for (id, a) in j["accounts"].as_object().into_iter().flatten() {
            let id: AccountId = id.parse().map_err(|_| FileError(format!("bad account id {id}")))?;
            s.world.accounts.insert(id, parse_law(&a["law"])?);
            s.accounts.insert(
                id,
                AccountInfo {
                    name: a["name"].as_str().unwrap_or_default().to_owned(),
                    kind: a["kind"].as_str().unwrap_or_default().to_owned(),
                    revision: a["revision"].as_u64().unwrap_or(0),
                },
            );
        }
        for (id, k) in j["keys"].as_object().into_iter().flatten() {
            let id: KeyId = id.parse().map_err(|_| FileError(format!("bad key id {id}")))?;
            s.keys.insert(
                id,
                KeyInfo {
                    label: k["label"].as_str().unwrap_or_default().to_owned(),
                    made_for: k["madeFor"].as_u64().unwrap_or(0),
                    public: k["public"].as_str().unwrap_or_default().to_owned(),
                },
            );
        }
        Ok(s)
    }

    pub fn save(&self) -> Result<(), FileError> {
        let accounts: Map<String, Value> = self
            .world
            .accounts
            .iter()
            .map(|(id, law)| {
                let info = &self.accounts[id];
                (id.to_string(), json!({"name": info.name, "kind": info.kind, "revision": info.revision, "law": law_json(law)}))
            })
            .collect();
        let keys: Map<String, Value> = self
            .keys
            .iter()
            .map(|(id, k)| (id.to_string(), json!({"label": k.label, "madeFor": k.made_for, "public": k.public})))
            .collect();
        let text = serde_json::to_string_pretty(&json!({"accounts": accounts, "keys": keys})).map_err(|e| FileError(e.to_string()))?;
        let tmp = self.dir.join("world.json.tmp");
        fs::write(&tmp, text + "\n").map_err(io)?;
        fs::rename(tmp, Self::path_world(&self.dir)).map_err(io)
    }

    /// Accounts are numbered from 1 and keys from 100, so the two never look alike.
    pub fn next_account(&self) -> AccountId {
        self.world.accounts.keys().next_back().map_or(1, |a| a + 1)
    }

    fn next_key(&self) -> KeyId {
        self.keys.keys().next_back().map_or(100, |k| k + 1)
    }

    /// Make a key on this device, silently. Returns its id.
    pub fn new_key(&mut self, label: &str, made_for: AccountId) -> Result<KeyId, FileError> {
        let sk = loop {
            if let Ok(k) = SigningKey::from_slice(&os_random()?) {
                break k;
            }
        };
        let id = self.next_key();
        let path = self.dir.join("keys").join(id.to_string());
        let mut opts = fs::OpenOptions::new();
        let f = opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            f.mode(0o600);
        }
        let mut file = f.open(&path).map_err(io)?;
        file.write_all(evidence::hex(&sk.to_bytes()).as_bytes()).map_err(io)?;
        self.keys.insert(id, KeyInfo { label: label.to_owned(), made_for, public: evidence::public_b64(&sk) });
        Ok(id)
    }

    /// The secret half of a key, if this device holds it.
    pub fn secret(&self, id: KeyId) -> Option<SigningKey> {
        let text = fs::read_to_string(self.dir.join("keys").join(id.to_string())).ok()?;
        let bytes: Option<Vec<u8>> = (0..text.trim().len())
            .step_by(2)
            .map(|i| u8::from_str_radix(text.trim().get(i..i + 2)?, 16).ok())
            .collect();
        SigningKey::from_slice(&bytes?).ok()
    }

    pub fn add_account(&mut self, name: &str, kind: &str, law: Law) -> AccountId {
        let id = self.next_account();
        self.world.accounts.insert(id, law);
        self.accounts.insert(id, AccountInfo { name: name.to_owned(), kind: kind.to_owned(), revision: 1 });
        id
    }

    /// Find an account by name or number.
    pub fn account(&self, s: &str) -> Result<AccountId, FileError> {
        if let Ok(n) = s.parse::<AccountId>() {
            if self.world.accounts.contains_key(&n) {
                return Ok(n);
            }
        }
        self.accounts
            .iter()
            .find(|(_, a)| a.name == s)
            .map(|(id, _)| *id)
            .ok_or_else(|| FileError(format!("no account named \"{s}\"")))
    }

    pub fn account_name(&self, id: AccountId) -> String {
        self.accounts.get(&id).map_or_else(|| format!("#{id}"), |a| a.name.clone())
    }

    pub fn key_name(&self, id: KeyId) -> String {
        self.keys.get(&id).map_or_else(|| format!("key:{id}"), |k| k.label.clone())
    }

    /// Resolve `--as`: a key label, `key:N`, or an account name meaning every key this device
    /// made for that account. Comma separated.
    pub fn speakers(&self, spec: &str) -> Result<Vec<KeyId>, FileError> {
        let mut out = vec![];
        for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let found: Vec<KeyId> = if let Some(n) = part.strip_prefix("key:") {
                vec![n.parse().map_err(|_| FileError(format!("bad key \"{part}\"")))?]
            } else if let Some((id, _)) = self.keys.iter().find(|(_, k)| k.label == part) {
                vec![*id]
            } else if let Ok(a) = self.account(part) {
                self.keys.iter().filter(|(_, k)| k.made_for == a).map(|(id, _)| *id).collect()
            } else {
                return Err(FileError(format!("no key or account named \"{part}\"")));
            };
            for k in found {
                if self.secret(k).is_none() {
                    return Err(FileError(format!("this device does not hold {}", self.key_name(k))));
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

    fn evidence_path(&self) -> PathBuf {
        self.dir.join("evidence.jsonl")
    }

    pub fn evidence(&self) -> Result<Vec<Entry>, FileError> {
        let text = fs::read_to_string(self.evidence_path()).unwrap_or_default();
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| Entry::from_json(&parse_json(l)?).ok_or_else(|| FileError(format!("unreadable evidence line: {l}"))))
            .collect()
    }

    /// Sign the statement with every speaking key and append it to the log.
    pub fn record(&self, statement: Statement, keys: &[KeyId], permitted: bool, because: String) -> Result<Entry, FileError> {
        let log = self.evidence()?;
        let prev = log.last().map_or_else(|| "0".repeat(64), Entry::digest);
        let signatures = keys
            .iter()
            .filter_map(|k| self.secret(*k).map(|sk| (*k, evidence::sign(&sk, &statement))))
            .collect();
        let e = Entry { seq: log.len() as u64 + 1, prev, statement, signatures, permitted, because };
        let mut f = fs::OpenOptions::new().append(true).create(true).open(self.evidence_path()).map_err(io)?;
        writeln!(f, "{}", e.to_json()).map_err(io)?;
        Ok(e)
    }

    /// Check every entry: the chain is unbroken and every signature is genuine for its key.
    pub fn verify_evidence(&self) -> Result<usize, FileError> {
        let log = self.evidence()?;
        let mut prev = "0".repeat(64);
        for e in &log {
            if e.prev != prev {
                return Err(FileError(format!("entry {}: chain broken", e.seq)));
            }
            for (k, sig) in &e.signatures {
                let Some(info) = self.keys.get(k) else {
                    return Err(FileError(format!("entry {}: unknown key {k}", e.seq)));
                };
                if !evidence::verify(&info.public, &e.statement, sig) {
                    return Err(FileError(format!("entry {}: signature by {} does not verify", e.seq, info.label)));
                }
            }
            prev = e.digest();
        }
        Ok(log.len())
    }
}
