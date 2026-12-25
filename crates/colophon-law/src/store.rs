//! A world on disk, for the `law` command. One directory:
//!
//! * `world.json`: every account's law and the name this device calls it by, every key's public
//!   half, and proposals waiting out a delay
//! * `modules/<digest>.json`, `rules/<digest>.json`: the modules installed and the rules laws name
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
use crate::file::{check_law, law_json, parse_json, parse_law, FileError};
use crate::model::{AccountId, KeyId, Law, Proposal, Statement, Validator, World};
use crate::modules::installed::Module;
use crate::rules::{ask, Question, RuleDocument, Says};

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
    /// the founding law and nonce the id was derived from: the store refuses a law kept under an
    /// id it does not derive (model README, "Rules a reader might not guess")
    pub founding: Law,
    pub nonce: String,
    /// The modules installed, by name, with the digest of the document each came from. Only a
    /// note of where grants came from: what a module may do is in the law.
    pub modules: BTreeMap<String, String>,
}

/// Names are what people type: letters, digits, `.`, `_` and `-`, so each is a command-line word
/// with no quoting (Article 9).
pub fn check_name(id: &str) -> Result<(), FileError> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !id.starts_with('.');
    if ok {
        Ok(())
    } else {
        Err(FileError(format!(
            "\"{id}\" is not a usable name: letters, digits, '.', '_' and '-' only"
        )))
    }
}

/// Lean `Creation.lean`: `idOf`. The account id is "a" and the SHA-256, in hex, of the canonical
/// JSON of `{"domain":"colophon-law/account/v1","law":<founding law>,"nonce":<nonce>}`.
pub fn account_id(founding: &Law, nonce: &str) -> AccountId {
    let j = json!({"domain": "colophon-law/account/v1", "law": crate::file::law_json_normal(founding), "nonce": nonce});
    format!("a{}", evidence::digest(evidence::canonical(&j).as_bytes()))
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
    /// For each waiting proposal, the evidence entry that recorded it (by target).
    pub proposed_in: BTreeMap<AccountId, u64>,
    /// Targets whose waiting proposal is a recovery (`Recovery.lean`), not an amendment.
    pub recovering: std::collections::BTreeSet<AccountId>,
    /// What world.json says the evidence log holds: its length and the digest of its last line.
    /// world.json is the record the log is checked against, so a log cut short or extended
    /// behind the world's back is caught.
    pub head: (u64, String),
}

/// One evidence line read back: the entry, its entry signatures, and the digest of the line.
pub type LogLine = (Entry, Vec<(KeyId, String)>, String);

fn zero() -> String {
    "0".repeat(64)
}

fn io(e: std::io::Error) -> FileError {
    FileError(e.to_string())
}

/// Bytes from the operating system.
pub fn os_random<const N: usize>() -> Result<[u8; N], FileError> {
    let mut b = [0u8; N];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(io)?;
    Ok(b)
}

/// Seconds since 1970: the "now" this device checks at.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn proposal_json(p: &Proposal, entry: u64, recovery: bool) -> Value {
    json!({"target": p.target, "kind": if recovery { "recovery" } else { "amend" }, "law": law_json(&p.new_law), "keys": p.keys, "madeAt": p.made_at, "revision": p.revision, "entry": entry})
}

fn text_of(v: &Value, what: &str) -> Result<String, FileError> {
    v.as_str()
        .map(str::to_owned)
        .ok_or_else(|| FileError(format!("world.json is damaged: {what} is not text")))
}

fn number_of(v: &Value, what: &str) -> Result<u64, FileError> {
    v.as_u64().ok_or_else(|| {
        FileError(format!(
            "world.json is damaged: {what} is not a whole number"
        ))
    })
}

impl Store {
    fn path_world(dir: &Path) -> PathBuf {
        dir.join("world.json")
    }

    fn empty(dir: &Path) -> Store {
        Store {
            dir: dir.to_owned(),
            world: World::default(),
            accounts: BTreeMap::new(),
            keys: BTreeMap::new(),
            proposals: vec![],
            proposed_in: BTreeMap::new(),
            recovering: Default::default(),
            head: (0, zero()),
        }
    }

    pub fn init(dir: &Path) -> Result<Store, FileError> {
        if Self::path_world(dir).exists() {
            return Err(FileError(format!(
                "{} already holds a world",
                dir.display()
            )));
        }
        fs::create_dir_all(dir.join("keys")).map_err(io)?;
        let s = Self::empty(dir);
        s.save()?;
        Ok(s)
    }

    pub fn open(dir: &Path) -> Result<Store, FileError> {
        let text = fs::read_to_string(Self::path_world(dir)).map_err(|_| {
            FileError(format!(
                "no world in {}: run `law init` first",
                dir.display()
            ))
        })?;
        let j = parse_json(&text)?;
        for k in ["accounts", "keys"] {
            if !j[k].is_object() {
                return Err(FileError(format!(
                    "{} is damaged: no \"{k}\"",
                    Self::path_world(dir).display()
                )));
            }
        }
        if !j["proposals"].is_array() {
            return Err(FileError(format!(
                "{} is damaged: no \"proposals\"",
                Self::path_world(dir).display()
            )));
        }
        let mut s = Self::empty(dir);
        for (id, a) in j["accounts"].as_object().into_iter().flatten() {
            s.world.accounts.insert(id.clone(), parse_law(&a["law"])?);
            let founding = parse_law(&a["founding"])?;
            let nonce = text_of(&a["nonce"], "an account's nonce")?;
            if account_id(&founding, &nonce) != *id {
                return Err(FileError(format!(
                    "world.json is damaged: account {} is not derived from its founding law",
                    short(id)
                )));
            }
            s.accounts.insert(
                id.clone(),
                AccountInfo {
                    name: text_of(&a["name"], "an account's name")?,
                    kind: text_of(&a["kind"], "an account's kind")?,
                    founding,
                    nonce,
                    modules: a["modules"]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .map(|(n, d)| Ok((n.clone(), text_of(d, "a module's digest")?)))
                        .collect::<Result<_, FileError>>()?,
                },
            );
        }
        for (id, k) in j["keys"].as_object().into_iter().flatten() {
            let public = text_of(&k["public"], "a key's public half")?;
            if key_id(&public) != *id {
                return Err(FileError(format!(
                    "world.json is damaged: key {} does not match its public half",
                    short(id)
                )));
            }
            s.keys.insert(
                id.clone(),
                KeyInfo {
                    name: text_of(&k["name"], "a key's name")?,
                    made_for: text_of(&k["madeFor"], "a key's account")?,
                    public,
                },
            );
        }
        for p in j["proposals"].as_array().into_iter().flatten() {
            let keys = p["keys"]
                .as_array()
                .ok_or_else(|| {
                    FileError("world.json is damaged: a proposal's keys are not a list".into())
                })?
                .iter()
                .map(|k| text_of(k, "a proposal's key"))
                .collect::<Result<_, _>>()?;
            let target = text_of(&p["target"], "a proposal's target")?;
            s.proposed_in.insert(
                target.clone(),
                number_of(&p["entry"], "a proposal's entry")?,
            );
            match text_of(&p["kind"], "a proposal's kind")?.as_str() {
                "amend" => {}
                "recovery" => {
                    s.recovering.insert(target.clone());
                }
                other => {
                    return Err(FileError(format!(
                        "world.json is damaged: unknown proposal kind \"{other}\""
                    )))
                }
            }
            s.proposals.push(Proposal {
                target,
                new_law: parse_law(&p["law"])?,
                keys,
                made_at: number_of(&p["madeAt"], "a proposal's time")?,
                revision: number_of(&p["revision"], "a proposal's revision")?,
            });
        }
        let ev = &j["evidence"];
        s.head = (
            number_of(&ev["count"], "the evidence count")?,
            text_of(&ev["head"], "the evidence head")?,
        );
        Ok(s)
    }

    fn world_text(&self) -> Result<String, FileError> {
        let accounts: Map<String, Value> = self
            .world
            .accounts
            .iter()
            .map(|(id, law)| {
                let info = self.accounts.get(id).ok_or_else(|| FileError(format!("account {} has no founding record", short(id))))?;
                Ok((id.clone(), json!({"name": info.name, "kind": info.kind, "law": law_json(law), "founding": law_json(&info.founding), "nonce": info.nonce, "modules": info.modules})))
            })
            .collect::<Result<_, FileError>>()?;
        let keys: Map<String, Value> = self
            .keys
            .iter()
            .map(|(id, k)| {
                (
                    id.clone(),
                    json!({"name": k.name, "madeFor": k.made_for, "public": k.public}),
                )
            })
            .collect();
        let proposals: Vec<Value> = self
            .proposals
            .iter()
            .map(|p| {
                proposal_json(
                    p,
                    self.proposed_in.get(&p.target).copied().unwrap_or(0),
                    self.recovering.contains(&p.target),
                )
            })
            .collect();
        let evidence = json!({"count": self.head.0, "head": self.head.1});
        serde_json::to_string_pretty(&json!({"accounts": accounts, "keys": keys, "proposals": proposals, "evidence": evidence}))
            .map_err(|e| FileError(e.to_string()))
    }

    pub fn save(&self) -> Result<(), FileError> {
        let tmp = self.dir.join("world.json.tmp");
        fs::write(&tmp, self.world_text()? + "\n").map_err(io)?;
        fs::rename(tmp, Self::path_world(&self.dir)).map_err(io)
    }

    /// Keep a document under its digest. A document already there is the same one.
    fn keep(&self, shelf: &str, digest: &str, document: &Value) -> Result<(), FileError> {
        let dir = self.dir.join(shelf);
        fs::create_dir_all(&dir).map_err(io)?;
        let tmp = dir.join(format!("{digest}.tmp"));
        fs::write(&tmp, evidence::canonical(document) + "\n").map_err(io)?;
        fs::rename(tmp, dir.join(format!("{digest}.json"))).map_err(io)
    }

    fn kept(&self, shelf: &str, digest: &str) -> Option<Value> {
        let path = self.dir.join(shelf).join(format!("{digest}.json"));
        parse_json(&fs::read_to_string(path).ok()?).ok()
    }

    /// Keep a module and the rules it brings.
    pub fn keep_module(&self, document: &Value) -> Result<Module, FileError> {
        // what is kept is read back as text one day, which can say less than a value
        let module = Module::read(&parse_json(&evidence::canonical(document))?)?;
        for rule in module.rules.values() {
            self.keep("rules", rule.digest(), &rule.to_json())?;
        }
        self.keep("modules", &module.digest, document)?;
        Ok(module)
    }

    /// A module by its digest, if this device holds it. The file's name is not trusted.
    pub fn module(&self, digest: &str) -> Option<Module> {
        let module = Module::read(&self.kept("modules", digest)?).ok()?;
        (module.digest == digest).then_some(module)
    }

    /// A rule's document by its digest, if this device holds it. The file's name is not trusted.
    pub fn rule(&self, digest: &str) -> Option<RuleDocument> {
        let rule = RuleDocument::read(&self.kept("rules", digest)?).ok()?;
        (rule.digest() == digest).then_some(rule)
    }

    /// What every rule named in this world says about this act on this account.
    pub fn ask(&self, account: &str, act: &str, at: u64) -> Says {
        let question = Question {
            act: act.to_owned(),
            account: account.to_owned(),
            at,
        };
        ask(self.world.rules(), |digest| self.rule(digest), &question)
    }

    /// What people call a rule here: `scribe/hours`, after the module that brought it.
    pub fn rule_name(&self, digest: &str) -> String {
        fs::read_dir(self.dir.join("modules"))
            .into_iter()
            .flatten()
            .filter_map(|file| self.module(file.ok()?.path().file_stem()?.to_str()?))
            .find_map(|m| {
                let (name, _) = m.rules.iter().find(|(_, r)| r.digest() == digest)?;
                Some(format!("{}/{name}", m.name))
            })
            .unwrap_or_else(|| short(digest))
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
        file.write_all(evidence::hex(&sk.to_bytes()).as_bytes())
            .map_err(io)?;
        self.keys.insert(
            id.clone(),
            KeyInfo {
                name: name.to_owned(),
                made_for: made_for.to_owned(),
                public,
            },
        );
        Ok(id)
    }

    /// The secret half of a key, if this device holds it.
    pub fn secret(&self, id: &str) -> Option<SigningKey> {
        let info = self.keys.get(id)?;
        let text = fs::read_to_string(self.dir.join("keys").join(id)).ok()?;
        let t = text.trim();
        let bytes: Option<Vec<u8>> = (0..t.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(t.get(i..i + 2)?, 16).ok())
            .collect();
        let sk = SigningKey::from_slice(&bytes?).ok()?;
        // The file's name is not trusted: the key inside must be the key registered.
        let public = evidence::public_b64(&sk);
        (key_id(&public) == id && public == info.public).then_some(sk)
    }

    /// Create an account under its founding law (model `create`): its id is derived, never chosen.
    pub fn create(
        &mut self,
        name: &str,
        kind: &str,
        founding: Law,
    ) -> Result<AccountId, FileError> {
        check_name(name)?;
        if self.accounts.values().any(|a| a.name == name) {
            return Err(FileError(format!("\"{name}\" already exists")));
        }
        if founding.revision != 0 || founding.grants.iter().any(|g| g.since != 0) {
            return Err(FileError(
                "a founding law claims no history: revision 0, every grant stamped 0".into(),
            ));
        }
        check_law(&founding)?;
        let nonce = evidence::hex(&os_random::<16>()?);
        let id = account_id(&founding, &nonce);
        if self.world.accounts.contains_key(&id) {
            return Err(FileError("that account already exists".into()));
        }
        self.world.accounts.insert(id.clone(), founding.clone());
        self.accounts.insert(
            id.clone(),
            AccountInfo {
                name: name.to_owned(),
                kind: kind.to_owned(),
                founding,
                nonce,
                modules: BTreeMap::new(),
            },
        );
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
        self.keys
            .iter()
            .find(|(_, k)| k.name == s)
            .map(|(id, _)| id.clone())
    }

    pub fn account_name(&self, id: &str) -> String {
        self.accounts
            .get(id)
            .map_or_else(|| short(id), |a| a.name.clone())
    }

    pub fn key_name(&self, id: &str) -> String {
        self.keys
            .get(id)
            .map_or_else(|| short(id), |k| k.name.clone())
    }

    /// Resolve `--as`: a key, or an account meaning every key this device made for it. Comma
    /// separated.
    pub fn speakers(&self, spec: &str) -> Result<Vec<KeyId>, FileError> {
        let mut out: Vec<KeyId> = vec![];
        for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let found: Vec<KeyId> = if let Some(k) = self.key(part) {
                vec![k]
            } else if let Ok(a) = self.account(part) {
                self.keys
                    .iter()
                    .filter(|(_, k)| k.made_for == a)
                    .map(|(id, _)| id.clone())
                    .collect()
            } else {
                return Err(FileError(format!("no key or account named \"{part}\"")));
            };
            for k in found {
                if self.secret(&k).is_none() {
                    return Err(FileError(format!(
                        "this device does not hold {}",
                        self.key_name(&k)
                    )));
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
                for v in [&l.use_, &l.sensitive, &l.amend, &l.veto, &l.recovery] {
                    walk(v, &mut next);
                }
                for g in &l.grants {
                    walk(&g.holder, &mut next);
                }
                todo.extend(next);
            }
        }
        found.sort();
        found
            .into_iter()
            .filter_map(|a| self.world.law(&a).map(|l| (a, l.revision)))
            .collect()
    }

    fn evidence_path(&self) -> PathBuf {
        self.dir.join("evidence.jsonl")
    }

    /// The log's complete lines, and a last line left unfinished by a crash, if any. A missing
    /// log is empty; any other read error is an error, never an empty log.
    fn evidence_lines(&self) -> Result<(Vec<String>, bool), FileError> {
        let text = match fs::read(self.evidence_path()) {
            Ok(b) => {
                String::from_utf8(b).map_err(|_| FileError("evidence.jsonl is not UTF-8".into()))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(FileError(format!("cannot read evidence.jsonl: {e}"))),
        };
        let unfinished = !text.is_empty() && !text.ends_with('\n');
        let mut lines: Vec<String> = text.split('\n').map(str::to_owned).collect();
        lines.pop(); // what follows the last newline: empty, or the unfinished line
        if lines.iter().any(|l| l.trim().is_empty()) {
            return Err(FileError("evidence.jsonl has an empty line".into()));
        }
        Ok((lines, unfinished))
    }

    fn read_entry(l: &str) -> Result<LogLine, FileError> {
        let j = parse_json(l)?;
        let (e, sigs) = Entry::from_json(&j)
            .ok_or_else(|| FileError(format!("unreadable evidence line: {l}")))?;
        Ok((e, sigs, evidence::line_digest(&j)))
    }

    /// Every entry, with its entry signatures and the digest of its line.
    pub fn evidence(&self) -> Result<Vec<LogLine>, FileError> {
        let (lines, unfinished) = self.evidence_lines()?;
        if unfinished {
            return Err(FileError(
                "the last evidence line is unfinished: run any writing law command to clear it"
                    .into(),
            ));
        }
        lines.iter().map(|l| Self::read_entry(l)).collect()
    }

    fn rewrite_log(&self, lines: &[String]) -> Result<(), FileError> {
        let tmp = self.dir.join("evidence.jsonl.tmp");
        let mut f = fs::File::create(&tmp).map_err(io)?;
        for l in lines {
            writeln!(f, "{l}").map_err(io)?;
        }
        f.sync_all().map_err(io)?;
        fs::rename(tmp, self.evidence_path()).map_err(io)
    }

    /// Finish or undo an act a crash left half done. world.json is the commit point: an act took
    /// effect exactly when world.json names its entry as the head. Call it holding the lock.
    /// Returns what it did, if anything.
    pub fn recover(&mut self) -> Result<Option<String>, FileError> {
        let next = self.dir.join("world.json.next");
        let (lines, unfinished) = self.evidence_lines()?;
        let n = self.head.0 as usize;
        let note = if unfinished && lines.len() == n {
            self.rewrite_log(&lines)?;
            Some("an interrupted act left half a line of evidence; it never took effect and was removed".to_owned())
        } else if !unfinished && lines.len() == n + 1 {
            let (_, _, d) = Self::read_entry(&lines[n])?;
            let staged = fs::read_to_string(&next)
                .ok()
                .and_then(|t| parse_json(&t).ok());
            let finished = staged.is_some_and(|j| {
                j["evidence"]["count"].as_u64() == Some(n as u64 + 1)
                    && j["evidence"]["head"].as_str() == Some(&d)
            });
            if finished {
                fs::rename(&next, Self::path_world(&self.dir)).map_err(io)?;
                *self = Self::open(&self.dir)?;
                Some(format!(
                    "finished an act that was interrupted after its evidence (#{}) was written",
                    n + 1
                ))
            } else {
                self.rewrite_log(&lines[..n])?;
                Some(format!(
                    "an interrupted act (evidence #{}) never took effect; its entry was removed",
                    n + 1
                ))
            }
        } else if !unfinished && lines.len() == n {
            None
        } else {
            return Err(FileError(format!("evidence.jsonl holds {} entries but world.json records {n}: the log was cut or extended", lines.len())));
        };
        let _ = fs::remove_file(next);
        Ok(note)
    }

    /// Sign the statement with each key. Every key must be on this device: a receipt never
    /// names less authority than was used.
    pub fn sign(
        &self,
        statement: &Statement,
        keys: &[KeyId],
    ) -> Result<Vec<(KeyId, String)>, FileError> {
        keys.iter()
            .map(|k| {
                let sk = self.secret(k).ok_or_else(|| {
                    FileError(format!(
                        "this device does not hold key {} ({})",
                        self.key_name(k),
                        short(k)
                    ))
                })?;
                Ok((k.clone(), evidence::sign(&sk, statement)))
            })
            .collect()
    }

    /// Record an act made at `at` and save the world, as one step. The log is checked first.
    /// The new world, naming the new entry as the evidence head, is written beside the old; the
    /// entry is appended; then the new world is renamed into place. A crash in between is
    /// finished or undone by `recover`.
    pub fn commit(
        &mut self,
        at: u64,
        statement: Statement,
        signatures: Vec<(KeyId, String)>,
        permitted: bool,
        because: String,
    ) -> Result<Entry, FileError> {
        if signatures.is_empty() {
            return Err(FileError("no key signed this act".into()));
        }
        let (count, prev) = self.verify_evidence()?;
        let e = Entry {
            seq: count as u64 + 1,
            prev,
            at,
            statement,
            signatures,
            permitted,
            because,
        };
        let entry_sigs = e
            .signatures
            .iter()
            .map(|(k, _)| {
                self.secret(k)
                    .map(|sk| (k.clone(), e.sign_entry(&sk)))
                    .ok_or_else(|| FileError(format!("this device does not hold key {}", short(k))))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let line = e.to_json(&entry_sigs);
        let old_head = std::mem::replace(&mut self.head, (e.seq, evidence::line_digest(&line)));
        let staged = self.world_text();
        self.head = old_head.clone();
        let tmp = self.dir.join("world.json.next");
        let mut w = fs::File::create(&tmp).map_err(io)?;
        w.write_all((staged? + "\n").as_bytes()).map_err(io)?;
        w.sync_all().map_err(io)?;
        let mut f = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.evidence_path())
            .map_err(io)?;
        writeln!(f, "{line}").map_err(io)?;
        f.sync_all().map_err(io)?;
        fs::rename(tmp, Self::path_world(&self.dir)).map_err(io)?;
        if let Ok(d) = fs::File::open(&self.dir) {
            let _ = d.sync_all();
        }
        self.head = (e.seq, evidence::line_digest(&line));
        Ok(e)
    }

    /// Check every entry: the log is exactly what world.json records (its length and head), the
    /// chain is unbroken, every entry is signed, and every signature, over the statement and
    /// over the whole entry, is genuine for its registered key.
    pub fn verify_evidence(&self) -> Result<(usize, String), FileError> {
        let (lines, unfinished) = self.evidence_lines()?;
        if unfinished || lines.len() == self.head.0 as usize + 1 {
            return Err(FileError(
                "an act was interrupted: run any writing law command to finish or undo it".into(),
            ));
        }
        let log = self.evidence()?;
        let mut prev = zero();
        for (e, entry_sigs, d) in &log {
            if e.prev != prev {
                return Err(FileError(format!("entry {}: chain broken", e.seq)));
            }
            if e.signatures.is_empty() || entry_sigs.len() != e.signatures.len() {
                return Err(FileError(format!(
                    "entry {}: not signed by every key it names",
                    e.seq
                )));
            }
            for ((k, sig), (k2, esig)) in e.signatures.iter().zip(entry_sigs) {
                let Some(info) = self.keys.get(k) else {
                    return Err(FileError(format!(
                        "entry {}: unknown key {}",
                        e.seq,
                        short(k)
                    )));
                };
                if k != k2
                    || key_id(&info.public) != *k
                    || !evidence::verify(&info.public, &e.statement, sig)
                    || !e.verify_entry(&info.public, esig)
                {
                    return Err(FileError(format!(
                        "entry {}: a signature by {} does not verify",
                        e.seq, info.name
                    )));
                }
            }
            prev = d.clone();
        }
        if (log.len() as u64, &prev) != (self.head.0, &self.head.1) {
            return Err(FileError(format!("evidence.jsonl holds {} entries but world.json records {}: the log was cut, extended or replaced", log.len(), self.head.0)));
        }
        Ok((log.len(), prev))
    }

    /// The signed entry that recorded a waiting proposal, checked against the proposal: same
    /// target, same law, same keys, same time, same revision, and permitted.
    pub fn check_proposal(&self, p: &Proposal) -> Result<(), FileError> {
        let seq = *self
            .proposed_in
            .get(&p.target)
            .ok_or_else(|| FileError("the proposal names no evidence entry".into()))?;
        self.verify_evidence()?;
        let log = self.evidence()?;
        let (e, _, _) = log
            .get((seq as usize).wrapping_sub(1))
            .ok_or_else(|| FileError(format!("the proposal's evidence #{seq} is missing")))?;
        let mut signed: Vec<&KeyId> = e.signatures.iter().map(|(k, _)| k).collect();
        let mut claimed: Vec<&KeyId> = p.keys.iter().collect();
        signed.sort();
        claimed.sort();
        let ok = e.permitted
            && e.statement.target == p.target
            && e.statement.what == crate::model::What::Amend(evidence::law_digest(&p.new_law))
            && e.at == p.made_at
            && e.statement
                .seen
                .iter()
                .any(|(a, r)| *a == p.target && *r == p.revision)
            && signed == claimed;
        if ok {
            Ok(())
        } else {
            Err(FileError(format!(
                "the waiting proposal does not match its signed evidence #{seq}"
            )))
        }
    }

    /// Hold the world for one command, so two commands cannot lose each other's change.
    pub fn lock(dir: &Path) -> Result<Lock, FileError> {
        let path = dir.join("lock");
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => Ok(Lock(path)),
            Err(_) => Err(FileError(format!(
                "another law command holds {} (remove it if none is running)",
                path.display()
            ))),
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
