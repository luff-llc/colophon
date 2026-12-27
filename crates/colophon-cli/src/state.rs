//! What a member keeps between runs, and the one place it is written.
//!
//! - [`KeyFile`]: the member's secrets, mode 0600, written once at `join`.
//! - [`MemberFile`]: the request the member made and whether it has joined.
//! - [`StateFile`]: the engine's sealed saved state together with the tool-receipt ledger and
//!   what the last sync learned. It is replaced whole ([`commit`]): a sibling file synchronised
//!   and renamed into place, so the saved state and the ledger never disagree on disk.
//!
//! Order everywhere: records go to the replica first, then [`commit`], then anything is
//! published to a home.
use crate::dir::{MemberDir, HELD_OFF_FILE, KEY_FILE, MEMBER_FILE, REFUSED_FILE, STATE_FILE};
use crate::error::{CliError, CliResult};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_core::v05::account::ToolLedgerEntry;
use colophon_core::v05::engine::exchange::BUSY_LONGEST_MS;
use colophon_core::v05::engine::offer::RefusedChange;
use colophon_core::v05::engine::Saved;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use zeroize::{Zeroize, Zeroizing};

const KEY_FORMAT: &str = "colophon-cli/key/1";
/// A key file holding two P-256 scalars instead of a seed: a key moved from the JavaScript CLI.
const KEY_FORMAT_SCALARS: &str = "colophon-cli/key/2";
const MEMBER_FORMAT: &str = "colophon-cli/member/1";
const STATE_FORMAT: &str = "colophon-cli/state/1";

/// Two private scalars, the signing key's then the agreement key's.
pub type ScalarPair = (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

/// The member's secrets: the seed of its software identity (§7.5) and the key that seals its
/// saved state. Never printed: `Debug` shows nothing of either.
pub struct KeyFile {
    /// The identity seed. Unused when `scalars` is set.
    pub seed: Zeroizing<[u8; 32]>,
    /// The sealing key for saved state.
    pub seal: Zeroizing<[u8; 32]>,
    /// The signing and agreement scalars of a key not made from a seed (`colophon migrate`).
    pub scalars: Option<ScalarPair>,
}
impl std::fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyFile(..)")
    }
}

#[derive(Serialize, Deserialize)]
struct KeyJson {
    format: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    seed: String,
    seal: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    signing: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    agreement: String,
}

fn secret32(text: &str) -> CliResult<Zeroizing<[u8; 32]>> {
    let mut bytes = Zeroizing::new(
        STANDARD
            .decode(text)
            .map_err(|_| CliError::local("the key file is damaged"))?,
    );
    if bytes.len() != 32 {
        return Err(CliError::local("the key file is damaged"));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(out)
}

impl KeyFile {
    /// Fresh secrets from the system's entropy.
    pub fn generate() -> CliResult<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        let mut seal = Zeroizing::new([0u8; 32]);
        crate::host::fill_random(&mut seed[..])?;
        crate::host::fill_random(&mut seal[..])?;
        Ok(Self {
            seed,
            seal,
            scalars: None,
        })
    }
    /// A key moved from elsewhere: its two scalars and a fresh sealing key.
    pub fn from_scalars(signing: &[u8; 32], agreement: &[u8; 32]) -> CliResult<Self> {
        let mut seal = Zeroizing::new([0u8; 32]);
        crate::host::fill_random(&mut seal[..])?;
        Ok(Self {
            seed: Zeroizing::new([0u8; 32]),
            seal,
            scalars: Some((Zeroizing::new(*signing), Zeroizing::new(*agreement))),
        })
    }
    /// Read the key file; refused unless only this user can read it.
    pub fn load(dir: &MemberDir) -> CliResult<Self> {
        let mut raw = Zeroizing::new(
            dir.open(false)?
                .read(KEY_FILE, 4_096)?
                .ok_or_else(|| CliError::local("this member has no key"))?,
        );
        let mut parsed: KeyJson =
            serde_json::from_slice(&raw).map_err(|_| CliError::local("the key file is damaged"))?;
        raw.zeroize();
        let out = match parsed.format.as_str() {
            KEY_FORMAT => Self {
                seed: secret32(&parsed.seed)?,
                seal: secret32(&parsed.seal)?,
                scalars: None,
            },
            KEY_FORMAT_SCALARS => Self {
                seed: Zeroizing::new([0u8; 32]),
                seal: secret32(&parsed.seal)?,
                scalars: Some((secret32(&parsed.signing)?, secret32(&parsed.agreement)?)),
            },
            _ => return Err(CliError::local("the key file is of an unknown format")),
        };
        parsed.seed.zeroize();
        parsed.seal.zeroize();
        parsed.signing.zeroize();
        parsed.agreement.zeroize();
        Ok(out)
    }
    /// Write the key file, mode 0600. It is written once; an existing one is never replaced.
    pub fn create(&self, dir: &MemberDir) -> CliResult<()> {
        let mut text = Zeroizing::new(
            serde_json::to_vec(&match &self.scalars {
                None => KeyJson {
                    format: KEY_FORMAT.into(),
                    seed: STANDARD.encode(&self.seed[..]),
                    seal: STANDARD.encode(&self.seal[..]),
                    signing: String::new(),
                    agreement: String::new(),
                },
                Some((signing, agreement)) => KeyJson {
                    format: KEY_FORMAT_SCALARS.into(),
                    seed: String::new(),
                    seal: STANDARD.encode(&self.seal[..]),
                    signing: STANDARD.encode(&signing[..]),
                    agreement: STANDARD.encode(&agreement[..]),
                },
            })
            .map_err(|e| CliError::local(e.to_string()))?,
        );
        let r = dir.open(true).and_then(|d| d.create_new(KEY_FILE, &text));
        text.zeroize();
        r
    }
}

/// The request a member made, and where it stands.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberFile {
    /// `colophon-cli/member/1`.
    pub format: String,
    /// The member's name on this machine.
    pub name: String,
    /// The account's ID.
    pub account: String,
    /// The home's base URL.
    pub home: String,
    /// The invite's head: the entry the member was given, `(seq, body digest)`.
    pub seq: u64,
    /// See `seq`.
    pub head: String,
    /// The label the person sees.
    pub label: String,
    /// The member ID (the key ID of the signing key).
    pub member: String,
    /// The terms asked for.
    pub terms: Value,
    /// The namespaces the terms name: the replica's read scope.
    pub namespaces: Vec<String>,
    /// The signed request envelope, base64.
    pub request: String,
    /// Admitted, and its history verified at the invite's head.
    pub joined: bool,
    /// When the request was made.
    pub created_ms: i64,
    /// The account and head came from an invite. Unpinned, they were taken from the home on
    /// first use and are confirmed only by the approving device's pairing check.
    #[serde(default)]
    pub pinned: bool,
    /// The owner's controller key opens the account through its own sealed slot.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub controller: bool,
}

impl MemberFile {
    /// Whom the engine opens the library as.
    pub(crate) fn identity(&self) -> colophon_core::v05::account::Identity {
        use colophon_core::v05::account::Identity;
        if self.controller {
            Identity::Controller(self.member.clone())
        } else {
            Identity::Member(self.member.clone())
        }
    }
    /// A new member file.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: &str,
        account: &str,
        home: &str,
        (seq, head): (u64, &str),
        label: &str,
        member: &str,
        terms: Value,
        request: &[u8],
        created_ms: i64,
    ) -> Self {
        let namespaces = terms["records"]
            .as_array()
            .map(|r| {
                r.iter()
                    .filter_map(|e| e["namespace"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            format: MEMBER_FORMAT.into(),
            name: name.into(),
            account: account.into(),
            home: home.into(),
            seq,
            head: head.into(),
            label: label.into(),
            member: member.into(),
            terms,
            namespaces,
            request: STANDARD.encode(request),
            joined: false,
            created_ms,
            pinned: false,
            controller: false,
        }
    }
    /// The request envelope's bytes.
    pub fn request_bytes(&self) -> CliResult<Vec<u8>> {
        STANDARD
            .decode(&self.request)
            .map_err(|_| CliError::local("member.json is damaged"))
    }
    /// Read `member.json`.
    pub fn load(dir: &MemberDir) -> CliResult<Self> {
        let bytes = dir
            .open(false)?
            .read(MEMBER_FILE, 1 << 20)?
            .ok_or_else(|| CliError::local("member.json is missing"))?;
        let m: Self = serde_json::from_slice(&bytes)
            .map_err(|_| CliError::local("member.json is damaged"))?;
        if m.format != MEMBER_FORMAT || m.account != dir.account || m.name != dir.name {
            return Err(CliError::local("member.json does not belong here"));
        }
        Ok(m)
    }
    /// Write `member.json`.
    pub fn store(&self, dir: &MemberDir) -> CliResult<()> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| CliError::local(e.to_string()))?;
        dir.open(true)?.write_atomic(MEMBER_FILE, &bytes)
    }
}

/// The engine's saved state, as stored.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SavedState {
    verifier: String,
    checkpoint: String,
    parts: BTreeMap<String, String>,
}
impl SavedState {
    /// From what [`colophon_core::v05::engine::Engine::save`] returned.
    pub fn of(s: &Saved) -> Self {
        Self {
            verifier: STANDARD.encode(&s.verifier),
            checkpoint: STANDARD.encode(&s.checkpoint),
            parts: s
                .parts
                .iter()
                .map(|(k, v)| (k.clone(), STANDARD.encode(v)))
                .collect(),
        }
    }
    /// Back to the engine's form; `None` when damaged (the engine then opens cold).
    pub fn to_saved(&self) -> Option<Saved> {
        let mut parts = BTreeMap::new();
        for (k, v) in &self.parts {
            parts.insert(k.clone(), STANDARD.decode(v).ok()?);
        }
        Some(Saved {
            verifier: STANDARD.decode(&self.verifier).ok()?,
            checkpoint: STANDARD.decode(&self.checkpoint).ok()?,
            parts,
            kept: Default::default(),
        })
    }
}

/// The state written as one: the engine's saved state, the receipt ledger, and what the last
/// sync learned of this member's standing.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StateFile {
    /// `colophon-cli/state/1`.
    pub format: String,
    /// The engine's sealed state.
    pub saved: Option<SavedState>,
    /// The request ledger: reservations and receipts by request ID.
    pub ledger: Vec<ToolLedgerEntry>,
    /// This member as the verified history has it, after the last sync.
    pub standing: Option<Value>,
    /// The last sync that completed.
    pub last_sync_ms: Option<i64>,
    /// The home asked us not to call before then.
    pub backoff_until_ms: Option<i64>,
    /// Since when this version can't read what a newer one wrote to the library; none while it follows.
    #[serde(default)]
    pub not_following_ms: Option<i64>,
    /// The newest change `colophon changes` has shown (spec §17.5's marker).
    #[serde(default)]
    pub shown_seq: u64,
    /// The changes that came second the person has answered (`Account::answer_came_second`).
    #[serde(default)]
    pub answered_second: std::collections::BTreeSet<String>,
    /// How many times a home brought changes of each part, whichever command fetched them (`colophon sync --watch`).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub arrived: std::collections::BTreeMap<String, u64>,
}

impl StateFile {
    /// The time the home asked to be left alone until, while that is ahead. One further ahead than any home is waited for
    /// is from before a clock correction, and counts no more.
    pub fn waits_until(&self, now: i64) -> Option<i64> {
        self.backoff_until_ms.filter(|until| (1..=BUSY_LONGEST_MS).contains(&until.saturating_sub(now)))
    }
}

/// Refused changes a key or device remembers, the newest.
const REFUSED_KEPT: usize = 64;

/// The changes of this key or device that a home refused, oldest first. A home can have one all the same. They have a
/// file of their own, because whichever key or device here learns of one tells it. It is a note for telling the person, not a record:
/// only the newest are kept, and nothing is decided by it.
pub fn refused_changes(dir: &MemberDir) -> CliResult<Vec<RefusedChange>> {
    let Some(bytes) = dir.open(false)?.read(REFUSED_FILE, 1 << 20)? else { return Ok(Vec::new()) };
    serde_json::from_slice(&bytes).map_err(|_| CliError::local("refused.json is damaged"))
}

/// Replace them.
pub fn keep_refused_changes(dir: &MemberDir, changes: &[RefusedChange]) -> CliResult<()> {
    let newest = &changes[changes.len().saturating_sub(REFUSED_KEPT)..];
    let bytes = serde_json::to_vec(newest).map_err(|e| CliError::local(e.to_string()))?;
    dir.open(true)?.write_atomic(REFUSED_FILE, &bytes)
}

/// Changes this key makes by itself, that a home refused. They are not made again until the library changes or the time
/// is over: a home that refuses them for good would otherwise get a new one with every sync.
#[derive(Serialize, Deserialize)]
pub struct HeldOff {
    /// The library's newest entry when it was refused.
    pub head: String,
    /// When it is tried again all the same.
    pub until_ms: i64,
}

/// What [`hold_off`] kept, if anything. A damaged note is none: it only saves a request.
pub fn held_off(dir: &MemberDir) -> CliResult<Option<HeldOff>> {
    let Some(bytes) = dir.open(false)?.read(HELD_OFF_FILE, 1 << 16)? else { return Ok(None) };
    Ok(serde_json::from_slice(&bytes).ok())
}

/// Replace it.
pub fn hold_off(dir: &MemberDir, held: &HeldOff) -> CliResult<()> {
    let bytes = serde_json::to_vec(held).map_err(|e| CliError::local(e.to_string()))?;
    dir.open(true)?.write_atomic(HELD_OFF_FILE, &bytes)
}

/// Read the state file; none yet is an empty state.
pub fn load(dir: &MemberDir) -> CliResult<StateFile> {
    match dir.open(false)?.read(STATE_FILE, 1 << 30)? {
        Some(bytes) => {
            let s: StateFile = serde_json::from_slice(&bytes)
                .map_err(|_| CliError::local("state.json is damaged"))?;
            if s.format != STATE_FORMAT {
                return Err(CliError::local("state.json is of an unknown format"));
            }
            Ok(s)
        }
        None => Ok(StateFile {
            format: STATE_FORMAT.into(),
            ..Default::default()
        }),
    }
}

/// Replace the state file whole.
pub fn commit(dir: &MemberDir, state: &StateFile) -> CliResult<()> {
    let mut s = state.clone();
    s.format = STATE_FORMAT.into();
    let bytes = serde_json::to_vec(&s).map_err(|e| CliError::local(e.to_string()))?;
    dir.open(true)?.write_atomic(STATE_FILE, &bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::dir::MemberDir;
    use colophon_core::v05::account::{CallResult, ToolLedgerState};

    #[test]
    fn keys_round_trip_privately_and_are_never_replaced() {
        let root = std::env::temp_dir().join(format!("colophon-cli-keys-{}", std::process::id()));
        let d = MemberDir::new(&root, &"a".repeat(64), "k").unwrap();
        d.open(true).unwrap();
        let k = KeyFile::generate().unwrap();
        assert_ne!(*k.seed, *k.seal);
        assert_eq!(format!("{k:?}"), "KeyFile(..)");
        k.create(&d).unwrap();
        assert!(k.create(&d).is_err());
        let back = KeyFile::load(&d).unwrap();
        assert_eq!(*back.seed, *k.seed);
        assert_eq!(*back.seal, *k.seal);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn state_and_ledger_are_written_together() {
        let root = std::env::temp_dir().join(format!("colophon-cli-state-{}", std::process::id()));
        let d = MemberDir::new(&root, &"b".repeat(64), "s").unwrap();
        d.open(true).unwrap();
        let empty = load(&d).unwrap();
        assert!(empty.ledger.is_empty() && empty.saved.is_none());
        let mut s = empty;
        s.ledger.push(ToolLedgerEntry {
            request_id: "r-1".into(),
            digest: "0".repeat(64),
            state: ToolLedgerState::Finished {
                result: CallResult::Written {
                    namespace: "notes".into(),
                    operation: "op".into(),
                    id: None,
                },
                finished_ms: 1,
            },
        });
        s.saved = Some(SavedState::of(&Saved {
            verifier: vec![1, 2],
            checkpoint: vec![3],
            parts: [("notes".to_string(), vec![4])].into_iter().collect(),
            kept: Default::default(),
        }));
        commit(&d, &s).unwrap();
        let back = load(&d).unwrap();
        assert_eq!(back.ledger, s.ledger);
        let saved = back.saved.unwrap().to_saved().unwrap();
        assert_eq!(saved.verifier, vec![1, 2]);
        assert_eq!(saved.parts["notes"], vec![4]);
        std::fs::remove_dir_all(root).unwrap();
    }
}
