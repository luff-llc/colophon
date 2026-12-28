//! The agent host: one joined member's engine over its replica, its key, and the exchange with
//! its home. Everything a platform must do for the core and nothing the core decides
//! (docs/agent-access.md §4).
//!
//! A [`Session`] holds the member's lock for its whole life, so one process at a time begins,
//! signs, finishes and stores for a member.
use crate::dir::{lock, MemberDir, MemberLock, Replica};
use crate::error::{CliError, CliResult};
use crate::state::{self, KeyFile, MemberFile, SavedState, StateFile};
use crate::transport::{home_result, retry_after, HttpRequest, Transport};
use colophon_core::domain::{Effect, Spec};
use colophon_core::model::Outcome;
use colophon_core::v05::account::{
    CallResult, Changes, EpochSecret, PendingAction, Standing, ToolCall, ToolLedgerState,
};
use colophon_core::v05::engine::exchange::{verified_pending_path, Fault, Method, Step};
use colophon_core::v05::encoding::bounds::AUTHORITY_BODY;
use colophon_core::v05::engine::offer::OfferEnd;
use colophon_core::v05::engine::{paths, Engine, EngineOptions, RecordSource};
use colophon_core::v05::history::envelope::AuthEnvelope;
use colophon_core::v05::slots::answer_with_identity;
use colophon_core::v05::account::ListGroup;
use colophon_core::v05::readers::any_in_use;
use colophon_core::v05::suggest::ChatApp;
use colophon_core::v05::vault::SoftwareIdentity;
use colophon_core::v05::write::{SignatureResult, SigningStep};
use colophon_core::v05::Failure;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::rc::Rc;

/// Files an action makes: the path and the bytes of each.
type Stores = Vec<(String, Vec<u8>)>;

/// Steps one exchange pass may take with a home.
const MAX_STEPS: usize = 20_000;
/// How long a change that this key makes by itself is not made again after a home refused it, if the library stays as it is.
const HOLD_OFF_MS: i64 = 86_400_000;
/// Passes in one sync: repeated while a pass moves something.
const MAX_PASSES: usize = 4;
/// Times one sync starts over with the earlier homes because a later one brought records.
const MAX_ROUNDS: usize = 4;
/// Passes in one sync that each stopped at `MAX_STEPS` while still moving records: a large
/// library's first publish (40,000 podcasts are about 119,000 records, six passes). They don't
/// count toward `MAX_PASSES`; this bounds them.
const MAX_LONG_PASSES: usize = 64;

/// How one exchange pass ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PassEnd {
    /// Nothing moved: the home and this computer agree.
    Settled,
    /// Something moved; another pass may move more.
    Moved,
    /// The pass took `MAX_STEPS` steps and was still moving: the next one carries on.
    StepLimit,
}

/// Fill `buf` from the system's entropy.
pub fn fill_random(buf: &mut [u8]) -> CliResult<()> {
    getrandom::fill(buf).map_err(|e| CliError::local(format!("no system entropy: {e}")))
}

/// 32 fresh random bytes.
pub fn fresh() -> CliResult<[u8; 32]> {
    let mut b = [0u8; 32];
    fill_random(&mut b)?;
    Ok(b)
}

/// Asks the person a yes-or-no question and returns the answer. Shared: a change deep in a
/// command asks too, when it would leave someone behind.
pub type Confirm = Rc<RefCell<dyn FnMut(&str) -> bool>>;

/// Asks the person for one line (pasted from another device) and returns it; none when there
/// is no terminal or nothing was given.
pub type Answer = Box<dyn FnMut(&str) -> Option<String>>;

/// What a command runs with: where members are kept, the network, the clock, a way to wait and
/// a place for diagnostics. Tests replace each.
pub struct Env {
    /// The members' root.
    pub root: PathBuf,
    /// The transport to homes.
    pub transport: Box<dyn Transport>,
    /// Milliseconds since the Unix epoch.
    pub clock: Box<dyn Fn() -> i64>,
    /// Wait this many milliseconds.
    pub sleep: Box<dyn FnMut(u64)>,
    /// A diagnostic line for a person (standard error).
    pub diag: Box<dyn FnMut(&str)>,
    /// Ask the person a yes-or-no question on the terminal; none when there is no terminal.
    pub confirm: Option<Confirm>,
    /// Ask the person for a line pasted from another device; none when there is no terminal.
    pub answer: Option<Answer>,
    /// The keys here that a person touches.
    pub touch: Box<dyn crate::touch::Touch>,
}

impl Env {
    /// The environment of a process: members kept under `root`, HTTPS to homes (plain HTTP to
    /// this machine only with `COLOPHON_ALLOW_LOOPBACK_HTTP=1`), the system clock, standard
    /// error for diagnostics, and, when `interactive` and both standard input and standard
    /// error are a terminal, questions asked there.
    pub fn process(root: PathBuf, interactive: bool) -> Self {
        use std::io::IsTerminal;
        let loopback = std::env::var("COLOPHON_ALLOW_LOOPBACK_HTTP").is_ok_and(|v| v == "1");
        let terminal = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
        // A test home on this machine with its own certificate authority: its root, trusted for
        // this machine's homes only. A root that can't be read stops the command rather than
        // falling back to the platform's store unseen.
        let transport = match std::env::var_os("COLOPHON_LOOPBACK_ROOT_PEM") {
            Some(path) => std::fs::read(&path)
                .map_err(|e| e.to_string())
                .and_then(|pem| crate::transport::HttpTransport::with_loopback_roots(loopback, &pem))
                .unwrap_or_else(|e| {
                    eprintln!("COLOPHON_LOOPBACK_ROOT_PEM: {e}");
                    std::process::exit(2)
                }),
            None => crate::transport::HttpTransport::new(loopback),
        };
        Self {
            root,
            transport: Box::new(transport),
            clock: Box::new(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis() as i64)
            }),
            sleep: Box::new(|ms| std::thread::sleep(std::time::Duration::from_millis(ms))),
            diag: Box::new(|line| eprintln!("{}", crate::words::plain(line))),
            confirm: (interactive && terminal).then(|| -> Confirm {
                Rc::new(RefCell::new(|question: &str| {
                    eprint!("{}", crate::words::plain(question));
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line).is_ok()
                        && matches!(line.trim(), "y" | "Y" | "yes" | "Yes")
                }))
            }),
            answer: terminal.then(|| -> Answer {
                Box::new(|prompt| {
                    eprint!("{}", crate::words::plain(prompt));
                    let mut line = String::new();
                    std::io::stdin().read_line(&mut line).ok()?;
                    let line = line.trim().to_string();
                    (!line.is_empty()).then_some(line)
                })
            }),
            touch: Box::new(crate::touch::ThisComputer::default()),
        }
    }
    /// Now, in milliseconds.
    pub fn now(&self) -> i64 {
        (self.clock)()
    }
    /// Say something on standard error.
    pub fn say(&mut self, line: &str) {
        (self.diag)(&crate::words::plain(line))
    }
    /// Send a request; a transport failure is [`CliError::Transport`].
    pub fn send(
        &mut self,
        req: &HttpRequest,
    ) -> CliResult<colophon_core::v05::engine::exchange::Response> {
        self.transport.send(req).map_err(CliError::transport)
    }
}

/// The software identity expanded from the member's seed (§7.5).
pub fn identity_of(key: &KeyFile) -> CliResult<SoftwareIdentity> {
    match &key.scalars {
        Some((signing, agreement)) => SoftwareIdentity::from_scalars(signing, agreement),
        None => SoftwareIdentity::from_seed(&key.seed),
    }
    .map_err(|e| CliError::local(format!("the member key is unusable: {e:?}")))
}

thread_local! {
    static PREVIEW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// While it lives, this thread runs a preview (`--dry-run`): a sync reads nothing from a home
/// and publishes nothing, and nothing is stored. The one thing signed is a call that reads this
/// member's home (`GET`: the requests waiting there), which leaves nothing behind on either side.
/// A preview shows this computer's copy of the library.
pub struct Preview(bool);

impl Preview {
    /// Start a preview on this thread when `on`; the earlier state comes back when it drops.
    pub fn begin(on: bool) -> Self {
        Preview(PREVIEW.with(|p| p.replace(on)))
    }
    /// Whether this thread is running a preview.
    pub fn active() -> bool {
        PREVIEW.with(|p| p.get())
    }
}

impl Drop for Preview {
    fn drop(&mut self) {
        PREVIEW.with(|p| p.set(self.0));
    }
}

thread_local! {
    static READING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// While it lives, this thread runs a command that only reads: a sync catches up (and sends
/// what an earlier command already saved here) without upkeep, no change to the library is
/// signed, and a key that was just let in is not taken up. `sync` does those.
pub struct Reading(bool);

impl Reading {
    /// Only read on this thread when `on`; the earlier state comes back when it drops.
    pub fn begin(on: bool) -> Self {
        Reading(READING.with(|r| r.replace(on)))
    }
    /// Whether this thread only reads.
    pub fn active() -> bool {
        READING.with(|r| r.get())
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        READING.with(|r| r.set(self.0));
    }
}

fn preview_refused() -> CliError {
    CliError::refused(
        "preview",
        "a dry run changes nothing: run it again without --dry-run to make the change",
    )
}

/// Sign steps that the member key must sign, raw. A step for any other signer, or one that
/// needs a passkey assertion, is refused: this host holds no other key.
pub fn sign_steps(id: &SoftwareIdentity, steps: &[SigningStep]) -> CliResult<Vec<SignatureResult>> {
    let me = id.id();
    steps
        .iter()
        .map(|s| {
            if s.signer() != me || s.challenge().is_some() {
                return Err(CliError::local(
                    "the library asked for a signature this key cannot give",
                ));
            }
            Ok(SignatureResult {
                signature: id.sign(s.body()).to_vec(),
                assertion: None,
            })
        })
        .collect()
}

/// A summary of one sync.
#[derive(Debug, Default, Clone)]
pub struct Synced {
    /// Objects stored from the home.
    pub stored: usize,
    /// How many times records from a home changed a namespace.
    records: usize,
    /// Namespaces whose folds changed.
    pub changed: Vec<String>,
    /// What the homes did that was not followed, in words.
    pub faults: Vec<String>,
    /// Deferred authority uploads, which leave the rest of the pass available, and what waits on an update.
    pub warnings: Vec<String>,
    /// Whether a home left one of our uploads for a later sync.
    pub deferred: bool,
    /// The local stop's update message, when this account cannot run an exchange.
    pub stopped: Option<String>,
    /// What upkeep did, or left out, in words.
    pub upkeep: Vec<String>,
    /// The first of those that means the sync did not do its work: a sync with one fails.
    pub failure: Option<CliError>,
}

/// A joined member, opened: its lock, key, engine and state.
pub struct Session {
    /// The member's directory.
    pub dir: MemberDir,
    /// Its member file.
    pub member: MemberFile,
    /// Its state file, as last committed.
    pub state: StateFile,
    /// The engine over the replica.
    pub engine: Engine<Replica>,
    replica: Replica,
    identity: SoftwareIdentity,
    seal_nonce: [u8; 32],
    /// None in a trial, which the session it was made from outlives.
    lock: Option<MemberLock>,
    /// What opening it found, for the next sync to say.
    unsaid: Vec<String>,
    /// What this program calls itself to a home that keeps readers.
    app: &'static str,
    /// When this session last said on standard error that it can't follow the library.
    said_behind_ms: Option<i64>,
    /// Upkeep that is due was named already.
    said_upkeep: bool,
    /// What a server last said of its own work that failed, until that work is done.
    said_put_off: Option<String>,
}

/// The name of this program run as a command, and as an MCP server.
pub(crate) const APP: &str = "colophon CLI";
/// See [`APP`]: it stays open, so a home sees it apart from the command that comes and goes.
pub(crate) const MCP_APP: &str = "colophon MCP server";
/// How often a server that can't follow the library repeats that on standard error.
const SAY_BEHIND_MS: i64 = 3_600_000;

/// What one key of a library on this computer has of its changes holds for the others here at once: a device writes
/// nothing for someone the person has just removed, and the library's key learns of a close, which a home tells
/// members alone. An entry is taken only where it goes on from one this folder has, since the other can be behind, or
/// on a change that came second, and where it stands ([`standing_here`]). The answer is what to say of a folder that
/// can't be read, which holds up no other.
fn take_changes_here(dir: &MemberDir, member: &MemberFile, replica: &Replica, now: i64) -> CliResult<Vec<String>> {
    let mut said = Vec::new();
    for other in crate::dir::list_members(&dir.root)? {
        if other.account != dir.account || other.name == dir.name || !MemberFile::load(&other).is_ok_and(|m| m.joined) {
            continue;
        }
        match newer_in(&other, replica).and_then(|newer| standing_here(member, replica, newer, now)) {
            Ok(stores) if stores.is_empty() => {}
            Ok(stores) => replica.store_together(&stores)?,
            Err(error) => said.push(format!(
                "Skipping what \"{}\" on this computer has of the library's changes: {}",
                other.name,
                error.detail()
            )),
        }
    }
    Ok(said)
}

fn authority_seq(path: &str) -> Option<u64> {
    match paths::classify(path) {
        Some(paths::Kind::Authority(seq)) => Some(seq),
        _ => None,
    }
}

/// The entries in the folder `other` that say they go on from the newest here, and what waits beside them. Nothing in
/// them is checked yet.
fn newer_in(other: &MemberDir, replica: &Replica) -> CliResult<Stores> {
    let entry = |bytes: &[u8]| {
        let envelope = AuthEnvelope::parse(bytes, AUTHORITY_BODY, 2 * AUTHORITY_BODY, false).ok()?;
        Some((envelope.digest, envelope.value["previous"].as_str().map(String::from)))
    };
    let read = |from: &Replica, path: &str| from.read(path).map_err(|e| CliError::local(e.0));
    let here = replica.listing()?;
    let last = here.iter().filter_map(|p| authority_seq(p)).max().unwrap_or(0);
    let theirs = Replica::snapshot(other)?;
    let listing = theirs.listing()?;
    let mut newer: Vec<(u64, &String)> = listing.iter().filter_map(|p| Some((authority_seq(p)?, p))).collect();
    newer.retain(|(at, _)| *at > last);
    newer.sort();
    let mut stores = Vec::new();
    if newer.is_empty() {
        return Ok(stores);
    }
    let mut joins = BTreeSet::new();
    for path in here.iter().filter(|p| authority_seq(p) == Some(last)) {
        joins.extend(entry(&read(replica, path)?).map(|(digest, _)| digest));
    }
    for (_, path) in newer {
        let bytes = read(&theirs, path)?;
        if let Some((digest, Some(previous))) = entry(&bytes) {
            if joins.contains(&previous) {
                joins.insert(digest);
                stores.push((path.clone(), bytes));
            }
        }
    }
    if !stores.is_empty() {
        // What a change waited on, and which homes recorded it, are files beside it.
        let beside = |p: &&String| matches!(paths::classify(p), Some(paths::Kind::Pending | paths::Kind::Receipt));
        for path in listing.iter().filter(beside).filter(|p| here.binary_search(p).is_err()) {
            stores.push((path.clone(), read(&theirs, path)?));
        }
    }
    Ok(stores)
}

/// Of `stores`, what stands in the library as this folder has it, judged as what a home sends is: the engine reads
/// them beside this folder's own files, and nothing is stored before. An entry that isn't signed right, or that lost to
/// another, is left out, and so is a file beside them that doesn't verify.
fn standing_here(member: &MemberFile, replica: &Replica, stores: Stores, now: i64) -> CliResult<Stores> {
    if stores.is_empty() {
        return Ok(stores);
    }
    let trial = replica.trial();
    trial.store(&stores)?;
    let mut listing = trial.listing()?;
    listing.retain(|path| {
        use paths::Kind::{Authority, Head, Pending, Receipt};
        matches!(paths::classify(path), Some(Authority(_) | Head | Pending | Receipt))
    });
    // Nothing of this engine is kept, so the key that would seal its state is one nobody has.
    let mut options = EngineOptions::new(&member.account, fresh()?);
    options.modules = crate::modules();
    let mut engine = Engine::open_owned(trial, listing, member.identity(), options, None, now)?;
    engine.load()?;
    let account = engine.account();
    let stands = |path: &str, bytes: &Vec<u8>| match authority_seq(path) {
        Some(_) => AuthEnvelope::parse(bytes, AUTHORITY_BODY, 2 * AUTHORITY_BODY, false)
            .is_ok_and(|entry| account.branch_digests().contains(&entry.digest)),
        None => {
            account.objects().pending.binary_search(bytes).is_ok()
                && verified_pending_path(bytes).as_deref() == Some(path)
        }
    };
    Ok(stores.into_iter().filter(|(path, bytes)| stands(path, bytes)).collect())
}

/// The keys of one library that are kept in this folder. This program is what calls with each of them, and no other opens
/// the folder.
fn keys_here(dir: &MemberDir) -> Vec<String> {
    let all = crate::dir::list_members(&dir.root).unwrap_or_default();
    let mine = all.iter().filter(|d| d.account == dir.account && KeyFile::load(d).is_ok());
    mine.filter_map(|d| Some(MemberFile::load(d).ok()?.member)).collect()
}

/// The engine over a member's replica, unlocked for the parts its file names.
fn open_engine(
    replica: &Replica,
    member: &MemberFile,
    identity: &SoftwareIdentity,
    seal: [u8; 32],
    state: &StateFile,
    app: &str,
    now: i64,
) -> CliResult<Engine<Replica>> {
    let mut options = EngineOptions::new(&member.account, seal);
    options.modules = crate::modules();
    options.namespaces = member.namespaces.clone();
    let saved = state.saved.as_ref().and_then(SavedState::to_saved);
    let mut engine =
        Engine::open_owned(replica.clone(), replica.listing()?, member.identity(), options, saved, now)?;
    engine.set_app(app, env!("CARGO_PKG_VERSION"));
    // Each key here has files of its own: none lies on what an earlier one left.
    engine.keep_unsent_of([]);
    engine.answer_came_second(state.answered_second.iter().cloned());
    if member.controller {
        // A limited approver lets others in and opens nothing itself. A key that another device removed opens nothing
        // any more: what is asked of it says so, and what only reads goes through this computer's device.
        let account = engine.account();
        if crate::second_key::approver_grant(account, &member.member).is_some()
            || !account.controllers().iter().any(|c| c.id == member.member)
        {
            engine.load()?;
        } else {
            unlock_own_slot(&mut engine, identity)?;
        }
    } else if unlock_member_epochs(&mut engine, identity)?.is_none() {
        engine.load()?;
    }
    engine.advance(now)?;
    Ok(engine)
}

impl Session {
    /// Open a joined member: take its lock, read its key and state, open and unlock the engine
    /// and take back its request ledger.
    pub fn open(env: &Env, dir: MemberDir) -> CliResult<Self> {
        Self::open_impl(env, dir, true)
    }

    /// Read the last verified replica without committing source ledger state.
    pub(crate) fn open_snapshot(env: &Env, dir: MemberDir) -> CliResult<Self> {
        Self::open_impl(env, dir, false)
    }

    fn open_impl(env: &Env, dir: MemberDir, persist: bool) -> CliResult<Self> {
        let held = if persist {
            lock(&dir)?
        } else {
            crate::dir::snapshot_lock(&dir)?
        };
        let member = MemberFile::load(&dir)?;
        if !member.joined {
            return Err(CliError::standing(
                "awaitingApproval",
                "this key has asked to be let in and is still waiting: `colophon status` says where to approve it",
            ));
        }
        let key = KeyFile::load(&dir)?;
        let identity = identity_of(&key)?;
        if identity.id() != member.member {
            return Err(CliError::local("the key file here belongs to another key"));
        }
        let state = state::load(&dir)?;
        let replica = if persist {
            Replica::open(&dir)?
        } else {
            Replica::snapshot(&dir)?
        };
        // A preview sees what another key or device here already took, and keeps nothing of it.
        let replica = if Preview::active() { replica.trial() } else { replica };
        let unsaid = if persist { take_changes_here(&dir, &member, &replica, env.now())? } else { Vec::new() };
        let mut engine = open_engine(&replica, &member, &identity, *key.seal, &state, APP, env.now())?;
        engine.set_own_keys(keys_here(&dir));
        engine.set_only_program(true);
        // The ledger is restored after the records are loaded, so a reservation whose record
        // the replica holds is settled at once.
        let settled = engine.restore_tool_ledger(state.ledger.clone())?;
        let mut s = Self {
            dir,
            member,
            state,
            engine,
            replica,
            identity,
            seal_nonce: fresh()?,
            lock: Some(held),
            unsaid,
            app: APP,
            said_behind_ms: None,
            said_upkeep: false,
            said_put_off: None,
        };
        if persist && !settled.is_empty() {
            s.commit_ledger()?;
        }
        Ok(s)
    }

    /// This member once more, to see what a change would do: nothing it writes is kept or sent.
    pub(crate) fn trial(&self, env: &Env) -> CliResult<Self> {
        let key = KeyFile::load(&self.dir)?;
        let replica = self.replica.trial();
        let identity = identity_of(&key)?;
        let mut engine = open_engine(&replica, &self.member, &identity, *key.seal, &self.state, self.app, env.now())?;
        engine.set_own_keys(keys_here(&self.dir));
        engine.set_only_program(true);
        Ok(Self {
            dir: self.dir.clone(),
            member: self.member.clone(),
            state: self.state.clone(),
            engine,
            replica,
            identity,
            seal_nonce: fresh()?,
            lock: None,
            unsaid: Vec::new(),
            app: self.app,
            said_behind_ms: None,
            said_upkeep: false,
            said_put_off: None,
        })
    }

    /// Nothing that changes the library is signed in a dry run or by a command that only reads: no write, change of
    /// access or upkeep. A [`Self::trial`] in a dry run keeps and sends nothing in any case.
    fn refuse_unless_writing(&self) -> CliResult<()> {
        if Preview::active() && self.lock.is_some() {
            return Err(preview_refused());
        }
        if Reading::active() {
            return Err(CliError::local("this command only reads the library"));
        }
        Ok(())
    }

    /// Call this program `app` to homes that keep readers.
    pub(crate) fn name_app(&mut self, app: &'static str) {
        self.app = app;
        self.engine.set_app(app, env!("CARGO_PKG_VERSION"));
    }

    /// This member's ID.
    pub fn id(&self) -> &str {
        &self.member.member
    }

    /// Commit the engine's sealed state, the request ledger and the standing together.
    /// Receipts older than the retention are pruned first.
    pub fn persist(&mut self) -> CliResult<()> {
        if self.lock.is_none() || Preview::active() {
            return Ok(());
        }
        self.seal_nonce = fresh()?;
        let saved = self.engine.save(self.seal_nonce)?;
        // One state file holds every part: the parts this save keeps come from the one before it.
        let saved = match self.state.saved.as_ref().and_then(SavedState::to_saved) {
            Some(previous) => saved.over(&previous),
            None => saved,
        };
        self.state.saved = Some(SavedState::of(&saved));
        let keep_ms = i64::from(receipt_days()) * 86_400_000;
        let now = self.engine.account().now_ms();
        self.engine.prune_tool_receipts(now.saturating_sub(keep_ms));
        self.state.ledger = self.engine.account().tool_ledger();
        let mut standing = self.engine.me();
        if let Standing::Member(info) = &mut standing {
            apply_law_end(self.engine.account(), info);
        }
        self.state.standing = standing_json(&standing);
        self.state.not_following_ms = if self.engine.stopped().is_some() {
            self.state.not_following_ms.or(Some(now))
        } else {
            self.engine.cannot_follow().map(|c| c.since_ms)
        };
        state::commit(&self.dir, &self.state)
    }

    /// Commit the request ledger alone (with the sealed state last committed): the step
    /// before a reserved call is signed.
    pub fn commit_ledger(&mut self) -> CliResult<()> {
        self.state.ledger = self.engine.account().tool_ledger();
        if self.lock.is_none() || Preview::active() {
            return Ok(());
        }
        state::commit(&self.dir, &self.state)
    }

    /// The tools this member may call, with their effects.
    pub fn tools(&self) -> Vec<Spec> {
        colophon_saved::host::with_tools(self.engine.account().tools())
    }

    /// Call a tool: the dispatcher every surface uses (`call`, `query`, and later `mcp`). A
    /// write or proposal is reserved and the ledger committed, then signed, then its record
    /// stored in the replica and the ledger committed again, all under the member's lock;
    /// publishing it to the home is the caller's next sync.
    /// An authenticated chat pairing can only suggest changes. Its request IDs
    /// are independent of other pairings and of the member's own commands.
    pub fn call(
        &mut self,
        tool: &str,
        input: Value,
        request_id: Option<&str>,
        from: Option<&ChatApp<'_>>,
    ) -> CliResult<CallResult> {
        self.call_steps(tool, input, request_id, from, &mut |_| Ok(()))
    }

    /// Suggests what is missing of a list ([`colophon_core::v05::account::Account::plan_list`]) and gives the answer.
    /// Each group is kept whole before the next is signed, and `go_on` is asked before each. One that stops halfway
    /// says so (`ok` false) with the groups that are there: the same request again makes the others. With the answer
    /// comes whether there is something to publish, which is the caller's.
    pub fn suggest_list(
        &mut self,
        from: &ChatApp<'_>,
        asked: &Value,
        offered: &[Spec],
        go_on: &mut dyn FnMut() -> bool,
    ) -> CliResult<(Value, bool)> {
        let mut list = match self.engine.plan_list(from, asked, offered)? {
            Ok(list) => list,
            Err(refused) => return Ok((refused, false)),
        };
        let mut stopped = None;
        for group in list.groups.iter_mut().filter(|g| g.proposal.is_none()) {
            if !go_on() {
                stopped = Some(CliError::refused("unfinished", "the time for this request is over"));
                break;
            }
            match self.suggest_group(group) {
                Ok(id) => group.proposal = Some(id),
                Err(e) => {
                    stopped = Some(e);
                    break;
                }
            }
        }
        let why = stopped.as_ref().map(|why| (why.reason(), why.detail()));
        match (list.said(why), stopped) {
            (Some(answer), _) => Ok((answer, list.groups.iter().any(|g| g.proposal.is_some()))),
            (None, Some(why)) => Err(why),
            (None, None) => Err(CliError::local("a finished list has no answer")),
        }
    }

    fn suggest_group(&mut self, group: &ListGroup) -> CliResult<String> {
        self.refuse_unless_writing()?;
        let (id, action) = self.engine.begin_group(group, fresh()?)?.map_err(|d| CliError::refused(&d.reason, &d.detail))?;
        let signatures = sign_steps(&self.identity, action.steps())?;
        let written = self.engine.finish_write(action, signatures)?;
        self.replica.store(&written.stores)?;
        self.persist()?;
        Ok(id)
    }

    /// [`Session::call`], stopping at `at` as a crash there would: for tests of what a restart
    /// finds on disk. Built only with the `test-hooks` feature.
    #[cfg(feature = "test-hooks")]
    pub fn call_until(
        &mut self,
        tool: &str,
        input: Value,
        request_id: Option<&str>,
        at: Interrupt,
    ) -> CliResult<CallResult> {
        self.call_steps(tool, input, request_id, None, &mut |step| match (at, step) {
            (Interrupt::AfterReserve, CallStep::Reserved) => {
                Err(CliError::local("interrupted after the reservation"))
            }
            // A kill between signing and storing: no destructor or later step runs.
            (Interrupt::AbortAfterSign, CallStep::Signed) => std::process::exit(137),
            (Interrupt::AfterStore, CallStep::Stored) => {
                Err(CliError::local("interrupted after the record was stored"))
            }
            _ => Ok(()),
        })
    }

    /// The call, telling `at` each point a crash could fall between.
    fn call_steps(
        &mut self,
        tool: &str,
        input: Value,
        request_id: Option<&str>,
        from: Option<&ChatApp<'_>>,
        at: &mut dyn FnMut(CallStep) -> CliResult<()>,
    ) -> CliResult<CallResult> {
        // Reads the fold can't answer alone: a saved article's text, and a search through it.
        if let Some((ns, name)) = tool.split_once("__") {
            if colophon_saved::host::answers(ns, name, &input) {
                return match colophon_saved::host::answer(&self.engine, name, &input)? {
                    Outcome::Success { value, .. } => Ok(CallResult::Read { value }),
                    Outcome::Failure { reason, detail, .. } => Err(CliError::refused(&reason, &detail)),
                };
            }
        }
        let seed = fresh()?;
        let call = match from {
            Some(from) => self.engine.begin_chat_proposal(tool, input, request_id, from, seed)?,
            None => self.engine.begin_tool_call(tool, input, request_id, seed)?,
        };
        let pending = match call {
            Outcome::Failure { reason, detail, .. } => {
                return Err(CliError::refused(&reason, &detail))
            }
            Outcome::Success {
                value: ToolCall::Done(r),
                ..
            } => return Ok(r),
            Outcome::Success {
                value: ToolCall::InFlight { operation },
                ..
            } => {
                return Err(CliError::refused(
                    "inFlight",
                    &format!(
                        "this request ID's call ({operation}) was prepared and not finished; \
                         sync, then try again"
                    ),
                ))
            }
            Outcome::Success {
                value: ToolCall::Sign(pending),
                ..
            } => pending,
        };
        // 1. The reservation is on disk before anything is signed.
        if pending.request_id().is_some() {
            self.commit_ledger()?;
        }
        at(CallStep::Reserved)?;
        self.refuse_unless_writing()?;
        let signatures = sign_steps(&self.identity, pending.steps())?;
        let (written, result) = self.engine.finish_tool_call(pending, signatures)?;
        at(CallStep::Signed)?;
        // 2. The record, then the ledger with it; publication is the caller's, after.
        self.replica.store(&written.stores)?;
        at(CallStep::Stored)?;
        self.persist()?;
        Ok(result)
    }

    /// Sign an action this key began on the engine's account (an approval, a transition, a
    /// resolution of proposals), store what it wrote, record what is then due (a transition
    /// that no home has to witness yet), and commit. Publishing is the next sync. Returns the
    /// stores written.
    pub fn act(&mut self, action: PendingAction) -> CliResult<Vec<(String, Vec<u8>)>> {
        let stores = self.act_stored(action)?;
        self.persist()?;
        Ok(stores)
    }

    pub(crate) fn act_stored(&mut self, action: PendingAction) -> CliResult<Vec<(String, Vec<u8>)>> {
        let stores = self.stage_action(action)?;
        self.replica.store(&stores)?;
        Ok(stores)
    }

    pub(crate) fn commit_actions(&mut self, stores: &[(String, Vec<u8>)]) -> CliResult<()> {
        self.replica.store_together(stores)?;
        self.persist()
    }

    /// [`Self::act`] for a change of the library: its homes take it before it is kept here ([`Self::offer`]).
    pub(crate) fn change(&mut self, env: &mut Env, action: PendingAction) -> CliResult<()> {
        let stores = self.stage_action(action)?;
        self.commit_change(env, stores)
    }

    /// Store what an action made, once the library's homes were offered the changes in it. Where they refuse,
    /// nothing here keeps what they refused, and the answer is why.
    pub(crate) fn commit_change(&mut self, env: &mut Env, stores: Stores) -> CliResult<()> {
        self.offer_change(env, stores, true)
    }

    /// `asked`: a person asked for the change, so they are told if it was made after all.
    fn offer_change(&mut self, env: &mut Env, stores: Stores, asked: bool) -> CliResult<()> {
        let mut offer = self.engine.offer(stores)?;
        while let Some(r) = offer.next() {
            let req = HttpRequest { method: r.method, url: r.url, headers: r.headers, body: r.body };
            offer.answered(env.send(&req).ok().as_ref());
        }
        let (code, keep, dropped) = match offer.end() {
            OfferEnd::Keep(stores) => return self.commit_actions(&stores),
            OfferEnd::Refused { code, keep, dropped } => (code, keep, dropped),
        };
        if asked {
            // Noted before anything else: only this tells what to say if one of them comes back.
            let mut noted = state::refused_changes(&self.dir)?;
            noted.extend(dropped);
            state::keep_refused_changes(&self.dir, &noted)?;
        }
        if !keep.is_empty() {
            self.replica.store_together(&keep)?;
        }
        self.reopen(env)?;
        let words = if code == "fork" {
            "Another device changed the library at the same moment, so the library's home didn't take this change. \
             Look at the library and do it again if you still want it."
                .into()
        } else {
            let why = crate::words::home_refused("this change of the library", &code);
            format!("{why} This computer didn't keep it either.")
        };
        Err(CliError::refused(code.strip_prefix("refused:").unwrap_or(&code), &words))
    }

    /// Say it where a change that a home had refused to any key or device here stands after all: that home, or
    /// another, had it.
    fn refused_that_stand(&self, env: &mut Env) -> CliResult<()> {
        let mut told: Vec<String> = Vec::new();
        for dir in crate::dir::list_members(&env.root)?.into_iter().filter(|dir| dir.account == self.dir.account) {
            let mut noted = state::refused_changes(&dir)?;
            let before = noted.len();
            let mut made = Vec::new();
            noted.retain(|c| match self.engine.refused_stands(c) {
                Some(change) => {
                    made.push(change.text);
                    false
                }
                None => true,
            });
            if noted.len() == before {
                continue;
            }
            made.retain(|text| !told.contains(text));
            if !made.is_empty() {
                env.say(&format!(
                    "A change of the library that its home had refused was made after all, so don't make it again: {} \
                     `colophon log` and `colophon members` show the library as it is now.",
                    made.join(" ")
                ));
            }
            told.extend(made);
            state::keep_refused_changes(&dir, &noted)?;
        }
        Ok(())
    }

    /// Open the engine again over what this computer has, without what was not kept.
    fn reopen(&mut self, env: &Env) -> CliResult<()> {
        let key = KeyFile::load(&self.dir)?;
        self.engine = open_engine(&self.replica, &self.member, &self.identity, *key.seal, &self.state, self.app, env.now())?;
        self.engine.set_own_keys(keys_here(&self.dir));
        self.engine.set_only_program(true);
        self.engine.restore_tool_ledger(self.state.ledger.clone())?;
        Ok(())
    }

    /// Like [`Session::act`], with signatures another device gave for the steps this key does
    /// not sign (a new key's possession proof): `(signer, r ‖ s over the step's body)`.
    pub fn act_with(
        &mut self,
        action: PendingAction,
        others: &[(String, Vec<u8>)],
    ) -> CliResult<Vec<(String, Vec<u8>)>> {
        let stores = self.stage_action_with(action, others)?;
        self.commit_actions(&stores)?;
        Ok(stores)
    }

    /// [`Session::stage_action`] with signatures other keys gave.
    pub(crate) fn stage_action_with(
        &mut self,
        action: PendingAction,
        others: &[(String, Vec<u8>)],
    ) -> CliResult<Vec<(String, Vec<u8>)>> {
        self.refuse_unless_writing()?;
        let me = self.identity.id();
        let signatures = action
            .steps()
            .iter()
            .map(|s| {
                if s.challenge().is_some() {
                    return Err(CliError::local(
                        "the core asked for a passkey's signature, which this program cannot give",
                    ));
                }
                if s.signer() == me {
                    return Ok(SignatureResult {
                        signature: self.identity.sign(s.body()).to_vec(),
                        assertion: None,
                    });
                }
                others
                    .iter()
                    .find(|(id, _)| id == s.signer())
                    .map(|(_, sig)| SignatureResult {
                        signature: sig.clone(),
                        assertion: None,
                    })
                    .ok_or_else(|| CliError::local("a signature from another key is missing"))
            })
            .collect::<CliResult<Vec<_>>>()?;
        self.finish_action(action, signatures)
    }

    /// Prepare signed stores in this session without making a partial change durable.
    /// Drop the session on any failure before committing the batch.
    pub(crate) fn stage_action(&mut self, action: PendingAction) -> CliResult<Vec<(String, Vec<u8>)>> {
        self.refuse_unless_writing()?;
        let signatures = sign_steps(&self.identity, action.steps())?;
        self.finish_action(action, signatures)
    }

    fn finish_action(
        &mut self,
        mut action: PendingAction,
        signatures: Vec<SignatureResult>,
    ) -> CliResult<Vec<(String, Vec<u8>)>> {
        // Signed in memory only so far: a no here leaves nothing behind.
        self.homes_read(&action)?;
        let left = self.engine.left_behind(&action);
        if !left.is_empty() {
            crate::behind::settle(&left)?;
            action.leave_behind();
        }
        let mut stores = self.engine.finish_write(action, signatures)?.stores;
        for written in self.engine.record_due()? {
            stores.extend(written.stores);
        }
        Ok(stores)
    }

    /// Refuse a change one of the library's homes can't read: no choice of a person's passes that.
    pub(crate) fn homes_read(&self, action: &PendingAction) -> CliResult<()> {
        crate::behind::homes_read(&self.engine.homes_behind(action))
    }

    pub(crate) fn publish_imports(
        &mut self,
        mut batches: Vec<(String, colophon_core::imports::ImportBatch)>,
        mut read_blob: impl FnMut(&str, &str) -> CliResult<Vec<u8>>,
    ) -> CliResult<()> {
        use colophon_core::blobs::{BlobManifest, CHUNK_BYTES};
        use colophon_core::v05::engine::blobs::BlobAvailability;
        let mut sealed = std::collections::BTreeMap::<_, BlobManifest>::new();
        // Authenticate and reseal every needed blob before signing any of the import records.
        for (namespace, batch) in &mut batches {
            for child in &mut batch.children {
                if child.kind != "colophon.blobPublish" {
                    continue;
                }
                let source: BlobManifest = serde_json::from_value(child.payload["manifest"].clone())
                    .map_err(|error| CliError::local(error.to_string()))?;
                let descriptor = source.descriptor;
                let key = (namespace.clone(), descriptor.digest.clone());
                if let Some(manifest) = sealed.get(&key) {
                    child.payload["manifest"] = json!(manifest);
                    continue;
                }
                let manifest = match self.engine.blob_manifest(namespace, &descriptor.digest)? {
                    Outcome::Success { value, .. } if value.descriptor == descriptor
                        && self.engine.blob_availability(namespace, &descriptor.digest)? == BlobAvailability::Complete => value,
                    // The library keeps the manifest it has, so its bytes are what is missing here.
                    Outcome::Success { value, .. } if value.descriptor == descriptor => {
                        let data = zeroize::Zeroizing::new(read_blob(namespace, &descriptor.digest)?);
                        self.store_chunks(&self.engine.restore_blob(namespace, &value, &data)?)?;
                        value
                    }
                    _ => {
                        let data = zeroize::Zeroizing::new(read_blob(namespace, &descriptor.digest)?);
                        let mut writer = match self.engine.begin_blob(
                            namespace, descriptor.media_type.clone(), fresh()?,
                        )? {
                            Outcome::Success { value, .. } => value,
                            Outcome::Failure { reason, detail, .. } =>
                                return Err(CliError::refused(&reason, &detail)),
                        };
                        for part in data.chunks(CHUNK_BYTES) {
                            let store = writer.push(part).map_err(|e| CliError::local(e.to_string()))?;
                            self.store_chunks(&[store])?;
                        }
                        let manifest = writer.finish().map_err(|e| CliError::local(e.to_string()))?;
                        if manifest.descriptor != descriptor {
                            return Err(CliError::local("the source blob did not match its signed descriptor"));
                        }
                        manifest
                    }
                };
                child.payload["manifest"] = json!(manifest);
                sealed.insert(key, manifest);
            }
        }
        for (namespace, batch) in batches {
            let action = self
                .engine
                .begin_import(&namespace, &batch, fresh()?)?
                .map_err(|denial| CliError::refused(&denial.reason, &denial.detail))?;
            // The record itself is durable. Reopening can replay any records beyond the
            // last sealed checkpoint, so there is no need to serialize that state per import.
            self.act_stored(action)?;
            if !self.engine.account().has_import(&namespace, &batch)? {
                return Err(CliError::local("the destination did not admit the import"));
            }
        }
        self.persist()
    }

    /// This key's public signing point, which names it in a call.
    pub fn signing_key(&self) -> Vec<u8> {
        self.identity.public().signing.to_vec()
    }

    /// This device key's raw signature (`r ‖ s`) over exact bytes: a law statement's evidence.
    /// A dry run signs none.
    pub fn sign_raw(&self, bytes: &[u8]) -> CliResult<Vec<u8>> {
        if Preview::active() && self.lock.is_some() {
            return Err(preview_refused());
        }
        Ok(self.identity.sign(bytes).to_vec())
    }

    /// Sign and persist an action that returns an envelope, such as a proof or service call. A
    /// command that only reads may still sign a call that reads, and keeps nothing of it. A dry run signs none.
    pub fn sign_artifact(&mut self, action: PendingAction) -> CliResult<Vec<u8>> {
        if Preview::active() {
            return Err(preview_refused());
        }
        self.signed_artifact(action)
    }

    fn signed_artifact(&mut self, action: PendingAction) -> CliResult<Vec<u8>> {
        let signatures = sign_steps(&self.identity, action.steps())?;
        let written = self.engine.finish_write(action, signatures)?;
        if !Preview::active() && !Reading::active() {
            self.replica.store(&written.stores)?;
            self.persist()?;
        }
        written
            .artifact
            .ok_or_else(|| CliError::local("the action returned no envelope"))
    }

    /// Record the transitions that are due now (after a sync brought their receipts).
    pub fn act_due(&mut self) -> CliResult<usize> {
        self.refuse_unless_writing()?;
        let mut n = 0;
        for w in self.engine.record_due()? {
            self.replica.store(&w.stores)?;
            n += 1;
        }
        self.persist()?;
        Ok(n)
    }

    /// Store blob chunks this member sealed in its replica; the next sync uploads them.
    pub fn store_chunks(&self, stores: &[(String, Vec<u8>)]) -> CliResult<()> {
        self.replica.store(stores)
    }

    /// Sign an empty, generation-bound request to release this test copy's home slot.
    pub fn sign_copy_release(&mut self, path: &str, now: i64) -> CliResult<Vec<u8>> {
        self.sign_home_call("POST", path, b"", now)
    }

    /// A call for `method path` at this member's home with exactly `body`, signed by this
    /// member's key and judged by the home's own rule before it is sent (§14). In a dry run only
    /// a call that reads is signed, and nothing of it is kept.
    pub fn sign_home_call(&mut self, method: &str, path: &str, body: &[u8], now: i64) -> CliResult<Vec<u8>> {
        use colophon_core::v05::account::HomeCall;
        use colophon_core::v05::encoding::digest;
        if Preview::active() && method != "GET" {
            return Err(preview_refused());
        }
        self.engine.advance(now)?;
        let call = HomeCall {
            audience: self.member.home.trim_end_matches('/').to_owned(),
            method: method.into(),
            path: path.into(),
            body_sha256: digest(body),
            as_of: None,
        };
        let action = self.engine.account().begin_home_call(
            &self.identity.public().signing, &call, fresh()?,
        )?;
        self.signed_artifact(action)
    }

    /// A call this member signs for a service (§12.3): the envelope's bytes, for the service to
    /// verify against the account. The grant must name the service and purpose.
    pub fn sign_call(&mut self, audience: &str, purpose: &str, args: Value) -> CliResult<Vec<u8>> {
        let signing = self.identity.public().signing;
        let target = colophon_core::v05::account::CallTarget {
            audiences: vec![audience.to_string()],
            ..Default::default()
        };
        let action = self.engine.account().begin_call(
            &signing,
            &[],
            audience,
            purpose,
            args,
            fresh()?,
            target,
        )?;
        self.sign_artifact(action)
    }

    /// Settle reservations whose records the replica now holds, and release those whose
    /// records are still absent after a complete sync of this member's own records: such a
    /// record was never stored here, so it was never published (a record is stored before any
    /// sync can publish it, under the member's lock).
    fn settle_after_sync(&mut self, complete: bool) {
        self.engine.settle_tool_calls();
        if !complete {
            return;
        }
        let open: Vec<String> = self
            .engine
            .account()
            .tool_ledger()
            .into_iter()
            .filter(|e| matches!(e.state, ToolLedgerState::InFlight { .. }))
            .map(|e| e.request_id)
            .collect();
        for id in open {
            self.engine.release_tool_call(&id);
        }
    }

    /// The effect of a listed tool, or none when it is not offered.
    pub fn effect_of(&self, tool: &str) -> Option<Effect> {
        self.tools()
            .into_iter()
            .find(|t| t.name == tool)
            .and_then(|t| t.effect)
    }

    /// Fetch optional chunks through this reader's normal signed exchange.
    pub(crate) fn import_blob(
        &mut self,
        env: &mut Env,
        namespace: &str,
        digest: &str,
    ) -> CliResult<Vec<u8>> {
        self.fetch_blob(env, namespace, digest)?
            .ok_or_else(|| CliError::refused("unavailable", &format!("cannot read blob {namespace}/{digest}")))
    }

    /// The same, or none when every home of the library answers that it doesn't have the file. No
    /// answer is an error.
    pub(crate) fn fetch_blob(
        &mut self,
        env: &mut Env,
        namespace: &str,
        digest: &str,
    ) -> CliResult<Option<Vec<u8>>> {
        use colophon_core::blobs::BlobRead;
        match self.engine.read_blob(namespace, digest)? {
            BlobRead::Available(bytes) => return Ok(Some(bytes)),
            BlobRead::Missing => {}
            BlobRead::Inaccessible(detail) | BlobRead::Invalid(detail) =>
                return Err(CliError::refused("unavailable", &detail)),
        }
        self.sync_import(env)?;
        let homes = self.engine.exchange_homes();
        let mut lacking = !homes.is_empty();
        for home in homes {
            if self.engine.exchange_want_blob(&home.id, namespace, digest)? != 0 {
                self.sync_import(env)?;
            }
            // The sync above may have brought a file that every device fetches.
            if let BlobRead::Available(bytes) = self.engine.read_blob(namespace, digest)? {
                return Ok(Some(bytes));
            }
            lacking &= self.engine.exchange_lacks_blob(&home.id, namespace, digest)?;
        }
        if lacking {
            return Ok(None);
        }
        Err(CliError::refused("unavailable", &format!("cannot read blob {namespace}/{digest}")))
    }

    /// A stopped replica can still serve local reads, but cannot confirm publication.
    /// A warning about one deferred entry does not stop the rest of the exchange.
    pub(crate) fn sync_active(&mut self, env: &mut Env) -> CliResult<Synced> {
        let synced = self.sync(env).map_err(|e| self.why_behind(e))?;
        match self.not_following() {
            Some(stopped) if synced.stopped.is_some() => Err(stopped),
            _ => Ok(synced),
        }
    }

    /// Sync after a write here, and say so when it can't go: a closing library takes no more changes.
    pub(crate) fn publish(&mut self, env: &mut Env) -> CliResult<Synced> {
        let synced = self.sync_active(env)?;
        self.require_open()?;
        Ok(synced)
    }

    pub(crate) fn require_open(&self) -> CliResult<()> {
        self.successor().map_or(Ok(()), |into| Err(CliError::refused("notGranted", &format!(
            "This library is closing into {into} and takes no more changes. What this device had not sent before stays on this computer only."
        ))))
    }

    /// What the library that keeps this one's records is called, once this one names it.
    pub(crate) fn successor(&self) -> Option<String> {
        Some(self.engine.account()).filter(|account| account.is_closing())?.combined_into().map(|into| into.label.as_deref().map(colophon_core::v05::names::shown).unwrap_or_else(|| into.into.as_str().to_owned()))
    }

    /// Sync a step that must finish before a multi-library operation can continue.
    pub(crate) fn sync_required(&mut self, env: &mut Env) -> CliResult<()> {
        let outcome = self.sync(env)?;
        if let Some(detail) = outcome
            .stopped
            .or_else(|| outcome.faults.into_iter().next())
            .or_else(|| outcome.warnings.into_iter().next())
        {
            return Err(CliError::refused("unavailable", &detail));
        }
        Ok(())
    }

    /// An immutable upload may already be at the home when its response is lost. A new
    /// exchange lists what the home has before publishing the remaining local records.
    pub(crate) fn sync_import(&mut self, env: &mut Env) -> CliResult<()> {
        for _ in 0..2 {
            match self.sync_required(env) {
                Err(CliError::HeadAhead | CliError::Transport { retry_after: None, .. }) => {}
                result => return result,
            }
        }
        self.sync_required(env)
    }

    /// Catch up with every current home of the account and publish what this member holds
    /// that the home does not. Honours a home's `Retry-After`. The key of the library that made its
    /// latest change then does what is due (`Account::begin_upkeep`) and publishes that too, except in
    /// a command that only reads ([`Reading`]), which says once that it is due.
    ///
    /// A change made here that counts only once the home has recorded it is an error when that did
    /// not happen, for nothing keeps it after this.
    pub fn sync(&mut self, env: &mut Env) -> CliResult<Synced> {
        for line in std::mem::take(&mut self.unsaid) {
            env.say(&line);
        }
        // A preview neither catches up nor publishes: a catch-up would do what is due (a key
        // of the library renews keys, for one) and send it, which a dry run must never do.
        if Preview::active() {
            env.say(&self.preview_note());
            let stopped = self.engine.stopped().is_some().then(|| self.engine.status().detail).flatten();
            return Ok(Synced { stopped, ..Synced::default() });
        }
        let change = self.engine.awaits_recording();
        let synced = self.sync_all(env);
        if change.is_none_or(|change| self.engine.account().branch_digests().contains(&change)) {
            return synced;
        }
        let why = match &synced {
            Ok(synced) => synced.faults.first().map_or("", String::as_str),
            Err(e) => e.detail(),
        };
        Err(CliError::refused("unavailable", &format!(
            "Nothing changed. This change counts only once the library's home has recorded it, and it has not. {why}"
        )))
    }

    fn sync_all(&mut self, env: &mut Env) -> CliResult<Synced> {
        let (mut told, late) = (self.came_second(), self.engine.late_changes().len());
        let mut caught_up = self.exchange(env);
        // A change the home got too late is taken back here on the way, and the rest goes on without it.
        if self.engine.late_changes().len() > late {
            self.tell_what_came_second(env, &mut told);
            if caught_up.as_ref().is_err_and(|e| e.reason() == "late") {
                caught_up = self.exchange(env);
            }
        }
        self.refused_that_stand(env)?;
        let mut out = caught_up?;
        // Access given since this member joined: open those parts too, and read them.
        if out.stopped.is_none() && self.open_new_parts(env)? {
            out = self.exchange(env)?;
        }
        if self.member.controller && out.stopped.is_none() && out.faults.is_empty() {
            self.keep_up(env, &mut out)?;
        }
        if self.member.controller && self.engine.account().upkeep_waits_on_rule(&[self.id().to_owned()]) {
            let update = "new keys or shares are due, and whether this key may make them turns on an installed rule this \
                          version cannot run: update colophon, or sync another owner's device";
            env.say(&format!("Warning: {update}"));
            out.warnings.push(update.into());
        }
        // Said on the sync that took the other device's change. `colophon changes` tells it until it is seen.
        self.tell_what_came_second(env, &mut told);
        Ok(out)
    }

    /// Say which changes made here did not happen, unless `told` is what they were.
    fn tell_what_came_second(&self, env: &mut Env, told: &mut colophon_core::v05::account::CameSecond) {
        let second = self.came_second();
        if second != *told {
            if let Some(words) = crate::changes::second_words(self, &second) {
                env.say(&words);
            }
            *told = second;
        }
    }

    /// What a preview shows: this computer's copy, as of its last sync.
    fn preview_note(&self) -> String {
        match self.state.last_sync_ms {
            Some(ms) => format!(
                "Dry run: nothing is synced, signed or sent. This shows this computer's copy of the library as of its last sync ({}).",
                crate::words::when(ms)
            ),
            None => "Dry run: nothing is synced, signed or sent. This computer's copy of the library was never synced.".into(),
        }
    }

    /// Do what is due and publish it, or in a command that only reads say once that it is due.
    /// A server ([`MCP_APP`]) is no such command: it stays open for weeks, perhaps as the only
    /// thing that runs with this key, so each catch-up of its own does what is due, also while it
    /// answers a read. Whoever asked for that read signs nothing: their call still only reads.
    fn keep_up(&mut self, env: &mut Env, out: &mut Synced) -> CliResult<()> {
        let serves = self.app == MCP_APP;
        let _due = serves.then(|| Reading::begin(false));
        if Reading::active() {
            let me = [self.id().to_owned()];
            if !self.said_upkeep && matches!(self.engine.account().begin_upkeep(&me, fresh()?), Ok(Some(_))) {
                self.said_upkeep = true;
                env.say("The library's keys need renewing. `colophon sync` does that; this command only reads.");
            }
            return Ok(());
        }
        let (done, said) = match self.upkeep(env) {
            // Nobody asked for this, so what they did ask for is answered all the same, from what is kept here.
            Err(e) if serves => {
                self.reopen(env)?;
                self.put_off(env, "keeping the library's keys up to date failed", &e);
                return Ok(());
            }
            r => r?,
        };
        self.said_upkeep = false;
        for line in &said {
            env.say(line);
        }
        out.upkeep = said;
        if done {
            let after = match self.exchange(env) {
                Err(e) if serves => {
                    self.put_off(env, "the library's keys were brought up to date here, but telling its home failed", &e);
                    return Ok(());
                }
                r => r?,
            };
            out.stopped = after.stopped;
            out.faults.extend(after.faults);
            out.warnings.extend(after.warnings);
            out.deferred |= after.deferred;
        }
        self.said_put_off = None;
        Ok(())
    }

    /// Say, in a server, `what` failed of its own work on the library's keys: each catch-up tries again, and the same
    /// failure is said once.
    fn put_off(&mut self, env: &mut Env, what: &str, e: &CliError) {
        let words = format!("colophon mcp: {what}: {}. It is tried again.", e.detail());
        if self.said_put_off.as_ref() != Some(&words) {
            env.say(&words);
            self.said_put_off = Some(words);
        }
    }

    pub(crate) fn came_second(&self) -> colophon_core::v05::account::CameSecond {
        let told = self.engine.notices(0, &Default::default(), &[]);
        told.came_second.unwrap_or_default()
    }

    /// A sync's failure, said as [`Session::not_following`] when the engine got no further with
    /// what the home has. Any other failure, a home that wasn't reached above all, stays as it is.
    pub(crate) fn why_behind(&self, e: CliError) -> CliError {
        match e {
            e if matches!(e, CliError::HeadAhead) || e.reason() == "newerFormat" => self.not_following().unwrap_or(e),
            e => e,
        }
    }

    /// Why this computer reads an old copy, when a newer version wrote something to the library
    /// that this one can't read. None while it follows, and for a home that merely wasn't reached.
    pub fn not_following(&self) -> Option<CliError> {
        let stopped = self.engine.stopped().is_some();
        if !stopped && self.engine.cannot_follow().is_none() {
            return None;
        }
        let since = self.state.not_following_ms;
        let as_of = self.state.last_sync_ms;
        let words = crate::words::not_following(since, as_of);
        let update = self.engine.status().detail.filter(|_| stopped);
        Some(CliError::CannotFollow {
            reason: if stopped { "newerFormat" } else { "cannotFollow" },
            detail: update.map_or(words.clone(), |update| format!("{update} {words}")),
            since,
            as_of,
        })
    }

    /// [`Session::not_following`] for a server's answer, said on standard error too: when it is
    /// first seen, and then once an hour while it lasts.
    pub(crate) fn note_not_following(&mut self, env: &mut Env) -> Option<Value> {
        let Some(e) = self.not_following() else {
            self.said_behind_ms = None;
            return None;
        };
        let now = env.now();
        if self.said_behind_ms.is_none_or(|at| now.saturating_sub(at) >= SAY_BEHIND_MS) {
            self.said_behind_ms = Some(now);
            env.say(&format!("colophon mcp: {}", e.detail()));
        }
        let mut v = e.to_json();
        if let Some(o) = v.as_object_mut() {
            o.remove("ok");
        }
        Some(v)
    }

    /// Do what is due: whether anything was, and what in words. What the library refuses for now,
    /// as past the day's limit, waits for a later sync and does not fail this one. So does what
    /// would leave someone behind, or what a home can't read: nobody asked for it just now. What a home refuses
    /// waits for another head, or [`HOLD_OFF_MS`].
    fn upkeep(&mut self, env: &mut Env) -> CliResult<(bool, Vec<String>)> {
        let _unasked = crate::behind::Consent::never();
        let me = [self.id().to_owned()];
        let account = self.engine.account();
        if let Some(held) = state::held_off(&self.dir)? {
            if held.head == account.head().1 && (1..=HOLD_OFF_MS).contains(&(held.until_ms - account.now_ms())) {
                return Ok((false, Vec::new()));
            }
        }
        // The owners' devices take turns, so that two never record the same thing at once.
        let turn = account.upkeep_turn_ms(&me[0]);
        if turn != Some(account.now_ms()) {
            let mut said = Vec::new();
            if matches!(account.begin_upkeep(&me, fresh()?), Ok(Some(_))) {
                let own = turn.map_or(String::new(), |at| {
                    format!(" This computer's next turn starts at {}.", colophon_core::v05::write::format_date(at))
                });
                said.push(format!(
                    "The library still owes new keys. Its owners' devices take turns to make them after they sync.{own}"
                ));
            }
            return Ok((false, said));
        }
        let before = self.keys_due();
        let (mut done, mut waits) = (false, None);
        while let Some(action) = self.engine.account().begin_upkeep(&me, fresh()?).transpose() {
            if let Some(refused) = self.act_or_later(env, action)? {
                waits = Some(format!("Some of the library's new keys wait for a later sync. {}", refused.detail()));
                break;
            }
            done = true;
        }
        let mut said = if done { self.renewed_since(before) } else { Vec::new() };
        said.extend(waits);
        Ok((done, said))
    }

    /// The parts that need a new key, and the keys members should have and don't.
    fn keys_due(&self) -> (BTreeSet<String>, BTreeSet<(String, String, u64)>) {
        let account = self.engine.account();
        let owed = account.owed_shares().into_iter().map(|o| (o.member, o.namespace, o.epoch));
        (account.namespaces_to_rekey().into_iter().collect(), owed.collect())
    }

    /// What was done of the work that was due `before`, in words.
    fn renewed_since(&self, before: (BTreeSet<String>, BTreeSet<(String, String, u64)>)) -> Vec<String> {
        let after = self.keys_due();
        let renewed: Vec<String> = before.0.difference(&after.0).cloned().collect();
        let given: Vec<_> = before.1.difference(&after.1).collect();
        let mut said = Vec::new();
        if !renewed.is_empty() {
            said.push(self.renewed_words(&renewed));
        }
        if !given.is_empty() {
            said.push(self.shared_words(&given));
        }
        said
    }

    /// "renewed the books key: 1 member whose access ended no longer reads new books".
    fn renewed_words(&self, namespaces: &[String]) -> String {
        let now = self.engine.account().now_ms();
        let mut ended = 0;
        for mut m in self.engine.members() {
            apply_law_end(self.engine.account(), &mut m);
            let over = m.member.revoked_at.is_some() || m.expires_ms.is_some_and(|end| end < now);
            let read = m.member.grant.as_ref().is_some_and(|g| g.namespaces.iter().any(|n| namespaces.contains(n)));
            ended += usize::from(over && read);
        }
        let parts = crate::words::parts(namespaces);
        // With several, some may have been shut out by an earlier renewal: no number then.
        let who = if ended == 1 { "1 member whose access ended" } else { "whoever's access ended" };
        format!("Renewed the {parts} key: {who} no longer reads new {parts}.")
    }

    /// "Gave "Phone" the books key it was missing."
    fn shared_words(&self, given: &[&(String, String, u64)]) -> String {
        let members = self.engine.members();
        let ids: BTreeSet<&String> = given.iter().map(|(id, _, _)| id).collect();
        let names: Vec<String> = ids
            .into_iter()
            .filter_map(|id| members.iter().find(|m| m.member.id == *id))
            .map(|m| format!("\"{}\"", m.member.label))
            .collect();
        let parts: BTreeSet<&String> = given.iter().map(|(_, ns, _)| ns).collect();
        format!(
            "Gave {} the {} key it was missing.",
            crate::words::and_list(&names),
            crate::words::parts(&parts.into_iter().collect::<Vec<_>>())
        )
    }

    /// Do an action that may as well be done later. The answer is why the library refused it,
    /// and then nothing changed. Any other error, as a failed write, is an error here too.
    fn act_or_later(&mut self, env: &mut Env, action: Result<PendingAction, Failure>) -> CliResult<Option<CliError>> {
        match self.stage_or_later(action)? {
            Ok(stores) => match self.offer_change(env, stores, false) {
                Err(refused @ CliError::Refused { .. }) => {
                    let account = self.engine.account();
                    let held = state::HeldOff { head: account.head().1, until_ms: account.now_ms() + HOLD_OFF_MS };
                    state::hold_off(&self.dir, &held)?;
                    Ok(Some(refused))
                }
                kept => kept.map(|()| None),
            },
            Err(refused) => Ok(Some(refused)),
        }
    }

    /// [`Session::stage_action`], or why the library refused it for now, and then nothing changed.
    /// Nobody is asked here: what would leave someone behind waits, unless a person already said
    /// yes to that in this command. One silent for long holds nothing up, as the engine judges it.
    pub(crate) fn stage_or_later(
        &mut self,
        action: Result<PendingAction, Failure>,
    ) -> CliResult<Result<Stores, CliError>> {
        let mut action = match action {
            Ok(action) => action,
            Err(refused) => return Ok(Err(refused.into())),
        };
        self.refuse_unless_writing()?;
        if let Err(refused) = self.homes_read(&action) {
            return Ok(Err(refused));
        }
        let left = self.engine.left_behind(&action);
        if crate::behind::agreed(&left) {
            action.leave_behind();
        } else if any_in_use(&left, self.engine.listed_readers().as_ref(), self.engine.account().now_ms()) {
            return Ok(Err(CliError::LeavesBehind { detail: crate::behind::text(&left), left }));
        }
        let signatures = sign_steps(&self.identity, action.steps())?;
        let mut stores = match self.engine.finish_write(action, signatures) {
            Ok(written) => written.stores,
            Err(refused) => return Ok(Err(refused.into())),
        };
        for written in self.engine.record_due()? {
            stores.extend(written.stores);
        }
        Ok(Ok(stores))
    }

    /// Open the parts of the library this key may use that it did not open yet: a member's from
    /// its grant as it now stands, an owner's every declared part.
    fn open_new_parts(&mut self, env: &Env) -> CliResult<bool> {
        let account = self.engine.account();
        let may: Vec<String> = if self.member.controller {
            if crate::second_key::approver_grant(account, self.id()).is_some() {
                return Ok(false);
            }
            account
                .declared_namespaces()
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|d| d["namespace"].as_str().map(str::to_owned))
                .collect()
        } else {
            self.engine
                .members()
                .iter()
                .rev()
                .find(|m| m.member.id == self.member.member && m.member.revoked_at.is_none())
                .map(|m| crate::owner::effective_scope(m).into_keys().collect())
                .unwrap_or_default()
        };
        let new: Vec<String> =
            may.into_iter().filter(|ns| !self.member.namespaces.contains(ns)).collect();
        if new.is_empty() {
            return Ok(false);
        }
        let mut member = self.member.clone();
        member.namespaces.extend(new);
        member.namespaces.sort();
        self.persist()?;
        let seal = KeyFile::load(&self.dir)?.seal;
        let mut engine =
            open_engine(&self.replica, &member, &self.identity, *seal, &self.state, self.app, env.now())?;
        engine.set_own_keys(keys_here(&self.dir));
        engine.set_only_program(true);
        engine.restore_tool_ledger(self.state.ledger.clone())?;
        // Kept only once they open, so a part that does not is tried again next time.
        member.store(&self.dir)?;
        self.member = member;
        self.engine = engine;
        Ok(true)
    }

    /// An address from another device tells us where to ask for history. It never
    /// changes the stored request or chooses the homes for the regular exchange.
    pub(crate) fn catch_up_at(&mut self, env: &mut Env, address: &str) -> CliResult<()> {
        let (id, home) = colophon_core::v05::terms::typed_library(address, false)
            .ok_or_else(|| CliError::Usage("sync --address needs the full library address from `colophon address`".into()))?;
        if id != self.member.account || self.member.controller {
            return Err(CliError::Usage("Use a joined member of the library named by this address.".into()));
        }
        if let Some(e) = self.not_following() {
            return Err(e);
        }
        self.check_backoff(env.now())?;
        // Pin the read to the latest verified local entry, not the earlier invitation.
        let mut member = self.member.clone();
        member.home = home;
        (member.seq, member.head) = self.engine.account().head();
        let colophon_core::v05::join::AtHead::Admitted(files) =
            crate::join::verified_history(env, &member, &self.identity)?
        else {
            return Err(CliError::standing("notGranted", "That home did not confirm this member's access."));
        };
        let here = self.replica.listing()?;
        let new = files.into_iter().filter(|(p, _)| here.binary_search(p).is_err()).collect();
        self.replica.store_together(&standing_here(&self.member, &self.replica, new, env.now())?)?;
        self.reopen(env)
    }

    fn check_backoff(&self, now: i64) -> CliResult<()> {
        if let Some(until) = self.state.backoff_until_ms.filter(|u| *u > now) {
            return Err(CliError::wait(
                ASKED_TO_WAIT,
                now,
                ((until - now) as u64).div_ceil(1000),
            ));
        }
        Ok(())
    }

    /// Visit the main home first. Its verified history may retire an older home that
    /// is already offline. Every home still current after that pass is still required.
    fn next_home(&self, visited: &[String]) -> Option<String> {
        let main = self.engine.account().main_home();
        self.engine
            .exchange_homes()
            .into_iter()
            .filter(|h| !h.endpoints.is_empty() && !visited.contains(&h.id))
            .min_by_key(|h| Some(&h.id) != main.as_ref())
            .map(|h| h.id)
    }

    fn exchange(&mut self, env: &mut Env) -> CliResult<Synced> {
        let now = env.now();
        self.engine.advance(now)?;
        self.engine.refresh(self.replica.listing()?)?;
        let mut out = Synced::default();
        if self.engine.stopped().is_some() {
            out.stopped = self.engine.status().detail;
            self.persist()?;
            return Ok(out);
        }
        self.check_backoff(now)?;
        let mut visited: Vec<String> = Vec::new();
        if self.next_home(&visited).is_none() {
            return Err(CliError::refused(
                "unavailable",
                "This library has no home yet, so there is nothing to sync with. Add one with \
                 `colophon home add <https://host>`.",
            ));
        }
        let mut outcome = Ok(());
        // A home learned from another one is visited in the same exchange: until then this
        // member hasn't read everything the library has. Homes don't carry records to one
        // another, so what a later home had goes to the earlier ones too.
        let mut rounds = 0;
        'homes: while let Some(home) = self.next_home(&visited) {
            let (mut n, mut long) = (0, 0);
            let before = out.records;
            loop {
                let pass = self.pass(env, &home, &mut out);
                if self.engine.stopped().is_some() {
                    break 'homes;
                }
                match pass {
                    Ok(PassEnd::StepLimit) if long + 1 < MAX_LONG_PASSES => long += 1,
                    Ok(PassEnd::Moved | PassEnd::StepLimit) => {
                        n += 1;
                        if n == MAX_PASSES {
                            // Partial progress is useful for reads, but cannot confirm an
                            // absent request or a complete final sync before signing.
                            out.faults
                                .push("the home is still changing. Sync again".into());
                            break;
                        }
                    }
                    Ok(PassEnd::Settled) => break,
                    Err(e) => {
                        outcome = Err(e);
                        break 'homes;
                    }
                }
            }
            if out.records != before && !visited.is_empty() {
                if rounds < MAX_ROUNDS {
                    rounds += 1;
                    visited.clear();
                } else {
                    out.faults.push("the homes are still changing. Sync again".into());
                }
            }
            visited.push(home);
        }
        if self.engine.stopped().is_some() {
            out.stopped = self.engine.status().detail;
        }
        // A local omission during ingestion, push or conflict resolution cannot
        // confirm publication or prove that a pending request is absent.
        if out.failure.is_none() && self.engine.stats().skipped_reads != 0 {
            out.failure = Some(CliError::refused(
                "unavailable",
                "sync needs a complete local read. Reopen the library and try again",
            ));
        }
        if outcome.is_ok() && out.stopped.is_none() && out.failure.is_none() {
            // A partial feed or a race cannot establish that a reserved record is absent.
            self.settle_after_sync(out.faults.is_empty());
            self.state.last_sync_ms = Some(env.now());
            self.state.backoff_until_ms = None;
        }
        for ns in &out.changed {
            *self.state.arrived.entry(ns.clone()).or_default() += 1;
        }
        // What was verified and stored is committed even when a pass failed.
        self.persist()?;
        for warning in &out.warnings {
            env.say(&format!("Warning: {warning}"));
        }
        outcome?;
        if out.stopped.is_some() {
            return Ok(out);
        }
        if let Some(e) = out.failure.take() {
            return Err(e);
        }
        Ok(out)
    }

    /// One exchange pass with `home`.
    fn pass(&mut self, env: &mut Env, home: &str, out: &mut Synced) -> CliResult<PassEnd> {
        let mut moved = false;
        for _ in 0..MAX_STEPS {
            if let Err(error) = self.advance_exchange_clock(env.now()) {
                self.abort(home);
                return Err(error);
            }
            let step = match self.engine.exchange_next(home) {
                Ok(s) => s,
                Err(e) => {
                    self.abort(home);
                    return Err(e.into());
                }
            };
            match step {
                Step::Done => return Ok(if moved { PassEnd::Moved } else { PassEnd::Settled }),
                Step::Waiting => {
                    self.abort(home);
                    return Err(CliError::local("the exchange is waiting for an answer"));
                }
                Step::NeedCall(need) => {
                    if let Err(e) = self.provide_call(home, need.ticket) {
                        self.abort(home);
                        return Err(e);
                    }
                }
                Step::Request(r) => {
                    let req = HttpRequest {
                        method: r.method,
                        url: r.url.clone(),
                        headers: r.headers.clone(),
                        body: r.body.clone(),
                    };
                    let answer = match env.send(&req) {
                        Ok(a) => a,
                        Err(e) => {
                            self.abort(home);
                            return Err(e);
                        }
                    };
                    moved |= r.method != Method::Get && (200..300).contains(&answer.status);
                    let wait = matches!(answer.status, 429 | 503)
                        .then(|| retry_after(&answer).unwrap_or(5));
                    let refusal = home_result(&answer);
                    if let Err(error) = self.advance_exchange_clock(env.now()) {
                        self.abort(home);
                        return Err(error);
                    }
                    let mut report = match self.engine.exchange_answer(home, r.ticket, answer) {
                        Ok(rep) => rep,
                        Err(e) => {
                            self.abort(home);
                            return Err(e.into());
                        }
                    };
                    if !report.store.is_empty() {
                        self.replica.store(&report.store)?;
                        out.stored += report.store.len();
                        moved = true;
                    }
                    // A change of authority can rotate a namespace key. Open this member's
                    // new shares before the exchange moves on to records and blobs.
                    let authority = &report.changes.authority;
                    if (authority.seq.0 != authority.seq.1 || authority.reorganized)
                        && self.engine.stopped().is_none()
                    {
                        if let Some(opened) = unlock_member_epochs(&mut self.engine, &self.identity)
                            .inspect_err(|_| self.abort(home))?
                        {
                            report.changes.namespaces.extend(opened.namespaces);
                        }
                    }
                    // A repeated head or an unchanged (n, n) sequence is not progress.
                    moved |= authority.seq.0 != authority.seq.1
                        || authority.reorganized
                        || !report.changes.namespaces.is_empty();
                    out.records += report.changes.namespaces.len();
                    for ns in report.changes.namespaces.keys() {
                        if !out.changed.contains(ns) {
                            out.changed.push(ns.clone());
                        }
                    }
                    for f in &report.faults {
                        if let Fault::AuthorityDeferred { detail, .. } = f {
                            out.deferred = true;
                            if !out.warnings.contains(detail) {
                                out.warnings.push(detail.clone());
                            }
                            continue;
                        }
                        out.faults.push(describe(f));
                        if matches!(out.failure, None | Some(CliError::HeadAhead)) {
                            // A member its home turns away is told why, in the home's word: it can't fetch the entry
                            // that says so. One that the history here doesn't name is still waiting to be let in.
                            let member = matches!(self.engine.me(), colophon_core::v05::account::Standing::Member(_));
                            let out_of_it = refusal
                                .as_deref()
                                .and_then(|code| code.strip_prefix("refused:"))
                                .filter(|code| matches!(*code, "revoked" | "expired"))
                                .filter(|_| member && matches!(f, Fault::Unauthorized { .. }))
                                .and_then(|code| Some(CliError::standing(code, crate::words::reason(code)?)));
                            out.failure = out_of_it.or_else(|| failure_of(f)).or(out.failure.take());
                        }
                    }
                    if let Some(secs) = wait {
                        self.abort(home);
                        self.state.backoff_until_ms = Some(env.now() + secs as i64 * 1000);
                        let _ = self.persist();
                        let why = refusal.as_deref().and_then(crate::words::reason);
                        return Err(CliError::wait(why.unwrap_or(ASKED_TO_WAIT), env.now(), secs));
                    }
                }
            }
        }
        self.abort(home);
        // What it moved is kept: a pass that was still moving carries on in the next one.
        if moved {
            return Ok(PassEnd::StepLimit);
        }
        Err(CliError::local("an exchange pass did not end."))
    }

    fn advance_exchange_clock(&mut self, now: i64) -> CliResult<()> {
        // A large upload can outlast the head verifier's 60-second allowance.
        if now.saturating_sub(self.engine.account().now_ms()) >= 15_000 {
            self.engine.advance(now)?;
        }
        Ok(())
    }

    fn abort(&mut self, home: &str) {
        if let Ok(report) = self.engine.exchange_abort(home) {
            let _ = self.replica.store(&report.store);
        }
    }

    /// The signed call that asks `home` for a ticket to its stream.
    pub(crate) fn stream_call(&mut self, home: &str) -> CliResult<Vec<u8>> {
        let action = self.engine.stream_begin_call(home, &self.identity.public().signing, fresh()?)?;
        let signatures = sign_steps(&self.identity, action.steps())?;
        let written = self.engine.finish_write(action, signatures)?;
        written.artifact.ok_or_else(|| CliError::local("the core returned no call"))
    }

    /// Build, sign and give the call the engine asked for: everything in it is the engine's.
    fn provide_call(&mut self, home: &str, ticket: u64) -> CliResult<()> {
        let key = self.identity.public().signing;
        let action = self
            .engine
            .exchange_begin_call(home, ticket, &key, fresh()?)?;
        let signatures = sign_steps(&self.identity, action.steps())?;
        let written = self.engine.finish_write(action, signatures)?;
        let call = written
            .artifact
            .ok_or_else(|| CliError::local("the core returned no call"))?;
        self.engine.exchange_provide_call(home, ticket, &call)?;
        Ok(())
    }
}

/// Answer only the verified shares the engine offers this member. A successful unlock
/// also loads the records. With no shares, the initial open still needs to load them.
fn unlock_member_epochs(
    engine: &mut Engine<Replica>,
    identity: &SoftwareIdentity,
) -> CliResult<Option<Changes>> {
    let steps = engine.begin_unlock_epochs();
    if steps.is_empty() {
        return Ok(None);
    }
    let mut answers = Vec::with_capacity(steps.len());
    for step in steps {
        let shared = identity
            .agree(&step.peer)
            .map_err(|_| CliError::local("a share could not be opened with this key"))?;
        answers.push(EpochSecret { step, shared });
    }
    Ok(Some(engine.finish_unlock_epochs(answers)?))
}

/// Open the account through the slot that names this controller alone (§7.2), with its own
/// key; the engine then reads the records.
fn unlock_own_slot(engine: &mut Engine<Replica>, identity: &SoftwareIdentity) -> CliResult<()> {
    let me = identity.id();
    let slot = engine
        .slots()?
        .into_iter()
        .find(|o| o.controllers.len() == 1 && o.controllers[0].0 == me)
        .ok_or_else(|| CliError::local("this key doesn't open the library: none of its locked copies is sealed to it. If it was just added, run the same `colophon keys add` again where it was added"))?;
    let secrets = engine
        .begin_unlock_slot(slot.index)?
        .iter()
        .map(|i| answer_with_identity(identity, i))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| CliError::local("the slot could not be opened with this key"))?;
    engine.finish_unlock_slot(slot.index, &secrets)?;
    Ok(())
}

/// How long tool receipts are kept, in days (docs/agent-access.md §6): `COLOPHON_RECEIPT_DAYS`,
/// 1 to 3,650, else 30. At-most-once holds for a request ID only while its receipt is kept.
pub fn receipt_days() -> u32 {
    std::env::var("COLOPHON_RECEIPT_DAYS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|d| (1..=3_650).contains(d))
        .unwrap_or(DEFAULT_RECEIPT_DAYS)
}
/// The default receipt retention.
pub const DEFAULT_RECEIPT_DAYS: u32 = 30;

/// The points of a call between which a crash can fall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallStep {
    /// The reservation is committed; nothing is signed.
    Reserved,
    /// The record is signed and finished; nothing is stored.
    Signed,
    /// The record is stored; the ledger is not committed with it yet.
    Stored,
}

/// Where `Session::call_until` stops (the `test-hooks` feature).
#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interrupt {
    /// Run to the end.
    None,
    /// After the reservation is committed, before signing.
    AfterReserve,
    /// After the record is stored, before the ledger is committed with it.
    AfterStore,
    /// End the process after signing and finishing, before the record is stored.
    AbortAfterSign,
}

/// Report the earlier of the signed end and a limit in the same verified history.
/// The cached end also caps new pairings. Signed terms stay unchanged.
pub(crate) fn apply_law_end(
    account: &colophon_core::v05::account::Account,
    info: &mut colophon_core::v05::account::MemberInfo,
) {
    if let Some(end) = account.member_law_end_ms(&info.member.id) {
        info.expires_ms = Some(info.expires_ms.map_or(end, |at| at.min(end)));
    }
}

/// This member as the verified history has it, for `status`.
pub fn standing_json(s: &Standing) -> Option<Value> {
    match s {
        Standing::Member(m) => serde_json::to_value(m.as_ref()).ok(),
        Standing::Unknown(_) => Some(json!({"unknown": true})),
        Standing::Controller(_) => None,
    }
}

/// What a sync says while the home's own wait runs.
const ASKED_TO_WAIT: &str = "The library's home asked this computer to wait.";

fn describe(f: &Fault) -> String {
    match f {
        Fault::Refused { what, code, .. } => crate::words::home_refused(what, code),
        Fault::Unauthorized { .. } => {
            "The library's home wants this key to sign in again before it answers.".into()
        }
        Fault::Status { status, .. } => crate::words::home_status(*status),
        Fault::More { .. } => "More waits on the home; the next sync fetches it.".into(),
        other => failure_of(other).map_or_else(
            || "The library's home answered something this computer looks at again next time.".into(),
            |e| e.detail().to_string(),
        ),
    }
}

/// Whether a home's fault means the sync failed, and how: a refusal of what we sent keeps its
/// code (this member's own standing refused is exit 3, anything else exit 2), a home that
/// misbehaves (rolls back, forks, serves other bytes) is a refusal of the home, and a home that
/// fails (5xx, stuck, unreadable answers) is a transport failure. A feed left for the next sync and a lost live race are not failures.
fn failure_of(f: &Fault) -> Option<CliError> {
    let refused = |code: &str, what: &str| Some(CliError::refused(code, what));
    match f {
        Fault::Refused { what, code, .. } => {
            let reason = code.strip_prefix("refused:").unwrap_or(code);
            refused(reason, &crate::words::home_refused(what, code))
        }
        Fault::Rollback { .. } => refused(
            "rollback",
            "The library's home now shows less of the library than it did before, so this \
             computer stopped trusting it. Nothing here was changed.",
        ),
        Fault::Fork { .. } => refused(
            "fork",
            "The library's home shows a history that doesn't match this computer's, so this \
             computer stopped trusting it. Nothing here was changed.",
        ),
        Fault::ForeignAccount { .. } => refused(
            "fork",
            "That home keeps another library, not this one. Check the library's address.",
        ),
        Fault::BadObject { code, .. } => refused(
            code,
            "The library's home sent something that doesn't check out, so this computer didn't keep it.",
        ),
        Fault::Mismatch { .. } => refused(
            "mismatch",
            "The library's home holds something other than what this computer sent it.",
        ),
        Fault::Conflict { .. } => refused(
            "conflict",
            "The library's home already holds something else in the same place.",
        ),
        Fault::HeadAhead { .. } => Some(CliError::HeadAhead),
        Fault::Redirect { .. } => refused(
            "unavailable",
            "The library's home sent this computer somewhere else, which it doesn't follow.",
        ),
        Fault::Status { status, .. } if *status >= 500 => {
            Some(CliError::transport(crate::words::home_status(*status)))
        }
        // Every status the engine passes on is one it did not expect for that request; the
        // 404s that mean "nothing there yet" (the head of a new home, its history before the
        // first upload, a predecessor entry, a blob chunk no listing named, a batch route the
        // home lacks) it handles itself and reports no fault for. So a 404 here is a record
        // the home listed and does not serve, or a write it did not take, and fails the sync.
        Fault::Status { status, .. } => {
            refused("unavailable", &crate::words::home_status(*status))
        }
        Fault::Malformed { .. } => Some(CliError::transport(
            "The library's home sent an answer this computer couldn't read. Try again later.",
        )),
        Fault::NoProgress { code: Some(_), .. } => refused(
            "newerFormat",
            "The library has a change this version of colophon can't read. Update colophon, then try again.",
        ),
        Fault::NoProgress { .. } => Some(CliError::transport(
            "The library's home stopped sending more. Try again later, and update this app if that doesn't help.",
        )),
        // The engine reports this only when the home refused a call this member signed (a call
        // it merely asked for is made and sent without a fault): the member's access was
        // removed or has ended, as far as this home knows.
        Fault::Unauthorized { purpose, .. } => Some(CliError::standing(
            "notGranted",
            &format!(
                "The library's home refused this key's signed {purpose}: its access was removed \
                 or has ended. Ask the person who keeps the library."
            ),
        )),
        Fault::More { .. }
        | Fault::CursorReset { .. }
        | Fault::Race { .. }
        | Fault::AuthorityDeferred { .. } => None,
    }
}
