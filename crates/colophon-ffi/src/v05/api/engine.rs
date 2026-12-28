//! `AccountEngine`: the session an app runs. It holds the core's engine (which holds the
//! account), reads the host's record source, and exposes reads, writes, live state, blobs,
//! imports, checkpoints and the exchange with a home as typed values the host performs.
//!
//! `record_due`, `set_read_scope`, `lock`, `accept_seed_transfer`
//! and the artifact of a link or call are forwards of the core's engine (see `session.rs`); a
//! session is one object.
use super::action::{next_owner, AccountAction};
use super::convert as cv;
use super::fault::AccountError;
use super::pairing::AccountPairing;
use super::types::*;
use super::{guard, Cell, HostFault, HostSource, Source, Versions};
use colophon_core::blobs::{BlobRead, BlobWriter};
use colophon_core::model::Outcome;
use colophon_core::v05::account::{
    admitted_request, Account, Admission, HomeRequestFetched, LawStatement,
};
use colophon_core::v05::engine::blobs::BlobAvailability as CoreAvail;
use colophon_core::v05::engine::exchange::{Fault, Method, Report as CoreReport, Response, Step};
use colophon_core::v05::engine::live::PendingLive;
use colophon_core::v05::engine::{Engine, EngineOptions, OpenMode as CoreOpen, Saved, VerifyBatchError};
use colophon_core::v05::live::LiveVerdict as CoreLive;
use colophon_core::v05::pairing::ConfirmedPairing;
use colophon_core::v05::records::{HeldRecord, Level};
use colophon_core::v05::slots::PrfInput;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[cfg(feature = "native05")]
mod combine;
#[cfg(feature = "native05")]
pub use combine::{CloseAsideSessionHost, CombineSessionHost};

type R<T> = Result<T, AccountError>;
#[cfg(feature = "native05")]
type CombineReader = Arc<AccountEngine>;
#[cfg(not(feature = "native05"))]
type CombineReader = AccountEngine;

const DEFAULT_BATCH: u64 = 16_384;

/// The account engine over a host record source.
#[cfg_attr(feature = "native05", derive(uniffi::Object))]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub struct AccountEngine {
    eng: Cell<Engine<Source>>,
    pub(crate) owner: u64,
    /// What 0.6 session endpoints read instead of taking the engine's lock (`sessions.rs`).
    pub(crate) gate: super::sessions::SessionGate,
    versions: Versions,
    fault: HostFault,
    /// The saved folds a fast open answers from, outside the engine's lock: set when the keys open before the load,
    /// dropped by the first call that finds the engine loaded. Taken alone, never while waiting on the engine.
    saved: Mutex<Option<Arc<colophon_core::v05::engine::SavedReader>>>,
}

/// The 32-byte seeds cut from a call's entropy: held in one exact-size heap block that is
/// overwritten with zeros when this value drops, on every path (a refusal included).
pub(crate) struct Seeds(Vec<[u8; 32]>);
impl std::ops::Index<usize> for Seeds {
    type Output = [u8; 32];
    fn index(&self, i: usize) -> &[u8; 32] {
        &self.0[i]
    }
}
impl Drop for Seeds {
    fn drop(&mut self) {
        for s in &mut self.0 {
            wipe(s);
        }
    }
}
pub(crate) fn seeds32(entropy: &[u8], n: usize) -> R<Seeds> {
    if entropy.len() != 32 * n {
        return Err(AccountError::bound(&format!(
            "this call takes {} bytes of fresh entropy",
            32 * n
        )));
    }
    let mut out = Seeds(Vec::with_capacity(n));
    for c in entropy.chunks(32) {
        out.0.push(fixed::<32>(c, "entropy")?);
    }
    Ok(out)
}
fn no_entropy(entropy: &[u8]) -> R<()> {
    if entropy.is_empty() {
        Ok(())
    } else {
        Err(AccountError::bound("this call takes no entropy"))
    }
}
fn method(m: Method) -> HttpMethod {
    match m {
        Method::Get => HttpMethod::Get,
        Method::Post => HttpMethod::Post,
        Method::Put => HttpMethod::Put,
    }
}
pub(crate) fn http_request(r: colophon_core::v05::engine::exchange::Request) -> HttpRequest {
    HttpRequest {
        ticket: r.ticket,
        home: r.home,
        method: method(r.method),
        url: r.url,
        headers: headers(&r.headers),
        body: r.body,
    }
}
pub(crate) fn response(answer: HttpAnswer) -> R<Response> {
    bytes_ok(&answer.body, 128 << 20, "a response body")?;
    let status = u16::try_from(answer.status).map_err(|_| AccountError::bound("status"))?;
    if answer.headers.len() > 256 {
        return Err(AccountError::bound("too many headers"));
    }
    Ok(Response {
        status,
        headers: answer.headers.into_iter().map(|h| (h.name, h.value)).collect(),
        body: answer.body,
    })
}
pub(crate) fn fault_of(f: &Fault) -> ExchangeFault {
    let mut o = ExchangeFault {
        kind: ExchangeFaultKind::Status,
        home: String::new(),
        path: None,
        feed: None,
        code: None,
        what: None,
        why: None,
        purpose: None,
        audience: None,
        endpoints: vec![],
        status: None,
    };
    match f {
        Fault::Rollback { home } => (o.kind, o.home) = (ExchangeFaultKind::Rollback, home.clone()),
        Fault::Fork { home } => (o.kind, o.home) = (ExchangeFaultKind::Fork, home.clone()),
        Fault::BadObject { home, code } => {
            (o.kind, o.home, o.code) = (
                ExchangeFaultKind::BadObject,
                home.clone(),
                Some(code.clone()),
            )
        }
        Fault::ForeignAccount { home } => {
            (o.kind, o.home) = (ExchangeFaultKind::ForeignAccount, home.clone())
        }
        Fault::NoProgress { home, feed, code } => {
            (o.kind, o.home, o.feed, o.code) = (
                ExchangeFaultKind::NoProgress,
                home.clone(),
                Some(feed.clone()),
                code.clone(),
            )
        }
        Fault::Mismatch { home, path } => {
            (o.kind, o.home, o.path) = (
                ExchangeFaultKind::Mismatch,
                home.clone(),
                Some(path.clone()),
            )
        }
        Fault::Refused { home, what, code } => {
            o.kind = ExchangeFaultKind::Refused;
            o.home = home.clone();
            o.what = Some(what.clone());
            o.code = Some(code.clone());
        }
        Fault::AuthorityDeferred { home, detail } => {
            o.kind = ExchangeFaultKind::Refused;
            o.home = home.clone();
            o.what = Some("authority".into());
            o.code = Some("newerFormat".into());
            o.why = Some(detail.clone());
        }
        Fault::Conflict { home, path } => {
            (o.kind, o.home, o.path) = (
                ExchangeFaultKind::Conflict,
                home.clone(),
                Some(path.clone()),
            )
        }
        Fault::Race { home, path } => {
            (o.kind, o.home, o.path) = (ExchangeFaultKind::Race, home.clone(), Some(path.clone()))
        }
        Fault::Unauthorized {
            home,
            purpose,
            audience,
        } => {
            o.kind = ExchangeFaultKind::Unauthorized;
            o.home = home.clone();
            o.purpose = Some(purpose.clone());
            o.audience = Some(audience.clone());
        }
        Fault::Redirect { home, endpoints } => {
            o.kind = ExchangeFaultKind::Redirect;
            o.home = home.clone();
            o.endpoints = endpoints.clone();
        }
        Fault::Malformed { home, why } => {
            (o.kind, o.home, o.why) = (
                ExchangeFaultKind::Malformed,
                home.clone(),
                Some(why.clone()),
            )
        }
        Fault::CursorReset { home } => {
            (o.kind, o.home) = (ExchangeFaultKind::CursorReset, home.clone())
        }
        Fault::More { home, feed } => {
            (o.kind, o.home, o.feed) = (ExchangeFaultKind::More, home.clone(), Some(feed.clone()))
        }
        Fault::HeadAhead { home } => {
            (o.kind, o.home) = (ExchangeFaultKind::HeadAhead, home.clone())
        }
        Fault::Status { home, status } => {
            (o.kind, o.home, o.status) = (
                ExchangeFaultKind::Status,
                home.clone(),
                Some(u32::from(*status)),
            )
        }
    }
    o
}
fn report(r: &CoreReport) -> Report {
    Report {
        store: cv::store_list(&r.store),
        changes: cv::changes(&r.changes),
        faults: r.faults.iter().map(fault_of).collect(),
    }
}
fn headers(h: &[(String, String)]) -> Vec<Header> {
    h.iter()
        .map(|(n, v)| Header {
            name: n.clone(),
            value: v.clone(),
        })
        .collect()
}
fn blob_bytes(r: BlobRead) -> R<Vec<u8>> {
    match r {
        BlobRead::Available(b) => Ok(b),
        BlobRead::Missing => Err(AccountError::Unavailable {
            code: "unavailable".into(),
            detail: "the blob is not held here".into(),
        }),
        BlobRead::Inaccessible(d) => Err(AccountError::denied("notReadable", &d)),
        BlobRead::Invalid(d) => Err(AccountError::Malformed {
            code: "malformed".into(),
            detail: d,
        }),
    }
}
macro_rules! outcome_json {
    ($o:expr) => {
        serde_json::to_string(&$o)
            .map_err(|_| AccountError::internal("a result could not be written"))
    };
}
macro_rules! write_json {
    ($o:expr) => {
        serde_json::to_string(&$o)
            .map_err(|_| AccountError::internal("a result could not be written"))
    };
}

pub(crate) enum Prepared {
    Action(Box<colophon_core::v05::account::PendingAction>),
    Denied(colophon_core::model::Denial),
}
/// A law entry's change: `{"operation": "amend"|"propose"|"proposeRecovery", "law": {…}}`,
/// `{"operation": "cancel"}`, `{"operation": "act", "act": name}`, or at a fork
/// `{"operation": "settle", "kept": {"seq", "digest"}}`, one of `fork_candidates`.
fn law_change(change_json: &str) -> R<colophon_core::v05::account::LawChange> {
    use colophon_core::v05::account::LawChange;
    let v = auth_json(change_json, "the law change")?;
    let law = || -> R<colophon_law::Law> {
        colophon_law::file::parse_law(&v["law"])
            .map_err(|e| AccountError::bad(format!("the law: {}", e.0)))
    };
    match v["operation"].as_str() {
        Some("amend") => Ok(LawChange::Amend(law()?)),
        Some("propose") => Ok(LawChange::Propose(law()?)),
        Some("proposeRecovery") => Ok(LawChange::ProposeRecovery(law()?)),
        Some("cancel") => Ok(LawChange::Cancel),
        Some("settle") => match (v["kept"]["seq"].as_u64(), v["kept"]["digest"].as_str()) {
            (Some(seq), Some(digest)) => Ok(LawChange::Settle { seq, digest: digest.to_owned() }),
            _ => Err(AccountError::bad("a settlement names the entry it keeps")),
        },
        Some("act") => match v["act"].as_str() {
            Some(name) => Ok(LawChange::Act(name.to_owned())),
            None => Err(AccountError::bad("an act names its act")),
        },
        _ => Err(AccountError::bad("the law change names an operation")),
    }
}
/// What `change_json` asks for. Besides `law_change`'s shapes, it may be one named act with its
/// arguments, `{"operation": "do", "act": name, "args": {…}}`, several that stand or fall
/// together, `{"operation": "do", "acts": [{"act", "args"}, …]}`, or acts the recovery keys do,
/// `{"operation": "recover", "acts": […]}`: the core builds the change they make to the law in
/// force.
enum AskedChange {
    /// Letting someone in, or giving them more: also open to a key that may do only that.
    Admit(String, Value),
    Acts(Vec<(String, Value)>),
    Recover(Vec<(String, Value)>),
    Law(Box<colophon_core::v05::account::LawChange>),
}
fn asked_change(change_json: &str, v: &Value, keys: &[Value]) -> R<AskedChange> {
    let act = |v: &Value| -> R<(String, Value)> {
        let name = v["act"]
            .as_str()
            .ok_or_else(|| AccountError::bad("a named act names its act"))?;
        Ok((name.to_owned(), v["args"].clone()))
    };
    let acts = || -> R<Vec<(String, Value)>> {
        match &v["acts"] {
            Value::Null => Ok(vec![act(v)?]),
            Value::Array(list) if list.len() <= MAX_NAMES => list.iter().map(act).collect(),
            _ => Err(AccountError::bad("the acts are a list")),
        }
    };
    Ok(match v["operation"].as_str() {
        Some("do") => match acts()?.as_slice() {
            [(name, args)]
                if keys.is_empty() && matches!(name.as_str(), "member.add" | "member.access") =>
            {
                AskedChange::Admit(name.clone(), args.clone())
            }
            acts => AskedChange::Acts(acts.to_vec()),
        },
        Some("recover") => AskedChange::Recover(acts()?),
        _ => AskedChange::Law(Box::new(law_change(change_json)?)),
    })
}
/// The permissions the host confirmed before the final exchange. The statement and the entry both
/// pass through here: never ask a key to sign a loss that was not confirmed.
fn approved_scopes<'a>(engine: &Engine<Source>, v: &'a Value) -> R<&'a [Value]> {
    let approved = match v.get("approvedFinalSync") {
        None => &[][..],
        Some(Value::Array(scopes)) => scopes.as_slice(),
        Some(_) => {
            return Err(AccountError::bad(
                "approvedFinalSync must list the approved permissions",
            ))
        }
    };
    if !approved.is_empty() {
        engine.check_final_sync_reads()?;
    }
    Ok(approved)
}
/// What was checked of each home `acts` let in: `addresses` says where each one's request was
/// fetched, in the order of the acts that carry one.
fn fetched_homes(
    account: &Account,
    acts: &[(String, Value)],
    addresses: &[String],
) -> R<Vec<Admission>> {
    let mut requests = Vec::new();
    for (act, args) in acts {
        requests.extend(admitted_request(act, args)?);
    }
    if requests.len() != addresses.len() {
        return Err(AccountError::bad("name the address each home's request was fetched from"));
    }
    requests
        .iter()
        .zip(addresses)
        .map(|(request, address)| {
            let home = HomeRequestFetched::from_home(account.id(), address, request)?;
            Ok(Admission::Home(home))
        })
        .collect()
}
/// The statement to sign for a change, with no way to write it: whom it lets in may still be
/// unchecked.
fn law_statement(
    engine: &Engine<Source>,
    change_json: &str,
    keys: Vec<Value>,
    signers: &[String],
) -> R<LawStatement> {
    let v = auth_json(change_json, "the law change")?;
    let account = engine.account();
    let statement = match asked_change(change_json, &v, &keys)? {
        AskedChange::Admit(act, args) => account.admit_statement(&act, &args, signers)?,
        AskedChange::Acts(acts) => account.acts_statement(&acts, keys, signers)?,
        AskedChange::Recover(acts) => account.recovery_acts_statement(&acts, keys, signers)?,
        AskedChange::Law(change) => account.begin_law_evidence(*change, keys, signers)?.into(),
    };
    Ok(statement.approve_final_sync(approved_scopes(engine, &v)?)?)
}
/// The change itself. It lets in the homes at `homes` ([`fetched_homes`]) and nobody else.
fn law_evidence(
    engine: &Engine<Source>,
    change_json: &str,
    homes: &[String],
    keys: Vec<Value>,
    signers: &[String],
    seed: Option<[u8; 32]>,
) -> R<colophon_core::v05::account::LawEvidence> {
    let v = auth_json(change_json, "the law change")?;
    let account = engine.account();
    let evidence = match asked_change(change_json, &v, &keys)? {
        AskedChange::Admit(act, args) if homes.is_empty() => {
            account.begin_admit(&act, &args, signers, seed)?
        }
        AskedChange::Acts(acts) if homes.is_empty() => {
            account.begin_acts(&acts, keys, signers, seed)?
        }
        AskedChange::Acts(acts) => {
            let admissions = fetched_homes(account, &acts, homes)?;
            account.begin_acts_admitting(&acts, admissions, keys, signers, seed)?
        }
        AskedChange::Recover(acts) if homes.is_empty() => {
            account.begin_recovery_acts(&acts, keys, signers, seed)?
        }
        AskedChange::Recover(acts) => {
            let admissions = fetched_homes(account, &acts, homes)?;
            account.begin_recovery_acts_admitting(&acts, admissions, keys, signers, seed)?
        }
        AskedChange::Law(change) if homes.is_empty() => {
            account.begin_law_evidence(*change, keys, signers)?
        }
        AskedChange::Admit(..) | AskedChange::Law(_) => {
            return Err(AccountError::bad("that change lets no home in"))
        }
    };
    Ok(evidence.approve_final_sync(approved_scopes(engine, &v)?)?)
}
/// A draft law to check or preview: a law file, or `{"act": name, "args": {…}}` for the law a
/// named act would leave in force.
fn law_draft_for(
    account: &colophon_core::v05::account::Account,
    draft_json: &str,
) -> R<colophon_law::Law> {
    let v = auth_json(draft_json, "the draft law")?;
    match v["act"].as_str() {
        Some(act) => Ok(account.act_draft(act, &v["args"])?),
        None => law_draft(draft_json),
    }
}
fn law_view(view: colophon_core::v05::Result<colophon_core::v05::account::LawView>) -> R<String> {
    let view = view?;
    let mut value = view.value;
    value["text"] = Value::String(view.text);
    Ok(value.to_string())
}
/// Refuses a module with a translation no reader would take, before anything is signed.
fn module_translations_read(args: &Value) -> R<()> {
    let module = colophon_law::modules::installed::Module::of(args)
        .map_err(|e| AccountError::bad(format!("the module: {}", e.0)))?;
    if module.is_open() {
        return Ok(());
    }
    let mut kinds = std::collections::BTreeMap::new();
    for (namespace, documents) in &module.kinds {
        let documents = documents.as_array().cloned().unwrap_or_default();
        kinds.insert(namespace.as_str(), colophon_core::v05::kinds::Kinds::parse(documents)?);
    }
    for (name, document) in &module.translations {
        colophon_translate::check_brought(document, &kinds)
            .map_err(|e| AccountError::bad(format!("the module's translation {name}: {e}")))?;
    }
    Ok(())
}
fn law_draft(draft_json: &str) -> R<colophon_law::Law> {
    colophon_law::file::parse_law(&auth_json(draft_json, "the draft law")?)
        .map_err(|e| AccountError::bad(format!("the draft law: {}", e.0)))
}

fn done(p: colophon_core::v05::Result<colophon_core::v05::account::PendingAction>) -> R<Prepared> {
    Ok(Prepared::Action(Box::new(p?)))
}
pub(crate) fn identity_of(i: &AccountIdentity) -> R<colophon_core::v05::account::Identity> {
    use colophon_core::v05::account::Identity;
    if i.id.len() != 32
        || !i
            .id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(AccountError::bad("an identity names a 32-hex key ID"));
    }
    Ok(match i.kind {
        AccountIdentityKind::Controller => Identity::Controller(i.id.clone()),
        AccountIdentityKind::Member => Identity::Member(i.id.clone()),
    })
}
#[allow(clippy::useless_conversion)] // a `Block` is a `Vec<u8>` in the web build
impl AccountEngine {
    fn save_with(
        &self,
        nonce_seed: Vec<u8>,
        compact: bool,
        folds: bool,
    ) -> Result<SavedState, AccountError> {
        let mut nonce_seed = nonce_seed;
        let r = self.run(|e| {
            let n = fixed::<32>(&nonce_seed, "the nonce seed")?;
            let s = if compact {
                e.compact(n)?
            } else if folds {
                e.save_for_next_open(n)?
            } else {
                e.save(n)?
            };
            Ok(SavedState {
                verifier: s.verifier.into(),
                checkpoint: s.checkpoint.into(),
                parts: s
                    .parts
                    .into_iter()
                    .map(|(namespace, bytes)| SavedPart { namespace, bytes: bytes.into() })
                    .collect(),
                kept: s.kept.into_iter().collect(),
            })
        });
        wipe(&mut nonce_seed);
        r
    }
}

#[allow(clippy::useless_conversion)] // as above
fn saved_in(s: SavedState) -> R<Option<Saved>> {
    if s.verifier.is_empty() && s.checkpoint.is_empty() {
        return Ok(None);
    }
    list_len(&s.parts, "saved parts")?;
    if s.parts.len() > MAX_NAMES {
        return Err(AccountError::bound("too many saved parts"));
    }
    Ok(Some(Saved {
        verifier: s.verifier.into(),
        checkpoint: s.checkpoint.into(),
        parts: s
            .parts
            .into_iter()
            .map(|p| (p.namespace, p.bytes.into()))
            .collect(),
        kept: Default::default(),
    }))
}

impl AccountEngine {
    /// Run a call over the locked engine. A host callback that failed during the call and left
    /// the call unable to finish is reported as `Host` with the host's message; an engine that
    /// has become unusable is reported as `Integrity`.
    /// Runs `f` on the engine, after the load a fast open deferred (`unlock_epochs_before_load`): every call that
    /// may need the records sees them loaded.
    /// Whether a read of the current call was refused because the host's app is being suspended.
    fn suspended(&self) -> bool {
        self.fault.lock().is_ok_and(|f| f.as_ref().is_some_and(AccountError::is_storage_suspended))
    }
    pub(crate) fn run<T>(&self, f: impl FnOnce(&mut Engine<Source>) -> R<T>) -> R<T> {
        self.run_with(true, f)
    }
    /// [`run`](Self::run) without forcing a deferred load: only for reads that are answered from the authority side
    /// or the saved state (the first screen while the records load).
    pub(crate) fn run_early<T>(&self, f: impl FnOnce(&mut Engine<Source>) -> R<T>) -> R<T> {
        self.run_with(false, f)
    }
    fn run_with<T>(&self, load: bool, f: impl FnOnce(&mut Engine<Source>) -> R<T>) -> R<T> {
        guard(|| {
            if let Ok(mut h) = self.fault.lock() {
                *h = None;
            }
            let mut g = self.eng.lock()?;
            // An engine that became unusable (its source or home was inconsistent) answers
            // nothing more, reads included.
            if let Err(poisoned) = g.advance(0) {
                return Err(AccountError::integrity(format!(
                    "{}: {}",
                    poisoned.code(),
                    poisoned.detail()
                )));
            }
            let r = match if load {
                g.ensure_loaded().map_err(AccountError::from)
            } else {
                Ok(())
            } {
                Ok(()) => f(&mut g),
                Err(e) => Err(e),
            };
            // Loaded, locked or unusable: the saved reader answers no more.
            if !g.is_load_deferred() || g.is_locked() || !g.is_usable() {
                if let Ok(mut saved) = self.saved.lock() {
                    *saved = None;
                }
            }
            // A new authority head or key set becomes visible to session endpoints here, while
            // this call still holds the engine: the call returns only once it is installed.
            self.gate.publish(g.account(), g.is_locked());
            match r {
                Ok(v) => Ok(v),
                Err(e) => {
                    // The core says a locked engine refuses by a plain refusal: say it typed.
                    if g.is_locked()
                        && matches!(e, AccountError::Malformed { .. })
                        && e.detail_text().contains("the engine is locked")
                    {
                        return Err(AccountError::locked());
                    }
                    if let Err(poisoned) = g.advance(0) {
                        return Err(AccountError::integrity(format!(
                            "{}: {}",
                            poisoned.code(),
                            poisoned.detail()
                        )));
                    }
                    // Whatever the core made of a read the host's suspension refused: it was only not read.
                    if let Some(h) = self.fault.lock().ok().and_then(|mut h| h.take()) {
                        if matches!(e, AccountError::Unavailable { .. }) || h.is_storage_suspended() {
                            return Err(h);
                        }
                    }
                    Err(e)
                }
            }
        })
    }
    // Acquire the two engines in a stable order even when two apps request opposite combines.
    fn with_destination<T>(
        &self,
        into: &AccountEngine,
        f: impl FnOnce(&Account, &Account) -> R<T>,
    ) -> R<T> {
        if self.owner == into.owner {
            return Err(AccountError::bad("choose two different libraries"));
        }
        if self.owner < into.owner {
            self.acct(|from| into.acct(|kept| f(from, kept)))
        } else {
            into.acct(|kept| self.acct(|from| f(from, kept)))
        }
    }
    // Hold the source signer, readers and destination at one verified snapshot, taking
    // the locks in the same order as with_destination.
    fn with_combine<T>(
        &self,
        into: &AccountEngine,
        readers: &[CombineReader],
        into_owner: &AccountEngine,
        f: impl FnOnce(&Account, &[&Account], &Account, &Account) -> R<T>,
    ) -> R<T> {
        guard(|| {
            let mut engines = vec![self, into, into_owner];
            engines.extend(readers.iter().map(|reader| -> &AccountEngine { reader }));
            engines.sort_unstable_by_key(|engine| engine.owner);
            engines.dedup_by_key(|engine| engine.owner);
            let mut locked = Vec::with_capacity(engines.len());
            for engine in &engines {
                let mut held = engine.eng.lock()?;
                held.advance(0).map_err(|failure| {
                    AccountError::integrity(format!("{}: {}", failure.code(), failure.detail()))
                })?;
                if held.is_locked() {
                    return Err(AccountError::locked());
                }
                locked.push(held);
            }
            let account = |id| {
                let index = engines
                    .binary_search_by_key(&id, |engine| engine.owner)
                    .expect("the combine account was selected before locking");
                locked[index].account()
            };
            let readers = readers
                .iter()
                .map(|reader| account(reader.owner))
                .collect::<Vec<_>>();
            f(
                account(self.owner),
                &readers,
                account(into.owner),
                account(into_owner.owner),
            )
        })
    }

    pub(crate) fn acct<T>(&self, f: impl FnOnce(&Account) -> R<T>) -> R<T> {
        // Account reads come from the authority side, which `open` reads whole: they need no deferred load.
        self.run_early(|e| f(e.account()))
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_inner(
        host: Box<dyn HostSource>,
        listing: Vec<ListedPath>,
        identity: AccountIdentity,
        account: String,
        namespaces: Vec<String>,
        batch: u64,
        saved: SavedState,
        key: Vec<u8>,
        now_ms: i64,
    ) -> R<Self> {
        let saved = saved_in(saved);
        let identity = identity_of(&identity);
        Self::open_with(
            host,
            listing,
            account,
            namespaces,
            batch,
            key,
            |src, paths, options| {
                let saved = saved?;
                Ok(Engine::open_owned(
                    src, paths, identity?, options, saved, now_ms,
                )?)
            },
        )
    }
    /// An engine over the stores a creation returned, keeping the created account unlocked
    /// (`AccountCreation::open_engine`).
    pub(crate) fn open_created_inner(
        host: Box<dyn HostSource>,
        listing: Vec<ListedPath>,
        created: colophon_core::v05::account::Account,
        namespaces: Vec<String>,
        batch: u64,
        key: Vec<u8>,
        now_ms: i64,
    ) -> R<Self> {
        let account = created.id().as_str().to_string();
        Self::open_with(
            host,
            listing,
            account,
            namespaces,
            batch,
            key,
            |src, paths, options| Ok(Engine::open_created(src, paths, created, options, now_ms)?),
        )
    }
    fn open_with(
        host: Box<dyn HostSource>,
        listing: Vec<ListedPath>,
        account: String,
        namespaces: Vec<String>,
        batch: u64,
        mut key: Vec<u8>,
        open: impl FnOnce(Source, Vec<String>, EngineOptions) -> R<Engine<Source>>,
    ) -> R<Self> {
        let r = guard(|| {
            let k: &[u8; 32] = key.as_slice().try_into().map_err(|_| AccountError::bound("the sealed-state key must be exactly 32 bytes"))?;
            list_len(&listing, "the listing")?;
            let ns = names(namespaces, "namespaces")?;
            let versions: Versions = Arc::new(Mutex::new(HashMap::new()));
            let fault: HostFault = Arc::new(Mutex::new(None));
            let mut paths = Vec::with_capacity(listing.len());
            if let Ok(mut v) = versions.lock() {
                for l in listing {
                    if let Some(version) = l.version.filter(|v| !v.is_empty()) {
                        v.insert(l.path.clone(), version);
                    }
                    paths.push(l.path);
                }
            }
            let mut options = EngineOptions::holding(&account, k);
            options.modules = super::modules();
            options.namespaces = ns;
            options.batch = usize::try_from(if batch == 0 { DEFAULT_BATCH } else { batch })
                .map_err(|_| AccountError::bound("batch"))?;
            let busy: super::InCallback = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let src = Source::new(host, versions.clone(), fault.clone(), busy.clone());
            let e = match open(src, paths, options) {
                Ok(e) => e,
                Err(e) => {
                    if matches!(e, AccountError::Unavailable { .. }) {
                        if let Some(h) = fault.lock().ok().and_then(|mut h| h.take()) {
                            return Err(h);
                        }
                    }
                    return Err(e);
                }
            };
            let gate = super::sessions::SessionGate::new(e.account(), e.is_locked());
            Ok(Self {
                eng: Cell::watched(e, busy),
                owner: next_owner(),
                gate,
                versions,
                fault,
                saved: Mutex::new(None),
            })
        });
        wipe(&mut key);
        r
    }
    /// Refuse (typed `Locked`) once `lock` was called. A prepared action, a new one and a
    /// finish all stop here; reads of the verified history keep answering.
    pub(crate) fn ensure_live(&self) -> R<()> {
        self.run(|e| {
            if e.is_locked() {
                Err(AccountError::locked())
            } else {
                Ok(())
            }
        })
    }
    pub(crate) fn prepare(
        &self,
        kind: ActionKind,
        mut entropy: Vec<u8>,
        f: impl FnOnce(&Engine<Source>, &[u8]) -> R<Prepared>,
    ) -> R<AccountAction> {
        if let Err(e) = self.ensure_live() {
            wipe(&mut entropy);
            return Err(e);
        }
        let r = self.run(|e| f(e, &entropy));
        wipe(&mut entropy);
        Ok(match r? {
            Prepared::Action(p) => AccountAction::ready(*p, self.owner, kind),
            Prepared::Denied(d) => AccountAction::denied(&d, self.owner, kind),
        })
    }
    fn provide_prf_inner(&self, action: &AccountAction, results: Vec<PrfAnswer>) -> R<()> {
        guard(|| {
            let r = cv::prf_answers(results)?;
            self.ensure_live()?;
            let p = action.take(self.owner)?;
            let next = self.run(|e| Ok(e.account().provide_prf(p, r)?))?;
            action.put_back(next)
        })
    }
    fn finish_inner(&self, action: &AccountAction, sigs: Vec<Signature>) -> R<Written> {
        guard(|| {
            let sigs = cv::signatures(sigs)?;
            // Locked is judged, and the action taken, under one hold of the engine: a refusal
            // (locked, or a call that could not get the engine) never consumes the action.
            let w = self.run(|e| {
                if e.is_locked() {
                    return Err(AccountError::locked());
                }
                let p = action.take(self.owner)?;
                Ok(e.finish_write(p, sigs)?)
            })?;
            Ok(Written {
                stores: cv::store_list(&w.stores),
                changes: cv::changes(&w.changes),
                artifact: w.artifact,
            })
        })
    }
    fn begin_blob_inner(
        &self,
        namespace: String,
        media_type: String,
        entropy: Vec<u8>,
    ) -> R<AccountBlobWriter> {
        let mut entropy = entropy;
        let r = self.ensure_live().and_then(|()| {
            self.run(|e| {
                let seed = fixed::<32>(&entropy, "entropy")?;
                match e.begin_blob(&namespace, media_type, seed)? {
                    Outcome::Success { value, .. } => Ok(AccountBlobWriter {
                        w: Cell::new(Some(value)),
                    }),
                    Outcome::Failure { reason, detail, .. } => {
                        Err(AccountError::denied(&reason, &detail))
                    }
                }
            })
        });
        wipe(&mut entropy);
        r
    }
    fn begin_live_inner(
        &self,
        namespace: String,
        kind: String,
        payload_json: String,
        entropy: Vec<u8>,
    ) -> R<AccountLiveWrite> {
        let mut entropy = entropy;
        let r = self.ensure_live().and_then(|()| {
            self.run(|e| {
                let seed = fixed::<32>(&entropy, "entropy")?;
                let p = json(&payload_json, "payload")?;
                match e.begin_live_write(&namespace, &kind, p, seed)? {
                    Ok(pl) => Ok(AccountLiveWrite {
                        st: Cell::new(Some(pl)),
                        owner: self.owner,
                    }),
                    Err(d) => Err(AccountError::denied(&d.reason, &d.detail)),
                }
            })
        });
        wipe(&mut entropy);
        r
    }
    fn finish_live_inner(&self, live: &AccountLiveWrite, signature: Signature) -> R<LiveWritten> {
        guard(|| {
            let [sig]: [colophon_core::v05::write::SignatureResult; 1] =
                cv::signatures(vec![signature])?
                    .try_into()
                    .map_err(|_| AccountError::bad("a live write has exactly one signature"))?;
            self.ensure_live()?;
            let pl = {
                let mut s = live.st.lock()?;
                if live.owner != self.owner {
                    return Err(AccountError::wrong_object(
                        "this live write was prepared by another session",
                    ));
                }
                s.take()
                    .ok_or_else(|| AccountError::consumed("this live write is finished"))?
            };
            let w = self.run(|e| Ok(e.finish_live_write(pl, sig)?))?;
            Ok(LiveWritten {
                stores: cv::store_list(&w.stores),
                replaces: w.replaces.map(|(path, sha256)| Replaces { path, sha256 }),
                changes: cv::changes(&w.changes),
            })
        })
    }
}

/// The `begin_*` calls: one typed method per action, in both builds, returning a prepared
/// action. (A macro, because UniFFI returns the object as `Arc` and wasm-bindgen by value.)
macro_rules! begin_methods {
    ($(
        $(#[$m:meta])*
        fn $name:ident($($arg:ident : $t:ty),*) $kind:ident |$eng:ident, $ent:ident| $body:block
    )*) => {
        #[cfg(feature = "native05")]
        #[uniffi::export]
        impl AccountEngine {
            $(
                $(#[$m])*
                pub fn $name(&self $(, $arg: $t)*, entropy: Vec<u8>) -> Result<Arc<AccountAction>, AccountError> {
                    self.prepare(ActionKind::$kind, entropy, |$eng, $ent| $body).map(Arc::new)
                }
            )*
        }
        #[cfg(feature = "web05")]
        #[wasm_bindgen::prelude::wasm_bindgen]
        impl AccountEngine {
            $(
                $(#[$m])*
                pub fn $name(&self $(, $arg: $t)*, entropy: Vec<u8>) -> Result<AccountAction, AccountError> {
                    self.prepare(ActionKind::$kind, entropy, |$eng, $ent| $body)
                }
            )*
        }
    };
}

/// The calls that approve a member spend a confirmed pairing (§9.1). They take the pairing
/// object as their last argument before the entropy, so they are written out per build.
impl AccountEngine {
    /// Refuse a pairing that is not confirmed before anything else, leaving it as it was; the
    /// confirmed one is taken (and so spent) only inside the engine's hold, after the engine is
    /// known to be live.
    fn paired<F>(
        &self,
        kind: ActionKind,
        pairing: &AccountPairing,
        entropy: Vec<u8>,
        f: F,
    ) -> R<AccountAction>
    where
        F: FnOnce(&Engine<Source>, &[u8], ConfirmedPairing) -> R<Prepared>,
    {
        if let Err(e) = pairing.require_confirmed() {
            let mut entropy = entropy;
            wipe(&mut entropy);
            return Err(e);
        }
        self.prepare(kind, entropy, |e, s| f(e, s, pairing.take_confirmed()?))
    }
    fn approve_inner(
        &self,
        request: Vec<u8>,
        terms_json: String,
        signers: Vec<String>,
        evidence: Vec<Signature>,
        pairing: &AccountPairing,
        entropy: Vec<u8>,
    ) -> R<AccountAction> {
        self.paired(ActionKind::Approve, pairing, entropy, |e, s, token| {
            let sd = seeds32(s, 1)?;
            let terms = auth_json(&terms_json, "terms")?;
            let signers = names(signers, "signers")?;
            let evidence = cv::signatures(evidence)?;
            let made = e
                .account()
                .begin_approve(&request, terms, &signers, sd[0], token)?;
            done(e.account().begin_law(made, evidence))
        })
    }
    fn write_again_inner(&self, mut entropy: Vec<u8>) -> R<Option<AccountAction>> {
        let r = self.ensure_live().and_then(|()| {
            let seed = seeds32(&entropy, 1)?[0];
            self.run(|e| Ok(e.account().begin_write_again(seed)?))
        });
        wipe(&mut entropy);
        Ok(r?.map(|p| AccountAction::ready(p, self.owner, ActionKind::Write)))
    }
    fn unsent_inner(&self, of: Unsent, picked: Vec<UnsentPick>, mut entropy: Vec<u8>) -> R<Option<AccountAction>> {
        let r = self.ensure_live().and_then(|()| {
            let seed = seeds32(&entropy, 1)?[0];
            list_len(&picked, "picked")?;
            let picked = picked.into_iter().map(|p| (p.id, p.over)).collect();
            let of = UnsentOf::new(of)?;
            self.run(|e| Ok(e.begin_unsent(of.get(), &picked, seed)?.next))
        });
        wipe(&mut entropy);
        Ok(r?.map(|p| AccountAction::ready(p, self.owner, ActionKind::Write)))
    }
    fn upkeep_inner(&self, signers: Vec<String>, mut entropy: Vec<u8>) -> R<Option<AccountAction>> {
        let r = self.ensure_live().and_then(|()| {
            let seed = seeds32(&entropy, 1)?[0];
            let signers = names(signers, "signers")?;
            self.run(|e| Ok(e.account().begin_upkeep(&signers, seed)?))
        });
        wipe(&mut entropy);
        Ok(r?.map(|p| AccountAction::ready(p, self.owner, ActionKind::Upkeep)))
    }
    fn module_kinds_inner(
        &self,
        args_json: &str,
        signers: Vec<String>,
        mut entropy: Vec<u8>,
    ) -> R<Option<AccountAction>> {
        let r = self.ensure_live().and_then(|()| {
            let seed = seeds32(&entropy, 1)?[0];
            let signers = names(signers, "signers")?;
            let args = auth_json(args_json, "the module")?;
            self.run(|e| Ok(e.account().begin_module_kinds(&args, &signers, seed)?))
        });
        wipe(&mut entropy);
        Ok(r?.map(|p| AccountAction::ready(p, self.owner, ActionKind::AddNamespaces)))
    }
}
#[cfg(feature = "native05")]
#[uniffi::export]
impl AccountEngine {
    /// Let in the key that signed `request`, with `terms_json`, spending `pairing`: confirmed on
    /// this device, for this account and exactly the request's `member.signing` (§9.1). Another
    /// account or key, or a pairing confirmed on the joining device, is `refused:outOfScope`; an
    /// expired one `refused:expired`; one that is not confirmed (or already spent) is refused
    /// and left as it was. A confirmed pairing is spent whatever the answer. `evidence` is each
    /// signer's signature over `approve_statement`, as for `begin_law`. Under a law with a delay
    /// the change waits. 32 bytes of entropy.
    pub fn begin_approve(
        &self,
        request: Vec<u8>,
        terms_json: String,
        signers: Vec<String>,
        evidence: Vec<Signature>,
        pairing: Arc<AccountPairing>,
        entropy: Vec<u8>,
    ) -> Result<Arc<AccountAction>, AccountError> {
        self.approve_inner(request, terms_json, signers, evidence, &pairing, entropy)
            .map(Arc::new)
    }
    /// The next thing a library's own key should do unasked, or none: a new epoch where someone
    /// who may no longer read still holds the latest, or the epochs a member is owed. Call it
    /// after each sync as an owner until there is none. 32 bytes of entropy.
    pub fn begin_upkeep(
        &self,
        signers: Vec<String>,
        entropy: Vec<u8>,
    ) -> Result<Option<Arc<AccountAction>>, AccountError> {
        Ok(self.upkeep_inner(signers, entropy)?.map(Arc::new))
    }
    /// Write again the oldest thing this member wrote that the library can't take since a change came second, as it
    /// was and with its date, or none. Only when the person asks (`CameSecond.again` says whether there is one).
    /// Call it again while that is not 0 and fewer wait than before. 32 bytes of entropy.
    pub fn begin_write_again(&self, entropy: Vec<u8>) -> Result<Option<Arc<AccountAction>>, AccountError> {
        Ok(self.write_again_inner(entropy)?.map(Arc::new))
    }
    /// Write again, as this key's own and with today's date, the oldest of `picked` that is left in `unsent_json` and
    /// fits, or none. Only when the person asks. Note `info().again` before storing the write, copy the chunks of a picked
    /// file from the other folder first, and call it again until there is none: `unsent_refused_json`
    /// then says why the rest was left. 32 bytes of entropy.
    pub fn begin_unsent(
        &self,
        of: Unsent,
        picked: Vec<UnsentPick>,
        entropy: Vec<u8>,
    ) -> Result<Option<Arc<AccountAction>>, AccountError> {
        Ok(self.unsent_inner(of, picked, entropy)?.map(Arc::new))
    }
    /// The next entry that adds kinds of record a module brings and this library lacks, or none.
    /// Do them until there is none, then the act `module.install` or `module.upgrade` by
    /// `begin_law`. It takes that act's arguments. 32 bytes of entropy.
    pub fn begin_module_kinds(
        &self,
        args_json: String,
        signers: Vec<String>,
        entropy: Vec<u8>,
    ) -> Result<Option<Arc<AccountAction>>, AccountError> {
        Ok(self.module_kinds_inner(&args_json, signers, entropy)?.map(Arc::new))
    }
}
#[cfg(feature = "web05")]
#[wasm_bindgen::prelude::wasm_bindgen]
impl AccountEngine {
    /// Let in the key that signed `request`, with `terms_json`, spending `pairing`: confirmed on
    /// this device, for this account and exactly the request's `member.signing` (§9.1). Another
    /// account or key, or a pairing confirmed on the joining device, is `refused:outOfScope`; an
    /// expired one `refused:expired`; one that is not confirmed (or already spent) is refused
    /// and left as it was. A confirmed pairing is spent whatever the answer. `evidence` is each
    /// signer's signature over `approve_statement`, as for `begin_law`. Under a law with a delay
    /// the change waits. 32 bytes of entropy.
    pub fn begin_approve(
        &self,
        request: Vec<u8>,
        terms_json: String,
        signers: Vec<String>,
        evidence: Vec<Signature>,
        pairing: &AccountPairing,
        entropy: Vec<u8>,
    ) -> Result<AccountAction, AccountError> {
        self.approve_inner(request, terms_json, signers, evidence, pairing, entropy)
    }
    /// The next thing a library's own key should do unasked, or none: a new epoch where someone
    /// who may no longer read still holds the latest, or the epochs a member is owed. Call it
    /// after each sync as an owner until there is none. 32 bytes of entropy.
    pub fn begin_upkeep(
        &self,
        signers: Vec<String>,
        entropy: Vec<u8>,
    ) -> Result<Option<AccountAction>, AccountError> {
        self.upkeep_inner(signers, entropy)
    }
    /// Write again the oldest thing this member wrote that the library can't take since a change came second, as it
    /// was and with its date, or none. Only when the person asks (`CameSecond.again` says whether there is one).
    /// Call it again while that is not 0 and fewer wait than before. 32 bytes of entropy.
    pub fn begin_write_again(&self, entropy: Vec<u8>) -> Result<Option<AccountAction>, AccountError> {
        self.write_again_inner(entropy)
    }
    /// Write again, as this key's own and with today's date, the oldest of `picked` that is left in `unsent_json` and
    /// fits, or none. Only when the person asks. Note `info().again` before storing the write, copy the chunks of a picked
    /// file from the other folder first, and call it again until there is none: `unsent_refused_json`
    /// then says why the rest was left. 32 bytes of entropy.
    pub fn begin_unsent(
        &self,
        of: Unsent,
        picked: Vec<UnsentPick>,
        entropy: Vec<u8>,
    ) -> Result<Option<AccountAction>, AccountError> {
        self.unsent_inner(of, picked, entropy)
    }
    /// The next entry that adds kinds of record a module brings and this library lacks, or none.
    /// Do them until there is none, then the act `module.install` or `module.upgrade` by
    /// `begin_law`. It takes that act's arguments. 32 bytes of entropy.
    pub fn begin_module_kinds(
        &self,
        args_json: String,
        signers: Vec<String>,
        entropy: Vec<u8>,
    ) -> Result<Option<AccountAction>, AccountError> {
        self.module_kinds_inner(&args_json, signers, entropy)
    }
}

begin_methods! {
    /// Seal the shares a member is owed (§9.4). 32 bytes of entropy.
    fn begin_renew_shares(member: String, signers: Vec<String>) RenewShares |e, s| {
        let sd = seeds32(s, 1)?;
        done(e.account().begin_renew_shares(&member, &names(signers, "signers")?, sd[0]))
    }
    /// End a member's sessions. No entropy.
    fn begin_end_sessions(member: String, signers: Vec<String>) EndSessions |e, s| {
        no_entropy(s)?;
        done(e.account().begin_end_sessions(&member, &names(signers, "signers")?))
    }
    /// End this device's own sessions. No entropy.
    fn begin_end_my_sessions() EndMySessions |e, s| {
        no_entropy(s)?;
        done(e.account().begin_end_my_sessions())
    }
    /// A new epoch for the namespaces. 32 bytes of entropy.
    fn begin_rekey(namespaces: Vec<String>, signers: Vec<String>) Rekey |e, s| {
        let sd = seeds32(s, 1)?;
        done(e.account().begin_rekey(&names(namespaces, "namespaces")?, &names(signers, "signers")?, sd[0]))
    }
    /// Declare namespaces with their kinds and optional grants to existing members.
    /// Requires control. 32 bytes of entropy.
    fn begin_add_namespaces(declarations_json: String, signers: Vec<String>) AddNamespaces |e, s| {
        use colophon_core::v05::write::records::NamespaceDeclaration;
        let sd = seeds32(s, 1)?;
        let declarations: Vec<NamespaceDeclaration> = serde_json::from_value(auth_json(&declarations_json, "the declarations")?)
            .map_err(|err| AccountError::bad(err.to_string()))?;
        done(e.account().begin_add_namespaces(&declarations, &names(signers, "signers")?, sd[0]))
    }
    /// Replace one kind with an additive higher version. Requires control. No entropy.
    fn begin_update_kind(namespace: String, document_json: String, signers: Vec<String>) UpdateKind |e, s| {
        no_entropy(s)?;
        done(e.account().begin_update_kind(&namespace, auth_json(&document_json, "the kind document")?, &names(signers, "signers")?))
    }
    /// A law entry (`change_json`, see `law_statement`), with `evidence`: each signer's
    /// signature over `law_statement`'s bytes, in `signers` order. A raw key signs the bytes; a
    /// passkey or security key gives an assertion over them, with user verification. `keys_json` are descriptors
    /// for keys the new law adds, each with its proof (`account_proven_key_json`) unless it is a signer. The steps then sign the body. No entropy, except 32 bytes for
    /// acts that give a member more. It lets nobody in: `begin_approve` lets in a key whose
    /// pairing is confirmed, `begin_law_with_homes` a home; an act with a `request` here is
    /// `refused:outOfScope`.
    fn begin_law(change_json: String, keys_json: Vec<String>, signers: Vec<String>, evidence: Vec<Signature>) Law |e, s| {
        // 32 bytes of entropy seal the epoch shares of a member given more (`member.access`).
        let seed = if s.is_empty() { None } else { Some(seeds32(s, 1)?[0]) };
        let keys = json_list(&keys_json, MAX_AUTH_JSON, MAX_NAMES, "a key")?;
        let signers = names(signers, "signers")?;
        let evidence = cv::signatures(evidence)?;
        let made = law_evidence(e, &change_json, &[], keys, &signers, seed)?;
        done(e.account().begin_law(made, evidence))
    }
    /// `begin_law` for acts that let homes in (`home.add` with the home's `request` and `terms`),
    /// beside any others. `home_addresses` says where each of those requests was fetched, in the
    /// order of the acts: pass only an address the owner gave, whose home itself answered with that
    /// request over TLS. The request must be a home's, ask only to serve as one and name that
    /// address or a place under it. It lets in no device, app or agent. 32 bytes of entropy.
    fn begin_law_with_homes(change_json: String, home_addresses: Vec<String>, keys_json: Vec<String>, signers: Vec<String>, evidence: Vec<Signature>) Law |e, s| {
        let seed = seeds32(s, 1)?[0];
        let homes = names(home_addresses, "home addresses")?;
        if homes.is_empty() {
            return Err(AccountError::bad("name the address each home's request was fetched from"));
        }
        let keys = json_list(&keys_json, MAX_AUTH_JSON, MAX_NAMES, "a key")?;
        let signers = names(signers, "signers")?;
        let evidence = cv::signatures(evidence)?;
        let made = law_evidence(e, &change_json, &homes, keys, &signers, Some(seed))?;
        done(e.account().begin_law(made, evidence))
    }
    /// Enact a held law change whose delay has passed (the home records it). No entropy.
    fn begin_law_enact(proposal: String) Law |e, s| {
        no_entropy(s)?;
        if e.account().proposal_effects(&proposal)?.1 {
            e.check_final_sync_reads()?;
        }
        done(e.account().begin_law_enact(&proposal))
    }
    /// Enact a held change exactly as it was signed, without anything a member it removes wrote
    /// since: such a member cannot hold off its removal by writing. No entropy.
    fn begin_law_enact_as_signed(proposal: String) Law |e, s| {
        no_entropy(s)?;
        done(e.account().begin_law_enact_as_signed(&proposal))
    }
    /// Prepare this person's controller signature on a project member-link proof. No entropy.
    fn begin_member_link_proof(project: String, member: String, home: String) MemberLinkProof |e, s| {
        no_entropy(s)?;
        done(e.account().begin_member_link_proof(&project, &member, &home))
    }
    /// A self-slot (§8.4). 32 bytes of entropy.
    fn begin_add_slot(signer: String, plan: SlotPlan) AddSlot |e, s| {
        let sd = seeds32(s, 1)?;
        done(e.account().begin_add_slot(&signer, cv::slot_plan(plan)?, sd[0]))
    }
    /// A slot signed by the specified keyring entry signers (§8.4). To reuse a transition
    /// possession assertion for one PRF route, supply both its salt and decoded challenge.
    /// Omit both for fresh core-generated inputs. 32 bytes of entropy.
    fn begin_add_slot_with_signers(entry_signers: Vec<String>, plan: SlotPlan, prf_salt: Option<Vec<u8>>, prf_challenge: Option<Vec<u8>>) AddSlot |e, s| {
        let sd = seeds32(s, 1)?;
        let possession = match (prf_salt, prf_challenge) {
            (None, None) => None,
            (Some(salt), Some(challenge)) => Some(PrfInput {
                salt: fixed(&salt, "PRF salt")?,
                challenge: fixed(&challenge, "PRF challenge")?,
            }),
            _ => return Err(AccountError::bound("supply both PRF salt and challenge")),
        };
        done(e.account().begin_add_slot_with_signers(
            &names(entry_signers, "entry signers")?, cv::slot_plan(plan)?, possession, sd[0]))
    }
    /// A `vault` entry from a new seed. 64 bytes: the new seed, then the entropy.
    fn begin_rotate_vault(signer: String, has_plans: bool, plans: Vec<SlotPlan>) RotateVault |e, s| {
        let sd = seeds32(s, 2)?;
        let plans = if has_plans {
            Some(plans.into_iter().map(cv::slot_plan).collect::<R<Vec<_>>>()?)
        } else { None };
        done(e.account().begin_rotate_vault(&signer, sd[0], plans, sd[1]))
    }
    /// A veto of a pending transition. No entropy.
    fn begin_veto(transition: String, signers: Vec<String>) Veto |e, s| {
        no_entropy(s)?;
        done(e.account().begin_veto(&transition, &names(signers, "signers")?))
    }
    /// Resolve a fork: the anchor and the kept candidate, each `(seq, digest)`. No entropy.
    fn begin_resolve(anchor_seq: u64, anchor_digest: String, kept_seq: u64, kept_digest: String, signers: Vec<String>, rule: RuleKind) Resolve |e, s| {
        no_entropy(s)?;
        done(e.account().begin_resolve((anchor_seq, anchor_digest), (kept_seq, kept_digest),
            &names(signers, "signers")?, cv::rule(rule)))
    }
    /// A record write; `payload_json` is the domain payload. The engine retains the live heads
    /// the write supersedes. 32 bytes of entropy. A write refused for access reasons returns an
    /// action whose `denial` is set.
    fn begin_write(namespace: String, kind: String, payload_json: String) Write |e, s| {
        let sd = seeds32(s, 1)?;
        let p = json(&payload_json, "payload")?;
        Ok(match e.begin_write(&namespace, &kind, p, Level::Write, sd[0])? {
            Ok(a) => Prepared::Action(Box::new(a)),
            Err(d) => Prepared::Denied(d),
        })
    }
    /// A record write whose signed `created` is `claimed_ms` (ms since the Unix epoch) instead
    /// of the engine's clock: an app importing old data keeps each item's original date. Only
    /// `created` changes; a claimed date later than the engine's clock is refused, and so is a
    /// write by a member whose grant has expired by the engine's clock. 32 bytes of entropy.
    fn begin_write_claimed(namespace: String, kind: String, payload_json: String, claimed_ms: i64) Write |e, s| {
        let sd = seeds32(s, 1)?;
        let p = json(&payload_json, "payload")?;
        Ok(match e.begin_write_claimed(&namespace, &kind, p, Level::Write, Some(claimed_ms), sd[0])? {
            Ok(a) => Prepared::Action(Box::new(a)),
            Err(d) => Prepared::Denied(d),
        })
    }
    /// A proposal (§11.6). 32 bytes of entropy.
    fn begin_propose(namespace: String, kind: String, payload_json: String) Propose |e, s| {
        let sd = seeds32(s, 1)?;
        let p = json(&payload_json, "payload")?;
        Ok(match e.begin_write(&namespace, &kind, p, Level::Propose, sd[0])? {
            Ok(a) => Prepared::Action(Box::new(a)),
            Err(d) => Prepared::Denied(d),
        })
    }
    /// Accept or decline proposals. 32 bytes of entropy.
    fn begin_resolution(namespace: String, accept: bool, proposals: Vec<String>) Resolution |e, s| {
        let sd = seeds32(s, 1)?;
        done(e.begin_resolution(&namespace, accept, &names(proposals, "proposals")?, sd[0]))
    }
    /// Retract verified publications from one source library. 32 bytes of entropy.
    fn begin_take_back(namespace: String, source_library: String) Write |e, s| {
        let seed = seeds32(s, 1)?[0];
        Ok(match e.begin_take_back(&namespace, &source_library, seed)? {
            Ok(action) => Prepared::Action(Box::new(action)),
            Err(denial) => Prepared::Denied(denial),
        })
    }
    /// An import batch (the 0.4 batch JSON) under a grant that carries `import`. 32 bytes.
    fn begin_import(namespace: String, batch_json: String) Import |e, s| {
        let sd = seeds32(s, 1)?;
        let v = json(&batch_json, "the import batch")?;
        let b: colophon_core::imports::ImportBatch = serde_json::from_value(v)
            .map_err(|_| AccountError::bad("not an import batch"))?;
        Ok(match e.begin_import(&namespace, &b, sd[0])? {
            Ok(a) => Prepared::Action(Box::new(a)),
            Err(d) => Prepared::Denied(d),
        })
    }
}

#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
impl AccountEngine {
    /// Number of import publications that take-back will retract, by collection.
    pub fn take_back_plan_json(&self, source_library: String) -> Result<String, AccountError> {
        self.acct(|kept| {
            let (counts, review) = kept.take_back_review(&source_library)?;
            Ok(serde_json::json!({"counts": counts, "review": review}).to_string())
        })
    }

    /// Counts in this source member's readable snapshot.
    pub fn copy_plan_json(&self) -> Result<String, AccountError> {
        self.acct(|from| {
            serde_json::to_string(&from.copy_plan(&[])?)
                .map_err(|e| AccountError::internal(&e.to_string()))
        })
    }

    /// The signed deadline of a temporary library, if it has one.
    pub fn test_copy_expiry_ms(&self) -> Result<Option<u64>, AccountError> {
        self.acct(|library| Ok(library.test_copy_expiry()))
    }

    /// Draft for the fresh library's ordinary law-adoption flow.
    pub fn test_copy_law_json(&self, expires_ms: u64) -> Result<String, AccountError> {
        self.acct(|copy| {
            Ok(colophon_law::file::law_json(&copy.test_copy_law(expires_ms)?).to_string())
        })
    }

    /// Return the detached publications for the destination host to sign with begin_import.
    pub fn copy_run(&self, into: &AccountEngine) -> Result<String, AccountError> {
        self.with_destination(into, |from, copy| {
            let writes = copy.copy_run(&from.copy_plan(&[])?)?;
            serde_json::to_string(&writes).map_err(|e| AccountError::internal(&e.to_string()))
        })
    }

    /// Preview a source-only bring-in within this app's record scope.
    pub fn bring_in_plan_json(
        &self,
        into: &AccountEngine,
        spaces: Vec<String>,
    ) -> Result<String, AccountError> {
        self.with_destination(into, |from, kept| {
            let plan = Account::bring_in_plan(from, kept, &spaces)?;
            serde_json::to_string(&plan).map_err(|e| AccountError::internal(&e.to_string()))
        })
    }

    /// The ordinary import batches the kept reader can publish under existing access.
    pub fn bring_in_batches_json(
        &self,
        into: &AccountEngine,
        spaces: Vec<String>,
    ) -> Result<String, AccountError> {
        self.with_destination(into, |from, kept| {
            let batches = Account::bring_in_batches(from, kept, &spaces)?;
            serde_json::to_string(&batches).map_err(|e| AccountError::internal(&e.to_string()))
        })
    }

    /// The local keys selected for closing this source, or the reason it needs more authority.
    pub fn close_aside_keys_json(&self, held: Vec<String>) -> Result<String, AccountError> {
        self.acct(|from| Ok(serde_json::json!(from.close_aside_keys(&held)).to_string()))
    }

    /// Preview a combine with this engine as source signer and other engines as source readers.
    pub fn combine_plan_json(
        &self,
        readers: Vec<CombineReader>,
        into: &AccountEngine,
        keep_keys: Vec<String>,
    ) -> Result<String, AccountError> {
        self.with_combine(into, &readers, into, |from, readers, kept, _| {
            let plan = Account::combine_plan(from, readers, kept, &keep_keys)?;
            serde_json::to_string(&plan).map_err(|e| AccountError::internal(&e.to_string()))
        })
    }

    /// Preview a combine into a new library.
    pub fn combine_new_plan_json(
        &self,
        readers: Vec<CombineReader>,
        expires: Option<LibraryExpirySpec>,
    ) -> Result<String, AccountError> {
        self.with_combine(self, &readers, self, |from, readers, _, _| {
            let expires = expires
                .map(|expiry| expiry.checked(from.now_ms()))
                .transpose()?;
            Ok(from
                .combine_new_preview(readers, expires.as_ref())?
                .to_string())
        })
    }

    /// The content this device is permitted to bring into the library during a combine.
    pub fn combine_import_scope(&self) -> Result<Vec<String>, AccountError> {
        self.acct(|account| Ok(account.combine_import_scope()))
    }

    /// Whether access for this signed request is waiting to take effect.
    pub fn combine_import_pending(&self, request: Vec<u8>) -> Result<bool, AccountError> {
        self.acct(|account| Ok(account.pending_combine_import(&request).is_some()))
    }

    /// Check that the destination admitted these exact imported records.
    pub fn has_import(&self, space: String, batch_json: String) -> Result<bool, AccountError> {
        let value = json(&batch_json, "the import batch")?;
        let batch = serde_json::from_value(value)
            .map_err(|_| AccountError::bad("the imported items are invalid"))?;
        self.acct(|account| Ok(account.has_import(&space, &batch)?))
    }

    /// The account ID (64 hex).
    pub fn id(&self) -> Result<String, AccountError> {
        self.acct(|a| Ok(a.id().as_str().to_string()))
    }
    /// This session's identity: a controller or a member, with its ID.
    pub fn identity(&self) -> Result<AccountIdentity, AccountError> {
        self.acct(|a| {
            Ok(match a.identity() {
                colophon_core::v05::account::Identity::Controller(i) => AccountIdentity {
                    kind: AccountIdentityKind::Controller,
                    id: i.clone(),
                },
                colophon_core::v05::account::Identity::Member(i) => AccountIdentity {
                    kind: AccountIdentityKind::Member,
                    id: i.clone(),
                },
            })
        })
    }
    /// The verifier's verdict on the history.
    pub fn status(&self) -> Result<Status, AccountError> {
        self.acct(|a| Ok(cv::status(&a.status())))
    }
    /// The seq of the head of the verified branch.
    pub fn head_seq(&self) -> Result<u64, AccountError> {
        self.acct(|a| Ok(a.head().0))
    }
    /// The digest of the head of the verified branch.
    pub fn head_digest(&self) -> Result<String, AccountError> {
        self.acct(|a| Ok(a.head().1))
    }
    /// The controllers of the verified keyring.
    pub fn controllers(&self) -> Result<Vec<Controller>, AccountError> {
        self.acct(|a| Ok(a.controllers().iter().map(cv::controller).collect()))
    }
    /// The homes the account names.
    pub fn homes(&self) -> Result<Vec<Home>, AccountError> {
        self.acct(|a| Ok(a.homes().iter().map(cv::home).collect()))
    }
    /// The effective policy.
    pub fn policy(&self) -> Result<Policy, AccountError> {
        self.acct(|a| Ok(cv::policy(&a.policy())))
    }
    /// Pending transitions.
    pub fn pending(&self) -> Result<Vec<Pending>, AccountError> {
        self.acct(|a| Ok(a.pending().iter().map(cv::pending).collect()))
    }
    /// The removal follow-up (§17.5): per activation that removed controllers, the current
    /// members whose grant a removed key signed and the `approve`/`sign` controllers it added by
    /// immediate entries since the transition's anchor. The host offers to remove them in one
    /// action and remembers which activations it showed.
    pub fn removal_follow_up(&self) -> Result<Vec<RemovalFollowUp>, AccountError> {
        self.acct(|a| {
            Ok(a.removal_follow_up()
                .into_iter()
                .map(|r| RemovalFollowUp {
                    seq: r.seq,
                    anchor_seq: r.anchor_seq,
                    removed: r.removed,
                    members: r.members,
                    controllers: r.controllers,
                })
                .collect())
        })
    }
    /// Shares members are owed (§9.4).
    pub fn owed_shares(&self) -> Result<Vec<Owed>, AccountError> {
        self.acct(|a| Ok(a.owed_shares().iter().map(cv::owed).collect()))
    }
    /// Whether the library's upkeep falls to the device of `key` now. The owners' devices take
    /// turns of a few minutes by the clock, so two never record the same thing at once and one that
    /// is gone holds up nothing. Never to a passkey or a recovery kit.
    pub fn upkeep_falls_to(&self, key: String) -> Result<bool, AccountError> {
        self.acct(|a| Ok(a.upkeep_turn_ms(&key).is_some_and(|at| at <= a.now_ms())))
    }
    /// What a person must be shown (§17.5). The host keeps `shown_seq` and the transitions it
    /// showed.
    pub fn notices(
        &self,
        shown_seq: u64,
        shown_transitions: Vec<String>,
        local_keys: Vec<String>,
    ) -> Result<Notices, AccountError> {
        list_len(&shown_transitions, "shown transitions")?;
        let shown: std::collections::BTreeSet<String> = shown_transitions.into_iter().collect();
        let keys = names(local_keys, "local keys")?;
        self.run_early(|e| Ok(cv::notices(&e.notices(shown_seq, &shown, &keys))))
    }
    /// The changes that came second (`Notices.came_second`) the person has answered, by ID: they were told, and who a
    /// change would have ended may stay. The host keeps the IDs and gives all of them before the first exchange.
    pub fn answer_came_second(&self, changes: Vec<String>) -> Result<(), AccountError> {
        let changes = names(changes, "changes")?;
        self.run_early(|e| {
            e.answer_came_second(changes);
            Ok(())
        })
    }
    /// What an earlier key of this device wrote and the library never took (JSON): `changes`, oldest first, each with its
    /// `id`, `namespace`, `kind`, `payload`, `suggestion`, `created`, `needs` (the IDs that have to go with it), `newer`
    /// (what it would go over: `operation`, `author`, `authorLabel`, `created`, `replaces`; show it before the person says
    /// yes, and give its `mark` back with the pick) and `refused` (`code`, `detail`: why it can't be written again); and by
    /// section how many more there are that this device may not read now (`unreadable`), and that a home has or may still
    /// take (`unsettled`). `waiting` counts, by earlier key, what no home has of a key that is still let in; it is left out when
    /// there is none. A change with `holdsBack` keeps something this device wrote since without effect for others,
    /// until the person picks it or the clocks at the home have caught up. Ask only after a sync in which a home gave all it
    /// holds: a change that only didn't arrive yet looks the same.
    pub fn unsent_json(&self, of: Unsent) -> Result<String, AccountError> {
        let (files, of) = (of.apart_files.iter().cloned().collect(), UnsentOf::new(of)?);
        self.run(|e| {
            serde_json::to_string(&e.unsent_changes(of.get(), &files)?).map_err(|e| AccountError::internal(&e.to_string()))
        })
    }
    /// Which of `picked` `begin_unsent` passed over, and why (JSON: by ID, `code` and `detail`, as `refused` in
    /// `unsent_json`, and `newer` where something newer was written than the person was shown). Ask once it has no next.
    pub fn unsent_refused_json(&self, of: Unsent, picked: Vec<UnsentPick>) -> Result<String, AccountError> {
        list_len(&picked, "picked")?;
        let picked = picked.into_iter().map(|p| (p.id, p.over)).collect();
        let of = UnsentOf::new(of)?;
        self.run(|e| {
            let refused: std::collections::BTreeMap<_, _> = e.unsent_refused(of.get(), &picked)?.into_iter().collect();
            serde_json::to_string(&refused).map_err(|e| AccountError::internal(&e.to_string()))
        })
    }
    /// Open proposals of a namespace (JSON array). One of several records (`colophon.suggest`) that a chat app asked for
    /// also has `chatApp` (`id`, and what it `callsItself`: its own claim) and `list` (`id`, `title`) as a person may be
    /// shown them. The same words in its `payload` are as they were signed: never show those.
    pub fn proposals_json(&self, namespace: String) -> Result<String, AccountError> {
        use colophon_core::v05::suggest;
        // Proposals are judged from the records.
        self.run(|e| {
            let mut rows = Vec::new();
            for p in e.account().proposals(&namespace) {
                let mut row = serde_json::to_value(&p).map_err(|_| AccountError::internal("could not encode a proposal"))?;
                if p.kind == suggest::KIND {
                    if let Some(app) = suggest::shown_chat_app(&p.payload) {
                        row["chatApp"] = app;
                    }
                    if let Some(list) = suggest::shown_list(&p.payload) {
                        row["list"] = list;
                    }
                }
                rows.push(row);
            }
            write_json!(rows)
        })
    }
    /// What a yes to a waiting suggestion of several records (`colophon.suggest`) would do now (JSON array): a row
    /// for each record in order, with `id`, `kind`, `payload`, `before` (the record as it is, for an undo) and
    /// `skipped`. Where one can't be, its row is the last and says why in `refused`; a yes is then refused too.
    pub fn review_suggestion_json(&self, namespace: String, id: String) -> Result<String, AccountError> {
        self.run(|e| write_json!(e.account().review_suggestion(&namespace, &id)?))
    }
    /// The tools this session can call (JSON array).
    pub fn tools_json(&self) -> Result<String, AccountError> {
        self.acct(|a| write_json!(colophon_saved::host::with_tools(a.tools())))
    }
    /// The slots of the current vault.
    pub fn slots(&self) -> Result<Vec<SlotInfo>, AccountError> {
        self.acct(cv::slots)
    }
    /// Whether the vault seed is held.
    pub fn is_unlocked(&self) -> Result<bool, AccountError> {
        self.acct(|a| Ok(a.is_unlocked()))
    }
    /// The work to open slot `index`: ECDH and PRF inputs, in answer order.
    pub fn begin_unlock_slot(&self, index: u64) -> Result<Vec<UnlockInput>, AccountError> {
        let i = usize::try_from(index).map_err(|_| AccountError::bound("slot index"))?;
        self.acct(|a| Ok(cv::unlock_inputs(&a.begin_unlock_slot(i)?)))
    }
    /// The ECDH work a member's host does to open its shares.
    pub fn begin_unlock_epochs(&self) -> Result<Vec<EpochAgreement>, AccountError> {
        self.acct(|a| Ok(cv::agreements(a.begin_unlock_epochs())))
    }
    /// Fork candidates a `resolve` may choose between.
    pub fn fork_candidates(&self) -> Result<Vec<ForkCandidate>, AccountError> {
        self.acct(|a| {
            Ok(a.fork_candidates()
                .into_iter()
                .map(|(seq, first, second)| ForkCandidate { seq, first, second })
                .collect())
        })
    }
    /// Controllers (IDs) that together meet the rule `need`, from those the host can sign with.
    pub fn suggest_signers(
        &self,
        available: Vec<String>,
        need: SignerNeed,
    ) -> Result<Vec<String>, AccountError> {
        let have = names(available, "available")?;
        self.acct(|a| Ok(a.suggest_signers(&have, cv::signer_need(need))?))
    }
    /// The latest epoch of a namespace.
    pub fn latest_epoch(&self, namespace: String) -> Result<u64, AccountError> {
        self.acct(|a| Ok(a.latest_epoch(&namespace)))
    }
    /// Why this session may not write `namespace` now, or none.
    pub fn write_denial(&self, namespace: String) -> Result<Option<AccountDenial>, AccountError> {
        self.acct(|a| Ok(a.write_denial(&namespace).as_ref().map(cv::denial)))
    }
    /// The verdict on a record the engine holds at `path`, or none.
    pub fn record_verdict(&self, path: String) -> Result<Option<RecordVerdict>, AccountError> {
        self.acct(|a| Ok(cv::record_verdict(a.record_verdict(&path))))
    }
    /// The verdict the engine would give `bytes` at `path`, without holding them.
    pub fn verdict_of(
        &self,
        path: String,
        bytes: Vec<u8>,
    ) -> Result<Option<RecordVerdict>, AccountError> {
        bytes_ok(&bytes, MAX_BYTES, "a record")?;
        self.acct(|a| Ok(cv::record_verdict(a.verdict_of(&path, &bytes))))
    }
    /// The live heads the verifier accepted.
    pub fn live_heads(&self) -> Result<Vec<LiveHead>, AccountError> {
        self.acct(|a| {
            Ok(a.live_heads()
                .iter()
                .map(|h| LiveHead {
                    path: h.path.clone(),
                    digest: h.digest.clone(),
                    author: h.author.clone(),
                    namespace: h.namespace.clone(),
                    slot: h.slot.clone(),
                    generation: h.generation,
                })
                .collect())
        })
    }
    /// How the open treated saved state.
    pub fn open_info(&self) -> Result<OpenInfo, AccountError> {
        self.run(|e| {
            Ok(match e.open_mode() {
                CoreOpen::Cold => OpenInfo {
                    mode: OpenMode::Cold,
                    reason: None,
                },
                CoreOpen::Resumed => OpenInfo {
                    mode: OpenMode::Resumed,
                    reason: None,
                },
                CoreOpen::Invalidated(w) => OpenInfo {
                    mode: OpenMode::Invalidated,
                    reason: Some(w.clone()),
                },
            })
        })
    }
    /// Work the engine did.
    pub fn stats(&self) -> Result<EngineStats, AccountError> {
        // Counters only: never forces a deferred load (before it, held and unread count what `open` read).
        self.run_early(|e| {
            let s = e.stats();
            Ok(EngineStats {
                records_read: s.records_read,
                skipped_reads: s.skipped_reads,
                signatures_verified: s.signatures_verified,
                payloads_decrypted: s.payloads_decrypted,
                walked_last: s.walked_last,
                folds_applied_last: s.folds_applied_last,
                ignored_paths: s.ignored_paths,
                held_paths: s.held_paths as u64,
                unread_paths: s.unread_paths as u64,
                refused_parts: s.refused_parts,
            })
        })
    }
    /// Read every listed record not yet read and judge them (the unlock calls do this too).
    /// Read the records. After `unlock_epochs_before_load` this runs the deferred load (or answers what a call that
    /// needed the records already loaded, once).
    pub fn load(&self) -> Result<Changes, AccountError> {
        self.run_early(|e| {
            if e.is_load_deferred() {
                e.ensure_loaded()?;
            } else if let Some(c) = e.take_load_changes() {
                return Ok(cv::changes(&c));
            } else {
                return Ok(cv::changes(&e.load()?));
            }
            Ok(cv::changes(&e.take_load_changes().unwrap_or_default()))
        })
    }
    /// Whether the load waits (after `unlock_epochs_before_load`, before anything needed the records).
    pub fn is_load_deferred(&self) -> Result<bool, AccountError> {
        self.run_early(|e| Ok(e.is_load_deferred()))
    }
    /// Take a fresh listing and read what is new.
    pub fn refresh(&self, listing: Vec<ListedPath>) -> Result<Changes, AccountError> {
        list_len(&listing, "the listing")?;
        let mut paths = Vec::with_capacity(listing.len());
        {
            let mut v = self
                .versions
                .lock()
                .map_err(|_| AccountError::internal("versions"))?;
            v.clear();
            for l in listing {
                if let Some(version) = l.version.filter(|v| !v.is_empty()) {
                    v.insert(l.path.clone(), version);
                }
                paths.push(l.path);
            }
        }
        let hint: std::collections::BTreeMap<String, Option<String>> = {
            let v = self
                .versions
                .lock()
                .map_err(|_| AccountError::internal("versions"))?;
            paths
                .iter()
                .map(|p| (p.clone(), v.get(p).cloned()))
                .collect()
        };
        self.run(|e| Ok(cv::changes(&e.refresh_batched(paths, hint)?)))
    }
    /// The host stored these paths itself: read and judge them (with their versions).
    pub fn apply_paths(&self, paths: Vec<ListedPath>) -> Result<Changes, AccountError> {
        list_len(&paths, "paths")?;
        let mut listed = Vec::with_capacity(paths.len());
        {
            let mut v = self
                .versions
                .lock()
                .map_err(|_| AccountError::internal("versions"))?;
            for l in paths {
                match l.version.filter(|v| !v.is_empty()) {
                    None => {
                        v.remove(&l.path);
                    }
                    Some(version) => {
                        v.insert(l.path.clone(), version);
                    }
                }
                listed.push(l.path);
            }
        }
        self.run(|e| Ok(cv::changes(&e.apply_paths(listed)?)))
    }
    /// Move the clock forward.
    pub fn advance(&self, now_ms: i64) -> Result<Changes, AccountError> {
        self.run(|e| Ok(cv::changes(&e.advance(now_ms)?)))
    }
    /// Open a slot with the host's answers (in input order), then read the records once. The
    /// secrets are consumed and wiped.
    pub fn finish_unlock_slot(
        &self,
        index: u64,
        secrets: Vec<UnlockSecret>,
    ) -> Result<Changes, AccountError> {
        let s = cv::unlock_secrets(secrets);
        let i = usize::try_from(index).map_err(|_| AccountError::bound("slot index"));
        let (i, s) = (i?, s?);
        self.run(|e| Ok(cv::changes(&e.finish_unlock_slot(i, &s)?)))
    }
    /// A member opens its shares with the host's answers, then the records are read once. The
    /// secrets are consumed and wiped.
    pub fn finish_unlock_epochs(&self, answers: Vec<EpochAnswer>) -> Result<Changes, AccountError> {
        // The shares are wiped after the call on every path: a failure before the engine is
        // reached (a call from inside a callback, a poisoned lock) included.
        let mut answers = answers;
        let r = self.run(|e| {
            let want = e.begin_unlock_epochs();
            let s = cv::epoch_secrets(want, &mut answers)?;
            Ok(cv::changes(&e.finish_unlock_epochs(s)?))
        });
        for a in &mut answers {
            wipe(&mut a.shared);
        }
        r
    }
    /// [`finish_unlock_epochs`](Self::finish_unlock_epochs) without the load: `query_saved_json` answers from the
    /// saved folds at once, and the host calls `load` next. The shares are wiped on every path.
    pub fn unlock_epochs_before_load(
        &self,
        answers: Vec<EpochAnswer>,
    ) -> Result<Changes, AccountError> {
        let mut answers = answers;
        let r = self.run(|e| {
            let want = e.begin_unlock_epochs();
            let s = cv::epoch_secrets(want, &mut answers)?;
            let c = cv::changes(&e.unlock_epochs_before_load(s)?);
            let reader = e.saved_reader().map(Arc::new);
            if let Ok(mut g) = self.saved.lock() {
                *g = reader;
            }
            Ok(c)
        });
        for a in &mut answers {
            wipe(&mut a.shared);
        }
        r
    }
    /// Paths a checkpoint covered that the listing no longer names.
    pub fn missing_covered(&self) -> Result<Vec<String>, AccountError> {
        self.run(|e| Ok(e.missing_covered()))
    }
    /// Namespaces whose budget cannot be judged until more is read.
    pub fn budget_scope_unavailable(&self) -> Result<Vec<String>, AccountError> {
        self.run(|e| Ok(e.budget_scope_unavailable()))
    }
    /// Covered paths judged again because their bytes changed.
    pub fn rejudged(&self) -> Result<Vec<String>, AccountError> {
        self.run(|e| Ok(e.rejudged().to_vec()))
    }
    /// Why `namespace` is not readable now, or none.
    pub fn access(&self, namespace: String) -> Result<Option<AccountDenial>, AccountError> {
        self.run_early(|e| Ok(e.access(&namespace)?.as_ref().map(cv::denial)))
    }
    /// The revision of a namespace's fold.
    pub fn revision(&self, namespace: String) -> Result<u64, AccountError> {
        self.run(|e| Ok(e.revision(&namespace)))
    }
    /// Every namespace's revision.
    pub fn revisions(&self) -> Result<Vec<NamespaceRevision>, AccountError> {
        // Before a deferred load: the revisions the saved state recorded.
        self.run_early(|e| {
            Ok(e.revisions()
                .into_iter()
                .map(|(namespace, revision)| NamespaceRevision {
                    namespace,
                    revision,
                })
                .collect())
        })
    }
    /// What this session is in the verified history.
    pub fn me(&self) -> Result<Standing, AccountError> {
        self.run_early(|e| Ok(cv::standing(&e.me())))
    }
    /// Members with their terms and standing.
    pub fn members(&self) -> Result<Vec<AccountMember>, AccountError> {
        self.run_early(|e| Ok(e.members().iter().map(cv::member).collect()))
    }
    /// Terms a date-only renewal would restore, separate from the current member's access.
    /// Include the library and grant sequence so a review cannot travel to a different grant.
    pub fn renewal_scope_json(&self, member: String) -> Result<Option<String>, AccountError> {
        self.acct(|a| {
            let Some(scope) = a.renewal_scope(&member) else {
                return Ok(None);
            };
            let Some(row) = a.members().into_iter().find(|m| {
                m.member.id == member && m.member.revoked_at.is_none() && !m.provisional && !m.home
            }) else {
                return Ok(None);
            };
            // This screen describes record and service grants, not conditional or delegated ones.
            if scope.conditions().is_some() || scope.depth() != 0 {
                return Ok(None);
            }
            Ok(Some(
                serde_json::json!({
                    "account": a.id().as_str(), "member": member, "since": row.member.since,
                    "name": row.member.label, "expires": row.expires_ms,
                    // A limit that ran out is what a renewal lifts, not a bound on it.
                    "limit": a.member_law_end_ms(&member).filter(|end| *end >= a.now_ms()),
                    "records": scope.records().unwrap_or_default(),
                    "asked": a.asked_records(&member),
                    "agentOptions": a.agent_edit_options(&member),
                    "services": scope.services().unwrap_or_default(),
                    "remaining": scope.writes().map(|n| n.saturating_sub(row.member.writes))
                })
                .to_string(),
            ))
        })
    }
    /// The ledger (JSON array, the 0.4 ledger shape).
    pub fn ledger_json(&self) -> Result<String, AccountError> {
        self.run(|e| write_json!(e.ledger()))
    }
    /// Every declared namespace as JSON: `[{namespace, epoch, kinds}]`, with the kind documents
    /// of each namespace declared with them.
    pub fn namespaces_json(&self) -> Result<String, AccountError> {
        self.run(|e| write_json!(e.account().declared_namespaces()))
    }
    /// The bytes each signer of a law entry signs first (see `begin_law` and `begin_law_with_homes`). `change_json` is a
    /// law change, or one named act: `{"operation": "do", "act": "app.add", "args": {…}}`.
    pub fn law_statement(
        &self,
        change_json: String,
        keys_json: Vec<String>,
        signers: Vec<String>,
    ) -> Result<Vec<u8>, AccountError> {
        let keys = json_list(&keys_json, MAX_AUTH_JSON, MAX_NAMES, "a key")?;
        let signers = names(signers, "signers")?;
        self.run(|e| Ok(law_statement(e, &change_json, keys, &signers)?.statement_bytes()))
    }
    /// The last live position of everyone `change_json` takes writing from, as the record it is
    /// kept as. Store these and send them to every home before the change is signed: a device
    /// that is not an owner may not send another's record, so a copy made with the change could
    /// stay on the device that made it. None once they are held.
    pub fn law_last_positions(
        &self,
        change_json: String,
        signers: Vec<String>,
    ) -> Result<Vec<Store>, AccountError> {
        let signers = names(signers, "signers")?;
        self.run(|e| {
            let statement = law_statement(e, &change_json, vec![], &signers)?;
            let copies = statement.copies().iter();
            Ok(copies.map(|r| Store { path: r.path.clone(), bytes: r.bytes.clone() }).collect())
        })
    }
    /// The bytes each signer of `begin_approve` signs first.
    pub fn approve_statement(
        &self,
        request: Vec<u8>,
        terms_json: String,
        signers: Vec<String>,
    ) -> Result<Vec<u8>, AccountError> {
        let terms = auth_json(&terms_json, "terms")?;
        let signers = names(signers, "signers")?;
        self.run(|e| {
            Ok(e.account()
                .approve_statement(&request, terms, &signers)?
                .statement_bytes())
        })
    }
    /// The changes of law still waiting out their delay (JSON array): each one's `id` for
    /// `begin_law_enact`, who signed it, `due_ms`, and whom, which keys and whether homes it
    /// touches.
    pub fn law_waiting_json(&self) -> Result<String, AccountError> {
        self.acct(|a| write_json!(a.law_waiting()))
    }
    /// The law in force: `{"law", "text"}`, the rules as data and in words.
    pub fn law_show_json(&self) -> Result<String, AccountError> {
        self.run_early(|e| law_view(e.account().law_show()))
    }
    /// This key's own entry for the app `app.add` founds with `nonce`: `{"account", "scope"}`,
    /// or `None` while the law has none. With `"widen"` it is the scope to write with `app.access`:
    /// what the key was given since the entry was last written is added to it.
    pub fn law_app_json(&self, nonce: String) -> Result<Option<String>, AccountError> {
        self.run_early(|e| Ok(e.account().law_app(&nonce)?.map(|v| v.to_string())))
    }
    /// Name the app this engine runs in (its name and version), for homes that keep who follows
    /// the library. Set once, right after the engine opens.
    pub fn set_app(&self, app: String, version: String) -> Result<(), AccountError> {
        self.run_early(|e| {
            e.set_app(&app, &version);
            Ok(())
        })
    }
    /// Say which member IDs were earlier keys of this device, none included, right after the engine opens. An engine that
    /// hands in every record a home lacks, as one opened as a key of the library does, then sends nothing those keys left
    /// unsent unless the person picks it (`begin_unsent`). Until this is called, and where the host can't tell, it sends no
    /// such record of anyone who is out.
    pub fn keep_unsent_of(&self, earlier: Vec<String>) -> Result<(), AccountError> {
        list_len(&earlier, "earlier")?;
        self.run_early(|e| {
            e.keep_unsent_of(earlier);
            Ok(())
        })
    }
    /// Everyone in the library its homes have noted, newest call first: an array of `{"id",
    /// "key", "label", "app", "version", "lastMs", "behind", "sinceMs", "follows"}`, `follows`
    /// one of `current`, `away`, `stuck` and `needsUpdate`. Empty until a home has said.
    pub fn readers_json(&self) -> Result<String, AccountError> {
        self.run_early(|e| Ok(serde_json::json!(e.readers()).to_string()))
    }
    /// Whom finishing `action` would leave behind, an array of `{"id", "label", "app",
    /// "version", "lastMs", "follows"}`, empty for almost every action. Show them to a person and call the
    /// action's `leave_behind` when they go ahead; finishing is refused otherwise
    /// (`unavailable`, `leavesBehind: …`). An app's own writes are left out instead. For an action
    /// that only takes access away these are the homes that can't read it (`"home": true`) and no one
    /// else, and what `begin_upkeep` starts names nobody.
    pub fn left_behind_json(&self, action: &AccountAction) -> Result<String, AccountError> {
        self.run_early(|e| {
            let st = action.st.lock()?;
            let left = st
                .pending
                .as_ref()
                .map(|p| e.left_behind(p))
                .unwrap_or_default();
            Ok(serde_json::json!(left).to_string())
        })
    }
    /// The homes that can't read what `action` writes. Finishing is refused (`unavailable`,
    /// `homeNeedsUpdate: …`) until each is updated, whoever chose it. Empty for an action that only
    /// takes access away: `left_behind_json` names the homes for that. Tell them apart by ID: two may
    /// have the same name.
    pub fn homes_behind(&self, action: &AccountAction) -> Result<Vec<Home>, AccountError> {
        self.run_early(|e| {
            let st = action.st.lock()?;
            let behind = st.pending.as_ref().map(|p| e.homes_behind(p)).unwrap_or_default();
            Ok(behind.iter().map(cv::home).collect())
        })
    }
    /// What a home about to keep this library, or a device about to be let in, has to read. Compare
    /// it with `account_reads_of` what that one says.
    pub fn library_needs(&self) -> Result<u32, AccountError> {
        self.run_early(|e| Ok(e.library_needs()))
    }
    /// Whether every member of the library, device or agent, reads the packed storage format, by
    /// lists its homes gave in the last 24 hours. False while one is on no list.
    pub fn may_pack(&self) -> Result<bool, AccountError> {
        self.run_early(|e| Ok(e.may_pack()))
    }
    /// Since when this engine has got no further though a home has more of the history
    /// (milliseconds), or none. Only on evidence that this version is too old: an entry the library's
    /// keys signed that it can't read, or a home's list with an app that reads more and got further.
    /// Say so after an hour: a newer version of the app helps.
    pub fn cannot_follow_since(&self) -> Result<Option<i64>, AccountError> {
        self.run_early(|e| Ok(e.cannot_follow().map(|c| c.since_ms)))
    }
    /// The graph of the libraries and keys the law names: `{"mermaid", "text"}`.
    pub fn law_graph_json(&self) -> Result<String, AccountError> {
        self.run(|e| law_view(e.account().law_graph()))
    }
    /// The warnings a draft law would raise: `{"warnings", "text"}`.
    pub fn law_check_json(&self, draft_json: String) -> Result<String, AccountError> {
        self.run(|e| {
            law_view(
                e.account()
                    .law_check(&law_draft_for(e.account(), &draft_json)?),
            )
        })
    }
    /// What a draft law would newly allow and refuse for every key, what adopting it needs and
    /// its warnings: `{"changes", "adoptionNeeds", "warnings", "text"}`.
    pub fn law_preview_json(&self, draft_json: String) -> Result<String, AccountError> {
        self.run(|e| {
            let v = auth_json(&draft_json, "the draft law")?;
            match v["act"].as_str() {
                Some(act) => law_view(e.account().act_preview(act, &v["args"])),
                None => law_view(e.account().law_preview(&law_draft(&draft_json)?)),
            }
        })
    }
    /// What a module's document brings and asks for, before it is installed: `{"name", "about",
    /// "digest", "section", "anySection", "kinds", "rules", "asks", "warnings", "text"}`. It takes
    /// `{"module": document}`, with `into`, the section, for one that leaves that open.
    pub fn module_read_json(&self, args_json: String) -> Result<String, AccountError> {
        law_view(colophon_core::v05::account::Account::module_read(&auth_json(
            &args_json,
            "the module",
        )?))
    }
    /// The modules installed: `{"modules": [{"name", "account", "keys", "grants"}], "text"}`.
    pub fn module_list_json(&self) -> Result<String, AccountError> {
        self.run(|e| law_view(Ok(e.account().module_list())))
    }
    /// What `{"act": "module.install" | "module.upgrade" | "module.remove", "args": {…}}` would
    /// change: as `law_preview_json`, with `kinds`, what `begin_module_kinds` still has to add,
    /// `changesLaw`, whether the act itself is still to be done, and `translations`, what
    /// `module_translations_json` lists: `[{"name", "removed"}]`.
    pub fn module_preview_json(&self, change_json: String) -> Result<String, AccountError> {
        self.run(|e| {
            let v = auth_json(&change_json, "the change")?;
            let act = v["act"].as_str().unwrap_or_default();
            if act != "module.remove" {
                module_translations_read(&v["args"])?;
            }
            law_view(e.account().module_preview(act, &v["args"]))
        })
    }
    /// The payloads of the `translation` records in `library.translations` still to be written for
    /// a change as `module_preview_json` takes it, once the library's law has it: a JSON list, empty
    /// when all is done. One of the owner's devices writes them (`owners_mark`).
    pub fn module_translations_json(&self, change_json: String) -> Result<String, AccountError> {
        self.run(|e| {
            let v = auth_json(&change_json, "the change")?;
            let act = v["act"].as_str().unwrap_or_default();
            Ok(Value::Array(e.account().module_translations(act, &v["args"])?).to_string())
        })
    }
    /// The stored proof for one member, pending verification against the person's home.
    pub fn member_link_proof_json(&self, member: String) -> Result<Option<String>, AccountError> {
        self.run(|e| Ok(e.account().member_link_proof(&member).map(Value::to_string)))
    }
    /// Whether `member` counts as the owner's own, which some of `namespace` asks of its writer, and
    /// whether the library key `key` can say so (`begin_member_link_proof`): `notAsked`, `marked`,
    /// `needed`, `elsewhere` or `notOwner`.
    pub fn owners_mark(&self, member: String, key: String, namespace: String) -> Result<String, AccountError> {
        self.run(|e| Ok(e.account().owners_mark(&member, &key, &namespace).to_owned()))
    }
    /// A namespace's folded view: JSON `{"ok":true,"value":{..}}` or `{"ok":false,"reason",..}`.
    pub fn view_json(&self, namespace: String) -> Result<String, AccountError> {
        self.run(|e| outcome_json!(e.view(&namespace)?))
    }
    /// A named domain query; `args_json` is JSON (or empty). Result as `view_json`.
    pub fn query_json(
        &self,
        namespace: String,
        name: String,
        args_json: String,
    ) -> Result<String, AccountError> {
        let a = json_or_null(&args_json, "args")?;
        // A saved article's text and a search through it need its blobs, not the fold alone.
        if colophon_saved::host::answers(&namespace, &name, &a) {
            return self.run(|e| outcome_json!(colophon_saved::host::answer(e, &name, &a)?));
        }
        self.run(|e| outcome_json!(e.query(&namespace, &name, a)?))
    }
    /// [`query_json`](Self::query_json) before `load`, from the fold this device saved (the first rows while the
    /// records load); after `load` it is `query_json`. `unavailable` when no saved fold fits the standing held now.
    pub fn query_saved_json(
        &self,
        namespace: String,
        name: String,
        args_json: String,
    ) -> Result<String, AccountError> {
        let a = json_or_null(&args_json, "args")?;
        if colophon_saved::host::answers(&namespace, &name, &a) {
            return self.query_json(namespace, name, args_json);
        }
        // From the saved reader without the engine's lock: never behind a load or an exchange.
        let reader = self.saved.lock().ok().and_then(|g| g.clone());
        if let Some(r) = reader {
            let early = guard(|| match r.query(&namespace, &name, &a) {
                Some(answer) => Ok(Some(outcome_json!(answer?)?)),
                None => Ok(None),
            })?;
            if let Some(out) = early {
                return Ok(out);
            }
        }
        self.run_early(|e| outcome_json!(e.query_saved(&namespace, &name, a)?))
    }
    /// One page (1 to 200) of admitted operations in fold order, as a JSON outcome whose value
    /// is `{"items":[..],"nextOffset":n|null}`.
    pub fn history_json(
        &self,
        namespace: String,
        offset: u64,
        limit: u64,
    ) -> Result<String, AccountError> {
        let o = usize::try_from(offset).map_err(|_| AccountError::bound("offset"))?;
        let l = usize::try_from(limit).map_err(|_| AccountError::bound("limit"))?;
        self.run(|e| outcome_json!(e.history(&namespace, o, l)?))
    }
    /// One admitted operation by the path it was stored at (JSON outcome).
    pub fn operation_at_json(
        &self,
        namespace: String,
        path: String,
    ) -> Result<String, AccountError> {
        self.run(|e| outcome_json!(e.operation_at(&namespace, &path)?))
    }
    /// Hold live candidates the host fetched (`path`, `bytes`).
    pub fn apply_live(&self, candidates: Vec<Store>) -> Result<Changes, AccountError> {
        list_len(&candidates, "candidates")?;
        let c: Vec<HeldRecord> = candidates
            .into_iter()
            .map(|s| HeldRecord {
                path: s.path,
                bytes: s.bytes,
            })
            .collect();
        self.run(|e| Ok(cv::changes(&e.apply_live(c)?)))
    }
    /// Live candidates refused for being below their witness.
    pub fn stale_live(&self) -> Result<Vec<StaleLive>, AccountError> {
        // What the last read found stale: never forces a deferred load.
        self.run_early(|e| {
            Ok(e.stale_live()
                .iter()
                .map(|(p, g)| StaleLive {
                    path: p.clone(),
                    generation: *g,
                })
                .collect())
        })
    }
    /// The verdict on each held live candidate.
    pub fn live_verdicts(&self) -> Result<Vec<LiveVerdict>, AccountError> {
        self.run(|e| {
            Ok(e.live_verdicts()
                .iter()
                .map(|(path, v)| {
                    let (kind, detail) = match v {
                        CoreLive::Current => (LiveVerdictKind::Current, None),
                        CoreLive::Superseded => (LiveVerdictKind::Superseded, None),
                        CoreLive::Retained => (LiveVerdictKind::Retained, None),
                        CoreLive::Equivocation => (LiveVerdictKind::Equivocation, None),
                        CoreLive::Quarantined(c) => {
                            (LiveVerdictKind::Quarantined, Some((*c).to_string()))
                        }
                        CoreLive::Refused(c) => (LiveVerdictKind::Refused, Some((*c).to_string())),
                        CoreLive::Invalid(w) => (LiveVerdictKind::Invalid, Some(w.clone())),
                    };
                    LiveVerdict {
                        path: path.clone(),
                        kind,
                        detail,
                    }
                })
                .collect())
        })
    }
    /// The sealed state to store atomically (caches sealed under the key given at open).
    /// `nonce_seed` is 32 fresh bytes, wiped.
    pub fn save(&self, nonce_seed: Vec<u8>) -> Result<SavedState, AccountError> {
        self.save_with(nonce_seed, false, false)
    }
    /// [`save`](Self::save), with the record memo rewritten as one chunk per kind and every fold sealed where it
    /// stands: a background job, run when [`wants_compaction`](Self::wants_compaction) says so.
    pub fn compact(&self, nonce_seed: Vec<u8>) -> Result<SavedState, AccountError> {
        self.save_with(nonce_seed, true, false)
    }
    /// [`save`](Self::save), sealing every fold that is behind, so the next open shows its first rows from the saved
    /// folds (`query_saved_json`). Run it when the app leaves the foreground or locks.
    pub fn save_for_next_open(&self, nonce_seed: Vec<u8>) -> Result<SavedState, AccountError> {
        self.save_with(nonce_seed, false, true)
    }
    /// Whether the saved state has grown enough tiers or a long enough unsealed fold tail that a compaction pays. Never
    /// forces a deferred load (before it, no: nothing is folded past the saved state).
    pub fn wants_compaction(&self) -> Result<bool, AccountError> {
        self.run_early(|e| Ok(e.wants_compaction()))
    }
    /// Recheck up to `limit` held paths against the source; a change is a sticky integrity
    /// failure (`Integrity` from then on).
    pub fn verify_batch(&self, limit: u64) -> Result<VerifyProgress, AccountError> {
        let l = usize::try_from(limit).map_err(|_| AccountError::bound("limit"))?;
        self.run(|e| {
            let p = e.verify_batch(l).map_err(|error| match error {
                VerifyBatchError::Suspended => AccountError::storage_suspended(),
                VerifyBatchError::Failed(error) => error.into(),
            })?;
            Ok(VerifyProgress {
                checked: p.checked as u64,
                remaining: p.remaining as u64,
            })
        })
    }
    /// The signed manifest of a blob (JSON outcome).
    pub fn blob_manifest_json(
        &self,
        namespace: String,
        digest: String,
    ) -> Result<String, AccountError> {
        self.run(|e| outcome_json!(e.blob_manifest(&namespace, &digest)?))
    }
    /// Authenticate one fetched chunk and return its plaintext. A refusal is `Denied`.
    pub fn open_blob_chunk(
        &self,
        namespace: String,
        digest: String,
        index: u64,
        ciphertext: Vec<u8>,
    ) -> Result<Vec<u8>, AccountError> {
        bytes_ok(&ciphertext, 1 << 20, "a blob chunk")?;
        let i = usize::try_from(index).map_err(|_| AccountError::bound("index"))?;
        self.run(
            |e| match e.open_blob_chunk(&namespace, &digest, i, &ciphertext)? {
                Outcome::Success { value, .. } => Ok(value),
                Outcome::Failure { reason, detail, .. } => {
                    Err(AccountError::denied(&reason, &detail))
                }
            },
        )
    }
    /// Seal chunk `index` (64 KiB each) of a published blob again from its plaintext, for a
    /// device that has the content and lacks chunks: store the result as `begin_blob`'s chunks
    /// are stored. It is byte for byte the chunk the manifest names; other content is `Malformed`.
    pub fn reseal_blob_chunk(
        &self,
        namespace: String,
        digest: String,
        index: u64,
        plaintext: Vec<u8>,
    ) -> Result<BlobChunk, AccountError> {
        bytes_ok(&plaintext, 64 * 1024, "a blob chunk")?;
        let i = usize::try_from(index).map_err(|_| AccountError::bound("index"))?;
        self.run(
            |e| match e.reseal_blob_chunk(&namespace, &digest, i, &plaintext)? {
                Outcome::Success {
                    value: (path, bytes),
                    ..
                } => Ok(BlobChunk { path, bytes }),
                Outcome::Failure { reason, detail, .. } => {
                    Err(AccountError::denied(&reason, &detail))
                }
            },
        )
    }
    /// The plaintext of one held chunk.
    pub fn blob_chunk(
        &self,
        namespace: String,
        digest: String,
        index: u64,
    ) -> Result<Vec<u8>, AccountError> {
        let i = usize::try_from(index).map_err(|_| AccountError::bound("index"))?;
        self.run(|e| blob_bytes(e.blob_chunk(&namespace, &digest, i)?))
    }
    /// The whole blob's authenticated plaintext.
    pub fn read_blob(&self, namespace: String, digest: String) -> Result<Vec<u8>, AccountError> {
        self.run(|e| blob_bytes(e.read_blob(&namespace, &digest)?))
    }
    /// How much of a blob is held.
    pub fn blob_availability(
        &self,
        namespace: String,
        digest: String,
    ) -> Result<BlobAvailability, AccountError> {
        self.run(|e| {
            let held = e.blob_availability(&namespace, &digest)?;
            // A chunk nobody could look at isn't a missing one: that would be downloaded again.
            if self.suspended() {
                return Err(AccountError::storage_suspended());
            }
            Ok(match held {
                CoreAvail::Complete => BlobAvailability {
                    state: BlobState::Complete,
                    present: 0,
                    total: 0,
                    detail: None,
                },
                CoreAvail::Partial { present, total } => BlobAvailability {
                    state: BlobState::Partial,
                    present: present as u64,
                    total: total as u64,
                    detail: None,
                },
                CoreAvail::Missing => BlobAvailability {
                    state: BlobState::Missing,
                    present: 0,
                    total: 0,
                    detail: None,
                },
                CoreAvail::Inaccessible(d) => BlobAvailability {
                    state: BlobState::Inaccessible,
                    present: 0,
                    total: 0,
                    detail: Some(d),
                },
            })
        })
    }
    /// Chunk paths of required blobs this device does not hold.
    pub fn required_blob_fetches(&self, namespace: String) -> Result<Vec<String>, AccountError> {
        self.run(|e| Ok(e.required_blob_fetches(&namespace)?))
    }
    /// The chunks the host may delete now. Call it holding the store's exclusive lock, with any
    /// batch a crash left half written finished first; `held` is every path the store lists
    /// under that lock. Delete the paths returned before releasing it. The call reads nothing
    /// from the host. Empty when anything is in doubt.
    pub fn removable_blob_chunks(
        &self,
        held: Vec<String>,
        now_ms: i64,
    ) -> Result<Vec<String>, AccountError> {
        list_len(&held, "the listing")?;
        self.run(|e| Ok(e.removable_blob_chunks(&held, now_ms)?))
    }
    /// The homes the account names, as the exchange sees them.
    pub fn exchange_homes(&self) -> Result<Vec<Home>, AccountError> {
        self.run(|e| Ok(e.exchange_homes().iter().map(cv::home).collect()))
    }
    /// When `home` may be asked again (ms on the engine's clock), when it answered a request busy
    /// (429, or 503 with `Retry-After`) and that time is still ahead: the home's wait, capped and
    /// jittered by the engine. The pass that met it has ended; run the next pass with this home
    /// then. One before it asks nothing and is done at once, which is no sync.
    pub fn exchange_retry_at(&self, home: String) -> Result<Option<u64>, AccountError> {
        self.run(|e| {
            Ok(e.exchange_retry_at(&home)
                .and_then(|t| u64::try_from(t).ok()))
        })
    }
    /// The next step of a pass with `home`: a request to send, a request that needs a fresh
    /// call, a request to wait for, or done.
    pub fn exchange_next(&self, home: String) -> Result<ExchangeStep, AccountError> {
        self.run(|e| {
            Ok(match e.exchange_next(&home)? {
                Step::Request(r) => ExchangeStep {
                    kind: ExchangeStepKind::Request,
                    request: Some(http_request(r)),
                    need: None,
                },
                Step::Waiting => ExchangeStep {
                    kind: ExchangeStepKind::Waiting,
                    request: None,
                    need: None,
                },
                Step::NeedCall(n) => ExchangeStep {
                    kind: ExchangeStepKind::NeedCall,
                    request: None,
                    need: Some(CallNeed {
                        ticket: n.ticket,
                        home: n.home,
                        audience: n.audience,
                        purpose: n.purpose,
                        method: method(n.method),
                        url: n.url,
                        path: n.path,
                        body_sha256: n.body_sha256,
                    }),
                },
                Step::Done => ExchangeStep {
                    kind: ExchangeStepKind::Done,
                    request: None,
                    need: None,
                },
            })
        })
    }
    /// Give the call the host built for a `NeedCall` step. It is bound to that ticket.
    pub fn exchange_provide_call(
        &self,
        home: String,
        ticket: u64,
        call: Vec<u8>,
    ) -> Result<(), AccountError> {
        bytes_ok(&call, 16_384, "a call")?;
        self.run(|e| Ok(e.exchange_provide_call(&home, ticket, &call)?))
    }
    /// Send `home` only these records of this device's, by operation ID, until `exchange_everything`. Refused while a
    /// pass with it is under way.
    pub fn exchange_only(&self, home: String, records: Vec<String>) -> Result<(), AccountError> {
        self.run(|e| Ok(e.exchange_only(&home, &records)?))
    }
    /// The passes with `home` send everything again.
    pub fn exchange_everything(&self, home: String) -> Result<(), AccountError> {
        self.run(|e| Ok(e.exchange_everything(&home)?))
    }
    /// What became of each listed record: `[{"id", "state", "code"?, "why"?, "needs", "names", "retryAfterSeconds"?}]`.
    pub fn exchange_only_sent_json(&self, home: String) -> Result<String, AccountError> {
        self.run(|e| {
            let sent = e.exchange_only_sent(&home).into_iter().map(|r| {
                let mut row = serde_json::json!({"id": r.id, "state": r.state.as_str(), "needs": r.needs, "names": r.names});
                for (name, value) in [("code", r.code.map(Into::into)), ("why", r.why.map(Into::into)), ("retryAfterSeconds", r.retry_after_s.map(Into::into))] {
                    if let Some(value) = value {
                        row[name] = value;
                    }
                }
                row
            });
            Ok(serde_json::Value::Array(sent.collect()).to_string())
        })
    }
    /// Answer the request with `ticket`. Everything the home sent is verified before anything
    /// changes; the report holds what to store, what changed and the faults of the home.
    pub fn exchange_answer(
        &self,
        home: String,
        ticket: u64,
        answer: HttpAnswer,
    ) -> Result<Report, AccountError> {
        let answer = response(answer)?;
        self.run(|e| Ok(report(&e.exchange_answer(&home, ticket, answer)?)))
    }
    /// Queue the pulls of the chunks of a blob this device lacks. Returns how many.
    pub fn exchange_want_blob(
        &self,
        home: String,
        namespace: String,
        digest: String,
    ) -> Result<u64, AccountError> {
        self.run(|e| Ok(e.exchange_want_blob(&home, &namespace, &digest)? as u64))
    }
    /// Ask that the next pass with `home` check which unused chunks it holds (at most 256).
    /// After such a pass with every home, call `removable_blob_chunks`; repeat until it answers
    /// with nothing.
    pub fn exchange_check_unused(&self, home: String) -> Result<(), AccountError> {
        self.run(|e| Ok(e.exchange_check_unused(&home)?))
    }
    /// Homes whose verified receipt of `object` the account holds.
    pub fn receipted_by(&self, object: String) -> Result<Vec<String>, AccountError> {
        self.run_early(|e| Ok(e.receipted_by(&object)))
    }
}

#[cfg(feature = "web05")]
#[wasm_bindgen::prelude::wasm_bindgen]
impl AccountEngine {
    /// Check whether this combine is already complete.
    pub fn combine_run(
        &self,
        readers: Vec<CombineReader>,
        into: &AccountEngine,
        keep_keys: Vec<String>,
    ) -> Result<(), AccountError> {
        self.with_combine(into, &readers, into, |from, readers, kept, _| {
            let _ = Account::combine_plan(from, readers, kept, &keep_keys)?;
            if from.is_combined_frozen()
                && from.combined_into().is_some_and(|s| &s.into == kept.id())
            {
                return Ok(());
            }
            Err(colophon_core::v05::Failure::Unavailable(
                "Combining needs signing sessions for both libraries.".into(),
            )
            .into())
        })
    }
}

#[cfg(feature = "native05")]
#[uniffi::export]
impl AccountEngine {
    /// Open an engine over the host's source. `listing` is every path the source holds, with
    /// its content version (empty for none); `identity` is a controller or a member with its ID;
    /// `account` the 64-hex account ID; `namespaces` the read scope (empty: all); `batch` the
    /// records judged per step (0: the default); `saved` what `save` returned (an empty record
    /// for none); `key` the 32-byte device-held key (wiped from the argument; the core's
    /// engine keeps its own copy). Records are not read until a slot or shares are opened.
    #[uniffi::constructor]
    pub fn open(
        source: Box<dyn HostSource>,
        listing: Vec<ListedPath>,
        identity: AccountIdentity,
        account: String,
        namespaces: Vec<String>,
        batch: u64,
        saved: SavedState,
        key: Vec<u8>,
        now_ms: i64,
    ) -> Result<Arc<Self>, AccountError> {
        Self::open_inner(
            source, listing, identity, account, namespaces, batch, saved, key, now_ms,
        )
        .map(Arc::new)
    }
    /// Give the PRF answers an action asked for (consumed and wiped).
    pub fn provide_prf(
        &self,
        action: Arc<AccountAction>,
        results: Vec<PrfAnswer>,
    ) -> Result<(), AccountError> {
        self.provide_prf_inner(&action, results)
    }
    /// Finish a prepared action with the host's signatures, in step order. The core verifies
    /// the exact bytes it assembles before it changes anything; `stores` are to be stored as
    /// given. A failed finish consumes the action.
    pub fn finish(
        &self,
        action: Arc<AccountAction>,
        signatures: Vec<Signature>,
    ) -> Result<Written, AccountError> {
        self.finish_inner(&action, signatures)
    }
    /// Start a streaming blob upload (32 fresh bytes).
    pub fn begin_blob(
        &self,
        namespace: String,
        media_type: String,
        entropy: Vec<u8>,
    ) -> Result<Arc<AccountBlobWriter>, AccountError> {
        self.begin_blob_inner(namespace, media_type, entropy)
            .map(Arc::new)
    }
    /// Prepare a live write (a passive position sample). 32 fresh bytes.
    pub fn begin_live_write(
        &self,
        namespace: String,
        kind: String,
        payload_json: String,
        entropy: Vec<u8>,
    ) -> Result<Arc<AccountLiveWrite>, AccountError> {
        self.begin_live_inner(namespace, kind, payload_json, entropy)
            .map(Arc::new)
    }
    /// Finish a live write with its one raw signature.
    pub fn finish_live_write(
        &self,
        live: Arc<AccountLiveWrite>,
        signature: Signature,
    ) -> Result<LiveWritten, AccountError> {
        self.finish_live_inner(&live, signature)
    }
}
#[cfg(feature = "web05")]
#[wasm_bindgen::prelude::wasm_bindgen]
impl AccountEngine {
    /// Give the PRF answers an action asked for (consumed and wiped).
    pub fn provide_prf(
        &self,
        action: &AccountAction,
        results: Vec<PrfAnswer>,
    ) -> Result<(), AccountError> {
        self.provide_prf_inner(action, results)
    }
    /// Finish a prepared action with the host's signatures, in step order.
    pub fn finish(
        &self,
        action: &AccountAction,
        signatures: Vec<Signature>,
    ) -> Result<Written, AccountError> {
        self.finish_inner(action, signatures)
    }
    /// Start a streaming blob upload (32 fresh bytes).
    pub fn begin_blob(
        &self,
        namespace: String,
        media_type: String,
        entropy: Vec<u8>,
    ) -> Result<AccountBlobWriter, AccountError> {
        self.begin_blob_inner(namespace, media_type, entropy)
    }
    /// Prepare a live write (a passive position sample). 32 fresh bytes.
    pub fn begin_live_write(
        &self,
        namespace: String,
        kind: String,
        payload_json: String,
        entropy: Vec<u8>,
    ) -> Result<AccountLiveWrite, AccountError> {
        self.begin_live_inner(namespace, kind, payload_json, entropy)
    }
    /// Finish a live write with its one raw signature.
    pub fn finish_live_write(
        &self,
        live: &AccountLiveWrite,
        signature: Signature,
    ) -> Result<LiveWritten, AccountError> {
        self.finish_live_inner(live, signature)
    }
}

/// A streaming blob upload. Holds an epoch key until finished or dropped; never keep it.
#[cfg_attr(feature = "native05", derive(uniffi::Object))]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub struct AccountBlobWriter {
    w: Cell<Option<BlobWriter>>,
}
#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
impl AccountBlobWriter {
    /// Seal at most 64 KiB; store the ciphertext at the path before the manifest is published.
    pub fn push(&self, plaintext: Vec<u8>) -> Result<BlobChunk, AccountError> {
        guard(|| {
            bytes_ok(&plaintext, 64 * 1024, "a blob chunk")?;
            let mut g = self.w.lock()?;
            let w = g
                .as_mut()
                .ok_or_else(|| AccountError::consumed("this blob writer is finished"))?;
            let (path, bytes) = w.push(&plaintext)?;
            Ok(BlobChunk { path, bytes })
        })
    }
    /// Finish: the manifest (JSON) to publish in the operation that names the blob. The writer
    /// and its key are gone afterwards.
    pub fn finish(&self) -> Result<String, AccountError> {
        guard(|| {
            let w = self
                .w
                .lock()?
                .take()
                .ok_or_else(|| AccountError::consumed("this blob writer is finished"))?;
            write_json!(w.finish()?)
        })
    }
}

/// A prepared live write: one raw signature over one header.
#[cfg_attr(feature = "native05", derive(uniffi::Object))]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
pub struct AccountLiveWrite {
    st: Cell<Option<PendingLive>>,
    owner: u64,
}
#[cfg_attr(feature = "native05", uniffi::export)]
#[cfg_attr(feature = "web05", wasm_bindgen::prelude::wasm_bindgen)]
impl AccountLiveWrite {
    /// The one step to sign.
    pub fn step(&self) -> Result<AccountSigningStep, AccountError> {
        guard(|| {
            let g = self.st.lock()?;
            let p = g
                .as_ref()
                .ok_or_else(|| AccountError::consumed("this live write is finished"))?;
            Ok(cv::step(p.step()))
        })
    }
    /// The slot's generation.
    pub fn generation(&self) -> Result<u64, AccountError> {
        guard(|| {
            let g = self.st.lock()?;
            Ok(g.as_ref()
                .ok_or_else(|| AccountError::consumed("this live write is finished"))?
                .generation())
        })
    }
    /// The slot path.
    pub fn state_path(&self) -> Result<String, AccountError> {
        guard(|| {
            let g = self.st.lock()?;
            Ok(g.as_ref()
                .ok_or_else(|| AccountError::consumed("this live write is finished"))?
                .state_path()
                .to_string())
        })
    }
}

/// [`Unsent`] as the core takes it.
struct UnsentOf {
    earlier: Vec<String>,
    apart: Vec<HeldRecord>,
    again: std::collections::BTreeMap<String, String>,
}
impl UnsentOf {
    fn new(of: Unsent) -> R<Self> {
        list_len(&of.apart, "apart")?;
        list_len(&of.apart_files, "apartFiles")?;
        list_len(&of.again, "again")?;
        Ok(Self {
            earlier: names(of.earlier, "earlier")?,
            apart: of.apart.into_iter().map(|s| HeldRecord { path: s.path, bytes: s.bytes }).collect(),
            again: of.again.into_iter().map(|a| (a.old, a.new)).collect(),
        })
    }
    fn get(&self) -> colophon_core::v05::account::Unsent<'_> {
        colophon_core::v05::account::Unsent { earlier: &self.earlier, apart: &self.apart, again: &self.again }
    }
}
