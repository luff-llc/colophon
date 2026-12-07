//! Real-fixture member fold and read-only exchange. The relay adapter supplies the slot
//! inventory and carries the engine's requests over a private, loopback-only transport.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_core::{
    engine::RecordSource,
    model::{Outcome, Records},
    v05::{
        account::{EpochSecret, Identity},
        engine::{
            exchange::{Fault, Response, Step},
            paths::{classify, Kind},
            Engine, EngineOptions,
        },
        history::home::HomeState,
        terms::Access,
        vault::SoftwareIdentity,
        write::SignatureResult,
    },
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    cell::RefCell,
    collections::BTreeSet,
    fs::{self, File},
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
    rc::Rc,
    time::Instant,
};
use zeroize::Zeroizing;

type Checked<T> = Result<T, &'static str>;

#[derive(Deserialize)]
struct Slot {
    root: PathBuf,
    account: String,
    home: String,
    paths: Vec<String>,
}

#[derive(Deserialize)]
struct Candidate {
    account: String,
    member: String,
    path: PathBuf,
    legacy: bool,
}

#[derive(Deserialize)]
struct Input {
    slots: Vec<Slot>,
    candidates: Vec<Candidate>,
    now: i64,
    inventory: bool,
}

#[derive(Clone)]
struct Replica {
    seed: PathBuf,
    downloaded: Rc<RefCell<Records>>,
}

impl Replica {
    fn new(seed: &Path) -> Self {
        Self {
            seed: seed.into(),
            downloaded: Default::default(),
        }
    }
}

impl RecordSource for Replica {
    fn read(&self, path: &str) -> colophon_core::Result<Vec<u8>> {
        if let Some(bytes) = self.downloaded.borrow().get(path) {
            return Ok(bytes.clone());
        }
        if classify(path).is_none() {
            return Err(colophon_core::Error("invalid fixture path".into()));
        }
        fs::read(self.seed.join(path)).map_err(|_| colophon_core::Error("fixture read".into()))
    }
}

struct Wire<R, W> {
    input: R,
    output: W,
    entropy: File,
}

impl<R: BufRead, W: Write> Wire<R, W> {
    fn send(&mut self, message: Value) -> Checked<()> {
        writeln!(self.output, "{message}").map_err(|_| "pipe write")?;
        self.output.flush().map_err(|_| "pipe flush")
    }

    fn receive<T: serde::de::DeserializeOwned>(&mut self) -> Checked<T> {
        let mut line = String::new();
        self.input.read_line(&mut line).map_err(|_| "pipe read")?;
        serde_json::from_str(&line).map_err(|_| "pipe decode")
    }

    fn random(&mut self) -> Checked<[u8; 32]> {
        let mut seed = [0; 32];
        self.entropy.read_exact(&mut seed).map_err(|_| "entropy")?;
        Ok(seed)
    }
}

fn key(candidate: &Candidate) -> Option<SoftwareIdentity> {
    let bytes = Zeroizing::new(fs::read(&candidate.path).ok()?);
    let result = if candidate.legacy {
        let boundary = 3 + usize::from(u16::from_be_bytes([*bytes.get(1)?, *bytes.get(2)?]));
        if bytes.first() != Some(&1) {
            return None;
        }
        let signing = pkcs8_scalar(bytes.get(3..boundary)?)?;
        let agreement = pkcs8_scalar(bytes.get(boundary..)?)?;
        SoftwareIdentity::from_scalars(&signing, &agreement)
    } else {
        let value: Value = serde_json::from_slice(&bytes).ok()?;
        let secret = |name: &str| -> Option<Zeroizing<[u8; 32]>> {
            let bytes = Zeroizing::new(STANDARD.decode(value[name].as_str()?).ok()?);
            Some(Zeroizing::new(bytes.as_slice().try_into().ok()?))
        };
        if let Some(seed) = secret("seed") {
            SoftwareIdentity::from_seed(&seed)
        } else {
            let signing = secret("signing")?;
            let agreement = secret("agreement")?;
            SoftwareIdentity::from_scalars(&signing, &agreement)
        }
    };
    result.ok().filter(|id| id.id() == candidate.member)
}

fn pkcs8_scalar(der: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    // The old CLI's ECPrivateKey is the P-256 scalar following version 1 and OCTET STRING 32.
    let marker = [2, 1, 1, 4, 32];
    let at = der.windows(marker.len()).position(|w| w == marker)? + marker.len();
    Some(Zeroizing::new(der.get(at..at + 32)?.try_into().ok()?))
}

fn unlock(engine: &mut Engine<Replica>, key: &SoftwareIdentity) -> Checked<()> {
    let agreements = engine
        .begin_unlock_epochs()
        .into_iter()
        .map(|step| {
            let shared = key.agree(&step.peer).map_err(|_| "epoch agreement")?;
            Ok(EpochSecret { step, shared })
        })
        .collect::<Checked<Vec<_>>>()?;
    engine
        .finish_unlock_epochs(agreements)
        .map_err(|_| "unlock")?;
    Ok(())
}

fn open(
    slot: &Slot,
    key: &SoftwareIdentity,
    namespaces: &[String],
    listing: Vec<String>,
    now: i64,
) -> Checked<Engine<Replica>> {
    let mut options = EngineOptions::new(&slot.account, [0; 32]);
    options.namespaces = namespaces.to_vec();
    // These trials never persist or resume a client checkpoint.
    let mut engine = Engine::open(
        Replica::new(&slot.root.join("records")),
        listing,
        Identity::Member(key.id()),
        options,
        None,
        now,
    )
    .map_err(|_| "engine open")?;
    unlock(&mut engine, key)?;
    if engine.stopped().is_some() || !engine.source_faults().is_empty() {
        return Err("engine stopped or source fault");
    }
    Ok(engine)
}

fn sync<R: BufRead, W: Write>(
    engine: &mut Engine<Replica>,
    home: &str,
    key: &SoftwareIdentity,
    wire: &mut Wire<R, W>,
) -> Checked<usize> {
    let mut stored = 0;
    let mut more = true;
    while more {
        let before_pass = stored;
        more = false;
        let mut done = false;
        for _ in 0..100_000 {
            match engine.exchange_next(home).map_err(|_| "exchange next")? {
                Step::Done => {
                    done = true;
                    break;
                }
                Step::Waiting => return Err("unexpected waiting exchange"),
                Step::NeedCall(need) => {
                    if need.purpose != "colophon.home.read" {
                        return Err("non-read authorization requested");
                    }
                    let action = engine
                        .exchange_begin_call(
                            home,
                            need.ticket,
                            &key.public().signing,
                            wire.random()?,
                        )
                        .map_err(|_| "begin call")?;
                    let mut signatures = Vec::new();
                    for step in action.steps() {
                        if step.signer() != key.id() || step.challenge().is_some() {
                            return Err("unexpected signer");
                        }
                        signatures.push(SignatureResult {
                            signature: key.sign(step.body()).to_vec(),
                            assertion: None,
                        });
                    }
                    let envelope = engine
                        .finish_write(action, signatures)
                        .map_err(|_| "finish call")?
                        .artifact
                        .ok_or("missing call")?;
                    engine
                        .exchange_provide_call(home, need.ticket, &envelope)
                        .map_err(|_| "provide call")?;
                }
                Step::Request(request) => {
                    wire.send(
                        json!({"url": request.url, "method": request.method.as_str(),
                        "headers": request.headers, "body": STANDARD.encode(request.body)}),
                    )?;
                    let answer: (u16, Vec<(String, String)>, String) = wire.receive()?;
                    let response = Response {
                        status: answer.0,
                        headers: answer.1,
                        body: STANDARD.decode(answer.2).map_err(|_| "response encoding")?,
                    };
                    let report = engine
                        .exchange_answer(home, request.ticket, response)
                        .map_err(|_| "exchange answer")?;
                    for fault in report.faults {
                        if !matches!(fault, Fault::More { .. }) {
                            return Err("exchange fault");
                        }
                        more = true;
                    }
                    stored += report.store.len();
                    engine.source().downloaded.borrow_mut().extend(report.store);
                }
            }
        }
        if !done || (more && stored == before_pass) {
            return Err("exchange did not advance");
        }
    }
    Ok(stored)
}

fn ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1_000.0
}

fn queries(engine: &Engine<Replica>, namespaces: &[String]) -> Checked<Vec<Value>> {
    let mut checks = Vec::new();
    for namespace in namespaces {
        let (name, args) = match namespace.as_str() {
            "reading.books" => ("books", json!({})),
            "reading.saved" => ("items", json!({"query": {"search": "the"}})),
            "listening.podcasts" => ("history", json!({})),
            "notes" => ("notebooks", json!({})),
            _ => continue,
        };
        let Outcome::Success { value, .. } =
            engine.query(namespace, name, args).map_err(|_| "query")?
        else {
            return Err("query refused");
        };
        if value.get("outcome").is_some() {
            return Err("query outcome");
        }
        checks.push(value);
    }
    Ok(checks)
}

fn trial<R: BufRead, W: Write>(input: Input, wire: &mut Wire<R, W>) -> Checked<Value> {
    let mut output = Vec::new();
    for slot in &input.slots {
        let state: Value = serde_json::from_slice(
            &fs::read(slot.root.join("home-state.json")).map_err(|_| "checkpoint read")?,
        )
        .map_err(|_| "checkpoint envelope")?;
        let encoded = state.as_str().ok_or("checkpoint string")?;
        let state: Value =
            serde_json::from_slice(&STANDARD.decode(encoded).map_err(|_| "slot encoding")?)
                .map_err(|_| "checkpoint JSON")?;
        let Some(checkpoint) = state["home_state"].as_str() else {
            continue;
        };
        let home = HomeState::from_bytes(
            &STANDARD
                .decode(checkpoint)
                .map_err(|_| "checkpoint base64")?,
        )
        .map_err(|_| "home checkpoint")?;
        let (_, verdict) = home
            .verified_history(input.now)
            .map_err(|_| "home verify")?;
        let state = verdict.state.as_ref().ok_or("home verified state")?;
        if verdict.is_stopped()
            || verdict.rollback
            || !verdict.conflicts.is_empty()
            || state.account().as_str() != slot.account
        {
            return Err("home checkpoint did not settle");
        }
        let mut seen = BTreeSet::new();
        let candidates = state
            .members()
            .iter()
            .rev()
            .filter_map(|member| {
                let id = member.request.member_id();
                if !seen.insert(id.clone()) {
                    return None;
                }
                let entries = member.terms.records()?;
                if entries.is_empty()
                    || entries.iter().any(|e| e.access != Access::Read)
                    || member.terms.import()
                    || member.provisional.is_some()
                    || member
                        .expires_ms
                        .is_some_and(|expires| expires <= input.now)
                    || member.home != colophon_core::v05::history::HomeStatus::NotHome
                    || state.keyring().controllers.contains_key(&id)
                    || !state.member_granted_at(&id, false, input.now)
                {
                    return None;
                }
                let scope = entries
                    .iter()
                    .map(|e| e.namespace.clone())
                    .collect::<Vec<_>>();
                Some((id, scope))
            })
            .collect::<Vec<_>>();
        let mut choices = candidates
            .iter()
            .filter_map(|(id, scope)| {
                let key = input
                    .candidates
                    .iter()
                    .filter(|c| c.account == slot.account && &c.member == id)
                    .find_map(key)?;
                Some((key, scope))
            })
            .collect::<Vec<_>>();
        choices.sort_by_key(|(key, scope)| (std::cmp::Reverse(scope.len()), key.id()));
        let prefix = &slot.account[..8];
        if input.inventory {
            output.push(json!({"prefix": prefix, "eligible": candidates.iter().map(|(id, _)| &id[..8]).collect::<Vec<_>>(),
               "usable": choices.iter().map(|(key, _)| key.id()[..8].to_string()).collect::<Vec<_>>() }));
            continue;
        }
        let Some((key, scope)) = choices.first() else {
            continue;
        };
        let seed = slot
            .paths
            .iter()
            .filter(|path| {
                matches!(
                    classify(path),
                    Some(Kind::Authority(_) | Kind::Pending | Kind::Receipt | Kind::Head)
                )
            })
            .cloned()
            .collect::<Vec<_>>();
        let start = Instant::now();
        let full = open(slot, key, scope, slot.paths.clone(), input.now)?;
        let fold = ms(start);
        let records = full.account().records().len();
        let start = Instant::now();
        let local_queries = queries(&full, scope)?;
        let query = if local_queries.is_empty() {
            0.0
        } else {
            ms(start)
        };
        let mut client = open(slot, key, scope, seed, input.now)?;
        let start = Instant::now();
        let stored = sync(&mut client, &slot.home, key, wire)?;
        let catch_up = ms(start);
        let start = Instant::now();
        let steady_stored = sync(&mut client, &slot.home, key, wire)?;
        let steady = ms(start);
        if steady_stored != 0
            || client.stopped().is_some()
            || client.account().head() != full.account().head()
            || client.account().records().len() != records
            || queries(&client, scope)? != local_queries
        {
            return Err("client parity or steady pass failed");
        }
        output.push(json!({"prefix": prefix, "member": &key.id()[..8], "client_records": records, "stored": stored,
            "queries": local_queries.len(), "fold_ms": fold, "sync_ms": catch_up, "query_ms": query, "steady_ms": steady}));
    }
    Ok(json!({"clients": output}))
}

fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("realbench client panic")));
    let result = (|| -> Checked<()> {
        let mut wire = Wire {
            input: io::stdin().lock(),
            output: io::stdout().lock(),
            entropy: File::open("/dev/urandom").map_err(|_| "open entropy")?,
        };
        let input = wire.receive()?;
        let report = trial(input, &mut wire)?;
        wire.send(report)
    })();
    if let Err(error) = result {
        eprintln!("realbench client: {error}");
        std::process::exit(1);
    }
}
