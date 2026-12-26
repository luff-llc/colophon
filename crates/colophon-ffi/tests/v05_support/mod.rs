//! The host's side of the journeys: key custody (`host.rs`, shared with the wasm crate's test),
//! a record source implementing the callback, and a simulated home driven by the exchange
//! values the engine emits.
#![allow(dead_code, clippy::unwrap_used, clippy::too_many_arguments)]
pub use colophon_ffi::v05::api::*;
mod host;
use colophon_core::v05::encoding::{canonical, decode_base64, digest, encode_base64};
use colophon_core::v05::history::home::{
    admit as home_admit, admit_pending_batch, HomeState, ServingInterval,
};
use colophon_core::v05::history::Objects;
use colophon_core::v05::write::calls::{finish_receipt, prepare_receipt};
use colophon_core::v05::write::{format_date, SignatureResult};
pub use host::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// The host's record store, implementing the source callback the way an app would.
#[derive(Clone, Default)]
pub struct MemSource {
    pub files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    pub reads: Arc<Mutex<u64>>,
    pub mode: Arc<Mutex<u8>>, // 0 honest, 1 garbage, 2 throws "boom", 3 slow
}
impl MemSource {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn put(&self, path: &str, bytes: Vec<u8>) {
        self.files.lock().unwrap().insert(path.into(), bytes);
    }
    pub fn get(&self, path: &str) -> Option<Vec<u8>> {
        self.files.lock().unwrap().get(path).cloned()
    }
    pub fn listing(&self) -> Vec<ListedPath> {
        self.files
            .lock()
            .unwrap()
            .keys()
            .map(|p| ListedPath {
                path: p.clone(),
                version: None,
            })
            .collect()
    }
    pub fn store(&self, stores: &[Store]) {
        for s in stores {
            self.put(&s.path, s.bytes.clone());
        }
    }
    pub fn copy_of(&self) -> MemSource {
        let m = MemSource::new();
        *m.files.lock().unwrap() = self.files.lock().unwrap().clone();
        m
    }
}
impl HostSource for MemSource {
    fn read_many(
        &self,
        paths: Vec<String>,
    ) -> Result<Vec<colophon_ffi::v05::HostRead>, AccountError> {
        Ok(paths
            .into_iter()
            .map(|p| match self.read(p) {
                Ok(bytes) => colophon_ffi::v05::HostRead { bytes: bytes.into(), error: None },
                Err(e) => colophon_ffi::v05::HostRead {
                    bytes: Vec::new().into(),
                    error: Some(format!("{e:?}")),
                },
            })
            .collect())
    }
    fn read(&self, path: String) -> Result<Vec<u8>, AccountError> {
        *self.reads.lock().unwrap() += 1;
        match *self.mode.lock().unwrap() {
            1 => return Ok(vec![0xff; 17]),
            2 => return Err(AccountError::host("boom: the disk read failed")),
            3 => std::thread::sleep(std::time::Duration::from_millis(150)),
            _ => {}
        }
        self.get(&path)
            .ok_or_else(|| AccountError::host(format!("missing {path}")))
    }
    fn read_blob(&self, path: String) -> Result<Vec<u8>, AccountError> {
        Ok(self.get(&path).unwrap_or_default())
    }
}

/// A store list as the core's authority objects and records.
pub fn objects_of(stores: &[Store]) -> (Objects, Vec<colophon_core::v05::records::HeldRecord>) {
    let mut o = Objects::default();
    let mut records = Vec::new();
    for s in stores {
        let p = s.path.as_str();
        if p.starts_with("authority/") {
            o.entries.push(s.bytes.clone());
        } else if p.starts_with("heads/") {
            o.heads.push(s.bytes.clone());
        } else if p.starts_with("transitions/")
            || p.starts_with("vetoes/")
            || p.starts_with("receipts/")
        {
            o.pending.push(s.bytes.clone());
        } else {
            records.push(colophon_core::v05::records::HeldRecord {
                path: s.path.clone(),
                bytes: s.bytes.clone(),
            });
        }
    }
    (o, records)
}
pub fn blobs(v: &[Vec<u8>]) -> Vec<ByteString> {
    v.iter().map(|b| ByteString { bytes: b.clone() }).collect()
}
pub fn authority_objects(o: &Objects) -> AuthorityObjects {
    AuthorityObjects {
        entries: blobs(&o.entries),
        pending: blobs(&o.pending),
        heads: blobs(&o.heads),
    }
}

// --- A simulated home, driven by the requests the engine emits --------------------------------

pub fn entry_seq(bytes: &[u8]) -> u64 {
    let v: Value = serde_json::from_slice(bytes).unwrap();
    let body = decode_base64(v["body"].as_str().unwrap(), 1 << 22).unwrap();
    let b: Value = serde_json::from_slice(&body).unwrap();
    b["seq"].as_u64().unwrap()
}
fn resp(status: u16, body: Value) -> (u16, Vec<u8>) {
    (status, serde_json::to_vec(&body).unwrap())
}
fn q_get(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| v.to_string())
    })
}
pub struct SimHome {
    pub id: String,
    pub base: String,
    pub state: HomeState,
    pub entries: BTreeMap<u64, Vec<u8>>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub log: Vec<String>,
    pub account: String,
}
impl SimHome {
    pub fn new(account: &str, home: &str, base: &str, objects: &Objects, now_ms: i64) -> Self {
        let state = HomeState::new(
            home.to_string(),
            objects,
            vec![ServingInterval {
                from_ms: 0,
                through_ms: None,
            }],
            now_ms,
        )
        .unwrap();
        let mut entries = BTreeMap::new();
        let mut files = BTreeMap::new();
        let mut log = Vec::new();
        for e in &objects.entries {
            let seq = entry_seq(e);
            entries.insert(seq, e.clone());
            let p = format!("authority/{seq:08}.json");
            files.insert(p.clone(), e.clone());
            log.push(p);
        }
        Self {
            id: home.to_string(),
            base: base.trim_end_matches('/').to_string(),
            state,
            entries,
            files,
            log,
            account: account.to_string(),
        }
    }
    fn head_env(&self, host: &Host, now_ms: i64) -> Option<Vec<u8>> {
        let seq = self.entries.keys().max().copied()?;
        let e = &self.entries[&seq];
        let v: Value = serde_json::from_slice(e).unwrap();
        let body = decode_base64(v["body"].as_str().unwrap(), 1 << 22).unwrap();
        let body = canonical(&json!({
            "protocol": "colophon/head/5", "account": self.account,
            "authority": {"seq": seq, "digest": digest(&body)}, "by": self.id,
            "issued": format_date(now_ms),
        }))
        .unwrap();
        Some(
            canonical(&json!({"body": encode_base64(&body),
                "signature": encode_base64(&host.keys[&self.id].sign(&body))}))
            .unwrap(),
        )
    }
    fn sign_receipts(
        &mut self,
        host: &Host,
        reqs: Vec<colophon_core::v05::history::home::ReceiptToSign>,
        now_ms: i64,
    ) -> Vec<Value> {
        let now = format_date(now_ms);
        let mut out = Vec::new();
        for r in reqs {
            let prepared = prepare_receipt(&r).unwrap();
            let sig = SignatureResult {
                signature: host.keys[&self.id].sign(prepared.step().body()),
                assertion: None,
            };
            if let Ok((env, next)) = finish_receipt(&self.state, &prepared, &sig, &now) {
                self.state = next;
                out.push(serde_json::from_slice(&env).unwrap());
            }
        }
        out
    }
    pub fn store(&mut self, path: &str, bytes: Vec<u8>) {
        self.files.insert(path.to_string(), bytes);
        self.log.push(path.to_string());
    }
    /// Answer one request the engine emitted.
    pub fn call(&mut self, host: &Host, req: &HttpRequest, now_ms: i64) -> (u16, Vec<u8>) {
        let rest = req
            .url
            .strip_prefix(&self.base)
            .expect("another home's URL");
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        let method = match req.method {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
        };
        let body = req.body.clone();
        let header = |k: &str| {
            req.headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case(k))
                .map(|h| h.value.clone())
        };
        let now = format_date(now_ms);
        match (method, path) {
            ("GET", "/head") => match self.head_env(host, now_ms) {
                Some(h) => (200, h),
                None => resp(404, json!({})),
            },
            ("GET", "/authority") => {
                let after: u64 = q_get(query, "after")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let limit: usize = q_get(query, "limit")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(64);
                let all: Vec<&Vec<u8>> = self.entries.range(after + 1..).map(|(_, e)| e).collect();
                let page: Vec<Value> = all
                    .iter()
                    .take(limit.min(64))
                    .map(|e| serde_json::from_slice(e).unwrap())
                    .collect();
                resp(
                    200,
                    json!({"entries": page, "receipts": [], "more": all.len() > limit.min(64)}),
                )
            }
            ("POST", "/authority") => {
                let v: Value = serde_json::from_slice(&body).unwrap();
                let mut receipts = Vec::new();
                for e in v["entries"].as_array().unwrap() {
                    let b = canonical(e).unwrap();
                    let a = home_admit(&self.state, &b, &now);
                    self.state = a.state.clone();
                    match a.result {
                        Ok(()) => {
                            let seq = entry_seq(&b);
                            self.entries.entry(seq).or_insert_with(|| b.clone());
                            let p = format!("authority/{seq:08}.json");
                            if !self.files.contains_key(&p) {
                                self.store(&p, b);
                            }
                            receipts.extend(self.sign_receipts(host, a.receipts, now_ms));
                        }
                        Err(colophon_core::v05::history::home::Refusal::Conflict) => {
                            let h = self
                                .head_env(host, now_ms)
                                .map(|h| serde_json::from_slice::<Value>(&h).unwrap())
                                .unwrap_or(json!({}));
                            return resp(409, h);
                        }
                        Err(r) => return resp(422, json!({"result": r.code()})),
                    }
                }
                let head = self
                    .head_env(host, now_ms)
                    .map(|h| serde_json::from_slice::<Value>(&h).unwrap());
                resp(200, json!({"head": head, "receipts": receipts}))
            }
            ("GET", "/pending") => {
                let after: u64 = q_get(query, "after")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let limit: usize = q_get(query, "limit")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(64);
                let page = self
                    .state
                    .pending_page(after, limit.min(64), now_ms)
                    .unwrap();
                resp(
                    200,
                    json!({
                    "objects": page.objects.iter().map(|o| json!({"seq": o.seq, "digest": o.digest, "kind": o.kind,
                        "envelope": serde_json::from_slice::<Value>(&o.envelope).unwrap()})).collect::<Vec<_>>(),
                    "more": page.more}),
                )
            }
            ("POST", "/pending") => {
                let v: Value = serde_json::from_slice(&body).unwrap();
                let objs: Vec<Vec<u8>> = v["objects"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|o| canonical(o).unwrap())
                    .collect();
                let (next, results, receipts) =
                    admit_pending_batch(&self.state, &objs, &now).unwrap();
                self.state = next;
                let refused: Vec<Value> = results
                    .iter()
                    .filter_map(|r| r.as_ref().err().map(|e| json!(e.code())))
                    .collect();
                if !refused.is_empty() {
                    return resp(422, json!(refused));
                }
                let rs = self.sign_receipts(host, receipts, now_ms);
                resp(200, json!({"receipts": rs}))
            }
            ("GET", "/changes") => {
                let after: usize = q_get(query, "after")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let limit: usize = q_get(query, "limit")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(500)
                    .min(500);
                if after > self.log.len() {
                    return resp(410, json!({}));
                }
                let slice = &self.log[after..];
                let page: Vec<&String> = slice.iter().take(limit).collect();
                let entries: Vec<Value> = page
                    .iter()
                    .map(|p| json!({"path": p, "size": self.files[*p].len(), "sha256": digest(&self.files[*p])}))
                    .collect();
                resp(
                    200,
                    json!({"entries": entries, "cursor": (after + page.len()).to_string(), "more": slice.len() > limit}),
                )
            }
            ("GET", p) if p.starts_with("/records/") => {
                match self.files.get(&p["/records/".len()..]) {
                    Some(b) => (200, b.clone()),
                    None => resp(404, json!({})),
                }
            }
            ("PUT", p) if p.starts_with("/records/") => {
                let rec = p["/records/".len()..].to_string();
                if let Some(name) = rec.strip_prefix("blobs/") {
                    if digest(&body) != name {
                        return resp(400, json!({}));
                    }
                }
                let live = rec.starts_with("state/");
                match (
                    self.files.get(&rec).cloned(),
                    header("If-None-Match"),
                    header("If-Match"),
                ) {
                    (None, Some(_), None) => {
                        self.store(&rec, body);
                        resp(201, json!({}))
                    }
                    (Some(old), Some(_), None) if !live => {
                        if old == body {
                            resp(200, json!({}))
                        } else {
                            resp(412, json!({}))
                        }
                    }
                    (Some(old), None, Some(m)) if live => {
                        if format!("\"{}\"", digest(&old)) == m {
                            self.store(&rec, body);
                            resp(200, json!({}))
                        } else {
                            resp(412, json!({}))
                        }
                    }
                    (Some(old), Some(_), None) if live => {
                        if old == body {
                            resp(200, json!({}))
                        } else {
                            resp(412, json!({}))
                        }
                    }
                    _ => resp(428, json!({})),
                }
            }
            _ => resp(404, json!({})),
        }
    }
}

/// Run one full pass of `engine` with `home`, as an app would: the loop is the host's.
pub fn sync_pass(
    engine: &AccountEngine,
    src: &MemSource,
    home_id: &str,
    sim: &mut SimHome,
    host: &Host,
    now_ms: i64,
) -> Vec<ExchangeFault> {
    let mut faults = Vec::new();
    engine.advance(now_ms).unwrap();
    engine.refresh(src.listing()).unwrap();
    for _ in 0..100_000 {
        let step = engine.exchange_next(home_id.into()).unwrap();
        match step.kind {
            ExchangeStepKind::Done => return faults,
            ExchangeStepKind::Waiting => panic!("the loop answers every request"),
            ExchangeStepKind::NeedCall => {
                let n = step.need.unwrap();
                engine
                    .exchange_provide_call(
                        home_id.into(),
                        n.ticket,
                        format!("call-{}", n.ticket).into_bytes(),
                    )
                    .unwrap();
            }
            ExchangeStepKind::Request => {
                let r = step.request.unwrap();
                let (status, body) = sim.call(host, &r, now_ms);
                let report = engine
                    .exchange_answer(
                        home_id.into(),
                        r.ticket,
                        HttpAnswer {
                            status: u32::from(status),
                            headers: vec![],
                            body,
                        },
                    )
                    .unwrap();
                src.store(&report.store);
                faults.extend(report.faults);
            }
        }
    }
    panic!("a pass did not end");
}

/// A confirmed pairing for the request `raw` on `engine`'s account: the approving device scanned
/// the request from the joining device's screen at `now_ms` (§7.3, §9.1). Approval spends it.
pub fn scanned(engine: &AccountEngine, raw: &[u8], now_ms: i64) -> Arc<AccountPairing> {
    AccountPairing::scan_request(
        engine.id().unwrap(),
        raw.to_vec(),
        PairingFailureLimiter::fresh(),
        now_ms,
    )
    .unwrap()
}

/// What each signer gives a change of law: its signature over the statement it is asked about.
pub fn votes(host: &Host, statement: &[u8], signers: &[&str]) -> Vec<Signature> {
    signers
        .iter()
        .map(|id| host.sign_one(statement, id, !host.keys.contains_key(*id)))
        .collect()
}

/// Letting in the key that signed the request `raw`, voted for by `signer` and paired by a scan.
pub fn approve(
    engine: &AccountEngine,
    host: &mut Host,
    raw: &[u8],
    terms: &Value,
    signer: &str,
    now_ms: i64,
) -> Result<Arc<AccountAction>, AccountError> {
    let signers = vec![signer.to_string()];
    let statement = engine.approve_statement(raw.to_vec(), terms.to_string(), signers.clone())?;
    let evidence = votes(host, &statement, &[signer]);
    let pairing = scanned(engine, raw, now_ms);
    engine.begin_approve(
        raw.to_vec(),
        terms.to_string(),
        signers,
        evidence,
        pairing,
        host.fresh(32),
    )
}

/// Named acts of the law that stand or fall together, voted for by `signers`.
pub fn acts(
    engine: &AccountEngine,
    host: &mut Host,
    asked: &[(&str, Value)],
    signers: &[&str],
) -> Result<Arc<AccountAction>, AccountError> {
    let acts: Vec<Value> = asked
        .iter()
        .map(|(act, args)| json!({"act": act, "args": args}))
        .collect();
    let change = json!({"operation": "do", "acts": acts}).to_string();
    let ids: Vec<String> = signers.iter().map(|id| (*id).to_string()).collect();
    let statement = engine.law_statement(change.clone(), vec![], ids.clone())?;
    // Where each home was asked: the address its own request names.
    let homes: Vec<String> = asked
        .iter()
        .filter(|(act, args)| *act == "home.add" && args["request"].is_string())
        .map(|(_, args)| {
            let raw = decode_base64(args["request"].as_str().unwrap(), 1 << 20).unwrap();
            let request: Value = serde_json::from_slice(&raw).unwrap();
            let body = decode_base64(request["body"].as_str().unwrap(), 1 << 20).unwrap();
            let body: Value = serde_json::from_slice(&body).unwrap();
            body["service"]["endpoints"][0].as_str().unwrap().to_owned()
        })
        .collect();
    if !homes.is_empty() {
        let votes = votes(host, &statement, signers);
        return engine.begin_law_with_homes(change, homes, vec![], ids, votes, host.fresh(32));
    }
    engine.begin_law(
        change,
        vec![],
        ids,
        votes(host, &statement, signers),
        host.fresh(32),
    )
}

/// One named act of the law, voted for by `signers`.
pub fn act(
    engine: &AccountEngine,
    host: &mut Host,
    name: &str,
    args: Value,
    signers: &[&str],
) -> Result<Arc<AccountAction>, AccountError> {
    acts(engine, host, &[(name, args)], signers)
}

/// A new key as an act takes it, with its own proof, and the signature that proves it.
pub fn new_key(host: &Host, account: &str, key: ControllerSpec, id: &str) -> (Value, Signature) {
    let key = account_controller_json(key).unwrap();
    let statement = account_new_key_statement(account.into(), key.clone()).unwrap();
    let prove = || host.sign_one(&statement, id, !host.keys.contains_key(id));
    let proven = account_proven_key_json(account.into(), key, prove()).unwrap();
    (serde_json::from_str(&proven).unwrap(), prove())
}
