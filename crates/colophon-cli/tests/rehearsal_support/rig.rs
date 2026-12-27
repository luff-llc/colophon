// A simulated home and the computers of the people who use it. `rehearsal.rs` and `upgrade_big.rs`
// include this file as it is, and bring the names it uses.

const ORIGIN: &str = "https://home.example";
const LOOPBACK_ORIGIN: &str = "https://localhost";
const SLOT: &str = "rehearsal-journey";

/// The home: its provisioning door, then the slot, simulated from the moment the account
/// first reaches it (the history the owner uploads).
struct World {
    origin: &'static str,
    host: Host,
    home: String,
    provisioned: BTreeMap<String, String>,
    sims: BTreeMap<String, SimHome>,
    lose_copy_ack: bool,
    copy_heads_ahead: Option<usize>,
    slow_head: bool,
    slow_pending: bool,
    /// Every request fails the test: what runs now must ask no home.
    silent: bool,
    /// No request arrives once a new library has its place at the home.
    cut_after_provision: bool,
    cut: bool,
    /// No request arrives once the homes hold this many record files.
    cut_at_ops: Option<usize>,
    /// The program stops for good as it sends the record file after this many.
    stop_at_ops: Option<usize>,
    /// The homes answer that they have no file.
    lost_files: bool,
    /// No change to a library's own history arrives once its home has this many.
    cut_at_entry: Option<u64>,
    /// The homes keep readers since then, and nobody but the caller ever called.
    readers_since: Option<i64>,
}

fn record_files(w: &World) -> usize {
    w.sims.values().map(|s| s.files.keys().filter(|p| p.starts_with("ops/")).count()).sum()
}

struct Net {
    world: Rc<RefCell<World>>,
    clock: Rc<Cell<i64>>,
    root: PathBuf,
}

fn read_dir(dir: &Path) -> Vec<Vec<u8>> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = rd.map(|e| e.unwrap().path()).collect();
    paths.sort();
    paths
        .into_iter()
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .map(|p| std::fs::read(p).unwrap())
        .collect()
}

/// The slot as it stands once the owner's history reaches it: what the owner holds.
fn boot(w: &World, root: &Path, base: &str, account: &str, now: i64) -> SimHome {
    let dir = root.join(account).join(colophon_cli::owner::OWNER);
    let member: Value =
        serde_json::from_slice(&std::fs::read(dir.join("member.json")).unwrap()).unwrap();
    let replica = dir.join("replica");
    let mut pending = read_dir(&replica.join("transitions"));
    pending.extend(read_dir(&replica.join("vetoes")));
    let objects = Objects {
        entries: read_dir(&replica.join("authority")),
        pending,
        ..Default::default()
    };
    let a = Account::open(
        objects,
        Vec::new(),
        None,
        Identity::Controller(member["member"].as_str().unwrap().to_string()),
        now,
    )
    .unwrap();
    let mut sim = SimHome::of_account(&a, &w.home, base, now);
    sim.require_calls = true;
    sim
}

impl Transport for Net {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        let mut answer = self.answer(req)?;
        // As a home of today does, on every answer.
        answer.headers.push(("Colophon-Reads".into(), colophon_core::v05::readers::READS.to_string()));
        Ok(answer)
    }
}

impl Net {
    fn answer(&mut self, req: &HttpRequest) -> Result<Response, String> {
        let mut now = self.clock.get();
        let w = &mut *self.world.borrow_mut();
        assert!(!w.silent, "asked {}", req.url);
        if w.cut || w.cut_at_ops.is_some_and(|n| record_files(w) >= n) {
            return Err("no connection".into());
        }
        let sends = req.method == Method::Put && req.url.contains("/records/ops/");
        assert!(!(sends && w.stop_at_ops.is_some_and(|n| record_files(w) >= n)), "the program stopped here");
        if req.url == format!("{}/v1/provision", w.origin) {
            assert_eq!(req.method, Method::Post);
            let v: Value = serde_json::from_slice(&req.body).unwrap();
            let (slot, base) = (v["slot"].as_str().unwrap(), v["base"].as_str().unwrap());
            assert_eq!(base, format!("{}/v1/libraries/{slot}", w.origin));
            let account = AccountId::parse(v["account"].as_str().unwrap()).unwrap();
            let id = &w.host.ids[&w.home];
            let p = id.public();
            let prepared = prepare_request(&RequestSpec {
                account: &account,
                signing: &p.signing,
                agreement: &p.agreement,
                label: "Home",
                kind: "server",
                terms: json!({"serves": ["home"]}),
                created: &format_date(now - 5 * SEC),
                custody: None,
                operator: None,
                endpoints: Some(vec![format!("{base}/")]),
            })
            .unwrap();
            let sig = SignatureResult {
                signature: id.sign(prepared.step().body()).to_vec(),
                assertion: None,
            };
            let raw = finish_request(&prepared, &sig).unwrap().raw;
            w.provisioned.insert(base.to_owned(), account.as_str().into());
            w.cut = w.cut_after_provision;
            return Ok(Response {
                status: 200,
                headers: vec![],
                body: raw,
            });
        }
        let Some((base, account)) = w.provisioned.iter()
            .find(|(base, _)| req.url.strip_prefix(base.as_str()).is_some_and(|suffix| suffix.starts_with('/') || suffix.is_empty()))
        else {
            // Asked what it reads before there is a place for the library.
            assert!(req.method == Method::Get && req.url.ends_with("/head"), "the slot is provisioned first");
            return Ok(Response { status: 404, headers: vec![], body: b"{}".to_vec() });
        };
        let base = base.clone();
        if !w.sims.contains_key(&base) {
            w.sims.insert(base.clone(), boot(w, &self.root, &base, account, now));
        }
        if w.cut_at_entry == Some(w.sims[&base].head_seq()) && req.method == Method::Post && req.url == format!("{base}/authority") {
            return Err("no connection".into());
        }
        if let Some(since) = w.readers_since.filter(|_| req.method == Method::Get && req.url == format!("{base}/readers")) {
            let body = json!({"since": since, "readers": []}).to_string().into_bytes();
            return Ok(Response { status: 200, headers: vec![], body });
        }
        if w.lost_files && req.method == Method::Get && req.url.starts_with(&format!("{base}/records/blobs/")) {
            return Ok(Response { status: 404, headers: vec![], body: b"{}".to_vec() });
        }
        let r = Request {
            ticket: 0,
            home: String::new(),
            method: req.method,
            url: req.url.clone(),
            headers: req.headers.clone(),
            body: req.body.clone(),
        };
        if w.slow_head && req.url == format!("{base}/head") {
            now += 61 * SEC;
            self.clock.set(now);
        }
        // This home judges no calls, so what a real one refuses of a closing library is said here
        // (`calls.rs`; `rehearsal_relay.rs` asks the real one).
        if req.method == Method::Put && req.url.starts_with(&format!("{base}/records/")) && !req.url.contains("/records/heads/")
            && w.sims[&base].entries.values().any(|e| names_successor(e))
        {
            return Ok(Response { status: 403, headers: vec![], body: br#"{"result":"refused:notGranted"}"#.to_vec() });
        }
        let response = w.sims.get_mut(&base).unwrap().call(&w.host, &r, now);
        if w.slow_pending
            && req.url.starts_with(&format!("{base}/pending?"))
            && response.status == 200
        {
            self.clock.set(now + 306 * SEC);
        }
        if w.lose_copy_ack
            && req.method == Method::Put
            && req.url.starts_with(&format!("{base}/records/ops/"))
            && response.status == 201
        {
            w.lose_copy_ack = false;
            w.copy_heads_ahead = Some(0);
            return Err("lost the copy's upload acknowledgement".into());
        }
        if req.url == format!("{base}/head") {
            if let Some(seen) = &mut w.copy_heads_ahead {
                *seen += 1;
                return Ok(Response {
                    body: w.sims[&base].head_env(&w.host, now + 61 * SEC).unwrap(),
                    ..response
                });
            }
        }
        Ok(response)
    }
}

/// Whether an entry is the one that names the library that keeps the records.
fn names_successor(entry: &[u8]) -> bool {
    use base64::Engine as _;
    let envelope: Value = serde_json::from_slice(entry).unwrap();
    let text = envelope["body"].as_str().unwrap();
    let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text.trim_end_matches('='))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(text)).unwrap();
    String::from_utf8(body).unwrap().contains("library.combined")
}

struct Rig {
    world: Rc<RefCell<World>>,
    clock: Rc<Cell<i64>>,
    diag: Rc<RefCell<Vec<String>>>,
    owner_root: PathBuf,
    agent_root: PathBuf,
}
impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.owner_root);
        let _ = std::fs::remove_dir_all(&self.agent_root);
    }
}

fn strs(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

impl Rig {
    fn new() -> Self {
        Self::at(ORIGIN)
    }
    fn at(origin: &'static str) -> Self {
        let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..8]);
        let tmp = std::env::temp_dir();
        let owner_root = tmp.join(format!("colophon-owner-{}-{tag}", std::process::id()));
        let agent_root = tmp.join(format!("colophon-agent-{}-{tag}", std::process::id()));
        let mut host = Host::new();
        let home = host.identity(70);
        Self {
            world: Rc::new(RefCell::new(World {
                origin,
                host,
                home,
                provisioned: BTreeMap::new(),
                sims: BTreeMap::new(),
                lose_copy_ack: false,
                copy_heads_ahead: None,
                slow_head: false,
                slow_pending: false,
                silent: false,
                cut_after_provision: false,
                cut: false,
                cut_at_ops: None,
                stop_at_ops: None,
                lost_files: false,
                cut_at_entry: None,
            readers_since: None,
            })),
            clock: Rc::new(Cell::new(T0 + 60 * SEC)),
            diag: Rc::new(RefCell::new(Vec::new())),
            owner_root,
            agent_root,
        }
    }
    fn env(&self, root: &Path) -> Env {
        let clock = self.clock.clone();
        let tick = self.clock.clone();
        let diag = self.diag.clone();
        Env {
            root: root.to_path_buf(),
            transport: Box::new(Net {
                world: self.world.clone(),
                clock: self.clock.clone(),
                root: root.to_path_buf(),
            }),
            clock: Box::new(move || clock.get()),
            sleep: Box::new(move |ms| tick.set(tick.get() + ms as i64)),
            diag: Box::new(move |l| diag.borrow_mut().push(l.to_string())),
            confirm: None,
            answer: None,
            touch: Box::new(colophon_cli::touch::ThisComputer::default()),
        }
    }
    fn run(&self, root: &Path, argv: &[&str]) -> CliResult<Reply> {
        self.clock.set(self.clock.get() + 5 * SEC);
        colophon_cli::commands::run(&mut self.env(root), &args::parse(&strs(argv))?)
    }
    fn owner(&self, argv: &[&str]) -> CliResult<Reply> {
        self.run(&self.owner_root, argv)
    }
    fn agent(&self, argv: &[&str]) -> CliResult<Reply> {
        self.run(&self.agent_root, argv)
    }
    fn ok(&self, root: &Path, argv: &[&str]) -> Value {
        let r = self
            .run(root, argv)
            .unwrap_or_else(|e| panic!("{argv:?}: {e}; diag {:?}", self.diag.borrow()));
        assert_eq!(r.exit, 0, "{argv:?}: {}", r.value);
        r.value
    }
    fn owner_ok(&self, argv: &[&str]) -> Value {
        self.ok(&self.owner_root, argv)
    }
    fn agent_ok(&self, argv: &[&str]) -> Value {
        self.ok(&self.agent_root, argv)
    }
    // One server session per call list, returning replies after initialize.
    fn mcp(&self, root: &Path, key: &str, calls: &[Value]) -> Vec<Value> {
        let init = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
                "protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"journey","version":"1"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        ];
        let requests = init
            .iter()
            .chain(calls)
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        let mut bytes = Vec::new();
        colophon_cli::mcp::serve(
            &mut self.env(root),
            Some(key),
            requests.as_bytes(),
            &mut bytes,
        )
        .unwrap();
        serde_json::Deserializer::from_slice(&bytes)
            .into_iter::<Value>()
            .map(|v| v.unwrap())
            .skip(1)
            .collect()
    }
    fn home_ops(&self) -> usize {
        record_files(&self.world.borrow())
    }
}

/// Put a file into the notes of a library, kept by `reference`.
fn publish_file(rig: &Rig, library: &str, reference: &str, bytes: &[u8], required: bool) {
    let mut env = rig.env(&rig.owner_root);
    let dir = colophon_cli::dir::MemberDir::new(&rig.owner_root, library, "device").unwrap();
    let mut s = colophon_cli::host::Session::open(&env, dir).unwrap();
    let fresh = || colophon_cli::host::fresh().unwrap();
    let mut writer = match s.engine.begin_blob("notes", "image/png".into(), fresh()).unwrap() {
        colophon_core::model::Outcome::Success { value, .. } => value,
        colophon_core::model::Outcome::Failure { reason, .. } => panic!("{reason}"),
    };
    for part in bytes.chunks(colophon_core::blobs::CHUNK_BYTES) {
        let chunk = writer.push(part).unwrap();
        s.store_chunks(&[chunk]).unwrap();
    }
    let mut payload = json!({"manifest": writer.finish().unwrap(), "reference": reference});
    if required {
        payload["required"] = json!(true);
    }
    let action = s.engine.account().begin_write("notes", "colophon.blobPublish", payload,
        colophon_core::v05::records::Level::Write, fresh()).unwrap().unwrap();
    s.act(action).unwrap();
    s.sync(&mut env).unwrap();
}
