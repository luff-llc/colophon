//! The shipping CLI runs both sides of an approval against the core's simulated home.
//! The owner creates a library and approves an agent. The agent writes, the owner reads
//! the book, and a second agent proposes another book for the owner to accept.
#![allow(clippy::unwrap_used, clippy::cloned_ref_to_slice_refs)]
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;

use colophon_cli::args;
use colophon_cli::commands::Reply;
use colophon_cli::error::CliResult;
use colophon_cli::host::Env;
use colophon_cli::transport::{HttpRequest, Transport};
use colophon_core::v05::account::{finish_request, prepare_request, Account, Identity};
use colophon_core::v05::engine::exchange::{Method, Request, Response};
use colophon_core::v05::history::Objects;
use colophon_core::v05::ids::AccountId;
use colophon_core::v05::write::calls::RequestSpec;
use colophon_core::v05::write::{format_date, SignatureResult};
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use support::{Host, SimHome, Wire, SEC, T0};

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
        let mut now = self.clock.get();
        let w = &mut *self.world.borrow_mut();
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
            return Ok(Response {
                status: 200,
                headers: vec![],
                body: raw,
            });
        }
        let (base, account) = w.provisioned.iter()
            .find(|(base, _)| req.url.strip_prefix(base.as_str()).is_some_and(|suffix| suffix.starts_with('/') || suffix.is_empty()))
            .expect("the slot is provisioned first");
        let base = base.clone();
        if !w.sims.contains_key(&base) {
            w.sims.insert(base.clone(), boot(w, &self.root, &base, account, now));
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
        let w = self.world.borrow();
        w.sims.values().map(|s| s.files.keys().filter(|p| p.starts_with("ops/")).count()).sum()
    }
}

#[test]
fn copy_resumes_after_a_lost_upload_ack_and_head_ahead() {
    let origin = LOOPBACK_ORIGIN;
    let rig = Rig::at(origin);
    let source = rig.owner_ok(&["create", "--home", origin, "--namespaces", "notes"]);
    let member = format!("{}/device", source["account"].as_str().unwrap());
    rig.owner_ok(&[
        "--as",
        &member,
        "write",
        "notes",
        "createNotebook",
        r#"{"id":"one","title":"One"}"#,
    ]);

    rig.world.borrow_mut().lose_copy_ack = true;
    let error = rig
        .owner(&["copy", "--from", &member, "--expires", "1d"])
        .unwrap_err();
    assert_eq!(error.reason(), "unavailable");
    assert!(error
        .detail()
        .contains("Copy library: The library's home has changes this computer can't check yet"));
    let copy = {
        let mut world = rig.world.borrow_mut();
        assert!(world.copy_heads_ahead.take().unwrap() >= 2);
        assert_eq!(world.sims.len(), 2);
        // Let the home sign at the real response time, more than a minute after sync began.
        world.slow_head = true;
        world
            .sims
            .values()
            .find(|sim| source["account"] != sim.account)
            .unwrap()
            .account
            .clone()
    };
    assert!(error.detail().contains(&format!("copy --resume {copy}")));
    let resumed = rig.owner_ok(&["copy", "--resume", &copy]);
    assert_eq!(resumed["copy"], copy);
    assert_eq!(rig.world.borrow().sims.len(), 2);
    assert_eq!(rig.home_ops(), 2);
    let view = rig.owner_ok(&[
        "--as",
        &format!("{copy}/device"),
        "read",
        "notes",
        "notebooks",
    ]);
    assert!(view.to_string().contains("One"), "{view}");
}

fn approve_copy_reader(rig: &Rig) -> Value {
    let invite = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes"]);
    let joined = rig
        .agent(&[
            "join",
            &invite.to_string(),
            "--label",
            "Reader",
            "--ask",
            "notes:read",
            "--as",
            "reader",
        ])
        .unwrap();
    assert_eq!(joined.exit, 3);
    rig.owner_ok(&[
        "approve",
        joined.value["request"].as_str().unwrap(),
        "--read",
        "notes",
        "--yes",
    ]);
    invite
}

#[test]
fn long_copy_refreshes_source_and_copy_heads_mid_pass() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let invite = approve_copy_reader(&rig);
    let member = format!("{}/device", invite["account"].as_str().unwrap());
    rig.owner_ok(&[
        "--as",
        &member,
        "write",
        "notes",
        "createNotebook",
        r#"{"id":"one","title":"One"}"#,
    ]);
    rig.agent_ok(&["--as", "reader", "sync"]);

    for sim in rig.world.borrow_mut().sims.values_mut() {
        sim.requests.clear();
    }
    rig.world.borrow_mut().slow_pending = true;
    let copied = rig.agent_ok(&["copy", "--from", "reader"]);
    assert_eq!(copied["counts"]["notes"]["createNotebook"], 1);
    {
        let world = rig.world.borrow();
        for home in [&invite["home"], &copied["home"]] {
            let requests = &world.sims[home.as_str().unwrap()].requests;
            assert!(
                requests.windows(3).any(|steps| steps == [
                    "Get /pending",
                    "Get /head",
                    "Get /changes",
                ]),
                "{requests:?}"
            );
        }
    }
    let view = rig.agent_ok(&[
        "--as",
        &format!("{}/device", copied["copy"].as_str().unwrap()),
        "read",
        "notes",
        "notebooks",
    ]);
    assert!(view.to_string().contains("One"), "{view}");
}

#[test]
fn copy_picks_up_a_pending_source_approval() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    approve_copy_reader(&rig);
    // Approved at the home, not yet seen here (status would look and let it in).
    let reader = colophon_cli::dir::select_member(&rig.agent_root, Some("reader")).unwrap();
    assert!(!colophon_cli::state::MemberFile::load(&reader).unwrap().joined);
    let copied = rig.agent_ok(&["copy", "--from", "reader"]);
    assert!(copied["counts"]["notes"].is_object(), "{copied}");
}

#[test]
fn an_owner_creates_an_account_approves_an_agent_and_reads_what_it_wrote() {
    let rig = Rig::new();

    // 1. Create: the invite names the slot the door provisioned and the head after the first
    //    upload.
    let base = format!("{ORIGIN}/v1/libraries/{SLOT}");
    let invite = rig.owner_ok(&["create", "--home", &base, "--namespaces", "reading.books,reading.saved"]);
    assert_eq!(invite["home"], base);
    // The library also declares the shared catalog, as an app's first open would.
    assert_eq!(
        invite["namespaces"],
        json!(["connections", "library", "library.devices", "library.purchases", "reading.books", "reading.projects", "reading.saved"])
    );
    assert_eq!(
        invite["address"],
        format!("{} {base}", invite["account"].as_str().unwrap())
    );
    assert!(invite["device"].is_string());
    assert!(invite["head"].is_string());
    {
        let w = rig.world.borrow();
        let sim = w.sims.get(&base).expect("the owner reached the home");
        assert_eq!(sim.account, invite["account"]);
        assert_eq!(sim.head_seq(), invite["seq"].as_u64().unwrap());
    }
    let refused = rig.owner(&["create", "--home", ORIGIN]).unwrap_err();
    assert!(
        refused.detail().contains("already holds a library"),
        "{refused}"
    );

    // 2. An agent joins with the invite: pinned, awaiting approval.
    let join = [
        "join",
        &invite.to_string(),
        "--label",
        "Assistant",
        "--ask",
        "reading.books:write",
        "--ask",
        "reading.saved:read",
        "--as",
        "helper",
    ];
    let r = rig.agent(&join).unwrap();
    assert_eq!(r.exit, 3, "{}", r.value);
    assert_eq!(r.value["pinned"], true);
    let request = r.value["request"].as_str().unwrap().to_string();
    let asked = r.value["terms"]["records"][0]["kinds"].clone();

    // An existing request cannot be resumed on a different home.
    let mut changed = join;
    changed[1] = "https://other.example";
    let refused = rig.agent(&changed).unwrap_err();
    assert!(refused.detail().contains("another request"), "{refused}");

    // 3. The owner cannot turn an agent into an importer, grant an unrequested
    // namespace, or skip confirmation.
    let refused = rig
        .owner(&["--as", "owner", "approve", &request, "--import-for", "device"])
        .unwrap_err();
    assert_eq!(refused.reason(), "notGranted");
    let refused = rig
        .owner(&["approve", &request, "--read", "notes", "--yes"])
        .unwrap_err();
    assert!(refused.detail().contains("never widens"), "{refused}");
    let refused = rig
        .owner(&["approve", &request, "--write", "reading.books"])
        .unwrap_err();
    assert!(refused.detail().contains("--yes"), "{refused}");
    let approved = rig.owner_ok(&[
        "approve",
        &request,
        "--write",
        "reading.books",
        "--read",
        "reading.saved",
        "--expires",
        "3d",
        "--yes",
    ]);
    assert_eq!(approved["role"], "agent");
    assert_eq!(approved["approved"], r.value["memberId"]);
    assert_eq!(approved["granted"]["records"][0]["kinds"], asked);

    // 4. The agent is joined and writes; the owner's device reads it as the person.
    let joined = rig.agent_ok(&join);
    assert_eq!(joined["joined"], true, "{joined}");
    let wrote = rig.agent_ok(&[
        "--as",
        "helper",
        "call",
        "reading.books__addBook",
        "--input",
        r#"{"id":"b1","title":"Dune","creator":"Frank Herbert"}"#,
        "--request-id",
        "req-1",
    ]);
    assert_eq!(wrote["result"]["effect"], "written", "{wrote}");
    assert_eq!(wrote["published"], true);
    assert_eq!(rig.home_ops(), 1);
    let books = rig.owner_ok(&["query", "reading.books__books"]);
    assert!(books.to_string().contains("Dune"), "{books}");
    let members = rig.owner_ok(&["members"]);
    let agent = members["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m.to_string().contains("Assistant"))
        .unwrap_or_else(|| panic!("{members}"))
        .clone();
    assert!(agent["expires_ms"].is_i64(), "{agent}");

    // 5. A second agent proposes; the owner sees the proposal and accepts it.
    let join2 = [
        "join",
        &invite.to_string(),
        "--label",
        "Suggester",
        "--ask",
        "reading.books:propose",
        "--ask",
        "reading.saved:read",
        "--as",
        "suggester",
    ];
    let r = rig.agent(&join2).unwrap();
    assert_eq!(r.exit, 3);
    let request = r.value["request"].as_str().unwrap().to_string();
    // The grant is capped at the proposal access the agent asked for.
    let capped = rig.owner_ok(&[
        "approve", &request, "--write", "reading.books", "--read", "reading.saved", "--yes",
    ]);
    assert_eq!(capped["granted"]["records"], r.value["terms"]["records"]);
    assert_eq!(capped["granted"]["records"][0]["access"], "propose");
    rig.agent_ok(&join2);

    // A suggestion is not a direct write. Both interfaces must also name the read-only collection.
    let member = capped["approved"].as_str().unwrap();
    // The default suggestion list includes edits which require approval. Increasing
    // the level cannot turn those into writes or discard the operation list.
    let denied = rig.owner(&["access", member, "--write", "reading.books", "--yes"]);
    assert!(denied.err().is_some_and(|e| e.to_string().contains("operation limits")));
    let limited = rig.owner_ok(&["access", member, "--until", "1d", "--yes"]);
    assert_eq!(limited["narrowed"], true);
    rig.agent_ok(&["--as", "suggester", "sync"]);
    let status = rig.agent(&["status"]).unwrap();
    let rows = status.value["members"].as_array().unwrap();
    let row = rows.iter().find(|r| r["memberId"] == member).unwrap();
    let status = status.text.unwrap();
    let replies = rig.mcp(&rig.agent_root, "suggester", &[json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "library_status", "arguments": {}}
    })]);
    let detail = replies[0]["result"]["structuredContent"]["detail"].as_str().unwrap();
    let access = "\"Suggester\" can suggest changes to books and read saved articles";
    assert!(status.contains(access) && detail.starts_with(access), "{status}\n{detail}");

    let end = row["expiresMs"].as_i64().unwrap();
    let expires = colophon_core::v05::write::format_date(end);
    assert_eq!(limited["expires"], expires);
    assert_eq!(replies[0]["result"]["structuredContent"]["expiresAt"], expires);

    // A batch cannot report a refusal after silently proposing a book.
    let csv = rig.agent_root.join("proposal.csv");
    std::fs::write(&csv, "index,Title,Author,Format,Status,Ownership,Added date,Started date,Finished date,Archived\n1,Example,Author,,,,,,,\n").unwrap();
    let path = csv.to_str().unwrap();
    let preview = ["--as", "suggester", "import", "books", path, "--dry-run"];
    // A directory with an owner must still respect the selected member.
    assert_eq!(rig.owner(&preview).unwrap_err().reason(), "notJoined");
    rig.agent_ok(&preview);
    let refused = rig.agent(&["--as", "suggester", "import", "books", path]).unwrap();
    assert_eq!(refused.exit, 1, "{}", refused.value);
    assert_eq!(refused.value["refusals"][0]["reason"], "outOfScope");
    let proposed = rig.agent_ok(&[
        "--as",
        "suggester",
        "call",
        "reading.books__addBook",
        "--input",
        r#"{"id":"b3","title":"Ulysses","creator":"James Joyce"}"#,
        "--request-id",
        "p-1",
    ]);
    assert_eq!(proposed["result"]["effect"], "proposed", "{proposed}");
    let listed = rig.owner_ok(&["proposals", "--namespace", "reading.books"]);
    let pending: Vec<&Value> = listed["proposals"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["state"] == "pending")
        .collect();
    assert_eq!(pending.len(), 1, "{listed}");
    let id = pending[0]["id"].as_str().unwrap().to_string();
    let accept = ["accept", "--namespace", "reading.books", &id];
    assert_eq!(rig.owner_ok(&accept)["resolution"], "accepted");
    let resolved = rig.home_ops();
    assert_eq!(rig.owner_ok(&accept)["resolution"], "accepted");
    let conflict = rig
        .owner(&["decline", "--namespace", "reading.books", &id])
        .unwrap_err();
    assert_eq!(conflict.reason(), "conflict");
    assert!(conflict.detail().contains("accepted"));
    assert_eq!(rig.home_ops(), resolved);
    let books = rig.owner_ok(&["query", "reading.books__books"]);
    assert!(books.to_string().contains("Ulysses"), "{books}");

    // 6. The first agent's signed term expires. Renewal must retain the later library limit.
    let helper = approved["approved"].as_str().unwrap();
    let limit = rig.owner_ok(&["access", helper, "--propose", "reading.books", "--yes"]);
    assert_eq!(limit["narrowed"], true);
    rig.clock.set(agent["expires_ms"].as_i64().unwrap() + SEC);
    let current = || {
        let rows = rig.owner_ok(&["members"]);
        rows["members"].as_array().unwrap().iter()
            .find(|m| m["member"]["id"] == helper).unwrap().clone()
    };
    let expired = current();
    assert_eq!(expired["readable"], json!([]));
    rig.diag.borrow_mut().clear();
    let dry = rig.owner_ok(&["access", helper, "--until", "30d", "--dry-run"]);
    let preview = rig.diag.borrow().join("\n");
    assert!(preview.contains("suggest changes to books and read saved articles"), "{preview}");
    assert!(preview.contains("addBook"), "{preview}");
    assert_eq!(dry["dryRun"], true);
    assert_eq!(current(), expired);
    assert!(rig.owner(&["access", helper, "--until", "30d", "--read", "reading.books", "--yes"]).is_err());
    assert_eq!(current(), expired);
    let renewed = rig.owner_ok(&["access", helper, "--until", "30d", "--yes"]);
    assert_eq!(renewed["access"], json!([
        {"namespace":"reading.books", "access":"propose"},
        {"namespace":"reading.saved", "access":"read"}
    ]));
    let restored = current();
    assert_eq!(restored["proposal_only"], json!(["reading.books"]));
    assert_eq!(restored["readable"], json!(["reading.books", "reading.saved"]));
    assert_eq!(restored["writable"], json!([]));
    assert_eq!(renewed["expires"], format_date(restored["expires_ms"].as_i64().unwrap()));

    // An end in the library's rules counts in whole seconds; renewing that, or with no end, is confirmed all the same.
    rig.clock.set(rig.clock.get() + 700);
    rig.owner_ok(&["access", helper, "--until", "1d", "--yes"]);
    rig.clock.set(rig.clock.get() + 25 * 3_600 * SEC + 100);
    assert_eq!(current()["readable"], json!([]));
    rig.owner_ok(&["access", helper, "--until", "2d", "--yes"]);
    assert_eq!(current()["readable"], json!(["reading.books", "reading.saved"]));
    rig.clock.set(rig.clock.get() + 49 * 3_600 * SEC);
    assert_eq!(current()["readable"], json!([]));
    assert_eq!(rig.owner_ok(&["access", helper, "--until", "never", "--yes"])["expires"], json!(null));
    assert_eq!(current()["readable"], json!(["reading.books", "reading.saved"]));
}

#[test]
fn narrowing_to_read_preserves_kind_limits_and_drops_unselected_namespaces() {
    let rig = Rig::new();
    let invite = rig.owner_ok(&[
        "create",
        "--home",
        ORIGIN,
        "--namespaces",
        "reading.books,notes",
    ]);
    let invite = invite.to_string();
    let repeated = rig
        .agent(&[
            "join",
            &invite,
            "--label",
            "Reader",
            "--ask",
            "notes:read",
            "--ask",
            "notes:read",
        ])
        .unwrap_err();
    assert!(repeated.detail().contains("asked for twice"), "{repeated}");

    let join = [
        "join",
        &invite,
        "--label",
        "Reader",
        "--ask",
        "reading.books:write",
        "--kinds",
        "addBook,deleteBook",
        "--ask",
        "notes:read",
        "--allow-extra-kinds",
    ];
    let refused = rig.agent(&join[..join.len() - 1]).unwrap_err();
    assert!(
        refused.detail().contains("--allow-extra-kinds"),
        "{refused}"
    );
    let pending = rig.agent(&join).unwrap();
    assert_eq!(pending.exit, 3, "{}", pending.value);
    assert_eq!(
        pending.value["terms"]["records"][0]["kinds"],
        json!(["addBook", "deleteBook"])
    );
    let request = pending.value["request"].as_str().unwrap();
    let approved = rig.owner_ok(&[
        "approve",
        request,
        "--read",
        "reading.books",
        "--expires",
        "1d",
        "--yes",
    ]);
    assert_eq!(
        approved["granted"]["records"],
        json!([{"namespace": "reading.books", "access": "read", "kinds": ["addBook", "deleteBook"]}])
    );
    assert_eq!(
        approved["granted"]["expires"],
        format_date(rig.clock.get() + 86_400 * SEC)
    );

    rig.agent_ok(&join);
    let tools = rig.agent_ok(&["tools"]);
    let tools = tools["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "reading.books__books"));
    assert!(!tools.iter().any(|t| t["name"] == "reading.books__addBook"));
    assert!(!tools.iter().any(|t| t["name"] == "notes__notebooks"));
}

#[test]
fn create_and_combine_refuse_expiry_on_an_ordinary_home() {
    let rig = Rig::new();
    let mut env = rig.env(&rig.owner_root);
    let cli = |env: &mut Env, argv: &[&str]| {
        colophon_cli::commands::run(env, &args::parse(&strs(argv)).unwrap())
    };
    let refused = cli(&mut env, &["create", "--home", ORIGIN, "--expires", "1m"]).err().unwrap();
    assert!(refused.detail().contains("library expiry requires a loopback home"));
    assert!(rig.world.borrow().provisioned.is_empty());
    let made = cli(&mut env, &["create", "--home", ORIGIN, "--namespaces", "notes"]).unwrap().value;
    let left = made["account"].as_str().unwrap();
    let refused = cli(&mut env, &["combine", "--from", left, "--into-new", "--expires", "1m"]).err().unwrap();
    assert!(refused.detail().contains("library expiry requires a loopback home"));
    assert_eq!(rig.world.borrow().provisioned.len(), 1);

    // Even on a test home, an ordinary library must never receive generated records.
    let test = Rig::at(LOOPBACK_ORIGIN);
    let create = ["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "reading.saved"];
    let ordinary = test.owner_ok(&create);
    let member = format!("{}/device", ordinary["account"].as_str().unwrap());
    let before = test.home_ops();
    let denied = test.owner(&["--as", &member, "fill", "reading.saved", "--count", "1"]).err().unwrap();
    assert!(denied.detail().contains("test library"), "{}", denied.detail());
    assert_eq!(test.home_ops(), before);

    let expiring = Rig::at(LOOPBACK_ORIGIN);
    let temporary = expiring.owner_ok(&[&create[..], &["--expires", "1d"]].concat());
    let member = format!("{}/device", temporary["account"].as_str().unwrap());
    let before = expiring.home_ops();
    let filled = expiring.owner_ok(&["--as", &member, "fill", "reading.saved", "--count", "1"]);
    assert_eq!(filled["published"], true);
    assert_eq!(filled["operations"], 1);
    assert!(expiring.home_ops() > before);
}

#[test]
fn combine_reviews_an_existing_library_before_import_undo_and_close() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let cli = |argv: &[&str]| rig.owner_ok(argv);
    let kept_reply = cli(&[
        "create",
        "--home",
        LOOPBACK_ORIGIN,
        "--namespaces",
        "notes",
        "--expires",
        "14d",
    ]);
    let kept = kept_reply["account"].as_str().unwrap();
    let member = format!("{kept}/device");
    let owner = format!("{kept}/owner");
    let apply = |args: &[&str], plan: &Value| {
        let approval = ["--yes", "--review", plan["review"].as_str().unwrap()];
        rig.owner(&[args, &approval[..]].concat())
    };
    // The ordinary library is the destination. Give only the other library
    // an importer at creation, so this journey cannot rely on a prior grant.
    let prepare = [
        "combine",
        "--from",
        kept,
        "--into-new",
        "--label",
        "Earlier",
        "--expires",
        "7d",
    ];
    let setup = cli(&prepare);
    assert_eq!(rig.world.borrow().provisioned.len(), 1);
    let created = apply(&prepare, &setup).unwrap().value;
    let left_expiry = rig.clock.get() + 7 * 86_400 * SEC;
    assert_eq!(created["expiresAt"], format_date(left_expiry));
    let left = created["account"].as_str().unwrap();
    let device = format!("{left}/device");
    let source_url = format!("{LOOPBACK_ORIGIN}/v1/libraries/{left}");
    let source_home = source_url.as_str();
    assert_ne!(kept, left);
    assert_eq!(rig.world.borrow().provisioned.len(), 2);
    assert_eq!(
        cli(&[
            "--as",
            &device,
            "write",
            "notes",
            "createNotebook",
            r#"{"id":"one","title":"One"}"#
        ])["published"],
        true
    );
    let before_close = rig.world.borrow().sims[source_home].head_seq();

    let blocked = cli(&["combine", "--from", left, "--into", &member, "--bring-in"]);
    assert!(!blocked["blockers"].as_array().unwrap().is_empty());
    let request_device = |name: &str| {
        cli(&[
            "--as",
            name,
            "request",
            "--account",
            kept,
            "--home",
            kept_reply["home"].as_str().unwrap(),
            "--role",
            "device",
            "--label",
            name,
            "--write",
            "notes",
        ])
    };
    let importer = "temporary-import";
    let request = request_device(importer);
    let request = request["request"].as_str().unwrap();
    let permission = [
        "--as",
        owner.as_str(),
        "approve",
        request,
        "--import-for",
        member.as_str(),
    ];
    assert!(rig
        .owner(&["--as", &member, "approve", request, "--import-for", &member])
        .is_err());
    // The owner just admitted the phone. The writer is still one change behind.
    let phone = request_device("phone");
    cli(&[
        "--as",
        &owner,
        "approve",
        phone["request"].as_str().unwrap(),
        "--yes",
    ]);
    let stale = rig.owner(&permission).unwrap_err();
    assert_eq!(stale.reason(), "conflict");
    // Preview did not synchronize the writer on the person's behalf.
    assert_eq!(rig.owner(&permission).unwrap_err().reason(), "conflict");
    cli(&["--as", &member, "sync"]);
    let preview = cli(&permission);
    assert_eq!(
        preview["records"],
        json!([{"namespace":"notes","access":"write"}])
    );
    assert!(rig.owner(&["--as", importer, "sync"]).is_err());
    assert_eq!(apply(&permission, &preview).unwrap().value["ok"], true);
    cli(&["--as", importer, "sync"]);
    let bring = ["combine", "--from", left, "--into", importer, "--bring-in"];
    let close = ["combine", "--from", left, "--into", importer, "--close"];
    let undo = ["combine", "--into", importer, "--take-back", left];
    assert!(rig.owner(&bring[..5]).is_err());
    assert!(rig.owner(&[&bring[..], &["--yes"]].concat()).is_err());
    assert!(rig
        .owner(&[&["--as", member.as_str()][..], &bring[..]].concat())
        .is_err());
    assert!(rig.owner(&close).is_err());

    // The local server returns the same review a CLI caller can use. There is no
    // single command to bring in records and close a library.
    let mcp = |calls: &[Value]| rig.mcp(&rig.owner_root, importer, calls);
    let bring_in = |id: u32, arguments: Value| {
        json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{
            "name":"combine_bring_in","arguments":arguments}})
    };
    let replies = mcp(&[
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        bring_in(3, json!({"from": left})),
    ]);
    let tools = replies[0]["result"]["tools"].as_array().unwrap();
    assert!(!tools.iter().any(|t| t["name"] == "combine"));
    let first = &replies[1]["result"]["structuredContent"];
    assert_eq!(first["operations"]["notes"]["createNotebook"], 1);
    // Records, not changes: one notebook arrives, and the kept library has none yet.
    assert_eq!(first["items"], json!({"notes": {"notebook": 1}}));
    assert_eq!(first.get("keptItems"), None);
    assert_eq!(first["review"], cli(&bring)["review"]);
    cli(&[
        "--as",
        importer,
        "write",
        "notes",
        "createNotebook",
        r#"{"id":"local","title":"Local"}"#,
    ]);
    assert_eq!(apply(&bring, first).unwrap_err().reason(), "conflict");
    assert_eq!(rig.home_ops(), 2);

    // Lose the upload acknowledgement. A fresh preview sees the durable publication.
    let plan = cli(&bring);
    assert_eq!(plan["keptItems"], json!({"notes": {"notebook": 1}}));
    rig.world.borrow_mut().lose_copy_ack = true;
    assert_eq!(apply(&bring, &plan).unwrap_err().reason(), "unavailable");
    assert!(rig.world.borrow_mut().copy_heads_ahead.take().is_some());
    let resume = cli(&bring);
    assert_eq!(resume["alreadyImported"], 1);
    assert_eq!(apply(&bring, &resume).unwrap().value["ok"], true);
    assert_eq!(rig.home_ops(), 3);
    assert_eq!(
        rig.world.borrow().sims[source_home].head_seq(),
        before_close
    );
    let read = || cli(&["--as", &member, "read", "notes", "notebooks"]).to_string();
    let both = read();
    assert!(both.contains("One") && both.contains("Local"), "{both}");

    let old = cli(&undo);
    assert_eq!(old["counts"]["notes"], 1);
    cli(&[
        "--as",
        importer,
        "write",
        "notes",
        "createNotebook",
        r#"{"id":"later","title":"Later"}"#,
    ]);
    assert_eq!(apply(&undo, &old).unwrap_err().reason(), "conflict");
    apply(&undo, &cli(&undo)).unwrap();
    let after = read();
    assert!(
        after.contains("Local") && after.contains("Later") && !after.contains("One"),
        "{after}"
    );
    assert_eq!(cli(&undo)["counts"], json!({}));
    assert!(rig.owner(&close).is_err());
    // Bring the records back through the local server: the preview names both
    // libraries and matches the CLI's; yes without that review applies nothing.
    let again = mcp(&[bring_in(4, json!({"from": left}))]).remove(0);
    let again = &again["result"]["structuredContent"];
    assert_eq!(
        (again["from"].as_str(), again["into"].as_str()),
        (Some(left), Some(kept))
    );
    assert_eq!(again["review"], cli(&bring)["review"]);
    let refused = mcp(&[bring_in(5, json!({"from": left, "yes": true}))]).remove(0);
    let refused = &refused["result"];
    assert_eq!(refused["isError"], true, "{refused}");
    assert_eq!(refused["structuredContent"]["reason"], "usage", "{refused}");
    assert!(
        !read().contains("One"),
        "a refused call must not bring records in"
    );
    let approve = bring_in(
        6,
        json!({"from": left, "yes": true, "review": again["review"]}),
    );
    let applied = mcp(&[approve]).remove(0);
    assert_eq!(
        applied["result"]["structuredContent"]["ok"], true,
        "{applied}"
    );
    assert!(read().contains("One"));
    let combined = apply(&close, &cli(&close)).unwrap().value;
    assert_eq!(combined["combinedInto"]["into"], kept);
    let world = rig.world.borrow();
    let state = |base: &str| {
        let objects = Objects {
            entries: world.sims[base].entries.values().cloned().collect(),
            ..Objects::default()
        };
        colophon_core::v05::history::verify_history(&objects, &Default::default(), rig.clock.get())
            .state
            .unwrap()
    };
    let source = state(source_home);
    assert!(source.is_closed_test_copy());
    assert!(!source.vault_retiring());
    assert!(!source.keyring().slots.is_empty());
    assert!(!source.test_copy_expired(left_expiry - 1));
    assert!(source.test_copy_expired(left_expiry));
    let destination = state(
        combined["combinedInto"]["address"]
            .as_str()
            .unwrap()
            .trim_end_matches('/'),
    );
    assert!(destination.test_copy_expiry().is_some());
    drop(world);
    assert_eq!(
        rig.world.borrow().sims[source_home].head_seq(),
        before_close + 2
    );
    let refusal = rig
        .owner(&[
            "--as",
            &device,
            "write",
            "notes",
            "createNotebook",
            r#"{"id":"closed","title":"Closed"}"#,
        ])
        .unwrap_err();
    assert_eq!(refusal.reason(), "notGranted");
    assert_eq!(cli(&close)["alreadyClosed"], true);

    assert!(rig.owner(&undo).is_err(), "a closed source is no longer recoverable");
}

/// A library made without the catalog (as `mike-library` was) gets it, and the phone's device
/// write on it, in the same one command that approves the phone's Bring In code.
#[test]
fn a_phones_bring_in_code_is_approved_in_one_command() {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let cli = |argv: &[&str]| rig.owner_ok(argv);
    let made = cli(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes", "--expires", "14d", "--no-catalog"]);
    let kept = made["account"].as_str().unwrap().to_string();
    let owner = format!("{kept}/owner");
    let device = made["device"].as_str().unwrap().to_string();
    let spaces = made["namespaces"].to_string();
    assert!(!spaces.contains("library"), "{spaces}");

    // The phone's own key becomes a second key of the library.
    let key = colophon_cli::state::KeyFile::generate().unwrap();
    let phone = Rc::new(colophon_cli::host::identity_of(&key).unwrap());
    let pk = phone.public();
    let controller = json!({
        "key": {"form": "raw", "signing": STANDARD.encode(&pk.signing),
                "agreement": STANDARD.encode(&pk.agreement)},
        "label": "Phone", "roles": ["approve", "control", "recover"],
    });
    let proof = STANDARD.encode(phone.sign(&colophon_core::v05::account::new_key_statement(&kept, &controller).unwrap()));
    let line = URL_SAFE_NO_PAD.encode(
        json!({"keyRequest": 1, "account": kept, "controller": controller, "proof": proof}).to_string(),
    );
    rig.clock.set(rig.clock.get() + 5 * SEC);
    let added = cli(&["--as", &owner, "keys", "add", &line, "--yes"]);
    assert_eq!(added["waiting"], false, "{added}");

    // The phone's temporary importer asks; the owner approves for the phone's device by ID.
    let home = made["home"].as_str().unwrap();
    let request = rig.agent_ok(&[
        "--as", "temporary-import", "request", "--account", &kept, "--home", home,
        "--role", "device", "--label", "Temporary import", "--write", "notes",
    ]);
    let request = request["request"].as_str().unwrap();
    let code = URL_SAFE_NO_PAD.encode(
        json!({"bringIn": 1, "request": request, "for": device}).to_string(),
    );
    // Without --dir, the CLI finds the folder holding this library's key from the code alone.
    assert_eq!(colophon_cli::owner::approve_library(&strs(&[&code, "--yes"])).as_deref(), Some(kept.as_str()));
    assert_eq!(colophon_cli::owner::approve_library(&strs(&[request])).as_deref(), Some(kept.as_str()));
    assert_eq!(colophon_cli::owner::approve_library(&strs(&["not-a-code"])), None);
    rig.clock.set(rig.clock.get() + 5 * SEC);
    let declared_before = cli(&["--as", &owner, "namespaces"]);
    assert_eq!(cli(&["approve", &code, "--dry-run"])["dryRun"], true);
    let review = cli(&["--as", &owner, "approve", request, "--import-for", &device]);
    let token = review["review"].as_str().unwrap();
    for flags in [vec!["--review", token], vec!["--dry-run", "--review", token], vec!["--dry-run", "--yes", "--review", token]] {
        let mut args = vec!["approve", &code];
        args.extend(flags);
        let err = rig.owner(&args).expect_err("a review cannot replace confirmation");
        assert!(err.detail().contains("--yes"), "{err}");
    }
    assert_eq!(cli(&["--as", &owner, "namespaces"]), declared_before);
    let approved = cli(&["approve", &code, "--yes"]);
    assert_eq!(approved["ok"], true, "{approved}");
    assert_eq!(approved["import"], true, "{approved}");
    let declared = cli(&["--as", &owner, "namespaces"]).to_string();
    for ns in ["connections", "library", "library.purchases", "reading.projects"] {
        assert!(declared.contains(&format!("\"{ns}\"")), "{ns}: {declared}");
    }
    let members = cli(&["--as", &owner, "members"]);
    let writer = members["members"].as_array().unwrap().iter()
        .find(|m| m["member"]["id"] == device).expect("the phone's device");
    for ns in ["connections", "library", "library.purchases", "reading.projects"] {
        assert!(writer["writable"].as_array().unwrap().iter().any(|value| value == ns), "{writer}");
    }
}

/// Under a law that makes changes wait, the same command run again after the wait puts the permission in force.
#[test]
fn a_bring_in_code_approved_again_after_the_wait_finishes_at_once() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&[
        "create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes", "--expires", "1d",
    ]);
    let kept = made["account"].as_str().unwrap().to_string();
    rig.owner_ok(&["law", "do", "delay.set", r#"{"seconds":3600,"veto":"nobody"}"#, "--yes"]);
    let device = made["device"].as_str().unwrap().to_string();
    let home = made["home"].as_str().unwrap();
    let request = rig.agent_ok(&[
        "--as", "temporary-import", "request", "--account", &kept, "--home", home,
        "--role", "device", "--label", "Temporary import", "--write", "notes",
    ]);
    let request = request["request"].as_str().unwrap();
    let code = URL_SAFE_NO_PAD.encode(json!({"bringIn": 1, "request": request, "for": device}).to_string());
    rig.clock.set(rig.clock.get() + 5 * SEC);
    let first = rig.owner(&["approve", &code, "--yes"]).expect("the approval starts").value;
    assert_eq!(first["reason"], "importPending", "{first}");
    let due = first["dueMs"].as_i64().expect("the wait's end");
    rig.clock.set(due + 60 * SEC);
    // Meanwhile another device of the library wrote: the owner's copy on this machine is behind the home.
    rig.owner_ok(&["--as", &format!("{kept}/device"), "write", "notes", "createNotebook", r#"{"id":"one","title":"One"}"#]);
    let again = rig.owner(&["approve", &code, "--yes"]);
    let again = match again { Ok(reply) => reply.value, Err(e) => panic!("the rerun after the wait: {e}") };
    assert_eq!(again["ok"], true, "the rerun after the wait finishes it: {again}");
}

/// A library whose shared collections another device already declared still gives them to the phone that brings its
/// data in: the bring-in widens the phone's access to every catalog collection it can't write yet, so its app points at
/// other apps' data in the kept library as it did in its own.
#[test]
fn a_bring_in_reaches_the_shared_collections_already_declared() {
    phone_catalog_access(false);
    phone_catalog_access(true);
}

fn phone_catalog_access(limited: bool) {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&[
        "create", "--home", LOOPBACK_ORIGIN, "--namespaces", "listening.podcasts,notes", "--expires", "1d",
    ]);
    let kept = made["account"].as_str().unwrap().to_string();
    let spaces = made["namespaces"].to_string();
    assert!(spaces.contains("\"library\""), "the catalog is declared at create: {spaces}");
    let home = made["home"].as_str().unwrap();
    // The phone joined the kept library as a device that writes only its app's collection.
    let joined = rig.agent_ok(&[
        "--as", "phone", "request", "--account", &kept, "--home", home,
        "--role", "device", "--label", "Phone", "--write", if limited { "listening.podcasts,notes" } else { "listening.podcasts" },
    ]);
    let let_in = rig.owner_ok(&["approve", joined["request"].as_str().unwrap(), "--yes"]);
    let device = let_in["approved"].as_str().expect("the phone's member").to_string();
    if limited {
        rig.clock.set(rig.clock.get() + 5 * SEC);
        rig.owner_ok(&["access", &device, "--read", "notes", "--yes"]);
        let denied = rig.agent_ok(&[
            "--as", "notes-import", "request", "--account", &kept, "--home", home,
            "--role", "device", "--label", "Notes import", "--write", "notes",
        ]);
        let code = URL_SAFE_NO_PAD.encode(json!({"bringIn": 1, "request": denied["request"], "for": device}).to_string());
        for flag in ["--dry-run", "--yes"] {
            let error = rig.owner(&["approve", &code, flag]).expect_err("read-only notes cannot authorize a writer");
            assert_eq!(error.reason(), "notGranted");
        }
    }
    let request = rig.agent_ok(&[
        "--as", "phone-import", "request", "--account", &kept, "--home", home,
        "--role", "device", "--label", "Phone import", "--write", "listening.podcasts",
    ]);
    let request = request["request"].as_str().unwrap();
    let code = URL_SAFE_NO_PAD.encode(json!({"bringIn": 1, "request": request, "for": device}).to_string());
    rig.clock.set(rig.clock.get() + 5 * SEC);
    let approved = rig.owner_ok(&["approve", &code, "--yes"]);
    assert_eq!(approved["import"], true);
    let member = colophon_cli::dir::select_member(&rig.owner_root, Some(&format!("{kept}/owner"))).unwrap();
    let session = colophon_cli::host::Session::open(&rig.env(&rig.owner_root), member).unwrap();
    let members = session.engine.members();
    let importer = members.iter().find(|m| Some(m.member.id.as_str()) == approved["member"].as_str()).unwrap();
    assert_eq!(importer.writable, ["listening.podcasts"]);
    let phone = members.iter().find(|m| m.member.id == device).expect("the bringing device");
    if limited {
        assert!(phone.limited);
        assert_eq!(phone.writable, ["listening.podcasts"]);
        assert_eq!(session.engine.account().combine_import_scope_of(&device), ["listening.podcasts"]);
        return;
    }
    for namespace in colophon_core::catalog::default_namespaces().map(|n| n.namespace) {
        assert!(phone.writable.iter().any(|w| w == namespace), "the phone writes {namespace}: {:?}", phone.writable);
    }
}

/// A test library can have a short safety period, so a walk on a loopback home reaches what comes after a
/// single-key wait (a bring-in's copy) in an hour instead of three days. Only for a library that ends, and never
/// below the hour a library with a home needs.
#[test]
fn a_test_library_can_have_a_short_safety_period() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let refused = rig.owner(&["create", "--home", LOOPBACK_ORIGIN, "--recovery-delay", "1h"]).err().unwrap();
    assert!(refused.detail().contains("--expires"), "{refused}");
    let refused = rig
        .owner(&["create", "--home", LOOPBACK_ORIGIN, "--expires", "1d", "--recovery-delay", "30m"])
        .err()
        .unwrap();
    assert!(refused.detail().contains("1h"), "{refused}");
    let made = rig.owner_ok(&[
        "create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes", "--expires", "1d", "--recovery-delay", "1h",
    ]);
    let account = made["account"].as_str().unwrap().to_string();
    let member = colophon_cli::dir::select_member(&rig.owner_root, Some(&format!("{account}/owner"))).unwrap();
    let session = colophon_cli::host::Session::open(&rig.env(&rig.owner_root), member).unwrap();
    assert_eq!(session.engine.account().policy().recovery_delay, 3_600);
}

/// A key request proves the device holds the key it asks to add: a proof by that key verifies, one by another key
/// or over other bytes is refused, and a request from an app made before proofs carries none.
#[test]
fn a_key_request_proves_the_device_holds_its_key() {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    use colophon_cli::owner::key_request_proven;
    use colophon_core::v05::account::new_key_statement;
    let key = colophon_cli::state::KeyFile::generate().unwrap();
    let phone = colophon_cli::host::identity_of(&key).unwrap();
    let other = colophon_cli::host::identity_of(&colophon_cli::state::KeyFile::generate().unwrap()).unwrap();
    let pk = phone.public();
    let account = "a".repeat(64);
    let controller = json!({
        "key": {"form": "raw", "signing": STANDARD.encode(&pk.signing), "agreement": STANDARD.encode(&pk.agreement)},
        "label": "Phone", "roles": ["approve", "control", "recover"],
    });
    let body = new_key_statement(&account, &controller).unwrap();
    let line = |proof: Option<[u8; 64]>| {
        let mut v = json!({"keyRequest": 1, "account": account, "controller": controller});
        if let Some(p) = proof { v["proof"] = json!(STANDARD.encode(p)); }
        URL_SAFE_NO_PAD.encode(v.to_string())
    };
    let offered = key_request_proven(&line(Some(phone.sign(&body)))).unwrap().unwrap();
    assert_eq!(offered["proof"], STANDARD.encode(phone.sign(&body)));
    assert!(key_request_proven(&line(None)).unwrap().is_none());
    let wrong = key_request_proven(&line(Some(other.sign(&body)))).unwrap_err();
    assert_eq!(wrong.reason(), "notGranted");
    // A proof over another library's request does not carry over.
    let elsewhere = new_key_statement(&"b".repeat(64), &controller).unwrap();
    assert!(key_request_proven(&line(Some(phone.sign(&elsewhere)))).is_err());
    // Roles changed after signing are refused.
    let mut wider = controller.clone();
    wider["roles"] = json!(["approve"]);
    let mut v = json!({"keyRequest": 1, "account": account, "controller": wider});
    v["proof"] = json!(STANDARD.encode(phone.sign(&body)));
    assert!(key_request_proven(&URL_SAFE_NO_PAD.encode(v.to_string())).is_err());
}

#[test]
fn fill_grows_a_test_library_and_publishes_once() {
    const PODCASTS: &str = "listening.podcasts";
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let library = rig.owner_ok(&[
        "create", "--home", LOOPBACK_ORIGIN, "--namespaces", PODCASTS, "--expires", "1d",
    ]);
    let member = format!("{}/device", library["account"].as_str().unwrap());
    let before = rig.home_ops();
    let feeds = std::env::temp_dir().join(format!("colophon-fill-feeds-{}", std::process::id()));
    let filled = rig.owner_ok(&["--as", &member, "fill", PODCASTS, "--count", "120",
        "--feed-base", "https://localhost:18444/", "--write-feeds", feeds.to_str().unwrap()]);
    assert_eq!(filled["items"], 120, "{filled}");
    assert_eq!(filled["feeds"], 3, "{filled}");
    assert_eq!(filled["published"], true, "{filled}");
    let written = filled["operations"].as_u64().unwrap() as usize;
    assert!(written > 240, "shows, episodes, progress, finished and queues: {written}");
    assert_eq!(rig.home_ops() - before, written);
    let read = rig.owner_ok(&["--as", &member, "read", PODCASTS]);
    // The apps' identity rule: show = SHA-256(feed URL), episode = SHA-256("<feed URL>\n<guid>"), 32 hex.
    let hex = |v: &str| -> String {
        use sha2::Digest;
        sha2::Sha256::digest(v.as_bytes()).iter().take(16).map(|b| format!("{b:02x}")).collect()
    };
    let feed = "https://localhost:18444/2.xml";
    let text = read.to_string();
    assert!(text.contains(&hex(feed)), "show ID from its feed");
    assert!(text.contains(&hex(&format!("{feed}\nfill-guid-119"))), "episode 119 is on show 2");
    // The feed the app fetches lists the same episode by guid, with an enclosure.
    let xml = std::fs::read_to_string(feeds.join("2.xml")).unwrap();
    assert!(xml.contains("<guid isPermaLink=\"false\">fill-guid-119</guid>"), "{xml}");
    assert!(xml.contains("<enclosure url=\"https://localhost:18444/audio/119.mp3\""), "{xml}");
    assert_eq!(xml.matches("<item>").count(), 40);
    let _ = std::fs::remove_dir_all(&feeds);
    // fill knows the apps' namespaces only.
    assert!(rig.owner(&["--as", &member, "fill", "reading.books", "--count", "3"]).is_err());
}

/// Every file under `dir` with its bytes: a rehearsal must leave the library's folder as it was.
fn tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(tree(&path));
        } else {
            out.insert(path.clone(), std::fs::read(&path).unwrap());
        }
    }
    out
}

/// A library as a person has it: every app's records, an agent's writes and answer, a kind of
/// their own, a private name and a file. It is rehearsed, moved through two interruptions,
/// compared, picked up again after a late change, and then closed.
#[test]
fn upgrade_moves_a_whole_library_and_shows_that_nothing_is_lost() {
    use colophon_core::v05::records::Level;
    let rig = Rig::new();
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--label", "First label", "--history", "public",
        "--namespaces", "listening.podcasts,notes,reading.books,reading.saved"]);
    let old = made["account"].as_str().unwrap();
    let device = format!("{old}/device");
    let kinds = rig.owner_root.with_extension("kinds.json");
    std::fs::write(&kinds, json!([{"name": "task", "version": 1, "merge": "fields", "maxBytes": 400,
        "required": ["status"], "fields": {"status": {"type": "string"}, "summary": {"type": "string"}}}]).to_string()).unwrap();
    rig.owner_ok(&["namespace", "add", "work", "--kinds", kinds.to_str().unwrap()]);
    std::fs::remove_file(&kinds).unwrap();
    rig.owner_ok(&["namespace", "add", "library.names", "--kinds",
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../kinds/library.names.kinds.json")]);
    let this = made["device"].as_str().unwrap();
    let proof = rig.owner_ok(&["members", "link", this, "--project", old]);
    rig.owner_ok(&["members", "link", this, "--proof", proof["proof"].as_str().unwrap()]);
    rig.owner_ok(&["--as", &device, "rename", old, "Private name"]);

    let write = |who: &str, ns: &str, kind: &str, payload: Value| {
        rig.owner_ok(&["--as", who, "write", ns, kind, &payload.to_string()])
    };
    write(&device, "notes", "createNotebook", json!({"id": "one", "title": "One"}));
    write(&device, "reading.books", "addBook", json!({"id": "b1", "title": "Dune", "creator": "Frank Herbert"}));
    write(&device, "work", "task", json!({"id": "t1", "status": "open", "summary": "First"}));
    write(&device, "work", "task", json!({"id": "t1", "status": "done"}));
    let podcast = |kind: &str, payload: Value| write(&device, "listening.podcasts", kind, payload);
    podcast("follow", json!({"id": "show", "url": "https://example.org/feed", "title": "Show"}));
    podcast("episode", json!({"id": "e", "show": "show", "feed": "https://example.org/feed", "guid": "g",
        "title": "Episode", "audioURL": "https://example.org/e.mp3", "duration": 1200.0}));
    podcast("position", json!({"id": "e", "show": "show", "seconds": 300.0, "duration": 1200.0}));
    podcast("setState", json!({"id": "e", "show": "show", "consumption": "completed"}));
    let speed = |value: f64, expect: Value| podcast("setPreferences", json!({"id": "speed",
        "changes": [{"scope": "global", "field": "speed", "value": value, "expect": expect}]}));
    speed(1.5, Value::Null);
    let set = rig.owner_ok(&["--as", &device, "read", "listening.podcasts", "preferences", "{}"]);
    let head = set["value"]["value"]["rows"][0]["revision"].clone();
    assert!(head.is_string(), "{set:#}");
    speed(2.0, head);
    write(&device, "reading.saved", "capture", json!({"id": "link", "url": "https://example.org/a", "title": "Article"}));

    // An agent on the same computer writes, and answers a question only an agent may answer.
    let helper = "helper";
    let asked = rig.owner_ok(&["--as", helper, "request", "--account", old, "--home", made["home"].as_str().unwrap(),
        "--role", "agent", "--label", "Helper", "--write", "listening.podcasts", "--propose", "reading.books"]);
    let approved = rig.owner_ok(&["--as", &format!("{old}/owner"), "approve", asked["request"].as_str().unwrap(), "--yes"]);
    let agent = approved["approved"].as_str().unwrap().to_owned();
    let anchor = json!({"reference": {"transcript": "t", "revision": "r", "episode": "e",
        "blob": {"digest": "a".repeat(64), "size": 5, "mediaType": "text/plain"}},
        "startUTF16": 0, "lengthUTF16": 5, "quote": "hello"});
    write(&device, "listening.podcasts", "askQuestion", json!({"id": "q", "question": "Why?",
        "scope": [anchor], "worker": agent, "expires": format_date(rig.clock.get() + 86_400 * SEC)}));
    let jobs = rig.owner_ok(&["--as", &device, "read", "listening.podcasts", "jobs", r#"{"kind":"question"}"#]);
    let question = jobs["value"]["value"]["rows"][0]["requestRevision"].as_str().unwrap_or_else(|| panic!("{jobs:#}"));
    let scope = colophon_core::records::digest(&colophon_core::records::canonical(&json!([anchor])).unwrap());
    write(helper, "listening.podcasts", "answerQuestion", json!({"id": "q", "request": question,
        "scopeDigest": scope, "claims": [{"text": "Because", "citations": [anchor]}]}));

    // A file, and the private name.
    let bytes = vec![7_u8; 100_000];
    {
        let mut env = rig.env(&rig.owner_root);
        let dir = colophon_cli::dir::MemberDir::new(&rig.owner_root, old, "device").unwrap();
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
        let manifest = writer.finish().unwrap();
        let action = s.engine.account().begin_write("notes", "colophon.blobPublish",
            json!({"manifest": manifest, "reference": "one"}), Level::Write, fresh()).unwrap().unwrap();
        s.act(action).unwrap();
        s.sync(&mut env).unwrap();
    }
    rig.owner_ok(&["--as", helper, "write", "reading.books", "addBook",
        r#"{"id":"b2","title":"Emma","creator":"Jane Austen"}"#, "--propose"]);
    rig.owner_ok(&["--as", &device, "sync"]);
    rig.owner_ok(&["--as", "owner", "sync"]);

    // The rehearsal: the same result, nothing sent, the folder as it was.
    let (before, sent) = (tree(&rig.owner_root), rig.home_ops());
    rig.world.borrow_mut().provisioned.retain(|_, a| a == old);
    let rehearsal = rig.owner(&["upgrade", "--from", old, "--rehearse"]).unwrap().value;
    assert_eq!(rehearsal["ok"], true, "{rehearsal:#}");
    assert_eq!(rehearsal["filesNotHere"], 0);
    assert_eq!(rehearsal["files"], json!({"count": 1, "bytes": 100_000}));
    assert_eq!(rehearsal["unansweredSuggestions"], 1);
    assert_eq!(rehearsal["check"]["namespaces"]["listening.podcasts"]["operations"], 8);
    assert!(before == tree(&rig.owner_root), "a rehearsal changed the library's folder");
    assert_eq!((sent, 1), (rig.home_ops(), rig.world.borrow().provisioned.len()));

    // The move itself: previewed, blocked on the open suggestion, then interrupted twice.
    let apply = || {
        let preview = rig.owner_ok(&["upgrade", "--from", old]);
        rig.owner(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()])
    };
    rig.clock.set(rig.clock.get() + 30 * 86_400 * SEC);
    let blocked = apply().unwrap_err();
    assert!(blocked.detail().contains("unanswered"), "{blocked}");
    let suggested = rig.owner_ok(&["--as", &device, "proposals", "--namespace", "reading.books"]);
    rig.owner_ok(&["--as", &device, "decline", "--namespace", "reading.books",
        suggested["proposals"][0]["id"].as_str().unwrap()]);
    rig.world.borrow_mut().lose_copy_ack = true;
    let lost = apply().unwrap_err();
    assert_eq!(lost.reason(), "unavailable", "{lost}");
    rig.world.borrow_mut().copy_heads_ahead = None;
    assert_eq!(rig.world.borrow().provisioned.len(), 2);
    let moved = apply().unwrap();
    assert_eq!((moved.exit, &moved.value["ok"]), (0, &json!(true)), "{:#}", moved.value);
    assert_eq!(rig.world.borrow().provisioned.len(), 2, "the second run went on with the same library");
    let new = moved.value["into"].as_str().unwrap();
    assert_ne!(old, new);

    // Read as a person reads it: the same records with their own dates and writers.
    let there = format!("{new}/device");
    let read = |who: &str, ns: &str| rig.owner_ok(&["--as", who, "read", ns]);
    let state = |who: &str, ns: &str| read(who, ns)["value"]["state"].clone();
    let book = |who: &str| state(who, "reading.books")["books"]["b1"]["book"].clone();
    for field in ["title", "author", "authorLabel", "origin"] {
        assert_eq!(book(&there)[field], book(&device)[field], "{field}");
    }
    let (written, moved_on) = ("2026-11-11T", format_date(rig.clock.get())[..11].to_owned());
    let saved = state(&there, "reading.saved").to_string();
    assert!(saved.contains(written) && !saved.contains(&moved_on), "a record keeps its day: {saved}");
    let text = read(&there, "listening.podcasts").to_string();
    assert!(text.contains("Because") && text.contains(&agent), "{text}");
    let members = rig.owner_ok(&["--as", &format!("{new}/owner"), "members"]).to_string();
    assert!(!members.contains("Helper"), "a member asks to join again");

    let label = |id: &str| {
        let dir = colophon_cli::dir::MemberDir::new(&rig.owner_root, id, "device").unwrap();
        colophon_cli::host::Session::open(&rig.env(&rig.owner_root), dir).unwrap()
            .engine.account().names_to_carry()
    };
    assert_eq!(label(new), (Some("First label".into()), Some("Private name".into())));
    assert_eq!(label(new), label(old));

    // A change made to the old library meanwhile is all a later run moves.
    write(&device, "notes", "createNotebook", json!({"id": "two", "title": "Two"}));
    write(&there, "notes", "createNotebook", json!({"id": "new", "title": "New"}));
    let sent = rig.home_ops();
    let later = apply().unwrap();
    assert_eq!(later.value["ok"], true, "{:#}", later.value);
    assert_eq!(rig.home_ops() - sent, 1);
    let books = read(&there, "notes").to_string();
    assert!(books.contains("One") && books.contains("Two") && books.contains("New"), "{books}");

    // The old library closes only in its own step.
    let importer = format!("{new}/importer");
    let close = ["combine", "--from", old, "--into", &importer, "--close"];
    let preview = rig.owner_ok(&close);
    let closed = rig.owner(&[&close[..], &["--yes", "--review", preview["review"].as_str().unwrap()]].concat()).unwrap();
    assert_eq!(closed.value["combinedInto"]["into"], new);
}

/// The comparison is what stands between a person and a quiet loss, so it must say no.
#[test]
fn a_rehearsal_can_bring_a_second_library_in() {
    let rig = Rig::new();
    let library = |root: &Path, spaces: &str, notes: &[&str]| {
        let made = rig.ok(root, &["create", "--home", ORIGIN, "--namespaces", spaces]);
        let id = made["account"].as_str().unwrap().to_owned();
        for note in notes {
            rig.ok(root, &["--as", &format!("{id}/device"), "write", "notes", "createNotebook",
                &json!({"id": note, "title": note}).to_string()]);
        }
        id
    };
    let first = library(&rig.owner_root, "notes", &["one", "both"]);
    let second = library(&rig.agent_root, "notes,reading.books", &["two", "both"]);
    std::fs::rename(rig.agent_root.join(&second), rig.owner_root.join(&second)).unwrap();
    let rehearse = || rig.owner(&["upgrade", "--from", &first, "--rehearse", "--with", &second]).unwrap();
    let (before, sent) = (tree(&rig.owner_root), rig.home_ops());
    let done = rehearse();
    let with = &done.value["with"];
    assert_eq!((done.exit, &with["ok"]), (0, &json!(true)), "{:#}", done.value);
    assert_eq!(with["operations"]["notes"]["createNotebook"], 2, "{with:#}");
    assert_eq!((&with["left"], &with["missingAfter"]), (&json!(0), &json!(0)));
    assert!(before == tree(&rig.owner_root) && sent == rig.home_ops(), "a rehearsal changed something");

    // Records the first library has no place for are named, and the answer is not "the same".
    rig.owner_ok(&["--as", &format!("{second}/device"), "write", "reading.books", "addBook",
        r#"{"id":"b","title":"Dune","creator":"Frank Herbert"}"#]);
    let done = rehearse();
    assert_eq!((done.exit, &done.value["with"]["ok"]), (1, &json!(false)));
    assert_eq!(done.value["with"]["cantBringHere"]["reading.books"]["addBook"], 1);

    // Through a key that reads only some of it, the rest is named and never counts as arrived.
    let limited = |id: &str| {
        let key = |name: &str| rig.owner_root.join(id).join(name);
        let name = format!("reader-{}", &id[..4]);
        let asked = rig.owner_ok(&["--as", &name, "request", "--account", id, "--home",
            &format!("{ORIGIN}/v1/libraries/{id}"), "--role", "device", "--label", "Reader", "--read", "notes"]);
        let kept = rig.agent_root.join(id);
        std::fs::create_dir_all(&rig.agent_root).unwrap();
        assert!(std::process::Command::new("cp").arg("-a").args([&key("owner"), &kept]).status().unwrap().success());
        rig.owner_ok(&["--as", &format!("{id}/owner"), "namespace", "add", "reading.saved"]);
        rig.owner_ok(&["--as", &format!("{id}/owner"), "approve", asked["request"].as_str().unwrap(), "--yes"]);
        rig.owner_ok(&["--as", &name, "sync"]);
        std::fs::remove_dir_all(key("device")).unwrap();
        // The owner's copy goes back to before the change, so it cannot answer for the library now.
        std::fs::remove_dir_all(key("owner")).unwrap();
        std::fs::rename(kept, key("owner")).unwrap();
    };
    limited(&second);
    let done = rehearse();
    assert_eq!(done.value["unread"], json!([]));
    let with = &done.value["with"];
    let unread = with["unread"].to_string();
    assert!(done.exit == 1 && unread.contains("reading.books") && !unread.contains("notes"), "{with:#}");
    assert_eq!(with["operations"]["notes"]["createNotebook"], 2);

    // Parts of the first library that no key here reads: rehearsed without them, never moved so.
    limited(&first);
    let part = rig.owner(&["upgrade", "--from", &first, "--rehearse"]).unwrap();
    assert_eq!((part.exit, &part.value["check"]["same"]), (1, &json!(true)), "{:#}", part.value);
    assert_eq!(part.value["check"]["namespaces"]["notes"]["operations"], 2);
    assert!(part.value["unread"].to_string().contains("library.purchases"));
}

#[test]
fn upgrade_does_not_call_a_different_library_the_same() {
    let rig = Rig::new();
    let made = rig.owner_ok(&["create", "--home", ORIGIN, "--namespaces", "notes"]);
    let old = made["account"].as_str().unwrap();
    let note = |who: &str, id: &str| rig.owner_ok(&["--as", who, "write", "notes", "createNotebook",
        &json!({"id": id, "title": id}).to_string()]);
    note(&format!("{old}/device"), "one");
    let apply = || {
        let preview = rig.owner_ok(&["upgrade", "--from", old]);
        rig.owner(&["upgrade", "--from", old, "--yes", "--review", preview["review"].as_str().unwrap()])
    };
    rig.world.borrow_mut().lose_copy_ack = true;
    apply().unwrap_err();
    rig.world.borrow_mut().copy_heads_ahead = None;
    let new = rig.owner_ok(&["upgrade", "--from", old])["into"].as_str().unwrap().to_owned();
    note(&format!("{new}/device"), "stray");
    for _ in 0..2 {
        let refused = apply().unwrap();
        assert_eq!((refused.exit, &refused.value["ok"]), (1, &json!(false)));
        let notes = &refused.value["check"]["namespaces"]["notes"];
        assert_eq!(notes["missing"], 0);
        assert!(notes["firstDifferences"].to_string().contains("books.stray: added"), "{notes:#}");
        assert!(refused.text.unwrap().contains("NOT the same"));
    }
    // A wrong review, or none, changes nothing.
    assert!(rig.owner(&["upgrade", "--from", old, "--yes"]).is_err());
    assert_eq!(rig.owner(&["upgrade", "--from", old, "--yes", "--review", &"0".repeat(64)])
        .unwrap_err().reason(), "conflict");
}

/// Under a law that makes changes wait: an edit that gives more in one part and less in another is one change, a
/// renewal of access that ended is told as waiting, a waiting key is listed, and `law enact` takes its option.
#[test]
fn access_and_keys_that_wait_are_one_change_each_and_are_told_as_waiting() {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    const HOUR: i64 = 3_600 * SEC;
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "reading.books,notes"]);
    let account = made["account"].as_str().unwrap().to_string();
    let joined = rig.agent_ok(&[
        "--as", "tablet", "request", "--account", &account, "--home", made["home"].as_str().unwrap(),
        "--role", "device", "--label", "Tablet", "--write", "reading.books,notes",
    ]);
    let request = joined["request"].as_str().unwrap();
    let let_in = rig.owner_ok(&["approve", request, "--read", "reading.books,notes", "--expires", "1d", "--yes"]);
    let tablet = let_in["approved"].as_str().unwrap().to_string();
    rig.owner_ok(&["law", "do", "delay.set", r#"{"seconds":3600,"veto":"nobody"}"#, "--yes"]);
    let access = || {
        let members = rig.owner_ok(&["members"]);
        let all = members["members"].as_array().unwrap();
        let row = all.iter().find(|m| m["member"]["id"] == tablet.as_str()).expect("the tablet");
        (row["readable"].clone(), row["writable"].clone())
    };
    // This home hands a recording only to a device that asks soon after.
    let listens = || drop(rig.agent(&["--as", "tablet", "sync"]));
    listens();
    let waiting = || rig.owner_ok(&["changes"])["rules"].as_array().map_or(0, Vec::len);

    let held = rig.owner_ok(&["access", &tablet, "--write", "notes", "--none", "reading.books", "--yes"]);
    assert_eq!(held["held"], true, "{held}");
    listens();
    assert_eq!(waiting(), 1, "one change, not two that compete");
    assert_eq!(access(), (json!(["notes", "reading.books"]), json!([])));
    rig.clock.set(rig.clock.get() + HOUR + 60 * SEC);
    let misplaced = rig.owner(&["law", "cancel", "--drop-late-writes"]).unwrap_err();
    assert!(misplaced.detail().contains("goes with `law enact"), "{misplaced}");
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--drop-late-writes", "--yes"]);
    assert_eq!(access(), (json!(["notes"]), json!(["notes"])));

    let later = |held: &Value| {
        assert_eq!(held["held"], true, "{held}");
        listens();
        rig.clock.set(rig.clock.get() + HOUR + 60 * SEC);
    };
    // A change that ends its writing goes through as signed, without what it wrote while the change waited.
    let write = |id: &str| {
        rig.clock.set(rig.clock.get() + 60 * SEC);
        let payload = json!({"id": id, "title": id}).to_string();
        rig.agent_ok(&["--as", "tablet", "write", "notes", "createNotebook", &payload]);
        rig.clock.set(rig.clock.get() + 60 * SEC);
        let _ = rig.owner(&["sync"]);
    };
    write("before");
    let held = rig.owner_ok(&["access", &tablet, "--read", "notes", "--yes"]);
    write("late");
    later(&held);
    let proposal = held["proposal"].as_str().unwrap();
    assert!(rig.owner(&["law", "enact", proposal, "--yes"]).is_err(), "later writing needs a word from the owner");
    // As it was signed, but never unasked, nor on an answer that comes after a long pause.
    let late = ["law", "enact", proposal, "--drop-late-writes"];
    rig.diag.borrow_mut().clear();
    assert!(rig.owner(&late).is_err());
    assert!(rig.diag.borrow().iter().any(|line| line.contains("can be left out")));
    let mut env = rig.env(&rig.owner_root);
    let clock = rig.clock.clone();
    env.confirm = Some(Box::new(move |_| {
        clock.set(clock.get() + 5 * 60 * SEC);
        true
    }));
    let slow = colophon_cli::commands::run(&mut env, &args::parse(&strs(&late)).unwrap()).unwrap_err();
    assert!(slow.exit_code() == 1 && slow.detail().contains("four minutes"), "{slow:?}");
    rig.owner_ok(&["law", "enact", proposal, "--drop-late-writes", "--yes"]);
    let kept = rig.owner_ok(&["read", "notes"]).to_string();
    assert!(kept.contains("before") && !kept.contains("late"), "{kept}");
    let held = rig.owner_ok(&["access", &tablet, "--write", "notes", "--yes"]);
    later(&held);
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    assert_eq!(access(), (json!(["notes"]), json!(["notes"])));

    // Its access ends, and is given again: that waits too, which is no failure.
    rig.clock.set(rig.clock.get() + 25 * HOUR);
    let held = rig.owner_ok(&["access", &tablet, "--until", "5d", "--yes"]);
    assert_eq!(held["held"], true, "{held}");
    listens();
    rig.clock.set(rig.clock.get() + HOUR + 60 * SEC);
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    assert_eq!(access(), (json!(["notes"]), json!(["notes"])));

    // The rules end it before its own terms do: it is listed as ended all the same, and can be given again.
    let held = rig.owner_ok(&["access", &tablet, "--until", "1d", "--yes"]);
    later(&held);
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    rig.clock.set(rig.clock.get() + 25 * HOUR);
    assert_eq!(access(), (json!([]), json!([])));
    let held = rig.owner_ok(&["access", &tablet, "--until", "20d", "--yes"]);
    later(&held);
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    assert_eq!(access(), (json!(["notes"]), json!(["notes"])));

    let asks = |label: &str, roles: &[&str]| {
        let key = colophon_cli::state::KeyFile::generate().unwrap();
        let device = colophon_cli::host::identity_of(&key).unwrap();
        let public = device.public();
        let controller = json!({
            "key": {"form": "raw", "signing": STANDARD.encode(&public.signing),
                    "agreement": STANDARD.encode(&public.agreement)},
            "label": label, "roles": roles, "holder": tablet,
        });
        let proof = device.sign(&colophon_core::v05::account::new_key_statement(&account, &controller).unwrap());
        let request = json!({"keyRequest": 1, "account": account, "controller": controller, "proof": STANDARD.encode(proof)});
        (device.id().to_owned(), URL_SAFE_NO_PAD.encode(request.to_string()))
    };
    let key_row = |id: &str| {
        let keys = rig.owner_ok(&["keys"]);
        keys["keys"].as_array().unwrap().iter().find(|k| k["key"] == id).cloned()
    };
    let everything = ["approve", "control", "recover"];
    let (phone, request) = asks("Phone", &everything);
    let held = rig.owner_ok(&["keys", "add", &request, "--yes"]);
    assert_eq!(held["held"], true, "{held}");
    let row = key_row(&phone).expect("the waiting key is listed");
    assert_eq!((&row["willChangeKeys"], &row["changesKeys"]), (&json!(true), &json!(false)), "{row}");
    assert!(row["waitingUntil"].is_string(), "{row}");
    // Asked again, the same change waits. Once it is due, the same command makes it a key that opens the library itself.
    assert_eq!(rig.owner_ok(&["keys", "add", &request, "--yes"])["proposal"], held["proposal"]);
    later(&held);
    assert_eq!(rig.owner_ok(&["keys", "add", &request, "--yes"])["done"], true);
    assert_eq!(key_row(&phone).unwrap()["hasSlot"], true);
    // So does putting the change in force.
    let (desk, request) = asks("Desk", &everything);
    let held = rig.owner_ok(&["keys", "add", &request, "--yes"]);
    assert_eq!(key_row(&desk).unwrap()["recorded"], held["recorded"]);
    later(&held);
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    assert_eq!(key_row(&desk).unwrap()["hasSlot"], true);

    // A key that waits with limits is not the same as one without, or with others.
    let (_, request) = asks("Lead", &["approve"]);
    let add = |more: &[&str]| rig.owner(&[&["keys", "add", &request, "--yes"], more].concat());
    let limits = ["--service", "https://relay.example", "--purposes", "chat", "--expires"];
    let held = add(&[&limits[..], &["30d"]].concat()).unwrap().value;
    assert_eq!(held["held"], true, "{held}");
    rig.clock.set(rig.clock.get() + 60 * SEC);
    let again = add(&[&limits[..], &["30d"]].concat()).unwrap().value;
    assert_eq!((&again["proposal"], &again["limits"]), (&held["proposal"], &held["limits"]));
    for other in [vec!["--unlimited"], [&limits[..], &["60d"]].concat(), [&limits[..], &["10d"]].concat()] {
        assert_eq!(add(&other).unwrap_err().reason(), "conflict", "{other:?}");
    }
    // Days later it is still that request; one that only happens to end at the same time is another. Its wait is over by
    // then, so the same command puts it in force.
    rig.clock.set(rig.clock.get() + 24 * HOUR);
    assert_eq!(add(&[&limits[..], &["29d"]].concat()).unwrap_err().reason(), "conflict");
    let done = add(&[&limits[..], &["30d"]].concat()).unwrap().value;
    assert_eq!((&done["waiting"], &done["limits"]), (&json!(false), &held["limits"]), "{done}");
    // Other limits for it wait and are finished the same way.
    let held = add(&[&limits[..], &["20d"]].concat()).unwrap().value;
    assert_eq!(held["held"], true, "{held}");
    assert_eq!(add(&[&limits[..], &["20d"]].concat()).unwrap().value["proposal"], held["proposal"]);
    later(&held);
    let done = add(&[&limits[..], &["20d"]].concat()).unwrap().value;
    assert_eq!(done["waiting"], false, "{done}");
    // The home's head may name the change a moment before the home hands its recording out.
    let _ = rig.owner(&["sync"]);
    // The very limits it has, to the second, change nothing: nobody it let in is out, so nothing says so.
    let law = rig.owner_ok(&["law", "show"])["law"].clone();
    let grants = law["grants"].as_array().unwrap();
    let grant = grants.iter().find(|g| g["id"].as_str().unwrap().starts_with("approver:")).unwrap();
    rig.clock.set((grant["expires"].as_i64().unwrap() - 19 * 24 * 3_600) * SEC - 5 * SEC);
    rig.diag.borrow_mut().clear();
    let same = add(&[&limits[..], &["19d"]].concat()).unwrap().value;
    assert_eq!((&same["waiting"], &same["held"]), (&json!(false), &Value::Null), "{same}");
    assert!(!rig.diag.borrow().iter().any(|line| line.contains("loses access")));
    assert_eq!(rig.owner_ok(&["law", "show"])["law"]["revision"], law["revision"]);
    // Rules without the level of letting someone in: new limits would put it back for every approver, so they are refused.
    let (_, deputy) = asks("Deputy", &["approve"]);
    let held = rig.owner_ok(&["keys", "add", &deputy, "--unlimited", "--yes"]);
    later(&held);
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    let _ = rig.owner(&["sync"]);
    let mut draft = rig.owner_ok(&["law", "show"])["law"].clone();
    draft["levels"].as_object_mut().unwrap().remove("member.add");
    let file = rig.owner_root.with_extension("bare.json");
    std::fs::write(&file, draft.to_string()).unwrap();
    let held = rig.owner_ok(&["law", "propose", file.to_str().unwrap(), "--yes"]);
    later(&json!({"held": true}));
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    let _ = rig.owner(&["sync"]);
    let refused = add(&[&limits[..], &["12d"]].concat()).unwrap_err();
    assert!(refused.reason() == "conflict" && refused.detail().contains("member.add"), "{refused:?}");
    // So are limits for what the rules keep for the owners, and for a purpose that would then leave another grant's reach.
    let enacts = |draft: &Value| {
        let _ = rig.owner(&["sync"]);
        std::fs::write(&file, draft.to_string()).unwrap();
        let held = rig.owner_ok(&["law", "propose", file.to_str().unwrap(), "--yes"]);
        later(&json!({"held": true}));
        rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
        let _ = rig.owner(&["sync"]);
    };
    draft["levels"]["member.add"] = json!("sensitive");
    let plain = draft.clone();
    let chat = "https://relay.example#chat";
    draft["levels"][chat] = json!("amend");
    enacts(&draft);
    let refused = add(&[&limits[..], &["12d"]].concat()).unwrap_err();
    assert!(refused.detail().contains(chat) && refused.detail().contains("hand out"), "{refused:?}");
    draft["levels"].as_object_mut().unwrap().remove(chat);
    draft["levels"]["https://relay.example#*"] = json!("use");
    let grants = draft["grants"].as_array_mut().unwrap();
    let mut whole = grants.iter().find(|g| g["id"].as_str().unwrap().starts_with("approver:")).unwrap().clone();
    whole["id"] = json!("whole");
    whole["reach"] = json!("use");
    whole["acts"] = json!(["https://relay.example#*"]);
    grants.push(whole);
    enacts(&draft);
    let refused = add(&[&limits[..], &["12d"]].concat()).unwrap_err();
    assert!(refused.detail().contains(chat) && refused.detail().contains("no level"), "{refused:?}");
    // Nor do new limits take a shared grant from the other key; removing the approver says who else loses by it.
    let mut draft = plain.clone();
    let grants = draft["grants"].as_array_mut().unwrap();
    let shared = grants.iter_mut().find(|g| g["id"].as_str().unwrap().starts_with("approver:")).unwrap();
    let lead = shared["holder"]["key"].as_str().unwrap().to_owned();
    shared["holder"] = json!({"atLeast": 1, "of": [{"key": lead}, {"key": desk}]});
    enacts(&draft);
    let refused = add(&[&limits[..], &["12d"]].concat()).unwrap_err();
    assert!(refused.detail().contains("another key"), "{refused:?}");
    rig.diag.borrow_mut().clear();
    rig.owner(&["keys", "remove", &lead, "--dry-run"]).unwrap();
    let said = rig.diag.borrow().join("\n");
    assert!(said.contains("shares its limits with \"Desk\""), "{said}");
    // Nor are they said to hold a key that another grant lets further, or put in place of an act of a product's own.
    let mut draft = plain.clone();
    let grants = draft["grants"].as_array_mut().unwrap();
    let mut beside = grants.iter().find(|g| g["id"].as_str().unwrap().starts_with("approver:")).unwrap().clone();
    beside["id"] = json!("beside");
    grants.push(beside);
    enacts(&draft);
    let refused = add(&[&limits[..], &["12d"]].concat()).unwrap_err();
    assert!(refused.detail().contains("another way"), "{refused:?}");
    let mut draft = plain.clone();
    draft["levels"]["project#archive#closed"] = json!("sensitive");
    let grants = draft["grants"].as_array_mut().unwrap();
    let own = grants.iter_mut().find(|g| g["id"].as_str().unwrap().starts_with("approver:")).unwrap();
    own["acts"].as_array_mut().unwrap().push(json!("project#archive#closed"));
    enacts(&draft);
    let refused = add(&[&limits[..], &["12d"]].concat()).unwrap_err();
    assert!(refused.detail().contains("more than this command sets"), "{refused:?}");
    // With the rules as they were it goes on as before.
    let draft = plain;
    std::fs::write(&file, draft.to_string()).unwrap();
    let held = rig.owner_ok(&["law", "propose", file.to_str().unwrap(), "--yes"]);
    later(&json!({"held": true}));
    rig.owner_ok(&["law", "enact", held["proposal"].as_str().unwrap(), "--yes"]);
    std::fs::remove_file(&file).unwrap();
    let _ = rig.owner(&["sync"]);
    // A waiting change that gives it those limits and does something else too is never finished by this command.
    let mut draft = rig.owner_ok(&["law", "show"])["law"].clone();
    // As the command would count it from the proposal, which is made five seconds from here.
    let end = (rig.clock.get() + 5 * SEC + 10 * 24 * HOUR).div_euclid(SEC);
    let grants = draft["grants"].as_array_mut().unwrap();
    let grant = grants.iter_mut().find(|g| g["id"].as_str().unwrap().starts_with("approver:")).unwrap();
    grant["expires"] = json!(end);
    draft["levels"]["notes:wipe"] = json!("amend");
    let file = rig.owner_root.with_extension("draft.json");
    std::fs::write(&file, draft.to_string()).unwrap();
    let more = rig.owner_ok(&["law", "propose", file.to_str().unwrap(), "--yes"]);
    later(&json!({"held": true}));
    let own = add(&[&limits[..], &["10d"]].concat()).unwrap().value;
    assert_eq!(own["held"], true, "it asks for its own change: {own}");
    assert_ne!(own["proposal"], more["proposal"], "{own}");
    std::fs::remove_file(&file).unwrap();
    let law = rig.owner_ok(&["law", "show"])["law"].clone();
    assert!(law["levels"].get("notes:wipe").is_none(), "{law}");
}

/// What a person was shown is what is signed, dated when they answered: a question may stay open for minutes, and
/// another owner's computer may change the library meanwhile.
#[test]
fn an_answer_signs_what_was_shown_and_is_dated_when_it_came() {
    const HOUR: i64 = 3_600 * SEC;
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes"]);
    let address = format!("{} {LOOPBACK_ORIGIN}", made["account"].as_str().unwrap());
    let asked = rig.agent_ok(&["keys", "request", &address, "--label", "Second"]);
    rig.owner_ok(&["keys", "add", asked["request"].as_str().unwrap(), "--yes"]);
    rig.agent_ok(&["status"]);
    let agent = |name: &str| {
        let asked = rig.ok(&rig.agent_root.join(name), &[
            "request", "--account", made["account"].as_str().unwrap(), "--home", made["home"].as_str().unwrap(),
            "--label", name, "--read", "notes",
        ]);
        asked["request"].as_str().unwrap().to_owned()
    };
    let (first, second) = (agent("First"), agent("Second agent"));
    rig.owner_ok(&["approve", &first, "--yes"]);
    let slow = |argv: &[&str], minutes: i64, meanwhile: Option<&[&str]>| {
        let mut env = rig.env(&rig.owner_root);
        let mut other = rig.env(&rig.agent_root);
        let meanwhile = meanwhile.map(strs);
        let clock = rig.clock.clone();
        env.confirm = Some(Box::new(move |_| {
            clock.set(clock.get() + minutes * 60 * SEC);
            if let Some(argv) = &meanwhile {
                colophon_cli::commands::run(&mut other, &args::parse(argv).unwrap()).unwrap();
            }
            true
        }));
        colophon_cli::commands::run(&mut env, &args::parse(&strs(argv)).unwrap())
    };
    let revision = || rig.owner_ok(&["law", "show"])["law"]["revision"].clone();

    // The other computer changes the rules while this one is asked: nothing more is signed.
    let key = rig.agent_ok(&["keys"])["keys"].as_array().unwrap().iter()
        .find(|k| k["label"] == "Second").unwrap()["key"].as_str().unwrap().to_owned();
    let delay = |seconds: u64| json!({"seconds": seconds, "veto": "nobody"}).to_string();
    let lines: [&[&str]; 3] = [
        &["approve", &second],
        &["access", "First", "--until", "5d"],
        &["keys", "remove", &key],
    ];
    for (n, argv) in lines.into_iter().enumerate() {
        let before = revision().as_u64().unwrap();
        let other = delay(60 * (n as u64 + 1));
        let refused = slow(argv, 1, Some(&["law", "do", "delay.set", &other, "--yes"])).unwrap_err();
        assert_eq!(refused.reason(), "conflict", "{argv:?}: {refused}");
        let now = revision().as_u64().unwrap();
        // The first change is at once; the ones after it wait for the delay it set.
        assert_eq!(now, before + u64::from(n == 0), "{argv:?} signed nothing");
        let waiting = rig.owner_ok(&["changes"])["rules"].as_array().unwrap().len();
        assert_eq!(waiting, n, "{argv:?} signed nothing");
    }
    rig.owner_ok(&["law", "cancel"]);

    // The entry is dated by the answer, not by when the question was prepared.
    let asked_at = rig.clock.get();
    let held = slow(&["approve", &second], 3, None).unwrap().value;
    assert_eq!(held["held"], true, "{held}");
    let due = colophon_core::v05::encoding::parse_date(held["dueAt"].as_str().unwrap()).unwrap();
    assert!(due >= asked_at + 3 * 60 * SEC + 60 * SEC, "{held}");
    assert!(due < asked_at + HOUR, "{held}");
}

/// What the library owes once access ran out is made by one owner's device. The other says so, and does it at
/// its own turn if that one is gone.
#[test]
fn an_owners_device_makes_the_key_that_is_owed_when_the_other_is_gone() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes"]);
    let account = made["account"].as_str().unwrap();
    let asked = rig.agent_ok(&["keys", "request", &format!("{account} {LOOPBACK_ORIGIN}"), "--label", "Second desk"]);
    rig.owner_ok(&["keys", "add", asked["request"].as_str().unwrap(), "--yes"]);
    rig.agent_ok(&["status"]);
    let agent = rig.ok(&rig.agent_root.join("agent"), &[
        "request", "--account", account, "--home", made["home"].as_str().unwrap(), "--label", "Agent", "--read", "notes",
    ]);
    // The second desk makes the latest change, and the access it gives ends in a day.
    rig.agent_ok(&["approve", agent["request"].as_str().unwrap(), "--expires", "1d", "--yes"]);
    // What an owner runs syncs first.
    let sync = |root: &Path| {
        rig.diag.borrow_mut().clear();
        rig.ok(root, &["keys"]);
        rig.diag.borrow().join("\n")
    };
    // Turns are by the clock, in the order of the keys' IDs. This one is the second desk's, which is gone.
    let second = asked["key"].as_str().unwrap();
    let keys = rig.owner_ok(&["keys"]);
    let others = keys["keys"].as_array().unwrap().iter().map(|k| k["key"].as_str().unwrap()).filter(|id| *id < second);
    let (turn, at) = (300 * SEC, others.count() as i64);
    let starts = |n: i64| rig.clock.set((rig.clock.get() / turn / 2 + 1) * 2 * turn + (at + n) * turn);
    rig.clock.set(rig.clock.get() + 24 * 3_600 * SEC);
    starts(0);
    let said = sync(&rig.owner_root);
    assert!(said.contains("still owes new keys") && said.contains("next turn starts at"), "{said}");
    // At its own turn this one makes them, and in the next the second desk has nothing to do.
    starts(1);
    let said = sync(&rig.owner_root);
    assert!(!said.contains("still owes"), "{said}");
    starts(0);
    let said = sync(&rig.owner_root);
    assert!(!said.contains("still owes"), "{said}");
}

/// A change that two owners sign carries the first one's date, and a home takes none that is five minutes old.
#[test]
fn a_change_two_owners_sign_is_completed_in_time_or_made_again() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes"]);
    let address = format!("{} {LOOPBACK_ORIGIN}", made["account"].as_str().unwrap());
    let asked = rig.agent_ok(&["keys", "request", &address, "--label", "Robin", "--owner"]);
    rig.owner_ok(&["keys", "add", asked["request"].as_str().unwrap(), "--yes"]);
    rig.agent_ok(&["status"]);
    let agent = rig.ok(&rig.agent_root.join("agent"), &[
        "request", "--account", made["account"].as_str().unwrap(), "--home", made["home"].as_str().unwrap(),
        "--label", "Agent", "--read", "notes",
    ]);
    let request = agent["request"].as_str().unwrap();
    let half = |rig: &Rig| rig.owner(&["approve", request, "--yes"]).map(|r| r.value["cosign"].clone()).unwrap();
    let line = half(&rig);
    let line = line.as_str().unwrap();
    let answer = rig.agent_ok(&["cosign", line, "--yes"]);
    let answer = answer["answer"].as_str().unwrap();
    rig.clock.set(rig.clock.get() + 6 * 60 * SEC);
    for late in [rig.agent(&["cosign", line, "--yes"]), rig.owner(&["cosign", answer])] {
        let late = late.unwrap_err();
        assert!(late.reason() == "expired" && late.detail().contains("five minutes"), "{late}");
    }
    // Nothing was kept of it: made again, it goes through.
    let line = half(&rig);
    let answer = rig.agent_ok(&["cosign", line.as_str().unwrap(), "--yes"]);
    assert_eq!(rig.owner_ok(&["cosign", answer["answer"].as_str().unwrap()])["done"], true);
}

/// Access given after a waiting change was signed is not taken back unsaid: `changes` and `law enact` say whose.
#[test]
fn a_waiting_change_names_whom_it_takes_newer_access_from() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let made = rig.owner_ok(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes"]);
    let address = format!("{} {LOOPBACK_ORIGIN}", made["account"].as_str().unwrap());
    let service = ["--service", "https://relay.example", "--purposes", "chat"];
    let asked = rig.agent_ok(&["keys", "request", &address, "--label", "Lead", "--approver"]);
    rig.owner_ok(&[&["keys", "add", asked["request"].as_str().unwrap()], &service[..], &["--expires", "60d", "--yes"]].concat());
    rig.agent_ok(&["status"]);
    let agent = rig.ok(&rig.agent_root.join("agent"), &[&[
        "request", "--account", made["account"].as_str().unwrap(), "--home", made["home"].as_str().unwrap(),
        "--label", "Helper",
    ], &service[..]].concat());
    let kept = rig.agent_root.join("agent").join(made["account"].as_str().unwrap())
        .join(agent["member"].as_str().unwrap()).join("member.json");
    let kept: Value = serde_json::from_slice(&std::fs::read(kept).unwrap()).unwrap();
    let id = kept["member"].as_str().unwrap().to_owned();

    // A law file that holds the helper to five days, signed before it is let in for twenty.
    let mut law = rig.owner_ok(&["law", "show"])["law"].clone();
    let mut grant = law["grants"].as_array().unwrap().iter()
        .find(|g| g["id"] == g["holder"]["key"]).unwrap_or_else(|| panic!("{law}")).clone();
    grant["id"] = json!(id);
    grant["holder"] = json!({"key": id});
    grant["expires"] = json!(rig.clock.get() / SEC + 5 * 86_400);
    law["grants"].as_array_mut().unwrap().push(grant);
    let file = rig.owner_root.join("law.json");
    std::fs::write(&file, law.to_string()).unwrap();
    let held = rig.owner_ok(&["law", "propose", file.to_str().unwrap(), "--yes"]);
    let proposal = held["proposal"].as_str().unwrap();
    rig.agent_ok(&[&["approve", agent["request"].as_str().unwrap()], &service[..], &["--expires", "20d", "--yes"]].concat());

    let told = rig.owner(&["changes"]).unwrap();
    assert_eq!(told.value["rules"][0]["cutsNewer"], json!([id]), "{}", told.value);
    assert!(told.text.unwrap().contains("access given to \"Helper\" since it was signed"));
    let refused = rig.owner(&["law", "enact", proposal, "--yes"]).unwrap_err();
    assert!(refused.detail().contains("Helper") && refused.detail().contains("while it waited"), "{refused}");
    assert_eq!(rig.owner_ok(&["changes"])["rules"].as_array().unwrap().len(), 1, "it stays waiting");
    rig.diag.borrow_mut().clear();
    rig.owner_ok(&["law", "enact", proposal, "--drop-late-writes", "--yes"]);
    assert!(rig.diag.borrow().iter().any(|l| l.contains("\"Helper\" was given access after this change was signed")));
}
