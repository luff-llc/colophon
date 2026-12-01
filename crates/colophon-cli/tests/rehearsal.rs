//! The rehearsal owner (`examples/rehearsal_owner.rs`) end to end, in process, against the
//! core's simulated home: create (the slot provisioned at the door, the home appointed, the
//! first upload) → an agent's `colophon join` with the owner's invite → the owner approves →
//! the agent writes → the owner reads it as the person; then a proposal the owner accepts.
//! Nothing here touches a network.
#![allow(clippy::unwrap_used, clippy::cloned_ref_to_slice_refs)]
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;

#[path = "../examples/rehearsal_owner.rs"]
#[allow(dead_code)]
mod owner;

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
use std::path::{Path, PathBuf};
use std::rc::Rc;
use support::{Host, SimHome, Wire, SEC, T0};

const ORIGIN: &str = "https://home.example";
const SLOT: &str = "rehearsal-journey";

/// The home: its provisioning door, then the slot, simulated from the moment the account
/// first reaches it (the history the owner uploads).
struct World {
    host: Host,
    home: String,
    owner_root: PathBuf,
    provisioned: Option<(String, String)>,
    sim: Option<SimHome>,
}

struct Net {
    world: Rc<RefCell<World>>,
    clock: Rc<Cell<i64>>,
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
fn boot(w: &World, base: &str, account: &str, now: i64) -> SimHome {
    let dir = w.owner_root.join(account).join(owner::OWNER);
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
        let now = self.clock.get();
        let w = &mut *self.world.borrow_mut();
        if req.url == format!("{ORIGIN}/v1/provision") {
            assert_eq!(req.method, Method::Post);
            let v: Value = serde_json::from_slice(&req.body).unwrap();
            let (slot, base) = (v["slot"].as_str().unwrap(), v["base"].as_str().unwrap());
            assert_eq!(base, format!("{ORIGIN}/v1/libraries/{slot}"));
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
            w.provisioned = Some((base.to_string(), account.as_str().to_string()));
            return Ok(Response {
                status: 200,
                headers: vec![],
                body: raw,
            });
        }
        let (base, account) = w
            .provisioned
            .clone()
            .expect("the slot is provisioned first");
        assert!(req.url.starts_with(&base), "{}", req.url);
        if w.sim.is_none() {
            w.sim = Some(boot(w, &base, &account, now));
        }
        let r = Request {
            ticket: 0,
            home: String::new(),
            method: req.method,
            url: req.url.clone(),
            headers: req.headers.clone(),
            body: req.body.clone(),
        };
        let World { host, sim, .. } = w;
        Ok(sim.as_mut().unwrap().call(host, &r, now))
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
        let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..8]);
        let tmp = std::env::temp_dir();
        let owner_root = tmp.join(format!("colophon-owner-{}-{tag}", std::process::id()));
        let agent_root = tmp.join(format!("colophon-agent-{}-{tag}", std::process::id()));
        let mut host = Host::new();
        let home = host.identity(70);
        Self {
            world: Rc::new(RefCell::new(World {
                host,
                home,
                owner_root: owner_root.clone(),
                provisioned: None,
                sim: None,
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
            }),
            clock: Box::new(move || clock.get()),
            sleep: Box::new(move |ms| tick.set(tick.get() + ms as i64)),
            diag: Box::new(move |l| diag.borrow_mut().push(l.to_string())),
            confirm: None,
        }
    }
    fn owner(&self, argv: &[&str]) -> CliResult<Value> {
        self.clock.set(self.clock.get() + 5 * SEC);
        let mut env = self.env(&self.owner_root);
        owner::run(&mut env, &strs(argv)).map(|r| r.value)
    }
    fn owner_ok(&self, argv: &[&str]) -> Value {
        self.owner(argv)
            .unwrap_or_else(|e| panic!("{argv:?}: {e}; diag {:?}", self.diag.borrow()))
    }
    fn agent(&self, argv: &[&str]) -> CliResult<Reply> {
        self.clock.set(self.clock.get() + 5 * SEC);
        let mut env = self.env(&self.agent_root);
        colophon_cli::commands::run(&mut env, &args::parse(&strs(argv))?)
    }
    fn agent_ok(&self, argv: &[&str]) -> Value {
        let r = self
            .agent(argv)
            .unwrap_or_else(|e| panic!("{argv:?}: {e}; diag {:?}", self.diag.borrow()));
        assert_eq!(r.exit, 0, "{argv:?}: {}", r.value);
        r.value
    }
    fn home_ops(&self) -> usize {
        let w = self.world.borrow();
        w.sim.as_ref().map_or(0, |s| {
            s.files.keys().filter(|p| p.starts_with("ops/")).count()
        })
    }
}

#[test]
fn an_owner_creates_an_account_approves_an_agent_and_reads_what_it_wrote() {
    let rig = Rig::new();

    // 1. Create: the invite names the slot the door provisioned and the head after the first
    //    upload.
    let invite = rig.owner_ok(&["--home", ORIGIN, "create", "--slot", SLOT]);
    let base = format!("{ORIGIN}/v1/libraries/{SLOT}");
    assert_eq!(invite["home"], base);
    let keys: Vec<&String> = invite.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["account", "head", "home", "seq"]);
    {
        let w = rig.world.borrow();
        let sim = w.sim.as_ref().expect("the owner reached the home");
        assert_eq!(sim.account, invite["account"]);
        assert_eq!(sim.head_seq(), invite["seq"].as_u64().unwrap());
    }
    // One account per directory.
    assert!(rig.owner(&["--home", ORIGIN, "create"]).is_err());
    // Another home than the one the account is served by is refused.
    assert!(rig
        .owner(&["--home", "https://other.example", "members"])
        .is_err());

    // 2. An agent joins with the invite: pinned, awaiting approval.
    let join = [
        "join",
        &invite.to_string(),
        "--label",
        "Assistant",
        "--ask",
        "reading.books:write",
        "--as",
        "helper",
    ];
    let r = rig.agent(&join).unwrap();
    assert_eq!(r.exit, 3, "{}", r.value);
    assert_eq!(r.value["pinned"], true);
    let request = r.value["request"].as_str().unwrap().to_string();
    let asked = r.value["terms"]["records"][0]["kinds"].clone();

    // 3. The owner approves: never wider than asked, and only when told to.
    let e = rig
        .owner(&[
            "approve",
            "--request",
            &request,
            "--access",
            "notes:read",
            "--yes",
        ])
        .unwrap_err();
    assert!(e.detail().contains("never widens"), "{e}");
    assert!(rig
        .owner(&[
            "approve",
            "--request",
            &request,
            "--access",
            "reading.books:write"
        ])
        .is_err());
    let approved = rig.owner_ok(&[
        "approve",
        "--request",
        &request,
        "--access",
        "reading.books:write",
        "--days",
        "3",
        "--yes",
    ]);
    assert_eq!(approved["kind"], "agent");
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
        "--as",
        "suggester",
    ];
    let r = rig.agent(&join2).unwrap();
    assert_eq!(r.exit, 3);
    let request = r.value["request"].as_str().unwrap().to_string();
    // Write is wider than propose: refused.
    assert!(rig
        .owner(&[
            "approve",
            "--request",
            &request,
            "--access",
            "reading.books:write",
            "--yes"
        ])
        .is_err());
    rig.owner_ok(&[
        "approve",
        "--request",
        &request,
        "--access",
        "reading.books:propose",
        "--yes",
    ]);
    rig.agent_ok(&join2);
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
    rig.owner_ok(&["accept", "--namespace", "reading.books", &id]);
    let books = rig.owner_ok(&["query", "reading.books__books"]);
    assert!(books.to_string().contains("Ulysses"), "{books}");
}

#[test]
fn grants_never_widen_and_only_test_homes_go_unnamed() {
    let write = colophon_cli::args::default_kinds("reading.books", "write").unwrap();
    let asked = json!({"records": [
        {"namespace": "reading.books", "access": "write", "kinds": [write[0], "deleteBook"]},
        {"namespace": "notes", "access": "read"},
    ]});
    let g = |access: &[(&str, &str)], allow: bool| {
        let access: Vec<(String, String)> = access
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        owner::grant_terms(&asked, &access, T0, Some(10), allow)
    };
    // The exception is dropped unless allowed; the namespaces not named are not granted.
    let t = g(&[("reading.books", "write")], false).unwrap();
    assert_eq!(
        t["records"],
        json!([{"namespace": "reading.books", "access": "write",
        "kinds": [write[0]]}])
    );
    assert_eq!(t["writes"], 10);
    assert!(t["expires"].is_string());
    let t = g(&[("reading.books", "write")], true).unwrap();
    assert_eq!(t["records"][0]["kinds"], json!([write[0], "deleteBook"]));
    // Narrowed to read: no kinds.
    let t = g(&[("reading.books", "read"), ("notes", "read")], false).unwrap();
    assert_eq!(
        t["records"][0],
        json!({"namespace": "reading.books", "access": "read"})
    );
    // Never wider.
    assert!(g(&[("notes", "write")], false).is_err());
    assert!(g(&[("listening.podcasts", "read")], false).is_err());
    assert!(g(&[], false).is_err());
    assert!(g(&[("notes", "read"), ("notes", "read")], false).is_err());

    for test in [
        "http://127.0.0.1:8787",
        "http://localhost:8787",
        "https://home.example",
        "https://staging.home.example.org",
        "https://home-dev.example.org",
        "https://qa.example.org/v1/libraries/x",
        "https://home.test",
    ] {
        assert!(owner::looks_like_test_home(test), "{test}");
    }
    for production in [
        "https://home.example.org",
        "https://devices.example.org",
        "https://example.com",
        "not a url",
    ] {
        assert!(!owner::looks_like_test_home(production), "{production}");
    }
}

#[test]
fn saved_article_reads_follow_the_member_grant() {
    let rig = Rig::new();
    let invite = rig
        .owner_ok(&["--home", ORIGIN, "create", "--slot", SLOT])
        .to_string();
    for (name, scope) in [("reader", "reading.saved:read"), ("other", "notes:read")] {
        let join = [
            "join", &invite, "--label", name, "--ask", scope, "--as", name,
        ];
        let pending = rig.agent(&join).unwrap();
        assert_eq!(pending.exit, 3);
        rig.owner_ok(&[
            "approve",
            "--request",
            pending.value["request"].as_str().unwrap(),
            "--access",
            scope,
            "--yes",
        ]);
        rig.agent_ok(&join);
    }
    rig.owner_ok(&["seed-tawny"]);
    let first = rig.agent_ok(&[
        "--as",
        "reader",
        "query",
        "reading.saved__articleText",
        "--input",
        r#"{"id":"tawny-unread","limit":8}"#,
    ]);
    let mut page = first["result"]["value"].clone();
    assert_eq!(page["article"]["metadata"]["title"], "Unread example");
    assert_eq!(page["passages"][0]["sectionLevel"], 0);
    let mut passage = String::new();
    loop {
        passage.push_str(page["passages"][0]["text"].as_str().unwrap());
        if page["next"].is_null() {
            break;
        }
        page = rig.agent_ok(&[
            "--as",
            "reader",
            "query",
            "reading.saved__articleText",
            "--input",
            &page["next"].to_string(),
        ])["result"]["value"]
            .clone();
    }
    assert_eq!(passage, "A saved passage for the reader.");
    let denied = rig
        .agent(&[
            "--as",
            "other",
            "query",
            "reading.saved__articleText",
            "--input",
            r#"{"id":"tawny-unread"}"#,
        ])
        .unwrap_err();
    assert_eq!(denied.exit_code(), 2);
    assert!(!denied.detail().contains(&passage));
    let missing = rig
        .agent(&[
            "--as",
            "reader",
            "query",
            "reading.saved__articleText",
            "--input",
            r#"{"id":"tawny-archived"}"#,
        ])
        .unwrap_err();
    assert_eq!(missing.reason(), "unavailable");
    let write = rig
        .agent(&[
            "--as",
            "reader",
            "call",
            "reading.saved__setState",
            "--input",
            r#"{"id":"tawny-unread","consumption":"completed"}"#,
        ])
        .unwrap_err();
    assert_eq!(write.exit_code(), 2);
    let unchanged = rig.owner_ok(&[
        "query",
        "reading.saved__item",
        "--input",
        r#"{"id":"tawny-unread"}"#,
    ]);
    assert_eq!(
        unchanged["result"]["value"]["value"]["item"]["consumption"],
        "notStarted"
    );

    // A separate member gets just the writer kind that moves an article between shelves.
    let join = [
        "join",
        &invite,
        "--as",
        "editor",
        "--label",
        "Shelf editor",
        "--ask",
        "reading.saved:write",
        "--kinds",
        "setState",
    ];
    let pending = rig.agent(&join).unwrap();
    assert_eq!(pending.exit, 3);
    rig.owner_ok(&[
        "approve",
        "--request",
        pending.value["request"].as_str().unwrap(),
        "--access",
        "reading.saved:write",
        "--yes",
    ]);
    rig.agent_ok(&join);
    let input = json!({"id":"tawny-unread", "consumption":"completed",
        "expect": unchanged["result"]["value"]["value"]["heads"]["state"]});
    let receipt = rig.agent_ok(&[
        "--as",
        "editor",
        "call",
        "reading.saved__setState",
        "--input",
        &input.to_string(),
    ]);
    assert_eq!(receipt["published"], true);
    let finished = rig.owner_ok(&[
        "query",
        "reading.saved__items",
        "--input",
        r#"{"query":{"shelf":"finished"}}"#,
    ]);
    let rows = finished["result"]["value"]["value"]["rows"]
        .as_array()
        .unwrap();
    assert!(rows.iter().any(|row| row["id"] == "tawny-unread"));
    let same = rig.agent_ok(&[
        "--as",
        "reader",
        "query",
        "reading.saved__items",
        "--input",
        r#"{"query":{"shelf":"finished"}}"#,
    ]);
    assert_eq!(
        same["result"]["value"]["value"]["rows"].as_array(),
        Some(rows)
    );
}
