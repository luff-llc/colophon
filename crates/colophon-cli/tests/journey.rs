//! The agent journey end to end, in process: the CLI's own commands against the core's simulated
//! home (`crates/colophon-core/tests/v05_engine_support`), with the account's device driven by
//! the core in the test. join (awaiting) → approval by the device → join (joined) → tools →
//! call that writes → the same request again → a second member under propose access → sync.
//! Nothing here touches a network.
#![allow(
    clippy::unwrap_used,
    clippy::too_many_arguments,
    clippy::cloned_ref_to_slice_refs
)]
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_cli::args;
use colophon_cli::commands::{run, Reply};
use colophon_cli::error::CliResult;
use colophon_cli::host::Env;
use colophon_cli::transport::{HttpRequest, Transport};
use colophon_core::v05::account::{request_info, Incoming};
use colophon_core::v05::engine::exchange::{Method, Request, Response};
use colophon_core::v05::history::Objects;
use colophon_core::v05::records::HeldRecord;
use colophon_core::v05::write::format_date;
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use support::*;

const NS: &str = "reading.books";
const BASE: &str = "https://home.example";

struct World {
    f: Fixture,
    sim: SimHome,
    old_home: bool,
}

struct SimTransport {
    world: Rc<RefCell<World>>,
    clock: Rc<Cell<i64>>,
    sent: Rc<RefCell<Vec<String>>>,
}
impl Transport for SimTransport {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        let authorized = req
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v.starts_with("Colophon "));
        self.sent.borrow_mut().push(format!(
            "{} {}{}",
            req.method.as_str(),
            req.url.strip_prefix(BASE).unwrap_or(&req.url),
            if authorized { " (call)" } else { "" }
        ));
        let w = &mut *self.world.borrow_mut();
        if w.old_home
            && req.method == Method::Post
            && req.url == format!("{BASE}/authority")
            && serde_json::from_slice::<Value>(&req.body).unwrap()["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| {
                    let bytes = STANDARD.decode(entry["body"].as_str().unwrap()).unwrap();
                    serde_json::from_slice::<Value>(&bytes).unwrap()["kind"] == "namespace.add"
                })
        {
            return Ok(Response {
                status: 422,
                headers: Vec::new(),
                body: br#"{"result":"newerFormat"}"#.to_vec(),
            });
        }
        let r = Request {
            ticket: 0,
            home: String::new(),
            method: req.method,
            url: req.url.clone(),
            headers: req.headers.clone(),
            body: req.body.clone(),
        };
        let mut response = w.sim.call(&w.f.host, &r, self.clock.get());
        if req.method == Method::Get && req.url == format!("{BASE}/head") {
            response.headers.push((
                "Colophon-Version".into(),
                if w.old_home { "0.7.0" } else { "0.8.0" }.into(),
            ));
        }
        Ok(response)
    }
}

struct Rig {
    world: Rc<RefCell<World>>,
    clock: Rc<Cell<i64>>,
    sent: Rc<RefCell<Vec<String>>>,
    diag: Rc<RefCell<Vec<String>>>,
    root: std::path::PathBuf,
}
impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Rig {
    fn new() -> Self { Self::with_namespaces(&[NS]) }
    fn with_namespaces(namespaces: &[&str]) -> Self {
        let mut f = create(namespaces);
        let home = appoint_home(&mut f);
        let now = f.account.now_ms() + 60 * SEC;
        f.account.advance(now).unwrap();
        let mut sim = SimHome::new(&f, &home, BASE, now);
        // The home wants a call for everything it guards; the CLI must sign each one.
        sim.require_calls = true;
        let root = std::env::temp_dir().join(format!(
            "colophon-cli-journey-{}-{}",
            std::process::id(),
            colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..8])
        ));
        let _ = std::fs::remove_dir_all(&root);
        Self {
            world: Rc::new(RefCell::new(World {
                f,
                sim,
                old_home: false,
            })),
            clock: Rc::new(Cell::new(now)),
            sent: Rc::new(RefCell::new(Vec::new())),
            diag: Rc::new(RefCell::new(Vec::new())),
            root,
        }
    }
    fn env(&self) -> Env {
        let clock = self.clock.clone();
        let tick = self.clock.clone();
        let diag = self.diag.clone();
        Env {
            root: self.root.clone(),
            transport: Box::new(SimTransport {
                world: self.world.clone(),
                clock: self.clock.clone(),
                sent: self.sent.clone(),
            }),
            clock: Box::new(move || clock.get()),
            sleep: Box::new(move |ms| tick.set(tick.get() + ms as i64)),
            diag: Box::new(move |l| diag.borrow_mut().push(l.to_string())),
            confirm: None,
            answer: None,
            touch: Box::new(colophon_cli::touch::ThisComputer::default()),
        }
    }
    fn cli(&self, argv: &[&str]) -> CliResult<Reply> {
        let a = args::parse(&argv.iter().map(|s| s.to_string()).collect::<Vec<_>>())?;
        let mut env = self.env();
        run(&mut env, &a)
    }
    fn ok(&self, argv: &[&str]) -> Value {
        let r = self
            .cli(argv)
            .unwrap_or_else(|e| panic!("{argv:?}: {e}; diag {:?}", self.diag.borrow()));
        assert_eq!(r.exit, 0, "{argv:?}: {}", r.value);
        r.value
    }
    fn later(&self, ms: i64) {
        self.clock.set(self.clock.get() + ms);
    }
    /// The person approves the request on the account's device: the device scans the request
    /// envelope from the agent's screen (§9.1), grants `access`, and uploads the entry to the
    /// home as its own exchange would.
    fn approve(&self, request_b64: &str, access: &str) {
        let raw = STANDARD.decode(request_b64).unwrap();
        let now = self.clock.get();
        let w = &mut *self.world.borrow_mut();
        w.f.account.advance(now).unwrap();
        let req = request_info(&raw).unwrap();
        assert_eq!(req.kind, "agent");
        let pairing = paired_on(&w.f.account, &req);
        // The device grants what was asked (the narrow default kinds), for seven days.
        assert_eq!(req.terms["records"][0]["access"], access);
        let granted = json!({"records": req.terms["records"].clone(),
                             "expires": format_date(now + 7 * 24 * HOUR)});
        let seed = w.f.host.fresh();
        let action =
            w.f.account
                .begin_approve(&raw, granted, &[w.f.d.clone()], seed, pairing)
                .unwrap();
        let done = run_action(&mut w.f.account, &w.f.host, action);
        let entries: Vec<Value> = done
            .entries
            .iter()
            .map(|(_, b)| serde_json::from_slice(b).unwrap())
            .collect();
        assert!(!entries.is_empty());
        let r = w.sim.call(
            &w.f.host,
            &Request {
                ticket: 0,
                home: String::new(),
                method: Method::Post,
                url: format!("{BASE}/authority"),
                headers: vec![],
                body: serde_json::to_vec(&json!({"entries": entries})).unwrap(),
            },
            now,
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    }
    fn home_ops(&self) -> Vec<String> {
        self.world
            .borrow()
            .sim
            .files
            .keys()
            .filter(|p| p.starts_with("ops/"))
            .cloned()
            .collect()
    }
}

fn run_action(
    a: &mut colophon_core::v05::account::Account,
    host: &Host,
    action: impl support::Signed,
) -> colophon_core::v05::account::Finished {
    support::run(a, host, action)
}

#[test]
fn a_read_after_the_access_ended_fails_and_says_so() {
    let rig = Rig::new();
    let join = [
        "join", BASE, "--accept-unpinned", "--label", "Assistant", "--ask", "reading.books:write", "--as", "helper",
    ];
    let asked = rig.cli(&join).unwrap();
    rig.later(10 * SEC);
    rig.approve(asked.value["request"].as_str().unwrap(), "write");
    rig.later(5 * SEC);
    rig.ok(&join);
    let read = ["--as", "helper", "read", NS];
    rig.ok(&read);
    // The access was given for seven days.
    rig.later(8 * 24 * HOUR);
    let ended = rig.cli(&read).unwrap_err();
    assert_eq!((ended.reason(), ended.exit_code()), ("expired", 3), "{ended}");
}

#[test]
fn an_agent_joins_writes_repeats_and_proposes() {
    let rig = Rig::new();
    let join = [
        "join",
        BASE,
        "--accept-unpinned",
        "--label",
        "Assistant",
        "--ask",
        "reading.books:write",
        "--as",
        "helper",
    ];

    // 1. Asking to join: a key, a signed request, and no access until a person approves.
    let r = rig.cli(&join).unwrap();
    assert_eq!(r.exit, 3, "{}", r.value);
    assert_eq!(r.value["reason"], "awaitingApproval");
    // A bare home URL is trust on first use: said on stderr and in the JSON.
    assert_eq!(r.value["pinned"], false);
    assert!(rig
        .diag
        .borrow()
        .iter()
        .any(|l| l.contains("not a library's")));
    assert!(r.value["requestEnvelope"].is_object());
    let request = r.value["request"].as_str().unwrap().to_string();
    let key = rig
        .root
        .join(r.value["account"].as_str().unwrap())
        .join("helper/key.json");
    let mode =
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&key).unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);
    let key_text = std::fs::read_to_string(&key).unwrap();
    let seed = serde_json::from_str::<Value>(&key_text).unwrap()["seed"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        !r.value.to_string().contains(&seed),
        "the key never reaches the output"
    );
    let info = request_info(&STANDARD.decode(&request).unwrap()).unwrap();
    assert_eq!(info.label, "Assistant");
    assert_eq!(info.terms["records"][0]["access"], "write");
    let kinds = info.terms["records"][0]["kinds"].as_array().unwrap();
    assert!(kinds.iter().any(|k| k == "addBook"));
    assert!(!kinds.iter().any(|k| k == "deleteBook" || k == "editNote"));
    assert_eq!(r.value["exceptions"], json!([]));
    // Every history read carried the member's own call.
    assert!(rig
        .sent
        .borrow()
        .iter()
        .any(|l| l.starts_with("GET /authority") && l.ends_with("(call)")));
    // Not joined: the member's commands say so.
    let e = rig.cli(&["--as", "helper", "tools"]).unwrap_err();
    assert_eq!(e.exit_code(), 3);
    // Running join again resumes the same request (no new key).
    let again = rig.cli(&join).unwrap();
    assert_eq!(again.exit, 3);
    assert_eq!(again.value["request"], request);
    assert_eq!(std::fs::read_to_string(&key).unwrap(), key_text);
    // Joining under the same name with other terms is refused.
    let other = rig
        .cli(&[
            "join",
            BASE,
            "--accept-unpinned",
            "--label",
            "Assistant",
            "--ask",
            "reading.books:read",
            "--as",
            "helper",
        ])
        .unwrap_err();
    assert_eq!(other.exit_code(), 1);

    // 2. The person approves on a device; join finishes.
    rig.later(30 * SEC);
    rig.approve(&request, "write");
    rig.later(5 * SEC);
    let joined = rig.ok(&join);
    assert_eq!(joined["joined"], true, "{joined}");
    assert_eq!(joined["memberId"], info.member);

    // 3. Tools, with effects.
    let tools = rig.ok(&["--as", "helper", "tools"]);
    let effect = |name: &str| {
        tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == name)
            .map(|t| t["effect"].clone())
    };
    assert_eq!(effect("reading.books__addBook"), Some(json!("write")));
    assert_eq!(effect("reading.books__books"), Some(json!("read")));
    assert_eq!(
        effect("reading.books__editNote"),
        None,
        "a write grant asks for the Allowed kinds only"
    );
    assert_eq!(
        effect("reading.books__deleteBook"),
        None,
        "withheld from agents"
    );

    // 4. A write, published to the home.
    rig.later(5 * SEC);
    let book = r#"{"id":"b1","title":"Dune","creator":"Frank Herbert"}"#;
    let call = [
        "--as",
        "helper",
        "call",
        "reading.books__addBook",
        "--input",
        book,
        "--request-id",
        "req-1",
    ];
    let first = rig.ok(&call);
    assert_eq!(first["result"]["effect"], "written", "{first}");
    assert_eq!(first["result"]["id"], "b1");
    assert_eq!(first["published"], true);
    let ops = rig.home_ops();
    assert_eq!(ops.len(), 1, "{ops:?}");

    // 5. The same request again: the first outcome, nothing signed or published again.
    rig.later(5 * SEC);
    let second = rig.ok(&call);
    assert_eq!(second["result"], first["result"]);
    assert_eq!(rig.home_ops(), ops);
    // The same ID with other input is a conflict (exit 2), and signs nothing.
    let conflict = rig
        .cli(&[
            "--as",
            "helper",
            "call",
            "addBook",
            "--input",
            r#"{"id":"b2","title":"Emma","creator":"Jane Austen"}"#,
            "--request-id",
            "req-1",
        ])
        .unwrap_err();
    assert_eq!((conflict.exit_code(), conflict.reason()), (2, "conflict"));
    // A refusal before signing: a kind withheld from agents.
    let withheld = rig
        .cli(&[
            "--as",
            "helper",
            "call",
            "reading.books__deleteBook",
            "--input",
            r#"{"id":"b1"}"#,
        ])
        .unwrap_err();
    assert_eq!((withheld.exit_code(), withheld.reason()), (2, "outOfScope"));
    assert_eq!(rig.home_ops(), ops);
    // A read through `query`, by the tool's short name.
    let books = rig.ok(&["--as", "helper", "query", "books"]);
    assert!(books.to_string().contains("Dune"), "{books}");
    assert!(rig
        .cli(&["--as", "helper", "query", "reading.books__addBook"])
        .is_err());

    // The account's device reads the agent's record from the home, attributed to AI.
    {
        let w = &mut *rig.world.borrow_mut();
        let records: Vec<HeldRecord> = ops
            .iter()
            .map(|p| HeldRecord {
                path: p.clone(),
                bytes: w.sim.files[p].clone(),
            })
            .collect();
        let now = rig.clock.get();
        w.f.account
            .merge(
                Incoming {
                    objects: Objects::default(),
                    records,
                },
                now,
            )
            .unwrap();
        let view = match w.f.account.view(NS).unwrap() {
            colophon_core::model::Outcome::Success { value, .. } => value,
            other => panic!("{other:?}"),
        };
        assert!(view
            .admitted
            .iter()
            .any(|o| o.origin == "ai" && o.author == info.member));
    }

    // 6. A second agent on the same machine, under propose access.
    rig.later(5 * SEC);
    let join2 = [
        "join",
        BASE,
        "--accept-unpinned",
        "--label",
        "Suggester",
        "--ask",
        "reading.books:propose",
        "--as",
        "suggester",
    ];
    let r = rig.cli(&join2).unwrap();
    assert_eq!(r.exit, 3);
    rig.later(10 * SEC);
    rig.approve(r.value["request"].as_str().unwrap(), "propose");
    rig.later(5 * SEC);
    rig.ok(&join2);
    let tools = rig.ok(&["--as", "suggester", "tools"]);
    assert!(tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["name"]
            .as_str()
            .unwrap()
            .starts_with("reading.books__add"))
        .all(|t| t["effect"] == "propose"));
    rig.later(5 * SEC);
    let proposed = rig.ok(&[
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
    assert_eq!(rig.home_ops().len(), 2, "the proposal reached the home");

    // 7. Sync, status, log, leave.
    rig.later(5 * SEC);
    let synced = rig.ok(&["--as", "helper", "sync"]);
    assert_eq!(synced["ok"], true);
    let log = rig.ok(&["--as", "helper", "log", "--mine"]);
    assert_eq!(log["log"].as_array().unwrap().len(), 1, "{log}");
    let status = rig.ok(&["status"]);
    let members = status["members"].as_array().unwrap();
    assert_eq!(members.len(), 2);
    assert!(members.iter().all(|m| m["state"] == "joined"), "{status}");
    assert!(rig.cli(&["status", "--as", "x"]).is_ok());
    assert!(rig.cli(&["tools"]).is_err(), "two members: --as is needed");
    let left = rig.ok(&["--as", "suggester", "leave", "--yes"]);
    assert!(left["revoke"]
        .as_str()
        .unwrap()
        .contains("still lets"));
    assert_eq!(rig.ok(&["status"])["members"].as_array().unwrap().len(), 1);
    // With one member left, --as may be omitted.
    rig.ok(&["tools"]);
}

#[test]
fn an_agent_sets_and_filters_book_holdings() {
    let rig = Rig::new();
    rig.joined("helper", "write");

    let tools = rig.ok(&["tools"]);
    let holding = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "reading.books__setHolding")
        .unwrap();
    assert_eq!(holding["effect"], "write");
    assert_eq!(
        holding["inputSchema"]["required"],
        json!(["id", "ownership"])
    );
    assert_eq!(
        holding["inputSchema"]["properties"]["ownership"]["enum"],
        json!(["owned", "borrowed", "library", "service", "none"])
    );

    for (id, title, ownership) in [
        ("shelf", "Shelf Book", "owned"),
        ("wish", "Wish List Book", "none"),
    ] {
        let add = json!({"id":id,"title":title,"creator":"Writer"});
        let plan = json!({"id":id,"status":"wantToRead"});
        let holding = json!({"id":id,"ownership":ownership,"format":"print"});
        for (tool, input) in [("addBook", add), ("setPlan", plan), ("setHolding", holding)] {
            rig.later(5 * SEC);
            let result = rig.ok(&["call", tool, "--input", &input.to_string()]);
            assert_eq!(result["published"], true, "{result}");
        }
    }
    let page = rig.ok(&[
        "call",
        "books",
        "--input",
        r#"{"status":"wantToRead","ownership":"owned"}"#,
    ]);
    let page = &page["result"]["value"]["value"];
    assert_eq!(page["total"], 1);
    assert_eq!(page["rows"][0]["id"], "shelf");
    assert_eq!(
        page["rows"][0]["holding"],
        json!({"ownership":"owned","format":"print"})
    );
    let detail = rig.ok(&["call", "book", "--input", r#"{"id":"wish"}"#]);
    let detail = &detail["result"]["value"]["value"];
    assert_eq!(detail["holding"]["ownership"], "none");
    assert_eq!(detail["currentReading"]["status"], "wantToRead");
}

#[test]
fn a_rate_limited_home_is_left_alone_until_it_says() {
    let rig = Rig::new();
    // A home that answers 429 to everything.
    struct Limited;
    impl Transport for Limited {
        fn send(&mut self, _: &HttpRequest) -> Result<Response, String> {
            Ok(Response {
                status: 429,
                headers: vec![("Retry-After".into(), "30".into())],
                body: br#"{"result":"refused:overQuota"}"#.to_vec(),
            })
        }
    }
    let mut env = rig.env();
    env.transport = Box::new(Limited);
    let a = args::parse(
        &[
            "join",
            BASE,
            "--accept-unpinned",
            "--label",
            "A",
            "--ask",
            "reading.books:read",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>(),
    )
    .unwrap();
    let e = run(&mut env, &a).unwrap_err();
    assert_eq!((e.exit_code(), e.reason()), (4, "rateLimited"));
    assert_eq!(e.to_json()["retryAfter"], 30);
    // A transport that cannot reach the home is exit 4 too.
    struct Down;
    impl Transport for Down {
        fn send(&mut self, _: &HttpRequest) -> Result<Response, String> {
            Err("connection refused".into())
        }
    }
    env.transport = Box::new(Down);
    let e = run(&mut env, &a).unwrap_err();
    assert_eq!((e.exit_code(), e.reason()), (4, "transport"));
}

impl Rig {
    /// A member `name` joined with `access`, approved on the device.
    fn joined(&self, name: &str, access: &str) { self.joined_to(NS, name, access) }
    fn joined_to(&self, ns: &str, name: &str, access: &str) {
        let ask = format!("{ns}:{access}");
        let join = [
            "join",
            BASE,
            "--accept-unpinned",
            "--label",
            name,
            "--ask",
            &ask,
            "--as",
            name,
        ];
        let r = self.cli(&join).unwrap();
        assert_eq!(r.exit, 3, "{}", r.value);
        self.later(10 * SEC);
        self.approve(r.value["request"].as_str().unwrap(), access);
        self.later(5 * SEC);
        self.ok(&join);
    }
    fn session(&self, name: &str) -> colophon_cli::host::Session {
        let env = self.env();
        let d = colophon_cli::dir::select_member(&self.root, Some(name)).unwrap();
        colophon_cli::host::Session::open(&env, d).unwrap()
    }
    fn ledger_on_disk(&self, name: &str) -> Vec<Value> {
        let d = colophon_cli::dir::select_member(&self.root, Some(name)).unwrap();
        let s: Value =
            serde_json::from_slice(&std::fs::read(d.path.join("state.json")).unwrap()).unwrap();
        s["ledger"].as_array().cloned().unwrap_or_default()
    }
    fn replica_ops(&self, name: &str) -> usize {
        let d = colophon_cli::dir::select_member(&self.root, Some(name)).unwrap();
        colophon_cli::dir::Replica::open(&d)
            .unwrap()
            .listing()
            .unwrap()
            .iter()
            .filter(|p| p.starts_with("ops/"))
            .count()
    }
}

#[test]
fn a_home_upgrade_warning_allows_commands_and_retries_the_held_authority() {
    use colophon_core::v05::write::records::NamespaceDeclaration;

    let rig = Rig::new();
    rig.joined("helper", "write");
    let (seq, entry) = {
        let mut world = rig.world.borrow_mut();
        world.old_home = true;
        let f = &mut world.f;
        f.account.advance(rig.clock.get()).unwrap();
        let action = f.account.begin_add_namespaces(
            &[NamespaceDeclaration {
                namespace: "work".into(),
                kinds: vec![json!({"name": "task", "version": 2, "merge": "replace",
                    "maxBytes": 120, "required": ["status"], "fields": {"status": {"type": "string"}}})],
                members: Vec::new(),
            }],
            std::slice::from_ref(&f.d),
            f.host.fresh(),
        ).unwrap();
        let done = run_action(&mut f.account, &f.host, action);
        let entry = done.entries[0].1.clone();
        (entry_seq(&entry), entry)
    };
    let dir = colophon_cli::dir::select_member(&rig.root, Some("helper")).unwrap();
    let replica = colophon_cli::dir::Replica::open(&dir).unwrap();
    replica
        .store(&[(format!("authority/{seq:08}.json"), entry.clone())])
        .unwrap();

    for id in ["first", "second"] {
        let input = json!({"id": id, "title": id, "creator": "Test writer"}).to_string();
        let wrote = rig.ok(&["--as", "helper", "call", "addBook", "--input", &input]);
        assert_eq!(wrote["published"], true);
    }
    let reply = rig.cli(&["--as", "helper", "sync"]).unwrap();
    assert!(reply.text.as_deref().is_some_and(|t| t.starts_with("Synced, but not everything went through")), "{:?}", reply.text);
    let synced = reply.value;
    assert_eq!(synced["faults"], json!([]));
    assert_eq!(synced["warnings"], json!([
        "Home https://home.example needs Colophon 0.8.0 or later to read the refused entry. This device will retry the upload."
    ]));
    assert_eq!(rig.home_ops().len(), 2);
    assert!(!rig.world.borrow().sim.entries.contains_key(&seq));
    assert!(rig
        .ok(&["--as", "helper", "query", "books"])
        .to_string()
        .contains("second"));

    rig.world.borrow_mut().old_home = false;
    rig.later(SEC);
    assert_eq!(rig.ok(&["--as", "helper", "sync"])["warnings"], json!([]));
    assert_eq!(rig.world.borrow().sim.entries.get(&seq), Some(&entry));

    // The next signed entry is genuinely unreadable by this client. Its read commands still
    // use the verified replica and never attempt to exchange at the stopped head.
    let raw = {
        let world = rig.world.borrow();
        colophon_core::v05::encoding::canonical(&json!({
            "protocol": colophon_core::v05::write::AUTHORITY_PROTOCOL, "kind": "synthetic.futureGrant",
            "seq": seq + 1, "previous": world.f.account.head().1,
            "by": world.f.d, "issued": format_date(rig.clock.get()),
        }))
        .unwrap()
    };
    let signature = {
        let world = rig.world.borrow();
        b64(&world.f.host.ids[&world.f.d].sign(&raw))
    };
    let envelope = colophon_core::v05::encoding::canonical(&json!({
        "body": b64(&raw), "signature": signature,
    }))
    .unwrap();
    rig.world.borrow_mut().sim.entries.insert(seq + 1, envelope);
    // The home changed after our last catch-up. The shared CLI/MCP call stores
    // the write locally, then discovers the stop while trying to publish it.
    let pending = colophon_cli::commands::call_tool(
        &mut rig.env(),
        &mut rig.session("helper"),
        "reading.books__addBook",
        json!({"id": "pending", "title": "Pending", "creator": "Test writer"}),
        None,
        true,
        None,
    )
    .unwrap();
    assert_eq!(pending.value["result"]["effect"], "written");
    assert_eq!(pending.value["published"], false);
    assert_eq!(pending.value["sync"]["reason"], "newerFormat");
    assert_eq!(pending.exit, colophon_cli::error::EXIT_REFUSED);

    let stopped = rig.cli(&["--as", "helper", "sync"]).unwrap_err();
    assert_eq!(stopped.reason(), "newerFormat");
    assert!(stopped
        .detail()
        .starts_with("Update to a newer Colophon to keep writing to this library"));
    let contacted = rig.sent.borrow().len();
    assert!(rig
        .ok(&["--as", "helper", "read", NS])
        .to_string()
        .contains("second"));
    let books = rig.ok(&["--as", "helper", "call", "books"]).to_string();
    assert!(books.contains("second"));
    assert!(books.contains("Pending"), "the local write must survive the stop");
    assert_eq!(rig.ok(&["--as", "helper", "inbox"])["ok"], true);
    let refused = rig
        .cli(&[
            "--as",
            "helper",
            "call",
            "addBook",
            "--input",
            r#"{"id":"third","title":"Third","creator":"Test writer"}"#,
        ])
        .unwrap_err();
    assert_eq!(refused.reason(), "newerFormat");
    assert!(refused
        .detail()
        .starts_with("Update to a newer Colophon to keep writing to this library"));
    // Observe the in-memory ledger before dropping the stopped engine.
    let mut helper = rig.session("helper");
    let before = helper.engine.account().tool_ledger();
    let blocked = helper.engine.begin_tool_call(
        "reading.books__addBook",
        json!({"id": "third", "title": "Third", "creator": "Test writer"}),
        Some("after-stop"),
        colophon_cli::host::fresh().unwrap(),
    );
    assert!(matches!(
        blocked,
        Err(colophon_core::v05::Failure::NewerFormat(_))
    ));
    assert_eq!(helper.engine.account().tool_ledger(), before);
    assert_eq!(rig.sent.borrow().len(), contacted);
}

#[test]
fn an_interrupted_call_resumes_from_the_ledger() {
    use colophon_cli::host::Interrupt;
    let rig = Rig::new();
    rig.joined("worker", "write");
    let entry = |id: &str| {
        rig.ledger_on_disk("worker")
            .into_iter()
            .find(|e| e["requestId"] == id)
    };
    let book = json!({"id": "b1", "title": "Dune", "creator": "Frank Herbert"});
    let book_text = book.to_string();

    // A crash after the reservation: it is on disk before anything was signed, and no record is.
    let before = rig.replica_ops("worker");
    {
        let mut s = rig.session("worker");
        let e = s
            .call_until(
                "reading.books__addBook",
                book.clone(),
                Some("r-a"),
                Interrupt::AfterReserve,
            )
            .unwrap_err();
        assert!(e.detail().contains("interrupted"));
    }
    let reserved = entry("r-a").expect("the reservation was committed before signing");
    assert_eq!(reserved["state"], "inFlight", "{reserved}");
    assert_eq!(
        rig.replica_ops("worker"),
        before,
        "nothing was signed or stored"
    );
    // The same request without a sync: in flight, exit 2.
    let busy = rig
        .cli(&[
            "--as",
            "worker",
            "call",
            "reading.books__addBook",
            "--input",
            &book_text,
            "--request-id",
            "r-a",
            "--no-sync",
        ])
        .unwrap_err();
    assert_eq!((busy.exit_code(), busy.reason()), (2, "inFlight"));
    // A failed exchange cannot establish absence or advance the last good sync.
    let last_sync = rig.session("worker").state.last_sync_ms;
    rig.later(SEC);
    let failed = Box::new(Fixed(500, vec![], "{}"));
    let failure = rig.run_with(failed, &["--as", "worker", "sync"]).unwrap_err();
    assert_eq!((failure.exit_code(), failure.reason()), (4, "transport"));
    assert_eq!(entry("r-a").unwrap()["state"], "inFlight");
    assert_eq!(rig.session("worker").state.last_sync_ms, last_sync);
    // With a sync: the record is absent after syncing this member's own records, so the
    // reservation is released and the call is made once.
    rig.later(5 * SEC);
    let done = rig.ok(&[
        "--as",
        "worker",
        "call",
        "reading.books__addBook",
        "--input",
        &book_text,
        "--request-id",
        "r-a",
    ]);
    assert_eq!(done["result"]["effect"], "written");
    assert_eq!(rig.home_ops().len(), 1);
    assert_eq!(entry("r-a").unwrap()["state"], "finished");

    // A crash after the record was stored and before the ledger was committed with it: the
    // restart finds the record in the replica and settles the reservation into a receipt.
    rig.later(5 * SEC);
    let book2 = json!({"title": "Second Book", "creator": "Writer"});
    {
        let mut s = rig.session("worker");
        s.call_until(
            "reading.books__addBook",
            book2.clone(),
            Some("r-b"),
            Interrupt::AfterStore,
        )
        .unwrap_err();
    }
    let reserved = entry("r-b").unwrap();
    assert_eq!(reserved["state"], "inFlight");
    let operation = reserved["operation"].as_str().unwrap().to_string();
    let id = reserved["id"].as_str().unwrap();
    assert_eq!(id.len(), 36);
    assert_eq!(&id[14..15], "4");
    drop(rig.session("worker"));
    assert_eq!(
        entry("r-b").unwrap()["state"],
        "finished",
        "settled on restart"
    );
    // The retry returns the stored record's outcome without signing again; a sync publishes it.
    let again = rig.ok(&[
        "--as",
        "worker",
        "call",
        "reading.books__addBook",
        "--input",
        &book2.to_string(),
        "--request-id",
        "r-b",
        "--no-sync",
    ]);
    assert_eq!(again["result"]["operation"], operation.as_str());
    assert_eq!(again["result"]["id"], id);
    rig.later(5 * SEC);
    rig.ok(&["--as", "worker", "sync"]);
    assert_eq!(rig.home_ops().len(), 2);
    let detail = rig.ok(&["call", "book", "--input", &json!({"id":id}).to_string()]);
    assert_eq!(detail["result"]["value"]["value"]["book"]["id"], id);
}

/// The child half of [`a_kill_between_signing_and_storing_writes_once`]: run only when the
/// parent starts this test binary with the member's root and clock.
#[test]
fn child_signs_then_dies() {
    use colophon_cli::host::Interrupt;
    let (Ok(root), Ok(now)) = (
        std::env::var("COLOPHON_CHILD_ROOT"),
        std::env::var("COLOPHON_CHILD_NOW"),
    ) else {
        return;
    };
    let now: i64 = now.parse().unwrap();
    struct Offline;
    impl Transport for Offline {
        fn send(&mut self, _: &HttpRequest) -> Result<Response, String> {
            Err("offline".into())
        }
    }
    let env = Env {
        root: root.clone().into(),
        transport: Box::new(Offline),
        clock: Box::new(move || now),
        sleep: Box::new(|_| {}),
        diag: Box::new(|_| {}),
        confirm: None,
        answer: None,
        touch: Box::new(colophon_cli::touch::ThisComputer::default()),
    };
    let d = colophon_cli::dir::select_member(std::path::Path::new(&root), Some("killed")).unwrap();
    let mut s = colophon_cli::host::Session::open(&env, d).unwrap();
    let book = json!({"id": "k1", "title": "Middlemarch", "creator": "George Eliot"});
    let _ = s.call_until(
        "reading.books__addBook",
        book,
        Some("r-k"),
        Interrupt::AbortAfterSign,
    );
    unreachable!("the call aborts the process after signing");
}

#[test]
fn a_kill_between_signing_and_storing_writes_once() {
    let rig = Rig::new();
    rig.joined("killed", "write");
    rig.later(5 * SEC);
    // A separate process signs the call and is killed before it stores anything.
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "child_signs_then_dies",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env("COLOPHON_CHILD_ROOT", &rig.root)
        .env("COLOPHON_CHILD_NOW", rig.clock.get().to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success(), "the child was killed");
    let reserved = rig
        .ledger_on_disk("killed")
        .into_iter()
        .find(|e| e["requestId"] == "r-k")
        .expect("the reservation was saved before signing");
    assert_eq!(reserved["state"], "inFlight");
    assert_eq!(
        rig.replica_ops("killed"),
        0,
        "the signed record was never stored"
    );
    assert!(rig.home_ops().is_empty(), "nor published");
    // Restart and repeat the same request: one record, however often it is repeated.
    let input = r#"{"id":"k1","title":"Middlemarch","creator":"George Eliot"}"#;
    let call = [
        "--as",
        "killed",
        "call",
        "reading.books__addBook",
        "--input",
        input,
        "--request-id",
        "r-k",
    ];
    rig.later(5 * SEC);
    let first = rig.ok(&call);
    assert_eq!(first["result"]["effect"], "written");
    rig.later(5 * SEC);
    let again = rig.ok(&call);
    assert_eq!(again["result"], first["result"]);
    assert_eq!(rig.home_ops().len(), 1, "exactly one record at the home");
    assert_eq!(rig.replica_ops("killed"), 1, "and in the replica");
}

/// What a home answers: a name, a status, headers and a body.
type HomeAnswer = (&'static str, u16, Vec<(String, String)>, &'static str);

/// A home that answers every request the same way.
struct Fixed(u16, Vec<(String, String)>, &'static str);
impl Transport for Fixed {
    fn send(&mut self, _: &HttpRequest) -> Result<Response, String> {
        Ok(Response {
            status: self.0,
            headers: self.1.clone(),
            body: self.2.as_bytes().to_vec(),
        })
    }
}

#[test]
fn no_refusal_from_the_core_or_the_home_exits_zero() {
    let rig = Rig::new();
    rig.joined("strict", "write");
    let book = r#"{"id":"b1","title":"Dune","creator":"Frank Herbert"}"#;
    let run_with = |t: Option<Box<dyn Transport>>, argv: &[&str]| -> i32 {
        let a = args::parse(&argv.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        let mut env = rig.env();
        if let Some(t) = t {
            env.transport = t;
        }
        match run(&mut env, &a) {
            Ok(r) => r.exit,
            Err(e) => e.exit_code(),
        }
    };
    // The core's refusals, against an honest home.
    for (argv, why) in [
        (
            vec![
                "--as",
                "strict",
                "call",
                "reading.books__deleteBook",
                "--input",
                r#"{"id":"b1"}"#,
            ],
            "withheld",
        ),
        (
            vec![
                "--as",
                "strict",
                "call",
                "reading.books__addBook",
                "--input",
                r#"{"id":"b1"}"#,
            ],
            "invalid",
        ),
        (
            vec!["--as", "strict", "call", "reading.books__nothing"],
            "unknown tool",
        ),
        (
            vec!["--as", "strict", "call", "notes__notebooks"],
            "not granted",
        ),
    ] {
        rig.later(SEC);
        assert_ne!(run_with(None, &argv), 0, "{why}");
    }
    // The home's refusals and failures, for every command that reaches it.
    let wait = || vec![("Retry-After".to_string(), "1".to_string())];
    let homes: Vec<HomeAnswer> = vec![
        (
            "403 revoked",
            403,
            vec![],
            r#"{"result":"refused:revoked"}"#,
        ),
        (
            "403 outOfScope",
            403,
            vec![],
            r#"{"result":"refused:outOfScope"}"#,
        ),
        ("422", 422, vec![], r#"{"result":"malformed"}"#),
        ("409", 409, vec![], "{}"),
        ("500", 500, vec![], "{}"),
        ("503", 503, wait(), r#"{"result":"unavailable"}"#),
        ("429", 429, wait(), r#"{"result":"refused:window"}"#),
        ("not JSON", 200, vec![], "not json"),
    ];
    for (what, status, headers, body) in &homes {
        for argv in [
            vec!["--as", "strict", "sync"],
            vec![
                "--as",
                "strict",
                "call",
                "reading.books__addBook",
                "--input",
                book,
                "--request-id",
                "h-1",
            ],
            vec!["--as", "strict", "query", "reading.books__books"],
            vec![
                "join",
                BASE,
                "--accept-unpinned",
                "--label",
                "strict",
                "--ask",
                "reading.books:write",
                "--as",
                "strict",
            ],
        ] {
            rig.later(5 * SEC);
            let home = Box::new(Fixed(*status, headers.clone(), body));
            let code = run_with(Some(home), &argv);
            assert_ne!(code, 0, "{what}: {argv:?}");
        }
    }
}

/// The simulated home, refusing every record this member publishes.
struct RefusesRecords(SimTransport);
impl Transport for RefusesRecords {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        if req.method == Method::Put && req.url.contains("/records/ops/") {
            return Ok(Response {
                status: 403,
                headers: vec![],
                body: br#"{"result":"refused:outOfScope"}"#.to_vec(),
            });
        }
        self.0.send(req)
    }
}

#[test]
fn a_write_the_home_refuses_is_not_reported_published() {
    let rig = Rig::new();
    rig.joined("refused", "write");
    rig.later(5 * SEC);
    let a = args::parse(
        &[
            "--as",
            "refused",
            "call",
            "reading.books__addBook",
            "--input",
            r#"{"id":"b1","title":"Dune","creator":"Frank Herbert"}"#,
            "--request-id",
            "r-1",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>(),
    )
    .unwrap();
    let mut env = rig.env();
    env.transport = Box::new(RefusesRecords(SimTransport {
        world: rig.world.clone(),
        clock: rig.clock.clone(),
        sent: rig.sent.clone(),
    }));
    let r = run(&mut env, &a).unwrap();
    assert_eq!(r.value["result"]["effect"], "written", "{}", r.value);
    assert_eq!(r.value["published"], false);
    assert_eq!(r.value["sync"]["reason"], "outOfScope");
    assert_eq!(r.exit, 2);
    assert!(rig.home_ops().is_empty());
    // With the home accepting it, the same request is published once.
    rig.later(5 * SEC);
    let ok = rig.ok(&[
        "--as",
        "refused",
        "call",
        "reading.books__addBook",
        "--input",
        r#"{"id":"b1","title":"Dune","creator":"Frank Herbert"}"#,
        "--request-id",
        "r-1",
    ]);
    assert_eq!(ok["published"], true);
    assert_eq!(rig.home_ops().len(), 1);
}

#[test]
fn a_bare_home_url_is_trusted_only_when_the_person_accepts() {
    let rig = Rig::new();
    let bare = [
        "join",
        BASE,
        "--label",
        "Tofu",
        "--ask",
        "reading.books:read",
    ];
    // No terminal and no --accept-unpinned: refused, and nothing is created.
    let e = rig.cli(&bare).unwrap_err();
    assert_eq!(e.exit_code(), 1, "{e}");
    assert!(rig.ok(&["status"])["members"]
        .as_array()
        .unwrap()
        .is_empty());
    // The fingerprint was shown first.
    assert!(rig
        .diag
        .borrow()
        .iter()
        .any(|l| l.starts_with("The home names library ")));
    // Asked on a terminal: no is no, yes goes on.
    for (answer, joined) in [(false, false), (true, true)] {
        let a = args::parse(&bare.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        let mut env = rig.env();
        env.confirm = Some(std::rc::Rc::new(std::cell::RefCell::new(move |_: &str| answer)));
        let r = run(&mut env, &a);
        assert_eq!(r.is_ok(), joined, "{answer}");
    }
    let r = rig.ok(&["status"]);
    assert_eq!(r["members"].as_array().unwrap().len(), 1);
}

#[test]
fn an_invite_pins_the_account_and_needs_no_confirmation() {
    let rig = Rig::new();
    let (account, seq, head) = {
        let w = rig.world.borrow();
        let (seq, head) = w.f.account.head();
        (w.f.account.id().as_str().to_string(), seq, head)
    };
    let invite = json!({"home": BASE, "account": account, "seq": seq, "head": head}).to_string();
    let r = rig
        .cli(&[
            "join",
            &invite,
            "--label",
            "Pinned",
            "--ask",
            "reading.books:read",
        ])
        .unwrap();
    assert_eq!(r.exit, 3, "{}", r.value);
    assert_eq!(r.value["pinned"], true);
    assert!(!rig.diag.borrow().iter().any(|l| l.contains("first use")));
    // An invite naming another account is refused before anything is made.
    let other = json!({"home": BASE, "account": "e".repeat(64), "seq": seq, "head": head});
    let e = rig
        .cli(&[
            "join",
            &other.to_string(),
            "--label",
            "Other",
            "--ask",
            "reading.books:read",
            "--as",
            "other",
        ])
        .unwrap_err();
    assert_eq!(e.reason(), "fork");
}

/// The simulated home, answering 404 to requests that match.
struct NotFound(SimTransport, Method, &'static str);
impl Transport for NotFound {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        if req.method == self.1 && req.url.contains(self.2) {
            return Ok(Response {
                status: 404,
                headers: vec![],
                body: b"{}".to_vec(),
            });
        }
        self.0.send(req)
    }
}

impl Rig {
    fn sim_transport(&self) -> SimTransport {
        SimTransport {
            world: self.world.clone(),
            clock: self.clock.clone(),
            sent: self.sent.clone(),
        }
    }
    fn run_with(&self, t: Box<dyn Transport>, argv: &[&str]) -> CliResult<Reply> {
        let a = args::parse(&argv.iter().map(|s| s.to_string()).collect::<Vec<_>>())?;
        let mut env = self.env();
        env.transport = t;
        run(&mut env, &a)
    }
}

/// A busy home is left alone for the time the engine names: what the home asked for and up to a quarter more, an hour (and a
/// minute) at most, and five seconds when it names no whole seconds.
#[test]
fn a_busy_home_is_left_alone_for_the_time_the_engine_names() {
    for (says, least, most) in [("120", 120, 150), ("172800", 3_600, 3_660), ("Sun, 27 Dec 2026 12:00:00 GMT", 5, 7)] {
        let rig = Rig::new();
        rig.joined("patient", "write");
        rig.later(7_200 * SEC);
        let sync = ["--as", "patient", "sync"];
        let busy = || Box::new(Fixed(503, vec![("Retry-After".into(), says.into())], ""));
        let e = rig.run_with(busy(), &sync).unwrap_err();
        assert_eq!(e.exit_code(), 4, "{e}");
        let until = rig.ok(&["status"])["members"][0]["backoffUntilMs"].as_i64().unwrap();
        let wait = until - rig.clock.get();
        assert!((least * SEC..=most * SEC).contains(&wait), "{says}: {wait}");
        // Before then nothing is sent, and at that time it is asked again.
        rig.sent.borrow_mut().clear();
        rig.clock.set(until - 1);
        assert!(rig.cli(&sync).is_err());
        assert!(rig.sent.borrow().is_empty(), "{:?}", rig.sent.borrow());
        // A clock set back doesn't make the wait longer.
        rig.clock.set(until - 7_200 * SEC);
        assert_eq!(rig.run_with(busy(), &sync).unwrap_err().exit_code(), 4);
        let again = rig.ok(&["status"])["members"][0]["backoffUntilMs"].as_i64().unwrap();
        assert!(again < until, "{says}: asked again, for a wait from now");
        rig.clock.set(until);
        rig.ok(&sync);
    }
}

/// The simulated home, full for the writer of the first record it is sent.
struct FullForOne(SimTransport, Option<String>);
impl Transport for FullForOne {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        if req.method == Method::Put && req.url.contains("/records/ops/") && *self.1.get_or_insert_with(|| req.url.clone()) == req.url {
            let headers = vec![("Retry-After".into(), "3600".into())];
            return Ok(Response { status: 429, headers, body: br#"{"result":"refused:overQuota"}"#.to_vec() });
        }
        self.0.send(req)
    }
}

/// A home that is full for one writer is not a busy home: the rest goes in the same pass, and the next command asks at once.
#[test]
fn a_home_that_is_full_for_one_writer_takes_the_rest() {
    let rig = Rig::new();
    rig.joined("full", "write");
    // Two records wait here.
    rig.ok(&["--as", "full", "sync"]);
    for id in ["b1", "b2"] {
        rig.later(SEC);
        let book = json!({"id": id, "title": "Dune", "creator": "Frank Herbert"});
        rig.session("full").call("reading.books__addBook", book, Some(id), None).unwrap();
    }
    rig.later(5 * SEC);
    assert!(rig.run_with(Box::new(FullForOne(rig.sim_transport(), None)), &["--as", "full", "sync"]).is_err());
    assert_eq!(rig.home_ops().len(), 1, "the other one went");
    assert!(rig.ok(&["status"])["members"][0]["backoffUntilMs"].is_null());
    rig.later(5 * SEC);
    rig.ok(&["--as", "full", "sync"]);
    assert_eq!(rig.home_ops().len(), 2);
}

#[test]
fn a_record_the_home_answers_404_to_is_not_published() {
    let rig = Rig::new();
    rig.joined("lost", "write");
    rig.later(5 * SEC);
    let call = [
        "--as",
        "lost",
        "call",
        "reading.books__addBook",
        "--input",
        r#"{"id":"b1","title":"Dune","creator":"Frank Herbert"}"#,
        "--request-id",
        "r-1",
    ];
    let put_404 = Box::new(NotFound(rig.sim_transport(), Method::Put, "/records/ops/"));
    let r = rig.run_with(put_404, &call).unwrap();
    assert_eq!(r.value["published"], false, "{}", r.value);
    assert_ne!(r.exit, 0);
    assert!(rig.home_ops().is_empty());
}

#[test]
fn a_listed_record_the_home_then_does_not_serve_fails_the_sync() {
    let rig = Rig::new();
    rig.joined("reader", "read");
    rig.joined("writer", "write");
    rig.later(5 * SEC);
    rig.ok(&[
        "--as",
        "writer",
        "call",
        "reading.books__addBook",
        "--input",
        r#"{"id":"b1","title":"Dune","creator":"Frank Herbert"}"#,
    ]);
    assert_eq!(rig.home_ops().len(), 1);
    // The home lists the writer's record and answers 404 when it is read, one path at a time.
    rig.world.borrow_mut().sim.batch = false;
    rig.later(5 * SEC);
    let missing = Box::new(NotFound(rig.sim_transport(), Method::Get, "/records/ops/"));
    let e = match rig.run_with(missing, &["--as", "reader", "sync"]) {
        Ok(r) => panic!("the sync succeeded: {}", r.value),
        Err(e) => e,
    };
    assert_ne!(e.exit_code(), 0, "{e}");
    // An honest answer afterwards completes it.
    rig.later(5 * SEC);
    rig.ok(&["--as", "reader", "sync"]);
}

/// The same member over MCP: the tool list, a write published once however often the same
/// `colophon/requestId` is sent, a refusal as a tool error, and the member's lock held for the
/// life of the server.
#[test]
fn an_agent_uses_its_tools_over_mcp() {
    use colophon_cli::mcp::{MemberTools, Server, INVALID_PARAMS};
    let rig = Rig::new();
    let join = [
        "join",
        BASE,
        "--accept-unpinned",
        "--label",
        "Assistant",
        "--ask",
        "reading.books:write",
        "--as",
        "helper",
    ];
    let r = rig.cli(&join).unwrap();
    rig.later(30 * SEC);
    rig.approve(r.value["request"].as_str().unwrap(), "write");
    rig.later(5 * SEC);
    rig.ok(&join);
    let cli_tools = rig.ok(&["--as", "helper", "tools"]);

    let mut env = rig.env();
    let dir = colophon_cli::dir::select_member(&rig.root, Some("helper")).unwrap();
    let session = colophon_cli::host::Session::open(&env, dir).unwrap();
    let mut server = Server::new(MemberTools {
        env: &mut env,
        session,
        synced_ms: None,
        agent: None, hears: false,
    });
    let mut ask = |line: Value| server.handle(line.to_string().as_bytes());
    let init = ask(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "journey", "version": "1"}}}))
    .unwrap();
    assert_eq!(init["result"]["capabilities"], json!({"tools": {}}));
    assert!(ask(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).is_none());

    // The list is exactly `colophon tools`: the same names, schemas and effects.
    let listed = ask(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})).unwrap();
    let listed = listed["result"]["tools"].as_array().unwrap().clone();
    let cli = cli_tools["tools"].as_array().unwrap();
    assert_eq!(listed.len(), cli.len());
    for (m, c) in listed.iter().zip(cli) {
        assert_eq!(m["name"], c["name"]);
        assert_eq!(m["inputSchema"], c["inputSchema"]);
        assert_eq!(m["_meta"]["colophon/effect"], c["effect"]);
        assert_eq!(m["annotations"]["readOnlyHint"], c["effect"] == "read");
    }
    assert!(!listed
        .iter()
        .any(|t| t["name"] == "reading.books__deleteBook"));

    // A write, then the same request ID again: one record at the home.
    let call = |id: u64, input: Value, request_id: &str| {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
               "params": {"name": "reading.books__addBook", "arguments": input,
                          "_meta": {"colophon/requestId": request_id}}})
    };
    let book = json!({"id": "b1", "title": "Dune", "creator": "Frank Herbert"});
    rig.later(5 * SEC);
    let first = ask(call(3, book.clone(), "mcp-1")).unwrap();
    assert_eq!(first["result"]["isError"], false, "{first}");
    let first = &first["result"];
    assert_eq!(first["structuredContent"]["result"]["effect"], "written");
    assert_eq!(first["structuredContent"]["published"], true);
    assert_eq!(
        serde_json::from_str::<Value>(first["content"][0]["text"].as_str().unwrap()).unwrap(),
        first["structuredContent"]
    );
    let ops = rig.home_ops();
    assert_eq!(ops.len(), 1, "{ops:?}");
    rig.later(5 * SEC);
    let again = ask(call(4, book.clone(), "mcp-1")).unwrap();
    assert_eq!(
        again["result"]["structuredContent"]["result"],
        first["structuredContent"]["result"]
    );
    assert_eq!(rig.home_ops(), ops, "the home holds one record");

    // Refusals are tool errors with their reason code: the same request ID with other input,
    // and an input the schema refuses.
    let conflict = ask(call(5, json!({"id": "b2", "title": "Emma"}), "mcp-1")).unwrap();
    assert_eq!(conflict["result"]["isError"], true, "{conflict}");
    assert_eq!(
        conflict["result"]["structuredContent"]["reason"],
        "conflict"
    );
    let invalid = ask(call(6, json!({"id": 7}), "mcp-2")).unwrap();
    assert_eq!(invalid["result"]["isError"], true, "{invalid}");
    assert_eq!(
        invalid["result"]["structuredContent"]["reason"],
        "invalidPayload"
    );
    // A known tool outside the grant is a tool error. Only an unknown name is a JSON-RPC error.
    let withheld = ask(json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": "reading.books__deleteBook", "arguments": {"id": "b1"}}}))
    .unwrap();
    assert_eq!(withheld["result"]["isError"], true, "{withheld}");
    assert_eq!(
        withheld["result"]["structuredContent"]["reason"],
        "outOfScope"
    );
    let outside = ask(json!({"jsonrpc": "2.0", "id": 70, "method": "tools/call",
        "params": {"name": "notes__notebooks"}}))
    .unwrap();
    assert_eq!(outside["result"]["isError"], true, "{outside}");
    assert_eq!(
        outside["result"]["structuredContent"]["reason"],
        "outOfScope"
    );
    let unknown = ask(json!({"jsonrpc": "2.0", "id": 71, "method": "tools/call",
        "params": {"name": "reading.books__nothing"}}))
    .unwrap();
    assert_eq!(unknown["error"]["code"], INVALID_PARAMS);
    assert_eq!(rig.home_ops(), ops);
    // A read.
    let books = ask(json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call",
        "params": {"name": "reading.books__books"}}))
    .unwrap();
    assert!(books["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Dune"));

    // While the server runs, it holds the member: another process is refused.
    let busy = rig.cli(&["--as", "helper", "tools"]).unwrap_err();
    assert!(busy.detail().contains("is using `helper` right now"), "{busy}");
    drop(server);
    for (name, input, reply) in [
        ("reading.books__deleteBook", r#"{"id":"b1"}"#, withheld),
        ("notes__notebooks", "{}", outside),
    ] {
        let refused = rig
            .cli(&["--as", "helper", "call", name, "--input", input])
            .unwrap_err();
        assert_eq!(refused.exit_code(), 2);
        assert_eq!(refused.to_json(), reply["result"]["structuredContent"]);
    }
    // Released; the CLI answers the same request ID with the same JSON.
    let cli_again = rig.ok(&[
        "--as",
        "helper",
        "call",
        "reading.books__addBook",
        "--input",
        &book.to_string(),
        "--request-id",
        "mcp-1",
    ]);
    assert_eq!(
        cli_again.to_string(),
        first["structuredContent"].to_string()
    );
    assert_eq!(rig.home_ops(), ops);

    // Reopen the same writer for each chat request. The two pairings and the
    // direct call above use the same request ID but have separate receipts.
    let paired = |pairing: &str, propose, body: Value| {
        rig.later(5 * SEC);
        let mut env = rig.env();
        let mut tools = MemberTools {
            env: &mut env,
            session: rig.session("helper"),
            synced_ms: None,
            agent: None, hears: false,
        };
        let request = colophon_core::gateway::GatewayCall {
            call: 1,
            from: colophon_core::gateway::Paired {
                id: pairing.into(),
                name: "Chat".into(),
                allowed: colophon_core::gateway::Allowed { propose, save: vec!["reading.books".into()] },
            },
            body: serde_json::to_vec(&body).unwrap(),
        };
        colophon_cli::relay::answer_call(&mut tools, &request, None).unwrap()
    };
    let list = paired(
        "a",
        true,
        json!({"jsonrpc": "2.0", "id": 9, "method": "tools/list"}),
    );
    let add = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "reading_books__addBook")
        .unwrap();
    assert_eq!(add["_meta"]["colophon/effect"], "propose");
    let suggest = |pairing: &str, propose, input| {
        paired(pairing, propose, call(10, input, "mcp-1"))["result"]["structuredContent"].clone()
    };
    let emma = json!({"id": "b2", "title": "Emma", "creator": "Jane Austen"});
    let contacts = rig.sent.borrow().len();
    assert_eq!(suggest("a", false, emma.clone())["reason"], "outOfScope");
    assert_eq!(rig.sent.borrow().len(), contacts);
    let a = suggest("a", true, emma.clone());
    assert_eq!(a["result"]["effect"], "proposed", "{a}");
    assert_eq!(a["published"], true);
    assert_eq!(suggest("a", false, emma.clone())["reason"], "outOfScope");
    assert_eq!(suggest("a", true, emma.clone()), a);
    assert_eq!(suggest("a", true, book)["reason"], "conflict");
    let b = suggest("b", true, emma);
    assert_eq!(b["result"]["effect"], "proposed", "{b}");
    assert_ne!(a["result"]["proposal"], b["result"]["proposal"]);
    assert_eq!(rig.home_ops().len(), 3);
    let books = rig.ok(&["--as", "helper", "query", "books"]).to_string();
    assert!(books.contains("Dune") && !books.contains("Emma"), "{books}");

    // A key that may write can hold back and only suggest.
    rig.later(5 * SEC);
    let persuasion = json!({"id": "b3", "title": "Persuasion", "creator": "Jane Austen"}).to_string();
    let c = rig.ok(&["--as", "helper", "call", "reading.books__addBook", "--input", &persuasion, "--propose"]);
    assert_eq!(c["result"]["effect"], "proposed", "{c}");
    let books = rig.ok(&["--as", "helper", "query", "books"]).to_string();
    assert!(!books.contains("Persuasion"), "{books}");
}

#[test]
fn a_reading_history_imports_once_and_never_overwrites() {
    let rig = Rig::new();
    rig.joined("helper", "write");
    let csv = rig.root.join("history.csv");
    std::fs::write(
        &csv,
        "index,Title,Author,Format,Status,Ownership,Added date,Started date,Finished date,Archived\n\
         1,Synthetic Classic,Writer A,Paperback,Read in 2019,Owned,2018-01-02,,,\n\
         2,合成之書,Writer B,Kindle,Reading,Owned,,2026-11-01,,\n\
         3,Das synthetische Buch,Writer C,,At Hand,,,,,\n\
         4,A list,,,Reading Lists,,,,,\n\
         5,\"Two\nlines\",Writer D,,Parking Lot,,,not a date,,TRUE\n",
    )
    .unwrap();
    let path = csv.to_str().unwrap();

    // A dry run reports and writes nothing.
    rig.later(5 * SEC);
    let dry = rig.ok(&["import", "books", path, "--dry-run"]);
    assert_eq!(dry["books"]["added"], 4, "{dry}");
    assert_eq!(dry["holdings"]["set"], 3, "At Hand is a place: a holding");
    assert_eq!(dry["books"]["yearOrMonthOnlyFinishes"], 1);
    let reasons: Vec<&str> = dry["issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["reason"].as_str().unwrap())
        .collect();
    assert_eq!(reasons, ["readingListNotABook", "unreadableDateLeftOut"]);
    let empty = rig.ok(&["call", "books", "--input", "{}"]);
    assert_eq!(empty["result"]["value"]["value"]["total"], 0);

    // The import writes books, plans and holdings, and publishes them.
    rig.later(5 * SEC);
    let first = rig.ok(&["import", "books", path]);
    assert_eq!(first["books"]["added"], 4, "{first}");
    assert_eq!(first["plans"]["set"], 3, "At Hand sets a place, not a plan");
    assert_eq!(first["published"], true);
    let book = rig.ok(&["call", "book", "--input", r#"{"id":"booklist:1"}"#]);
    let book = &book["result"]["value"]["value"];
    assert_eq!(book["currentReading"]["status"], "finished");
    assert_eq!(
        book["currentReading"]["finished"], "2019",
        "a year-only finish stays a year"
    );
    assert_eq!(
        book["holding"],
        json!({"ownership":"owned","format":"print"})
    );
    assert_eq!(
        book["extensions"]["source"]["Added date"], "2018-01-02",
        "{book}"
    );

    // The person changes a plan; a second import adds nothing and leaves the change alone.
    rig.later(5 * SEC);
    let change = [
        "call",
        "setPlan",
        "--input",
        r#"{"id":"booklist:3","status":"reading"}"#,
        "--request-id",
        "import:outside",
    ];
    let receipt = rig.ok(&change);
    let prior = rig.ledger_on_disk("helper");
    assert_eq!(prior.len(), 1);
    rig.later(5 * SEC);
    let again = rig.ok(&["import", "books", path]);
    assert_eq!(again["books"]["added"], 0, "{again}");
    assert_eq!(again["books"]["unchanged"], 4);
    assert_eq!(again["plans"]["set"], 0);
    assert_eq!(again["holdings"]["set"], 0);
    let edited = rig.ok(&["call", "book", "--input", r#"{"id":"booklist:3"}"#]);
    let edited = &edited["result"]["value"]["value"];
    assert_eq!(edited["currentReading"]["status"], "reading");
    assert_eq!(
        edited["holding"],
        json!({"ownership":"owned","place":"atHand"})
    );
    let all = rig.ok(&["call", "books", "--input", "{}"]);
    assert_eq!(all["result"]["value"]["value"]["total"], 4);

    // A saved wish-list page: a book already here (another edition) is matched, not added
    // again, and keeps its plan; a new book comes in as Want to Read; a cable is left out.
    let page = rig.root.join("wishlist.html");
    std::fs::write(
        &page,
        r#"<li><a id="itemName_I1" title="Synthetic Classic: A Novel" href="/dp/B000000001/">x</a>
<span id="item-byline-I1">by Writer A (Kindle Edition)</span></li>
<li><a id="itemName_I2" title="Another Synthetic Book" href="/dp/B000000002/">x</a>
<span id="item-byline-I2">by Writer E (Paperback)</span>
<span id="itemAddedDate_I2">Item added December 1, 2026</span></li>
<li><a id="itemName_I3" title="Cable" href="/dp/B000000003/">x</a><span id="item-byline-I3"></span></li>"#,
    )
    .unwrap();
    rig.later(5 * SEC);
    let wish = rig.ok(&["import", "books", page.to_str().unwrap()]);
    assert_eq!(wish["source"]["format"], "amazon-wishlist-html", "{wish}");
    assert_eq!(wish["books"]["added"], 1);
    assert_eq!(rig.ledger_on_disk("helper"), prior);
    assert_eq!(rig.ok(&change), receipt);
    assert_eq!(wish["books"]["matched"], 1);
    assert_eq!(wish["matched"][0]["inLibrary"], "booklist:1");
    assert_eq!(wish["issues"][0]["reason"], "notABookLeftOut");
    let kept = rig.ok(&["call", "book", "--input", r#"{"id":"booklist:1"}"#]);
    assert_eq!(kept["result"]["value"]["value"]["currentReading"]["status"], "finished");
    let new = rig.ok(&["call", "book", "--input", r#"{"id":"amazon:B000000002"}"#]);
    let new = &new["result"]["value"]["value"];
    assert_eq!(new["currentReading"]["status"], "wantToRead", "{new}");
    assert_eq!(new["extensions"]["source"]["added"], "December 1, 2026");
}

#[test]
fn a_waiting_agent_gets_a_server_that_says_what_it_waits_for() {
    let rig = Rig::new();
    let join = [
        "join", BASE, "--accept-unpinned", "--label", "Assistant", "--ask",
        "reading.books:write", "--as", "helper",
    ];
    let r = rig.cli(&join).unwrap();
    let request = r.value["request"].as_str().unwrap().to_string();
    let session = |rig: &Rig| -> Vec<Value> {
        let input = [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                   "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "journey", "version": "1"}}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                   "params": {"name": "library_status", "arguments": {}}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                   "params": {"name": "reading.books__addBook", "arguments": {"id": "b1", "title": "Dune"}}}),
        ]
        .iter()
        .map(|v| v.to_string() + "\n")
        .collect::<String>();
        let mut out = Vec::new();
        let mut env = rig.env();
        colophon_cli::mcp::serve(&mut env, Some("helper"), std::io::Cursor::new(input), &mut out).unwrap();
        String::from_utf8(out).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    };
    // Waiting: the server answers, lists only the status, and says where to approve.
    let waiting = session(&rig);
    let names: Vec<&str> = waiting[1]["result"]["tools"].as_array().unwrap().iter()
        .filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(names, ["library_status"]);
    let status = &waiting[2]["result"]["structuredContent"];
    assert_eq!(status["state"], "awaitingApproval", "{status}");
    assert!(status["detail"].as_str().unwrap().contains("Give an App or Agent Access"), "{status}");
    assert!(status["request"].is_string());
    assert_eq!(waiting[3]["result"]["isError"], true);
    assert_eq!(waiting[3]["result"]["structuredContent"]["reason"], "awaitingApproval");
    // Let in: the same server command now serves the member's tools and its status.
    rig.later(30 * SEC);
    rig.approve(&request, "write");
    rig.later(5 * SEC);
    let open = session(&rig);
    let names: Vec<&str> = open[1]["result"]["tools"].as_array().unwrap().iter()
        .filter_map(|t| t["name"].as_str()).collect();
    assert!(names.contains(&"reading.books__addBook") && names.contains(&"library_changes"), "{names:?}");
    assert_eq!(open[2]["result"]["structuredContent"]["state"], "joined", "{}", open[2]);
}
