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
        .contains("Copy library: the home's head is ahead"));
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
    assert_eq!(
        rig.agent_ok(&["status"])["members"][0]["state"],
        "awaitingApproval"
    );
    let copied = rig.agent_ok(&["copy", "--from", "reader"]);
    assert!(copied["counts"]["notes"].is_object(), "{copied}");
}

#[test]
fn an_owner_creates_an_account_approves_an_agent_and_reads_what_it_wrote() {
    let rig = Rig::new();

    // 1. Create: the invite names the slot the door provisioned and the head after the first
    //    upload.
    let base = format!("{ORIGIN}/v1/libraries/{SLOT}");
    let invite = rig.owner_ok(&["create", "--home", &base, "--namespaces", "reading.books"]);
    assert_eq!(invite["home"], base);
    assert_eq!(invite["namespaces"], json!(["reading.books"]));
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

    // 3. The owner cannot grant an unrequested namespace or skip confirmation.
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
        "--as",
        "suggester",
    ];
    let r = rig.agent(&join2).unwrap();
    assert_eq!(r.exit, 3);
    let request = r.value["request"].as_str().unwrap().to_string();
    // The grant is capped at the proposal access the agent asked for.
    let capped = rig.owner_ok(&["approve", &request, "--write", "reading.books", "--yes"]);
    assert_eq!(capped["granted"]["records"], r.value["terms"]["records"]);
    assert_eq!(capped["granted"]["records"][0]["access"], "propose");
    rig.agent_ok(&join2);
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
}

#[test]
fn combine_creates_the_kept_library_and_closes_in_one_run() {
    let rig = Rig::at(LOOPBACK_ORIGIN);
    let cli = |argv: &[&str]| {
        rig.clock.set(rig.clock.get() + 5 * SEC);
        let mut env = rig.env(&rig.owner_root);
        let args = args::parse(&strs(argv)).unwrap();
        colophon_cli::commands::run(&mut env, &args)
            .unwrap_or_else(|error| {
                let world = rig.world.borrow();
                let homes = world.sims.values().map(|sim| (
                    &sim.account, sim.head_seq(), sim.files.keys().filter(|path| path.starts_with("ops/")).count(),
                    &sim.requests[sim.requests.len().saturating_sub(25)..],
                )).collect::<Vec<_>>();
                panic!("{argv:?}: {error}; diagnostics {:?}; homes {homes:?}", rig.diag.borrow())
            })
            .value
    };
    let made = cli(&["create", "--home", LOOPBACK_ORIGIN, "--namespaces", "notes", "--expires", "1m"]);
    let left_expiry = rig.clock.get() + 60 * SEC;
    assert_eq!(made["expiresAt"], format_date(left_expiry));
    let left = made["account"].as_str().unwrap();
    let device = format!("{left}/device");
    assert_eq!(cli(&["--as", &device, "write", "notes", "createNotebook",
        r#"{"id":"one","title":"One"}"#])["published"], true);
    let plan = cli(&["combine", "--from", left, "--into-new", "--dry-run"]);
    assert_eq!(plan["operations"]["notes"]["createNotebook"], 1);
    assert_eq!(rig.world.borrow().provisioned.len(), 1);
    let source_home = made["home"].as_str().unwrap();
    let before_close = rig.world.borrow().sims[source_home].head_seq();
    let combined = cli(&["combine", "--from", left, "--into-new", "--label", "Kept", "--expires", "1d"]);
    let world = rig.world.borrow();
    let state = |base: &str| {
        let objects = Objects { entries: world.sims[base].entries.values().cloned().collect(), ..Objects::default() };
        colophon_core::v05::history::verify_history(&objects, &Default::default(), rig.clock.get()).state.unwrap()
    };
    let source = state(source_home);
    assert!(source.is_closed_test_copy());
    assert!(!source.vault_retiring());
    assert!(!source.keyring().slots.is_empty());
    assert!(!source.test_copy_expired(left_expiry - 1));
    assert!(source.test_copy_expired(left_expiry));
    let destination = state(combined["combinedInto"]["address"].as_str().unwrap().trim_end_matches('/'));
    assert!(destination.test_copy_expiry().is_some());
    drop(world);
    assert_eq!(rig.world.borrow().sims[source_home].head_seq(), before_close + 2);
    let kept = combined["combinedInto"]["into"].as_str().unwrap();
    assert_ne!(kept, left);
    let member = format!("{kept}/device");
    let read = cli(&["--as", &member, "read", "notes", "notebooks"]);
    assert!(read.to_string().contains("One"), "{read}");
    let args = args::parse(&strs(&["--as", &device, "write", "notes", "createNotebook",
        r#"{"id":"closed","title":"Closed"}"#])).unwrap();
    let refusal = colophon_cli::commands::run(&mut rig.env(&rig.owner_root), &args)
        .expect_err("the local source device must refuse a write after close");
    assert_eq!(refusal.reason(), "notGranted");
    assert_eq!(cli(&["combine", "--from", left, "--into", &member])["combinedInto"],
        combined["combinedInto"]);
}
