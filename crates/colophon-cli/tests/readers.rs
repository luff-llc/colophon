//! Who follows a library, as the CLI shows and uses it: `members` says when each was last seen,
//! a change that some can't read asks first, and a computer that can't follow says so. In
//! process, against the core's simulated home, which is made to answer as a home that keeps
//! readers does (`Colophon-Reads` on every answer, and `GET /readers`). Nothing touches a network.
#![allow(clippy::unwrap_used, clippy::cloned_ref_to_slice_refs)]
#[path = "../../colophon-core/tests/v05_engine_support/mod.rs"]
mod support;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_cli::commands::{run, Reply};
use colophon_cli::dir::{MemberDir, Replica};
use colophon_cli::error::{CliError, CliResult, EXIT_REFUSED, EXIT_TRANSPORT};
use colophon_cli::host::Env;
use colophon_cli::mcp::{MemberTools, Server};
use colophon_cli::state::{KeyFile, MemberFile};
use colophon_cli::transport::{HttpRequest, Transport};
use colophon_core::v05::account::{request_info, LawChange};
use colophon_core::v05::encoding::{canonical, digest};
use colophon_core::v05::engine::exchange::{Method, Request, Response};
use colophon_core::v05::readers::READS;
use colophon_core::v05::write::format_date;
use colophon_law::Validator;
use serde_json::{json, Value};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use support::*;

const NS: &str = "reading.books";
const BASE: &str = "https://home.example";
const OTHER: &str = "https://other.example";

struct World {
    f: Fixture,
    sim: SimHome,
    /// The rows of a home that keeps readers.
    readers: Option<Vec<Value>>,
    /// The home names its newest entry and never hands it over.
    withholds: bool,
    down: bool,
    /// What the home says it reads, in every answer; none for a home from before it said so.
    reads: Option<String>,
    /// The same of a home the library doesn't have yet, and what was sent there.
    other: Option<String>,
    sent: Vec<String>,
    /// What callers said of themselves in `Colophon-Reads`.
    named: Vec<String>,
    /// Done once, when the next change of the library reaches the home.
    at_a_change: Option<Box<dyn FnOnce()>>,
}

struct SimTransport(Rc<RefCell<World>>, Rc<Cell<i64>>);
impl Transport for SimTransport {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        let w = &mut *self.0.borrow_mut();
        if w.down {
            return Err("no route".into());
        }
        if req.method == Method::Post && req.url.ends_with("/authority") {
            if let Some(then) = w.at_a_change.take() {
                then();
            }
        }
        w.named.extend(req.headers.iter().filter(|(k, _)| k == "Colophon-Reads").map(|(_, v)| v.clone()));
        let says = |reads: Option<&str>| reads.map(|r| ("Colophon-Reads".to_owned(), r.to_owned()));
        if req.url.starts_with(OTHER) {
            w.sent.push(format!("{:?} {}", req.method, req.url));
            return Ok(Response { status: 404, headers: says(w.other.as_deref()).into_iter().collect(), body: Vec::new() });
        }
        let path = req.url.strip_prefix(BASE).unwrap();
        if let (Some(rows), "/readers") = (&w.readers, path) {
            let body = json!({"since": T0, "readers": rows}).to_string().into_bytes();
            return Ok(Response { status: 200, headers: Vec::new(), body });
        }
        let r = Request {
            ticket: 0,
            home: String::new(),
            method: req.method,
            url: req.url.clone(),
            headers: req.headers.clone(),
            body: req.body.clone(),
        };
        let newest = w.sim.head_seq();
        let kept = (w.withholds && req.method == Method::Get && path.starts_with("/authority"))
            .then(|| w.sim.entries.remove(&newest).unwrap());
        let mut response = w.sim.call(&w.f.host, &r, self.1.get());
        if let Some(entry) = kept {
            w.sim.entries.insert(newest, entry);
        }
        response.headers.extend(says(w.reads.as_deref()));
        Ok(response)
    }
}

struct Rig {
    world: Rc<RefCell<World>>,
    clock: Rc<Cell<i64>>,
    diag: Rc<RefCell<Vec<String>>>,
    root: std::path::PathBuf,
}
impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Rig {
    /// A library at a home, with its key kept on this computer as `owner`.
    fn new() -> Self {
        Self::of(|_| ())
    }
    /// The same, once `changed`.
    fn of(changed: impl FnOnce(&mut Fixture)) -> Self {
        let mut f = create(&[NS]);
        let home = appoint_home(&mut f);
        changed(&mut f);
        let now = f.account.now_ms() + 60 * SEC;
        f.account.advance(now).unwrap();
        let mut sim = SimHome::new(&f, &home, BASE, now);
        sim.require_calls = true;
        let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..8]);
        let root = std::env::temp_dir().join(format!("colophon-cli-readers-{tag}"));
        let account = f.account.id().as_str().to_owned();
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let dir = MemberDir::new(&root, &account, "owner").unwrap();
        let entries: Vec<_> =
            sim.entries.iter().map(|(seq, e)| (format!("authority/{seq:08}.json"), e.clone())).collect();
        Replica::open(&dir).unwrap().store(&entries).unwrap();
        KeyFile { seed: zeroize::Zeroizing::new([10; 32]), ..KeyFile::generate().unwrap() }.create(&dir).unwrap();
        let head = f.account.head();
        MemberFile {
            pinned: true,
            controller: true,
            joined: true,
            namespaces: vec![NS.into()],
            ..MemberFile::new("owner", &account, BASE, (head.0, &head.1), "Mac", &f.d, json!({}), &[], now)
        }
        .store(&dir)
        .unwrap();
        let world = World { f, sim, readers: None, withholds: false, down: false, named: Vec::new(),
            reads: Some(READS.to_string()), other: None, sent: Vec::new(), at_a_change: None };
        Self {
            world: Rc::new(RefCell::new(world)),
            clock: Rc::new(Cell::new(now)),
            diag: Rc::default(),
            root,
        }
    }
    fn env(&self) -> Env {
        let (clock, tick, diag) = (self.clock.clone(), self.clock.clone(), self.diag.clone());
        Env {
            root: self.root.clone(),
            transport: Box::new(SimTransport(self.world.clone(), self.clock.clone())),
            clock: Box::new(move || clock.get()),
            sleep: Box::new(move |ms| tick.set(tick.get() + ms as i64)),
            diag: Box::new(move |l| diag.borrow_mut().push(l.to_string())),
            confirm: None,
            answer: None,
            touch: Box::new(colophon_cli::touch::ThisComputer::default()),
        }
    }
    fn with(&self, env: &mut Env, argv: &[&str]) -> CliResult<Reply> {
        self.clock.set(self.clock.get() + 5 * SEC);
        run(env, &colophon_cli::args::parse(&argv.iter().map(|s| s.to_string()).collect::<Vec<_>>())?)
    }
    fn cli(&self, argv: &[&str]) -> CliResult<Reply> {
        self.with(&mut self.env(), argv)
    }
    fn ok(&self, argv: &[&str]) -> Reply {
        self.cli(argv).unwrap_or_else(|e| panic!("{argv:?}: {e}; {:?}", self.diag.borrow()))
    }
    /// An agent let in by the library's key on another device: its member ID.
    fn joined(&self) -> String {
        let join = [
            "join", BASE, "--accept-unpinned", "--label", "Assistant", "--ask", "reading.books:write", "--as", "helper",
        ];
        let asked = self.cli(&join).unwrap().value;
        let raw = STANDARD.decode(asked["request"].as_str().unwrap()).unwrap();
        {
            let now = self.clock.get();
            let w = &mut *self.world.borrow_mut();
            w.f.account.advance(now).unwrap();
            let req = request_info(&raw).unwrap();
            let pairing = paired_on(&w.f.account, &req);
            let terms = json!({"records": req.terms["records"], "expires": format_date(now + 7 * 24 * HOUR)});
            let seed = w.f.host.fresh();
            let action = w.f.account.begin_approve(&raw, terms, &[w.f.d.clone()], seed, pairing).unwrap();
            let done = support::run(&mut w.f.account, &w.f.host, action);
            let entries: Vec<Value> =
                done.entries.iter().map(|(_, e)| serde_json::from_slice(e).unwrap()).collect();
            let upload = Request {
                ticket: 0,
                home: String::new(),
                method: Method::Post,
                url: format!("{BASE}/authority"),
                headers: Vec::new(),
                body: json!({ "entries": entries }).to_string().into_bytes(),
            };
            assert_eq!(w.sim.call(&w.f.host, &upload, now).status, 200);
        }
        self.ok(&join);
        asked["memberId"].as_str().unwrap().to_owned()
    }
    fn head(&self) -> u64 {
        self.world.borrow().sim.head_seq()
    }
    /// The helper as its home noted it: `reads` 0 is a version from before anyone said so.
    fn note(&self, member: &str, seq: u64, behind_since: Option<i64>) {
        let mut row = json!({"signer": format!("member:{member}"), "app": "Reader", "version": "1.0",
                             "reads": 0, "seq": seq, "at": self.clock.get()});
        if let Some(at) = behind_since {
            row["behindSince"] = json!(at);
        }
        self.world.borrow_mut().readers = Some(vec![row]);
    }
}

fn row<'a>(members: &'a Reply, id: &str) -> (&'a Value, &'a str) {
    let row = members.value["members"].as_array().unwrap().iter().find(|m| m["member"]["id"] == id).unwrap();
    let line = members.text.as_ref().unwrap().lines().find(|l| l.contains("Assistant")).unwrap();
    (row, line)
}

#[test]
fn a_change_some_cannot_read_lists_them_and_waits_for_a_yes() {
    before_v1();
    let rig = Rig::new();
    let helper = rig.joined();
    // A home that keeps no readers: nothing is said about anyone.
    let members = rig.ok(&["--as", "owner", "members"]);
    let (seen, line) = row(&members, &helper);
    assert!(seen["seen"].is_null() && !line.contains("last seen"), "{line}");

    rig.note(&helper, rig.head(), None);
    let members = rig.ok(&["--as", "owner", "members"]);
    let (seen, line) = row(&members, &helper);
    assert_eq!(seen["seen"][0]["version"], "1.0", "{seen}");
    assert_eq!(seen["seen"][0]["follows"], "current");
    assert!(line.contains("last seen ") && line.contains("(Reader 1.0)"), "{line}");
    assert!(rig.world.borrow().named.iter().any(|n| n.starts_with(&format!("{READS}; colophon CLI/"))));

    // A link is one of the entries a version from before 1.0 can't read.
    let account = rig.world.borrow().f.account.id().as_str().to_owned();
    let proof = rig.ok(&["--as", "owner", "members", "link", &helper, "--project", &account]);
    let proof = proof.value["proof"].as_str().unwrap().to_owned();
    let link = ["--as", "owner", "members", "link", &helper, "--proof", &proof];
    let head = rig.head();
    let refused = rig.cli(&link).unwrap_err();
    assert_eq!((refused.reason(), refused.exit_code()), ("leavesBehind", EXIT_REFUSED), "{refused}");
    assert!(refused.detail().contains("\"Assistant\" (Reader 1.0, last seen "), "{refused}");
    assert!(refused.detail().contains("--leave-behind"));
    assert_eq!(refused.to_json()["leavesBehind"][0]["id"], helper);
    assert_eq!(rig.head(), head, "nothing reached the home");

    // On a terminal the person sees the same list and is asked; no leaves the library as it was.
    let asked = Rc::new(RefCell::new(Vec::new()));
    let mut env = rig.env();
    let heard = asked.clone();
    env.confirm = Some(Rc::new(RefCell::new(move |q: &str| {
        heard.borrow_mut().push(q.to_owned());
        false
    })));
    assert_eq!(rig.with(&mut env, &link).unwrap_err().reason(), "leavesBehind");
    assert_eq!(asked.borrow().len(), 1);
    assert!(asked.borrow()[0].contains("Reader 1.0") && asked.borrow()[0].contains("[y/N]"));
    rig.ok(&["--as", "owner", "sync"]);
    assert_eq!(rig.head(), head, "and nothing waited here to be sent");

    // The flag is for commands that change something a person asked for.
    for command in ["members", "sync", "mcp", "status"] {
        assert!(matches!(rig.cli(&[command, "--leave-behind"]), Err(CliError::Usage(_))), "{command}");
    }
    let mut chosen = link.to_vec();
    chosen.push("--leave-behind");
    let done = rig.ok(&chosen);
    assert_eq!(done.value["leavesBehind"][0]["app"], "Reader", "{}", done.value);
    assert_eq!(rig.head(), head + 1);

    rig.note(&helper, head, Some(rig.clock.get()));
    let members = rig.ok(&["--as", "owner", "members"]);
    let (seen, line) = row(&members, &helper);
    assert_eq!(seen["seen"][0]["follows"], "needsUpdate", "{seen}");
    assert!(line.contains(", needs a newer version since "), "{line}");
}

#[test]
fn a_change_the_home_cannot_read_waits_for_its_update() {
    before_v1();
    let rig = Rig::new();
    let helper = rig.joined();
    rig.world.borrow_mut().reads = Some("1".into());
    let account = rig.world.borrow().f.account.id().as_str().to_owned();
    let proof = rig.ok(&["--as", "owner", "members", "link", &helper, "--project", &account]);
    let proof = proof.value["proof"].as_str().unwrap().to_owned();
    let head = rig.head();
    // No choice passes it.
    let link = ["--as", "owner", "members", "link", &helper, "--proof", &proof, "--leave-behind"];
    let refused = rig.cli(&link).unwrap_err();
    assert_eq!((refused.reason(), refused.exit_code()), ("homeNeedsUpdate", EXIT_REFUSED), "{refused}");
    assert!(refused.detail().starts_with(&format!("This home needs an update first: {BASE}")), "{refused}");
    rig.ok(&["--as", "owner", "sync"]);
    assert_eq!(rig.head(), head, "nothing was kept to be sent later");
    // The answer is a hint: everything else goes on, and the updated home takes the change.
    rig.world.borrow_mut().reads = Some(READS.to_string());
    rig.ok(&["--as", "owner", "sync"]);
    rig.ok(&link);
    assert_eq!(rig.head(), head + 1);
}

/// The phone, in a library whose home has a version from before 0.7 and holds nothing too new for it.
fn phone_at_an_old_home(changed: impl FnOnce(&mut Fixture)) -> (Rig, String) {
    before_v1();
    let mut phone = String::new();
    let rig = Rig::of(|f| {
        phone = f.host.identity(31);
        let terms = || terms_for(&[(NS, "write")]);
        admit(f, &phone, "Phone", "device", terms(), terms());
        changed(f);
    });
    rig.world.borrow_mut().reads = Some("0".into());
    (rig, phone)
}

#[test]
fn a_removal_an_old_home_cannot_read_names_the_flag_that_passes_it() {
    let (rig, phone) = phone_at_an_old_home(|_| ());
    let head = rig.head();
    let refused = rig.cli(&["--as", "owner", "revoke", &phone]).unwrap_err();
    assert_eq!((refused.reason(), refused.exit_code()), ("leavesBehind", EXIT_REFUSED), "{refused}");
    assert!(refused.detail().contains("needn't wait for a home"), "{refused}");
    assert!(refused.detail().contains("run it again with --leave-behind"), "{refused}");
    assert_eq!(refused.to_json()["leavesBehind"].as_array().unwrap().len(), 1);
    assert_eq!(rig.head(), head);
    rig.ok(&["--as", "owner", "revoke", &phone, "--leave-behind"]);
    assert!(rig.head() > head);
}

/// Two owners decide together: the first signature isn't given either for what the home can't read.
#[test]
fn a_change_for_two_owners_waits_for_the_home_before_the_first_signs() {
    let (rig, phone) = phone_at_an_old_home(|f| {
        let (me, world) = f.account.law_world();
        let mut law = world.law(&me).unwrap().clone();
        let two = Validator::AtLeast(2, vec![Validator::Key(f.d.clone()), Validator::Key(f.p.clone())]);
        (law.sensitive, law.amend) = (two.clone(), two);
        let evidence = f.account.begin_law_evidence(LawChange::Amend(law), vec![], &[f.d.clone()]).unwrap();
        support::run(&mut f.account, &f.host, evidence);
    });
    let account = rig.world.borrow().f.account.id().as_str().to_owned();
    let proof = rig.ok(&["--as", "owner", "members", "link", &phone, "--project", &account]);
    let link = ["--as", "owner", "members", "link", &phone, "--proof", proof.value["proof"].as_str().unwrap(), "--leave-behind"];
    let refused = rig.cli(&link).unwrap_err();
    assert_eq!(refused.reason(), "homeNeedsUpdate", "{refused}");
    // Once the home is updated it comes to who else has to sign.
    rig.world.borrow_mut().reads = Some(READS.to_string());
    let asked = rig.cli(&link).unwrap_err();
    assert_eq!(asked.reason(), "needsOwner", "{asked}");
}

#[test]
fn an_old_home_gets_no_library() {
    let rig = Rig::new();
    let head = rig.head();
    let empty = rig.root.join("new");
    let enough = format!("{READS}; colophon-home/1.0");
    let answers = |says: Option<&str>| {
        let w = &mut *rig.world.borrow_mut();
        (w.other, w.sent) = (says.map(str::to_owned), Vec::new());
    };
    for says in [None, Some("2")] {
        answers(says);
        let made = rig.with(&mut Env { root: empty.clone(), ..rig.env() }, &["create", "--home", OTHER]).unwrap_err();
        assert_eq!(made.reason(), "homeNeedsUpdate", "{made}");
        assert!(!empty.exists(), "nothing was made");
        let added = rig.cli(&["--as", "owner", "home", "add", OTHER]).unwrap_err();
        assert_eq!(added.reason(), "homeNeedsUpdate", "{added}");
        assert_eq!(rig.head(), head);
        let sent = rig.world.borrow().sent.clone();
        assert!(sent.len() == 2 && sent.iter().all(|r| r.starts_with("Get ") && r.ends_with("/head")), "{sent:?}");
    }
    // One that reads enough is asked for a place next, though it has none.
    answers(Some(&enough));
    let added = rig.cli(&["--as", "owner", "home", "add", OTHER]).unwrap_err();
    assert_ne!(added.reason(), "homeNeedsUpdate", "{added}");
    assert!(rig.world.borrow().sent[1].ends_with("/v1/provision"));
}

#[test]
fn a_member_that_stopped_following_is_named_with_its_day() {
    let rig = Rig::new();
    let helper = rig.joined();
    let behind = rig.head() - 1;
    rig.note(&helper, behind, Some(rig.clock.get() - 2 * HOUR));
    let members = rig.ok(&["--as", "owner", "members"]);
    let (seen, line) = row(&members, &helper);
    assert_eq!(seen["seen"][0]["follows"], "stuck", "{seen}");
    assert!(line.contains(", stopped following on "), "{line}");
    // One that merely hasn't called has its date and no warning.
    rig.note(&helper, behind, None);
    let members = rig.ok(&["--as", "owner", "members"]);
    let (seen, line) = row(&members, &helper);
    assert_eq!(seen["seen"][0]["follows"], "away");
    assert!(line.contains("last seen ") && !line.contains("stopped"), "{line}");
    // A library's key is shown the same way.
    let me = rig.world.borrow().f.d.clone();
    rig.world.borrow_mut().readers.as_mut().unwrap()[0]["signer"] = json!(format!("controller:{me}"));
    let keys = rig.ok(&["--as", "owner", "keys"]);
    let mac = keys.value["keys"].as_array().unwrap().iter().find(|k| k["key"] == me.as_str()).unwrap();
    assert_eq!(mac["seen"][0]["app"], "Reader", "{mac}");
}

#[test]
fn a_computer_that_cannot_follow_says_so_and_still_reads_its_copy() {
    let rig = Rig::new();
    rig.joined();
    rig.ok(&["--as", "helper", "call", "addBook", "--input", r#"{"id":"b1","title":"Emma","creator":"Austen"}"#]);

    // A home that isn't reached is only that.
    rig.world.borrow_mut().down = true;
    let away = rig.cli(&["--as", "helper", "sync"]).unwrap_err();
    assert_eq!((away.reason(), away.exit_code()), ("transport", EXIT_TRANSPORT));
    rig.world.borrow_mut().down = false;
    assert!(rig.ok(&["status"]).value["members"].to_string().contains("\"notFollowingSinceMs\":null"));

    // The library moves on by an entry this version gets no further with.
    let account = rig.world.borrow().f.account.id().as_str().to_owned();
    let helper = rig.ok(&["status"]).value["members"].as_array().unwrap().iter()
        .find(|m| m["member"] == "helper").unwrap()["memberId"].as_str().unwrap().to_owned();
    let proof = rig.ok(&["--as", "owner", "members", "link", &helper, "--project", &account]);
    rig.ok(&["--as", "owner", "members", "link", &helper, "--proof", proof.value["proof"].as_str().unwrap()]);
    // Made on another computer: a key's own change holds at once for its devices here.
    let owner = MemberDir::new(&rig.root, &account, "owner").unwrap().path;
    std::fs::remove_dir_all(owner).unwrap();
    rig.world.borrow_mut().withholds = true;
    // A home that only keeps it back is a home at fault, however long: nothing says this app is old.
    for _ in 0..3 {
        let e = rig.cli(&["--as", "helper", "sync"]).unwrap_err();
        assert_eq!(e.reason(), "unavailable", "{e}");
        assert!(rig.ok(&["status"]).value["members"].to_string().contains("\"notFollowingSinceMs\":null"));
        rig.clock.set(rig.clock.get() + HOUR);
    }
    rig.world.borrow_mut().withholds = false;
    rig.ok(&["--as", "helper", "sync"]);

    // The library's key signs one that this version can't read, and the home hands it over.
    {
        let w = &mut *rig.world.borrow_mut();
        let seq = w.sim.head_seq();
        let newest: Value = serde_json::from_slice(&w.sim.entries[&seq]).unwrap();
        let previous = STANDARD.decode(newest["body"].as_str().unwrap()).unwrap();
        let marker = serde_json::from_slice::<Value>(&previous).unwrap()["protocol"].clone();
        let previous = digest(&previous);
        let body = json!({"protocol": marker, "kind": "rekey", "later": true, "seq": seq + 1,
                          "previous": previous, "issued": format_date(rig.clock.get()), "by": w.f.d});
        let body = canonical(&body).unwrap();
        let signature = STANDARD.encode(w.f.host.ids[&w.f.d].sign(&body));
        let entry = canonical(&json!({"body": STANDARD.encode(&body), "signature": signature})).unwrap();
        w.sim.entries.insert(seq + 1, entry);
    }
    let since = rig.clock.get();
    let e = rig.cli(&["--as", "helper", "sync"]).unwrap_err();
    assert_eq!((e.reason(), e.exit_code()), ("cannotFollow", EXIT_REFUSED), "{e}");
    assert!(e.detail().contains("can't read what a newer version wrote") && e.detail().contains("Install the newest"));
    assert_eq!(e.to_json()["since"], format_date(since + 5 * SEC));
    assert!(e.to_json()["asOf"].is_string());
    let status = rig.ok(&["status"]);
    assert!(status.text.unwrap().contains("can't read what a newer version wrote"), "{}", status.value);

    // Over MCP: the copy here still answers, marked; a write is refused with the same words.
    rig.diag.borrow_mut().clear();
    let mut env = rig.env();
    let dir = MemberDir::new(&rig.root, &account, "helper").unwrap();
    let session = colophon_cli::host::Session::open(&env, dir).unwrap();
    let mut server = Server::new(MemberTools { env: &mut env, session, synced_ms: None, agent: None, hears: false });
    let hello = json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                       "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                  "clientInfo": {"name": "readers", "version": "1"}}});
    server.handle(hello.to_string().as_bytes()).unwrap();
    let mut call = |tool: &str, input: Value| {
        let message = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                             "params": {"name": tool, "arguments": input}});
        let answer = server.handle(message.to_string().as_bytes()).unwrap();
        assert!(answer["error"].is_null(), "{answer}");
        answer["result"].clone()
    };
    for _ in 0..2 {
        let read = call("reading.books__books", json!({}));
        assert_eq!(read["isError"], false, "{read}");
        let value = &read["structuredContent"];
        assert!(value.to_string().contains("Emma"));
        assert_eq!(value["notFollowing"]["reason"], "cannotFollow", "{value}");
        assert!(value["notFollowing"]["asOf"].is_string());
    }
    let write = call("reading.books__addBook", json!({"id": "b2", "title": "Persuasion", "creator": "Austen"}));
    assert_eq!(write["isError"], true, "{write}");
    assert_eq!(write["structuredContent"]["reason"], "cannotFollow", "{write}");
    let said = rig.diag.borrow().iter().filter(|l| l.starts_with("colophon mcp: Since ")).count();
    assert_eq!(said, 1, "said once, not on every call: {:?}", rig.diag.borrow());
}

/// One line of a server's input at a time, each once what comes before it was done.
struct Lines<'a>(std::vec::IntoIter<(Box<dyn FnMut() + 'a>, String)>);
impl std::io::Read for Lines<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some((mut before, line)) = self.0.next() else { return Ok(0) };
        before();
        buf[..line.len()].copy_from_slice(line.as_bytes());
        Ok(line.len())
    }
}

/// A server with the library's key answers a read though its own work on the keys fails. It says each failure once, by what
/// failed, and one that comes after the new key was stored neither makes the key again nor loses it.
#[test]
fn a_server_says_each_failure_of_its_own_work_once_and_goes_on() {
    let rig = Rig::new();
    rig.joined();
    rig.ok(&["--as", "owner", "sync"]);
    let account = rig.world.borrow().f.account.id().as_str().to_owned();
    let dir = MemberDir::new(&rig.root, &account, "owner").unwrap().path;
    let (held_off, state) = (dir.join(colophon_cli::dir::HELD_OFF_FILE), dir.join(colophon_cli::dir::STATE_FILE));
    let kept = dir.join("kept.json");
    // The helper's access ends: a new key is due.
    rig.clock.set(rig.clock.get() + 8 * 24 * HOUR);
    let head = rig.head();
    let later = || rig.clock.set(rig.clock.get() + 10 * SEC);
    let read = |id: u32| {
        let call = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": "reading.books__books", "arguments": {}}});
        format!("{call}\n")
    };
    let hello = json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "readers", "version": "1"}}});
    let steps: Vec<(Box<dyn FnMut()>, String)> = vec![
        (Box::new(|| std::fs::write(&held_off, vec![b' '; (1 << 16) + 1]).unwrap()), format!("{hello}\n")),
        (Box::new(later), read(1)),
        (Box::new(later), read(2)),
        // Another failure: the home takes the new key and the computer's own state can't be written.
        (Box::new(|| {
            later();
            std::fs::remove_file(&held_off).unwrap();
            let (state, kept) = (state.clone(), kept.clone());
            rig.world.borrow_mut().at_a_change = Some(Box::new(move || {
                std::fs::rename(&state, &kept).unwrap();
                std::fs::create_dir_all(state.join("in the way")).unwrap();
            }));
        }), read(3)),
        (Box::new(|| {
            later();
            std::fs::remove_dir_all(&state).unwrap();
            std::fs::rename(&kept, &state).unwrap();
        }), read(4)),
        (Box::new(later), read(5)),
    ];
    let mut answers = Vec::new();
    let input = std::io::BufReader::new(Lines(steps.into_iter()));
    colophon_cli::mcp::serve(&mut rig.env(), Some("owner"), input, &mut answers).unwrap();
    let answers = String::from_utf8(answers).unwrap();
    let diag = rig.diag.borrow().clone();
    assert_eq!(answers.matches("\"isError\":false").count(), 5, "{answers}\n{diag:?}");
    let failed: Vec<_> = diag.iter().filter(|l| l.contains("keeping the library's keys up to date failed")).collect();
    assert_eq!(failed.len(), 2, "{diag:?}");
    assert_ne!(failed[0], failed[1]);
    assert_eq!(rig.head(), head + 1, "one new key, at the home too");
    let synced = rig.ok(&["--as", "owner", "sync"]);
    assert_eq!((&synced.value["upkeep"], rig.head()), (&json!([]), head + 1), "{}", synced.value);
}
