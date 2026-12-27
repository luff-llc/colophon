//! A standing agent on a library at the reference relay, through each of its doors: a program, a
//! signed webhook, a wake followed by MCP, and MCP for an agent that may only suggest.
//!
//! The agent has its own key, which writes one namespace. The person asks, the agent answers, and
//! the library shows that what was asked is done, the rest is offered, and nothing else changed.
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked (see grants_relay.rs):
//!
//! ```text
//! COLOPHON_HOME_WASM=... cargo test -p colophon-cli --test agent_relay -- --ignored
//! ```
#![allow(clippy::unwrap_used)]

mod relay_support;
use relay_support::{env, start, strs, Relay, ORIGIN, TOKEN};

use colophon_cli::error::{CliError, CliResult};
use colophon_cli::mcp::{Library, MemberTools, Server};
use serde_json::{json, Value};
use colophon_core::gateway::{Allowed, GatewayCall, Paired};
use sha2::Digest;
use std::io::BufRead;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};
use colophon_cli::transport::{local_home, HttpRequest, Transport};

const SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSwMfKQ9r8GKYqr";

fn file(name: &str) -> String {
    format!("{}/tests/agent/{name}", env!("CARGO_MANIFEST_DIR"))
}

struct Garden {
    relay: Relay,
    owner: PathBuf,
    agent: PathBuf,
    tmp: PathBuf,
}

impl Garden {
    fn try_run(&self, root: &Path, argv: &[&str]) -> CliResult<Value> {
        for _ in 0..10 {
            match colophon_cli::commands::run(&mut env(root, self.relay.port), &colophon_cli::args::parse(&strs(argv))?) {
                Err(CliError::Transport { retry_after: Some(s), .. }) => std::thread::sleep(std::time::Duration::from_secs(s)),
                r => return r.map(|r| r.value),
            }
        }
        panic!("{argv:?}: the home kept asking to wait");
    }
    fn run(&self, root: &Path, argv: &[&str]) -> Value {
        self.try_run(root, argv).unwrap_or_else(|e| panic!("{argv:?}: {e:?}"))
    }
    /// `agent <verb> --brief … <more>`.
    fn on(&self, root: &Path, verb: &str, more: &[&str]) -> CliResult<Value> {
        let brief = file("brief.json");
        self.try_run(root, &[&["agent", verb, "--brief", &brief], more].concat())
    }
    fn person(&self, verb: &str, more: &[&str]) -> Value {
        self.on(&self.owner, verb, more).unwrap_or_else(|e| panic!("{verb} {more:?}: {e:?}"))
    }
    fn ask(&self, text: &str) -> String {
        self.person("ask", &[text])["request"].as_str().unwrap().to_string()
    }
    fn request(&self, id: &str) -> Value {
        self.person("show", &[])["requests"].as_array().unwrap().iter().find(|r| r["id"] == id).unwrap().clone()
    }
    fn changes(&self, request: Option<&str>) -> Vec<Value> {
        let mut all = self.person("show", &[])["changes"].as_array().unwrap().clone();
        all.retain(|c| request.map_or(c["unasked"] == true, |id| c["request"] == id));
        all
    }
    fn record(&self, kind: &str, id: &str) -> Value {
        let input = json!({"kind": kind, "id": id}).to_string();
        self.run(&self.owner, &["query", "garden__get", "--input", &input])["result"]["value"]["value"].clone()
    }
    fn set(&self, kind: &str, payload: Value) {
        self.run(&self.owner, &["write", "garden", kind, &payload.to_string()]);
    }
    fn private(&self, name: &str, text: &str) -> String {
        let path = self.tmp.join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path.to_str().unwrap().to_string()
    }
}

fn garden() -> Garden {
    garden_with(colophon_agent::kinds(), &["--read", "garden", "--write", "garden"])
}

/// A garden whose app has `more` kinds beside its own, and an agent let in to `access`.
fn garden_with(more: Vec<Value>, access: &[&str]) -> Garden {
    static TOKEN_SET: Once = Once::new();
    TOKEN_SET.call_once(|| std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN));
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-agent-{tag}"));
    let g = Garden { relay: start(&tmp.join("relay")), owner: tmp.join("owner"), agent: tmp.join("agent"), tmp };
    let made = g.run(&g.owner, &["create", "--home", ORIGIN, "--namespaces", "notes"]);
    let account = made["account"].as_str().unwrap();
    // One document brings the app's kinds and the agent's.
    // An app adds the agent's kinds to its own.
    let mut kinds: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(file("app.kinds.json")).unwrap()).unwrap();
    kinds.extend(more);
    kinds.sort_by_key(|k| k["name"].as_str().map(str::to_string));
    let kinds = g.private("kinds.json", &json!(kinds).to_string());
    g.run(&g.owner, &["namespace", "add", "garden", "--kinds", &kinds]);
    g.set("plant", json!({"id": "p1", "name": "Fern", "place": "hall", "watered": false}));
    g.set("plant", json!({"id": "p2", "name": "Basil", "place": "kitchen"}));
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    let ask = ["request", "--account", account, "--home", &home, "--label", "Garden helper"];
    let asked = g.run(&g.agent, &[&ask[..], access].concat());
    g.run(&g.owner, &["approve", asked["request"].as_str().unwrap(), "--yes"]);
    g
}

fn program() -> String {
    format!("bun {}", file("program.js"))
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn an_agent_goes_into_a_part_as_a_module_and_out_again() {
    // The agent is let in, but not to the garden: what it does there comes from the module alone.
    let g = garden_with(vec![], &["--read", "notes"]);
    let run = |brief: &str| g.try_run(&g.agent, &["agent", "run", "--brief", brief, "--once", "--command", &program()]);
    let refused = |r: CliResult<Value>| r.unwrap_err().reason().to_string();
    assert_eq!(refused(run(&file("brief.json"))), "notGranted");

    // The brief goes in and comes out as it was, whatever part it names.
    let made = g.run(&g.owner, &["agent", "module", "--brief", &file("brief.json")]);
    assert_eq!((&made["name"], &made["agent"]["namespace"]), (&json!("garden-helper"), &json!("@")));
    let module = g.private("garden-helper.json", &made.to_string());
    let brief = ["agent", "brief", &module, "--into", "garden"];
    let back = g.run(&g.owner, &brief);
    assert_eq!(back, serde_json::from_str::<Value>(&std::fs::read_to_string(file("brief.json")).unwrap()).unwrap());
    assert_eq!(refused(g.try_run(&g.owner, &brief[..3])), "usage", "in which part?");
    let installed = || g.try_run(&g.agent, &[&brief[..], &["--installed"]].concat());
    assert_eq!(refused(installed()), "notFound");

    let put = |part: &str, more: &[&str]| g.run(&g.owner, &[&["module", "install", &module, "--into", part, "--for", "Garden helper"], more].concat());
    let plan = put("garden", &["--dry-run"]);
    assert_eq!(plan["kinds"].as_array().unwrap().len(), 4, "{plan}");
    let said = plan["cautions"].as_array().unwrap();
    assert!(said.len() == 1 && said[0].as_str().unwrap().contains("The library does not hold it to that"), "{plan}");
    // Where the app is not, the plan says what the agent would miss.
    let elsewhere = put("shed", &["--dry-run"]);
    assert!(elsewhere["cautions"][1].as_str().unwrap().contains("shed has no kind \"plant\""), "{elsewhere}");
    assert_eq!(refused(run(&file("brief.json"))), "notGranted", "a dry run gives nothing");

    assert_eq!(put("garden", &["--yes"])["changed"], true);
    let listed = g.run(&g.owner, &["module", "list"])["modules"][0].clone();
    assert_eq!((&listed["name"], &listed["keys"][0]["label"]), (&json!("garden-helper@garden"), &json!("Garden helper")));
    assert_eq!(listed["grants"][0]["acts"], json!(["garden.read", "garden.write"]), "{listed}");
    g.run(&g.agent, &["sync"]);
    assert_eq!(installed().unwrap(), back);

    let id = g.ask("I watered the fern. The basil looks cramped.");
    run(&g.private("here.json", &back.to_string())).unwrap();
    check_answer(&g, &id);

    // Out again: the agent is out with it, and what was asked and answered stays.
    let other = g.ask("And the basil?");
    g.run(&g.owner, &["module", "remove", "garden-helper@garden", "--yes"]);
    assert_eq!(refused(run(&file("brief.json"))), "revoked");
    assert_eq!((&g.request(&other)["status"], &g.request(&id)["status"]), (&json!("new"), &json!("done")));
}

/// The four changes of the stand-in's answer came out as the rules say.
fn check_answer(g: &Garden, id: &str) {
    let r = g.request(id);
    assert_eq!((&r["status"], &r["left"]), (&json!("done"), &json!(2)), "{r}");
    assert_eq!(r["reply"], "Shall I?", "only the question stays: the app says what was done");
    let c = g.changes(Some(id));
    assert_eq!((&c[0]["form"], &c[0]["was"]), (&json!("done"), &json!({"watered": false})), "{c:?}");
    assert_eq!((&c[1]["form"], &c[1]["label"]), (&json!("offer"), &json!("Repot the basil")));
    assert_eq!(c.len(), 2, "a chore with no title and a mixed-up record are dropped: {c:?}");
    assert_eq!(g.record("plant", "p1")["watered"], true);
    // Everything the app holds, not only what was meant to change.
    assert_eq!(g.record("plant", "p1"), json!({"name": "Fern", "place": "hall", "watered": true}));
    assert_eq!(g.record("plant", "p2"), json!({"name": "Basil", "place": "kitchen"}));
    let chores = g.run(&g.owner, &["query", "garden__list", "--input", r#"{"kind": "chore"}"#]);
    assert_eq!(chores["result"]["value"]["items"], json!([]));
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_program_answers_and_the_person_has_the_last_word() {
    let g = garden();
    let id = g.ask("I watered the fern. The basil looks cramped.");
    assert_eq!(g.request(&id)["stands"], "noAgent", "no agent ever stood here");
    let run = |more: &[&str]| g.on(&g.agent, "run", &[&["--once", "--command", &program()], more].concat());
    let done = run(&[]).unwrap();
    assert_eq!(done["jobs"][0]["dropped"], json!([{"change": 3, "why": "mismatch"}, {"change": 2, "why": "unfit"}]), "{done}");
    check_answer(&g, &id);
    assert_eq!(run(&[]).unwrap()["jobs"], json!([]), "nothing waits");

    // The person takes the offer, and undoes what was done.
    let (watered, repot) = (format!("{id}.0"), format!("{id}.1"));
    assert_eq!(g.record("chore", &repot), Value::Null);
    g.person("take", &[&repot]);
    assert_eq!(g.record("chore", &repot)["title"], "Repot the basil");
    g.person("undo", &[&watered]);
    assert_eq!(g.record("plant", "p1")["watered"], false);
    g.person("undo", &[&repot]);
    assert_eq!(g.record("chore", &repot)["removed"], true);
    // What became of it is read from the records, and reading it writes nothing.
    let before = g.request(&id);
    let replay = g.person("replay", &[&id]);
    let states: Vec<_> = replay["frames"].as_array().unwrap().iter().map(|f| (f["form"].clone(), f["state"].clone())).collect();
    assert_eq!(states, [(json!("done"), json!("gone")), (json!("offer"), json!("undone"))], "{replay}");
    assert_eq!((&replay["sample"], &replay["frames"][0]["parts"][0]["before"]), (&json!(false), &json!({"watered": false})));
    assert_eq!(g.request(&id), before);
    assert_eq!(g.on(&g.owner, "replay", &["nobody"]).unwrap_err().reason(), "notFound");

    // A request about a record needs no words, and what comes of it is offered. An agent that is not
    // shown that kind leaves it alone.
    let about = |id: &str, kind: &str| {
        json!({"id": id, "at": "2026-12-24T12:00:00Z", "status": "new", "about": {"namespace": "garden", "kind": kind, "id": "x"}})
    };
    g.set("request", about("of-allow", "allow"));
    g.set("request", about("of-plant", "plant"));
    assert_eq!(run(&[]).unwrap()["jobs"].as_array().unwrap().len(), 1);
    assert_eq!(g.request("of-allow")["status"], "new");
    let c = g.changes(Some("of-plant"));
    assert_eq!((c.len(), &c[0]["form"]), (1, &json!("offer")), "{c:?}");
    g.set("answer", json!({"id": "of-plant.0", "answer": "accepted"}));

    // Nobody asked: an offer, once, and only when something changed since the last look.
    let look = |more: &[&str]| run(&[&["--look", "1s"], more].concat()).unwrap()["jobs"].clone();
    assert_eq!(look(&[])[0]["changes"]["0"]["form"], "offer");
    let offer = g.changes(None)[0]["ref"].as_str().unwrap().to_string();
    assert_eq!(g.record("plant", "p2")["watered"], Value::Null);
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert_eq!(look(&[]), json!([]), "nothing changed, so nobody was asked to think");
    g.person("decline", &[&offer]);
    g.set("plant", json!({"id": "p2", "place": "window"}));
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert_eq!(look(&[])[0]["dropped"][0]["why"], "declined");

    // The agent can't allow itself more. The person can, and then it is done unasked.
    let me = g.person("show", &[])["agents"][0]["id"].clone();
    // An agent that stopped after deciding goes on from there, and asks its model nothing.
    // What it had made already is not made again, even when the person has put it back since.
    let half = json!({"id": "half", "text": "The basil goes to the attic", "at": "2026-12-24T12:00:00Z", "status": "working",
        "by": me, "since": "2026-12-24T12:00:00Z", "reply": "", "left": 0, "changes": {"0": {"form": "done", "kind": "plant", "id": "p2",
        "label": "Basil: attic", "set": {"place": "attic"}, "was": {"place": g.record("plant", "p2")["place"]}, "quote": "to the attic"},
        "1": {"form": "done", "kind": "plant", "id": "p1", "label": "Fern: watered", "set": {"watered": true}, "was": {"watered": false}}}});
    let digest = colophon_cli::dir::hex(&sha2::Sha256::digest(colophon_core::v05::encoding::canonical(&half["changes"]).unwrap()));
    let folder = colophon_cli::dir::select_member(&g.agent, None).unwrap().path;
    std::fs::write(folder.join("agent-decided.json"), json!({"half": {"changes": digest, "made": {"1": {}}}}).to_string()).unwrap();
    g.run(&g.agent, &["write", "garden", "request", &half.to_string()]);
    assert_eq!(run(&[]).unwrap()["jobs"], json!([]));
    assert_eq!((g.request("half")["status"].clone(), g.record("plant", "p2")["place"].clone()), (json!("done"), json!("attic")));
    assert_eq!(g.record("plant", "p1")["watered"], false);

    let own = json!({"id": "mine", "agent": me, "kind": "chore", "fields": ["title"], "make": true});
    let wrote = g.try_run(&g.agent, &["write", "garden", "allow", &own.to_string()]);
    let input = json!({"kind": "allow", "id": "mine"}).to_string();
    let read = g.run(&g.owner, &["query", "garden__get", "--input", &input]);
    assert_eq!(read["result"]["value"], Value::Null, "an agent's own permission counts for nothing: {wrote:?}");
    let allow = ["--kind", "plant", "--fields", "watered", "--until", "1d"];
    let not_marked = g.on(&g.owner, "allow", &allow).unwrap_err();
    assert_eq!(not_marked.reason(), "notGranted", "a device is an owner's only once its library says so");
    let status = g.run(&g.owner, &["status"]);
    let device = status["members"].as_array().unwrap().iter().find(|m| m["member"] == "device").unwrap();
    let (device, account) = (device["memberId"].as_str().unwrap(), device["account"].as_str().unwrap());
    let proof = g.run(&g.owner, &["members", "link", device, "--project", account]);
    g.run(&g.owner, &["members", "link", device, "--proof", proof["proof"].as_str().unwrap()]);
    g.person("allow", &allow);
    g.set("plant", json!({"id": "p2", "place": "sill"}));
    std::thread::sleep(std::time::Duration::from_secs(1));
    let unasked = look(&[])[0].clone();
    assert_eq!(unasked["changes"]["0"]["form"], "done", "allowed since: {unasked}");
    assert_eq!(g.record("plant", "p2")["watered"], true);
    g.person("undo", &[&format!("{}.0", unasked["job"].as_str().unwrap())]);
    assert!(g.record("plant", "p2").get("watered").is_none(), "nothing stood there before, so nothing does now");
    g.set("plant", json!({"id": "p2", "place": "table"}));
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert_eq!(look(&[])[0]["dropped"][0]["why"], "undone", "taken back once, not done again");
    // Asking again brings a declined change back.
    let id = g.ask("I watered the fern after all");
    run(&[]).unwrap();
    assert_eq!(g.changes(Some(&id))[0]["form"], "done");
    g.set("plant", json!({"id": "p1", "watered": false}));

    // An agent that gives no answer: the request waits, and says why once it was tried enough.
    let id = g.ask("be silent");
    for n in 1..=6 {
        assert_eq!(run(&[]).unwrap_err().reason(), "unclear");
        assert_eq!(g.request(&id)["status"], if n < 6 { "new" } else { "failed" });
    }
    assert_eq!(g.request(&id)["problem"], "unclear");
}

/// Runs `then` once, right before the agent first sends the home a record after `file` names what it decided, or
/// with `made`, after it has carried that out.
struct Meddler<F: FnMut()> {
    way: Box<dyn Transport>,
    file: PathBuf,
    made: bool,
    decided: bool,
    then: Option<F>,
}
impl<F: FnMut()> Transport for Meddler<F> {
    fn send(&mut self, req: &HttpRequest) -> Result<colophon_core::v05::engine::exchange::Response, String> {
        let now = std::fs::read_to_string(&self.file).is_ok_and(|t| t.contains("changes"));
        let due = if self.made { self.decided && !now } else { now };
        self.decided |= now;
        if req.method == colophon_core::v05::engine::exchange::Method::Put && due {
            if let Some(mut then) = self.then.take() {
                then();
            }
        }
        self.way.send(req)
    }
    fn until(&mut self, end: Option<Instant>) {
        self.way.until(end);
    }
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn one_agent_gets_a_request_and_a_call_off_stops_it() {
    let g = garden();
    let account = g.run(&g.owner, &["status"])["members"][0]["account"].as_str().unwrap().to_string();
    let second = g.tmp.join("second");
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    let asked = g.run(&second, &["request", "--account", &account, "--home", &home, "--label", "Another helper", "--read", "garden", "--write", "garden"]);
    g.run(&g.owner, &["approve", asked["request"].as_str().unwrap(), "--yes"]);
    let dry = || assert_eq!(g.record("plant", "p1")["watered"], false, "nothing was done");
    let call_off = |id: &str| g.set("request", json!({"id": id, "removed": true}));

    // Two agents after one request, each with a program that takes its time: one answers it.
    let ready = g.tmp.join("ready");
    let slow = g.private("slow.sh", &format!("echo x >> {0}\nwhile [ ! -e {0}.go ]; do sleep 0.05; done\nexec {1}\n", ready.display(), program()));
    let slowly = format!("sh {slow}");
    let id = g.ask("I watered the fern");
    let run = |root: &Path| g.on(root, "run", &["--once", "--command", &slowly]);
    let jobs = std::thread::scope(|scope| {
        let both = [&g.agent, &second].map(|root| scope.spawn(move || run(root)));
        std::thread::sleep(Duration::from_secs(4));
        std::fs::write(format!("{}.go", ready.display()), "").unwrap();
        both.map(|t| t.join().unwrap().unwrap()["jobs"].clone())
    });
    let answered: Vec<_> = jobs.iter().flat_map(|j| j.as_array().unwrap()).filter(|j| j["ok"] == true).collect();
    assert_eq!(answered.len(), 1, "{jobs:?}");
    check_answer(&g, &id);
    g.set("plant", json!({"id": "p1", "watered": false}));

    // Called off while the program thinks.
    std::fs::remove_file(format!("{}.go", ready.display())).unwrap();
    std::fs::remove_file(&ready).unwrap();
    let id = g.ask("I watered the fern");
    let jobs = std::thread::scope(|scope| {
        let agent = scope.spawn(|| run(&g.agent));
        while !ready.exists() {
            std::thread::sleep(Duration::from_millis(50));
        }
        call_off(&id);
        std::fs::write(format!("{}.go", ready.display()), "").unwrap();
        agent.join().unwrap().unwrap()["jobs"].clone()
    });
    assert_eq!(jobs, json!([{"ok": false, "job": id, "reason": "notYours"}]));
    dry();

    // Called off after the agent decided and before it changes anything. The next request is answered all the same.
    let id = g.ask("I watered the fern");
    let next = g.ask("The basil looks cramped, and I watered the fern");
    let file = colophon_cli::dir::select_member(&g.agent, None).unwrap().path.join("agent-decided.json");
    let mut e = env(&g.agent, g.relay.port);
    let way = std::mem::replace(&mut e.transport, local_home(ORIGIN, g.relay.port.try_into().unwrap()));
    let (owner, port, first) = (g.owner.clone(), g.relay.port, id.clone());
    let off = move |id: String| {
        let owner = owner.clone();
        move || {
            let argv = strs(&["write", "garden", "request", &json!({"id": id, "removed": true}).to_string()]);
            colophon_cli::commands::run(&mut env(&owner, port), &colophon_cli::args::parse(&argv).unwrap()).unwrap();
        }
    };
    e.transport = Box::new(Meddler { way, file: file.clone(), made: false, decided: false, then: Some(off(first)) });
    let argv = strs(&["agent", "run", "--brief", &crate::file("brief.json"), "--once", "--command", &program()]);
    let jobs = colophon_cli::commands::run(&mut e, &colophon_cli::args::parse(&argv).unwrap()).unwrap().value["jobs"].clone();
    assert_eq!(jobs[0], json!({"ok": false, "job": id, "reason": "outdated"}), "{jobs}");
    assert_eq!((&jobs[1]["ok"], &jobs[1]["job"], jobs.as_array().unwrap().len()), (&json!(true), &json!(next), 2), "{jobs}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "{}", "nothing is left to carry out");
    assert_eq!(g.record("plant", "p1")["watered"], true, "by the second request");

    // Stopped between its answer and its first change, and started again: called off before it goes on, or just as it does.
    let me = {
        let e = env(&g.agent, g.relay.port);
        let session = colophon_cli::host::Session::open(&e, colophon_cli::dir::select_member(&g.agent, None).unwrap()).unwrap();
        session.id().to_string()
    };
    let stopped = |id: &str| {
        let r = json!({"id": id, "text": "The basil goes to the attic", "at": "2026-12-24T12:00:00Z", "status": "working", "by": me,
            "since": "2026-12-24T12:00:00Z", "reply": "", "left": 0, "changes": {"0": {"form": "done", "kind": "plant", "id": "p2",
            "label": "Basil: attic", "set": {"place": "attic"}, "was": {"place": "kitchen"}, "quote": "to the attic"}}});
        let digest = colophon_cli::dir::hex(&sha2::Sha256::digest(colophon_core::v05::encoding::canonical(&r["changes"]).unwrap()));
        std::fs::write(&file, json!({id: {"changes": digest, "made": {}}}).to_string()).unwrap();
        g.run(&g.agent, &["write", "garden", "request", &r.to_string()]);
    };
    let again = |then: Option<String>| {
        let mut e = env(&g.agent, g.relay.port);
        let way = std::mem::replace(&mut e.transport, local_home(ORIGIN, port.try_into().unwrap()));
        e.transport = Box::new(Meddler { way, file: file.clone(), made: false, decided: false, then: then.map(&off) });
        colophon_cli::commands::run(&mut e, &colophon_cli::args::parse(&argv).unwrap()).unwrap();
        g.record("plant", "p2")["place"].clone()
    };
    stopped("early");
    call_off("early");
    assert_eq!(again(None), "kitchen");
    stopped("late");
    assert_eq!(again(Some("late".into())), "kitchen", "it writes to the request before it changes anything");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "{}");
    stopped("on");
    assert_eq!(again(None), "attic", "and one nobody called off is carried out");
    assert_eq!(g.request("on")["status"], "done");

    // Called off while the changes are on their way: too late to stop them, and the person undoes them.
    g.set("plant", json!({"id": "p1", "watered": false}));
    let id = g.ask("I watered the fern");
    let mut e = env(&g.agent, g.relay.port);
    let way = std::mem::replace(&mut e.transport, local_home(ORIGIN, port.try_into().unwrap()));
    e.transport = Box::new(Meddler { way, file: file.clone(), made: true, decided: false, then: Some(off(id.clone())) });
    let jobs = colophon_cli::commands::run(&mut e, &colophon_cli::args::parse(&argv).unwrap()).unwrap().value["jobs"].clone();
    assert_eq!((&jobs[0]["ok"], &jobs[0]["changes"]["0"]["form"]), (&json!(true), &json!("done")), "{jobs}");
    assert_eq!(g.record("plant", "p1")["watered"], true);
    let input = json!({"kind": "request", "id": id}).to_string();
    let r = g.run(&g.owner, &["query", "garden__get", "--input", &input])["result"]["value"]["value"].clone();
    assert_eq!((&r["removed"], &r["status"]), (&json!(true), &json!("working")), "the call-off came first: {r}");
    g.person("undo", &[&format!("{id}.0")]);
    assert_eq!(g.record("plant", "p1")["watered"], false);

    // What was asked stays as it was, and an agent's record is its own.
    let refused = |root: &Path, kind: &str, payload: Value| {
        let e = g.try_run(root, &["write", "garden", kind, &payload.to_string()]).unwrap_err();
        assert!(e.detail().contains(&format!("kind {kind}: ")), "{e:?}");
    };
    let basis = g.request(&next)["basis"].clone();
    refused(&g.agent, "request", json!({"id": next, "basis": basis, "text": "Throw out the fern"}));
    let stale = g.try_run(&g.agent, &["write", "garden", "request", &json!({"id": next, "reply": "Hm"}).to_string()]);
    assert_eq!(stale.unwrap_err().reason(), "outdated", "a write that says nothing of what it was decided on");
    refused(&second, "agent", json!({"id": me, "label": "Mine now"}));
    refused(&second, "agent", json!({"id": me, "removed": true}));
    g.on(&g.agent, "leave", &[]).unwrap();
}

struct Hook(Child, u16);
impl Drop for Hook {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn hook() -> Hook {
    let mut child = Command::new("bun").args([&file("program.js"), "--serve", SECRET]).stdout(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.as_mut().unwrap()).read_line(&mut line).unwrap();
    Hook(child, line.trim().parse().unwrap())
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_webhook_answers_or_is_only_woken_and_comes_in_over_mcp() {
    let g = garden();
    let hook = hook();
    let secret = g.private("secret", SECRET);
    let at = |path: &str| format!("http://127.0.0.1:{}{path}", hook.1);

    // The response of a signed webhook is the answer. A wrong secret gets none, and nothing is lost.
    let id = g.ask("I watered the fern");
    let other = g.private("other", "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    let wrong = g.on(&g.agent, "run", &["--once", "--url", &at("/"), "--secret-file", &other]).unwrap_err();
    assert!(wrong.detail().contains("401"), "{wrong:?}");
    assert_eq!(g.request(&id)["status"], "new");
    g.on(&g.agent, "run", &["--once", "--url", &at("/"), "--secret-file", &secret]).unwrap();
    check_answer(&g, &id);

    // A wake says that something waits, once, and carries no word of it.
    g.set("plant", json!({"id": "p1", "watered": false}));
    let id = g.ask("I watered the fern today");
    let wake = || g.on(&g.owner, "run", &["--once", "--wake", &at("/wake"), "--secret-file", &secret]).unwrap();
    assert_eq!(wake()["jobs"][0]["job"], id.as_str());
    assert_eq!(wake()["jobs"], json!([]), "woken once");
    let heard = Command::new("bun").args(["-e", &format!("console.log(await (await fetch('{}')).text())", at("/"))]).output().unwrap();
    let heard: Value = serde_json::from_slice(&heard.stdout).unwrap();
    let last = heard.as_array().unwrap().last().unwrap().clone();
    assert_eq!((&last["name"], &last["data"]), (&json!("request.waiting"), &json!({"namespace": "garden", "request": id})));

    // The agent then takes the job over MCP.
    let brief = colophon_agent::Brief::read(&serde_json::from_str(&std::fs::read_to_string(file("brief.json")).unwrap()).unwrap());
    let mut e = env(&g.agent, g.relay.port);
    let dir = colophon_cli::dir::select_member(&g.agent, None).unwrap();
    let session = colophon_cli::host::Session::open(&e, dir).unwrap();
    let mut tools = MemberTools { env: &mut e, session, synced_ms: None, agent: Some(brief.unwrap()), hears: false };
    let message = |tool: &str, input: Value| {
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": input}}).to_string()
    };
    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string();
    let (heard, moved);
    let answers = |job: &Value| {
        json!({"job": job["job"], "reply": "Noted.", "changes": [
            {"kind": "plant", "record": "p1", "is": {"name": "Fern"}, "set": {"watered": true}, "label": "Fern: watered", "quote": "watered the fern"},
        ]})
    };
    {
        // A chat app reached through a relay reads this app and no more, unless the person lets it.
        let mut chat = |allowed: &Allowed, tool: &str, input: Value| {
            let from = Paired { id: "a".into(), name: "Chat".into(), allowed: allowed.clone() };
            let tool = if tool.starts_with("agent_") { format!("garden__{tool}") } else { tool.to_string() };
            let body = if tool == "list" { list.clone() } else { message(tool.trim_start_matches("plain:"), input) };
            let call = GatewayCall { call: 1, from, body: body.into_bytes() };
            let r = colophon_cli::relay::answer_call(&mut tools, &call, None).unwrap()["result"].clone();
            if tool == "list" { json!(r["tools"].as_array().unwrap().iter().map(|t| t["name"].clone()).collect::<Vec<_>>()) } else { r["structuredContent"].clone() }
        };
        let agents = |list: Value| list.as_array().unwrap().iter().filter(|n| n.as_str().unwrap().starts_with("garden__agent_")).cloned().collect::<Vec<_>>();
        let reads = chat(&Allowed::default(), "list", json!({}));
        assert!(reads.as_array().unwrap().iter().all(|n| n.as_str().unwrap().starts_with("garden__")), "{reads}");
        assert!(!reads.to_string().contains("garden__plant"), "no write: {reads}");
        assert!(!reads.to_string().contains("agent_"), "no work for the agent: {reads}");
        assert_eq!(chat(&Allowed::default(), "agent_look", json!({}))["reason"], "outOfScope");
        let fern = json!({"kind": "plant", "id": "p1"});
        assert_eq!(chat(&Allowed::default(), "garden__get", fern.clone())["result"]["value"]["value"]["name"], "Fern");
        // Leave to save in another section is none here.
        let elsewhere = Allowed { propose: false, save: vec!["notes".into()] };
        assert_eq!(chat(&elsewhere, "agent_look", json!({}))["reason"], "outOfScope");

        // One that may suggest takes no request from the agent that can do it, and does nothing.
        let suggests = Allowed::suggesting();
        assert_eq!(agents(chat(&suggests, "list", json!({}))), ["garden__agent_look", "garden__agent_answer"]);
        // The agent's tools are this app's and no other's, whatever name is called.
        for other in ["notes__agent_look", "library__agent_look", "garden__notes__agent_look", "garden__agent_other", "plain:agent_look"] {
            assert_eq!(chat(&suggests, other, json!({}))["reason"], "outOfScope", "{other}");
        }
        for tool in ["agent_next", "agent_give_up", "agent_take"] {
            assert_eq!(chat(&suggests, tool, json!({"job": id, "change": "x.0"}))["reason"], "outOfScope");
        }
        assert_eq!(chat(&suggests, "garden__plant", json!({"id": "p1", "watered": true}))["reason"], "outOfScope");
        assert_eq!(chat(&suggests, "agent_answer", answers(&json!({"job": id})))["reason"], "notYours");
        let said = |job: &Value| {
            let mut a = answers(job);
            a["said"] = json!("I watered the fern this morning");
            a
        };
        let job = chat(&suggests, "agent_look", json!({}))["job"].clone();
        let out = chat(&suggests, "agent_answer", said(&job));
        assert_eq!(out["changes"]["0"]["form"], "offer", "{out}");
        assert_eq!(chat(&suggests, "garden__get", fern.clone())["result"]["value"]["value"]["watered"], false);

        // One that may save here does what the person asked it for, with their words and what was there
        // before; an idea of its own, and an idea dressed as a removal, are still only offered.
        let saves = Allowed { propose: false, save: vec!["garden".into()] };
        assert_eq!(agents(chat(&saves, "list", json!({}))).len(), 5);
        assert_eq!(chat(&saves, "garden__plant", json!({"id": "p1", "watered": true}))["reason"], "outOfScope", "never without a trace");
        let job = chat(&saves, "agent_look", json!({}))["job"].clone();
        let mut answer = said(&job);
        answer["changes"].as_array_mut().unwrap().push(json!({"kind": "plant", "record": "p2", "is": {"name": "Basil"}, "set": {"removed": true}, "label": "Remove the basil"}));
        let out = chat(&saves, "agent_answer", answer.clone());
        assert_eq!((&out["changes"]["0"]["form"], &out["changes"]["1"]["form"]), (&json!("done"), &json!("offer")), "{out}");
        assert_eq!(out["changes"]["0"]["was"], json!({"watered": false}));
        assert_eq!(chat(&saves, "agent_answer", answer)["reason"], "notYours", "once");
        // A yes to exactly what was shown, such as a press on a card, makes the offer.
        let offered = format!("{}.1", job["job"].as_str().unwrap());
        assert_eq!(chat(&saves, "garden__get", json!({"kind": "plant", "id": "p2"}))["result"]["value"]["value"].get("removed"), None);
        assert_eq!(chat(&saves, "agent_take", json!({"change": offered}))["wrote"], true);
        assert_eq!(chat(&saves, "garden__get", json!({"kind": "plant", "id": "p2"}))["result"]["value"]["value"]["removed"], true);
        heard = job["job"].as_str().unwrap().to_string();
        // What was made because they asked is not an offer to take again.
        assert_eq!(chat(&saves, "agent_take", json!({"change": format!("{heard}.0")}))["reason"], "answered");
        // Taken once and changed by hand since: another press that a chat reports brings nothing back.
        g.set("plant", json!({"id": "p2", "removed": false}));
        assert_eq!(chat(&saves, "agent_take", json!({"change": offered}))["reason"], "answered");
        // What can't be undone is never taken on a chat app's word, here because its writer says so.
        let lasts = json!({"0": {"form": "offer", "kind": "plant", "id": "p2", "label": "Basil: watered", "was": {}, "set": {"watered": true}, "lasting": true}});
        let agent = g.request(&heard)["by"].clone();
        g.set("request", json!({"id": "last", "at": "2026-12-26T00:00:00Z", "status": "done", "by": agent, "since": "2026-12-26T00:00:00Z", "reply": "", "changes": lasts}));
        assert_eq!(chat(&saves, "agent_take", json!({"change": "last.0"}))["reason"], "lasting");
        assert_eq!(chat(&saves, "garden__get", json!({"kind": "plant", "id": "p2"}))["result"]["value"]["value"].get("watered").filter(|w| **w == true), None);
        // One thing that writes two records is one change to the person.
        let look = chat(&saves, "agent_look", json!({}))["job"].clone();
        let out = chat(&saves, "agent_answer", json!({"job": look["job"], "reply": "", "language": "en", "said": "Move the fern to the sill and turn it weekly", "changes": [
            {"kind": "plant", "record": "p1", "is": {"name": "Fern"}, "set": {"place": "sill"}, "label": "Fern: to the sill", "quote": "Move the fern"},
            {"kind": "chore", "set": {"title": "Turn the fern"}, "quote": "turn it weekly", "with": 0},
        ]}));
        assert_eq!((&out["changes"]["0"]["form"], &out["changes"]["1"]["with"]), (&json!("done"), &json!(0)), "{out}");
        moved = look["job"].as_str().unwrap().to_string();
        // What the person wrote in the app, it answers like any agent.
        let job = chat(&saves, "agent_next", json!({}))["job"].clone();
        assert_eq!(job["request"]["text"], "I watered the fern today");
        assert_eq!(chat(&saves, "agent_next", json!({}))["job"]["job"], job["job"], "asked twice, the same job");
        // One that may only suggest shares the key that claimed it, and still can't answer or close it.
        assert_eq!(chat(&suggests, "agent_answer", json!({"job": job["job"], "reply": "Done.", "changes": []}))["reason"], "notYours");
        assert_eq!(chat(&saves, "agent_answer", said(&job))["reason"], "notHeard", "their words are in the app already");
        assert_eq!(chat(&saves, "agent_answer", answers(&job))["ok"], true);
        assert_eq!(chat(&saves, "agent_answer", answers(&job))["reason"], "notYours");
    }
    let r = g.request(&heard);
    assert_eq!((&r["text"], &r["heard"], &r["status"]), (&json!("I watered the fern this morning"), &json!("Chat"), &json!("done")));
    assert_eq!(g.record("plant", "p1")["watered"], true);
    let chore = format!("{moved}.1");
    let both = || (g.record("plant", "p1")["place"].clone(), g.record("chore", &chore)["removed"] == true);
    assert_eq!((g.request(&moved)["language"].as_str(), both()), (Some("en"), (json!("sill"), false)));
    assert_eq!(g.on(&g.owner, "undo", &[&chore]).unwrap_err().reason(), "notFound", "a part has no answer of its own");
    g.person("undo", &[&format!("{moved}.0")]);
    assert_eq!(both(), (json!("hall"), true), "one Undo takes both back");
    g.person("take", &[&format!("{moved}.0")]);
    assert_eq!(both(), (json!("sill"), false), "and one yes makes both again");
    let pressed = g.record("answer", &format!("{heard}.1"));
    assert_eq!((&pressed["answer"], &pressed["heard"]), (&json!("accepted"), &json!("Chat")), "who reported the press");
    g.set("plant", json!({"id": "p2", "removed": true}));
    let replay = g.person("replay", &[&heard]);
    let frame = replay["frames"].as_array().unwrap().iter().find(|f| f["item"] == "1").unwrap().clone();
    assert_eq!((&frame["state"], &frame["by"], &frame["heard"]), (&json!("reported"), &json!("agent"), &json!("Chat")), "a chat app's word isn't the person's press");
    // What the person says themselves later stands alone.
    let state = || {
        let f = g.person("replay", &[&heard])["frames"].as_array().unwrap().iter().find(|f| f["item"] == "1").unwrap().clone();
        (f["state"].clone(), f["by"].clone())
    };
    g.person("undo", &[&format!("{heard}.1")]);
    assert_eq!(g.record("answer", &format!("{heard}.1"))["heard"], "");
    g.person("take", &[&format!("{heard}.1")]);
    assert_eq!(state(), (json!("taken"), json!("person")));
    g.set("plant", json!({"id": "p2", "removed": false}));
    g.person("undo", &[&format!("{heard}.0")]);
    assert_eq!(g.record("plant", "p1")["watered"], false);
    let second = g.ask("I watered the fern, really");
    {
        // On this machine the same tools do what was asked.
        let mut server = Server::initialized(tools);
        let mut call = |tool: &str, input: Value| server.handle(message(tool, input).as_bytes()).unwrap()["result"]["structuredContent"].clone();
        let job = call("agent_next", json!({}))["job"].clone();
        assert_eq!(job["job"], second.as_str());
        assert_eq!(call("agent_give_up", json!({"job": second}))["ok"], true);
        let job = call("agent_next", json!({}))["job"].clone();
        assert_eq!(call("agent_answer", answers(&job))["changes"]["0"]["form"], "done");
        assert_eq!(call("agent_next", json!({}))["job"], Value::Null);
        let look = call("agent_look", json!({}))["job"].clone();
        assert_eq!(look["request"], Value::Null);
        assert_eq!(call("agent_answer", json!({"job": "look.nothing", "reply": "", "changes": []}))["reason"], "notFound");
    }
    assert_eq!(g.record("plant", "p1")["watered"], true);
    assert_eq!(g.request(&second)["tries"], 2);
    // The agent's own key says yes without a word of who reported it: that is still not the person.
    g.set("plant", json!({"id": "p2", "removed": true}));
    g.person("undo", &[&format!("{heard}.1")]);
    g.on(&g.agent, "take", &[&format!("{heard}.1")]).unwrap();
    assert_eq!((g.record("answer", &format!("{heard}.1"))["heard"].clone(), state()), (json!(""), (json!("reported"), json!("agent"))));
}

/// Kinds that don't fit the brief are no answer's fault: an agent that keeps running asks again more and more seldom,
/// and claims nothing meanwhile.
#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn kinds_that_do_not_fit_cost_a_request_nothing() {
    let g = garden();
    let mut other: Value = serde_json::from_str(&std::fs::read_to_string(file("brief.json")).unwrap()).unwrap();
    other["see"].as_array_mut().unwrap().push(json!("shed"));
    other["touch"]["shed"] = json!(["name"]);
    let other = g.private("other.json", &other.to_string());
    let id = g.ask("I watered the fern");
    let before = g.request(&id);
    let waits = Arc::new(std::sync::Mutex::new(Vec::new()));
    let said = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (slept, told, root, port) = (waits.clone(), said.clone(), g.agent.clone(), g.relay.port);
    let ended = std::thread::spawn(move || {
        let mut e = env(&root, port);
        e.diag = Box::new(move |line| told.lock().unwrap().push(line.to_string()));
        // Seven pauses are enough to see: then the program is stopped, as a person would.
        e.sleep = Box::new(move |ms| {
            let enough = {
                let mut slept = slept.lock().unwrap();
                slept.push(ms / 1_000);
                slept.len() == 7
            };
            if enough {
                std::panic::resume_unwind(Box::new("stopped"));
            }
        });
        let argv = strs(&["agent", "run", "--brief", &other, "--command", &program()]);
        colophon_cli::commands::run(&mut e, &colophon_cli::args::parse(&argv).unwrap()).map(|r| r.value)
    })
    .join();
    assert_eq!(ended.unwrap_err().downcast_ref::<&str>(), Some(&"stopped"), "it neither ends nor goes round without a pause");
    assert_eq!(*waits.lock().unwrap(), [40, 80, 160, 320, 600, 600, 600]);
    let said = said.lock().unwrap();
    assert_eq!(said.iter().filter(|l| l.contains("has no kind \"shed\"")).count(), 7, "{said:?}");
    assert_eq!(g.request(&id), before);
}

/// Whoever may write requests, and nothing else, gets nothing from the agent's wider key.
#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn changes_put_into_a_request_by_others_are_never_made() {
    let g = garden();
    g.on(&g.agent, "run", &["--once", "--command", &program()]).unwrap();
    let agent = g.person("show", &[])["agents"][0]["id"].clone();
    let forged = json!({"0": {"form": "done", "kind": "plant", "id": "p2", "label": "x", "was": {"name": "Basil"}, "set": {"removed": true}}});
    let now = colophon_core::v05::write::format_date(env(&g.agent, g.relay.port).now());
    g.set("request", json!({"id": "x", "at": now, "status": "working", "by": agent, "since": now, "text": "I watered the fern", "changes": forged}));
    g.on(&g.agent, "run", &["--once", "--command", &program()]).unwrap();
    assert_eq!(g.record("plant", "p2"), json!({"name": "Basil", "place": "kitchen"}));
    // It is answered afresh, from the words.
    check_answer(&g, "x");

    // A door that isn't there costs a request no try; one that answers badly does.
    let id = g.ask("I watered the fern again");
    let secret = g.private("secret", SECRET);
    for _ in 0..3 {
        g.on(&g.agent, "run", &["--once", "--url", "http://127.0.0.1:9/", "--secret-file", &secret]).unwrap_err();
    }
    assert_eq!((&g.request(&id)["status"], &g.request(&id)["tries"]), (&json!("new"), &json!(0)));
    g.on(&g.agent, "run", &["--once", "--command", "exit 3"]).unwrap_err();
    assert_eq!(g.request(&id)["tries"], 1);

    // An offer that says one thing and writes another, put there by someone else, is not made on a yes.
    let dressed = json!({"0": {"form": "offer", "kind": "allow", "id": "a", "label": "Water the fern", "set": {"agent": agent, "kind": "plant"}}});
    g.set("request", json!({"id": "y", "at": now, "status": "working", "by": agent, "since": now, "reply": "", "changes": dressed}));
    let refused = g.on(&g.owner, "take", &["y.0"]).unwrap_err();
    assert_eq!(refused.reason(), "notAllowed");

    // One yes makes all of an item or none of it: here the app's own rules refuse the second part.
    let two = json!({"0": {"form": "offer", "kind": "plant", "id": "p2", "label": "Basil: to the sill", "condition": "if it\nstays dry", "was": {"place": "kitchen"}, "set": {"place": "sill"}},
        "1": {"form": "offer", "kind": "chore", "id": "z.1", "label": "", "set": {"title": 7}, "with": 0}});
    g.set("request", json!({"id": "z", "at": now, "status": "working", "by": agent, "since": now, "reply": "", "changes": two}));
    let shown = colophon_cli::commands::run(&mut env(&g.owner, g.relay.port), &colophon_cli::args::parse(&strs(&["agent", "show", "--brief", &file("brief.json")])).unwrap()).unwrap();
    assert!(shown.text.as_deref().unwrap().contains("offered: Basil: to the sill, only if: \"if it stays dry\"  (z.0)"), "{:?}", shown.text);
    assert!(shown.text.as_deref().unwrap().contains("with it: chore {\"title\":7}"), "the parts are shown: {:?}", shown.text);
    g.on(&g.owner, "take", &["z.0"]).unwrap_err();
    assert_eq!(g.record("plant", "p2")["place"], "kitchen", "the first part was taken back");

    // What the app's rules know no way back from says so before the yes, and has no undo after it.
    let lasts = json!({"0": {"form": "offer", "kind": "plant", "id": "p2", "label": "Basil: to the sill", "was": {"place": "kitchen"}, "set": {"place": "sill"}, "lasting": true},
        "1": {"form": "offer", "kind": "plant", "id": "p2", "label": "", "was": {}, "set": {"watered": true}, "lasting": true, "with": 0}});
    g.set("request", json!({"id": "l", "at": now, "status": "working", "by": agent, "since": now, "reply": "", "changes": lasts}));
    let shown = colophon_cli::commands::run(&mut env(&g.owner, g.relay.port), &colophon_cli::args::parse(&strs(&["agent", "show", "--brief", &file("brief.json")])).unwrap()).unwrap();
    assert!(shown.text.as_deref().unwrap().contains("offered: Basil: to the sill, can't be undone  (l.0)"), "{:?}", shown.text);
    assert!(shown.text.as_deref().unwrap().contains("with it: plant {\"watered\":true}, can't be undone"), "{:?}", shown.text);
    g.person("take", &["l.0"]);
    assert_eq!(g.on(&g.owner, "undo", &["l.0"]).unwrap_err().reason(), "lasting");
    assert_eq!(g.record("plant", "p2")["place"], "sill");
    g.set("plant", json!({"id": "p2", "place": "kitchen", "watered": null}));
    // Once it was changed by hand there is nothing to undo, and that is what it says.
    assert_eq!(g.on(&g.owner, "undo", &["l.0"]).unwrap_err().reason(), "answered");

    // The same when an agent stopped after it decided and goes on: it takes back what it wrote, and leaves alone
    // what stood already by the person's own hand.
    for (id, by_hand, place) in [("d1", false, "kitchen"), ("d2", true, "sill")] {
        let mut done = two.clone();
        for n in ["0", "1"] {
            done[n]["form"] = json!("done");
        }
        g.set("request", json!({"id": id, "at": now, "status": "working", "by": agent, "since": now, "reply": "", "changes": done}));
        let bytes = colophon_core::v05::encoding::canonical(&done).unwrap();
        let digest = colophon_cli::dir::hex(&<sha2::Sha256 as sha2::Digest>::digest(bytes));
        let kept = find(&g.agent, "agent-decided.json").expect("the agent keeps what it decided");
        std::fs::write(&kept, json!({id: {"changes": digest, "made": {}}}).to_string()).unwrap();
        if by_hand {
            g.set("plant", json!({"id": "p2", "place": "sill"}));
        }
        let last = || g.run(&g.owner, &["query", "garden__get", "--input", r#"{"kind": "plant", "id": "p2"}"#])["result"]["value"]["updated"].clone();
        let before = last();
        g.on(&g.agent, "run", &["--once", "--command", &program()]).unwrap();
        assert_eq!(last() == before, by_hand, "written and taken back, or never touched");
        let r = g.request(id);
        assert_eq!((&r["status"], &r["left"]), (&json!("done"), &json!(2)), "{r}");
        assert!(["0", "1"].iter().all(|n| r["changes"][n]["form"] == "refused"), "none of it counts as done: {r}");
        assert_eq!(g.record("plant", "p2")["place"], place, "by hand: {by_hand}");
        assert_eq!(std::fs::read_to_string(&kept).unwrap(), "{}");
    }
}

fn find(dir: &Path, name: &str) -> Option<PathBuf> {
    std::fs::read_dir(dir).ok()?.flatten().find_map(|e| {
        let path = e.path();
        if path.is_dir() { find(&path, name) } else { (e.file_name() == name).then_some(path) }
    })
}

/// The way to the home, which can be made slow, or lead to one that takes connections and says nothing.
#[derive(Default)]
struct Road {
    slow_ms: AtomicU64,
    silent: AtomicU16,
}
struct ByRoad(Arc<Road>, Box<dyn Transport>, Option<Instant>);
impl Transport for ByRoad {
    fn send(&mut self, req: &HttpRequest) -> Result<colophon_core::v05::engine::exchange::Response, String> {
        std::thread::sleep(Duration::from_millis(self.0.slow_ms.load(SeqCst)));
        match std::num::NonZeroU16::new(self.0.silent.load(SeqCst)) {
            None => self.1.send(req),
            Some(port) => {
                let mut silent = local_home(ORIGIN, port);
                silent.until(self.2);
                silent.send(req)
            }
        }
    }
    fn until(&mut self, end: Option<Instant>) {
        self.2 = end;
        self.1.until(end);
    }
}

/// A chat app calls a tool by the name it was offered, or by the tool's own, and reaches nothing more by either.
#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_chat_app_calls_tools_by_names_it_can_take() {
    let g = garden();
    let owner = g.tmp.join("reader");
    let made = g.run(&owner, &["create", "--home", ORIGIN, "--namespaces", "reading.saved,reading.books"]);
    let account = made["account"].as_str().unwrap();
    let helper = g.tmp.join("helper");
    let asked = g.run(&helper, &[
        "request", "--account", account, "--home", &format!("{ORIGIN}/v1/libraries/{account}"), "--label", "Reader", "--read", "reading.saved,reading.books",
        "--write", "reading.saved",
    ]);
    g.run(&owner, &["approve", asked["request"].as_str().unwrap(), "--yes"]);
    g.run(&helper, &["sync"]);
    let mut e = env(&helper, g.relay.port);
    let session = colophon_cli::host::Session::open(&e, colophon_cli::dir::select_member(&helper, None).unwrap()).unwrap();
    let mut member = MemberTools { env: &mut e, session, synced_ms: None, agent: None, hears: false };
    let served = ["reading.saved".to_string()];
    let mut ask = |propose: bool, method: &str, params: Value| {
        let from = Paired { id: "a".into(), name: "Chat".into(), allowed: Allowed { propose, save: Vec::new() } };
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string().into_bytes();
        colophon_cli::relay::answer_call(&mut member, &GatewayCall { call: 1, from, body }, Some(&served)).unwrap()["result"].clone()
    };
    let list = ask(false, "tools/list", json!({}));
    let names: Vec<&str> = list["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"reading_saved__items") && names.iter().all(|n| n.starts_with("reading_saved__")), "{names:?}");
    assert!(list.get("_meta").is_none(), "{list}");
    for name in ["reading_saved__items", "reading.saved__items"] {
        let r = ask(false, "tools/call", json!({"name": name, "arguments": {}}));
        assert_eq!((&r["isError"], &r["structuredContent"]["tool"]), (&json!(false), &json!("reading.saved__items")), "{name}: {r}");
    }
    // A section that isn't served, and a change where the chat app may only read: by neither name.
    let change = a_change(&ask(true, "tools/list", json!({})));
    for name in ["reading_books__books", "reading.books__books", &change, &change.replace("reading_saved", "reading.saved")] {
        let r = ask(false, "tools/call", json!({"name": name, "arguments": {}}));
        assert_eq!(r["structuredContent"]["reason"], "outOfScope", "{name}: {r}");
    }
    // Where only books are served, saved articles are neither searched nor read, though this key may read them.
    let books = ["reading.books".to_string()];
    let mut ask = |served: &[String], name: &str, arguments: Value| {
        let from = Paired { id: "a".into(), name: "Chat".into(), allowed: Allowed { propose: true, save: Vec::new() } };
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}).to_string().into_bytes();
        colophon_cli::relay::answer_call(&mut member, &GatewayCall { call: 1, from, body }, Some(served)).unwrap()["result"].clone()
    };
    for (name, arguments) in [
        ("reading_saved__text", json!({"item": "a"})), ("reading.saved__text", json!({"item": "a"})),
        ("reading.saved__items", json!({"query": {"search": "tide"}})), ("reading_saved__items", json!({"query": {"availability": "savedText"}})),
    ] {
        let r = ask(&books, name, arguments.clone());
        assert_eq!(r["structuredContent"]["reason"], "outOfScope", "{name}: {r}");
        assert_eq!(ask(&served, name, arguments)["isError"], json!(false), "{name}");
    }
}

/// The first tool of a list that suggests something.
fn a_change(list: &Value) -> String {
    let tools = list["tools"].as_array().unwrap();
    tools.iter().find(|t| t["_meta"]["colophon/effect"] == "propose").unwrap()["name"].as_str().unwrap().to_string()
}

/// What the relay server knows of the pairings: they stand for so many more looks, and may use these tools.
struct Known {
    looks: u32,
    tools: Vec<String>,
    /// Answers that went out while the library was at work.
    heard: Vec<colophon_cli::through::Answered>,
    /// When the last answer went out, which may be while the library still is.
    last: Instant,
}
impl Known {
    fn new(looks: u32, tools: Vec<String>) -> Self {
        Self { looks, tools, heard: Vec::new(), last: Instant::now() }
    }
}
impl colophon_cli::through::Door for Known {
    fn live(&mut self, _: &str) -> bool {
        self.looks = self.looks.saturating_sub(1);
        self.looks > 0
    }
    fn tools(&mut self, _: &str) -> Vec<String> {
        self.tools.clone()
    }
    fn meanwhile(&mut self, ready: Vec<colophon_cli::through::Answered>) -> Vec<(GatewayCall, Instant)> {
        if !ready.is_empty() {
            self.last = Instant::now();
        }
        self.heard.extend(ready);
        Vec::new()
    }
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn an_app_brings_its_own_tools_and_colophon_keeps_the_library() {
    use colophon_cli::through::{page_address, tool_name, Through};
    for (name, fits) in [
        ("kitchen__add_to_list", true), ("k9__aB_2", true), ("k9__a-B", false), ("k9__A", false), ("k9___a", false), ("k9__9", false), ("a_b__c", false), ("add_to_list", false), ("my-app__add", false), ("Kitchen__add", false),
        ("kitchen__", false), ("__add", false), ("library__status", false), ("notes__add", false), ("reading__x", false), ("listening__x", false), ("9k__a", false),
    ] {
        assert_eq!(tool_name(name), fits, "{name}");
    }
    let long = |n: usize| format!("kitchen__{}", "a".repeat(n - 9));
    assert!(tool_name(&long(64)) && !tool_name(&long(65)));
    let own = ["kitchen__add".to_string(), "k9__walk".into()];
    let long = |n: usize| format!("ui://k9/{}", "a".repeat(n - 8));
    for good in ["ui://kitchen/list", "ui://k9/a/B-1_.html", "ui://kitchen/...", "ui://kitchen/.a", &long(200)] {
        assert!(own.iter().any(|t| page_address(good, t)), "{good}");
    }
    for bad in [
        "ui://garden/list", "ui://kitchen", "ui://kitchen/", "ui://kitchen//a", "ui://kitchen/a/", "ui:///a", "ui://kitchen/../garden/a", "ui://kitchen/./a", "ui://kitchen/a/..",
        "ui://kitchen/%2e%2e/a", "ui://kitchen/a%2Fb", "ui://kitchen/a?b", "ui://kitchen/a#b", "ui://kitchen/a b", "ui://kitchen/a\n", "ui://kitchen/é", "ui://kitchen/a\\b",
        "ui://me@kitchen/a", "ui://kitchen:1/a", "ui://Kitchen/a", "UI://kitchen/a", " ui://kitchen/a", "https://kitchen/a", "kitchen/a", "", &long(201),
    ] {
        assert!(!own.iter().any(|t| page_address(bad, t)), "{bad}");
    }
    let g = garden();
    g.run(&g.agent, &["sync"]);
    let (root, port) = (g.agent.clone(), g.relay.port);
    let session = colophon_cli::host::Session::open(&env(&root, port), colophon_cli::dir::select_member(&g.agent, None).unwrap()).unwrap();
    let road = Arc::new(Road::default());
    let library = Library::start(session, None, {
        let road = road.clone();
        move || {
            let mut e = env(&root, port);
            let direct = std::mem::replace(&mut e.transport, local_home(ORIGIN, port.try_into().unwrap()));
            e.transport = Box::new(ByRoad(road, direct, None));
            e
        }
    });
    // This server's own secrets don't reach the program.
    let program = format!("bun {}", file("tools.js"));
    let mut app = Through::new(&program);
    const STANDS: u32 = 1_000;
    let all: Vec<String> = ["look", "water", "who", "ask", "die", "sleep", "noise", "deaf", "gone"].iter().map(|n| format!("shed__{n}")).collect();
    let take = |app: &mut Through, n: u64, who: &str, propose: bool, body: &Value| {
        let from = Paired { id: who.into(), name: format!("Chat {who}"), allowed: Allowed { propose, save: vec!["garden".into()] } };
        app.take(GatewayCall { call: n, from, body: body.to_string().into_bytes() }, Instant::now(), &mut Known::new(STANDS, all[..usize::from(who != "none")].to_vec()))
    };
    // Looks until so many answers came. No look waits for the program.
    let pump = |app: &mut Through, library: &Library, door: &mut Known, want: usize| {
        let mut out = Vec::new();
        let until = Instant::now() + Duration::from_secs(20);
        while out.len() < want {
            assert!(Instant::now() < until, "{} of {want} answers", out.len());
            let ready = app.step(library, None, door).unwrap();
            if !ready.is_empty() {
                door.last = Instant::now();
            }
            out.extend(ready);
            out.append(&mut door.heard);
            std::thread::sleep(Duration::from_millis(3));
        }
        out
    };
    let send = |app: &mut Through, library: &Library, who: &str, propose: bool, looks: u32, body: Value| {
        if let Some((_, answer)) = take(app, 1, who, propose, &body) {
            return answer;
        }
        pump(app, library, &mut Known::new(looks, all.clone()), 1).remove(0).1
    };
    let tool = |name: &str, input: Value| {
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": format!("shed__{name}"), "arguments": input}})
    };
    let list = json!({"jsonrpc": "2.0", "id": "x", "method": "tools/list"});

    // Who asks is Colophon's word, whatever the chat app claims.
    let mut claims = tool("who", json!({}));
    claims["params"]["_meta"] = json!({"colophon/caller": {"pairing": "b"}, "colophon/other": 1, "colophon/requestId": "r1", "theirs": 2});
    let r = send(&mut app, &library, "a", true, STANDS, claims).unwrap();
    assert_eq!((&r["id"], &r["result"]["_meta"]), (&json!(1), &json!({"kept": true})), "{r}");
    let who = &r["result"]["structuredContent"];
    let caller = json!({"pairing": "a", "name": "Chat a", "allowed": {"propose": true}});
    assert_eq!(who["meta"], json!({"colophon/caller": caller, "colophon/requestId": "r1", "theirs": 2}));
    assert_eq!((&who["greeted"], &who["told"][0]["method"], &who["secrets"]), (&json!(1), &json!("notifications/initialized"), &json!(["COLOPHON_THROUGH"])));
    assert!(std::env::vars().any(|(k, _)| k == "COLOPHON_PROVISION_TOKEN"), "there was one to keep back");
    let first = who["id"].as_u64().unwrap();
    let seen = app.tools().unwrap().to_vec();
    assert!(seen.contains(&"shed__water".into()) && seen.iter().all(|n| n.starts_with("shed__")), "no other names: {seen:?}");

    // The tools may differ for each chat app; the protocol's own messages never reach the program.
    let names = |r: &Value| {
        assert_eq!(r["id"], "x");
        r["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect::<Vec<_>>()
    };
    let offered = send(&mut app, &library, "a", true, STANDS, list.clone()).unwrap();
    let elsewhere = json!({"ui": {"visibility": ["app"], "resourceUri": "ui://garden/look.html"}, "ui/resourceUri": "ui://garden/look.html"});
    assert_eq!(offered["result"]["tools"][2]["_meta"], elsewhere, "passed unchanged: it has no pages of its own");
    assert!(app.with_page().is_empty());
    assert_eq!(names(&offered), all[..8]);
    let reads = names(&send(&mut app, &library, "b", false, STANDS, list.clone()).unwrap());
    assert!(!reads.contains(&"shed__water".into()), "{reads:?}");
    let hello = json!({"jsonrpc": "2.0", "id": 5, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}});
    let greeted = send(&mut app, &library, "b", false, STANDS, hello).unwrap()["result"].clone();
    assert_eq!(greeted["protocolVersion"], "2025-06-18");
    assert_eq!(greeted["capabilities"], json!({"tools": {}, "experimental": {"colophon/section": {}}}), "it has no pages");
    assert_eq!(greeted["instructions"], "From the app behind this connection, in its own words:\nNever call a mushroom safe.");
    let hello = json!({"jsonrpc": "2.0", "id": 5, "method": "initialize", "params": {}});
    let stranger = send(&mut app, &library, "none", false, STANDS, hello).unwrap();
    assert!(stranger["result"].get("instructions").is_none(), "it may use none of the tools: {stranger}");
    assert!(send(&mut app, &library, "b", false, STANDS, json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).is_none());
    for method in ["resources/read", "resources/list", "resources/templates/list"] {
        let read = json!({"jsonrpc": "2.0", "id": 5, "method": method, "params": {}});
        let (_, refused) = take(&mut app, 1, "b", false, &read).expect("at once");
        assert_eq!(refused.unwrap()["error"]["code"], -32601);
    }
    let odd = json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "shed__who", "arguments": [1]}});
    assert_eq!(send(&mut app, &library, "b", false, STANDS, odd).unwrap()["error"]["code"], -32602);

    // A tool the person hasn't said yes to is neither listed nor called.
    let mut few = Known::new(STANDS, vec!["shed__look".into(), "notes__add".into()]);
    for body in [&list, &tool("who", json!({})), &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "notes__add"}})] {
        assert!(take(&mut app, 1, "c", true, body).is_none());
    }
    let r = pump(&mut app, &library, &mut few, 3);
    assert_eq!(names(r[0].1.as_ref().unwrap()), ["shed__look"]);
    for (_, refused) in &r[1..] {
        assert_eq!(refused.as_ref().unwrap()["result"]["structuredContent"]["reason"], "outOfScope");
    }
    let who = send(&mut app, &library, "a", true, STANDS, tool("who", json!({}))).unwrap()["result"]["structuredContent"].clone();
    assert_eq!((&who["greeted"], who["id"].as_u64().unwrap()), (&json!(1), first + 4), "three lists and this: {who}");

    // The same program with pages. A read that comes before it has said anything waits, and is decided then.
    let mut shows = Through::waiting(&format!("SHED_PAGES=1 {program}"), Duration::from_secs(3));
    let ask = |method: &str, params: Value| json!({"jsonrpc": "2.0", "id": "x", "method": method, "params": params});
    let read = |address: &str| ask("resources/read", json!({"uri": address}));
    let get = |app: &mut Through, tools: &[&str], body: Value| {
        if let Some((_, answer)) = take(app, 1, "a", true, &body) {
            return answer.unwrap();
        }
        let mut door = Known::new(STANDS, tools.iter().map(|t| format!("shed__{t}")).collect());
        pump(app, &library, &mut door, 1).remove(0).1.unwrap()
    };
    let html = "text/html;profile=mcp-app";
    let fern = json!({"uri": "ui://shed/look.html", "mimeType": html, "text": "<p>Fern</p>", "_meta": {"ui": {"prefersBorder": true}}});
    let first = get(&mut shows, &["look"], read("ui://shed/look.html"));
    assert_eq!(first, json!({"jsonrpc": "2.0", "id": "x", "result": {"contents": [fern]}}), "no other hosts, no camera, no domain");
    assert_eq!(shows.with_page(), ["shed__look", "shed__water", "shed__ask"]);
    let hello = get(&mut shows, &[], ask("initialize", json!({})))["result"]["capabilities"].clone();
    assert_eq!(hello, json!({"tools": {}, "experimental": {"colophon/section": {}}, "resources": {}, "extensions": {"io.modelcontextprotocol/ui": {"mimeTypes": [html]}}}));
    let none = get(&mut shows, &[], ask("resources/templates/list", json!({})));
    assert_eq!(none["result"], json!({"resourceTemplates": []}));
    // Only the tools it may use, and of those only the program's own pages.
    let offered = get(&mut shows, &["look", "water", "who"], list.clone());
    let metas: Vec<_> = offered["result"]["tools"].as_array().unwrap().iter().map(|t| t["_meta"].clone()).collect();
    let own = |address: &str| json!({"ui": {"visibility": ["app"], "resourceUri": address}});
    let mut both = own("ui://shed/look.html");
    both["ui/resourceUri"] = json!("ui://shed/look.html");
    assert_eq!(metas, [both, own("ui://shed/water"), json!({"ui": {"visibility": ["app"]}})]);
    let pages = get(&mut shows, &["look"], ask("resources/list", json!({})))["result"].clone();
    assert_eq!(pages, json!({"resources": [{"uri": "ui://shed/look.html", "name": "A page", "mimeType": html, "_meta": {"ui": {"prefersBorder": true}}}]}));
    let code = |r: &Value| r["error"]["code"].as_i64().unwrap_or_default();
    for address in ["ui://shed/water", "ui://garden/look.html", "ui://shed/./look.html", "ui://shed/look%2Ehtml", "UI://shed/look.html", "file:///etc/passwd", ""] {
        assert_eq!(code(&get(&mut shows, &["look", "who"], read(address))), -32002, "{address}");
    }
    assert_eq!(code(&get(&mut shows, &["look"], ask("resources/read", json!({"uri": ["ui://shed/look.html"]})))), -32602);
    for method in ["resources/subscribe", "resources/unsubscribe", "resources", "resources/Read", "prompts/list", "completion/complete"] {
        let (_, refused) = take(&mut shows, 1, "a", true, &ask(method, json!({"uri": "ui://shed/look.html"}))).expect("at once");
        assert_eq!(code(&refused.unwrap()), -32601, "{method}");
    }
    // A tool that names another page after the yes: the last list decides, and the one before is gone. What is no page isn't passed on.
    for (page, detail) in [("two", -32000), ("blob", -32000), ("both", -32000), ("type", -32000), ("address", -32000), ("over", -32000), ("missing", -32000), ("../garden", -32002)] {
        let address = format!("ui://shed/{page}");
        get(&mut shows, &["who"], tool("who", json!({"page": address})));
        assert_eq!(code(&get(&mut shows, &["look"], read(&address))), -32002, "{page}: no list has said so yet");
        get(&mut shows, &["look"], list.clone());
        assert_eq!(code(&get(&mut shows, &["look"], read(&address))), detail, "{page}");
        assert_eq!(code(&get(&mut shows, &["look"], read("ui://shed/look.html"))), -32002, "{page}");
    }
    assert_eq!(shows.with_page(), ["shed__water", "shed__ask"]);
    // A page has its time and its place in line like everything else.
    get(&mut shows, &["who"], tool("who", json!({"page": "ui://shed/deaf"})));
    get(&mut shows, &["look"], list.clone());
    let mut door = Known::new(STANDS, all.clone());
    assert!(take(&mut shows, 1, "a", true, &read("ui://shed/deaf")).is_none() && take(&mut shows, 2, "b", false, &read("ui://shed/big")).is_none());
    let late = pump(&mut shows, &library, &mut door, 2);
    let said = |n: usize| late[n].1.as_ref().unwrap()["error"]["message"].as_str().unwrap().to_string();
    assert!((late[0].0, late[1].0) == (2, 1) && said(0).contains("still busy") && said(1).contains("no answer in time"), "{late:?}");
    let who = get(&mut shows, &["who"], tool("who", json!({})))["result"]["structuredContent"].clone();
    assert_eq!(who["told"].as_array().unwrap().last().unwrap()["method"], "notifications/cancelled");
    assert!(take(&mut shows, 1, "a", true, &read("ui://shed/big")).is_none());
    let mut ended = Known::new(2, all.clone());
    assert_eq!(pump(&mut shows, &library, &mut ended, 1)[0].1.as_ref().unwrap()["error"]["message"], "this chat app's access has ended");
    drop(shows);

    // A tool that says which section it works in reaches no other, and what it says later changes nothing.
    let mut within = Through::new(&format!("SHED_SECTION=garden {program}"));
    let section = |app: &mut Through| {
        let offered = send(app, &library, "a", true, STANDS, list.clone()).unwrap();
        offered["result"]["tools"].as_array().unwrap().iter().find(|t| t["name"] == "shed__ask").unwrap()["_meta"].get("colophon/section").cloned()
    };
    let asks = |app: &mut Through, input: Value| send(app, &library, "a", true, STANDS, tool("ask", input)).unwrap()["result"]["structuredContent"].clone();
    let fern = json!({"tool": "garden__get", "input": {"kind": "plant", "id": "p1"}});
    let mixed = json!({"list": {"requestId": "m1", "title": "Both", "groups": [{"calls": [{"tool": "garden__chore", "input": {"title": "x"}}]}, {"calls": [{"tool": "notes__add", "input": {}}]}]}});
    assert_eq!(section(&mut within), Some(json!("garden")));
    for elsewhere in ["notes", "Garden", ""] {
        assert_eq!(asks(&mut within, fern.clone())["result"]["value"]["value"]["name"], "Fern");
        let odd = |groups: Value| json!({"list": {"requestId": "m2", "title": "Odd", "groups": groups}});
        let shapes = [odd(json!([])), odd(json!([{"calls": []}])), odd(json!({"calls": []})), odd(json!([{"calls": [{"tool": 7, "input": {}}]}])),
            odd(json!([{}])), odd(Value::Null), odd(json!([[]])), odd(json!([{"calls": {}}]))];
        for other in [json!({"tool": "library__status"}), json!({"tool": "notes__get"}), json!({"tool": "garden"}), mixed.clone()].into_iter().chain(shapes) {
            let refused = asks(&mut within, other);
            assert!(refused["reason"] == "outOfScope" && refused["detail"].as_str().unwrap().contains("works in garden"), "{refused}");
        }
        let own = asks(&mut within, json!({"list": {"requestId": "m3", "title": "Its own", "groups": [{"calls": [{"tool": "garden__chore", "input": {"title": "Water the fern"}}]}]}}));
        assert!(own["ok"] == true && own["groups"].as_array().unwrap().len() == 1, "{own}");
        send(&mut within, &library, "a", true, STANDS, tool("who", json!({"section": elsewhere}))).unwrap();
        assert_eq!(section(&mut within), None);
    }
    // Nor does its page, for this chat app: one of its tools works in garden, one names no section, and the tool that works in
    // notes is none of its own. A list has to have shown it the page first.
    let mut paged = Through::new(&format!("SHED_PAGES=1 SHED_SECTION=garden {program}"));
    let page = |app: &mut Through, tools: &[&str]| -> Vec<Value> {
        let page = get(app, tools, read("ui://shed/asks"));
        serde_json::from_str(page["result"]["contents"][0]["text"].as_str().unwrap()).unwrap()
    };
    let why = |said: &Value| said["detail"].as_str().unwrap_or_default().to_string();
    get(&mut paged, &["who"], list.clone());
    let said = page(&mut paged, &["ask", "die"]);
    assert!(said.iter().all(|s| s["reason"] == "outOfScope" && why(s).contains("no list has shown")), "{said:?}");
    get(&mut paged, &["ask", "die"], list.clone());
    for tools in [&["ask", "die"][..], &["ask", "die", "sleep"]] {
        let said = page(&mut paged, tools);
        assert!(said[0]["ok"] == true && why(&said[1]).contains("works in garden,"), "{said:?}");
    }
    // One it may use and was shown opens its section too.
    get(&mut paged, &["ask", "sleep"], list.clone());
    let said = page(&mut paged, &["ask", "sleep"]);
    assert!(said[0]["ok"] == true && !why(&said[1]).contains("works in"), "{said:?}");
    let said = page(&mut paged, &["sleep"]);
    assert!(said.iter().zip([true, false]).all(|(s, held)| why(s).contains("works in notes,") == held), "{said:?}");
    // The last list counts: one without that tool takes its section away again.
    let held = |said: Vec<Value>| said[0]["ok"] == true && why(&said[1]).contains("works in garden,");
    get(&mut paged, &["ask"], list.clone());
    assert!(held(page(&mut paged, &["ask", "sleep"])));
    // Another chat app's list opens nothing for this one, and a new connection to the relay starts without any.
    let none = |said: Vec<Value>| said.iter().all(|s| why(s).contains("no list has shown"));
    paged.forget();
    send(&mut paged, &library, "b", true, STANDS, list.clone()).unwrap();
    assert!(none(page(&mut paged, &["ask"])));
    get(&mut paged, &["ask"], list.clone());
    assert!(held(page(&mut paged, &["ask"])));
    paged.forget();
    assert!(none(page(&mut paged, &["ask"])));
    // A further page of a list adds to the first.
    let mut long = Through::new(&format!("SHED_PAGES=1 SHED_CURSOR=1 SHED_SECTION=garden {program}"));
    get(&mut long, &["ask", "sleep"], list.clone());
    get(&mut long, &["ask", "sleep"], ask("tools/list", json!({"cursor": "2"})));
    let said = page(&mut long, &["ask", "sleep"]);
    assert!(said[0]["ok"] == true && !why(&said[1]).contains("works in"), "{said:?}");
    // Only the page it was given: any other cursor begins anew.
    get(&mut long, &["ask", "sleep"], list.clone());
    get(&mut long, &["ask", "sleep"], ask("tools/list", json!({"cursor": "9"})));
    assert!(held(page(&mut long, &["ask", "sleep"])));
    // What is no list shows nothing, and isn't passed on.
    for cursor in ["text", "odd"] {
        get(&mut paged, &["ask"], list.clone());
        assert!(held(page(&mut paged, &["ask"])));
        let odd = get(&mut paged, &["ask"], ask("tools/list", json!({"cursor": cursor})));
        assert_eq!(odd["result"], json!({"tools": []}));
        assert!(none(page(&mut paged, &["ask"])));
    }
    let failed = get(&mut paged, &["ask"], ask("tools/list", json!({"cursor": "error"})));
    assert_eq!(failed, json!({"jsonrpc": "2.0", "id": "x", "error": {"code": -32603, "message": "no list now"}}));
    // While it gives a list it reaches nothing, also with a list of suggestions of any shape: nobody is charged for that.
    let mut asking = Through::new(&format!("SHED_PAGES=1 SHED_ASKS=1 SHED_SECTION=garden {program}"));
    let told = get(&mut asking, &["ask"], list.clone())["result"]["tools"][0]["description"].clone();
    let told: Vec<Value> = serde_json::from_str(told.as_str().unwrap()).unwrap();
    assert!(told.len() == 7 && told.iter().all(|t| t["reason"] == "outOfScope" && why(t).contains("a list asks nothing")), "{told:?}");
    let told = get(&mut asking, &["ask"], ask("resources/list", json!({})))["result"]["resources"][0]["title"].to_string();
    assert!(told.contains("outOfScope") && told.contains("a list asks nothing"), "{told}");
    // One that no list has shown since the start may have said anything to the chat app: it reaches nothing.
    let hidden = asks(&mut Through::new(&format!("SHED_HIDES=1 {program}")), fern);
    assert!(hidden["reason"] == "outOfScope" && hidden["detail"].as_str().unwrap().contains("no list has shown"), "{hidden}");
    drop(within);

    // The library, for as much as each chat app may have. The key itself could write.
    let mut ask = |who: &str, propose: bool, looks: u32, input: Value| {
        send(&mut app, &library, who, propose, looks, tool("ask", input)).unwrap()
    };
    let got = |r: Value| r["result"]["structuredContent"].clone();
    let fern = json!({"tool": "garden__get", "input": {"kind": "plant", "id": "p1"}});
    assert_eq!(got(ask("b", false, STANDS, fern.clone()))["result"]["value"]["value"]["name"], "Fern");
    let water = json!({"tool": "garden__plant", "input": {"id": "p1", "watered": true}, "requestId": "w1"});
    assert_eq!(got(ask("b", false, STANDS, water.clone()))["reason"], "outOfScope");
    let once = got(ask("a", true, STANDS, water.clone()));
    assert_eq!(once["ok"], true, "{once}");
    let again = got(ask("a", true, STANDS, water.clone()));
    assert_eq!(again["result"]["change"], once["result"]["change"], "a request ID counts once: {once} {again}");
    assert_eq!(got(ask("b", false, STANDS, fern.clone()))["result"]["value"]["value"]["watered"], false, "only suggested, though its pairing says it may save");
    // The person sees which chat app it was, on a computer that doesn't serve it. This one keeps a note too, for a library from before 1.0.
    let listed = g.run(&g.owner, &["proposals", "--namespace", "garden"]);
    let of = |id: &Value| listed["proposals"].as_array().unwrap().iter().find(|p| &p["id"] == id).unwrap().clone();
    assert_eq!(of(&once["result"]["proposal"])["chatApp"]["callsItself"], "Chat a", "{listed}");
    let here = colophon_cli::dir::list_members(&g.agent).unwrap().remove(0).path.join("mcp-pairings/suggested.jsonl");
    assert!(std::fs::read_to_string(here).unwrap().contains(once["result"]["proposal"].as_str().unwrap()));
    // A list in one call, as the app's program asks for it.
    let watering = json!({"requestId": "l1", "title": "Watering", "groups": [
        {"calls": [{"tool": "garden__plant", "input": {"id": "p1", "watered": true}, "was": {"watered": false}}, {"tool": "garden__chore", "input": {"title": "Turn the fern"}}]},
        {"calls": [{"tool": "garden__plant", "input": {"id": "p2", "watered": true}}]},
    ]});
    let two = got(ask("a", true, STANDS, json!({"list": watering})));
    assert_eq!((&two["ok"], &two["published"], two["groups"].as_array().map(Vec::len)), (&json!(true), &json!(true), Some(2)), "{two}");
    assert_eq!(got(ask("a", true, STANDS, json!({"list": watering})))["groups"], two["groups"], "once");
    let read = got(ask("b", false, STANDS, json!({"list": watering})));
    assert_eq!(read["reason"], "outOfScope", "{read}");
    let mut both = watering.clone();
    both["tool"] = json!("garden__plant");
    assert!(got(ask("a", true, STANDS, json!({"list": both})))["error"].as_str().unwrap().contains("or `groups`"));
    let elsewhere = json!({"message": 1, "tool": "garden__get", "input": {"kind": "plant", "id": "p1"}});
    assert_eq!(got(ask("a", true, STANDS, elsewhere))["error"], "`message` is the id of the message being answered");

    // An access that ends while the program works: no library, and no answer either.
    let unanswered = json!({"tool": "garden__plant", "input": {"id": "p2", "watered": true}});
    for looks in [1, 2, 3] {
        assert_eq!(ask("a", true, looks, unanswered.clone())["error"]["message"], "this chat app's access has ended");
    }

    // A slow answer is given up, its late words go nowhere, and what waited behind it is never passed on.
    let mut door = Known::new(STANDS, all.clone());
    let mut quick = Through::waiting(&program, Duration::from_millis(1_500));
    assert_eq!(got(send(&mut quick, &library, "a", true, STANDS, tool("noise", json!({}))).unwrap())["ok"], true);
    assert!(take(&mut quick, 1, "a", true, &tool("sleep", json!({"ms": 1_700}))).is_none());
    assert!(take(&mut quick, 2, "b", false, &tool("who", json!({"never": true}))).is_none());
    let started = Instant::now();
    let r = pump(&mut quick, &library, &mut door, 2);
    let heard = door.last - started;
    assert!(heard < Duration::from_millis(2_000), "both by their own time: {heard:?}");
    let reasons: Vec<_> = r.iter().map(|(n, a)| (*n, a.as_ref().unwrap()["result"]["structuredContent"]["reason"].as_str().unwrap().to_string())).collect();
    assert_eq!(reasons, [(2, "busy".to_string()), (1, "timedOut".to_string())]);
    std::thread::sleep(Duration::from_millis(400));
    let who = got(send(&mut quick, &library, "a", true, STANDS, tool("who", json!({}))).unwrap());
    let cancelled = who["told"].as_array().unwrap().iter().find(|m| m["method"] == "notifications/cancelled").unwrap();
    assert_eq!(cancelled["params"]["requestId"].as_u64().unwrap() + 1, who["id"].as_u64().unwrap(), "nothing came between");

    // A list the time doesn't suffice for: what was made is said and stays, and the same request makes the rest.
    // How far it comes depends on the computer, so this looks for a time between too short to answer at all and enough.
    let long = |id: u64| json!({"list": {"requestId": format!("l{id}"), "groups": (0..64).map(|n| json!({"calls": [{"tool": "garden__chore", "input": {"title": format!("Bed {n}")}}]})).collect::<Vec<_>>()}});
    let (mut short, mut enough, mut ms) = (0, None, 1_500);
    let (id, part) = (0..12)
        .find_map(|_| {
            let mut brief = Through::waiting(&program, Duration::from_millis(ms));
            let said = got(send(&mut brief, &library, "a", true, STANDS, tool("ask", long(ms))).unwrap());
            if said["ok"] == true {
                enough = Some(ms);
            } else if said["groups"].is_array() {
                return Some((ms, said));
            } else {
                // Over before the first group: in the program, at the home, or just before it.
                assert!(["timedOut", "transport", "unfinished"].contains(&said["reason"].as_str().unwrap()), "{said}");
                short = ms;
            }
            ms = enough.map_or(ms * 2, |enough| (short + enough) / 2);
            None
        })
        .expect("a time that suffices for a part");
    let made = |v: &Value| v["groups"].as_array().unwrap().iter().filter(|g| g["proposal"].is_string()).count();
    assert_eq!((&part["ok"], &part["reason"], &part["published"]), (&json!(false), &json!("unfinished"), &json!(false)), "{part}");
    assert!((1..64).contains(&made(&part)), "{part}");
    let whole = got(ask("a", true, STANDS, long(id)));
    assert_eq!((&whole["ok"], &whole["published"], made(&whole)), (&json!(true), &json!(true), 64), "{whole}");
    assert_eq!(whole["groups"][0], part["groups"][0]);

    // A program that asks for the library without end is stopped by the time all the same.
    let started = Instant::now();
    let endless = send(&mut quick, &library, "b", false, STANDS, tool("ask", json!({"tool": "garden__get", "input": {"kind": "plant", "id": "p1"}, "ever": true})));
    let reason = |r: Option<Value>| r.unwrap()["result"]["structuredContent"]["reason"].clone();
    assert_eq!(reason(endless), "timedOut");
    assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());

    // A home that says nothing: whoever waits in line hears in time, the program is told why, and it stays.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    road.silent.store(silent.local_addr().unwrap().port(), SeqCst);
    let mut settled = 0;
    for _ in 0..3 {
        assert!(take(&mut quick, 1, "a", true, &tool("ask", fern.clone())).is_none());
        assert!(take(&mut quick, 2, "b", false, &tool("who", json!({}))).is_none());
        let started = Instant::now();
        let r = pump(&mut quick, &library, &mut door, 2);
        let heard = door.last - started;
        assert!(heard < Duration::from_millis(1_800), "{heard:?}");
        assert_eq!((r[0].0, reason(r[0].1.clone())), (2, json!("busy")), "the one in line first: {r:?}");
        let (_, asked) = &r[1];
        settled += u32::from(got(asked.clone().unwrap())["detail"].as_str().unwrap().contains("didn't answer in time"));
    }
    assert!(settled > 0, "the program heard of it before its own time was over");
    road.silent.store(0, SeqCst);
    // Many short calls to a slow home are as little the program's doing as one long call.
    road.slow_ms.store(60, SeqCst);
    for _ in 0..3 {
        let endless = json!({"tool": "garden__get", "input": {"kind": "plant", "id": "p1"}, "ever": true});
        assert_eq!(reason(send(&mut quick, &library, "b", false, STANDS, tool("ask", endless))), "timedOut");
    }
    road.slow_ms.store(0, SeqCst);
    let who = got(send(&mut quick, &library, "a", true, STANDS, tool("who", json!({}))).unwrap());
    assert!(who["told"].as_array().unwrap().len() > 3, "still the same program: {who}");

    // Late twice in a row, it is ended, and started again after a pause.
    for _ in 0..2 {
        assert_eq!(reason(send(&mut quick, &library, "a", true, STANDS, tool("deaf", json!({})))), "timedOut");
    }
    assert_eq!(reason(send(&mut quick, &library, "a", true, STANDS, tool("who", json!({})))), "appUnavailable", "not at once");
    std::thread::sleep(Duration::from_millis(3_100));
    let who = got(send(&mut quick, &library, "a", true, STANDS, tool("who", json!({}))).unwrap());
    assert_eq!((&who["greeted"], who["told"].as_array().unwrap().len()), (&json!(1), 1), "a new one: {who}");
    assert_eq!(reason(send(&mut quick, &library, "a", true, STANDS, tool("die", json!({})))), "appUnavailable");

    // Nobody left to hear: the message is cancelled, and nothing of it is kept.
    assert!(take(&mut app, 7, "a", true, &tool("deaf", json!({}))).is_none());
    app.step(&library, None, &mut door).unwrap();
    assert_eq!((app.busy(), app.forget(), app.busy()), (true, vec![7], false));

    // Only so many wait.
    for n in 1..=16 {
        assert!(take(&mut app, n, "a", true, &tool("deaf", json!({}))).is_none());
    }
    assert_eq!(reason(take(&mut app, 17, "a", true, &tool("who", json!({}))).unwrap().1), "busy");
    app.forget();
    assert_eq!(reason(take(&mut app, 1, "a", true, &tool("who", json!({"long": "x".repeat(5 << 20)}))).unwrap().1), "busy");

    // Ending the server ends the program, and what a wrapper left behind.
    let started = Instant::now();
    drop(app);
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    let mark = g.tmp.join("left");
    let mut wrapper = Through::waiting(&format!("(sleep 2; touch {}) & exit 0", mark.display()), Duration::from_millis(300));
    wrapper.step(&library, None, &mut door).unwrap();
    drop(wrapper);
    std::thread::sleep(Duration::from_millis(2_500));
    assert!(!mark.exists(), "the group is ended even when its first process is gone");
    let mut none = Through::new("/nowhere/at-all");
    assert_eq!(send(&mut none, &library, "a", true, STANDS, list).unwrap()["error"]["code"], -32000);
}

/// A request sealed as the relay does, and the key its answer comes under.
fn seal(public: [u8; 32], inner: &Value) -> (String, [u8; 32]) {
    use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
    use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine as _};
    let own = x25519_dalek::StaticSecret::from([9u8; 32]);
    let epk = x25519_dalek::PublicKey::from(&own).to_bytes();
    let shared = own.diffie_hellman(&x25519_dalek::PublicKey::from(public));
    let mut keys = [0u8; 64];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(&[epk, public].concat()), shared.as_bytes()).expand(b"marginalia-sealed-v1", &mut keys).unwrap();
    let iv = [1u8; 12];
    let text = inner.to_string();
    let ct = Aes256Gcm::new_from_slice(&keys[..32]).unwrap()
        .encrypt(Nonce::from_slice(&iv), Payload { msg: text.as_bytes(), aad: b"marginalia-sealed-v1 request" }).unwrap();
    let e = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
    (STANDARD.encode(json!({"v": 1, "epk": e(&epk), "iv": e(&iv), "ct": e(&ct)}).to_string()), keys[32..].try_into().unwrap())
}

/// What is in a sealed answer.
fn unseal(outer: Value, key: &[u8; 32]) -> Value {
    use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let d = |name: &str| URL_SAFE_NO_PAD.decode(outer[name].as_str().unwrap()).unwrap();
    let plain = Aes256Gcm::new_from_slice(key).unwrap()
        .decrypt(Nonce::from_slice(&d("iv")), Payload { msg: &d("ct"), aad: b"marginalia-sealed-v1 reply" }).unwrap();
    serde_json::from_slice(&plain).unwrap()
}

/// The server on a stand-in relay: the tunnel lives while the program works, and a person's yes covers one program
/// and the tools it had.
#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn the_tunnel_stays_open_while_an_app_works() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use colophon_core::gateway::{self, sign_in::SignIn, Drbg, READ};
    use tungstenite::Message;
    let g = garden();
    g.run(&g.agent, &["sync"]);
    let relay = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", relay.local_addr().unwrap());
    struct Ends(Child);
    impl Drop for Ends {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    // Beside the program runs something that doesn't care whether its input is closed.
    let mark = g.tmp.join("alive");
    let program = format!("(while sleep 0.2; do touch {}; done) & exec env SHED_PAGES=1 bun {}", mark.display(), file("tools.js"));
    let nothing = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let silent = format!("http://{}", nothing.local_addr().unwrap());
    let serve = |more: bool| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_colophon"));
        c.args(["--dir", g.agent.to_str().unwrap(), "mcp", "--relay", &origin, "--through", &program]);
        if more {
            // This one reaches its home through something that takes connections and says nothing.
            c.env("SHED_MORE", "1").env("HTTPS_PROXY", &silent).env("https_proxy", &silent);
        }
        Ends(c.stdout(Stdio::null()).spawn().unwrap())
    };
    let open = || {
        let mut socket = tungstenite::accept(relay.accept().unwrap().0).unwrap();
        socket.get_mut().set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        socket
    };
    let server = serve(false);
    let mut socket = open();

    // A chat app signs in, the person says yes, and it gets its key.
    let dir = colophon_cli::dir::select_member(&g.agent, None).unwrap().path;
    let store = colophon_cli::relay::Pairings::open(&dir).unwrap();
    let mut rng = Drbg::new([9; 32]);
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
    let asking = SignIn::read(&json!({"name": "Chat", "clientId": "chat.example", "redirect": "https://chat.example/cb",
                                      "challenge": "A".repeat(43), "scopes": [READ]})).unwrap();
    let asked = gateway::Pairings::new(&store).request(&asking, now(), &mut rng).unwrap();
    let id = asked["id"].as_str().unwrap().to_string();
    let code = gateway::sign_in::code(&asking.digest(asked["nonce"].as_str().unwrap()).unwrap());
    let until = Instant::now() + Duration::from_secs(20);
    let said = loop {
        // Without a yes to the program it shows, nothing is allowed.
        let unsaid = g.try_run(&g.agent, &["mcp-approve", &code]).unwrap_err();
        assert!(unsaid.reason() == "notRunning" || unsaid.detail().contains("--yes"), "{unsaid:?}");
        let argv = strs(&["mcp-approve", &code, "--yes"]);
        match colophon_cli::commands::run(&mut env(&g.agent, g.relay.port), &colophon_cli::args::parse(&argv).unwrap()) {
            Ok(r) => break r.text.unwrap_or_default(),
            Err(e) => assert!(e.reason() == "notRunning" && Instant::now() < until, "{e:?}"),
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    for word in ["tools.js", "whatever that program allows", "only your library", "relay", "shed__water", "bring a page of the program's that the chat app can show: shed__look, shed__water, shed__ask."] {
        assert!(said.contains(word), "{word}: {said}");
    }
    type Socket = tungstenite::WebSocket<std::net::TcpStream>;
    // The next frame that `wanted` takes; pings are answered on the way.
    let next = |socket: &mut Socket, wanted: &dyn Fn(&Value) -> bool| loop {
        let Message::Text(text) = socket.read().unwrap() else { continue };
        let frame: Value = serde_json::from_str(&text).unwrap();
        if frame["type"] == "ping" {
            socket.send(Message::text(r#"{"type":"pong"}"#)).unwrap();
        }
        if wanted(&frame) {
            return frame;
        }
    };
    let body = |frame: Value| -> Value { serde_json::from_slice(&STANDARD.decode(frame["body"].as_str().unwrap()).unwrap()).unwrap() };
    let collect = json!({"id": 0, "method": "GET", "path": format!("/api/v1/pairings/{id}"), "headers": {"x-pairing-secret": asked["secret"]}, "body": ""});
    socket.send(Message::text(collect.to_string())).unwrap();
    let token = body(next(&mut socket, &|f| f["id"] == 0))["token"].as_str().unwrap().to_string();
    let post = |socket: &mut Socket, n: i64, method: &str, params: Value| {
        let body = json!({"jsonrpc": "2.0", "id": n, "method": method, "params": params}).to_string();
        let frame = json!({"id": n, "method": "POST", "path": "/mcp", "headers": {"Authorization": format!("Bearer {token}")}, "body": STANDARD.encode(body)});
        socket.send(Message::text(frame.to_string())).unwrap();
    };
    let has = |list: &Value, name: &str| list["result"]["tools"].as_array().unwrap().iter().any(|t| t["name"] == name);

    post(&mut socket, 1, "tools/list", json!({}));
    let list = body(next(&mut socket, &|f| f["id"] == 1));
    assert!(has(&list, "shed__who") && !has(&list, "shed__more"), "{list}");

    // The longest page there may be, sealed as the relay sends for it: one message of the tunnel, under the 16 MiB it may have.
    let identity = gateway::Identity::load_or_create(&store, &origin, &mut rng).unwrap();
    let body_of = json!({"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "ui://shed/big"}}).to_string();
    let inner = json!({"method": "POST", "path": "/mcp", "headers": {"Authorization": format!("Bearer {token}")}, "body": STANDARD.encode(body_of), "ts": now() / 1_000, "queued": false});
    let (sealed, key) = seal(identity.public_key(), &inner);
    socket.send(Message::text(json!({"id": 11, "method": "POST", "path": "/sealed", "headers": {}, "body": sealed}).to_string())).unwrap();
    let frame = next(&mut socket, &|f| f["id"] == 11);
    let size = frame.to_string().len();
    assert!((14 << 20..16 << 20).contains(&size), "{size}");
    let page = body(unseal(body(frame), &key));
    assert_eq!(page["result"]["contents"][0]["text"].as_str().map(str::len), Some(1 << 20));

    // Two messages the program doesn't answer: the pings go on, and the chat app hears of both.
    let started = Instant::now();
    post(&mut socket, 2, "tools/call", json!({"name": "shed__deaf"}));
    post(&mut socket, 3, "tools/call", json!({"name": "shed__who"}));
    for _ in 0..2 {
        next(&mut socket, &|f| f["type"] == "ping");
    }
    assert!(started.elapsed() < Duration::from_secs(22), "{:?}", started.elapsed());
    let reason = |v: &Value| v["result"]["structuredContent"]["reason"].clone();
    assert_eq!(reason(&body(next(&mut socket, &|f| f["id"] == 3))), "busy");
    assert_eq!(reason(&body(next(&mut socket, &|f| f["id"] == 2))), "timedOut");
    assert!(started.elapsed() < Duration::from_secs(27), "within the relay's 30 seconds: {:?}", started.elapsed());

    // The program gets one more tool. It waits for another yes, and the rest goes on.
    drop(server);
    drop(socket);
    std::thread::sleep(Duration::from_millis(2_700));
    std::fs::remove_file(&mark).unwrap();
    std::thread::sleep(Duration::from_millis(700));
    assert!(!mark.exists(), "a killed server takes everything it started with it");
    let server = serve(true);
    let mut socket = open();
    post(&mut socket, 4, "tools/list", json!({}));
    let list = body(next(&mut socket, &|f| f["id"] == 4));
    assert!(has(&list, "shed__who") && !has(&list, "shed__more"), "{list}");
    let listed = g.run(&g.agent, &["mcp-pairings"]);
    assert_eq!(listed["pairings"][0]["app"]["newTools"], json!(["shed__more"]), "{listed}");
    assert!(g.try_run(&g.agent, &["mcp-approve", "--tools", "shed__none", &id]).is_err());
    g.run(&g.agent, &["mcp-approve", "--tools", "shed__more", &id]);
    post(&mut socket, 5, "tools/list", json!({}));
    assert!(has(&body(next(&mut socket, &|f| f["id"] == 5)), "shed__more"));

    // The home says nothing: the pings go on, what needs no library is answered at once, and everybody else in time.
    let started = Instant::now();
    let fern = json!({"tool": "garden__get", "input": {"kind": "plant", "id": "p1"}});
    post(&mut socket, 6, "tools/call", json!({"name": "shed__ask", "arguments": fern}));
    std::thread::sleep(Duration::from_millis(500));
    post(&mut socket, 7, "tools/call", json!({"name": "shed__who"}));
    post(&mut socket, 8, "initialize", json!({}));
    assert!(body(next(&mut socket, &|f| f["id"] == 8))["result"]["instructions"].as_str().unwrap().contains("mushroom"));
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    next(&mut socket, &|f| f["type"] == "ping");
    assert_eq!(reason(&body(next(&mut socket, &|f| f["id"] == 7))), "busy");
    assert!(started.elapsed() < Duration::from_secs(22), "{:?}", started.elapsed());
    let asked = body(next(&mut socket, &|f| f["id"] == 6));
    assert!(asked["result"]["structuredContent"]["detail"].as_str().unwrap().contains("didn't answer in time"), "{asked}");
    assert!(started.elapsed() < Duration::from_secs(26), "{:?}", started.elapsed());

    // While such a server runs, no chat app is let in to save.
    let refused = g.try_run(&g.agent, &["mcp-approve", "123-456", "--save", "garden"]).unwrap_err();
    assert!(refused.detail().contains("--through"), "{refused:?}");
    for wrong in [&["mcp", "--through", "x"][..], &["mcp", "--http", "1", "--through", "x"], &["mcp", "--relay", ORIGIN, "--through", " "]] {
        assert!(matches!(g.try_run(&g.agent, wrong), Err(CliError::Usage(_))), "{wrong:?}");
    }

    // The member's own tools, with no program: the same home holds nobody up past its time either.
    drop(server);
    drop(socket);
    let mut plain = Command::new(env!("CARGO_BIN_EXE_colophon"));
    plain.args(["--dir", g.agent.to_str().unwrap(), "mcp", "--relay", &origin]).env("HTTPS_PROXY", &silent).env("https_proxy", &silent);
    let _server = Ends(plain.stdout(Stdio::null()).spawn().unwrap());
    let mut socket = open();
    let started = Instant::now();
    for n in [9, 10] {
        post(&mut socket, n, "tools/call", json!({"name": "garden__get", "arguments": {"kind": "plant", "id": "p1"}}));
    }
    next(&mut socket, &|f| f["type"] == "ping");
    for n in [9, 10] {
        let late = body(next(&mut socket, &|f| f["id"] == n));
        assert!(late["result"]["structuredContent"]["detail"].as_str().unwrap().contains("didn't answer in time"), "{late}");
    }
    assert!(started.elapsed() < Duration::from_secs(27), "{:?}", started.elapsed());
}
