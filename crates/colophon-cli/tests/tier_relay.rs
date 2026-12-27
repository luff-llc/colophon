//! `colophon tier` against the reference relay: every part starts on this computer, the owner lets
//! one reach further, a member allowed to read the tiers sees it, and neither that member nor the
//! tier itself changes who has access.
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked:
//!
//! ```text
//! cargo build --target wasm32-unknown-unknown --release -p colophon-home-wasm
//! COLOPHON_HOME_WASM=<target>/wasm32-unknown-unknown/release/colophon_home_wasm.wasm \
//!   cargo test -p colophon-cli --test tier_relay -- --ignored
//! ```
#![allow(clippy::unwrap_used)]

mod relay_support;
use relay_support::{env, start, start_at, strs, ORIGIN, TOKEN};

use colophon_cli::args;
use colophon_cli::error::{CliError, CliResult};
use colophon_cli::transport::{HttpRequest, Transport};
use colophon_core::v05::engine::exchange::{Method, Response};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn run(root: &Path, port: u16, argv: &[&str]) -> CliResult<Value> {
    for _ in 0..10 {
        match colophon_cli::commands::run(&mut env(root, port), &args::parse(&strs(argv))?) {
            Err(CliError::Transport { retry_after: Some(s), .. }) => {
                std::thread::sleep(std::time::Duration::from_secs(s))
            }
            r => return r.map(|r| r.value),
        }
    }
    panic!("{argv:?}: the home kept asking to wait");
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn the_owner_says_how_far_a_part_reaches_and_no_one_gains_access() {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-tier-{tag}"));
    let relay = start(&tmp.join("relay"));
    let p = relay.port;
    let (owner, server, phone) = (tmp.join("owner"), tmp.join("server"), tmp.join("phone"));

    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let made = run(&owner, p, &["create", "--home", ORIGIN, "--namespaces", "notes,reading.saved"]);
    let made = made.unwrap();
    let account = made["account"].as_str().unwrap().to_string();
    let home = made["home"].as_str().unwrap().to_string();

    let listed = run(&owner, p, &["tier"]).unwrap();
    assert!(!listed["tiers"].as_array().unwrap().is_empty());
    assert!(listed["tiers"].as_array().unwrap().iter().all(|t| t["tier"] == "local"), "{listed}");

    // Reaching further needs a yes, and changes nothing without one.
    assert!(run(&owner, p, &["tier", "notes", "tailnet"]).is_err());
    assert_eq!(run(&owner, p, &["tier", "notes"]).unwrap()["tier"], "local");
    assert!(run(&owner, p, &["tier", "notes", "everyone", "--yes"]).is_err());
    assert!(run(&owner, p, &["tier", "nothing.here", "public", "--yes"]).is_err());

    // A page server is let in to write notes, before any tier is set.
    let ask = |root: &Path, label: &str, more: &[&str]| {
        let mut argv = vec!["request", "--account", &account, "--home", &home, "--label", label];
        argv.extend(more);
        run(root, p, &argv).unwrap()["request"].as_str().unwrap().to_string()
    };
    let request = ask(&server, "Pages", &["--write", "notes"]);
    run(&owner, p, &["approve", &request, "--yes"]).unwrap();
    let held = run(&owner, p, &["members"]).unwrap();

    // The first tier marks the device as the owner's.
    let set = run(&owner, p, &["tier", "notes", "tunnel", "--yes"]).unwrap();
    assert_eq!(set["linksDevice"], true);
    assert_eq!((&set["from"], &set["tier"], &set["published"]), (&"local".into(), &"tunnel".into(), &true.into()));
    assert_eq!(run(&owner, p, &["tier", "notes"]).unwrap()["tier"], "tunnel");
    assert_eq!(run(&owner, p, &["tier", "reading.saved"]).unwrap()["tier"], "local");

    // The tier moved; the server's own access did not.
    let pages = |members: &Value| {
        let all = members["members"].as_array().unwrap();
        all.iter().find(|m| m["member"]["label"] == "Pages").unwrap()["member"]["grant"].clone()
    };
    let now = run(&owner, p, &["members"]).unwrap();
    assert_eq!(pages(&held), pages(&now));

    // Without a grant on the tiers the server is refused, and is not told `local`.
    let refused = run(&server, p, &["tier", "notes"]).unwrap_err();
    assert!(!refused.to_string().is_empty());
    // Write on the namespace is still not enough to set a tier: only the owner's device may.
    let request = ask(&phone, "Phone", &["--role", "device", "--write", "library.tiers"]);
    run(&owner, p, &["approve", &request, "--yes"]).unwrap();
    let forged = run(&phone, p, &["write", "library.tiers", "tier", r#"{"id":"notes","tier":"public"}"#]);
    assert!(forged.unwrap_err().to_string().contains("writers: tier"));
    // It reads the tier it may not set.
    assert_eq!(run(&phone, p, &["read", "library.tiers", "get", r#"{"kind":"tier","id":"notes"}"#]).unwrap()["value"]["value"]["tier"], "tunnel");

    // The owner's own device is not listed as someone else's, checked or not.
    assert!(!now.to_string().contains("linkedPerson"), "{now}");
    assert_eq!(run(&owner, p, &["tier", "notes"]).unwrap()["tier"], "tunnel");

    // The device is marked once, not each time.
    assert_eq!(run(&owner, p, &["tier", "notes", "public", "--yes"]).unwrap()["linksDevice"], false);

    // Nearer needs no yes, and a member that reads the tiers sees it.
    run(&owner, p, &["tier", "notes", "local"]).unwrap();
    let seen = run(&phone, p, &["read", "library.tiers", "get", r#"{"kind":"tier","id":"notes"}"#]).unwrap();
    assert_eq!(seen["value"]["value"]["tier"], "local", "{seen}");
}

/// A home whose uploads go wrong.
#[derive(Clone, Copy)]
enum Uploads {
    /// The connection is lost before the home has it.
    Lost,
    /// The home takes it, and its answer is lost.
    Unanswered,
    /// The home asks to wait.
    Wait,
}
struct Failing(Uploads, Box<dyn Transport>);
impl Transport for Failing {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        let wait = |after: &str| Response {
            status: 429,
            headers: vec![("retry-after".into(), after.into())],
            body: Vec::new(),
        };
        match (self.0, req.method == Method::Put) {
            (_, false) => self.1.send(req),
            (Uploads::Lost, _) => Err("the connection was lost".into()),
            (Uploads::Unanswered, _) => self.1.send(req).and(Err("the connection was lost".into())),
            (Uploads::Wait, _) => Ok(wait("7")),
        }
    }
}

fn library(name: &str, namespaces: &str) -> (relay_support::Relay, PathBuf, String) {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-{name}-{tag}"));
    let relay = start(&tmp.join("relay"));
    let owner = tmp.join("owner");
    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let made = run(&owner, relay.port, &["create", "--home", ORIGIN, "--namespaces", namespaces]).unwrap();
    (relay, owner, made["account"].as_str().unwrap().into())
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_change_that_is_not_confirmed_says_so_and_the_next_one_is_signed_after_it() {
    let (relay, owner, _) = library("tier-pending", "notes");
    let p = relay.port;
    let with = |uploads: Uploads, words: &[&str]| {
        let mut e = env(&owner, p);
        let home = colophon_cli::transport::local_home(ORIGIN, p.try_into().unwrap());
        e.transport = Box::new(Failing(uploads, home));
        colophon_cli::commands::run(&mut e, &args::parse(&strs(words)).unwrap())
    };
    // The library's own key keeps its own copy, so it reads what the home has.
    let at_home = || run(&owner, p, &["--as", "owner", "tier", "notes"]).unwrap()["tier"].clone();
    run(&owner, p, &["tier", "notes", "tailnet", "--yes"]).unwrap();
    run(&owner, p, &["tier", "notes", "local"]).unwrap();
    for (uploads, held) in [(Uploads::Lost, "local"), (Uploads::Unanswered, "public"), (Uploads::Wait, "local")] {
        let reply = with(uploads, &["tier", "notes", "public", "--yes"]).unwrap();
        assert_eq!((reply.exit, &reply.value["published"], at_home()), (4, &json!(false), json!(held)), "{}", reply.value);
        assert!(reply.value["sync"].is_object(), "{}", reply.value);
        assert_eq!(reply.value["sync"]["reason"] == "rateLimited", matches!(uploads, Uploads::Wait), "{}", reply.value);
        // The seven seconds it asked for, and a quarter more at most.
        let wait = reply.value["sync"]["retryAfter"].as_u64();
        assert_eq!(wait.is_some_and(|s| (7..=9).contains(&s)), matches!(uploads, Uploads::Wait), "{}", reply.value);
        assert_eq!(wait.is_none(), !matches!(uploads, Uploads::Wait), "{}", reply.value);

        // While the earlier one can't go out, nothing is signed after it.
        if matches!(uploads, Uploads::Lost) {
            assert!(with(uploads, &["tier", "notes", "local"]).is_err());
            assert_eq!(at_home(), "local");
        }
        let reset = run(&owner, p, &["tier", "notes", "local"]).unwrap();
        assert_eq!((&reset["from"], &reset["published"], at_home()), (&json!("public"), &json!(true), json!("local")), "{reset}");
        run(&owner, p, &["--as", "device", "sync"]).unwrap();
        assert_eq!(at_home(), "local");
    }
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_named_key_sets_the_tiers_of_its_own_library_only() {
    let (relay, owner, account) = library("tier-named", "notes");
    let p = relay.port;
    let visitor = owner.with_file_name("visitor");
    let made = run(&visitor, p, &["create", "--home", ORIGIN, "--namespaces", "notes"]).unwrap();
    let other = made["account"].as_str().unwrap();
    // One folder with this library's keys and one key, `work`, of the other library.
    std::fs::rename(visitor.join(other), owner.join(other)).unwrap();
    std::fs::remove_dir_all(owner.join(other).join("owner")).unwrap();
    std::fs::rename(owner.join(other).join("device"), owner.join(other).join("work")).unwrap();
    let file = owner.join(other).join("work/member.json");
    let member = std::fs::read_to_string(&file).unwrap().replace("\"device\"", "\"work\"");
    std::fs::write(&file, member).unwrap();
    assert_eq!(run(&owner, p, &["--as", "work", "tier", "notes"]).unwrap()["tier"], "local");
    let refused = run(&owner, p, &["--as", "work", "tier", "notes", "tailnet", "--yes"]).unwrap_err();
    assert!(refused.to_string().contains("does not hold a library's key"), "{refused}");
    assert_eq!(run(&owner, p, &["--as", "device", "tier", "notes"]).unwrap()["tier"], "local");
    run(&owner, p, &["--as", "device", "tier", "notes", "tailnet", "--yes"]).unwrap();

    // Both libraries have a `work` key now, and only one is owned here: no command picks for the person.
    copy_folder(&owner.join(&account).join("device"), &owner.join(&account).join("work"));
    for words in [&["namespace", "add", "library.names"][..], &["tier", "notes", "local"]] {
        let refused = run(&owner, p, &[&["--as", "work"], words].concat()).unwrap_err();
        assert!(refused.to_string().contains("more than one"), "{refused}");
    }
    let refused = run(&owner, p, &["--as", "/work", "namespace", "add", "library.names"]).unwrap_err();
    assert!(refused.to_string().contains("<library id>/<key>"), "{refused}");
}

fn device_of(owner: &Path, account: &str) -> String {
    let file = std::fs::read(owner.join(account).join("device/member.json")).unwrap();
    let member: Value = serde_json::from_slice(&file).unwrap();
    member["member"].as_str().unwrap().into()
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_device_already_marked_as_the_owners_or_kept_to_reading_is_known_before_anything_changes() {
    // Marked for the display names, before the library keeps any tier.
    let (relay, owner, account) = library("tier-marked", "notes");
    let p = relay.port;
    run(&owner, p, &["namespace", "add", "library.names"]).unwrap();
    let device = &device_of(&owner, &account);
    let proof = run(&owner, p, &["members", "link", device, "--project", &account]).unwrap();
    run(&owner, p, &["members", "link", device, "--proof", proof["proof"].as_str().unwrap()]).unwrap();
    let first = run(&owner, p, &["tier", "notes", "tailnet", "--yes"]).unwrap();
    assert_eq!((&first["linksDevice"], &first["tier"]), (&json!(false), &json!("tailnet")), "{first}");

    let (relay, owner, account) = library("tier-reads", "notes");
    let p = relay.port;
    run(&owner, p, &["namespace", "add", "library.tiers"]).unwrap();
    let device = device_of(&owner, &account);
    let changes = || std::fs::read_dir(owner.join(&account).join("owner/replica/authority")).unwrap().count();
    for limit in ["--read", "--none"] {
        run(&owner, p, &["access", &device, limit, "library.tiers", "--yes"]).unwrap();
        run(&owner, p, &["--as", "owner", "sync"]).unwrap();
        let before = changes();
        let refused = run(&owner, p, &["tier", "notes", "tailnet", "--yes"]).unwrap_err();
        assert!(refused.to_string().contains("may not change `library.tiers`"), "{refused}");
        run(&owner, p, &["--as", "owner", "sync"]).unwrap();
        assert_eq!(changes(), before, "{limit}");
    }
    // The same when this computer never heard of the access it was given and lost.
    let file = owner.join(&account).join("device/member.json");
    let mut kept: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    kept["namespaces"] = json!(["notes"]);
    std::fs::write(&file, kept.to_string()).unwrap();
    let before = changes();
    assert!(run(&owner, p, &["tier", "notes", "tailnet", "--yes"]).is_err());
    run(&owner, p, &["--as", "owner", "sync"]).unwrap();
    assert_eq!(changes(), before);
}

fn copy_folder(from: &Path, to: &Path) {
    let done = std::process::Command::new("cp").arg("-a").args([from, to]).status().unwrap();
    assert!(done.success());
}

/// A connection that is lost after this many requests.
struct Dropped(usize, Box<dyn Transport>);
impl Transport for Dropped {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        self.0 = self.0.checked_sub(1).ok_or("the connection was lost")?;
        self.1.send(req)
    }
}

/// Runs `then` once, just before request number `at`.
struct Before {
    at: usize,
    seen: std::rc::Rc<std::cell::Cell<usize>>,
    then: Option<Box<dyn FnOnce()>>,
    home: Box<dyn Transport>,
}
impl Transport for Before {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        if self.seen.get() == self.at {
            if let Some(then) = self.then.take() {
                then();
            }
        }
        self.seen.set(self.seen.get() + 1);
        self.home.send(req)
    }
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_tier_set_on_another_device_is_seen_before_this_one_changes_it() {
    let (relay, owner, account) = library("tier-two", "notes");
    let p = relay.port;
    let other = owner.with_file_name("other");
    run(&owner, p, &["namespace", "add", "library.tiers"]).unwrap();
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    let request = run(&other, p, &["request", "--account", &account, "--home", &home, "--label", "Other",
        "--role", "device", "--write", "library.tiers"]).unwrap();
    run(&owner, p, &["approve", request["request"].as_str().unwrap(), "--yes"]).unwrap();
    let member = run(&other, p, &["sync"]).and_then(|_| run(&other, p, &["status"])).unwrap();
    let id = member["members"][0]["memberId"].as_str().unwrap();
    let proof = run(&owner, p, &["members", "link", id, "--project", &account]).unwrap();
    run(&owner, p, &["members", "link", id, "--proof", proof["proof"].as_str().unwrap()]).unwrap();
    let elsewhere = |tier: &str| {
        let payload = json!({"id": "notes", "tier": tier}).to_string();
        run(&other, p, &["write", "library.tiers", "tier", &payload]).unwrap();
    };

    // This device was never marked, and last saw `local`.
    elsewhere("public");
    let set = run(&owner, p, &["tier", "notes", "local", "--yes"]).unwrap();
    assert_eq!((&set["from"], &set["tier"], &set["linksDevice"]), (&json!("public"), &json!("local"), &json!(true)), "{set}");

    // This device knows only `local` again, and can't hear of the later ones: it signs nothing
    // that they would outlast.
    elsewhere("tunnel");
    elsewhere("public");
    let after = |lost: usize, folder: &Path| {
        let mut e = env(folder, p);
        let home = colophon_cli::transport::local_home(ORIGIN, p.try_into().unwrap());
        e.transport = Box::new(Dropped(lost, home));
        colophon_cli::commands::run(&mut e, &args::parse(&strs(&["tier", "notes", "tailnet"])).unwrap())
    };
    // The first change it does sign stands once this device has synced, confirmed or not.
    let mut signed = None;
    let mut refused = 0;
    for lost in 0..200 {
        // Each attempt starts from the same copy of what this computer last saw.
        let copy = owner.with_file_name(format!("cut-{lost}"));
        copy_folder(&owner, &copy);
        match after(lost, &copy) {
            Err(_) => {
                refused += 1;
                std::fs::remove_dir_all(copy).unwrap();
            }
            Ok(_) => {
                signed = Some(copy);
                break;
            }
        }
    }
    let signed = signed.expect("a change was signed");
    assert!(refused > 2);
    run(&signed, p, &["--as", "device", "sync"]).unwrap();
    assert_eq!(run(&signed, p, &["tier", "notes"]).unwrap()["tier"], "tailnet");
    // The copy goes on as this computer, so one key keeps one history.
    std::fs::remove_dir_all(&owner).unwrap();
    std::fs::rename(&signed, &owner).unwrap();

    // Bringing it nearer needs no yes, so a tier that moved nearer still in the meantime stands.
    run(&owner, p, &["tier", "notes", "public", "--yes"]).unwrap();
    let with = |at: usize, words: &[&str], then: Box<dyn FnOnce()>| {
        let mut e = env(&owner, p);
        let seen = std::rc::Rc::new(std::cell::Cell::new(0));
        let home = colophon_cli::transport::local_home(ORIGIN, p.try_into().unwrap());
        e.transport = Box::new(Before { at, seen: seen.clone(), then: Some(then), home });
        let answer = colophon_cli::commands::run(&mut e, &args::parse(&strs(words)).unwrap());
        (answer.map(|reply| reply.value), seen.get())
    };
    // Setting the tier a part already has catches up and stops, so the real change asks as often
    // before it looks once more and signs. The first look leaves nothing for the second to fetch.
    let look = &["tier", "notes", "public"];
    with(usize::MAX, look, Box::new(|| {})).0.unwrap();
    let (_, asked) = with(usize::MAX, look, Box::new(|| {}));
    let late = {
        let other = other.clone();
        move || {
            run(&other, p, &["write", "library.tiers", "tier", r#"{"id":"notes","tier":"local"}"#]).unwrap();
        }
    };
    let (answer, _) = with(asked, &["tier", "notes", "tailnet"], Box::new(late));
    let refused = answer.expect_err("the change was not refused");
    assert!(refused.to_string().contains("someone else set this tier to local"), "{refused}");
    assert_eq!(run(&owner, p, &["tier", "notes"]).unwrap()["tier"], "local");
}

const SECOND: &str = "https://home-s.example";

/// Both homes. The first can say it took an upload that it then lost.
/// Two seconds pass at each request.
struct Homes(Box<dyn Transport>, Box<dyn Transport>, bool, Box<dyn Fn()>);
impl Transport for Homes {
    fn send(&mut self, req: &HttpRequest) -> Result<Response, String> {
        self.3();
        if req.url.starts_with(SECOND) {
            return self.1.send(req);
        }
        if self.2 && req.method == Method::Put && req.url.contains("/ops/") {
            return Ok(Response { status: 201, headers: Vec::new(), body: Vec::new() });
        }
        self.0.send(req)
    }
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_tier_held_only_by_a_home_this_computer_never_heard_of_is_replaced_too() {
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-tier-homes-{tag}"));
    std::fs::create_dir_all(&tmp).unwrap();
    let clock = tmp.join("clock");
    let system = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
    let now = std::rc::Rc::new(std::cell::Cell::new(system));
    let pass = {
        let (now, clock) = (now.clone(), clock.clone());
        move |ms: i64| {
            now.set(now.get() + ms);
            // Replaced whole, because the homes read it while it changes.
            let next = clock.with_extension("next");
            std::fs::write(&next, now.get().to_string()).unwrap();
            std::fs::rename(next, &clock).unwrap();
        }
    };
    pass(0);
    let first = start_at(&tmp.join("relay"), ORIGIN, Some(&clock));
    let second = start_at(&tmp.join("relay-2"), SECOND, Some(&clock));
    std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN);
    let act = |root: &Path, loses: bool, words: &[&str]| {
        let mut e = env(root, first.port);
        let home = |origin, port: u16| colophon_cli::transport::local_home(origin, port.try_into().unwrap());
        e.transport = Box::new(Homes(home(ORIGIN, first.port), home(SECOND, second.port), loses, Box::new({
            let pass = pass.clone();
            move || pass(2_000)
        })));
        let now = now.clone();
        e.clock = Box::new(move || now.get());
        colophon_cli::commands::run(&mut e, &args::parse(&strs(words)).unwrap()).map(|r| r.value)
    };
    let (here, there) = (tmp.join("here"), tmp.join("there"));
    let made = act(&there, false, &["create", "--home", ORIGIN, "--namespaces", "notes"]).unwrap();
    let account = made["account"].as_str().unwrap().to_string();
    act(&there, false, &["tier", "notes", "tailnet", "--yes"]).unwrap();
    act(&there, false, &["tier", "notes", "local"]).unwrap();

    // Another owner's device, on its own computer.
    let phone = tmp.join("phone");
    let home = format!("{ORIGIN}/v1/libraries/{account}");
    let request = act(&phone, false, &["request", "--account", &account, "--home", &home, "--label", "Other",
        "--role", "device", "--write", "library.tiers"]).unwrap();
    act(&there, false, &["approve", request["request"].as_str().unwrap(), "--yes"]).unwrap();
    act(&phone, false, &["sync"]).unwrap();
    let status = act(&phone, false, &["status"]).unwrap();
    let id = status["members"][0]["memberId"].as_str().unwrap();
    let proof = act(&there, false, &["members", "link", id, "--project", &account]).unwrap();
    act(&there, false, &["members", "link", id, "--proof", proof["proof"].as_str().unwrap()]).unwrap();
    act(&there, false, &["--as", "device", "sync"]).unwrap();
    copy_folder(&there, &here);

    // The second home joins after this computer last looked, and is the only one to keep `public`.
    act(&there, false, &["home", "add", SECOND]).unwrap();
    pass(4 * 86_400_000);
    act(&there, false, &["--as", "owner", "sync"]).unwrap();
    act(&there, false, &["--as", "owner", "sync"]).unwrap();
    let payload = r#"{"id":"notes","tier":"public"}"#;
    act(&phone, false, &["sync"]).unwrap();
    let _ = act(&phone, true, &["write", "library.tiers", "tier", payload]);
    assert_eq!(act(&there, true, &["--as", "owner", "tier", "notes"]).unwrap()["tier"], "public");

    // One sync carries it to the home that lost it.
    let tiers = |relay: &relay_support::Relay| {
        let found = std::process::Command::new("find").arg(relay.dir.join("data")).args(["-path", "*library.tiers*", "-type", "f"]).output().unwrap();
        String::from_utf8(found.stdout).unwrap().lines().count()
    };
    let missed = tmp.join("missed");
    copy_folder(&here, &missed);
    assert_ne!(tiers(&first), tiers(&second));
    act(&missed, false, &["tier", "notes", "public"]).unwrap();
    assert_eq!(tiers(&first), tiers(&second));

    let set = act(&here, false, &["tier", "notes", "local"]).unwrap();
    assert_eq!((&set["from"], &set["published"]), (&json!("public"), &json!(true)), "{set}");
    assert_eq!(act(&phone, false, &["read", "library.tiers", "get", r#"{"kind":"tier","id":"notes"}"#]).unwrap()["value"]["value"]["tier"], "local");
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_law_with_a_delay_holds_the_mark_and_the_tier_waits_for_it() {
    let (relay, owner, _) = library("tier-delay", "notes");
    let p = relay.port;
    run(&owner, p, &["namespace", "add", "library.tiers"]).unwrap();
    run(&owner, p, &["law", "do", "delay.set", r#"{"seconds":3600,"veto":"nobody"}"#, "--yes"]).unwrap();
    // The device could write tiers already, so only the mark waits.
    let waits = run(&owner, p, &["tier", "notes", "tailnet", "--yes"]).unwrap();
    assert_eq!((&waits["held"], &waits["tier"]), (&json!(true), &json!("local")), "{waits}");
    assert!(waits["proposal"].is_string(), "{waits}");
    assert_eq!(run(&owner, p, &["tier", "notes"]).unwrap()["tier"], "local");
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn tiers_move_with_a_library_that_keeps_no_display_names() {
    let (relay, owner, old) = library("tier-upgrade", "notes");
    let p = relay.port;
    run(&owner, p, &["tier", "notes", "tailnet", "--yes"]).unwrap();
    let rehearsal = run(&owner, p, &["upgrade", "--from", &old, "--rehearse"]).unwrap();
    assert_eq!(rehearsal["ok"], true, "{rehearsal:#}");
    assert_eq!(rehearsal["check"]["namespaces"]["library.tiers"]["operations"], 1, "{rehearsal:#}");
}
