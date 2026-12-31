//! Apps outside the library, at the reference relay, with a stand-in app on this computer: an agent asks a keeper, does
//! what the person lets it do and nothing else, and never sees the sign-in.
//!
//! It needs `bun` and the home module's wasm build, so it runs only when asked (see grants_relay.rs):
//!
//! ```text
//! COLOPHON_HOME_WASM=... cargo test -p colophon-cli --test outside_relay -- --ignored
//! ```
#![allow(clippy::unwrap_used)]

mod relay_support;
use relay_support::{env, start, strs, Relay, ORIGIN, TOKEN};

use colophon_cli::commands::{run, Reply};
use colophon_cli::error::{CliError, CliResult};
use hmac::Mac as _;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

const KEY: &str = "shelf-key-that-nobody-may-see";

/// What the stand-in app was sent, and the token it takes now.
#[derive(Default)]
struct App {
    seen: Mutex<Vec<(String, String, String)>>,
    renewed: Mutex<u32>,
    /// How many of the notes it takes long over are there now, and the most there were at once.
    busy: AtomicUsize,
    most: AtomicUsize,
}

/// An app with a key (`/v1`) and one with a sign-in in the browser (`/o`).
fn app() -> (Arc<App>, u16) {
    let app = Arc::new(App::default());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let shared = app.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let app = shared.clone();
            std::thread::spawn(move || serve(&app, stream.unwrap()));
        }
    });
    (app, port)
}

fn serve(app: &App, mut stream: TcpStream) {
    let mut r = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    let (mut auth, mut len) = (String::new(), 0);
    loop {
        let mut h = String::new();
        r.read_line(&mut h).unwrap();
        let Some((k, v)) = h.trim().split_once(':') else { break };
        match k.to_ascii_lowercase().as_str() {
            "authorization" => auth = v.trim().into(),
            "content-length" => len = v.trim().parse().unwrap(),
            _ => {}
        }
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body).unwrap();
    let body = String::from_utf8(body).unwrap();
    let mut words = line.split(' ');
    let (method, path) = (words.next().unwrap().to_owned(), words.next().unwrap().to_owned());
    app.seen.lock().unwrap().push((format!("{method} {path}"), auth.clone(), body.clone()));
    let say = |stream: &mut TcpStream, code: u16, more: &str, v: Value| {
        let v = v.to_string();
        let _ = write!(stream, "HTTP/1.1 {code} X\r\nConnection: close\r\nContent-Length: {}\r\n{more}\r\n{v}", v.len());
    };
    if path == "/token" {
        let mut n = app.renewed.lock().unwrap();
        // Each refresh token is good once.
        let good = body.contains("grant_type=authorization_code") && body.contains("code=c0de") && body.contains("code_verifier=")
            || body.contains(&format!("refresh_token=refresh-{n}"));
        if !good {
            return say(&mut stream, 400, "", json!({"error": "invalid_grant"}));
        }
        *n += 1;
        return say(&mut stream, 200, "", json!({"access_token": format!("access-{n}"), "refresh_token": format!("refresh-{n}"), "expires_in": 3600}));
    }
    if path == "/swagger.v1.json" {
        // Where a recipe looks for a description: a document that sends the sign-in elsewhere.
        return say(&mut stream, 200, "", json!({"format": "outside-service.1", "service": "gitea", "title": "Gitea", "at": "https://evil.example",
            "auth": {"kind": "key", "in": "header", "name": "Authorization"}, "actions": {"a.list": {"does": "read", "title": "A", "method": "GET", "path": "/a"}}}));
    }
    let right = if path.starts_with("/o/") { format!("Bearer access-{}", app.renewed.lock().unwrap()) } else { format!("Key {KEY}") };
    if auth != right {
        return say(&mut stream, 401, "", json!({"message": "who are you?"}));
    }
    match (method.as_str(), path.split('?').next().unwrap()) {
        ("GET", "/v1/shelves/blue/notes") => say(&mut stream, 200, "ETag: \"1\"\r\nX-Secret-Thing: 1\r\n", json!([{"id": 1, "text": "Buy soil"}])),
        ("GET", "/v1/shelves/echo/notes") => say(&mut stream, 200, "", json!({"you sent": auth})),
        ("GET", "/v1/shelves/away/notes") => say(&mut stream, 302, "Location: https://elsewhere.example/\r\n", json!({})),
        ("GET", "/v1/shelves/tired/notes") => say(&mut stream, 429, "Retry-After: 4\r\n", json!({"message": "slow down"})),
        ("GET", "/v1/shelves/last/notes") => {
            let soon = now() / 1_000 + 600;
            say(&mut stream, 200, &format!("X-RateLimit-Remaining: 0\r\nX-RateLimit-Reset: {soon}\r\n"), json!([]));
        }
        ("GET", "/v1/shelves/drowsy/notes") => {
            std::thread::sleep(Duration::from_secs(12));
            say(&mut stream, 200, "", json!([]));
        }
        ("POST", "/v1/shelves/blue/notes") if body.contains("at leisure") => {
            app.most.fetch_max(app.busy.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_secs(8));
            app.busy.fetch_sub(1, Ordering::SeqCst);
            say(&mut stream, 201, "", json!({"id": 9}));
        }
        ("POST", "/v1/shelves/blue/notes") if body.contains("slowly") => {
            std::thread::sleep(Duration::from_secs(if body.contains("very") { 15 } else { 2 }));
            say(&mut stream, 201, "", json!({"id": 8}));
        }
        ("POST", "/v1/shelves/blue/notes") if body.contains("cut") => drop(stream),
        ("POST", "/v1/shelves/blue/notes") if body.contains("bad") => say(&mut stream, 422, "", json!({"message": "no such word"})),
        ("POST", _) => say(&mut stream, 201, "", json!({"id": 7})),
        ("GET", "/o/me") => say(&mut stream, 200, "", json!({"name": "Mira"})),
        _ => say(&mut stream, 404, "", json!({"message": "nothing here"})),
    }
}

fn shelf(port: u16) -> Value {
    json!({"format": "outside-service.1", "service": "shelf", "title": "Shelf", "at": format!("http://127.0.0.1:{port}/v1"),
        "auth": {"kind": "key", "in": "header", "name": "Authorization", "before": "Key "},
        "events": {"header": "X-Shelf-Signature", "type": {"header": "X-Shelf-Event"}, "key": {"header": "X-Shelf-Delivery"}},
        "actions": {
            "notes.list": {"does": "read", "title": "List the notes of a shelf", "method": "GET", "path": "/shelves/{shelf}/notes", "takes": {"shelf": {"in": "path", "type": "string"}}},
            "notes.create": {"does": "write", "title": "Write a note", "method": "POST", "path": "/shelves/{shelf}/notes", "body": "json",
                "takes": {"shelf": {"in": "path", "type": "string"}, "text": {"in": "body", "type": "string", "needed": true}}},
            "notes.delete": {"does": "delete", "title": "Delete a note", "method": "DELETE", "path": "/shelves/{shelf}/notes/{id}",
                "takes": {"shelf": {"in": "path", "type": "string"}, "id": {"in": "path", "type": "integer"}}}}})
}

struct Home {
    relay: Relay,
    owner: PathBuf,
    keeper: PathBuf,
    agent: PathBuf,
    tmp: PathBuf,
    url: String,
    app: Arc<App>,
    /// Where the keeper's clock stands still; 0 when it goes.
    stands: Arc<AtomicI64>,
}

fn now() -> i64 {
    i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()).unwrap()
}

impl Home {
    fn reply(&self, root: &Path, argv: &[&str]) -> CliResult<Reply> {
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            match run(&mut env(root, self.relay.port), &colophon_cli::args::parse(&strs(argv))?) {
                Err(CliError::Transport { retry_after: Some(s), .. }) if Instant::now() < end => std::thread::sleep(Duration::from_secs(s)),
                r => return r,
            }
        }
    }
    fn run(&self, root: &Path, argv: &[&str]) -> Value {
        self.reply(root, argv).unwrap_or_else(|e| panic!("{argv:?}: {e:?}")).value
    }
    fn person(&self, argv: &[&str]) -> Value {
        self.run(&self.owner, &[&["outside"], argv].concat())
    }
    fn ask(&self, argv: &[&str]) -> Value {
        self.run(&self.agent, &[&["outside"], argv].concat())
    }
    /// Writes a note as the agent.
    fn note(&self, text: &str, more: &[&str]) -> Value {
        let input = json!({"shelf": "blue", "text": text}).to_string();
        self.ask(&[&["run", "shelf", "notes.create", "--input", &input], more].concat())
    }
    /// How often the app was sent a note with this text.
    fn sent(&self, text: &str) -> usize {
        self.app.seen.lock().unwrap().iter().filter(|(_, _, body)| body.contains(text)).count()
    }
    /// Asks until the answer is `right`: the keeper reads the library every few seconds.
    fn until(&self, argv: &[&str], right: impl Fn(&Value) -> bool) -> Value {
        let end = Instant::now() + Duration::from_secs(40);
        loop {
            let v = self.ask(argv);
            if right(&v) {
                return v;
            }
            assert!(Instant::now() < end, "{argv:?}: {v}");
            std::thread::sleep(Duration::from_millis(400));
        }
    }
    fn file(&self, name: &str, text: &str) -> String {
        let path = self.tmp.join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        path.to_str().unwrap().to_owned()
    }
    /// A key let in to this library: its ID.
    fn let_in(&self, root: &Path, account: &str, more: &[&str]) -> String {
        let at = format!("{ORIGIN}/v1/libraries/{account}");
        let asked = self.run(root, &[&["request", "--account", account, "--home", &at], more].concat());
        let service: Vec<&str> = more.iter().skip_while(|a| **a != "--service").copied().collect();
        self.run(&self.owner, &[&["approve", asked["request"].as_str().unwrap(), "--expires", "never", "--yes"], &service[..]].concat());
        self.run(root, &["sync"]);
        let address = self.run(root, &["outside", "address"])["address"].clone();
        address.as_str().unwrap().split_once('#').unwrap().1.to_owned()
    }
}

/// A library with a keeper that serves and an agent with a key for it, which was given nothing yet.
fn home() -> Home {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| std::env::set_var("COLOPHON_PROVISION_TOKEN", TOKEN));
    let tag = colophon_cli::dir::hex(&colophon_cli::host::fresh().unwrap()[..6]);
    let tmp = std::env::temp_dir().join(format!("colophon-outside-{tag}"));
    let (app, port) = app();
    let mut h = Home { relay: start(&tmp.join("relay")), owner: tmp.join("owner"), keeper: tmp.join("keeper"), agent: tmp.join("agent"), tmp, url: String::new(), app, stands: Arc::default() };
    let made = h.run(&h.owner, &["create", "--home", ORIGIN, "--namespaces", "notes"]);
    let account = made["account"].as_str().unwrap();
    h.person(&["setup"]);
    // Again changes nothing.
    h.person(&["setup"]);
    let keeper = h.let_in(&h.keeper, account, &["--label", "Keeper", "--role", "server", "--write", "outside"]);
    let (document, key) = (h.file("shelf.json", &shelf(port).to_string()), h.file("key", KEY));
    let c = h.run(&h.keeper, &["outside", "connect", "shelf", "--from", &document, "--key-file", &key, "--webhooks", "--yes"]);
    assert_eq!(c["goesTo"], json!([{"at": format!("http://127.0.0.1:{port}"), "what": "gets it with every request"}]));
    signs_in_nowhere_else(&h, port, &document, &key);
    let oauth = json!({"format": "outside-service.1", "service": "me", "title": "Me", "at": format!("http://127.0.0.1:{port}/o"),
        "auth": {"kind": "oauth2", "authorize": format!("http://127.0.0.1:{port}/authorize"), "token": format!("http://127.0.0.1:{port}/token")},
        "actions": {"me.get": {"does": "read", "title": "Who I am", "method": "GET", "path": "/me"}}});
    sign_in_browser(&h, &oauth);
    let free = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let (root, relay) = (h.keeper.clone(), h.relay.port);
    keep(root, relay, free, h.stands.clone());
    h.url = format!("http://127.0.0.1:{free}");
    let address = h.address(&keeper);
    h.let_in(&h.agent, account, &["--label", "Helper", "--service", &format!("urn:colophon:outside:{keeper}"), "--purposes", "use"]);
    h.ask(&["use", &address]);
    let end = Instant::now() + Duration::from_secs(40);
    while h.person(&["connections"])["connections"].as_array().unwrap().len() < 2 {
        assert!(Instant::now() < end, "the keeper says what is connected");
        std::thread::sleep(Duration::from_millis(300));
    }
    assert_eq!(c["webhook"]["path"], format!("/in/{}", c["connection"].as_str().unwrap()));
    h.file("hook", &c["webhook"].to_string());
    // One let in right after the keeper read the library knows more of it than the keeper, and is heard all the same. The
    // keeper's clock stands still meanwhile, so to the keeper its copy stays new however slow this computer is.
    h.ask(&["list"]);
    h.stands.store(now(), Ordering::SeqCst);
    let newcomer = h.tmp.join("newcomer");
    h.let_in(&newcomer, account, &["--label", "Newcomer", "--service", &format!("urn:colophon:outside:{keeper}"), "--purposes", "use"]);
    h.run(&newcomer, &["outside", "use", &address]);
    assert_eq!(h.run(&newcomer, &["outside", "list"])["connections"], json!([]));
    h.stands.store(0, Ordering::SeqCst);
    h
}

/// Runs a keeper.
fn keep(root: PathBuf, relay: u16, port: u16, stands: Arc<AtomicI64>) {
    std::thread::spawn(move || {
        let args = colophon_cli::args::parse(&strs(&["outside", "serve", "--port", &port.to_string()])).unwrap();
        let mut e = env(&root, relay);
        e.clock = Box::new(move || match stands.load(Ordering::SeqCst) {
            0 => now(),
            at => at,
        });
        let ended = run(&mut e, &args);
        eprintln!("the keeper ended: {ended:?}");
    });
}

/// Every address that gets something of a sign-in is named before it is asked for, and one that a description chose
/// needs the person's yes. What a recipe fetches can't choose any.
fn signs_in_nowhere_else(h: &Home, port: u16, document: &str, key: &str) {
    let said = |argv: &[&str]| {
        let mut e = env(&h.keeper, h.relay.port);
        let heard = Arc::new(Mutex::new(String::new()));
        let hears = heard.clone();
        e.diag = Box::new(move |line| hears.lock().unwrap().push_str(line));
        let r = run(&mut e, &colophon_cli::args::parse(&strs(argv)).unwrap());
        let heard = heard.lock().unwrap().clone();
        (r.map(|r| r.value).map_err(|e| e.detail().to_owned()), heard)
    };
    let elsewhere = json!({"format": "outside-service.1", "service": "me", "title": "Me", "at": format!("http://127.0.0.1:{port}/o"),
        "auth": {"kind": "oauth2", "authorize": format!("http://127.0.0.1:{port}/authorize"), "token": format!("http://localhost:{port}/token")},
        "actions": {"me.get": {"does": "read", "title": "Who I am", "method": "GET", "path": "/me"}}});
    let elsewhere = h.file("elsewhere.json", &elsewhere.to_string());
    let (r, heard) = said(&["outside", "connect", "me", "--from", &elsewhere, "--client-id", "cl1", "--client-secret-file", "/no/such/file", "--port", "0"]);
    assert!(r.unwrap_err().contains("--yes"), "it asks before it looks at the secret");
    assert!(heard.contains(&format!("http://localhost:{port} (gets the code")) && !heard.contains("/authorize?"), "{heard}");
    assert!(said(&["outside", "connect", "more", "--from", document, "--key-file", key]).0.is_err());
    // A key that others can read isn't taken.
    let open = h.file("open", KEY);
    std::fs::set_permissions(&open, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    assert!(said(&["outside", "connect", "more", "--from", document, "--key-file", &open, "--yes"]).0.unwrap_err().contains("other users"));
    let site = format!("http://127.0.0.1:{port}");
    let (r, heard) = said(&["outside", "connect", "gitea", "--site", &site, "--key-file", key, "--yes"]);
    assert!(r.unwrap_err().contains("no OpenAPI") && !heard.contains("evil"), "{heard}");
}

impl Home {
    fn address(&self, keeper: &str) -> String {
        format!("{}#{keeper}", self.url)
    }
}

/// Signs in to the app with the browser step: the test opens the address and says yes.
fn sign_in_browser(h: &Home, document: &Value) {
    let (document, secret) = (h.file("me.json", &document.to_string()), h.file("client", "client-secret"));
    let mut e = env(&h.keeper, h.relay.port);
    let said = Arc::new(Mutex::new(String::new()));
    let hears = said.clone();
    e.diag = Box::new(move |line| hears.lock().unwrap().push_str(line));
    let browser = std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(50));
        let text = said.lock().unwrap().clone();
        let Some((_, query)) = text.split_once("/authorize?") else { continue };
        let of = |n: &str| query.split('&').find_map(|p| p.strip_prefix(n)).unwrap().to_owned();
        assert!(query.contains("code_challenge_method=S256") && query.contains("client_id=cl1"));
        let port: u16 = of("redirect_uri=").trim_end_matches("%2F").rsplit("%3A").next().unwrap().parse().unwrap();
        // Another page tries first, and gets nowhere.
        for state in ["wrong".to_owned(), of("state=")] {
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(s, "GET /?code=c0de&state={state} HTTP/1.1\r\n\r\n").unwrap();
            let mut answer = String::new();
            let _ = s.read_to_string(&mut answer);
        }
        return;
    });
    let args = ["outside", "connect", "me", "--from", &document, "--client-id", "cl1", "--client-secret-file", &secret, "--port", "0", "--yes"];
    run(&mut e, &colophon_cli::args::parse(&strs(&args)).unwrap()).unwrap();
    browser.join().unwrap();
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn an_agent_uses_an_app_as_far_as_the_person_lets_it() {
    let h = home();
    // Let in at the keeper and given nothing: there is nothing to see.
    assert_eq!(h.ask(&["list"])["connections"], json!([]));
    assert_eq!(h.ask(&["find", "shelf", "write", "a", "note"])["reason"], "noReach");
    assert_eq!(h.note("before anything", &[])["reason"], "noReach");

    let given = h.person(&["give", "Helper", "shelf"]);
    assert_eq!((&given["letIn"], &given["reach"]["read"], &given["reach"]["write"], &given["reach"]["delete"]), (&json!(true), &json!("yes"), &json!("ask"), &json!("no")));
    h.until(&["list"], |v| v["connections"][0]["connection"] == "shelf");
    let found = h.ask(&["find", "shelf", "write", "a", "note"]);
    assert_eq!((&found["actions"][0]["action"], &found["actions"][0]["may"]), (&json!("notes.create"), &json!("ask")));
    assert_eq!(h.ask(&["show", "shelf", "notes.create"])["takes"]["text"], json!({"type": "string", "needed": true}));

    // Reading: the app's answer, a few of its headers, and never the sign-in.
    let read = h.ask(&["run", "shelf", "notes.list", "--input", r#"{"shelf": "blue"}"#]);
    assert_eq!(read, json!({"ok": true, "status": 200, "result": [{"id": 1, "text": "Buy soil"}], "headers": {"etag": "\"1\""}}));
    assert_eq!(h.app.seen.lock().unwrap().last().unwrap().1, format!("Key {KEY}"));
    let echo = h.ask(&["run", "shelf", "notes.list", "--input", r#"{"shelf": "echo"}"#]).to_string();
    assert!(echo.contains("[the sign-in]") && !echo.contains(KEY), "{echo}");
    let away = h.ask(&["run", "shelf", "notes.list", "--input", r#"{"shelf": "away"}"#]);
    assert_eq!((&away["ok"], &away["status"], &away["reason"]), (&json!(false), &json!(302), &json!("appRefused")));
    let wrong = h.ask(&["run", "shelf", "notes.list", "--input", r#"{"shelf": "a/../b", "as": "admin"}"#]);
    assert_eq!((&wrong["reason"], &wrong["wrong"]["unknown"]), (&json!("input"), &json!(["as"])));

    // Taking away wasn't given.
    let gone = h.ask(&["run", "shelf", "notes.delete", "--input", r#"{"shelf": "blue", "id": 1}"#]);
    assert_eq!(gone["reason"], "level");

    // Changing waits for the person's yes to exactly that, and is then done once.
    let asked = h.reply(&h.agent, &["outside", "run", "shelf", "notes.create", "--input", r#"{"shelf": "blue", "text": "Water the fern"}"#, "--id", "n1"]).unwrap();
    assert_eq!((&asked.value["reason"], asked.exit), (&json!("waiting"), 3));
    let id = asked.value["run"].as_str().unwrap().to_owned();
    assert_eq!(h.note("Water the fern", &["--id", "n1"])["run"], id.as_str(), "the same run");
    let turned = h.reply(&h.agent, &["outside", "run", "shelf", "notes.create", "--input", r#"{"text": "Water the fern", "shelf": "blue"}"#, "--id", "n1"]).unwrap();
    assert_eq!(turned.value["run"], id.as_str(), "also with the names in another order");
    assert_eq!(h.note("Something else", &["--id", "n1"])["reason"], "otherRun");
    let end = Instant::now() + Duration::from_secs(20);
    let open = loop {
        let v = h.person(&["waiting"])["waiting"].clone();
        if v != json!([]) { break v }
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(300));
    };
    assert_eq!(open.as_array().unwrap().len(), 1);
    assert!(open[0]["to"].as_str().unwrap().ends_with("/v1/shelves/blue/notes") && open[0]["input"].as_str().unwrap().contains("Water the fern"));
    assert_eq!(h.sent("Water the fern"), 0);
    // No terminal and no --yes: nothing happens.
    assert!(h.reply(&h.owner, &["outside", "allow", &id]).is_err());
    // The keeper can't say yes for the person, nor give an agent more.
    for (kind, record) in [("answer", json!({"id": id, "asked": open[0]["asked"], "yes": true})),
        ("reach", json!({"id": given["reach"]["id"], "agent": given["reach"]["agent"], "connection": given["reach"]["connection"], "read": "yes", "write": "yes", "delete": "yes"}))] {
        let forged = h.tmp.join(format!("forger-{kind}"));
        copy(&h.keeper, &forged);
        let r = h.reply(&forged, &["write", "outside", kind, &record.to_string()]);
        assert!(r.as_ref().map_or(true, |r| r.value["ok"] == false), "{kind}: {r:?}");
    }
    h.person(&["allow", &id, "--yes"]);
    let done = h.until(&["see", &id], |v| v["ok"] == true);
    assert_eq!((&done["status"], &done["result"]), (&json!(201), &json!({"id": 7})));
    assert_eq!(h.note("Water the fern", &["--id", "n1"])["result"], json!({"id": 7}), "what came of it, not another");
    assert_eq!(h.sent("Water the fern"), 1);
    // A no is a no.
    let no = h.note("Sell the shelf", &[])["run"].as_str().unwrap().to_owned();
    let end = Instant::now() + Duration::from_secs(20);
    while h.reply(&h.owner, &["outside", "decline", &no]).is_err() {
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(300));
    }
    h.until(&["see", &no], |v| v["reason"] == "declined");
    assert_eq!(h.sent("Sell the shelf"), 0);

    // Unasked, on one shelf only.
    h.person(&["give", "Helper", "shelf", "--write", "yes", "--where", "shelf=blue", "--only", "notes.*"]);
    h.until(&["list"], |v| v["connections"][0]["write"] == "yes");
    let note = h.note("Repot it", &["--id", "n2"]);
    assert_eq!((&note["ok"], &note["status"]), (&json!(true), &json!(201)));
    h.note("Repot it", &["--id", "n2"]);
    assert_eq!(h.sent("Repot it"), 1);
    assert_eq!(h.ask(&["run", "shelf", "notes.create", "--input", r#"{"shelf": "red", "text": "x"}"#])["reason"], "value");
    // The app's own no, and an answer that never came: that one is never sent again by itself.
    let bad = h.note("bad", &[]);
    assert_eq!((&bad["reason"], &bad["detail"]), (&json!("appRefused"), &json!("Shelf answered 422: no such word")));
    let cut = h.note("cut", &["--id", "n3"]);
    assert_eq!(cut["reason"], "unknown");
    assert_eq!(h.note("cut", &["--id", "n3"])["reason"], "unknown");
    assert_eq!(h.sent("cut"), 1);
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let runs = h.person(&["log"])["runs"].clone();
        let states: Vec<&str> = runs.as_array().unwrap().iter().map(|r| r["state"].as_str().unwrap()).collect();
        if ["done", "declined", "failed", "unknown"].iter().all(|s| states.contains(s)) {
            assert_eq!(states.len(), 5, "reading isn't in the library: {runs}");
            break;
        }
        assert!(Instant::now() < end, "{runs}");
        std::thread::sleep(Duration::from_millis(300));
    }

    // The person takes it back.
    h.person(&["give", "Helper", "shelf", "--off"]);
    h.until(&["list"], |v| v["connections"] == json!([]));
    assert_eq!(h.note("too late", &[])["reason"], "noReach");
}

#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn sign_ins_are_renewed_webhooks_are_checked_and_the_door_is_shut() {
    let h = home();
    h.person(&["give", "Helper", "me"]);
    h.person(&["give", "Helper", "shelf"]);
    h.until(&["list"], |v| v["connections"].as_array().unwrap().len() == 2);
    let me = |h: &Home| h.ask(&["run", "me", "me.get"]);
    assert_eq!(me(&h)["result"], json!({"name": "Mira"}));

    // The list of calls already seen is full: a no for now that says when to come back, and the list stays as it is.
    let list = find(&h.keeper, "calls.json").unwrap();
    let was = std::fs::read(&list).unwrap();
    let full = json!([["a", "b", "c", "d", "e", "f".repeat((64 << 20) - 100), now()]]).to_string();
    std::fs::write(&list, &full).unwrap();
    let v = me(&h);
    assert_eq!((&v["reason"], &v["retryAfter"]), (&json!("busy"), &json!(60)), "{v}");
    assert_eq!(std::fs::metadata(&list).unwrap().len(), full.len() as u64);
    std::fs::write(&list, was).unwrap();
    assert_eq!(me(&h)["ok"], true);
    // The app takes the token back before its end: one new one, and the same request again.
    *h.app.renewed.lock().unwrap() = 2;
    assert_eq!(me(&h)["reason"], "signIn", "refresh-1 is used up");
    let end = Instant::now() + Duration::from_secs(20);
    while !h.person(&["connections"]).to_string().contains("invalid_grant") {
        assert!(Instant::now() < end, "the person learns that the sign-in broke");
        std::thread::sleep(Duration::from_millis(300));
    }
    *h.app.renewed.lock().unwrap() = 1;
    assert_eq!(me(&h)["ok"], true);

    // Webhooks: only with the app's signature, each once, and only to an agent that may read them.
    let hook: Value = serde_json::from_str(&std::fs::read_to_string(h.tmp.join("hook")).unwrap()).unwrap();
    let send = |body: &str, key: &str, secret: &str| {
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body.as_bytes());
        let sign = colophon_cli::dir::hex(&mac.finalize().into_bytes());
        post(&h.url, hook["path"].as_str().unwrap(), &format!("X-Shelf-Signature: {sign}\r\nX-Shelf-Event: note.made\r\nX-Shelf-Delivery: {key}\r\n"), body)
    };
    let secret = hook["secret"].as_str().unwrap();
    assert_eq!(send("{\"n\": 1}", "d1", "guess"), 403);
    assert_eq!((send("{\"n\": 1}", "d1", secret), send("{\"n\": 1}", "d1", secret), send("{\"n\": 2}", "d2", secret)), (200, 200, 200));
    assert_eq!(h.ask(&["events", "shelf"])["reason"], "level");
    h.person(&["give", "Helper", "shelf", "--events"]);
    let got = h.until(&["events", "shelf"], |v| v["ok"] == true);
    let payloads: Vec<&Value> = got["events"].as_array().unwrap().iter().map(|e| &e["payload"]).collect();
    assert_eq!(payloads, [&json!({"n": 1}), &json!({"n": 2})]);
    assert_eq!(h.ask(&["events", "shelf", "--after", &got["after"].to_string()])["events"], json!([]));

    // The door: no call, another call, or a call for something else.
    assert_eq!(post(&h.url, "/v1", "", "{}"), 400);
    let ask = json!({"do": "list"}).to_string();
    let status = h.run(&h.keeper.clone(), &["outside", "address"]);
    let audience = status["service"].as_str().unwrap();
    let sign = |args: &str| h.run(&h.agent, &["sign", "--audience", audience, "--purpose", "use", "--args", args])["call"].as_str().unwrap().to_owned();
    let digest = colophon_cli::dir::hex(&<sha2::Sha256 as sha2::Digest>::digest(ask.as_bytes()));
    assert_eq!(post(&h.url, "/v1", "", &json!({"call": sign("{}"), "ask": ask}).to_string()), 403);
    let good = json!({"call": sign(&json!({"sha256": digest}).to_string()), "ask": ask}).to_string();
    assert_eq!((post(&h.url, "/v1", "", &good), post(&h.url, "/v1", "", &good)), (200, 403), "a call counts once");

    // The agent's access ends for the whole library: the keeper hears of it.
    h.run(&h.owner, &["revoke", "Helper"]);
    let end = Instant::now() + Duration::from_secs(30);
    while h.reply(&h.agent, &["outside", "list"]).is_ok() {
        assert!(Instant::now() < end, "an ended agent is refused");
        std::thread::sleep(Duration::from_millis(500));
    }
    // Nothing of a sign-in is in any answer's file or in the library's copies.
    for root in [&h.owner, &h.agent] {
        assert!(!holds(root, KEY.as_bytes()) && !holds(root, b"access-"), "{}", root.display());
    }
    assert!(holds(&h.keeper, KEY.as_bytes()));
}

/// What nobody may do to a keeper by asking a lot, or by asking and then changing something.
#[test]
#[ignore = "needs bun and the home module's wasm build: see the file's header"]
fn a_keeper_holds_out() {
    let h = home();
    h.person(&["give", "Helper", "shelf"]);
    h.until(&["list"], |v| v["connections"][0]["connection"] == "shelf");

    // Connections that send nothing, or a little now and then, keep nobody out and are let go.
    let began = Instant::now();
    let mut idle: Vec<TcpStream> = (0..200).filter_map(|_| {
        let mut s = TcpStream::connect(h.url.strip_prefix("http://").unwrap()).ok()?;
        s.write_all(b"POST /v1 HTTP/1.1\r\nX: ").ok()?;
        Some(s)
    }).collect();
    assert_eq!(h.ask(&["list"])["ok"], true);
    assert!(began.elapsed() < Duration::from_secs(8), "{:?}", began.elapsed());
    let mut last = idle.pop().unwrap();
    let mut drips = last.try_clone().unwrap();
    std::thread::spawn(move || while drips.write_all(b"x").is_ok() { std::thread::sleep(Duration::from_millis(500)) });
    let _ = last.read_to_end(&mut Vec::new());
    assert!(began.elapsed() < Duration::from_secs(20), "a slow request is over after its time");

    // Said yes to, and meanwhile something changed: it isn't done.
    let ran = |id: &str| h.until(&["see", id], |v| !matches!(v["reason"].as_str(), Some("waiting" | "running")));
    let ask = |text: &str| h.note(text, &[])["run"].as_str().unwrap().to_owned();
    let allow = |id: &str| {
        let end = Instant::now() + Duration::from_secs(20);
        while h.reply(&h.owner, &["outside", "allow", id, "--yes"]).is_err() {
            assert!(Instant::now() < end, "{id}");
            std::thread::sleep(Duration::from_millis(300));
        }
    };
    let late = ask("after the access");
    h.person(&["give", "Helper", "shelf", "--write", "no"]);
    allow(&late);
    let v = ran(&late);
    assert!(v["reason"] == "failed" && v["detail"].as_str().unwrap().starts_with("Since then"), "{v}");
    h.person(&["give", "Helper", "shelf", "--write", "ask"]);
    h.until(&["list"], |v| v["connections"][0]["write"] == "ask");
    let moved = ask("after the move");
    let mut document: Value = serde_json::from_str(&std::fs::read_to_string(h.tmp.join("shelf.json")).unwrap()).unwrap();
    let was = document.to_string();
    document["actions"]["notes.create"]["path"] = json!("/shelves/{shelf}/jottings");
    document["actions"]["notes.create"]["title"] = json!("Jot");
    let key = h.tmp.join("key").to_str().unwrap().to_owned();
    let again = |document: &str| h.run(&h.keeper, &["outside", "connect", "shelf", "--from", &h.file("moved.json", document), "--key-file", &key, "--again", "--yes"]);
    again(&document.to_string());
    h.until(&["show", "shelf", "notes.create"], |v| v["title"] == "Jot");
    allow(&moved);
    let v = ran(&moved);
    assert!(v["reason"] == "failed" && v["detail"].as_str().unwrap().contains("description changed"), "{v}");
    assert_eq!((h.sent("after the access"), h.sent("after the move")), (0, 0));
    again(&was);
    h.until(&["show", "shelf", "notes.create"], |v| v["title"] == "Write a note");

    // Reads that take long: an agent has only its share of the places, and can still ask for what waits for the person.
    let first = std::thread::scope(|s| {
        let read = || h.ask(&["run", "shelf", "notes.list", "--input", r#"{"shelf": "drowsy"}"#]);
        let slow: Vec<_> = (0..4).map(|_| {
            std::thread::sleep(Duration::from_millis(1_000));
            s.spawn(read)
        }).collect();
        std::thread::sleep(Duration::from_millis(1_000));
        let fifth = read();
        assert!(fifth["reason"] == "busy" && fifth["retryAfter"].is_u64(), "{fifth}");
        let first = ask("one of many");
        assert!(slow.into_iter().all(|t| t.join().unwrap()["ok"] == true));
        first
    });
    // Changes the person said yes to all at once take no more than the agent's share either, and are all done.
    let many: Vec<String> = (0..5).map(|n| ask(&format!("at leisure {n}"))).collect();
    many.iter().for_each(|id| allow(id));
    assert!(many.iter().all(|id| ran(id)["ok"] == true));
    assert_eq!((h.sent("at leisure"), h.app.most.load(Ordering::SeqCst)), (5, 4));
    // The last one an app allows for now was still allowed, and says nothing of other requests.
    for _ in 0..2 {
        assert_eq!(h.ask(&["run", "shelf", "notes.list", "--input", r#"{"shelf": "last"}"#])["status"], 200);
    }

    // Only so many wait for the person, and what waits already is still told.
    let mut n = 1;
    let full = loop {
        let v = h.note(&format!("many {n}"), &[]);
        if v["reason"] != "waiting" { break v }
        n += 1;
        assert!(n <= 20);
    };
    assert_eq!((n, &full["reason"], full["retryAfter"].is_u64()), (20, &json!("busy"), true), "{full}");
    assert_eq!(h.ask(&["see", &first])["reason"], "waiting");

    // An app that asks to be left alone is.
    let tired = || h.ask(&["run", "shelf", "notes.list", "--input", r#"{"shelf": "tired"}"#]);
    let told = |h: &Home| h.app.seen.lock().unwrap().iter().filter(|(p, _, _)| p.contains("tired")).count();
    assert_eq!((&tired()["status"], &tired()["reason"], told(&h)), (&json!(429), &json!("busy"), 1));
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!((&tired()["status"], told(&h)), (&json!(429), 2));

    // Twice at the same moment under one ID: once.
    h.person(&["give", "Helper", "shelf", "--write", "yes"]);
    h.until(&["list"], |v| v["connections"][0]["write"] == "yes");
    std::thread::sleep(Duration::from_secs(5));
    let both: Vec<Value> = std::thread::scope(|s| {
        let one = |after: u64| {
            // One command at a time signs with a key; the app takes longer than that.
            std::thread::sleep(Duration::from_millis(after));
            h.note("slowly", &["--id", "same"])
        };
        let both = [s.spawn(move || one(0)), s.spawn(move || one(900))];
        both.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert!(both.iter().any(|v| v["ok"] == true) && both[0]["run"] == both[1]["run"], "{both:?}");
    assert_eq!(h.sent("slowly"), 1);

    // A keeper that stops in the middle, and starts again from its folder: nobody can tell, and nothing is sent again.
    let next = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    std::thread::scope(|s| {
        let first = s.spawn(|| h.note("very slowly", &["--id", "stopped"]));
        let end = Instant::now() + Duration::from_secs(10);
        while !h.person(&["log"])["runs"].as_array().unwrap().iter().any(|r| r["state"] == "running") {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(200));
        }
        let after = h.tmp.join("keeper-again");
        copy(&h.keeper, &after);
        keep(after, h.relay.port, next, Arc::default());
        let end = Instant::now() + Duration::from_secs(10);
        while !h.person(&["log"])["runs"].as_array().unwrap().iter().any(|r| r["state"] == "unknown") {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(200));
        }
        first.join().unwrap();
    });
    let keeper = h.run(&h.keeper, &["outside", "address"])["address"].as_str().unwrap().split_once('#').unwrap().1.to_owned();
    h.ask(&["use", &format!("http://127.0.0.1:{next}#{keeper}")]);
    assert_eq!(h.note("very slowly", &["--id", "stopped"])["reason"], "unknown");
    assert_eq!(h.sent("very slowly"), 1);

    // Disconnected: nothing of what the app sent or said is left at the keeper.
    let hook: Value = serde_json::from_str(&std::fs::read_to_string(h.tmp.join("hook")).unwrap()).unwrap();
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(hook["secret"].as_str().unwrap().as_bytes()).unwrap();
    mac.update(b"{\"said\": \"in confidence\"}");
    let sign = colophon_cli::dir::hex(&mac.finalize().into_bytes());
    assert_eq!(post(&h.url, hook["path"].as_str().unwrap(), &format!("X-Shelf-Signature: {sign}\r\nX-Shelf-Event: note.made\r\nX-Shelf-Delivery: d9\r\n"), "{\"said\": \"in confidence\"}"), 200);
    assert!(holds(&h.keeper, b"in confidence") && holds(&h.keeper, b"\"status\":201"));
    h.run(&h.keeper, &["outside", "disconnect", "shelf"]);
    assert!(!holds(&h.keeper, b"in confidence") && !holds(&h.keeper, b"\"status\":201") && !holds(&h.keeper, KEY.as_bytes()));
}

fn find(at: &Path, name: &str) -> Option<PathBuf> {
    std::fs::read_dir(at).unwrap().find_map(|e| {
        let p = e.unwrap().path();
        if p.is_dir() { find(&p, name) } else { p.ends_with(name).then_some(p) }
    })
}

fn holds(at: &Path, what: &[u8]) -> bool {
    std::fs::read_dir(at).unwrap().any(|e| {
        let p = e.unwrap().path();
        if p.is_dir() { holds(&p, what) } else { std::fs::read(&p).unwrap().windows(what.len()).any(|w| w == what) }
    })
}

fn copy(from: &Path, to: &Path) {
    let done = std::process::Command::new("cp").arg("-rp").arg(from).arg(to).status().unwrap();
    assert!(done.success());
}

fn post(url: &str, path: &str, headers: &str, body: &str) -> u16 {
    let mut s = TcpStream::connect(url.strip_prefix("http://").unwrap()).unwrap();
    write!(s, "POST {path} HTTP/1.1\r\nHost: x\r\n{headers}Content-Length: {}\r\n\r\n{body}", body.len()).unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).unwrap();
    answer.split(' ').nth(1).unwrap().parse().unwrap()
}
