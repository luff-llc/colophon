//! `outside connect`: the person signs in to an app, at the keeper.
use super::app::{files, secret, send, token, Connection, SignIn};
use super::{folder, slug};
use crate::commands::{ok, Reply};
use crate::dir::{hex, select_member, Dir};
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, Env};
use crate::owner::Opts;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use colophon_core::v05::write::format_date;
use colophon_outside::service::{encode, is_address, origin, At, Auth, OAuth, Request, Service, FORMAT};
use colophon_outside::{import, recipes};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::TcpListener;
use std::time::Duration;

/// The longest description of an app that is read.
const MAX_DESCRIPTION: u64 = 48 << 20;
/// How long the person has to say yes in the browser.
const SIGN_IN: Duration = Duration::from_secs(600);

const HOW: &str = "outside connect <app> [--name <name>] [--site <https://...>] [--from <url|file> [--with <file>]] \
     [--key-file <file|->] [--user <name>] [--client-id <id> [--client-secret-file <file|->] [--scopes a,b] [--paste]] \
     [--webhooks] [--again] [--yes]";

/// Every connection here, by ID.
pub(super) fn all(dir: &Dir) -> CliResult<Vec<Connection>> {
    let list: Vec<String> = match dir.read(INDEX, 1 << 20)? {
        None => vec![],
        Some(raw) => serde_json::from_slice(&raw).map_err(|_| CliError::local("the list of connections is damaged"))?,
    };
    list.iter().filter_map(|id| Connection::load(dir, id).transpose()).collect()
}

/// The names of the connections' files.
const INDEX: &str = "connections.json";

fn index(dir: &Dir, ids: &[String]) -> CliResult<()> {
    dir.write_atomic(INDEX, json!(ids).to_string().as_bytes())
}

/// The document of a connection's app.
pub(super) fn service(dir: &Dir, id: &str) -> CliResult<Service> {
    let raw = dir.read(&files(id).1, MAX_DESCRIPTION)?.ok_or_else(|| CliError::local("the document of that app is missing: connect it again"))?;
    let v = serde_json::from_slice(&raw).map_err(|_| CliError::local("the document of that app is damaged: connect it again"))?;
    Service::read(&v).map_err(|e| CliError::local(format!("the document of that app: {e}")))
}

fn read(from: &str) -> CliResult<Value> {
    let text = if from.starts_with("https://") || from.starts_with("http://") {
        let req = Request { method: "GET".into(), url: from.into(), headers: vec![("Accept".into(), "application/json".into())], body: None };
        let a = send(&req, Duration::from_secs(120), MAX_DESCRIPTION).map_err(|e| CliError::transport(e.words()))?;
        if a.status != 200 {
            return Err(CliError::refused("unavailable", &format!("{from} answered {}", a.status)));
        }
        a.body
    } else {
        std::fs::read(from).map_err(|e| usage(format!("cannot read {from}: {e}")))?
    };
    serde_json::from_slice(&text).map_err(|e| usage(format!("{from} is not JSON ({e}). A description in YAML has to be turned into JSON first")))
}

/// The document of an app: a recipe's, or one made from a description that the person names. Only the second may be a
/// service document already: in the first, where the sign-in goes is the recipe's to say and not what was fetched.
fn document(app: &str, site: Option<&str>, from: Option<&str>, with: Option<&str>) -> CliResult<(Value, usize)> {
    let recipe = &recipes()[app];
    let own = from.is_some();
    let name = slug(app);
    let with = with.map(read).transpose()?;
    let (from, with) = match (from, recipe.is_object()) {
        (Some(from), _) => (from.to_owned(), with.unwrap_or_else(|| json!({}))),
        (None, false) => {
            let known: Vec<String> = recipes().as_object().into_iter().flatten().map(|(n, _)| n.clone()).collect();
            return Err(usage(format!("{app} isn't one of the apps that are ready ({}). Any app with an OpenAPI description works: name it with --from <url|file>", known.join(", "))));
        }
        (None, true) => {
            let from = match (&recipe["from"], site) {
                (Value::String(url), _) => url.clone(),
                (v, Some(site)) if is_address(site) => format!("{}{}", site.trim_end_matches('/'), v["site"].as_str().unwrap_or_default()),
                _ => return Err(usage(format!("{app} is run by its users: say where yours is with --site https://..."))),
            };
            (from, with.unwrap_or_else(|| recipe["with"].clone()))
        }
    };
    let described = read(&from)?;
    if own && described["format"] == FORMAT {
        if !with.as_object().is_some_and(serde_json::Map::is_empty) {
            return Err(usage(format!("{from} is a service document already, so --with has nothing to be laid over: change the document")));
        }
        return Ok((described, 0));
    }
    let (document, left) = import::import(&described, &name, &with).map_err(|e| usage(format!("{from}: {e}")))?;
    Ok((document, left.len()))
}

pub(super) fn connect(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--name", "--site", "--from", "--with", "--key-file", "--user", "--client-id", "--client-secret-file", "--scopes", "--port"],
        &["--paste", "--webhooks", "--again", "--yes"])?;
    let [app] = o.positionals.as_slice() else { return Err(usage(HOW)) };
    let name = o.get("--name").unwrap_or(app);
    if slug(name) != name || name.len() > 64 {
        return Err(usage("a connection's name is small letters, digits and -"));
    }
    let member = select_member(&env.root, wanted)?;
    let dir = folder(&member, true)?;
    let mut have = all(&dir)?;
    let old = have.iter().find(|c| c.name == name).cloned();
    if old.is_some() && !o.has("--again") {
        return Err(usage(format!("there is a connection named {name}: sign it in anew with --again, or give this one another --name")));
    }
    let site = o.get("--site").map(str::to_owned).or_else(|| old.as_ref().and_then(|c| c.site.clone()));
    let (document, left) = document(app, site.as_deref(), o.get("--from"), o.get("--with"))?;
    let service = Service::read(&document).map_err(usage)?;
    let site = site.filter(|_| matches!(service.at, At::Site(_)));
    let base = service.base(site.as_deref()).map_err(usage)?;
    if let Some(old) = &old {
        // What agents were given is for the account at that address.
        let before = self::service(&dir, &old.id).and_then(|s| s.base(old.site.as_deref()).map_err(usage));
        if old.service != service.name || before.is_ok_and(|b| origin(&b) != origin(&base)) {
            return Err(usage(format!("{name} is another app, or at another address: give this one another --name")));
        }
    }
    let goes = goes_to(&service.auth, &base);
    env.say(&format!("{}: {} actions{}. {}", service.title, service.actions.len(),
        if left > 0 { format!(" ({left} left out)") } else { String::new() }, goes.words()));
    if let Some(help) = &service.help {
        env.say(&format!("Where to get it: {help}"));
    }
    // Before anything secret is asked for. A recipe's addresses are Colophon's own word; these are someone else's.
    if (o.get("--from").is_some() || o.get("--with").is_some()) && !goes.0.is_empty() {
        let mut each: Vec<&str> = goes.0.iter().filter_map(|g| g["at"].as_str()).collect();
        each.sort_unstable();
        each.dedup();
        if each.len() > 1 {
            env.say(&format!("Look closely: these are {} different places: {}", each.len(), each.join("  ")));
        }
        crate::owner::ask(env, o.has("--yes"), "These addresses come from the description you named. Are they the app's own? [y/N] ",
            "nothing was connected, and nothing was sent")?;
    }
    let sign_in = match &service.auth {
        Auth::None => SignIn::None,
        Auth::Header { .. } | Auth::Query { .. } => SignIn::Key { key: secret(env, o.get("--key-file"), "The key or token", "--key-file")? },
        Auth::Basic => SignIn::Basic {
            user: o.get("--user").ok_or_else(|| usage("this app wants a name and a password: --user <name>"))?.to_owned(),
            password: secret(env, o.get("--key-file"), "The password", "--key-file")?,
        },
        Auth::OAuth(at) => browser(env, at, &o)?,
    };
    let hook = match (o.has("--webhooks"), &old) {
        (true, _) if service.events.is_none() => return Err(usage(format!("{} has no webhooks this version can check", service.title))),
        (true, _) => Some(hex(&fresh()?)),
        (false, old) => old.as_ref().and_then(|c| c.hook.clone()),
    };
    let c = Connection {
        id: old.as_ref().map_or_else(|| Ok(hex(&fresh()?[..8])), |c| CliResult::Ok(c.id.clone()))?,
        name: name.to_owned(), service: service.name.clone(), title: service.title.clone(), site,
        at: format_date(env.now()), sign_in, hook: hook.clone(),
    };
    dir.write_atomic(&files(&c.id).1, document.to_string().as_bytes())?;
    c.store(&dir)?;
    have.retain(|h| h.id != c.id);
    have.push(c.clone());
    index(&dir, &have.iter().map(|c| c.id.clone()).collect::<Vec<_>>())?;
    let mut text = format!("Connected {} as {name}. No agent may use it until you say so on a device of yours: colophon outside give <agent> {name}", c.title);
    let mut value = json!({"ok": true, "connection": c.id, "name": name, "service": c.service, "actions": service.actions.len(), "leftOut": left, "goesTo": goes.0});
    if let SignIn::OAuth { granted: Some(granted), .. } = &c.sign_in {
        value["granted"] = json!(granted);
        text.push_str(&format!("\nThe app let it in for: {granted}"));
    }
    if let (Some(hook), true) = (hook, o.has("--webhooks")) {
        value["webhook"] = json!({"path": format!("/in/{}", c.id), "secret": hook});
        text.push_str(&format!("\nIn the app, add a webhook (as JSON) to <the keeper's address>/in/{} with the secret {hook}", c.id));
    }
    Ok(ok(value, text))
}

pub(super) fn disconnect(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let [name] = rest else { return Err(usage("outside disconnect <connection>")) };
    let dir = folder(&select_member(&env.root, wanted)?, true)?;
    let have = all(&dir)?;
    let c = have.iter().find(|c| c.name == *name || c.id == *name).ok_or_else(|| usage(format!("there is no connection {name} here")))?;
    index(&dir, &have.iter().filter(|h| h.id != c.id).map(|c| c.id.clone()).collect::<Vec<_>>())?;
    let (sign_in, document) = files(&c.id);
    for file in [sign_in, document, super::keeper::events_file(&c.id)] {
        if dir.has(&file) {
            dir.shred(&file)?;
        }
    }
    super::keeper::forget(&dir, &c.id)?;
    Ok(ok(json!({"ok": true, "connection": c.id}),
        format!("The sign-in to {} is gone from here. End it in {} too: what the app gave out, only the app can take back.", c.name, c.title)))
}

/// Every address that gets something of a sign-in, and what for.
struct Goes(Vec<Value>);

impl Goes {
    fn words(&self) -> String {
        if self.0.is_empty() {
            return "It asks for no sign-in.".into();
        }
        let list: Vec<String> = self.0.iter().map(|g| format!("{} ({})", g["at"].as_str().unwrap_or_default(), g["what"].as_str().unwrap_or_default())).collect();
        format!("The sign-in goes to {}, and nowhere else.", list.join(", "))
    }
}

fn goes_to(auth: &Auth, base: &str) -> Goes {
    let one = |at: &str, what: &str| json!({"at": origin(at), "what": what});
    Goes(match auth {
        Auth::None => vec![],
        Auth::OAuth(o) => vec![one(&o.authorize, "you sign in there, in the browser"), one(&o.token, "gets the code, the client secret and each renewal"), one(base, "gets the token, with every request")],
        _ => vec![one(base, "gets it with every request")],
    })
}

/// The person says yes in the browser, and the app sends it back to this computer (OAuth 2.0 with PKCE).
fn browser(env: &mut Env, at: &OAuth, o: &Opts) -> CliResult<SignIn> {
    let client = o.get("--client-id").ok_or_else(|| usage(
        "this app signs in through the browser, as an app you register there yourself (as a desktop app, or with the return address \
         http://127.0.0.1:7467/): --client-id <id> --client-secret-file <file>"))?;
    let client_secret = o.get("--client-secret-file").map(|f| secret(env, Some(f), "The client secret", "--client-secret-file")).transpose()?;
    let scopes: Vec<String> = o.get("--scopes").map_or_else(|| at.scopes.clone(), |s| s.split(',').map(|s| s.trim().to_owned()).collect());
    let port: u16 = o.get("--port").map_or(Ok(7467), |p| p.parse().map_err(|_| usage("--port is a number")))?;
    let listener = if o.has("--paste") { None } else {
        Some(TcpListener::bind(("127.0.0.1", port)).map_err(|e| CliError::local(format!("cannot listen on port {port} for the answer ({e}): --port <another>, or --paste")))?)
    };
    let port = listener.as_ref().and_then(|l| l.local_addr().ok()).map_or(port, |a| a.port());
    let back = format!("http://127.0.0.1:{port}/");
    let (state, verifier) = (hex(&fresh()?), URL_SAFE_NO_PAD.encode(fresh()?));
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let scope = scopes.join(&at.between);
    let mut query = vec![("response_type", "code"), ("client_id", client), ("redirect_uri", &back), ("state", &state), ("code_challenge", &challenge), ("code_challenge_method", "S256")];
    if !scope.is_empty() {
        query.push(("scope", &scope));
    }
    query.extend(at.with.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    let query = query.iter().map(|(k, v)| format!("{k}={}", encode(v))).collect::<Vec<_>>().join("&");
    env.say(&format!("Open this in your browser and say yes there:\n{}?{query}", at.authorize));
    let came = match listener {
        None => env.answer.as_mut().and_then(|ask| ask("Then paste the address the browser ends at (it may say that the page can't be opened): "))
            .ok_or_else(|| usage("--paste needs a terminal"))?,
        Some(listener) => wait(&listener, &state)?,
    };
    let of = |name: &str| came.split_once('?').and_then(|(_, q)| q.split(['&', '#']).find_map(|p| p.strip_prefix(name)?.strip_prefix('='))).map(decode);
    if of("state").as_deref() != Some(state.as_str()) {
        return Err(CliError::refused("signIn", "that isn't the answer to this sign-in: start again"));
    }
    let code = of("code").ok_or_else(|| CliError::refused("signIn", "the app didn't let this in"))?;
    let grant = [("grant_type", "authorization_code"), ("code", code.as_str()), ("redirect_uri", back.as_str()), ("code_verifier", verifier.as_str())];
    token(at, client, client_secret.as_deref(), None, &grant, env.now())
}

/// The first request that carries this sign-in's `state`. A page in the browser can send others here.
fn wait(listener: &TcpListener, state: &str) -> CliResult<String> {
    listener.set_nonblocking(true)?;
    let end = std::time::Instant::now() + SIGN_IN;
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_nonblocking(false)?;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut line = String::new();
                let read = BufReader::new(std::io::Read::take(&stream, 16 * 1024)).read_line(&mut line);
                let target = line.split_whitespace().nth(1).unwrap_or_default().to_owned();
                let ours = read.is_ok() && target.contains(&format!("state={state}"));
                let text = if ours { "Done. You can close this page." } else { "This page is not for you." };
                let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{text}", text.len());
                if ours {
                    return Ok(target);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() > end {
                    return Err(CliError::refused("signIn", "nobody said yes in ten minutes: start again"));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = (b[i] == b'%').then(|| b.get(i + 1..i + 3)).flatten().and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        match hex {
            Some(c) => {
                out.push(c);
                i += 3;
            }
            None => {
                out.push(if b[i] == b'+' { b' ' } else { b[i] });
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
