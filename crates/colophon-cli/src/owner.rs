//! A library's owner on this machine, and the line an app or agent prints to be let in.
//!
//! `create` keeps two members in the directory (`--dir`, or `COLOPHON_HOME`):
//!
//! - `<account>/owner`: the library's key (approve, control, recover), opened through its own
//!   sealed slot. It lets members in and ends their access.
//! - `<account>/device`: this machine's device, let in by that key with `write` on every
//!   namespace. It makes the person's own writes and answers agents' proposals; `call`,
//!   `query` and `mcp` act as it when the directory holds no other member.
//!
//! `request` makes a new member key and prints its signed request as one line (base64url of
//! the request envelope, no padding). The phone's "Give an App or Agent Access" and `approve` read
//! that line; the requester's next command reads the history and is admitted by itself.
//!
//! Software keys are stored in mode-0600 files.
use crate::args::{default_kinds, Ask};
use crate::commands::{ok, publish_write, Reply};
use crate::dir::{hex, list_members, lock, MemberDir, Replica};
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, identity_of, sign_steps, Env, Session};
use crate::state::{KeyFile, MemberFile};
use crate::transport::{home_result, HttpRequest};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use colophon_core::model::Outcome;
use colophon_core::v05::account::{
    finish_request, prepare_request, request_info, Account, Change, CreateParams, CreateProgress,
    Creation, Identity, LibraryExpiry,
};
use colophon_core::v05::encoding::{decode_base64, digest, strict_parse};
use colophon_core::v05::engine::exchange::Method;
use colophon_core::v05::engine::paths::pending_path;
use colophon_core::v05::ids::AccountId;
use colophon_core::v05::member_link::{verify_at_home, MemberLink};
use colophon_core::v05::names;
use colophon_core::v05::pairing::{scanned_request, FailureLimiter};
use colophon_core::v05::slots::SlotPlan;
use colophon_core::v05::terms::valid_namespace;
use colophon_core::v05::write::authority::TransitionRule;
use colophon_core::v05::write::calls::RequestSpec;
use colophon_core::v05::write::format_date;
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// The library key's directory name.
pub const OWNER: &str = "owner";
/// This machine's device member's directory name.
pub const DEVICE: &str = "device";
/// The latest end `--expires` can give: 9999-12-31T23:59:59Z.
const LAST_MS: i64 = 253_402_300_799_000;

/// Whether an owner command may change the library (and so takes the owner's run lock).
fn changes_library(name: &str, rest: &[String]) -> bool {
    let first = rest.first().map(String::as_str);
    match name {
        "requests" => first == Some("decline"),
        "approve" | "revoke" | "access" | "keys" | "kinds" | "accept" | "decline" | "namespace"
        | "write" | "fill" | "rename" | "say" | "import" => !rest.iter().any(|a| a == "--dry-run"),
        "members" => first == Some("link"),
        "changes" => first == Some("refuse"),
        "cosign" => !rest.is_empty() && !rest.iter().any(|a| a == "--dry-run"),
        "home" => first != Some("list"),
        "homes" => matches!(first, Some("remove" | "main")) && !rest.iter().any(|a| a == "--dry-run"),
        "law" => matches!(first, Some("adopt" | "propose" | "cancel" | "enact" | "do")),
        "lookup" => first == Some("covers") && !rest.iter().any(|a| a == "--dry-run" || a == "--check"),
        _ => false,
    }
}

/// The answer to a preview: `--yes` goes ahead; otherwise the person is asked on the terminal,
/// and with no terminal nothing happens, so a script never applies what it printed unasked.
pub(crate) fn agree(env: &mut Env, yes: bool, question: &str, refused: &str) -> CliResult<()> {
    if yes {
        return Ok(());
    }
    match env.confirm.as_mut() {
        Some(ask) => {
            if ask(question) {
                Ok(())
            } else {
                Err(usage(refused))
            }
        }
        None => Err(usage(
            "nothing changed: there is no terminal to ask on. Pass --yes to go ahead",
        )),
    }
}

/// What `--dry-run` answers after the preview: nothing was signed or sent.
fn dry_run() -> Reply {
    ok(
        json!({"ok": true, "dryRun": true}),
        "Nothing changed (dry run).".into(),
    )
}

/// Run `name` with its own options.
pub fn run(env: &mut Env, wanted: Option<&str>, name: &str, rest: &[String]) -> CliResult<Reply> {
    // A command that changes the library holds the owner's run lock from start to end, so two
    // owner commands never interleave their owner and device steps. A directory without a
    // library's key has no owner to lock: its one member's own lock serves.
    let _run = if changes_library(name, rest) {
        match dirs(env, wanted) {
            Ok((owner, _)) => Some(crate::dir::owner_run_lock(&owner)?),
            Err(_) => None,
        }
    } else {
        None
    };
    // A key asked for here (`keys request`) that was added since is taken up first.
    if name != "create" && !(name == "keys" && rest.first().is_some_and(|v| v == "request")) {
        if let Ok((owner, _)) = dirs(env, wanted) {
            if wanted.is_none_or(|w| w.rsplit('/').next() == Some(OWNER)) && !MemberFile::load(&owner)?.joined {
                drop(crate::join::open(env, owner)?);
            }
        }
    }
    match name {
        "create" => create(env, rest, None),
        "copy" => crate::copy::cli(env, rest),
        "combine" => crate::combine::cli(env, wanted, rest),
        "request" => request(env, wanted, rest),
        "approve" => approve(env, wanted, rest),
        "members" => match rest.first().map(String::as_str) {
            None => members(env, wanted),
            Some("list") => {
                no_more(&rest[1..])?;
                members(env, wanted)
            }
            Some("link") => member_link(env, wanted, &rest[1..]),
            Some(_) => Err(usage(
                "members, or members link <key> --project <library id> | --proof <proof>",
            )),
        },
        "kinds" => kinds_update(env, wanted, rest),
        "revoke" => revoke(env, wanted, rest),
        "access" => access(env, wanted, rest),
        "keys" => keys_command(env, wanted, rest),
        "proposals" => proposals(env, wanted, rest),
        "changes" => crate::changes::cli(env, wanted, rest),
        "cosign" => crate::cosign::cli(env, wanted, rest),
        "purchases" => {
            no_more(rest)?;
            crate::purchases::report(&acting(env, wanted)?).map(Reply::from)
        }
        "conflicts" => {
            let o = Opts::parse(rest, &["--review"], &["--yes", "-y"])?;
            let mut s = crate::join::open(env, crate::dir::select_member(&env.root, wanted)?)?;
            s.sync_required(env)?;
            crate::conflicts::cli(env, s, &o.positionals, o.get("--review"), o.yes())
        }
        "address" => {
            no_more(rest)?;
            let d = match wanted {
                None => list_members(&env.root)?
                    .into_iter()
                    .find(|m| m.name == OWNER)
                    .map_or_else(|| crate::dir::select_member(&env.root, None), Ok)?,
                Some(_) => crate::dir::select_member(&env.root, wanted)?,
            };
            let m = MemberFile::load(&d)?;
            let address = crate::join::address(&m.account, &m.home);
            Ok(ok(
                json!({"ok": true, "account": m.account, "home": m.home, "address": address}),
                format!(
                    "{address}\nOn a phone or tablet: Settings > Library > Use a Library You Already \
                     Have, and paste this address."
                ),
            ))
        }
        "accept" | "decline" => resolve(env, wanted, name == "accept", rest),
        "mcp" => crate::relay::serve(env, wanted, rest),
        "mcp-pairings" | "mcp-approve" | "mcp-deny" | "mcp-revoke" | "mcp-code" | "mcp-status" => {
            crate::relay::command(env, wanted, name, rest)
        }
        "namespaces" => {
            no_more(rest)?;
            namespaces_list(env, wanted)
        }
        "namespace" => namespace_add(env, wanted, rest),
        "homes" => match rest.first().map(String::as_str) {
            None | Some("list") => {
                no_more(&rest[rest.len().min(1)..])?;
                homes_list(env, wanted)
            }
            Some(verb @ ("remove" | "main")) => homes_change(env, wanted, verb == "main", &rest[1..]),
            Some(other) => Err(usage(format!(
                "unknown homes command `{other}` (homes, homes main <home>, homes remove <home>)"
            ))),
        },
        "home" => home_command(env, wanted, rest),
        "write" => write_record(env, wanted, rest),
        "fill" => fill_records(env, wanted, rest),
        "rename" => rename(env, wanted, rest),
        "say" => say(env, wanted, rest),
        "sign" => sign(env, wanted, rest),
        "session" => session(env, wanted, rest),
        "check" => check(env, wanted, rest),
        "inbox" => inbox(env, wanted, rest),
        "requests" => {
            let mut s = requests_session(env, wanted)?;
            crate::requests::run(env, &mut s, rest)
        }
        "read" => read_namespace(env, wanted, rest),
        "law" if changes_library(name, rest) => {
            let (owner, device) = dirs(env, wanted)?;
            let o = Opts::parse(rest, &[], &["--yes", "-y"])?;
            let s = Session::open(env, owner)?;
            crate::law::write(env, s, device, &o.positionals, o.yes())
        }
        "law" => {
            // A preview must not publish pending edits before the owner decides.
            let s = if matches!(rest.first().map(String::as_str), Some("try" | "preview")) {
                // Prefer the replica that would sign, unless --as selects another.
                let member = if wanted.is_none()
                    && list_members(&env.root)?.iter().any(|m| m.name == OWNER)
                {
                    Some(OWNER)
                } else {
                    wanted
                };
                Session::open_snapshot(env, crate::dir::select_member(&env.root, member)?)?
            } else {
                acting(env, wanted)?
            };
            crate::law::run(env, s, rest)
        }
        "lookup" if !crate::lookup::needs_library(rest) => crate::lookup::books(env, rest),
        "lookup" | "import" => {
            let s = acting(env, wanted)?;
            if name == "lookup" {
                return match rest.first().map(String::as_str) {
                    Some("covers") => crate::lookup::covers(env, s, rest),
                    _ => Err(usage("lookup books --title <title> [--author <a>] [--isbn <i>], or lookup covers [--dry-run] [--check] [--limit N]")),
                };
            }
            crate::import::run(env, s, rest)
        }
        other => Err(usage(format!("unknown command `{other}`"))),
    }
}

/// The options of one command: `--flag value` pairs and bare flags, then positionals.
struct Opts {
    pairs: Vec<(String, String)>,
    flags: Vec<String>,
    positionals: Vec<String>,
}

impl Opts {
    fn parse(rest: &[String], with_value: &[&str], bare: &[&str]) -> CliResult<Self> {
        let mut o = Opts {
            pairs: Vec::new(),
            flags: Vec::new(),
            positionals: Vec::new(),
        };
        let mut it = rest.iter();
        while let Some(a) = it.next() {
            if with_value.contains(&a.as_str()) {
                let v = it
                    .next()
                    .ok_or_else(|| usage(format!("{a} needs a value")))?;
                if o.pairs.iter().any(|(k, _)| k == a) {
                    return Err(usage(format!("{a} is given twice")));
                }
                o.pairs.push((a.clone(), v.clone()));
            } else if bare.contains(&a.as_str()) {
                o.flags.push(a.clone());
            } else if a.starts_with("--") {
                return Err(usage(format!("unknown option `{a}`")));
            } else {
                o.positionals.push(a.clone());
            }
        }
        Ok(o)
    }
    fn get(&self, k: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }
    fn has(&self, k: &str) -> bool {
        self.flags.iter().any(|f| f == k)
    }
    fn yes(&self) -> bool {
        self.has("--yes") || self.has("-y")
    }
    fn list(&self, k: &str) -> CliResult<Option<Vec<String>>> {
        self.get(k).map(namespaces).transpose()
    }
}

fn no_more(rest: &[String]) -> CliResult<()> {
    match rest.first() {
        None => Ok(()),
        Some(a) => Err(usage(format!("unexpected `{a}`"))),
    }
}

/// `a,b,c` as namespaces.
fn namespaces(v: &str) -> CliResult<Vec<String>> {
    let out: Vec<String> = v
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .collect();
    if out.is_empty() {
        return Err(usage("name at least one namespace"));
    }
    for n in &out {
        if !valid_namespace(n) {
            return Err(usage(format!("`{n}` is not a namespace")));
        }
    }
    Ok(out)
}

/// The library key's and the device's directories, for the one library this directory owns
/// (or the one `--as <account>/…` names).
pub(crate) fn dirs(env: &Env, wanted: Option<&str>) -> CliResult<(MemberDir, MemberDir)> {
    let account = wanted.and_then(|w| w.split_once('/')).map(|(a, _)| a);
    let all = list_members(&env.root)?;
    let owners: Vec<&MemberDir> = all
        .iter()
        .filter(|m| m.name == OWNER && account.is_none_or(|a| m.account.starts_with(a)))
        .collect();
    let owner = match owners.as_slice() {
        [one] => (*one).clone(),
        [] => {
            return Err(CliError::standing(
                "noOwnerController",
                "this directory does not hold a library's key: run `colophon create`, or pass \
                 the owner's --dir",
            ))
        }
        _ => {
            return Err(usage(
                "this directory holds several libraries' keys: pass --as <library id>/owner",
            ))
        }
    };
    let device = MemberDir::new(&env.root, &owner.account, DEVICE)?;
    Ok((owner, device))
}

// ---------------------------------------------------------------------------------------------
// create

/// Everything a created account holds, at the paths the engine stores it under.
fn account_stores(a: &Account) -> CliResult<Vec<(String, Vec<u8>)>> {
    let body = |env: &[u8]| -> CliResult<(Value, Vec<u8>)> {
        let v = strict_parse(env)?;
        let raw = decode_base64(v["body"].as_str().unwrap_or_default(), 1 << 22)?;
        Ok((strict_parse(&raw)?, raw))
    };
    let mut out = Vec::new();
    let o = a.objects();
    for e in &o.entries {
        let (b, _) = body(e)?;
        let seq = b["seq"]
            .as_u64()
            .ok_or_else(|| CliError::local("an entry without a seq"))?;
        out.push((format!("authority/{seq:08}.json"), e.clone()));
    }
    for p in &o.pending {
        let (b, raw) = body(p)?;
        let path = match b["protocol"].as_str() {
            Some("colophon/veto/5") => pending_path(true, &digest(&raw)),
            Some("colophon/receipt/5") => {
                return Err(CliError::local("a new account holds no receipts"))
            }
            _ => pending_path(false, &digest(&raw)),
        };
        out.push((path, p.clone()));
    }
    for r in a.records() {
        out.push((r.path.clone(), r.bytes.clone()));
    }
    Ok(out)
}

/// A new account whose one controller is `owner`, over `namespaces`.
fn create_account(
    owner: &colophon_core::v05::vault::SoftwareIdentity,
    label: &str,
    namespaces: Vec<String>,
    history: Option<&str>,
    recovery_delay: Option<u64>,
    now: i64,
    expires: Option<LibraryExpiry>,
) -> CliResult<Account> {
    let me = owner.id();
    let p = owner.public();
    let params = CreateParams {
        label: label.into(),
        namespaces,
        controllers: vec![json!({
            "key": {"form": "raw", "signing": STANDARD.encode(&p.signing),
                    "agreement": STANDARD.encode(&p.agreement)},
            "label": label, "roles": ["approve", "control", "recover"],
        })],
        slots: vec![SlotPlan {
            controllers: vec![me.clone()],
            label: label.into(),
        }],
        threshold: None,
        recover_threshold: None,
        add_threshold: None,
        count_by_holders: false,
        // Who the home serves the history to: the §18 default (members), or anyone, which a
        // person's library needs for its member links to be checked from another library.
        policy: (history.is_some() || recovery_delay.is_some()).then(|| {
            let mut p = colophon_core::v05::account::default_policy();
            if let Some(h) = history {
                p["history"] = json!(h);
            }
            if let Some(delay) = recovery_delay {
                p["recoveryDelay"] = json!(delay);
            }
            p
        }),
        signers: vec![me.clone()],
        rekey_signers: vec![me.clone()],
        vault_seed: fresh()?,
        entropy: fresh()?,
        epoch_seed: fresh()?,
    };
    let creation =
        Creation::begin_at_home(params, Identity::Controller(me), now, crate::modules(), expires)?;
    if !creation.prf_requests().is_empty() {
        return Err(CliError::local("this library would need a passkey"));
    }
    let signatures = sign_steps(owner, creation.steps())?;
    let mut progress = creation.provide_signatures(signatures)?;
    loop {
        match progress {
            CreateProgress::Continue(c) => {
                let signatures = sign_steps(owner, c.steps())?;
                progress = c.provide_signatures(signatures)?;
            }
            CreateProgress::Done(a) => return Ok(*a),
        }
    }
}

/// A home given as its origin, `https://host` (the library's place there is then named by the
/// library's ID, so an address carries no name), or as a full `https://host/v1/libraries/<slot>`:
/// `(origin, slot if given)`.
pub(crate) fn split_home(home: &str) -> CliResult<(String, Option<String>)> {
    let bad = || usage("a home is https://host (or https://host/v1/libraries/<slot>)");
    let home = home.trim_end_matches('/');
    let (scheme, rest) = home.split_once("://").ok_or_else(bad)?;
    if scheme != "https" && scheme != "http" {
        return Err(bad());
    }
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    if authority.is_empty() || authority.contains('@') {
        return Err(bad());
    }
    // A home's address is its signed calls' audience, which names a host on the default port
    // (spec §12.3, `valid_audience`): refuse a port here instead of failing later as "invalid
    // audience". Put a home on a port of its own behind a TLS front with its own host name.
    if scheme == "https" && authority.contains(':') {
        return Err(usage(
            "a home's https address takes no port: give it a host name of its own on 443",
        ));
    }
    let origin = format!("{scheme}://{authority}");
    if path.is_empty() {
        return Ok((origin, None));
    }
    let slot = path.strip_prefix("v1/libraries/").ok_or_else(bad)?;
    let first = slot.chars().next().ok_or_else(bad)?;
    let fits = slot.len() <= 64
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && slot
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'));
    if !fits {
        return Err(bad());
    }
    Ok((origin, Some(slot.to_string())))
}

/// The library's URL on a home: `<origin>/v1/libraries/<slot>`, the slot being its ID unless one
/// was given.
fn library_url(origin: &str, slot: Option<&str>, account: &str) -> String {
    format!("{origin}/v1/libraries/{}", slot.unwrap_or(account))
}

/// The home's signed member request for `account` at `base`, from its provisioning door.
fn provision(
    env: &mut Env,
    origin: &str,
    slot: &str,
    base: &str,
    account: &str,
) -> CliResult<(Vec<u8>, Option<String>)> {
    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    let token = Zeroizing::new(std::env::var("COLOPHON_PROVISION_TOKEN").unwrap_or_default());
    if !token.is_empty() {
        headers.push(("Authorization".into(), format!("Bearer {}", token.as_str())));
    }
    let mut request = HttpRequest {
        method: Method::Post,
        url: format!("{origin}/v1/provision"),
        headers,
        body: json!({"slot": slot, "base": base, "account": account})
            .to_string()
            .into_bytes(),
    };
    let answer = env.send(&request);
    // The bearer token is in the request's headers: overwrite it before anything else.
    for (_, v) in &mut request.headers {
        zeroize::Zeroize::zeroize(v);
    }
    let answer = answer?;
    if answer.status != 200 {
        let code = home_result(&answer).unwrap_or_else(|| format!("status {}", answer.status));
        let reason = code.trim_start_matches("refused:");
        if let Some(secs) = crate::transport::retry_after(&answer).filter(|_| answer.status == 429) {
            return Err(CliError::wait(
                "This home is busy and didn't make a place for the library.",
                env.now(),
                secs,
            ));
        }
        let why = match (answer.status, crate::words::reason(reason)) {
            (507, _) => "This home has no room for another library.".to_string(),
            (_, Some(words)) => words.to_string(),
            (status, None) => crate::words::home_status(status),
        };
        return Err(CliError::refused(
            reason,
            &format!("The home didn't make a place for the library. {why}"),
        ));
    }
    let info = request_info(&answer.body)
        .map_err(|_| CliError::refused("malformed", "the home's answer is not a member request"))?;
    if info.kind != "server" || info.terms != json!({"serves": ["home"]}) {
        return Err(CliError::refused(
            "malformed",
            "the home's answer is not a home's member request",
        ));
    }
    let generation = answer
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("Colophon-Slot-Generation"))
        .map(|(_, v)| v.clone());
    Ok((answer.body, generation))
}

pub(crate) const COMBINE_IMPORTER: &str = "importer";

struct InitialImport<'a> {
    declarations: &'a [Value],
    copy: bool,
    expires: Option<LibraryExpiry>,
}

pub(crate) fn create_import_destination(
    env: &mut Env,
    origin: &str,
    label: &str,
    spaces: &[String],
    declarations: &Value,
    copy: bool,
    expires: Option<LibraryExpiry>,
) -> CliResult<Reply> {
    let rows = declarations.as_array().ok_or_else(|| CliError::local("invalid namespaces"))?;
    create(env, &[
        "--home".into(), origin.into(), "--label".into(), label.into(),
        "--namespaces".into(), spaces.join(","),
    ], Some(InitialImport { declarations: rows, copy, expires }))
}

fn create(
    env: &mut Env,
    rest: &[String],
    import: Option<InitialImport<'_>>,
) -> CliResult<Reply> {
    let o = Opts::parse(
        rest,
        &["--home", "--namespaces", "--label", "--history", "--expires", "--recovery-delay"],
        &["--no-catalog"],
    )?;
    no_more(&o.positionals)?;
    // A test library's safety period, so a walk can reach what comes after it (a bring-in's wait) in an hour.
    // Only for a library that ends (`--expires`, staging or loopback homes); never below the hour the spec
    // asks of a library with a home.
    let recovery_delay = o
        .get("--recovery-delay")
        .map(|d| -> CliResult<u64> {
            if o.get("--expires").is_none() {
                return Err(usage("--recovery-delay is for test libraries: give --expires too"));
            }
            let ms = expiry(d, 0).map_err(|_| usage("--recovery-delay is a duration such as 1h or 2h"))?;
            let secs = (ms / 1000) as u64;
            if secs < 3_600 {
                return Err(usage("the shortest safety period for a library with a home is 1h"));
            }
            Ok(secs)
        })
        .transpose()?;
    let history = o.get("--history");
    if history.is_some_and(|h| h != "public" && h != "members") {
        return Err(usage("--history is public or members"));
    }
    let (origin, slot) = split_home(
        o.get("--home")
            .ok_or_else(|| usage("create needs --home https://host"))?,
    )?;
    let now = env.now();
    let expires = match &import {
        Some(setup) => setup.expires.clone(),
        None => o.get("--expires").map(|duration| library_expiry(&origin, duration, now)).transpose()?,
    };
    let copy = import.as_ref().is_some_and(|setup| setup.copy);
    if expires.is_some() && slot.is_some() {
        return Err(usage("an expiring library needs the home origin so its slot uses its library ID"));
    }
    let label = o.get("--label").unwrap_or("Owner").to_string();
    if label.is_empty() || label.len() > 200 || label.chars().any(char::is_control) {
        return Err(usage(
            "a label is 1 to 200 bytes, without control characters",
        ));
    }
    let modules = crate::modules();
    let mut spaces: Vec<String> = match o.list("--namespaces")? {
        Some(n) => n,
        None => modules.namespaces().map(str::to_owned).collect(),
    };
    spaces.sort();
    spaces.dedup();
    if let Some(n) = spaces
        .iter()
        .find(|n| import.is_none() && modules.module(n).is_none())
    {
        return Err(usage(format!(
            "`{n}` is not a built-in namespace: create the library, then add it with \
             `colophon namespace add`"
        )));
    }
    if import.is_none() && list_members(&env.root)?.iter().any(|m| m.name == OWNER) {
        return Err(usage(
            "this directory already holds a library's key: use another --dir for a new library",
        ));
    }

    // 1. The account, made here: its one controller, its namespaces, its first epochs.
    let owner_key = KeyFile::generate()?;
    let owner_id = identity_of(&owner_key)?;
    let me = owner_id.id();
    let declarations: Vec<_> = import.as_ref()
        .into_iter()
        .flat_map(|setup| setup.declarations.iter())
        .filter(|r| r["kinds"].as_array().is_some_and(|k| !k.is_empty())
            && r["namespace"].as_str().is_some_and(|ns| spaces.iter().any(|s| s == ns)))
        .map(
            |r| colophon_core::v05::write::records::NamespaceDeclaration {
                namespace: r["namespace"].as_str().unwrap_or_default().to_owned(),
                kinds: r["kinds"].as_array().cloned().unwrap_or_default(),
                members: vec![],
            },
        )
        .collect();
    let initial = spaces
        .iter()
        .filter(|ns| !declarations.iter().any(|d| &d.namespace == *ns))
        .cloned()
        .collect();
    // The shared catalog, as an app's first open declares it: a library made here has the same
    // shape as one an app made (Taupe reads `library`, an app's join asks for `library.purchases`).
    let catalog: Vec<_> = if import.is_none() && !o.has("--no-catalog") {
        colophon_core::catalog::default_namespaces()
            .filter(|n| !spaces.iter().any(|s| s == n.namespace))
            .map(|n| n.declaration())
            .collect()
    } else {
        Vec::new()
    };
    spaces.extend(catalog.iter().map(|d| d.namespace.clone()));
    spaces.sort();
    let deadline = expires.as_ref().map(LibraryExpiry::expires_ms);
    let account = create_account(&owner_id, &label, initial, history, recovery_delay, now, expires)?;
    let account_id = account.id().as_str().to_string();
    let home = library_url(&origin, slot.as_deref(), &account_id);
    let slot = slot.unwrap_or_else(|| account_id.clone());

    // 2. The home's place for it, and the home's member request.
    let (home_request, generation) = provision(env, &origin, &slot, &home, &account_id)?;

    // 3. The library key's directory, then its session over it.
    let owner_dir = MemberDir::new(&env.root, &account_id, OWNER)?;
    {
        owner_dir.open(true)?;
        let _held = lock(&owner_dir)?;
        Replica::open(&owner_dir)?.store(&account_stores(&account)?)?;
        owner_key.create(&owner_dir)?;
        let head = account.head();
        let file = MemberFile::new(
            OWNER,
            &account_id,
            &home,
            (head.0, &head.1),
            &label,
            &me,
            json!({}),
            &[],
            now,
        );
        MemberFile {
            joined: true,
            pinned: true,
            controller: true,
            namespaces: spaces.clone(),
            ..file
        }
        .store(&owner_dir)?;
    }
    let mut owner = Session::open(env, owner_dir)?;

    if let (Some(_), Some(generation)) = (deadline, generation) {
        owner.dir.open(false)?.create_new("copy-generation", generation.as_bytes())?;
    }
    if !declarations.is_empty() {
        let action = owner.engine.account().begin_add_namespaces(
            &declarations, std::slice::from_ref(&me), fresh()?,
        )?;
        owner.act(action)?;
    }
    if !catalog.is_empty() {
        let action = owner.engine.account().begin_add_namespaces(
            &catalog, std::slice::from_ref(&me), fresh()?,
        )?;
        owner.act(action)?;
    }

    if import.is_none() {
        appoint_first_home(&mut owner, &home_request, &home, deadline.is_some())?;
    }
    let (device_dir, device_member) = make_device(
        &env.root, &mut owner, &account_id, &home, &format!("{label}'s device"),
        &spaces, DEVICE, if copy { deadline.map(|end| end as i64) } else { None }, now,
    )?;

    if import.is_some() {
        use colophon_core::v05::account::ImportDestination;
        let delay = owner.engine.account().import_grant_delay(ImportDestination::New);
        if delay != 0 {
            return Err(CliError::local("initial import access requires a zero recovery wait"));
        }
        let importer = if !copy {
            let expiry = deadline.map_or((now.div_euclid(1000) + 7 * 86_400) * 1000, |end| end as i64);
            Some(make_device(
                &env.root, &mut owner, &account_id, &home, "Library combine importer",
                &spaces, COMBINE_IMPORTER, Some(expiry), now,
            )?)
        } else {
            None
        };
        appoint_first_home(&mut owner, &home_request, &home, deadline.is_some())?;
        if spaces.iter().any(|ns| ns == names::NAMESPACE) {
            let member = importer.as_ref().map_or(&device_member, |(_, id)| id);
            link_importer(&mut owner, member)?;
        }
        let stores = account_stores(owner.engine.account())?;
        Replica::open(&device_dir)?.store(&stores)?;
        if let Some((dir, _)) = importer {
            Replica::open(&dir)?.store(&stores)?;
        }
    }

    // 7. The first upload, then the device catches up.
    if !copy {
        owner.sync(env)?;
    }
    let (seq, head) = owner.engine.account().head();
    drop(owner);
    if !copy {
        let mut device = Session::open(env, device_dir)?;
        device.sync(env)?;
    }
    let mut value = json!({"ok": true, "account": account_id, "home": home, "device": device_member,
               "namespaces": spaces, "seq": seq, "head": head,
               "address": crate::join::address(&account_id, &home)});
    let mut text = format!(
        "Made library {account_id}, kept at {home}.\nIts address: {}\nTo open it in an app: \
         Settings > Library > Use a Library You Already Have, paste the address, then let that \
         device in here with `colophon approve <the line it shows>`. `colophon address` prints \
         the address again.",
        crate::join::address(&account_id, &home)
    );
    if let Some(end) = deadline {
        value["expiresAt"] = json!(format_date(end as i64));
        text.push_str(&format!(
            "\nThis is a test library: its home deletes it {}.",
            crate::words::when(end as i64)
        ));
    }
    Ok(ok(value, text))
}

// ---------------------------------------------------------------------------------------------
fn appoint_first_home(
    owner: &mut Session,
    home_request: &[u8],
    home: &str,
    expiring: bool,
) -> CliResult<()> {
    let change = Change::homes(json!({"appoint": [{
        "request": STANDARD.encode(home_request), "terms": {"serves": ["home"]}}]}));
    let action = owner.engine.account().begin_transition(
        &change,
        &[owner.id().to_owned()],
        TransitionRule::Control,
    )?;
    owner.act(action)?;
    if expiring
        && !matches!(owner.engine.account().homes().as_slice(),
            [only] if matches!(only.endpoints.as_slice(), [e] if e.trim_end_matches('/') == home.trim_end_matches('/')))
    {
        return Err(usage("an expiring library needs exactly its own home address"));
    }
    if owner.engine.account().homes().is_empty() {
        return Err(CliError::local("the home's appointment was not recorded"));
    }

    Ok(())
}

// homes (as the library's key)

fn homes_list(env: &mut Env, wanted: Option<&str>) -> CliResult<Reply> {
    let (s, synced) = reader(env, wanted)?;
    // A home that is down must not hide the list: show what this machine last verified.
    let fault = synced.err();
    Ok(homes_report(&s, fault.as_ref()).into())
}

/// The library's homes as a session sees them, with a change to them that waits and its date.
/// `fault` is why the last catch-up failed, if it did.
pub(crate) fn homes_report(s: &Session, fault: Option<&CliError>) -> crate::commands::Report {
    let homes = s.engine.account().homes();
    // The home that orders history: the law's main home, the policy's, or the first.
    let main_id = s.engine.account().main_home();
    let main = |h: &colophon_core::v05::account::HomeInfo| main_id.as_deref() == Some(h.id.as_str());
    let list: Vec<Value> = homes
        .iter()
        .map(|h| json!({"id": h.id, "label": h.label, "status": h.status, "endpoints": h.endpoints, "main": main(h)}))
        .collect();
    let mut text: Vec<String> = homes
        .iter()
        .map(|h| {
            let main = if main(h) { " (main)" } else { "" };
            let state = if h.status == "home" {
                ""
            } else {
                " (being removed)"
            };
            format!("{}{main}{state}", h.endpoints.join(" "))
        })
        .collect();
    if text.is_empty() {
        text.push("This library has no home yet. Add one with `colophon home add <https://host>`.".into());
    } else if homes.len() > 1 {
        text.push(
            "`colophon homes main <home>` makes another the main home; `colophon homes remove <home>` \
             removes one that isn't."
                .into(),
        );
    }
    let waiting = waiting_appointment(s);
    let due = waiting.as_ref().and_then(|p| p.due_ms);
    if let Some(p) = &waiting {
        text.push(match p.due_ms {
            Some(at) => format!(
                "A change to the homes waits until {}; `colophon changes` shows it.",
                crate::words::when(at)
            ),
            None => "A change to the homes is waiting for the homes to record it; `colophon changes` shows it.".into(),
        });
    }
    if let Some(f) = fault {
        text.push(format!(
            "This is what this computer last saw; the homes didn't all answer just now. {}",
            f.detail()
        ));
    }
    crate::commands::Report {
        value: json!({"ok": true, "homes": list, "syncFault": fault.map(ToString::to_string),
                      "waiting": waiting.is_some(), "dueAt": due.map(format_date)}),
        text: text.join("\n"),
    }
}

/// The one home `target` names: its address (or the start of it, with or without
/// `https://`), its label, or the start of its ID.
fn find_home(
    s: &Session,
    target: &str,
) -> CliResult<colophon_core::v05::account::HomeInfo> {
    let homes = s.engine.account().homes();
    let bare = |e: &str| {
        e.trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_string()
    };
    let t = bare(target);
    let exact: Vec<_> = homes
        .iter()
        .filter(|h| h.id == target || h.label == target || h.endpoints.iter().any(|e| bare(e) == t))
        .collect();
    let found: Vec<_> = if exact.is_empty() {
        homes
            .iter()
            .filter(|h| {
                (t.len() >= 4 && h.id.starts_with(&t))
                    || h.endpoints.iter().any(|e| !t.is_empty() && bare(e).starts_with(&t))
            })
            .collect()
    } else {
        exact
    };
    match found.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(CliError::refused(
            "unknownHome",
            &format!("no home of this library matches `{target}` (`colophon homes` lists them)"),
        )),
        _ => Err(usage(format!(
            "`{target}` matches several homes: give more of its address"
        ))),
    }
}

/// `homes main <home>` and `homes remove <home>` (as the library's key): the home that orders
/// the library's changes, or one fewer home. Like an app's Library > Homes: the main home can't
/// be removed (make another main first), nor the last one. Signed with the library's key alone,
/// a change of homes waits the library's recovery delay; the reply says until when, and
/// `colophon changes` lists it with a way to refuse it.
fn homes_change(env: &mut Env, wanted: Option<&str>, main: bool, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &[], &["--yes", "-y", "--dry-run"])?;
    let [target] = o.positionals.as_slice() else {
        return Err(usage(if main {
            "homes main <home>: its address, as `colophon homes` lists it"
        } else {
            "homes remove <home>: its address, as `colophon homes` lists it"
        }));
    };
    let (owner, _) = dirs(env, wanted)?;
    let mut s = Session::open(env, owner)?;
    s.sync_required(env)?;
    let home = find_home(&s, target)?;
    let address = home.endpoints.first().cloned().unwrap_or_else(|| home.id.clone());
    let account = s.engine.account();
    let is_main = account.main_home().as_deref() == Some(home.id.as_str());
    if let Some(p) = waiting_appointment(&s) {
        let at = p
            .due_ms
            .map_or_else(|| "once the homes record it".to_string(), |d| format!("at {}", crate::words::when(d)));
        return Err(CliError::refused(
            "pending",
            &format!(
                "another change to the homes is waiting (it takes effect {at}): let it take effect, \
                 or refuse it with `colophon changes refuse <id>`, then run this again"
            ),
        ));
    }
    if main {
        if is_main {
            return Ok(ok(
                json!({"ok": true, "home": address, "main": true, "changed": false}),
                format!("{address} is already the main home."),
            ));
        }
        if home.status != "home" {
            return Err(usage(format!("{address} is being removed: it can't become the main home")));
        }
        env.say(&format!(
            "Make {address} the main home? It will order the library's changes; the others keep a copy."
        ));
    } else {
        if account.homes().len() < 2 {
            return Err(usage(
                "that is the library's only home: add another first (`colophon home add <https://host>`)",
            ));
        }
        if is_main {
            return Err(usage(format!(
                "{address} is the main home: make another one main first (`colophon homes main <home>`)"
            )));
        }
        env.say(&format!(
            "Remove {address}? It stops keeping a copy of the library; the other homes keep theirs."
        ));
    }
    if o.has("--dry-run") {
        return Ok(dry_run());
    }
    agree(
        env,
        o.yes(),
        if main { "Make it the main home? [y/N] " } else { "Remove this home? [y/N] " },
        "nothing changed",
    )?;
    let what = if main {
        format!("{address} becomes the main home")
    } else {
        format!("{address} stops being a home")
    };
    let value = json!({"ok": true, "home": address, "id": home.id, "main": main});
    if s.engine.account().law_names_homes() {
        let act = if main { "home.main" } else { "home.remove" };
        let done = crate::law::do_act(env, &mut s, act, &json!({"home": home.id}))?;
        if let Some(proposal) = done.proposal {
            return Ok(held(&s, value, &what, &proposal));
        }
    } else {
        let change = if main {
            Change::policy(json!({"primaryHome": home.id}))
        } else {
            Change::homes(json!({"revoke": [home.id]}))
        };
        let me = s.id().to_string();
        let action = s.engine.account().begin_transition(
            &change,
            std::slice::from_ref(&me),
            TransitionRule::Control,
        )?;
        s.act(action)?;
        for _ in 0..3 {
            s.sync(env)?;
            let _ = s.act_due()?;
        }
    }
    let _ = s.sync(env);
    let account = s.engine.account();
    let done = if main {
        account.main_home().as_deref() == Some(home.id.as_str())
    } else {
        account.homes().iter().all(|h| h.id != home.id)
    };
    if done {
        let mut value = value;
        value["changed"] = json!(true);
        return Ok(ok(
            value,
            if main {
                format!("{address} is the main home now.")
            } else {
                format!("Removed {address}: it is no longer a home of this library.")
            },
        ));
    }
    Ok(pending_reply(
        value,
        waiting_appointment(&s).and_then(|p| p.due_ms),
        |when| {
            format!(
                "Waiting: {what} at {when}. With one key, a change to the homes waits the library's \
                 recovery delay, so a lost or stolen key can't move your library unseen; a device \
                 with a passkey (Library > Homes in an app) makes it take effect at once. \
                 `colophon changes` shows it, and your other keys can refuse it until then."
            )
        },
        format!("Waiting: {what} once the library's homes record the change. Run `colophon homes` later."),
    ))
}

/// `home add <https://host>`: asks that home for a place for this library
/// (its provisioning door; `COLOPHON_PROVISION_TOKEN` is its setup code when it has one), then
/// appoints it with the library's key. Every member then syncs with every home the history
/// names (docs/self-hosting/second-home.md).
fn home_command(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &[], &[])?;
    let [verb, address] = o.positionals.as_slice() else {
        return Err(usage("home add https://host"));
    };
    if verb != "add" {
        return Err(usage(format!("unknown home command `{verb}` (home add)")));
    }
    let (origin, slot) = split_home(address)?;
    let (owner, _) = dirs(env, wanted)?;
    let mut s = Session::open(env, owner)?;
    s.sync(env)?;
    let account = s.engine.account().id().as_str().to_string();
    let home = library_url(&origin, slot.as_deref(), &account);
    let slot = slot.unwrap_or_else(|| account.clone());
    let before = s.engine.account().homes();
    if before
        .iter()
        .any(|h| h.endpoints.iter().any(|e| e.trim_end_matches('/') == home))
    {
        return Err(usage(format!(
            "{home} is already one of this library's homes"
        )));
    }
    if before.len() >= 8 {
        return Err(CliError::refused(
            "tooManyHomes",
            "a library has at most eight homes",
        ));
    }
    // An appointment of this home already waiting: report it rather than sign a second one.
    if let Some(p) = waiting_appointment(&s) {
        return Ok(home_waiting(&home, &account, p.due_ms));
    }
    let (request, _) = provision(env, &origin, &slot, &home, &account)?;
    let me = s.id().to_string();
    let change = Change::homes(json!({"appoint": [{
        "request": STANDARD.encode(&request), "terms": {"serves": ["home"]}}]}));
    let action = s.engine.account().begin_transition(
        &change,
        std::slice::from_ref(&me),
        TransitionRule::Control,
    )?;
    s.act(action)?;
    // The current homes receipt the appointment, then it is recorded and the new home catches up.
    let mut added = false;
    for _ in 0..4 {
        s.sync(env)?;
        let _ = s.act_due()?;
        if s.engine.account().homes().len() > before.len() {
            s.sync(env)?;
            added = true;
            break;
        }
    }
    if !added {
        let due = waiting_appointment(&s).and_then(|p| p.due_ms);
        return Ok(home_waiting(&home, &account, due));
    }
    Ok(ok(
        json!({"ok": true, "home": home, "homes": s.engine.account().homes().len()}),
        format!("{home} is a home of library {account} now."),
    ))
}

/// A change to this library's homes that is waiting to take effect, if any. (One at a time is
/// enough: a second would only wait as long.)
fn waiting_appointment(s: &Session) -> Option<colophon_core::v05::account::PendingTransition> {
    s.engine
        .account()
        .pending()
        .into_iter()
        .find(|p| p.components.iter().any(|c| c == "homes"))
}

/// The reply for a change to the library's keys or homes that waits the library's recovery delay:
/// with only one key such a change is not a full set (spec §8.7), so a lost or stolen key can't
/// make it unseen. `value` gains `waiting` and `dueAt`; `at` says what happens on the date,
/// `later` what to do while the date is not known yet.
fn pending_reply(mut value: Value, due_ms: Option<i64>, at: impl FnOnce(&str) -> String, later: String) -> Reply {
    value["waiting"] = json!(true);
    value["dueAt"] = json!(due_ms.map(format_date));
    let text = due_ms.map_or(later, |due| at(&crate::words::when(due)));
    ok(value, text)
}

/// A home whose appointment waits. A device and a passkey together (an app's Library > Homes >
/// Add a Home) make it take effect at once.
fn home_waiting(home: &str, account: &str, due_ms: Option<i64>) -> Reply {
    pending_reply(
        json!({"ok": true, "home": home}),
        due_ms,
        |when| {
            format!(
                "{home} becomes a home of library {account} at {when}. With one key, a new home waits \
                 the library's recovery delay; adding it from an app with the device and a passkey \
                 takes effect at once."
            )
        },
        format!("{home} is waiting to become a home of library {account}: run `colophon homes` later."),
    )
}

/// A device member for this machine with write on `spaces`, let in by the library's key and
/// kept in `<root>/<account>/<dir_name>` with what the key's replica holds.
#[allow(clippy::too_many_arguments)]
pub(crate) fn make_device(
    root: &std::path::Path,
    owner: &mut Session,
    account_id: &str,
    home: &str,
    label: &str,
    spaces: &[String],
    dir_name: &str,
    import_expiry: Option<i64>,
    now: i64,
) -> CliResult<(MemberDir, String)> {
    let dir = MemberDir::new(root, account_id, dir_name)?;
    prepare_device(owner, &dir, home, label, spaces, import_expiry, now)?;
    let file = MemberFile::load(&dir)?;
    approve_request(owner, &file.request_bytes()?, file.terms.clone())?;
    let member = file.member.clone();
    finish_device(owner, &dir, file)?;
    Ok((dir, member))
}

/// Persist the device's key and request before proposing its admission.
pub(crate) fn prepare_device(
    owner: &Session,
    dir: &MemberDir,
    home: &str,
    label: &str,
    spaces: &[String],
    import_expiry: Option<i64>,
    now: i64,
) -> CliResult<()> {
    let _held = lock(dir)?;
    let opened = dir.open(false)?;
    let device_key = if opened.has(crate::dir::KEY_FILE) {
        KeyFile::load(dir)?
    } else {
        let key = KeyFile::generate()?;
        key.create(dir)?;
        key
    };
    let device_id = identity_of(&device_key)?;
    let dp = device_id.public();
    let mut terms = json!({"records": spaces.iter()
        .map(|ns| json!({"namespace": ns, "access": "write"})).collect::<Vec<_>>()});
    let prepared = prepare_request(&RequestSpec {
        account: owner.engine.account().id(),
        signing: &dp.signing,
        agreement: &dp.agreement,
        label,
        kind: "device",
        terms: terms.clone(),
        created: &format_date(owner.engine.account().now_ms()),
        custody: Some("software"),
        operator: None,
        endpoints: None,
    })?;
    let signature = sign_steps(&device_id, std::slice::from_ref(prepared.step()))?;
    let request = finish_request(&prepared, &signature[0])?;
    if let Some(end) = import_expiry {
        terms["import"] = json!(true);
        terms["expires"] = json!(format_date(end));
    }
    let head = owner.engine.account().head();
    MemberFile {
        pinned: true,
        ..MemberFile::new(
            &dir.name,
            &dir.account,
            home,
            (head.0, &head.1),
            label,
            &request.member,
            terms,
            &request.raw,
            now,
        )
    }
    .store(dir)
}

/// Endorse this importer's display-name writes under the library's ordinary control rule.
pub(crate) fn link_importer(owner: &mut Session, member: &str) -> CliResult<()> {
    let account = owner.engine.account();
    let proof = account.begin_member_link_proof(
        account.id().as_str(), member, owner.member.home.trim_end_matches('/'),
    )?;
    let bytes = owner.sign_artifact(proof)?;
    let proof = strict_parse(&bytes)?;
    let action = owner.engine.account().begin_link_member(proof, &[owner.id().to_owned()])?;
    owner.act(action)?;
    Ok(())
}

/// Give an admitted importer the epoch shares its grant did not carry.
pub(crate) fn share_import_epochs(owner: &mut Session, member: &str) -> CliResult<bool> {
    if !owner.engine.account().owed_shares().iter().any(|owed| owed.member == member) {
        return Ok(false);
    }
    let action = owner.engine.account().begin_renew_shares(
        member,
        &[owner.id().to_owned()],
        fresh()?,
    )?;
    owner.act(action)?;
    Ok(true)
}

/// Seed the new device from the owner before the library has synced.
fn finish_device(owner: &mut Session, dir: &MemberDir, mut file: MemberFile) -> CliResult<()> {
    let _held = lock(dir)?;
    if file.terms["import"] == true {
        share_import_epochs(owner, &file.member)?;
    }
    Replica::open(dir)?.store(&account_stores(owner.engine.account())?)?;
    file.joined = true;
    file.store(dir)
}

/// Let `request` in with `terms`, as the library's key. The request was read from the
/// requester's own output: this machine's stand-in for scanning it (§9.1). Under a law with a
/// delay the change waits: the answer is the waiting change's ID (see [`held`]).
pub(crate) fn approve_request(
    owner: &mut Session,
    request: &[u8],
    terms: Value,
) -> CliResult<Option<String>> {
    let account = owner.engine.account();
    let at = account.now_ms();
    let permit = FailureLimiter::new()
        .permit(at)
        .map_err(|e| CliError::local(format!("no pairing permit: {e:?}")))?;
    let pairing = scanned_request(account.id(), request, permit)
        .map_err(|e| CliError::refused("outOfScope", &format!("the request: {e:?}")))?;
    let me = owner.id().to_string();
    if terms["import"] == true {
        let action = account.begin_grant_transition(
            &Change::grant(request, terms),
            &[me],
            TransitionRule::Control,
            pairing,
        )?;
        owner.act(action)?;
        Ok(None)
    } else if crate::second_key::approver_grant(account, &me).is_some() {
        // A limited approver changes no law: it signs the grant itself, and every copy of the
        // library checks that against the approver's own grant.
        let action = account.begin_approve(request, terms, &[me], fresh()?, pairing)?;
        owner.act(action)?;
        Ok(None)
    } else {
        // A member comes in by a change of law: one entry carries the grant that says the key
        // belongs, its request, its terms and the epochs sealed to it. The scan above checked
        // the request is for this library.
        drop(pairing);
        let args = json!({"request": STANDARD.encode(request), "terms": terms});
        let evidence = account.begin_act("member.add", &args, vec![], &[me], Some(fresh()?))?;
        let waits = matches!(
            evidence.change(),
            colophon_core::v05::account::LawChange::Propose(_)
        );
        owner.adopt(evidence)?;
        Ok(waits.then(|| owner.engine.account().head().1))
    }
}

/// A change the library's law holds for its delay, for a person and a script: when it can take
/// effect, the one command that then finishes it, and how to call it off before then. `what`
/// names the change ("letting \"Sam's iPhone\" in"). `value` gains `held`, `proposal` and `dueAt`.
pub(crate) fn held(s: &Session, mut value: Value, what: &str, proposal: &str) -> Reply {
    let due = s
        .engine
        .account()
        .law_waiting()
        .into_iter()
        .find(|w| w.id == proposal)
        .map(|w| w.due_ms);
    value["held"] = json!(true);
    value["proposal"] = json!(proposal);
    value["dueAt"] = json!(due.map(format_date));
    let (wait, after) = match due.map(crate::words::when) {
        Some(when) => (format!("Waiting until {when}"), format!("After {when}")),
        None => ("Waiting".to_string(), "Once the library's waiting period ends".to_string()),
    };
    ok(
        value,
        format!(
            "{wait}: {what}. This library's rules hold changes like this for a while, so a lost or \
             stolen key can't make one unseen. Nothing has changed yet.\n\
             {after}, run `colophon law enact {proposal}` to finish it.\n\
             To call it off before then: `colophon law cancel` (this calls off every waiting change).\n\
             `colophon changes` lists what is waiting."
        ),
    )
}

// ---------------------------------------------------------------------------------------------
// request

fn request(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(
        rest,
        &[
            "--account",
            "--home",
            "--role",
            "--label",
            "--read",
            "--propose",
            "--write",
            "--service",
            "--purposes",
        ],
        &["--sessions"],
    )?;
    no_more(&o.positionals)?;
    let account = o
        .get("--account")
        .ok_or_else(|| usage("request needs --account <library id>"))?;
    let home = o
        .get("--home")
        .ok_or_else(|| usage("request needs --home <url>"))?;
    let label = o
        .get("--label")
        .ok_or_else(|| usage("request needs --label <what the person sees>"))?;
    if label.is_empty() || label.len() > 200 || label.chars().any(char::is_control) {
        return Err(usage(
            "a label is 1 to 200 bytes, without control characters",
        ));
    }
    let role = o.get("--role").unwrap_or("agent");
    if !matches!(role, "agent" | "device" | "server") {
        return Err(usage("--role is agent, device or server"));
    }
    let services = service_terms(o.get("--service"), o.get("--purposes"))?;
    let mut terms = if services.is_some()
        && o.get("--read").is_none()
        && o.get("--propose").is_none()
        && o.get("--write").is_none()
    {
        json!({})
    } else {
        request_terms(
            role,
            o.list("--read")?,
            o.list("--propose")?,
            o.list("--write")?,
        )?
    };
    if o.has("--sessions") && services.is_none() {
        return Err(usage("--sessions is for a service: name it with --service and --purposes"));
    }
    if let Some(sv) = services {
        terms["services"] = sv;
        if o.has("--sessions") {
            terms["depth"] = json!(1);
        }
    }
    let member = wanted.map(|w| w.rsplit('/').next().unwrap_or(w));
    let (value, line) = crate::join::request(env, member, home, account, role, label, terms)?;
    if value["joined"] == true {
        env.say("This key is already let in.");
    } else {
        let at_home = if value["atHome"] == true {
            "The library's devices see this request in Library > Let a Device In, and `colophon requests` \
             lists it where the library's key is. "
        } else {
            ""
        };
        env.say(&format!(
            "{at_home}Give the line below to the person who keeps the library. {}\nThen run any command \
             here; it picks up the approval itself.",
            crate::join::where_to_approve(role, "<line>")
        ));
    }
    Ok(ok(value, line))
}

/// `--service <audience> --purposes a,b` as terms' `services`.
fn service_terms(service: Option<&str>, purposes: Option<&str>) -> CliResult<Option<Value>> {
    match (service, purposes) {
        (None, None) => Ok(None),
        (Some(a), Some(p)) => {
            let list: Vec<&str> = p
                .split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .collect();
            // The audiences and purposes the terms accept (an https URL or a urn:).
            if !colophon_core::v05::terms::valid_audience(a)
                || list.is_empty()
                || !list
                    .iter()
                    .all(|x| colophon_core::v05::terms::valid_purpose(x))
            {
                return Err(usage(
                    "--service is an https or urn: audience and --purposes names at least one",
                ));
            }
            Ok(Some(json!([{"audience": a, "purposes": list}])))
        }
        _ => Err(usage("--service and --purposes come together")),
    }
}

/// How long an agent's or a server's access lasts when nobody says.
const DEFAULT_ACCESS_MS: i64 = 30 * 86_400_000;

/// The end `approve` gives: `--expires`, or for an agent or a server that asked for none 30 days
/// (`--expires never` is no end), and never past what a limited approver may give. The flag says
/// a person chose no end for an agent or a server, which the preview points out.
fn approval_end(
    kind: &str,
    asked: &Value,
    expires: Option<&str>,
    limits: Option<&colophon_law::Grant>,
    now: i64,
) -> CliResult<(Option<i64>, bool)> {
    let ends_by_default = matches!(kind, "agent" | "server");
    let mut end = match expires {
        Some("never") => None,
        Some(d) => Some(expiry(d, now)?),
        None if ends_by_default && asked["expires"].is_null() => Some(now + DEFAULT_ACCESS_MS),
        None => None,
    };
    // What an approver was asked for by name is left as asked, and refused if it is too long.
    if let (Some(g), None) = (limits, expires) {
        let last = [
            g.expires.map(|e| (e as i64).saturating_mul(1_000)),
            g.cap.map(|c| now.saturating_add((c as i64).saturating_mul(1_000))),
        ];
        end = last.into_iter().flatten().chain(end).min();
    }
    let unending = ends_by_default && end.is_none() && asked["expires"].is_null();
    Ok((end, unending))
}

/// The terms a request asks for: one entry per namespace at the highest level named (write
/// over propose over read). Agents ask, at propose and write, for the kinds the namespace
/// offers agents.
fn request_terms(
    role: &str,
    read: Option<Vec<String>>,
    propose: Option<Vec<String>>,
    write: Option<Vec<String>>,
) -> CliResult<Value> {
    let mut levels: std::collections::BTreeMap<String, &str> = Default::default();
    for (list, level) in [(read, "read"), (propose, "propose"), (write, "write")] {
        for ns in list.unwrap_or_default() {
            levels.insert(ns, level);
        }
    }
    if levels.is_empty() {
        return Err(usage(
            "name what to ask for with --read, --propose or --write <part,...> (reading.books, notes, ...)",
        ));
    }
    if levels.len() > 64 {
        return Err(usage("a request names at most 64 namespaces"));
    }
    let mut asks = Vec::new();
    for (ns, level) in levels {
        let mut a = Ask::parse(&format!("{ns}:{level}"))?;
        if role == "agent" && level != "read" {
            // A namespace whose domain this program doesn't know asks for every kind.
            if default_kinds(&ns, level).is_some_and(|k| !k.is_empty()) {
                a.resolve(false)?;
            }
        }
        asks.push(a);
    }
    crate::args::terms_for(&asks)
}

// ---------------------------------------------------------------------------------------------
// approve

/// The request line: base64url without padding (what `request`, the phone's own code and
/// Galley's floor print), padded or standard base64, the JSON envelope itself, or `@file`
/// holding any of them.
pub fn read_request_line(arg: &str) -> CliResult<Vec<u8>> {
    let text = match arg.strip_prefix('@') {
        Some(path) => {
            let f = std::fs::File::open(path)
                .map_err(|e| CliError::local(format!("cannot read {path}: {e}")))?;
            crate::args::read_limited(f, 1 << 20)?
        }
        None => arg.to_string(),
    };
    let t = text.trim();
    if t.len() > 128 * 1024 {
        return Err(usage("the request is too long"));
    }
    if t.starts_with('{') {
        return Ok(t.as_bytes().to_vec());
    }
    let bare = t.trim_end_matches('=');
    let bytes = URL_SAFE_NO_PAD
        .decode(bare)
        .or_else(|_| STANDARD_NO_PAD.decode(bare))
        .map_err(|_| usage("that is not a request line"))?;
    if bytes.first() != Some(&b'{') {
        return Err(usage("that is not a request line"));
    }
    Ok(bytes)
}

fn rank(level: &str) -> Option<u8> {
    match level {
        "read" => Some(0),
        "propose" => Some(1),
        "write" => Some(2),
        _ => None,
    }
}

/// `30m`, `12h`, `7d` or `2w` from `now`.
fn expiry(duration: &str, now: i64) -> CliResult<i64> {
    let bad = || usage("--expires is a duration such as 30m, 12h, 7d or 2w");
    let (n, unit) = duration.split_at_checked(duration.len().saturating_sub(1)).ok_or_else(bad)?;
    let n: i64 = n.parse().ok().filter(|n| *n >= 1).ok_or_else(bad)?;
    let ms = match unit {
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        "w" => 604_800_000,
        _ => return Err(bad()),
    };
    n.checked_mul(ms)
        .and_then(|d| d.checked_add(now))
        .filter(|at| *at <= LAST_MS)
        .ok_or_else(|| usage("that end is too far away"))
}

pub(crate) fn library_expiry_ms(duration: &str, now: i64) -> CliResult<u64> {
    let end = expiry(duration, now)?;
    if end.saturating_sub(now) < 60_000 || end < 0 {
        return Err(usage("the shortest library expiry is 1m"));
    }
    Ok((end.div_euclid(1000) * 1000) as u64)
}

pub(crate) fn library_expiry(home: &str, duration: &str, now: i64) -> CliResult<LibraryExpiry> {
    let end = library_expiry_ms(duration, now)?;
    let staging = std::env::var("COLOPHON_STAGING_PREFIX").ok();
    LibraryExpiry::new(home, staging.as_deref(), end, now)
        .map_err(|error| usage(error.detail()))
}

/// Removes `library.devices` from a grant's record terms when the library doesn't declare it.
/// Only that namespace: every other undeclared namespace is still refused by name.
pub fn drop_undeclared_device_notes(mut terms: Value, declared: &Value) -> Value {
    let ns = colophon_core::device::records::NAMESPACE;
    let is_declared = declared
        .as_array()
        .into_iter()
        .flatten()
        .any(|d| d["namespace"] == ns);
    if !is_declared {
        if let Some(records) = terms.get_mut("records").and_then(Value::as_array_mut) {
            records.retain(|r| r["namespace"] != ns);
        }
    }
    terms
}

/// What to let in, from what was asked: never wider. With no namespace option, everything as
/// asked. With them, each namespace at the highest level named for it that the request
/// reaches: `--write` keeps write (or the propose asked for), `--propose` keeps propose (a
/// write asked for becomes propose), and any of them keeps read. An end is the earlier of the
/// one asked for and `expires_ms`.
pub fn approval_terms(
    asked: &Value,
    read: Option<Vec<String>>,
    propose: Option<Vec<String>>,
    write: Option<Vec<String>>,
    expires_ms: Option<i64>,
    services: Option<&Value>,
) -> CliResult<Value> {
    let obj = asked
        .as_object()
        .ok_or_else(|| CliError::refused("malformed", "the request's terms are not an object"))?;
    if let Some(k) = obj
        .keys()
        .find(|k| !matches!(k.as_str(), "records" | "services" | "expires" | "depth"))
    {
        return Err(CliError::refused(
            "invalidCommand",
            &format!("this program lets in record requests only, not `{k}`"),
        ));
    }
    let narrowing = read.is_some() || propose.is_some() || write.is_some();
    let named =
        |l: &Option<Vec<String>>, ns: &str| l.as_ref().is_some_and(|l| l.iter().any(|n| n == ns));
    let mut records = Vec::new();
    for e in asked["records"].as_array().into_iter().flatten() {
        let ns = e["namespace"].as_str().unwrap_or_default();
        let Some(asked_rank) = e["access"].as_str().and_then(rank) else {
            continue;
        };
        let allowed = if !narrowing || named(&write, ns) {
            asked_rank
        } else if named(&propose, ns) {
            asked_rank.min(1)
        } else if named(&read, ns) {
            0
        } else {
            continue;
        };
        let level = ["read", "propose", "write"][allowed as usize];
        let mut r = json!({"namespace": ns, "access": level});
        // §9.2 requires the signed kind restriction even when narrowing to read.
        if let Some(kinds) = e.get("kinds") {
            r["kinds"] = kinds.clone();
        }
        records.push(r);
    }
    for (list, flag) in [
        (&read, "--read"),
        (&propose, "--propose"),
        (&write, "--write"),
    ] {
        for ns in list.iter().flatten() {
            if !records.iter().any(|r| r["namespace"] == ns.as_str()) {
                return Err(usage(format!(
                    "{flag} {ns}: the request did not ask for `{ns}`, and letting in never widens it"
                )));
            }
        }
    }
    // Services only when `--service` names one the request asked for, with the purposes both
    // name (a request's `*` covers any).
    let mut granted_services = Vec::new();
    if let Some(allowed) = services.and_then(|s| s.get(0)) {
        let audience = allowed["audience"].as_str().unwrap_or_default();
        let asked = asked["services"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|s| s["audience"] == audience);
        if let Some(asked) = asked {
            let any = asked["purposes"]
                .as_array()
                .is_some_and(|p| p.iter().any(|x| x == "*"));
            let purposes: Vec<&Value> = allowed["purposes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|p| any || asked["purposes"].as_array().is_some_and(|a| a.contains(p)))
                .collect();
            if !purposes.is_empty() {
                granted_services.push(json!({"audience": audience, "purposes": purposes}));
            }
        }
    }
    if records.is_empty() && granted_services.is_empty() {
        return Err(CliError::refused(
            "notGranted",
            "the request and these options have no access in common",
        ));
    }
    let mut terms = if records.is_empty() {
        json!({})
    } else {
        json!({"records": records})
    };
    if !granted_services.is_empty() {
        terms["services"] = json!(granted_services);
        // Its own short sessions, never wider than the service itself.
        if let Some(depth) = asked["depth"].as_u64().filter(|d| *d > 0) {
            terms["depth"] = json!(depth);
        }
    }
    let asked_end = asked["expires"].as_str();
    let end = match (asked_end, expires_ms) {
        (Some(a), Some(e)) => {
            let mine = format_date(e);
            // Both are YYYY-MM-DDTHH:mm:ssZ: text order is time order.
            Some(if mine.as_str() < a {
                mine
            } else {
                a.to_string()
            })
        }
        (Some(a), None) => Some(a.to_string()),
        (None, Some(e)) => Some(format_date(e)),
        (None, None) => None,
    };
    if let Some(end) = end {
        terms["expires"] = json!(end);
    }
    Ok(terms)
}

fn describe(terms: &Value) -> String {
    let end = match terms["expires"].as_str() {
        Some(e) => format!("until {}", crate::words::when_text(e)),
        None => "with no end".into(),
    };
    let sessions = if terms["depth"].as_u64().is_some_and(|d| d > 0) {
        " (and start short sessions there for its helpers)"
    } else {
        ""
    };
    format!("{}{sessions}, {end}", crate::join::asks_text(terms))
}

/// What a request asked for that the access given leaves out, in words: services above all,
/// since a request's services are given only when `--service` names them.
fn left_out(asked: &Value, given: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for s in asked["services"].as_array().into_iter().flatten() {
        let audience = s["audience"].as_str().unwrap_or_default();
        if !given["services"].as_array().into_iter().flatten().any(|g| g["audience"] == audience) {
            let purposes: Vec<&str> = s["purposes"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            out.push(format!(
                "signing for {audience} (add --service {audience} --purposes {} to give it)",
                purposes.join(",")
            ));
        }
    }
    for e in asked["records"].as_array().into_iter().flatten() {
        let ns = e["namespace"].as_str().unwrap_or_default();
        if !given["records"].as_array().into_iter().flatten().any(|g| g["namespace"] == ns) {
            out.push(crate::words::part(ns));
        }
    }
    out
}

// An importer is a separate device. Never add import to an ordinary approval or
// change the writer's terms. This owner step cannot run through MCP.
fn approve_import(
    env: &mut Env,
    wanted: Option<&str>,
    o: &Opts,
    writer: &str,
    info: colophon_core::v05::account::AccessRequest,
) -> CliResult<Reply> {
    use colophon_core::v05::account::ImportDestination;

    let review = o.get("--review");
    if o.yes() != review.is_some()
        || (o.yes() && o.has("--dry-run"))
        || o.pairs
            .iter()
            .any(|(k, _)| !matches!(k.as_str(), "--import-for" | "--review"))
    {
        return Err(usage(
            "preview --import-for alone, then repeat with --yes --review <review>",
        ));
    }
    let actor = wanted.ok_or_else(|| usage("select the kept library's owner with --as"))?;
    let key = crate::dir::select_member(&env.root, Some(actor))?;
    // `--import-for` names the device the import writes for: a writing device of this library
    // on this machine, or (a phone's request) that device's key ID as the library records it.
    let remote = writer.len() == 32 && writer.bytes().all(|b| b.is_ascii_hexdigit());
    let device = if remote {
        None
    } else {
        let device = crate::dir::select_member(&env.root, Some(writer))?;
        if device.account != key.account || device.path == key.path {
            return Err(usage(
                "select the kept owner and a writing device in that library, or the device's key ID",
            ));
        }
        Some(device)
    };
    if key.name != OWNER {
        return Err(usage("select the kept library's owner with --as"));
    }

    let open = |env: &mut Env, dir| {
        if review.is_none() {
            return Session::open_snapshot(env, dir);
        }
        let mut s = Session::open(env, dir)?;
        s.sync_required(env)?;
        Ok(s)
    };
    let mut owner = open(env, key)?;
    let device = device.map(|d| open(env, d)).transpose()?;
    let account = owner.engine.account();
    let (writer_id, scope, writer_head) = match &device {
        Some(d) => (
            d.id().to_string(),
            d.engine.account().combine_import_scope(),
            Some(d.engine.account().head()),
        ),
        None => (writer.to_string(), account.combine_import_scope_of(writer), None),
    };
    if &colophon_core::v05::members::Request::parse(&info.raw, false)?.account != account.id() {
        return Err(usage("the request is for another library"));
    }
    let records = info.terms["records"]
        .as_array()
        .ok_or_else(|| usage("request write access first"))?;
    if info.kind != "device"
        || info.terms != json!({"records": records})
        || records.is_empty()
        || !records.iter().all(|r| {
            scope
                .iter()
                .any(|ns| r == &json!({"namespace": ns, "access": "write"}))
        })
    {
        return Err(CliError::refused(
            "notGranted",
            "request a new device with only the writing device's unrestricted write namespaces",
        ));
    }
    // A read-only preview cannot reconcile two different histories. Do not
    // offer a review that confirmation would invalidate on its first sync.
    if writer_head.as_ref().is_some_and(|h| &account.head() != h) {
        return Err(CliError::refused(
            "conflict",
            "sync the kept owner and writing device, then preview the same request again",
        ));
    }
    // Two signatures cannot replace a waiting permission for a library with a
    // third key. Count all controllers first, including passkeys.
    let me = owner.id().to_string();
    let keys = account.controllers();
    let pair = keys.len() == 2
        && keys.iter().any(|c| c.id == me)
        && keys.iter().all(|c| {
            !c.provisional && !c.suspended && c.form == "raw" && c.roles.iter().any(|r| r == "control")
        });
    let others: Vec<_> = keys.into_iter().filter(|c| pair && c.id != me).collect();

    let admission = |s: &Session| {
        s.engine
            .members()
            .into_iter()
            .find(|m| m.member.id == info.member)
    };
    let existing = admission(&owner);
    let pending = account.pending_combine_import(&info.raw);
    let delay = account.import_grant_delay(ImportDestination::Existing);
    let seconds = delay + 7 * 86_400;
    let mut result = json!({
        "account": owner.dir.account, "owner": owner.id(), "writer": writer_id,
        "otherKeys": others.iter().map(|c| json!({"key": c.id, "label": c.label})).collect::<Vec<_>>(),
        "member": info.member, "label": info.label, "records": records, "import": true,
        "recoveryDelaySeconds": delay, "durationSeconds": seconds,
        "pending": pending.as_ref().map(|p| &p.digest),
        "dueMs": pending.as_ref().and_then(|p| p.due_ms),
        "expiresMs": existing.as_ref().and_then(|m| m.expires_ms),
    });
    let subject = json!([digest(&info.raw), account.head(), writer_head, writer_id]);
    if !crate::combine::reviewed("approve-import", subject, &mut result, review)? {
        return Ok(Reply {
            value: result,
            text: None,
            exit: 0,
        });
    }
    // A permission that already waits (signed here alone, or by the device alone) is replaced when the other key
    // co-signs now: the waiting one is refused in the same step, so the grant is never made twice.
    let replacing = match (&pending, others.as_slice()) {
        (Some(p), [_]) if p.full_set != Some(true) => Some(p.clone()),
        _ => None,
    };
    if existing.is_none() && (pending.is_none() || replacing.is_some()) {
        let mut terms = info.terms.clone();
        terms["import"] = json!(true);
        terms["expires"] = json!(format_date((env.now() / 1000 + seconds as i64) * 1000));
        match others.as_slice() {
            [other] => cosigned_import(env, &mut owner, &info.raw, terms, other, replacing.as_ref())?,
            _ => {
                approve_request(&mut owner, &info.raw, terms)?;
            }
        }
        owner.sync_required(env)?;
    }
    // Publish the activation first. Only a home head covering it can make
    // the final entry due. Stop if we still need a receipt or a later clock.
    let mut member = admission(&owner);
    for _ in 0..2 {
        if member.as_ref().is_some_and(|m| !m.provisional) || owner.act_due()? == 0 {
            break;
        }
        owner.sync_required(env)?;
        member = admission(&owner);
    }
    if let Some(m) = &member {
        if m.member.kind != colophon_core::model::MemberKind::Device
            || m.member.revoked_at.is_some()
            || m.expires_ms.is_none_or(|end| end <= env.now())
            || !m
                .member
                .grant
                .as_ref()
                .is_some_and(|g| g.import == Some(true))
            || !m.provisional && m.writable.len() != records.len()
            || m.declared_writable.len() != records.len()
            || !m
                .declared_writable
                .iter()
                .all(|ns| records.iter().any(|r| r["namespace"] == ns.as_str()))
        {
            return Err(CliError::refused(
                "notGranted",
                "this key does not have the reviewed import grant",
            ));
        }
    }
    if member.as_ref().is_none_or(|m| m.provisional) {
        let transition = owner.engine.account().pending_combine_import(&info.raw);
        let due = transition.and_then(|p| p.due_ms);
        return Ok(Reply {
            value: json!({"ok": false, "reason": "importPending", "dueMs": due,
                "detail": if others.is_empty() {
                    "Review the same import request again after the waiting period. To skip the \
                     wait next time, make the device a key first (`colophon keys add`): when \
                     every key signs, the grant takes effect at once."
                } else {
                    "Review the same import request again after the waiting period."
                }}),
            text: None,
            exit: crate::error::EXIT_REFUSED,
        });
    }
    if share_import_epochs(&mut owner, &info.member)? {
        owner.sync_required(env)?;
    }
    Ok(Reply {
        value: json!({"ok": true, "member": info.member, "import": true,
            "expiresMs": member.and_then(|m| m.expires_ms)}),
        text: None,
        exit: 0,
    })
}

/// The import grant signed by the library's key and by its one other key, a device that checks
/// it and signs on its own screen (the bring-in's Sign on Both), pasted back here as for
/// `keys add`. Every key signing makes it a full set: no wait.
fn cosigned_import(
    env: &mut Env,
    owner: &mut Session,
    request: &[u8],
    terms: Value,
    other: &colophon_core::v05::account::ControllerInfo,
    replacing: Option<&colophon_core::v05::account::PendingTransition>,
) -> CliResult<()> {
    let account = owner.engine.account();
    let at = account.now_ms();
    let permit = FailureLimiter::new()
        .permit(at)
        .map_err(|e| CliError::local(format!("no pairing permit: {e:?}")))?;
    let pairing = scanned_request(account.id(), request, permit)
        .map_err(|e| CliError::refused("outOfScope", &format!("the request: {e:?}")))?;
    let me = owner.id().to_string();
    let action = account.begin_grant_transition(
        &Change::grant(request, terms),
        &[me.clone(), other.id.clone()],
        TransitionRule::Control,
        pairing,
    )?;
    let body = action
        .steps()
        .iter()
        .find(|st| st.signer() == other.id)
        .map(|st| st.body().to_vec())
        .ok_or_else(|| CliError::local("the grant asks the other key for no signature"))?;
    // The waiting permission is stopped by a key that didn't sign it (the core refuses a veto from a signer's unit):
    // this computer's key when the device signed it alone, else the device's, which signs the stop with the grant.
    let veto = match replacing {
        Some(p) if p.signers.iter().any(|(id, _)| id == &me) => {
            if p.signers.iter().any(|(id, _)| id == &other.id) {
                return Err(CliError::refused(
                    "importPending",
                    "both keys already signed the waiting permission: it takes effect when its wait ends",
                ));
            }
            let action = account.begin_veto(&p.digest, std::slice::from_ref(&other.id))?;
            let body = action
                .steps()
                .iter()
                .find(|st| st.signer() == other.id)
                .map(|st| st.body().to_vec())
                .ok_or_else(|| CliError::local("the stop asks the other key for no signature"))?;
            Some((action, Some(body)))
        }
        Some(p) => Some((account.begin_veto(&p.digest, std::slice::from_ref(&me))?, None)),
        None => None,
    };
    let veto_body = veto.as_ref().and_then(|(_, b)| b.as_deref());
    let line = key_change_line_with_veto(account.id().as_str(), &other.id, &body, veto_body);
    env.say(&format!(
        "On \"{}\", paste this where it asks for the code your computer shows, then tap Sign. Paste its answer here \
         within five minutes:\n\n{line}\n",
        other.label
    ));
    let answer = env
        .answer
        .as_mut()
        .and_then(|a| a("Then paste the device's answer here: "))
        .ok_or_else(|| usage("no answer from the device. The import was not approved. Check the library before trying again"))?;
    let signature = parse_key_signature(&answer, &other.id)?;
    // The waiting permission is refused only once the device answered, so a missing answer leaves it as it was.
    match veto {
        Some((stop, Some(_))) => {
            let signed = parse_veto_signature(&answer, &other.id)?;
            owner.act_with(stop, &[(other.id.clone(), signed)])?;
        }
        Some((stop, None)) => {
            owner.act(stop)?;
        }
        None => {}
    }
    owner.act_with(action, &[(other.id.clone(), signature)])?;
    Ok(())
}

/// The code a phone's Bring In screen shows: base64url of `{"bringIn": 1, "request", "for"}`,
/// its temporary importer's request line and the phone's own device ID in this library.
fn bring_in_code(line: &str) -> Option<(String, String)> {
    let bytes = URL_SAFE_NO_PAD.decode(line.trim().trim_end_matches('=')).ok()?;
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    if v["bringIn"] != json!(1) {
        return None;
    }
    let request = v["request"].as_str()?.to_string();
    let device = v["for"].as_str()?.to_string();
    (device.len() == 32 && device.bytes().all(|b| b.is_ascii_hexdigit())).then_some((request, device))
}

/// `approve <bring-in code>`: one command on the computer that holds the library's key. It
/// asks once, gives the library the shared catalog if it lacks it (and the phone's device write
/// on it), then approves the phone's temporary importer as `--import-for <device>` does,
/// co-signed by the phone when it is the library's other key.
fn approve_bring_in(
    env: &mut Env,
    wanted: Option<&str>,
    o: &Opts,
    request: &str,
    device: &str,
) -> CliResult<Reply> {
    let raw = read_request_line(request)?;
    let info = request_info(&raw)
        .map_err(|e| CliError::refused("malformed", &format!("that request: {e}")))?;
    let account = colophon_core::v05::members::Request::parse(&raw, false)?
        .account
        .as_str()
        .to_string();
    let actor = wanted.map_or_else(|| format!("{account}/{OWNER}"), str::to_string);
    let pass = |extra: &[&str]| -> CliResult<Opts> {
        let mut argv: Vec<String> = vec!["--import-for".into(), device.into()];
        argv.extend(extra.iter().map(|s| s.to_string()));
        Opts::parse(&argv, &["--import-for", "--review"], &["--yes", "-y", "--dry-run"])
    };
    if o.pairs.iter().any(|(k, _)| k != "--review") || (o.yes() && o.has("--dry-run")) {
        return Err(usage("use the phone code on its own, with --dry-run, or with --yes"));
    }
    if o.get("--review").is_some() {
        if !o.yes() {
            return Err(usage("a phone review requires explicit --yes. Use the phone code with --dry-run to preview"));
        }
        // Use the caller's actual flags. A review token does not confirm a write.
        return approve_import(env, Some(&actor), o, device, info);
    }
    let key = crate::dir::select_member(&env.root, Some(&actor))?;
    // The confirmation syncs, and a sync enacts whatever has come due (the rerun after the safety period does exactly
    // that). Preview the state confirmation will see: sync first, unless this is only a dry run.
    if !o.has("--dry-run") {
        let mut s = Session::open(env, key.clone())?;
        s.sync_required(env)?;
    }
    // The owner can include catalog setup for an unrestricted device. A phone
    // request never lifts a ceiling imposed by the library's law.
    let (head, missing, unreached) = {
        let s = Session::open_snapshot(env, key.clone())?;
        let account = s.engine.account();
        let members = s.engine.members();
        let writer = members.iter().find(|m| {
            m.member.id == device && m.member.revoked_at.is_none() && !m.provisional && !m.limited
        });
        if let Some(writer) = writer.filter(|_| !account.has_write_budget(device)) {
            let missing = colophon_core::catalog::missing(&account.declared_namespaces());
            let unreached = colophon_core::catalog::default_namespaces()
                .filter(|n| !missing.contains(n) && !writer.writable.iter().any(|w| w == n.namespace))
                .collect();
            (account.head(), missing, unreached)
        } else {
            (account.head(), Vec::new(), Vec::new())
        }
    };
    let first = approve_import(env, Some(&actor), &pass(&[])?, device, info.clone())?;
    if first.value["review"].is_null() {
        return Ok(first);
    }
    let names: Vec<&str> = first.value["records"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r["namespace"].as_str())
        .collect();
    let others = first.value["otherKeys"].as_array().map_or(0, Vec::len);
    env.say(&format!(
        "{} asks to bring its {} into library {account}.{}\n{}",
        info.label,
        crate::words::parts(&names),
        if missing.is_empty() && unreached.is_empty() {
            String::new()
        } else if missing.is_empty() {
            format!(
                "\nThat device may also change the shared collections apps use ({}).",
                unreached.iter().map(|n| n.namespace).collect::<Vec<_>>().join(", ")
            )
        } else {
            format!(
                "\nThe library also gets the shared collections apps use ({}), and that device may change them.",
                missing.iter().chain(unreached.iter()).map(|n| n.namespace).collect::<Vec<_>>().join(", ")
            )
        },
        if others == 1 {
            "Its other key signs too, so this takes effect now."
        } else {
            "With only this key signing, it takes effect after the library's waiting period."
        }
    ));
    if o.has("--dry-run") {
        return Ok(dry_run());
    }
    agree(env, o.yes(), "Let it bring them in? [y/N] ", "nothing changed")?;
    let confirm = |env: &mut Env, preview: &Reply| {
        let review = preview.value["review"]
            .as_str()
            .ok_or_else(|| CliError::local("the import preview gave no review"))?;
        approve_import(env, Some(&actor), &pass(&["--yes", "--review", review])?, device, info.clone())
    };
    if missing.is_empty() && unreached.is_empty() {
        return confirm(env, &first).map_err(|e| {
            if e.reason() == "conflict" {
                e.with_detail(|d| format!("{d}. Review the phone request again before approving"))
            } else {
                e
            }
        });
    }
    let mut owner = Session::open(env, key)?;
    owner.sync_required(env)?;
    if owner.engine.account().head() != head {
        return Err(CliError::refused("conflict", "the library changed. Review the phone request again"));
    }
    ensure_catalog(env, &mut owner, device, &missing, &unreached)?;
    drop(owner);
    env.say("The shared collections and this device’s access are saved. Import approval is separate.");
    let preview = approve_import(env, Some(&actor), &pass(&[])?, device, info.clone()).map_err(|e| {
        e.with_detail(|d| format!("{d}. The shared collections and device access were saved separately."))
    })?;
    // Only our catalog setup was reviewed. Other changes to the approval need another decision.
    let mut before = first.value;
    before["review"] = Value::Null;
    let mut after = preview.value.clone();
    after["review"] = Value::Null;
    if before != after {
        return Err(CliError::refused("conflict", "the catalog is saved. Review the changed phone request again"));
    }
    confirm(env, &preview).map_err(|e| e.with_detail(|d| {
        format!("{d}. The shared collections and device access were saved separately.")
    }))
}

/// Declare the shared catalog namespaces a library lacks, signed by its key, and let `device`
/// write them (a widen of its grant in place).
fn ensure_catalog(
    env: &mut Env,
    owner: &mut Session,
    device: &str,
    missing: &[colophon_core::catalog::CatalogNamespace],
    unreached: &[colophon_core::catalog::CatalogNamespace],
) -> CliResult<()> {
    let me = owner.id().to_string();
    if !missing.is_empty() {
        let declarations: Vec<_> = missing.iter().map(|n| n.declaration()).collect();
        let action = owner
            .engine
            .account()
            .begin_add_namespaces(&declarations, std::slice::from_ref(&me), fresh()?)?;
        // Publish first: another program on this library may declare the catalog at the same
        // seq. Only the entry the home takes is saved here; a lost race saves nothing.
        let stores = owner.stage_action(action)?;
        owner.sync_required(env).map_err(|e| e.with_detail(|d| {
            format!("{d}. The catalog was not saved. Run the approval again: it reads the library first.")
        }))?;
        owner.commit_actions(&stores)?;
    }
    // Publishing declarations can also bring in a newer permission decision.
    if owner.engine.account().has_write_budget(device)
        || !owner.engine.members().iter().any(|m| {
            m.member.id == device && m.member.revoked_at.is_none() && !m.provisional && !m.limited
        })
    {
        return Err(CliError::refused("conflict",
            "the device's access changed. Check the saved catalog and review the phone request again"));
    }
    let given: Vec<_> = missing.iter().chain(unreached.iter()).copied().collect();
    let records: Vec<Value> = given
        .iter()
        .map(|n| json!({"namespace": n.namespace, "access": "write"}))
        .collect();
    let done = crate::law::do_act(
        env,
        owner,
        "member.access",
        &json!({"member": device, "records": records}),
    ).map_err(|e| e.with_detail(|d| {
        format!("{d}. The catalog is saved. Check this device’s access before retrying. Import approval did not start.")
    }))?;
    if let Some(id) = done.proposal {
        return Err(CliError::refused("notGranted", &format!(
            "the catalog is saved. Device access proposal {id} needs a decision before import approval"
        )));
    }
    let members = owner.engine.members();
    let writer = members.iter().find(|m| m.member.id == device);
    if !writer.is_some_and(|m| !m.provisional && m.member.revoked_at.is_none()
        && given.iter().all(|n| m.writable.iter().any(|name| name == n.namespace))) {
        return Err(CliError::refused("notGranted",
            "the catalog is saved. This device still needs access. Import approval did not start"));
    }
    Ok(())
}

/// The library an `approve` names, from its one request line or a phone's bring-in code, for
/// finding the folder that holds that library's key when `--dir` is not given. `None` when the
/// arguments don't parse; `approve` itself then says what is wrong.
pub fn approve_library(rest: &[String]) -> Option<String> {
    let o = Opts::parse(
        rest,
        &[
            "--read",
            "--propose",
            "--write",
            "--expires",
            "--service",
            "--purposes",
            "--import-for",
            "--review",
        ],
        &["--yes", "-y", "--dry-run"],
    )
    .ok()?;
    let [line] = o.positionals.as_slice() else { return None };
    let request = match bring_in_code(line) {
        Some((request, _)) => request,
        None => line.clone(),
    };
    let raw = read_request_line(&request).ok()?;
    let parsed = colophon_core::v05::members::Request::parse(&raw, false).ok()?;
    Some(parsed.account.as_str().to_string())
}

fn approve(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(
        rest,
        &[
            "--read",
            "--propose",
            "--write",
            "--expires",
            "--service",
            "--purposes",
            "--import-for",
            "--review",
        ],
        &["--yes", "-y", "--dry-run"],
    )?;
    let [line] = o.positionals.as_slice() else {
        return Err(usage(
            "approve takes the one request line the app or agent printed",
        ));
    };
    if let Some((request, device)) = bring_in_code(line) {
        return approve_bring_in(env, wanted, &o, &request, &device);
    }
    // A member ID `colophon requests` listed: the request waiting at the library's home.
    let raw = if colophon_core::v05::ids::is_key_id(line) {
        let mut s = requests_session(env, wanted)?;
        crate::requests::request_of(env, &mut s, line)?
    } else {
        read_request_line(line)?
    };
    let info = request_info(&raw)
        .map_err(|e| CliError::refused("malformed", &format!("that request: {e}")))?;
    if let Some(writer) = o.get("--import-for") {
        return approve_import(env, wanted, &o, writer, info);
    }
    if o.get("--review").is_some() {
        return Err(usage("--review needs --import-for"));
    }
    // A device's request to join ends a week after it was made; the device then asks again with a new one.
    if let Ok(request) = colophon_core::v05::members::Request::parse(&raw, false) {
        if let Some(end) = request.join_ends_ms().filter(|_| request.join_ended(env.now())) {
            return Err(CliError::Refused {
                reason: "requestEnded".into(),
                detail: format!(
                    "that request ended {} unanswered. On \"{}\", choose Ask Again and approve the new request it shows",
                    colophon_core::v05::write::format_date(end),
                    info.label
                ),
            });
        }
    }
    let (owner, _) = dirs(env, wanted).map_err(|e| match e {
        CliError::Standing { reason, .. } if reason == "noOwnerController" => CliError::standing(
            "noOwnerController",
            "this computer doesn't hold a key that changes that library's keys, so it can't let the device in. \
             On a device that can (the one that made the library, or one with its passkey), open Library > \
             Let a Device In and scan or paste the request. If the library was made with `colophon create` \
             elsewhere, pass that directory with --dir",
        ),
        other => other,
    })?;
    let mut s = Session::open(env, owner)?;
    s.sync(env)?;
    let now = s.engine.account().now_ms();
    // A key that holds only an approver's grant gives no more than the grant says.
    let limits = crate::second_key::approver_grant(s.engine.account(), s.id());
    let (expires_ms, unending) = approval_end(&info.kind, &info.terms, o.get("--expires"), limits.as_ref(), now)?;
    let allowed = service_terms(o.get("--service"), o.get("--purposes"))?;
    let terms = approval_terms(
        &info.terms,
        o.list("--read")?,
        o.list("--propose")?,
        o.list("--write")?,
        expires_ms,
        allowed.as_ref(),
    )?;
    if limits.is_some() && terms["records"].as_array().is_some_and(|r| !r.is_empty()) {
        return Err(CliError::refused(
            "notGranted",
            "this computer's key opens none of the library, so it can't give anyone the library's \
             records. It can let them in to a service: name it with --service and --purposes",
        ));
    }
    let declared = s.engine.account().declared_namespaces();
    // A device always asks for its own notes (`library.devices`). A library that doesn't
    // declare it yet lets the device in without them, rather than refusing: the namespace
    // arrives later with the catalog, and the grant still never reaches past the request.
    let terms = drop_undeclared_device_notes(terms, &declared);
    // A namespace the library doesn't declare is refused now, by name, before the prompt.
    let missing: Vec<&str> = terms["records"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r["namespace"].as_str())
        .filter(|ns| {
            !declared
                .as_array()
                .into_iter()
                .flatten()
                .any(|d| d["namespace"] == *ns)
        })
        .collect();
    if !missing.is_empty() {
        let modules = crate::modules();
        let steps: Vec<String> = missing
            .iter()
            .map(|ns| {
                if modules.module(ns).is_some() {
                    format!("`colophon namespace add {ns}`")
                } else {
                    format!("`colophon namespace add {ns} --kinds <file>`")
                }
            })
            .collect();
        return Err(usage(format!(
            "this library doesn't keep {} yet. Add {} first with {}, then run this again. Or let it in without {} by naming only what to give with --read, --propose or --write.",
            crate::words::parts(&missing),
            if missing.len() == 1 { "it" } else { "them" },
            steps.join(" and "),
            if missing.len() == 1 { "it" } else { "them" },
        )));
    }
    let kind = match info.kind.as_str() {
        "agent" => "an agent",
        "device" => "a device",
        "server" => "a server",
        "app" => "an app",
        _ => "a key",
    };
    let mut preview = format!(
        "\"{}\" ({kind}) asks to {}.",
        info.label,
        describe(&info.terms)
    );
    if info.kind == "agent" {
        for entry in info.terms["records"].as_array().into_iter().flatten() {
            let (Some(ns), Some(level @ ("propose" | "write"))) =
                (entry["namespace"].as_str(), entry["access"].as_str())
            else {
                continue;
            };
            let scope = match entry["kinds"].as_array() {
                Some(kinds) => kinds
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", "),
                None => "all operations, including those outside the default set".to_string(),
            };
            preview.push_str(&format!("\n  Requested {level} in {ns}: {scope}."));
        }
    }
    let extra = crate::join::exceptions(&info.terms);
    if !extra.is_empty() {
        preview.push_str(&format!(
            "\n  It also asks for kinds not offered to agents by default: {}.",
            extra.join("; ")
        ));
    }
    preview.push_str(&format!("\n  Letting it in to {}.", describe(&terms)));
    let out = left_out(&info.terms, &terms);
    if !out.is_empty() {
        preview.push_str(&format!("\n  Not giving: {}.", out.join("; ")));
    }
    if unending {
        preview.push_str("\n  This has no end: it lasts until you `colophon revoke` it.");
    }
    preview.push_str(&format!("\n  Its key: {}", info.member));
    env.say(&preview);
    if o.has("--dry-run") {
        return Ok(dry_run());
    }
    agree(env, o.yes(), "Let it in? [y/N] ", "not let in")?;
    let waiting = approve_request(&mut s, &raw, terms.clone())?;
    s.sync(env)?;
    if let Some(id) = waiting {
        let value = json!({"ok": true, "label": info.label, "role": info.kind, "granted": terms});
        return Ok(held(&s, value, &format!("letting \"{}\" in", info.label), &id));
    }
    Ok(ok(
        json!({"ok": true, "approved": info.member, "label": info.label, "role": info.kind,
               "granted": terms}),
        format!("Let \"{}\" in, to {}.", info.label, describe(&terms)),
    ))
}

// ---------------------------------------------------------------------------------------------
// namespaces

fn namespaces_list(env: &mut Env, wanted: Option<&str>) -> CliResult<Reply> {
    let (s, synced) = reader(env, wanted)?;
    if let Err(e) = synced {
        env.say(&format!(
            "This is what this computer last saw; it couldn't catch up just now: {}",
            e.detail()
        ));
    }
    let declared = s.engine.account().declared_namespaces();
    let lines: Vec<String> = declared
        .as_array()
        .into_iter()
        .flatten()
        .map(|d| {
            let kinds: Vec<&str> = d["kinds"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|k| k["name"].as_str())
                .collect();
            format!(
                "{}  {}",
                d["namespace"].as_str().unwrap_or("?"),
                if kinds.is_empty() {
                    "(built in)".to_string()
                } else {
                    kinds.join(", ")
                }
            )
        })
        .collect();
    Ok(ok(
        json!({"ok": true, "namespaces": declared}),
        lines.join("\n"),
    ))
}

/// `namespace add <name> --kinds <file>`: declare a namespace with its kind documents, then
/// give this machine's device write on it in place (a widen): the same device and key.
/// Every step looks at what the library already holds, so the command can be run again.
fn namespace_add(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--kinds"], &[])?;
    let [verb, name] = o.positionals.as_slice() else {
        return Err(usage("namespace add <name> [--kinds <file>]"));
    };
    if verb != "add" {
        return Err(usage("namespace add <name> [--kinds <file>]"));
    }
    if !valid_namespace(name) {
        return Err(usage(format!("`{name}` is not a namespace")));
    }
    // Without --kinds, a namespace the library already declares is only given to this
    // machine's device (as after `migrate`, or for a namespace another tool added).
    let kinds: Option<Vec<Value>> = match o.get("--kinds") {
        None => None,
        Some(path) => {
            let text = crate::args::read_limited(
                std::fs::File::open(path)
                    .map_err(|e| CliError::local(format!("cannot read {path}: {e}")))?,
                1 << 20,
            )?;
            let mut kinds: Vec<Value> = match serde_json::from_str::<Value>(&text) {
                Ok(Value::Array(k)) if !k.is_empty() && k.iter().all(|d| d["name"].is_string()) => {
                    k
                }
                _ => {
                    return Err(usage(
                        "the kinds file holds a JSON array of kind documents, each with a name",
                    ))
                }
            };
            kinds.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            Some(kinds)
        }
    };
    let (owner_dir, device_dir) = dirs(env, wanted)?;

    // 1. Declare it, unless the library already does.
    let mut owner = Session::open(env, owner_dir.clone())?;
    owner.sync(env)?;
    let declared = owner.engine.account().declared_namespaces();
    let found = declared
        .as_array()
        .into_iter()
        .flatten()
        .find(|d| d["namespace"] == name.as_str())
        .cloned();
    let kinds = match (found, kinds) {
        (Some(d), Some(k)) if d["kinds"] != Value::Array(k.clone()) => {
            return Err(CliError::refused(
                "conflict",
                "the library already keeps that part with other kinds: change one with `kinds update`",
            ))
        }
        (Some(d), _) => d["kinds"].as_array().cloned().unwrap_or_default(),
        (None, None) if crate::modules().module(name).is_none() => {
            return Err(usage(format!(
                "this library doesn't keep {} yet, and this program has no built-in kinds for it: pass --kinds <file> with its kind documents",
                crate::words::part(name)
            )))
        }
        // A built-in namespace is declared with no kind documents: its module is the kinds.
        (None, kinds) => {
            let kinds = kinds.unwrap_or_default();
            let me = owner.id().to_string();
            let decl = colophon_core::v05::write::records::NamespaceDeclaration {
                namespace: name.clone(),
                kinds: kinds.clone(),
                members: Vec::new(),
            };
            let action = owner
                .engine
                .account()
                .begin_add_namespaces(&[decl], &[me], fresh()?)?;
            owner.act(action)?;
            owner.sync(env)?;
            kinds
        }
    };
    drop(owner);

    // 2. The library's key opens the new namespace too.
    {
        let _held = lock(&owner_dir)?;
        let mut m = MemberFile::load(&owner_dir)?;
        if !m.namespaces.contains(name) {
            m.namespaces.push(name.clone());
            m.namespaces.sort();
            m.store(&owner_dir)?;
        }
    }

    // 3. This machine's device writes it: the same device, given the new namespace in place (a
    // widen). Replacing the device would end it under any other run using it (Sepia, 7 December).
    let old = MemberFile::load(&device_dir)?;
    let new_member = old.member.clone();
    if !old.namespaces.contains(name) {
        let mut owner = Session::open(env, owner_dir.clone())?;
        owner.sync(env)?;
        let held = owner
            .engine
            .members()
            .into_iter()
            .find(|m| m.member.id == old.member)
            .is_some_and(|m| {
                m.member
                    .grant
                    .as_ref()
                    .is_some_and(|g| g.namespaces.iter().any(|n| n == name))
            });
        if !held {
            let records = [json!({"namespace": name, "access": "write"})];
            let done = crate::law::do_act(
                env,
                &mut owner,
                "member.access",
                &json!({"member": old.member, "records": records}),
            )?;
            if let Some(id) = done.proposal {
                // The library keeps it now; this machine's device waits for the law's delay.
                let mut reply = self::held(
                    &owner,
                    json!({"ok": true, "namespace": name, "device": new_member}),
                    &format!("letting this computer's device change {}", crate::words::part(name)),
                    &id,
                );
                reply.text = reply
                    .text
                    .map(|text| format!("This library keeps {} now.\n{text}", crate::words::part(name)));
                return Ok(reply);
            }
        }
        drop(owner);
        {
            let _held = lock(&device_dir)?;
            let mut m = MemberFile::load(&device_dir)?;
            if !m.namespaces.contains(name) {
                m.namespaces.push(name.clone());
                m.namespaces.sort();
                m.store(&device_dir)?;
            }
        }
        let mut d = Session::open(env, device_dir)?;
        d.sync(env)?;
    }
    let kind_names: Vec<&str> = kinds.iter().filter_map(|k| k["name"].as_str()).collect();
    Ok(ok(
        json!({"ok": true, "namespace": name, "kinds": kind_names, "device": new_member}),
        format!(
            "This library keeps {} now{}, and this computer's device can change them.",
            crate::words::part(name),
            if kind_names.is_empty() {
                String::new()
            } else {
                format!(" ({})", kind_names.join(", "))
            }
        ),
    ))
}

// ---------------------------------------------------------------------------------------------
// write and read, for any namespace (kind documents included)

/// The member that acts: `--as`, else the one member here (beside a library's key, its device).
/// Who reads the requests waiting at the home: the library's key when this directory holds
/// it (and `--as` names no other), else the member `--as` names or the only one here.
fn requests_session(env: &mut Env, wanted: Option<&str>) -> CliResult<Session> {
    let dir = match dirs(env, wanted) {
        Ok((owner, _)) if wanted.is_none_or(|w| !w.contains('/') || w.ends_with(&format!("/{OWNER}"))) => owner,
        _ => crate::dir::select_member(&env.root, wanted)?,
    };
    let mut s = Session::open(env, dir)?;
    s.sync(env)?;
    Ok(s)
}

fn acting(env: &mut Env, wanted: Option<&str>) -> CliResult<Session> {
    let mut s = crate::join::open(env, crate::dir::select_member(&env.root, wanted)?)?;
    s.sync(env)?;
    Ok(s)
}

fn rename(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    const HELP: &str = "colophon rename <id> <name>\n\
        A write-level change to library.names by a controller-linked member. \
        Undo it by renaming again.";
    if matches!(rest, [help] if help == "help") {
        return Ok(ok(json!({"ok": true, "usage": HELP}), HELP.into()));
    }
    let [id, name] = rest else {
        return Err(usage(HELP));
    };
    let name = names::normalize(name)?;
    let mut s = acting(env, wanted)?;
    let record = match s
        .engine
        .query(names::NAMESPACE, "get", names::record_args())?
    {
        Outcome::Success { value, .. } => value,
        Outcome::Failure { reason, detail, .. } => {
            return Err(CliError::refused(&reason, &detail));
        }
    };
    let mut labels = record["value"]["labels"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    labels.insert(id.clone(), json!(name));
    let payload = json!({"id": names::RECORD, "labels": labels});
    let level = colophon_core::v05::records::Level::Write;
    let action =
        match s
            .engine
            .begin_write(names::NAMESPACE, names::RECORD, payload, level, fresh()?)?
        {
            Ok(action) => action,
            Err(denial) => return Err(CliError::refused(&denial.reason, &denial.detail)),
        };
    s.act(action)?;
    let published = match s.sync_active(env) {
        Ok(_) => true,
        Err(e) => {
            env.say(&format!(
                "renamed on this device; publication failed: {}",
                e.detail()
            ));
            false
        }
    };
    let short: String = id.chars().take(8).collect();
    Ok(ok(
        json!({"ok": true, "id": id, "name": name, "published": published}),
        format!(
            "Named {short} “{name}”{}.",
            if published { "" } else { " on this device" }
        ),
    ))
}

fn write_record(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &[], &["--propose"])?;
    let [ns, kind, payload] = o.positionals.as_slice() else {
        return Err(usage("write <namespace> <kind> <json>"));
    };
    let payload: Value =
        serde_json::from_str(payload).map_err(|_| usage("the payload is a JSON object"))?;
    let level = if o.has("--propose") {
        colophon_core::v05::records::Level::Propose
    } else {
        colophon_core::v05::records::Level::Write
    };
    let mut s = acting(env, wanted)?;
    if !s.member.namespaces.iter().any(|n| n == ns) {
        // It may have been given that part since it last looked.
        s.sync(env)?;
    }
    let action = match s
        .engine
        .account()
        .begin_write(ns, kind, payload, level, fresh()?)?
    {
        Ok(a) => a,
        Err(d) => return Err(CliError::refused(&d.reason, &d.detail)),
    };
    s.act(action)?;
    let value = json!({"ok": true, "namespace": ns, "kind": kind});
    let mut reply = publish_write(env, &mut s, value);
    let suffix = if reply.value["published"] == true {
        ""
    } else {
        " (not yet published)"
    };
    reply.text = Some(format!("Wrote {kind} in {ns}{suffix}."));
    Ok(reply)
}

/// The operations `fill` writes for item `i` of `n` in `ns`: realistic shapes of the app that owns it, so a test
/// library grows to the size a person's has. Deterministic in `i` and `tag`, so two runs with different tags add, and
/// a rerun with the same tag updates the same items.
/// The `listening.podcasts` identity rule the apps derive: the first 32 lowercase hex characters of SHA-256.
fn podcast_id(value: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(value.as_bytes()).iter().take(16).map(|b| format!("{b:02x}")).collect()
}

/// One filled podcast library: `n` episodes over `n / 40` shows, each show's feed at `<feed base>/<show>.xml`.
struct PodcastFill<'a> {
    tag: &'a str,
    n: usize,
    feeds: String,
}

impl PodcastFill<'_> {
    fn shows(&self) -> usize {
        (self.n / 40).max(1)
    }
    fn feed(&self, show: usize) -> String {
        format!("{}/{show}.xml", self.feeds)
    }
    fn guid(&self, i: usize) -> String {
        format!("{}-guid-{i}", self.tag)
    }
    fn episode_id(&self, i: usize) -> String {
        podcast_id(&format!("{}\n{}", self.feed(i % self.shows()), self.guid(i)))
    }
    fn duration(i: usize) -> f64 {
        1200.0 + (i % 50) as f64 * 60.0
    }
    fn published(i: usize) -> String {
        format!("2024-{:02}-{:02}T08:00:00Z", 1 + (i % 12), 1 + (i % 28))
    }
    fn audio(&self, i: usize) -> String {
        format!("{}/audio/{i}.mp3", self.feeds)
    }

    fn operations(&self, i: usize) -> Vec<(&'static str, Value)> {
        let shows = self.shows();
        let feed = self.feed(i % shows);
        let show = podcast_id(&feed);
        let episode = self.episode_id(i);
        let duration = Self::duration(i);
        let mut ops = Vec::new();
        if i < shows {
            ops.push(("follow", json!({"id": podcast_id(&self.feed(i)), "url": self.feed(i),
                "title": format!("Show {i}")})));
        }
        ops.push(("episode", json!({"id": episode, "show": show, "feed": feed, "guid": self.guid(i),
            "title": format!("Episode {i}"), "showTitle": format!("Show {}", i % shows),
            "audioURL": self.audio(i), "duration": duration, "published": Self::published(i)})));
        // Most episodes were listened to, some more than once; a third were finished.
        if !i.is_multiple_of(5) {
            for step in 1..=(1 + i % 3) {
                ops.push(("position", json!({"id": episode, "show": show,
                    "seconds": duration * step as f64 / 4.0, "duration": duration})));
            }
        }
        if i.is_multiple_of(3) {
            ops.push(("setState", json!({"id": episode, "show": show, "consumption": "completed"})));
        }
        if i % 100 == 99 {
            let queued: Vec<String> = (i.saturating_sub(19)..=i).map(|k| self.episode_id(k)).collect();
            ops.push(("queue", json!({"episodes": queued})));
        }
        ops
    }

    /// The RSS a podcast app fetches for each show, matching the episodes written: serve the folder at the feed base.
    fn write_feeds(&self, dir: &std::path::Path) -> CliResult<usize> {
        let shows = self.shows();
        std::fs::create_dir_all(dir).map_err(|e| CliError::local(e.to_string()))?;
        for show in 0..shows {
            let mut items = String::new();
            for i in (show..self.n).step_by(shows) {
                let date = chrono_rfc2822(i);
                items.push_str(&format!(
                    "<item><title>Episode {i}</title><guid isPermaLink=\"false\">{}</guid><pubDate>{date}</pubDate>\
                     <enclosure url=\"{}\" type=\"audio/mpeg\" length=\"0\"/><itunes:duration>{}</itunes:duration></item>\n",
                    self.guid(i), self.audio(i), Self::duration(i) as u64));
            }
            let xml = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rss version=\"2.0\" \
                xmlns:itunes=\"http://www.itunes.com/dtds/podcast-1.0.dtd\"><channel><title>Show {show}</title>\
                <link>{}</link><description>A filled test show.</description><itunes:author>Fill</itunes:author>\n{items}</channel></rss>\n",
                self.feed(show));
            std::fs::write(dir.join(format!("{show}.xml")), xml).map_err(|e| CliError::local(e.to_string()))?;
        }
        Ok(shows)
    }
}

/// `published` for episode `i` as an RSS date (the same day `PodcastFill::published` names).
fn chrono_rfc2822(i: usize) -> String {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    format!("{:02} {} 2024 08:00:00 +0000", 1 + (i % 28), MONTHS[i % 12])
}

fn fill_operations(fill: &PodcastFill, ns: &str, i: usize) -> CliResult<Vec<(&'static str, Value)>> {
    Ok(match ns {
        "listening.podcasts" => fill.operations(i),
        "reading.saved" => vec![("capture", json!({"id": format!("{}-link-{i}", fill.tag),
            "url": format!("https://example.org/{}/articles/{i}", fill.tag), "title": format!("Article {i}")}))],
        _ => return Err(usage("fill knows listening.podcasts and reading.saved")),
    })
}

/// `fill <namespace> --count N [--tag t] [--feed-base url] [--write-feeds dir]`: N items of the namespace's app,
/// written as the acting member and published once at the end. Podcast IDs follow the apps' identity rule, and
/// `--write-feeds` writes each show's RSS so an app that builds its rows from feeds sees them once the folder is
/// served at the feed base. A test-library tool for the size a real library has; never point it at a person's library.
fn fill_records(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--count", "--tag", "--feed-base", "--write-feeds"], &[])?;
    let [ns] = o.positionals.as_slice() else {
        return Err(usage("fill <namespace> --count <n> [--tag <t>] [--feed-base <url>] [--write-feeds <dir>]"));
    };
    let n: usize = o.get("--count").and_then(|v| v.parse().ok()).filter(|n| *n >= 1)
        .ok_or_else(|| usage("--count is a whole number of items, 1 or more"))?;
    let tag = o.get("--tag").unwrap_or("fill");
    let feeds = o.get("--feed-base").map_or_else(|| format!("https://example.org/{tag}/feeds"),
        |base| base.trim_end_matches('/').to_owned());
    let fill = PodcastFill { tag, n, feeds };
    fill_operations(&fill, ns, 0)?;
    let feed_dir = o.get("--write-feeds").map(std::path::PathBuf::from);
    if feed_dir.is_some() && ns != "listening.podcasts" {
        return Err(usage("--write-feeds is for listening.podcasts"));
    }
    let mut s = crate::join::open(env, crate::dir::select_member(&env.root, wanted)?)?;
    crate::copy::check_fill_target(&s, env.now())?;
    s.sync(env)?;
    crate::copy::check_fill_target(&s, env.now())?;
    let mut written = 0usize;
    for i in 0..n {
        for (kind, payload) in fill_operations(&fill, ns, i)? {
            let action = match s.engine.account().begin_write(ns, kind, payload,
                colophon_core::v05::records::Level::Write, fresh()?)? {
                Ok(a) => a,
                Err(d) => return Err(CliError::refused(&d.reason, &d.detail)),
            };
            // Stored now, saved once below: saving after every write would make a large fill quadratic.
            s.act_stored(action)?;
            written += 1;
        }
    }
    s.persist()?;
    let shows = feed_dir.as_deref().map(|dir| fill.write_feeds(dir)).transpose()?;
    let value = json!({"ok": true, "namespace": ns, "items": n, "operations": written, "feeds": shows,
        "feedBase": (ns == "listening.podcasts").then_some(&fill.feeds)});
    let mut reply = publish_paced(env, &mut s, value);
    reply.text = Some(match (shows, feed_dir) {
        (Some(shows), Some(dir)) => format!("Wrote {n} items ({written} operations) in {ns}, and {shows} feeds in {} \
            (serve that folder at {}).", dir.display(), fill.feeds),
        _ => format!("Wrote {n} items ({written} operations) in {ns}."),
    });
    Ok(reply)
}

/// The longest single wait a bulk publish takes in its run, and the most it waits in all.
const PACED_WAIT_S: u64 = 300;
const PACED_TOTAL_S: u64 = 3_600;

/// Publish a library-sized change: a home asking to wait (a request limit, an upload limit) is
/// waited out in the run and the publish goes on, so a bulk fill ends published instead of exiting
/// "asked to wait". A refusal, or a wait longer than [`PACED_WAIT_S`], ends it as before.
fn publish_paced(env: &mut Env, s: &mut Session, value: Value) -> Reply {
    let mut waited = 0;
    loop {
        match s.sync_active(env) {
            Err(CliError::Transport { retry_after: Some(secs), .. })
                if secs > 0 && secs <= PACED_WAIT_S && waited + secs <= PACED_TOTAL_S =>
            {
                env.say(&format!("The library's home asked to wait {secs} s; waiting, then going on."));
                std::thread::sleep(std::time::Duration::from_secs(secs));
                waited += secs;
            }
            result => return crate::commands::publication_result(env, value, result),
        }
    }
}

fn read_namespace(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &[], &[])?;
    let s = acting(env, wanted)?;
    let value = match o.positionals.as_slice() {
        [ns] => {
            serde_json::to_value(s.engine.view(ns)?).map_err(|e| CliError::local(e.to_string()))?
        }
        [ns, query] | [ns, query, _] => {
            let args: Value = match o.positionals.get(2) {
                Some(a) => serde_json::from_str(a)
                    .map_err(|_| usage("the query's input is a JSON object"))?,
                None => json!({}),
            };
            serde_json::to_value(s.engine.query(ns, query, args)?)
                .map_err(|e| CliError::local(e.to_string()))?
        }
        _ => return Err(usage("read <namespace> [<query> [<json>]]")),
    };
    let text = serde_json::to_string_pretty(&value).unwrap_or_default();
    Ok(ok(value, text))
}

// ---------------------------------------------------------------------------------------------
// sign

fn sign(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--audience", "--purpose", "--args", "--session"], &[])?;
    no_more(&o.positionals)?;
    let audience = o
        .get("--audience")
        .ok_or_else(|| usage("sign needs --audience"))?;
    let purpose = o
        .get("--purpose")
        .ok_or_else(|| usage("sign needs --purpose"))?;
    let args: Value = match o.get("--args") {
        Some(a) => serde_json::from_str(a).map_err(|_| usage("--args is a JSON object"))?,
        None => json!({}),
    };
    if !args.is_object() {
        return Err(usage("--args is a JSON object"));
    }
    if let Some(path) = o.get("--session") {
        let call = crate::sessions::sign(env, path, audience, purpose, args)?;
        return Ok(ok(json!({"ok": true, "call": call}), call));
    }
    let mut s = acting(env, wanted)?;
    let call = URL_SAFE_NO_PAD.encode(s.sign_call(audience, purpose, args)?);
    Ok(ok(json!({"ok": true, "call": call}), call))
}

fn session(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let how = "session start --service <audience> --purposes a,b --out <file> [--for 1h], or session end";
    match rest.split_first() {
        Some((verb, rest)) if verb == "start" => {
            let o = Opts::parse(rest, &["--service", "--purposes", "--for", "--out"], &[])?;
            no_more(&o.positionals)?;
            let services = service_terms(o.get("--service"), o.get("--purposes"))?.ok_or_else(|| usage(how))?;
            let out = o.get("--out").ok_or_else(|| usage(how))?;
            let ends = expiry(o.get("--for").unwrap_or("1h"), env.now())
                .map_err(|_| usage("--for is a duration such as 30m, 1h or 12h"))?;
            let s = acting(env, wanted)?;
            crate::sessions::start(env, s, services, ends, out)
        }
        Some((verb, rest)) if verb == "end" => {
            no_more(rest)?;
            let s = acting(env, wanted)?;
            crate::sessions::end(env, s)
        }
        _ => Err(usage(how)),
    }
}

fn check(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--audience", "--purpose"], &[])?;
    let ([call], Some(audience), Some(purpose)) =
        (o.positionals.as_slice(), o.get("--audience"), o.get("--purpose"))
    else {
        return Err(usage("check <the signed call> --audience <a> --purpose <p>"));
    };
    let s = crate::join::open(env, crate::dir::select_member(&env.root, wanted)?)?;
    crate::sessions::check(env, s, call, audience, purpose)
}

// ---------------------------------------------------------------------------------------------
// say and inbox: short messages between members, as notes anyone reading `notes` can read

fn say(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--to"], &[])?;
    let [text] = o.positionals.as_slice() else {
        return Err(usage("say <text> [--to <member>]"));
    };
    let mut s = acting(env, wanted)?;
    let to = match o.get("--to") {
        None => Value::Null,
        Some(t) => {
            let found: Vec<String> = s
                .engine
                .members()
                .into_iter()
                .filter(|m| m.member.id == t || m.member.id.starts_with(t) || m.member.label == t)
                .map(|m| m.member.id)
                .collect();
            match found.as_slice() {
                [one] => json!(one),
                [] => return Err(usage(format!("no device, app or agent matches `{t}` (`colophon members` lists them)"))),
                _ => return Err(usage(format!("`{t}` matches several members"))),
            }
        }
    };
    let message = json!({"from": s.id(), "to": to, "at": format_date(env.now()), "text": text});
    let id = format!("message-{}", hex(&fresh()?[..16]));
    let payload = json!({"id": id, "text": message.to_string()});
    let action = match s.engine.account().begin_write(
        "notes",
        "note.put",
        payload,
        colophon_core::v05::records::Level::Write,
        fresh()?,
    )? {
        Ok(a) => a,
        Err(d) => return Err(CliError::refused(&d.reason, &d.detail)),
    };
    s.act(action)?;
    s.sync(env)?;
    Ok(ok(json!({"ok": true, "id": id, "to": to}), "Sent.".into()))
}

/// The messages for this member (or for everyone) in `notes`, after `since`.
fn messages(s: &Session, since: Option<&str>) -> CliResult<(Vec<Value>, Option<String>)> {
    let view = serde_json::to_value(s.engine.view("notes")?)
        .map_err(|e| CliError::local(e.to_string()))?;
    let admitted = view["value"]["admitted"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let start = match since {
        None => 0,
        Some(c) => {
            admitted
                .iter()
                .position(|op| op["id"] == c)
                .ok_or_else(|| {
                    CliError::refused(
                        "staleCursor",
                        "the inbox cursor is not in the notes any more",
                    )
                })?
                + 1
        }
    };
    let me = s.id().to_string();
    let mut out = Vec::new();
    for op in &admitted[start..] {
        let p = &op["payload"];
        if op["kind"] != "note.put" || !p["id"].as_str().is_some_and(|i| i.starts_with("message-"))
        {
            continue;
        }
        let Some(m) = p["text"]
            .as_str()
            .and_then(|t| serde_json::from_str::<Value>(t).ok())
        else {
            continue;
        };
        if m["from"] != op["author"] || !m["text"].is_string() {
            continue;
        }
        if !m["to"].is_null() && m["to"] != me.as_str() && m["from"] != me.as_str() {
            continue;
        }
        out.push(
            json!({"from": m["from"], "fromLabel": op["authorLabel"], "to": m["to"], "at": m["at"],
                        "text": m["text"], "cursor": op["id"]}),
        );
    }
    let cursor = out
        .last()
        .and_then(|m| m["cursor"].as_str().map(str::to_string))
        .or(since.map(str::to_string));
    Ok((out, cursor))
}

fn inbox(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--since"], &["--watch"])?;
    no_more(&o.positionals)?;
    let mut s = acting(env, wanted)?;
    let line = |m: &Value| {
        format!(
            "{} {}: {}",
            m["at"].as_str().unwrap_or(""),
            m["fromLabel"].as_str().unwrap_or("?"),
            m["text"].as_str().unwrap_or("")
        )
    };
    let (mut found, mut cursor) = messages(&s, o.get("--since"))?;
    if !o.has("--watch") {
        let text = if found.is_empty() {
            "No messages.".into()
        } else {
            found.iter().map(line).collect::<Vec<_>>().join("\n")
        };
        return Ok(ok(
            json!({"ok": true, "messages": found, "cursor": cursor}),
            text,
        ));
    }
    // --watch: one JSON line per message as it arrives. It looks again after 30 s, and each
    // look that finds nothing doubles the wait, up to 15 minutes, so a quiet watch spends few
    // of the key's calls; a message brings it back to 30 s. It waits as long as the home asks
    // when its call allowance is used up.
    const FIRST_MS: u64 = 30_000;
    const LONGEST_MS: u64 = 15 * 60_000;
    let mut idle = FIRST_MS;
    loop {
        if !found.is_empty() {
            idle = FIRST_MS;
        }
        for m in found.drain(..) {
            println!("{}", m);
        }
        let wait = match s.sync(env) {
            Ok(_) => {
                let now = idle;
                idle = (idle * 2).min(LONGEST_MS);
                now
            }
            Err(CliError::Transport {
                retry_after: Some(r),
                ..
            }) => r * 1000,
            Err(e) => return Err(e),
        };
        let (next, c) = messages(&s, cursor.as_deref())?;
        found = next;
        cursor = c;
        if found.is_empty() {
            (env.sleep)(wait);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// members and revoke

/// The session a read-only command (`keys`, `members`, `changes`) reads as: the library's key while it is one,
/// else this computer's device. A key retired on another device (Keep the Keys Here on a phone) is no member of the
/// library, so its home refuses the key's signed reads; the device keeps reading and writing (it is let in on its
/// own), so reads go through it. `synced`: the session caught up; else what this computer last saw.
pub(crate) fn reader(env: &mut Env, wanted: Option<&str>) -> CliResult<(Session, Result<(), CliError>)> {
    let (owner, device) = match dirs(env, wanted) {
        Ok(found) => found,
        Err(_) => {
            let mut s = Session::open(env, crate::dir::select_member(&env.root, wanted)?)?;
            let synced = s.sync(env).map(|_| ());
            return Ok((s, synced));
        }
    };
    let mut s = Session::open(env, owner)?;
    let current = |s: &Session| {
        let me = s.id().to_string();
        s.engine.account().controllers().iter().any(|c| c.id == me && !c.suspended)
    };
    if current(&s) {
        match s.sync(env) {
            Ok(_) if current(&s) => return Ok((s, Ok(()))),
            Ok(_) => {}
            Err(CliError::Standing { reason, .. }) if reason == "notGranted" => {}
            Err(e) => return Ok((s, Err(e))),
        }
    }
    let mut d = Session::open(env, device)?;
    let synced = d.sync(env).map(|_| ());
    Ok((d, synced))
}

fn members(env: &mut Env, wanted: Option<&str>) -> CliResult<Reply> {
    let (s, synced) = reader(env, wanted)?;
    if let Err(e) = synced {
        env.say(&format!(
            "This is what this computer last saw; it couldn't catch up just now: {}",
            e.detail()
        ));
    }
    let mut list = s.engine.members();
    let now = env.now();
    // The library's law can end a member's access before its terms do (`access --until`).
    for m in &mut list {
        crate::host::apply_law_end(s.engine.account(), m);
    }
    let lines: Vec<String> = list
        .iter()
        .map(|m| {
            let reads: Vec<&String> =
                m.readable.iter().filter(|n| !m.writable.contains(n)).collect();
            let mut can = Vec::new();
            if !m.writable.is_empty() {
                can.push(format!("changes {}", crate::words::parts(&m.writable)));
            }
            if !m.proposal_only.is_empty() {
                can.push(format!("suggests changes to {}", crate::words::parts(&m.proposal_only)));
            }
            if !reads.is_empty() {
                can.push(format!("reads {}", crate::words::parts(&reads)));
            }
            for (audience, purposes) in s.engine.account().member_services(&m.member.id) {
                let what = if purposes.iter().any(|p| p == "*") { "anything".into() } else { purposes.join(", ") };
                can.push(format!("signs for {what} at {audience}"));
            }
            let state = if m.member.revoked_at.is_some() {
                "removed".to_string()
            } else if m.provisional {
                "waiting to be let in (`colophon changes` says when)".to_string()
            } else if let Some(e) = m.expires_ms.filter(|e| *e < now) {
                format!("access ended {}", crate::words::when(e))
            } else {
                let end = m
                    .expires_ms
                    .map_or_else(|| "with no end".to_string(), |e| format!("until {}", crate::words::when(e)));
                format!("{} {end}", crate::words::and_list(&can))
            };
            format!(
                "{}  {:<7} \"{}\"  {}",
                &m.member.id[..m.member.id.len().min(12)],
                format!("{:?}", m.member.kind).to_lowercase(),
                m.member.label,
                state
            )
        })
        .collect();
    let mut value = serde_json::to_value(&list).map_err(|e| CliError::local(e.to_string()))?;
    let mut lines = lines;
    for (i, m) in list.iter().enumerate() {
        let services = s.engine.account().member_services(&m.member.id);
        if !services.is_empty() {
            value[i]["services"] = services
                .into_iter()
                .map(|(audience, purposes)| json!({"audience": audience, "purposes": purposes}))
                .collect();
        }
    }
    // A member linked to a person: their proof, checked again against the person's history.
    for (i, m) in list.iter().enumerate() {
        let (field, shown) = match linked_person(env, &s, &m.member.id) {
            Ok(None) => continue,
            Ok(Some(person)) => {
                let shown = format!(
                    "  linked to {}",
                    &person["account"].as_str().unwrap_or("?")[..12]
                );
                (("linkedPerson", person), shown)
            }
            Err(e) => {
                let shown = format!("  link not checked: {}", e.detail());
                (("linkedPersonError", json!(e.reason())), shown)
            }
        };
        value[i][field.0] = field.1;
        lines[i].push_str(&shown);
    }
    Ok(ok(json!({"ok": true, "members": value}), lines.join("\n")))
}

// ---------------------------------------------------------------------------------------------
// kinds update, and member links

/// `kinds update <namespace> <document.json>`: replace one kind document of a declared namespace,
/// signed by the library's key under its control rule.
fn kinds_update(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &[], &[])?;
    let [verb, namespace, path] = o.positionals.as_slice() else {
        return Err(usage("kinds update <namespace> <document.json>"));
    };
    if verb != "update" {
        return Err(usage("kinds update <namespace> <document.json>"));
    }
    if !valid_namespace(namespace) {
        return Err(usage(format!("`{namespace}` is not a namespace")));
    }
    let text = crate::args::read_limited(
        std::fs::File::open(path)
            .map_err(|e| CliError::local(format!("cannot read {path}: {e}")))?,
        1 << 20,
    )?;
    let document: Value = match serde_json::from_str::<Value>(&text) {
        Ok(d @ Value::Object(_)) if d["name"].is_string() => d,
        _ => return Err(usage("the file holds one kind document, with a name")),
    };
    let kind = document["name"].as_str().unwrap_or_default().to_string();
    let (owner, _) = dirs(env, wanted)?;
    let mut s = Session::open(env, owner)?;
    s.sync(env)?;
    let me = s.id().to_string();
    let action = s
        .engine
        .account()
        .begin_update_kind(namespace, document, &[me])?;
    s.act(action)?;
    s.sync(env)?;
    Ok(ok(
        json!({"ok": true, "namespace": namespace, "kind": kind}),
        format!("Updated the kind {kind} in {namespace}."),
    ))
}

/// `members link <member> --project <account>`: in a person's own library, sign a proof that
/// `<member>` (a member key of the project library) is this person. `members link <member>
/// --proof <proof>`: in the project library, check that proof against the person's history at
/// their home and record it.
fn member_link(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    const USE: &str = "members link <key> --project <library id> | --proof <proof>";
    let o = Opts::parse(rest, &["--project", "--proof"], &[])?;
    let [member] = o.positionals.as_slice() else {
        return Err(usage(USE));
    };
    let (owner, _) = dirs(env, wanted)?;
    match (o.get("--project"), o.get("--proof")) {
        (Some(project), None) => {
            AccountId::parse(project)
                .map_err(|_| usage(format!("`{project}` is not a library ID")))?;
            let mut s = Session::open(env, owner)?;
            s.sync(env)?;
            let home = s.member.home.trim_end_matches('/').to_string();
            let action = s
                .engine
                .account()
                .begin_member_link_proof(project, member, &home)?;
            let proof = URL_SAFE_NO_PAD.encode(s.sign_artifact(action)?);
            Ok(ok(
                json!({"ok": true, "proof": proof}),
                format!(
                    "{proof}\nGive this line to the project library's owner: \
                     colophon members link {member} --proof <line>"
                ),
            ))
        }
        (None, Some(text)) => {
            let raw = read_request_line(text)?;
            let proof = strict_parse(&raw)
                .map_err(|e| CliError::refused("malformed", &format!("that proof: {e}")))?;
            let link = MemberLink::parse(&proof)
                .map_err(|e| CliError::refused("malformed", &format!("that proof: {e}")))?;
            let mut s = Session::open(env, owner)?;
            s.sync(env)?;
            let named = member_with_access(&s, member)?;
            if link.project.as_str() != s.member.account {
                return Err(CliError::refused(
                    "malformed",
                    "the proof names another library",
                ));
            }
            if link.member != named.member.id {
                return Err(CliError::refused(
                    "malformed",
                    "the proof names another key of this library",
                ));
            }
            if link.person != link.project {
                verify_link_at_home(env, &proof)?;
            }
            let me = s.id().to_string();
            let action = s.engine.account().begin_link_member(proof, &[me])?;
            s.act(action)?;
            s.sync(env)?;
            Ok(ok(
                json!({"ok": true, "member": named.member.id, "linkedPerson": link_json(&link)}),
                format!(
                    "Linked \"{}\" to the library {} at {}.",
                    named.member.label,
                    &link.person.as_str()[..12],
                    link.home
                ),
            ))
        }
        _ => Err(usage(USE)),
    }
}

fn link_json(link: &MemberLink) -> Value {
    json!({"account": link.person.as_str(), "home": link.home, "controller": link.controller})
}

/// Check a member-link proof against the person's signed head and history, read from the home
/// the proof names. The person's home must serve its history publicly: this library holds no key
/// of theirs to read it with.
fn verify_link_at_home(env: &mut Env, proof: &Value) -> CliResult<MemberLink> {
    let link = MemberLink::parse(proof)
        .map_err(|e| CliError::refused("malformed", &format!("that proof: {e}")))?;
    let get = |env: &mut Env, path: &str| -> CliResult<Vec<u8>> {
        let r = env.send(&HttpRequest {
            method: Method::Get,
            url: format!("{}{path}", link.home),
            headers: vec![],
            body: vec![],
        })?;
        match r.status {
            200 => Ok(r.body),
            401 | 403 => Err(CliError::refused(
                "outOfScope",
                "the person's home serves its history only to that library's members, so the \
                 proof cannot be checked from here",
            )),
            s => Err(CliError::refused(
                "unavailable",
                &format!("the person's home answered {s}"),
            )),
        }
    };
    let mut history = crate::join::HistoryPages::default();
    loop {
        let body = get(env, &history.path())?;
        if !history.append(&body)? {
            break;
        }
    }
    let head = get(env, "/head")?;
    Ok(verify_at_home(proof, &head, history.objects, env.now())?)
}

/// The person a member is linked to, checked again against their history now: `None` when the
/// member has no link.
fn linked_person(env: &mut Env, s: &Session, member: &str) -> CliResult<Option<Value>> {
    let Some(proof) = s.engine.account().member_link_proof(member).cloned() else {
        return Ok(None);
    };
    let link = verify_link_at_home(env, &proof)?;
    if link.project.as_str() != s.member.account || link.member != member {
        return Err(CliError::refused(
            "malformed",
            "the proof names another key of the library",
        ));
    }
    Ok(Some(link_json(&link)))
}

/// The one member with access that `target` names: its ID, a prefix of it, or its label.
fn member_with_access(
    s: &Session,
    target: &str,
) -> CliResult<colophon_core::v05::account::MemberInfo> {
    let live: Vec<_> = s
        .engine
        .members()
        .into_iter()
        .filter(|m| m.member.revoked_at.is_none() && !m.home)
        .collect();
    let exact: Vec<_> = live.iter().filter(|m| m.member.id == target).collect();
    let found: Vec<_> = if exact.is_empty() {
        live.iter()
            .filter(|m| m.member.id.starts_with(target) || m.member.label == target)
            .collect()
    } else {
        exact
    };
    match found.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(CliError::refused(
            "unknownMember",
            &format!("no device, app or agent with access matches `{target}` (`colophon members` lists them)"),
        )),
        _ => Err(usage(format!(
            "`{target}` matches several devices, apps or agents: give more of its ID"
        ))),
    }
}

fn revoke(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &[], &[])?;
    let [target] = o.positionals.as_slice() else {
        return Err(usage(
            "revoke takes one device, app or agent: its ID, the start of it, or its label",
        ));
    };
    let (owner, _) = dirs(env, wanted)?;
    let mut s = Session::open(env, owner)?;
    s.sync_required(env)?;
    let m = member_with_access(&s, target)?;
    if m.member.id == s.id() {
        return Err(usage("that is this computer's own key for the library: it can't remove itself"));
    }
    // Removing a member is a change of law: its key leaves every rule and grant, and the
    // namespaces it read get a new key. What it wrote before stays.
    let me = [s.id().to_owned()];
    let account = s.engine.account();
    let done = if crate::cosign::together(account) && account.keys_may("revoke", &me) {
        // Owners decide together who comes in; each may end a member's access alone.
        let keep = colophon_core::v05::account::RevokeKeep::Everything;
        let action = account.begin_revoke(&m.member.id, &keep, &me, fresh()?)?;
        s.act(action)?;
        s.sync_required(env)?;
        crate::law::Done::default()
    } else {
        crate::law::do_act(env, &mut s, "device.remove", &json!({"key": m.member.id}))?
    };
    if let Some(id) = done.proposal {
        return Ok(held(
            &s,
            json!({"ok": true, "label": m.member.label}),
            &format!("\"{}\" loses its access", m.member.label),
            &id,
        ));
    }
    let members = s.engine.members();
    let current = members.iter().rev().find(|row| row.member.id == m.member.id);
    if current.is_none_or(|row| row.member.revoked_at.is_none()) {
        return Err(CliError::refused(
            "unavailable",
            "the removal isn't confirmed yet: run `colophon sync`, then check `colophon members`",
        ));
    }
    Ok(ok(
        json!({"ok": true, "revoked": m.member.id, "label": m.member.label}),
        format!("Removed \"{}\": its access has ended.", m.member.label),
    ))
}

fn level_name(rank: u8) -> &'static str {
    match rank {
        0 => "read",
        1 => "propose",
        _ => "write",
    }
}

/// The highest level the current terms and law allow for each collection.
pub(crate) fn effective_scope(
    member: &colophon_core::v05::account::MemberInfo,
) -> std::collections::BTreeMap<String, u8> {
    let mut scope = std::collections::BTreeMap::new();
    for (parts, rank) in [(&member.readable, 0), (&member.proposal_only, 1), (&member.writable, 2)] {
        scope.extend(parts.iter().cloned().map(|part| (part, rank)));
    }
    scope
}

/// What a scope lets a key do, in words: "change books and read notes".
pub(crate) fn scope_words(scope: &std::collections::BTreeMap<String, u8>) -> String {
    let mut ranked: Vec<(&String, &u8)> = scope.iter().collect();
    ranked.sort_by_key(|(_, rank)| std::cmp::Reverse(**rank));
    let by = crate::words::abilities(ranked.into_iter().map(|(ns, r)| (level_name(*r), ns.as_str())));
    if by.is_empty() {
        "nothing".into()
    } else {
        crate::words::and_list(&by)
    }
}

/// `access <key> [--read a,b] [--propose a,b] [--write a,b] [--none a,b]
/// [--until|--expires <duration>|never]`: change what a device, app or agent already in may do,
/// in place (no new key). Each part named gets that level, more or less than it has; `--none`
/// takes a part away. More than its signed terms widens them (`member.access`); less is held by
/// the library's law (`member.limit`), which also ends access earlier than its terms do. A later
/// end renews it. Reading taken away starts a new key in that part; writing taken away is closed
/// after a final sync of this computer's device, with the edits received so far. The change is
/// shown and asked before anything is signed, and a law with a delay holds it, with a date.
/// `access <who> --share-again`: the library's keys once more, for a member that was given a
/// wrong one. What it may do stays as it is, so there is nothing to agree to.
fn share_again(env: &mut Env, wanted: Option<&str>, o: &Opts, target: &str) -> CliResult<Reply> {
    let (owner, _) = dirs(env, wanted)?;
    let mut s = Session::open(env, owner)?;
    s.sync_required(env)?;
    let m = member_with_access(&s, target)?;
    if o.has("--dry-run") {
        return Ok(dry_run());
    }
    let (id, label) = (m.member.id.clone(), m.member.label.clone());
    let me = s.id().to_string();
    let action = s.engine.account().begin_share_again(&id, &[me], fresh()?)?;
    s.act(action)?;
    s.sync_required(env)?;
    Ok(ok(
        json!({"ok": true, "member": id, "label": label, "shared": true}),
        format!("\"{label}\" was given the library's keys again. It opens them when it next syncs."),
    ))
}

fn access(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    use std::collections::BTreeMap;
    let o = Opts::parse(
        rest,
        &["--read", "--propose", "--write", "--none", "--expires", "--until"],
        &["--yes", "-y", "--dry-run", "--share-again"],
    )?;
    let [target] = o.positionals.as_slice() else {
        return Err(usage(
            "access takes one device, app or agent (its name or the start of its ID) and what it may do",
        ));
    };
    let lists = [
        (o.list("--read")?.unwrap_or_default(), 0u8),
        (o.list("--propose")?.unwrap_or_default(), 1),
        (o.list("--write")?.unwrap_or_default(), 2),
    ];
    let none = o.list("--none")?.unwrap_or_default();
    let expires = o.get("--until").or(o.get("--expires"));
    let unchanged = lists.iter().all(|(l, _)| l.is_empty()) && none.is_empty() && expires.is_none();
    if o.has("--share-again") {
        if !unchanged {
            return Err(usage("--share-again changes no access: use it alone"));
        }
        return share_again(env, wanted, &o, target);
    }
    if unchanged {
        return Err(usage(
            "access needs --read, --propose, --write, --none or --until: what it may do from now on",
        ));
    }
    let (owner, device) = dirs(env, wanted)?;
    let mut s = Session::open(env, owner)?;
    s.sync_required(env)?;
    let m = member_with_access(&s, target)?;
    let id = m.member.id.clone();
    let label = m.member.label.clone();
    if id == s.id() {
        return Err(usage("that is this computer's own key for the library: its access can't change"));
    }
    let account = s.engine.account();
    let now = account.now_ms();
    let end_ms = match expires {
        None => None,
        // The protocol's last date: in effect, no end.
        Some("never") => Some(LAST_MS),
        Some(d) => Some(expiry(d, now)?),
    };
    // What it may do now (terms and law together), and what its signed terms give it.
    let have = effective_scope(&m);
    let terms: BTreeMap<String, u8> = account.member_terms(&id).into_iter().collect();
    let mut named: BTreeMap<String, u8> = BTreeMap::new();
    for (list, rank) in &lists {
        for ns in list {
            if !valid_namespace(ns) {
                return Err(usage(format!("`{ns}` is not a part of a library")));
            }
            let e = named.entry(ns.clone()).or_insert(*rank);
            *e = (*e).max(*rank);
        }
    }
    for ns in &none {
        if named.contains_key(ns) {
            return Err(usage(format!("`{ns}` is named twice: give it one level")));
        }
    }
    // The empty current view after expiry is not the scope that renewal restores.
    // A separate edit could fail or wait for another key after the renewal has landed.
    let law_end = account.member_law_end_ms(&id);
    let restoring = if m.expires_ms.is_some_and(|at| at < now) {
        if end_ms.is_none() || !named.is_empty() || !none.is_empty() {
            return Err(usage("access ended. Review renewal with --until alone. To grant a different scope instead, review a new request."));
        }
        if law_end.zip(end_ms).is_some_and(|(limit, end)| end > limit) {
            return Err(usage("choose an end within the library's current time limit"));
        }
        Some(account.renewal_scope(&id).ok_or_else(|| {
            usage("this key cannot be renewed here. Check its current membership first")
        })?)
    } else {
        None
    };
    let mut want = have.clone();
    if let Some(scope) = &restoring {
        use colophon_core::v05::terms::Access;
        for entry in scope.records().unwrap_or_default() {
            let rank = match entry.access {
                Access::Read => 0,
                Access::Propose => 1,
                Access::Write => 2,
            };
            want.insert(entry.namespace.clone(), rank);
        }
        if want.is_empty() && scope.services().unwrap_or_default().is_empty() {
            return Err(usage("the current library rules leave no access to restore"));
        }
    }
    want.extend(named.clone());
    for ns in &none {
        want.remove(ns);
    }
    // Check increases before changing either the signed terms or the law ceiling.
    let mut operations = BTreeMap::new();
    if m.member.kind == colophon_core::model::MemberKind::Agent {
        use colophon_core::v05::terms::Access;
        let options = account.agent_edit_options(&id);
        for (ns, rank) in &named {
            if *rank == 0 || have.get(ns).is_some_and(|old| old >= rank) {
                continue;
            }
            let level = if *rank == 1 { Access::Propose } else { Access::Write };
            let kinds = options.iter().find(|e| &e.namespace == ns && e.access == level)
                .and_then(|e| e.kinds.as_ref())
                .ok_or_else(|| usage(format!(
                    "cannot preserve the operation limits for {ns} at that level. Review a new request instead."
                )))?;
            operations.insert(ns.clone(), kinds.clone());
        }
        if !operations.is_empty() && expires.is_some() {
            return Err(usage("review a change to the end date separately from new agent operations"));
        }
    }
    // More than its terms: they widen. Less than it has: the law holds it to less.
    let widen: Vec<Value> = named
        .iter()
        .filter(|(ns, r)| terms.get(*ns).is_none_or(|t| *r > t))
        .map(|(ns, r)| {
            let mut record = json!({"namespace": ns, "access": level_name(*r)});
            if let Some(kinds) = operations.get(ns) {
                record["kinds"] = json!(kinds);
            }
            record
        })
        .collect();
    let (me_lib, world) = account.law_world();
    let held = world
        .law(&me_lib)
        .and_then(|l| colophon_law::modules::grants::member_grant(l, &id))
        .is_some_and(colophon_law::modules::grants::limited);
    let current_end = match (m.expires_ms, law_end) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let earlier = end_ms.filter(|at| current_end.is_none_or(|c| *at < c));
    let lift_law_end = end_ms.is_some_and(|at| law_end.is_some_and(|l| at > l));
    let lower = have.iter().any(|(ns, r)| want.get(ns).is_none_or(|w| w < r));
    let limit = lower || earlier.is_some() || lift_law_end || (held && restoring.is_none() && want != have);
    if limit && want.is_empty() {
        return Err(usage(format!(
            "that leaves \"{label}\" nothing: end its access with `colophon revoke {target}` instead"
        )));
    }
    // A later end than its terms give: they are renewed (the law's own end, if any, lifts too).
    let renew = if earlier.is_none() {
        end_ms.filter(|at| m.expires_ms.is_some_and(|e| *at > e))
    } else {
        None
    };
    if !limit && widen.is_empty() && renew.is_none() {
        return Ok(ok(
            json!({"ok": true, "member": id, "label": label, "changed": false}),
            format!("\"{label}\" already may {}: nothing to change.", scope_words(&have)),
        ));
    }
    // The preview: what it may do now and from then on, and its end.
    let end_text = |at: Option<i64>| match at {
        Some(at) if at != LAST_MS => format!("until {}", crate::words::when(at)),
        _ => "with no end".to_string(),
    };
    let after_end = match (earlier, renew) {
        (Some(at), _) => Some(at),
        (None, Some(at)) => Some(at),
        (None, None) => current_end,
    };
    let mut lost_reading: Vec<&String> = have.keys().filter(|ns| !want.contains_key(*ns)).collect();
    lost_reading.sort();
    let before = if let Some(at) = m.expires_ms.filter(|at| *at < now) {
        format!("lost access on {}", crate::words::when(at))
    } else {
        format!("may now {}, {}", scope_words(&have), end_text(current_end))
    };
    let after = if want.is_empty() && restoring.is_some() {
        "use the listed services".to_string()
    } else {
        scope_words(&want)
    };
    env.say(&format!(
        "\"{label}\" ({id}) {before}.\nFrom then on: {after}, {}.",
        end_text(after_end)
    ));
    for (ns, kinds) in &operations {
        env.say(&format!("  {ns} operations — {}", kinds.join(", ")));
    }
    if let Some(scope) = &restoring {
        env.say("Renewal keeps the current library limits and shares missing history in the permitted collections.");
        for entry in scope.records().unwrap_or_default() {
            if entry.access != colophon_core::v05::terms::Access::Read {
                let kinds = entry.kinds.as_ref().map_or_else(|| "all operations".into(), |k| k.join(", "));
                env.say(&format!("  {} operations — {kinds}", entry.namespace));
            }
        }
        for service in scope.services().unwrap_or_default() {
            let purposes = service.purposes.as_ref().map_or_else(|| "all purposes".into(), |p| p.join(", "));
            env.say(&format!("  Service {} — {purposes}", service.audience));
        }
        if let Some(budget) = scope.writes() {
            let left = budget.saturating_sub(m.member.writes);
            env.say(&format!("  {left} of {budget} changes left. Renewal does not reset this limit."));
        }
    }
    if !lost_reading.is_empty() {
        env.say(&format!(
            "It stops reading {}: what is written there next has a new key it doesn't get.",
            crate::words::parts(&lost_reading)
        ));
    }
    if o.has("--dry-run") {
        return Ok(dry_run());
    }
    agree(env, o.yes(), "Change its access? [y/N] ", "nothing changed")?;
    let me = s.id().to_string();
    let mut proposals = Vec::new();
    if !widen.is_empty() {
        // More access for a member already in is a change of law that carries its new terms.
        if let Some(p) = crate::law::do_act(env, &mut s, "member.access", &json!({"member": id, "records": widen}))?.proposal {
            proposals.push(p);
        }
    }
    if let Some(at) = renew {
        let action = s.engine.account().begin_renew(&id, at, std::slice::from_ref(&me), fresh()?)?;
        s.act(action)?;
    }
    if limit {
        let scope: serde_json::Map<String, Value> =
            want.iter().map(|(ns, r)| (ns.clone(), json!(level_name(*r)))).collect();
        let mut args = json!({"member": id, "scope": scope});
        if let Some(at) = earlier.or(end_ms.filter(|_| lift_law_end)) {
            args["expires"] = json!(at.div_euclid(1000).max(0));
        }
        let done = crate::law::do_act_after_final_sync(env, &mut s, device, "member.limit", &args, o.yes())?;
        if let Some(p) = done.proposal {
            proposals.push(p);
        }
    }
    if let Some(reviewed) = &restoring {
        let unconfirmed = || CliError::refused("unavailable",
            "the renewal was signed, but the reviewed access could not be confirmed. Sync and check members before trying again");
        s.sync_required(env).map_err(|_| unconfirmed())?;
        let mut current = member_with_access(&s, &id).map_err(|_| unconfirmed())?;
        let confirmed = s.engine.account().renewal_scope(&id).ok_or_else(unconfirmed)?;
        crate::host::apply_law_end(s.engine.account(), &mut current);
        if current.member.id != id
            || effective_scope(&current) != want
            || current.expires_ms != after_end.filter(|at| *at != LAST_MS)
            || confirmed.records() != reviewed.records()
            || confirmed.services() != reviewed.services()
        {
            return Err(unconfirmed());
        }
    } else {
        s.sync(env)?;
    }
    let value = json!({"ok": true, "member": id, "label": label, "changed": true,
        "access": want.iter().map(|(ns, r)| json!({"namespace": ns, "access": level_name(*r)})).collect::<Vec<_>>(),
        "expires": after_end.filter(|at| *at != LAST_MS).map(format_date), "narrowed": limit});
    let what = format!("\"{label}\" may {after}, {}", end_text(after_end));
    if let Some(p) = proposals.last() {
        return Ok(self::held(&s, value, &what, p));
    }
    Ok(ok(value, format!("{what} now.")))
}

// ---------------------------------------------------------------------------------------------
// keys: another device's key becomes a key of the library

/// A device's key request, as its Library page shows it: base64url of
/// `{"keyRequest": 1, "account", "controller"}`, the controller object (§6.1) it asks to be.
pub fn parse_key_request(line: &str) -> CliResult<(String, Value)> {
    parse_owner_request(line).map(|(account, controller, _)| (account, controller))
}

/// [`parse_key_request`], and whether it asks as another owner.
fn parse_owner_request(line: &str) -> CliResult<(String, Value, bool)> {
    let bad = || usage("that is not a key request: copy it from the device's Library page");
    let bytes = URL_SAFE_NO_PAD
        .decode(line.trim().trim_end_matches('='))
        .map_err(|_| bad())?;
    if bytes.len() > 16 * 1024 {
        return Err(bad());
    }
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| bad())?;
    if v["keyRequest"] != json!(1) {
        return Err(bad());
    }
    let account = v["account"]
        .as_str()
        .filter(|a| colophon_core::v05::encoding::is_lower_hex(a, 64))
        .ok_or_else(bad)?
        .to_string();
    Ok((account, v["controller"].clone(), v["together"] == true))
}

/// What a key signs over its whole request: its proof in it, and whether it asks as another owner
/// who decides with the others (`together`) or as the owner's own. The proof alone can't say, and
/// a request that doesn't say is refused, so nobody on the way can turn one into the other.
pub fn key_request_statement(account: &str, proof: &str, together: bool) -> Vec<u8> {
    let asks = if together { "together" } else { "alone" };
    format!("colophon/key-request/2\n{account}\n{proof}\n{asks}").into_bytes()
}

/// A key's request, signed; `sign` is the asking key's.
pub fn key_request(account: &str, controller: &Value, together: bool, sign: impl Fn(&[u8]) -> [u8; 64]) -> CliResult<Value> {
    let proof = STANDARD.encode(sign(&colophon_core::v05::account::new_key_statement(account, controller)?));
    let signature = STANDARD.encode(sign(&key_request_statement(account, &proof, together)));
    let mut request = json!({"keyRequest": 1, "account": account, "controller": controller,
                             "proof": proof, "signature": signature});
    if together {
        request["together"] = json!(true);
    }
    Ok(request)
}

/// [`key_request`] as the one line a person passes on.
pub fn key_request_line(account: &str, controller: &Value, together: bool, sign: impl Fn(&[u8]) -> [u8; 64]) -> CliResult<String> {
    Ok(URL_SAFE_NO_PAD.encode(key_request(account, controller, together, sign)?.to_string()))
}

/// The key a request asks to add, with the device's proof that it holds it (`proof`, over
/// `new_key_statement`): what the change of law carries. `None`: the request has no proof. One
/// that is there and is not that key's own is refused, and so is a request the key did not sign
/// whole (`signature`, over `key_request_statement`).
pub fn key_request_proven(line: &str) -> CliResult<Option<Value>> {
    let bad = || usage("that is not a key request: copy it from the device's Library page");
    let bytes = URL_SAFE_NO_PAD
        .decode(line.trim().trim_end_matches('='))
        .map_err(|_| bad())?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| bad())?;
    let Some(proof) = v.get("proof") else { return Ok(None) };
    let account = v["account"].as_str().unwrap_or("");
    let mut key = v["controller"].clone();
    key.as_object_mut().ok_or_else(bad)?.insert("proof".into(), proof.clone());
    let refused = || {
        CliError::refused(
            "notGranted",
            "that key request isn't signed by the key it asks to add: nothing changed. Update the app on \
             the device, then make a new request (Library > Make This Device a Key)",
        )
    };
    colophon_core::v05::account::read_offered_key(account, &key).map_err(|_| refused())?;
    let decoded = |v: &Value| v.as_str().and_then(|s| STANDARD.decode(s).ok()).ok_or_else(refused);
    let body = key_request_statement(account, proof.as_str().ok_or_else(refused)?, v["together"] == true);
    colophon_core::v05::signature::verify_raw(&decoded(&v["controller"]["key"]["signing"])?, &body, &decoded(&v["signature"])?)
        .map_err(|_| refused())?;
    Ok(Some(key))
}

/// `key_change_line` with, for Sign on Both over a permission this computer signed alone, the stop of that permission
/// for the device to sign too (`veto`, base64 of its body): the device answers with both signatures.
pub fn key_change_line_with_veto(account: &str, signer: &str, body: &[u8], veto: Option<&[u8]>) -> String {
    let Some(veto) = veto else { return key_change_line(account, signer, body) };
    URL_SAFE_NO_PAD.encode(
        json!({"keyChange": 1, "account": account, "signer": signer,
               "body": STANDARD.encode(body), "veto": STANDARD.encode(veto)})
        .to_string(),
    )
}

/// The device's signature of the stop in its answer (`vetoSignature`), raw `r ‖ s`.
pub fn parse_veto_signature(line: &str, signer: &str) -> CliResult<Vec<u8>> {
    let bad = || usage("the device's answer has no signature for stopping the waiting permission: update the app, then try again");
    let bytes = URL_SAFE_NO_PAD
        .decode(line.trim().trim_end_matches('='))
        .map_err(|_| bad())?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| bad())?;
    if v["signer"].as_str() != Some(signer) {
        return Err(bad());
    }
    v["vetoSignature"]
        .as_str()
        .and_then(|s| STANDARD.decode(s).ok())
        .filter(|s| s.len() == 64)
        .ok_or_else(bad)
}

/// The change for the new key to check and sign, as one line: base64url of
/// `{"keyChange": 1, "account", "signer", "body"}`, the transition body it signs (raw).
pub fn key_change_line(account: &str, signer: &str, body: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(
        json!({"keyChange": 1, "account": account, "signer": signer,
               "body": STANDARD.encode(body)})
        .to_string(),
    )
}

/// The new key's answer: base64url of `{"keySignature": 1, "signer", "signature"}`, its raw
/// `r ‖ s` over the body.
pub fn parse_key_signature(line: &str, signer: &str) -> CliResult<Vec<u8>> {
    let bad = || usage("that is not the device's answer: copy it from the device after it signs");
    let bytes = URL_SAFE_NO_PAD
        .decode(line.trim().trim_end_matches('='))
        .map_err(|_| bad())?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| bad())?;
    if v["keySignature"] != json!(1) || v["signer"].as_str() != Some(signer) {
        return Err(bad());
    }
    let sig = v["signature"]
        .as_str()
        .and_then(|s| STANDARD.decode(s).ok())
        .filter(|s| s.len() == 64)
        .ok_or_else(bad)?;
    Ok(sig)
}

/// `keys add <request> [--yes]`: another device's key becomes a key of the library, with the
/// roles it asked for, by a change of the library's law that carries its descriptor (the law's
/// delay, if any, holds it, with a date). The device signs nothing: it sees the change on its
/// next sync, so a script or agent finishes this in one run. Run the same command again once
/// it is in effect to give the new key its own way into the library (its slot). Every step
/// looks at what the library already holds, so it can be run again.
fn keys_command(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    use colophon_core::v05::descriptor::Controller;
    let o = Opts::parse(
        rest,
        &["--service", "--purposes", "--expires", "--longest", "--label"],
        &["--yes", "-y", "--dry-run", "--unlimited", "--approver", "--owner"],
    )?;
    let limited = ["--service", "--purposes", "--expires", "--longest"].iter().any(|k| o.get(k).is_some());
    let adding = o.positionals.first().is_some_and(|v| v == "add");
    let asking = o.positionals.first().is_some_and(|v| v == "request");
    if (!adding && (limited || o.has("--unlimited"))) || (!asking && (o.get("--label").is_some() || o.has("--approver") || o.has("--owner"))) {
        return Err(usage("--service, --purposes, --expires, --longest and --unlimited go with `keys add`; --label, --owner and --approver with `keys request`"));
    }
    let line = match o.positionals.as_slice() {
        [verb, address @ ..] if verb == "request" && !address.is_empty() => {
            let label = o.get("--label").ok_or_else(|| usage("keys request needs --label <this computer's name>"))?;
            let role = match (o.has("--owner"), o.has("--approver")) {
                (true, true) => return Err(usage("choose --owner or --approver, not both")),
                (true, false) => crate::second_key::Asks::Owner,
                (false, true) => crate::second_key::Asks::Approver,
                (false, false) => crate::second_key::Asks::SameOwner,
            };
            return crate::second_key::request(env, &address.join(" "), label, role);
        }
        [] => return keys_list(env, wanted),
        [verb] if verb == "list" => return keys_list(env, wanted),
        [verb, target] if verb == "remove" => return keys_remove(env, wanted, target, &o),
        [verb, line] if verb == "add" => line,
        [verb, ..] if !["add", "remove", "list", "request"].contains(&verb.as_str()) => {
            return Err(usage(format!(
                "unknown keys command `{verb}` (keys, keys add <request>, keys request <address>, keys remove <name>)"
            )))
        }
        _ => {
            return Err(usage(
                "keys lists them; keys add <the key request the device shows>; keys request <the library's address> --label <name>; keys remove <name or the start of its ID>",
            ))
        }
    };
    let (asked_account, controller, together) = parse_owner_request(line)?;
    let parsed = Controller::parse(controller.clone(), "controller")
        .map_err(|e| CliError::refused("malformed", &format!("that key request: {e}")))?;
    if !matches!(
        parsed.key().form(),
        colophon_core::v05::descriptor::KeyForm::Raw { .. }
    ) {
        return Err(usage(
            "a key request names a device's own key, not a passkey",
        ));
    }
    // Checked before anything else: a proof that is there must be the key's own.
    let proven = key_request_proven(line)?;
    let id = parsed.id();
    let label = controller["label"].as_str().unwrap_or("Device").to_string();
    let roles: Vec<String> = controller["roles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r.as_str().map(str::to_string))
        .collect();
    let (owner, _) = dirs(env, wanted)?;
    if o.has("--dry-run") && o.yes() {
        return Err(usage("choose --dry-run to preview or --yes to confirm"));
    }
    let mut s = if o.has("--dry-run") {
        Session::open_snapshot(env, owner)?
    } else {
        let mut current = Session::open(env, owner)?;
        current.sync_required(env)?;
        current
    };
    let account = s.engine.account().id().as_str().to_string();
    if asked_account != account {
        return Err(usage("that key request is for another library"));
    }
    let me = s.id().to_string();

    // Under an installed law nothing else in the change shows the device holds the key (the
    // transition below has it sign the change itself), so the request's own proof is required.
    if s.engine.account().law_installed() && proven.is_none() {
        return Err(CliError::refused(
            "notGranted",
            "that key request has no proof that the device holds the key: nothing changed. Update \
             the app on the device, then make a new request (Library > Make This Device a Key)",
        ));
    }
    let approve_only = !roles.iter().any(|r| r == "control");
    if limited && !approve_only {
        return Err(usage(
            "that request is for a key that may change everything, which has no limits. For one that only \
             lets others in, make the request with `colophon keys request <address> --label <name> --approver`",
        ));
    }
    if limited && o.has("--unlimited") {
        return Err(usage("choose limits or --unlimited, not both"));
    }
    if limited {
        return add_approver(env, &mut s, &o, &id, &label, proven.unwrap_or(controller));
    }
    if approve_only && !o.has("--unlimited") {
        return Err(usage(
            "that key asks to let others in. Say how far: --service <audience> --purposes <a,b> --expires 30d \
             (and --longest 24h for the most it gives at a time). Or --unlimited: then it can let anyone in to \
             anything, for ever",
        ));
    }
    // Already a key: give it its slot if it has none, else nothing to do.
    if let Some(c) = s
        .engine
        .account()
        .controllers()
        .into_iter()
        .find(|c| c.id == id)
    {
        if c.provisional || c.suspended {
            let due = s
                .engine
                .account()
                .pending()
                .into_iter()
                .find(|p| p.adds.iter().any(|a| a == &id))
                .and_then(|p| p.due_ms);
            return Ok(key_waiting(&label, &id, due));
        }
        if c.has_slot {
            return Ok(ok(
                json!({"ok": true, "key": id, "label": label, "done": true}),
                format!("\"{label}\" is already a key of this library."),
            ));
        }
        env.say(&format!(
            "Give \"{}\" ({id}) its own way to open library {account}. It can already {}.",
            c.label, describe_roles(&c.roles)
        ));
        if o.has("--dry-run") {
            return Ok(dry_run());
        }
        agree(env, o.yes(), "Give this key access now? [y/N] ", "nothing changed")?;
        return give_key_slot(env, &mut s, &me, &id, &c.label);
    }
    if let Some(p) = s
        .engine
        .account()
        .pending()
        .into_iter()
        .find(|p| p.adds.iter().any(|a| a == &id))
    {
        return Ok(key_waiting(&label, &id, p.due_ms));
    }

    let shared = crate::cosign::together(s.engine.account());
    let (lib, world) = s.engine.account().law_world();
    let recovers = world
        .accounts
        .get(&lib)
        .is_some_and(|law| !law.recovery.closed());
    env.say(&match (together, shared) {
        (true, _) => format!(
            "\"{label}\" asks to be an owner of library {account} beside you.\n  Its key: {id}\nFrom then on the \
             owners decide together: letting anyone in, giving more access and changing the rules need each \
             owner's signature. Each still reads and writes, and can end an agent's or a device's access, alone. \
             If an owner loses their only key, nobody can ever change these things again{}: give each \
             owner a second key.",
            if recovers { ", unless the library is recovered" } else { "" }
        ),
        (false, true) => format!(
            "\"{label}\" asks to become a key of library {account}, able to {}.\n  Its key: {id}\nIt will speak \
             as you do: this library's owners decide together, and your keys count as one owner.",
            describe_roles(&roles)
        ),
        (false, false) => format!(
            "\"{label}\" asks to become a key of library {account}, able to {}.\n  Its key: {id}",
            describe_roles(&roles)
        ),
    });
    if together && !s.engine.account().law_installed() {
        return Err(CliError::refused(
            "unavailable",
            "this library has no rules of its own yet, so its owners can't decide together",
        ));
    }
    if o.has("--dry-run") {
        return Ok(dry_run());
    }
    agree(
        env,
        o.yes(),
        "Make it a key of this library? [y/N] ",
        "nothing changed",
    )?;
    // Under a law the library installed, a key is added by a change of law that carries its
    // descriptor. The law's own delay, if it has one, holds the change.
    if s.engine.account().law_installed() {
        let standing = match () {
            _ if roles.iter().any(|r| r == "control") => "owner",
            _ if roles.iter().any(|r| r == "approve") => "approve",
            _ => "use",
        };
        let key = proven.unwrap_or(controller);
        let (act, args) = if together {
            ("owner.add", json!({"key": key}))
        } else if shared {
            ("device.add", json!({"key": key, "standing": standing, "beside": me}))
        } else {
            ("device.add", json!({"key": key, "standing": standing}))
        };
        let done = crate::law::do_act(env, &mut s, act, &args)?;
        if let Some(proposal) = done.proposal {
            return Ok(held(
                &s,
                json!({"ok": true, "key": id, "label": label, "waiting": true}),
                &format!("\"{label}\" becomes a key of this library"),
                &proposal,
            ));
        }
        // In force now: give it its own way in, in the same command, so the device has nothing left to wait for.
        return give_key_slot(env, &mut s, &me, &id, &label);
    }
    let change = Change::add_controllers(vec![controller]);
    let action = s.engine.account().begin_transition(
        &change,
        std::slice::from_ref(&me),
        TransitionRule::Control,
    )?;
    let body = action
        .steps()
        .iter()
        .find(|st| st.signer() == id)
        .map(|st| st.body().to_vec())
        .ok_or_else(|| CliError::local("the change asks the new key for no signature"))?;
    let change_line = key_change_line(&account, &id, &body);
    env.say(&format!(
        "On \"{label}\", paste this in Library > Make This Device a Key, check it and sign:\n\n{change_line}\n"
    ));
    let answer = env
        .answer
        .as_mut()
        .and_then(|a| a("Then paste the device's answer here: "))
        .ok_or_else(|| {
            usage("no answer from the device: nothing changed; run the command again")
        })?;
    let signature = parse_key_signature(&answer, &id)?;
    s.act_with(action, &[(id.clone(), signature)])?;
    // The homes receipt the change; with every control key signing it would be recorded now.
    for _ in 0..3 {
        s.sync_required(env)?;
        let _ = s.act_due()?;
    }
    let current = s
        .engine
        .account()
        .controllers()
        .into_iter()
        .any(|c| c.id == id && !c.provisional && !c.suspended);
    if current {
        return give_key_slot(env, &mut s, &me, &id, &label);
    }
    // The change of law needs no signature from the device, so there is nothing to paste
    // there: it sees itself as a key on its next sync.
    Ok(ok(
        json!({"ok": true, "key": id, "label": label, "waiting": false, "nothingToPaste": true}),
        format!(
            "\"{label}\" is a key of this library now. Nothing to paste on \"{label}\": it \
             sees the change when it syncs, and can then add its own passkey from Library > \
             Keys. Run this command again to let it open the library on its own."
        ),
    ))
}

/// `keys add` with limits: the key may let others in to one service, and only so far. Run for a key
/// that is an approver already, the new limits replace the old and whoever it let in is out.
fn add_approver(env: &mut Env, s: &mut Session, o: &Opts, id: &str, label: &str, controller: Value) -> CliResult<Reply> {
    let account = s.engine.account();
    if !account.law_installed() {
        return Err(CliError::refused(
            "unavailable",
            "this library has no rules of its own yet, so it can't hold a key to limits",
        ));
    }
    if account.controllers().iter().any(|c| c.id == id) {
        return Err(usage(format!(
            "\"{label}\" is a key of the library without limits already: `colophon keys remove` it first"
        )));
    }
    let services = service_terms(o.get("--service"), o.get("--purposes"))?
        .ok_or_else(|| usage("say what it may let others in to: --service <audience> --purposes <a,b>"))?;
    let now = account.now_ms();
    let end = expiry(
        o.get("--expires").ok_or_else(|| usage("say when its own access ends: --expires 30d"))?,
        now,
    )?;
    let mut args = json!({"key": controller, "services": {}, "expires": end.div_euclid(1_000)});
    for sv in services.as_array().into_iter().flatten() {
        let every = sv["purposes"].as_array().is_some_and(|p| p.iter().any(|x| x == "*"));
        args["services"][sv["audience"].as_str().unwrap_or_default()] =
            if every { json!("*") } else { sv["purposes"].clone() };
    }
    if let Some(d) = o.get("--longest") {
        let longest = expiry(d, 0).map_err(|_| usage("--longest is a duration such as 1h, 24h or 7d"))?;
        args["longest"] = json!(longest.div_euclid(1_000));
    }
    let replaces = crate::second_key::approver_grant(account, id).is_some();
    // The words come from the grant the act would really install.
    let (me, world) = account.law_world();
    let mut named = args.clone();
    named["key"] = json!(id);
    let words = colophon_law::modules::named::build(&world.accounts[&me], &me, "approver.add", &named)
        .map_err(|e| usage(e.0))?
        .law
        .grants
        .iter()
        .find(|g| g.id == colophon_law::modules::approvers::approver_id(id))
        .map(crate::second_key::grant_words)
        .unwrap_or_default();
    let mut preview = format!("\"{label}\" may let others in, only to: {words}.\n  Its key: {id}");
    if replaces {
        preview.push_str("\n  It is an approver already: this replaces its limits, and whoever it let in so far loses access.");
    }
    env.say(&preview);
    if o.has("--dry-run") {
        return Ok(dry_run());
    }
    agree(env, o.yes(), "Let it approve that much? [y/N] ", "nothing changed")?;
    let done = crate::law::do_act(env, s, "approver.add", &args)?;
    let value = json!({"ok": true, "key": id, "label": label, "approver": true, "limits": words,
                       "waiting": done.proposal.is_some()});
    if let Some(proposal) = done.proposal {
        return Ok(held(s, value, &format!("\"{label}\" may let others in"), &proposal));
    }
    Ok(ok(value, format!("\"{label}\" may let others in now, only to: {words}.")))
}

/// Gives a key that is in force its own sealed way into the library (its slot), so the device opens the library and
/// signs for it on its own. Done in the command that made it a key whenever the change took effect at once.
pub(crate) fn give_key_slot(env: &mut Env, s: &mut Session, me: &str, id: &str, label: &str) -> CliResult<Reply> {
    let action = s.engine.account().begin_add_slot_with_signers(
        &[me.to_owned()],
        SlotPlan {
            controllers: vec![id.to_owned()],
            label: label.to_owned(),
        },
        None,
        fresh()?,
    )?;
    s.act(action)?;
    s.sync_required(env).map_err(|e| e.with_detail(|detail| {
        format!("{detail}. The key's slot was saved locally. Sync this library and check the key before retrying.")
    }))?;
    if !s.engine.account().controllers().into_iter()
        .any(|key| key.id == id && key.has_slot && !key.provisional && !key.suspended)
    {
        return Err(CliError::refused("notGranted", "the key has no active slot after sync. Check its status"));
    }
    Ok(ok(
        json!({"ok": true, "key": id, "label": label, "waiting": false, "done": true}),
        format!(
            "\"{label}\" is a key of this library now, and opens it on its own. It can add a \
             passkey from its Library page."
        ),
    ))
}

fn describe_roles(roles: &[String]) -> String {
    let mut out = Vec::new();
    if roles.iter().any(|r| r == "control") {
        out.push("change the library's keys and homes");
    }
    if roles.iter().any(|r| r == "approve") {
        out.push("let devices, apps and agents in");
    }
    if roles.iter().any(|r| r == "recover") {
        out.push("recover the library");
    }
    if out.is_empty() {
        "sign for it".to_string()
    } else {
        out.join(", ")
    }
}

fn key_waiting(label: &str, id: &str, due_ms: Option<i64>) -> Reply {
    pending_reply(
        json!({"ok": true, "key": id, "label": label}),
        due_ms,
        |when| {
            format!(
                "\"{label}\" becomes a key of this library at {when}. With one key, adding another \
                 waits the library's recovery delay, so a lost or stolen key can't add keys unseen. \
                 Run this command again after that to let it open the library on its own."
            )
        },
        format!("\"{label}\" is waiting to become a key of this library: run this command again later."),
    )
}

/// What a key is, in the words a person uses.
fn key_kind(form: &str) -> &'static str {
    if form == "webauthn" {
        "passkey or security key"
    } else {
        "device key"
    }
}

/// `keys` (or `keys list`): every key of the library, with its name, kind, the date it was
/// added, whether it can change the library's keys and whether it is still waiting to take effect.
fn keys_list(env: &mut Env, wanted: Option<&str>) -> CliResult<Reply> {
    let (s, synced) = reader(env, wanted)?;
    synced?;
    let account = s.engine.account();
    let keys = account.controllers();
    let pending = account.pending();
    let seqs: std::collections::BTreeSet<u64> = keys.iter().map(|k| k.added_seq).collect();
    let issued = account.entry_issued_ms(&seqs);
    let me = s.id().to_string();
    let mut rows = Vec::new();
    let mut lines = Vec::new();
    for k in &keys {
        let added = issued.get(&k.added_seq).copied().map(format_date);
        let changes = k.roles.iter().any(|r| r == "control") && !k.suspended;
        let waiting = pending
            .iter()
            .find(|p| p.adds.iter().any(|a| a == &k.id))
            .map(|p| p.due_ms.map(format_date));
        let removing = pending
            .iter()
            .find(|p| p.removes.iter().any(|r| r == &k.id))
            .map(|p| p.due_ms.map(format_date));
        rows.push(json!({
            "key": k.id, "label": k.label, "form": k.form, "roles": k.roles,
            "addedAt": added, "changesKeys": changes, "thisComputer": k.id == me,
            "provisional": k.provisional, "hasSlot": k.has_slot,
            "waitingUntil": waiting.clone().flatten(), "removingAt": removing.clone().flatten(),
        }));
        let mut line = format!("{}  {} ({})", &k.id[..k.id.len().min(8)], k.label, key_kind(&k.form));
        if k.id == me {
            line.push_str(", this computer");
        }
        if let Some(a) = &added {
            line.push_str(&format!(", added {a}"));
        }
        line.push_str(if changes { ", can change keys" } else { ", opens the library only" });
        if let Some(w) = waiting {
            line.push_str(&match w {
                Some(at) => format!(", waiting: becomes a key at {at}"),
                None => ", waiting to become a key".to_string(),
            });
        }
        if let Some(r) = removing {
            line.push_str(&match r {
                Some(at) => format!(", being removed: gone at {at}"),
                None => ", being removed".to_string(),
            });
        }
        lines.push(line);
    }
    for (key, grant) in crate::second_key::approver_grants(account) {
        let (row, line) = crate::second_key::approver_row(account, &key, &grant, &me);
        rows.push(row);
        lines.push(line);
    }
    let together = crate::cosign::together(account);
    if together {
        lines.push("The owners decide together: a change needs each owner's signature (`colophon cosign`).".into());
    }
    let text = if lines.is_empty() {
        "This library has no keys this computer can see.".to_string()
    } else {
        lines.join("\n")
    };
    Ok(ok(json!({"ok": true, "keys": rows, "together": together}), text))
}

/// `keys remove <name|start of its ID> [--yes]`: a key stops opening the library or changing
/// it (a lost passkey or security key, a lost phone's key). The last key that can change the
/// library's keys can't be removed, nor this computer's own. Asks first; prints when the removal
/// takes effect when the library makes it wait.
fn keys_remove(env: &mut Env, wanted: Option<&str>, target: &str, o: &Opts) -> CliResult<Reply> {
    let (owner, _) = dirs(env, wanted)?;
    let mut s = Session::open(env, owner)?;
    s.sync_required(env)?;
    let me = s.id().to_string();
    let labels = s.engine.account().key_labels();
    let approvers: Vec<String> = crate::second_key::approver_grants(s.engine.account())
        .into_iter()
        .map(|(id, _)| id)
        .filter(|id| id.starts_with(target) || labels.get(id).is_some_and(|l| l == target))
        .collect();
    let keys = s.engine.account().controllers();
    if let ([id], false) = (approvers.as_slice(), keys.iter().any(|k| k.id.starts_with(target) || k.label == target)) {
        return remove_approver(env, &mut s, o, id, labels.get(id).map_or("a key", String::as_str));
    }
    let exact: Vec<_> = keys.iter().filter(|k| k.id == target).collect();
    let found: Vec<_> = if exact.is_empty() {
        keys.iter()
            .filter(|k| k.id.starts_with(target) || k.label == target)
            .collect()
    } else {
        exact
    };
    let key = match found.as_slice() {
        [one] => (*one).clone(),
        [] => {
            return Err(CliError::refused(
                "unknownKey",
                &format!("no key matches `{target}` (`colophon keys` lists them)"),
            ))
        }
        _ => return Err(usage(format!("`{target}` matches several keys: give more of its ID"))),
    };
    if key.id == me {
        return Err(usage(
            "that is this computer's own key: remove it from another device's Library > Keys",
        ));
    }
    let others_change = keys
        .iter()
        .any(|k| k.id != key.id && k.roles.iter().any(|r| r == "control") && !k.suspended && !k.provisional);
    if !others_change {
        return Err(usage(
            "that is the library's only key that can change its keys: add another first",
        ));
    }
    let label = key.label.clone();
    env.say(&format!(
        "Remove \"{label}\" ({}, {})? It will no longer open your library or change it.",
        key_kind(&key.form),
        key.id
    ));
    if o.has("--dry-run") {
        return Ok(dry_run());
    }
    agree(env, o.yes(), "Remove this key? [y/N] ", "nothing changed")?;
    if s.engine.account().law_installed() {
        // Where owners decide together, one who leaves takes their voice along: the others
        // decide without them, instead of waiting for a signature nobody can give.
        let act = if crate::cosign::together(s.engine.account()) { "owner.remove" } else { "key.remove" };
        let done = crate::law::do_act(env, &mut s, act, &json!({"key": key.id}))?;
        if let Some(proposal) = done.proposal {
            return Ok(held(
                &s,
                json!({"ok": true, "key": key.id, "label": label, "removed": false}),
                &format!("\"{label}\" stops being a key"),
                &proposal,
            ));
        }
    } else {
        // A key that unlocks the library must leave the lock with it: the passkeys that stay
        // must agree to the new lock, which only a device can ask them for.
        let slotted_passkeys = s
            .engine
            .account()
            .slots()?
            .iter()
            .any(|slot| slot.kind != "sealed");
        if key.has_slot && slotted_passkeys {
            return Err(CliError::refused(
                "unavailable",
                "remove this key on a device that has your library: Library > Keys, then the key, \
                 then Remove Key. Your passkeys must agree to the new lock, and only a device can \
                 ask them",
            ));
        }
        let rotate = if key.has_slot { Some((fresh()?, fresh()?)) } else { None };
        let action = s.engine.account().begin_remove_controller(
            std::slice::from_ref(&key.id),
            &[],
            std::slice::from_ref(&me),
            TransitionRule::Control,
            rotate,
        )?;
        s.act(action)?;
        for _ in 0..3 {
            s.sync(env)?;
            let _ = s.act_due()?;
        }
    }
    s.sync(env)?;
    let account = s.engine.account();
    if account.controllers().iter().all(|k| k.id != key.id) {
        return Ok(ok(
            json!({"ok": true, "key": key.id, "label": label, "removed": true}),
            format!("Removed \"{label}\": it no longer opens your library."),
        ));
    }
    let due = account
        .pending()
        .into_iter()
        .find(|p| p.removes.iter().any(|r| r == &key.id))
        .and_then(|p| p.due_ms);
    Ok(pending_reply(
        json!({"ok": true, "key": key.id, "label": label, "removed": false}),
        due,
        |when| {
            format!(
                "\"{label}\" stops being a key at {when}. Removing a key waits the library's \
                 recovery delay, so a stolen key can't remove your others unseen; your other \
                 devices can stop it before then."
            )
        },
        format!("\"{label}\" is being removed. Run `colophon keys` later to see it gone."),
    ))
}

/// A limited approver stops letting anyone in, and whoever it let in is out with it.
fn remove_approver(env: &mut Env, s: &mut Session, o: &Opts, id: &str, label: &str) -> CliResult<Reply> {
    env.say(&format!(
        "Remove \"{label}\" ({id})? It will let nobody in any more, and whoever it let in loses access."
    ));
    if o.has("--dry-run") {
        return Ok(dry_run());
    }
    agree(env, o.yes(), "Remove this key? [y/N] ", "nothing changed")?;
    let done = crate::law::do_act(env, s, "approver.remove", &json!({"key": id}))?;
    let value = json!({"ok": true, "key": id, "label": label, "removed": done.proposal.is_none()});
    if let Some(proposal) = done.proposal {
        return Ok(held(s, value, &format!("\"{label}\" stops letting others in"), &proposal));
    }
    Ok(ok(value, format!("Removed \"{label}\", and everyone it let in.")))
}

// ---------------------------------------------------------------------------------------------
// proposals, accept and decline (as this machine's device)

fn open_device(env: &Env, wanted: Option<&str>) -> CliResult<Session> {
    let (_, device) = dirs(env, wanted)?;
    Session::open(env, device)
}

fn proposals(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--namespace"], &[])?;
    no_more(&o.positionals)?;
    let mut s = open_device(env, wanted)?;
    s.sync(env)?;
    let spaces = match o.get("--namespace") {
        Some(n) => vec![n.to_string()],
        None => s.member.namespaces.clone(),
    };
    let mut all = Vec::new();
    for n in &spaces {
        all.extend(s.engine.account().proposals(n));
    }
    let lines: Vec<String> = all
        .iter()
        .map(|p| format!("{}  {}  {}  {}", p.id, p.namespace, p.kind, p.state))
        .collect();
    let value = serde_json::to_value(&all).map_err(|e| CliError::local(e.to_string()))?;
    let text = if lines.is_empty() {
        "No proposals.".to_string()
    } else {
        lines.join("\n")
    };
    Ok(ok(json!({"ok": true, "proposals": value}), text))
}

fn resolve(env: &mut Env, wanted: Option<&str>, accept: bool, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--namespace"], &[])?;
    let ns = o
        .get("--namespace")
        .ok_or_else(|| usage("name the proposals' --namespace"))?
        .to_string();
    let ids = &o.positionals;
    if !(1..=64).contains(&ids.len()) {
        return Err(usage("name 1 to 64 proposals"));
    }
    if ids.iter().enumerate().any(|(i, id)| ids[..i].contains(id)) {
        return Err(usage("proposals must be distinct"));
    }
    let word = if accept { "accepted" } else { "declined" };
    // The first valid decision in fold order wins. A later signature can be
    // stored as evidence without changing the proposal's standing.
    let pending = |s: &Session| -> CliResult<Vec<String>> {
        let rows = s.engine.account().proposals(&ns);
        let mut remaining = Vec::new();
        for id in ids {
            let Some(row) = rows.iter().find(|p| &p.id == id) else {
                return Err(CliError::refused(
                    "unavailable",
                    "a named proposal is not held",
                ));
            };
            if row.state == "pending" {
                remaining.push(id.clone());
            } else if row.state != word {
                return Err(CliError::refused(
                    "conflict",
                    &format!("proposal {id} is {}", row.state),
                ));
            }
        }
        Ok(remaining)
    };
    let mut s = open_device(env, wanted)?;
    s.sync_required(env)?;
    let remaining = pending(&s)?;
    if !remaining.is_empty() {
        let action = s
            .engine
            .account()
            .begin_resolution(&ns, accept, &remaining, fresh()?)?;
        s.act(action)?;
        if let Err(error) = s.sync_required(env) {
            // A later sync determines which decision won. Do not report
            // the requested outcome as final, or invite a second signature.
            return Ok(Reply {
                value: json!({"ok": false, "namespace": ns, "proposals": remaining,
                    "written": true, "published": null, "sync": error.to_json()}),
                text: Some(format!("Decision saved on this device. Sync to confirm it. {}", error.detail())),
                exit: error.exit_code(),
            });
        }
        if !pending(&s)?.is_empty() {
            return Err(CliError::refused(
                "unavailable",
                "a proposal is still pending",
            ));
        }
    }
    Ok(ok(
        json!({"ok": true, "namespace": ns, "proposals": ids, "resolution": word}),
        format!(
            "{} {} proposal(s) in {ns}.",
            if accept { "Accepted" } else { "Declined" },
            ids.len()
        ),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    #[test]
    fn device_notes_drop_only_when_undeclared_and_nothing_else_does() {
        use serde_json::json;
        let terms = json!({"records": [
            {"namespace": "listening.podcasts", "access": "write"},
            {"namespace": "library.devices", "access": "write"},
            {"namespace": "reading.books", "access": "read"}
        ]});
        let without = json!([{"namespace": "listening.podcasts"}]);
        let kept = super::drop_undeclared_device_notes(terms.clone(), &without);
        let names: Vec<&str> = kept["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["namespace"].as_str().unwrap())
            .collect();
        // Only the device notes go; an undeclared kind is left for the refusal by name.
        assert_eq!(names, ["listening.podcasts", "reading.books"]);
        let with = json!([{"namespace": "listening.podcasts"}, {"namespace": "library.devices"}]);
        assert_eq!(super::drop_undeclared_device_notes(terms.clone(), &with), terms);
    }

    #[test]
    fn a_service_grant_takes_an_https_or_urn_audience() {
        let t = super::service_terms(Some("urn:typeset"), Some("typeset.check")).unwrap();
        assert_eq!(
            t,
            Some(serde_json::json!([{"audience": "urn:typeset", "purposes": ["typeset.check"]}]))
        );
        assert!(super::service_terms(Some("https://typeset.example/api"), Some("a,b")).is_ok());
        for bad in ["urn:", "http://typeset.example", "typeset"] {
            assert!(super::service_terms(Some(bad), Some("typeset.check")).is_err(), "{bad}");
        }
        assert!(super::service_terms(Some("urn:typeset"), Some(" , ")).is_err());
        assert!(super::service_terms(Some("urn:typeset"), None).is_err());
    }

    use super::*;

    fn v(s: &[&str]) -> Option<Vec<String>> {
        Some(s.iter().map(|x| x.to_string()).collect())
    }

    #[test]
    fn approval_never_widens() {
        let asked = json!({"records": [
            {"namespace": "notes", "access": "write", "kinds": ["note.put"]},
            {"namespace": "reading.books", "access": "propose", "kinds": ["book.add"]},
            {"namespace": "reading.saved", "access": "read"},
        ], "expires": "2030-01-01T00:00:00Z"});
        let all = approval_terms(&asked, None, None, None, None, None).unwrap();
        assert_eq!(all["records"], asked["records"]);
        assert_eq!(all["expires"], "2030-01-01T00:00:00Z");
        let some = approval_terms(
            &asked,
            v(&["reading.saved"]),
            v(&["notes"]),
            v(&["reading.books"]),
            Some(0),
            None,
        )
        .unwrap();
        assert_eq!(
            some["records"][0],
            json!({"namespace": "notes", "access": "propose", "kinds": ["note.put"]})
        );
        assert_eq!(some["records"][1]["access"], "propose");
        assert_eq!(
            some["records"][2],
            json!({"namespace": "reading.saved", "access": "read"})
        );
        assert_eq!(some["expires"], "1970-01-01T00:00:00Z");
        assert!(approval_terms(&asked, v(&["connections"]), None, None, None, None).is_err());
        assert!(approval_terms(
            &json!({"records": [], "serves": ["home"]}),
            None,
            None,
            None,
            None,
            None
        )
        .is_err());
    }

    #[test]
    fn reads_every_line_form() {
        let env = br#"{"protocol":"x"}"#;
        assert_eq!(
            read_request_line(&URL_SAFE_NO_PAD.encode(env)).unwrap(),
            env
        );
        assert_eq!(read_request_line(&STANDARD.encode(env)).unwrap(), env);
        assert_eq!(read_request_line(r#" {"protocol":"x"} "#).unwrap(), env);
        assert!(read_request_line("bm90IGpzb24").is_err());
    }

    #[test]
    fn homes_and_ends() {
        assert_eq!(
            split_home("https://h.test/v1/libraries/a-1").unwrap(),
            ("https://h.test".into(), Some("a-1".into()))
        );
        assert_eq!(
            split_home("https://h.test/").unwrap(),
            ("https://h.test".into(), None)
        );
        let id = "a".repeat(64);
        assert_eq!(
            library_url("https://h.test", None, &id),
            format!("https://h.test/v1/libraries/{id}")
        );
        assert!(split_home("https://h.test/v1/libraries/").is_err());
        assert!(split_home("https://h.test/x/a").is_err());
        assert_eq!(expiry("1d", 0).unwrap(), 86_400_000);
        assert!(expiry("7", 0).is_err());
        assert!(expiry("0d", 0).is_err());
    }
}
