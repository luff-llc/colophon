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
use crate::commands::{accepted, ok, publish_write, Reply};
use colophon_core::v05::names::{check_label, shown};
use crate::dir::{hex, list_members, lock, MemberDir, Replica};
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, identity_of, sign_steps, Env, Session};
use crate::state::{KeyFile, MemberFile};
use crate::transport::{home_result, HttpRequest};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use colophon_core::model::Outcome;
use colophon_core::v05::account::{
    finish_request, prepare_request, request_info, Account, CreateParams, CreateProgress,
    Creation, Identity, LibraryExpiry, WaitingLaw,
};
use colophon_core::v05::encoding::{decode_base64, digest, strict_parse};
use colophon_core::v05::engine::exchange::Method;
use colophon_core::v05::engine::paths::pending_path;
use colophon_core::v05::ids::AccountId;
use colophon_core::v05::member_link::{verify_at_home, MemberLink};
use colophon_core::v05::names;
use colophon_core::v05::pairing::{check_of_request, request_check, scanned_request, FailureLimiter};
use colophon_core::v05::readers;
use colophon_core::v05::slots::SlotPlan;
use colophon_core::v05::suggest;
use colophon_core::v05::terms::valid_namespace;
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
        "tier" => rest.iter().filter(|a| !a.starts_with('-')).count() > 1,
        "changes" => first == Some("refuse"),
        "cosign" => !rest.is_empty() && !rest.iter().any(|a| a == "--dry-run"),
        "home" => first != Some("list"),
        "homes" => matches!(first, Some("remove" | "main")) && !rest.iter().any(|a| a == "--dry-run"),
        "law" => matches!(first, Some("adopt" | "propose" | "cancel" | "enact" | "do")),
        "module" => crate::module::changes(rest),
        "lookup" => first == Some("covers") && !rest.iter().any(|a| a == "--dry-run" || a == "--check"),
        "books" => first == Some("suggest") && !rest.iter().any(|a| a == "--dry-run"),
        "outside" => first == Some("setup"),
        _ => false,
    }
}

/// How long a question may stay open.
const ANSWER_MS: i64 = 4 * 60_000;

/// Whether an owner command only reads the library. Anything not named here is taken to change it.
pub(crate) fn only_reads(name: &str, rest: &[String]) -> bool {
    let first = rest.first().map(String::as_str);
    match name {
        "namespaces" | "requests" | "purchases" | "address" | "proposals" | "read" | "check" | "inbox" | "sign"
        | "mcp-pairings" | "mcp-approve" | "mcp-deny" | "mcp-revoke" | "mcp-code" | "mcp-status" => true,
        "members" | "homes" | "keys" => matches!(first, None | Some("list")),
        "changes" => first != Some("refuse"),
        "conflicts" => first != Some("keep"),
        "cosign" => rest.is_empty(),
        "agent" => matches!(first, Some("kinds" | "show")),
        "outside" => matches!(first, Some("connections" | "waiting" | "log")),
        "module" => matches!(first, Some("read" | "list")),
        "tier" | "law" => !changes_library(name, rest),
        "lookup" => first != Some("covers") || rest.iter().any(|a| a == "--check"),
        _ => false,
    }
}

/// The answer to a preview: `--yes` goes ahead; otherwise the person is asked on the terminal,
/// and with no terminal nothing happens, so a script never applies what it printed unasked. An answer after more than
/// `ANSWER_MS` does nothing either: what the person read is old. For a question before any session is open: what is
/// signed after it must be read anew. [`agree`] is for the rest.
pub(crate) fn ask(env: &mut Env, yes: bool, question: &str, refused: &str) -> CliResult<()> {
    if yes {
        return Ok(());
    }
    let asked = env.now();
    match env.confirm.clone() {
        Some(ask) => {
            if !(ask.borrow_mut())(&crate::words::plain(question)) {
                Err(usage(refused))
            } else if env.now().saturating_sub(asked) > ANSWER_MS {
                Err(usage("nothing changed: the answer came more than four minutes after the question. Run the command again"))
            } else {
                Ok(())
            }
        }
        None => Err(usage(
            "nothing changed: there is no terminal to ask on. Pass --yes to go ahead",
        )),
    }
}

/// [`ask`] about what session `s` is about to sign. The answer may have taken a while, so the library is read again: what
/// is signed next is dated now, since a home refuses an entry dated five minutes back, and never follows a change that
/// came after what the person read.
pub(crate) fn agree(env: &mut Env, s: &mut Session, yes: bool, question: &str, refused: &str) -> CliResult<()> {
    let seen = s.engine.account().head();
    ask(env, yes, question, refused)?;
    if yes {
        // Nobody was waited for.
        s.engine.advance(env.now())?;
        return Ok(());
    }
    s.sync(env)
        .map_err(|e| e.with_detail(|d| format!("{d}. Nothing was signed: the library could not be read again after your answer")))?;
    if s.engine.account().head() != seen {
        return Err(CliError::refused(
            "conflict",
            "the library changed while you were asked, and nothing was done: run the command again to see it as it is now",
        ));
    }
    Ok(())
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
            Err(e @ CliError::Usage(_)) if wanted.is_some() => return Err(e),
            Err(_) => None,
        }
    } else {
        None
    };
    // A key asked for here (`keys request`) that was added since is taken up first, except for a
    // rehearsal, which asks no home and changes nothing.
    let rehearsal = name == "upgrade" && rest.iter().any(|a| a == "--rehearse");
    if name != "create" && !rehearsal && !(name == "keys" && rest.first().is_some_and(|v| v == "request")) {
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
        "upgrade" => crate::upgrade::cli(env, wanted, rest),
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
        "mcp" => crate::relay::serve(env, wanted, rest, None),
        "agent" => crate::agent::cli(env, wanted, rest),
        "outside" => crate::outside::cli(env, wanted, rest),
        "sync" => crate::watch::cli(env, wanted, rest),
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
        "books" => match rest.first().map(String::as_str) {
            Some("suggest") => suggest_book(env, wanted, &rest[1..]),
            _ => Err(usage(SUGGEST_USAGE)),
        },
        "fill" => fill_records(env, wanted, rest),
        "rename" => rename(env, wanted, rest),
        "say" => say(env, wanted, rest),
        "sign" => sign(env, wanted, rest),
        "session" => session(env, wanted, rest),
        "check" => check(env, wanted, rest),
        "inbox" => inbox(env, wanted, rest),
        "follow" => {
            no_more(rest)?;
            crate::follow::run(env, wanted)
        }
        "now" => {
            let o = Opts::parse(rest, &[], &["--context"])?;
            no_more(&o.positionals)?;
            if o.has("--context") {
                return Ok(crate::now::context(env, wanted));
            }
            crate::now::run(env, wanted)
        }
        "requests" => {
            let mut s = requests_session(env, wanted)?;
            crate::requests::run(env, &mut s, rest)
        }
        "tier" => {
            let o = Opts::parse(rest, &[], &["--yes", "-y"])?;
            crate::tiers::cli(env, wanted, &o.positionals, o.yes())
        }
        "read" => read_namespace(env, wanted, rest),
        "law" if changes_library(name, rest) => {
            let (owner, device) = dirs(env, wanted)?;
            let late = crate::cosign::LATE;
            let o = Opts::parse(rest, &[], &["--yes", "-y", late])?;
            let s = Session::open(env, owner)?;
            crate::law::write(env, s, device, &o.positionals, o.yes(), o.has(late))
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
        "module" => crate::module::cli(env, wanted, rest),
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
pub(crate) struct Opts {
    pairs: Vec<(String, String)>,
    flags: Vec<String>,
    pub(crate) positionals: Vec<String>,
}

impl Opts {
    pub(crate) fn parse(rest: &[String], with_value: &[&str], bare: &[&str]) -> CliResult<Self> {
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
    pub(crate) fn get(&self, k: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }
    pub(crate) fn has(&self, k: &str) -> bool {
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
/// (or the one the key `--as` names is in).
pub(crate) fn dirs(env: &Env, wanted: Option<&str>) -> CliResult<(MemberDir, MemberDir)> {
    let all = list_members(&env.root)?;
    let (account, name) = match wanted.map(|w| w.split_once('/').ok_or(w)) {
        None => ("", None),
        Some(Ok(("", _))) => return Err(usage("--as takes <key> or <library id>/<key>")),
        Some(Ok((account, name))) => (account, Some(name)),
        Some(Err(name)) => ("", Some(name)),
    };
    let mut kept: Vec<&str> = all
        .iter()
        .filter(|m| m.account.starts_with(account) && name.is_some_and(|n| m.name == n))
        .map(|m| m.account.as_str())
        .collect();
    kept.dedup();
    // The same key that every other command takes `--as` for, or none.
    if kept.len() > 1 {
        return Err(usage("more than one library has that key: pass --as <library id>/<key>"));
    }
    let owners: Vec<&MemberDir> = all
        .iter()
        .filter(|m| m.name == OWNER && m.account.starts_with(kept.first().copied().unwrap_or(account)))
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
    policy: Option<Value>,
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
        policy,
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

/// [`split_home`] of a home that is to be added, which has the stricter rule of [`crate::join::typed_home`].
pub(crate) fn new_home(home: &str) -> CliResult<(String, Option<String>)> {
    split_home(&crate::join::typed_home(home)?)
}

/// Whether two addresses are one place: a history may hold it in another spelling than a typed one gets.
fn same_place(a: &str, b: &str) -> bool {
    let place = |e: &str| crate::join::home_of(e).unwrap_or_else(|_| e.trim_end_matches('/').to_string());
    place(a) == place(b)
}

/// A home given as its origin, `https://host` (the library's place there is then named by the
/// library's ID, so an address carries no name), or as a full `https://host/v1/libraries/<slot>`:
/// `(origin, slot if given)`.
pub(crate) fn split_home(home: &str) -> CliResult<(String, Option<String>)> {
    let bad = || usage("a home is https://host (or https://host/v1/libraries/<slot>)");
    // A home's address is its signed calls' audience (spec §12.3): what is none is refused here,
    // before anything is signed.
    let home = crate::join::home_of(home)?;
    let (scheme, rest) = home.split_once("://").ok_or_else(bad)?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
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

/// Stop when the home at `base` says it can't read a library that asks for `need`: it says what it
/// reads in every answer, and one that doesn't is older. No answer at all is left to what comes next.
fn home_reads(env: &mut Env, base: &str, need: u32) -> CliResult<()> {
    if need == 0 {
        return Ok(());
    }
    let ask = HttpRequest { method: Method::Get, url: format!("{base}/head"), headers: vec![], body: vec![] };
    let Ok(answer) = env.send(&ask) else { return Ok(()) };
    let mut said = answer.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(readers::HEADER));
    match said.next() {
        Some((_, v)) if readers::parse_header(v).0 >= need => Ok(()),
        // Something in front of the home answered, not the home.
        None if matches!(answer.status, 429 | 503) => Err(crate::transport::busy(env.now(), &answer)),
        None if answer.status >= 500 => {
            Err(CliError::refused("unavailable", &crate::words::home_status(answer.status)))
        }
        _ => Err(crate::behind::home_needs_update(base)),
    }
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

/// A library founded to receive another's records.
pub(crate) struct InitialImport<'a> {
    pub declarations: &'a [Value],
    pub copy: bool,
    pub expires: Option<LibraryExpiry>,
    /// The policy it starts with; none is the default one.
    pub policy: Option<Value>,
    /// Ask no home for a place and appoint none: a rehearsal's library, kept only on disk.
    pub homeless: bool,
    /// A file left beside the library's key once the library is whole here, before its home has it.
    pub note: Option<(&'static str, Vec<u8>)>,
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
    found_for_import(env, origin, label, spaces,
        InitialImport { declarations: rows, copy, expires, policy: None, homeless: false, note: None })
}

pub(crate) fn found_for_import(
    env: &mut Env,
    origin: &str,
    label: &str,
    spaces: &[String],
    setup: InitialImport<'_>,
) -> CliResult<Reply> {
    create(env, &[
        "--home".into(), origin.into(), "--label".into(), label.into(),
        "--namespaces".into(), spaces.join(","),
    ], Some(setup))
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
    let (origin, slot) = new_home(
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
    if label.is_empty() || label.len() > 200 || check_label(&label).is_err() {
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
            |r| {
                let namespace = r["namespace"].as_str().unwrap_or_default();
                let had = r["kinds"].as_array().map(Vec::as_slice).unwrap_or_default();
                colophon_core::v05::write::records::NamespaceDeclaration {
                    namespace: namespace.to_owned(),
                    kinds: colophon_core::catalog::caught_up(namespace, had),
                    members: vec![],
                }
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
    let homeless = import.as_ref().is_some_and(|setup| setup.homeless);
    // Who the home serves the history to: the §18 default (members), or anyone, which a
    // person's library needs for its member links to be checked from another library.
    let policy = import.as_ref().and_then(|setup| setup.policy.clone()).or_else(|| {
        (history.is_some() || recovery_delay.is_some()).then(|| {
            let mut p = colophon_core::v05::account::default_policy();
            if let Some(h) = history {
                p["history"] = json!(h);
            }
            if let Some(delay) = recovery_delay {
                p["recoveryDelay"] = json!(delay);
            }
            p
        })
    });
    let account = create_account(&owner_id, &label, initial, policy, now, expires)?;
    let account_id = account.id().as_str().to_string();
    let home = library_url(&origin, slot.as_deref(), &account_id);
    let slot = slot.unwrap_or_else(|| account_id.clone());
    if !homeless {
        // Nothing is kept or sent yet.
        home_reads(env, &home, readers::V1_ASKS)?;
    }

    // 2. The home's place for it, and the home's member request.
    let (home_request, generation) = if homeless {
        (Vec::new(), None)
    } else {
        provision(env, &origin, &slot, &home, &account_id)?
    };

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
        owner.change(env, action)?;
    }
    if !catalog.is_empty() {
        let action = owner.engine.account().begin_add_namespaces(
            &catalog, std::slice::from_ref(&me), fresh()?,
        )?;
        owner.change(env, action)?;
    }

    if import.is_none() {
        appoint_first_home(env, &mut owner, &home_request, &home, deadline.is_some())?;
    }
    let (device_dir, device_member) = make_device(
        env, &mut owner, &account_id, &home, &crate::second_key::device_name(&label),
        &spaces, DEVICE, if copy { deadline.map(|end| end as i64) } else { None }, now,
    )?;

    if import.is_some() {
        if owner.engine.account().import_grant_delay() != 0 {
            return Err(CliError::local("initial import access requires a law without a delay"));
        }
        let importer = if !copy {
            let expiry = deadline.map_or((now.div_euclid(1000) + 7 * 86_400) * 1000, |end| end as i64);
            Some(make_device(
                env, &mut owner, &account_id, &home, "Library combine importer",
                &spaces, COMBINE_IMPORTER, Some(expiry), now,
            )?)
        } else {
            None
        };
        if !homeless {
            appoint_first_home(env, &mut owner, &home_request, &home, deadline.is_some())?;
        }
        // These hold records only an owner's member may write, and so may a kind of the library's own.
        let guarded = declarations.iter()
            .flat_map(|d| &d.kinds)
            .flat_map(|kind| kind["rules"]["writers"].as_object().into_iter().flatten())
            .any(|(_, who)| who.as_array().is_some_and(|who| who.iter().any(|w| w == "controllers")));
        let owned = [names::NAMESPACE, colophon_core::tier::NAMESPACE, colophon_core::catalog::LIBRARY];
        if guarded || spaces.iter().any(|ns| owned.contains(&ns.as_str())) {
            let member = importer.as_ref().map_or(&device_member, |(_, id)| id);
            link_importer(env, &mut owner, member)?;
        }
        let stores = account_stores(owner.engine.account())?;
        Replica::open(&device_dir)?.store(&stores)?;
        if let Some((dir, _)) = importer {
            Replica::open(&dir)?.store(&stores)?;
        }
    }

    // The library is whole here from now on: a run that stops goes on with it, not with another.
    if let Some((name, bytes)) = import.as_ref().and_then(|setup| setup.note.as_ref()) {
        owner.dir.open(false)?.write_atomic(name, bytes)?;
    }

    // 7. The first upload, then the device catches up.
    let upload = !copy && !homeless;
    if upload {
        owner.sync(env)?;
    }
    let (seq, head) = owner.engine.account().head();
    drop(owner);
    if upload {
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
    env: &mut Env,
    owner: &mut Session,
    home_request: &[u8],
    home: &str,
    expiring: bool,
) -> CliResult<()> {
    let evidence = owner.home_evidence(home, home_request)?;
    owner.adopt(env, evidence)?;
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
    let due = waiting_homes(s).map(|w| w.due_ms);
    if let Some(at) = due {
        text.push(format!(
            "A change to the homes waits until {}; `colophon changes` shows it.",
            crate::words::when(at)
        ));
    }
    if let Some(f) = fault {
        text.push(format!(
            "This is what this computer last saw; the homes didn't all answer just now. {}",
            f.detail()
        ));
    }
    crate::commands::Report {
        value: json!({"ok": true, "homes": list, "syncFault": fault.map(ToString::to_string),
                      "waiting": due.is_some(), "dueAt": due.map(format_date)}),
        text: text.join("\n"),
    }
}

/// The one home `target` names: its address (or the start of it, with or without
/// `https://`), its label, or the start of its ID.
fn find_home(
    homes: &[colophon_core::v05::account::HomeInfo],
    target: &str,
) -> CliResult<colophon_core::v05::account::HomeInfo> {
    let bare = |e: &str| {
        e.trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_string()
    };
    let t = bare(target);
    let exact: Vec<_> = homes
        .iter()
        .filter(|h| h.id == target || h.label == shown(target) || h.endpoints.iter().any(|e| bare(e) == t || same_place(e, target)))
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
/// be removed (make another main first), nor the last one. A change of the library's law: when the
/// law holds changes for a while the reply says until when, and `colophon changes` lists it.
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
    let home = find_home(&s.engine.account().homes(), target)?;
    let address = home.endpoints.first().cloned().unwrap_or_else(|| home.id.clone());
    let account = s.engine.account();
    let is_main = account.main_home().as_deref() == Some(home.id.as_str());
    if let Some(w) = waiting_homes(&s) {
        return Err(homes_already_waiting(&w));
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
    let act = if main { "home.main" } else { "home.remove" };
    if o.has("--dry-run") {
        s.foresee(act, &json!({"home": home.id}));
        return Ok(dry_run());
    }
    agree(
        env,
        &mut s,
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
    let done = crate::law::do_act(env, &mut s, act, &json!({"home": home.id}))?;
    if let Some(proposal) = done.proposal {
        return Ok(held(&s, value, &what, &proposal));
    }
    let mut value = value;
    value["changed"] = json!(true);
    Ok(ok(
        value,
        if main {
            format!("{address} is the main home now.")
        } else {
            format!("Removed {address}: it is no longer a home of this library.")
        },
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
    let (origin, slot) = new_home(address)?;
    let (owner, _) = dirs(env, wanted)?;
    let mut s = Session::open(env, owner)?;
    s.sync(env)?;
    let account = s.engine.account().id().as_str().to_string();
    let home = library_url(&origin, slot.as_deref(), &account);
    let slot = slot.unwrap_or_else(|| account.clone());
    let before = s.engine.account().homes();
    if before
        .iter()
        .any(|h| h.endpoints.iter().any(|e| same_place(e, &home)))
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
    if let Some(w) = waiting_homes(&s) {
        return Err(homes_already_waiting(&w));
    }
    home_reads(env, &home, s.engine.library_needs())?;
    let (request, _) = provision(env, &origin, &slot, &home, &account)?;
    let done = crate::law::add_home(env, &mut s, &home, &request)?;
    if let Some(proposal) = done.proposal {
        let what = format!("{home} becomes a home of library {account}");
        return Ok(held(&s, json!({"ok": true, "home": home}), &what, &proposal));
    }
    Ok(ok(
        json!({"ok": true, "home": home, "homes": s.engine.account().homes().len()}),
        format!("{home} is a home of library {account} now."),
    ))
}

/// A change to this library's homes that the law still holds. (One at a time is enough: a
/// second would only wait as long.)
fn waiting_homes(s: &Session) -> Option<WaitingLaw> {
    s.engine.account().law_waiting().into_iter().find(|w| w.homes)
}

fn homes_already_waiting(waiting: &WaitingLaw) -> CliError {
    CliError::refused(
        "pending",
        &format!(
            "another change to the homes is waiting (it can take effect at {}): finish it then with \
             `colophon law enact {}`, or call it off with `colophon law cancel`, then run this again",
            crate::words::when(waiting.due_ms),
            waiting.id
        ),
    )
}

/// A device member for this machine with write on `spaces`, let in by the library's key and
/// kept in `<root>/<account>/<dir_name>` with what the key's replica holds.
#[allow(clippy::too_many_arguments)]
pub(crate) fn make_device(
    env: &mut Env,
    owner: &mut Session,
    account_id: &str,
    home: &str,
    label: &str,
    spaces: &[String],
    dir_name: &str,
    import_expiry: Option<i64>,
    now: i64,
) -> CliResult<(MemberDir, String)> {
    let dir = MemberDir::new(&env.root, account_id, dir_name)?;
    prepare_device(owner, &dir, home, label, spaces, import_expiry, now)?;
    let file = MemberFile::load(&dir)?;
    approve_request(env, owner, &file.request_bytes()?, file.terms.clone())?;
    let member = file.member.clone();
    finish_device(env, owner, &dir, file)?;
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

/// Endorse this member's writes to controller-only records (display names, tiers) under the
/// library's ordinary control rule. The waiting change's ID when the law holds it.
pub(crate) fn link_importer(env: &mut Env, owner: &mut Session, member: &str) -> CliResult<Option<String>> {
    let account = owner.engine.account();
    let proof = account.begin_member_link_proof(
        account.id().as_str(), member, owner.member.home.trim_end_matches('/'),
    )?;
    let bytes = owner.sign_artifact(proof)?;
    let proof = strict_parse(&bytes)?;
    owner.act_by_law(env, "member.link", &json!({"proof": proof}))
}

/// Give an admitted importer the epoch shares its grant did not carry.
pub(crate) fn share_import_epochs(env: &mut Env, owner: &mut Session, member: &str) -> CliResult<bool> {
    if !owner.engine.account().owed_shares().iter().any(|owed| owed.member == member) {
        return Ok(false);
    }
    let action = owner.engine.account().begin_renew_shares(
        member,
        &[owner.id().to_owned()],
        fresh()?,
    )?;
    owner.change(env, action)?;
    Ok(true)
}

/// Seed the new device from the owner before the library has synced.
fn finish_device(env: &mut Env, owner: &mut Session, dir: &MemberDir, mut file: MemberFile) -> CliResult<()> {
    let _held = lock(dir)?;
    if file.terms["import"] == true {
        share_import_epochs(env, owner, &file.member)?;
    }
    Replica::open(dir)?.store(&account_stores(owner.engine.account())?)?;
    file.joined = true;
    file.store(dir)
}

/// Let `request` in with `terms`, as the library's key. The request was read from the
/// requester's own output: this machine's stand-in for scanning it (§9.1). Under a law with a
/// delay the change waits: the answer is the waiting change's ID (see [`held`]).
pub(crate) fn approve_request(
    env: &mut Env,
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
    // A member comes in by a change of law: one entry carries the grant that says the key
    // belongs, its request, its terms and the epochs sealed to it. It spends the pairing.
    let me = [owner.id().to_owned()];
    let evidence = account.begin_approve(request, terms, &me, fresh()?, pairing)?;
    owner.adopt_or_wait(env, evidence)
}

/// A change the library's law holds for its delay, for a person and a script: when it can take
/// effect, the one command that then finishes it, and how to call it off before then. `what`
/// names the change ("letting \"Sam's iPhone\" in"). `value` gains `held`, `proposal` and `dueAt`.
pub(crate) fn held(s: &Session, mut value: Value, what: &str, proposal: &str) -> Reply {
    let waiting = s.engine.account().law_waiting().into_iter().find(|w| w.id == proposal);
    let due = waiting.as_ref().map(|w| w.due_ms);
    value["held"] = json!(true);
    value["proposal"] = json!(proposal);
    value["dueAt"] = json!(due.map(format_date));
    // Until the home recorded the change, that is the earliest it can be.
    value["recorded"] = json!(waiting.as_ref().is_some_and(|w| w.recorded));
    let (wait, after) = match due.map(crate::words::when) {
        // The wait counts from when the home recorded the change, a little after it was signed.
        Some(when) if waiting.is_some_and(|w| !w.recorded) => (
            format!("Waiting until {when} or shortly after"),
            format!("Soon after {when}"),
        ),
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
    let home = &crate::join::home_of(home)?;
    let label = o
        .get("--label")
        .ok_or_else(|| usage("request needs --label <what the person sees>"))?;
    if label.is_empty() || label.len() > 200 || check_label(label).is_err() {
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
            "Its check: {}. Whoever lets this in should see the same one.",
            value["check"].as_str().unwrap_or_default()
        ));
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
/// Whether two ends are the same: no end is the last one, and the library's rules count in whole
/// seconds.
fn same_end(a: Option<i64>, b: Option<i64>) -> bool {
    a.unwrap_or(LAST_MS).abs_diff(b.unwrap_or(LAST_MS)) < 1_000
}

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

/// What to let in, from what was asked: never wider. With no option that names access, the
/// records as asked and no service. Once `--service` or a namespace option names something, only
/// what is named: a service alone brings no records. Of the namespaces named, each at the highest level named for it that the request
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
    let narrowing = read.is_some() || propose.is_some() || write.is_some() || services.is_some();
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
            .find(|s| s["audience"] == audience)
            .ok_or_else(|| {
                usage(format!(
                    "--service {audience}: the request did not ask to sign for it, and letting in never widens it"
                ))
            })?;
        let within = |p: &Value| {
            asked["purposes"].as_array().is_some_and(|a| a.iter().any(|x| x == "*" || x == p))
        };
        let purposes = allowed["purposes"].as_array().cloned().unwrap_or_default();
        if let Some(p) = purposes.iter().find(|p| !within(p)) {
            return Err(usage(format!(
                "--purposes {}: the request did not ask for that at {audience}, and letting in never widens it",
                p.as_str().unwrap_or_default()
            )));
        }
        granted_services.push(json!({"audience": audience, "purposes": purposes}));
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

/// What a request asked for that the access given leaves out, in words: a service or a part not
/// given, and what is less than was asked in one that is. A request's services are given only when
/// `--service` names them, and its records beside a service only when they are named too.
fn left_out(asked: &Value, given: &Value) -> Vec<String> {
    let rows = |terms: &Value, list: &str| terms[list].as_array().cloned().unwrap_or_default();
    let mut out = Vec::new();
    let given_services = rows(given, "services");
    for s in rows(asked, "services") {
        let audience = s["audience"].as_str().unwrap_or_default();
        let got = given_services.iter().find(|g| g["audience"] == audience).map(|g| rows(g, "purposes"));
        let purposes = rows(&s, "purposes");
        let missing: Vec<&str> = purposes
            .iter()
            .filter(|p| got.as_ref().is_none_or(|got| !got.contains(p)))
            .filter_map(Value::as_str)
            .collect();
        match got {
            None => out.push(format!(
                "signing for {audience} (add --service {audience} --purposes {} to give it)",
                missing.join(",")
            )),
            Some(_) if missing.contains(&"*") => out.push(format!("every other purpose at {audience}")),
            Some(_) if !missing.is_empty() => out.push(format!("{} at {audience}", missing.join(", "))),
            Some(_) => {}
        }
    }
    let sessions = |terms: &Value| terms["depth"].as_u64().is_some_and(|d| d > 0);
    if sessions(asked) && !given_services.is_empty() && !sessions(given) {
        out.push("starting its own short sessions there".into());
    }
    let given_records = rows(given, "records");
    for e in rows(asked, "records") {
        let ns = e["namespace"].as_str().unwrap_or_default();
        let level = e["access"].as_str().unwrap_or("read");
        let less = match given_records.iter().find(|g| g["namespace"] == ns) {
            Some(g) => g["access"].as_str().and_then(rank) < rank(level),
            None => true,
        };
        if less {
            out.push(format!("{level} in {} (add --{level} {ns} to give it)", crate::words::part(ns)));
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

    let review = o.get("--review");
    if o.yes() != review.is_some()
        || (o.yes() && o.has("--dry-run"))
        || o.has("--no-sessions")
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
    let admission = |s: &Session| {
        s.engine
            .members()
            .into_iter()
            .find(|m| m.member.id == info.member)
    };
    let existing = admission(&owner);
    let pending = account.pending_combine_import(&info.raw);
    let delay = account.import_grant_delay();
    let seconds = delay + 7 * 86_400;
    let mut result = json!({
        "account": owner.dir.account, "owner": owner.id(), "writer": writer_id,
        "member": info.member, "label": info.label, "records": records, "import": true,
        "delaySeconds": delay, "durationSeconds": seconds,
        "pending": pending.as_ref().map(|p| &p.id),
        "dueMs": pending.as_ref().map(|p| p.due_ms),
        "expiresMs": existing.as_ref().and_then(|m| m.expires_ms),
    });
    let subject = json!([digest(&info.raw), account.head(), writer_head, writer_id]);
    if !crate::combine::reviewed("approve-import", subject, &mut result, review)? {
        if o.has("--dry-run") && existing.is_none() && pending.is_none() {
            let mut terms = info.terms.clone();
            terms["import"] = json!(true);
            terms["expires"] = json!(format_date((env.now() / 1000 + seconds as i64) * 1000));
            owner.foresee("member.add", &json!({"request": STANDARD.encode(&info.raw), "terms": terms}));
        }
        return Ok(Reply {
            value: result,
            text: None,
            exit: 0,
        });
    }
    if existing.is_none() && pending.is_none() {
        let mut terms = info.terms.clone();
        terms["import"] = json!(true);
        terms["expires"] = json!(format_date((env.now() / 1000 + seconds as i64) * 1000));
        approve_request(env, &mut owner, &info.raw, terms)?;
        owner.sync_required(env)?;
    } else if let Some(waiting) = pending.filter(|w| w.due_ms <= env.now()) {
        let mut done = crate::law::Done::default();
        owner.enact(env, &waiting.id, &mut done)?;
        owner.sync_required(env)?;
    }
    let member = admission(&owner);
    if let Some(m) = &member {
        if m.member.kind != colophon_core::model::MemberKind::Device
            || m.member.revoked_at.is_some()
            || m.expires_ms.is_none_or(|end| end <= env.now())
            || !m
                .member
                .grant
                .as_ref()
                .is_some_and(|g| g.import == Some(true))
            || m.writable.len() != records.len()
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
    if member.is_none() {
        let waiting = owner.engine.account().pending_combine_import(&info.raw);
        return Ok(Reply {
            value: json!({"ok": false, "reason": "importPending", "dueMs": waiting.map(|w| w.due_ms),
                "detail": "Review the same import request again after the waiting period."}),
            text: None,
            exit: crate::error::EXIT_REFUSED,
        });
    }
    if share_import_epochs(env, &mut owner, &info.member)? {
        owner.sync_required(env)?;
    }
    Ok(Reply {
        value: json!({"ok": true, "member": info.member, "import": true,
            "expiresMs": member.and_then(|m| m.expires_ms)}),
        text: None,
        exit: 0,
    })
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
/// on it), then approves the phone's temporary importer as `--import-for <device>` does.
fn approve_bring_in(
    env: &mut Env,
    wanted: Option<&str>,
    o: &Opts,
    request: &str,
    device: &str,
) -> CliResult<Reply> {
    let raw = read_request_line(request)?;
    let info = crate::requests::read(&raw)?;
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
    if o.pairs.iter().any(|(k, _)| k != "--review") || o.has("--no-sessions") || (o.yes() && o.has("--dry-run")) {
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
    // The confirmation syncs. Preview the state it will see: sync first, unless this is only a dry run.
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
        if first.value["delaySeconds"] == json!(0) {
            "This takes effect now."
        } else {
            "It takes effect after the library's waiting period."
        }
    ));
    if o.has("--dry-run") {
        return Ok(dry_run());
    }
    ask(env, o.yes(), "Let it bring them in? [y/N] ", "nothing changed")?;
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
    // The person decided at this head; only the declarations below may follow it.
    let mut seen = owner.engine.account().head();
    if !missing.is_empty() {
        let declarations: Vec<_> = missing.iter().map(|n| n.declaration()).collect();
        let action = owner
            .engine
            .account()
            .begin_add_namespaces(&declarations, std::slice::from_ref(&me), fresh()?)?;
        // Publish first: another program on this library may declare the catalog at the same
        // seq. Only the entry the home takes is saved here; a lost race saves nothing.
        let stores = owner.stage_action(action)?;
        seen = owner.engine.account().head();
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
    let done = crate::law::do_act_seen(
        env,
        owner,
        "member.access",
        &json!({"member": device, "records": records}),
        &seen,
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
            "--check",
        ],
        &["--yes", "-y", "--dry-run", "--no-sessions"],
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

/// Whether a person typed this check: case, spaces and hyphens don't count.
fn same_check(given: &str, check: &str) -> bool {
    let plain = |s: &str| -> String {
        s.chars().filter(|c| !c.is_whitespace() && *c != '-').map(|c| c.to_ascii_uppercase()).collect()
    };
    plain(given) == plain(check)
}

fn check_differs() -> CliError {
    CliError::refused(
        "checkDiffers",
        "that isn't the check of this request, so it may not be the one your device made. \
         Nobody was let in. Read the check again on the device that asks; if it still differs, \
         use the line that device shows instead",
    )
}

fn needs_check() -> CliError {
    usage(
        "nothing changed: this request came through the library's home, so it needs the check the \
         asking device shows. Pass it with --check \"XXXX XXXX XXXX\", or approve the line the device shows",
    )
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
            "--check",
        ],
        &["--yes", "-y", "--dry-run", "--no-sessions"],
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
    let carried = colophon_core::v05::ids::is_key_id(line);
    let (raw, reads) = if carried {
        let mut s = requests_session(env, wanted)?;
        crate::requests::request_of(env, &mut s, line)?
    } else {
        (read_request_line(line)?, None)
    };
    let info = crate::requests::read(&raw)?;
    let check = check_of_request(&raw)
        .map_err(|e| CliError::refused("malformed", &format!("that request: {e:?}")))?;
    if o.get("--check").is_some_and(|given| !same_check(given, &check)) {
        return Err(check_differs());
    }
    // The home chose which request answers an ID, so a person compares it with the device.
    let unchecked = carried && o.get("--check").is_none();
    if unchecked && o.get("--import-for").is_some() {
        return Err(needs_check());
    }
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
    // The signature is over the library the request names, so it says nothing of any other. Said
    // before anyone is asked, and by a dry run too.
    let library = colophon_core::v05::members::Request::parse(&raw, false)
        .map_err(|e| CliError::refused("malformed", &format!("that request: {e}")))?
        .account;
    if library.as_str() != owner.account {
        return Err(CliError::refused(
            "outOfScope",
            &format!(
                "that request is for another library, {}…, and this key is for {}…. Nobody was let in. \
                 Approve it with the other library's key, or have the device ask for this library",
                &library.as_str()[..12],
                &owner.account[..owner.account.len().min(12)]
            ),
        ));
    }
    let mut s = Session::open(env, owner)?;
    s.sync(env)?;
    let now = s.engine.account().now_ms();
    // A key that is in the library keeps its place there, also past its end: a new request can't let it in twice.
    if let Some(m) = s.engine.members().into_iter().find(|m| m.member.id == info.member && m.member.revoked_at.is_none()) {
        let label = crate::words::name(&m.member.label);
        let (state, next) = match m.expires_ms.filter(|end| *end < now) {
            Some(end) => (format!("its access ended {}", crate::words::when(end)), "Give it a later end"),
            None => ("its access has not ended".to_string(), "Change what it may do or when that ends"),
        };
        return Err(CliError::refused(
            "conflict",
            &format!(
                "\"{label}\" is already in the library, and {state}. {next} with `colophon access {} --until 30d`, \
                 then run `colophon sync` where it runs. It needs no new request",
                &m.member.id[..m.member.id.len().min(16)]
            ),
        ));
    }
    // A key that holds only an approver's grant gives no more than the grant says.
    let limits = crate::second_key::approver_grant(s.engine.account(), s.id());
    let (expires_ms, unending) = approval_end(&info.kind, &info.terms, o.get("--expires"), limits.as_ref(), now)?;
    let allowed = service_terms(o.get("--service"), o.get("--purposes"))?;
    let mut terms = approval_terms(
        &info.terms,
        o.list("--read")?,
        o.list("--propose")?,
        o.list("--write")?,
        expires_ms,
        allowed.as_ref(),
    )?;
    if o.has("--no-sessions") {
        if let Some(terms) = terms.as_object_mut() {
            terms.remove("depth");
        }
    }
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
        "Its check: {check}\n“{}” ({kind}) asks to {}.",
        crate::words::name(&info.label),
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
    // A library without a place for a device's own notes gives them once it has one.
    let out = left_out(&drop_undeclared_device_notes(info.terms.clone(), &declared), &terms);
    if !out.is_empty() {
        preview.push_str(&format!("\n  Not giving: {}.", out.join("; ")));
    }
    if unending {
        preview.push_str("\n  This has no end: it lasts until you `colophon revoke` it.");
    }
    preview.push_str(&format!("\n  Its key: {}", info.member));
    if carried {
        preview.push_str(
            "\n  This request came through the library's home. Let it in only if the device that asks shows the same check.",
        );
    }
    if let Some(words) = crate::behind::newcomer_words(s.engine.library_needs(), reads) {
        preview.push_str(&format!("\n  {words}"));
    }
    env.say(&preview);
    if o.has("--dry-run") {
        s.foresee("member.add", &json!({"request": STANDARD.encode(&raw), "terms": terms}));
        return Ok(dry_run());
    }
    if unchecked && (o.yes() || env.confirm.is_none()) {
        return Err(needs_check());
    }
    // A line that was sent or pasted can be another's too, so a person is asked about the check for either.
    let question = if o.get("--check").is_none() {
        format!("Does the device show {check}, and do you want to let it in? [y/N] ")
    } else {
        "Let it in? [y/N] ".to_string()
    };
    agree(env, &mut s, o.yes(), &question, "not let in")?;
    let waiting = approve_request(env, &mut s, &raw, terms.clone())?;
    s.sync(env)?;
    if let Some(id) = waiting {
        let value = json!({"ok": true, "label": info.label, "role": info.kind, "granted": terms,
                           "asked": info.terms, "notGiven": out});
        return Ok(held(&s, value, &format!("letting \"{}\" in", info.label), &id));
    }
    let mut text = format!("Let \"{}\" in, to {}.", info.label, describe(&terms));
    if !out.is_empty() {
        text.push_str(&format!("\nIt asked for more and did not get it: {}.", out.join("; ")));
    }
    Ok(ok(
        json!({"ok": true, "approved": info.member, "label": info.label, "role": info.kind,
               "granted": terms, "asked": info.terms, "notGiven": out}),
        text,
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
pub(crate) fn namespace_add(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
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
            let mut kinds: Vec<Value> = match crate::args::parse_json(&text) {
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
    add_part(env, wanted, name, kinds)
}

/// Adds a part with these kinds, or with its own where none are given, and lets this computer's device change it.
pub(crate) fn add_part(env: &mut Env, wanted: Option<&str>, name: &String, kinds: Option<Vec<Value>>) -> CliResult<Reply> {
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
    let catalog = colophon_core::catalog::namespace(name);
    let kinds = match (found, kinds) {
        (Some(d), Some(k)) if d["kinds"] != Value::Array(k.clone()) => {
            return Err(CliError::refused(
                "conflict",
                "the library already keeps that part with other kinds: change one with `kinds update`",
            ))
        }
        (Some(d), _) => d["kinds"].as_array().cloned().unwrap_or_default(),
        (None, None) if crate::modules().module(name).is_none() && catalog.is_none() => {
            return Err(usage(format!(
                "this library doesn't keep {} yet, and this program has no built-in kinds for it: pass --kinds <file> with its kind documents",
                crate::words::part(name)
            )))
        }
        // A built-in namespace is declared with no kind documents: its module is the kinds. A
        // catalog namespace brings its own.
        (None, kinds) => {
            let kinds = kinds.or_else(|| catalog.map(|n| n.kinds())).unwrap_or_default();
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
            owner.change(env, action)?;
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

pub(crate) fn acting(env: &mut Env, wanted: Option<&str>) -> CliResult<Session> {
    let mut s = crate::join::open(env, crate::dir::select_member(&env.root, wanted)?)?;
    s.sync(env)?;
    Ok(s)
}

/// Write one display name to `library.names`, keeping the others.
pub(crate) fn write_name(s: &mut Session, id: &str, name: &str) -> CliResult<()> {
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
    labels.insert(id.to_owned(), json!(name));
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
    Ok(())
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
    write_name(&mut s, id, &name)?;
    let published = match s.publish(env) {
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
        crate::args::parse_json(payload).map_err(|e| usage(format!("the payload is a JSON object: {e}")))?;
    write_one(env, wanted, ns, kind, payload, o.has("--propose"))
}

/// Write one record as the acting member, at `write`, or at `propose` for the keeper to accept.
fn write_one(
    env: &mut Env,
    wanted: Option<&str>,
    ns: &str,
    kind: &str,
    payload: Value,
    propose: bool,
) -> CliResult<Reply> {
    let level = if propose {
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
    let stored = s.act(action)?;
    // `…/<clock>-<operation>.json`
    let name = stored.last().and_then(|(path, _)| path.strip_suffix(".json"));
    let operation = name.and_then(|name| name.rsplit_once('-')).map_or("", |(_, id)| id);
    let value = json!({"ok": true, "namespace": ns, "kind": kind, "operation": operation});
    let reply = publish_write(env, &mut s, value);
    let mut reply = accepted(env, &mut s, reply, ns, kind, operation);
    if reply.value["ok"] == false {
        return Ok(reply);
    }
    let suffix = if reply.value["published"] == true {
        ""
    } else {
        " (not yet published)"
    };
    reply.text = Some(format!("Wrote {kind} in {ns}{suffix}."));
    Ok(reply)
}

const SUGGEST_USAGE: &str = "books suggest --title <t> --author <a> --from <namespace>:<record id> \
     --label <label> [--url <url>] [--from-kind <kind>] [--isbn <i>] [--id <book id>] [--propose] [--dry-run]";

/// `books suggest`: add a book to `reading.books` as a candidate the person has not decided on,
/// saying which record suggested it (an episode in `listening.podcasts`, an item in
/// `reading.saved`). It is an `addBook` with `suggestedBy`; its plan stays `unplanned` until the
/// person keeps it (`setPlan` wantToRead) or dismisses it (`deleteBook`). Without `--id` the
/// book's ID comes from the source and the title, so suggesting the same book from the same
/// record twice adds it once.
fn suggest_book(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    use sha2::{Digest, Sha256};
    let o = Opts::parse(
        rest,
        &["--title", "--author", "--from", "--from-kind", "--label", "--url", "--isbn", "--id"],
        &["--propose", "--dry-run"],
    )?;
    if !o.positionals.is_empty() {
        return Err(usage(SUGGEST_USAGE));
    }
    let need = |k: &str| {
        o.get(k)
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| usage(format!("{k} is needed: {SUGGEST_USAGE}")))
    };
    let (title, author, from, label) = (need("--title")?, need("--author")?, need("--from")?, need("--label")?);
    let (namespace, record) = from
        .split_once(':')
        .filter(|(n, r)| valid_namespace(n) && !r.is_empty())
        .ok_or_else(|| usage("--from is <namespace>:<record id>, e.g. listening.podcasts:<episode id>"))?;
    let kind = match (o.get("--from-kind"), namespace) {
        (Some(k), _) => k,
        (None, "listening.podcasts") => "episode",
        (None, "reading.saved") => "item",
        (None, _) => return Err(usage("--from-kind <kind> is needed for that namespace")),
    };
    let mut suggested = json!({"ref": {"namespace": namespace, "kind": kind, "id": record}, "label": label});
    if let Some(url) = o.get("--url") {
        suggested["url"] = json!(url);
    }
    let id = match o.get("--id") {
        Some(id) => id.to_owned(),
        None => {
            let key = format!("{namespace}\n{record}\n{}\n{}", title.trim().to_lowercase(), author.trim().to_lowercase());
            let hash: String = Sha256::digest(key.as_bytes()).iter().take(12).map(|b| format!("{b:02x}")).collect();
            format!("suggested-{hash}")
        }
    };
    let mut payload = json!({"id": id, "title": title, "creator": author, "suggestedBy": suggested});
    if let Some(isbn) = o.get("--isbn") {
        payload["isbn"] = json!(isbn);
    }
    if !colophon_books::validate_new("addBook", &payload) {
        return Err(usage("that suggestion is not a valid book: check the label (at most 1024 characters) and the url (http or https)"));
    }
    if o.has("--dry-run") {
        let text = format!("Would suggest \"{title}\" ({id}), suggested by {label}. Nothing was written.");
        return Ok(ok(json!({"ok": true, "dryRun": true, "kind": "addBook", "payload": payload}), text));
    }
    let mut reply = write_one(env, wanted, "reading.books", "addBook", payload, o.has("--propose"))?;
    if reply.value["ok"] == false {
        return Ok(reply);
    }
    reply.value["id"] = json!(id);
    let suffix = if reply.value["published"] == true { "" } else { " (not yet published)" };
    reply.text = Some(format!("Suggested \"{title}\" ({id}), suggested by {label}{suffix}."));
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
    let result = paced(env, |env| s.publish(env).map(|_| ()));
    crate::commands::publication_result(env, value, result)
}

/// Run `step`, waiting out a home that asks to wait, up to [`PACED_TOTAL_S`] in all.
pub(crate) fn paced(env: &mut Env, mut step: impl FnMut(&mut Env) -> CliResult<()>) -> CliResult<()> {
    let mut waited = 0;
    loop {
        match step(env) {
            Err(CliError::Transport { retry_after: Some(secs), .. })
                if secs > 0 && secs <= PACED_WAIT_S && waited + secs <= PACED_TOTAL_S =>
            {
                env.say(&format!("The library's home asked to wait {secs} s; waiting, then going on."));
                (env.sleep)(secs * 1_000);
                waited += secs;
            }
            result => return result,
        }
    }
}

fn read_namespace(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &[], &[])?;
    let s = acting(env, wanted)?;
    let value = match o.positionals.as_slice() {
        [ns] => {
            readable(s.engine.view(ns)?)?
        }
        [ns, query] | [ns, query, _] => {
            let args: Value = match o.positionals.get(2) {
                Some(a) => crate::args::parse_json(a)
                    .map_err(|e| usage(format!("the query's input is a JSON object: {e}")))?,
                None => json!({}),
            };
            readable(s.engine.query(ns, query, args)?)?
        }
        _ => return Err(usage("read <namespace> [<query> [<json>]]")),
    };
    let text = serde_json::to_string_pretty(&value).unwrap_or_default();
    Ok(ok(value, text))
}

/// What a read answers. When there is no answer, the command fails with the reason the core gave
/// (`notGranted`, `notReadable`, `revoked`, `expired`) and never prints it with exit code 0.
fn readable<T: serde::Serialize>(answer: Outcome<T>) -> CliResult<Value> {
    if let Outcome::Failure { reason, detail, .. } = &answer {
        return Err(CliError::refused(reason, detail));
    }
    serde_json::to_value(answer).map_err(|e| CliError::local(e.to_string()))
}

// ---------------------------------------------------------------------------------------------
// sign

fn sign(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--audience", "--purpose", "--args", "--session"], &["--touch"])?;
    no_more(&o.positionals)?;
    let audience = o
        .get("--audience")
        .ok_or_else(|| usage("sign needs --audience"))?;
    let purpose = o
        .get("--purpose")
        .ok_or_else(|| usage("sign needs --purpose"))?;
    let args: Value = match o.get("--args") {
        Some(a) => crate::args::parse_json(a).map_err(|e| usage(format!("--args is a JSON object: {e}")))?,
        None => json!({}),
    };
    if !args.is_object() {
        return Err(usage("--args is a JSON object"));
    }
    if o.has("--touch") {
        if o.get("--session").is_some() {
            return Err(usage("a session's key signs by itself: choose --touch or --session"));
        }
        let s = acting(env, wanted)?;
        return crate::touch::sign(env, s, audience, purpose, args);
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
    let o = Opts::parse(rest, &["--audience", "--purpose", "--key"], &["--touch"])?;
    let ([call], Some(audience), Some(purpose)) =
        (o.positionals.as_slice(), o.get("--audience"), o.get("--purpose"))
    else {
        return Err(usage("check <the signed call> --audience <a> --purpose <p> [--touch [--key <id>[,<id>]]]"));
    };
    let keys: Vec<String> = o.get("--key").into_iter().flat_map(|ids| ids.split(',')).map(|id| id.trim().to_owned()).collect();
    if !keys.is_empty() && !o.has("--touch") {
        return Err(usage("--key goes with --touch"));
    }
    if !keys.iter().all(|id| colophon_core::v05::encoding::is_lower_hex(id, 32)) {
        return Err(usage("--key is the whole ID of a key: `colophon --json keys` shows it"));
    }
    let s = crate::join::open(env, crate::dir::select_member(&env.root, wanted)?)?;
    crate::sessions::check(env, s, call, audience, purpose, o.has("--touch").then_some(keys.as_slice()))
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
                .filter(|m| m.member.id == t || m.member.id.starts_with(t) || shown(&m.member.label) == shown(t))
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
    s.publish(env)?;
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
            shown(m["fromLabel"].as_str().unwrap_or("?")),
            crate::words::set_in(m["text"].as_str().unwrap_or(""))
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
            println!("{}", crate::words::json(&m));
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

/// Who follows the library, as its homes noted it. Empty when no home keeps that.
struct Seen(Vec<colophon_core::v05::readers::Reader>);

impl Seen {
    fn of(s: &Session) -> Self {
        Seen(s.engine.readers())
    }

    /// Add what is known of the key or member `id` to its row and its line: per app, when it was
    /// last seen and whether it still follows. One that is merely away has only its date.
    fn add(&self, id: &str, row: &mut Value, line: &mut String) {
        use colophon_core::v05::readers::Follows;
        let mine: Vec<_> = self.0.iter().filter(|r| r.id == id).collect();
        if mine.is_empty() {
            return;
        }
        for r in &mine {
            line.push_str(&format!(", last seen {}", crate::words::when(r.last_ms)));
            if let Some(app) = crate::behind::app_words(&r.app, &r.version) {
                line.push_str(&format!(" ({app})"));
            }
            let since = r.since_ms.map_or(String::new(), |at| format!(" since {}", crate::words::day(at)));
            match r.follows {
                Follows::Stuck => line.push_str(&match r.since_ms {
                    Some(at) => format!(", stopped following on {}", crate::words::day(at)),
                    None => ", stopped following".into(),
                }),
                Follows::NeedsUpdate => line.push_str(&format!(", needs a newer version{since}")),
                Follows::Current | Follows::Away => {}
            }
        }
        row["seen"] = mine
            .iter()
            .map(|r| {
                json!({"app": r.app, "version": r.version, "lastSeenAt": format_date(r.last_ms),
                       "follows": r.follows, "since": r.since_ms.map(format_date)})
            })
            .collect();
    }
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
    let seen = Seen::of(&s);
    for (i, m) in list.iter().enumerate() {
        seen.add(&m.member.id, &mut value[i], &mut lines[i]);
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
    let document: Value = match crate::args::parse_json(&text) {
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
    s.change(env, action)?;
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
pub(crate) fn member_link(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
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
            let done = crate::law::do_act(env, &mut s, "member.link", &json!({"proof": proof}))?;
            if let Some(proposal) = done.proposal {
                let what = format!("\"{}\" is linked to a person", named.member.label);
                return Ok(held(&s, json!({"ok": true, "member": named.member.id}), &what, &proposal));
            }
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
    // A proof under this library's own key marks a device of its owner (it may write what only
    // controllers write), not another person's: the history already here admitted it.
    if MemberLink::parse(&proof).is_ok_and(|l| l.person.as_str() == s.member.account) {
        return Ok(None);
    }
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
pub(crate) fn member_with_access(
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
            .filter(|m| m.member.id.starts_with(target) || shown(&m.member.label) == shown(target))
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

/// The reading level that takes an end by whoever let the member in (docs/older-builds.md).
const ENDS_OWN: u32 = 10;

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
    let any = account.keys_may("member.remove", &me)?;
    let own = !any && account.may_end_own(&m.member.id, &me)?;
    // Whoever lets others in only by a grant, whatever its name, starts no change of law here.
    let (id, world) = account.law_world();
    let approves = world.accounts.get(&id).is_some_and(|law| {
        let lets_in = |g: &colophon_law::Grant| g.pass_on && g.acts.iter().any(|act| act == "member.add") && g.holder.keys().contains(&me[0]);
        !law.amend.keys().contains(&me[0]) && law.grants.iter().any(lets_in)
    });
    if !any && !own && approves {
        return Err(CliError::refused(
            "notGranted",
            &format!(
                "this key may end only access it gave itself, and only while that is all the other key has. \
                 An owner of the library can end \"{}\"",
                m.member.label
            ),
        ));
    }
    if own && !s.engine.every_app_reads(ENDS_OWN) {
        eprintln!(
            "Every home, app and command that follows this library needs this version first: an older one takes no \
             such change, and stops following the library without a word."
        );
    }
    let done = if own || (any && crate::cosign::together(account)) {
        // Owners decide together who comes in; each may end a member's access alone. So may a
        // limited approver, for whom it let in.
        let seen = account.head();
        let evidence = crate::law::send_last_positions(env, &mut s, Some(&seen), |s| {
            Ok(s.engine.account().begin_end_member(&m.member.id, &me)?)
        })?;
        s.adopt(env, evidence)?;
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
    // What the key holds together with others is theirs too, so ending it alone leaves that.
    let (id, world) = s.engine.account().law_world();
    let shared: Vec<&str> = world.accounts.get(&id).map_or_else(Vec::new, |law| {
        let holds = |g: &&colophon_law::Grant| g.holder.keys().contains(&m.member.id);
        law.grants.iter().filter(holds).map(|g| g.id.as_str()).collect()
    });
    let mut text = format!("Removed \"{}\": its access has ended.", m.member.label);
    if own && !m.readable.is_empty() {
        text.push_str("\nWhat it read keeps its key until an owner's next `colophon sync`.");
    }
    if !shared.is_empty() {
        text.push_str(&format!(
            "\nIts key is still named in what it holds together with others: {}. Taking it out changes the \
             library's rules: `colophon law do device.remove '{}'`.",
            crate::words::and_list(&shared.iter().map(|g| format!("\"{g}\"")).collect::<Vec<_>>()),
            json!({"key": m.member.id}),
        ));
    }
    Ok(ok(
        json!({"ok": true, "revoked": m.member.id, "label": m.member.label, "sharedGrants": shared}),
        text,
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

/// An epoch of a part of the library: its namespace and number.
type Epoch = (String, u64);

/// `notes:2001`: the epoch `--from` names.
fn epoch_named(text: &str) -> CliResult<Epoch> {
    text.split_once(':')
        .filter(|(ns, _)| valid_namespace(ns))
        .and_then(|(ns, no)| Some((ns.to_owned(), no.parse::<u64>().ok().filter(|no| *no > 0)?)))
        .ok_or_else(|| usage("--from is a part and the number of its key, as notes:2001"))
}

/// The epochs from `from` on, sorted by namespace and number, in parts as long as those given.
fn epochs_from(parts: Vec<Vec<Epoch>>, from: Option<&Epoch>) -> Vec<Vec<Epoch>> {
    let most = parts.iter().map(Vec::len).max().unwrap_or(1).max(1);
    let epochs: std::collections::BTreeSet<Epoch> = parts.into_iter().flatten().collect();
    let left: Vec<Epoch> = epochs.into_iter().filter(|e| from.is_none_or(|from| e >= from)).collect();
    left.chunks(most).map(<[_]>::to_vec).collect()
}

/// Why giving the keys stopped at this epoch, and how to go on. `unsent` is the failure of the sync that
/// would have sent the ones before it.
fn stopped_at(why: CliError, (ns, no): &Epoch, unsent: Option<&CliError>) -> CliError {
    why.with_detail(|d| {
        let mut text = format!("{d}. Go on from here with --share-again --from {ns}:{no}");
        if let Some(e) = unsent {
            text.push_str(&format!(
                ". The keys before that are saved here but may not be sent yet: {}",
                e.detail()
            ));
        }
        text
    })
}

/// `access <who> --share-again [--from <part>:<number>]`: the library's keys once more, for a
/// member that was given a wrong one. What it may do stays as it is, so there is nothing to agree
/// to. Where a day's limit stops them, the next day goes on from the key it names.
fn share_again(env: &mut Env, wanted: Option<&str>, o: &Opts, target: &str) -> CliResult<Reply> {
    let from = o.get("--from").map(epoch_named).transpose()?;
    let (owner, _) = dirs(env, wanted)?;
    let mut s = Session::open(env, owner)?;
    s.sync_required(env)?;
    let m = member_with_access(&s, target)?;
    let (id, label) = (m.member.id.clone(), m.member.label.clone());
    let parts = epochs_from(s.engine.account().shares_again(&id)?, from.as_ref());
    if parts.is_empty() {
        return Err(usage("--from is past the last key there is to give"));
    }
    if o.has("--dry-run") {
        return Ok(dry_run());
    }
    let me = s.id().to_string();
    for (n, part) in parts.iter().enumerate() {
        let shared = s
            .engine
            .account()
            .begin_share_again(&id, part, std::slice::from_ref(&me), fresh()?)
            .map_err(CliError::from)
            .and_then(|action| s.change(env, action));
        if let Err(e) = shared {
            let unsent = if n > 0 { s.sync_required(env).err() } else { None };
            return Err(stopped_at(e, &part[0], unsent.as_ref()));
        }
    }
    s.sync_required(env)?;
    Ok(ok(
        json!({"ok": true, "member": id, "label": label, "shared": true}),
        format!("\"{label}\" was given the library's keys again. It opens them when it next syncs."),
    ))
}

/// `access <key> [--read a,b] [--propose a,b] [--write a,b] [--none a,b]
/// [--until|--expires <duration>|never]`: change what a device, app or agent already in may do,
/// in place (no new key). Each part named gets that level, more or less than it has; `--none`
/// takes a part away. More than its signed terms widens them (`member.access`); less is held by
/// the library's law (`member.limit`), which also ends access earlier than its terms do. A later
/// end renews it. Reading taken away starts a new key in that part; writing taken away is closed
/// after a final sync of this computer's device, with the edits received so far. The change is
/// shown and asked before anything is signed, and a law with a delay holds it, with a date.
fn access(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    use std::collections::BTreeMap;
    let o = Opts::parse(
        rest,
        &["--read", "--propose", "--write", "--none", "--expires", "--until", "--from"],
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
    if o.get("--from").is_some() {
        return Err(usage("--from goes with --share-again"));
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
        if law_end.filter(|limit| *limit >= now).zip(end_ms).is_some_and(|(limit, end)| end > limit) {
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
        (None, None) if lift_law_end => end_ms,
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
            "It stops reading {}: what is written there once an owner's key has made the new key stays closed to it.",
            crate::words::parts(&lost_reading)
        ));
        let rows = s.engine.listed_readers().unwrap_or_default().readers;
        if let Some(words) = crate::behind::narrowed_words(&rows, &id) {
            env.say(words);
        }
    }
    // More access, or access for longer, carries the new terms. With a limit beside it, both are
    // one change: apart, the second would be judged without the first while changes wait.
    let mut acts = Vec::new();
    if !widen.is_empty() || renew.is_some() {
        let mut args = json!({"member": id, "records": widen});
        if let Some(at) = renew {
            args["expires"] = json!(format_date(at));
        }
        acts.push(("member.access".to_owned(), args));
    }
    if limit {
        let scope: serde_json::Map<String, Value> =
            want.iter().map(|(ns, r)| (ns.clone(), json!(level_name(*r)))).collect();
        let mut args = json!({"member": id, "scope": scope});
        if let Some(at) = earlier.or(end_ms.filter(|_| lift_law_end)) {
            args["expires"] = json!(at.div_euclid(1000).max(0));
        }
        acts.push(("member.limit".to_owned(), args));
    }
    if o.has("--dry-run") {
        for (act, args) in &acts {
            s.foresee(act, args);
        }
        return Ok(dry_run());
    }
    agree(env, &mut s, o.yes(), "Change its access? [y/N] ", "nothing changed")?;
    let done = match acts.as_slice() {
        [(act, args)] if !limit => crate::law::do_act(env, &mut s, act, args)?,
        acts => crate::law::do_acts_after_final_sync(env, &mut s, device, acts, o.yes())?,
    };
    let value = json!({"ok": true, "member": id, "label": label, "changed": true,
        "access": want.iter().map(|(ns, r)| json!({"namespace": ns, "access": level_name(*r)})).collect::<Vec<_>>(),
        "expires": after_end.filter(|at| *at != LAST_MS).map(format_date), "narrowed": limit});
    let what = format!("\"{label}\" may {after}, {}", end_text(after_end));
    if let Some(p) = &done.proposal {
        return Ok(self::held(&s, value, &what, p));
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
            || !same_end(current.expires_ms, after_end)
            || confirmed.records() != reviewed.records()
            || confirmed.services() != reviewed.services()
        {
            return Err(unconfirmed());
        }
    } else {
        s.sync(env)?;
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

fn not_a_key_request() -> CliError {
    usage("that is not a key request: copy it from the device's Library page")
}

/// The bytes the asking device made: its check is made of them.
fn key_request_bytes(line: &str) -> CliResult<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(line.trim().trim_end_matches('=')).map_err(|_| not_a_key_request())
}

/// [`parse_key_request`], and whether it asks as another owner.
fn parse_owner_request(line: &str) -> CliResult<(String, Value, bool)> {
    let bad = not_a_key_request;
    let bytes = key_request_bytes(line)?;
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
    let controller = v["controller"].clone();
    let together = asks_to_share(&controller);
    Ok((account, controller, together))
}

/// Whether the key asks as another owner, who decides with the others: its descriptor names the
/// key itself as its `holder`. A phone asking to be a key of its own person's library names
/// itself, the device, there. The key's proof covers the descriptor, so nobody on the way can
/// turn one into the other.
pub(crate) fn asks_to_share(controller: &Value) -> bool {
    colophon_core::v05::descriptor::Controller::parse(controller.clone(), "controller")
        .is_ok_and(|c| controller["holder"].as_str() == Some(c.id().as_str()))
}

/// The key a request asks to add, with the device's proof that it holds it (`proof`, over
/// `new_key_statement`): what the change of law carries. `None`: the request has no proof. One
/// that is there and is not that key's own is refused.
pub fn key_request_proven(line: &str) -> CliResult<Option<Value>> {
    let bad = not_a_key_request;
    let bytes = key_request_bytes(line)?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| bad())?;
    let Some(proof) = v.get("proof") else { return Ok(None) };
    let mut key = v["controller"].clone();
    key.as_object_mut().ok_or_else(bad)?.insert("proof".into(), proof.clone());
    colophon_core::v05::account::read_offered_key(v["account"].as_str().unwrap_or(""), &key)
        .map_err(|_| {
            CliError::refused(
                "notGranted",
                "that key request isn't signed by the key it asks to add: nothing changed. Make a new request \
                 on the device (Library > Make This Device a Key)",
            )
        })?;
    Ok(Some(key))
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
        &["--service", "--purposes", "--expires", "--longest", "--label", "--check", "--signs", "--touch"],
        &["--yes", "-y", "--dry-run", "--unlimited", "--approver", "--owner", "--security-key"],
    )?;
    let limited = ["--service", "--purposes", "--expires", "--longest"].iter().any(|k| o.get(k).is_some());
    let given = limited || o.get("--check").is_some() || o.get("--signs").is_some();
    let adding = o.positionals.first().is_some_and(|v| v == "add");
    let asking = o.positionals.first().is_some_and(|v| v == "request");
    if (!adding && (given || o.has("--unlimited"))) || (!asking && (o.get("--label").is_some() || o.get("--touch").is_some() || o.has("--approver") || o.has("--owner") || o.has("--security-key"))) {
        return Err(usage("--service, --purposes, --signs, --expires, --longest, --unlimited and --check go with `keys add`; --label, --owner, --approver, --security-key and --touch with `keys request`"));
    }
    let line = match o.positionals.as_slice() {
        [verb, address @ ..] if verb == "request" && !address.is_empty() => {
            let label = o.get("--label").ok_or_else(|| usage("keys request needs --label <this computer's name>"))?;
            if let Some(kind) = o.get("--touch") {
                if o.has("--owner") || o.has("--approver") || o.has("--security-key") {
                    return Err(usage("a key made with --touch only signs: leave out --owner, --approver and --security-key"));
                }
                return crate::touch::request(env, &address.join(" "), label, crate::touch::Kind::parse(kind)?);
            }
            if o.has("--security-key") {
                if o.has("--owner") || o.has("--approver") {
                    return Err(usage("a security key is a key of the owner who adds it: leave out --owner and --approver"));
                }
                return crate::second_key::security_key_steps(&address.join(" "), label);
            }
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
        .and_then(|c| colophon_core::v05::names::check_label(c.label()).map(|()| c))
        .map_err(|e| CliError::refused("malformed", &format!("that key request: {e}")))?;
    let hardware = parsed.key().webauthn();
    if parsed.key().is_unknown_form() {
        return Err(usage("this version does not know that kind of key: update the CLI"));
    }
    colophon_core::v05::account::check_added_roles(&parsed)
        .map_err(|e| CliError::refused("notGranted", &format!("nothing changed: {}", e.detail())))?;
    // Checked before anything else: a proof that is there must be the key's own.
    let proven = key_request_proven(line)?;
    let id = parsed.id();
    if !crate::words::is_plain(&controller) {
        return Err(CliError::refused(
            "malformed",
            "that key request holds characters that change what a terminal shows: nothing changed",
        ));
    }
    let label = controller["label"].as_str().unwrap_or("Device").to_string();
    let roles: Vec<String> = controller["roles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| r.as_str().map(str::to_string))
        .collect();
    let signer = crate::touch::Kind::of(&parsed);
    if signer.is_some() != o.get("--signs").is_some() {
        return Err(usage(if signer.is_some() {
            "that key only signs, and each time by a touch. Say for what and until when: --signs production.deploy --expires 365d"
        } else {
            "--signs is for a key made with `colophon keys request <address> --label <name> --touch <touch-id|security-key>`"
        }));
    }
    if signer.is_some() && (o.has("--unlimited") || ["--service", "--purposes", "--longest"].iter().any(|k| o.get(k).is_some())) {
        return Err(usage("a key that only signs takes --signs and --expires, and no other limits"));
    }
    if signer.is_none() && hardware.is_some() && (together || !roles.iter().any(|r| r == "control")) {
        return Err(usage(
            "a security key is added as a key of the owner who adds it, able to change the library's keys: \
             it can't be the other owner or a limited approver, because this program can't ask it to sign",
        ));
    }
    if hardware.is_some() && signer.is_none() {
        security_key_asks(&parsed, &controller, &proven, o.has("--unlimited"))?;
    }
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
    let check = request_check(&key_request_bytes(line)?);
    if o.get("--check").is_some_and(|given| !same_check(given, &check)) {
        return Err(check_differs());
    }
    if hardware.is_none() || signer.is_some() {
        env.say(&format!("Its check: {check}. The device that asks shows the same one."));
        // A security key runs no app, so there is nothing to compare or update on it.
        if let Some(words) = hardware.is_none().then(|| crate::behind::newcomer_words(s.engine.library_needs(), None)).flatten() {
            env.say(words);
        }
    }
    let me = s.id().to_string();

    // Nothing else in the change shows the device holds the key.
    let Some(key) = proven else {
        return Err(CliError::refused(
            "notGranted",
            "that key request has no proof that the device holds the key: nothing changed. Update \
             the app on the device, then make a new request (Library > Make This Device a Key)",
        ));
    };
    if let (Some(kind), Some(purposes)) = (signer, o.get("--signs")) {
        return add_signer(env, &mut s, &o, &id, &label, kind, purposes, key);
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
        return add_approver(env, &mut s, &o, &id, &label, key);
    }
    if approve_only && !o.has("--unlimited") {
        return Err(usage(
            "that key asks to let others in. Say how far: --service <audience> --purposes <a,b> --expires 30d \
             (and --longest 24h for the most it gives at a time). Or --unlimited: then it can let anyone in to \
             anything, for ever",
        ));
    }
    if let Some(w) = hardware {
        return add_security_key(env, &mut s, &o, &id, w, key);
    }
    // Already a key: give it its slot if it has none, else nothing to do.
    if let Some(c) = s
        .engine
        .account()
        .controllers()
        .into_iter()
        .find(|c| c.id == id)
    {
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
        agree(env, &mut s, o.yes(), "Give this key access now? [y/N] ", "nothing changed")?;
        return give_key_slot(env, &mut s, &me, &id, &c.label);
    }
    let shared = crate::cosign::together(s.engine.account());
    let standing = match () {
        _ if roles.iter().any(|r| r == "control") => "owner",
        _ => "approve",
    };
    let (act, args) = if together {
        ("owner.add", json!({"key": key}))
    } else if shared {
        ("device.add", json!({"key": key, "standing": standing, "beside": me}))
    } else {
        ("device.add", json!({"key": key, "standing": standing}))
    };
    let waits = json!({"ok": true, "key": id, "label": label, "waiting": true});
    let what = format!("\"{label}\" becomes a key of this library");
    if let Some(w) = waiting_for_key(&s, &id) {
        if w.adds_owners.contains(&id) == approve_only || w.adds_limited.contains(&id) {
            return Err(waits_otherwise(&label, &w.id));
        }
        // Its wait is over: the same command finishes what it began, unless the change does more.
        let account = s.engine.account();
        let due = w.recorded && w.due_ms <= account.now_ms();
        if !due || account.proposal_effects(&w.id)?.1 {
            return Ok(held(&s, waits, &what, &w.id));
        }
        if !does_only(&s, &w, act, &args, None) {
            return Err(does_more(&label, &w.id));
        }
        if o.has("--dry-run") {
            return Ok(dry_run());
        }
        agree(env, &mut s, o.yes(), "Its wait is over. Make it a key of this library now? [y/N] ", "nothing changed")?;
        s.enact(env, &w.id, &mut crate::law::Done::default())?;
        crate::law::publish_law(env, &mut s)?;
        return give_key_slot(env, &mut s, &me, &id, &label);
    }

    let (lib, world) = s.engine.account().law_world();
    let recovers = world
        .accounts
        .get(&lib)
        .is_some_and(|law| !law.recovery.closed());
    // Rules a person wrote may say otherwise: only what they allow is promised.
    let alone = |act: &str| s.engine.account().owners_alone_after("owner.add", &args, act).unwrap_or_default();
    let ends_alone = alone("member.remove");
    let lets_in = ["member.add", "member.access"];
    let delegated = world.accounts.get(&lib).is_some_and(|law| {
        law.grants.iter().any(|g| g.acts.iter().any(|act| lets_in.contains(&act.as_str())))
    });
    env.say(&match (together, shared) {
        (true, _) => format!(
            "\"{label}\" asks to be an owner of library {account} beside you.\n  Its key: {id}\nFrom then on the \
             owners decide together: {} each owner's signature.{} Each still reads and writes alone{}. \
             If an owner loses their only key, nobody can ever change these things again{}: give each \
             owner a second key.",
            if lets_in.iter().any(|act| alone(act).contains(&true)) { "changing the rules needs" }
            else { "letting anyone in, giving more access and changing the rules need" },
            if delegated { " A key that already lets others in within limits still does." } else { "" },
            if !ends_alone.is_empty() && !ends_alone.contains(&false) { ", and can end an agent's or a device's access alone" } else { "" },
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
        s.foresee(act, &args);
        return Ok(dry_run());
    }
    let question = if o.get("--check").is_none() {
        format!("Does the device show {check}, and do you want to make it a key of this library? [y/N] ")
    } else {
        "Make it a key of this library? [y/N] ".to_string()
    };
    agree(env, &mut s, o.yes(), &question, "nothing changed")?;
    let done = crate::law::do_act(env, &mut s, act, &args)?;
    if let Some(proposal) = done.proposal {
        return Ok(held(&s, waits, &what, &proposal));
    }
    // In force now: give it its own way in, in the same command, so the device has nothing left to wait for.
    give_key_slot(env, &mut s, &me, &id, &label)
}

/// What a security key's request may ask for: nothing the preview does not show, and a signature that shows its
/// PIN or a fingerprint too. A touch alone proves the key is held, but every change of the library's keys takes
/// more, so a key that never showed it could sign none.
fn security_key_asks(
    parsed: &colophon_core::v05::descriptor::Controller,
    controller: &Value,
    proven: &Option<Value>,
    unlimited: bool,
) -> CliResult<()> {
    let known = |row: &String| ["key", "label", "roles"].contains(&row.as_str());
    let plain = controller.as_object().is_some_and(|c| c.keys().all(known))
        && controller["roles"].as_array().is_some_and(|roles| {
            roles.iter().all(|r| ["approve", "control", "recover"].contains(&r.as_str().unwrap_or_default()))
        })
        && parsed.key().unknown().is_empty();
    if !plain || unlimited {
        return Err(usage(
            "a security key becomes a key that can change the library's keys, and nothing else can be asked for it: \
             leave out --unlimited, or make a request without more in it",
        ));
    }
    let Some(key) = proven else { return Ok(()) };
    let verified = key["proof"]["authenticatorData"]
        .as_str()
        .and_then(|data| base64::engine::general_purpose::STANDARD.decode(data).ok())
        .and_then(|data| data.get(32).copied())
        .is_some_and(|flags| flags & 0x04 != 0);
    if verified {
        return Ok(());
    }
    Err(CliError::refused(
        "notGranted",
        "that security key was touched without its PIN or a fingerprint, and without one it can't sign changes: nothing \
         changed. Set a PIN on the key if it has none, then make a new request that asks for it",
    ))
}

/// `keys add` for a security key: the line holds its registration and its signature over this
/// library's ID, so both touches are behind it. It may sign changes of the library's keys and
/// access. It gets no way to open the library: only an app can ask it for that secret.
fn add_security_key(
    env: &mut Env,
    s: &mut Session,
    o: &Opts,
    id: &str,
    web: &colophon_core::v05::descriptor::WebAuthnKey,
    key: Value,
) -> CliResult<Reply> {
    let label = key["label"].as_str().unwrap_or("Security key").to_owned();
    let rp = web.rp();
    let mut from = web.authority_origins().map_or_else(|| vec![format!("https://{rp}")], <[String]>::to_vec);
    from.extend(web.origins().iter().filter(|o| web.authority_origin_allowed(o)).cloned());
    from.sort();
    from.dedup();
    let calls = match web.origins() {
        [] => String::new(),
        all => format!(", and for signing in from {}", crate::words::and_list(all)),
    };
    let account = s.engine.account();
    let value = json!({"ok": true, "key": id, "label": label, "securityKey": true});
    if account.controllers().iter().any(|c| c.id == id && !c.provisional) {
        return Ok(ok(value, format!("\"{label}\" is already a key of this library.")));
    }
    let what = format!("\"{label}\" becomes a key of this library");
    if let Some(w) = account.law_waiting().iter().find(|w| w.adds_keys.iter().any(|(added, _)| added == id)) {
        return Ok(held(s, value, &what, &w.id));
    }
    let shared = crate::cosign::together(account);
    env.say(&format!(
        "\"{label}\" is a security key, registered at {rp}. It signed for library {}.\n  Its key: {id}\n\
         It becomes a key that can change the library's keys and let others in, with its PIN or a fingerprint. \
         Its signature counts from {}{calls}.\n\
         It does not open the library by itself: keep a computer or phone that does.{}",
        account.id().as_str(),
        crate::words::and_list(&from),
        if shared { "\nThis library's owners decide together: it speaks as you do, and your keys count as one owner." } else { "" }
    ));
    let mut args = json!({ "key": key });
    if shared {
        args["beside"] = json!(s.id());
    }
    if o.has("--dry-run") {
        s.foresee("securityKey.add", &args);
        return Ok(dry_run());
    }
    agree(env, s, o.yes(), "Make it a key of this library? [y/N] ", "nothing changed")?;
    let done = crate::law::do_act(env, s, "securityKey.add", &args)?;
    if let Some(proposal) = done.proposal {
        return Ok(held(s, value, &what, &proposal));
    }
    Ok(ok(value, format!("\"{label}\" is a key of this library now. It can sign changes with its PIN or a fingerprint, and does not open the library by itself.")))
}

/// The waiting change that adds key `id`.
fn waiting_for_key(s: &Session, id: &str) -> Option<colophon_core::v05::account::WaitingLaw> {
    let adds = |w: &colophon_core::v05::account::WaitingLaw| w.adds_keys.iter().any(|(added, _)| added == id);
    s.engine.account().law_waiting().into_iter().find(adds)
}
/// Whether the waiting change is this key's own and what `act` would make now, with nothing beside it, so that a
/// question about the act says all it does. The end of `grant` may differ: it was counted from another day.
fn does_only(s: &Session, w: &colophon_core::v05::account::WaitingLaw, act: &str, args: &Value, grant: Option<&str>) -> bool {
    s.act_evidence(act, args).is_ok_and(|would| s.engine.account().waiting_is(&w.id, &would, grant))
}
fn does_more(label: &str, proposal: &str) -> CliError {
    CliError::refused(
        "conflict",
        &format!(
            "what waits for \"{label}\" ({proposal}) does more than that, or another key asked for it, or the library changed since. \
             Look at it with colophon changes, then colophon law enact {proposal} or colophon law cancel"
        ),
    )
}
fn waits_otherwise(label: &str, proposal: &str) -> CliError {
    CliError::refused(
        "conflict",
        &format!(
            "\"{label}\" is being added already, with what was asked then ({proposal}). To ask for \
             something else, call that off first: colophon law cancel"
        ),
    )
}

/// Whether an act of the rules is calling a purpose of a service, and not one of a product's own that has a `#`.
fn calls_a_service(act: &str) -> bool {
    use colophon_core::v05::terms::{valid_audience, valid_purpose};
    act.split_once('#').is_some_and(|(audience, purpose)| valid_audience(audience) && valid_purpose(purpose))
}

/// Who is in through the approver's grant now and goes with it: their IDs, and the line that names them. Someone the
/// owner renewed since is the owner's, and stays.
fn goes_with(account: &Account, grant: &str) -> (Vec<String>, String) {
    let ids = account.members_through(grant);
    let names = account.key_names();
    let named: Vec<String> =
        ids.iter().map(|id| format!("\"{}\"", names.get(id).unwrap_or(id))).collect();
    let line = match named.as_slice() {
        [] => "Nobody loses access: no one is in through it now.".to_owned(),
        [one] => format!("{one} came in through it, and loses access."),
        all => format!("{} came in through it, and lose access.", all.join(", ")),
    };
    (ids, line)
}

/// `keys add` with limits: the key may let others in to one service, and only so far. Run for a key
/// that is an approver already, the new limits replace the old and whoever is in through it is out.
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
    // Counted from the time the change is dated, so the same request again comes to the same end.
    let now = account.issue_ms();
    let end = expiry(
        o.get("--expires").ok_or_else(|| usage("say when its own access ends: --expires 30d"))?,
        now,
    )?;
    let replaces = crate::second_key::approver_grant(account, id).is_some();
    // The library knows an approver's key already: only a new one comes with its descriptor.
    let key = if replaces { json!(id) } else { controller };
    let mut args = json!({"key": key, "services": {}, "expires": end.div_euclid(1_000)});
    for sv in services.as_array().into_iter().flatten() {
        let every = sv["purposes"].as_array().is_some_and(|p| p.iter().any(|x| x == "*"));
        args["services"][sv["audience"].as_str().unwrap_or_default()] =
            if every { json!("*") } else { sv["purposes"].clone() };
    }
    if let Some(d) = o.get("--longest") {
        let longest = expiry(d, 0).map_err(|_| usage("--longest is a duration such as 1h, 24h or 7d"))?;
        args["longest"] = json!(longest.div_euclid(1_000));
    }
    let limits = |law: &colophon_law::Law| {
        let grant = colophon_law::modules::approvers::approver_id(id);
        law.grants.iter().find(|g| g.id == grant).cloned()
    };
    // The words come from the grant the act would really install.
    let (me, world) = account.law_world();
    let mut named = args.clone();
    named["key"] = json!(id);
    let built = colophon_law::modules::named::build(&world.accounts[&me], &me, "approver.add", &named)
        .map_err(|e| usage(e.0))?;
    let asked = limits(&built.law);
    let words = asked.as_ref().map(crate::second_key::grant_words).unwrap_or_default();
    // The act fills in a level the rules leave out. Where another key could gain or lose by that, the rules are the
    // owner's to change, not this command's.
    let law = &world.accounts[&me];
    let own = colophon_law::modules::approvers::approver_id(id);
    // Its new limits replace the whole grant: one that someone wrote otherwise would lose what this command can't set.
    if let Some(g) = law.grants.iter().find(|g| g.id == own) {
        use colophon_law::modules::approvers::HANDING;
        let plain = g.holder == colophon_law::Validator::Key(id.to_owned())
            && g.pass_on
            && g.budget.is_none()
            && g.reach == colophon_law::Level::Sensitive
            && g.acts.iter().all(|act| HANDING.contains(&act.as_str()) || calls_a_service(act));
        if !plain {
            return Err(CliError::refused(
                "conflict",
                &format!(
                    "the library's rules give \"{label}\" more than this command sets, or share its limits with another \
                     key. Change them in the rules (colophon law propose or law adopt), or remove the approver first. \
                     Nothing changed"
                ),
            ));
        }
    }
    // Limits say how far it may go only if nothing else lets it further.
    let mut others = world.clone();
    if let Some(law) = others.accounts.get_mut(&me) {
        law.grants.retain(|g| g.id != own);
    }
    let at = u64::try_from(now.div_euclid(1_000)).unwrap_or(0);
    let beyond = colophon_law::modules::approvers::HANDING
        .iter()
        .any(|act| colophon_law::model::permits_at(&others, at, &[id.to_owned()], &me, act));
    if beyond {
        return Err(CliError::refused(
            "conflict",
            &format!(
                "the library's rules let \"{label}\" let others in another way too, so these limits would not hold it. \
                 Change that in the rules first (colophon law propose or law adopt). Nothing changed"
            ),
        ));
    }
    // Another grant for the whole of a service covers a purpose there until that purpose has a level it doesn't reach.
    let whole = |act: &str| act.rsplit_once('#').map(|(audience, _)| format!("{audience}#*"));
    let touches = |act: &String, level: colophon_law::Level| {
        law.grants.iter().filter(|g| g.id != own).any(|g| {
            g.acts.contains(act) || whole(act).is_some_and(|all| g.acts.contains(&all) && !g.covers(level, &all))
        })
    };
    let missing: Vec<&str> = built.law.levels.iter()
        .filter(|(act, level)| {
            law.levels.get(*act) != Some(level) && (act.starts_with("member.") || touches(act, **level))
        })
        .map(|(act, _)| act.as_str()).collect();
    if !missing.is_empty() {
        return Err(CliError::refused(
            "conflict",
            &format!(
                "the library's rules give no level for {}, and setting it here could change what other keys may do. \
                 Set it in the rules first (colophon law propose or law adopt), then ask again. Nothing changed",
                missing.join(", ")
            ),
        ));
    }
    // Nor is anything promised that the rules keep from every approver.
    if let Some(g) = &asked {
        let handed = |act: &String| colophon_law::modules::approvers::Handing {
            acts: vec![act.clone()],
            ends: g.expires,
            lasts: 1,
        };
        let kept: Vec<&str> = g.acts.iter()
            .filter(|act| act.contains('#'))
            .filter(|act| colophon_law::modules::approvers::may_hand(&built.law, g, "member.add", &handed(act)).is_err())
            .map(String::as_str).collect();
        if !kept.is_empty() {
            return Err(CliError::refused(
                "conflict",
                &format!(
                    "the library's rules don't let an approver hand out {}: change its level in the rules first \
                     (colophon law propose or law adopt), or ask for less. Nothing changed",
                    kept.join(", ")
                ),
            ));
        }
    }
    // The same request again: its length, counted from when the waiting one was signed, comes to the same end. New
    // limits for an approver bring no key in: their wait shows in its grant alone.
    let grant = colophon_law::modules::approvers::approver_id(id);
    let same = |w: &colophon_core::v05::account::WaitingLaw| {
        let have = account.waiting_law(&w.id).ok().and_then(|law| limits(&law));
        have.zip(asked.clone()).is_some_and(|(have, mut asked)| {
            let again = (w.issued_ms + (end - now)).div_euclid(1_000);
            let ends = have.expires.and_then(|at| i64::try_from(at).ok());
            (asked.expires, asked.since) = (have.expires, have.since);
            asked == have && ends == Some(again)
        })
    };
    let begun = waiting_for_key(s, id);
    let again = account.law_waiting().into_iter().find(|w| same(w) && does_only(s, w, "approver.add", &args, Some(&grant)));
    if let (Some(w), None) = (&begun, &again) {
        return Err(if same(w) { does_more(label, &w.id) } else { waits_otherwise(label, &w.id) });
    }
    if let Some(w) = again {
        let waits = limits(&account.waiting_law(&w.id)?);
        let words = waits.as_ref().map(crate::second_key::grant_words).unwrap_or_default();
        // Its wait is over: the same command finishes what it began, unless the change does more.
        let over = w.recorded && w.due_ms <= now && !w.ends_writing;
        let value = json!({"ok": true, "key": id, "label": label, "approver": true, "limits": words, "waiting": !over});
        if over {
            let ends = waits.as_ref().and_then(|g| g.expires).and_then(|at| i64::try_from(at).ok());
            // Its last second is still its own.
            let waiting = account.waiting_law(&w.id)?;
            env.say(&format!("\"{label}\" may let others in, only to: {words}.\n  Its key: {id}"));
            if world.accounts[&me].restamped(&waiting).contains(&grant) {
                env.say(&goes_with(account, &grant).1);
            }
            if !o.has("--dry-run") {
                agree(env, s, o.yes(), "Its wait is over. Let it approve that much now? [y/N] ", "nothing changed")?;
            }
            if ends.is_some_and(|at| at < s.engine.account().issue_ms().div_euclid(1_000)) {
                return Err(CliError::refused(
                    "expired",
                    &format!("what \"{label}\" was to approve ended while it waited. Call it off (colophon law cancel) and ask again"),
                ));
            }
            if o.has("--dry-run") {
                return Ok(dry_run());
            }
            s.enact(env, &w.id, &mut crate::law::Done::default())?;
            crate::law::publish_law(env, s)?;
            return Ok(ok(value, format!("\"{label}\" may let others in now, only to: {words}.")));
        }
        return Ok(held(s, value, &format!("\"{label}\" may let others in"), &w.id));
    }
    let ends = world.accounts[&me].restamped(&built.law).contains(&grant);
    // The very same limits change nothing.
    if replaces && !ends && built.law.levels == world.accounts[&me].levels {
        if o.has("--dry-run") {
            return Ok(dry_run());
        }
        let value = json!({"ok": true, "key": id, "label": label, "approver": true, "limits": words, "waiting": false});
        return Ok(ok(value, format!("\"{label}\" may let others in already, only to: {words}. Nothing changed.")));
    }
    let mut preview = format!("\"{label}\" may let others in, only to: {words}.\n  Its key: {id}");
    if replaces {
        preview.push_str("\n  It is an approver already: this replaces its limits.");
    }
    if ends {
        preview.push_str(&format!("\n  {}", goes_with(account, &grant).1));
    }
    env.say(&preview);
    if o.has("--dry-run") {
        s.foresee("approver.add", &args);
        return Ok(dry_run());
    }
    agree(env, s, o.yes(), "Let it approve that much? [y/N] ", "nothing changed")?;
    if end <= env.now() {
        return Err(usage("nothing changed: its time ended before the answer. Ask for a later end"));
    }
    let done = crate::law::do_act(env, s, "approver.add", &args)?;
    let value = json!({"ok": true, "key": id, "label": label, "approver": true, "limits": words,
                       "waiting": done.proposal.is_some()});
    if let Some(proposal) = done.proposal {
        return Ok(held(s, value, &format!("\"{label}\" may let others in"), &proposal));
    }
    Ok(ok(value, format!("\"{label}\" may let others in now, only to: {words}.")))
}

/// Change the rules to `next`, bringing in `keys`: now, or once the rules' delay has passed (the waiting change's ID).
fn change_rules(env: &mut Env, s: &mut Session, next: colophon_law::Law, keys: Vec<Value>) -> CliResult<Option<String>> {
    use colophon_core::v05::account::LawChange;
    let account = s.engine.account();
    let (lib, world) = account.law_world();
    let change = if world.accounts[&lib].amend_delay > 0 { LawChange::Propose(next) } else { LawChange::Amend(next) };
    let evidence = account.begin_law_evidence(change, keys, &[s.id().to_owned()])?;
    let waits = s.adopt_or_wait(env, evidence)?;
    crate::law::publish_law(env, s)?;
    Ok(waits)
}

/// `keys add --signs`: a key a person touches may sign calls for these purposes, and does nothing else. Run for one
/// that is in already, the new purposes and end replace the old.
#[allow(clippy::too_many_arguments)]
fn add_signer(
    env: &mut Env, s: &mut Session, o: &Opts, id: &str, label: &str, kind: crate::touch::Kind, purposes: &str, key: Value,
) -> CliResult<Reply> {
    use colophon_law::modules::signers;
    let account = s.engine.account();
    if !account.law_installed() {
        return Err(CliError::refused("unavailable", "this library has no rules of its own yet, so it can't hold a key to limits"));
    }
    if account.controllers().iter().any(|c| c.id == id) {
        return Err(usage(format!("\"{label}\" is a key of the library without limits already: `colophon keys remove` it first")));
    }
    let mut purposes: Vec<String> = purposes.split(',').map(|p| p.trim().to_owned()).collect();
    purposes.sort();
    purposes.dedup();
    let until = o.get("--expires").ok_or_else(|| usage("say when it stops signing: --expires 365d"))?;
    let end = expiry(until, account.issue_ms())?;
    let (lib, world) = account.law_world();
    let law = &world.accounts[&lib];
    let at = u64::try_from(end.div_euclid(1_000)).unwrap_or(0);
    let next = signers::signer_add(law, id, &purposes, at).map_err(|e| usage(e.0))?;
    let grant = |law: &colophon_law::Law| law.grants.iter().find(|g| g.id == signers::signer_id(id)).cloned();
    let had = grant(law);
    let value = |waiting: bool| json!({"ok": true, "key": id, "label": label, "signer": true, "touch": kind.name(),
                                       "signs": purposes, "expires": format_date(end), "waiting": waiting});
    let waiting = account.law_waiting().into_iter()
        .find_map(|w| Some((grant(&account.waiting_law(&w.id).ok()?).filter(|g| Some(g) != had.as_ref())?, w.id)));
    if let Some((asked, proposal)) = waiting {
        if asked.acts != purposes {
            return Err(waits_otherwise(label, &proposal));
        }
        let mut value = value(true);
        value["expires"] = json!(asked.expires.map(|at| format_date((at as i64).saturating_mul(1_000))));
        return Ok(held(s, value, &format!("\"{label}\" may sign"), &proposal));
    }
    let words = format!("{}, until {}", crate::words::and_list(&purposes), crate::words::when(end));
    env.say(&format!(
        "\"{label}\" ({}) may sign for {words}, each time by a touch, and do nothing else in this library.{}\n  Its key: {id}",
        kind.words(),
        if had.is_some() { " It signs already: this replaces what it may sign for." } else { "" },
    ));
    // The library keeps the descriptor of a key it knows.
    let keys = if account.law_key(id).is_some() { vec![] } else { vec![key] };
    if o.has("--dry-run") {
        return Ok(dry_run());
    }
    agree(env, s, o.yes(), "Let it sign for that? [y/N] ", "nothing changed")?;
    if end <= env.now() {
        return Err(usage("nothing changed: its time ended before the answer. Ask for a later end"));
    }
    if let Some(proposal) = change_rules(env, s, next, keys)? {
        return Ok(held(s, value(true), &format!("\"{label}\" may sign"), &proposal));
    }
    Ok(ok(value(false), format!("\"{label}\" may sign for {words}. `colophon sign --touch` asks for it.")))
}

/// `keys remove` for a key that only signs.
fn remove_signer(env: &mut Env, s: &mut Session, o: &Opts, id: &str, label: &str) -> CliResult<Reply> {
    env.say(&format!("Remove \"{label}\" ({id})? It will sign nothing for this library any more."));
    if o.has("--dry-run") {
        return Ok(dry_run());
    }
    agree(env, s, o.yes(), "Remove this key? [y/N] ", "nothing changed")?;
    let (lib, world) = s.engine.account().law_world();
    let next = colophon_law::modules::signers::signer_remove(&world.accounts[&lib], id).map_err(|e| usage(e.0))?;
    let waits = change_rules(env, s, next, vec![])?;
    let value = json!({"ok": true, "key": id, "label": label, "removed": waits.is_none()});
    if let Some(proposal) = waits {
        return Ok(held(s, value, &format!("\"{label}\" stops signing"), &proposal));
    }
    Ok(ok(value, format!("Removed \"{label}\". It signs nothing any more.")))
}

/// The entry that gives key `id` its own way to open the library.
pub(crate) fn own_slot(s: &Session, me: &str, id: &str, label: &str) -> CliResult<colophon_core::v05::account::PendingAction> {
    let plan = SlotPlan { controllers: vec![id.to_owned()], label: label.to_owned() };
    Ok(s.engine.account().begin_add_slot_with_signers(&[me.to_owned()], plan, None, fresh()?)?)
}

/// Gives a key that is in force its own sealed way into the library (its slot), so the device opens the library and
/// signs for it on its own. Done in the command that made it a key whenever the change took effect at once.
pub(crate) fn give_key_slot(env: &mut Env, s: &mut Session, me: &str, id: &str, label: &str) -> CliResult<Reply> {
    // The change that made it a key usually brought the slot with it.
    if !s.engine.account().controllers().iter().any(|key| key.id == id && key.has_slot) {
        s.change(env, own_slot(s, me, id, label)?)?;
    }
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
    let pending = account.law_waiting();
    let seqs: std::collections::BTreeSet<u64> = keys.iter().map(|k| k.added_seq).collect();
    let issued = account.entry_issued_ms(&seqs);
    let me = s.id().to_string();
    let seen = Seen::of(&s);
    let mut rows = Vec::new();
    let mut lines = Vec::new();
    // A key a waiting change adds is not one yet: it opens nothing until then.
    for w in &pending {
        for (id, label) in &w.adds_keys {
            if keys.iter().any(|k| &k.id == id) {
                continue;
            }
            let owner = w.adds_owners.contains(id);
            let at = format_date(w.due_ms);
            rows.push(json!({
                "key": id, "label": label, "changesKeys": false, "willChangeKeys": owner,
                "thisComputer": *id == me, "hasSlot": false, "waitingUntil": at, "recorded": w.recorded,
            }));
            lines.push(format!(
                "{}  {label}, waiting: becomes a key {} {at}{}",
                &id[..id.len().min(8)],
                if w.recorded { "at" } else { "no sooner than" },
                if owner { ", and can change keys then" } else { "" },
            ));
        }
    }
    for k in &keys {
        let added = issued.get(&k.added_seq).copied().map(format_date);
        let changes = k.roles.iter().any(|r| r == "control") && !k.suspended;
        let removing = pending
            .iter()
            .find(|w| w.drops_keys.iter().any(|id| id == &k.id))
            .map(|w| (format_date(w.due_ms), w.recorded));
        rows.push(json!({
            "key": k.id, "label": k.label, "form": k.form, "roles": k.roles,
            "addedAt": added, "changesKeys": changes, "thisComputer": k.id == me,
            "provisional": k.provisional, "hasSlot": k.has_slot,
            "waitingUntil": null, "removingAt": removing.as_ref().map(|(at, _)| at),
            "recorded": removing.as_ref().map(|(_, recorded)| recorded),
        }));
        let mut line = format!("{}  {} ({})", &k.id[..k.id.len().min(8)], k.label, key_kind(&k.form));
        if k.id == me {
            line.push_str(", this computer");
        }
        if let Some(a) = &added {
            line.push_str(&format!(", added {a}"));
        }
        line.push_str(if changes { ", can change keys" } else { ", opens the library only" });
        if k.form == "webauthn" && !k.has_slot {
            line.push_str(", does not open the library by itself");
        }
        if let Some((at, recorded)) = &removing {
            let when = if *recorded { "at" } else { "no sooner than" };
            line.push_str(&format!(", being removed: gone {when} {at}"));
        }
        if let Some(row) = rows.last_mut() {
            seen.add(&k.id, row, &mut line);
        }
        lines.push(line);
    }
    for (key, grant) in crate::second_key::approver_grants(account) {
        let (mut row, mut line) = crate::second_key::approver_row(account, &key, &grant, &me);
        seen.add(&key, &mut row, &mut line);
        rows.push(row);
        lines.push(line);
    }
    for signer in crate::touch::signers(account) {
        let (row, line) = signer.row();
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
    let keys = s.engine.account().controllers();
    // Keys without limits and approvers alike: a name that fits one of each fits several.
    let mut ids: Vec<String> = keys.iter().map(|k| k.id.clone()).collect();
    ids.extend(crate::second_key::approver_grants(s.engine.account()).into_iter().map(|(id, _)| id));
    let signers: Vec<String> = crate::touch::signers(s.engine.account()).into_iter().map(|signer| signer.id).collect();
    ids.extend(signers.iter().cloned());
    ids.sort();
    ids.dedup();
    if ids.iter().any(|id| id == target) {
        ids.retain(|id| id == target);
    } else {
        ids.retain(|id| id.starts_with(target) || labels.get(id).is_some_and(|l| *l == shown(target)));
    }
    let key = match ids.as_slice() {
        [one] => match keys.iter().find(|k| k.id == *one) {
            Some(key) => key.clone(),
            None if signers.contains(one) => {
                return remove_signer(env, &mut s, o, one, labels.get(one).map_or("a key", String::as_str))
            }
            None => return remove_approver(env, &mut s, o, one, labels.get(one).map_or("a key", String::as_str)),
        },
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
            "that is this computer's own key: remove it with another key, on another device (Library > Keys) \
             or in the folder that holds it (`colophon --dir <folder> keys remove`)",
        ));
    }
    let left: Vec<_> = keys
        .iter()
        .filter(|k| k.id != key.id && k.roles.iter().any(|r| r == "control") && !k.suspended && !k.provisional)
        .collect();
    if left.is_empty() {
        return Err(usage(
            "that is the library's only key that can change its keys: add another first",
        ));
    }
    // Taking away a key that opens the library changes its lock, and each of these agrees to the new one.
    let touch: Vec<String> =
        left.iter().filter(|k| k.form == "webauthn" && k.has_slot).map(|k| format!("\"{}\"", k.label)).collect();
    if key.has_slot && !touch.is_empty() {
        return Err(CliError::refused(
            "needsPasskey",
            &format!(
                "the library's new lock needs a touch from {}, which also opens this library, and only an app can ask \
                 for it. On a device that is a key of the library, remove \"{}\" in Library > Keys",
                crate::words::and_list(&touch),
                key.label
            ),
        ));
    }
    let label = key.label.clone();
    let stay: Vec<String> = left
        .iter()
        .map(|k| {
            let opens = if k.has_slot { "opens the library" } else { "does not open it by itself" };
            format!("\"{}\" ({}, {opens})", k.label, key_kind(&k.form))
        })
        .collect();
    env.say(&format!(
        "Remove \"{label}\" ({}, {})? It will no longer open your library or change it.\n\
         These can still change the library's keys: {}.",
        key_kind(&key.form),
        key.id,
        crate::words::and_list(&stay)
    ));
    // The keys that open the library then.
    let mut opens = keys.iter().filter(|k| k.id != key.id && k.has_slot && !k.suspended && !k.provisional);
    if let (Some(only), None) = (opens.next(), opens.next()) {
        env.say(&format!(
            "Of the library's keys, only \"{}\" opens it by itself then. If you lose that one, no other key can.",
            only.label
        ));
    }
    if left.iter().any(|k| k.form == "webauthn") {
        env.say("A security key signs changes only with its PIN or a fingerprint. Make sure each one that stays has it.");
    } else {
        env.say(
            "None of them is a security key or a passkey. If those devices are lost, nobody can change the \
             library's keys again: add one first (`colophon keys request <address> --label <name> --security-key` says how).",
        );
    }
    // Where owners decide together, one who leaves takes their voice along: the others
    // decide without them, instead of waiting for a signature nobody can give.
    let act = if crate::cosign::together(s.engine.account()) { "owner.remove" } else { "key.remove" };
    if o.has("--dry-run") {
        s.foresee(act, &json!({"key": key.id}));
        return Ok(dry_run());
    }
    agree(env, &mut s, o.yes(), "Remove this key? [y/N] ", "nothing changed")?;
    let done = crate::law::do_act(env, &mut s, act, &json!({"key": key.id}))?;
    let removed = done.proposal.is_none();
    let value = json!({"ok": true, "key": key.id, "label": label, "removed": removed});
    if let Some(proposal) = done.proposal {
        return Ok(held(&s, value, &format!("\"{label}\" stops being a key"), &proposal));
    }
    Ok(ok(value, format!("Removed \"{label}\": it no longer opens your library.")))
}

/// A limited approver stops letting anyone in, and whoever is in through it is out with it.
fn remove_approver(env: &mut Env, s: &mut Session, o: &Opts, id: &str, label: &str) -> CliResult<Reply> {
    let account = s.engine.account();
    let grant = colophon_law::modules::approvers::approver_id(id);
    let (gone, mut line) = goes_with(account, &grant);
    // Rules someone wrote may share the grant.
    let (me, world) = account.law_world();
    if let Some(g) = world.accounts[&me].grants.iter().find(|g| g.id == grant) {
        let names = account.key_names();
        let mut sharing: Vec<String> = g.holder.keys().iter().filter(|key| key.as_str() != id)
            .map(|key| format!("\"{}\"", names.get(key.as_str()).map_or(key.as_str(), String::as_str))).collect();
        sharing.extend(g.holder.accounts().iter().map(|(account, _)| format!("the account {account}")));
        if sharing.is_empty() && g.holder != colophon_law::Validator::Key(id.to_owned()) {
            sharing.push("others".to_owned());
        }
        if !sharing.is_empty() {
            line.push_str(&format!(" It shares its limits with {}, which can't let others in by them any more either.", sharing.join(", ")));
        }
    }
    env.say(&format!("Remove \"{label}\" ({id})? It will let nobody in any more. {line}"));
    if o.has("--dry-run") {
        s.foresee("approver.remove", &json!({"key": id}));
        return Ok(dry_run());
    }
    agree(env, s, o.yes(), "Remove this key? [y/N] ", "nothing changed")?;
    let done = crate::law::do_act(env, s, "approver.remove", &json!({"key": id}))?;
    let value = json!({"ok": true, "key": id, "label": label, "removed": done.proposal.is_none(), "losesAccess": gone});
    if let Some(proposal) = done.proposal {
        return Ok(held(s, value, &format!("\"{label}\" stops letting others in"), &proposal));
    }
    Ok(ok(value, format!("Removed \"{label}\". {line}")))
}

// ---------------------------------------------------------------------------------------------
// proposals, accept and decline (as this machine's device)

fn open_device(env: &Env, wanted: Option<&str>) -> CliResult<Session> {
    let (_, device) = dirs(env, wanted)?;
    Session::open(env, device)
}

/// The suggestions in `spaces` this key may see now: all of a part it reads, else its own.
pub(crate) fn readable_proposals(s: &Session, spaces: &[String]) -> Vec<colophon_core::v05::account::ProposalInfo> {
    let account = s.engine.account();
    let mine = |p: &colophon_core::v05::account::ProposalInfo| p.proposer == s.id();
    spaces
        .iter()
        .flat_map(|n| {
            let reads = account.may_read(n);
            account.proposals(n).into_iter().filter(move |p| reads || mine(p))
        })
        .collect()
}

fn proposals(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--namespace"], &[])?;
    no_more(&o.positionals)?;
    // Where no library's key is kept, the key here lists what it can read, its own suggestions included.
    let mut s = match dirs(env, wanted) {
        Ok((_, device)) => Session::open(env, device)?,
        Err(e) if e.reason() == "noOwnerController" => {
            crate::join::open(env, crate::dir::select_member(&env.root, wanted)?)?
        }
        Err(e) => return Err(e),
    };
    s.sync(env)?;
    let spaces = match o.get("--namespace") {
        Some(n) => vec![n.to_string()],
        None => s.member.namespaces.clone(),
    };
    let all = readable_proposals(&s, &spaces);
    let mut value = crate::relay::with_chat_apps(env, &s.member.account, &all)?;
    let mut lines = Vec::new();
    for (p, v) in all.iter().zip(&mut value) {
        let app = v["chatApp"]["callsItself"].as_str().map(|n| format!("  from a chat app that calls itself {n:?} ({})", v["chatApp"]["id"].as_str().unwrap_or("?")));
        lines.push(format!("{}  {}  {}  {}{}", p.id, p.namespace, p.kind, p.state, app.unwrap_or_default()));
        if p.kind == suggest::KIND && p.state == "pending" {
            let account = s.engine.account();
            // Its own suggestion is shown to a key that doesn't read the section, without what is there now.
            let review = account.may_read(&p.namespace).then(|| account.review_suggestion(&p.namespace, &p.id)).transpose()?;
            lines.extend(suggestion_lines(&p.payload, review.as_deref().unwrap_or_default()));
            if let Some(review) = review {
                v["review"] = json!(review);
            }
        }
    }
    let text = if lines.is_empty() {
        "No proposals.".to_string()
    } else {
        lines.join("\n")
    };
    Ok(ok(json!({"ok": true, "proposals": value}), text))
}

/// A waiting suggestion of several records, as a person reads it before answering: its list, each record in order, and what stops it now. The suggester wrote every text in it.
fn suggestion_lines(payload: &Value, review: &[Value]) -> Vec<String> {
    let text = |v: &Value| crate::words::plain(&v.as_str().map_or_else(|| v.to_string(), str::to_owned)).replace(['\n', '\t'], " ");
    let mut lines = Vec::new();
    if let title @ Value::String(_) = &payload["list"]["title"] {
        lines.push(format!("    list: {}  ({})", text(title), text(&payload["list"]["id"])));
    } else if let id @ Value::String(_) = &payload["list"]["id"] {
        lines.push(format!("    list: ({})", text(id)));
    }
    let children = payload["children"].as_array().into_iter().flatten();
    for (at, child) in children.enumerate() {
        let row = review.get(at).unwrap_or(&Value::Null);
        let note = match (&row["refused"], row["skipped"] == true, row["before"].is_object()) {
            (why, ..) if !why.is_null() => format!("  stops it all: {} {}", text(&why["code"]), text(&why["detail"])),
            (_, true, _) => "  there already, left as it is".to_owned(),
            (_, _, true) => format!("  was {}", text(&row["before"]["value"])),
            _ => String::new(),
        };
        lines.push(format!("    {}. {}  {}{note}", at + 1, text(&child["kind"]), text(&child["payload"])));
    }
    lines
}

/// Answers what is open of a list in one section. A yes goes to its groups in turn, since one may change whether the next
/// still fits: those that don't are left open and named.
fn resolve_list(env: &mut Env, wanted: Option<&str>, accept: bool, ns: &str, list: &str) -> CliResult<Reply> {
    let mut s = open_device(env, wanted)?;
    s.sync_required(env)?;
    s.require_open()?;
    let on = |s: &Session| -> Vec<_> {
        let all = s.engine.account().proposals(ns).into_iter();
        all.filter(|p| p.kind == suggest::KIND && p.payload["list"]["id"] == list).collect()
    };
    let all = on(&s);
    let Some(first) = all.first() else {
        return Err(CliError::refused("unavailable", &format!("no list {list} is held in {ns}")));
    };
    // Whoever suggests writes the list's ID, so another key may have used the same.
    if all.iter().any(|p| p.proposer != first.proposer) {
        return Err(CliError::refused("conflict", "two keys suggested a list of that ID: name the proposals"));
    }
    let open: Vec<String> = all.iter().filter(|p| p.state == "pending").map(|p| p.id.clone()).collect();
    let (mut done, mut accepted, mut left) = (Vec::new(), Vec::new(), Vec::new());
    if accept {
        for id in &open {
            let records = s.engine.account().review_suggestion(ns, id)?;
            if let Some((at, row)) = records.iter().enumerate().find(|(_, row)| !row["refused"].is_null()) {
                let (why, record) = (&row["refused"], &row["payload"]["id"]);
                left.push(json!({"proposal": id, "child": at, "kind": row["kind"], "record": record, "reason": why["code"], "detail": why["detail"]}));
                continue;
            }
            let action = s.engine.begin_resolution(ns, true, std::slice::from_ref(id), fresh()?)?;
            s.act_stored(action)?;
            accepted.push(json!({"proposal": id, "records": records}));
            done.push(id.clone());
        }
    } else {
        for some in open.chunks(64) {
            let action = s.engine.account().begin_resolution(ns, false, some, fresh()?)?;
            s.act_stored(action)?;
        }
        done = open;
    }
    let word = if accept { "accepted" } else { "declined" };
    let mut value = json!({"ok": true, "namespace": ns, "list": list, "resolution": word, "proposals": done, "left": left});
    if accept {
        value["accepted"] = json!(accepted);
    }
    let mut text = format!("{} {} of the list's suggestions in {ns}.", if accept { "Accepted" } else { "Declined" }, done.len());
    for row in value["left"].as_array().into_iter().flatten() {
        let word = |v: &Value| crate::words::plain(v.as_str().unwrap_or_default());
        text.push_str(&format!("\nLeft open: {}: {} {}", word(&row["proposal"]), word(&row["kind"]), word(&row["detail"])));
    }
    let mut reply = ok(value, text);
    if !done.is_empty() {
        s.persist()?;
        if let Err(error) = s.sync_required(env).and_then(|()| s.require_open()) {
            (reply.value["ok"], reply.value["written"], reply.value["published"]) = (json!(false), json!(true), Value::Null);
            reply.value["sync"] = error.to_json();
            reply.text = Some(format!("Decision saved on this device. {}{}", if s.successor().is_none() { "Sync to confirm it. " } else { "" }, error.detail()));
            reply.exit = error.exit_code();
            return Ok(reply);
        }
        // Another device may have answered first.
        if let Some(other) = on(&s).iter().find(|p| done.contains(&p.id) && p.state != word) {
            return Err(CliError::refused("conflict", &format!("proposal {} is {}", other.id, other.state)));
        }
    } else if !left.is_empty() {
        (reply.value["ok"], reply.value["reason"]) = (json!(false), json!("outdated"));
        reply.value["detail"] = json!("nothing of this list fits any more: `left` says why");
        reply.exit = crate::error::EXIT_REFUSED;
    }
    Ok(reply)
}

fn resolve(env: &mut Env, wanted: Option<&str>, accept: bool, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--namespace", "--list"], &[])?;
    let ns = o
        .get("--namespace")
        .ok_or_else(|| usage("name the proposals' --namespace"))?
        .to_string();
    let ids = &o.positionals;
    if let Some(list) = o.get("--list") {
        if !ids.is_empty() {
            return Err(usage("name a --list or proposals, not both"));
        }
        return resolve_list(env, wanted, accept, &ns, list);
    }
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
    s.require_open()?;
    let remaining = pending(&s)?;
    // What the records of a suggestion of several are now, for an undo.
    let mut before = Vec::new();
    if accept {
        for id in &remaining {
            if s.engine.account().proposals(&ns).iter().any(|p| &p.id == id && p.kind == suggest::KIND) {
                before.push(json!({"proposal": id, "records": s.engine.account().review_suggestion(&ns, id)?}));
            }
        }
    }
    if !remaining.is_empty() {
        let action = s
            .engine
            .begin_resolution(&ns, accept, &remaining, fresh()?)?;
        s.act(action)?;
        if let Err(error) = s.sync_required(env).and_then(|()| s.require_open()) {
            // A later sync determines which decision won. Do not report
            // the requested outcome as final, or invite a second signature.
            return Ok(Reply {
                value: json!({"ok": false, "namespace": ns, "proposals": remaining,
                    "written": true, "published": null, "sync": error.to_json()}),
                text: Some(format!("Decision saved on this device. {}{}",
                    if s.successor().is_none() { "Sync to confirm it. " } else { "" }, error.detail())),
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
    let mut value = json!({"ok": true, "namespace": ns, "proposals": ids, "resolution": word});
    if !before.is_empty() {
        value["accepted"] = json!(before);
    }
    Ok(ok(
        value,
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
    /// A list shows a home's name without what can't be printed, so two names can look the same.
    #[test]
    fn a_name_two_homes_are_shown_by_picks_neither() {
        let home = |id: &str, name: &str, at: &str| colophon_core::v05::account::HomeInfo {
            id: id.into(),
            label: super::shown(name),
            status: "home".into(),
            endpoints: vec![at.into()],
            primary: false,
        };
        let homes = [home("aaaa1", "My\u{200e}study", "https://one.example/v1"), home("bbbb2", "My\u{202e}study", "https://two.example/v1")];
        let found = |target: &str| super::find_home(&homes, target).map(|h| h.id);
        assert_eq!(homes[0].label, homes[1].label);
        assert!(found("My study").unwrap_err().detail().contains("several homes"));
        assert!(found("My\u{202e}study").is_err());
        assert_eq!((found("two.example/v1").unwrap(), found("aaaa").unwrap()), ("bbbb2".into(), "aaaa1".into()));
    }

    #[test]
    fn a_read_without_an_answer_fails_with_the_reason_it_was_given() {
        use super::Outcome;
        for (reason, exit) in [("notGranted", 2), ("notReadable", 2), ("revoked", 3), ("expired", 3)] {
            let failed: Outcome<()> = Outcome::Failure {
                ok: false,
                reason: reason.into(),
                detail: "Why.".into(),
            };
            let error = super::readable(failed).unwrap_err();
            assert_eq!((error.reason(), error.detail(), error.exit_code()), (reason, "Why.", exit));
        }
        let read = super::readable(Outcome::success(1)).unwrap();
        assert_eq!(read, serde_json::json!({"ok": true, "value": 1}));
    }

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
    fn only_a_key_that_names_itself_as_its_holder_asks_to_share() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let key = crate::state::KeyFile::generate().unwrap();
        let me = crate::host::identity_of(&key).unwrap();
        let p = me.public();
        let mut asks = serde_json::json!({"label": "Phone", "roles": ["approve", "control"],
            "key": {"form": "raw", "signing": STANDARD.encode(&p.signing), "agreement": STANDARD.encode(&p.agreement)}});
        assert!(!super::asks_to_share(&asks));
        // The app names the device the key is on, so that the key goes when the device does.
        asks["holder"] = serde_json::json!("0123456789abcdef0123456789abcdef");
        assert!(!super::asks_to_share(&asks));
        asks["holder"] = serde_json::json!(me.id());
        assert!(super::asks_to_share(&asks));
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

    /// A service named alone brings none of the records the request asked for beside it, and the
    /// person is told what was asked for and not given.
    #[test]
    fn approving_a_service_gives_only_what_is_named() {
        let place = "https://deploy.example/staging";
        let asked = json!({"records": [
            {"namespace": "notes", "access": "write"}, {"namespace": "reading.books", "access": "read"},
        ], "services": [
            {"audience": place, "purposes": ["deploy", "log"]},
            {"audience": "https://deploy.example/production", "purposes": ["deploy"]},
        ]});
        let service = |audience, purposes| service_terms(Some(audience), Some(purposes)).unwrap();
        let give = |read, services: Option<Value>| approval_terms(&asked, read, None, None, None, services.as_ref());

        let alone = give(None, service(place, "deploy")).unwrap();
        assert_eq!(alone, json!({"services": [{"audience": place, "purposes": ["deploy"]}]}));
        assert_eq!(left_out(&asked, &alone), [
            "log at https://deploy.example/staging",
            "signing for https://deploy.example/production (add --service https://deploy.example/production \
             --purposes deploy to give it)",
            &format!("write in {} (add --write notes to give it)", crate::words::part("notes")),
            &format!("read in {} (add --read reading.books to give it)", crate::words::part("reading.books")),
        ]);

        let both = give(v(&["notes"]), service(place, "deploy,log")).unwrap();
        assert_eq!(both["records"], json!([{"namespace": "notes", "access": "read"}]));
        assert!(left_out(&asked, &both).iter().any(|l| l.starts_with("write in")), "less than was asked");
        // Records alone bring no service, and nothing named is dropped without a word.
        assert!(give(v(&["notes"]), None).unwrap().get("services").is_none());
        for (audience, purposes) in [("https://other.example", "deploy"), (place, "deploy,wipe")] {
            let refused = give(v(&["notes"]), service(audience, purposes)).unwrap_err();
            assert!(refused.detail().contains("never widens"), "{refused:?}");
        }
        let mut starts = json!({"services": asked["services"], "depth": 1});
        let with = starts.clone();
        starts.as_object_mut().unwrap().remove("depth");
        assert_eq!(left_out(&with, &starts), ["starting its own short sessions there"]);
        let any = json!({"services": [{"audience": place, "purposes": ["*"]}]});
        let one = approval_terms(&any, None, None, None, None, service(place, "deploy").as_ref()).unwrap();
        assert_eq!(left_out(&any, &one), ["every other purpose at https://deploy.example/staging"]);
        assert!(left_out(&asked, &asked).is_empty());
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
    fn keys_given_again_go_on_from_the_one_named() {
        let e = |ns: &str, no: u64| (ns.to_owned(), no);
        assert_eq!(epoch_named("reading.books:2001").unwrap(), e("reading.books", 2001));
        for bad in ["2", "notes", "notes:", "notes:0", "notes:x", ":3", "Notes:3"] {
            assert_eq!(epoch_named(bad).unwrap_err().reason(), "usage", "{bad}");
        }
        let parts = vec![vec![e("notes", 1), e("notes", 2)], vec![e("books", 1), e("books", 2)], vec![e("books", 3)]];
        assert_eq!(
            epochs_from(parts.clone(), None),
            [vec![e("books", 1), e("books", 2)], vec![e("books", 3), e("notes", 1)], vec![e("notes", 2)]]
        );
        assert_eq!(epochs_from(parts.clone(), Some(&e("books", 3))), [vec![e("books", 3), e("notes", 1)], vec![e("notes", 2)]]);
        // A part that is gone since goes on with the next one.
        assert_eq!(epochs_from(parts.clone(), Some(&e("listening", 9))), [vec![e("notes", 1), e("notes", 2)]]);
        assert!(epochs_from(parts, Some(&e("notes", 3))).is_empty());

        let limit = || CliError::refused("malformed", "rate: the limit");
        let stopped = stopped_at(limit(), &e("notes", 2), None);
        assert_eq!(stopped.reason(), "malformed");
        assert_eq!(stopped.detail(), "rate: the limit. Go on from here with --share-again --from notes:2");
        let unsent = stopped_at(limit(), &e("notes", 2), Some(&CliError::transport("no network")));
        assert_eq!(unsent.reason(), "malformed");
        assert!(unsent.detail().contains("--from notes:2") && unsent.detail().contains("no network"), "{unsent}");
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
        assert_eq!(
            split_home("https://h.test:8443/v1/libraries/a-1").unwrap(),
            ("https://h.test:8443".into(), Some("a-1".into()))
        );
        assert_eq!(split_home("https://H.test:443").unwrap(), ("https://h.test".into(), None));
        for bad in ["http://h.test", "https://h.test:0", "https://h.test:", "https://h.test:08443", "https://a@h.test", "h.test"] {
            assert!(split_home(bad).is_err(), "{bad}");
        }
        // A home to add is named in full; one that a library has is found as it is.
        for add in [new_home, crate::copy::allowed] {
            let Err(CliError::Usage(said)) = add("https://10.1") else { panic!() };
            assert!(said.contains("an IPv4 address written in full"), "{said}");
        }
        assert_eq!(split_home("https://10.1/v1/libraries/a-1").unwrap(), ("https://10.1".into(), Some("a-1".into())));
        assert!(same_place("https://Home.Example/", "https://home.example") && same_place("https://10.1/", "https://10.1"));
        assert!(!same_place("https://10.1", "https://10.0.0.1"));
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
