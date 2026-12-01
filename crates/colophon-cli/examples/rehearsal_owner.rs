//! A development owner for rehearsals: it plays the account's device, so an agent's
//! `colophon join` can be approved against a test home before any shipped app can approve one.
//! It is an example, never installed with `colophon`, and it is for test homes only.
//!
//! It keeps, in its own directory (`--dir`, required):
//!
//! - `<account>/owner`: the account's one controller (approve, control, recover), opened
//!   through its own sealed slot;
//! - `<account>/device`: a device member admitted by that controller with `write` on every
//!   built-in namespace, which makes the person's own writes and resolves proposals.
//!
//! Both use `colophon`'s member directory, host and transport code. Keys are software keys in
//! mode-0600 files, like an agent's.
//!
//! ```text
//! rehearsal_owner --dir <dir> [--home <url>] <command>
//!   create [--slot <name>] [--prefix <url>] [--label <label>]
//!       make an account on the home given by --home (an origin, https://host[:port]), with
//!       one device and the built-in namespaces; provision its slot at <home>/v1/provision
//!       (with COLOPHON_PROVISION_TOKEN as the bearer token when set) and print an invite
//!       {"home","account","seq","head"} for `colophon join`
//!   approve --request <base64|@file> --access <namespace>:<level>... [--days <n>]
//!       [--writes <n>] [--allow-exceptions] [--yes]
//!       show a join request and approve it: only the namespaces named, at most the level asked
//!       for, with the kinds asked for (the level's defaults when none were); kinds outside
//!       the level's defaults are dropped unless --allow-exceptions
//!   call <tool> [--input ...] [--request-id <id>]   the device's own tool call
//!   query <tool> [--input ...]                      the device's own read
//!   seed-tawny                                       publish the synthetic read-later fixture
//!   proposals [--namespace <namespace>]             proposals and how each was resolved
//!   accept|decline --namespace <namespace> <proposal>...
//!   members                                         members, with kind, terms and expiry
//!   sync                                            catch up with the home
//! ```
//!
//! A home whose name does not mark it as a test home (a loopback address, a reserved test
//! domain, or a name with a label such as `staging`, `dev`, `test`, `qa`, `sandbox` or
//! `preview`) is refused unless `--home` names it on every command. Output is JSON on standard
//! output; diagnostics and the approval summary go to standard error.
#![forbid(unsafe_code)]

#[path = "rehearsal/tawny.rs"]
mod tawny;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_cli::args;
use colophon_cli::commands::{self, Reply};
use colophon_cli::dir::{hex, list_members, lock, MemberDir, Replica};
use colophon_cli::error::{CliError, CliResult};
use colophon_cli::host::{fresh, identity_of, sign_steps, Env, Session};
use colophon_cli::join::exceptions;
use colophon_cli::state::{KeyFile, MemberFile};
use colophon_cli::transport::{home_result, HttpRequest};
use colophon_core::domain::NAMESPACES;
use colophon_core::v05::account::{
    finish_request, prepare_request, request_info, Account, Change, CreateParams, CreateProgress,
    Creation, Identity,
};
use colophon_core::v05::encoding::{decode_base64, digest, strict_parse};
use colophon_core::v05::engine::exchange::Method;
use colophon_core::v05::engine::paths::pending_path;
use colophon_core::v05::ids::AccountId;
use colophon_core::v05::pairing::{scanned_request, FailureLimiter};
use colophon_core::v05::slots::SlotPlan;
use colophon_core::v05::write::authority::TransitionRule;
use colophon_core::v05::write::calls::RequestSpec;
use colophon_core::v05::write::format_date;
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// The controller's directory name.
pub const OWNER: &str = "owner";
/// The device member's directory name.
pub const DEVICE: &str = "device";
const DAY_MS: i64 = 86_400_000;

fn usage(s: impl Into<String>) -> CliError {
    CliError::Usage(s.into())
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let (dir, rest) = match take_dir(&argv) {
        Ok(x) => x,
        Err(e) => finish(Err(e)),
    };
    let mut env = Env::process(dir, true);
    finish(run(&mut env, &rest))
}

/// `--dir <path>` out of the arguments: required, so the owner's keys never land in a default
/// place by accident.
fn take_dir(argv: &[String]) -> CliResult<(std::path::PathBuf, Vec<String>)> {
    let mut dir = None;
    let mut rest = Vec::new();
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        if a == "--dir" {
            let d = it.next().ok_or_else(|| usage("--dir needs a directory"))?;
            dir = Some(std::path::PathBuf::from(d));
        } else {
            rest.push(a.clone());
        }
    }
    let dir = dir.ok_or_else(|| {
        usage("--dir <directory> is required: the owner's keys are kept there and nowhere else")
    })?;
    Ok((dir, rest))
}

fn finish(outcome: CliResult<Reply>) -> ! {
    match outcome {
        Ok(r) => {
            println!("{}", r.value);
            std::process::exit(r.exit)
        }
        Err(e) => {
            println!("{}", e.to_json());
            eprintln!("rehearsal_owner: {}", e.detail());
            std::process::exit(e.exit_code())
        }
    }
}

fn ok(value: Value) -> Reply {
    Reply {
        value,
        text: None,
        exit: 0,
    }
}

/// Whether a home's address marks it as a test home: a loopback address, a reserved test
/// domain (`.test`, `.example`, `.invalid`, `.localhost`, `.local`, `.internal`), or a name
/// with a label such as `staging`, `dev`, `test`, `qa`, `sandbox` or `preview`.
pub fn looks_like_test_home(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    }
    .to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    if host == "localhost"
        || host == "::1"
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|a| a.is_loopback())
    {
        return true;
    }
    const DOMAINS: [&str; 6] = [
        "test",
        "example",
        "invalid",
        "localhost",
        "local",
        "internal",
    ];
    const LABELS: [&str; 11] = [
        "staging",
        "stage",
        "dev",
        "development",
        "test",
        "testing",
        "qa",
        "sandbox",
        "preview",
        "rehearsal",
        "localhost",
    ];
    host.rsplit('.')
        .next()
        .is_some_and(|d| DOMAINS.contains(&d))
        || host.split(['.', '-']).any(|l| LABELS.contains(&l))
}

/// The origin of a URL: `scheme://authority`.
fn origin_of(url: &str) -> CliResult<String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| usage(format!("not a URL: {url}")))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(usage(format!("not a home address: {url}")));
    }
    Ok(format!("{scheme}://{authority}"))
}

/// Run the owner's command line (everything after `--dir`), with `env.root` as the directory.
pub fn run(env: &mut Env, argv: &[String]) -> CliResult<Reply> {
    let mut home = None;
    let mut rest = Vec::new();
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        if a == "--home" {
            home = Some(
                it.next()
                    .ok_or_else(|| usage("--home needs an address"))?
                    .trim_end_matches('/')
                    .to_string(),
            );
        } else {
            rest.push(a.clone());
        }
    }
    let Some((command, rest)) = rest.split_first() else {
        return Err(usage(
            "which command? create, approve, call, query, proposals, accept, decline, members, sync",
        ));
    };
    if command == "create" {
        let home = home.ok_or_else(|| usage("create needs --home <origin>"))?;
        return create(env, &home, rest);
    }
    let (owner, device) = dirs(env)?;
    let kept = MemberFile::load(&owner)?.home;
    match &home {
        Some(h) if origin_of(h)? != origin_of(&kept)? => {
            return Err(usage(format!(
                "this directory's account is served by {kept}, not {h}"
            )))
        }
        Some(_) => {}
        None if !looks_like_test_home(&kept) => {
            return Err(usage(format!(
                "{kept} does not look like a test home: name it with --home on every command"
            )))
        }
        None => {}
    }
    match command.as_str() {
        "seed-tawny" => {
            no_more(rest)?;
            if !looks_like_test_home(&kept) {
                return Err(usage("seed-tawny requires a test home"));
            }
            tawny::seed(env, device)
        }
        "approve" => approve(env, &owner, rest),
        "members" => {
            no_more(rest)?;
            members(env, &owner)
        }
        "call" | "query" => {
            let mut a = vec![
                "--as".to_string(),
                format!("{}/{}", device.account, DEVICE),
                command.clone(),
            ];
            a.extend(rest.iter().cloned());
            commands::run(env, &args::parse(&a)?)
        }
        "proposals" => proposals(env, &device, rest),
        "accept" | "decline" => resolve(env, &device, command == "accept", rest),
        "sync" => {
            no_more(rest)?;
            let mut o = Session::open(env, owner)?;
            o.sync(env)?;
            drop(o);
            let mut d = Session::open(env, device)?;
            let synced = d.sync(env)?;
            Ok(ok(
                json!({"ok": true, "stored": synced.stored, "changed": synced.changed}),
            ))
        }
        other => Err(usage(format!("unknown command `{other}`"))),
    }
}

fn no_more(rest: &[String]) -> CliResult<()> {
    match rest.first() {
        None => Ok(()),
        Some(a) => Err(usage(format!("unexpected `{a}`"))),
    }
}

/// The owner's and the device's directories: one account per `--dir`.
fn dirs(env: &Env) -> CliResult<(MemberDir, MemberDir)> {
    let all = list_members(&env.root)?;
    let owners: Vec<&MemberDir> = all.iter().filter(|m| m.name == OWNER).collect();
    let [owner] = owners.as_slice() else {
        return Err(CliError::standing(
            "notJoined",
            "this directory keeps no account (or several): run `create` with a fresh --dir",
        ));
    };
    let device = MemberDir::new(&env.root, &owner.account, DEVICE)?;
    Ok(((*owner).clone(), device))
}

// ---------------------------------------------------------------------------------------------
// create

/// Where everything a created account holds is stored, as the engine would store it.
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

/// The built-in namespaces, sorted.
fn all_namespaces() -> Vec<String> {
    let mut namespaces: Vec<String> = NAMESPACES.iter().map(|s| s.to_string()).collect();
    namespaces.sort();
    namespaces
}

/// A new account whose one controller is `owner`, over the built-in namespaces.
fn create_account(
    owner: &colophon_core::v05::vault::SoftwareIdentity,
    label: &str,
    now: i64,
) -> CliResult<Account> {
    let me = owner.id();
    let p = owner.public();
    let params = CreateParams {
        label: label.into(),
        namespaces: all_namespaces(),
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
        policy: None,
        signers: vec![me.clone()],
        rekey_signers: vec![me.clone()],
        vault_seed: fresh()?,
        entropy: fresh()?,
        epoch_seed: fresh()?,
    };
    let creation = Creation::begin(params, Identity::Controller(me), now)?;
    if !creation.prf_requests().is_empty() {
        return Err(CliError::local("this account would need a passkey"));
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

/// The home's signed member request for `account` at `base`, from the provisioning door.
fn provision(
    env: &mut Env,
    origin: &str,
    slot: &str,
    base: &str,
    account: &str,
) -> CliResult<Vec<u8>> {
    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    let token = Zeroizing::new(std::env::var("COLOPHON_PROVISION_TOKEN").unwrap_or_default());
    if !token.is_empty() {
        headers.push(("Authorization".into(), format!("Bearer {}", token.as_str())));
    }
    let request = HttpRequest {
        method: Method::Post,
        url: format!("{origin}/v1/provision"),
        headers,
        body: json!({"slot": slot, "base": base, "account": account})
            .to_string()
            .into_bytes(),
    };
    let answer = env.send(&request);
    // The bearer token is in the request's headers: overwrite it before anything else.
    let mut request = request;
    for (_, v) in &mut request.headers {
        zeroize::Zeroize::zeroize(v);
    }
    let answer = answer?;
    if answer.status != 200 {
        let code = home_result(&answer).unwrap_or_else(|| format!("status {}", answer.status));
        return Err(CliError::refused(
            code.trim_start_matches("refused:"),
            &format!("the home's provisioning door refused the slot: {code}"),
        ));
    }
    let info = request_info(&answer.body)
        .map_err(|_| CliError::refused("malformed", "the door's answer is not a member request"))?;
    if info.kind != "server" || info.terms != json!({"serves": ["home"]}) {
        return Err(CliError::refused(
            "malformed",
            "the door's answer is not a home's member request",
        ));
    }
    Ok(answer.body)
}

fn create(env: &mut Env, home: &str, rest: &[String]) -> CliResult<Reply> {
    let mut slot = None;
    let mut prefix = None;
    let mut label = "Rehearsal owner".to_string();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| usage(format!("{a} needs a value")))
        };
        match a.as_str() {
            "--slot" => slot = Some(value()?),
            "--prefix" => prefix = Some(value()?),
            "--label" => label = value()?,
            other => return Err(usage(format!("create: unknown option `{other}`"))),
        }
    }
    let origin = origin_of(home)?;
    if origin != home {
        return Err(usage(
            "--home is the home's origin, https://host[:port], with no path",
        ));
    }
    if !looks_like_test_home(&origin) {
        env.say(&format!(
            "{origin} does not look like a test home: every later command must name it with --home"
        ));
    }
    if !list_members(&env.root)?.is_empty() {
        return Err(usage(
            "this directory already keeps an account: use a fresh --dir for a new one",
        ));
    }
    let slot = match slot {
        Some(s) => s,
        None => format!("rehearsal-{}", hex(&fresh()?[..8])),
    };
    let prefix = prefix.unwrap_or_else(|| format!("{origin}/v1/libraries/"));
    if !prefix.ends_with('/') {
        return Err(usage("--prefix ends in `/`: the slot is appended to it"));
    }
    let base = format!("{prefix}{slot}");
    let now = env.now();

    // 1. The account, made here: its one controller, its namespaces, its first epochs.
    let owner_key = KeyFile::generate()?;
    let owner_id = identity_of(&owner_key)?;
    let me = owner_id.id();
    let account = create_account(&owner_id, &label, now)?;
    let account_id = account.id().as_str().to_string();

    // 2. The home's slot for it, and the home's member request.
    let home_request = provision(env, &origin, &slot, &base, &account_id)?;

    // 3. The owner's directory, then its session over it.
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
            &base,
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
            namespaces: all_namespaces(),
            ..file
        }
        .store(&owner_dir)?;
    }
    let mut owner = Session::open(env, owner_dir)?;

    // 4. Appoint the home (recorded at once: no home witnesses time yet).
    let change = Change::homes(json!({"appoint": [{
        "request": STANDARD.encode(&home_request), "terms": {"serves": ["home"]}}]}));
    let action = owner.engine.account().begin_transition(
        &change,
        std::slice::from_ref(&me),
        TransitionRule::Control,
    )?;
    owner.act(action)?;
    if owner.engine.account().homes().is_empty() {
        return Err(CliError::local("the home's appointment was not recorded"));
    }

    // 5. The device member: write on every namespace, approved by the owner.
    let device_key = KeyFile::generate()?;
    let device_id = identity_of(&device_key)?;
    let dp = device_id.public();
    let terms = json!({"records": owner.member.namespaces.iter()
        .map(|ns| json!({"namespace": ns, "access": "write"})).collect::<Vec<_>>()});
    let at = owner.engine.account().now_ms();
    let prepared = prepare_request(&RequestSpec {
        account: &AccountId::parse(&account_id)?,
        signing: &dp.signing,
        agreement: &dp.agreement,
        label: "Rehearsal device",
        kind: "device",
        terms: terms.clone(),
        created: &format_date(at),
        custody: Some("software"),
        operator: None,
        endpoints: None,
    })?;
    let signature = sign_steps(&device_id, std::slice::from_ref(prepared.step()))?;
    let device_request = finish_request(&prepared, &signature[0])?;
    approve_request(&mut owner, &device_request.raw, terms.clone())?;

    // 6. The device's directory, holding what the owner holds.
    let device_dir = MemberDir::new(&env.root, &account_id, DEVICE)?;
    {
        device_dir.open(true)?;
        let _held = lock(&device_dir)?;
        Replica::open(&device_dir)?.store(&account_stores(owner.engine.account())?)?;
        device_key.create(&device_dir)?;
        let head = owner.engine.account().head();
        let file = MemberFile::new(
            DEVICE,
            &account_id,
            &base,
            (head.0, &head.1),
            "Rehearsal device",
            &device_request.member,
            terms,
            &device_request.raw,
            now,
        );
        MemberFile {
            joined: true,
            pinned: true,
            ..file
        }
        .store(&device_dir)?;
    }

    // 7. The first upload, then the device catches up.
    owner.sync(env)?;
    let (seq, head) = owner.engine.account().head();
    drop(owner);
    let mut device = Session::open(env, device_dir)?;
    device.sync(env)?;
    env.say(&format!(
        "Created account {account_id} at {base}, with device member {}.",
        device_request.member
    ));
    Ok(ok(
        json!({"home": base, "account": account_id, "seq": seq, "head": head}),
    ))
}

/// Approve `request` with `terms`, as the owner: the request was read from the requester's own
/// output, which is this host's stand-in for scanning it (§9.1).
fn approve_request(owner: &mut Session, request: &[u8], terms: Value) -> CliResult<()> {
    let account = owner.engine.account();
    let at = account.now_ms();
    let permit = FailureLimiter::new()
        .permit(at)
        .map_err(|e| CliError::local(format!("no pairing permit: {e:?}")))?;
    let pairing = scanned_request(account.id(), request, permit)
        .map_err(|e| CliError::refused("outOfScope", &format!("the request: {e:?}")))?;
    let me = owner.id().to_string();
    let action = account.begin_approve(request, terms, &[me], fresh()?, pairing)?;
    owner.act(action)?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// approve

/// The request: base64 of the envelope, the JSON `colophon join` prints (its `request`), or a
/// file holding either (`@file`).
fn read_request(arg: &str) -> CliResult<Vec<u8>> {
    let text = match arg.strip_prefix('@') {
        Some(path) => {
            let f = std::fs::File::open(path)
                .map_err(|e| CliError::local(format!("cannot read {path}: {e}")))?;
            args::read_limited(f, 1 << 20)?
        }
        None => arg.to_string(),
    };
    let t = text.trim();
    let b64 = if t.starts_with('{') {
        let v: Value =
            serde_json::from_str(t).map_err(|_| usage("the request file is not JSON"))?;
        v["request"]
            .as_str()
            .ok_or_else(|| usage("the JSON names no `request`"))?
            .to_string()
    } else {
        t.to_string()
    };
    STANDARD
        .decode(b64.as_bytes())
        .map_err(|_| usage("the request is not base64"))
}

fn rank(level: &str) -> Option<u8> {
    match level {
        "read" => Some(0),
        "propose" => Some(1),
        "write" => Some(2),
        _ => None,
    }
}

/// The terms to grant: each namespace `access` names, at a level no higher than the one asked
/// for, with the kinds asked for (or the level's default kinds when none were); kinds outside
/// the level's defaults only with `allow_exceptions`. Never wider than the request.
pub fn grant_terms(
    asked: &Value,
    access: &[(String, String)],
    expires_ms: i64,
    writes: Option<u64>,
    allow_exceptions: bool,
) -> CliResult<Value> {
    if access.is_empty() {
        return Err(usage(
            "name what to grant with --access <namespace>:<level>",
        ));
    }
    let asked_records = asked["records"].as_array().cloned().unwrap_or_default();
    let mut records = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (ns, level) in access {
        if !seen.insert(ns.as_str()) {
            return Err(usage(format!("`{ns}` is named twice")));
        }
        let granted = rank(level).ok_or_else(|| {
            usage(format!(
                "the level is read, propose or write, not `{level}`"
            ))
        })?;
        let entry = asked_records
            .iter()
            .find(|e| e["namespace"] == ns.as_str())
            .ok_or_else(|| {
                usage(format!(
                    "`{ns}` was not asked for: an approval never widens a request"
                ))
            })?;
        let asked_level = entry["access"].as_str().unwrap_or_default();
        if rank(asked_level).is_none_or(|a| granted > a) {
            return Err(usage(format!(
                "`{ns}` was asked for at {asked_level}: an approval never widens it to {level}"
            )));
        }
        let mut e = json!({"namespace": ns, "access": level});
        if level != "read" {
            let defaults = args::default_kinds(ns, level).unwrap_or_default();
            let kinds: Vec<String> = match entry["kinds"].as_array() {
                Some(k) => k
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|k| allow_exceptions || defaults.iter().any(|d| d == k))
                    .map(str::to_string)
                    .collect(),
                None => defaults,
            };
            if kinds.is_empty() {
                return Err(usage(format!(
                    "nothing in `{ns}` is left to grant at {level}"
                )));
            }
            e["kinds"] = json!(kinds);
        }
        records.push(e);
    }
    let mut terms = json!({"records": records, "expires": format_date(expires_ms)});
    if let Some(w) = writes {
        terms["writes"] = json!(w);
    }
    Ok(terms)
}

fn approve(env: &mut Env, owner: &MemberDir, rest: &[String]) -> CliResult<Reply> {
    let mut request = None;
    let mut access = Vec::new();
    let mut days: i64 = 7;
    let mut writes = None;
    let mut allow_exceptions = false;
    let mut yes = false;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| usage(format!("{a} needs a value")))
        };
        match a.as_str() {
            "--request" => request = Some(read_request(&value()?)?),
            "--access" => {
                let v = value()?;
                let (ns, level) = v.rsplit_once(':').ok_or_else(|| {
                    usage(format!("--access takes <namespace>:<level>, not `{v}`"))
                })?;
                access.push((ns.to_string(), level.to_string()));
            }
            "--days" => {
                days = value()?
                    .parse()
                    .ok()
                    .filter(|d| (1..=365).contains(d))
                    .ok_or_else(|| usage("--days is 1 to 365"))?
            }
            "--writes" => {
                writes = Some(
                    value()?
                        .parse::<u64>()
                        .ok()
                        .filter(|w| *w >= 1)
                        .ok_or_else(|| usage("--writes is a positive number"))?,
                )
            }
            "--allow-exceptions" => allow_exceptions = true,
            "--yes" | "-y" => yes = true,
            other => return Err(usage(format!("approve: unknown option `{other}`"))),
        }
    }
    let raw = request.ok_or_else(|| usage("approve needs --request <base64|@file>"))?;
    let info = request_info(&raw)?;
    let mut s = Session::open(env, owner.clone())?;
    s.sync(env)?;
    let now = s.engine.account().now_ms();
    let terms = grant_terms(
        &info.terms,
        &access,
        now + days * DAY_MS,
        writes,
        allow_exceptions,
    )?;
    let asked: Vec<String> = info.terms["records"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            let mut line = format!(
                "{} {}",
                e["namespace"].as_str().unwrap_or("?"),
                e["access"].as_str().unwrap_or("?")
            );
            if let Some(k) = e["kinds"].as_array() {
                let k: Vec<&str> = k.iter().filter_map(Value::as_str).collect();
                line.push_str(&format!(" ({})", k.join(", ")));
            }
            line
        })
        .collect();
    let extra = exceptions(&info.terms);
    env.say(&format!(
        "Request from \"{}\" ({}), member {}.\n  Compare this member ID with the `memberId` the \
         requester shows: it is the pairing check.\n  Asked for: {}.{}\n  Granting: {}",
        info.label,
        info.kind,
        info.member,
        asked.join("; "),
        if extra.is_empty() {
            String::new()
        } else {
            format!("\n  Exceptions asked for: {}.", extra.join("; "))
        },
        terms
    ));
    if !yes {
        let confirmed = match env.confirm.as_mut() {
            Some(ask) => ask("Approve? [y/N] "),
            None => return Err(usage("pass --yes to approve without a terminal")),
        };
        if !confirmed {
            return Err(usage("not approved"));
        }
    }
    approve_request(&mut s, &raw, terms.clone())?;
    s.sync(env)?;
    Ok(ok(json!({
        "ok": true, "approved": info.member, "label": info.label, "kind": info.kind,
        "granted": terms,
    })))
}

// ---------------------------------------------------------------------------------------------
// members, proposals, accept and decline

fn members(env: &mut Env, owner: &MemberDir) -> CliResult<Reply> {
    let mut s = Session::open(env, owner.clone())?;
    if let Err(e) = s.sync(env) {
        env.say(&format!(
            "listing from this machine's copy; the sync failed: {e}"
        ));
    }
    let members =
        serde_json::to_value(s.engine.members()).map_err(|e| CliError::local(e.to_string()))?;
    Ok(ok(json!({"ok": true, "members": members})))
}

fn namespace_arg(rest: &[String]) -> CliResult<(Option<String>, Vec<String>)> {
    let mut ns = None;
    let mut other = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        if a == "--namespace" {
            ns = Some(
                it.next()
                    .cloned()
                    .ok_or_else(|| usage("--namespace needs a namespace"))?,
            );
        } else if a.starts_with("--") {
            return Err(usage(format!("unknown option `{a}`")));
        } else {
            other.push(a.clone());
        }
    }
    Ok((ns, other))
}

fn proposals(env: &mut Env, device: &MemberDir, rest: &[String]) -> CliResult<Reply> {
    let (ns, other) = namespace_arg(rest)?;
    no_more(&other)?;
    let mut s = Session::open(env, device.clone())?;
    s.sync(env)?;
    let namespaces = match ns {
        Some(n) => vec![n],
        None => s.member.namespaces.clone(),
    };
    let mut all = Vec::new();
    for n in &namespaces {
        all.extend(s.engine.account().proposals(n));
    }
    let all = serde_json::to_value(all).map_err(|e| CliError::local(e.to_string()))?;
    Ok(ok(json!({"ok": true, "proposals": all})))
}

fn resolve(env: &mut Env, device: &MemberDir, accept: bool, rest: &[String]) -> CliResult<Reply> {
    let (ns, ids) = namespace_arg(rest)?;
    let ns = ns.ok_or_else(|| usage("name the proposals' --namespace"))?;
    if ids.is_empty() {
        return Err(usage("name at least one proposal"));
    }
    let mut s = Session::open(env, device.clone())?;
    s.sync(env)?;
    let action = s
        .engine
        .account()
        .begin_resolution(&ns, accept, &ids, fresh()?)?;
    s.act(action)?;
    s.sync(env)?;
    Ok(ok(json!({
        "ok": true, "namespace": ns, "proposals": ids,
        "resolution": if accept { "accepted" } else { "declined" },
    })))
}
