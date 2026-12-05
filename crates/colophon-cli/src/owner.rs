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
//! the request envelope, no padding). The phone's "Let an App or Agent In" and `approve` read
//! that line; the requester's next command reads the history and is admitted by itself.
//!
//! Keys are software keys in mode-0600 files. Ported from `examples/rehearsal_owner.rs`, which
//! stays as the rehearsal tool for test homes.
use crate::args::{default_kinds, Ask};
use crate::commands::Reply;
use crate::dir::{list_members, lock, MemberDir, Replica};
use crate::error::{CliError, CliResult};
use crate::host::{fresh, identity_of, sign_steps, Env, Session};
use crate::state::{KeyFile, MemberFile};
use crate::transport::{home_result, HttpRequest};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use colophon_core::domain::NAMESPACES;
use colophon_core::v05::account::{
    finish_request, prepare_request, request_info, Account, Change, CreateParams, CreateProgress,
    Creation, Identity, RevokeKeep,
};
use colophon_core::v05::encoding::{decode_base64, digest, strict_parse};
use colophon_core::v05::engine::exchange::Method;
use colophon_core::v05::engine::paths::pending_path;
use colophon_core::v05::ids::AccountId;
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

fn usage(s: impl Into<String>) -> CliError {
    CliError::Usage(s.into())
}

fn ok(value: Value, text: String) -> Reply {
    Reply {
        value,
        text: Some(text),
        exit: 0,
    }
}

/// Run `name` with its own options.
pub fn run(env: &mut Env, wanted: Option<&str>, name: &str, rest: &[String]) -> CliResult<Reply> {
    match name {
        "create" => create(env, rest),
        "request" => request(env, wanted, rest),
        "approve" => approve(env, wanted, rest),
        "members" => {
            no_more(rest)?;
            members(env, wanted)
        }
        "revoke" => revoke(env, wanted, rest),
        "proposals" => proposals(env, wanted, rest),
        "accept" | "decline" => resolve(env, wanted, name == "accept", rest),
        "mcp" => crate::relay::serve(env, wanted, rest),
        "mcp-pairings" | "mcp-approve" | "mcp-deny" | "mcp-revoke" => {
            crate::relay::command(env, wanted, name, rest)
        }
        "import" => {
            // The owner's device when this directory holds a library's key; otherwise the one
            // member here, within its own access.
            let s = if list_members(&env.root)?.iter().any(|m| m.name == OWNER) {
                device_session(env, wanted)?
            } else {
                let mut s = crate::join::open(env, crate::dir::select_member(&env.root, wanted)?)?;
                s.sync(env)?;
                s
            };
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
fn dirs(env: &Env, wanted: Option<&str>) -> CliResult<(MemberDir, MemberDir)> {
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
                "this directory holds several libraries' keys: pass --as <account>/owner",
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
    now: i64,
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
        policy: None,
        signers: vec![me.clone()],
        rekey_signers: vec![me.clone()],
        vault_seed: fresh()?,
        entropy: fresh()?,
        epoch_seed: fresh()?,
    };
    let creation = Creation::begin(params, Identity::Controller(me), now)?;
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

/// `https://host[:port]/v1/libraries/<slot>` as `(origin, slot)`.
fn split_home(home: &str) -> CliResult<(String, String)> {
    let bad = || usage("--home is https://host[:port]/v1/libraries/<slot>");
    let (scheme, rest) = home.split_once("://").ok_or_else(bad)?;
    if scheme != "https" && scheme != "http" {
        return Err(bad());
    }
    let (authority, path) = rest.split_once('/').ok_or_else(bad)?;
    if authority.is_empty() || authority.contains('@') {
        return Err(bad());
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
    Ok((format!("{scheme}://{authority}"), slot.to_string()))
}

/// The home's signed member request for `account` at `base`, from its provisioning door.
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
        return Err(CliError::refused(
            code.trim_start_matches("refused:"),
            &format!("the home would not give the library a place: {code}"),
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
    Ok(answer.body)
}

fn create(env: &mut Env, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--home", "--namespaces", "--label"], &[])?;
    no_more(&o.positionals)?;
    let home = o
        .get("--home")
        .ok_or_else(|| usage("create needs --home https://host/v1/libraries/<slot>"))?
        .trim_end_matches('/')
        .to_string();
    let (origin, slot) = split_home(&home)?;
    let label = o.get("--label").unwrap_or("Owner").to_string();
    if label.is_empty() || label.len() > 200 || label.chars().any(char::is_control) {
        return Err(usage(
            "a label is 1 to 200 bytes, without control characters",
        ));
    }
    let mut spaces: Vec<String> = match o.list("--namespaces")? {
        Some(n) => n,
        None => NAMESPACES.iter().map(|s| s.to_string()).collect(),
    };
    spaces.sort();
    spaces.dedup();
    if let Some(n) = spaces.iter().find(|n| !NAMESPACES.contains(&n.as_str())) {
        return Err(usage(format!(
            "`{n}` is not a built-in namespace: create the library, then add it with \
             `colophon namespace add`"
        )));
    }
    if list_members(&env.root)?.iter().any(|m| m.name == OWNER) {
        return Err(usage(
            "this directory already holds a library's key: use another --dir for a new library",
        ));
    }
    let now = env.now();

    // 1. The account, made here: its one controller, its namespaces, its first epochs.
    let owner_key = KeyFile::generate()?;
    let owner_id = identity_of(&owner_key)?;
    let me = owner_id.id();
    let account = create_account(&owner_id, &label, spaces.clone(), now)?;
    let account_id = account.id().as_str().to_string();

    // 2. The home's place for it, and the home's member request.
    let home_request = provision(env, &origin, &slot, &home, &account_id)?;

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

    // 5. This machine's device: write on every namespace, let in by the library's key.
    let device_key = KeyFile::generate()?;
    let device_id = identity_of(&device_key)?;
    let dp = device_id.public();
    let device_label = format!("{label}'s device");
    let terms = json!({"records": spaces.iter()
        .map(|ns| json!({"namespace": ns, "access": "write"})).collect::<Vec<_>>()});
    let at = owner.engine.account().now_ms();
    let prepared = prepare_request(&RequestSpec {
        account: &AccountId::parse(&account_id)?,
        signing: &dp.signing,
        agreement: &dp.agreement,
        label: &device_label,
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

    // 6. The device's directory, holding what the library's key holds.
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
            &home,
            (head.0, &head.1),
            &device_label,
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
    Ok(ok(
        json!({"ok": true, "account": account_id, "home": home, "device": device_request.member,
               "namespaces": spaces, "seq": seq, "head": head}),
        format!("Made library {account_id} at {home}."),
    ))
}

/// Let `request` in with `terms`, as the library's key. The request was read from the
/// requester's own output: this machine's stand-in for scanning it (§9.1).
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
        ],
        &[],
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
    let terms = request_terms(
        role,
        o.list("--read")?,
        o.list("--propose")?,
        o.list("--write")?,
    )?;
    let member = wanted.map(|w| w.rsplit('/').next().unwrap_or(w));
    let (value, line) = crate::join::request(env, member, home, account, role, label, terms)?;
    if value["joined"] == true {
        env.say("This member is already let in.");
    } else {
        env.say(
            "Give this line to the library's owner: in the app, Settings > Library > Let an App \
             or Agent In; or `colophon approve <line>`. Then run any command here.",
        );
    }
    Ok(ok(value, line))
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
            "name what to ask for with --read, --propose or --write <namespace,...>",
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
    let (n, unit) = duration.split_at(duration.len().saturating_sub(1));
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
) -> CliResult<Value> {
    let obj = asked
        .as_object()
        .ok_or_else(|| CliError::refused("malformed", "the request's terms are not an object"))?;
    if let Some(k) = obj
        .keys()
        .find(|k| !matches!(k.as_str(), "records" | "services" | "expires"))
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
        if allowed > 0 {
            if let Some(k) = e.get("kinds") {
                r["kinds"] = k.clone();
            }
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
    if records.is_empty() {
        return Err(CliError::refused(
            "notGranted",
            "the request and these options have no access in common",
        ));
    }
    let mut terms = json!({"records": records});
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
    let mut parts: Vec<String> = terms["records"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            format!(
                "{} {}",
                e["access"].as_str().unwrap_or("?"),
                e["namespace"].as_str().unwrap_or("?")
            )
        })
        .collect();
    parts.push(match terms["expires"].as_str() {
        Some(e) => format!("until {e}"),
        None => "with no end".into(),
    });
    parts.join(", ")
}

fn approve(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(
        rest,
        &["--read", "--propose", "--write", "--expires"],
        &["--yes", "-y"],
    )?;
    let [line] = o.positionals.as_slice() else {
        return Err(usage(
            "approve takes the one request line the app or agent printed",
        ));
    };
    let raw = read_request_line(line)?;
    let info = request_info(&raw)
        .map_err(|e| CliError::refused("malformed", &format!("that request: {e}")))?;
    let (owner, _) = dirs(env, wanted)?;
    let mut s = Session::open(env, owner)?;
    s.sync(env)?;
    let now = s.engine.account().now_ms();
    let expires_ms = o.get("--expires").map(|d| expiry(d, now)).transpose()?;
    let terms = approval_terms(
        &info.terms,
        o.list("--read")?,
        o.list("--propose")?,
        o.list("--write")?,
        expires_ms,
    )?;
    env.say(&format!(
        "\"{}\" ({}) asks for {}.\n  Its key: {}\n  Letting it in: {}.",
        info.label,
        info.kind,
        describe(&info.terms),
        info.member,
        describe(&terms),
    ));
    if !(o.has("--yes") || o.has("-y")) {
        if let Some(ask) = env.confirm.as_mut() {
            if !ask("Let it in? [y/N] ") {
                return Err(usage("not let in"));
            }
        }
    }
    approve_request(&mut s, &raw, terms.clone())?;
    s.sync(env)?;
    Ok(ok(
        json!({"ok": true, "approved": info.member, "label": info.label, "role": info.kind,
               "granted": terms}),
        format!("Let \"{}\" in: {}.", info.label, describe(&terms)),
    ))
}

// ---------------------------------------------------------------------------------------------
// members and revoke

fn members(env: &mut Env, wanted: Option<&str>) -> CliResult<Reply> {
    let (owner, _) = dirs(env, wanted)?;
    let mut s = Session::open(env, owner)?;
    if let Err(e) = s.sync(env) {
        env.say(&format!(
            "listing this machine's copy; the sync failed: {}",
            e.detail()
        ));
    }
    let list = s.engine.members();
    let now = env.now();
    let lines: Vec<String> = list
        .iter()
        .map(|m| {
            let state = if m.member.revoked_at.is_some() {
                "removed".to_string()
            } else if m.expires_ms.is_some_and(|e| e <= now) {
                "ended".to_string()
            } else if let Some(e) = m.expires_ms {
                format!("until {}", format_date(e))
            } else {
                "no end".to_string()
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
    let value = serde_json::to_value(&list).map_err(|e| CliError::local(e.to_string()))?;
    Ok(ok(json!({"ok": true, "members": value}), lines.join("\n")))
}

fn revoke(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &[], &[])?;
    let [target] = o.positionals.as_slice() else {
        return Err(usage(
            "revoke takes one member: its ID, a prefix of it, or its label",
        ));
    };
    let (owner, _) = dirs(env, wanted)?;
    let mut s = Session::open(env, owner)?;
    s.sync(env)?;
    let live: Vec<_> = s
        .engine
        .members()
        .into_iter()
        .filter(|m| m.member.revoked_at.is_none() && !m.home)
        .collect();
    let exact: Vec<_> = live.iter().filter(|m| &m.member.id == target).collect();
    let found: Vec<_> = if exact.is_empty() {
        live.iter()
            .filter(|m| m.member.id.starts_with(target.as_str()) || &m.member.label == target)
            .collect()
    } else {
        exact
    };
    let m = match found.as_slice() {
        [one] => (*one).clone(),
        [] => {
            return Err(CliError::refused(
                "unknownMember",
                &format!(
                    "no member with access matches `{target}` (`colophon members` lists them)"
                ),
            ))
        }
        _ => {
            return Err(usage(format!(
                "`{target}` matches several members: give more of the ID"
            )))
        }
    };
    if m.member.id == s.id() {
        return Err(usage("this is the library's own key"));
    }
    let me = s.id().to_string();
    let action =
        s.engine
            .account()
            .begin_revoke(&m.member.id, &RevokeKeep::Everything, &[me], fresh()?)?;
    s.act(action)?;
    s.sync(env)?;
    Ok(ok(
        json!({"ok": true, "revoked": m.member.id, "label": m.member.label}),
        format!("Removed \"{}\": its access has ended.", m.member.label),
    ))
}

// ---------------------------------------------------------------------------------------------
// proposals, accept and decline (as this machine's device)

fn device_session(env: &mut Env, wanted: Option<&str>) -> CliResult<Session> {
    let (_, device) = dirs(env, wanted)?;
    let mut s = Session::open(env, device)?;
    s.sync(env)?;
    Ok(s)
}

fn proposals(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let o = Opts::parse(rest, &["--namespace"], &[])?;
    no_more(&o.positionals)?;
    let s = device_session(env, wanted)?;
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
        .map(|p| {
            let v = serde_json::to_value(p).unwrap_or(Value::Null);
            format!(
                "{}  {}  {}  {}",
                v["id"].as_str().unwrap_or("?"),
                v["namespace"].as_str().unwrap_or("?"),
                v["kind"].as_str().unwrap_or("?"),
                v["state"].as_str().unwrap_or("?"),
            )
        })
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
    if o.positionals.is_empty() || o.positionals.len() > 64 {
        return Err(usage("name 1 to 64 proposals"));
    }
    let mut s = device_session(env, wanted)?;
    let action = s
        .engine
        .account()
        .begin_resolution(&ns, accept, &o.positionals, fresh()?)?;
    s.act(action)?;
    s.sync(env)?;
    let word = if accept { "accepted" } else { "declined" };
    Ok(ok(
        json!({"ok": true, "namespace": ns, "proposals": o.positionals, "resolution": word}),
        format!(
            "{} {} proposal(s) in {ns}.",
            if accept { "Accepted" } else { "Declined" },
            o.positionals.len()
        ),
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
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
        let all = approval_terms(&asked, None, None, None, None).unwrap();
        assert_eq!(all["records"], asked["records"]);
        assert_eq!(all["expires"], "2030-01-01T00:00:00Z");
        let some = approval_terms(
            &asked,
            v(&["reading.saved"]),
            v(&["notes"]),
            v(&["reading.books"]),
            Some(0),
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
        assert!(approval_terms(&asked, v(&["connections"]), None, None, None).is_err());
        assert!(approval_terms(
            &json!({"records": [], "serves": ["home"]}),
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
            ("https://h.test".into(), "a-1".into())
        );
        assert!(split_home("https://h.test/v1/libraries/").is_err());
        assert!(split_home("https://h.test/x/a").is_err());
        assert_eq!(expiry("1d", 0).unwrap(), 86_400_000);
        assert!(expiry("7", 0).is_err());
        assert!(expiry("0d", 0).is_err());
    }
}
