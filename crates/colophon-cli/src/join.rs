//! Joining an account as an agent member (spec §9.1, §7.3, §13.4; docs/agent-access.md §5).
//!
//! `join` makes the member key, signs a membership request of kind `agent` with custody
//! `software`, and shows the request envelope for a device of the account to scan or paste:
//! the §9.1 scan path, under which the approving device's core issues the confirmed pairing for
//! exactly this key. Nothing here can approve the member. The member then reads the history
//! with `colophon.history.read` calls signed by its own key, naming the invite's head as
//! `asOf`, and is joined only once [`verify_at_head`] accepts a history that grants it from
//! exactly its own request. Running `join` again resumes the same request.
use crate::args::{terms_for, Ask};
use crate::dir::{list_members, name_from_label, MemberDir};
use crate::error::{CliError, CliResult};
use crate::host::{fresh, identity_of, sign_steps, Env, Session};
use crate::state::{KeyFile, MemberFile};
use crate::transport::{busy, home_result, HttpRequest};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use colophon_core::v05::account::{finish_request, prepare_request};
use colophon_core::v05::encoding::{encode_base64url, is_digest, is_lower_hex, strict_parse};
use colophon_core::v05::engine::exchange::Method;
use colophon_core::v05::ids::AccountId;
use colophon_core::v05::join::{
    check_history_size, history_page_path, parse_history_page, verify_at_head, AtHead,
};
use colophon_core::v05::readers::{header_value, HEADER};
use colophon_core::v05::vault::SoftwareIdentity;
use colophon_core::v05::terms::{spelled_address, typed_address, typed_library};
use colophon_core::v05::write::calls::{
    finish_history_read, prepare_history_read, prepare_key_history_read, HistoryReadSpec, RequestSpec,
};
use colophon_core::v05::write::format_date;
use colophon_core::v05::Failure;
use serde_json::{json, Value};

/// What `join` says when it was given a home's address, not a library's.
pub const UNPINNED: &str = "That is a home's address, not a library's, so nothing here can show \
which library you would join. Use the library's address instead: Copy Library Address on the \
library page of a device that has it, or `colophon address` on the computer that keeps its key.";

/// The start of a library's ID, grouped for reading: the first 16 hex of its ID.
pub fn fingerprint(account: &str) -> String {
    let group = |s: &str| {
        s.as_bytes()
            .chunks(4)
            .take(4)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    };
    format!("library {}", group(account))
}

/// Pages of history one admission check reads (2^18 entries at 64 a page).
const MAX_PAGES: u64 = 4_096;
/// The first wait between polls, and the longest.
const POLL_FIRST_MS: u64 = 5_000;
const POLL_MAX_MS: u64 = 60_000;

/// What the person gave `join`: an invite naming the home, the account and the head of its
/// history (the recommended form, which pins them), or a home's address alone (trust on first
/// use: the account and head come from the home).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    /// The home's base URL, without a trailing `/`.
    pub home: String,
    /// The account, when the invite names it.
    pub account: Option<String>,
    /// The head, `(seq, body digest)`, when the invite names it.
    pub head: Option<(u64, String)>,
}

/// A library's address, as another device or app takes it: `<library ID> <home>`. The home is
/// its origin when the library's place there is named by its ID (the usual case), so the
/// address carries no name; otherwise the full URL of its place.
pub fn address(account: &str, home: &str) -> String {
    let home = home.trim_end_matches('/');
    match home.strip_suffix(&format!("/v1/libraries/{account}")) {
        Some(origin) if !origin.contains("/v1/") && origin.matches('/').count() == 2 => {
            format!("{account} {origin}")
        }
        _ => format!("{account} {home}"),
    }
}

/// The address of a home to add, in its one spelling, as every app takes it. A plain `http` one is
/// taken for a home on this machine; asking it still needs `COLOPHON_ALLOW_LOOPBACK_HTTP=1`.
pub(crate) fn typed_home(home: &str) -> CliResult<String> {
    typed_address(home, true).ok_or_else(|| no_home(home))
}

/// The same for a home that a library is at already, which has any address a home can have.
pub(crate) fn home_of(home: &str) -> CliResult<String> {
    spelled_address(home, true).ok_or_else(|| no_home(home))
}

fn no_home(home: &str) -> CliError {
    CliError::Usage(format!(
        "no home can have the address `{}`: it is https:// and a name of letters, digits, dots and hyphens or an IPv4 address written in full, with a port only if it isn't 443, such as https://home.example or https://home.example:8443",
        home.escape_debug()
    ))
}

/// Parse an invite: a library's address `<library ID> <home>` (see [`address`]),
/// `https://…` (a home's base), a JSON object
/// `{"home","account","seq","head"}` (`account`, `seq` and `head` optional, `seq` and `head`
/// together), or a file holding either.
pub fn parse_invite(text: &str) -> CliResult<Invite> {
    parse_invite_at(text, true)
}

fn parse_invite_at(text: &str, may_read_file: bool) -> CliResult<Invite> {
    let t = text.trim();
    if let Some((id, home)) = typed_library(t, true) {
        return Ok(Invite {
            home,
            account: Some(id),
            head: None,
        });
    }
    // A library's ID with a home that no home can be: said as that, not as a missing file.
    let home = t.split_once(char::is_whitespace).filter(|(id, _)| id.len() == 64).map_or(t, |(_, home)| home.trim_start());
    if ["https://", "http://"].iter().any(|scheme| home.get(..scheme.len()).is_some_and(|s| s.eq_ignore_ascii_case(scheme))) {
        let home = home_of(home)?;
        if t.contains(char::is_whitespace) {
            return Err(CliError::Usage("that is not a library's address (`<library id> <home>`)".into()));
        }
        return Ok(Invite {
            home,
            account: None,
            head: None,
        });
    }
    if t.starts_with('{') {
        let v: Value = serde_json::from_str(t)
            .map_err(|_| CliError::Usage("that address is not valid JSON".into()))?;
        let home = v["home"]
            .as_str()
            .ok_or_else(|| CliError::Usage("that address names no home".into()))?;
        let account = match &v["account"] {
            Value::Null => None,
            Value::String(a) if is_lower_hex(a, 64) => Some(a.clone()),
            _ => return Err(CliError::Usage("the library ID in that address is 64 hex".into())),
        };
        let head = match (&v["seq"], &v["head"]) {
            (Value::Null, Value::Null) => None,
            (Value::Number(n), Value::String(d)) if is_digest(d) => Some((
                n.as_u64()
                    .filter(|s| *s >= 1)
                    .ok_or_else(|| CliError::Usage("the seq in that address is at least 1".into()))?,
                d.clone(),
            )),
            _ => {
                return Err(CliError::Usage(
                    "the seq and head in that address come together".into(),
                ))
            }
        };
        return Ok(Invite {
            home: home_of(home)?,
            account,
            head,
        });
    }
    if may_read_file {
        let meta = std::fs::metadata(t)
            .map_err(|_| CliError::Usage(format!("`{t}` is not a library's address, a home's address or a file holding one")))?;
        if meta.len() > 65_536 {
            return Err(CliError::Usage("that file is too large to be an address".into()));
        }
        let body = std::fs::read_to_string(t)?;
        return parse_invite_at(&body, false);
    }
    Err(CliError::Usage("that is not a library's address (`<library id> <home>`)".into()))
}

/// The account and head a home's public head names (`GET {base}/head`): `(account, seq,
/// digest, the head's bytes)`. Not trusted: the head is verified with the history later, and the
/// approving device checks the account the request names.
pub(crate) fn fetch_head(env: &mut Env, home: &str) -> CliResult<(String, u64, String, Vec<u8>)> {
    let r = env.send(&HttpRequest {
        method: Method::Get,
        url: format!("{home}/head"),
        headers: vec![],
        body: vec![],
    })?;
    if matches!(r.status, 429 | 503) {
        return Err(busy(env.now(), &r));
    }
    if r.status != 200 {
        return Err(CliError::refused(
            "unavailable",
            &format!(
                "No library answers at that address ({}). Check the library's address.",
                crate::words::home_status(r.status)
            ),
        ));
    }
    let bad = || CliError::refused("malformed", "the home's head is not a head");
    let env_v = strict_parse(&r.body).map_err(|_| bad())?;
    let body = STANDARD
        .decode(env_v["body"].as_str().ok_or_else(bad)?)
        .map_err(|_| bad())?;
    let b: Value = serde_json::from_slice(&body).map_err(|_| bad())?;
    let account = b["account"]
        .as_str()
        .filter(|a| is_lower_hex(a, 64))
        .ok_or_else(bad)?;
    let seq = b["authority"]["seq"]
        .as_u64()
        .filter(|s| *s >= 1)
        .ok_or_else(bad)?;
    let digest = b["authority"]["digest"]
        .as_str()
        .filter(|d| is_digest(d))
        .ok_or_else(bad)?;
    Ok((account.into(), seq, digest.into(), r.body))
}

/// The reply of `join`.
#[derive(Debug, Clone)]
pub struct Joined {
    /// The JSON printed.
    pub value: Value,
    /// Still waiting for a person to approve.
    pub awaiting: bool,
    /// Joined, and the sync after it failed: the command fails with it.
    pub failed: Option<CliError>,
}

/// `join`: start or resume.
#[allow(clippy::too_many_arguments)]
pub fn join(
    env: &mut Env,
    as_name: Option<&str>,
    invite: &str,
    label: &str,
    asks: &[Ask],
    wait: bool,
    timeout_secs: u64,
    accept_unpinned: bool,
) -> CliResult<Joined> {
    let invite = parse_invite(invite)?;
    let terms = terms_for(asks)?;
    let name = as_name.map_or_else(|| name_from_label(label), str::to_string);
    let existing: Vec<MemberDir> = list_members(&env.root)?
        .into_iter()
        .filter(|m| m.name == name)
        .collect();
    let dir = match existing.as_slice() {
        [d] => {
            let m = MemberFile::load(d)?;
            let same = m.home == invite.home
                && m.label == label
                && m.terms == terms
                && invite.account.as_deref().is_none_or(|a| a == m.account);
            if !same {
                return Err(CliError::Usage(format!(
                    "a member named `{name}` already exists with another request: \
                     `colophon --as {name} leave` first, or pick another --as"
                )));
            }
            d.clone()
        }
        [] => start(env, &name, &invite, label, "agent", terms, accept_unpinned)?,
        _ => {
            return Err(CliError::Usage(format!(
                "`{name}` names keys of several libraries: pass --as <library id>/{name}"
            )))
        }
    };
    let member = MemberFile::load(&dir)?;
    if !member.pinned && !existing.is_empty() {
        env.say(UNPINNED);
    }
    if member.joined {
        let mut s = Session::open(env, dir)?;
        let synced = s.sync(env);
        return Ok(joined(&s, synced.err()));
    }
    let started = env.now();
    let mut interval = POLL_FIRST_MS;
    let mut shown = false;
    loop {
        match admit(env, &dir)? {
            Some(mut session) => {
                let synced = session.sync(env);
                return Ok(joined(&session, synced.err()));
            }
            None => {
                let elapsed = (env.now() - started).max(0) as u64;
                if !wait || elapsed >= timeout_secs * 1000 {
                    return Ok(Joined {
                        value: awaiting_json(&member)?,
                        awaiting: true,
                        failed: None,
                    });
                }
                if !shown {
                    env.say(&awaiting_text(&member));
                    shown = true;
                }
                (env.sleep)(interval);
                interval = (interval * 3 / 2).min(POLL_MAX_MS);
            }
        }
    }
}

/// A new member: its key, its signed request, its directory.
fn start(
    env: &mut Env,
    name: &str,
    invite: &Invite,
    label: &str,
    kind: &str,
    terms: Value,
    accept_unpinned: bool,
) -> CliResult<MemberDir> {
    let (account, seq, head, _) = fetch_head(env, &invite.home)?;
    if invite.account.as_deref().is_some_and(|a| a != account) {
        return Err(CliError::refused(
            "fork",
            "that home keeps another library than the address names",
        ));
    }
    // The account's ID pins it: it is the digest of the account's first entry, so a home cannot
    // serve another account under it. The head only says how far to read.
    let pinned = invite.account.is_some();
    let (seq, head) = invite.head.clone().unwrap_or((seq, head));
    if !pinned {
        // Trust on first use: nothing is created until the person accepts what the home named.
        env.say(UNPINNED);
        let shown = fingerprint(&account);
        env.say(&format!("The home names {shown}."));
        if !accept_unpinned {
            let asked = "Join it anyway, trusting this home? [y/N] ".to_string();
            let yes = match env.confirm.as_ref() {
                Some(ask) => (ask.borrow_mut())(&asked),
                None => {
                    return Err(CliError::Usage(
                        "a home's address needs --accept-unpinned when there is no terminal to \
                         ask on; the library's address (`<library id> <home>`) needs none"
                            .into(),
                    ))
                }
            };
            if !yes {
                return Err(CliError::Usage("not confirmed: nothing was created".into()));
            }
        }
    }
    let account_id = AccountId::parse(&account)?;
    let dir = MemberDir::new(&env.root, &account, name)?;
    dir.open(true)?;
    let _held = crate::dir::lock(&dir)?;
    if dir.exists() {
        return Err(CliError::local(format!(
            "a key named `{name}` appeared meanwhile: run this again"
        )));
    }
    let key = KeyFile::generate()?;
    let identity = identity_of(&key)?;
    let public = identity.public();
    let now = env.now();
    let created = format_date(now);
    let prepared = prepare_request(&RequestSpec {
        account: &account_id,
        signing: &public.signing,
        agreement: &public.agreement,
        label,
        kind,
        terms: terms.clone(),
        created: &created,
        custody: Some("software"),
        operator: None,
        endpoints: None,
    })?;
    let sig = sign_steps(&identity, std::slice::from_ref(prepared.step()))?;
    let request = finish_request(&prepared, &sig[0])?;
    key.create(&dir)?;
    let member = MemberFile::new(
        name,
        &account,
        &invite.home,
        (seq, &head),
        label,
        &request.member,
        terms,
        &request.raw,
        now,
    );
    let member = MemberFile { pinned, ..member };
    member.store(&dir)?;
    Ok(dir)
}

/// `request`: a member of `kind` asking `account` at `home` for `terms`, as one line for the
/// owner to approve (base64url of the request envelope, no padding: what the phone and
/// `colophon approve` read). Running it again with the same request prints the same line.
pub fn request(
    env: &mut Env,
    as_name: Option<&str>,
    home: &str,
    account: &str,
    kind: &str,
    label: &str,
    terms: Value,
) -> CliResult<(Value, String)> {
    if !is_lower_hex(account, 64) {
        return Err(CliError::Usage(
            "--account is the library's 64-hex ID".into(),
        ));
    }
    let home = home.trim_end_matches('/');
    let name = as_name.map_or_else(|| name_from_label(label), str::to_string);
    let existing: Vec<MemberDir> = list_members(&env.root)?
        .into_iter()
        .filter(|m| m.name == name && m.account == account)
        .collect();
    let dir = match existing.into_iter().next() {
        Some(d) => {
            let m = MemberFile::load(&d)?;
            if m.home != home || m.label != label || m.terms != terms {
                return Err(CliError::Usage(format!(
                    "a member named `{name}` already asked for something else: \
                     `colophon --as {name} leave` first, or pick another --as"
                )));
            }
            d
        }
        None => {
            let invite = Invite {
                home: home.to_string(),
                account: Some(account.to_string()),
                head: None,
            };
            start(env, &name, &invite, label, kind, terms, false)?
        }
    };
    let m = MemberFile::load(&dir)?;
    let raw = m.request_bytes()?;
    let line = encode_base64url(&raw);
    let check = colophon_core::v05::pairing::check_of_request(&raw)
        .map_err(|e| CliError::local(format!("this request has no check: {e:?}")))?;
    // A device's request also waits at the library's home, where the library's devices see it.
    let posted = kind == "device" && !m.joined && post_request(env, &m.home, &raw);
    let value = json!({
        "ok": true, "request": line, "member": m.name, "memberId": m.member,
        "account": m.account, "home": m.home, "label": m.label, "terms": m.terms,
        "joined": m.joined, "atHome": posted, "check": check,
    });
    Ok((value, line))
}

/// Post a device's signed request to the library's home inbox (`POST {home}/requests`). Best
/// effort: an older home keeps no inbox, and the line still works without it.
pub(crate) fn post_request(env: &mut Env, home: &str, raw: &[u8]) -> bool {
    let r = env.send(&HttpRequest {
        method: Method::Post,
        url: format!("{}/requests", home.trim_end_matches('/')),
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            (HEADER.into(), header_value(crate::host::APP, env!("CARGO_PKG_VERSION"))),
        ],
        body: raw.to_vec(),
    });
    matches!(r, Ok(r) if r.status == 200 || r.status == 201)
}

/// Open a member, admitting it first if its request was approved since it was made.
pub fn open(env: &mut Env, dir: MemberDir) -> CliResult<Session> {
    if MemberFile::load(&dir)?.joined {
        return Session::open(env, dir);
    }
    // Taking up an answer reads the home and stores the library here.
    if crate::host::Preview::active() {
        return Err(CliError::refused(
            "preview",
            "this computer hasn't opened that library yet, and a dry run doesn't: run `colophon sync` first",
        ));
    }
    match admit(env, &dir)? {
        Some(s) => Ok(s),
        None => Err(CliError::standing(
            "awaitingApproval",
            &awaiting_text(&MemberFile::load(&dir)?),
        )),
    }
}

/// Read the history as this member and judge it: the open session once admitted, or none while
/// the request waits for a person.
fn admit(env: &mut Env, dir: &MemberDir) -> CliResult<Option<Session>> {
    if MemberFile::load(dir)?.controller {
        return crate::second_key::admit(env, dir);
    }
    let held = crate::dir::lock(dir)?;
    let mut member = MemberFile::load(dir)?;
    if member.joined {
        drop(held);
        return Session::open(env, dir.clone()).map(Some);
    }
    let key = KeyFile::load(dir)?;
    let identity = identity_of(&key)?;
    match verified_history(env, &member, &identity)? {
        AtHead::NotAdmitted => Ok(None),
        AtHead::Admitted(files) => {
            crate::dir::Replica::open(dir)?.store(&files)?;
            member.joined = true;
            member.store(dir)?;
            drop(held);
            Session::open(env, dir.clone()).map(Some)
        }
    }
}

/// Check a member's exact request, history prefix and the serving home's signed head
/// before either a first admission or an existing member's catch-up after a move.
pub(crate) fn verified_history(
    env: &mut Env,
    member: &MemberFile,
    identity: &SoftwareIdentity,
) -> CliResult<AtHead> {
    let request = member.request_bytes()?;
    let account = AccountId::parse(&member.account)?;
    let mut retries = 2;
    loop {
        let (head_account, _, _, signed_head) = fetch_head(env, &member.home)?;
        if head_account != member.account {
            return Err(CliError::refused(
                "fork",
                "that home now keeps another library",
            ));
        }
        let Some(entries) = read_history(env, member, identity)? else {
            return Ok(AtHead::NotAdmitted);
        };
        let now = env.now();
        match verify_at_head(
            &account,
            member.seq,
            &member.head,
            &member.member,
            &request,
            &member.home,
            &signed_head,
            entries,
            now,
        ) {
            Ok(answer) => return Ok(answer),
            // The head may have moved. Preserve the verifier's reason if retrying fails.
            Err(Failure::Unavailable(_)) if retries > 0 => retries -= 1,
            Err(e) => return Err(e.into()),
        }
    }
}

/// Joining and checking a member link need the same public evidence. Receipts
/// count towards the download bounds, but only authority entries advance the cursor.
#[derive(Default)]
pub(crate) struct HistoryPages {
    pub(crate) objects: Vec<Vec<u8>>,
    after: u64,
    bytes: usize,
}

impl HistoryPages {
    pub(crate) fn path(&self) -> String {
        history_page_path(self.after)
    }

    /// Append one page and report whether another is needed.
    pub(crate) fn append(&mut self, body: &[u8]) -> CliResult<bool> {
        let page = parse_history_page(body)?;
        if page.more && page.entries.is_empty() {
            return Err(CliError::refused(
                "unavailable",
                "the home's history page moved nothing",
            ));
        }
        self.after += page.entries.len() as u64;
        for object in page.entries.into_iter().chain(page.receipts) {
            self.bytes = self.bytes.saturating_add(object.len());
            self.objects.push(object);
        }
        check_history_size(self.objects.len(), self.bytes)?;
        Ok(page.more)
    }
}

/// Every page of the history, read with this member's or library key's own `colophon.history.read` calls.
/// A refusal can mean approval is still pending only for a key that has never joined (§13.4).
pub(crate) fn read_history(
    env: &mut Env,
    member: &MemberFile,
    identity: &SoftwareIdentity,
) -> CliResult<Option<Vec<Vec<u8>>>> {
    let account = AccountId::parse(&member.account)?;
    let signing = identity.public().signing;
    let mut history = HistoryPages::default();
    for _ in 0..MAX_PAGES {
        let path = history.path();
        let created = format_date(env.now());
        let prepare = if member.controller { prepare_key_history_read } else { prepare_history_read };
        let prepared = prepare(&HistoryReadSpec {
            account: &account,
            as_of: (member.seq, &member.head),
            signing: &signing,
            audience: &member.home,
            path: &path,
            request_id: fresh()?,
            created: &created,
        })?;
        let sig = sign_steps(identity, std::slice::from_ref(prepared.step()))?;
        let call = finish_history_read(&prepared, &sig[0])?;
        let r = env.send(&HttpRequest {
            method: Method::Get,
            url: prepared.url().to_string(),
            headers: vec![
                ("Authorization".into(), format!("Colophon {}", encode_base64url(&call))),
                // Said from the first call on, or the home would take it for an older app's.
                (HEADER.into(), header_value(crate::host::APP, env!("CARGO_PKG_VERSION"))),
            ],
            body: vec![],
        })?;
        match r.status {
            200 => {}
            429 | 503 => {
                return Err(busy(env.now(), &r))
            }
            403 => {
                return match home_result(&r).as_deref() {
                    Some("refused:revoked") | Some("refused:notGranted") if !member.joined => Ok(None),
                    Some(code) => Err(CliError::refused(
                        code.trim_start_matches("refused:"),
                        &crate::words::home_refused("a read of the library's history", code),
                    )),
                    None => Err(CliError::refused(
                        "outOfScope",
                        "The library's home didn't let this key read the library's history.",
                    )),
                }
            }
            s => {
                return Err(CliError::refused(
                    "unavailable",
                    &crate::words::home_status(s),
                ))
            }
        }
        if !history.append(&r.body)? {
            return Ok(Some(history.objects));
        }
    }
    Err(CliError::refused(
        "unavailable",
        "the library's history is longer than this computer keeps for one key",
    ))
}

/// Kinds the request asks for outside its level's default set, as `namespace: kind`: the
/// exceptions an approver must see (docs/agent-access.md §6).
pub fn exceptions(terms: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for e in terms["records"].as_array().into_iter().flatten() {
        let (Some(ns), Some(access)) = (e["namespace"].as_str(), e["access"].as_str()) else {
            continue;
        };
        let defaults = crate::args::default_kinds(ns, access).unwrap_or_default();
        for k in e["kinds"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if !defaults.iter().any(|d| d == k) {
                out.push(format!("{ns}: {k}"));
            }
        }
    }
    out
}

fn awaiting_json(m: &MemberFile) -> CliResult<Value> {
    let raw = m.request_bytes()?;
    Ok(json!({
        "ok": false,
        "reason": "awaitingApproval",
        "detail": awaiting_text(m),
        "member": m.name,
        "memberId": m.member,
        "account": m.account,
        "home": m.home,
        "label": m.label,
        "terms": m.terms,
        "pinned": m.pinned,
        "exceptions": exceptions(&m.terms),
        "request": STANDARD.encode(&raw),
        "requestEnvelope": serde_json::from_slice::<Value>(&raw).unwrap_or(Value::Null),
    }))
}

/// Where the person who keeps the library lets this request in, by the kind of key asking.
pub fn where_to_approve(kind: &str, line: &str) -> String {
    match kind {
        "server" => format!(
            "A server is let in only on the computer that keeps the library's key: there, run \
             `colophon approve {line}`."
        ),
        "device" => format!(
            "On a device that has the library: Settings > Library > Let a Device In, and paste \
             this line. Or, on the computer that keeps the library's key: `colophon approve {line}`."
        ),
        _ => format!(
            "On a device that has the library: Settings > Library > Access > Give an App or \
             Agent Access, and paste this line. Or, on the computer that keeps the library's \
             key: `colophon approve {line}`."
        ),
    }
}

/// What a request asks for, in a person's words: "change books, read saved articles".
pub fn asks_text(terms: &Value) -> String {
    let mut parts = crate::words::abilities(terms["records"].as_array().into_iter().flatten().map(|e| {
        (e["access"].as_str().unwrap_or_default(), e["namespace"].as_str().unwrap_or_default())
    }));
    for s in terms["services"].as_array().into_iter().flatten() {
        parts.push(format!(
            "sign for {}",
            s["audience"].as_str().unwrap_or("a service")
        ));
    }
    if parts.is_empty() {
        "nothing yet".into()
    } else {
        crate::words::and_list(&parts)
    }
}

/// The words a person (or an agent relaying to one) reads while a request waits: since when,
/// for what, where the library's keeper lets it in, the line to give them, and how to stop.
pub fn awaiting_text(m: &MemberFile) -> String {
    if m.controller {
        return crate::second_key::awaiting_text(m);
    }
    let line = m
        .request_bytes()
        .map(|raw| encode_base64url(&raw))
        .unwrap_or_else(|_| m.request.clone());
    let kind = m
        .request_bytes()
        .ok()
        .and_then(|raw| colophon_core::v05::account::request_info(&raw).ok())
        .map(|i| i.kind)
        .unwrap_or_else(|| "agent".into());
    let extra = exceptions(&m.terms);
    let extra = if extra.is_empty() {
        String::new()
    } else {
        format!(
            " It also asks for kinds not offered to agents by default: {}.",
            extra.join("; ")
        )
    };
    format!(
        "Waiting since {} for the library's owner to let \"{}\" in, to {}.{}\n{}\n\n{}\n\n\
         Once it is let in, run this again (or pass --wait). To stop asking: `colophon leave`.",
        crate::words::when(m.created_ms),
        m.label,
        asks_text(&m.terms),
        extra,
        where_to_approve(&kind, &line),
        line
    )
}

fn joined(s: &Session, sync_error: Option<CliError>) -> Joined {
    let mut v = json!({
        "ok": sync_error.is_none(),
        "joined": true,
        "pinned": s.member.pinned,
        "member": s.member.name,
        "memberId": s.id(),
        "account": s.member.account,
        "home": s.member.home,
        "standing": s.state.standing,
    });
    if let Some(e) = &sync_error {
        v["sync"] = e.to_json();
    }
    Joined {
        value: v,
        awaiting: false,
        failed: sync_error,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn invites() {
        let h = "https://home.example/v1/libraries/abc";
        assert_eq!(
            parse_invite(&format!("{h}/")).unwrap(),
            Invite {
                home: h.into(),
                account: None,
                head: None
            }
        );
        let a = "c".repeat(64);
        let d = "d".repeat(64);
        let j = format!("{{\"home\":\"{h}\",\"account\":\"{a}\",\"seq\":7,\"head\":\"{d}\"}}");
        assert_eq!(
            parse_invite(&j).unwrap(),
            Invite {
                home: h.into(),
                account: Some(a.clone()),
                head: Some((7, d.clone()))
            }
        );
        assert!(parse_invite(&format!("{{\"home\":\"{h}\",\"seq\":7}}")).is_err());
        let place = format!("https://home.example/v1/libraries/{a}");
        assert_eq!(address(&a, &place), format!("{a} https://home.example"));
        assert_eq!(address(&a, h), format!("{a} {h}"));
        assert_eq!(
            parse_invite(&format!("{} https://home.example/", a.to_uppercase())).unwrap(),
            Invite {
                home: place.clone(),
                account: Some(a.clone()),
                head: None
            }
        );
        assert_eq!(parse_invite(&address(&a, h)).unwrap().home, h);
        assert!(parse_invite(&format!("{a} https://home.example extra")).is_err());
        let spaced = format!("{{\"home\": \"{h}\"}}");
        assert_eq!(parse_invite(&spaced).unwrap().home, h);
        assert!(parse_invite(&format!("{{\"home\":\"{h}\",\"account\":\"x\"}}")).is_err());
        assert!(parse_invite(&format!("{{\"home\":\"{h}\",\"seq\":0,\"head\":\"{d}\"}}")).is_err());
        assert!(parse_invite("{\"home\":\"ftp://x\"}").is_err());
        assert!(parse_invite("not an invite").is_err());
        // Every way in gives a home its one spelling, or refuses it.
        for typed in ["HTTPS://Home.Example:443/".to_string(), "{\"home\":\"HTTPS://Home.Example/\"}".into()] {
            assert_eq!(parse_invite(&typed).unwrap().home, "https://home.example", "{typed}");
        }
        // A library that is at a number already is still found there.
        for typed in ["https://10.1".to_string(), format!("{a} https://10.1"), "{\"home\":\"https://10.1\"}".into()] {
            assert!(parse_invite(&typed).unwrap().home.starts_with("https://10.1"), "{typed}");
        }
        assert_eq!(parse_invite("http://LOCALHOST:8080").unwrap().home, "http://localhost:8080");
        for bad in ["http://home.example", "https://my_home.example", "https://[::1]:8443", "https://home.example//", "https://home.example."] {
            for typed in [bad.to_string(), format!("{a} {bad}"), format!("{a}  {bad}"), format!("{{\"home\":\"{bad}\"}}")] {
                let Err(CliError::Usage(said)) = parse_invite(&typed) else { panic!("{typed}") };
                assert!(said.starts_with("no home can have the address"), "{typed}: {said}");
            }
        }
        let f = std::env::temp_dir().join(format!("colophon-cli-invite-{}", std::process::id()));
        std::fs::write(&f, &j).unwrap();
        assert_eq!(
            parse_invite(f.to_str().unwrap()).unwrap().head,
            Some((7, d))
        );
        std::fs::remove_file(f).unwrap();
    }
}
