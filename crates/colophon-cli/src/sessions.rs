//! Short sessions for a service, and the service's check of a call.
//!
//! `session start` makes a throwaway key and a link that lets it call one service for a while,
//! never past what this computer's own key was given. The file holds all a helper needs: it
//! signs with `sign --session <file>` and neither holds nor sees anything of the library.
//! `check` is the other side: what a service, or a script before a deploy, asks of a call.
use crate::commands::{ok, Reply};
use crate::error::{usage, CliError, CliResult};
use crate::host::{fresh, identity_of, sign_steps, Env, Session};
use crate::state::KeyFile;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use colophon_core::v05::calls::{Call, CallSigner};
use colophon_core::v05::ids::AccountId;
use colophon_core::v05::replay::{MemoryReplayStore, ReplayKey, ReplayStore, RETENTION_MS};
use colophon_core::v05::vault::SoftwareIdentity;
use colophon_core::v05::write::calls::{
    finish_call_unjudged, prepare_call, CallSignerSpec, CallSpec,
};
use colophon_core::v05::write::format_date;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use zeroize::{Zeroize as _, Zeroizing};

const FORMAT: &str = "colophon-cli/session/1";
/// The calls `check` has accepted, kept as long as a call can be sent again.
const SEEN_FILE: &str = "calls.json";

/// A session as its file holds it. `seed` is the session key's secret.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionFile {
    format: String,
    account: String,
    member: String,
    seq: u64,
    head: String,
    link: String,
    services: Value,
    expires: String,
    seed: String,
}
impl Drop for SessionFile {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// `session start`: `terms` is the one service asked for, `ends_ms` when it ends, `out` the file.
pub fn start(env: &Env, mut s: Session, services: Value, ends_ms: i64, out: &str) -> CliResult<Reply> {
    if s.member.controller {
        return Err(usage(
            "a session starts from an app's, agent's or server's key, not the library's own: pick it with --as",
        ));
    }
    let key = KeyFile::generate()?;
    let identity = identity_of(&key)?;
    let now = env.now();
    let account = s.engine.account();
    let (seq, head) = account.head();
    let action = account.begin_link(
        &[],
        &identity.public().signing,
        json!({"services": services.clone()}),
        now,
        ends_ms,
    )?;
    let link = s.sign_artifact(action)?;
    let expires = format_date(ends_ms);
    let file = SessionFile {
        format: FORMAT.into(),
        account: s.member.account.clone(),
        member: s.id().to_string(),
        seq,
        head,
        link: STANDARD.encode(link),
        services: services.clone(),
        expires: expires.clone(),
        seed: STANDARD.encode(&key.seed[..]),
    };
    let text = Zeroizing::new(serde_json::to_vec_pretty(&file).map_err(|e| CliError::local(e.to_string()))?);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .and_then(|mut f| f.write_all(&text).and_then(|()| f.sync_all()))
        .map_err(|e| CliError::local(format!("cannot write the session to {out}: {e}")))?;
    Ok(ok(
        json!({"ok": true, "session": out, "key": identity.id(), "services": services, "expires": expires}),
        format!(
            "A session until {} is in {out}. Whoever holds that file can {}; sign with \
             `colophon sign --session {out} --audience <a> --purpose <p>`. `colophon session end` \
             ends every session of this key at once.",
            crate::words::when(ends_ms),
            crate::join::asks_text(&json!({"services": services}))
        ),
    ))
}

/// `session end`: every session this key started stops working.
pub fn end(env: &mut Env, mut s: Session) -> CliResult<Reply> {
    let action = s.engine.account().begin_end_my_sessions()?;
    s.change(env, action)?;
    s.sync_required(env)?;
    Ok(ok(
        json!({"ok": true, "ended": true}),
        "Every session this key started has ended.".into(),
    ))
}

/// `sign --session <file>`: a call signed with a session's key, from its file alone. The service
/// judges it; nothing here can say it will be accepted.
pub fn sign(env: &Env, path: &str, audience: &str, purpose: &str, args: Value) -> CliResult<String> {
    let damaged = || CliError::local("that is not a session file");
    let meta = std::fs::metadata(path).map_err(|e| CliError::local(format!("cannot read {path}: {e}")))?;
    if !meta.is_file() || meta.len() > 64 * 1024 {
        return Err(damaged());
    }
    if meta.mode() & 0o077 != 0 {
        return Err(CliError::local(format!(
            "{path} holds a secret and others on this computer can read it: `chmod 600 {path}`"
        )));
    }
    let raw = Zeroizing::new(std::fs::read(path)?);
    let file: SessionFile = serde_json::from_slice(&raw).map_err(|_| damaged())?;
    if file.format != FORMAT {
        return Err(damaged());
    }
    let created = format_date(env.now());
    // Both are YYYY-MM-DDTHH:mm:ssZ: text order is time order.
    if created > file.expires {
        return Err(CliError::refused("expired", "that session has ended: start another"));
    }
    let seed = Zeroizing::new(STANDARD.decode(file.seed.as_bytes()).map_err(|_| damaged())?);
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(seed.as_slice().try_into().map_err(|_| damaged())?);
    let identity = SoftwareIdentity::from_seed(&seed).map_err(|_| damaged())?;
    let link = STANDARD.decode(&file.link).map_err(|_| damaged())?;
    let signing = identity.public().signing;
    let prepared = prepare_call(&CallSpec {
        account: &AccountId::parse(&file.account)?,
        as_of: (file.seq, &file.head),
        signer: CallSignerSpec::Member(file.member.clone()),
        key: &signing,
        links: &[link],
        audience,
        purpose,
        args,
        request_id: fresh()?,
        created: &created,
        webauthn: false,
    })?;
    let signature = sign_steps(&identity, std::slice::from_ref(prepared.step()))?;
    Ok(URL_SAFE_NO_PAD.encode(finish_call_unjudged(&prepared, &signature[0])?))
}

/// `check <call>`: whether the library lets this call do `purpose` at `audience`, now. It
/// catches up with the home first, so access ended a moment ago is refused, and it accepts a
/// call once. With `touched` it also refuses, and does not use up, a call no person
/// touched a key for, or, when keys are named there, one by any other key.
pub fn check(env: &mut Env, mut s: Session, call: &str, audience: &str, purpose: &str, touched: Option<&[String]>) -> CliResult<Reply> {
    s.sync_required(env)?;
    let accepted = accept(&s, call, audience, purpose, |call| {
        if touched.is_some() && call.user_verified().is_none() {
            return Err(CliError::refused(
                "notTouched",
                "nobody touched a key for that call: sign it with `colophon sign --touch`",
            ));
        }
        let (_, id) = signer(call);
        if touched.is_some_and(|keys| !keys.is_empty() && !keys.contains(&id)) {
            return Err(CliError::refused("otherKey", &format!("the key that signed that call ({id}) is not one named with --key")));
        }
        Ok(())
    })?;
    let verified = accepted.user_verified();
    let (kind, id) = signer(&accepted);
    let label = s.engine.account().key_labels().get(&id).cloned().unwrap_or_default();
    let session = accepted.has_links();
    Ok(ok(
        json!({"ok": true, "allowed": true, "by": kind, "id": id, "label": label, "session": session,
               "audience": audience, "purpose": purpose, "args": accepted.args,
               "touch": verified.is_some(), "verified": verified == Some(true)}),
        format!(
            "Allowed: \"{label}\"{} may {purpose} at {audience}.{}",
            if session { ", in a session it started," } else { "" },
            if verified.is_some() { " Someone touched the key for it." } else { "" }
        ),
    ))
}

/// Who signed a call: a `member` or a `key` of the library, and its ID.
pub(crate) fn signer(call: &Call) -> (&'static str, String) {
    match &call.signer {
        CallSigner::Member(id) => ("member", id.clone()),
        CallSigner::Controller(id) => ("key", id.clone()),
    }
}

/// The longest the list of calls already seen may be.
const MOST_SEEN: u64 = 64 << 20;

/// A call that this library lets do `purpose` at `audience`, by what `s` knows of it now. It is accepted once, and one
/// that `also` refuses is not used up. An error with a time to wait means that the list of calls already seen is full.
pub(crate) fn accept(s: &Session, call: &str, audience: &str, purpose: &str, also: impl FnOnce(&Call) -> CliResult<()>) -> CliResult<Call> {
    let envelope = URL_SAFE_NO_PAD
        .decode(call.trim().trim_end_matches('='))
        .map_err(|_| usage("check takes the line `colophon sign` printed"))?;
    let now = s.engine.account().now_ms();
    let dir = s.dir.open(false)?;
    let damaged = || CliError::local("the list of calls already seen is damaged");
    let mut seen: Vec<(ReplayKey, String, i64)> = match dir.read(SEEN_FILE, MOST_SEEN + 1)? {
        None => Vec::new(),
        Some(raw) => serde_json::from_slice::<Vec<[Value; 7]>>(&raw)
            .map_err(|_| damaged())?
            .into_iter()
            .map(|row| {
                let text = |i: usize| row[i].as_str().map(str::to_owned).ok_or_else(damaged);
                Ok((
                    ReplayKey {
                        account: text(0)?,
                        audience: text(1)?,
                        acting_key: text(2)?,
                        purpose: text(3)?,
                        request_id: text(4)?,
                    },
                    text(5)?,
                    row[6].as_i64().ok_or_else(damaged)?,
                ))
            })
            .collect::<CliResult<_>>()?,
    };
    seen.retain(|(_, _, at)| now.saturating_sub(*at) <= RETENTION_MS);
    let mut store = MemoryReplayStore::new();
    for (key, digest, at) in &seen {
        store.reserve(key, digest, *at);
    }
    let accepted = s.engine.account().check_call(&envelope, audience, purpose, &crate::touch::call_origins(), &mut store)?;
    also(&accepted.call)?;
    seen.push((accepted.replay_key.clone(), accepted.call.digest.clone(), now));
    let rows: Vec<Value> = seen
        .iter()
        .map(|(k, digest, at)| {
            json!([k.account, k.audience, k.acting_key, k.purpose, k.request_id, digest, at])
        })
        .collect();
    let raw = serde_json::to_vec(&rows).map_err(|e| CliError::local(e.to_string()))?;
    if raw.len() as u64 > MOST_SEEN {
        // Refused before it is taken. The list gets shorter by itself, and it stays short enough to read.
        return Err(CliError::wait("Too many calls came in the last two hours to remember one more.", now, 60));
    }
    dir.write_atomic(SEEN_FILE, &raw)?;
    Ok(accepted.call)
}
