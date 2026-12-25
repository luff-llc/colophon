//! `colophon requests`: the devices waiting at the library's home to be let in, and Don't Allow.
//!
//! A device asking to join posts its signed request to the library's home
//! (`colophon_core::v05::inbox`). `requests` lists them with a `colophon.home.read` call by a key
//! or device of the library on this computer; `requests decline <id>` answers one with "Don't
//! Allow", which the asking device then shows with its date; `approve <id>` lets one in.
use crate::commands::{ok, Reply, Report};
use crate::error::{usage, CliError, CliResult};
use crate::host::{Env, Session};
use crate::transport::{busy, home_result, HttpRequest};
use colophon_core::v05::account::{request_info, AccessRequest};
use colophon_core::v05::encoding::{decode_base64, encode_base64url};
use colophon_core::v05::engine::exchange::{Method, Response};
use colophon_core::v05::ids::is_key_id;
use colophon_core::v05::inbox::INBOX_REQUEST_BYTES;
use colophon_core::v05::members::Request;
use colophon_core::v05::pairing::check_of_request;
use serde_json::{json, Value};

const HELP: &str = "colophon requests                 the devices waiting to be let in\n\
                    colophon requests decline <id>    Don't Allow: the device is told, with the date\n\
                    colophon approve <id>             let it in, once its check is the one the device shows";

/// What a request says, for a person to read before letting it in. Whoever signed it chose its
/// words, so one that holds more than plain lines is refused: it could draw a false answer.
pub(crate) fn read(raw: &[u8]) -> CliResult<AccessRequest> {
    let malformed = |e| CliError::refused("malformed", &format!("that request: {e}"));
    let info = request_info(raw).map_err(malformed)?;
    // The name as it was signed: `info` has it already made plain.
    let signed = Request::parse(raw, false).map_err(malformed)?;
    if !crate::words::is_plain(&json!([signed.label, info.terms])) {
        return Err(CliError::refused(
            "malformed",
            "that request's own words hold characters that change what a terminal shows, which no app of ours \
             writes. Nobody was let in",
        ));
    }
    Ok(info)
}

/// One waiting request, as the home listed it and this computer read it.
pub(crate) struct Waiting {
    pub id: String,
    pub raw: Vec<u8>,
    pub label: String,
    /// What the asking device shows too, if this is its request.
    pub check: String,
    pub terms: Value,
    pub asked_ms: i64,
    pub ends_ms: i64,
    /// What the app that posted it said it reads, as the home noted it.
    pub reads: Option<u32>,
}

/// Run `requests` with its own options, acting as `session` (a key or device of the library).
pub(crate) fn run(env: &mut Env, session: &mut Session, rest: &[String]) -> CliResult<Reply> {
    match rest {
        [] => report(env, session).map(Reply::from),
        [list] if list == "list" => report(env, session).map(Reply::from),
        [decline, id] if decline == "decline" => self::decline(env, session, id),
        [help] if help == "help" || help == "--help" => Ok(ok(json!({"ok": true, "usage": HELP}), HELP.into())),
        _ => Err(usage(HELP)),
    }
}

fn send(env: &mut Env, s: &mut Session, method: Method, path: &str) -> CliResult<Response> {
    let verb = match method {
        Method::Get => "GET",
        Method::Post => "POST",
        Method::Put => "PUT",
    };
    let call = s.sign_home_call(verb, path, b"", env.now())?;
    let r = env.send(&HttpRequest {
        method,
        url: format!("{}{path}", s.member.home.trim_end_matches('/')),
        headers: vec![("Authorization".into(), format!("Colophon {}", encode_base64url(&call)))],
        body: vec![],
    })?;
    match r.status {
        200 => Ok(r),
        404 if path != "/requests" => Err(not_waiting()),
        // An older home keeps no inbox.
        404 | 405 => Err(CliError::refused(
            "unavailable",
            "the library's home keeps no list of devices asking to join. Let a device in from the line it shows, \
             with `colophon approve <line>`",
        )),
        403 => Err(CliError::refused(
            "outOfScope",
            "only a key of the library, or one of its devices, sees who asks to join. Run this where the library's \
             key is (the directory `colophon create` made), or pass it with --dir",
        )),
        429 | 503 => Err(busy(env.now(), &r)),
        s => Err(CliError::refused(
            home_result(&r).as_deref().map_or("unavailable", |c| c.trim_start_matches("refused:")),
            &crate::words::home_status(s),
        )),
    }
}

/// The requests waiting at the library's home, read and checked here.
pub(crate) fn waiting(env: &mut Env, s: &mut Session) -> CliResult<Vec<Waiting>> {
    let r = send(env, s, Method::Get, "/requests")?;
    let body: Value = serde_json::from_slice(&r.body)
        .map_err(|_| CliError::refused("malformed", "the home's list of waiting devices isn't one"))?;
    let mut out = Vec::new();
    for e in body["requests"].as_array().into_iter().flatten() {
        let Some(raw) = e["request"].as_str().and_then(|t| decode_base64(t, INBOX_REQUEST_BYTES).ok()) else { continue };
        // The home is not trusted with what a request says: each is read and checked here.
        let Ok(info) = read(&raw) else { continue };
        if info.member != e["id"].as_str().unwrap_or_default() || info.kind != "device" {
            continue;
        }
        let Ok(check) = check_of_request(&raw) else { continue };
        out.push(Waiting {
            id: info.member,
            check,
            label: info.label,
            terms: info.terms,
            raw,
            asked_ms: e["askedMs"].as_i64().unwrap_or_default(),
            ends_ms: e["endsMs"].as_i64().unwrap_or_default(),
            reads: e["reads"].as_u64().map(|n| u32::try_from(n).unwrap_or(u32::MAX)),
        });
    }
    Ok(out)
}

/// The listing as `library_requests` (MCP) and `colophon requests` give it.
pub(crate) fn report(env: &mut Env, s: &mut Session) -> CliResult<Report> {
    let all = waiting(env, s)?;
    let need = s.engine.library_needs();
    let rows: Vec<Value> = all
        .iter()
        .map(|w| {
            json!({"id": w.id, "label": w.label, "check": w.check, "asks": w.terms,
                   "askedAt": colophon_core::v05::write::format_date(w.asked_ms),
                   "endsAt": colophon_core::v05::write::format_date(w.ends_ms),
                   "reads": w.reads, "note": crate::behind::newcomer_words(need, w.reads)})
        })
        .collect();
    let text = if all.is_empty() {
        "No device is waiting to be let in.".to_string()
    } else {
        let mut lines = Vec::new();
        for w in &all {
            let words = crate::behind::newcomer_words(need, w.reads).map_or(String::new(), |words| format!("\n  {words}"));
            lines.push(format!(
                "Its check: {} (let it in only if the device shows the same)\n  \"{}\" asks to {}.\n  Asked {}; the request ends {}.{words}\n  Let it in: colophon approve {}\n  Don't allow: colophon requests decline {}",
                w.check,
                crate::words::name(&w.label),
                crate::join::asks_text(&w.terms),
                crate::words::when(w.asked_ms),
                crate::words::when(w.ends_ms),
                w.id,
                w.id
            ));
        }
        lines.join("\n")
    };
    Ok(Report { value: json!({"ok": true, "requests": rows}), text })
}

fn decline(env: &mut Env, s: &mut Session, id: &str) -> CliResult<Reply> {
    if !is_key_id(id) {
        return Err(usage("decline takes the ID `colophon requests` shows (32 letters and digits)"));
    }
    let label = waiting(env, s)?.into_iter().find(|w| w.id == id).map(|w| w.label);
    let r = send(env, s, Method::Post, &format!("/requests/{id}/decline"))?;
    let answer: Value = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
    let at = answer["declinedMs"].as_i64().unwrap_or_else(|| env.now());
    let who = label.map_or_else(|| "The device".to_string(), |l| format!("\"{l}\""));
    Ok(ok(
        json!({"ok": true, "declined": id, "declinedAt": colophon_core::v05::write::format_date(at)}),
        format!("Not let in. {who} shows \"Not let in on {}\" and can ask again.", crate::words::when(at)),
    ))
}

/// The signed request of the device waiting with member ID `id`, for `approve <id>`, and what its app
/// said it reads.
pub(crate) fn request_of(env: &mut Env, s: &mut Session, id: &str) -> CliResult<(Vec<u8>, Option<u32>)> {
    waiting(env, s)?
        .into_iter()
        .find(|w| w.id == id)
        .map(|w| (w.raw, w.reads))
        .ok_or_else(not_waiting)
}

fn not_waiting() -> CliError {
    CliError::refused(
        "notFound",
        "no device is waiting with that ID: it was let in, its request ended, or the ID is mistyped. \
         Run `colophon requests` to see who is waiting",
    )
}
