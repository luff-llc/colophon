//! Independent release-rehearsal libraries. The source is an existing local replica.
use crate::commands::Reply;
use crate::dir::{list_members, lock, select_member, MemberDir, KEY_FILE};
use crate::error::{CliError, CliResult};
use crate::host::{Env, Session};
use crate::owner::{split_home, DEVICE, OWNER};
use crate::transport::{home_result, HttpRequest};
use colophon_core::v05::account::CopyPlan;
use colophon_core::v05::encoding::{encode_base64url, is_lower_hex};
use colophon_core::v05::engine::exchange::Method;
use colophon_core::v05::write::format_date;
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroize;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct Options {
    from: Option<String>,
    expires: Option<String>,
    dry_run: bool,
    gc: bool,
    delete: Option<String>,
    resume: Option<String>,
}

pub(crate) fn cli(env: &mut Env, rest: &[String]) -> CliResult<Reply> {
    let mut args = rest.iter();
    let mut options = serde_json::Map::new();
    while let Some(flag) = args.next() {
        let value = match flag.as_str() {
            "--gc" | "--dry-run" => json!(true),
            "--from" | "--expires" | "--delete" | "--resume" => json!(args
                .next()
                .filter(|v| !v.starts_with("--"))
                .ok_or_else(|| CliError::Usage(format!("{flag} needs a value")))?),
            _ => return Err(CliError::Usage(format!("unknown copy option {flag}"))),
        };
        if options.insert(flag[2..].into(), value).is_some() {
            return Err(CliError::Usage(format!("{flag} given twice")));
        }
    }
    run(
        env,
        None,
        serde_json::from_value(Value::Object(options))
            .map_err(|e| CliError::Usage(e.to_string()))?,
    )
}

fn allowed(address: &str) -> CliResult<(String, Option<String>)> {
    let (origin, slot) = split_home(address)?;
    let uri: ureq::http::Uri = address
        .parse()
        .map_err(|_| CliError::Usage("invalid home address".into()))?;
    let host = uri.host().unwrap_or("").trim_matches(['[', ']']);
    let local = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    let staging = std::env::var("COLOPHON_STAGING_PREFIX")
        .ok()
        .is_some_and(|s| {
            uri.scheme_str() == Some("https")
                && s.trim_end_matches('/')
                    .strip_suffix("/v1/libraries")
                    .unwrap_or_else(|| s.trim_end_matches('/'))
                    == origin
        });
    if !local && !staging {
        return Err(CliError::Usage(
            concat!(
                "set COLOPHON_STAGING_PREFIX to the staging home's HTTPS origin ",
                "(https://staging.example or https://staging.example/v1/libraries), ",
                "or use a loopback home",
            )
            .into(),
        ));
    }
    Ok((origin, slot))
}

fn reply(value: Value) -> Reply {
    Reply {
        value,
        text: None,
        exit: 0,
    }
}

pub(crate) fn run(env: &mut Env, serving: Option<&mut Session>, opts: Options) -> CliResult<Reply> {
    if opts.gc || opts.delete.is_some() {
        if opts.from.is_some()
            || opts.expires.is_some()
            || opts.dry_run
            || opts.resume.is_some()
            || (opts.gc && opts.delete.is_some())
            || serving.is_some()
        {
            return Err(CliError::Usage(
                "use copy --gc or copy --delete <copy> from the local CLI".into(),
            ));
        }
        let mut removed = Vec::new();
        let owners = if let Some(id) = &opts.delete {
            vec![MemberDir::new(&env.root, id, OWNER)?]
        } else {
            list_members(&env.root)?
                .into_iter()
                .filter(|m| {
                    m.name == OWNER && m.open(false).is_ok_and(|d| d.has("copy-generation"))
                })
                .collect()
        };
        for dir in owners {
            if !dir.exists() {
                return Err(CliError::Usage("unknown copy".into()));
            }
            let owner = Session::open(env, dir)?;
            let expiry = owner
                .engine
                .account()
                .test_copy_expiry()
                .ok_or_else(|| CliError::Usage("this library is not a test copy".into()))?;
            if !opts.gc || env.now().max(0) as u64 >= expiry {
                removed.push(owner.dir.account.clone());
                remove_copy(env, owner)?;
            }
        }
        return Ok(reply(json!({"deleted":removed})));
    }
    if let Some(id) = opts.resume.as_deref() {
        if opts.from.is_some() || opts.expires.is_some() || opts.dry_run || serving.is_some() {
            return Err(CliError::Usage("use copy --resume <copy> from the local CLI".into()));
        }
        let device = MemberDir::new(&env.root, id, DEVICE)?;
        let selector = device
            .open(false)?
            .read("copy-source", 512)?
            .ok_or_else(|| CliError::Usage("this copy has no recorded source member".into()))?;
        let selector = std::str::from_utf8(&selector)
            .map_err(|_| CliError::local("invalid copy source member"))?;
        let dir = select_member(&env.root, Some(selector))?;
        if dir.account == id {
            return Err(CliError::Usage("the copy and source must be different libraries".into()));
        }
        return with_resume_hint(env, &device, |env| {
            let mut source = crate::join::open(env, dir).map_err(source_error)?;
            let plan = synced_plan(env, &mut source)?;
            finish_copy(env, &mut source, device.clone(), plan, true)
        });
    }
    let from = opts
        .from
        .as_deref()
        .ok_or_else(|| CliError::Usage("copy needs --from <member>".into()))?;
    let dir = select_member(&env.root, Some(from))?;
    let mut opened;
    let source = match serving {
        Some(s) if s.dir.path == dir.path => s,
        Some(_) => {
            return Err(CliError::Usage(
                "from must name the member serving this tool".into(),
            ))
        }
        None => {
            opened = if opts.dry_run {
                Session::open_snapshot(env, dir)?
            } else {
                crate::join::open(env, dir).map_err(source_error)?
            };
            &mut opened
        }
    };
    let days = opts
        .expires
        .as_deref()
        .unwrap_or("7d")
        .strip_suffix('d')
        .filter(|d| d.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|d| d.parse::<i64>().ok())
        .filter(|d| *d > 0);
    let end = days
        .and_then(|d| d.checked_mul(86_400_000))
        .and_then(|ms| env.now().checked_add(ms))
        .map(|ms| ms.div_euclid(1000) * 1000)
        .filter(|ms| (0..=253402300799000).contains(ms))
        .ok_or_else(|| {
            CliError::Usage("expires needs a positive number of days, such as 7d".into())
        })?;
    if opts.dry_run {
        let plan = source.engine.account().copy_plan()?;
        let mut value = json!(plan);
        value["expiresAt"] = json!(format_date(end));
        return Ok(reply(value));
    }
    let (source_origin, _) = split_home(&source.member.home)?;
    let staging = std::env::var("COLOPHON_STAGING_PREFIX").ok();
    let home = staging.as_deref().map_or(source_origin.as_str(), |s| {
        let s = s.trim_end_matches('/');
        s.strip_suffix("/v1/libraries").unwrap_or(s)
    });
    let (origin, slot) = allowed(home)?;
    if slot.is_some() {
        return Err(CliError::Usage(
            "COLOPHON_STAGING_PREFIX needs the staging home's HTTPS origin or /v1/libraries prefix".into(),
        ));
    }
    let plan = synced_plan(env, source)?;
    plan.imports.require_clear()?;
    if plan.counts.is_empty() {
        return Err(CliError::Usage(
            "the source member has no readable namespace".into(),
        ));
    }
    let spaces = plan.counts.keys().cloned().collect::<Vec<_>>();
    let created = crate::owner::create_import_destination(
        env,
        &origin,
        "Test copy",
        &spaces,
        &source.engine.account().declared_namespaces(),
        Some(end as u64),
    )?;
    let id = created.value["account"]
        .as_str()
        .ok_or_else(|| CliError::local("creation returned no library ID"))?;
    let device = MemberDir::new(&env.root, id, DEVICE)?;
    let selector = format!("{}/{}", source.dir.account, source.dir.name);
    device
        .open(false)?
        .create_new("copy-source", selector.as_bytes())?;
    with_resume_hint(env, &device, |env| {
        finish_copy(env, source, device.clone(), plan, false)
    })
}

fn with_resume_hint(
    env: &mut Env,
    device: &MemberDir,
    run: impl FnOnce(&mut Env) -> CliResult<Reply>,
) -> CliResult<Reply> {
    run(env).map_err(|error| {
        copy_error(error, |detail| {
            format!(
                "{detail}. Resume with `colophon copy --resume {}` using the same directory.",
                device.account,
            )
        })
    })
}

fn synced_plan(env: &mut Env, source: &mut Session) -> CliResult<CopyPlan> {
    source.sync_import(env).map_err(source_error)?;
    source
        .engine
        .account()
        .copy_plan()
        .map_err(|error| source_error(error.into()))
}

fn source_error(error: CliError) -> CliError {
    copy_error(error, |detail| format!("Source library: {detail}"))
}

fn destination_error(error: CliError) -> CliError {
    copy_error(error, |detail| format!("Copy library: {detail}"))
}

fn copy_error(mut error: CliError, describe: impl FnOnce(&str) -> String) -> CliError {
    let detail = match &mut error {
        CliError::HeadAhead => return CliError::refused(error.reason(), &describe(error.detail())),
        CliError::Usage(detail)
        | CliError::Local(detail)
        | CliError::Refused { detail, .. }
        | CliError::Standing { detail, .. }
        | CliError::Transport { detail, .. } => detail,
    };
    *detail = describe(detail);
    error
}

fn finish_copy(
    env: &mut Env,
    source: &mut Session,
    device: MemberDir,
    plan: CopyPlan,
    resume: bool,
) -> CliResult<Reply> {
    // The controller publishes the initial authority. Keep this step retryable as well.
    let files = device.open(false)?;
    if !files.has("copy-ready") {
        let mut owner = Session::open(env, MemberDir::new(&env.root, &device.account, OWNER)?)?;
        copy_home(&owner)?;
        copy_expiry(&owner, env.now())?;
        owner.sync_import(env).map_err(destination_error)?;
        files.write_atomic("copy-ready", b"")?;
    }
    let mut into = Session::open(env, device)?;
    copy_home(&into)?;
    let end = copy_expiry(&into, env.now())?;
    if resume {
        if !into.member.namespaces.iter().all(|ns| plan.counts.contains_key(ns)) {
            return Err(source_error(CliError::refused(
                "unavailable",
                "the member can no longer read all namespaces in the copy",
            )));
        }
        into.sync_import(env).map_err(destination_error)?;
    }
    let batches = into
        .engine
        .account()
        .copy_run(&plan)
        .map_err(|error| destination_error(error.into()))?;
    let publishing = !batches.is_empty();
    if publishing {
        into.publish_imports(batches, |namespace, digest| {
            source.import_blob(env, namespace, digest).map_err(source_error)
        })?;
    }
    if publishing || !resume {
        into.sync_import(env).map_err(destination_error)?;
    }
    let id = &into.dir.account;
    let mut value = json!(plan);
    value["copy"] = json!(id);
    value["address"] = json!(crate::join::address(id, &into.member.home));
    value["home"] = json!(into.member.home);
    value["keyFile"] = json!(std::fs::canonicalize(into.dir.path.join(KEY_FILE))?);
    value["expiresAt"] = json!(format_date(end as i64));
    Ok(reply(value))
}

fn copy_expiry(session: &Session, now: i64) -> CliResult<u64> {
    session
        .engine
        .account()
        .test_copy_expiry()
        .filter(|end| *end > now.max(0) as u64)
        .ok_or_else(|| CliError::Usage("choose an unexpired test copy".into()))
}

fn copy_home(session: &Session) -> CliResult<()> {
    let (_, slot) = allowed(&session.member.home)?;
    if slot.as_deref() != Some(session.dir.account.as_str())
        || !matches!(session.engine.account().homes().as_slice(), [only] if matches!(only.endpoints.as_slice(), [e] if e.trim_end_matches('/') == session.member.home.trim_end_matches('/')))
    {
        return Err(CliError::Usage("copy has no unique home".into()));
    }
    Ok(())
}

fn remove_copy(env: &mut Env, mut owner: Session) -> CliResult<()> {
    copy_home(&owner)?;
    let device = MemberDir::new(&env.root, &owner.dir.account, DEVICE)?;
    let _device_lock = lock(&device)?;
    let bytes = owner
        .dir
        .open(false)?
        .read("copy-generation", 256)?
        .ok_or_else(|| CliError::local("cannot delete without the original slot generation"))?;
    let generation =
        std::str::from_utf8(&bytes).map_err(|_| CliError::local("invalid slot generation"))?;
    if !is_lower_hex(generation, 32) {
        return Err(CliError::local("invalid slot generation"));
    }
    let path = format!("/release?generation={generation}");
    let mut call = owner.sign_copy_release(&path, env.now())?;
    let mut req = HttpRequest {
        method: Method::Post,
        url: format!("{}{path}", owner.member.home.trim_end_matches('/')),
        headers: vec![(
            "Authorization".into(),
            format!("Colophon {}", encode_base64url(&call)),
        )],
        body: vec![],
    };
    call.zeroize();
    let result = env.send(&req);
    req.headers[0].1.zeroize();
    let res = result?;
    let already_released =
        res.status == 404 && home_result(&res).as_deref() == Some("refused:notProvisioned");
    if res.status != 204 && !already_released {
        return Err(CliError::local(format!(
            "home refused signed copy release (HTTP {}{})",
            res.status,
            home_result(&res).map_or(String::new(), |reason| format!(", {reason}"))
        )));
    }
    std::fs::remove_dir_all(env.root.join(&owner.dir.account))?;
    Ok(())
}
