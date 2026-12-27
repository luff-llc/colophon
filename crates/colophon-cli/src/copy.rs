//! Independent release-rehearsal libraries. The source is an existing local replica.
use crate::commands::Reply;
use crate::dir::{list_members, lock, select_member, MemberDir, KEY_FILE};
use crate::error::{CliError, CliResult};
use crate::host::{Env, Session};
use crate::owner::{new_home, split_home, DEVICE, OWNER};
use crate::transport::{home_result, HttpRequest};
use colophon_core::v05::account::{imports::{LINKS_PAST, WRITER_ONLY}, CopyPlan};
use crate::combine::other_copies;
use crate::upgrade::behind_text;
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

pub(crate) fn allowed(address: &str) -> CliResult<(String, Option<String>)> {
    let (origin, slot) = new_home(address)?;
    let staging = std::env::var("COLOPHON_STAGING_PREFIX").ok();
    colophon_core::v05::account::check_expiring_home(address, staging.as_deref())
        .map_err(|error| CliError::Usage(error.detail().into()))?;
    Ok((origin, slot))
}

fn reply(value: Value) -> Reply {
    let text = copy_text(&value);
    Reply {
        value,
        text,
        exit: 0,
    }
}

/// What `copy` says on a terminal: what was copied or removed, and when a copy is deleted.
fn copy_text(v: &Value) -> Option<String> {
    let end = v["expiresAt"].as_str().map(crate::words::when_text);
    if let Some(deleted) = v["deleted"].as_array() {
        return Some(if deleted.is_empty() {
            "No ended test libraries to remove.".into()
        } else {
            format!("Removed {} test librar{}.", deleted.len(), if deleted.len() == 1 { "y" } else { "ies" })
        });
    }
    let parts: Vec<String> = v["counts"]
        .as_object()
        .map(|c| c.keys().cloned().collect())
        .unwrap_or_default();
    let left_out: u64 = v["notices"].as_array().into_iter().flatten()
        .filter(|n| n["reasons"].as_array().is_some_and(|r| r.iter().any(|r| r == WRITER_ONLY || r == LINKS_PAST)))
        .filter_map(|n| n["count"].as_u64())
        .sum();
    let behind = behind_text(v);
    let left_out = if left_out == 0 {
        String::new()
    } else {
        format!("\nLeft out: {left_out} changes that only their writer may make, or that need a record this key can't read.")
    };
    match (v["copy"].as_str(), end) {
        (Some(id), Some(end)) => Some(format!(
            "Made test library {id} with a copy of {}.\nIts address: {}\nIts home deletes it {end}; \
             `colophon copy --delete {id}` removes it sooner. It names no writers: every record in it \
             reads as this computer's, made today.{left_out}{behind}",
            crate::words::parts(&parts),
            v["address"].as_str().unwrap_or_default()
        )),
        (None, Some(end)) => Some(format!(
            "A test copy would hold {} and be deleted {end}. Nothing was copied (dry run).{left_out}{behind}",
            crate::words::parts(&parts)
        )),
        _ => None,
    }
}

pub(crate) fn run(env: &mut Env, serving: Option<&mut Session>, opts: Options) -> CliResult<Reply> {
    // The MCP server's `copy` tool comes here without a command line of its own.
    let _preview = crate::host::Preview::begin(opts.dry_run || crate::host::Preview::active());
    if opts.gc || opts.delete.is_some() {
        if opts.from.is_some()
            || opts.expires.is_some()
            || opts.dry_run
            || opts.resume.is_some()
            || (opts.gc && opts.delete.is_some())
            || serving.is_some()
        {
            return Err(CliError::Usage(
                "use copy --gc or copy --delete <library> from the local CLI".into(),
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
                return Err(CliError::Usage(
                    "this computer keeps no test library with that ID: `colophon status` lists them".into(),
                ));
            }
            let owner = Session::open(env, dir)?;
            let expiry = owner
                .engine
                .account()
                .test_copy_expiry()
                .ok_or_else(|| CliError::Usage(
                    "that is not a test library (it has no end), so copy won't delete it".into(),
                ))?;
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
            .ok_or_else(|| CliError::Usage(
                "this computer doesn't know which library that copy came from, so it can't go on: \
                 delete it with `colophon copy --delete <copy>` and make a new one with `colophon copy --from <key>`"
                    .into(),
            ))?;
        let selector = std::str::from_utf8(&selector)
            .map_err(|_| CliError::local("the copy's record of where it came from is damaged"))?;
        let dir = select_member(&env.root, Some(selector))?;
        if dir.account == id {
            return Err(CliError::Usage("a test copy is a library of its own: name the copy, not the library it came from".into()));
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
        .ok_or_else(|| CliError::Usage("copy needs --from <key>: the key on this computer whose library to copy (`colophon status` lists them)".into()))?;
    let dir = select_member(&env.root, Some(from))?;
    let mut opened;
    let source = match serving {
        Some(s) if s.dir.path == dir.path => s,
        Some(_) => {
            return Err(CliError::Usage(
                "from must name the key this server serves".into(),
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
    let duration = opts.expires.as_deref().unwrap_or("7d");
    let now = env.now();
    let end = crate::owner::library_expiry_ms(duration, now)?;
    if opts.dry_run {
        let (plan, left_out) = plan_beside(env, source)?;
        let mut value = json!(plan);
        if !left_out.is_empty() {
            value["keysLeftOut"] = json!(left_out);
        }
        value["expiresAt"] = json!(format_date(end as i64));
        let mut out = reply(value);
        let blocked: Vec<_> = out.value["operationBlockers"].as_array().into_iter().flatten()
            .map(|issue| format!("Can't copy {} of {} in {}", issue["count"],
                issue["kind"].as_str().unwrap_or_default(), issue["namespace"].as_str().unwrap_or_default()))
            .collect();
        if !blocked.is_empty() {
            out.text = Some(format!("A test copy can't be made as this library is now.\n{}", blocked.join("\n")));
            out.exit = 1;
        }
        return Ok(out);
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
            "that key can't read any part of its library, so there is nothing to copy".into(),
        ));
    }
    let spaces = plan.counts.keys().cloned().collect::<Vec<_>>();
    let created = crate::owner::create_import_destination(
        env,
        &origin,
        "Test copy",
        &spaces,
        &source.engine.account().declared_namespaces(),
        true,
        Some(crate::owner::library_expiry(&origin, duration, now)?),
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
        error.with_detail(|detail| {
            format!(
                "{detail}. Resume with `colophon copy --resume {}` using the same directory.",
                device.account,
            )
        })
    })
}

fn synced_plan(env: &mut Env, source: &mut Session) -> CliResult<CopyPlan> {
    // A copy only reads its source.
    let _reading = crate::host::Reading::begin(true);
    source.sync_import(env).map_err(source_error)?;
    let (plan, left_out) = plan_beside(env, source).map_err(source_error)?;
    for name in left_out {
        env.say(&format!("The key {name} kept here could not be read, so its own changes may be missing."));
    }
    Ok(plan)
}

/// What a copy would hold, and the names of the library's other keys here that can't be read.
fn plan_beside(env: &Env, source: &Session) -> CliResult<(CopyPlan, Vec<String>)> {
    let (others, left_out) = other_copies(env, &source.dir)?;
    let copies: Vec<_> = others.iter().map(|s| s.engine.account()).collect();
    Ok((source.engine.account().copy_plan(&copies)?, left_out))
}

fn source_error(error: CliError) -> CliError {
    error.with_detail(|detail| format!("Source library: {detail}"))
}

fn destination_error(error: CliError) -> CliError {
    error.with_detail(|detail| format!("Copy library: {detail}"))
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
                "the key no longer reads every part this copy holds: delete the copy and make a new one",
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
        .ok_or_else(|| {
            let ended = session.engine.account().test_copy_expiry();
            CliError::Usage(format!(
                "this test library {}. Make a new one with `colophon copy --from <key>`; \
                 `colophon copy --gc` removes ended ones.",
                ended.map_or("has no end".into(), |e| format!("ended {}", crate::words::when(e as i64)))
            ))
        })
}

/// Only an unexpired test library on a permitted home can receive generated content.
pub(crate) fn check_fill_target(session: &Session, now: i64) -> CliResult<()> {
    copy_expiry(session, now)?;
    copy_home(session)
}

fn copy_home(session: &Session) -> CliResult<()> {
    let (_, slot) = allowed(&session.member.home)?;
    if slot.as_deref() != Some(session.dir.account.as_str())
        || session.engine.account().test_copy_release_home().is_none_or(|endpoint| {
            endpoint.trim_end_matches('/') != session.member.home.trim_end_matches('/')
        })
    {
        return Err(CliError::Usage(format!(
            "a test library lives only at its own place on a test home ({}/v1/libraries/{}), and \
             this one names another home",
            split_home(&session.member.home).map(|(o, _)| o).unwrap_or_default(),
            session.dir.account
        )));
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
            "home refused the signed library release (HTTP {}{})",
            res.status,
            home_result(&res).map_or(String::new(), |reason| format!(", {reason}"))
        )));
    }
    std::fs::remove_dir_all(env.root.join(&owner.dir.account))?;
    Ok(())
}
