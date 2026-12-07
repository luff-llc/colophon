//! Independent release-rehearsal libraries. The source is an existing local replica.
use crate::commands::Reply;
use crate::dir::{list_members, lock, select_member, MemberDir, KEY_FILE};
use crate::error::{CliError, CliResult};
use crate::host::{Env, Session};
use crate::owner::{create, split_home, DEVICE, OWNER};
use crate::transport::{home_result, HttpRequest};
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
}

pub(crate) fn cli(env: &mut Env, rest: &[String]) -> CliResult<Reply> {
    let mut args = rest.iter();
    let mut options = serde_json::Map::new();
    while let Some(flag) = args.next() {
        let value = match flag.as_str() {
            "--gc" | "--dry-run" => json!(true),
            "--from" | "--expires" | "--delete" => json!(args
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
            "choose the configured staging home or a loopback home".into(),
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

pub(crate) fn run(env: &mut Env, serving: Option<&Session>, opts: Options) -> CliResult<Reply> {
    if opts.gc || opts.delete.is_some() {
        if opts.from.is_some()
            || opts.expires.is_some()
            || opts.dry_run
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
    let from = opts
        .from
        .as_deref()
        .ok_or_else(|| CliError::Usage("copy needs --from <member>".into()))?;
    let dir = select_member(&env.root, Some(from))?;
    let (plan, declarations, source_home) = {
        let opened;
        let source = match serving {
            Some(s) if s.dir.path == dir.path => s,
            Some(_) => {
                return Err(CliError::Usage(
                    "from must name the member serving this tool".into(),
                ))
            }
            None => {
                opened = Session::open_snapshot(env, dir)?;
                &opened
            }
        };
        (
            source.engine.account().copy_plan()?,
            source.engine.account().declared_namespaces(),
            source.member.home.clone(),
        )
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
    let (source_origin, _) = split_home(&source_home)?;
    let staging = std::env::var("COLOPHON_STAGING_PREFIX").ok();
    let home = staging.as_deref().map_or(source_origin.as_str(), |s| {
        let s = s.trim_end_matches('/');
        s.strip_suffix("/v1/libraries").unwrap_or(s)
    });
    let (origin, slot) = allowed(home)?;
    if slot.is_some() {
        return Err(CliError::Usage("the staging home must be an origin".into()));
    }
    if opts.dry_run {
        return Ok(reply(
            json!({"expiresAt":format_date(end),"counts":plan.counts}),
        ));
    }
    if plan.counts.is_empty() {
        return Err(CliError::Usage(
            "the source member has no readable namespace".into(),
        ));
    }
    let spaces = plan.counts.keys().cloned().collect::<Vec<_>>().join(",");
    let rows: Vec<_> = declarations
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| {
            r["namespace"]
                .as_str()
                .is_some_and(|ns| plan.counts.contains_key(ns))
        })
        .cloned()
        .collect();
    let created = create(
        env,
        &[
            "--home".into(),
            origin,
            "--label".into(),
            "Test copy".into(),
            "--namespaces".into(),
            spaces,
        ],
        Some((end as u64, &rows)),
    )?;
    let id = created.value["account"]
        .as_str()
        .ok_or_else(|| CliError::local("creation returned no library ID"))?;
    let mut into = Session::open(env, MemberDir::new(&env.root, id, DEVICE)?)?;
    let batches = into.engine.account().copy_run(&plan)?;
    into.publish_imports(batches)?;
    into.sync_required(env)?;
    Ok(reply(json!({
        "copy": id, "address": created.value["address"], "home": created.value["home"],
        "keyFile": std::fs::canonicalize(into.dir.path.join(KEY_FILE))?,
        "expiresAt": format_date(end), "counts": plan.counts,
    })))
}

fn remove_copy(env: &mut Env, mut owner: Session) -> CliResult<()> {
    let (_, slot) = allowed(&owner.member.home)?;
    if slot.as_deref() != Some(owner.dir.account.as_str())
        || !matches!(owner.engine.account().homes().as_slice(), [only] if matches!(only.endpoints.as_slice(), [e] if e.trim_end_matches('/') == owner.member.home.trim_end_matches('/')))
    {
        return Err(CliError::Usage("copy has no unique home".into()));
    }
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
