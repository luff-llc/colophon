//! `colophon sandbox`: this member's grant as an NVIDIA OpenShell sandbox policy
//! ([`colophon_openshell`]).
//!
//! ```text
//! colophon sandbox policy --profile <profile.json> [--out <policy.json>]
//! colophon sandbox check <proposed.json> --profile <profile.json>
//! ```
//!
//! Both catch up with the home first and refuse when they cannot: a policy compiled from a
//! stale copy could be wider than a grant the person has just narrowed. `policy` prints the
//! compiled result (policy, end, placements) and, with `--out`, writes the policy alone, as
//! `openshell sandbox create --policy` takes it (JSON is YAML). `check` judges a proposed
//! policy against the one the grant compiles to now: exit 0 if it only narrows, exit 2
//! (`widensGrant`) with each widening otherwise.
use crate::commands::Reply;
use crate::dir::select_member;
use crate::error::{CliError, CliResult};
use crate::host::Env;
use colophon_core::domain::Effect;
use colophon_core::v05::terms::Access;
use colophon_openshell as os;
use serde_json::{json, Value};

fn usage(s: &str) -> CliError {
    CliError::Usage(format!(
        "{s}: colophon sandbox policy --profile FILE [--out FILE] | colophon sandbox check PROPOSED --profile FILE"
    ))
}

fn read_json(path: &str) -> CliResult<Value> {
    let bytes = std::fs::read(path).map_err(|e| CliError::local(format!("{path}: {e}")))?;
    serde_json::from_slice(&bytes).map_err(|e| CliError::local(format!("{path}: not JSON: {e}")))
}

/// The member's grant as the verified history holds it after a catch-up.
fn grant(env: &mut Env, wanted: Option<&str>) -> CliResult<os::Grant> {
    let mut s = crate::join::open(env, select_member(&env.root, wanted)?)?;
    s.sync(env)?;
    let account = s.engine.account();
    let terms = account.my_terms().ok_or_else(|| {
        CliError::standing("notGranted", "this member holds no live grant to compile")
    })?;
    let expires_ms = match account.me() {
        colophon_core::v05::account::Standing::Member(m) => m.expires_ms,
        _ => None,
    };
    let sections = terms
        .records()
        .unwrap_or_default()
        .iter()
        .map(|r| os::Section {
            namespace: r.namespace.clone(),
            access: match r.access {
                Access::Read => os::Access::Read,
                Access::Propose => os::Access::Propose,
                Access::Write => os::Access::Write,
            },
        })
        .collect();
    let tools = s
        .tools()
        .into_iter()
        .filter_map(|t| {
            Some(os::Tool {
                effect: match t.effect? {
                    Effect::Read => os::Effect::Read,
                    Effect::Write => os::Effect::Write,
                    Effect::Propose => os::Effect::Propose,
                },
                name: t.name,
            })
        })
        .collect();
    Ok(os::Grant {
        member: s.id().to_string(),
        sections,
        expires_ms,
        tools,
    })
}

fn compiled(env: &mut Env, wanted: Option<&str>, profile: &str) -> CliResult<os::Compiled> {
    let profile: os::Profile = serde_json::from_value(read_json(profile)?)
        .map_err(|e| CliError::local(format!("{profile}: not a sandbox profile: {e}")))?;
    let g = grant(env, wanted)?;
    os::compile(&g, &profile, env.now()).map_err(|r| {
        let code = match r {
            os::Refusal::Expired { .. } => "expired",
            os::Refusal::NoEnd => "noEnd",
            os::Refusal::NothingGranted => "nothingGranted",
            _ => "badProfile",
        };
        CliError::refused(code, &r.to_string())
    })
}

/// Run `colophon sandbox …`.
pub fn run(env: &mut Env, wanted: Option<&str>, rest: &[String]) -> CliResult<Reply> {
    let mut profile = None;
    let mut out = None;
    let mut free = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--profile" => {
                profile = Some(it.next().ok_or_else(|| usage("--profile needs a file"))?)
            }
            "--out" => out = Some(it.next().ok_or_else(|| usage("--out needs a file"))?),
            _ if a.starts_with("--") => return Err(usage(&format!("unknown option {a}"))),
            _ => free.push(a.as_str()),
        }
    }
    let profile = profile.ok_or_else(|| usage("--profile is required"))?;
    match free.as_slice() {
        ["policy"] => {
            let c = compiled(env, wanted, profile)?;
            if let Some(path) = out {
                let mut text = serde_json::to_string_pretty(&c.policy)
                    .map_err(|e| CliError::local(e.to_string()))?;
                text.push('\n');
                std::fs::write(path, text).map_err(|e| CliError::local(format!("{path}: {e}")))?;
            }
            let lines: Vec<String> = c
                .mounts
                .iter()
                .map(|m| format!("{:<10} {}  ({:?})", m.mode, m.path, m.access).to_lowercase())
                .chain(c.tools_only.iter().map(|n| format!("tools only {n}")))
                .chain(
                    c.not_granted
                        .iter()
                        .map(|n| format!("left out  {n} (not granted)")),
                )
                .chain(
                    c.outside
                        .iter()
                        .map(|n| format!("outside   {n} (from the profile, not the grant)")),
                )
                .chain([format!("ends at    {} ms", c.ends_at_ms)])
                .collect();
            Ok(Reply {
                value: json!({"ok": true, "compiled": c}),
                text: Some(lines.join("\n")),
                exit: 0,
            })
        }
        ["check", proposed] => {
            let proposed = read_json(proposed)?;
            let c = compiled(env, wanted, profile)?;
            let w = os::check(&proposed, &c.policy);
            if w.is_empty() {
                return Ok(Reply {
                    value: json!({"ok": true, "widens": []}),
                    text: Some("Within the grant: it only narrows.".into()),
                    exit: 0,
                });
            }
            let text = w
                .iter()
                .map(|w| format!("widens {}: {}", w.at, w.what))
                .collect::<Vec<_>>()
                .join("\n");
            Ok(Reply {
                value: json!({"ok": false, "reason": "widensGrant", "widens": w}),
                text: Some(text),
                exit: crate::error::EXIT_REFUSED,
            })
        }
        _ => Err(usage("which: policy or check")),
    }
}
