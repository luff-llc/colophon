//! A Colophon member's grant, compiled into an [NVIDIA OpenShell] sandbox policy.
//!
//! Colophon decides what an agent may do with a person's library: which namespaces it reads,
//! proposes to or writes, which tools that gives it, and until when. OpenShell enforces, on the
//! machine the agent runs on, which files, hosts and tool calls a sandboxed process can reach.
//! This crate joins the two, so the sandbox is never wider than what the person approved:
//!
//! - [`compile`] turns the grant and a machine [`Profile`] into a policy. A namespace the agent
//!   may write becomes a `read_write` path; one it may only read or propose to becomes a
//!   `read_only` path; the member's tools become the only MCP tools the sandbox may call, at
//!   the one host that serves them; nothing else on the network is reachable unless the profile
//!   names it, and then the result says so. A grant without an end, or past it, compiles to
//!   nothing: a sandbox ends when its grant does ([`Compiled::ends_at_ms`]).
//! - [`check`] judges a proposed policy change (an agent asking for more, an operator's edit,
//!   OpenShell's policy advisor) against the compiled policy: it may narrow, never widen. More
//!   access comes from a wider grant, approved by the person on one of their devices, and a new
//!   compile; not from editing the sandbox.
//!
//! The crate is pure: no files, network or clock. `colophon sandbox` is its host.
//!
//! [NVIDIA OpenShell]: https://github.com/NVIDIA/OpenShell
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The policy schema version this crate writes ([OpenShell schema](https://docs.nvidia.com/openshell/latest/how-it-works/policies/schema)).
pub const POLICY_VERSION: u64 = 1;
/// The key of the rule that reaches the member's tools.
pub const TOOLS_RULE: &str = "colophon_tools";
/// The prefix of rules for endpoints the profile adds outside the grant.
pub const OUTSIDE_PREFIX: &str = "outside_";
/// The paths OpenShell adds, read-only, to any policy with a network rule when the policy does
/// not list them ([baseline paths]). Compiled in explicitly, so the policy OpenShell enforces
/// is the one [`check`] judges, not a wider enriched copy.
///
/// [baseline paths]: https://docs.nvidia.com/openshell/latest/how-it-works/policies/default-policy
pub const BASELINE_READ_ONLY: [&str; 7] = [
    "/usr",
    "/lib",
    "/etc",
    "/app",
    "/var/log",
    "/proc",
    "/dev/urandom",
];
/// The paths OpenShell adds read-write on the same terms.
pub const BASELINE_READ_WRITE: [&str; 2] = ["/tmp", "/dev/null"];
/// The MCP revisions the member's tools are served in that OpenShell can inspect: every
/// revision `colophon mcp` answers except 2024-11-05, which OpenShell does not parse. Listed
/// so a client that sends no `MCP-Protocol-Version` header (read by OpenShell as 2025-03-26)
/// is not refused.
pub const MCP_VERSIONS: [&str; 3] = ["2025-03-26", "2025-06-18", "2025-11-25"];

/// What a grant lets the member do in one namespace (`write` ⊃ `propose` ⊃ `read`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    /// Read.
    Read,
    /// Read and propose.
    Propose,
    /// Read, propose and write.
    Write,
}

/// What calling a listed tool does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    /// A query.
    Read,
    /// A record written at once.
    Write,
    /// A proposal the person accepts later.
    Propose,
}

/// One granted namespace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Section {
    /// The namespace, as the grant names it.
    pub namespace: String,
    /// The access granted.
    pub access: Access,
}

/// One tool the member's grant lists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tool {
    /// The tool name, as `colophon tools` lists it.
    pub name: String,
    /// What calling it does.
    pub effect: Effect,
}

/// A member's grant as its host reads it from the verified history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Grant {
    /// The member ID.
    pub member: String,
    /// The granted namespaces.
    pub sections: Vec<Section>,
    /// The member's end, ms since the epoch.
    pub expires_ms: Option<i64>,
    /// The tools the grant lists for the member.
    pub tools: Vec<Tool>,
}

/// Where the member's tools are served to the sandbox (`colophon mcp --http`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolsEndpoint {
    /// The host, as the sandbox reaches it (OpenShell's `host.openshell.internal` for the gateway
    /// host).
    pub host: String,
    /// The port.
    pub port: u16,
    /// The executables inside the sandbox allowed to reach it.
    pub binaries: Vec<String>,
    /// The OpenShell provider holding the bearer token, so the sandbox never sees it.
    #[serde(default)]
    pub provider: Option<String>,
    /// The MCP revisions to accept; [`MCP_VERSIONS`] when absent.
    #[serde(default)]
    pub mcp_versions: Option<Vec<String>>,
}

/// An endpoint the profile adds that no grant decides (a model provider, say). Compiled as the
/// profile says and reported as outside the grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Outside {
    /// The host.
    pub host: String,
    /// The port.
    pub port: u16,
    /// OpenShell's REST access preset: `read-only`, `read-write` or `full`.
    pub access: String,
    /// The executables allowed to reach it.
    pub binaries: Vec<String>,
    /// The OpenShell provider holding its credential.
    #[serde(default)]
    pub provider: Option<String>,
}

/// The machine side: where things are inside the sandbox. Written by whoever runs the
/// sandbox; it places the grant, it does not widen it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    /// System paths every process needs to run, read-only. [`BASELINE_READ_ONLY`] is always
    /// added to them, and [`BASELINE_READ_WRITE`] to `scratch`, unless a path already covers it.
    #[serde(default = "default_system")]
    pub system: Vec<String>,
    /// Scratch paths, read-write, holding nothing of the library.
    #[serde(default = "default_scratch")]
    pub scratch: Vec<String>,
    /// Where each namespace's files are placed in the sandbox.
    #[serde(default)]
    pub sections: BTreeMap<String, String>,
    /// The user and group the workload runs as: `sandbox` or a numeric ID other than 0.
    #[serde(default)]
    pub run_as: Option<String>,
    /// Where the member's tools are served.
    pub tools: ToolsEndpoint,
    /// Endpoints outside the grant, by name.
    #[serde(default)]
    pub outside: BTreeMap<String, Outside>,
}

fn default_system() -> Vec<String> {
    ["/bin"].map(String::from).to_vec()
}

fn default_scratch() -> Vec<String> {
    Vec::new()
}

/// One namespace placed in the sandbox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Mount {
    /// The namespace.
    pub namespace: String,
    /// The access the grant gives.
    pub access: Access,
    /// The path in the sandbox.
    pub path: String,
    /// `read_only` or `read_write`.
    pub mode: String,
}

/// A compiled policy and what it was compiled from.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Compiled {
    /// The OpenShell policy (JSON, which is YAML: `openshell sandbox create --policy`).
    pub policy: Value,
    /// When the sandbox must end: the member's end.
    pub ends_at_ms: i64,
    /// The namespaces placed as files.
    pub mounts: Vec<Mount>,
    /// Granted namespaces the profile places nowhere: reachable through the tools only.
    pub tools_only: Vec<String>,
    /// Namespaces the profile places that the grant does not cover: left out.
    pub not_granted: Vec<String>,
    /// Rules for endpoints outside the grant, from the profile.
    pub outside: Vec<String>,
}

/// Why a grant compiles to no policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "reason")]
pub enum Refusal {
    /// The grant has no end, so a sandbox from it would have none.
    NoEnd,
    /// The grant has ended.
    Expired {
        /// The end, ms.
        at_ms: i64,
    },
    /// The grant covers no namespace.
    NothingGranted,
    /// A path the profile gives is not one OpenShell accepts or one this crate will place.
    BadPath {
        /// The path.
        path: String,
    },
    /// Two placed paths overlap, so the wider would decide the narrower.
    Overlap {
        /// One path.
        a: String,
        /// The other.
        b: String,
    },
    /// A tool name OpenShell's strict MCP matching would refuse.
    BadTool {
        /// The name.
        name: String,
    },
    /// A profile name that is not usable as a rule key.
    BadName {
        /// The name.
        name: String,
    },
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoEnd => write!(f, "the grant has no end; a sandbox needs one"),
            Self::Expired { at_ms } => write!(f, "the grant ended at {at_ms}"),
            Self::NothingGranted => write!(f, "the grant covers no namespace"),
            Self::BadPath { path } => write!(f, "path {path:?} cannot be placed"),
            Self::Overlap { a, b } => write!(f, "paths {a:?} and {b:?} overlap"),
            Self::BadTool { name } => write!(f, "tool name {name:?} is not a strict MCP name"),
            Self::BadName { name } => write!(f, "name {name:?} cannot be a rule key"),
        }
    }
}

fn good_path(p: &str) -> bool {
    p.starts_with('/')
        && p != "/"
        && !p.ends_with('/')
        && p.len() <= 4096
        && !p.contains("//")
        && p.split('/').all(|s| s != ".." && s != ".")
        && !p.contains(['*', '?', '[', '\0'])
}

/// `a` is `b` or inside it.
fn within(a: &str, b: &str) -> bool {
    a == b || a.strip_prefix(b).is_some_and(|r| r.starts_with('/'))
}

fn good_tool(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
}

fn good_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

fn binaries(paths: &[String]) -> Result<Value, Refusal> {
    let mut set = BTreeSet::new();
    for p in paths {
        if !good_path(p) {
            return Err(Refusal::BadPath { path: p.clone() });
        }
        set.insert(p.clone());
    }
    Ok(Value::Array(
        set.into_iter().map(|p| json!({ "path": p })).collect(),
    ))
}

/// Compile `grant`, placed by `profile`, at `now_ms`.
pub fn compile(grant: &Grant, profile: &Profile, now_ms: i64) -> Result<Compiled, Refusal> {
    let ends_at_ms = grant.expires_ms.ok_or(Refusal::NoEnd)?;
    if ends_at_ms <= now_ms {
        return Err(Refusal::Expired { at_ms: ends_at_ms });
    }
    if grant.sections.is_empty() {
        return Err(Refusal::NothingGranted);
    }
    // The strongest access per namespace, should the grant list one twice.
    let mut granted: BTreeMap<&str, Access> = BTreeMap::new();
    for s in &grant.sections {
        let a = granted.entry(&s.namespace).or_insert(s.access);
        *a = (*a).max(s.access);
    }

    let mut mounts = Vec::new();
    let mut not_granted = Vec::new();
    for (ns, path) in &profile.sections {
        if !good_path(path) {
            return Err(Refusal::BadPath { path: path.clone() });
        }
        match granted.get(ns.as_str()) {
            Some(&access) => mounts.push(Mount {
                namespace: ns.clone(),
                access,
                path: path.clone(),
                mode: if access == Access::Write {
                    "read_write"
                } else {
                    "read_only"
                }
                .into(),
            }),
            None => not_granted.push(ns.clone()),
        }
    }
    let tools_only = granted
        .keys()
        .filter(|ns| !profile.sections.contains_key(**ns))
        .map(|ns| ns.to_string())
        .collect();

    // Every placed path, with where it came from: no two may overlap, or the wider one's mode
    // would decide the narrower one.
    let mut system = profile.system.clone();
    let mut scratch = profile.scratch.clone();
    for p in profile.system.iter().chain(&profile.scratch) {
        if !good_path(p) {
            return Err(Refusal::BadPath { path: p.clone() });
        }
    }
    // OpenShell adds a baseline path the policy does not list; list it, unless a listed path
    // already is it or holds it (OpenShell never changes the access of a listed path).
    let listed: Vec<String> = system
        .iter()
        .chain(&scratch)
        .chain(profile.sections.values())
        .cloned()
        .collect();
    for (base, into) in [
        (&BASELINE_READ_ONLY[..], &mut system),
        (&BASELINE_READ_WRITE[..], &mut scratch),
    ] {
        for b in base {
            if !listed.iter().any(|l| within(b, l)) {
                into.push(b.to_string());
            }
        }
    }
    let mut placed: Vec<&str> = system.iter().chain(&scratch).map(String::as_str).collect();
    placed.extend(mounts.iter().map(|m| m.path.as_str()));
    for (i, a) in placed.iter().enumerate() {
        for b in &placed[i + 1..] {
            if within(a, b) || within(b, a) {
                return Err(Refusal::Overlap {
                    a: a.to_string(),
                    b: b.to_string(),
                });
            }
        }
    }

    let mut read_only: BTreeSet<String> = system.iter().cloned().collect();
    let mut read_write: BTreeSet<String> = scratch.iter().cloned().collect();
    for m in &mounts {
        if m.access == Access::Write {
            read_write.insert(m.path.clone());
        } else {
            read_only.insert(m.path.clone());
        }
    }

    let mut tool_names = BTreeSet::new();
    for t in &grant.tools {
        if !good_tool(&t.name) {
            return Err(Refusal::BadTool {
                name: t.name.clone(),
            });
        }
        tool_names.insert(t.name.clone());
    }
    let mut rules = vec![
        json!({"allow": {"method": "initialize"}}),
        json!({"allow": {"method": "notifications/initialized"}}),
        json!({"allow": {"method": "tools/list"}}),
    ];
    if !tool_names.is_empty() {
        rules.push(json!({"allow": {"method": "tools/call", "tool": {"any": tool_names}}}));
    }
    let t = &profile.tools;
    let versions: Vec<String> = match &t.mcp_versions {
        Some(v) if !v.is_empty() => v.clone(),
        _ => MCP_VERSIONS.map(String::from).to_vec(),
    };
    let mut endpoint = json!({
        "host": t.host, "port": t.port, "protocol": "mcp", "enforcement": "enforce",
        "mcp": { "versions": versions },
        "rules": rules,
    });
    if let Some(p) = &t.provider {
        endpoint["credential_binding"] = json!({ "provider": p });
    }
    let short: String = grant.member.chars().take(8).collect();
    let mut network = Map::new();
    network.insert(
        TOOLS_RULE.into(),
        json!({
            "name": format!("colophon-tools-{short}"),
            "endpoints": [endpoint],
            "binaries": binaries(&t.binaries)?,
        }),
    );
    let mut outside = Vec::new();
    for (name, o) in &profile.outside {
        if !good_name(name) {
            return Err(Refusal::BadName { name: name.clone() });
        }
        if !matches!(o.access.as_str(), "read-only" | "read-write" | "full") {
            return Err(Refusal::BadName {
                name: o.access.clone(),
            });
        }
        let key = format!("{OUTSIDE_PREFIX}{name}");
        let mut e = json!({
            "host": o.host, "port": o.port, "protocol": "rest", "enforcement": "enforce",
            "access": o.access,
        });
        if let Some(p) = &o.provider {
            e["credential_binding"] = json!({ "provider": p });
        }
        network.insert(
            key.clone(),
            json!({ "name": format!("outside-grant-{name}"), "endpoints": [e], "binaries": binaries(&o.binaries)? }),
        );
        outside.push(key);
    }

    let mut policy = json!({
        "version": POLICY_VERSION,
        "filesystem_policy": {
            "include_workdir": false,
            "read_only": read_only,
            "read_write": read_write,
        },
        "landlock": { "compatibility": "hard_requirement" },
        "network_policies": network,
    });
    if let Some(u) = &profile.run_as {
        // OpenShell takes `sandbox` or a numeric ID, never root.
        let numeric = u
            .parse::<u32>()
            .is_ok_and(|n| (1..=4_294_967_294).contains(&n));
        if u != "sandbox" && !numeric {
            return Err(Refusal::BadName { name: u.clone() });
        }
        policy["process"] = json!({ "run_as_user": u, "run_as_group": u });
    }
    Ok(Compiled {
        policy,
        ends_at_ms,
        mounts,
        tools_only,
        not_granted,
        outside,
    })
}

/// One way a proposed policy goes beyond the compiled one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Widening {
    /// Where in the proposed policy.
    pub at: String,
    /// What it would add.
    pub what: String,
}

fn widen(out: &mut Vec<Widening>, at: impl Into<String>, what: impl Into<String>) {
    out.push(Widening {
        at: at.into(),
        what: what.into(),
    });
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

const TOP: [&str; 6] = [
    "version",
    "filesystem_policy",
    "landlock",
    "process",
    "network_policies",
    "network_middlewares",
];

/// Judge `proposed` against `compiled`: every way it is wider. Empty means it narrows or
/// equals the compiled policy and may be applied.
///
/// Wider is: a top-level field this crate does not know; a writable path not inside a
/// compiled writable one; a readable path not inside any compiled path; the working directory
/// added; Landlock relaxed; another process identity; middleware added; and a network endpoint
/// that no compiled endpoint covers, where covering means the same destination, inspection,
/// enforcement and credentials, allow rules among the compiled ones (an MCP tool list a subset
/// of the compiled list), and binaries among the compiled rule's. Deny rules only narrow, so
/// they are always accepted.
pub fn check(proposed: &Value, compiled: &Value) -> Vec<Widening> {
    let mut out = Vec::new();
    let Some(p) = proposed.as_object() else {
        widen(&mut out, "", "not a policy object");
        return out;
    };
    for k in p.keys() {
        if !TOP.contains(&k.as_str()) {
            widen(&mut out, k, "a field the compiled policy does not have");
        }
    }
    if p.get("version") != compiled.get("version") {
        widen(&mut out, "version", "another schema version");
    }

    // Files.
    let cf = &compiled["filesystem_policy"];
    let pf = proposed.get("filesystem_policy").unwrap_or(&Value::Null);
    let c_rw = strings(&cf["read_write"]);
    let c_any: Vec<String> = c_rw
        .iter()
        .cloned()
        .chain(strings(&cf["read_only"]))
        .collect();
    // OpenShell includes the working directory when `filesystem_policy` is absent.
    let workdir = if pf.is_null() {
        true
    } else {
        pf["include_workdir"].as_bool().unwrap_or(false)
    };
    if workdir && !cf["include_workdir"].as_bool().unwrap_or(false) {
        widen(
            &mut out,
            "filesystem_policy.include_workdir",
            "the working directory, writable",
        );
    }
    for (field, allowed) in [("read_write", &c_rw), ("read_only", &c_any)] {
        for (i, path) in strings(&pf[field]).iter().enumerate() {
            if !good_path(path) || !allowed.iter().any(|c| within(path, c)) {
                widen(
                    &mut out,
                    format!("filesystem_policy.{field}[{i}]"),
                    path.clone(),
                );
            }
        }
    }
    if let Some(o) = pf.as_object() {
        for k in o.keys() {
            if !matches!(k.as_str(), "include_workdir" | "read_only" | "read_write") {
                widen(
                    &mut out,
                    format!("filesystem_policy.{k}"),
                    "an unknown field",
                );
            }
        }
    }

    // Landlock: absent means best_effort.
    let level = |v: &Value| {
        v["compatibility"]
            .as_str()
            .unwrap_or("best_effort")
            .to_string()
    };
    let pl = proposed.get("landlock").unwrap_or(&Value::Null);
    if level(&compiled["landlock"]) == "hard_requirement" && level(pl) != "hard_requirement" {
        widen(
            &mut out,
            "landlock.compatibility",
            "filesystem rules no longer required",
        );
    }

    if proposed.get("process") != compiled.get("process") {
        widen(&mut out, "process", "another process identity");
    }
    let empty = |v: Option<&Value>| v.is_none_or(|m| m.as_object().is_some_and(Map::is_empty));
    if !empty(proposed.get("network_middlewares"))
        && proposed.get("network_middlewares") != compiled.get("network_middlewares")
    {
        widen(&mut out, "network_middlewares", "other middleware");
    }

    // Network.
    let compiled_rules: Vec<&Value> = compiled["network_policies"]
        .as_object()
        .map(|m| m.values().collect())
        .unwrap_or_default();
    if let Some(rules) = proposed.get("network_policies").and_then(Value::as_object) {
        for (key, rule) in rules {
            let bins = rule["binaries"].as_array().cloned().unwrap_or_default();
            for (i, e) in rule["endpoints"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .enumerate()
            {
                let covered = compiled_rules.iter().any(|c| {
                    let cb = c["binaries"].as_array().cloned().unwrap_or_default();
                    bins.iter().all(|b| cb.contains(b))
                        && c["endpoints"]
                            .as_array()
                            .is_some_and(|ce| ce.iter().any(|c| covers(c, e)))
                });
                if !covered {
                    let dest = format!(
                        "{}:{}",
                        e["host"].as_str().unwrap_or("?"),
                        e.get("port").or(e.get("ports")).unwrap_or(&Value::Null)
                    );
                    widen(
                        &mut out,
                        format!("network_policies.{key}.endpoints[{i}]"),
                        format!("{dest} beyond the grant"),
                    );
                }
            }
        }
    }
    out
}

/// Whether compiled endpoint `c` covers proposed endpoint `e`.
fn covers(c: &Value, e: &Value) -> bool {
    let base = |v: &Value| {
        let mut v = v.clone();
        if let Some(o) = v.as_object_mut() {
            o.remove("rules");
            o.remove("deny_rules");
        }
        v
    };
    if base(c) != base(e) {
        return false;
    }
    let c_rules = c["rules"].as_array().cloned().unwrap_or_default();
    e["rules"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .all(|r| c_rules.iter().any(|cr| rule_within(r, cr)))
}

/// Allow rule `r` is `c` or, for MCP `tools/call`, names a subset of `c`'s tools.
fn rule_within(r: &Value, c: &Value) -> bool {
    if r == c {
        return true;
    }
    let (ra, ca) = (&r["allow"], &c["allow"]);
    let is_call = |a: &Value| {
        a["method"] == "tools/call"
            && a.as_object()
                .is_some_and(|o| o.keys().all(|k| k == "method" || k == "tool"))
    };
    if !is_call(ra) || !is_call(ca) || r.as_object().map(Map::len) != Some(1) {
        return false;
    }
    let names = |t: &Value| -> Option<BTreeSet<String>> {
        match t {
            Value::String(s) => Some(BTreeSet::from([s.clone()])),
            Value::Object(o) if o.len() == 1 => Some(strings(o.get("any")?).into_iter().collect()),
            _ => None,
        }
    };
    match (names(&ra["tool"]), names(&ca["tool"])) {
        // A glob is a pattern, not a name: only the exact compiled string covers it.
        (Some(rs), Some(cs)) => !rs.is_empty() && rs.iter().all(|n| good_tool(n) && cs.contains(n)),
        _ => false,
    }
}

#[cfg(test)]
mod tests;
