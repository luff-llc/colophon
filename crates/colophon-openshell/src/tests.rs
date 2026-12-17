//! The editorial case the entry demonstrates: the assistant may revise the briefing, may read
//! the testimony, and may not rewrite it.
#![allow(clippy::unwrap_used)]
use super::*;

const NOW: i64 = 1_800_000_000_000;

fn grant() -> Grant {
    Grant {
        member: "5e0b715a00000000".into(),
        sections: vec![
            Section {
                namespace: "anamnesis.testimony".into(),
                access: Access::Read,
            },
            Section {
                namespace: "anamnesis.briefing".into(),
                access: Access::Write,
            },
            Section {
                namespace: "anamnesis.notes".into(),
                access: Access::Propose,
            },
        ],
        expires_ms: Some(NOW + 3_600_000),
        tools: vec![
            Tool {
                name: "notes.list".into(),
                effect: Effect::Read,
            },
            Tool {
                name: "notes.addNote".into(),
                effect: Effect::Propose,
            },
        ],
    }
}

fn profile() -> Profile {
    serde_json::from_value(json!({
        "sections": {
            "anamnesis.testimony": "/source",
            "anamnesis.briefing": "/work",
            "anamnesis.archive": "/archive"
        },
        "runAs": "1000",
        "tools": {
            "host": "host.openshell.internal", "port": 7411,
            "binaries": ["/usr/local/bin/bun"], "provider": "colophon-tools"
        }
    }))
    .unwrap()
}

#[test]
fn grant_places_each_namespace_by_its_access() {
    let c = compile(&grant(), &profile(), NOW).unwrap();
    let fs = &c.policy["filesystem_policy"];
    assert!(strings(&fs["read_only"]).contains(&"/source".to_string()));
    assert!(strings(&fs["read_write"]).contains(&"/work".to_string()));
    assert!(!strings(&fs["read_write"]).contains(&"/source".to_string()));
    // OpenShell's baseline paths are listed, so the enforced policy is the compiled one.
    for b in BASELINE_READ_ONLY {
        assert!(strings(&fs["read_only"]).contains(&b.to_string()), "{b}");
    }
    for b in BASELINE_READ_WRITE {
        assert!(strings(&fs["read_write"]).contains(&b.to_string()), "{b}");
    }
    // Not granted: left out even though the profile places it.
    assert_eq!(c.not_granted, vec!["anamnesis.archive"]);
    assert!(!c.policy.to_string().contains("/archive"));
    // Granted, placed nowhere: tools only.
    assert_eq!(c.tools_only, vec!["anamnesis.notes"]);
    assert_eq!(c.ends_at_ms, NOW + 3_600_000);
    // The only host is the tools endpoint, MCP inspected and enforced, token by provider.
    let net = c.policy["network_policies"].as_object().unwrap();
    assert_eq!(net.len(), 1);
    let e = &net[TOOLS_RULE]["endpoints"][0];
    assert_eq!(e["protocol"], "mcp");
    assert_eq!(e["enforcement"], "enforce");
    assert_eq!(e["credential_binding"]["provider"], "colophon-tools");
    assert_eq!(e["mcp"]["versions"], json!(MCP_VERSIONS));
    assert_eq!(
        e["rules"][3]["allow"]["tool"]["any"],
        json!(["notes.addNote", "notes.list"])
    );
    // The compiled policy passes its own check.
    assert_eq!(check(&c.policy, &c.policy), vec![]);
}

#[test]
fn a_grant_without_a_live_end_compiles_to_nothing() {
    let mut g = grant();
    g.expires_ms = None;
    assert_eq!(compile(&g, &profile(), NOW), Err(Refusal::NoEnd));
    g.expires_ms = Some(NOW);
    assert_eq!(
        compile(&g, &profile(), NOW),
        Err(Refusal::Expired { at_ms: NOW })
    );
}

#[test]
fn bad_placements_are_refused() {
    let mut p = profile();
    // /work/source would be writable through /work.
    p.sections
        .insert("anamnesis.testimony".into(), "/work/source".into());
    assert!(matches!(
        compile(&grant(), &p, NOW),
        Err(Refusal::Overlap { .. })
    ));
    p.sections
        .insert("anamnesis.testimony".into(), "/usr/local/source".into());
    assert!(matches!(
        compile(&grant(), &p, NOW),
        Err(Refusal::Overlap { .. })
    ));
    p.sections
        .insert("anamnesis.testimony".into(), "/src/../work".into());
    assert!(matches!(
        compile(&grant(), &p, NOW),
        Err(Refusal::BadPath { .. })
    ));
    let mut p = profile();
    p.run_as = Some("0".into());
    assert!(matches!(
        compile(&grant(), &p, NOW),
        Err(Refusal::BadName { .. })
    ));
    p.run_as = Some("bun".into());
    assert!(matches!(
        compile(&grant(), &p, NOW),
        Err(Refusal::BadName { .. })
    ));
}

#[test]
fn a_change_may_narrow() {
    let c = compile(&grant(), &profile(), NOW).unwrap();
    let mut p = c.policy.clone();
    // Drop a writable path, a tool, and add a deny rule.
    p["filesystem_policy"]["read_write"] = json!(["/tmp"]);
    p["network_policies"][TOOLS_RULE]["endpoints"][0]["rules"][3]["allow"]["tool"] =
        json!({"any": ["notes.list"]});
    p["network_policies"][TOOLS_RULE]["endpoints"][0]["deny_rules"] =
        json!([{"method": "tools/call", "tool": "notes.addNote"}]);
    assert_eq!(check(&p, &c.policy), vec![]);
}

#[test]
fn a_change_may_not_widen() {
    let c = compile(&grant(), &profile(), NOW).unwrap();
    let at = |p: &Value| -> Vec<String> { check(p, &c.policy).into_iter().map(|w| w.at).collect() };

    // The testimony, writable.
    let mut p = c.policy.clone();
    p["filesystem_policy"]["read_write"] = json!(["/tmp", "/source"]);
    assert_eq!(at(&p), ["filesystem_policy.read_write[1]"]);

    // A file outside every compiled path, readable.
    let mut p = c.policy.clone();
    p["filesystem_policy"]["read_only"] = json!(["/usr", "/Users"]);
    assert_eq!(at(&p), ["filesystem_policy.read_only[1]"]);

    // Landlock relaxed; the working directory added.
    let mut p = c.policy.clone();
    p["landlock"]["compatibility"] = json!("best_effort");
    p["filesystem_policy"]["include_workdir"] = json!(true);
    assert_eq!(at(&p).len(), 2);

    // A new host.
    let mut p = c.policy.clone();
    p["network_policies"]["exfil"] = json!({"endpoints": [{"host": "paste.example.com", "port": 443}],
        "binaries": [{"path": "/usr/local/bin/bun"}]});
    assert_eq!(at(&p), ["network_policies.exfil.endpoints[0]"]);

    // A tool the grant does not list; every tool; a glob.
    for tool in [
        json!({"any": ["notes.list", "notes.deleteNote"]}),
        json!("notes.*"),
    ] {
        let mut p = c.policy.clone();
        p["network_policies"][TOOLS_RULE]["endpoints"][0]["rules"][3]["allow"]["tool"] = tool;
        assert_eq!(
            at(&p),
            [format!("network_policies.{TOOLS_RULE}.endpoints[0]")]
        );
    }
    let mut p = c.policy.clone();
    p["network_policies"][TOOLS_RULE]["endpoints"][0]["rules"][3] =
        json!({"allow": {"method": "tools/call"}});
    assert_eq!(at(&p).len(), 1);

    // Inspection or enforcement off; the token sent uninspected.
    for (k, v) in [("enforcement", json!("audit")), ("tls", json!("skip"))] {
        let mut p = c.policy.clone();
        p["network_policies"][TOOLS_RULE]["endpoints"][0][k] = v;
        assert_eq!(at(&p).len(), 1, "{k}");
    }

    // Another binary at the tools host.
    let mut p = c.policy.clone();
    p["network_policies"][TOOLS_RULE]["binaries"] = json!([{"path": "/usr/bin/curl"}]);
    assert_eq!(at(&p).len(), 1);

    // Another identity; unknown fields.
    let mut p = c.policy.clone();
    p["process"] = json!({"run_as_user": "0"});
    p["extra"] = json!({});
    assert_eq!(at(&p).len(), 2);
}
