//! Shared checks for a data module's operation specs and agent policy.
use colophon_core::{
    domain::{AgentPolicy, DomainModule, ModuleRegistry},
    model::MemberKind,
};

/// `proposed` are the kinds an agent only suggests, by name; every other kind it is not fenced from it writes.
pub fn check(module: &'static dyn DomainModule, proposed: &[&str], fenced: impl Fn(&str) -> bool) {
    let registry = ModuleRegistry::default().with(module);
    let ns = module.namespace();
    let ops = module.operations();
    let policies = module.agent_policies();
    let queries = module.queries();
    assert!(ns.len() <= 128);
    for op in &ops {
        assert!(op.name.len() < 256);
        assert!(!queries.iter().any(|query| query.name == op.name));
        assert_eq!(
            policies.iter().filter(|(kind, _)| *kind == op.name).count(),
            1
        );
    }
    for (kind, _) in policies {
        assert!(ops.iter().any(|op| op.name == *kind));
    }
    for kind in ops.iter().map(|op| op.name.as_str()).chain([
        "colophon.blobPublish",
        "colophon.blobReference",
        "colophon.accept",
        "colophon.resolveHistorical",
        "otherKind",
    ]) {
        let fenced = fenced(kind);
        for member in [
            MemberKind::Device,
            MemberKind::App,
            MemberKind::Agent,
            MemberKind::Server,
        ] {
            let trusted = matches!(member, MemberKind::App | MemberKind::Device);
            let allows = trusted || !fenced && kind != "colophon.resolveHistorical";
            assert_eq!(
                registry.role_allows(ns, kind, member),
                allows,
                "{kind} {member:?}"
            );
            if fenced && !trusted {
                assert_eq!(
                    registry.agent_policy(ns, kind, member),
                    AgentPolicy::Withheld
                );
            }
        }
        if ops.iter().any(|op| op.name == kind) {
            let agent = match (fenced, proposed.contains(&kind)) {
                (true, _) => AgentPolicy::Withheld,
                (false, true) => AgentPolicy::ProposeOnly,
                (false, false) => AgentPolicy::Allowed,
            };
            assert_eq!(
                registry.agent_policy(ns, kind, MemberKind::Agent),
                agent,
                "{kind}"
            );
            assert_eq!(
                registry.agent_policy(ns, kind, MemberKind::Device),
                AgentPolicy::Allowed
            );
        }
    }
}
