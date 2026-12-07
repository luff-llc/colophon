//! Shared checks for a data module's operation specs and agent policy.
use colophon_core::{
    domain::{AgentPolicy, DomainModule, ModuleRegistry},
    model::MemberKind,
};

pub fn check(module: &'static dyn DomainModule, fenced: impl Fn(&str) -> bool) {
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
            assert_eq!(
                registry.agent_policy(ns, kind, MemberKind::Agent) == AgentPolicy::Allowed,
                !fenced
            );
            assert_eq!(
                registry.agent_policy(ns, kind, MemberKind::Device),
                AgentPolicy::Allowed
            );
        }
    }
}
