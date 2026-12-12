#![allow(clippy::unwrap_used)]

#[test]
fn the_web_call_prepares_a_reservation_and_consults_the_held_replay_row() {
    use super::{server_call_key, server_prepare_call, AuthorityObjects, CallTarget};
    use crate::server_api::ByteString;
    use colophon_core::v05::encoding::date;

    // A real, signed history, head and member call. The veto leaves the reader able to verify.
    const ENVELOPE: &[u8] =
        include_bytes!("../../../../conformance/0.5/calls/s-vetoed-raise-call/call.json");
    const AUDIENCE: &str = "https://projects.example/scopes/7";
    let now = date("2026-11-14T08:09:00Z", "now").unwrap();
    let held = || {
        let entries = [
            include_bytes!("../../../../conformance/0.5/calls/s-vetoed-raise-call/records/authority/00000001.json").as_slice(),
            include_bytes!("../../../../conformance/0.5/calls/s-vetoed-raise-call/records/authority/00000002.json").as_slice(),
            include_bytes!("../../../../conformance/0.5/calls/s-vetoed-raise-call/records/authority/00000003.json").as_slice(),
            include_bytes!("../../../../conformance/0.5/calls/s-vetoed-raise-call/records/authority/00000004.json").as_slice(),
        ];
        let head = include_bytes!(
            "../../../../conformance/0.5/calls/s-vetoed-raise-call/objects/head.json"
        );
        AuthorityObjects::new(
            entries
                .iter()
                .map(|bytes| ByteString::new(bytes.to_vec()))
                .collect(),
            vec![],
            vec![ByteString::new(head.to_vec())],
        )
    };
    let target = |purpose: &str| {
        CallTarget::new(vec![AUDIENCE.into()], vec![], vec![purpose.into()], vec![])
    };
    let key: serde_json::Value =
        serde_json::from_str(&server_call_key(ENVELOPE, vec![AUDIENCE.into()]).unwrap()).unwrap();
    let prepared: serde_json::Value = serde_json::from_str(
        &server_prepare_call(ENVELOPE, held(), target("task.read"), now, None, None).unwrap(),
    )
    .unwrap();
    assert_eq!(prepared["key"], key);
    assert_eq!(prepared["kind"], "member");
    assert_eq!(prepared["at"], now);
    let digest = prepared["digest"].as_str().unwrap().to_string();
    for (existing, expect) in [
        (digest, "refused:replay"),
        ("00".repeat(32), "refused:conflict"),
    ] {
        assert_eq!(
            server_prepare_call(
                ENVELOPE,
                held(),
                target("task.read"),
                now,
                Some(existing),
                Some(now)
            )
            .unwrap_err()
            .code(),
            expect
        );
    }
    assert_eq!(
        server_prepare_call(ENVELOPE, held(), target("task.write"), now, None, None)
            .unwrap_err()
            .code(),
        "refused:outOfScope"
    );
}
