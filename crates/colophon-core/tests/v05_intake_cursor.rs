#![allow(clippy::unwrap_used)]
#[path = "v05_engine_support/mod.rs"]
mod support;

use colophon_core::v05::engine::exchange::{Fault, Request, Response};
use serde_json::json;
use support::*;

struct ChangesPage<'a> {
    home: &'a mut SimHome,
    requests: Vec<String>,
}

impl Wire for ChangesPage<'_> {
    fn call(&mut self, host: &Host, request: &Request, now: i64) -> Response {
        if request.url.contains("/changes") {
            self.requests.push(request.url.clone());
            let cursor = if self.requests.len() == 1 {
                "good".into()
            } else {
                "é".repeat(129)
            };
            return Response {
                status: 200,
                headers: vec![],
                body: serde_json::to_vec(&json!({"cursor": cursor, "entries": [], "more": false}))
                    .unwrap(),
            };
        }
        self.home.call(host, request, now)
    }
}

#[test]
fn oversized_change_cursor_does_not_replace_the_last_good_cursor() {
    let (mut s, members) = setup("notes", &[("Reader", 31, "write")]);
    let src = device_source(&s);
    let now = T0 + 3 * HOUR;
    let mut e = member_engine(&s.f, &s.f.host, &src, &members[0], now);
    let mut page = ChangesPage {
        home: &mut s.sim,
        requests: Vec::new(),
    };
    sync_pass(&mut e, &src, &s.home, &mut page, &s.f.host, now);
    let faults = sync_pass(&mut e, &src, &s.home, &mut page, &s.f.host, now + SEC);
    assert!(faults
        .iter()
        .any(|fault| matches!(fault, Fault::Malformed { .. })));
    sync_pass(&mut e, &src, &s.home, &mut page, &s.f.host, now + 2 * SEC);
    assert_eq!(page.requests.len(), 3);
    assert!(page.requests[1].contains("after=good"));
    assert_eq!(page.requests[1], page.requests[2]);
}
