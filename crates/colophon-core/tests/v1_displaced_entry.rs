//! A device whose newest entry gives way to another at the same place keeps a history that opens
//! again from what it stored.
#![allow(clippy::unwrap_used, clippy::cloned_ref_to_slice_refs)]
#[path = "v05_engine_support/mod.rs"]
mod support;
use colophon_core::v05::account::{Incoming, LawChange};
use colophon_core::v05::encoding::canonical;
use colophon_core::v05::engine::exchange::Step;
use colophon_core::v05::history::Objects;
use colophon_core::v05::write::format_date;
use serde_json::json;
use support::*;

#[test]
fn an_entry_that_takes_anothers_place_is_found_when_the_library_opens_again() {
    let (mut s, _) = setup("listening.podcasts", &[]);
    let owner = s.f.d.clone();
    let change = |f: &mut Fixture, change: LawChange| {
        let evidence = f.account.begin_law_evidence(change, vec![], &[f.d.clone()]).unwrap();
        run(&mut f.account, &f.host, evidence);
    };
    let law = |f: &Fixture| {
        let (me, world) = f.account.law_world();
        world.law(&me).unwrap().clone()
    };
    let mut waits = law(&s.f);
    waits.amend_delay = 3_600;
    change(&mut s.f, LawChange::Amend(waits));
    act(&mut s.f, "level.set", json!({"act": "publish", "level": "sensitive"}));
    let (seq, proposal) = s.f.account.head();
    let now = s.f.account.now_ms();
    let received = canonical(&json!({"protocol": "colophon/receipt/5", "account": s.f.account.id().as_str(),
        "object": proposal, "received": format_date(now), "by": s.home})).unwrap();
    let receipt = canonical(&json!({"body": b64(&received), "signature": b64(&s.f.host.ids[&s.home].sign(&received))})).unwrap();
    let pending = Objects { pending: vec![receipt], ..Objects::default() };
    s.f.account.merge(Incoming { objects: pending, records: vec![] }, now).unwrap();

    let src = MemSource::new();
    src.store_account(&s.f.account);
    let later = now + 2 * HOUR;
    let mut e = controller_engine(&s.f, &s.f.host, &src, &owner, later);

    // Another of the owner's devices calls the change off, and goes on from there.
    s.f.account.advance(later).unwrap();
    change(&mut s.f, LawChange::Cancel);
    act(&mut s.f, "level.set", json!({"act": "publish", "level": "use"}));
    let mut home = SimHome::new(&s.f, &s.home, "https://home.example", later);

    // This one puts the change in force while the home's answer is on its way.
    let mut enacted = false;
    loop {
        match e.exchange_next(&s.home).unwrap() {
            Step::Done => break,
            Step::Waiting => panic!("every request is answered"),
            Step::NeedCall(n) => e.exchange_provide_call(&s.home, n.ticket, b"call").unwrap(),
            Step::Request(r) => {
                if !enacted && r.url.contains("/authority?after=") {
                    let enact = e.account().begin_law_enact(&proposal).unwrap();
                    engine_finish(&mut e, &s.f.host, &src, enact);
                    assert_eq!(e.account().head().0, seq + 1);
                    enacted = true;
                }
                let answer = home.call(&s.f.host, &r, later);
                for (path, bytes) in e.exchange_answer(&s.home, r.ticket, answer).unwrap().store {
                    assert!(src.get(&path).is_none_or(|old| old == bytes || path.starts_with("heads/")), "{path}");
                    src.put(&path, bytes);
                }
            }
        }
    }
    assert!(enacted);
    assert_eq!(e.account().head(), s.f.account.head());
    let again = controller_engine(&s.f, &s.f.host, &src, &owner, later);
    assert_eq!(again.account().head(), s.f.account.head());
}
