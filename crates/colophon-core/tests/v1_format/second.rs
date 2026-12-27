//! Cases for what only the core read before (`oneReader` in the format): conformance/1.0/second
//! answers them too. They are not part of what the freeze locks.

use super::bringing::{batch, library_of, MOVER, OTHER};
use super::closing::{GUEST, GUEST_A};
use super::epochs::{epoch_key, sealed, NS};
use super::records::{card, draft, lets_in_until, row, text, Draft, Records, ANN, HELPER, PHONE};
use super::*;

pub fn build() -> Out {
    let mut out = Out::new();
    kinds(&mut out);
    conditions(&mut out);
    writes(&mut out);
    under_a_grant(&mut out);
    through_an_account(&mut out);
    taken_back(&mut out);
    taken_back_by_kinds(&mut out);
    first_entries(&mut out);
    out
}

fn memo() -> Value {
    with(&card(), json!({"name": "memo"}))
}
fn titled(id: &str) -> Value {
    json!({"id": id, "title": id})
}
fn suggestion(children: &[(&str, Value)]) -> Value {
    json!({"children": children.iter().map(|(kind, payload)| json!({"kind": kind, "payload": payload})).collect::<Vec<_>>()})
}
fn proposed<'a>(clock: u64, kind: &'a str, payload: Value) -> Draft<'a> {
    Draft { level: "propose", ..draft(&GUEST, clock, kind, text(&payload)) }
}

fn kinds(out: &mut Out) {
    const RULE: &str = "A member whose terms list kinds for a section writes and suggests only those there, the engine's own among them. A suggestion of several records needs each of their kinds. Its answer to a suggestion counts only if the terms list every kind the suggestion holds, for a yes and for a no.";
    let mut r = Records::new("What a member held to some kinds may do", RULE, json!([card(), memo()]));
    let only = json!([{"namespace": NS, "access": "write", "kinds": ["card", "colophon.accept"]}]);
    lets_in_until(&mut r.c, (&GUEST, &GUEST_A), "app", "write", 95, json!({"records": only}));
    let a = r.write(&GUEST, 1, "card", titled("a"));
    let refused = "refused:outOfScope";
    r.add(&draft(&GUEST, 2, "memo", text(&titled("a"))), refused);
    r.add(&draft(&GUEST, 2, "nobody", text(&titled("a"))), refused);
    r.add(&Draft { v: 2, ..draft(&GUEST, 2, "memo", "{}") }, refused);
    r.add(&Draft { v: 2, ..draft(&GUEST, 2, "card", "{}") }, "newerFormat");
    r.add(&Draft { v: 2, ..proposed(2, "colophon.suggest", json!({"some": 1})) }, "newerFormat");
    r.add(&proposed(3, "colophon.suggest", suggestion(&[("card", titled("b")), ("memo", titled("b"))])), refused);
    let two = r.add(&proposed(3, "colophon.suggest", suggestion(&[("card", titled("b")), ("card", titled("c"))])), "admitted");
    r.proposals.insert(two, json!("pending"));
    let one = r.suggest(4, "card", titled("d"), "accepted");
    let memo_yes = r.suggest(5, "memo", titled("e"), "pending");
    let both = r.suggest(6, "colophon.suggest", suggestion(&[("card", titled("f")), ("memo", titled("f"))]), "accepted");
    r.answer(&GUEST, 10, true, &[&one, &memo_yes, &both]);
    r.add(&draft(&GUEST, 11, "colophon.decline", text(&json!({"proposals": [one]}))), refused);
    r.answer(&PHONE, 12, true, &[&both]);
    let shown = |id: &str, operation: &str| row(id, operation, json!({"title": id}));
    let child = |at: usize| format!("{}{at:02x}", &sha(format!("colophon/suggest-child/1\n{both}").as_bytes())[..30]);
    r.done(out, "terms-kinds", json!({"card": [shown("a", &a), shown("d", &one), shown("f", &child(0))], "memo": [shown("f", &child(1))]}), 0);
}

fn conditions(out: &mut Out) {
    const RULE: &str = "Conditions are asked of the payload of each record a member writes or suggests, and every one has to hold. A path names a field inside fields, and a leading args is the record itself. What is not there, or is of another type, meets no condition, so it meets a not. To say yes to a suggestion the conditions have to hold for what it says too, and to say no they don't.";
    let mut r = Records::new("What a member held to conditions may do", RULE, json!([card()]));
    let held = json!([
        {"not": {"prefix": ["args.title", "Secret"]}},
        {"any": [{"not": {"gte": ["data.n", 5]}}, {"in": ["data.n", [7, "7"]]}, {"all": [{"eq": ["data", {"n": 9, "m": [1]}]}, {"lte": ["data.n", 9]}]}]},
    ]);
    lets_in_until(&mut r.c, (&GUEST, &GUEST_A), "app", "write", 95, json!({"conditions": held}));
    let refused = "refused:outOfScope";
    let mut last = String::new();
    for (clock, more, verdict) in [
        (1, json!({"title": "Open"}), "admitted"),
        (2, json!({"title": "Secret plan"}), refused),
        (3, json!({"title": "A Secret"}), "admitted"),
        (4, json!({"data": {"n": 5}}), refused),
        (5, json!({"data": {"n": 5.5}}), refused),
        (6, json!({"data": {"n": 4.999}}), "admitted"),
        (7, json!({"data": {"n": 7}}), "admitted"),
        (8, json!({"data": {"n": "7"}}), "admitted"),
        (9, json!({"data": {"n": 9}}), refused),
        (10, json!({"data": {"n": 9, "m": [2]}}), refused),
        // Text is no number, a list has no fields, and a path goes no further than a value.
        (11, json!({"data": {"n": "500"}}), "admitted"),
        (12, json!({"data": [{"n": 500}]}), "admitted"),
        (13, json!({"data": 500}), "admitted"),
        (14, json!({"data": {"m": [1], "n": 9}}), "admitted"),
    ] {
        let id = r.add(&draft(&GUEST, clock, "card", text(&with(&json!({"id": "a"}), more))), verdict);
        if verdict == "admitted" {
            last = id;
        }
    }
    let asks = [("b", "accepted"), ("Secret b", "pending"), ("Secret c", "declined")]
        .map(|(id, becomes)| r.suggest(20, "card", titled(id), becomes));
    r.answer(&GUEST, 21, true, &[&asks[0], &asks[1]]);
    r.answer(&GUEST, 22, false, &[&asks[2]]);
    let kinds = json!({"card": [
        row("a", &last, json!({"title": "A Secret", "data": {"m": [1], "n": 9}})), row("b", &asks[0], json!({"title": "b"}))]});
    // The kind takes only an object for `data`: two of the records the terms let through do nothing.
    r.done(out, "terms-conditions", kinds, 2);
}

fn writes(out: &mut Out) {
    const RULE: &str = "A member whose terms count its writes uses one for each ID, in the order of the fold, whether the record turns out to be one or not. A record refused before that uses none, and the same ID again none. After the last one its records are refused, and move no clock.";
    let mut r = Records::new("What a member with a number of writes may do", RULE, json!([card()]));
    lets_in_until(&mut r.c, (&GUEST, &GUEST_A), "app", "write", 95, json!({"writes": 3}));
    let first = draft(&GUEST, 1, "card", text(&titled("a")));
    let again = Draft { previous: Some(sha(b"another")), ..draft(&GUEST, 1, "card", text(&titled("a"))) };
    r.add(&Draft { epoch: 2, ..draft(&GUEST, 1, "card", text(&titled("z"))) }, "refused:wrongEpoch");
    let digests = [&first, &again].map(|d| r.digest(d));
    let mut a = String::new();
    for (d, mine, other) in [(&first, &digests[0], &digests[1]), (&again, &digests[1], &digests[0])] {
        a = r.add(d, if mine < other { "admitted" } else { "refused:duplicateID" });
    }
    r.add(&draft(&GUEST, 2, "card", "[ ]"), "refused:invalidPayload");
    let asked = r.add(&proposed(3, "card", titled("b")), "admitted");
    r.proposals.insert(asked, json!("pending"));
    r.add(&draft(&GUEST, 4, "card", text(&titled("c"))), "refused:budgetSpent");
    r.add(&draft(&GUEST, 1_000, "card", text(&titled("c"))), "refused:budgetSpent");
    let d = r.write(&PHONE, 5, "card", titled("d"));
    r.add(&draft(&PHONE, 5 + 1_025, "card", text(&titled("c"))), "refused:clockJump");
    r.done(out, "terms-writes", json!({"card": [row("a", &a, json!({"title": "a"})), row("d", &d, json!({"title": "d"}))]}), 0);
}

fn under_a_grant(out: &mut Out) {
    const RULE: &str = "Who lets a member in under a grant gives it no records but those the grant lists the acts for: read to read, read and propose to suggest, and read, propose, write and accept to write. An act the law keeps for its amenders is given by no grant. A member that may let others in itself has a grant that is passed on.";
    let mut c = Records::new("Records that an approver gives", RULE, json!([card()])).c;
    let acts = |of: &[&str]| [&["member.add".to_owned()][..], &of.iter().map(|a| format!("{NS}.{a}")).collect::<Vec<_>>()].concat();
    let approver = |id: &str, holder: &Key, of: &[&str]| {
        json!({"id": id, "holder": key(holder), "acts": acts(of), "passOn": true, "reach": "sensitive", "since": 0})
    };
    let mut l = c.next(json!({}));
    l["grants"].as_array_mut().unwrap().extend([
        approver("suggesting", &K1, &["propose", "read"]), approver("writing", &B, &["accept", "propose", "read", "write"]),
        approver("half", &K2, &["read", "write"]),
        approver("without answers", &K1, &["propose", "read", "write"]),
    ]);
    c.amend_with(&l, vec![descriptor(&*B, "B"), descriptor(&*K1, "K1"), descriptor(&*K2, "K2")], sg![A], 100);
    let lets_in = |c: &Case, by: &Key, who: (&Key, &Key), access: &str, more: Value, at: i64| {
        let seal = sealed(c, NS, 1, &who.0.id, &who.1.point, epoch_key(1, false));
        let asked = json!({"records": [{"namespace": NS, "access": access}]});
        let terms = with(&with(&asked, json!({"expires": ts(9_000)})), more);
        let mut e = c.act("admit", "member.add", &[by], at);
        e.fields["members"] = json!([{"request": request(&c.id(), who.0, who.1, "agent", asked, "Agent", None), "terms": terms,
            "shares": [{"namespace": NS, "epoch": 1, "seals": {who.0.id.clone(): seal}}]}]);
        c.sign(&e)
    };
    let keys: Vec<Key> = (0..8).map(|n| derived(&format!("v1/second/{n}"))).collect();
    let who = |n: usize| (&keys[2 * n], &keys[2 * n + 1]);
    for (by, access) in [(&*K1, "write"), (&*K2, "propose"), (&*K2, "write")] {
        let env = lets_in(&c, by, who(0), access, json!({}), 110);
        c.refuse(env, "badSignature");
    }
    for (n, (by, access)) in [(&*K1, "propose"), (&*K2, "read"), (&*B, "write")].into_iter().enumerate() {
        let env = lets_in(&c, by, who(n), access, json!({}), 111);
        c.admitted(env, who(n).0);
    }
    // The owner needs no grant. Whom it lets in with `depth` may be asked for more members.
    let env = lets_in(&c, &A, who(3), "read", json!({"depth": 1}), 112);
    c.admitted(env, who(3).0);
    c.law["grants"].as_array_mut().unwrap().last_mut().unwrap()["passOn"] = json!(true);
    // Reading stays with the owner now.
    let mut l = c.next(json!({}));
    l["levels"][format!("{NS}.read")] = json!("amend");
    c.amend(&l, sg![A], 120);
    let late = (derived("v1/second/late"), derived("v1/second/late/agreement"));
    let env = lets_in(&c, &K1, (&late.0, &late.1), "read", json!({}), 130);
    c.refuse(env, "badSignature");
    c.write(out, "records-under-a-grant");
}

fn through_an_account(out: &mut Out) {
    const RULE: &str = "A key that speaks for the library's sensitive or amend rule through an account the rule names is one of its owner's keys, as one the rule names itself is: a link it signs says which member is theirs. One that the account names for its everyday use is not, where the rule asks the account for more.";
    let (desk, clerk) = (K1.clone(), K2.clone());
    let mut c = Records::new("A link signed through an account", RULE, json!([card()])).c;
    let owned = with(&law(key(&desk)), json!({"use": key(&clerk), "amend": account(&c.id(), "amend"), "levels": {}}));
    let id = account_of(&owned, "desk");
    let mut l = c.next(json!({"use": at_least(1, &[key(&*A), key(&desk), key(&clerk)]),
        "sensitive": at_least(1, &[key(&*A), account(&id, "sensitive")])}));
    l["defaultLevel"] = json!("use");
    let mut e = c.change("amend", &l, sg![A], 100);
    e.keys = vec![descriptor(&desk, "Desk"), descriptor(&clerk, "Clerk")];
    e.fields["accounts"] = json!({id.clone(): owned.clone()});
    e.fields["founded"] = json!({id.clone(): "desk"});
    let env = c.sign(&e);
    c.installed(env, &l);
    c.owned.insert(id, owned);
    let same = c.next(json!({}));
    let link = |c: &Case, by: &Key, at: usize| {
        let body = json!({"protocol": "colophon/member.link/1", "person": c.id(), "project": c.id(), "member": ANN.id,
            "home": "", "by": by.id, "seq": at, "head": sha(&body_of(&c.chain.envs[at - 1]))});
        let mut e = c.change("amend", &same, sg![A], 110);
        e.fields["links"] = json!([envelope(&body, by)]);
        c.sign(&e)
    };
    let now = c.chain.envs.len();
    c.refuse(link(&c, &clerk, now), "badSignature");
    // It says so of a place in the history before the key was there.
    c.refuse(link(&c, &desk, now - 1), "malformed");
    let env = link(&c, &desk, now);
    c.installed(env, &same);
    c.write(out, "link-through-an-account");
}

fn brings<'a>(by: &'a Key, clock: u64, batch: &Value) -> Draft<'a> {
    draft(by, clock, "colophon.importBatch", text(batch))
}
/// A request to take back batches, by the digests of their headers.
fn takes_back(source: &str, digests: &[&String]) -> String {
    text(&json!({"sourceLibrary": source, "publications": digests}))
}

fn taken_back(out: &mut Out) {
    const RULE: &str = "A colophon.takeBack by a device or an app names imports of one other library by the digests of their headers. Each that has a lower clock, cites no later entry and is of that library then counts as if it had never been written, whichever arrived first: what it made is gone, and its key is free. Who asks has to be one who may write every field the import holds, and made it if they brought it in. An agent's request does nothing.";
    let own = json!({"name": "own", "version": 2, "merge": "fields", "required": [], "maxBytes": 4096,
        "fields": {"made": {"type": "string"}, "state": {"type": "string"}, "ann": {"type": "string"}},
        "rules": {"writers": {"made": ["maker"], "state": ["controllers"], "ann": [ANN.id]}}});
    let tally = json!({"name": "tally", "version": 1, "language": 2, "merge": "counter"});
    let mut r = library_of("Imports that are taken back", RULE, json!([card(), own, tally]));
    let source = "a".repeat(64);
    let mut n = 0;
    let mut bring = |r: &mut Records, by: &Key, kind: &str, payload: Value| {
        n += 1;
        let (batch, made) = batch(&r.c, n, kind, &ANN, payload);
        let d = brings(by, n, &batch);
        let digest = r.digest(&d);
        r.add(&d, "admitted");
        (batch, made, digest)
    };
    let (gone, _, first) = bring(&mut r, &OTHER, "card", titled("a"));
    let (_, b, second) = bring(&mut r, &OTHER, "card", titled("b"));
    let (_, c, third) = bring(&mut r, &OTHER, "card", titled("c"));
    let (_, _, fourth) = bring(&mut r, &OTHER, "card", titled("d"));
    let (_, made, theirs) = bring(&mut r, &OTHER, "own", json!({"id": "e", "made": "x"}));
    let (_, state, owners) = bring(&mut r, &MOVER, "own", json!({"id": "f", "state": "x"}));
    let (_, _, hers) = bring(&mut r, &MOVER, "own", json!({"id": "g", "ann": "z"}));
    let (_, _, anns) = bring(&mut r, &OTHER, "own", json!({"id": "h", "made": "y"}));
    let (_, _, closed) = bring(&mut r, &MOVER, "own", json!({"id": "i", "state": "y"}));
    let ask = |r: &mut Records, by: &Key, clock, source: &str, digests: &[&String]| {
        r.add(&draft(by, clock, "colophon.takeBack", takes_back(source, digests)), "admitted");
    };
    ask(&mut r, &OTHER, 20, &source, &[&first, &fourth, &anns]);
    // By an agent, of another library, and not after what it names.
    ask(&mut r, &HELPER, 21, &source, &[&second]);
    ask(&mut r, &OTHER, 22, &"c".repeat(64), &[&second]);
    ask(&mut r, &OTHER, 3, &source, &[&third]);
    // One who is out for a field in it, and one who may write what is there.
    ask(&mut r, &PHONE, 23, &source, &[&theirs]);
    ask(&mut r, &OTHER, 24, &source, &[&owners]);
    ask(&mut r, &ANN, 25, &source, &[&hers]);
    ask(&mut r, &PHONE, 26, &source, &[&closed]);
    // The key of the first is free, and the same batch makes the same record again.
    let a = r.add(&brings(&MOVER, 30, &gone), "admitted");
    assert_eq!(a.len(), 32);
    let made_again = sha(&canonical(&json!(["colophon/import-output/1", r.c.id()[..32], NS, gone["key"], "0"])))[..32].to_owned();
    let shown = |id: &str, operation: &str| row(id, operation, json!({"title": id}));
    r.done(out, "take-back", json!({"card": [shown("a", &made_again), shown("b", &b), shown("c", &c)],
        "own": [row("e", &made, json!({"made": "x"})), row("f", &state, json!({"state": "x"}))]}), 0);
}

fn taken_back_by_kinds(out: &mut Out) {
    const RULE: &str = "Who is held to kinds or conditions takes back an import only if it may write the record in it.";
    let tally = json!({"name": "tally", "version": 1, "language": 2, "merge": "counter"});
    let mut r = library_of("Imports taken back by one held to its terms", RULE, json!([card(), memo(), tally]));
    let only = json!([{"namespace": NS, "access": "write", "kinds": ["card", "colophon.takeBack"]}]);
    lets_in_until(&mut r.c, (&GUEST, &GUEST_A), "app", "write", 95,
        json!({"records": only, "conditions": [{"not": {"eq": ["title", "c"]}}]}));
    let mut brought = vec![];
    for (n, (kind, id)) in [("card", "a"), ("memo", "b"), ("card", "c")].into_iter().enumerate() {
        let (batch, made) = batch(&r.c, n as u64 + 1, kind, &ANN, titled(id));
        let d = brings(&OTHER, n as u64 + 1, &batch);
        let digest = r.digest(&d);
        r.add(&d, "admitted");
        brought.push((made, digest));
    }
    let digests: Vec<&String> = brought.iter().map(|(_, digest)| digest).collect();
    r.add(&draft(&GUEST, 9, "colophon.takeBack", takes_back(&"a".repeat(64), &digests)), "admitted");
    let shown = |id: &str, n: usize| row(id, &brought[n].0, json!({"title": id}));
    r.done(out, "take-back-by-terms", json!({"card": [shown("c", 2)], "memo": [shown("b", 1)]}), 0);
}

fn first_entries(out: &mut Out) {
    const RULE: &str = "Two valid first entries are two libraries, and a reader that is handed both can't say which is meant: it is a fork at the first place. One beside others that are not valid is the library's.";
    let mut c = Case::new("One first entry beside others", RULE, &A);
    let other = Case::new("", RULE, &B).chain.envs[0].clone();
    let broken = with(&other, json!({"signature": b64(&[1; 64])}));
    c.unjudged = vec![broken.clone()];
    c.amend(&law(key(&*A)), sg![A], 60);
    let mine = c.chain.envs.clone();
    let mut start = |name: &str, title: &str, entries: Vec<Value>, result: &str| {
        let case = json!({"title": title, "rule": RULE, "now": ts(86_400), "entries": entries, "expect": {"result": result}});
        out.insert(format!("{name}.json"), pretty(&case));
    };
    start("first-of-two", "Two first entries", [&mine[..], &[other]].concat(), "fork");
    start("first-of-none", "Two first entries, and neither valid", vec![broken, with(&mine[0], json!({"signature": b64(&[1; 64])})), mine[1].clone()], "nothing");
    c.write(out, "first-beside-others");
}
