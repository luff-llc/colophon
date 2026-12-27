//! Cases for what only the core read before (`oneReader` in the format): conformance/1.0/second
//! answers them too. They are not part of what the freeze locks.

use super::bringing::{batch, library_held, library_of, JUDGED, MOVER, OTHER};
use super::closing::{GUEST, GUEST_A};
use super::epochs::{epoch_key, sealed, NS};
use super::records::{card, draft, lets_in_until, row, text, Draft, Records, ANN, HELPER, PHONE};
use super::*;

pub fn build() -> Out {
    let mut out = Out::new();
    kinds(&mut out);
    conditions(&mut out);
    writes(&mut out);
    held_importer(&mut out);
    under_a_grant(&mut out);
    through_an_account(&mut out);
    taken_back(&mut out);
    taken_back_by_kinds(&mut out);
    first_entries(&mut out);
    given_more(&mut out);
    given_longer(&mut out);
    given_under_a_grant(&mut out);
    given_in_a_later_way(&mut out);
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
    // What was refused is still there to measure from.
    r.add(&draft(&PHONE, 1_000 + 1_025, "card", text(&titled("c"))), "refused:clockJump");
    r.done(out, "terms-writes", json!({"card": [row("a", &a, json!({"title": "a"})), row("d", &d, json!({"title": "d"}))]}), 0);
}

fn held_importer(out: &mut Out) {
    let tally = json!({"name": "tally", "version": 1, "language": 2, "merge": "counter"});
    let always = json!({"conditions": [{"not": {"eq": ["title", "never"]}}]});
    let mut r = library_held("An importer that is held to conditions", JUDGED, json!([card(), tally]), always);
    let (first, _) = batch(&r.c, 1, "card", &ANN, titled("a"));
    let (second, made) = batch(&r.c, 2, "card", &ANN, titled("b"));
    // It meets them, and may still not import.
    r.add(&brings(&OTHER, 1, &first), "refused:notGranted");
    r.add(&brings(&MOVER, 2, &second), "admitted");
    r.done(out, "import-held-to-conditions", json!({"card": [row("b", &made, json!({"title": "b"}))]}), 0);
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

const GIVEN: &str = "access gives a member that is in more records, a later end, or both, by an admit whose act is member.access or by a change of law. A section's new entry gives all the old one did and something more. A record is judged by what its writer had at the entry it cites. The shares are of sections the entry adds, unless it gives a later end too, and an admit sends none that the member has.";

/// `access` in an admit.
fn gives(c: &Case, by: &Key, access: &Value, at: i64) -> Value {
    let mut e = c.act("admit", "member.access", &[by], at);
    e.fields["access"] = access.clone();
    c.sign(&e)
}
fn more(member: &Key, records: Value) -> Value {
    json!([{"member": member.id, "records": records, "shares": []}])
}
fn until(member: &Key, at: i64) -> Value {
    json!([{"member": member.id, "expires": ts(at), "shares": []}])
}
fn here(access: &str) -> Value {
    json!([{"namespace": NS, "access": access}])
}

fn given_more(out: &mut Out) {
    let mut r = Records::new("A member that is given more records", GIVEN, json!([card(), memo()]));
    let some = |kinds: &[&str]| json!([{"namespace": NS, "access": "write", "kinds": kinds}]);
    lets_in_until(&mut r.c, (&GUEST, &GUEST_A), "app", "write", 95, json!({"records": some(&["card"])}));
    let before = Some(r.c.chain.envs.len());
    let share = |c: &Case| {
        let seal = sealed(c, NS, 1, &AGENT_K.id, &AGENT_A.point, epoch_key(1, false));
        json!([{"namespace": NS, "epoch": 1, "seals": {AGENT_K.id.clone(): seal}}])
    };
    for wrong in [
        json!([]), json!({}), more(&AGENT_K, json!([])), more(&AGENT_K, here("propose")), more(&AGENT_K, here("read")),
        more(&derived("v1/nobody"), here("write")), more(&AGENT_K, json!([{"namespace": "diary", "access": "read"}])),
        more(&GUEST, some(&["memo"])), more(&GUEST, some(&["card"])), more(&HELPER, some(&["card"])),
        json!([{"member": AGENT_K.id, "shares": []}]), json!([{"member": AGENT_K.id, "records": here("write")}]),
        json!([{"member": AGENT_K.id, "records": here("write"), "shares": [], "note": 1}]),
        json!([{"member": AGENT_K.id, "records": here("write"), "shares": share(&r.c)}]),
        // It has no end, so no later one.
        until(&AGENT_K, 500),
    ] {
        r.c.refuse(gives(&r.c, &A, &wrong, 100), "malformed");
    }
    r.c.refuse(gives(&r.c, &B, &more(&AGENT_K, here("write")), 100), "badSignature");
    let env = gives(&r.c, &A, &json!([more(&AGENT_K, here("write"))[0], more(&GUEST, some(&["card", "memo"]))[0]]), 101);
    r.c.accept(env);
    let since = Some(r.c.chain.envs.len());
    let written = |by, clock, authority, kind, id: &str| Draft { level: "write", authority, ..draft(by, clock, kind, text(&titled(id))) };
    r.add(&written(&AGENT_K, 1, before, "card", "a"), "refused:notGranted");
    let b = r.add(&written(&AGENT_K, 2, since, "card", "b"), "admitted");
    r.add(&written(&GUEST, 3, before, "memo", "c"), "refused:outOfScope");
    let d = r.add(&written(&GUEST, 4, since, "memo", "d"), "admitted");
    // A change of law gives it too: every kind there is.
    let same = r.c.next(json!({}));
    let mut e = r.c.change("amend", &same, sg![A], 110);
    e.fields["access"] = more(&GUEST, here("write"));
    let env = r.c.sign(&e);
    r.c.installed(env, &same);
    let answered = r.suggest(5, "memo", titled("e"), "accepted");
    r.answer(&GUEST, 6, true, &[&answered]);
    let shown = |id: &str, operation: &str| row(id, operation, json!({"title": id}));
    r.done(out, "access-more", json!({"card": [shown("b", &b)], "memo": [shown("d", &d), shown("e", &answered)]}), 0);
}

fn given_longer(out: &mut Out) {
    const RULE: &str = "A later end is later than the one a member has, and than the entry. A change of law that gives it closes nothing that ran out. Where an earlier one had closed that, writing opens again from the later end's entry on, and what it did not keep stays refused.";
    let mut r = Records::new("A member that is given a later end", RULE, json!([card()]));
    lets_in_until(&mut r.c, (&GUEST, &GUEST_A), "app", "write", 95, json!({"expires": ts(150)}));
    let first = Some(r.c.chain.envs.len());
    let written = |clock, authority, at, id: &str| Draft { authority, at: Some(at), ..draft(&GUEST, clock, "card", text(&titled(id))) };
    r.add(&written(1, first, 140, "not named"), "refused:notGranted");
    let kept = written(2, first, 141, "kept");
    let digest = r.digest(&kept);
    let k = r.add(&kept, "admitted");
    let same = r.c.next(json!({}));
    let mut e = r.c.change("amend", &same, sg![A], 200);
    let closed = |level: &str, digests: Value| json!({"member": GUEST.id, "namespace": NS, "level": level, "digests": digests, "heads": []});
    e.fields["retained"] = json!([closed("write", json!([digest])), closed("propose", json!([]))]);
    let env = r.c.sign(&e);
    r.c.installed(env, &same);
    let closed_at = Some(r.c.chain.envs.len());
    for at in [140, 150, 210] {
        r.c.refuse(gives(&r.c, &A, &until(&GUEST, at), 210), "malformed");
    }
    r.c.accept(gives(&r.c, &A, &until(&GUEST, 300), 210));
    let opened = Some(r.c.chain.envs.len());
    r.add(&written(3, closed_at, 205, "between"), "refused:notGranted");
    let o = r.add(&written(4, opened, 300, "open"), "admitted");
    // The next change of law gives the writing again, and says it had run out at 300.
    r.add(&written(5, opened, 301, "late"), "refused:notGranted");
    // It ran out once more, and the change of law that renews it has nothing to say of that.
    let same = r.c.next(json!({}));
    let renews = |c: &Case, retained: Value| {
        let mut e = c.change("amend", &same, sg![A], 400);
        e.fields["access"] = until(&GUEST, 500);
        if !retained.is_null() {
            e.fields["retained"] = retained;
        }
        c.sign(&e)
    };
    r.c.refuse(renews(&r.c, json!([closed("write", json!([])), closed("propose", json!([]))])), "malformed");
    let env = renews(&r.c, Value::Null);
    r.c.installed(env, &same);
    let again = Some(r.c.chain.envs.len());
    let p = r.add(&written(6, opened, 299, "in time"), "admitted");
    let q = r.add(&written(7, again, 450, "again"), "admitted");
    let shown = |id: &str, operation: &str| row(id, operation, json!({"title": id}));
    r.done(out, "access-longer", json!({"card": [shown("again", &q), shown("in time", &p), shown("kept", &k), shown("open", &o)]}), 0);
}

fn given_under_a_grant(out: &mut Out) {
    const RULE: &str = "Who lets members in only under a grant gives more only to those it let in under that same grant, and never more, with what they have, than the grant covers. An owner who gives such a member a later end takes it over: it stays when the grant goes.";
    let mut c = Records::new("What an approver gives later", RULE, json!([card()])).c;
    let mut l = c.next(json!({}));
    let acts = json!(["member.access", "member.add", format!("{NS}.propose"), format!("{NS}.read")]);
    l["grants"].as_array_mut().unwrap().extend([&*K1, &*K2].map(|k| {
        json!({"id": format!("lets in {}", k.id), "holder": key(k), "acts": acts, "passOn": true, "reach": "sensitive", "since": 0})
    }));
    c.amend_with(&l, vec![descriptor(&*K1, "K1"), descriptor(&*K2, "K2")], sg![A], 100);
    let keys: Vec<Key> = (0..4).map(|n| derived(&format!("v1/second/given/{n}"))).collect();
    for (n, at) in [(0, 101), (2, 102)] {
        let (who, agreement) = (&keys[n], &keys[n + 1]);
        let terms = json!({"records": here("read"), "expires": ts(5_000)});
        let item = json!({"request": request(&c.id(), who, agreement, "agent", json!({"records": here("read")}), "Agent", None), "terms": terms, "shares": []});
        let mut e = c.act("admit", "member.add", sg![K1], at);
        e.fields["members"] = json!([item]);
        let env = c.sign(&e);
        c.admitted(env, who);
    }
    let (one, other) = (&keys[0], &keys[2]);
    for (by, access) in [
        (&*K1, more(one, here("write"))), (&*K1, more(&AGENT_K, here("write"))), (&*K1, more(&HELPER, here("propose"))),
        (&*K2, more(one, here("propose"))), (&*K2, until(one, 6_000)),
    ] {
        let env = gives(&c, by, &access, 110);
        c.refuse(env, "badSignature");
    }
    let env = gives(&c, &K1, &more(one, here("propose")), 111);
    c.accept(env);
    let env = gives(&c, &K1, &until(other, 6_000), 112);
    c.accept(env);
    let env = gives(&c, &A, &until(one, 6_000), 113);
    c.accept(env);
    // The grant goes, and with it the one its holder still holds.
    let mut next = c.next(json!({}));
    next["grants"].as_array_mut().unwrap().retain(|g| g["id"] != json!(format!("lets in {}", K1.id)));
    let drops = |c: &Case, removed: Value| {
        let mut e = c.change("amend", &next, sg![A], 120);
        e.fields["removed"] = removed;
        c.sign(&e)
    };
    let env = drops(&c, json!([nothing_kept(one), nothing_kept(other)]));
    c.refuse(env, "malformed");
    let env = drops(&c, json!([nothing_kept(other)]));
    c.installed(env, &next);
    c.law["grants"].as_array_mut().unwrap().retain(|g| g["id"] != json!(other.id));
    c.members.retain(|id| *id != other.id);
    c.write(out, "access-under-a-grant");
}

fn given_in_a_later_way(out: &mut Out) {
    const RULE: &str = "What a later version may say in access stops a reader only if the entry's signers may give access, or change the law. From anyone else the entry is set aside, and the history goes on.";
    for (op, name) in [("admit", "access-later-admit"), ("amend", "access-later-amend")] {
        let mut c = Records::new("Access that a later version gives", RULE, json!([card()])).c;
        let mut l = c.next(json!({"use": at_least(1, &[key(&*A), key(&*K1)])}));
        l["levels"]["member.access"] = json!("sensitive");
        c.amend_with(&l, vec![descriptor(&*K1, "K1")], sg![A], 101);
        let same = c.next(json!({}));
        let later = |c: &Case, by: &Key, records: Value, at: i64| {
            let mut e = if op == "admit" { c.act("admit", "member.access", &[by], at) } else { c.change("amend", &same, &[by], at) };
            e.fields["access"] = more(&AGENT_K, records);
            c.sign(&e)
        };
        for records in [here("own"), json!([{"namespace": NS, "access": "write", "more": 1}])] {
            let env = later(&c, &K1, records, 110);
            c.refuse(env, "badSignature");
        }
        c.installed(c.sign(&c.change("amend", &same, sg![A], 120)), &same);
        let same = c.next(json!({}));
        let mut e = if op == "admit" { c.act("admit", "member.access", sg![A], 130) } else { c.change("amend", &same, sg![A], 130) };
        e.fields["access"] = more(&AGENT_K, here("own"));
        c.stops = Some((c.sign(&e), "newerFormat"));
        c.write(out, name);
    }
}
