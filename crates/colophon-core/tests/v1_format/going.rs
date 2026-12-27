//! What goes with whoever goes out, and what an approver, a home and a share may rely on.

use super::epochs::plain;
use super::*;

const GOES: &str = "Whoever goes out, by an end, by leaving or with the approver that let it in, takes along every grant that nobody else holds: in the library's law and in the laws of accounts it owns, also when it holds the grant as such an account. Naming a key in the law's own rules, or in those of an account the library owns, is the choice of who may change the law: it stands until a change of law says otherwise. A key that the library's own rules name is not out, so its other grants stand too.";

/// Everyone's request for one purpose at one service until `at`.
fn reads(at: i64) -> Value {
    json!({"services": [{"audience": AUD, "purposes": ["task.read"]}], "expires": ts(at)})
}
/// A grant to let agents in, for `holder`.
fn approver(id: &str, holder: Value) -> Value {
    json!({"id": id, "holder": holder, "acts": ["member.add", format!("{AUD}#task.read")],
           "passOn": true, "reach": "sensitive", "since": 0})
}
/// The agent let in by `by`, who has seen these accounts beside the library.
fn lets_in(c: &Case, by: &dyn Signer, seen: &[(&str, u64)], at: i64) -> Value {
    let mut e = c.act("admit", "member.add", &[by], at);
    let me = c.id();
    let mut all = seen.to_vec();
    all.push((me.as_str(), c.revision()));
    e.statement["seen"] = seen_list(&all);
    e.fields["members"] = json!([asks(&c.id(), &AGENT_K, &AGENT_A, reads(3_000))]);
    c.sign(&e)
}
/// `founding` is the law of an account this library owns, founded with the change to `l`.
pub(super) fn founds(c: &mut Case, l: &Value, app: &str, founding: &Value, keys: Vec<Value>, at: i64) {
    let mut e = c.change("amend", l, sg![A], at);
    e.keys = keys;
    e.fields["accounts"] = json!({app: founding});
    e.fields["founded"] = json!({app: "notes"});
    let env = c.sign(&e);
    c.installed(env, l);
    c.owned.insert(app.into(), founding.clone());
}

pub fn cases(out: &mut Out) {
    what_goes_along(out);
    a_later_change(out);
    without_the_act_member(out);
    what_an_approver_has_seen(out);
    a_grant_that_was_there(out);
    a_home_whose_time_is_over(out);
    a_home_whose_grant_is_over(out);
    links_that_wait(out);
    kinds_of_later_versions(out);
    another_in_its_place(out);
    requests(out);
}

fn what_goes_along(out: &mut Out) {
    let ci = K1.clone();
    let setup = |title| {
        let mut c = Case::new(title, GOES, &A);
        // The agent runs an app of the library's, and holds a grant in that app's law.
        let founding = with(&law(key(&*AGENT_K)), json!({
            "amend": account(&c.id(), "amend"),
            "levels": {"open": "use"},
            "grants": [grant("opens", key(&*AGENT_K), &["open"]), grant("beside", key(&*B), &["open"])],
        }));
        let app = account_of(&founding, "notes");
        let mut l = c.next(json!({
            "use": key(&*A), "sensitive": key(&*A), "amend": key(&*A), "defaultLevel": "use",
            "levels": {"member.add": "sensitive", "member.remove": "sensitive"},
        }));
        l["grants"] = json!([
            approver("approver", key(&ci)),
            grant("desk", key(&*AGENT_K), &["notes.write"]),
            grant("app", account(&app, "use"), &["notes.list"]),
            grant("both", at_least(1, &[account(&app, "use"), key(&*B)]), &["notes.open"]),
        ]);
        let keys = vec![descriptor(&*B, "Beside"), descriptor(&ci, "CI")];
        founds(&mut c, &l, &app, &founding, keys, 60);
        let env = lets_in(&c, &ci, &[], 120);
        c.admitted(env, &AGENT_K);
        (c, app)
    };
    // The agent's own grant and these: `both` stays, for B holds it too.
    let goes = |c: &mut Case, app: &str| {
        let me = c.id();
        for (of, grant, since) in [(me.as_str(), "desk", 1), (&me, "app", 1), (app, "opens", 0)] {
            c.ended.push((of.into(), grant.into(), since));
        }
        c.answer(sg![AGENT_K], "notes.write", 140, false);
        c.answer(sg![AGENT_K], "notes.list", 140, false);
        c.answer(sg![B], "notes.open", 140, true);
    };
    let kept = json!({"removed": [nothing_kept(&AGENT_K)]});

    let (mut c, app) = setup("An approver that leaves ends whom it let in, and what only they hold");
    let me = c.id();
    let mut e = c.leave(&me, "approver", 1, &[(&me, 1)], sg![ci], 130);
    e.fields = kept.clone();
    let env = c.sign(&e);
    c.left(env, &me, &AGENT_K.id, 1);
    c.ended.push((me, "approver".into(), 1));
    goes(&mut c, &app);
    c.write(out, "leave-takes-along");

    let (mut c, app) = setup("A member that is ended loses what only it holds, also as an account");
    let me = c.id();
    let mut e = c.act("end", "member.remove", sg![A], 130);
    e.fields = kept.clone();
    let env = c.sign(&e);
    c.left(env, &me, &AGENT_K.id, 1);
    goes(&mut c, &app);
    c.write(out, "end-takes-along");
}

/// A change waits while a member leaves, and an approver that is no member gives up its grant.
fn a_later_change(out: &mut Out) {
    const RULE: &str = "A change signed before somebody left gives them nothing when it takes effect, whatever grant it names, as after an end. That holds for a member that left, and for a key that is no member once its last grant is gone.";
    let ci = K1.clone();
    let mut c = Case::new("A change that waited gives nothing to who left meanwhile", RULE, &A);
    let home = c.home(&A, 10);
    let mut l = c.next(json!({
        "use": key(&*A), "sensitive": key(&*A), "amend": key(&*A), "defaultLevel": "use",
        "levels": {"publish": "sensitive"}, "recovery": key(&*B), "recoveryDelay": 200,
    }));
    l["grants"].as_array_mut().unwrap().extend([
        member_grant(&AGENT_K),
        grant("reports", key(&ci), &["notes.write"]),
        grant("holds-two", key(&*K2), &["notes.write"]),
        grant("other", key(&*K2), &["notes.read"]),
    ]);
    let mut e = c.change("amend", &l, sg![A], 60);
    e.keys = vec![descriptor(&*B, "Recovery"), descriptor(&ci, "CI"), descriptor(&*K2, "Desk")];
    e.fields["members"] = json!([agent_item(&c.id(), &AGENT_K)]);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.members.push(AGENT_K.id.clone());

    let publish = |id: &str, holder: &Key| with(&grant(id, key(holder), &["publish"]), json!({"reach": "sensitive"}));
    let mut wanted = c.next(json!({}));
    wanted["grants"].as_array_mut().unwrap().extend([
        publish("gate", &AGENT_K),
        publish("release", &ci),
        publish("desk", &K2),
    ]);
    let p = c.propose("proposeRecovery", &wanted, sg![B], 80);
    c.receipts.push(c.receipt(&home, &p, 90));
    let me = c.id();
    let mut e = c.leave(&me, &AGENT_K.id, 2, &[(&me, 2)], sg![AGENT_K], 120);
    e.fields = json!({"removed": [nothing_kept(&AGENT_K)]});
    let env = c.sign(&e);
    c.left(env, &me, &AGENT_K.id, 2);
    let env = c.sign(&c.leave(&me, "reports", 2, &[(&me, 2)], sg![ci], 130));
    c.left(env, &me, "reports", 2);
    // K2 gives up one grant of two: it is still in, and the change gives it what it says.
    let env = c.sign(&c.leave(&me, "holds-two", 2, &[(&me, 2)], sg![K2], 140));
    c.left(env, &me, "holds-two", 2);
    let env = c.enact(&p, 290);
    c.installed(env, &wanted);
    for id in ["gate", "release"] {
        c.ended.push((me.clone(), id.into(), 3));
    }
    c.answer(sg![AGENT_K], "publish", 310, false);
    c.answer(sg![ci], "publish", 310, false);
    c.answer(sg![K2], "publish", 310, true);
    c.write(out, "leave-then-change");
}

fn without_the_act_member(out: &mut Out) {
    let mut c = Case::new(
        "A member's grant without the act member ends it",
        "A member is in by the grant that has its ID and lists the act member. A change that keeps the grant and drops the act ends the member, and removed says what is kept of it.",
        &A,
    );
    let l = with(&law(key(&*A)), json!({"grants": [member_grant(&AGENT_K)]}));
    let mut e = c.change("amend", &l, sg![A], 60);
    e.fields["members"] = json!([agent_item(&c.id(), &AGENT_K)]);
    let env = c.sign(&e);
    c.installed(env, &l);
    let next = with(&l, json!({"grants": [grant(&AGENT_K.id, key(&*AGENT_K), &["notes.write"])]}));
    let mut e = c.change("amend", &next, sg![A], 120);
    c.refuse(c.sign(&e), "malformed");
    e.fields["removed"] = json!([nothing_kept(&AGENT_K)]);
    let env = c.sign(&e);
    c.installed(env, &next);
    c.answer(sg![AGENT_K], "member", 130, false);
    c.write(out, "member-act-dropped");
}

fn what_an_approver_has_seen(out: &mut Out) {
    let ci = K1.clone();
    let mut c = Case::new(
        "An approver acts as an account only if it says it has seen that account's law",
        "Which grant lets a member in is judged as every act is: only the accounts named in seen help the signers. A grant held through an account that was not seen lets nobody in.",
        &A,
    );
    let founding = with(&law(key(&ci)), json!({"amend": account(&c.id(), "amend")}));
    let app = account_of(&founding, "notes");
    let mut l = c.next(json!({
        "use": key(&*A), "sensitive": key(&*A), "amend": key(&*A), "defaultLevel": "use",
        "levels": {"member.add": "sensitive"},
    }));
    l["grants"] = json!([
        // Enough for the act, and for nothing that is handed on.
        with(&grant("own", key(&ci), &["member.add"]), json!({"reach": "sensitive"})),
        approver("through", account(&app, "use")),
    ]);
    founds(&mut c, &l, &app, &founding, vec![descriptor(&ci, "CI")], 60);
    let env = lets_in(&c, &ci, &[], 120);
    c.refuse(env, "badSignature");
    let env = lets_in(&c, &ci, &[(&app, 0)], 120);
    c.admitted(env, &AGENT_K);
    c.write(out, "approver-through-an-account");
}

/// Changes wait here, and the law already has the agent's grant.
fn a_grant_that_was_there(out: &mut Out) {
    let mut c = Case::new(
        "A member comes in under a grant the law already has",
        "An admission adds the member's grant to the law, and may not where changes wait: there the grant comes by a change of law first. A grant that is there and lets the key be a member is used as it is.",
        &A,
    );
    c.home(&A, 10);
    let mut l = c.next(json!({
        "use": key(&*A), "sensitive": key(&*A), "amend": key(&*A), "defaultLevel": "use",
        "levels": {"member.add": "sensitive"}, "amendDelay": 100,
    }));
    l["grants"].as_array_mut().unwrap().push(member_grant(&AGENT_K));
    c.amend(&l, sg![A], 60);
    let (late, late_agree) = (derived("v1/late"), derived("v1/late/agreement"));
    let mut e = c.act("admit", "member.add", sg![A], 120);
    e.fields["members"] = json!([asks(&c.id(), &late, &late_agree, reads(3_000))]);
    c.refuse(c.sign(&e), "malformed");
    let env = lets_in(&c, &*A, &[], 120);
    c.accept(env);
    c.members.push(AGENT_K.id.clone());
    c.write(out, "admit-under-a-grant");
}

fn a_home_whose_time_is_over(out: &mut Out) {
    let mut c = Case::new(
        "A home records nothing after its own end",
        "An act is judged at the time the ordering home first recorded it. What that home signs for a time after its own end records nothing.",
        &A,
    );
    let mut l = law(key(&*A));
    l["defaultLevel"] = json!("use");
    let (home, l, item) = c.homed(&l, json!({"serves": ["home"], "expires": ts(125)}));
    let mut e = c.change("amend", &l, sg![A], 10);
    e.fields["members"] = json!([item]);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.members.push(home.id.clone());
    let env = c.sign(&c.act("act", "note", sg![A], 110));
    c.receipts.push(c.receipt(&home, &env, 125));
    c.accept(env);
    let env = c.sign(&c.act("act", "note", sg![A], 120));
    c.receipts.push(c.receipt(&home, &env, 126));
    c.stops = Some((env, "held"));
    c.write(out, "act-recorded-after-the-home-ended");
}

fn a_home_whose_grant_is_over(out: &mut Out) {
    let mut c = Case::new(
        "A home records nothing after its member grant ran out",
        "A home's own end is that of its terms or of its member grant, whichever is first. A grant is live through its last second.",
        &A,
    );
    let mut l = law(key(&*A));
    l["defaultLevel"] = json!("use");
    let (home, mut l, item) = c.homed(&l, json!({"serves": ["home"]}));
    for g in l["grants"].as_array_mut().unwrap() {
        if g["id"] == home.id.as_str() {
            g["expires"] = json!(T0_SECONDS + 125);
        }
    }
    let mut e = c.change("amend", &l, sg![A], 10);
    e.fields["members"] = json!([item]);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.members.push(home.id.clone());
    let env = c.sign(&c.act("act", "note", sg![A], 110));
    c.receipts.push(c.receipt(&home, &env, 125));
    c.accept(env);
    let env = c.sign(&c.act("act", "note", sg![A], 120));
    c.receipts.push(c.receipt(&home, &env, 126));
    c.stops = Some((env, "held"));
    // Another entry at its place that no recording decides does not wait for one.
    let mut other = c.clone();
    other.unjudged.extend(other.stops.take().map(|(env, _)| env));
    let same = other.law.clone();
    other.amend(&same, sg![A], 121);
    c.write(out, "act-recorded-after-the-homes-grant");
    other.title = "An act that nobody recorded gives way to another entry at its place";
    other.write(out, "act-unrecorded-beside-another");

    // The law names the other home first, and its terms ended before the last entry.
    let mut c = Case::new(
        "The next home orders entries once the first is over",
        "The ordering home is the first in the law that is in as of the last entry: its terms and its member grant were not over then.",
        &A,
    );
    let mut l = law(key(&*A));
    l["defaultLevel"] = json!("use");
    let (other, agree) = (derived("v1/other-home"), derived("v1/other-home/agreement"));
    l["grants"] = json!([grant(&format!("home:{}", other.id), key(&other), &["home.carry", "home.order"]), member_grant(&other)]);
    let (home, l, item) = c.homed(&l, json!({"serves": ["home"]}));
    let terms = json!({"serves": ["home"], "expires": ts(125)});
    let service = json!({"endpoints": ["https://other.example/v1"]});
    let request = request(&c.id(), &other, &agree, "server", terms.clone(), "Home", Some(service));
    let mut e = c.change("amend", &l, sg![A], 10);
    e.fields["members"] = json!([item, {"request": request, "terms": terms, "shares": []}]);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.members.extend([home.id.clone(), other.id.clone()]);
    let env = c.sign(&c.act("act", "note", sg![A], 110));
    c.receipts.push(c.receipt(&other, &env, 112));
    c.accept(env);
    let same = c.law.clone();
    c.amend(&same, sg![A], 130);
    let env = c.sign(&c.act("act", "note", sg![A], 132));
    c.receipts.push(c.receipt(&home, &env, 134));
    c.accept(env);
    c.write(out, "act-recorded-by-the-next-home");
}

fn kinds_of_later_versions(out: &mut Out) {
    const LATER: &str = "A kind of entry this version does not have is judged by its signers alone: the law's level for the act `kind:` and the kind's name, which is `amend` where the law does not name it, or a grant that lists that act. Where they may make it, the history goes on only in a newer reader, whatever else is held at the place, unless heads of headQuorum homes cover another entry there. From anyone else it is set aside, and so is a kind that this version no longer takes.";
    let other = |c: &Case, kind: &str, signers: &[&dyn Signer], at| plain(c, kind, json!({"later": true}), signers, at);
    // K1 may only use what the owner has, K2 has the sensitive level, and B a key and no standing.
    let setup = |title, edit: &dyn Fn(&mut Value)| {
        let mut c = Case::new(title, LATER, &A);
        let mut l = c.next(json!({
            "use": at_least(1, &[key(&*A), key(&*K1)]), "sensitive": at_least(1, &[key(&*A), key(&*K2)]), "amend": key(&*A),
            "defaultLevel": "sensitive", "levels": {"kind:catalog.sync": "use", "catalog.plain": "use"},
        }));
        edit(&mut l);
        c.amend_with(&l, vec![descriptor(&*K1, "Reader"), descriptor(&*K2, "Editor"), descriptor(&*B, "Nobody")], sg![A], 60);
        for (kind, by, code) in [
            ("catalog.sync", &*B, "badSignature"),
            // The law names the other act, not a kind of entry of that name.
            ("catalog.plain", &*K1, "badSignature"),
            ("kind:catalog.sync", &*K1, "badSignature"),
            ("catalog.other", &*K2, "badSignature"),
            ("genesis", &*A, "malformed"),
            ("grant", &*A, "malformed"),
            ("suspend", &*A, "malformed"),
        ] {
            let env = other(&c, kind, &[by], 70);
            c.refuse(env, code);
        }
        let mut badly = other(&c, "catalog.sync", sg![K1], 70);
        badly["signature"] = other(&c, "catalog.sync", sg![K1], 71)["signature"].clone();
        c.refuse(badly, "badSignature");
        // Every reader holds a whole number up to 2^53 - 1 exactly, and spells it the same.
        for number in [json!(1.5), json!(1e16), json!(9_007_199_254_740_992_u64)] {
            let env = plain(&c, "catalog.sync", json!({"later": [number]}), sg![K1], 70);
            c.refuse(env, "malformed");
        }
        // A kind is a name, and nothing else is one.
        let mut unnamed = body_json(&other(&c, "catalog.sync", sg![A], 70));
        unnamed["kind"] = json!(7);
        let env = c.seal(&unnamed, sg![A], PLAIN);
        c.refuse(env, "malformed");
        c
    };
    // The founding law is asked as any other is.
    let mut c = Case::new("An entry of a later kind may be the second", LATER, &A);
    c.refuse(other(&c, "catalog.sync", sg![B], 60), "badSignature");
    c.stops = Some((other(&c, "catalog.sync", sg![A], 60), "newerFormat"));
    c.write(out, "later-kind-at-once");
    let mut c = setup("An entry of a later kind stops the reader", &|_| {});
    c.stops = Some((other(&c, "catalog.sync", sg![K1], 80), "newerFormat"));
    c.write(out, "later-kind");

    let mut c = setup("A grant for a later kind stops the reader too", &|l| {
        let held = with(&grant("syncs", key(&*K1), &["kind:catalog.move"]), json!({"reach": "sensitive"}));
        l["grants"].as_array_mut().unwrap().push(held);
        l["levels"]["kind:catalog.move"] = json!("sensitive");
    });
    c.stops = Some((other(&c, "catalog.move", sg![K1, A], 80), "newerFormat"));
    c.write(out, "later-kind-under-a-grant");

    let mut c = setup("Another entry at the place does not take one of a later kind away", &|_| {});
    c.stops = Some((other(&c, "catalog.sync", sg![K1], 80), "newerFormat"));
    let next = c.next(json!({"defaultLevel": "use"}));
    c.unjudged = vec![c.sign(&c.change("amend", &next, sg![A], 80))];
    c.write(out, "later-kind-beside-another");

    let mut c = setup("The homes went on from an entry this version reads", &|_| {});
    let home = c.home(&A, 75);
    c.unjudged.push(other(&c, "catalog.sync", sg![K1], 80));
    let next = c.next(json!({"defaultLevel": "use"}));
    c.amend(&next, sg![A], 80);
    c.heads.push(c.head(&home, 90));
    c.write(out, "later-kind-passed");
}

fn another_in_its_place(out: &mut Out) {
    let mut c = Case::new(
        "A cancellation in the place of an enactment the home did not record",
        "A history is held only while nothing else follows: another valid entry in the place of one that is held settles it.",
        &A,
    );
    c.home(&A, 10);
    let l = c.next(json!({"amendDelay": 100}));
    c.amend(&l, sg![A], 60);
    let wanted = c.next(json!({"amend": key(&*B)}));
    let p = c.propose("propose", &wanted, sg![A], 100);
    let env = c.enact_with(&p, &c.receipt(&A, &p, 110), 210);
    c.refuse(env, "malformed");
    let env = c.sign(&c.act("cancel", "cancel", sg![A], 300));
    let same = c.law.clone();
    c.installed(env, &same);
    c.write(out, "delay-unrecorded-then-cancelled");
}

fn links_that_wait(out: &mut Out) {
    let mut c = Case::new(
        "A change that waits carries links that can be read",
        "Every link is read when the change is signed, though whom it names is judged when the change takes effect: a change that could never take effect does not wait.",
        &A,
    );
    c.home(&A, 10);
    let l = c.next(json!({"recovery": key(&*B), "recoveryDelay": 200}));
    c.amend_with(&l, vec![descriptor(&*B, "Recovery")], sg![A], 60);
    let good = json!({"protocol": "colophon/member.link/1", "person": c.id(), "project": c.id(),
        "member": AGENT_K.id, "home": "https://home.example/v1", "by": A.id,
        "seq": c.chain.envs.len(), "head": sha(&c.chain.last())});
    let same = c.law.clone();
    let carry = |c: &Case, fields: Value| {
        let mut e = c.change("proposeRecovery", &same, sg![B], 120);
        e.fields["links"] = json!([envelope(&with(&good, fields), &A)]);
        c.sign(&e)
    };
    for fields in [json!({"home": "http://home.example"}), json!({"seq": 0}), json!({"project": "0".repeat(64)})] {
        let env = carry(&c, fields);
        c.refuse(env, "malformed");
    }
    let env = carry(&c, json!({}));
    c.waiting.push(sha(&body_of(&env)));
    c.accept(env);
    c.write(out, "link-waiting");
}

fn for_another() -> Value {
    json!({"services": [{"audience": "https://other.example", "purposes": ["task.read"]}]})
}

/// The request a key signs to be let in, with one thing wrong.
fn requests(out: &mut Out) {
    let mut c = Case::new(
        "What a request to come in says",
        "A request names the library, the key's two different points, a label of 1 to 200 bytes, the kind of thing that asks, the terms it wants and when it was made. A kind or a field this version does not have needs a newer reader.",
        &A,
    );
    let l = with(&law(key(&*A)), json!({"grants": [member_grant(&AGENT_K)]}));
    let body = json!({"protocol": "colophon/request/5", "account": c.id(),
        "member": {"signing": b64(&AGENT_K.point), "agreement": b64(&AGENT_A.point)},
        "label": "Agent", "kind": "agent", "terms": reads(3_000), "created": ts(0)});
    let service = |ends: Value| json!({"service": {"endpoints": ends}});
    let asks_for = |terms: Value| json!({"terms": with(&reads(3_000), terms)});
    let wrong = [
        (json!({"label": ""}), "malformed"),
        (json!({"label": "x".repeat(201)}), "malformed"),
        (json!({"created": "yesterday"}), "malformed"),
        (json!({"member": {"signing": b64(&AGENT_K.point), "agreement": b64(&AGENT_K.point)}}), "malformed"),
        (json!({"member": {"signing": b64(&AGENT_K.point), "agreement": b64(&[4; 65])}}), "malformed"),
        (json!({"operator": ""}), "malformed"),
        (json!({"label": NOT_SHOWN[1]}), "malformed"),
        (json!({"label": NOT_SHOWN[4]}), "malformed"),
        (json!({"operator": NOT_SHOWN[2]}), "malformed"),
        (json!({"operator": NOT_SHOWN[3]}), "malformed"),
        (json!({"custody": "custodial"}), "malformed"),
        (service(json!(["https://agent.example"])), "malformed"),
        (json!({"kind": "robot"}), "newerFormat"),
        (json!({"custody": "borrowed"}), "newerFormat"),
        (json!({"note": "more"}), "newerFormat"),
        (asks_for(json!({"expires": "tomorrow"})), "malformed"),
        (asks_for(json!({"import": true})), "malformed"),
        (asks_for(json!({"depth": 5})), "malformed"),
        (asks_for(json!({"writes": -1})), "malformed"),
        (asks_for(json!({"services": []})), "malformed"),
        (asks_for(json!({"records": [{"namespace": "Notes", "access": "read"}]})), "malformed"),
        (asks_for(json!({"records": [{"namespace": "notes", "access": "own"}]})), "newerFormat"),
        (asks_for(json!({"services": [{"audience": AUD, "purposes": ["task.read"], "note": 1}]})), "newerFormat"),
        (asks_for(json!({"note": "more"})), "newerFormat"),
        (with(&asks_for(json!({"serves": ["relay"]})), service(json!(["https://agent.example/v1"]))), "newerFormat"),
        (with(&asks_for(json!({"serves": ["re lay"]})), service(json!(["https://agent.example/v1"]))), "malformed"),
        (with(&asks_for(json!({"serves": (0..9).map(|n| format!("relay{n}")).collect::<Vec<_>>()})), service(json!(["https://agent.example/v1"]))), "malformed"),
        (asks_for(json!({"records": [{"namespace": "..", "access": "read"}]})), "malformed"),
        (asks_for(json!({"records": [{"namespace": "notes", "access": "read", "kinds": [".."]}]})), "malformed"),
        (asks_for(json!({"records": [{"namespace": "notes", "access": "read", "kinds": ["-a"]}]})), "malformed"),
        (asks_for(json!({"services": [{"audience": "urn:a/b", "purposes": ["task.read"]}]})), "malformed"),
        (json!({"terms": {}}), "malformed"),
        (json!({"terms": null}), "malformed"),
        (json!({"member": null}), "malformed"),
        (with(&json!({"terms": {"serves": ["home"]}}), json!({"service": null})), "malformed"),
        (asks_for(json!({"records": {"some": 1}})), "malformed"),
        (asks_for(json!({"expires": "0000-01-01T00:00:00Z"})), "malformed"),
        (asks_for(json!({"conditions": [{"all": [], "any": []}]})), "malformed"),
        (asks_for(json!({"conditions": [{"near": []}]})), "newerFormat"),
        // What is wrong in this version is said before what is new to it.
        (json!({"terms": with(&for_another(), json!({"note": 1}))}), "malformed"),
        // Conditions, a budget and depth are for whoever lets it in to give or not.
        (asks_for(json!({"conditions": [{"eq": ["args.day", 1]}, {"all": []}], "writes": 3, "depth": 1})), "ok"),
    ];
    let mut newer = vec![];
    for (fields, code) in wrong {
        let asked = emb(&envelope(&with(&body, fields), &AGENT_K));
        let mut e = c.change("amend", &l, sg![A], 60);
        e.fields["members"] = json!([{"request": asked, "terms": reads(300), "shares": []}]);
        let env = c.sign(&e);
        if code == "ok" {
            c.installed(env, &l);
            c.members.push(AGENT_K.id.clone());
        } else if code == "newerFormat" {
            newer.push(env);
        } else {
            c.refuse(env, code);
        }
    }
    let rule = c.rule;
    c.write(out, "member-request");
    // The owner may let it in, so each of them stops a reader of this version, whatever else is there.
    for (n, env) in newer.iter().enumerate() {
        let mut c = Case::new("A request that needs a newer reader, alone", rule, &A);
        c.stops = Some((env.clone(), "newerFormat"));
        c.write(out, &format!("member-request-newer-{}", n + 1));
    }
    let mut c = Case::new("A request that needs a newer reader", rule, &A);
    c.stops = newer.pop().map(|env| (env, "newerFormat"));
    c.unjudged = newer;
    c.write(out, "member-request-newer");

    // Whether an entry is set aside does not wait for its date.
    let mut c = Case::new(
        "An entry that is set aside is so at once",
        "An entry dated more than 60 seconds ahead of the reader's clock is held if it would join the history or stop the reader, as one in a newer format does. One that would be set aside is, whatever its date.",
        &A,
    );
    let ahead = |c: &Case, fields: Value| {
        let mut e = c.change("amend", &l, sg![A], 60);
        let asked = emb(&envelope(&with(&body, fields), &AGENT_K));
        e.fields["members"] = json!([{"request": asked, "terms": reads(300), "shares": []}]);
        e.issued = 90_000;
        c.sign(&e)
    };
    c.refuse(ahead(&c, json!({"label": ""})), "malformed");
    c.stops = Some((ahead(&c, asks_for(json!({"note": "more"}))), "held"));
    c.write(out, "aside-before-its-date");
}
