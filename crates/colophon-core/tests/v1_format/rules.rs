//! Rules an account installs: small programs a law asks wherever it may name a key.
//!
//! The core runs them. The second reader has no engine, so a case lists what the engine says to
//! each question that matters (`engine`): written here by hand, as everything else is.

use super::epochs::{epoch, fstr_of, library, made, plain, NS};
use super::*;
use colophon_core::v05::encoding::parse_date;
use colophon_core::v05::history::home::{admit, finish_receipt, HomeState, Refusal};
use colophon_core::v05::history::{verify_history, Objects, Persisted, Stop};

const CARRIED: &str = "A law names a rule by the SHA-256 of its document and the settings it is used under. The entry that first brings a law naming it, for the library or an account it owns, carries the document in rules, by that digest. rules holds nothing its laws do not name, and is left out when it would be empty. The history keeps every document it carried. A document is any JSON object that says its format and its engine as text, with whole numbers, in at most 65536 bytes. A law asks at most 64 rules, the same document under other settings being another.";
const ASKED: &str = "A rule says yes or no to an act on an account at a time: when the library's home recorded the entry that turns on it, or for an enactment its own. It speaks beside the signers, never in their place unless the law says so. What it says of law.amend, law.recover and law.veto counts for a change of law, when it is proposed and again when it is enacted. Where it says no to an enactment at its time, the change may still take effect after a later entry, at the time of that one. A rule that fails says no.";
const UNKNOWN: &str = "A reader that cannot run a rule, for its engine or its format is another, never guesses. Where the answer cannot matter it reads on. An entry that turns on it is newerFormat, and the history stops there.";
const READS: &str = "A rule never makes a reader: whoever makes an epoch or seals one alone must be able to read with every rule saying no.";

const HOURS: &str = "permit(principal, action, resource) when {\n  context.now.offset(duration(context.settings.offset)).toTime() >= duration(context.settings.from) &&\n  context.now.offset(duration(context.settings.offset)).toTime() < duration(context.settings.to)\n};";
/// Before nine, and after. The cases begin at eight.
const EARLY: i64 = 600;
const OPEN: i64 = 4_000;

pub(super) fn hours() -> Value {
    json!({"format": "colophon/rule/1", "engine": "cedar/4", "source": HOURS})
}
/// A rule no reader of 1.0 can run.
pub(super) fn foreign() -> Value {
    json!({"format": "colophon/rule/1", "engine": "abacus/9", "beads": 100})
}
pub(super) fn digest(document: &Value) -> String {
    sha(&canonical(document))
}
fn office() -> Value {
    json!({"rule": digest(&hours()), "with": {"from": "9h", "offset": "0h", "to": "17h"}})
}
pub(super) fn unknown() -> Value {
    json!({"rule": digest(&foreign()), "with": {}})
}
pub(super) fn both(a: Value, b: Value) -> Value {
    json!({"both": [a, b]})
}
fn either(a: Value, b: Value) -> Value {
    json!({"either": [a, b]})
}
pub(super) fn documents(of: &[Value]) -> Value {
    Value::Object(of.iter().map(|d| (digest(d), d.clone())).collect())
}

/// The owner alone decides. K1 is a helper with no grant yet, and the agent is in. What turns on a
/// rule is judged when the home records it, which it does at once.
fn plain_library(title: &'static str, rule: &'static str) -> Case {
    let mut c = Case::new(title, rule, &A);
    let mut l = c.next(json!({"defaultLevel": "amend"}));
    l["levels"]["member.remove"] = json!("sensitive");
    l["levels"]["notes.write"] = json!("use");
    l["grants"].as_array_mut().unwrap().extend([member_grant(&AGENT_K), grant("helper", key(&*K1), &["help"])]);
    let (home, l, item) = c.homed(&l, json!({"serves": ["home"]}));
    let mut e = c.change("amend", &l, sg![A], 60);
    e.keys = vec![descriptor(&*K1, "Helper")];
    e.fields["members"] = json!([agent_item(&c.id(), &AGENT_K), item]);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.members.extend([AGENT_K.id.clone(), home.id.clone()]);
    c.recorder = Some(home);
    c
}
/// This many lists, one inside another.
fn nested(lists: usize) -> Value {
    (0..lists).fold(json!(0), |inner, _| json!([inner]))
}
fn granting(c: &Case, more: impl IntoIterator<Item = Value>) -> Value {
    let mut l = c.law.clone();
    l["grants"].as_array_mut().unwrap().extend(more);
    l
}
fn bring(c: &Case, operation: &str, l: &Value, rules: Value, at: i64) -> Value {
    let mut e = c.change(operation, l, sg![A], at);
    e.fields["rules"] = rules;
    c.sign(&e)
}
/// What the office hours say, wherever the case needs it.
fn says(c: &mut Case, act: &str, at: i64) {
    let open = (3_600..32_400).contains(&at);
    let mut q = with(&office(), json!({"act": act, "at": T0_SECONDS + at, "says": if open { "yes" } else { "no" }}));
    q["account"] = json!(c.id());
    c.engine.push(q);
}
fn ends(c: &Case, member: &Key, signers: &[&dyn Signer], at: i64) -> Value {
    let mut e = c.act("end", "member.remove", signers, at);
    e.fields = json!({"removed": [nothing_kept(member)]});
    c.sign(&e)
}
fn remover(holder: Value) -> Value {
    with(&grant("remover", holder, &["member.remove"]), json!({"reach": "sensitive"}))
}

pub fn cases(out: &mut Out) {
    carried(out);
    asked(out);
    by_the_clock_of_the_home(out);
    doors(out);
    not_runnable(out);
    endings(out);
    readers(out);
    approvers(out);
    written(out);
    settled_by_a_rule(out);
}

/// A settle whose signers need no rule where it stands, and need one before the fork.
/// A library whose law asked for the owner in office hours, until the change of law that is kept in
/// a fork; and the fork's other side. With `copies`, a second home which doesn't record, a helper
/// may change the law at any time, and signs that side.
fn an_owner_in_the_office(rule: &'static str, copies: Option<&Key>) -> (Case, Case) {
    let mut c = plain_library("A settle that a rule allowed before the fork", rule);
    let mut l = c.next(json!({"amend": both(key(&*A), office())}));
    let mut members = json!([]);
    if let Some(home) = copies {
        l["amend"] = json!({"either": [l["amend"], key(&*K1)]});
        l["grants"].as_array_mut().unwrap().extend([grant(&format!("home:{}", home.id), key(home), &["home.carry"]), member_grant(home)]);
        let terms = json!({"serves": ["home"]});
        let more = json!({"endpoints": ["https://copies.example/v1/accounts/one"]});
        let request = request(&c.id(), home, &derived("v1/copies/agreement"), "server", terms.clone(), "Copies", Some(more));
        members = json!([{"request": request, "terms": terms, "shares": []}]);
    }
    let mut e = c.change("amend", &l, sg![A], 120);
    e.fields["rules"] = documents(&[hours()]);
    if copies.is_some() {
        e.fields["members"] = members;
    }
    let env = c.sign(&e);
    c.installed(env, &l);
    for at in [OPEN, OPEN + 10, OPEN + 100, OPEN + 110, OPEN + 120] {
        says(&mut c, "law.amend", at);
    }
    let mut other = c.clone();
    let next = c.next(json!({"defaultLevel": "sensitive"}));
    match copies {
        None => other.amend(&next, sg![A], OPEN + 10),
        Some(_) => other.amend(&next, sg![K1], OPEN + 10),
    }
    let next = c.next(json!({"amend": key(&*A)}));
    c.amend(&next, sg![A], OPEN);
    // From here on what the owner signed turned on the rule.
    c.timed = vec![A.id.clone()];
    (c, other)
}

fn settled_by_a_rule(out: &mut Out) {
    const LATER: &str = "A settle is judged by the law before the fork too, so it is recorded where that law asks a rule, whatever the law says where it stands. The entry after it carries the receipt that it was built on.";
    for (which, name) in [(0, "settle-by-a-rule-the-first-receipt"), (1, "settle-by-a-rule-another-receipt")] {
        let (mut c, other) = an_owner_in_the_office(LATER, None);
        let settle = c.sign(&c.settling(4, sg![A], OPEN + 100));
        let home = c.recorder.clone().unwrap();
        let receipts = [110, 120].map(|at| c.receipt(&home, &settle, OPEN + at));
        c.receipts.extend(receipts.clone());
        let same = c.law.clone();
        c.installed(settle, &same);
        let mut body = body_json(&c.sign(&c.change("amend", &same, sg![A], OPEN + 200)));
        body["recorded"] = json!(super::carried(&receipts[which]));
        let env = c.seal(&body, sg![A], PLAIN);
        c.installed(env, &same);
        c.unjudged.push(other.chain.envs.last().unwrap().clone());
        c.write(out, name);
    }
}

/// A home records a `settle` that only the law before the fork had a rule for, and not one that
/// this law does not allow at that time: where it holds one side, and where it holds both and stops.
#[test]
fn a_home_records_a_settle_by_the_law_before_the_fork() {
    /// Five in the afternoon.
    const CLOSED: i64 = 9 * 3_600;
    let copies = derived("v1/copies");
    let (mut c, other) = an_owner_in_the_office("", Some(&copies));
    let ordering = c.recorder.clone().unwrap();
    let kept = c.chain.envs.last().unwrap().clone();
    let beside = other.chain.envs.last().unwrap().clone();
    c.receipts.push(c.receipt(&ordering, &kept, OPEN));
    let bytes = |v: &Value| serde_json::to_vec(v).unwrap();
    let settle = bytes(&c.sign(&c.settling(4, sg![A], CLOSED - 10)));
    let digest = sha(&body_of(&serde_json::from_slice(&settle).unwrap()));
    let clock = |seconds: i64| parse_date(&ts(seconds)).unwrap();
    let refused = [
        ("it names another place", bytes(&c.sign(&c.settling(3, sg![A], CLOSED - 10)))),
        ("its signer may no longer change the law", bytes(&c.sign(&c.settling(4, sg![K1], CLOSED - 10)))),
        ("its signer never could", bytes(&c.sign(&c.settling(4, sg![AGENT_K], CLOSED - 10)))),
    ];
    let same = c.law.clone();
    let next = bytes(&c.sign(&c.change("amend", &same, sg![A], CLOSED - 9)));
    // Each side is covered by the head of one home.
    let heads = [c.head(&ordering, OPEN + 20), other.head(&copies, OPEN + 20)];
    let held = Objects {
        entries: c.chain.envs.iter().map(bytes).collect(),
        pending: c.receipts.iter().map(bytes).collect(),
        heads: heads.iter().map(bytes).collect(),
        ..Objects::default()
    };
    for both in [false, true] {
        let mut home = HomeState::new(ordering.id.clone(), &held, vec![], clock(OPEN + 30)).unwrap();
        if both {
            home = admit(&home, &bytes(&beside), &ts(OPEN + 30)).state;
            let read = verify_history(home.persisted().unwrap().objects().unwrap(), &Persisted::default(), clock(OPEN + 30));
            assert!(matches!(read.stop, Some(Stop::Fork { .. })), "{:?}", read.stop);
        }
        let late = admit(&home, &settle, &ts(CLOSED + 5));
        assert!(late.result.is_err() && late.receipts.is_empty(), "both sides: {both}");
        let entries = |home: &HomeState| home.persisted().unwrap().objects().unwrap().entries.len();
        for (what, refused) in &refused {
            if !both && *what == "it names another place" {
                continue;
            }
            let answer = admit(&home, refused, &ts(CLOSED - 5));
            assert!(answer.result.is_err() && answer.receipts.is_empty(), "both sides: {both}: {what}");
            assert_eq!(entries(&answer.state), entries(&home), "both sides: {both}: {what}");
        }
        let taken = admit(&home, &settle, &ts(CLOSED - 5));
        assert!(taken.result.is_ok(), "both sides: {both}: {:?}", taken.result);
        let asked = taken.receipts.iter().find(|r| r.object == digest).expect("a receipt to sign");
        // Until the receipt is signed nothing has changed, and nothing else is taken in.
        let read = verify_history(taken.state.persisted().unwrap().objects().unwrap(), &Persisted::default(), clock(CLOSED - 5));
        assert_eq!(matches!(read.stop, Some(Stop::Fork { .. })), both);
        assert_ne!(read.branch.last(), Some(&digest));
        let waits = admit(&taken.state, &next, &ts(CLOSED - 5));
        assert!(matches!(waits.result, Err(Refusal::Early)), "both sides: {both}: {:?}", waits.result);
        assert!(waits.receipts.iter().any(|r| r.object == digest));
        let receipt = bytes(&envelope(&serde_json::from_slice(&asked.body).unwrap(), &ordering));
        let after = finish_receipt(&taken.state, &digest, &receipt, &ts(CLOSED - 4)).unwrap();
        let read = verify_history(after.persisted().unwrap().objects().unwrap(), &Persisted::default(), clock(CLOSED));
        assert!(read.stop.is_none(), "both sides: {both}: {:?}", read.stop);
        assert_eq!(read.branch.last(), Some(&digest));
    }
}

fn carried(out: &mut Out) {
    let mut c = plain_library("A law that names a rule brings its document", CARRIED);
    let l = granting(&c, [grant("desk", both(key(&*K1), office()), &["notes.write"])]);
    c.refuse(c.sign(&c.change("amend", &l, sg![A], 120)), "malformed");
    let padded = |n: usize| with(&hours(), json!({"note": "x".repeat(n)}));
    let room = 65_536 - canonical(&padded(0)).len();
    let bad = [
        json!({}),
        json!([hours()]),
        json!(null),
        json!({digest(&foreign()): hours()}),
        documents(&[hours(), foreign()]),
        documents(&[foreign()]),
        json!({digest(&hours()): HOURS}),
    ];
    for rules in bad {
        c.refuse(bring(&c, "amend", &l, rules, 120), "malformed");
    }
    // What is no document at all is refused under its own digest too.
    for document in [
        json!({"engine": "cedar/4", "source": HOURS}),
        json!({"format": "colophon/rule/1", "source": HOURS}),
        json!({"format": 1, "engine": "cedar/4", "source": HOURS}),
        with(&hours(), json!({"note": -1})),
        padded(room + 1),
        with(&hours(), json!({"note": nested(16)})),
    ] {
        let rule = json!({"rule": digest(&document), "with": {}});
        let l = granting(&c, [grant("desk", both(key(&*K1), rule), &["notes.write"])]);
        c.refuse(bring(&c, "amend", &l, documents(&[document]), 120), "malformed");
    }
    let mut act = c.act("end", "member.remove", sg![A], 120);
    act.fields = json!({"removed": [nothing_kept(&AGENT_K)], "rules": documents(&[hours()])});
    c.refuse(c.sign(&act), "malformed");
    let env = bring(&c, "amend", &l, documents(&[hours()]), 120);
    c.installed(env, &l);
    // Kept: named again without it, under other settings, or after a law that did without.
    let mut other = office();
    other["with"]["to"] = json!("12h");
    let l = granting(&c, [grant("mornings", both(key(&*K1), other), &["notes.write"])]);
    c.amend(&l, sg![A], 130);
    let mut without = c.law.clone();
    without["grants"].as_array_mut().unwrap().retain(|g| !["helper", "desk", "mornings"].contains(&g["id"].as_str().unwrap()));
    c.amend(&without, sg![A], 140);
    let l = granting(&c, [grant("desk", both(key(&*K1), office()), &["notes.write"])]);
    c.amend(&l, sg![A], 150);
    // The largest document there may be, and one already there may come again.
    let large = padded(room);
    let l = granting(&c, [grant("large", both(key(&*K1), json!({"rule": digest(&large), "with": {}})), &["notes.write"])]);
    let env = bring(&c, "amend", &l, documents(&[hours(), large]), 160);
    c.installed(env, &l);
    // Settings and documents nest sixteen deep and no deeper, the outermost counted.
    let deep = |settings: usize| {
        let document = with(&hours(), json!({"note": nested(15)}));
        let rule = json!({"rule": digest(&document), "with": {"note": nested(settings)}});
        let l = granting(&c, [grant("deep", both(key(&*K1), rule), &["notes.write"])]);
        (bring(&c, "amend", &l, documents(&[document]), 170), l)
    };
    let (too_deep, (env, l)) = (deep(16).0, deep(15));
    c.refuse(too_deep, "malformed");
    c.installed(env, &l);
    c.write(out, "rule-carried");

    let mut c = plain_library("As many rules as a law may ask", CARRIED);
    let asks = |c: &Case, rules: usize| {
        let nth = |n: usize| {
            let mut rule = office();
            rule["with"]["note"] = json!(n);
            // Named twice it is still one.
            either(rule.clone(), both(key(&*K1), rule))
        };
        granting(c, (0..rules).map(|n| grant(&format!("desk{n}"), nth(n), &["notes.write"])))
    };
    c.refuse(bring(&c, "amend", &asks(&c, 65), documents(&[hours()]), 120), "malformed");
    let l = asks(&c, 64);
    let env = bring(&c, "amend", &l, documents(&[hours()]), 120);
    c.installed(env, &l);
    c.write(out, "rule-most");

    let mut c = plain_library("The law of an owned account names a rule", CARRIED);
    let owned = with(&law(both(key(&*K1), office())), json!({"amend": account(&c.id(), "amend")}));
    let id = account_of(&owned, "app");
    let l = granting(&c, [grant("app", account(&id, "use"), &["notes.write"])]);
    let founding = |c: &Case, rules: Option<Value>| {
        let mut e = c.change("amend", &l, sg![A], 120);
        e.fields["accounts"] = json!({id.clone(): owned.clone()});
        e.fields["founded"] = json!({id.clone(): "app"});
        if let Some(rules) = rules {
            e.fields["rules"] = rules;
        }
        c.sign(&e)
    };
    c.refuse(founding(&c, None), "malformed");
    let env = founding(&c, Some(documents(&[hours()])));
    c.installed(env, &l);
    c.owned.insert(id.clone(), owned.clone());
    for (at, open) in [(EARLY, false), (OPEN, true)] {
        says(&mut c, "notes.write", at);
        c.answer(sg![K1], "notes.write", at, open);
    }
    c.write(out, "rule-owned-account");
}

fn asked(out: &mut Out) {
    let mut c = plain_library("A grant held in office hours", ASKED);
    let l = granting(&c, [
        grant("desk", both(key(&*K1), office()), &["notes.write"]),
        remover(both(key(&*K1), office())),
        grant("anyone", office(), &["notes.write"]),
    ]);
    let env = bring(&c, "amend", &l, documents(&[hours()]), 120);
    c.installed(env, &l);
    for act in ["member.remove", "notes.write"] {
        says(&mut c, act, EARLY);
        says(&mut c, act, OPEN);
        says(&mut c, act, 32_399);
        says(&mut c, act, 32_400);
    }
    // Before nine the owner still may: a rule holds only the grant that names it.
    c.refuse(ends(&c, &AGENT_K, sg![K1], EARLY), "badSignature");
    c.refuse(ends(&c, &AGENT_K, sg![B], OPEN), "badSignature");
    let env = ends(&c, &AGENT_K, sg![K1], OPEN);
    let (me, agent) = (c.id(), AGENT_K.id.clone());
    c.left(env, &me, &agent, 1);
    c.answer(sg![K1], "member.remove", EARLY, false);
    c.answer(sg![K1], "member.remove", 32_399, true);
    c.answer(sg![K1], "member.remove", 32_400, false);
    c.answer(sg![], "member.remove", OPEN, false);
    // A rule alone in a door opens it to whoever comes in time.
    c.answer(sg![], "notes.write", OPEN, true);
    c.answer(sg![], "notes.write", EARLY, false);
    c.write(out, "rule-hours");

    let mut c = plain_library("A rule that fails says no", ASKED);
    // The settings lack what its text asks for.
    let broken = json!({"rule": digest(&hours()), "with": {}});
    let l = granting(&c, [remover(both(key(&*K1), broken.clone()))]);
    let env = bring(&c, "amend", &l, documents(&[hours()]), 120);
    c.installed(env, &l);
    let me = c.id();
    c.engine.push(with(&broken, json!({"account": me, "act": "member.remove", "at": T0_SECONDS + OPEN, "says": "no"})));
    c.refuse(ends(&c, &AGENT_K, sg![K1], OPEN), "badSignature");
    c.write(out, "rule-fails");
}

/// The home's clock says whether a rule opened, never the signer's.
fn by_the_clock_of_the_home(out: &mut Out) {
    let mut c = plain_library("A rule is asked about when the home recorded the entry", ASKED);
    let l = granting(&c, [remover(both(key(&*K1), office()))]);
    let l = with(&l, json!({"amend": both(key(&*A), office())}));
    let env = bring(&c, "amend", &l, documents(&[hours()]), 120);
    c.installed(env, &l);
    let home = c.recorder.clone().unwrap();
    for at in [3_590, 3_620, 32_390, 32_410] {
        for act in ["member.remove", "law.amend"] {
            says(&mut c, act, at);
        }
    }
    // Dated in office hours and recorded after them.
    let wanted = with(&c.law, json!({"use": key(&*K1)}));
    for env in [ends(&c, &AGENT_K, sg![K1], 32_390), c.sign(&c.change("amend", &wanted, sg![A], 32_390))] {
        c.receipts.push(c.receipt(&home, &env, 32_410));
        c.refuse(env, "badSignature");
    }
    // And the other way round.
    let env = c.sign(&c.change("amend", &wanted, sg![A], 3_590));
    c.receipts.push(c.receipt(&home, &env, 3_620));
    c.installed(env, &wanted);
    c.write(out, "rule-by-the-home-clock");
}

fn doors(out: &mut Out) {
    let mut c = plain_library("The law changes in office hours only", ASKED);
    let l = with(&c.law, json!({"amend": both(key(&*A), office())}));
    let env = bring(&c, "amend", &l, documents(&[hours()]), 120);
    c.installed(env, &l);
    says(&mut c, "law.amend", EARLY);
    says(&mut c, "law.amend", OPEN);
    let wanted = with(&c.law, json!({"use": key(&*K1)}));
    c.refuse(c.sign(&c.change("amend", &wanted, sg![A], EARLY)), "badSignature");
    c.amend(&wanted, sg![A], OPEN);
    c.write(out, "rule-amend");

    // Changes wait 100 s. The rule is asked when one is proposed and again when it is enacted.
    let mut c = Case::new("A change that waits is asked about twice", ASKED, &A);
    let home = c.home(&A, 10);
    let l = c.next(json!({"amend": both(key(&*A), office()), "amendDelay": 100, "veto": both(key(&*K1), office()),
        "recovery": both(key(&*K1), office()), "recoveryDelay": 100}));
    let mut e = c.change("amend", &l, sg![A], 60);
    e.keys = vec![descriptor(&*K1, "Watcher")];
    e.fields["rules"] = documents(&[hours()]);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.recorder = Some(home.clone());
    const LAST: i64 = 32_390;
    for at in [EARLY, OPEN, OPEN + 10, OPEN + 20, LAST, LAST + 100, LAST + 130] {
        for act in ["law.amend", "law.recover", "law.veto"] {
            says(&mut c, act, at);
        }
    }
    let wanted = c.next(json!({"use": key(&*K1)}));
    for operation in ["propose", "proposeRecovery"] {
        let signer = if operation == "propose" { sg![A] } else { sg![K1] };
        c.refuse(c.sign(&c.change(operation, &wanted, signer, EARLY)), "badSignature");
    }
    c.propose("propose", &wanted, sg![A], OPEN);
    c.timed = vec![A.id.clone()];
    // The watcher takes it back, in office hours.
    let env = c.sign(&c.act("cancel", "cancel", sg![K1], OPEN + 10));
    c.accept(env);
    c.law["revision"] = json!(c.revision() + 1);
    c.waiting.clear();
    c.timed = vec![A.id.clone(), K1.id.clone()];
    let recovery = c.propose("proposeRecovery", &wanted, sg![K1], LAST);
    c.receipts.push(c.receipt(&home, &recovery, LAST));
    // It came due after hours.
    c.refuse(c.enact(&recovery, LAST + 100), "badSignature");
    c.refuse(c.sign(&c.act("cancel", "cancel", sg![K1], LAST + 130)), "badSignature");
    c.now = 200_000;
    let morning = 86_400 + OPEN;
    for act in ["law.amend", "law.recover"] {
        c.engine.push(with(&office(), json!({"account": c.id(), "act": act, "at": T0_SECONDS + morning, "says": "yes"})));
    }
    c.refuse(c.enact(&recovery, morning), "malformed");
    let other = c.next(json!({"defaultLevel": "use"}));
    c.propose("propose", &other, sg![A], morning);
    let env = c.enact(&recovery, morning);
    c.installed(env, &wanted);
    c.write(out, "rule-waiting-change");
}

fn not_runnable(out: &mut Out) {
    let setup = |title: &'static str, more: Vec<Value>, documents_of: &[Value]| {
        let mut c = plain_library(title, UNKNOWN);
        let l = granting(&c, more);
        let env = bring(&c, "amend", &l, documents(documents_of), 120);
        c.installed(env, &l);
        c
    };
    let mut c = setup("A rule for another engine, where it cannot matter", vec![
        remover(both(key(&*K1), unknown())),
        grant("desk", both(key(&*K1), unknown()), &["notes.write"]),
    ], &[foreign()]);
    // Its signer could not do this whatever the rule said.
    c.refuse(ends(&c, &AGENT_K, sg![B], 130), "badSignature");
    // And the owner may, whatever it says.
    let env = ends(&c, &AGENT_K, sg![A], 140);
    let (me, agent) = (c.id(), AGENT_K.id.clone());
    c.left(env, &me, &agent, 1);
    c.answer(sg![A], "member.remove", 150, true);
    c.answer(sg![B], "member.remove", 150, false);
    c.answers.push(json!({"keys": [K1.id], "act": "notes.write", "at": ts(150), "allowed": "cannot tell"}));
    c.write(out, "rule-unknown-unneeded");

    let later = with(&hours(), json!({"format": "colophon/rule/2"}));
    let more = with(&hours(), json!({"note": "a field this format does not have"}));
    let source = |text: String| with(&hours(), json!({"source": text}));
    let yes = "permit(principal, action, resource);";
    let words = |n: usize| format!("permit(principal, action, resource) when {{ 1{} > 0 }};", "+1".repeat((n - 15) / 2));
    for (name, title, document) in [
        ("rule-unknown-engine", "An entry that turns on another engine", foreign()),
        ("rule-later-format", "An entry that turns on a rule in a later format", later),
        ("rule-unknown-field", "An entry that turns on a rule with a field more", more),
        ("rule-too-long", "A rule one byte longer than this version runs", source(format!("{yes}{}", " ".repeat(4_097 - yes.len())))),
        ("rule-too-many-words", "A rule of more words and signs than this version runs", source(words(513))),
        ("rule-too-deep", "A rule with brackets deeper than this version runs", source(format!("permit(principal, action, resource) when {{ {}true{} }};", "(".repeat(16), ")".repeat(16)))),
        ("rule-with-a-slot", "A rule with a slot", source("permit(principal == ?principal, action, resource);".into())),
        ("rule-with-another-word", "A rule that uses what is not in this version's part of its language", source("permit(principal, action, resource) when { context.act like \"member.*\" };".into())),
    ] {
        let used = json!({"rule": digest(&document), "with": {}});
        let ours = document["format"] == hours()["format"] && document.as_object().unwrap().keys().eq(hours().as_object().unwrap().keys());
        let mut c = setup(title, vec![remover(both(key(&*K1), used.clone()))], &[document]);
        if ours {
            c.engine.push(with(&used, json!({"account": c.id(), "act": "member.remove", "at": T0_SECONDS + OPEN, "says": "unknown"})));
        }
        c.stops = Some((ends(&c, &AGENT_K, sg![K1], OPEN), "newerFormat"));
        c.write(out, name);
    }

    let mut c = plain_library("A change of law that turns on another engine", UNKNOWN);
    let l = with(&c.law, json!({"amend": both(key(&*A), unknown())}));
    let env = bring(&c, "amend", &l, documents(&[foreign()]), 120);
    c.installed(env, &l);
    let wanted = with(&c.law, json!({"use": key(&*K1)}));
    c.refuse(c.sign(&c.change("amend", &wanted, sg![K1], 130)), "badSignature");
    c.stops = Some((c.sign(&c.change("amend", &wanted, sg![A], 130)), "newerFormat"));
    c.write(out, "rule-unknown-amend");
}

fn endings(out: &mut Out) {
    const RULE: &str = "Ending members and leaving ask no rule anything, so every reader agrees: a rule is taken to say yes. A grant that only a member and a rule hold together ends with the member; one the rule alone would open stays. Whoever would hold a grant if every rule said yes may leave it, if nobody else may ever hold it. One that rules alone would open is nobody's to leave.";
    let agent = || key(&*AGENT_K);
    let mut c = plain_library("What a member held with a rule ends with it", RULE);
    let l = granting(&c, [
        grant("held", both(agent(), unknown()), &["notes.write"]),
        grant("open", either(agent(), unknown()), &["notes.write"]),
        grant("counted", at_least(2, &[agent(), unknown(), office()]), &["notes.write"]),
    ]);
    let env = bring(&c, "amend", &l, documents(&[foreign(), hours()]), 120);
    c.installed(env, &l);
    let env = ends(&c, &AGENT_K, sg![A], 130);
    let (me, id) = (c.id(), AGENT_K.id.clone());
    c.left(env, &me, &id, 1);
    c.ended.push((me, "held".into(), 2));
    c.write(out, "rule-end");

    let mut c = plain_library("Leaving a grant held with a rule", RULE);
    // An account a rule alone opens: whoever leaves need not have seen it, and it counts.
    let ruled = with(&law(unknown()), json!({"amend": account(&c.id(), "amend")}));
    let app = account_of(&ruled, "ruled");
    let l = granting(&c, [
        grant("held", both(key(&*K1), unknown()), &["notes.write"]),
        grant("either", either(key(&*K1), unknown()), &["notes.write"]),
        grant("ruled", unknown(), &["notes.write"]),
        grant("through", either(both(key(&*K1), unknown()), account(&app, "use")), &["notes.write"]),
    ]);
    let mut e = c.change("amend", &l, sg![A], 120);
    e.fields["rules"] = documents(&[foreign()]);
    e.fields["accounts"] = json!({app.clone(): ruled});
    e.fields["founded"] = json!({app.clone(): "ruled"});
    let env = c.sign(&e);
    c.installed(env, &l);
    c.owned.insert(app, ruled);
    let me = c.id();
    let seen = [(me.as_str(), c.revision())];
    for (id, signer) in [("held", sg![A]), ("either", sg![A]), ("ruled", sg![K1]), ("either", sg![K1]), ("through", sg![K1])] {
        c.refuse(c.sign(&c.leave(&me, id, 2, &seen, signer, 130)), "badSignature");
    }
    let env = c.sign(&c.leave(&me, "held", 2, &seen, sg![K1], 130));
    c.left(env, &me, "held", 2);
    c.write(out, "rule-leave");
}

fn readers(out: &mut Out) {
    let mut c = library("A key made by who reads only in office hours", READS);
    made(&mut c, "namespace.add", sg![A], 120);
    let mut l = granting(&c, [with(&grant("reads", both(key(&*K1), office()), &["read"]), json!({"reach": "sensitive"}))]);
    l["levels"]["read"] = json!("sensitive");
    let mut e = c.change("amend", &l, sg![A, B], 130);
    e.fields["rules"] = documents(&[hours()]);
    let env = c.sign(&e);
    c.installed(env, &l);
    says(&mut c, "read", OPEN);
    says(&mut c, "rekey", OPEN);
    c.answer(sg![K1], "read", OPEN, true);
    c.answer(sg![K1], "rekey", OPEN, true);
    let env = plain(&c, "rekey", json!({"epochs": [epoch(&c, 2)]}), sg![K1], OPEN);
    c.refuse(env, "badSignature");
    c.write(out, "rule-makes-no-reader");

    // The rule may hold the act itself: an owner makes keys in office hours.
    let mut c = library("Keys made in office hours", READS);
    c.recorder = Some(c.home_by(sg![A, B], 110));
    made(&mut c, "namespace.add", sg![A], 120);
    let mut l = granting(&c, [with(&grant("hours", both(key(&*A), office()), &["rekey"]), json!({"reach": "sensitive"}))]);
    l["levels"]["rekey"] = json!("sensitive");
    l["levels"]["read"] = json!("use");
    l["sensitive"] = at_least(2, &[key(&*A), key(&*B)]);
    let grants = l["grants"].as_array_mut().unwrap();
    grants.retain(|g| g["id"] != "colophon.rekey");
    let mut e = c.change("amend", &l, sg![A, B], 130);
    e.fields["rules"] = documents(&[hours()]);
    let env = c.sign(&e);
    c.installed(env, &l);
    says(&mut c, "rekey", OPEN);
    says(&mut c, "rekey", 32_500);
    made(&mut c, "rekey", sg![A], OPEN);
    c.timed = vec![A.id.clone()];
    let env = plain(&c, "rekey", json!({"epochs": [epoch(&c, 3)]}), sg![A], 32_500);
    c.refuse(env, "badSignature");
    assert_eq!(c.epochs[NS].len(), 2);
    c.write(out, "rule-rekey");
}

fn approvers(out: &mut Out) {
    const RULE: &str = "A member let in under a grant is held by the first grant of its approver's that allows it at that time, rules asked. When a rule this reader cannot run would make that another grant, or none, the entry is newerFormat.";
    let (late, late_agree) = (derived("v1/late"), derived("v1/late/agreement"));
    let approves = |id: &str, holder: Value| {
        with(&grant(id, holder, &["member.add", &format!("{AUD}#task.read")]),
            json!({"passOn": true, "reach": "sensitive", "expires": T0_SECONDS + 7_200}))
    };
    let lets_in = |c: &Case, at: i64, seen: &Value| {
        let terms = json!({"services": [{"audience": AUD, "purposes": ["task.read"]}], "expires": ts(6_000)});
        let mut e = c.act("admit", "member.add", sg![K1], at);
        e.statement["seen"] = seen.clone();
        e.fields["members"] = json!([asks(&c.id(), &late, &late_agree, terms)]);
        e
    };
    let library = |c: &Case| seen_list(&[(&c.id(), c.revision())]);
    for (name, title, at, kept) in [
        ("rule-approver", "Let in under a grant a rule opens", OPEN, false),
        ("rule-approver-other", "Let in under the grant beside it", EARLY, true),
    ] {
        let mut c = plain_library(title, RULE);
        let mut l = granting(&c, [
            approves("first", both(key(&*K1), office())), approves("second", key(&*K1)),
        ]);
        l["defaultLevel"] = json!("sensitive");
        let env = bring(&c, "amend", &l, documents(&[hours()]), 120);
        c.installed(env, &l);
        for act in ["member.add", "member"] {
            says(&mut c, act, at);
        }
        c.timed = vec![K1.id.clone()];
        let env = c.sign(&lets_in(&c, at, &library(&c)));
        c.admitted(env, &late);
        // Without the first grant, whoever came in under it is out.
        let mut next = c.law.clone();
        next["grants"].as_array_mut().unwrap().retain(|g| g["id"] != "first");
        let mut e = c.change("amend", &next, sg![A], at + 10);
        if !kept {
            c.refuse(c.sign(&e), "malformed");
            e.fields["removed"] = json!([nothing_kept(&late)]);
        }
        let env = c.sign(&e);
        c.installed(env, &next);
        if !kept {
            c.law["grants"].as_array_mut().unwrap().retain(|g| g["id"] != late.id.as_str());
            c.members.retain(|id| *id != late.id);
        }
        c.write(out, name);
    }

    let mut c = plain_library("Let in under a grant this reader cannot judge", RULE);
    let mut l = granting(&c, [
        approves("first", both(key(&*K1), unknown())), approves("second", key(&*K1)),
    ]);
    l["defaultLevel"] = json!("sensitive");
    let env = bring(&c, "amend", &l, documents(&[foreign()]), 120);
    c.installed(env, &l);
    c.stops = Some((c.sign(&lets_in(&c, OPEN, &library(&c))), "newerFormat"));
    c.write(out, "rule-approver-unknown");

    // The library asks an account it owns, and that account's law names the rule: whoever speaks
    // for the library itself needs no grant, and the member is held by none.
    let mut c = plain_library("Let in by an owned account that a rule opens", RULE);
    let owned = with(&law(both(key(&*K1), office())), json!({"amend": account(&c.id(), "amend")}));
    let id = account_of(&owned, "desk");
    let mut l = with(&c.law, json!({"defaultLevel": "sensitive", "sensitive": either(key(&*A), account(&id, "use"))}));
    l["levels"]["member.add"] = json!("sensitive");
    let mut e = c.change("amend", &l, sg![A], 120);
    e.fields["accounts"] = json!({id.clone(): owned.clone()});
    e.fields["founded"] = json!({id.clone(): "desk"});
    e.fields["rules"] = documents(&[hours()]);
    let env = c.sign(&e);
    c.installed(env, &l);
    c.owned.insert(id.clone(), owned);
    for act in ["member.add", "member"] {
        says(&mut c, act, EARLY);
        says(&mut c, act, OPEN);
    }
    let me = c.id();
    let seen = seen_list(&[(&me, c.revision()), (&id, 0)]);
    c.refuse(c.sign(&lets_in(&c, EARLY, &seen)), "badSignature");
    let env = c.sign(&lets_in(&c, OPEN, &seen));
    c.admitted(env, &late);
    c.write(out, "rule-approver-owned");
}

fn written(out: &mut Out) {
    let mut c = plain_library(
        "How a law writes a rule",
        "A rule stands wherever a law may name a key: {\"rule\": digest, \"with\": settings}. The settings are always written, plain JSON with whole numbers. No key is named like a rule.",
    );
    let good = office();
    for holder in [
        json!({"rule": good["rule"]}),
        json!({"rule": fstr_of(&good, "rule").to_uppercase(), "with": {}}),
        json!({"rule": "hours", "with": {}}),
        json!({"rule": 9, "with": {}}),
        json!({"rule": good["rule"], "with": []}),
        json!({"rule": good["rule"], "with": null}),
        json!({"rule": good["rule"], "with": {"from": -1}}),
        json!({"rule": good["rule"], "with": {}, "note": "more"}),
        json!({"key": "rule:hours"}),
    ] {
        let l = granting(&c, [grant("desk", both(key(&*K1), holder), &["notes.write"])]);
        c.refuse(bring(&c, "amend", &l, documents(&[hours()]), 120), "malformed");
    }
    let l = with(&c.law, json!({"use": either(key(&*A), office()), "sensitive": both(key(&*A), either(key(&*K1), office()))}));
    let env = bring(&c, "amend", &l, documents(&[hours()]), 120);
    c.installed(env, &l);
    c.write(out, "rule-in-a-law");
}
